"""`run`: the transition to the agent. No root needed by the caller, none gained."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from . import heavy, systemd
from .accounts import SystemAccounts, agent_home
from .config import SUDO_COMMAND, Config
from .errors import SELF_NAME, AgentAccountError, eprint
from .git import Git
from .namespace import BWRAP, MECHANISM, namespace_argv, unauthorized_trees, unavailable_reason, writable_paths
from .policy import ExecutionPlan, HostLimits


def bin_dirs(cfg: Config) -> str:
    """The agent-visible REAL binaries of every configured toolchain directory.

    Shims only, as this used to be, assume the toolchain's own environment that
    `run` deliberately drops. The install tree needs nothing but the filesystem,
    which is what the ACL grants.

    Derived from `cfg.toolchain_dirs` — the SHARED toolchains, under the host's
    shared root and not in the developer's home (issue #9) — so a host with no
    configured toolchain gets the system PATH and nothing else. Nothing here
    knows what mise is.
    """
    dirs: list[str] = []
    for directory in cfg.toolchain_dirs:
        installs = directory / "installs"
        if installs.is_dir():
            # Two layouts in one install tree: a language toolchain keeps its
            # binaries in `<tool>/<version>/bin` (ansible-core, rust), while a
            # single-binary tool drops the executable in `<tool>/<version>/`
            # (heavy). Both are searched.
            dirs += [str(path) for path in sorted(installs.glob("*/*/bin")) if path.is_dir()]
            # The single-binary layout is recognised BY a file being there.
            dirs += [
                str(path)
                for path in sorted(installs.glob("*/*"))
                if path.is_dir() and any(entry.is_file() for entry in path.iterdir())
            ]
        dirs += [str(directory / "shims"), str(directory / "bin")]
    return ":".join(dirs)


class Launcher:
    """`run`. The configuration, the identities it launches as, the caller's
    environment (for TERM and Android only), the exec seam a test replaces, and
    the resolved plan the environment is built from."""

    def __init__(
        self,
        cfg: Config,
        accounts: SystemAccounts,
        environ: Mapping[str, str],
        execvp: Callable[[str, list[str]], object] = os.execvp,
        plan: ExecutionPlan | None = None,
        git: Git | None = None,
        isolation: Callable[[], str] | None = None,
        limits: HostLimits | None = None,
        scope: Callable[[], bool] | None = None,
    ):
        self.cfg = cfg
        self.accounts = accounts
        self.environ = environ
        self.execvp = execvp
        self.plan = plan
        self.git = git
        #: Why the namespace cannot be built, or "" when it can. A seam, like
        #: `execvp`: the refusal is the tool's, and a test needs a host that
        #: has bubblewrap to exercise anything else.
        self.isolation = isolation if isolation is not None else unavailable_reason
        #: The limits the root-owned host policy declares. They are the
        #: ENFORCEABLE cap; `heavy` only coordinates.
        self.limits = limits
        #: Whether this session can put the launch in a systemd scope. A seam,
        #: like `execvp` and `isolation`: the answer belongs to the host, and a
        #: test needs a host with a user manager to exercise anything else.
        self.scope = scope if scope is not None else systemd.user_manager_available
        #: The shared `heavy` pool this launch counts against, or None when the
        #: host has none. Set by `command()`, read by `run()` to report it.
        self.pool: Path | None = None
        #: The unit the session runs in, or "" when it runs in none.
        self.unit: str = ""

    def _writable(self) -> list[Path]:
        """The trees this launch may write: the plan's, or — without a plan —
        the tree it starts in."""
        return writable_paths(self.cfg, self.plan, self._cwd())

    def _unauthorized(self) -> list[Path]:
        """The trees this launch asked to write and the ACL layer would not let
        the agent write.

        A plan cannot bind the developer's home writable, and it cannot bind a
        tree the ACL layer never authorized. Such a tree is simply not mounted
        writable — and the launch says so, because a report that hid it would
        be a report the agent cannot trust.
        """
        return unauthorized_trees(self.cfg, self.plan, self._cwd())

    def _common_dirs(self) -> dict[Path, Path]:
        """The Git common directory of every tree this launch may write.

        Found with the SAME `Git` the ACL layer used, so the namespace and the
        grants agree about where git writes. A tree that is not a repository
        gets no Git mounts; a tree that IS one and cannot be resolved is a
        refusal, because a namespace that quietly dropped the Git boundary
        would be a boundary nobody has.
        """
        if not self.git:
            return {}
        found: dict[Path, Path] = {}
        for root in self._writable():
            if not (root / ".git").exists():
                continue
            found[root] = self.git.common_dir(root)
        return found

    def _safe_directories(self, common_dirs: Mapping[Path, Path]) -> list[str]:
        """The paths git must be told to trust, for the AGENT's own git calls.

        Git refuses a repository whose owner is somebody else ("detected
        dubious ownership"), and inside the namespace the agent owns nothing:
        the developer's worktree is the developer's. Measured on Fedora 44 /
        git 2.56: git answered "detected dubious ownership" for the agent in
        the developer's tree. This tool's own calls pass
        `-c safe.directory=...`; the agent's calls need the same, and the
        environment is the only place to put it.
        """
        directories = set()
        directories.update(str(path) for path in self._writable())
        directories.update(str(common) for common in common_dirs.values())
        return sorted(directories)

    def _path(self) -> str:
        """The agent's PATH.

        With a plan, the system directories are GONE and the directories the
        host policy approved take their place: a capability is a directory
        here, because PATH is the only thing that can say it. The operator's
        own toolchain stays in front of it — that is the operator's grant, made
        on the command line, not the project's.
        """
        parts = [directory for directory in bin_dirs(self.cfg).split(":") if directory]
        if self.plan and self.plan.executables:
            parts += sorted({str(Path(executable).parent) for executable in self.plan.executables})
        else:
            parts += ["/usr/local/bin", "/usr/bin", "/bin"]
        return ":".join(parts)

    def _heavy_environment(self) -> list[str]:
        """The `heavy` environment the agent counts against, and the pool it is.

        The SHARED pool, when this host has one: the developer and the agent
        take turns on the same machine, and the budget is one budget. The
        shared pool's directory is not writable by the group and its slot files
        are root-owned, so the agent cannot add a slot of its own or replace
        one — the budget is enforced by the filesystem, not by the promise of
        the two participants.

        A host with NO shared pool gets the agent's own private directory, and
        the launch says so: a pool nobody else can reach is honest, a pool the
        agent pretends is shared is not.
        """
        cfg = self.cfg
        shared = heavy.shared_environment(cfg)
        if shared is None:
            self.pool = None
            return [f"HEAVY_DIR={heavy.private_dir(self._agent_home())}"]
        self.pool = heavy.pool_dir(cfg)
        return [f"{name}={value}" for name, value in shared.items()]

    def _agent_home(self) -> Path:
        return Path(agent_home(self.cfg, self.accounts))

    def command(self, argv: Sequence[str]) -> list[str]:
        if not argv:
            raise AgentAccountError(f"run needs a command: {SELF_NAME} run -- <cmd> [args...]")
        cfg = self.cfg
        home = agent_home(self.cfg, self.accounts)
        common_dirs = self._common_dirs()
        # The environment is built here rather than inherited: `--preserve-env`
        # would hand the agent every token and credential path the developer's shell
        # carries, which is the opposite of what a dedicated uid is for.
        env = [
            f"HOME={home}",
            f"USER={cfg.agent_user}",
            f"LOGNAME={cfg.agent_user}",
            "SHELL=/bin/bash",
            f"TERM={self.environ.get('TERM') or 'dumb'}",
            "TMPDIR=/tmp",
            # The REAL install tree before the shims. A shim is a launcher that
            # needs MISE_DATA_DIR and the rest of the developer's mise environment,
            # and `run` strips the environment on purpose — so every shim resolved to
            # nothing: measured on this host, `heavy` answered "heavy is not a valid
            # shim" for the agent while the real
            # `mise/installs/github-mokevnin-heavy/latest/heavy` ran fine.
            f"PATH={self._path()}",
            f"GRADLE_USER_HOME={home}/.gradle",
            f"ANDROID_USER_HOME={home}/.android",
        ]
        env += self._heavy_environment()
        # Only when a consumer configured an SDK: an agent with no Android work must
        # not be handed `ANDROID_HOME=None`.
        #
        # The launcher's environment is NOT this issue's business: issue #9 moved
        # the SDK out of the developer's home, and a caller whose inherited
        # `ANDROID_HOME` still points there has to point it at the shared SDK
        # itself. The README says so; the tool does not rewrite the caller's
        # environment behind their back.
        sdk = self.environ.get("ANDROID_HOME") or cfg.sdk_dir
        if sdk:
            env.append(f"ANDROID_HOME={sdk}")
        # The host policy's bounded settings come LAST, so what the root-owned
        # policy fixes wins over what this tool would have chosen on its own.
        if self.plan:
            env += [f"{setting.name}={setting.value}" for setting in self.plan.settings]
        # Git's ownership guard, for the agent's own git calls. See
        # `_safe_directories`.
        safe = self._safe_directories(common_dirs)
        if safe:
            env.append(f"GIT_CONFIG_COUNT={len(safe)}")
            for index, directory in enumerate(safe):
                env.append(f"GIT_CONFIG_KEY_{index}=safe.directory")
                env.append(f"GIT_CONFIG_VALUE_{index}={directory}")
        # The namespace is the LAST thing between the transition and the agent:
        # bubblewrap builds the view, and the command runs INSIDE it.
        sandbox = namespace_argv(cfg, self.plan, home, common_dirs, self._cwd(), self.pool)
        command = [
            "sudo",
            "--non-interactive",
            f"--user={cfg.agent_user}",
            "--",
            SUDO_COMMAND,
            "-i",
            *env,
            BWRAP,
            *sandbox,
            "--",
            *argv,
        ]
        return self._in_scope(command)

    def _in_scope(self, command: list[str]) -> list[str]:
        """The launch, in a systemd scope. Always.

        The scope is the UNIT: the agent's whole process tree is tracked by it
        and `systemctl --user stop <unit>` terminates it as a unit. The limits
        the root-owned host policy declares ride along as the scope's cgroup
        properties, and the kernel enforces them — `heavy` coordinates, cgroups
        cap.

        A host with NO user manager cannot hold a scope, and then the launch is
        a REFUSAL — with or without limits. The acceptance criterion of the
        issue is that the agent's process tree is tracked and terminated as a
        unit: a tree that nothing owns is a tree whose processes outlive the
        session, and that is the lifecycle management the launch promises. A
        cap that cannot be applied is not a cap, and a unit that cannot be
        created is not a unit.
        """
        properties = self.limits.systemd_properties() if self.limits else ()
        if not self.scope():
            raise AgentAccountError(
                "this session has no systemd user manager, so the agent's process tree cannot be "
                "tracked and terminated as a unit — log in on a desktop session, or start the user "
                "manager for this session"
            )
        self.unit = systemd.unit_name(os.getpid())
        return systemd.scope_argv(self.unit, properties, command)

    def _cwd(self) -> Path | None:
        """Where the developer was, when that is still knowable.

        The agent starts there when it is inside an approved project tree; the
        developer's own directory is where the work is.
        """
        try:
            return Path.cwd()
        except OSError:
            # A deleted working directory: the project tree is the fallback.
            return None

    def run(self, argv: Sequence[str]) -> None:
        command = self.command(argv)
        # The refusal comes BEFORE the hand-over: a launch that cannot be
        # isolated is not a launch. There is no flag that turns the isolation
        # off, because a launch that silently skipped it would report a
        # success it did not deliver.
        reason = self.isolation()
        if reason:
            raise AgentAccountError(f"filesystem isolation is not available: {reason}")
        eprint(
            f"{SELF_NAME}: filesystem isolation: {MECHANISM} "
            "(mount namespace: the developer's home is hidden, the approved trees are bound)"
        )
        if self.unit:
            limits = ", ".join(f"{name}={value}" for name, value in self.limits.systemd_properties()) if self.limits else ""
            eprint(
                f"{SELF_NAME}: systemd scope: {systemd.scope_name(self.unit)} "
                f"(the agent's process tree is one unit; stop it with "
                f"`systemctl --user stop {systemd.scope_name(self.unit)}`)"
                + (f" — limits: {limits}" if limits else "")
            )
        if self.pool is None:
            eprint(
                f"{SELF_NAME}: heavy: this host has no shared pool, so the agent counts "
                "against its own private one"
            )
        else:
            eprint(
                f"{SELF_NAME}: heavy: shared pool {self.pool} — the developer and the agent "
                "count against the same budget"
            )
        dropped = self._unauthorized()
        if dropped:
            eprint(
                f"{SELF_NAME}: not writable: {', '.join(str(path) for path in dropped)} "
                "(the ACL layer's rules would not authorize it)"
            )
        try:
            self.execvp(command[0], command)
        except OSError as error:
            # Same convention as `elevate()`, and for the same reason: `execvp` only
            # returns by RAISING, so an OSError here is the whole surface of "the
            # command never started" — 127 not on PATH, 126 not executable, EPERM,
            # ENOEXEC. Without this it was an unhandled traceback and exit 1, which
            # the CLI documents as "an invariant does not hold": the wrong answer for
            # a transition that never began.
            #
            # A `sudo` that RUNS and then fails is NOT this case: execvp succeeded, so
            # this process IS sudo, and sudo's own message and exit code are the
            # honest answer. Only the failure to hand over is translated here.
            raise AgentAccountError(
                f"cannot start the command as {self.cfg.agent_user} "
                f"({error.strerror or error}): {' '.join(command)}"
            ) from None
