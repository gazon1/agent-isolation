"""`run`: the transition to the agent. No root needed by the caller, none gained."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from .accounts import SystemAccounts, agent_home
from .config import SUDO_COMMAND, Config, is_inside_home
from .errors import SELF_NAME, AgentAccountError
from .policy import ExecutionPlan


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
    ):
        self.cfg = cfg
        self.accounts = accounts
        self.environ = environ
        self.execvp = execvp
        self.plan = plan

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

    def command(self, argv: Sequence[str]) -> list[str]:
        if not argv:
            raise AgentAccountError(f"run needs a command: {SELF_NAME} run -- <cmd> [args...]")
        cfg = self.cfg
        home = agent_home(self.cfg, self.accounts)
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
            # `heavy` is a machine-wide counting semaphore, and its slot files live
            # in `/tmp/heavy` — owned by the developer. The agent cannot open them,
            # so `heavy -- <cmd>` answered "Permission denied (os error 13)" while
            # `heavy --help` worked (it never acquires a slot). That killed every
            # build and every pre-commit hook on a host that uses it. Its own
            # directory is the supported way out, and it keeps the agent's slot
            # accounting separate, which is also correct: the two identities are
            # different callers.
            f"HEAVY_DIR={home}/.cache/heavy-slots",
            f"GRADLE_USER_HOME={home}/.gradle",
            f"ANDROID_USER_HOME={home}/.android",
        ]
        # The SDK the agent gets is the one that was GRANTED: the configured
        # shared SDK. The developer's own ANDROID_HOME points into their home —
        # closed to the agent since issue #9 — and it used to win the race
        # against the configured one, handing the agent a path it cannot open.
        # One line, and only that: the caller's SDK is still honoured when no
        # SDK was configured, so a host that granted none keeps what it had.
        #
        # Only when a consumer configured an SDK: an agent with no Android work must
        # not be handed `ANDROID_HOME=None`.
        #
        # An INHERITED value that points into the closed home is not exported
        # either: the agent cannot open that path, so handing it over hands over
        # a broken build — the permission error the configured SDK was introduced
        # to remove. The path is dropped rather than rewritten: the tool does not
        # know which SDK the caller meant, and a wrong one is worse than none.
        sdk = cfg.sdk_dir
        if sdk is None:
            inherited = self.environ.get("ANDROID_HOME")
            if inherited and not is_inside_home(inherited, cfg.dev_home):
                sdk = inherited
        if sdk:
            env.append(f"ANDROID_HOME={sdk}")
        # The host policy's bounded settings come LAST, so what the root-owned
        # policy fixes wins over what this tool would have chosen on its own.
        if self.plan:
            env += [f"{setting.name}={setting.value}" for setting in self.plan.settings]
        return ["sudo", "--non-interactive", f"--user={cfg.agent_user}", "--", SUDO_COMMAND, "-i", *env, *argv]

    def run(self, argv: Sequence[str]) -> None:
        command = self.command(argv)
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
