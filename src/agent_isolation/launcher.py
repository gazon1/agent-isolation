"""`run`: the transition to the agent. No root needed by the caller, none gained."""

from __future__ import annotations

import ctypes
import errno
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from functools import partial
from pathlib import Path

from packaging.version import InvalidVersion, Version

from . import heavy, session, systemd
from .accounts import SystemAccounts, agent_home
from .acl import EXEC, device_problem, may_use
from .config import SUDO_COMMAND, Config
from .errors import SELF_NAME, AgentAccountError, eprint
from .git import Git
from .namespace import (
    BWRAP,
    MECHANISM,
    namespace_argv,
    start_directory,
    unauthorized_trees,
    unavailable_reason,
    writable_paths,
)
from .policy import ExecutionPlan, HostLimits
from .state import lock_path

#: The variables that decide WHICH pool the agent counts against.
#:
#: `HEAVY_DIR`, `HEAVY_POOL` and `HEAVY_SLOTS` name the pool, and `HEAVY_HELD`
#: is the marker a session that is covered by a slot carries. They belong to
#: the LAUNCHER: the host policy's settings are appended to the environment
#: LAST — MEASURED on this host, `/usr/bin/env -i A=first A=second` keeps
#: `A=second`, so the last assignment wins — and a policy that set one of
#: them would move the agent off the shared budget: to a pool of its own, to
#: a pool that does not exist, or (with `HEAVY_HELD`) to no budget at all.
#:
#: The policy declares what the agent may DO, not which pool it counts
#: against, so a policy that sets one of these is refused (see
#: `_reserved_setting_refusal`).
RESERVED_SETTINGS = frozenset({"HEAVY_DIR", "HEAVY_POOL", "HEAVY_SLOTS", "HEAVY_HELD"})

#: The paths that name a DESCRIPTOR rather than a file.
#:
#: The caller's `execFd` guarantee cannot be assumed to survive sudo, `env -i`,
#: the admission step and bubblewrap, so a program named this way is refused
#: (see `_descriptor_refusal`).
#:
#: EVERY alias the kernel offers, not the two that are obvious: the THREAD's
#: own descriptor table (`/proc/thread-self/fd/`) is a different table from
#: the process's, `/dev/fd/` is the compatibility link, and the three standard
#: streams are descriptors under another name.
DESCRIPTOR_PREFIXES = (
    "/proc/self/fd/",
    "/proc/thread-self/fd/",
    "/dev/fd/",
)

#: The standard streams: descriptors under another name.
DESCRIPTOR_NAMES = ("/dev/stdin", "/dev/stdout", "/dev/stderr")


def _is_another_process_descriptor(path: str) -> bool:
    """Whether the path names a descriptor of ANOTHER process.

    `/proc/<pid>/fd/<n>` is the same magic link as `/proc/self/fd/<n>`, for
    somebody else — and it is refused for the same reason.
    """
    parts = path.split("/")
    return len(parts) == 5 and parts[1] == "proc" and parts[3] == "fd" and parts[2].isdigit()


def _names_a_descriptor(path: str) -> bool:
    """Whether the TEXT of a path names a descriptor — as it was written.

    The text is not normalized: a lexical normalization cannot follow the
    kernel's own order (a symlink first, the `..` after it), so it would
    answer about a path the kernel never resolves. The kernel does that
    part (see `descriptor_verdict`); these are the names the kernel's magic
    links are named by, and they are refused as they are written.
    """
    if any(path.startswith(prefix) for prefix in DESCRIPTOR_PREFIXES):
        return True
    if path in DESCRIPTOR_NAMES:
        return True
    return _is_another_process_descriptor(path)


#: The kernel's own path resolution, and the flag that refuses the magic
#: links. `openat2` is Linux 5.6; an older kernel answers `ENOSYS` — and a
#: kernel that cannot answer is a kernel that cannot be checked, so the
#: launch is refused rather than allowed.
SYS_OPENAT2 = 437
O_PATH = 0o10000000
O_CLOEXEC = 0o2000000
RESOLVE_NO_MAGICLINKS = 0x02


class _OpenHow(ctypes.Structure):
    """The kernel's `struct open_how`: what to open, and how to resolve it."""

    _fields_ = (
        ("flags", ctypes.c_uint64),
        ("mode", ctypes.c_uint64),
        ("resolve", ctypes.c_uint64),
    )


#: The C library, for the one syscall Python does not wrap.
_LIBC = ctypes.CDLL(None, use_errno=True)
_LIBC.syscall.restype = ctypes.c_long
_LIBC.syscall.argtypes = (
    ctypes.c_long,
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.POINTER(_OpenHow),
    ctypes.c_size_t,
)


def _kernel_answer(path: str, dirfd: int, resolve: int = RESOLVE_NO_MAGICLINKS) -> int:
    """What the kernel says about the path: 0 when it resolved it, else errno.

    `dirfd` is the directory a RELATIVE name is resolved against, and the
    kernel ignores it for an absolute one — exactly the rule `chdir` and
    `exec` follow. So the caller passes the directory the command will
    start in, and the answer is the answer about the name the command will
    actually run.

    `resolve` is the kernel's own `open_how` flags: `RESOLVE_NO_MAGICLINKS`
    is the question ("can this be resolved without traversing a magic
    link?"), and zero asks for the plain resolution.

    The name is handed to the kernel AS BYTES: a Linux filename need not be
    valid UTF-8, and Python carries such a name with surrogate escapes, so
    `os.fsencode` is what turns it back into the bytes the kernel wants
    (`str.encode` raises `UnicodeEncodeError` on it).
    """
    how = _OpenHow(O_PATH | O_CLOEXEC, 0, resolve)
    ctypes.set_errno(0)
    fd = _LIBC.syscall(
        SYS_OPENAT2, dirfd, os.fsencode(path), ctypes.byref(how), ctypes.sizeof(how)
    )
    if fd >= 0:
        os.close(fd)
        return 0
    return ctypes.get_errno()


#: The three verdicts the executable-path check can end in.
#:
#: `SAFE` — the kernel resolved the name, or there is no such name: it is a
#: path, and the launch goes on. `DESCRIPTOR` — the name crossed a magic
#: link: it names a descriptor, and the launch is refused.
#: `UNVERIFIABLE` — the kernel could not ANSWER: "not known" is not "known
#: not to be", and the launch is refused as well, because a launch that
#: cannot say what it runs cannot keep the promise it makes.
SAFE = "safe"
DESCRIPTOR = "descriptor"
UNVERIFIABLE = "unverifiable"


def _base_dirfd(base: Path) -> tuple[int, int]:
    """A directory descriptor for the base, or (-1, the errno that stopped it).

    `O_PATH` and not `O_RDONLY`: the base only has to be OPENED, not read,
    and a directory the developer may walk but not read still has to answer
    the question. `O_PATH` leaves the LAST component unresolved — and the
    base is a resolved path (`namespace.start_directory` resolves it), so
    there is no symlink left there to resolve.
    """
    try:
        return os.open(base, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC), 0
    except OSError as failure:
        return -1, failure.errno or errno.ENOENT


def descriptor_verdict(program: str, base: Path) -> tuple[str, int]:
    """What the KERNEL says about the program, resolved against `base`.

    THE KERNEL IS THE RESOLVER. A name is a descriptor when the kernel
    cannot resolve it without traversing a magic link, and `openat2` with
    `RESOLVE_NO_MAGICLINKS` asks exactly that. The kernel resolves a path
    the way the kernel does — a symlink FIRST, and the `..` after it — and
    a LEXICAL normalization does not: with `link -> /proc/self/fd` the name
    `link/../fd/66` resolves to `/proc/self/fd/66`, while the text says
    `fd/66` — and the text is not what the kernel resolves.

    THE BASE IS THE DIRECTORY THE COMMAND WILL START IN — the very value
    `namespace.start_directory` hands to `--chdir`. The check and the
    execution have to resolve the name the SAME way, or the check answers
    about a path the command never takes: a developer who launches from
    `/tmp` while the worktree holds `alias -> /proc/self` would have
    `./alias/fd/1` resolved against `/tmp` (ENOENT — "safe") while the
    command, starting in the worktree, walks the magic link. The base is
    the SAME STRING inside and outside the namespace, because bubblewrap
    binds every writable tree at its OWN path (`--bind <path> <path>`), so
    the relative name is resolved against the same directory on both sides;
    and the question is about MAGIC LINKS, which the kernel answers the
    same way in both views — the namespace has its own `/tmp`, its own
    home and its own procfs, but the magic links answer alike.

    THREE VERDICTS, BECAUSE "NOT A DESCRIPTOR" IS NOT ONE ANSWER. The
    kernel answers `0` for a name it resolved — a path. It answers
    `ENOENT` and `ENOTDIR` for a name that is not there — also not a
    descriptor. It answers `ELOOP` for a name it cannot resolve without
    traversing a magic link — a descriptor. And it answers anything ELSE
    (`EPERM`, `EACCES`, `ENOSYS`, `EINVAL`, ...) when it could not
    TELL — and "not known" is not "known not to be": a permission is the
    DEVELOPER's, while the command runs as the agent, whose credentials
    differ, and a seccomp filter may be refusing `openat2` itself. So
    every other answer is UNVERIFIABLE, and the launch is refused.

    `ELOOP` IS NOT ALWAYS A MAGIC LINK: it is also what a symlink loop
    answers. So the kernel is asked again, without
    `RESOLVE_NO_MAGICLINKS`: a name that resolves then crossed a magic
    link (and names the descriptor it crossed), while a name that loops
    AGAIN is a loop — a path the kernel could not resolve safely, which is
    not the same thing and is not called a descriptor here.

    Returns the verdict, and the errno the kernel answered (0 when the name
    was refused by its TEXT alone, and the kernel was not asked).
    """
    if _names_a_descriptor(program):
        return DESCRIPTOR, 0
    dirfd, failure = _base_dirfd(base)
    if dirfd < 0:
        # The base could not be opened, so the question could not be asked.
        return UNVERIFIABLE, failure
    try:
        answer = _kernel_answer(program, dirfd)
        if answer == 0:
            return SAFE, answer
        if answer in (errno.ENOENT, errno.ENOTDIR):
            return SAFE, answer
        if answer == errno.ELOOP:
            again = _kernel_answer(program, dirfd, 0)
            if again == errno.ELOOP:
                return UNVERIFIABLE, answer
            return DESCRIPTOR, answer
        return UNVERIFIABLE, answer
    finally:
        os.close(dirfd)


def _version_order(path: Path, installs: Path) -> tuple:
    """A tool version path, ordered NEWEST FIRST — the order a `PATH` needs.

    The FIRST entry on the agent's PATH wins, so "newest first" is not a
    preference: the other direction resolves every tool to its oldest install.

    THE VERSION IS PARSED BY `packaging`, not compared by hand. Version
    precedence is a solved problem — `alpha < beta < rc < release`,
    `3.9 < 3.10`, `1.0.0-rc1 < 1.0.0-rc10` — and every hand-written key that
    tried to reproduce it got a different shape wrong. `packaging.version` is
    the reference implementation PEP 440 ships with, and it is already in the
    dependency tree through ansible-core.

    A name packaging cannot parse — `latest`, `2025-01-01`, a hex hash — sorts
    AFTER every real version, by reversed text: such a name has no chronology
    this tool can recover, and reversal keeps the order deterministic (it also
    happens to give an ISO EXTENDED date newest-first).

    AN ALL-NUMERIC NAME IS A VERSION, and PEP 440 accepts it: `20250101` and
    `1234567` both parse. They are therefore ordered by NUMBER, which is the
    right answer for a `YYYYMMDD` date and for a numeric version, and an
    arbitrary answer for a purely numeric hash. Nothing in a directory name
    tells the three apart, so this does not pretend to: the number orders them,
    deterministically, and a hash that happens to be numeric is the one case
    where the order is not the chronology.

    THE BUCKET IS DECIDED BY `Version`, NOT BY THE ALPHABET: a name lands in
    the text bucket exactly when `packaging` refuses it. A letter is neither
    necessary nor sufficient for that — `abc123` is refused while `1.0.0rc1`
    parses — so "contains a non-digit" would be the wrong rule to state.

    The raw name is the LAST slot of every key, which keeps the order total:
    two directories that parse to the same version (`3.9` and `3.09`) still
    compare, instead of leaving the result to whichever the glob returned first.

    Only the part BELOW `installs` is ordered: the shared root's own path is
    identical for every entry and carries no version.
    """
    # The sort runs DESCENDING (see `_newest_first`), because a `Version`
    # cannot be negated. The shape markers therefore read backwards from what
    # they would in an ascending sort: a version is 0 and unparseable text is
    # -1, so a version precedes text once the comparison is reversed.
    key: list[tuple] = []
    for component in path.relative_to(installs).parts:
        try:
            parsed = Version(component)
        except InvalidVersion:
            key.append((-1, (), tuple(ord(char) for char in component), component))
        else:
            key.append((0, parsed, '', component))
    return tuple(key)


def _newest_first(paths, installs: Path) -> list:
    """PATHS by `_version_order`, NEWEST FIRST.

    `reverse=True` would also reverse the TEXT components, and a date's
    reversed-text order is its oldest-first order — so the key marks text with
    `-1` and versions with `0`, and reversing the whole comparison puts a real
    version after text only if the marker says so. Marking versions `0` and
    text `-1` keeps text last under `reverse=True`.
    """
    return sorted(paths, key=partial(_version_order, installs=installs), reverse=True)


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
            # Both are searched, in VERSION order — see `_version_order` for
            # why the plain string sort is wrong.
            dirs += [
                str(path)
                for path in _newest_first(installs.glob("*/*/bin"), installs)
                if path.is_dir()
            ]
            # The single-binary layout is recognised BY a file being there.
            dirs += [
                str(path)
                for path in _newest_first(installs.glob("*/*"), installs)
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
        admission: Callable[[], str] | None = None,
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
        #: Whether the AGENT's own user manager can hold this session's scope.
        #: A seam, like `execvp` and `isolation`: the answer belongs to the
        #: host, and a test needs a host with a user manager to exercise
        #: anything else.
        self.scope = scope if scope is not None else self._scope_reachable
        #: Why the AGENT cannot run the transition's admission step, or ""
        #: when it can. A seam, like `execvp` and `isolation`: the answer
        #: belongs to the host's installation, and a test needs a host whose
        #: tool the agent can reach to exercise anything else.
        self.admission = admission if admission is not None else self._admission_reason
        #: The shared `heavy` pool this launch counts against, or None when the
        #: host has none. Set by `command()`, read by `run()` to report it.
        self.pool: Path | None = None
        #: The shared environment that names that pool, or None when there is
        #: no pool to name.
        self.shared: dict[str, str] | None = None
        #: Whether one of OUR ancestors already holds a slot of the shared pool,
        #: so the agent's command is covered by it and takes no second one.
        self.covered: bool = False
        #: Whether one of OUR ancestors really holds a slot of the shared pool —
        #: the KERNEL's answer, kept for the reporting below. In the unit
        #: `build` it is a REFUSAL, not a cover: the marker exempts every
        #: build the agent runs (see `_nesting_refusal`).
        self.reserved: bool = False
        #: What the KERNEL said about our ancestors' reservation: one of
        #: `heavy.RESERVATION_HELD`, `heavy.RESERVATION_ABSENT` or
        #: `heavy.RESERVATION_UNKNOWN`. "Could not be told" is an answer of its
        #: own, and it is not the same answer as "no".
        self.reservation: str = heavy.RESERVATION_ABSENT
        #: The unit the session runs in, or "" when it runs in none.
        self.unit: str = ""
        #: THE NAME OF THIS SESSION. The LAUNCHER mints it and the client
        #: does not name it: a client that could name the session could hand
        #: the same name to two launches, and a name that names two sessions
        #: stops the wrong one. The minted id is practically unique — `uuid4`
        #: is random, not a proof — and it is printed for the client to keep.
        self.session: systemd.SessionId = systemd.SessionId.mint()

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

    def _device_refusal(self) -> str:
        """Why the devices the plan names cannot be used by the agent, or "".

        THE PLAN PROMISES A CAPABILITY, and a capability the agent does not
        have is a promise this launch cannot keep. A node bound with
        `--dev-bind` is only VISIBLE inside the namespace: the access
        decision is the HOST's, applied to the agent's real uid and groups
        (measured: the same process got the same answers inside and outside),
        so a device the agent may not open on the host stays unopenable
        inside.

        The agent is deliberately kept out of the privileged device groups
        (`kvm`, `disk`, ... — see `accounts.PRIVILEGED_GROUPS`), so a device
        only a member of one of those may open is one the agent cannot have.
        The refusal names the two ways out: drop the device from the
        root-owned host policy, or make the node openable read/write by the
        agent on this host — with the mode bits, or with a POSIX ACL entry for
        the agent.

        No account, no identity, and no opinion: the transition itself
        refuses a host without one.
        """
        devices = self.plan.devices if self.plan else ()
        if not devices:
            return ""
        identity = self._agent_identity()
        if identity is None:
            return ""
        uid, gids = identity
        problems = [
            f"{device}: {problem}"
            for device in devices
            if (problem := device_problem(Path(device), uid, gids))
        ]
        if not problems:
            return ""
        return (
            f"the plan names devices the agent cannot open: {'; '.join(problems)}. A device bound "
            "into the namespace is only VISIBLE there — the access decision is the HOST's, applied "
            "to the agent's own uid and groups — and the agent is deliberately kept out of the "
            "privileged device groups (kvm, disk, ...), so a device only one of those may open is "
            "one the agent cannot have. Drop the device from the host policy, or make the node "
            "openable read/write by the agent on this host — with the mode bits, or with a POSIX "
            "ACL entry for the agent (`setfacl -m u:agent:rw <node>`)."
        )

    def _descriptor_refusal(self, argv: Sequence[str]) -> str:
        """Why a command that is a DESCRIPTOR — or that cannot be CHECKED — is
        refused, or "".

        A caller may open the executable it means to run and exec THAT
        descriptor, so the inode is pinned even when the path is swapped.
        The guarantee does not survive this launcher: `sudo` closes the
        descriptors it does not need, `env -i` rebuilds the environment,
        and the admission step and bubblewrap are two more boundaries
        between the caller and the command.

        Preserving a documented allowlist end to end would mean four
        boundaries to keep and to test, so the contract REFUSES the
        descriptor instead of pretending to keep it. The alternative is
        named: the tool is run by its absolute path under the root-owned
        shared toolchain, which the agent cannot change.

        THE SECOND REFUSAL IS THE CHECK THAT COULD NOT BE MADE, and it
        says something else: the kernel did not answer, so the launcher
        does not know what the command runs — and "not known" is not
        "known not to be". It is refused for that reason, and it does NOT
        claim a descriptor: a name the kernel could not resolve is not
        known to be one, and a refusal about the wrong thing sends the
        caller looking for a descriptor that is not there.

        THE BASE IS THE ONE THE COMMAND WILL RUN IN — the directory
        `namespace.start_directory` gives to `--chdir` — so the check
        resolves the name against the same directory the command does (see
        `descriptor_verdict`).
        """
        program = argv[0]
        base = start_directory(self._writable(), self._cwd())
        verdict, answer = descriptor_verdict(program, base)
        if verdict == SAFE:
            return ""
        if verdict == DESCRIPTOR:
            return (
                f"{program} is a descriptor, and this launcher does not carry descriptors: sudo "
                "closes what it does not need, and the namespace is built behind it — so the "
                "descriptor would name something else by the time the command ran. Run the tool by "
                "its absolute path under the root-owned shared toolchain instead."
            )
        name = errno.errorcode.get(answer, str(answer))
        return (
            f"{program} cannot safely verify the executable path: the kernel answered {name}, "
            "and a name it could not resolve is not a name known NOT to be a descriptor — "
            '"not known" is not "known not to be". Run the tool by its absolute path under '
            "the root-owned shared toolchain instead."
        )

    def _agent_identity(self) -> tuple[int, frozenset[int]] | None:
        """The AGENT's uid and gids, or None when the account is not there.

        The identity `sudo --user` gives the agent — its own uid and its own
        groups — because that is who the KERNEL decides for. The launcher runs
        as the developer, and the developer's rights are not the agent's: a
        check made as the developer answers a question about the developer.

        The primary group counts, and so does every supplementary group: the
        agent reaches a path through either of them, and the group class of a
        POSIX ACL is the union of the matching entries.
        """
        account = self.accounts.passwd(self.cfg.agent_user)
        if account is None:
            return None
        gids = {account.gid}
        for name in self.accounts.groups_of(self.cfg.agent_user):
            group = self.accounts.group(name)
            if group is not None:
                gids.add(group.gid)
        return account.uid, frozenset(gids)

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

        EACH DIRECTORY APPEARS ONCE, in the order it was granted: an approved
        executable that already sits in a toolchain directory — the ordinary
        case, `mise/shims/heavy` — would otherwise name that directory a second
        time, and the toolchain's grant would read twice in a list an operator
        audits by reading it.
        """
        parts = [directory for directory in bin_dirs(self.cfg).split(":") if directory]
        if self.plan and self.plan.executables:
            parts += sorted({str(Path(executable).parent) for executable in self.plan.executables})
        else:
            parts += ["/usr/local/bin", "/usr/bin", "/bin"]
        return ":".join(dict.fromkeys(parts))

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
            self.shared = None
            return [f"HEAVY_DIR={heavy.private_dir(self._agent_home())}"]
        self.pool = heavy.pool_dir(cfg)
        self.shared = shared
        return [f"{name}={value}" for name, value in shared.items()]

    def _heavy_candidates(self) -> list[Path]:
        """Every `heavy` on the AGENT's PATH, in PATH order.

        Not a SHIM: MEASURED on this host, the mise shim answered "heavy is
        not a valid shim" for the agent, because a shim is a launcher that
        needs the developer's mise environment, and `run` drops the environment
        on purpose. The real install tree comes FIRST in the agent's PATH, so
        a shim is only reached when there is no real binary to find — and then
        there is nothing to run.

        The AGENT's PATH, not the developer's: the developer's `heavy` may
        live in a directory the agent cannot reach — the developer's home is
        closed to the agent (issue #9) — and a binary the agent cannot open is
        not a binary the agent can run.
        """
        candidates: list[Path] = []
        for directory in self._path().split(":"):
            if not directory:
                continue
            candidate = Path(directory) / "heavy"
            if candidate.parent.name == "shims":
                continue
            if candidate.is_file():
                candidates.append(candidate)
        return candidates

    def _the_way_to(self, candidate: Path) -> list[Path]:
        """The directories on the way to CANDIDATE, from the boundary down.

        The boundary is the SHARED RESOURCE the candidate is under, when it is
        under one: the directories ABOVE it are the operator's grant, and the
        provisioning side writes the traverse entries for them
        (`Config.toolchain_parents` — the chain from the root down to every
        resource the operator named). So the chain above a shared resource is
        the operator's business, and this tool does not re-grant it.

        A candidate outside every shared resource — `/usr/local/bin/heavy`, say
        — has nobody else vouching for it, so the whole chain up to the root
        is checked.
        """
        boundary = Path("/")
        for resource in self.cfg.shared_dirs:
            if candidate.is_relative_to(resource) and len(resource.parts) > len(boundary.parts):
                boundary = resource
        directories = []
        for directory in [candidate.parent, *candidate.parent.parents]:
            directories.append(directory)
            if directory == boundary:
                break
        return directories

    def _why_the_agent_cannot_execute(self, candidate: Path) -> str:
        """Why the AGENT cannot execute CANDIDATE, or "" when it can.

        THE KERNEL'S RULE, ASKED ABOUT THE AGENT: the file needs the execute
        bit, and every directory on the way to it needs the traverse bit. A
        binary the DEVELOPER can execute is not a binary the agent can: the
        launcher runs as the developer, and the developer's rights are not the
        agent's — the developer's home is closed to the agent (issue #9), and a
        directory the agent cannot walk hides the binary from it entirely.

        So the question is asked with the agent's own uid and groups, and a
        path whose ACL cannot be read is a REFUSAL, not a clean one: the mode
        bits do not say whether a named entry hands the agent the execute bit,
        and "not read" is not "no".
        """
        identity = self._agent_identity()
        if identity is None:
            return f"the {self.cfg.agent_user} account does not exist, so nothing runs as it"
        uid, gids = identity
        problems = [
            f"{directory} cannot be walked by uid {uid}"
            for directory in self._the_way_to(candidate)
            if not may_use(directory, uid, gids, EXEC)
        ]
        if not may_use(candidate, uid, gids, EXEC):
            problems.append(f"{candidate} cannot be executed by uid {uid}")
        return "; ".join(problems)

    def _heavy_binary(self) -> str | None:
        """The REAL `heavy` the AGENT can run, or None when there is none.

        A binary that is on the agent's PATH but that the agent cannot EXECUTE
        is not one the agent can run: the file needs the execute bit for the
        agent, and every directory on the way to it needs the traverse bit for
        the agent. `os.access` would answer that question as the DEVELOPER,
        which is a different identity — so the kernel's rule is asked about the
        agent's own uid and groups instead (see `_why_the_agent_cannot_execute`).
        """
        for candidate in self._heavy_candidates():
            if not self._why_the_agent_cannot_execute(candidate):
                return str(candidate)
        return None

    def _heavy_refusal(self) -> str:
        """Why no `heavy` the agent can run is available, in the words of the unit.

        TWO ANSWERS, because they are two different faults: a PATH with no
        `heavy` at all (nothing is installed where the agent can reach it), and
        a `heavy` the agent cannot execute (it is there, and the permissions on
        the way to it are not the agent's). The second one is the one a
        developer's own `ls -l` cannot see: the file may be perfectly
        executable — by the developer.
        """
        candidates = self._heavy_candidates()
        if not candidates:
            return "there is no `heavy` on the agent's PATH at all"
        problems = [
            f"{candidate}: {problem}"
            for candidate in candidates
            if (problem := self._why_the_agent_cannot_execute(candidate))
        ]
        if not problems:
            return "there is a `heavy` the agent can run"
        return "the `heavy` on the agent's PATH cannot be run BY THE AGENT: " + "; ".join(problems)

    def _ci_refusal(self, env: Sequence[str]) -> str:
        """Why this launch would let the agent's builds run UNCOUNTED, or "".

        `heavy` takes NO slot when `CI` is set to a non-empty value. MEASURED
        on `heavy` v0.1.2: `CI=1`, `CI=true`, `CI=0` and `CI=false` all make it
        run the command unaccounted; an EMPTY `CI=` still takes a slot.

        UNDER THE UNIT `build` — THE DEFAULT — THE AGENT RUNS `heavy` ITSELF,
        so there is no `--no-skip-ci` the launcher could add: the flag belongs to
        the caller, and the caller is the agent. A host policy that sets a
        non-empty `CI` for the agent therefore turns every heavy build the agent
        runs into an uncounted one — the oversubscription the pool exists to
        prevent, arranged by the policy itself.

        So it is a REFUSAL, and the two ways out are named: drop `CI` from the
        policy's settings for the agent, or declare the unit `command`, where
        the launcher holds the slot itself and passes `--no-skip-ci`.

        The DEVELOPER's own environment is not this launch's business: the
        environment handed to the agent is built from scratch here, and the
        developer's `CI` is not carried into it.
        """
        if self.pool is None or self._unit() != "build":
            return ""
        for entry in env:
            name, _, value = entry.partition("=")
            if name == "CI" and value:
                return (
                    f"the host policy sets CI={value!r} for the agent, and `heavy` takes NO slot when "
                    "CI is set to a non-empty value (measured on heavy v0.1.2) — so every heavy build "
                    "the agent runs would be uncounted, which is the oversubscription the shared pool "
                    "exists to prevent. Drop CI from the policy's settings, or declare the unit "
                    "`command`, where the launcher holds the slot itself and passes --no-skip-ci."
                )
        return ""

    def _unit(self) -> str:
        """What the shared budget counts on this host: the command, or the build.

        The unit is declared by the ROOT-OWNED host policy, because it is a
        decision about the machine: how many heavy builds may run at once, and
        whether one agent session may run several of them. A host with no
        policy counts the BUILD — the unit the budget is about, and the one
        that keeps concurrent builds inside the budget (see `_counted`).
        """
        if self.limits is None:
            return "build"
        return self.limits.heavy_accounting

    def _reservation_outcome(self) -> str:
        """What the KERNEL says about a slot one of OUR ancestors holds.

        The kernel is the proof: the holder of a slot holds an exclusive
        `flock` on the slot file, and `/proc/locks` names it. `HEAVY_HELD` in
        the environment is only a CLAIM — a developer can set it by hand — so
        it is believed only when the kernel agrees.

        THREE ANSWERS, and the third is not the second: the kernel may name
        one of our ancestors (`RESERVATION_HELD`), name nobody of ours
        (`RESERVATION_ABSENT`), or refuse to answer at all
        (`RESERVATION_UNKNOWN` — `/proc/locks` unreadable, the ancestor chain
        unwalkable, the holder unconfirmable). A caller that treats "I could
        not ask" as "there is none" launches into a budget it cannot vouch
        for.
        """
        if self.pool is None:
            return heavy.RESERVATION_ABSENT
        return heavy.reservation_outcome(self.cfg)

    def _claims_the_shared_pool(self) -> bool:
        """Does the INHERITED environment claim the shared pool by name?

        `HEAVY_HELD` is a claim, and it is the claim the marker makes: it names
        the pool its holder is using. It is asked about the ENVIRONMENT the
        launcher inherited, because that is the environment the developer's
        own `heavy` run put there.
        """
        return self.shared is not None and self.environ.get("HEAVY_HELD") == self.shared["HEAVY_POOL"]

    def _nesting_refusal(self) -> str:
        """Why a session may not be launched under a slot an ancestor holds.

        MEASURED on `heavy` v0.1.2: a command that sees its own pool named in
        `HEAVY_HELD` runs at once WITHOUT taking a slot. The exemption is for
        EVERY `heavy` the command runs, not for one of them — so under the
        unit `build`, where the agent's builds are the workloads, a session
        launched under a held slot would have every build it runs exempt from
        the shared budget. One ancestor's slot would then cover an unlimited
        number of concurrent agent builds, and the developer's ancestor build
        would be counted against a budget of one: the pool would keep the
        number while the number stopped meaning anything.

        There is no honest third way: without the marker the agent's builds
        would WAIT for a slot the ancestor holds, and the ancestor waits for
        the agent — a deadlock, on a pool with one slot and a developer who
        launched the agent inside their own `heavy` run.

        So the two ways out are named. Launch the agent OUTSIDE the `heavy`
        run that holds the slot: every build the agent runs then takes a slot
        of its own, and the ancestor's build counts as the one build it is.
        Or declare the unit `command` in the host policy, where the session IS
        the workload and the ancestor's slot covers it — which is exactly what
        that unit says, and what it costs.
        """
        return (
            f"this host counts every heavy BUILD the agent runs against the shared pool at {self.pool}, "
            "and an ancestor of this launch holds a slot of that pool. A command that sees its own pool "
            "named in HEAVY_HELD runs at once WITHOUT taking a slot (measured on heavy v0.1.2), and the "
            "exemption is for EVERY heavy the session runs — not for one of them. So a session launched "
            "under a held slot would have every build the agent runs exempt from the budget: one "
            "ancestor's slot would cover an unlimited number of concurrent agent builds, and the "
            "developer's own build would be counted against a budget of one. Launch the agent OUTSIDE "
            "the `heavy` run that holds the slot, or declare the unit `command` in the host policy, "
            "where the session is the workload and the ancestor's slot covers it."
        )

    def _reserved_setting_refusal(self) -> str:
        """Why this host policy may not set the pool's own variables, or "".

        The policy's settings are appended to the agent's environment LAST, so
        they win over what the launcher chose — MEASURED on this host:
        `/usr/bin/env -i A=first A=second` keeps `A=second`. That is
        deliberate for the settings the policy is there to fix (a `CI`, an
        `ANDROID_HOME`), and it is a HOLE for the pool's own variables.

        `HEAVY_DIR`, `HEAVY_POOL` and `HEAVY_SLOTS` say which pool the agent
        counts against, and `HEAVY_HELD` is the marker a covered session
        carries. A policy that set one of them would move the agent off the
        shared budget: to a pool of its own (the agent's builds uncounted
        against a budget the developer counts), to a pool that does not exist
        (the agent's builds fail), to a larger budget than the pool has
        (`HEAVY_SLOTS`), or — with `HEAVY_HELD` — to no budget at all, because
        a command that sees its own pool named in `HEAVY_HELD` takes no slot
        (measured on `heavy` v0.1.2). That last one is the hole the marker
        itself is: the exemption is for EVERY `heavy` the session runs.

        So it is a REFUSAL, and the way out is named: the pool is configured by
        the tool, and the policy declares what the agent may do — not which
        pool it counts against.
        """
        if self.plan is None:
            return ""
        for setting in self.plan.settings:
            if setting.name not in RESERVED_SETTINGS:
                continue
            return (
                f"the host policy sets {setting.name}={setting.value!r} for the agent, but that "
                "variable is the launcher's: HEAVY_DIR, HEAVY_POOL and HEAVY_SLOTS say which pool the "
                "agent counts against, and HEAVY_HELD is the marker a session that is covered by a slot "
                "carries. The policy's settings are appended last, so such a setting would win (measured "
                "on this host: `/usr/bin/env -i A=first A=second` keeps A=second) and would move the "
                "agent off the shared budget — to a pool of its own, to a pool that does not exist, or "
                "with HEAVY_HELD to no budget at all, because a command that sees its own pool named in "
                "HEAVY_HELD takes no slot. Remove it from the policy: the pool is the tool's to "
                "configure, and the policy declares what the agent may do, not which pool it counts "
                "against."
            )
        return ""

    def _unproven_reservation_refusal(self) -> str:
        """Why a session may not be launched under a CLAIM that cannot be checked.

        The kernel is the proof of a reservation, and there are two answers it
        can give that are not "yes": "nobody of ours holds a slot" and "I
        could not ask". They are told apart, because a session that is really
        covered by an ancestor's slot behaves differently from one that is
        not: with the marker in the environment every `heavy` the session runs
        is exempt from the budget, and without it every `heavy` waits for a
        slot the ancestor may hold.

        So the second answer is a REFUSAL under the unit `build`: the
        inherited marker names the shared pool, and the pool may well be busy
        with an ancestor's slot — and the launch would then be a session whose
        builds either run uncounted or wait for the slot their own ancestor
        holds. Neither is a launch this tool can vouch for.

        The ways out are the two that were there for the proven case: launch
        the agent OUTSIDE the `heavy` run, or declare the unit `command`.
        And the third: make the kernel answerable — `/proc/locks` has to be
        readable to the developer, and the ancestor chain has to be walkable.
        """
        return (
            f"HEAVY_HELD names the shared pool ({self.shared['HEAVY_POOL']}) but the kernel could not "
            "say whether one of our ancestors holds a slot of it: /proc/locks could not be read, or "
            "the ancestor chain could not be walked, or the holder's descriptors could not be read. "
            "That is not the same as nobody holding a slot, and this host counts every heavy BUILD "
            f"the agent runs against the shared pool at {self.pool}. A session launched under a "
            "slot an ancestor holds would have every build it runs exempt from the budget (a "
            "command that sees its own pool named in HEAVY_HELD runs at once WITHOUT taking a slot "
            "— measured on heavy v0.1.2), or would wait for the slot its own ancestor holds. "
            "Launch the agent OUTSIDE the `heavy` run that holds the slot, or declare the unit "
            "`command` in the host policy, where the session is the workload and the ancestor's slot "
            "covers it."
        )

    def _counted(self) -> list[str]:
        """The environment entries that keep the agent's command COUNTED.

        The claim and the proof are told apart, exactly as the developer's own
        verb tells them apart: `HEAVY_HELD` names the pool it is about to use,
        and a command that sees its OWN pool named there runs at once WITHOUT
        taking a second slot — that is how a nested command never deadlocks.
        A marker nobody can prove is a bare claim, and the agent's command
        under it would run uncounted.

        So a claim without a proof is a REFUSAL, and a proof carries the
        marker in, so that a command inside the sandbox that knows about
        `heavy` takes no second slot either.

        THE UNIT DECIDES WHETHER THE SESSION IS A WORKLOAD. With the unit
        `build` (the default) the agent's session is NOT one: it takes no slot
        of its own, so two builds the agent runs at the same time count as
        two, which is the whole point of that unit — every `heavy` the agent
        runs inside it takes a slot of its own. With the unit `command` the
        session IS the workload, the marker goes in, and a nested command is
        the same workload and takes no second slot.

        AND UNDER THE UNIT `build` THE MARKER MAY NOT BE PASSED ON AT ALL.
        MEASURED on `heavy` v0.1.2: a command that sees its own pool named in
        `HEAVY_HELD` runs at once WITHOUT taking a slot — and that exemption
        is for EVERY `heavy` the session runs, not for one of them. So a
        session launched under a slot an ancestor holds would have EVERY build
        it runs exempt from the budget: one ancestor's slot would cover an
        unlimited number of concurrent agent builds, and the developer's
        ancestor build would be counted against a budget of one.

        The two ways round it are both refusals or both honest, and neither
        may be silent: under the unit `build` a session may not be launched
        under a held slot at all (see `_nesting_refusal`), and under the unit
        `command` the session IS the workload the ancestor's slot covers,
        which is that unit's declared meaning.

        AND "COULD NOT BE ASKED" IS NOT "NO". The kernel has three answers
        about our ancestors' reservation: it names one of them, it names
        nobody of ours, or it will not answer at all. The third one is not the
        second one: a session whose inherited marker names the shared pool
        may really be covered by an ancestor's slot, and neither the budget
        nor the deadlock it risks can be ruled out. So under the unit `build`
        that session is refused as well (see `_unproven_reservation_refusal`).
        """
        if self.shared is None:
            return []
        outcome = self._reservation_outcome()
        self.reservation = outcome
        reserved = outcome == heavy.RESERVATION_HELD
        self.reserved = reserved
        if self._unit() == "build":
            # The session takes no slot in this unit, and NOTHING may exempt
            # the builds it runs: the marker would exempt every one of them,
            # so one ancestor's slot would cover an unlimited number of
            # concurrent agent builds (see `_nesting_refusal`).
            if reserved:
                raise AgentAccountError(self._nesting_refusal())
            # The claim cannot be checked, and the claim names the shared
            # pool: an ancestor's slot may be there, and the session's builds
            # would either run uncounted or wait for it.
            if outcome == heavy.RESERVATION_UNKNOWN and self._claims_the_shared_pool():
                raise AgentAccountError(self._unproven_reservation_refusal())
            return []
        claimed = self._claims_the_shared_pool()
        if claimed and outcome == heavy.RESERVATION_UNKNOWN:
            raise AgentAccountError(self._unproven_reservation_refusal())
        if claimed and not reserved:
            raise AgentAccountError(
                f"HEAVY_HELD names the shared pool ({self.shared['HEAVY_POOL']}) but no ancestor of "
                "this process holds a slot of it — the agent's command would not count against the "
                "shared pool. Unset HEAVY_HELD, or run the command inside the `heavy` run that "
                "holds the slot."
            )
        self.covered = reserved
        if not reserved:
            return []
        return [f"HEAVY_HELD={self.shared['HEAVY_POOL']}"]

    def _agent_command(self, argv: Sequence[str]) -> list[str]:
        """The agent's command, and the slot it holds while it runs.

        The shared pool is a promise between two identities, and the launcher
        is the only place the AGENT's side of it can be kept. The environment
        configures `heavy` for the commands that RUN it — and the agent's
        command is `./gradlew build`, not `heavy ./gradlew build`, so the
        environment alone leaves the agent's build uncounted, and an uncounted
        build is a build that runs on top of the developer's.

        So the agent's command runs UNDER `heavy`, inside the sandbox, against
        the shared pool: it holds a slot of the same budget the developer
        counts against, for as long as it runs. The slot files are root-owned
        and group read/write, so the agent may open one and take the `flock`;
        the pool directory is not group-writable, so the agent cannot add a
        slot of its own.

        A command that is already COVERED — an ancestor of this process holds
        a slot of the shared pool — takes no second one: a second wait for a
        pool that is already ours is how a nested command deadlocks.

        A host with NO shared pool is left as it was: there is no budget to
        keep, and the agent's own commands count against its private pool.

        WITH THE UNIT `build` — THE DEFAULT — THE SESSION IS NOT A WORKLOAD
        AT ALL: it takes no slot, and the `heavy` runs the agent makes inside
        it each take one of their own. That is the unit for a long-running
        coding agent, whose session is not one build — see `_unit`. And a
        session may not be launched under a slot an ancestor holds: the
        marker that would cover its builds exempts EVERY build the agent
        runs, so one ancestor's slot would cover an unlimited number of them
        — see `_nesting_refusal`.

        AND PARTICIPATION IS THE AGENT'S, AS IT IS THE DEVELOPER'S: the pool
        is a cooperative semaphore, so a build counts only when it is run
        THROUGH `heavy`. The environment names the shared pool (`HEAVY_DIR`,
        `HEAVY_POOL`, `HEAVY_SLOTS`) so that participation is one command away,
        and the launcher refuses when the agent could not participate at all.
        """
        if self.pool is None:
            return list(argv)
        if self._unit() == "build":
            # The builds are the workloads, so the session must not be one of
            # them: it takes no slot, and every `heavy` inside it counts on its
            # own — and nothing may exempt them (see `_counted` and
            # `_nesting_refusal`).
            #
            # And the mode is only honest when the agent CAN run `heavy`: with
            # no `heavy` the agent can run — none on its PATH at all, or one it
            # cannot execute — no build of its could ever take a slot, and the
            # budget would count nothing at all.
            if self._heavy_binary() is None:
                raise AgentAccountError(
                    f"this host counts every heavy BUILD the agent runs against the shared pool at "
                    f"{self.pool}, but {self._heavy_refusal()} — none of the "
                    "agent's builds could take a slot, so the budget would count nothing. Install "
                    "`heavy` in one of the shared toolchains, or declare the unit `command` in the "
                    "host policy."
                )
            return list(argv)
        if self.covered:
            return list(argv)
        binary = self._heavy_binary()
        if binary is None:
            raise AgentAccountError(
                f"this host has a shared heavy pool at {self.pool}, but {self._heavy_refusal()} — "
                "the agent's command would not count against the shared budget, and "
                "a command that does not count is worse than a command that never started. Install "
                "`heavy` in one of the shared toolchains, or remove the pool."
            )
        assert self.shared is not None
        return [
            binary,
            "--dir",
            self.shared["HEAVY_DIR"],
            "--pool",
            self.shared["HEAVY_POOL"],
            "--slots",
            self.shared["HEAVY_SLOTS"],
            # The agent's command takes a slot even when the environment says
            # `CI`: an unattended build that nobody counts is exactly the
            # oversubscription the pool exists to prevent.
            "--no-skip-ci",
            "--",
            *argv,
        ]

    def _agent_home(self) -> Path:
        return Path(agent_home(self.cfg, self.accounts))

    def _admission_reason(self) -> str:
        """Why the agent cannot run the transition's admission step, or "".

        The step runs the tool's own interpreter and package, as the agent —
        so the agent has to be able to reach both. The developer's home is
        closed to the agent (issue #9), so a checkout under it is not a place
        the agent can run the tool from, and the answer has to be a refusal
        that says so, not a permission error from inside `sudo`.
        """
        account = self.accounts.passwd(self.cfg.agent_user)
        if account is None:
            return (
                f"the {self.cfg.agent_user} account does not exist, so the transition's admission "
                "step cannot run as it — run apply first"
            )
        gids = {account.gid}
        for name in self.accounts.groups_of(self.cfg.agent_user):
            group = self.accounts.group(name)
            if group is not None:
                gids.add(group.gid)
        return session.why_the_agent_cannot_run_the_step(
            interpreter=Path(sys.executable),
            package=Path(session.__file__).parent,
            uid=account.uid,
            gids=frozenset(gids),
        )

    def _admission_step(self) -> list[str]:
        """The admission step, as the agent's part of the transition.

        The step goes BETWEEN the environment and the namespace: it has to
        see the real host — the state's lock and the shared pool are both
        outside the sandbox — and the sandbox has to come after it, because
        the step is what hands the command over to the sandbox.

        What it checks is the launcher's own decision: the shared pool is
        there (the launch counts against it) or it is not (the launch counts
        against the agent's private one). The step does not decide — the
        sandbox's mounts depend on that answer, and only the launcher knows
        it.
        """
        return session.step_argv(
            lock=lock_path(self.cfg.state_dir),
            pool=heavy.pool_dir(self.cfg),
            decision="shared" if self.pool is not None else "private",
        )

    def _no_host_is_being_changed_underneath(self) -> None:
        """The shared pool must not be created under this launch.

        A host with no shared pool gets the agent's own private one — and that
        fallback is only honest while NOBODY is provisioning the shared pool.
        `apply` holds the state directory's lock for the whole run, so the
        lock is the answer to "is the shared pool being created right now?".

        Without this, the two raced: `apply` was creating the pool while the
        launcher committed to the private one, and the agent's build ran
        against a pool nobody else could see — next to the developer's build,
        which counted against the shared budget that was being created. The
        agent's build was then uncounted, and the whole point of the pool is
        that the two identities can trust the number.

        So a launch that would fall back to a private pool while the host is
        being provisioned is a REFUSAL, not a note: the way out is to wait for
        `apply` to finish and launch again.

        THE ANSWER COMES FROM THE KERNEL, not from the lock file: the lock
        belongs to root and is not readable by the developer, and the
        developer is the one who has to ask. `heavy.flock_is_held` reads the
        kernel's own lock table, which is world-readable and names the holder
        of every exclusive lock on the host.
        """
        if self.pool is not None:
            return
        if not heavy.flock_is_held(lock_path(self.cfg.state_dir)):
            return
        raise AgentAccountError(
            f"this host is being provisioned right now (apply holds the lock on {self.cfg.state_dir}), "
            "so the shared heavy pool may be created under this launch — and a launch that fell back "
            "to a private pool now would run against a pool nobody else can see, uncounted, next to "
            "the developer's build. Wait for apply to finish and run again."
        )

    def command(self, argv: Sequence[str]) -> list[str]:
        if not argv:
            raise AgentAccountError(f"run needs a command: {SELF_NAME} run -- <cmd> [args...]")
        # A DESCRIPTOR — and a name the kernel could not check — is refused
        # before anything is built: there is no scope yet and no process, so
        # the refusal leaves nothing behind.
        descriptor_reason = self._descriptor_refusal(argv)
        if descriptor_reason:
            raise AgentAccountError(descriptor_reason)
        cfg = self.cfg
        home = agent_home(self.cfg, self.accounts)
        common_dirs = self._common_dirs()
        # The devices the plan names, before anything is built: a plan that
        # promises a device the agent cannot open is a plan this launch cannot
        # keep, and the refusal has to come before the sandbox exists.
        device_reason = self._device_refusal()
        if device_reason:
            raise AgentAccountError(device_reason)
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
        env += self._counted()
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
        # The pool's OWN variables are the exception: they are the launcher's,
        # and a policy that set one of them would move the agent off the
        # shared budget (see `_reserved_setting_refusal`).
        if self.plan:
            reason = self._reserved_setting_refusal()
            if reason:
                raise AgentAccountError(reason)
            env += [f"{setting.name}={setting.value}" for setting in self.plan.settings]
        # The settings come last, so the refusal has to be asked AFTER they are
        # in: a policy that sets `CI` for the agent is a policy that turns every
        # heavy build the agent runs into an uncounted one under the unit
        # `build` (see `_ci_refusal`).
        reason = self._ci_refusal(env)
        if reason:
            raise AgentAccountError(reason)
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
        sandbox = namespace_argv(cfg, self.plan, home, common_dirs, self._cwd(), self._shared_base())
        # The admission check comes as late as it can: the answer must hold for
        # the launch that follows, and the launch follows immediately.
        self._no_host_is_being_changed_underneath()
        # The agent has to be able to RUN the step that admits the launch: a
        # step the agent cannot run would die inside `sudo` with a permission
        # error that says nothing about the real cause.
        reason = self.admission()
        if reason:
            raise AgentAccountError(reason)
        # The scope is created INSIDE the transition, by the agent's own user
        # manager: a manager belongs to ONE user and answers that user and
        # nobody else, so a scope created in the developer's manager does not
        # hold the agent's tree — MEASURED on this host: the unit was gone
        # (`LoadState=not-found`) and the agent's process sat in the session
        # scope systemd gives a process that changed its uid, with
        # `memory.max` = `max`. The scope the agent's own manager creates holds
        # the tree and the limits (`memory.max` = `536870912`, `pids.max` =
        # `64`).
        inner = [
            # The admission step, as the agent: it re-checks the launcher's own
            # decision against the host, from inside the transition, and it is
            # a process of the agent's uid for the whole session — which is
            # what the provisioning side's precondition looks for.
            #
            # `--` SEPARATES the step's own options from the command it hands
            # over: the step parses its arguments by hand and refuses an
            # unknown one, so without the separator it read `bwrap` as its
            # own — and REFUSED EVERY LAUNCH, since the sandbox always
            # follows. MEASURED on this host: `run -- id -u` died with
            # "the admission step was called wrong: unexpected argument
            # '/usr/bin/bwrap'".
            *self._admission_step(),
            "--",
            BWRAP,
            *sandbox,
            # The runtime directory is the agent's own, and the sandbox has no
            # `/run` — so the variable would name a path the agent cannot
            # see. It is unset rather than left dangling.
            "--unsetenv",
            "XDG_RUNTIME_DIR",
            "--",
            *self._agent_command(argv),
        ]
        return [
            "sudo",
            "--non-interactive",
            f"--user={cfg.agent_user}",
            "--",
            SUDO_COMMAND,
            "-i",
            *env,
            # `systemd-run --user` needs the agent's runtime directory to find
            # the bus of the agent's manager, and it refuses to start without
            # it ("$XDG_RUNTIME_DIR not defined" — MEASURED). The agent's own
            # manager is the one that answers.
            f"XDG_RUNTIME_DIR={self._agent_runtime_dir()}",
            *self._in_scope(inner),
        ]

    def _shared_base(self) -> Path | None:
        """The shared pool's BASE directory, or None when there is no pool.

        The BASE, and not the pool directory: `heavy` looks for the pool at
        `$HEAVY_DIR/$HEAVY_POOL`, so the agent needs the directory that HOLDS
        the pool inside the namespace — a pool bound on its own would leave
        `heavy` unable to find the slot files under it.

        The mount is read-write, and the PERMISSIONS are what protect it: the
        base is not group-writable, so the agent cannot put a pool of its own
        beside the shared one.
        """
        if self.pool is None:
            return None
        return heavy.base_dir(self.cfg)

    def _limits_without_a_hierarchy(self) -> str:
        """Why these limits cannot be enforced here, or "".

        A systemd USER manager may not enforce resource control on the legacy
        (v1) hierarchy: systemd.resource-control(5) says that controller
        delegation to less privileged code is only safe on the unified
        hierarchy, and that access to the controllers will not be granted to
        unprivileged services on the legacy hierarchy, even when requested.
        A user manager IS an unprivileged service, so the limits would be
        DECLARED to systemd and never applied — and a cap that is not applied
        is not a cap, it is a promise the tool cannot keep.

        On a hybrid host the same question has no answer this tool can give:
        which controllers the manager applies is not established, and an
        unestablished answer is not a yes.

        The scope itself is NOT the problem: it tracks and terminates the
        agent's process tree as a unit on any hierarchy, and `heavy` still
        coordinates the builds. So the ways out are named: drop the limits
        from the host policy, and the launch goes on as a lifecycle-only
        scope; or run the agent on a host with the unified cgroup v2
        hierarchy, and the limits are enforced.
        """
        hierarchy = systemd.cgroup_hierarchy()
        if systemd.user_manager_may_limit(hierarchy):
            return ""
        which = {
            systemd.HIERARCHY_LEGACY: "the legacy (cgroup v1)",
            systemd.HIERARCHY_HYBRID: "a hybrid",
            systemd.HIERARCHY_UNKNOWN: "an unknown",
        }.get(hierarchy, hierarchy)
        names = ", ".join(f"{name}={value}" for name, value in self.limits.systemd_properties())
        return (
            f"this host runs {which} cgroup hierarchy, not the unified cgroup v2 one, and a systemd "
            "USER manager may not enforce resource control there: systemd.resource-control(5) says "
            "that controller delegation to less privileged code is only safe on the unified control "
            "group hierarchy, and that access to the specified controllers will not be granted to "
            "unprivileged services on the legacy hierarchy, even when requested. A user manager IS "
            f"an unprivileged service, so the limits this host policy declares ({names}) would be "
            "declared to systemd and never applied — a cap that is not applied is not a cap. The "
            "scope itself is still the right unit here: it tracks and terminates the agent's process "
            "tree as a unit. Remove the limits from the host policy and the launch goes on as a "
            "lifecycle-only scope, or run the agent on a host with the unified cgroup v2 hierarchy, "
            "where the limits are enforced."
        )

    def _in_scope(self, command: list[str]) -> list[str]:
        """The launch, in a systemd scope. Always.

        The scope is the UNIT: the agent's whole process tree is tracked by it
        and stopping that unit terminates it as a unit. The limits the
        root-owned host policy declares ride along as the scope's cgroup
        properties, and the kernel enforces them — `heavy` coordinates,
        cgroups cap — ON THE UNIFIED HIERARCHY. A user manager may not
        enforce resource control on the legacy one, and a limit that cannot be
        applied is a promise this launch cannot keep: so a host that declares
        limits and cannot enforce them is REFUSED (see
        `_limits_without_a_hierarchy`).

        The scope belongs to the AGENT's own manager, because that is the
        manager that answers for the identity inside it: MEASURED on this
        host, a scope created in the developer's manager was GONE
        (`LoadState=not-found`) after the uid transition, the agent's process
        sat in the session scope systemd gives a process that changed its uid,
        and the declared limits were not applied to it (`memory.max` = `max`).
        The same scope, created by the agent's own manager, was `loaded/active`
        and carried the limits (`memory.max` = `536870912`, `pids.max` =
        `64`).

        An account with NO user manager cannot hold a scope, and then the
        launch is a REFUSAL — with or without limits. The acceptance criterion
        of the issue is that the agent's process tree is tracked and terminated
        as a unit: a tree that nothing owns is a tree whose processes outlive
        the session, and that is the lifecycle management the launch promises.
        A cap that cannot be applied is not a cap, and a unit that cannot be
        created is not a unit.
        """
        properties = self.limits.systemd_properties() if self.limits else ()
        if properties:
            reason = self._limits_without_a_hierarchy()
            if reason:
                raise AgentAccountError(reason)
        if not self.scope():
            raise AgentAccountError(
                f"{self.cfg.agent_user} has no systemd user manager that can be started, so the "
                "agent's process tree cannot be tracked and terminated as a unit — the scope that "
                "owns the session is created by the agent's own manager, and this host has no "
                f"template to start one with. Enable lingering for that account "
                f"(`loginctl enable-linger {self.cfg.agent_user}`), which starts its manager and "
                "keeps it across sessions; a desktop login is NOT the answer, because the agent is "
                "a system account and must not have an interactive session"
            )
        self.unit = systemd.unit_name(self.session)
        return systemd.scope_argv(self.unit, properties, command)

    def _agent_uid(self) -> int:
        """The uid of the agent's account, or a refusal.

        The scope is created by the agent's own manager, and that manager
        belongs to that uid: an account that is not on the host has no
        manager, and a tree that nothing owns is a tree whose processes
        outlive the session.
        """
        entry = self.accounts.passwd(self.cfg.agent_user)
        if entry is None:
            raise AgentAccountError(
                f"the {self.cfg.agent_user} account is not on this host, so the agent's process "
                "tree cannot be tracked and terminated as a unit — run `apply` first"
            )
        return entry.uid

    def _agent_runtime_dir(self) -> str:
        """The runtime directory of the AGENT's own user manager.

        The conventional place, `/run/user/<uid>`, and it is the answer — the
        agent is a system account without a login session, so its manager is
        the one systemd starts for it. The developer may not read the agent's
        process environments, so the directory cannot be asked for: it is
        where that manager listens.
        """
        return str(systemd.agent_runtime_dir(self._agent_uid()))

    def _scope_reachable(self) -> bool:
        """Whether the agent's own user manager can hold this session's scope.

        The AGENT's manager, and not the developer's: a manager belongs to ONE
        user and answers that user and nobody else, so a scope created in the
        developer's manager does not hold the agent's tree.
        """
        return systemd.scope_reachable(self._agent_uid())

    def _stop_hint(self) -> str:
        """The command that stops this session's unit.

        The scope lives in the AGENT's own user manager, so the developer's
        `systemctl --user` cannot stop it — a manager answers one user. The
        SUPPORTED way to stop a session is `agent-account session <id>
        --stop`: it asks that manager the way the manager answers, and it
        reports whether the tree is really gone afterwards — which a raw
        `systemctl stop` cannot.

        The id is this session's own name, and the launch prints it, so the
        caller can name the session it started without parsing anything.
        """
        return f"{SELF_NAME} session {self.session.value} --stop"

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
            # The session's NAME, on a line of its own: a client that has to
            # cancel this session later must not have to parse the report
            # around it to find the id.
            eprint(f"{SELF_NAME}: session: {self.session.value}")
            limits = ", ".join(f"{name}={value}" for name, value in self.limits.systemd_properties()) if self.limits else ""
            eprint(
                f"{SELF_NAME}: systemd scope: {systemd.scope_name(self.unit)} "
                f"(the agent's process tree is one unit, in {self.cfg.agent_user}'s own user manager; "
                f"stop it with `{self._stop_hint()}`)"
                + (f" — limits: {limits}" if limits else "")
            )
        if self.pool is None:
            eprint(
                f"{SELF_NAME}: heavy: this host has no shared pool, so the agent counts "
                "against its own private one"
            )
        elif self._unit() == "build":
            eprint(
                f"{SELF_NAME}: heavy: shared pool {self.pool} — the unit is the BUILD: the agent's "
                "command takes no slot, and every heavy build it runs takes one of its own"
                " — and a build it runs WITHOUT `heavy` is not counted, the same way the "
                "developer's is not"
            )
        elif self.covered:
            eprint(
                f"{SELF_NAME}: heavy: shared pool {self.pool} — the agent's command is covered by a "
                "slot this session already holds, so it takes no second one"
            )
        else:
            eprint(
                f"{SELF_NAME}: heavy: shared pool {self.pool} — the agent's command holds a slot of "
                "it, and the developer counts against the same budget — and every build the session "
                "runs counts as that ONE workload"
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
