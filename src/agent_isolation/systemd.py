"""The unit the agent session runs in: systemd's scope, the cgroup it owns, and
the limits the root-owned host policy declares.

WHAT THIS IS, AND WHAT IT IS NOT

`heavy` coordinates; it does not cap. `heavy` counts how many heavy builds are
running and makes the next one wait — but a process that ignores it, or one
whose wrapper dies while its child keeps working, is not counted at all. The
enforceable cap is a cgroup, and a cgroup is owned by a unit. So the agent's
whole session — the `sudo` transition, the bubblewrap namespace and everything
the agent runs inside it — is ONE systemd scope in the developer's own user
manager:

    systemd-run --user --scope --unit=agent-session-<pid> \
        -p CPUQuota=50% -p MemoryMax=1G -- sudo ... bwrap ... -- <cmd>

The scope is the UNIT: the agent's process tree is tracked by it, and
`systemctl --user stop agent-session-<pid>.scope` terminates the tree as a unit.
The limits are read back from the kernel by `check`, not from the declaration
that asked for them.

WHY THE USER MANAGER, AND NOT THE SYSTEM MANAGER

The system manager is where the enforceable limits would live if the agent had
a login session — it does not, and it must not have one. The user manager
needs no root and no new sudo rule: it is the developer's own manager, it
accepts a transient scope from anybody who may talk to that bus, and on a
host with the UNIFIED (cgroup v2) hierarchy it applies the cgroup controllers
the user's own `user@.service` delegates (measured on this host: `memory.max`,
`cpu.max` and `pids.max` are all set on the scope's cgroup). The filesystem
half stays with bubblewrap, which is why both tools appear here: bubblewrap
decides what the agent may SEE, systemd decides what it may CONSUME.

AND ONLY ON THE UNIFIED HIERARCHY. systemd.resource-control(5) says it
plainly: "Note that controller delegation to less privileged code is only safe
on the unified control group hierarchy. Accordingly, access to the specified
controllers will not be granted to unprivileged services on the legacy
hierarchy, even when requested." A user manager IS an unprivileged service
(`user@.service`), so on the legacy (v1) hierarchy — and on a hybrid host,
where this tool cannot establish which controllers the manager applies — a
scope's limits are DECLARED to systemd and never enforced. A scope is still
the right unit there: it tracks and terminates the agent's process tree as a
unit. The LIMITS are what cannot be honoured, so a host that declares them
and cannot apply them is a host whose launch is refused.

WHAT IS NOT HERE

No supervisor, no cgroup manager, no service of our own. `systemd-run` is the
system's own tool; this module only builds its arguments and reads the
kernel's answer back.
"""

from __future__ import annotations

import errno
import os
import shutil
import stat
import sys
from collections.abc import Sequence
from decimal import Decimal
from pathlib import Path

from .config import QUOTA_PERIOD_US, systemd_size_bytes

#: The host's own tool. Absolute on purpose: it is the HOST's systemd, never
#: whatever the agent's PATH would resolve to.
SYSTEMD_RUN = "/usr/bin/systemd-run"

#: The prefix of the scope's name. The pid is in it because two agent sessions
#: may run at the same time and a unit name is unique — a fixed name would make
#: the second launch collide with the first.
UNIT_PREFIX = "agent-session"

#: The suffix systemd gives a scope. MEASURED on this host:
#: `systemctl --user stop agent-session-999999` answers "Failed to stop
#: agent-session-999999.service" — a bare name is resolved as a SERVICE, and
#: the scope is called `agent-session-999999.scope`.
SCOPE_SUFFIX = ".scope"

#: The cgroup control files the kernel writes, and the systemd properties that
#: set them. The names are the kernel's, and the mapping is systemd's.
CONTROL_FILES = {
    "CPUQuota": "cpu.max",
    "MemoryHigh": "memory.high",
    "MemoryMax": "memory.max",
    "TasksMax": "pids.max",
}

#: The kernel's page size, in bytes. MEASURED on this host:
#: `os.sysconf('SC_PAGE_SIZE')` is 4096 — and it is the unit the kernel
#: rounds a memory limit to.
PAGE_SIZE = os.sysconf('SC_PAGE_SIZE')

#: The cgroup hierarchies this tool tells apart.
#:
#: `unified` is the cgroup v2 one — the only hierarchy on which a systemd USER
#: manager may enforce resource control at all (see `user_manager_may_limit`).
#: `legacy` is cgroup v1, and `hybrid` is a host that runs both.
HIERARCHY_UNIFIED = 'unified'
HIERARCHY_LEGACY = 'legacy'
HIERARCHY_HYBRID = 'hybrid'
#: The answer could not be established: `/proc/self/cgroup` could not be read.
HIERARCHY_UNKNOWN = 'unknown'


def hierarchy_of(lines: Sequence[str]) -> str:
    """The cgroup hierarchy `/proc/self/cgroup` describes.

    `/proc/self/cgroup` names the controllers this process is in: a line that
    starts with `0::` is the UNIFIED (cgroup v2) hierarchy, and the other
    lines are the legacy (v1) controllers. A file with the unified line alone
    is a unified host; a file with no unified line is a legacy one; a file
    with both is a hybrid.

    The file is the WHOLE answer: one line `0::/` is a unified host, and
    MEASURED on this host that is exactly what `/proc/self/cgroup` holds.
    """
    if not lines:
        return HIERARCHY_UNKNOWN
    unified = [line for line in lines if line.startswith("0::")]
    if not unified:
        return HIERARCHY_LEGACY
    if len(lines) == 1:
        return HIERARCHY_UNIFIED
    return HIERARCHY_HYBRID


def cgroup_hierarchy() -> str:
    """The cgroup hierarchy this host runs.

    `unknown` when the file cannot be read: a question that cannot be asked
    is not an answer that says yes — and "I do not know whether the limits
    are enforced" is not "the limits are enforced".
    """
    try:
        lines = Path("/proc/self/cgroup").read_text(encoding="utf-8").splitlines()
    except OSError:
        return HIERARCHY_UNKNOWN
    return hierarchy_of(lines)


def user_manager_may_limit(hierarchy: str | None = None) -> bool:
    """May the USER manager enforce resource control on this host?

    systemd.resource-control(5), MEASURED on this host's man page (systemd
    259): "Note that controller delegation to less privileged code is only
    safe on the unified control group hierarchy. Accordingly, access to the
    specified controllers will not be granted to unprivileged services on the
    legacy hierarchy, even when requested."

    A user manager IS an unprivileged service — `user@.service` — so on the
    legacy hierarchy the controllers are not granted to it, and the limits a
    scope is given are declared to systemd and never enforced. On a hybrid
    host this tool cannot establish which controllers the manager applies, so
    the answer there is the same: an unestablished answer is not a yes.

    So the answer is a YES only on the unified hierarchy — and a scope is
    still the right unit everywhere else: it tracks and terminates the agent's
    process tree as a unit. The LIMITS are what cannot be honoured.
    """
    if hierarchy is None:
        hierarchy = cgroup_hierarchy()
    return hierarchy == HIERARCHY_UNIFIED


def _page_floor(value: int) -> int:
    """The kernel holds a memory limit as a WHOLE NUMBER OF PAGES.

    MEASURED on this host (systemd 259), eighteen sizes declared to systemd
    and read back from the cgroup it created: the cgroup's `memory.max` and
    `memory.high` hold the declared size FLOORED to a multiple of 4096 —
    `1.234G` is declared 1324997410 and the kernel holds 1324994560;
    `192.192T` is declared 211317338765524 and the kernel holds
    211317338763264; and a plain `9007199254740993` is declared exactly and
    held as 9007199254740992. The kernel cannot enforce a limit that is not
    a whole number of pages, so it rounds the limit DOWN to one — it never
    holds more than was declared.

    So a check that compares the declaration with the kernel's answer has to
    compare the declaration with what the kernel CAN hold: without the floor
    it would report a mismatch that does not exist on every limit that is not
    page-aligned — and that mismatch is the whole reason the limit is
    measured instead of assumed.
    """
    return value - (value % PAGE_SIZE)

#: systemd's default CPU quota period, in microseconds, and the smallest quota
#: the kernel can express over it, live in `config.py`: the policy that refuses
#: a quota and the check that compares the cgroup's answer with the
#: declaration may not disagree about them.


def expected_value(property_name: str, value: str) -> str:
    """What the kernel writes into a cgroup file for a systemd property.

    The kernel's own spelling, so a check can compare what it declared with
    what the cgroup really holds — the declaration is a request, and the
    cgroup file is the answer.

    `cpu.max` holds a quota AND a period; the period is systemd's default one.
    The memory files hold plain bytes, and systemd's suffixes are binary
    (`1G` is 1024**3 — measured: `MemoryMax=1G` reads 1073741824).

    A MEMORY LIMIT IS HELD AS A WHOLE NUMBER OF PAGES, so the value written
    into `memory.max` and `memory.high` is the declared size floored to the
    page size — see `_page_floor` for the measurement. A limit that is not
    page-aligned (`1.234G`) is therefore held as a slightly SMALLER number
    than the declaration, and the kernel never holds more than was declared.

    THE QUOTA IS ONLY EXACT FOR A QUOTA THAT SYSTEMD DOES NOT RESCALE.
    MEASURED on this host (systemd 259): `CPUQuota=50%` reads
    `cpu.max` = "50000 100000", and `CPUQuota=1%` reads "1000 100000" — the
    quota and the 100ms period, as declared. Below 1% systemd changes the
    PERIOD instead of the quota: `CPUQuota=0.1%` and `CPUQuota=0.05%` both
    read "1000 1000000", because the kernel's smallest quota is 1ms and
    systemd buys that 1ms by lengthening the period to a second. The limit
    that is enforced is then not the one that was declared, which is why the
    policy refuses a quota below `MINIMUM_CPU_QUOTA_PERCENT` instead of
    letting it be applied as something else.

    THE PERCENTAGE IS CONVERTED IN DECIMAL, NOT IN BINARY FLOATING POINT.
    A binary float cannot hold `2.01` exactly, so `2.01 * 1000` is
    2009.9999999999998 and truncates to 2009 — while systemd, which parses
    the percentage in decimal, writes 2010. MEASURED on this host:
    `CPUQuota=2.01%` reads `cpu.max` = "2010 100000", and `CPUQuota=8.03%`
    reads "8030 100000"; the float conversion said 2009 and 8029 for those
    two. A check that compares the declaration with the cgroup would then
    report a mismatch that does not exist — and would miss a real one.
    """
    if property_name == "CPUQuota":
        percent = Decimal(value.removesuffix("%"))
        return f"{int(percent * 1000)} {QUOTA_PERIOD_US}"
    if property_name in ("MemoryHigh", "MemoryMax"):
        return str(_page_floor(systemd_size_bytes(value)))
    return value


def unit_name(pid: int) -> str:
    """The name of the scope this process's session runs in."""
    return f"{UNIT_PREFIX}-{pid}"


def scope_name(unit: str) -> str:
    """The FULL name of a scope, with the suffix systemd gave it.

    `systemd-run --scope --unit=agent-session-<pid>` creates a unit called
    `agent-session-<pid>.scope`, and `systemctl` resolves a bare name as a
    SERVICE — so the name an operator is told to stop has to carry the suffix.
    """
    return f"{unit}{SCOPE_SUFFIX}"


def runtime_dir_for(uid: int) -> Path | None:
    """The runtime directory of the session that belongs to UID, or None.

    None when it CANNOT BE ESTABLISHED: the scan of that user's processes
    could not be completed, so the directory the manager listens in is not
    known here. The conventional path is a CANDIDATE, not the answer by
    default — and a directory that is not known is not one of them.

    systemd's user manager listens on `$XDG_RUNTIME_DIR/systemd/private`, and
    for a login session that directory is `/run/user/<uid>`. A manager belongs
    to ONE user: it answers that user and nobody else, which is why the
    developer is asked about the developer's own manager.

    For the user this process RUNS as, the session's own variable is the
    answer — it is the manager the launcher will really reach, and a caller
    whose `XDG_RUNTIME_DIR` points somewhere else must be answered by the
    socket the launcher would use, not by the conventional path.

    For anybody else the manager is ASKED where it lives: the processes of
    that user carry the variable, and reading one of them is the difference
    between a check that probes the manager the launch will use and one that
    probes a directory that may hold nothing.

    BUT THE FIRST PROCESS IS NOT AUTHORITATIVE. MEASURED on this host: a
    process of another user may carry an `XDG_RUNTIME_DIR` that holds no
    manager at all (`/tmp/other`), and taking that value made the check probe
    a directory with nothing in it — it reported "no manager exists" while the
    launcher's own manager answered, so the check and the launcher disagreed
    about the same host. So every candidate is enumerated, and the one that
    carries the manager's MARK comes first; the conventional path is the
    fallback, because a user with no process at all has no manager to ask.

    A MARK IS NOT A PROOF — a stale socket looks exactly like a live one — so
    this function returns the PREFERENCE, and the truth about the manager is
    established by asking it. `session_runtime_dir` is the directory the
    session itself will reach.
    """
    if uid == os.getuid():
        return Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{uid}")
    candidates = _runtime_dir_candidates(uid)
    if candidates is None:
        # The scan could not be completed: the manager's directory is not known
        # here, and the conventional path is not the answer by default.
        return None
    for candidate in candidates:
        if _carries_a_manager_socket(candidate, uid):
            return candidate
    return Path(f"/run/user/{uid}")


def _runtime_dir_candidates(uid: int) -> list[Path] | None:
    """Every directory that could hold UID's manager, most likely first.

    The conventional path comes first, because a login session's manager is
    there and the process environments are only hints; the hints follow, and
    a hint that holds no manager is dropped by the caller.

    None when the scan of the user's processes could not be COMPLETED: the
    hints are then unknown, and a list that holds only the conventional path
    would say "the manager is there" for a manager that may live somewhere
    else. "I could not look" is not "there is nothing else".
    """
    found = _runtime_dirs_of_the_processes(uid)
    if found is None:
        return None
    candidates = [Path(f"/run/user/{uid}")]
    for value in found:
        candidate = Path(value)
        if candidate not in candidates:
            candidates.append(candidate)
    return candidates


def _carries_a_manager_socket(directory: Path, uid: int) -> bool:
    """Is this directory MARKED as the runtime directory of UID's manager?

    The manager's private socket is the mark: it is a SOCKET, and it belongs
    to the user it answers for — systemd creates it as that user, so a socket
    owned by somebody else is not this user's manager.

    A MARK IS NOT A PROOF. The socket may be stale: a manager that died may
    leave its socket behind, and a directory that carries a stale mark still
    looks like a manager's. So this function says what the filesystem says
    and nothing more — the truth about the manager is established by asking it
    (by creating a scope in it), which is what the check does.

    The socket is NOT connected to. MEASURED on this host (systemd 259): a
    bare connection to `/run/user/1000/systemd/private` is accepted and the
    manager answers it with "Failed to start new connection bus: Connection
    reset by peer" in the user's journal — so asking by connecting would put
    a line in the user's log every time the host is checked.
    """
    socket_path = directory / "systemd" / "private"
    try:
        info = os.stat(socket_path)
    except OSError:
        return False
    return stat.S_ISSOCK(info.st_mode) and info.st_uid == uid


def _runtime_dirs_of_the_processes(uid: int) -> list[str] | None:
    """Every `XDG_RUNTIME_DIR` one of UID's own processes was started with.

    `None` when the answer cannot be established: the processes belong to
    another user, and a reader that may not look is told nothing rather than
    guessing. A process that DISAPPEARED is not that — it is gone, and it
    cannot be holding an answer — so only an error that is not ENOENT means
    "I could not look".

    Every distinct value is returned, not the first one: a process of another
    user may carry an `XDG_RUNTIME_DIR` that holds no manager at all, and the
    answer that matters is the one that answers.
    """
    try:
        entries = list(os.scandir("/proc"))
    except OSError:
        return None
    found: list[str] = []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            if entry.stat().st_uid != uid:
                continue
        except OSError as error:
            if error.errno in (errno.ENOENT, errno.ESRCH):
                # The process went away between the listing and the stat: it is
                # gone, and it was not one of UID's processes to ask.
                continue
            # It could not be looked at: the answer is incomplete, and an
            # incomplete answer is not an answer.
            return None
        try:
            with open(f"/proc/{entry.name}/environ", encoding="utf-8", errors="replace") as handle:
                for line in handle.read().split("\0"):
                    name, _, value = line.partition("=")
                    if name == "XDG_RUNTIME_DIR" and value and value not in found:
                        found.append(value)
        except OSError as error:
            if error.errno == errno.ENOENT:
                # Gone: it cannot be holding an answer.
                continue
            # It could not be read: the answer is incomplete, and an
            # incomplete answer is not an answer.
            return None
    return found


def session_runtime_dir(uid: int) -> Path | None:
    """The runtime directory the user's own SESSION will reach, or None.

    The launcher puts the agent's scope in the manager of the session it runs
    in — `runtime_dir_for` of the user it runs as — so a check that runs as
    root has to answer about THAT manager, and not about any manager the host
    happens to have. A verdict about another session's manager certifies a
    launch that cannot start: the launch will reach the session's own manager,
    and that one may be gone.

    The session is what the user's own processes carry: every distinct
    `XDG_RUNTIME_DIR` among them. ONE value means one session, and that value
    is the manager the launch will reach. SEVERAL values mean SEVERAL
    sessions, and the launch will happen in one of them — which one cannot be
    known from here — so the answer is None: the question cannot be asked, and
    a question that cannot be asked is not a yes.

    NO value at all means the user's processes carry no variable, so the
    launcher falls back to the conventional path — which is the answer.
    """
    found = _runtime_dirs_of_the_processes(uid)
    if found is None:
        # The reader could not look: the question cannot be asked.
        return None
    if len(found) > 1:
        # Several sessions: the launch will happen in one of them, and which
        # one cannot be known from here.
        return None
    if found:
        return Path(found[0])
    # No value at all: the launcher falls back to the conventional path.
    return Path(f"/run/user/{uid}")


def manager_socket(uid: int) -> Path | None:
    """The private socket of the user manager that belongs to UID, or None.

    None when the manager's directory cannot be established at all.

    systemd's user manager listens on `$XDG_RUNTIME_DIR/systemd/private`, and
    for a login session that directory is `/run/user/<uid>`. A manager belongs
    to ONE user: it answers that user and nobody else, which is why the
    developer is asked about the developer's own manager.
    """
    directory = runtime_dir_for(uid)
    if directory is None:
        # The directory the manager listens in is not known here, so the socket
        # is not known either. "I could not look" is not "there is none".
        return None
    return directory / "systemd" / "private"


def scope_argv(unit: str, properties: Sequence[tuple[str, str]], command: Sequence[str]) -> list[str]:
    """The `systemd-run` arguments that put COMMAND in a scope with LIMITS.

    `--scope` and not a transient service: a service would be started by the
    manager and would outlive the launch, while a scope is exactly "this
    process tree, right now". `--wait` cannot be combined with `--scope`
    (measured: systemd refuses it), and it is not needed: `systemd-run` waits
    for the scope's command and exits with ITS exit code (measured: 7 in, 7
    out), so the agent's failure is still the launch's failure.
    """
    argv = [SYSTEMD_RUN, "--user", "--scope", "--quiet", f"--unit={unit}"]
    for name, value in properties:
        argv += [f"--property={name}={value}"]
    return argv + ["--", *command]


def runtime_socket() -> Path:
    """The private socket of the manager this session belongs to.

    `XDG_RUNTIME_DIR` is where the session's own manager listens; without the
    variable the conventional place is `/run/user/<uid>`, and a login that has
    a manager has set the variable. Both are asked, because a container may
    have one without the other.
    """
    socket = manager_socket(os.getuid())
    if socket is None:
        # The session THIS process runs in is answered by its own environment,
        # so the answer is never unknown here.
        return Path(f"/run/user/{os.getuid()}") / "systemd" / "private"
    return socket


def user_manager_available() -> bool:
    """Whether this session can talk to a user manager at all.

    `systemd-run --user` needs the manager's private socket. Without it the
    scope cannot be created, and the answer has to be known BEFORE the launch:
    a limit that was promised and cannot be applied is a refusal, not a note.
    """
    if not Path(SYSTEMD_RUN).is_file():
        return False
    return runtime_socket().exists()


def scope_creatable(uid: int) -> bool | None:
    """Whether a scope can be created for the user `uid`, or None.

    None when it CANNOT BE ESTABLISHED: the manager's directory is not known
    (the scan of that user's processes could not be completed). "I cannot be
    told" is neither a yes nor a no, and a check that turns it into a no
    reports a host as broken that may be perfectly fine.

    The SAME two things the launcher needs, asked the same way: the tool that
    creates the scope — at the ABSOLUTE path the launcher puts in its argv, so
    the answer is about the tool that will really run — and the manager that
    would hold it.

    A socket alone is not enough. `check` asks this question before it certifies
    a host, and a host whose `run` refuses is a host the check must not pass.

    For the user who runs the launch this is EXACTLY `user_manager_available`:
    the developer's own session and the developer's own manager are the same
    thing, and a caller whose `XDG_RUNTIME_DIR` points somewhere else is
    answered by the socket the launcher would really use. For anybody else the
    manager is asked where it lives — a manager belongs to ONE user, and the
    developer's own processes carry the directory it listens in.
    """
    if not Path(SYSTEMD_RUN).is_file():
        return False
    socket = manager_socket(uid)
    if socket is None:
        return None
    return socket.exists()


def systemd_run_available() -> bool:
    """Whether the host has the tool this module drives."""
    return shutil.which("systemd-run") is not None or Path(SYSTEMD_RUN).is_file()


#: The probe that reads the cgroup's OWN limits and prints them as JSON.
#:
#: A constant, with nothing interpolated into it: it runs inside the scope, and
#: the only paths it touches are the kernel's. It is Python rather than a shell
#: because this tool does not put a shell between the operator and the kernel.
#:
#: It reports the HIERARCHY it ran in, because the files it reads are the
#: unified hierarchy's (cgroup v2) files: a host that runs the legacy (v1)
#: controllers — or a hybrid of the two — has no `cpu.max` and no `memory.max`
#: to read, and a probe that answered "these files are not there" would say
#: "the limits are not enforced" about a host where the SYSTEM manager
#: enforces them through the v1 controllers. But the manager that holds this
#: scope is the developer's USER manager, and systemd does not grant the
#: controllers to an unprivileged service on the legacy hierarchy at all
#: (see `user_manager_may_limit`). So the answer says which hierarchy it is,
#: and the reader decides what that means.
PROBE = (
    "import json\n"
    "lines = open('/proc/self/cgroup').read().strip().splitlines()\n"
    "unified = [line for line in lines if line.startswith('0::')]\n"
    "if not unified:\n"
    "    hierarchy = 'legacy'\n"
    "elif len(lines) == 1:\n"
    "    hierarchy = 'unified'\n"
    "else:\n"
    "    hierarchy = 'hybrid'\n"
    "limits = {}\n"
    "if hierarchy == 'unified':\n"
    "    root = '/sys/fs/cgroup' + unified[0].split(':', 2)[2]\n"
    "    for name in ('memory.high', 'memory.max', 'pids.max', 'cpu.max'):\n"
    "        try:\n"
    "            limits[name] = open(root + '/' + name).read().strip()\n"
    "        except OSError:\n"
    "            limits[name] = None\n"
    "print(json.dumps(dict(limits, hierarchy=hierarchy)))\n"
)


def probe_command() -> list[str]:
    """The command that reports the cgroup limits of the scope it runs in."""
    return [sys.executable, "-c", PROBE]
