"""The unit the agent session runs in: systemd's scope, the cgroup it owns, and
the limits the root-owned host policy declares.

WHAT THIS IS, AND WHAT IT IS NOT

`heavy` coordinates; it does not cap. `heavy` counts how many heavy builds are
running and makes the next one wait — but a process that ignores it, or one
whose wrapper dies while its child keeps working, is not counted at all. The
enforceable cap is a cgroup, and a cgroup is owned by a unit. So the agent's
whole session — the bubblewrap namespace and everything the agent runs inside
it — is ONE systemd scope, and the scope belongs to the AGENT's own user
manager:

    sudo --user=<agent> -- env -i ... systemd-run --user --scope \
        --unit=agent-session-<id> -p CPUQuota=50% -p MemoryMax=1G -- \
        bwrap ... -- <cmd>

The scope is the UNIT: the agent's process tree is tracked by it, and stopping
that unit terminates the tree as a unit. The limits are read back from the
kernel by `check`, not from the declaration that asked for them.

WHY THE AGENT'S OWN MANAGER, AND NOT THE DEVELOPER'S

MEASURED on this host, with the scope created by the DEVELOPER's manager and
the `sudo` transition inside it: the unit was GONE (`LoadState=not-found`,
`ControlGroup=` empty), the agent's process sat in
`/user.slice/user-1001.slice/session-<n>.scope` — the session scope systemd
gives a process that changed its uid — and the declared limits were NOT
applied to it (`memory.max` = `max`, `pids.max` = `max`). The scope did not
own the tree, and the cap was a promise nobody kept.

The same host, with the scope created by the AGENT's own manager (the scope
runs INSIDE the `sudo` transition): the unit was `loaded/active`, the agent's
process sat in
`/user.slice/user-1001.slice/user@1001.service/app.slice/<unit>.scope`, and
the declared limits were ON it (`memory.max` = `536870912`, `pids.max` = `64`).
A manager belongs to ONE user and answers that user and nobody else, so the
scope has to be created by the identity it is meant to hold.

The user's own manager needs no root and no new sudo rule: the transition is
already `sudo --user=<agent> -- /usr/bin/env …`, and `env` runs the
`systemd-run` inside the transition, so the manager that is asked is the
agent's. The filesystem half stays with bubblewrap, which is why both tools
appear here: bubblewrap decides what the agent may SEE, systemd decides what it
may CONSUME.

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

import os
import shutil
import stat
import subprocess
import sys
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Literal

from .accounts import SystemAccounts
from .config import QUOTA_PERIOD_US, SUDO_COMMAND, Config, systemd_size_bytes
from .errors import AgentAccountError
from .runner import Result, Runner

#: The host's own tool. Absolute on purpose: it is the HOST's systemd, never
#: whatever the agent's PATH would resolve to.
SYSTEMD_RUN = "/usr/bin/systemd-run"

#: The prefix of the scope's name. The session id is in it because two agent
#: sessions may run at the same time and a unit name is unique — a fixed name
#: would make the second launch collide with the first.
UNIT_PREFIX = "agent-session"

#: The suffix systemd gives a scope. MEASURED on this host:
#: `systemctl --user stop agent-session-999999` answers "Failed to stop
#: agent-session-999999.service" — a bare name is resolved as a SERVICE, and
#: the scope is called `agent-session-999999.scope`.
SCOPE_SUFFIX = ".scope"

#: The length of a session id, in hexadecimal characters: what `uuid4().hex`
#: is. The id is the WHOLE of the name, and nothing else is allowed in it, so
#: a name that reaches systemd cannot carry anything but an id.
SESSION_ID_LENGTH = 32

#: The journal that remembers the scopes the agent's manager created. The
#: scope is CREATED DURING the launch, so a scope that is not there yet and a
#: scope that is gone look the same from the manager — and the journal is what
#: tells the two apart.
JOURNALCTL = "/usr/bin/journalctl"

#: The cgroup control files the kernel writes, and the systemd properties that
#: set them. The names are the kernel's, and the mapping is systemd's.
#:
#: THIS IS THE ONE PLACE THE PAIRING LIVES. `check` reads the kernel's answer
#: through it, and the launcher's properties are matched against it — two
#: separate tables drifted apart, and a limit whose property had no file (or a
#: file with no property) is a limit that is declared and never measured.
#:
#: `MemorySwapMax` IS PART OF THE CAP, not a second one: MEASURED on this host
#: (systemd 259), `MemoryMax=100M` alone leaves `memory.swap.max` = `max`, and
#: a session that swaps is a session that is not capped by its memory limit —
#: the cap it declares is the cap it does not enforce. So the launcher declares
#: `MemorySwapMax=0` beside every `MemoryMax`, and `check` reads the kernel's
#: `memory.swap.max` back to prove it.
CONTROL_FILES = {
    "CPUQuota": "cpu.max",
    "MemoryHigh": "memory.high",
    "MemoryMax": "memory.max",
    "MemorySwapMax": "memory.swap.max",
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


def is_session_id(value: str) -> bool:
    """Whether this string is a session id: 32 lowercase hexadecimal characters.

    Nothing else is an id. The name reaches systemd, and systemd takes a unit
    name for what it is, so the id is checked BEFORE anything is asked of the
    manager — a name that is not an id never becomes a unit.
    """
    return len(value) == SESSION_ID_LENGTH and all(character in "0123456789abcdef" for character in value)


@dataclass(frozen=True)
class SessionId:
    """The name of ONE session: an id, never a process id.

    A PID IS A NAME, NOT A TOKEN. The kernel reuses process ids, so a handle
    that outlives its session can come to mean a DIFFERENT session — and a
    stop that lands on somebody else's workload is not a small mistake. The id
    is minted once for a launch and is PRACTICALLY UNIQUE — `uuid4` is random,
    not a proof — so the only thing that answers to it is the session that
    asked for it.

    The pid is not lost by this: it stays in the launch's report, as
    DIAGNOSTIC information about where the session came from. It is simply
    not what the client names.
    """

    value: str

    def __post_init__(self) -> None:
        if not is_session_id(self.value):
            raise AgentAccountError(
                f"{self.value!r} is not a session id: it must be {SESSION_ID_LENGTH} lowercase "
                "hexadecimal characters"
            )

    @classmethod
    def mint(cls) -> SessionId:
        """A fresh id, from the standard library's `uuid4`.

        No generator of its own and no database of sessions: an id is a name
        that is practically unique, and `uuid4` is that.
        """
        return cls(uuid.uuid4().hex)


def unit_name(session: SessionId) -> str:
    """The name of the scope this session runs in.

    The id IS the name: the scope is `agent-session-<id>.scope`, and nothing
    else is in it — so a client that names a session names a scope, and a
    scope that exists is the scope that was asked for.
    """
    return f"{UNIT_PREFIX}-{session.value}"


def scope_name(unit: str) -> str:
    """The FULL name of a scope, with the suffix systemd gave it.

    `systemd-run --scope --unit=agent-session-<id>` creates a unit called
    `agent-session-<id>.scope`, and `systemctl` resolves a bare name as a
    SERVICE — so the name an operator is told to stop has to carry the suffix.
    """
    return f"{unit}{SCOPE_SUFFIX}"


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


def own_runtime_dir() -> Path:
    """The runtime directory of the manager THIS session belongs to.

    `systemd-run --user` talks to the manager over the socket in
    `$XDG_RUNTIME_DIR/systemd/private`, so the session's own variable is where
    that manager listens — and the conventional place is `/run/user/<uid>`,
    which is what a login that has a manager has set.

    Only the session's OWN manager is named this way. The AGENT's manager is
    `agent_runtime_dir`: the agent is a system account, and the developer may
    not read the agent's process environments, so the directory cannot be
    asked for — it is where systemd starts that manager.
    """
    return Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}")


def scope_argv(unit: str, properties: Sequence[tuple[str, str]], command: Sequence[str]) -> list[str]:
    """The `systemd-run` arguments that put COMMAND in a scope with LIMITS.

    `--scope` and not a transient service: a service would be started by the
    manager and would outlive the launch, while a scope is exactly "this
    process tree, right now". `--wait` cannot be combined with `--scope`
    (measured: systemd refuses it), and it is not needed: `systemd-run` waits
    for the scope's command and exits with ITS exit code (measured: 7 in, 7
    out), so the agent's failure is still the launch's failure.

    `--expand-environment=no` because the COMMAND IS THE AGENT'S, NOT OURS.
    systemd-run expands `${VARIABLE}` in command arguments by default —
    `systemd-run(1)`: "With --scope, this expansion is performed by
    systemd-run itself" — so it rewrote the agent's argv before the agent ran
    it. MEASURED on this host (systemd 259): `run -- sh -c 'echo "${TMPDIR}"'`
    answered `/tmp`, the LAUNCHER's value, where the shell should have been
    handed the literal text; a script whose own quoting the shell was meant to
    interpret ran against the wrong words. `$$` escaping is the alternative,
    and it would mean rewriting the agent's command — which is the thing this
    flag exists to avoid.

    The flag is systemd 254+ (`systemd-run(1)`: "Added in version 254"). On an
    older host `systemd-run` refuses the unknown option and the launch fails
    LOUDLY with its own message, which is the right answer — the alternative is
    a launch that silently rewrites the agent's arguments.
    """
    argv = [SYSTEMD_RUN, "--user", "--scope", "--quiet", "--expand-environment=no", f"--unit={unit}"]
    for name, value in properties:
        argv += [f"--property={name}={value}"]
    return argv + ["--", *command]


#: Where the system keeps the template that starts a user's manager.
#:
#: A manager that is not running is not a manager that cannot be reached:
#: `systemd-run --user` starts `user@<uid>.service` on demand. MEASURED on
#: this host: the agent's manager was `inactive (dead)` and `/run/user/1001`
#: did not exist at all, and `systemd-run --user` as the agent started the
#: manager itself — the scope it then created held the tree and carried the
#: declared limits (`memory.max` = `536870912`, `pids.max` = `64`). The
#: manager was gone again a minute later, with the scope.
USER_MANAGER_TEMPLATES = (
    "/usr/lib/systemd/system/user@.service",
    "/lib/systemd/system/user@.service",
    "/etc/systemd/system/user@.service",
)


def agent_runtime_dir(uid: int) -> Path:
    """Where the AGENT's own user manager listens.

    The conventional place, `/run/user/<uid>`, and it is the answer — not a
    candidate. The agent is a system account without a login session (it must
    not have one), so its manager is the one systemd starts for it, and that
    one listens there.

    THE SCAN OF THE AGENT'S PROCESSES IS NOT AN OPTION HERE. The developer
    may not read `/proc/<pid>/environ` of a process that belongs to the
    agent, so a scan for the agent's `XDG_RUNTIME_DIR` cannot be completed —
    and "could not be told" is not an answer a launch may be built on. The
    conventional path is what systemd uses for that account anyway.
    """
    return Path(f"/run/user/{uid}")


#: The command a readiness probe runs inside the scope it creates: it
#: does nothing, and it succeeds. The SCOPE is the thing that has to work —
#: a manager that answers is a manager that can hold the agent's tree.
READY_COMMAND = ("/bin/true",)


def scope_probe_argv(
    agent_user: str,
    uid: int,
    unit: str,
    properties: Sequence[tuple[str, str]],
    command: Sequence[str],
) -> list[str]:
    """The argv that creates a scope AS THE AGENT and runs COMMAND inside it.

    ONE WAY TO ASK, FOR EVERYBODY WHO ASKS. `check` asks it to read the
    kernel's limits back, and `apply` asks it to find out whether the
    manager answers at all — and the answer has to be about the SAME manager
    the launcher will reach, so the probe goes through the same transition the
    launch itself performs.

    The scope is created INSIDE the `sudo` transition, by the identity that
    owns it, with the agent's own runtime directory in the environment. There
    is NO fallback to the caller's own manager: a scope created in another
    manager does not hold the agent's tree at all, so a verdict about it would
    be about a different host.
    """
    scope = scope_argv(unit, properties, command)
    directory = agent_runtime_dir(uid)
    if os.geteuid() == uid:
        # The agent's own session: the manager is right there, and it is the
        # one the launch will reach — so it is the only one the probe may ask.
        return ["/usr/bin/env", f"XDG_RUNTIME_DIR={directory}", *scope]
    # As anybody else — the developer or root: the agent's manager, reached
    # AS the agent, because systemd's user manager only answers the user it
    # belongs to.
    return [
        "sudo", "--non-interactive", f"--user={agent_user}", "--",
        "/usr/bin/env", "-i", f"XDG_RUNTIME_DIR={directory}", *scope,
    ]


def scope_can_be_created(
    agent_user: str,
    uid: int,
    runner: Runner,
    unit: str | None = None,
    timeout: float | None = None,
) -> bool:
    """Whether the agent's own manager can hold a scope — the REAL proof.

    This is the question the launcher asks by launching: can the agent's
    manager create the scope that holds the agent's tree? It is asked the
    same way the launch will ask it, and the answer is the manager's own.

    A socket, a runtime directory or a unit that exists is NOT an answer: a
    manager that died leaves its socket behind, and a socket nobody listens
    on is not a manager. So the scope is created, and the answer is whether
    that worked.

    The TIMEOUT is the caller's deadline: the probe runs a command on the
    host, and a `sudo` or a `systemd-run` that never answers must not hold
    the caller longer than it agreed to wait.
    """
    name = unit or f"agent-ready-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    argv = scope_probe_argv(agent_user, uid, name, (), READY_COMMAND)
    return runner.capture(*argv, timeout=timeout).rc == 0


def manager_socket_present(uid: int) -> bool:
    """Whether the runtime directory of UID carries the MARK of its manager.

    A MARK IS NOT A PROOF: the socket may be stale — a manager that died may
    leave its socket behind — and a socket nobody listens on is not a manager
    at all. So this is the PRELIMINARY sign, and it is what the wait looks
    for before it asks the real question.
    """
    return _carries_a_manager_socket(agent_runtime_dir(uid), uid)


def manager_ready(
    agent_user: str, uid: int, runner: Runner, timeout: float | None = None
) -> bool:
    """Whether the agent's own manager really accepts a scope.

    THE PROOF IS A SCOPE, NOT A SOCKET. The manager that holds the agent's
    scopes is asked by creating one — the very thing the launcher does, in the
    very manager the launcher will reach. A manager that is not answering
    cannot create one, whatever its socket says.

    It is asked about the socket AND about the manager: the socket is where
    the manager listens, so a manager that is not there has no socket to
    answer on — and a socket that is there but dead is caught by the scope
    that cannot be created.
    """
    if not manager_socket_present(uid):
        return False
    return scope_can_be_created(agent_user, uid, runner, timeout=timeout)


#: Where systemd keeps the marker that says a user's manager must stay alive.
#: The marker is the file named after the user: it is there iff the account
#: lingers, and systemd reads it at every boot.
LINGER_DIR = Path("/var/lib/systemd/linger")


def linger_state(user: str) -> Literal["yes", "no", "unknown"]:
    """Whether the manager of USER is kept alive, as systemd records it.

    systemd's own marker is the answer: the file
    `/var/lib/systemd/linger/<user>` is there iff the account lingers. The
    directory is 0755 and the markers are 0644, so the developer reads it
    without root.

    A state that could not be READ is "unknown" and never "no": a rollback
    that took an unreadable state for "no" would turn off a manager it did
    not start — on an account somebody else owns.
    """
    try:
        (LINGER_DIR / user).stat()
    except FileNotFoundError:
        return "no"
    except OSError:
        return "unknown"
    return "yes"


#: How long a caller waits for the manager to answer. The lingering
#: that starts it is ASYNCHRONOUS: the manager's socket appears a moment
#: after the command that enabled it returned, and a caller that asks
#: right away would meet a host that is not ready yet.
MANAGER_WAIT_SECONDS = 15.0


def wait_for_manager(
    agent_user: str,
    uid: int,
    runner: Runner,
    timeout: float = MANAGER_WAIT_SECONDS,
) -> bool:
    """Whether the manager for UID really accepted a scope within the timeout.

    The wait is the caller's, and the answer is the manager's: the scope is
    created, over and over, until the manager accepts one or the timeout is
    spent.

    THE TIMEOUT IS A CEILING THE CALLER CAN HOLD US TO. The probe runs a
    command on the host, and a sudo or a systemd-run that never answers
    must not keep the caller waiting past the deadline it was promised. So
    every attempt is given the time that is LEFT, and the wait stops at the
    deadline whether or not the last attempt answered.

    THE MARK IS THE GATE, NOT THE ANSWER. The probe is asked only once the
    manager's own socket is there: `systemd-run --user` starts a manager on
    demand, and a probe that started one would answer a question nobody
    asked — "can a manager be started", not "is the manager that should keep
    the agent's scopes running".
    """
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        if manager_ready(agent_user, uid, runner, timeout=remaining):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(0.2, remaining))


#: The cgroup a user's OWN manager runs in.
#:
#: systemd starts the manager of an account in `user@<uid>.service`, and the
#: manager — with the helper it spawns — runs in that unit's own `init.scope`.
#: MEASURED in the guest: `/user.slice/user-1001.slice/user@1001.service/init.scope`
#: holds BOTH `systemd --user` and `(sd-pam)`.
#:
#: A process there is the agent's MANAGER and not a session of the agent: the
#: manager is idle infrastructure that lives as long as the account does, and
#: an account whose manager lingers is busy FOREVER — so counting it would
#: make every later `apply` and `rollback` refuse a host the agent is idle on.
MANAGER_SCOPE = "init.scope"


def process_cgroup(pid: int) -> str | None:
    """The cgroup the kernel puts a process in, or None when it is gone.

    The kernel's own answer, read from `/proc/<pid>/cgroup`: the line that
    starts with `0::` names the process's place in the UNIFIED hierarchy.
    An EMPTY string is a file without such a line — a legacy hierarchy — and
    the caller cannot tell a manager from a session there.

    A process that DISAPPEARS while the file is read is gone, and a file
    that cannot be read is a REFUSAL: "I could not look" is not "it is not
    there", and a process this reader cannot place cannot be called idle.
    """
    try:
        text = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as error:
        raise AgentAccountError(
            f"cannot read the cgroup of the process {pid}: {error.strerror or error}. "
            '"I could not look" is not "it is gone": a process this reader cannot place cannot '
            "be declared idle, and the shared pool must not be changed under a session that may "
            "still be running."
        ) from None
    for line in text.splitlines():
        if line.startswith("0::"):
            return line[3:]
    return ""


def sessions_of(pids: Sequence[int], uid: int) -> list[int]:
    """The pids of the identity that are SESSIONS of the agent.

    ONE of them is not: the identity's OWN user manager. The manager runs in
    the unit systemd starts it in — `user@<uid>.service` — and it lives as
    long as the account does. It is idle infrastructure: it holds no pool and
    runs no build. Counting it would make every later `apply` and `rollback`
    refuse a host the agent is doing nothing on.

    The manager is told apart by PROOF — the cgroup the kernel puts it in —
    and the exception is the exception: a process the kernel does not name as
    the manager is a session of the identity, INCLUDING one this reader could
    not place at all. "I could not look" is not "it is idle", and the shared
    pool must not be changed under a session that may still be running.

    A process that is GONE is counted too: the list this predicate reads was
    taken a moment earlier, and a process that cannot be looked at now cannot
    be declared idle either.
    """
    unit = f"user@{uid}.service"
    sessions: list[int] = []
    for pid in pids:
        path = process_cgroup(pid)
        if path is not None:
            parts = [part for part in path.split("/") if part]
            if len(parts) >= 2 and parts[-2] == unit and parts[-1] == MANAGER_SCOPE:
                continue  # the manager itself
        sessions.append(pid)
    return sessions


def require_no_running_agent(cfg: Config, accounts: SystemAccounts) -> None:
    """The agent's account must have NO running session.

    A session that is running now keeps running against the pool that existed
    when it started. So the shared pool must not be created or removed under
    one: the developer's builds then count against a budget the agent's build
    does not count against, and the two oversubscribe the machine — which is
    exactly what the pool exists to prevent. It was invisible: both sides
    reported success.

    The precondition lives HERE, in the module that owns the question ("is
    this identity busy right now?"), so the provisioning side and the
    rollback side cannot drift apart on it: one predicate, one message, and
    both of them refuse.

    An account that does not exist yet cannot have processes — that is the
    first apply, and there is nothing to stop.

    THE AGENT'S OWN MANAGER IS NOT A SESSION. A manager that lingers lives
    as long as the account does, and it is idle infrastructure: it holds no
    pool and runs no build. Counting it would make every later `apply` and
    `rollback` refuse a host the agent is doing nothing on. It is told apart
    by the cgroup the kernel puts it in — see `sessions_of`.

    The answer comes from the KERNEL, and a scan that could not be made is a
    REFUSAL: `processes_of` raises when `/proc` cannot be enumerated or a
    process cannot be inspected, because "I could not look" is not "this
    identity is idle" — and an idle identity is the answer that lets the pool
    be changed.
    """
    entry = accounts.passwd(cfg.agent_user)
    if entry is None:
        return
    busy = sessions_of(accounts.processes_of(entry.uid), entry.uid)
    if not busy:
        return
    listed = ", ".join(str(pid) for pid in sorted(busy)[:8])
    raise AgentAccountError(
        f"the agent's account ({cfg.agent_user}) has running processes (pid {listed}) — the shared "
        "heavy pool must not be changed under a session that would not count against it: that "
        "session would keep running against the pool it started with while the developer counts "
        "against the shared one, and the two would oversubscribe the machine. Stop the agent's "
        "sessions and run again."
    )


def scope_reachable(uid: int) -> bool:
    """Whether the user manager that would hold UID's scope can be reached.

    The SAME two things the launcher needs, asked the same way: the tool that
    creates the scope — at the ABSOLUTE path the launcher puts in its argv, so
    the answer is about the tool that will really run — and the manager that
    would hold the scope.

    A manager that is NOT LISTENING is not a manager that cannot be reached:
    `systemd-run --user` starts `user@<uid>.service` on demand, and the
    scope it then creates holds the tree and its limits (MEASURED — see
    `USER_MANAGER_TEMPLATES`). So the answer is a yes when the manager is
    listening, and a yes when the system knows how to start one.

    A MARK IS NOT A PROOF: the template's presence says the system knows how
    to start a manager, not that this manager will answer. The truth is
    established by asking it — by creating a scope in it and reading the
    kernel's answer back, which is what `check` does.
    """
    if not Path(SYSTEMD_RUN).is_file():
        return False
    directory = own_runtime_dir() if uid == os.getuid() else agent_runtime_dir(uid)
    if _carries_a_manager_socket(directory, uid):
        return True
    return any(Path(template).is_file() for template in USER_MANAGER_TEMPLATES)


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
#: enforces them through the v1 controllers.
#:
#: The manager that holds this scope is the AGENT's own user manager (see the
#: module docstring — it used to be the developer's, and that scope did not
#: hold the tree at all), and systemd does not grant the controllers to an
#: unprivileged service on the legacy hierarchy (see `user_manager_may_limit`).
#: So the answer says which hierarchy it is, and the reader decides what that
#: means.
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
    "    for name in ('memory.high', 'memory.max', 'memory.swap.max', 'pids.max', 'cpu.max'):\n"
    "        try:\n"
    "            limits[name] = open(root + '/' + name).read().strip()\n"
    "        except OSError:\n"
    "            limits[name] = None\n"
    "print(json.dumps(dict(limits, hierarchy=hierarchy)))\n"
)


def probe_command() -> list[str]:
    """The command that reports the cgroup limits of the scope it runs in."""
    return [sys.executable, "-c", PROBE]


#: The host's own `systemctl`. Absolute, for the same reason `SYSTEMD_RUN` is.
SYSTEMCTL = "/usr/bin/systemctl"

#: The three answers the lifecycle of a session can have.
#:
#: `running` is the session's tree still held by its scope; `stopped` is the
#: scope GONE or inactive, so nothing of that session is left running; and
#: `unknown` is "could not be told" — which is NOT `stopped`, and never a
#: success.
STATE_RUNNING = "running"
STATE_STOPPED = "stopped"
STATE_UNKNOWN = "unknown"


def scope_show_argv(unit: str) -> list[str]:
    """The `systemctl` arguments that report the scope's state.

    Four properties, and each one is asked for by name: `LoadState` says
    whether the unit is there at all, `ActiveState` says what the manager
    thinks of it, `ControlGroup` is the cgroup the kernel gave it, and
    `TasksCurrent` is how many processes are IN that cgroup right now.

    `TasksCurrent` is the one that decides. `ActiveState` is systemd's
    WORDING about the unit, and a unit can be `active` while its cgroup is
    empty — the scope exists before the workload enters it, and the workload
    can leave it before the unit is unloaded. MEASURED on this host: a scope
    that holds the agent's tree answers `LoadState=loaded`,
    `ActiveState=active`, `ControlGroup=/user.slice/…/agent-session-….scope`
    and `TasksCurrent=2`; a scope that is gone answers `LoadState=not-found`
    and `ControlGroup=` empty.
    """
    return [
        SYSTEMCTL, "--user", "show", scope_name(unit),
        "--property=LoadState", "--property=ActiveState", "--property=ControlGroup",
        "--property=TasksCurrent",
    ]


def scope_journal_argv(unit: str) -> list[str]:
    """The argv that asks the AGENT's journal whether this scope ever existed.

    The scope is created DURING the launch — MEASURED on this host: 0.77 s
    between the start of the launch and the scope's existence — so a scope
    that is not there may be one that has not been created YET, and the
    manager cannot tell the two apart: it answers `LoadState=not-found` for
    both. The journal can, because it remembers the scope that was started.

    `--quiet` is what makes the answer usable: without it journalctl prints
    `-- No entries --` on stdout when there is nothing, and that line is not
    a memory of a scope. With it, the output is empty exactly when the
    journal has nothing to say. MEASURED on this host: the agent's journal
    answers `Started agent-session-<id>.scope - [systemd-run] …` for a scope
    that was created, and nothing at all for a name that never was.
    """
    return [
        JOURNALCTL, "--user", "--unit", scope_name(unit),
        "--no-pager", "--quiet", "--lines", "1",
    ]


def scope_stop_argv(unit: str) -> list[str]:
    """The `systemctl` arguments that stop the scope — and with it the tree.

    A scope is stopped as a UNIT: systemd signals every process in the
    scope's cgroup, so a descendant that made a new POSIX session of its own
    is still in that cgroup and still dies. The cgroup is the tree; the
    POSIX session is not.
    """
    return [SYSTEMCTL, "--user", "stop", scope_name(unit)]

#: How long the HARD stop waits for the killed scope to be GONE, and how
#: often it asks in the meantime.
#:
#: `systemctl kill` sends the signal and RETURNS — it does not wait for the
#: signalled processes to die — so the state asked right after it can still see
#: a tree that is on its way out. SIGKILL ends a process at once, unless it is
#: stuck in an uninterruptible sleep, and then it can outlive any wait: so the
#: wait is BOUNDED, and a tree that is still there when the bound is spent
#: stays `running` — a failure, and never a cleanup.
KILL_SETTLE_SECONDS = 2.0

#: How often the state is asked while the killed scope is settling.
KILL_POLL_SECONDS = 0.05

#: How long the AGENT's manager may take to answer the question BEFORE
#: the kill and the kill itself. They SHARE this one budget.
#:
#: The kill is one question of the manager, and a question that never comes
#: back must not hold the verb FOREVER — so the question has a DEADLINE,
#: and a question that ran out of time is a question that was NOT answered:
#: never a state, and never a cleanup.
KILL_COMMAND_SECONDS = 5.0


def scope_kill_argv(unit: str) -> list[str]:
    """The `systemctl` arguments that KILL the scope's whole tree, at once.

    `--stop` asks the unit to stop: systemd sends SIGTERM and waits for
    the tree to go, and falls back to SIGKILL only when the stop TIMES OUT —
    so a process that ignores SIGTERM holds the whole stop for that timeout
    (MEASURED on this host: the graceful stop of a scope holding such a
    process waits out the manager's `TimeoutStopSec` before the process
    dies). This is the stop without the wait: SIGKILL to EVERY process the
    unit holds, in one operation, and no timeout to sit through.

    `--kill-whom=all` is what makes it SCOPE-WIDE: it names every process
    the unit holds and not only its main one — and the cgroup is what holds
    a descendant that made a POSIX session of its own (`setsid`) or that
    ignores SIGTERM.

    The kill is NOT a cleanup on its own: a scope that is already gone
    answers "Unit … not loaded", so the state after it is what says whether
    anything died — and a kill that failed for any OTHER reason is a failure
    of the operation, not a cleanup.
    """
    return [
        SYSTEMCTL, "--user", "kill",
        "--signal=SIGKILL", "--kill-whom=all",
        scope_name(unit),
    ]


#: The host's own `timeout`. It is what bounds a command INSIDE the
#: transition into the agent: the process that answers the question runs as
#: the AGENT, and the developer cannot signal it — MEASURED on this host: a
#: signal to a process of the agent's user is refused, so a timeout that
#: stopped only the `sudo` in front of it would leave the agent's own
#: `systemctl` running.
TIMEOUT = "/usr/bin/timeout"

#: The python that reads the clock inside the transition. The path is
#: absolute: the command runs with an empty environment (`env -i`), so
#: nothing can be found by name.
#:
#: The interpreter is the host's own: `install.sh` refuses to install the
#: tool without `/usr/bin/python3` (it builds the venv from it), so a host
#: that has the tool has this one — and this one reads the monotonic clock.
BOUND_PYTHON = "/usr/bin/python3"

#: How long after it was told to stop the command may take to die.
#:
#: It is also the room the WITNESS needs, and that is why it is not small:
#: the bound watches the host's `timeout` through a pidfd, and the watch ends
#: in the MIDDLE of this grace -- so half of it is the room the host's
#: `timeout` has to report its stop, and the other half is the room the
#: parent's own delay has before the two deaths can be told apart. See the
#: witness below.
MANAGER_KILL_AFTER = 0.4

#: The margin between the caller's deadline and the bound written inside the
#: transition. The bound is told to stop a moment before the deadline and is
#: killed after that, so it is written this much BEFORE the deadline the
#: caller waits for.
#:
#: It holds the grace the bound asks for (`MANAGER_KILL_AFTER`) AND the time
#: the host's `timeout` needs to start AND the time the transition needs to
#: wind down after the kill -- so the margin grows with the grace, and the
#: two cannot drift apart.
MANAGER_BOUND_MARGIN = MANAGER_KILL_AFTER + 0.2

#: What the bound itself refuses: a command that has less than half a second
#: left is not run at all. `timeout 0` means NO timeout, so a bound that
#: rounded to zero would unbind the very command the bound was for.
BOUND_MIN_SECONDS = 0.5

#: The smallest budget a destructive question may be asked with: the bound
#: needs the margin and the smallest bound worth giving — the SAME smallest
#: bound the bound itself enforces — and a budget smaller than that cannot
#: hold one. There is ONE smallest bound, and it is `BOUND_MIN_SECONDS`.
MANAGER_MIN_REMAINING = MANAGER_BOUND_MARGIN + BOUND_MIN_SECONDS

#: The script that bounds a command inside the transition.
#:
#: IT IS AN ABSOLUTE DEADLINE, NOT A DURATION — and that is the whole point.
#: The command runs as the AGENT, inside the transition, and nobody on this
#: side of the transition can signal it: so the bound has to be given to the
#: command itself. A DURATION would start counting when the transition is
#: done — and the transition is not free (MEASURED on this host: 0.30 s with
#: a cold PAM cache and 0.04 s when it is warm), so a duration would be a
#: guess about a cost nobody can bound from here, and a guess that is wrong
#: outlives the deadline it was written for. An ABSOLUTE DEADLINE does not
#: care how long the transition took: the deadline is the same moment for
#: the caller and for the command, and the time the transition spent is spent
#: INSIDE it.
#:
#: So the script reads the clock, works out what is LEFT of the deadline, and
#: hands that to `timeout`. And when there is nothing left — the transition
#: ate the whole deadline — it refuses: 125, and the command is NOT run. A
#: destructive command that cannot be bounded is not sent.
#:
#: The clock it reads is the CALLER'S clock: CLOCK_MONOTONIC, in
#: nanoseconds, the same machine-wide clock `time.monotonic()` reads on this
#: side. So the deadline is not translated into another domain and back —
#: it is the same number, and the command works out what is left of it in
#: the only clock that cannot jump under its feet.
#:
#: `timeout` still does the stopping: the script hands it the duration, so
#: the escalation (SIGTERM, then SIGKILL) is coreutils' and not ours.
#:
#: BUT THE TREE IS OURS, AND NOT THE HOST'S. Coreutils' `timeout` signals
#: the process group it made, so a descendant that ignores the stop dies
#: with the command — but that is coreutils' behaviour and not a promise:
#: MEASURED on a host whose `timeout` is uutils coreutils 0.10.0, the
#: escalation reached the command ALONE and a descendant that ignored the
#: stop was still running when the bound was spent. So the script does not
#: leave the tree to the host: the command runs in a group of its own, and
#: when the bound had to KILL the command, that group is killed with it.
#: The parent is NOT in that group, so the parent survives the stop it has
#: to report — and the status it reports is the status the host's `timeout`
#: gave (a signal raised on the parent, or the exit code), so the caller
#: sees the same death it saw before.
#:
#: What the KILL does NOT reach is a command that stopped on the stop
#: signal: the kill never came for it, and the tree it leaves behind is the
#: SCOPE's business (`systemctl kill --kill-whom=all`).
#:
#: AND THE ESCALATION IS NOT READ OUT OF THE STATUS ALONE. A status says
#: that the command ran out of time -- and it does not say whether it was
#: KILLED or merely STOPPED, because a family of `timeout` reports the
#: escalation as 124 and the stop as 124 as well. The two leave different
#: trees behind, so the bound asks for a WITNESS as well. MEASURED on the
#: two families of `timeout` of this repository: GNU coreutils 9.10 and
#: uutils coreutils 0.10.0 report the escalation as 137 and the stop as
#: 124 -- but the bound does not lean on that, and a family that reports
#: the escalation as 124 is covered too.
#:
#: THE WITNESS IS THE KERNEL'S, AND NOT THE PARENT'S. The parent is
#: scheduled when the kernel gets to it, and a parent that was not
#: scheduled wakes up late: a clock read AFTER the wait would say the
#: grace is over for a child that stopped long before it, and the bound
#: would kill the tree of a command that merely STOPPED. So the child is
#: watched through a pidfd, and the watch ENDS IN THE MIDDLE OF THE GRACE
#: -- the kernel ends it, scheduled or not. A child that is still ALIVE
#: there had not stopped yet: a `timeout` reports the stop when the
#: command is gone, so a `timeout` that is still there has not seen the
#: stop, and the kill that follows the stop is still to come. A child
#: that is GONE had stopped, and the tree it leaves behind is the SCOPE's.
#:
#: AND THE WITNESS IS CONSERVATIVE WHERE IT CANNOT SEE. A watch that could
#: not be made at all (no pidfd), and a watch that had already ended when
#: the parent got to it, witness nothing: no escalation is claimed, and the
#: tree is left to the SCOPE. And a host whose `timeout` sends the SIGKILL
#: straight away -- without waiting the grace out -- is not seen as an
#: escalation either: the kill can only have come after the grace the bound
#: asked for, and the child was gone before the watch ended.
#:
#: AND THE WITNESS ASSUMES A PROMPT HOST. The watch ends in the middle of
#: the grace, so the host's `timeout` has half of the grace to report its
#: stop -- and a host that reports it later than that is read as an
#: ESCALATION: the group is killed with a command that had merely stopped.
#: That is the direction the doubt runs in, and it is named here.
BOUND_SCRIPT = (
    "import os, select, signal, sys, time\n"
    "deadline = int(sys.argv[1])\n"
    # A SIGNAL TO THE BOUND REACHES THE COMMAND -- and the handler is
    # installed BEFORE the fork. A signal that arrives between the fork
    # and the installation would find the DEFAULT disposition, and the
    # default disposition of SIGTERM kills the parent without the signal
    # ever reaching the command. The handler forwards the signal to the
    # group of the command and then dies of it, which is what a `timeout`
    # of coreutils does with the same signal.
    #
    # `pid` is 0 until the fork has happened, and it is 0 IN THE CHILD: a
    # signal that reaches the child before its exec must not be forwarded
    # to a group that is not the child's -- `killpg(0, ...)` signals every
    # process of the CALLER's group.
    "pid = 0\n"
    "def _forward(signum, _frame):\n"
    "    if pid > 0:\n"
    "        try:\n"
    "            os.killpg(pid, signum)\n"
    "        except ProcessLookupError:\n"
    "            # THE GROUP IS NOT THERE YET: the child may not have made\n"
    "            # it, and a signal that is LOST is a command that runs on\n"
    "            # without a bound. So the CHILD is signalled directly.\n"
    "            try:\n"
    "                os.kill(pid, signum)\n"
    "            except OSError:\n"
    "                pass\n"
    "        except OSError:\n"
    "            pass\n"
    "    signal.signal(signum, signal.SIG_DFL)\n"
    "    os.kill(os.getpid(), signum)\n"
    "for _sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):\n"
    "    signal.signal(_sig, _forward)\n"
    # The command runs in a group of its OWN: the group is what the hard
    # stop ends, and the parent is not in it, so the parent is still there
    # to report the death. The child makes itself the leader before it
    # execs, so the group is the child's and nobody else's -- and the
    # parent's own call is the backup for the case where the child is
    # already gone by the time the parent gets to it.
    "pid = os.fork()\n"
    "if pid == 0:\n"
    "    os.setpgid(0, 0)\n"
    # THE DURATION IS WORKED OUT HERE, IN THE CHILD, AT THE LAST MOMENT.
    # The deadline is ABSOLUTE, so what the host's `timeout` is given is
    # what is LEFT of it -- and what is left is worked out as late as
    # possible, so that the deadline the timeout arms is the caller's
    # deadline and not the caller's deadline less the cost of the fork.
    "    remaining = (deadline - time.monotonic_ns()) / 1e9\n"
    # Half a second is the least a command can be given: it has to be told
    # to stop and to die, and `timeout 0` means NO timeout at all.
    f"    if remaining < {BOUND_MIN_SECONDS}: os._exit(125)\n"
    f"    os.execv({TIMEOUT!r}, [{TIMEOUT!r}, '--kill-after={MANAGER_KILL_AFTER}', "
    "f'{remaining:.6f}', *sys.argv[2:]])\n"
    "try:\n"
    "    os.setpgid(pid, pid)\n"
    "except OSError:\n"
    "    pass\n"
    # THE WITNESS OF THE ESCALATION. The status alone cannot say whether\n"
    # the command was KILLED or merely STOPPED, so something else is asked\n"
    # -- and it is asked of the KERNEL, and not of this parent: the child\n"
    # is watched through a pidfd, and the watch ENDS in the MIDDLE of the\n"
    # grace. The kernel ends the watch whether this parent is scheduled\n"
    # then or not, so a parent that wakes up late cannot turn a child that\n"
    # stopped long before the grace into a child that was still alive at\n"
    # it -- and the parent's own clock is NOT the witness.\n"
    #\n"
    # A child that is still ALIVE at the middle of the grace had not\n"
    # stopped yet: a `timeout` reports the stop when the command is gone,\n"
    # so a `timeout` that is still there has not seen the stop -- and the\n"
    # kill that follows the stop is still to come. A child that is GONE had\n"
    # stopped, and the tree it leaves behind is the SCOPE's.\n"
    #\n"
    # A WITNESS THAT CANNOT BE MADE WITNESSES NOTHING: the watch cannot\n"
    # end before it began, and a host that cannot be watched at all (no\n"
    # pidfd) is not seen as an escalation -- so no escalation is claimed,\n"
    # and the tree is left to the SCOPE.\n"
    #\n"
    # A HOST THAT REPORTS ITS STOP LATE IS READ AS AN ESCALATION: the\n"
    # watch ends in the middle of the grace, so the host has half of the\n"
    # grace to report the stop -- and one that reports it later is read as\n"
    # a kill, and the group is killed with a command that had stopped.\n"
    "witness = None\n"
    "try:\n"
    "    fd = os.pidfd_open(pid, 0)\n"
    "except (AttributeError, OSError):\n"
    "    fd = None\n"
    "if fd is not None:\n"
    "    poller = select.poll()\n"
    "    poller.register(fd, select.POLLIN)\n"
    f"    expiry = deadline + {int(MANAGER_KILL_AFTER * 1e9) // 2}\n"
    "    left = (expiry - time.monotonic_ns()) // 1000000\n"
    "    if left > 0:\n"
    "        witness = not poller.poll(left)\n"
    "    os.close(fd)\n"
    "_, status = os.waitpid(pid, 0)\n"
    # THE DEAD OF THE COMMAND, AND WHEN THE BOUND HAD FIRED. The deadline
    # is the caller's, and it is absolute: the bound had fired when the
    # clock has passed it. The ESCALATION -- the kill that follows the
    # stop -- is not read out of this clock: it was witnessed above, by
    # the kernel, in the middle of the grace.
    "now = time.monotonic_ns()\n"
    "fired = now >= deadline\n"
    "signalled = os.WIFSIGNALED(status)\n"
    "code = 0 if signalled else os.WEXITSTATUS(status)\n"
    # THE HARD STOP ENDS THE TREE. The death is a KILL death -- the command
    # was killed, not stopped -- and the bound had fired: so the group the
    # command left behind is killed with it. A command that stopped on the
    # stop signal is NOT a kill death, and its tree is the scope's.
    "hard = signalled and os.WTERMSIG(status) == signal.SIGKILL\n"
    "if not signalled:\n"
    "    hard = code == 128 + signal.SIGKILL\n"
    # A FAMILY THAT REPORTS THE ESCALATION AS 124. The STATUS alone does
    # not say whether the command was KILLED or merely STOPPED -- and
    # those are different: a command that stopped on the stop signal leaves
    # its tree to the SCOPE. So the WITNESS says which one it was: a child
    # that was still alive at the middle of the grace had not stopped yet,
    # so the escalation came for it. A child that was gone had stopped, and
    # a host that cannot be watched at all never claims an escalation.
    "    if code == 124 and witness:\n"
    "        hard = True\n"
    "if hard and fired:\n"
    "    try:\n"
    "        os.killpg(pid, signal.SIGKILL)\n"
    "    except OSError:\n"
    "        pass\n"
    # THE DEATH IS REPORTED AS IT WAS: a signal is raised on the parent,
    # so the caller sees the same death it saw when the script replaced
    # itself with the host's `timeout`; an exit code is the exit code.
    "if signalled:\n"
    "    sig = os.WTERMSIG(status)\n"
    # SIGKILL cannot be caught, so its disposition cannot be set: it is
    # already the default one.
    "    if sig != signal.SIGKILL:\n"
    "        signal.signal(sig, signal.SIG_DFL)\n"
    "    os.kill(os.getpid(), sig)\n"
    "    os._exit(128 + sig)\n"
    "os._exit(os.WEXITSTATUS(status))\n"
)

def _can_bound(budget: float) -> bool | None:
    """Whether this host's `timeout` can bound a command the way the bound needs.

    THE CHECK IS A CAPABILITY, NOT A FILE. A `timeout` that IS there is not
    enough: the bound needs the GNU semantics — the stop, the kill and the
    `--kill-after` that makes the escalation — and a `timeout` of another
    family (busybox, a toy) has neither. So the host is ASKED: the tool has to
    say it is coreutils', and it has to run a command with the options the
    bound uses.

    AND THE ASK IS GIVEN A BUDGET. The two questions are asked with what is
    LEFT of `budget`, and the answer is `None` when the host could not be
    asked in time: that is neither a yes nor a no, it is a host that was NOT
    asked — and the caller treats it as a host that cannot bound.
    """
    if not all(
        os.path.exists(tool) and os.access(tool, os.X_OK)
        for tool in (TIMEOUT, BOUND_PYTHON)
    ):
        return False
    end = time.monotonic() + budget

    def ask(argv: list[str]):
        """One question to the host, with what is left of the budget."""
        remaining = end - time.monotonic()
        if remaining <= 0:
            return None
        try:
            return subprocess.run(argv, capture_output=True, text=True, timeout=remaining)
        except subprocess.TimeoutExpired:
            return None

    try:
        version = ask([TIMEOUT, "--version"])
    except OSError:
        # The tool could not be RUN at all: this host has no usable
        # `timeout`, and that is an answer, not a question that went
        # unanswered.
        return False
    if version is None:
        # The host did not answer in time: it is not a host that cannot
        # bound, it is a host that was NOT ASKED — and it is not
        # remembered, so the next question may ask it again.
        return None
    if version.returncode != 0 or "coreutils" not in version.stdout:
        return False
    try:
        probe = ask([TIMEOUT, f"--kill-after={MANAGER_KILL_AFTER}", "10", "true"])
    except OSError:
        return False
    if probe is None:
        # NOT ANSWERED IN TIME — the same as above: not remembered, and the
        # caller treats it as a host it cannot ask.
        return None
    return probe.returncode == 0


#: What the host answered when it was asked whether it can bound a command —
#: and NOTHING until it was asked. `None` means "not asked yet".
_CAPABILITY: bool | None = None


def can_bound(budget: float) -> bool:
    """Whether this host can BOUND a command: the GNU coreutils `timeout`
    the bound needs, and the python that reads the clock the bound is
    written in.

    THE HOST IS ASKED WHEN IT IS NEEDED, NOT WHEN THE MODULE IS READ. A
    command that only asks the manager what it can see does not need a
    bound, and importing this module must not run anything: the probe asks
    the host two questions with two processes, and a CLI that only prints a
    report must not pay for them. So the answer is asked the first time a
    bound is wanted, and KEPT: the host does not change its tools while the
    tool runs.

    THE PROBE IS GIVEN THE CALLER'S BUDGET. The probe runs two commands,
    and they are given what is LEFT of the caller's deadline: a probe that
    spends the whole budget on the question it was to enable is a worse
    answer than no answer at all. So a host that cannot be asked in time is
    a host that CANNOT BOUND — the answer is `False`, nothing is sent, and
    the operation is `unknown`.

    A host that cannot bound cannot be trusted with a bound: the hard stop
    is REFUSED there, predictably, and BEFORE anything is sent.
    """
    global _CAPABILITY
    if _CAPABILITY is None:
        if budget <= 0:
            return False
        answer = _can_bound(budget)
        if answer is not None:
            # A host that ANSWERED is remembered; a host that could not be
            # asked in time is not — it may answer the next question, with
            # a budget of its own.
            _CAPABILITY = answer
        return bool(answer)
    return _CAPABILITY


class BoundRefused(Exception):
    """A command that could not be given a bound, so it is not run at all.

    IT FAILS CLOSED. A function that promises bounded execution must not
    answer with an unbounded command: a caller that asked for a bound and
    got a plain one back would be running a destructive command with no
    bound at all, and would not know it.
    """


def bounded_argv(argv: Sequence[str], deadline: int) -> list[str]:
    """The argv of a command that cannot outlive the deadline it was given.

    THE COMMAND IS BOUNDED FROM THE INSIDE. The question is asked inside the
    transition into the agent, and the process that answers it runs as the
    AGENT — and the developer cannot signal it. So the bound has to be given
    to the command itself: it is told to stop (SIGTERM) and then killed
    (SIGKILL) BEFORE the caller's deadline is spent, and the caller's own
    timeout is the last resort, not the plan.

    THE DEADLINE IS ABSOLUTE, AND IT IS IN THE CALLER'S OWN CLOCK. `deadline`
    is the moment the command must be dead by, in nanoseconds of
    CLOCK_MONOTONIC — the machine-wide clock `time.monotonic()` reads, so the
    command inside the transition reads the SAME numbers and the deadline is
    not translated into another clock and back. It is the SAME moment the
    caller's deadline falls on, not a duration that starts when the
    transition is done: whatever the transition costs is spent inside the
    deadline, instead of being guessed at before the command is even
    started.

    A HOST THAT CANNOT BOUND SAYS SO. There is no plain argv to fall back
    on: a command that was promised a bound and cannot have one is refused
    (`BoundRefused`), because an unbounded command under the name of a
    bounded one is worse than no command.
    """
    remaining = (deadline - time.monotonic_ns()) / 1e9
    if not can_bound(remaining):
        raise BoundRefused(f"this host cannot bound the command with {TIMEOUT}")
    return [BOUND_PYTHON, "-c", BOUND_SCRIPT, str(deadline), *argv]


def manager_argv(
    uid: int,
    agent_user: str,
    argv: Sequence[str],
) -> list[str]:
    """The argv that asks the AGENT's own user manager, from the developer's side.

    A manager answers ONE user, so the question has to be asked INSIDE the
    transition into that user: `sudo --user=<agent> -- env -i
    XDG_RUNTIME_DIR=/run/user/<uid> systemctl --user ...`. The runtime
    directory is where that manager's bus is, and `env -i` keeps the caller's
    environment out of the question.

    THE TRANSITION IS BUILT HERE, AND NOTHING ELSE. The bound is not part of
    it: the bound belongs to the COMMAND, and the command is what the
    transition carries — so the caller builds the command (bounded or not)
    and hands it over. One question, one place: there is no second way to
    ask the manager, and no way to tell a bounded question from an unbounded
    one by looking at the arguments afterwards.
    """
    return [
        "sudo", "--non-interactive", f"--user={agent_user}", "--",
        SUDO_COMMAND, "-i",
        f"XDG_RUNTIME_DIR={agent_runtime_dir(uid)}",
        *argv,
    ]



def _properties(out: str) -> dict[str, str]:
    """The properties systemd answered with, by name."""
    properties: dict[str, str] = {}
    for line in out.splitlines():
        name, _, value = line.partition("=")
        properties[name.strip()] = value.strip()
    return properties


def parse_state(rc: int, out: str, existed: bool = False) -> str:
    """What the manager's answer means: running, stopped, or unknown.

    ONE RULE, AND THE KERNEL IS THE WITNESS. A scope that exists and holds
    processes is RUNNING; a scope that exists and holds none is STOPPED; and
    a scope that does not exist is answered by whether it EVER existed —
    `existed` is the journal's answer, and only the journal can give it.

    The scope is CREATED DURING the launch — MEASURED on this host: 0.77 s
    between the start of the launch and the scope's existence — so a scope
    that is not there may be one that has not been created yet. The manager
    cannot tell those apart: it answers `LoadState=not-found` for both, and
    a session that has not started yet is not a session that is GONE. So a
    missing scope is STOPPED only when the journal remembers it, and
    UNKNOWN when the journal does not — unknown is never `stopped`.

    A CONTRADICTION IS UNKNOWN, TOO. A unit that claims to be `active` while
    its cgroup holds nothing is a unit whose answer cannot be believed, and
    a belief that cannot be believed is not a proof of anything.

    `TasksCurrent` IS REQUIRED, NOT OPTIONAL. It is the property that
    decides, so an answer without it is an answer that could not be read —
    and a missing required property means UNKNOWN, never `stopped`.

    ONLY `not-found` IS THE JOURNAL'S BUSINESS. The journal remembers whether
    a scope EVER existed, and that is the only question a missing scope
    raises. Any OTHER load state — `error`, `bad-setting`, `masked` — says
    the unit is BROKEN, not that it is finished: a scope that failed to load
    was never a running session, and calling it stopped would report a
    cleanup that nobody asked for. And an answer with no `LoadState` at all
    is an answer that could not be read, so it is `unknown` like any other.
    """
    if rc != 0:
        return STATE_UNKNOWN
    properties = _properties(out)
    load_state = properties.get("LoadState")
    if load_state == "not-found":
        return STATE_STOPPED if existed else STATE_UNKNOWN
    if load_state != "loaded":
        return STATE_UNKNOWN
    active = properties.get("ActiveState")
    tasks = properties.get("TasksCurrent")
    if tasks is not None and tasks.isdigit():
        if int(tasks) > 0:
            return STATE_RUNNING
        if active in ("inactive", "failed"):
            return STATE_STOPPED
        return STATE_UNKNOWN
    # NO TASKS, NO PROOF. `TasksCurrent` is the property that decides, and an
    # answer without it is an answer that could not be read: "the cgroup is
    # empty" is not the same claim as "the unit is inactive AND its cgroup
    # holds nothing", and a half-answer is not evidence of a stopped scope.
    # So the answer is UNKNOWN, and unknown is never `stopped`.
    return STATE_UNKNOWN


class Scopes:
    """The lifecycle of a launched session, asked through the AGENT's manager.

    The scope is the unit that holds the session's whole process tree, so it
    is also the authority on whether that tree is still there. Two questions
    are asked of it: is the session still running, and may it be stopped.

    THE HANDLE IS A SESSION ID. `run` puts the session in the scope
    `agent-session-<id>.scope`, and the id is minted by the launcher and is
    practically unique — a pid is a name the kernel hands out again, and a
    handle that can come to mean another session is a handle that can stop
    another session.

    THE SCOPE IS ASKED THROUGH THE AGENT'S MANAGER, AND ONLY THERE. A manager
    belongs to ONE user and answers that user and nobody else, so the question
    is asked from inside the transition into the agent — the same transition
    the launch itself performs.

    NO PROPERTY IS PASSED IN. The caller names a session, never a unit
    property, a manager or a limit: a stop that could set a limit, or widen a
    scope, would be a way to change the policy the launch promised.
    """

    def __init__(self, agent_user: str, accounts: SystemAccounts, runner: Runner):
        self.agent_user = agent_user
        self.accounts = accounts
        self.runner = runner

    def unit(self, session: SessionId) -> str:
        """The scope this session runs in."""
        return unit_name(session)

    def _uid(self) -> int:
        entry = self.accounts.passwd(self.agent_user)
        if entry is None:
            raise AgentAccountError(
                f"the {self.agent_user} account is not on this host, so its sessions have no "
                "scope to ask about — run `apply` first"
            )
        return entry.uid

    def _ask(
        self,
        argv: Sequence[str],
        deadline: float | None = None,
        destructive: bool = False,
    ) -> Result:
        """Ask the agent's own user manager, from the developer's side.

        A DEADLINE, when the caller has one, is the caller's: the question
        is given up on when the deadline is spent, and a question that ran
        out of time is a question that was NOT ANSWERED — so it is
        reported as the failure it is, and never as a state.

        THE QUESTION IS ASKED BOUNDED OR UNBOUNDED, AND THE CALLER SAYS
        WHICH. A question with no deadline is asked as it always was. A
        question with a deadline is asked BOUNDED: the command runs as the
        agent, and the developer cannot signal it — so the bound is given to
        the command itself, by the ABSOLUTE deadline the caller was given:
        the time the transition spent is spent inside that deadline, and not
        guessed at before the command is even started. The caller's own
        timeout is the last resort, not the plan.

        THE QUESTIONS THAT MERELY LOOK ARE BOUNDED THE SAME WAY. They change
        nothing, so a command that outlived the caller's timeout would harm
        nothing either — but a command that outlives it while holding the
        pipes open would hold the TOOL with it, and the tool must not wait
        for a question that ran out of time. So every question that has a
        deadline is bounded inside the transition.

        A QUESTION THAT CANNOT BE BOUNDED IS NOT ASKED AT ALL. The bound is
        what makes the question safe: the command that answers it runs as
        the AGENT, and nobody on this side can signal it — so a question
        that is asked without a bound is a question this side cannot stop,
        and the caller's own timeout would only end the WAITING for it, not
        the command. So a host that cannot bound a question is not asked it:
        the answer is `unknown`, which is never `stopped`.

        THE ASK IS INSIDE THE DEADLINE. Whether the host can bound is a
        question the host has to answer, and it is asked with what is LEFT
        of the deadline: a probe that spends the whole budget on the
        question it was to enable is a worse answer than no answer. So what
        is left of the deadline is read AGAIN after the probe, and the bound
        is written in what is left of it.

        A DESTRUCTIVE QUESTION IS REFUSED WHEN THERE IS NO ROOM FOR A BOUND.
        A question that asks the manager to CHANGE something (the kill)
        must not outlive the deadline, and nobody on this side of the
        transition can stop it: so when what is left of the deadline cannot
        hold a bound worth giving — the command has to be told to stop and to
        die inside it — the question is NOT asked at all. A destructive
        command that nobody confirmed is worse than no command. A question
        that merely LOOKS is asked anyway: it changes nothing, and the only
        thing it may cost is the wait.

        WITHOUT a deadline the question is asked as it always was — the
        `--stop` path and the plain report keep their own timing.
        """
        uid = self._uid()
        if deadline is None:
            if destructive:
                # A DESTRUCTIVE QUESTION WITHOUT A DEADLINE IS NOT ASKED. It
                # would be a command nobody here can hold to anything, and a
                # signal nobody confirmed is worse than no signal.
                return Result(124, "", "the destructive question has no deadline")
            # NO DEADLINE, NO BOUND: the question is asked as it always was.
            return self.runner.capture(*manager_argv(uid, self.agent_user, argv))
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            # The budget is spent: the question is NOT asked at all, and
            # an unasked question is answered by nobody.
            return Result(124, "", "the deadline is spent")
        if not can_bound(remaining):
            # This question CANNOT be given a bound: the command that
            # answers it would run as the agent with nobody here able
            # to stop it, and the caller's timeout would only end the
            # waiting for it. So it is NOT asked — an unbounded question
            # is not a question this side can hold to its deadline.
            #
            # THE PROBE IS GIVEN WHAT IS LEFT OF THE BUDGET: asking the
            # host may not take more than the question it was to enable.
            return Result(124, "", "the question cannot be bounded")
        # AND THE PROBE SPENT PART OF THE BUDGET, so what is left of it is
        # read AGAIN: the bound is written in the caller's deadline, and
        # nothing may be spent outside it.
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return Result(124, "", "the deadline is spent")
        if destructive and remaining < MANAGER_MIN_REMAINING:
            # There is no room for a bound: the command would have to be
            # told to stop and to die inside what is left, and what is
            # left is not enough for that. So it is NOT asked — a
            # destructive command that outlives the deadline is a signal
            # nobody confirmed.
            return Result(124, "", "the question cannot be bounded")
        # THE BOUND IS THE CALLER'S DEADLINE, IN ABSOLUTE TIME. The command
        # inside the transition reads the same clock and works out what is
        # left of it for itself — so the transition is INSIDE the deadline
        # instead of being a guess about a cost nobody can bound from here.
        # THE DEADLINE IS IN THE CLOCK THE COMMAND READS. CLOCK_MONOTONIC
        # is the machine's own monotonic clock: every process on the
        # machine reads the same numbers and the clock never steps. The
        # wall clock would not do — it can jump, and a jump between this
        # reading and the command's reading would move the deadline the
        # command sees and not the one the caller waits for.
        inner = time.monotonic_ns() + int(remaining * 1e9) - int(MANAGER_BOUND_MARGIN * 1e9)
        try:
            command = bounded_argv(argv, inner)
        except BoundRefused as error:
            # The question could not be given a bound: so it is NOT asked.
            return Result(124, "", str(error))
        return self.runner.capture(*manager_argv(uid, self.agent_user, command), timeout=remaining)

    def _existed(self, unit: str, deadline: float | None = None) -> bool:
        """Whether the AGENT's journal remembers this scope.

        The scope is created during the launch, so a scope that is not there
        may be one that has not been created yet — and the manager cannot tell
        the two apart. The journal can: it remembers the scope that was
        started, and it remembers nothing about a name that never was.
        """
        result = self._ask(scope_journal_argv(unit), deadline)
        return result.rc == 0 and bool(result.out.strip())

    def state(self, session: SessionId, deadline: float | None = None) -> str:
        """Whether the session is still running: running, stopped, or unknown.

        A DEADLINE, when the caller has one, bounds the questions this
        asks: the scope, and — for a scope that is not there — the journal
        that says whether it ever was. A question that ran out of time
        establishes NOTHING, so it is `unknown`: never `stopped`.
        """
        return self._state(session, deadline)

    def _state(
        self,
        session: SessionId,
        deadline: float | None,
        existed: bool | None = None,
    ) -> str:
        """The state of the session, with WHAT IS ALREADY KNOWN about it.

        `existed` says whether the scope is known to have existed:
        `True` when the caller has seen it, `False` when it never was, and
        `None` when nobody knows — and only then is the journal asked.

        THE JOURNAL IS A LAST RESORT, NOT A STEP. It answers for a scope
        that was never seen: the manager cannot tell a scope that is gone
        from one that was never created. A scope the caller SAW is not
        that case, and asking the journal about it would make the answer
        depend on a second source that may not answer at all.
        """
        unit = self.unit(session)
        result = self._ask(scope_show_argv(unit), deadline)
        if result.rc != 0:
            return STATE_UNKNOWN
        # The journal is asked about a scope that is NOT THERE, and only
        # about a scope that is not there because it was never loaded:
        # `not-found` is the one load state that says "there is no unit".
        gone = _properties(result.out).get("LoadState") == "not-found"
        if gone and existed is None:
            existed = self._existed(unit, deadline)
        return parse_state(result.rc, result.out, existed=bool(existed))

    def stop(self, session: SessionId) -> str:
        """Stop the session's scope, and report the state AFTER the stop.

        ONLY THE STATE AFTER THE STOP IS EVIDENCE. The stop's own answer is
        not the answer, and neither is the state BEFORE it: a scope that held
        the workload a moment ago says nothing about the tree that is there
        now, and a "before" that was never checked again is a memory, not a
        proof. So the scope is asked ONCE — after the stop — and that answer
        is what is reported, `unknown` included.

        `unknown` IS NEVER `stopped`. A manager that could not be asked has
        confirmed nothing, and a cleanup that could not be confirmed is not a
        cleanup: the caller gets `unknown` and the exit code that says so.
        """
        unit = self.unit(session)
        self._ask(scope_stop_argv(unit))
        return self.state(session)

    def kill(self, session: SessionId, timeout: float = KILL_SETTLE_SECONDS) -> str:
        """Kill the session's scope outright, and report the state AFTER.

        THE SAME RULE AS THE STOP, AND THE SAME ONE WORD. The kill's own
        exit code is not the answer — a scope that was killed answers "0",
        and a scope that could not be killed answers something else — so
        only the state AFTER the kill is evidence, and `unknown` is never
        `stopped`. A kill that could not be confirmed is not a cleanup.

        THE STATE BEFORE THE KILL DECIDES WHETHER THERE IS ANYTHING TO
        KILL. A scope that holds no processes is ALREADY STOPPED, and a
        signal to it is a signal to nothing: so the scope is asked first,
        and a scope that is already stopped is reported as it is, WITHOUT a
        kill that could only fail. A scope that holds a tree is killed, and
        a scope whose state cannot be read is killed CONSERVATIVELY — but
        never reported as cleaned up without a confirmation that comes
        AFTER the kill.

        A SCOPE THAT WAS SEEN IS A SCOPE THAT EXISTED. `running` before the
        kill is the manager's own answer that the unit was there and held a
        tree, and that proof is carried into the question AFTER the kill:
        so a scope the manager has let go of afterwards is GONE, and the
        journal — which answers for a scope nobody SAW — is not asked. A
        state that could not be read is no such proof, so it keeps asking.

        A KILL THAT FAILED IS A FAILED OPERATION. An unsuccessful signal
        proves nothing: not that the tree is gone, and not that it is
        still there. So a kill that failed is `unknown` — even when the
        scope happens to be gone afterwards, and even when the scope was
        already gone BEFORE the kill (a scope the journal does not
        remember is `unknown`, not `stopped`).

        THE KILL IS NOT FINISHED WHEN THE COMMAND RETURNS. `systemctl
        kill` sends the signal and returns; it does not wait for the
        signalled processes to die, so the state asked right after it can
        still see a tree that is on its way out. The state is therefore
        asked until it says `stopped` (or `unknown`), and a tree that is
        still there when the wait is spent stays `running`: a failure, and
        never a cleanup.

        REPEATING IT IS SAFE. The kill names a scope, not a process, and a
        scope that is already stopped is not signalled at all — so a second
        `--kill` on a session that is already over reports the same thing
        the first one did.
        """
        unit = self.unit(session)
        # The manager gets a DEADLINE: the question before the kill and the
        # kill itself SHARE this one budget, so a question that never comes
        # back cannot hold the verb FOREVER.
        deadline = time.monotonic() + KILL_COMMAND_SECONDS
        # WAS THERE ANYTHING TO KILL? The scope is asked BEFORE the kill,
        # so the question is about the scope as it WAS. The answer is read
        # with the ONE rule the plain report uses: a scope that holds no
        # processes is stopped, a scope that holds a tree is running, and
        # an answer that cannot be read is unknown.
        before = self.state(session, deadline)
        if before == STATE_STOPPED:
            # NOTHING TO KILL: the scope holds no processes, so a signal
            # to it could only fail — and a failed signal is a failed
            # operation. The operation is not started at all.
            return STATE_STOPPED
        # A SCOPE THAT WAS SEEN IS A SCOPE THAT EXISTED. `running` is the
        # manager's own answer that the unit was there and held processes:
        # that is a proof of existence, and it is carried into the question
        # AFTER the kill. So a scope the manager has let go of afterwards is
        # GONE, and the journal is not asked about it: the journal is what
        # answers for a scope nobody SAW. A state that could not be read is
        # not such a proof, so it keeps asking.
        existed = True if before == STATE_RUNNING else None
        # The kill is a BOUNDED question: it must not outlive the deadline,
        # and nobody on this side of the transition can stop it.
        result = self._ask(scope_kill_argv(unit), deadline, destructive=True)
        if result.rc != 0:
            # The signal FAILED: nothing was proved, so nothing is
            # reported but the truth — not even when the scope happens to
            # be gone afterwards.
            return STATE_UNKNOWN
        return self._settled_state(session, timeout, existed=existed)

    def _settled_state(
        self,
        session: SessionId,
        timeout: float,
        existed: bool | None = None,
    ) -> str:
        """The state AFTER the kill, once the tree has had its moment to go.

        The kill is confirmed by the state, and the state can be asked while
        the tree is still leaving. `unknown` is returned as it is — a
        manager that cannot be asked is not asked again — and a tree that is
        still there when the wait is spent is `running`.

        `existed` is WHAT IS ALREADY KNOWN about the scope: the proof the
        caller carries over from the question before the kill. A scope that
        was seen is a scope that existed, so the journal is not asked about
        it again — and a scope nobody saw keeps asking.

        EVERY QUESTION GETS WHAT IS LEFT OF THE WAIT. The state is asked
        through the same DEADLINE the wait is measured in, so no question
        can outlive the budget it was given — and a question that ran out
        of time is a question that was NOT ANSWERED, which is `unknown`
        and never `stopped`.

        THE LAST THING THAT WAS SEEN STANDS. When the wait is spent the
        tree is not asked again, and what was seen when the budget ran
        out is what is reported: a tree that was there is `running`, and
        never a cleanup that nobody proved.
        """
        deadline = time.monotonic() + timeout
        state = STATE_UNKNOWN
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                # The wait is spent: the tree is not asked again, and the
                # last thing that was SEEN is what is reported.
                return state
            state = self._state(session, deadline, existed)
            if state != STATE_RUNNING:
                return state
            time.sleep(min(KILL_POLL_SECONDS, remaining))
