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
        --unit=agent-session-<pid> -p CPUQuota=50% -p MemoryMax=1G -- \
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
import sys
from collections.abc import Sequence
from decimal import Decimal
from pathlib import Path

from .accounts import SystemAccounts
from .config import QUOTA_PERIOD_US, SUDO_COMMAND, Config, systemd_size_bytes
from .errors import AgentAccountError
from .runner import Result, Runner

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

    The three properties are the whole answer, and each one is asked for by
    name: `LoadState=not-found` means the unit is GONE, `ActiveState` says
    whether it still holds a tree, and `ControlGroup` is empty exactly when
    the kernel has no cgroup for it any more.
    """
    return [
        SYSTEMCTL, "--user", "show", scope_name(unit),
        "--property=LoadState", "--property=ActiveState", "--property=ControlGroup",
    ]


def scope_stop_argv(unit: str) -> list[str]:
    """The `systemctl` arguments that stop the scope — and with it the tree.

    A scope is stopped as a UNIT: systemd signals every process in the
    scope's cgroup, so a descendant that made a new POSIX session of its own
    is still in that cgroup and still dies. The cgroup is the tree; the
    POSIX session is not.
    """
    return [SYSTEMCTL, "--user", "stop", scope_name(unit)]


def manager_argv(uid: int, agent_user: str, argv: Sequence[str]) -> list[str]:
    """The argv that asks the AGENT's own user manager, from the developer's side.

    A manager answers ONE user, so the question has to be asked INSIDE the
    transition into that user: `sudo --user=<agent> -- env -i
    XDG_RUNTIME_DIR=/run/user/<uid> systemctl --user ...`. The runtime
    directory is where that manager's bus is, and `env -i` keeps the caller's
    environment out of the question.
    """
    return [
        "sudo", "--non-interactive", f"--user={agent_user}", "--",
        SUDO_COMMAND, "-i",
        f"XDG_RUNTIME_DIR={agent_runtime_dir(uid)}",
        *argv,
    ]


def parse_state(rc: int, out: str, alive: bool = False) -> str:
    """What the manager's answer means: running, stopped, or unknown.

    `not-found` is a STOPPED answer and not a missing one: the unit is gone,
    so nothing of that session is running. An answer that could not be
    obtained at all — the manager unreachable, the transition refused — is
    UNKNOWN, and unknown is never `stopped`.

    EXCEPT WHILE THE HANDLE IS STILL ALIVE: the scope is created during the
    launch, so there is a moment when the launch is running and its scope has
    not been created yet — MEASURED on this host: 0.77 s between the start of
    the launch and the scope's existence. A scope that is not there yet is not
    a session that is GONE, so it is UNKNOWN while the handle lives, and a
    client that asks again is told the truth.
    """
    if rc != 0:
        return STATE_UNKNOWN
    properties: dict[str, str] = {}
    for line in out.splitlines():
        name, _, value = line.partition("=")
        properties[name.strip()] = value.strip()
    if properties.get("LoadState") == "not-found":
        return STATE_UNKNOWN if alive else STATE_STOPPED
    active = properties.get("ActiveState")
    if active in ("inactive", "failed"):
        return STATE_STOPPED
    if active in ("active", "activating", "deactivating", "reloading"):
        return STATE_RUNNING
    return STATE_UNKNOWN


class Scopes:
    """The lifecycle of a launched session, asked through the AGENT's manager.

    The scope is the unit that holds the session's whole process tree, so it
    is also the authority on whether that tree is still there. Two questions
    are asked of it: is the session still running, and may it be stopped.

    THE HANDLE IS THE PID OF THE LAUNCH. `run` puts the session in the scope
    `agent-session-<pid>.scope`, where the pid is the process the caller
    spawned — the one that becomes `sudo`, then the namespace, then the
    agent's command. The caller knows that pid already: it is the child it
    started.

    NO PROPERTY IS PASSED IN. The caller names a session, never a unit
    property, a manager or a limit: a stop that could set a limit, or widen a
    scope, would be a way to change the policy the launch promised.
    """

    def __init__(self, cfg: Config, accounts: SystemAccounts, runner: Runner):
        self.cfg = cfg
        self.accounts = accounts
        self.runner = runner

    def unit(self, pid: int) -> str:
        """The scope a launch with this pid runs in."""
        if pid <= 0:
            raise AgentAccountError(f"{pid} is not a process id, so it names no session")
        return unit_name(pid)

    def _uid(self) -> int:
        entry = self.accounts.passwd(self.cfg.agent_user)
        if entry is None:
            raise AgentAccountError(
                f"the {self.cfg.agent_user} account is not on this host, so its sessions have no "
                "scope to ask about — run `apply` first"
            )
        return entry.uid

    def _ask(self, argv: Sequence[str]) -> Result:
        """Ask the agent's own user manager, from the developer's side."""
        return self.runner.capture(*manager_argv(self._uid(), self.cfg.agent_user, argv))

    def _alive(self, pid: int) -> bool:
        """Whether the HANDLE is still a process.

        The handle is the pid of the launch, and the launch is the process that
        creates the scope: while it lives, a scope that is not there yet is a
        session that has not reached its scope — not one that is gone.
        """
        return Path(f"/proc/{pid}").is_dir()

    def state(self, pid: int) -> str:
        """Whether the session is still running: running, stopped, or unknown."""
        result = self._ask(scope_show_argv(self.unit(pid)))
        return parse_state(result.rc, result.out, alive=self._alive(pid))

    def stop(self, pid: int) -> str:
        """Stop the session's scope, and report what the manager says after.

        The stop's OWN answer is not the answer: the question that matters is
        whether the tree is gone, and that is asked again afterwards. A stop
        that failed leaves the scope running, and the report says so.
        """
        self._ask(scope_stop_argv(self.unit(pid)))
        return self.state(pid)
