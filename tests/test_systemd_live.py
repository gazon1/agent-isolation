#!/usr/bin/env python3
"""The scope, on a REAL systemd — the opt-in half of the systemd suite.

`tests/test_systemd.py` proves the ARGUMENTS are right and the verdict logic
reads the answer correctly, with the kernel faked. It cannot prove that the
host's own systemd accepts those arguments, that a user manager hands out a
scope, and that the cgroup files come back with the values the properties
asked for. Those are claims about the host, and a claim about the host is only
worth anything when it was measured on the host.

So this suite creates a real transient scope, reads the kernel's own control
files back from INSIDE it, and compares them with what was declared. It is
opt-in, like the container and VM suites, because it needs a user manager and
it puts a real transient unit on the developer's manager:

    AGENT_ISOLATION_SYSTEMD_TEST=1 pytest tests/test_systemd_live.py -v

WHAT IT PROVES

* `systemd-run --user --scope` is accepted by this host's systemd, with the
  properties this tool declares;
* the cgroup files inside the scope hold what the declaration asked for —
  `cpu.max`, `memory.high`, `memory.max`, `pids.max`;
* the unit really is a SCOPE (`.scope`), so `systemctl --user stop` names it
  the way the launch tells the operator to name it;
* the scope is GONE once its command exits — a scope that outlived its
  command would leave the developer's manager full of dead units.

The cgroup-file assertions read the UNIFIED hierarchy's control files, so on
a host that runs the legacy (v1) controllers — or a hybrid of the two — they
are skipped with the reason. The tool answers `UNVERIFIED` on such a host
instead of claiming the limits are unenforced, and the suite must not fail
exactly where the tool is being honest.

WHAT IT DOES NOT PROVE

That the agent's own session is capped: that needs the `sudo` transition and
the namespace, and it is covered by the launcher suite. This is about the
scope and the cgroup, on their own.
"""

import contextlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_isolation import systemd
from agent_isolation.cli import cli
from agent_isolation.policy import HostLimits
from agent_isolation.systemd import CONTROL_FILES, expected_value, probe_command, scope_argv
from support.proc import run_command

#: This suite needs a real host and a real user manager, and it is opt-in by
#: an environment variable.
pytestmark = [pytest.mark.integration]

OPT_IN = 'AGENT_ISOLATION_SYSTEMD_TEST'

#: The account the agent runs as. The suite needs a real one: the whole point
#: of the production path is the transition INTO another uid, and a fake uid
#: has no user manager and no cgroup of its own.
AGENT_USER = os.environ.get('AGENT_ISOLATION_LIVE_AGENT', 'agent')


#: The properties this suite declares, and the values the kernel must report
#: for them. These are the same spellings the host policy uses.
PROPERTIES = (
    ('CPUQuota', '50%'),
    ('MemoryHigh', '512M'),
    ('MemoryMax', '1G'),
    # The swap cap the POLICY derives, and it is here because the whole point
    # of a memory cap is that a session cannot swap past it: MEASURED on this
    # host (systemd 259), `MemoryMax` on its own leaves `memory.swap.max` = `max`.
    ('MemorySwapMax', '0'),
    ('TasksMax', '64'),
)


def _agent_account():
    """The agent's account on this host, or None."""
    try:
        import pwd
    except ImportError:  # pragma: no cover - posix only
        return None
    try:
        return pwd.getpwnam(AGENT_USER)
    except KeyError:
        return None


def _skip_reason() -> str:
    """Why this suite should skip, or "" when it was asked for and can run."""
    if os.environ.get(OPT_IN) not in ('1', 'true', 'yes'):
        return f'set {OPT_IN}=1 to run the live systemd suite (needs a user manager)'
    if not systemd.systemd_run_available():
        return 'systemd-run is not installed'
    account = _agent_account()
    if account is None:
        return f'this host has no {AGENT_USER} account to transition into'
    if not systemd.scope_reachable(account.pw_uid):
        return f"the {AGENT_USER} account has no systemd user manager to hold the scope in"
    return ''


#: Why the suite skips, or "" when it was asked for and can run. Computed once,
#: at import: the manager does not appear or disappear mid-run.
SKIP_REASON = _skip_reason()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(bool(SKIP_REASON), reason=SKIP_REASON or 'live systemd suite'),
]


def _run(argv):
    """Run ARGV and return the completed process."""
    return run_command(argv, check=False)


def _bound_skip_reason() -> str:
    """Why the hard stop cannot run here, or an empty string when it can.

    The kill is only sent when the command that carries it can be BOUNDED
    from inside the transition into the agent - a host without a usable
    `timeout` cannot do that, and the tool refuses to send a signal it
    cannot bound. So the live hard stop cannot run there either.
    """
    if not systemd.can_bound(5.0):
        return f'this host has no usable {systemd.TIMEOUT} to bound the kill with'
    return ''


def _kernel_hierarchy() -> str:
    """Which cgroup hierarchy this host runs in, read from the KERNEL.

    The answer comes from `/proc/self/cgroup`, which lists the controllers this
    process belongs to: a line `0::<path>` is the unified (v2) hierarchy, and
    the other lines are the legacy (v1) controllers. A host with ONLY the
    `0::` line is `unified`; a host with no such line is `legacy`; a host with
    both is `hybrid`.

    This is the same classification the probe makes — it is stated here in the
    test rather than imported, because the point of the live suite is to
    compare the tool's answer with the KERNEL's, and a test that reuses the
    tool's own helper would agree with it by construction.
    """
    try:
        with open('/proc/self/cgroup') as held:
            lines = held.read().strip().splitlines()
    except OSError:
        return 'unknown'
    unified = [line for line in lines if line.startswith('0::')]
    if not unified:
        return 'legacy'
    if len(lines) == 1:
        return 'unified'
    return 'hybrid'


#: Why the v2-only assertions do not apply to this host, or "" when they do.
#:
#: The unified hierarchy's control files (`cpu.max`, `memory.high`,
#: `memory.max`, `pids.max`) do not exist on a host that runs the legacy
#: controllers — or on a hybrid host, where systemd enforces the limits
#: through the v1 controllers and the v2 files are absent. The tool answers
#: `UNVERIFIED` there on purpose; a live test that demanded the v2 files
#: would fail on exactly the hosts where the tool is being honest.
def _not_unified_reason() -> str:
    hierarchy = _kernel_hierarchy()
    if hierarchy == 'unified':
        return ''
    return f'this host runs the {hierarchy} cgroup hierarchy, which has no unified control files'


class TestARealScope:
    """A scope created on this host, and the kernel's own answer about it."""

    def test_the_declared_limits_are_what_the_cgroup_holds(self):
        """The declaration is a request; the cgroup file is the answer.

        The unified hierarchy's control files are the ones that can hold the
        answer. On a host that runs the legacy controllers — or a hybrid of the
        two — systemd enforces the limits through the v1 controllers and the v2
        files are not there; the tool says `UNVERIFIED` there, so this test
        does not apply either.
        """
        reason = _not_unified_reason()
        if reason:
            pytest.skip(reason)
        unit = f'agent-live-{os.getpid()}'
        result = _run(scope_argv(unit, PROPERTIES, probe_command()))
        assert result.returncode == 0, f'{result.stdout}{result.stderr}'
        observed = json.loads(result.stdout.strip().splitlines()[-1])
        for name, value in PROPERTIES:
            control = CONTROL_FILES[name]
            assert observed.get(control) == expected_value(name, value), (
                f'{control} is {observed.get(control)!r}, not {expected_value(name, value)!r}'
            )

    def test_the_policys_own_properties_are_the_ones_the_kernel_applies(self):
        """The properties come from `HostLimits`, not from this suite's list.

        `PROPERTIES` above is a hand-written declaration; the limits an agent
        session really runs under are built by the POLICY. This asks the kernel
        about THAT list, so a property the policy gains (or loses) is measured
        on a real scope instead of only in a unit test — which is how the swap
        cap was found missing.
        """
        reason = _not_unified_reason()
        if reason:
            pytest.skip(reason)
        declared = HostLimits(cpu_quota='50%', memory_high='512M', memory_max='1G', tasks_max=64)
        unit = f'agent-live-{os.getpid()}-policy'
        result = _run(scope_argv(unit, declared.systemd_properties(), probe_command()))
        assert result.returncode == 0, f'{result.stdout}{result.stderr}'
        observed = json.loads(result.stdout.strip().splitlines()[-1])
        for name, value in declared.systemd_properties():
            control = CONTROL_FILES[name]
            assert observed.get(control) == expected_value(name, value), (
                f'{control} is {observed.get(control)!r}, not {expected_value(name, value)!r}'
            )

    def test_the_probe_says_which_hierarchy_it_ran_in(self):
        """The probe reads the UNIFIED hierarchy's files, so it has to say
        which hierarchy it ran in — otherwise a host on the v1 controllers is
        reported as a host whose limits are not enforced.

        The answer is checked against the KERNEL's own: `/proc/self/cgroup`
        lists the controllers this process belongs to, and that list has three
        shapes, not two — a host with ONLY the unified line is `unified`, a
        host with no unified line is `legacy`, and a host with both is
        `hybrid`. The probe has to name all three, because the third is a real
        host shape (v2 mounted, v1 controllers still delegated).
        """
        unit = f'agent-live-{os.getpid()}-hierarchy'
        result = _run(scope_argv(unit, (), probe_command()))
        assert result.returncode == 0, f'{result.stdout}{result.stderr}'
        observed = json.loads(result.stdout.strip().splitlines()[-1])
        expected = _kernel_hierarchy()
        assert observed.get('hierarchy') == expected, f'the kernel says {expected!r}: {observed}'

    def test_a_limit_that_is_not_a_whole_number_of_pages_is_held_as_whole_pages(self):
        """MEASURED on this host (systemd 259): systemd keeps the declared
        size EXACTLY, and the kernel holds the same limit floored to the page
        size. `MemoryMax=1.234G` is declared 1324997410, systemd's own
        property says 1324997410, and the cgroup's `memory.max` holds
        1324994560 — the whole pages the kernel can enforce. The check
        compares the declaration with what the kernel CAN hold, so it has to
        know both rules.

        The file it reads is the unified hierarchy's `memory.max`, so this
        test only applies to a host that runs the unified hierarchy."""
        reason = _not_unified_reason()
        if reason:
            pytest.skip(reason)
        unit = f'agent-live-{os.getpid()}-page'
        properties = (('MemoryMax', '1.234G'),)
        scope = scope_argv(unit, properties, [sys.executable, '-c', 'import time; time.sleep(10)'])
        process = subprocess.Popen(scope, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            shown = ''
            answer = None
            for _ in range(50):
                answer = _run([
                    '/usr/bin/systemctl',
                    '--user',
                    'show',
                    systemd.scope_name(unit),
                    '-p',
                    'LoadState',
                    '-p',
                    'MemoryMax',
                    '-p',
                    'ControlGroup',
                ])
                if answer.returncode == 0 and 'LoadState=loaded' in answer.stdout:
                    shown = answer.stdout
                    # A LOADED scope is not yet a RUNNING one: the manager
                    # loads the unit with its properties, and the control
                    # group only exists once the scope has started and the
                    # process is in it. MEASURED on this host: the unit is
                    # visible with `MemoryMax` already set and `ControlGroup`
                    # still empty, so a test that stops at "loaded" reads a
                    # cgroup that is not there yet. The kernel's own answer
                    # is only there once the scope is running, so that is
                    # what the wait is for.
                    if dict(
                        line.split('=', 1) for line in shown.strip().splitlines()
                    ).get('ControlGroup'):
                        break
                time.sleep(0.1)
            assert shown, f'the scope was never visible to the manager: {answer.stdout}{answer.stderr}'
            properties_seen = dict(line.split('=', 1) for line in shown.strip().splitlines())
            # systemd's OWN answer: the declaration, in exact decimal.
            assert properties_seen['MemoryMax'] == '1324997410', shown
            # and the kernel's own answer: the same limit, floored to a page.
            cgroup = properties_seen['ControlGroup']
            assert cgroup, shown
            with open(f'/sys/fs/cgroup{cgroup}/memory.max') as held_file:
                held = held_file.read().strip()
            assert held == '1324994560', held
            assert int(held) <= int(properties_seen['MemoryMax'])
            assert int(properties_seen['MemoryMax']) - int(held) < systemd.PAGE_SIZE
        finally:
            process.terminate()
            process.wait(timeout=30)

    def test_the_unit_is_a_scope_and_not_a_service(self):
        """The name an operator is told to stop has to be the unit's own.

        `systemctl` resolves a bare name as a SERVICE — MEASURED on this host:
        the manager answers `Id=agent-live-<pid>.service` for a bare name and
        `LoadState=not-found` for the unit that is really running. So the scope
        carries the suffix, and this reads it back from the manager while the
        scope is alive, not from our own spelling of it.
        """
        unit = f'agent-live-{os.getpid()}-kind'
        scope = scope_argv(unit, (), [sys.executable, '-c', 'import time; time.sleep(10)'])
        process = subprocess.Popen(scope, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            shown = ''
            answer = None
            for _ in range(50):
                answer = _run(['/usr/bin/systemctl', '--user', 'show', systemd.scope_name(unit)])
                if answer.returncode == 0 and 'LoadState=loaded' in answer.stdout:
                    shown = answer.stdout
                    break
                time.sleep(0.1)
            assert shown, f'the scope was never visible to the manager: {answer.stdout}{answer.stderr}'
            assert f'Names={systemd.scope_name(unit)}' in shown, shown
            # The bare name resolves as a SERVICE and finds nothing — which is
            # why the launch prints the name WITH the suffix.
            bare = _run(['/usr/bin/systemctl', '--user', 'show', unit, '-p', 'Id', '-p', 'LoadState'])
            assert f'Id={unit}.service' in bare.stdout, bare.stdout
            assert 'LoadState=not-found' in bare.stdout, bare.stdout
        finally:
            process.terminate()
            process.wait(timeout=30)

    def test_the_scope_is_gone_when_its_command_exits(self):
        """A scope that outlived its command would fill the developer's manager
        with dead units, and `stop` would name something that is not there."""
        unit = f'agent-live-{os.getpid()}-gone'
        result = _run(scope_argv(unit, (), [sys.executable, '-c', 'pass']))
        assert result.returncode == 0, f'{result.stdout}{result.stderr}'
        answer = _run(['/usr/bin/systemctl', '--user', 'show', systemd.scope_name(unit)])
        assert answer.returncode != 0 or 'LoadState=not-found' in answer.stdout, answer.stdout


#: A python the AGENT can run. The suite's own interpreter lives under the
#: developer's home, which the agent cannot even traverse, so the command
#: inside the scope asks for the system's one.
SYSTEM_PYTHON = '/usr/bin/python3'

#: What the command inside the scope reports: the cgroup it is IN, and the
#: limits that cgroup HOLDS.
REPORTS_ITS_OWN_CGROUP = """
import json
path = ''
for line in open('/proc/self/cgroup').read().splitlines():
    if line.startswith('0::'):
        path = line.split(':', 2)[2]
root = '/sys/fs/cgroup' + path
limits = {}
for name in ('memory.max', 'pids.max', 'cpu.max'):
    try:
        limits[name] = open(root + '/' + name).read().strip()
    except OSError:
        limits[name] = None
print(json.dumps(dict(limits, cgroup=path)))
"""

#: A command that starts a DESCENDANT, writes its pid where the developer can
#: read it, and waits. The descendant is what the scope has to take with it
#: when the scope is stopped.
SPAWNS_A_DESCENDANT = """
import os, subprocess, sys, time
marker = sys.argv[1]
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(300)'])
with open(marker, 'w') as held:
    held.write(str(child.pid))
time.sleep(300)
"""


def _agent_argv(argv):
    """ARGV, asked of the AGENT's own manager, from the developer's side.

    The transition is the launch's own: `sudo` into the agent's account and
    the agent's runtime directory in the environment — a manager answers ONE
    user, so the question is asked inside the transition into that user.
    """
    account = _agent_account()
    directory = systemd.agent_runtime_dir(account.pw_uid)
    return [
        'sudo', '--non-interactive', f'--user={AGENT_USER}', '--',
        '/usr/bin/env', '-i', f'XDG_RUNTIME_DIR={directory}', *argv,
    ]


def _agent_scope_argv(unit, properties, command):
    """The scope, created the way the LAUNCH creates it."""
    return _agent_argv(systemd.scope_argv(unit, properties, command))


class TestTheProductionPath:
    """THE LAUNCH PATH ITSELF: the transition, the agent's own manager, the
    limits on the agent's TREE, and the descendants dying with the scope.

    The other half of this suite creates a scope in the DEVELOPER's manager,
    which proves that the arguments are right and that the kernel holds what
    they declare. It cannot prove the thing the launch actually depends on:
    that the agent's process tree — the tree the launch hands to the agent —
    is a unit the limits apply to, and that stopping that unit stops the
    whole tree.

    So this class does the transition the launch does, and asks the kernel
    from INSIDE the scope.
    """

    @staticmethod
    def _skip_reason():
        if _agent_account() is None:
            return f'this host has no {AGENT_USER} account to transition into'
        probe = _run(['sudo', '-n', '--non-interactive', f'--user={AGENT_USER}', '--', '/usr/bin/env', 'true'])
        if probe.returncode != 0:
            return f'this host does not let the developer become {AGENT_USER} without a password'
        return ''

    def test_the_limits_are_on_the_agents_own_tree(self):
        """MEASURED on this host: a scope created in the DEVELOPER's manager
        was gone (`LoadState=not-found`) the moment the uid changed, the
        agent's process sat in the session scope systemd gives a process that
        changed its uid, and `memory.max` was `max` — the declared limits were
        not applied to the agent at all.

        The scope has to be created in the AGENT'S OWN manager, and then the
        kernel's own control files hold the declared limits for the agent's
        tree.
        """
        reason = self._skip_reason()
        if reason:
            pytest.skip(reason)
        account = _agent_account()
        unit = f'agent-live-prod-{os.getpid()}'
        properties = (('MemoryMax', '512M'), ('TasksMax', '64'))
        argv = _agent_scope_argv(unit, properties, [SYSTEM_PYTHON, '-c', REPORTS_ITS_OWN_CGROUP])
        result = _run(argv)
        assert result.returncode == 0, f'{result.stdout}{result.stderr}'
        observed = json.loads(result.stdout.strip().splitlines()[-1])
        cgroup = observed.get('cgroup', '')
        assert cgroup, observed
        # The tree belongs to the AGENT's manager: `user@<uid>.service` is the
        # manager of the account the transition produced.
        assert f'user@{account.pw_uid}.service' in cgroup, cgroup
        assert observed.get('memory.max') == expected_value('MemoryMax', '512M'), observed
        assert observed.get('pids.max') == expected_value('TasksMax', '64'), observed

    def test_stopping_the_scope_takes_the_descendants_with_it(self):
        """The scope is the unit that TRACKS and TERMINATES the agent's tree,
        so a descendant that outlived the scope would be a process nobody
        counts and nobody can stop.

        The descendant is started inside the scope, and the scope is stopped
        the way the launch tells the operator to stop it — as the agent, in the
        agent's own manager.
        """
        reason = self._skip_reason()
        if reason:
            pytest.skip(reason)
        account = _agent_account()
        unit = f'agent-live-tree-{os.getpid()}'
        marker = f'/tmp/agent-live-descendant-{os.getpid()}.txt'
        argv = _agent_scope_argv(unit, (), [SYSTEM_PYTHON, '-c', SPAWNS_A_DESCENDANT, marker])
        process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        descendant = None
        try:
            for _ in range(100):
                try:
                    with open(marker) as held:
                        descendant = int(held.read().strip())
                    break
                except (OSError, ValueError):
                    time.sleep(0.1)
            assert descendant, f'the scope never started its descendant: {marker}'
            # The descendant is ALIVE inside the scope.
            assert Path(f'/proc/{descendant}').exists(), 'the descendant is not running'
            stopped = _run([
                'sudo', '--non-interactive', f'--user={AGENT_USER}', '--',
                '/usr/bin/env', '-i', f'XDG_RUNTIME_DIR={systemd.agent_runtime_dir(account.pw_uid)}',
                '/usr/bin/systemctl', '--user', 'stop', systemd.scope_name(unit),
            ])
            assert stopped.returncode == 0, f'{stopped.stdout}{stopped.stderr}'
            for _ in range(100):
                if not Path(f'/proc/{descendant}').exists():
                    break
                time.sleep(0.1)
            assert not Path(f'/proc/{descendant}').exists(), 'the descendant outlived the scope'
        finally:
            process.terminate()
            process.wait(timeout=30)
            with contextlib.suppress(OSError):
                os.unlink(marker)

#: A workload whose descendant ESCAPES the launcher's process group: it makes
#: a POSIX session of its own (`setsid`), ignores SIGTERM, and the leader
#: that spawned it goes away on its own. This is the workload a hard stop
#: exists for — MEASURED on this host: the scope's GRACEFUL stop waits out
#: its `TimeoutStopSec` (45 s by default here) before it kills what is left.
ESCAPES_THE_GROUP = """
import os, signal, subprocess, sys, time
marker = sys.argv[1]
child = subprocess.Popen([sys.executable, '-c',
    'import os,signal,time; os.setsid(); signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(300)'])
with open(marker, 'w') as held:
    held.write(str(child.pid))
time.sleep(0.3)
os._exit(0)
"""

#: The scope's stop timeout, declared so the test can say what the hard stop
#: did NOT wait for. The graceful stop of this scope takes this long; the
#: hard stop does not take it at all.
STOP_TIMEOUT = '30s'

#: A workload that writes its OWN pid where the developer can read it and
#: then waits. This is the SENTINEL: a session of its own, in the agent's
#: manager, which the hard stop of ANOTHER session must not touch.
WRITES_ITS_OWN_PID = """
import os, sys, time
with open(sys.argv[1], 'w') as held:
    held.write(str(os.getpid()))
time.sleep(300)
"""

#: A workload that IGNORES SIGTERM and leaves a child behind that does the
#: same. This is what the bound is for: a command that is told to stop and
#: does not, and a descendant that would outlive it if the bound only
#: reached the leader.
IGNORES_THE_TERM = """
import os, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
child = subprocess.Popen([sys.executable, '-c',
    'import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(300)'])
with open(sys.argv[1], 'w') as held:
    held.write(f'{os.getpid()} {child.pid}')
time.sleep(300)
"""


#: The bit of the kernel's "ignored signals" mask that means SIGTERM.
#:
#: SIGTERM is signal 15, and the mask counts from signal 1, so its bit is
#: 14. The kernel prints the mask in /proc/<pid>/status as SigIgn.
SIGTERM_IGNORED = 1 << 14


def _ignores_sigterm(pid: int) -> bool:
    """Whether the process at PID has SIGTERM set to ignore.

    The kernel says it itself, in the process's own status file: SigIgn is
    the mask of the signals the process IGNORES. This reads it from there,
    so the test does not have to take the workload's word for it.
    """
    try:
        status = Path(f'/proc/{pid}/status').read_text()
    except OSError:
        return False
    for line in status.splitlines():
        if line.startswith('SigIgn:'):
            return bool(int(line.split(':', 1)[1].strip(), 16) & SIGTERM_IGNORED)
    return False


#: How long the cleanup waits for a scope to leave the manager.
CLEANUP_SECONDS = 10.0

#: How long ONE cleanup command may take. The wait above is bounded, so
#: the commands inside it must be bounded too — a manager that does not
#: answer must not hold the test for the suite's default timeout.
CLEANUP_TIMEOUT = 5.0

#: How long the cleanup's own bound may take after the command was told to
#: stop, before it is killed. The bound is given to the command INSIDE the
#: transition, so this is what a command that ignores the stop gets.
CLEANUP_KILL_AFTER = 0.5

#: The room the deadline keeps for the escalation and for the transition
#: into the agent. The deadline is the moment the command must be GONE, and
#: GNU `timeout` sends the stop at the END of its duration and the kill one
#: `kill-after` later: so the duration is shortened by both, and the process
#: is dead before the deadline falls - not 0.5 s after it.
CLEANUP_MARGIN = 0.5

#: The smallest bound worth giving a cleanup command. It has to be told to
#: stop and to die inside it, so a command with less than this left is not
#: run at all.
CLEANUP_MIN_BOUND = 0.5

#: THE BOUND THE CLEANUP GIVES ITS COMMANDS, WRITTEN BY THE CLEANUP ITSELF.
#:
#: It is a copy of the IDEA and not of the code: the cleanup must not clean
#: up with the mechanism it is here to test. It reads the SAME clock the
#: caller reads (CLOCK_MONOTONIC, in nanoseconds) and hands what is LEFT of
#: the deadline to GNU `timeout` — so the command is dead by the deadline
#: itself, whatever the transition into the agent cost.
CLEANUP_BOUND_SCRIPT = """
import os, sys, time
deadline = int(sys.argv[1])
tool = sys.argv[2]
after, margin, minimum = float(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
remaining = (deadline - time.monotonic_ns()) / 1e9
duration = remaining - after - margin
if duration < minimum:
    sys.exit(125)
os.execv(tool, [tool, f'--kill-after={after}', f'{duration:.6f}', *sys.argv[6:]])
"""

#: The GNU coreutils `timeout` on this host, or None when there is none.
#:
#: `None` is a FINAL answer only when the host was asked and answered. A host
#: that did not answer in time is NOT remembered: it is asked again, because
#: a host that was busy is not a host without a `timeout`.
_GNU_TIMEOUT: str | None = None
_GNU_TIMEOUT_ASKED = False


def _gnu_timeout(budget: float = 10.0) -> str | None:
    """The host's GNU `timeout`, or None when the host has no usable one.

    THE CLEANUP NEEDS IT, AND REFUSES WITHOUT IT. The cleanup's commands
    run as the AGENT, where the developer cannot signal them: so the bound
    has to be given to the command itself, and a host without GNU `timeout`
    cannot have one. A cleanup that cannot be bounded is NOT a cleanup, so
    the command is NOT run: the cleanup says it could not do its work
    instead of running a command nobody on this side can stop.

    A HOST THAT DID NOT ANSWER IS NOT A HOST WITHOUT `timeout`. The answer
    is remembered only when the host gave one: a probe that ran out of time
    is asked again, so a host that was busy for a moment does not cost the
    cleanup its bound for the rest of the run.

    THE ASK IS GIVEN WHAT IS LEFT OF THE BUDGET. The probe runs a command,
    and the cleanup's budget is its deadline: so the probe may not take
    more than what is left of it, and a probe that ran out of time is not
    an answer - the cleanup command is NOT run, and the host is asked again
    the next time.
    """
    global _GNU_TIMEOUT, _GNU_TIMEOUT_ASKED
    if _GNU_TIMEOUT_ASKED:
        return _GNU_TIMEOUT
    if not os.access(systemd.TIMEOUT, os.X_OK):
        # THE HOST HAS NO `timeout` AT ALL: that is an answer, and it is
        # remembered - the file will not appear while the suite runs.
        _GNU_TIMEOUT_ASKED = True
        return None
    if budget <= 0:
        return None
    try:
        answer = subprocess.run(
            [systemd.TIMEOUT, '--version'], capture_output=True, text=True, timeout=budget,
        )
    except subprocess.TimeoutExpired:
        # NOT ANSWERED IN TIME: not remembered, so the next call asks
        # again - a host that was busy is not a host without `timeout`.
        return None
    except OSError:
        # IT CANNOT BE RUN AT ALL: that is an answer, and it is remembered.
        _GNU_TIMEOUT_ASKED = True
        return None
    _GNU_TIMEOUT_ASKED = True
    _GNU_TIMEOUT = (
        systemd.TIMEOUT if answer.returncode == 0 and 'coreutils' in answer.stdout else None
    )
    return _GNU_TIMEOUT


def _bounded(argv, *, deadline: float):
    """Run a CLEANUP command with an ABSOLUTE deadline, and carry on whatever it does.

    This is the standard library, and not the suite's helper: the helper's
    contract is "raise when the command fails", and a cleanup does not want
    that — the scope may be gone, the marker may not be removable, and
    neither is worth holding the suite for. So the cleanup asks the standard
    library and takes the answer, or the lack of one.

    THE BOUND IS GIVEN TO THE COMMAND, NOT TO THE TRANSITION. The command
    runs as the AGENT, inside the transition, and the developer cannot
    signal it: so an outer timeout that only ends the WAITING would leave
    the command running as the agent — which is exactly what the tool's own
    bound exists to prevent. So GNU `timeout` is put INSIDE the transition,
    around the command.

    THE DEADLINE IS THE MOMENT THE COMMAND MUST BE GONE. `deadline` is that
    moment, and the command works out what is left of it AFTER the
    transition has been paid for: so the cleanup's whole budget is ONE
    budget, and the transition is spent inside it instead of on top of it.

    THE ESCALATION IS INSIDE THAT BUDGET TOO. GNU `timeout` sends the stop
    when its duration is up and the kill one `kill-after` later: so the
    duration it gets is shortened by the escalation AND by the margin, and
    the command is DEAD before the deadline falls - not half a second after
    it. A command that ignores the stop is killed inside the budget.

    WITHOUT GNU `timeout` THE COMMAND IS NOT RUN AT ALL. It would run as
    the agent with nobody here able to stop it, and a cleanup that leaves
    such a command running is not a cleanup: so the cleanup reports that it
    could not be bounded, and the test that asked for it says so.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    # THE PROBE IS SPENT INSIDE THE BUDGET TOO. Asking the host whether
    # it has a GNU `timeout` runs a command: so the ask may not take more
    # than what is left of the deadline, and a host that did not answer
    # gets no command run under it.
    tool = _gnu_timeout(remaining)
    if tool is None:
        return None
    # THE ASK COST TIME: what is left of the budget is smaller now.
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return None
    inner = [
        SYSTEM_PYTHON, '-c', CLEANUP_BOUND_SCRIPT,
        str(int(deadline * 1e9)), tool,
        str(CLEANUP_KILL_AFTER), str(CLEANUP_MARGIN), str(CLEANUP_MIN_BOUND),
        *argv,
    ]
    try:
        return subprocess.run(
            # The outer wait is a BACKSTOP, not the budget: the command is
            # dead by the deadline, and this only ends the waiting if the
            # transition itself never got that far.
            _agent_argv(inner), capture_output=True, text=True,
            timeout=remaining + 1.0,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None


def _scope_is_gone(unit: str, deadline: float) -> bool:
    """Whether the AGENT's manager still holds this scope.

    The MANAGER is asked, not the tool: the cleanup must not depend on the
    mechanism under test. The question is given the cleanup's own DEADLINE,
    so one query cannot outlive the cleanup's own budget.
    """
    answer = _bounded([
        '/usr/bin/systemctl', '--user', 'show',
        systemd.scope_name(unit), '-p', 'LoadState',
    ], deadline=deadline)
    return answer is not None and answer.returncode == 0 and 'LoadState=not-found' in answer.stdout


def _clean_scope(unit: str) -> bool:
    """Kill one scope and wait, BOUNDED, until the manager does not hold it.

    The cleanup is INDEPENDENT of the mechanism under test — it asks the
    manager, not the tool — and it is BOUNDED: a scope that does not go is
    reported, never waited for forever. ONE deadline bounds the WHOLE
    cleanup: every question is asked with that deadline, so the commands
    draw on one budget and not on one budget each. That deadline is the
    moment the scope must be GONE: a scope that is still on the manager
    when it is spent is a cleanup that FAILED, and says so.
    """
    deadline = time.monotonic() + CLEANUP_SECONDS
    _bounded([
        '/usr/bin/systemctl', '--user', 'kill',
        '--signal=SIGKILL', '--kill-whom=all', systemd.scope_name(unit),
    ], deadline=deadline)
    while True:
        if _scope_is_gone(unit, deadline=deadline):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)


def test_the_cleanup_gives_its_first_command_the_same_deadline(monkeypatch):
    """THE CLEANUP'S OWN DEADLINE BOUNDS ITS FIRST COMMAND TOO. The kill
    that starts the cleanup is a question like any other: it is given what
    the cleanup's own DEADLINE is, not a fresh timeout of its own — so the
    command inside the transition works out what is left of it, and the
    transition is spent inside the budget instead of on top of it.
    """
    asked = []

    def remember(argv, *, deadline):
        asked.append(deadline)

    class Clock:
        """A clock that jumps forward: the deadline is made, and the first
        question is asked eight seconds later."""

        def __init__(self, values):
            self.values = list(values)

        def monotonic(self):
            return self.values.pop(0) if len(self.values) > 1 else self.values[0]

        def sleep(self, seconds):
            pass

    monkeypatch.setattr(sys.modules[__name__], '_bounded', remember)
    monkeypatch.setattr(sys.modules[__name__], 'time', Clock([1000.0, 1008.0]))
    monkeypatch.setattr(
        sys.modules[__name__], '_scope_is_gone', lambda unit, deadline=None: True,
    )
    assert _clean_scope('agent-session-x.scope') is True
    assert asked, 'the cleanup asked nothing'
    # The deadline was made at 1000.0, and the command is given THAT one:
    # eight seconds later there are two seconds of it left, and the command
    # inside the transition is the one that works out what is left.
    assert asked[0] == pytest.approx(1000.0 + CLEANUP_SECONDS), asked


def test_the_cleanup_refuses_to_run_a_command_it_cannot_bound(monkeypatch):
    """NO GNU `timeout`, NO CLEANUP COMMAND. The command would run as the
    agent, where nobody on this side can signal it — so it is not run at
    all, and the cleanup says it could not do its work.
    """
    monkeypatch.setattr(sys.modules[__name__], '_gnu_timeout', lambda *a, **k: None)

    def never(argv, **kwargs):
        raise AssertionError('the cleanup ran a command it could not bound')

    monkeypatch.setattr(subprocess, 'run', never)
    assert _bounded(['/usr/bin/true'], deadline=time.monotonic() + 5.0) is None
    # AND THE CLEANUP SAYS SO: a scope it cannot ask about is not cleaned.
    monkeypatch.setattr(sys.modules[__name__], 'CLEANUP_SECONDS', 0.5)
    assert _clean_scope('agent-session-x.scope') is False


def test_a_host_that_did_not_answer_is_asked_again(monkeypatch):
    """A HOST THAT DID NOT ANSWER IS NOT A HOST WITHOUT `timeout`.

    The probe that asks the host runs a command, and a host that is busy can
    make that command run out of time. Such an answer is not remembered:
    the next call asks again, and the cleanup runs once the host answers.
    """
    if not os.access(systemd.TIMEOUT, os.X_OK):
        pytest.skip(f'this host has no {systemd.TIMEOUT} to ask')
    monkeypatch.setattr(sys.modules[__name__], '_GNU_TIMEOUT', None)
    monkeypatch.setattr(sys.modules[__name__], '_GNU_TIMEOUT_ASKED', False)
    asked = []

    def ask(argv, **kwargs):
        asked.append(argv)
        if len(asked) == 1:
            raise subprocess.TimeoutExpired(argv, 10)
        if argv[0] == systemd.TIMEOUT:
            return subprocess.CompletedProcess(argv, 0, 'timeout (GNU coreutils) 9.1\n', '')
        return subprocess.CompletedProcess(argv, 0, '', '')

    monkeypatch.setattr(subprocess, 'run', ask)
    # THE FIRST ASK DID NOT ANSWER: no answer is remembered, and the
    # cleanup has no bound yet.
    assert _gnu_timeout() is None
    # THE SECOND ASK IS A NEW ASK, and the host answers this time.
    assert _gnu_timeout() == systemd.TIMEOUT
    assert len(asked) == 2
    # AND THE CLEANUP RUNS: the command is bounded and asked, instead of
    # being skipped for a host that was busy for a moment.
    answer = _bounded(['/usr/bin/true'], deadline=time.monotonic() + 5.0)
    assert answer is not None, 'the cleanup refused to run a command it can bound'
    assert CLEANUP_BOUND_SCRIPT in asked[-1], asked[-1]


def test_the_probe_is_given_the_budget_that_is_left(monkeypatch):
    """THE PROBE IS SPENT INSIDE THE CLEANUP'S BUDGET.

    The ask runs a command, and the cleanup's budget is its deadline: so
    the ask may not take more than what is left of it, and a host that did
    not answer gets no command run under it.
    """
    if not os.access(systemd.TIMEOUT, os.X_OK):
        pytest.skip(f'this host has no {systemd.TIMEOUT} to ask')
    monkeypatch.setattr(sys.modules[__name__], '_GNU_TIMEOUT', None)
    monkeypatch.setattr(sys.modules[__name__], '_GNU_TIMEOUT_ASKED', False)
    asked = []

    def ask(argv, **kwargs):
        asked.append((argv, kwargs.get('timeout')))
        if argv[0] == systemd.TIMEOUT:
            return subprocess.CompletedProcess(argv, 0, 'timeout (GNU coreutils) 9.1\n', '')
        return subprocess.CompletedProcess(argv, 0, '', '')

    monkeypatch.setattr(subprocess, 'run', ask)
    # THE ASK GETS WHAT IS LEFT: the budget it is given, not a fresh ten
    # seconds of its own.
    assert _gnu_timeout(1.5) == systemd.TIMEOUT
    assert asked[0][1] == 1.5, asked
    # AND A HOST THAT DID NOT ANSWER GETS NO COMMAND: the cleanup cannot
    # bound a command without a `timeout`, so it does not run one.
    monkeypatch.setattr(sys.modules[__name__], '_GNU_TIMEOUT', None)
    monkeypatch.setattr(sys.modules[__name__], '_GNU_TIMEOUT_ASKED', False)

    def silent(argv, **kwargs):
        asked.append((argv, kwargs.get('timeout')))
        raise subprocess.TimeoutExpired(argv, kwargs.get('timeout'))

    monkeypatch.setattr(subprocess, 'run', silent)
    asked.clear()
    assert _bounded(['/usr/bin/true'], deadline=time.monotonic() + 5.0) is None
    # Only the probe ran: the command itself was never asked.
    assert len(asked) == 1, asked
    assert asked[0][0][0] == systemd.TIMEOUT, asked


def _stop_process(process) -> bool:
    """Stop a workload this test started, and say whether it is really gone.

    THE WORKLOAD IS THIS SIDE'S OWN, so it can be asked to stop and then
    KILLED when it does not: a process that ignores the stop must not keep
    the host busy after the test is over. And the answer is the answer: a
    workload that is still there when the escalation is spent is REPORTED,
    so the test that started it fails instead of leaving it behind quietly.
    """
    if process is None:
        return True
    with contextlib.suppress(Exception):
        process.terminate()
    with contextlib.suppress(Exception):
        process.wait(timeout=5)
    if process.poll() is not None:
        return True
    with contextlib.suppress(Exception):
        process.kill()
    with contextlib.suppress(Exception):
        process.wait(timeout=5)
    return process.poll() is not None


def _remove_files(paths) -> None:
    """Remove the markers the AGENT wrote.

    /tmp is sticky, so the developer cannot unlink them — the agent removes
    its own. And a file that will not go must not stop the others.
    """
    for path in paths:
        with contextlib.suppress(Exception):
            _bounded(['/usr/bin/rm', '-f', path], deadline=time.monotonic() + CLEANUP_TIMEOUT)


class TestTheCleanupBound:
    """THE CLEANUP IS BOUNDED FROM THE INSIDE. The cleanup's commands
    run as the AGENT, inside the transition — and the developer cannot
    signal a process of another user. So the cleanup's bound is given to
    the COMMAND, and the command is GONE when the cleanup is over: a
    cleanup that leaves a command running as the agent is not a cleanup.
    """

    def test_a_hanging_cleanup_command_is_not_left_running(self):
        """A command that ignores the stop, and a descendant that ignores
        it too, are both dead BY THE DEADLINE — not merely no longer waited
        for. The deadline is the moment the command must be gone, and the
        escalation is inside it: the stop is sent before it and the kill
        before it too, so a command that ignores the stop does not get to
        live past it.
        """
        reason = TestTheProductionPath._skip_reason()
        if reason:
            pytest.skip(reason)
        marker = f'/tmp/agent-live-cleanup-{os.getpid()}.txt'
        budget = 4.0
        deadline = time.monotonic() + budget
        try:
            answer = _bounded(
                [SYSTEM_PYTHON, '-c', IGNORES_THE_TERM, marker],
                deadline=deadline,
            )
            assert answer is not None, 'the cleanup command never answered'
            leader = None
            descendant = None
            for _ in range(50):
                try:
                    with open(marker) as held:
                        leader, descendant = (int(part) for part in held.read().split())
                    break
                except (OSError, ValueError):
                    time.sleep(0.1)
            assert leader and descendant, f'the cleanup command never started: {marker}'
            # AND THE COMMAND IS GONE — not merely un-waited-for: the bound
            # was given to the command itself, inside the transition, where
            # nobody on this side could have signalled it.
            for _ in range(100):
                if not Path(f'/proc/{leader}').exists() and not Path(f'/proc/{descendant}').exists():
                    break
                time.sleep(0.05)
            assert not Path(f'/proc/{leader}').exists(), 'the cleanup left its command running'
            assert not Path(f'/proc/{descendant}').exists(), (
                'the cleanup left the command\'s descendant running'
            )
            # AND IT WAS GONE BY THE DEADLINE: the command ignored the
            # stop, and the bound killed it inside the budget. A cleanup
            # that only stopped waiting would pass the assertions above
            # and fail this one.
            assert time.monotonic() <= deadline + 0.5, (
                f'the cleanup command outlived its deadline by '
                f'{time.monotonic() - deadline:.1f}s'
            )
        finally:
            _remove_files([marker])


class TestTheHardStop:
    """THE HARD STOP, on a REAL systemd: the escaped descendant dies, the
    scope is really gone, and the verb says so.

    The other half of this suite proves that a scope stops gracefully. This
    proves the case a graceful stop CANNOT settle quickly: a descendant that
    left the process group and ignores SIGTERM, with the leader gone on its
    own. The graceful path waits the scope's stop timeout for such a
    process; the hard stop does not wait at all.
    """

    def test_the_kill_takes_the_escaped_descendant_with_it(self):
        """The whole guarantee, on the host's own systemd: the descendant
        that escaped the process group is dead, the scope is reported
        `stopped`, and the verb did not sit through the stop timeout.
        """
        reason = _bound_skip_reason() or TestTheProductionPath._skip_reason()
        if reason:
            pytest.skip(reason)
        session = systemd.SessionId.mint()
        unit = systemd.unit_name(session)
        marker = f'/tmp/agent-live-escaped-{os.getpid()}.txt'
        argv = _agent_scope_argv(unit, (('TimeoutStopSec', STOP_TIMEOUT),),
                                  [SYSTEM_PYTHON, '-c', ESCAPES_THE_GROUP, marker])
        # THE PROCESSES ARE CREATED INSIDE THE CLEANUP. A second Popen
        # that fails must not leave the first one running: so both are
        # started where the cleanup that stops them is already armed.
        process = None
        descendant = None
        # THE SENTINEL: another session, in the same agent's manager, which
        # the kill of this one must not touch.
        other = systemd.SessionId.mint()
        other_unit = systemd.unit_name(other)
        other_marker = f'/tmp/agent-live-sentinel-{os.getpid()}.txt'
        other_process = None
        sentinel = None
        try:
            process = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            other_process = subprocess.Popen(
                _agent_scope_argv(other_unit, (), [SYSTEM_PYTHON, '-c', WRITES_ITS_OWN_PID, other_marker]),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            for _ in range(100):
                try:
                    with open(other_marker) as held:
                        sentinel = int(held.read().strip())
                    break
                except (OSError, ValueError):
                    time.sleep(0.1)
            assert sentinel, f'the sentinel session never started: {other_marker}'
            assert Path(f'/proc/{sentinel}').exists(), 'the sentinel is not running'
            for _ in range(100):
                try:
                    with open(marker) as held:
                        descendant = int(held.read().strip())
                    break
                except (OSError, ValueError):
                    time.sleep(0.1)
            assert descendant, f'the scope never started its descendant: {marker}'
            # THE DESCENDANT ESCAPED: a POSIX session of its own…
            # The workload writes the pid BEFORE the child has made its
            # session, so the test WAITS for the escape instead of racing it.
            escaped = False
            for _ in range(100):
                try:
                    escaped = os.getsid(descendant) == descendant
                except ProcessLookupError:
                    escaped = False
                if escaped:
                    break
                time.sleep(0.05)
            assert escaped, 'the descendant did not make a session of its own'
            # ...and it really IGNORES SIGTERM: the kernel's own mask says
            # so, which is what makes the graceful stop wait it out and the
            # hard stop the only quick way out.
            ignores = False
            for _ in range(100):
                ignores = _ignores_sigterm(descendant)
                if ignores:
                    break
                time.sleep(0.05)
            assert ignores, 'the descendant does not ignore SIGTERM'
            # AND THE LEADER IS GONE: the workload's leader leaves on its
            # own, so the scope must hold the DESCENDANT alone before the
            # kill — otherwise the kill could be taking the leader down and
            # the descendant would prove nothing. The scope's own count says
            # so: one task left, and it is the descendant.
            alone = False
            answer = None
            for _ in range(100):
                answer = _run(_agent_argv([
                    '/usr/bin/systemctl', '--user', 'show',
                    systemd.scope_name(unit), '-p', 'TasksCurrent',
                ]))
                if answer.returncode == 0 and 'TasksCurrent=1' in answer.stdout:
                    alone = True
                    break
                time.sleep(0.1)
            assert alone, f'the scope did not come down to the descendant alone: {answer.stdout}{answer.stderr}'
            assert Path(f'/proc/{descendant}').exists(), 'the descendant is not running'
            # …and it is still in the scope's cgroup, which is what a scope-wide
            # kill reaches and a process-group signal would not.
            cgroup = Path(f'/proc/{descendant}/cgroup').read_text()
            assert f'{unit}.scope' in cgroup, cgroup
            assert Path(f'/proc/{descendant}').exists(), 'the descendant is not running'

            started = time.monotonic()
            result = CliRunner().invoke(cli, ['session', session.value, '--kill', '--agent-user', AGENT_USER])
            elapsed = time.monotonic() - started
            # THE VERB, ON THE REAL MANAGER: the scope is reported gone, and
            # the exit code says the cleanup is confirmed.
            assert result.exit_code == 0, f'{result.output}{result.exception}'
            assert result.output.strip() == 'stopped', result.output
            # THE ESCAPED DESCENDANT IS GONE.
            for _ in range(100):
                if not Path(f'/proc/{descendant}').exists():
                    break
                time.sleep(0.1)
            assert not Path(f'/proc/{descendant}').exists(), 'the descendant outlived the kill'
            # AND THE MANAGER DOES NOT HOLD THE SCOPE ANYMORE: the hard
            # stop is a cleanup of the UNIT, not only of the processes.
            # ONE DEADLINE FOR THE WHOLE WAIT: every check gets what is
            # left of the SAME budget, so a scope that does not go cannot
            # buy itself a fresh five seconds per check.
            settle = time.monotonic() + CLEANUP_TIMEOUT
            for _ in range(100):
                if _scope_is_gone(unit, deadline=settle):
                    break
                time.sleep(0.1)
            assert _scope_is_gone(unit, deadline=settle), (
                'the manager still holds the scope'
            )
            # AND THE HARD STOP IS SAFE TO REPEAT: the scope holds nothing
            # now, so the second kill has nothing to signal — and it says
            # so, instead of failing on a scope that is already over.
            again = CliRunner().invoke(cli, ['session', session.value, '--kill', '--agent-user', AGENT_USER])
            assert again.exit_code == 0, f'{again.output}{again.exception}'
            assert again.output.strip() == 'stopped', again.output
            # AND THE OTHER SESSION IS STILL THERE: the kill names ONE scope,
            # so a session of its own is untouched by it.
            assert Path(f'/proc/{sentinel}').exists(), 'the kill reached a session it was not asked about'
            # AND NONE OF IT WAITED FOR THE SCOPE'S STOP TIMEOUT: the graceful
            # stop of this scope takes `TimeoutStopSec`, and this did not.
            # AND THE WHOLE VERB IS BOUNDED: the kill gets a deadline of its
            # own and the state after it the settling wait, so the operation
            # cannot take longer than the two budgets together — and it took
            # a small part of them, where the graceful stop would have taken
            # the scope's own stop timeout.
            bound = systemd.KILL_COMMAND_SECONDS + systemd.KILL_SETTLE_SECONDS
            assert elapsed < bound, f'the kill took {elapsed:.1f}s, past its own bound of {bound}s'
        finally:
            # THE CLEANUP IS INDEPENDENT OF THE MECHANISM UNDER TEST: it
            # asks the manager, not the tool, and it is BOUNDED. And each
            # step stands on its OWN, so a failure cleaning the first
            # session cannot keep the second one on the manager.
            problems = []
            for named in (unit, other_unit):
                try:
                    if not _clean_scope(named):
                        problems.append(f'{named} is still on the manager')
                except Exception as error:
                    problems.append(f'{named}: {error}')
            if not _stop_process(process):
                problems.append('the workload of this session is still running')
            if not _stop_process(other_process):
                problems.append('the workload of the sentinel session is still running')
            # The markers are written by the AGENT, and /tmp is sticky: the
            # developer cannot unlink them, so the agent removes its own.
            _remove_files([marker, other_marker])
            if problems:
                # A CLEANUP THAT DID NOT HAPPEN IS A FAILURE OF THE TEST,
                # not a detail to swallow: a scope that is still on the
                # manager is a process tree that is still running. And it
                # is raised HERE, so the failure of the test itself — if
                # there was one — is still in the traceback above it.
                raise AssertionError('the cleanup did not finish: ' + '; '.join(problems))

    def test_the_second_kill_of_a_stopped_scope_is_safe(self):
        """REPEATING THE HARD STOP IS SAFE. The scope holds nothing after
        the first kill — the manager may still hold it as an empty unit, or
        may have let it go — and the second kill must say the same word the
        first one used, and must not fail.
        """
        reason = _bound_skip_reason() or TestTheProductionPath._skip_reason()
        if reason:
            pytest.skip(reason)
        session = systemd.SessionId.mint()
        unit = systemd.unit_name(session)
        marker = f'/tmp/agent-live-repeat-{os.getpid()}.txt'
        process = subprocess.Popen(
            _agent_scope_argv(unit, (), [SYSTEM_PYTHON, '-c', WRITES_ITS_OWN_PID, marker]),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        pid = None
        try:
            for _ in range(100):
                try:
                    with open(marker) as held:
                        pid = int(held.read().strip())
                    break
                except (OSError, ValueError):
                    time.sleep(0.1)
            assert pid, f'the session never started: {marker}'
            first = CliRunner().invoke(cli, ['session', session.value, '--kill', '--agent-user', AGENT_USER])
            assert first.exit_code == 0, f'{first.output}{first.exception}'
            assert first.output.strip() == 'stopped', first.output
            # The manager's own answer about the scope now: it may still
            # hold it as an empty unit, or it may have let it go. Both are
            # stopped, and both are reported the same way.
            answer = _run(_agent_argv([
                '/usr/bin/systemctl', '--user', 'show', systemd.scope_name(unit),
                '-p', 'LoadState', '-p', 'ActiveState', '-p', 'TasksCurrent',
            ]))
            second = CliRunner().invoke(cli, ['session', session.value, '--kill', '--agent-user', AGENT_USER])
            assert second.exit_code == 0, f'{answer.stdout}{answer.stderr}{second.output}{second.exception}'
            assert second.output.strip() == 'stopped', second.output
        finally:
            problems = []
            try:
                if not _clean_scope(unit):
                    problems.append(f'{unit} is still on the manager')
            except Exception as error:
                problems.append(f'{unit}: {error}')
            if not _stop_process(process):
                problems.append('the workload of this session is still running')
            _remove_files([marker])
            if problems:
                raise AssertionError('the cleanup did not finish: ' + '; '.join(problems))


class TestTheBoundInsideTheTransition:
    """THE BOUND, ON A REAL TRANSITION: the command the agent runs is dead
    by the deadline, and its whole tree with it.

    The unit tests prove the bound is written the right way; only a real
    transition proves the thing the bound exists for: the command runs as
    the AGENT, where the developer cannot signal it, and it still dies —
    together with a descendant that ignores SIGTERM — before the deadline
    the caller was given.
    """

    def test_the_bounded_command_is_dead_by_the_deadline(self):
        """A command that ignores SIGTERM, and a child that does too, are
        both gone when the bound is spent — and the bound is spent inside
        the deadline, not after it.
        """
        reason = _bound_skip_reason() or TestTheProductionPath._skip_reason()
        if reason:
            pytest.skip(reason)
        account = _agent_account()
        marker = f'/tmp/agent-live-bound-{os.getpid()}.txt'
        budget = 6.0
        # THE DEADLINE IS IN THE CLOCK THE COMMAND READS. The bound is
        # written in nanoseconds of CLOCK_MONOTONIC — the machine-wide
        # monotonic clock, the one `time.monotonic_ns()` reads on this side
        # and the one the command reads inside the transition. A wall-clock
        # timestamp would be a number in another domain: the command would
        # read it as a moment that is centuries away, and the bound would
        # be no bound at all.
        deadline = time.monotonic_ns() + int(budget * 1e9)
        # The bound is written on the COMMAND, and the transition carries it:
        # the command runs as the agent, and the developer cannot signal it.
        command = systemd.bounded_argv(
            [SYSTEM_PYTHON, '-c', IGNORES_THE_TERM, marker],
            deadline,
        )
        argv = systemd.manager_argv(account.pw_uid, AGENT_USER, command)
        process = None
        try:
            started = time.monotonic()
            process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            leader = None
            descendant = None
            for _ in range(60):
                try:
                    with open(marker) as held:
                        leader, descendant = (int(part) for part in held.read().split())
                    break
                except (OSError, ValueError):
                    time.sleep(0.1)
            assert leader and descendant, f'the bounded workload never started: {marker}'
            assert Path(f'/proc/{leader}').exists(), 'the workload is not running'
            assert Path(f'/proc/{descendant}').exists(), 'the descendant is not running'
            out, err = process.communicate(timeout=budget + 10)
            elapsed = time.monotonic() - started
            # The bound was spent: the command was stopped and killed, and
            # the answer says so.
            assert process.returncode in (124, -signal.SIGKILL), (
                f'{process.returncode} {out}{err}'
            )
            # AND IT WAS SPENT INSIDE THE DEADLINE: the transition is
            # inside it, so the whole thing took no longer than the budget
            # the caller was given (plus what the killing took).
            assert elapsed < budget + 1.0, f'the bound took {elapsed:.1f}s, past its {budget}s'
            # AND THE WHOLE TREE IS GONE: not only the leader the bound
            # signalled, but the descendant that ignored SIGTERM too.
            for _ in range(60):
                if not Path(f'/proc/{leader}').exists() and not Path(f'/proc/{descendant}').exists():
                    break
                time.sleep(0.1)
            assert not Path(f'/proc/{leader}').exists(), 'the workload outlived the bound'
            assert not Path(f'/proc/{descendant}').exists(), 'the descendant outlived the bound'
        finally:
            problems = []
            if not _stop_process(process):
                problems.append('the bounded workload is still running')
            _remove_files([marker])
            if problems:
                raise AssertionError('the cleanup did not finish: ' + '; '.join(problems))
