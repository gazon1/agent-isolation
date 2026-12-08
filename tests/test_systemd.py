"""The unit the agent session runs in: the scope, the cgroup limits, and the
verdict that says whether the kernel enforces them.

`heavy` coordinates; cgroups cap. So the two halves of the story are here:
the launcher puts the whole session into one systemd scope with the limits the
root-owned host policy declares, and `check` reads the limits back from the
kernel's own cgroup files — the declaration is a request, the cgroup is the
answer.

The expected values below were MEASURED on this host (Fedora 44, systemd 259):
a scope with `CPUQuota=12.5%` reads `cpu.max` = "12500 100000", `MemoryMax=1G`
reads 1073741824, `MemoryHigh=512M` reads 536870912 and `TasksMax=64` reads
"64".
"""

import contextlib
import errno
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agent_isolation import check as check_module
from agent_isolation import systemd
from agent_isolation.accounts import PasswdEntry
from agent_isolation.check import Report
from agent_isolation.config import Config
from agent_isolation.errors import AgentAccountError
from agent_isolation.policy import HostLimits
from agent_isolation.runner import Result, Runner
from support.builders import AGENT, DEV, build_checker, build_launcher
from support.fakes import FakeAccounts, FakeRunner
from support.proc import run_command

LIMITS = HostLimits(cpu_quota='50%', memory_high='512M', memory_max='1G', tasks_max=64)


#: A `timeout` of ANOTHER FAMILY: it stops and kills the COMMAND it
#: watches, and it does not touch the group the command is in — so a
#: descendant that ignores the stop outlives it, exactly as it did on the
#: runner of the CI: MEASURED there, the host's `timeout` was uutils
#: coreutils 0.10.0, and the escalation reached the command ALONE.
#:
#: It is a program of our own making, and it says what it is: a host that
#: has one of these cannot be asked what it is, so the test asks it.
A_TIMEOUT_OF_ANOTHER_FAMILY = '''#!{python}
import signal
import subprocess
import sys
import time

args = sys.argv[1:]
if args[:1] == ['--version']:
    sys.stdout.write('timeout (fake coreutils) 1.0\\n')
    raise SystemExit(0)
kill_after = 0.0
if args[:1] and args[0].startswith('--kill-after='):
    kill_after = float(args[0].split('=', 1)[1])
    args = args[1:]
duration = float(args[0])
child = subprocess.Popen(args[1:])
state = 'running'
deadline = time.monotonic() + duration
while True:
    if child.poll() is not None:
        break
    now = time.monotonic()
    if state == 'running' and now >= deadline:
        child.send_signal(signal.SIGTERM)
        state = 'stopping'
        deadline = now + kill_after
    elif state == 'stopping' and now >= deadline:
        child.kill()
        state = 'killing'
        deadline = now + 10
    time.sleep(0.01)
if state == 'killing':
    raise SystemExit(128 + signal.SIGKILL)
if state == 'stopping':
    raise SystemExit(124)
raise SystemExit(child.returncode)
'''


#: The same `timeout` of another family -- and it reports the ESCALATION as
#: 124, the way a family that calls every timeout a timeout reports it. The
#: STATUS alone cannot say whether the command was KILLED or merely STOPPED:
#: both are a timeout, and the two leave different trees behind. So the bound
#: cannot read the escalation out of the status alone -- and the WITNESS says
#: it: a `timeout` that is still alive in the middle of the grace has not
#: seen the stop yet, and the kill that follows the stop is still to come.
A_TIMEOUT_THAT_REPORTS_THE_ESCALATION_AS_124 = (
    A_TIMEOUT_OF_ANOTHER_FAMILY.replace(
        "raise SystemExit(128 + signal.SIGKILL)",
        "raise SystemExit(124)",
    )
)


@pytest.fixture
def unified(monkeypatch):
    """Pin the host's cgroup hierarchy to the unified (cgroup v2) one.

    A USER manager may enforce resource control on the unified hierarchy
    only, so the tests that are about anything ELSE must not depend on the
    hierarchy of the machine they run on: MEASURED on this host it is the
    unified one, and a test suite that only passes on this host is a test
    suite that tests the machine.
    """
    monkeypatch.setattr(systemd, 'cgroup_hierarchy', lambda: systemd.HIERARCHY_UNIFIED)


class TestTheCgroupSpelling:
    """What the kernel writes into a cgroup file for a systemd property."""

    @pytest.mark.parametrize(
        'value,expected',
        (
            ('50%', '50000 100000'),
            ('12.5%', '12500 100000'),
            ('200%', '200000 100000'),
            ('1%', '1000 100000'),
            # The decimal cases a BINARY FLOAT gets wrong: `2.01 * 1000` is
            # 2009.9999999999998 in a float, so an int() truncation said 2009
            # where systemd writes 2010. MEASURED on this host: `CPUQuota=2.01%`
            # reads `cpu.max` = "2010 100000" and `CPUQuota=8.03%` reads
            # "8030 100000".
            ('2.01%', '2010 100000'),
            ('8.03%', '8030 100000'),
            ('1.01%', '1010 100000'),
        ),
    )
    def test_a_quota_is_a_share_of_one_period(self, value, expected):
        """`cpu.max` holds a quota AND a period, and the period is systemd's
        default one."""
        assert systemd.expected_value('CPUQuota', value) == expected

    def test_the_percentage_is_converted_in_decimal(self):
        """A binary float cannot hold `2.01` exactly, and truncating what it
        holds loses a microsecond the kernel really has. The conversion is in
        decimal, so it is the same arithmetic systemd does."""
        assert systemd.expected_value('CPUQuota', '2.01%') == '2010 100000'
        assert systemd.expected_value('CPUQuota', '8.03%') == '8030 100000'
        assert systemd.expected_value('CPUQuota', '16.06%') == '16060 100000'

    def test_a_quota_systemd_cannot_parse_is_refused(self):
        """MEASURED on this host (systemd 259): systemd parses a percentage with
        at most TWO decimals — `CPUQuota=1.01%` is accepted, `CPUQuota=1.234%`
        is refused outright ("Failed to parse CPUQuota= value '1.234%':
        Invalid argument"). A policy that declared three decimals would pass
        the policy and fail at the launch."""
        with pytest.raises(ValueError) as caught:
            HostLimits(cpu_quota='1.234%')
        assert 'at most two' in str(caught.value), str(caught.value)
        assert HostLimits(cpu_quota='1.01%').cpu_quota == '1.01%'

    def test_a_quota_the_kernel_cannot_express_is_refused(self):
        """MEASURED on this host (systemd 259): below 1% systemd does not
        shorten the quota, it LENGTHENS the period — `CPUQuota=0.1%` reads
        `cpu.max` = "1000 1000000", not "100 100000". The limit that is then
        enforced is not the one that was declared, so the policy refuses it
        rather than the check comparing two different numbers."""
        with pytest.raises(ValueError) as caught:
            HostLimits(cpu_quota='0.5%')
        assert 'the kernel can express' in str(caught.value), str(caught.value)
        assert HostLimits(cpu_quota='1%').cpu_quota == '1%'

    def test_the_memory_sizes_are_binary(self):
        """systemd's suffixes are binary: `1G` is 1024**3, measured."""
        assert systemd.expected_value('MemoryMax', '1G') == '1073741824'
        assert systemd.expected_value('MemoryHigh', '512M') == '536870912'

    def test_a_lowercase_memory_suffix_is_refused_by_the_policy(self):
        """systemd takes UPPERCASE suffixes, and the policy has to say so
        where the answer can still be a clear one.

        MEASURED on this host (systemd 259): `MemoryMax=192.192t` is "Failed to
        parse MemoryMax= value '192.192t': Invalid argument". The validator
        used to accept the lowercase spelling and the size was then normalised
        to the uppercase one — which CONCEALED the invalid input: the policy
        said yes, and the launch failed at systemd's parser instead.
        """
        with pytest.raises(ValueError) as caught:
            HostLimits(memory_max='512m')
        assert 'UPPERCASE' in str(caught.value), str(caught.value)
        assert HostLimits(memory_max='512M').memory_max == '512M'

    def test_the_accounting_unit_is_declared_by_the_policy(self):
        """WHAT the shared budget counts is a decision about the MACHINE, so it
        belongs to the root-owned host policy — and only these two units are
        accepted.

        The default is `build`: the budget is about BUILDS, and a session that
        runs four builds at once must not hold one slot for all of them.
        """
        assert HostLimits().heavy_accounting == 'build'
        assert HostLimits(heavy_accounting='command').heavy_accounting == 'command'
        assert HostLimits(heavy_accounting='build').heavy_accounting == 'build'
        with pytest.raises(ValueError) as caught:
            HostLimits(heavy_accounting='nonsense')
        assert 'nonsense' in str(caught.value), str(caught.value)

    def test_a_size_is_converted_in_decimal(self):
        """systemd parses a memory size in EXACT DECIMAL, and a binary float
        loses whole bytes where a decimal does not. MEASURED on this host
        (systemd 259): `192.192T` is 211317338765524 as systemd holds it, and
        211317338765525 through a float; `9007199254740993` is exact in
        decimal and ...992 through a float; and a fraction is TRUNCATED the
        way systemd truncates it — `1.234G` is 1324997410, which is
        `int(Decimal('1.234') * 1024**3)`. A check that compared the
        declaration with the cgroup through a float would report a mismatch
        that does not exist — and would miss a real one."""
        assert systemd.systemd_size_bytes('192.192T') == 211317338765524
        assert systemd.systemd_size_bytes('9007199254740993') == 9007199254740993
        assert systemd.systemd_size_bytes('10000000000000001') == 10000000000000001
        assert systemd.systemd_size_bytes('1.234G') == 1324997410
        assert systemd.systemd_size_bytes('192.192T') != int(192.192 * 1024**4)
        assert systemd.systemd_size_bytes('9007199254740993') != int(float('9007199254740993'))

    def test_a_memory_limit_is_held_as_whole_pages(self):
        """The kernel cannot enforce a limit that is not a whole number of
        pages, so it holds the declared size FLOORED to one. MEASURED on this
        host (systemd 259): `MemoryMax=1.234G` is declared 1324997410 and the
        cgroup's `memory.max` holds 1324994560; `MemoryMax=192.192T` is
        declared 211317338765524 and holds 211317338763264; and a plain
        `9007199254740993` is declared exactly and holds ...992. Without the
        floor the check would report a mismatch on every limit that is not
        page-aligned."""
        assert systemd.expected_value('MemoryMax', '1.234G') == '1324994560'
        assert systemd.expected_value('MemoryHigh', '1.234G') == '1324994560'
        assert systemd.expected_value('MemoryMax', '192.192T') == '211317338763264'
        assert systemd.expected_value('MemoryMax', '9007199254740993') == '9007199254740992'

    def test_the_kernel_never_holds_more_than_was_declared(self):
        """The floor rounds the limit DOWN, so the enforced limit is never
        larger than the declaration — the page rounding may cost a fraction
        of a page, but it may never buy one."""
        for value in ('1G', '512M', '1.234G', '192.192T', '9007199254740993', '10000000000000001'):
            declared = systemd.systemd_size_bytes(value)
            held = int(systemd.expected_value('MemoryMax', value))
            assert held <= declared, (value, held, declared)
            assert declared - held < systemd.PAGE_SIZE, (value, held, declared)

    def test_the_task_limit_is_the_number_itself(self):
        assert systemd.expected_value('TasksMax', '64') == '64'

    def test_the_control_files_are_the_kernels_own_names(self):
        assert systemd.CONTROL_FILES == {
            'CPUQuota': 'cpu.max',
            'MemoryHigh': 'memory.high',
            'MemoryMax': 'memory.max',
            # The swap cap is part of the memory cap, not a limit of its own:
            # without it `MemoryMax` is enforced and bypassed by swapping.
            'MemorySwapMax': 'memory.swap.max',
            'TasksMax': 'pids.max',
        }


class TestTheScope:
    """The arguments the launch is wrapped in."""

    def test_a_memory_cap_brings_its_swap_cap(self):
        """`MemoryMax` alone is enforced and then bypassed by swapping.

        MEASURED on this host (systemd 259): a scope given `MemoryMax=100M`
        alone reports `memory.swap.max` = `max`, so a session over its cap
        swaps instead of being stopped. The two travel together, and the swap
        cap comes AFTER the memory cap so a reader sees them as one decision.
        """
        properties = HostLimits(memory_max='100M').systemd_properties()
        assert ('MemorySwapMax', '0') in properties, properties
        names = [name for name, _ in properties]
        assert names.index('MemorySwapMax') == names.index('MemoryMax') + 1, names

    def test_a_swap_cap_without_a_memory_cap_is_not_declared(self):
        """On its own it would cap swap for a session whose memory is
        unlimited — a limit nobody asked for."""
        for limits in (HostLimits(), HostLimits(cpu_quota='50%', tasks_max=8)):
            assert 'MemorySwapMax' not in [name for name, _ in limits.systemd_properties()]

    def test_the_scope_carries_the_swap_cap_as_a_property(self):
        limits = HostLimits(memory_max='100M')
        argv = systemd.scope_argv('agent-session-1', limits.systemd_properties(), ['true'])
        assert '--property=MemorySwapMax=0' in argv, argv
        assert argv.index('--property=MemorySwapMax=0') < argv.index('--'), argv

    def test_the_scope_is_a_scope_and_not_a_service(self):
        """A service would be started by the manager and would outlive the
        launch; a scope is exactly "this process tree, right now"."""
        argv = systemd.scope_argv('agent-session-1', (), ['true'])
        assert argv[0] == systemd.SYSTEMD_RUN, argv
        assert '--user' in argv and '--scope' in argv, argv
        assert '--unit=agent-session-1' in argv, argv
        assert argv[-2:] == ['--', 'true'], argv

    def test_the_limits_ride_along_as_properties(self):
        argv = systemd.scope_argv('agent-session-1', LIMITS.systemd_properties(), ['true'])
        for name, value in LIMITS.systemd_properties():
            assert f'--property={name}={value}' in argv, argv

    def test_the_agent_command_is_not_variable_expanded(self):
        """systemd-run expands `${VARIABLE}` in the command it is given.

        The command is the AGENT's, not the launcher's: MEASURED on this host
        (systemd 259), `run -- sh -c 'printf "<%s>" "${TMPDIR}"'` answered the
        launcher's `/tmp` where the shell should have been handed the literal
        text, so a script whose own quoting was meant to be interpreted ran
        against words systemd rewritten. `--expand-environment=no` keeps the
        agent's argv the agent's.
        """
        argv = systemd.scope_argv('agent-session-1', (), ['/bin/sh', '-c', 'printf "<%s>" "${TMPDIR}"'])
        assert '--expand-environment=no' in argv, argv
        # ...and it comes BEFORE the `--`, or it would be handed to the command.
        assert argv.index('--expand-environment=no') < argv.index('--'), argv

    def test_neither_wait_nor_remain_after_exit_is_asked_for(self):
        """systemd refuses both in scope mode (measured), and neither is
        needed: `systemd-run` waits for the scope's command and exits with its
        exit code."""
        argv = systemd.scope_argv('agent-session-1', (), ['true'])
        assert '--wait' not in argv, argv
        assert '--remain-after-exit' not in argv, argv

    def test_the_unit_name_carries_the_session_id(self):
        """Two agent sessions may run at once, and a unit name is unique — so
        the name carries the session's own id."""
        session = systemd.SessionId('0123456789abcdef0123456789abcdef')
        assert systemd.unit_name(session) == 'agent-session-0123456789abcdef0123456789abcdef'


class TestTheHierarchy:
    """Which cgroup hierarchy the host runs — and who may enforce limits on
    it.

    systemd.resource-control(5), MEASURED on this host's man page (systemd
    259): "Note that controller delegation to less privileged code is only
    safe on the unified control group hierarchy. Accordingly, access to the
    specified controllers will not be granted to unprivileged services on the
    legacy hierarchy, even when requested." A user manager IS an unprivileged
    service, so the answer is a yes on the unified hierarchy only.
    """

    def test_a_unified_host_is_told_apart(self):
        """MEASURED on this host: `/proc/self/cgroup` holds the single line
        `0::/`."""
        assert systemd.hierarchy_of(['0::/']) == systemd.HIERARCHY_UNIFIED

    def test_a_legacy_host_is_told_apart(self):
        """The legacy controllers are named by their own lines, and none of
        them is the unified one."""
        lines = ['12:cpuset:/', '11:memory:/user.slice', '10:cpu,cpuacct:/']
        assert systemd.hierarchy_of(lines) == systemd.HIERARCHY_LEGACY

    def test_a_hybrid_host_is_told_apart(self):
        assert systemd.hierarchy_of(['0::/user.slice', '7:cpu,cpuacct:/']) == systemd.HIERARCHY_HYBRID

    def test_an_empty_file_is_not_a_yes(self):
        """A file that says nothing establishes nothing."""
        assert systemd.hierarchy_of([]) == systemd.HIERARCHY_UNKNOWN

    def test_only_the_unified_hierarchy_lets_a_user_manager_limit(self):
        assert systemd.user_manager_may_limit(systemd.HIERARCHY_UNIFIED) is True
        assert systemd.user_manager_may_limit(systemd.HIERARCHY_LEGACY) is False
        assert systemd.user_manager_may_limit(systemd.HIERARCHY_HYBRID) is False
        assert systemd.user_manager_may_limit(systemd.HIERARCHY_UNKNOWN) is False


class TestTheLaunch:
    """What the launcher does with the limits."""

    def test_the_whole_launch_runs_in_one_scope(self, tree, unified):
        """The `sudo` transition, the namespace and the agent are one unit: the
        process tree is tracked, and a limit applies to all of it."""
        launcher = build_launcher(tree.context(), scope=lambda: True, limits=LIMITS)
        command = launcher.command(('true',))
        assert command[0] == 'sudo', command
        assert systemd.SYSTEMD_RUN in command, command
        assert '--scope' in command, command
        assert launcher.unit.startswith('agent-session-'), launcher.unit

    def test_the_scope_is_created_inside_the_transition(self, tree):
        """THE AGENT'S OWN MANAGER HOLDS THE UNIT.

        A manager belongs to ONE user and answers that user and nobody else,
        so a scope created in the developer's manager does not hold the agent's
        tree: MEASURED on this host, the unit was gone (`LoadState=not-found`)
        after the uid transition, the agent's process sat in the session scope
        systemd gives a process that changed its uid, and the declared limits
        were not applied to it (`memory.max` = `max`).

        So the scope is created INSIDE the `sudo` transition — by the identity
        it is meant to hold — and the agent's own runtime directory is what
        tells `systemd-run` which bus to ask.
        """
        launcher = build_launcher(tree.context(), scope=lambda: True)
        command = launcher.command(('true',))
        assert command.index(systemd.SYSTEMD_RUN) > command.index('sudo'), command
        assert '--user' in command[command.index(systemd.SYSTEMD_RUN):], command
        assert 'XDG_RUNTIME_DIR=/run/user/2001' in command, command

    def test_the_scope_carries_the_declared_limits(self, tree, unified):
        launcher = build_launcher(tree.context(), scope=lambda: True, limits=LIMITS)
        command = launcher.command(('true',))
        assert '--property=MemoryMax=1G' in command, command
        assert '--property=CPUQuota=50%' in command, command

    def test_a_promised_limit_that_cannot_be_applied_is_a_refusal(self, tree, unified):
        """No user manager, no scope, no cap. A limit that was promised and
        cannot be applied is not a limit."""
        launcher = build_launcher(tree.context(), scope=lambda: False, limits=LIMITS)
        with pytest.raises(AgentAccountError, match='no systemd user manager'):
            launcher.command(('true',))

    def test_a_host_without_a_user_manager_refuses_the_launch(self, tree):
        """The unit is not optional. The acceptance criterion of the issue is
        that the agent's process tree is tracked and terminated as a unit: a
        tree that nothing owns is a tree whose processes outlive the session,
        and a launch that quietly dropped the scope would report a success it
        did not deliver. So this refuses with or without limits."""
        launcher = build_launcher(tree.context(), scope=lambda: False)
        with pytest.raises(AgentAccountError, match='no systemd user manager'):
            launcher.command(('true',))

    def test_the_step_is_handed_the_session_it_publishes(self, tree, capsys):
        """THE STEP PUBLISHES THE SESSION, not the launcher.

        The launcher speaks BEFORE the transition, where the scope may still
        be refused — and a client that was handed the id of a session that
        does not exist has to guess whether to keep polling. The step runs
        INSIDE the scope, so there the session exists: it is the one that
        publishes the name the client can stop.

        So the launcher hands the step the session's own name, and says
        nothing about a session itself.
        """
        launcher = build_launcher(tree.context(), scope=lambda: True, execvp=lambda name, argv: None)
        command = launcher.command(('true',))
        assert '--session' in command, command
        assert command[command.index('--session') + 1] == launcher.session.value, command
        launcher.run(('true',))
        err = capsys.readouterr().err
        assert 'session:' not in err, err

    def test_the_limits_reach_the_step_that_reports_them(self, tree, unified):
        """The limits the scope carries are the limits the step publishes:
        the client is told what its session is capped at, and the step is the
        one that speaks — from inside the scope."""
        launcher = build_launcher(tree.context(), scope=lambda: True, limits=LIMITS)
        command = launcher.command(('true',))
        assert '--limit' in command, command
        assert 'MemoryMax=1G' in command, command

    @pytest.mark.parametrize(
        'hierarchy,which',
        (
            (systemd.HIERARCHY_LEGACY, 'the legacy (cgroup v1)'),
            (systemd.HIERARCHY_HYBRID, 'a hybrid'),
            (systemd.HIERARCHY_UNKNOWN, 'an unknown'),
        ),
    )
    def test_a_limit_the_manager_cannot_enforce_is_a_refusal(self, tree, monkeypatch, hierarchy, which):
        """A USER manager may not enforce resource control on the legacy (v1)
        hierarchy: systemd.resource-control(5) says the controllers are not
        granted to unprivileged services there, even when requested. A user
        manager IS an unprivileged service, so the limits would be DECLARED
        to systemd and never applied — and a cap that is not applied is not a
        cap, it is a promise the launch cannot keep.

        So the launch is refused, and the refusal names both ways out: drop
        the limits and the scope becomes a lifecycle-only one, or move to a
        host with the unified hierarchy.
        """
        monkeypatch.setattr(systemd, 'cgroup_hierarchy', lambda: hierarchy)
        launcher = build_launcher(tree.context(), scope=lambda: True, limits=LIMITS)
        with pytest.raises(AgentAccountError) as caught:
            launcher.command(('true',))
        message = str(caught.value)
        assert which in message, message
        assert 'unified cgroup v2' in message, message
        assert 'lifecycle-only scope' in message, message

    def test_a_scope_without_limits_works_on_any_hierarchy(self, tree, monkeypatch):
        """THE SCOPE IS NOT THE PROBLEM. It tracks and terminates the agent's
        process tree as a unit, and that needs no controller at all — so a
        host that declares no limits launches on the legacy hierarchy too.
        """
        monkeypatch.setattr(systemd, 'cgroup_hierarchy', lambda: systemd.HIERARCHY_LEGACY)
        launcher = build_launcher(tree.context(), scope=lambda: True)
        command = launcher.command(('true',))
        assert systemd.SYSTEMD_RUN in command, command
        assert '--scope' in command, command
        assert not [word for word in command if word.startswith('--property=')], command


class TestTheVerdict:
    """`check` and the limits the kernel really enforces."""

    def _checker(self, tree):
        checker = build_checker(tree.context())
        checker.report = Report()
        return checker

    def _with_limits(self, tree, monkeypatch, limits=LIMITS, manager=True, answer=None):
        """A host that declares limits, with the manager and the answer faked."""
        monkeypatch.setattr(check_module, 'read_host_limits', lambda path: limits)
        # The SAME predicate the launcher asks, so `check` cannot certify a host
        # whose `run` refuses: the tool that creates the scope AND the manager
        # that would hold it.
        monkeypatch.setattr(check_module, 'scope_reachable', lambda uid: manager)
        ctx = tree.context()
        ctx.runner.responses = (
            (('/usr/bin/env',), Result(0, answer or '', '')),
            (('sudo',), Result(0, answer or '', '')),
        )
        return build_checker(ctx)

    def test_a_host_without_limits_is_a_note_and_not_a_failure(self, tree, capsys, monkeypatch):
        """Nothing was promised, so nothing is missing — as long as the session
        can hold the scope every launch needs."""
        checker = self._checker(tree)
        monkeypatch.setattr(check_module, 'read_host_limits', lambda path: None)
        monkeypatch.setattr(check_module, 'scope_reachable', lambda uid: True)
        checker._resource_limits()
        out = capsys.readouterr().out
        assert 'NOTE' in out, out
        assert 'FAIL' not in out, out

    def test_a_session_without_a_user_manager_cannot_launch_an_agent(self, tree, capsys, monkeypatch):
        """The scope is what makes the agent's process tree a unit, so the
        manager is needed even when the policy declares no limits — the launch
        refuses without it."""
        checker = self._checker(tree)
        monkeypatch.setattr(check_module, 'read_host_limits', lambda path: None)
        monkeypatch.setattr(check_module, 'scope_reachable', lambda uid: False)
        checker._resource_limits()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert 'no systemd user manager' in out, out

    def test_limits_without_a_user_manager_are_a_failure(self, tree, capsys, monkeypatch):
        """A cap that cannot be applied is a broken promise, not a note."""
        checker = self._with_limits(tree, monkeypatch, manager=False)
        checker._resource_limits()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert 'no systemd user manager' in out, out

    def test_a_manager_that_cannot_be_established_is_unverified(self, tree, capsys, monkeypatch):
        """"I COULD NOT BE TOLD" IS NEITHER A YES NOR A NO.

        The developer's processes could not be read, so the directory their
        manager listens in is not known here. Turning that into a FAILURE
        would report a host as broken that may be perfectly fine, and turning
        it into a PASS would certify a host whose `run` may refuse. So the
        answer is UNVERIFIED — the boundary was not examined.
        """
        checker = self._checker(tree)
        monkeypatch.setattr(check_module, 'read_host_limits', lambda path: None)
        monkeypatch.setattr(check_module, 'scope_reachable', lambda uid: None)
        checker._resource_limits()
        out = capsys.readouterr().out
        assert 'UNVERIFIED' in out, out
        assert 'FAIL' not in out, out

    def test_a_scope_that_cannot_be_created_without_limits_is_a_failure(self, tree, capsys, monkeypatch):
        """The scope is not only the cap, it is the UNIT that owns the agent's
        process tree. A host that cannot hold one is a host whose `run`
        refuses, and a check that passes such a host certifies a lifecycle
        management that does not work."""
        checker = self._checker(tree)
        monkeypatch.setattr(check_module, 'read_host_limits', lambda path: None)
        monkeypatch.setattr(check_module, 'scope_reachable', lambda uid: True)
        ctx = tree.context()
        ctx.runner.responses = (
            (('/usr/bin/env',), Result(1, '', 'Failed to create scope')),
            (('sudo',), Result(1, '', 'Failed to create scope')),
        )
        checker = build_checker(ctx)
        checker._resource_limits()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert 'a scope cannot be created here' in out, out

    def test_the_kernel_is_the_authority(self, tree, capsys, monkeypatch):
        """The declaration is a request; the cgroup files are the answer."""
        answer = json.dumps({
            'cpu.max': '50000 100000',
            'memory.high': '536870912',
            'memory.max': '1073741824',
            'memory.swap.max': '0',
            'pids.max': '64',
            'hierarchy': 'unified',
        })
        checker = self._with_limits(tree, monkeypatch, answer=answer)
        checker._resource_limits()
        out = capsys.readouterr().out
        assert 'FAIL' not in out, out
        assert 'cpu.max = 50000 100000' in out, out
        assert 'memory.max = 1073741824' in out, out
        assert 'memory.swap.max = 0' in out, out

    def test_a_cgroup_that_holds_something_else_is_a_failure(self, tree, capsys, monkeypatch):
        """The whole point of reading the kernel back: a limit that was asked
        for and is not what the cgroup holds is not enforced."""
        answer = json.dumps({
            'cpu.max': 'max 100000',
            'memory.high': '536870912',
            'memory.max': '1073741824',
            'pids.max': '64',
            'hierarchy': 'unified',
        })
        checker = self._with_limits(tree, monkeypatch, answer=answer)
        checker._resource_limits()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert 'not what the kernel enforces' in out, out

    def test_a_scope_that_cannot_be_created_is_a_failure(self, tree, capsys, monkeypatch):
        monkeypatch.setattr(check_module, 'read_host_limits', lambda path: LIMITS)
        monkeypatch.setattr(check_module, 'scope_reachable', lambda uid: True)
        ctx = tree.context()
        ctx.runner.responses = (
            (('/usr/bin/env',), Result(1, '', 'Failed to create scope')),
            (('sudo',), Result(1, '', 'Failed to create scope')),
        )
        checker = build_checker(ctx)
        checker._resource_limits()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert 'could not be enforced here' in out, out

    def test_a_legacy_hierarchy_is_unverified_and_not_a_failure(self, tree, capsys, monkeypatch):
        """The probe reads the UNIFIED hierarchy's files. A host that runs the
        legacy (v1) controllers has no `cpu.max` and no `memory.max` to read.

        So the answer is UNVERIFIED, not FAIL: a check that reports "the limit
        is not enforced" about a host that enforces it is lying, and a check
        that reports PASS about a limit it could not read is lying too.

        AND THE SCOPE BELONGS TO A USER MANAGER, so on the legacy hierarchy
        the limits are not merely unverifiable here: systemd does not grant
        the controllers to an unprivileged service there at all, which is why
        `run` REFUSES a launch that declares them.
        """
        checker = self._with_limits(tree, monkeypatch, answer=json.dumps({
            'cpu.max': None,
            'memory.high': None,
            'memory.max': None,
            'pids.max': None,
            'hierarchy': 'legacy',
        }))
        checker._resource_limits()
        out = capsys.readouterr().out
        assert 'FAIL' not in out, out
        assert 'UNVERIFIED' in out, out
        assert 'legacy cgroup v1' in out, out
        assert 'not VERIFIED' in out, out

    def test_a_hybrid_hierarchy_is_unverified_too(self, tree, capsys, monkeypatch):
        """A hybrid host mounts both: the unified hierarchy is there for some
        controllers and the v1 ones for the rest. The probe's files are not
        the ones the limits are enforced through, so the answer is the same."""
        checker = self._with_limits(tree, monkeypatch, answer=json.dumps({
            'cpu.max': None,
            'memory.high': None,
            'memory.max': None,
            'pids.max': None,
            'hierarchy': 'hybrid',
        }))
        checker._resource_limits()
        out = capsys.readouterr().out
        assert 'FAIL' not in out, out
        assert 'UNVERIFIED' in out, out
        assert 'hybrid' in out, out

    def test_a_probe_that_does_not_say_which_hierarchy_is_unverified(self, tree, capsys, monkeypatch):
        """"I could not look" is not "it is the unified one": an answer that
        does not name the hierarchy cannot be used to certify a limit."""
        checker = self._with_limits(tree, monkeypatch, answer=json.dumps({
            'cpu.max': '50000 100000',
            'memory.high': '536870912',
            'memory.max': '1073741824',
            'pids.max': '64',
        }))
        checker._resource_limits()
        out = capsys.readouterr().out
        assert 'FAIL' not in out, out
        assert 'UNVERIFIED' in out, out

    def test_the_probe_asks_the_agents_own_manager(self, tree, capsys, monkeypatch):
        """A verdict about a different manager would be about a different
        host: systemd's user manager only answers the user it belongs to, and
        the scope that holds the agent's tree is the agent's own manager's
        scope.

        MEASURED on this host: a scope created in the developer's manager was
        gone after the uid transition, and the declared limits were not
        applied to the agent's tree.
        """
        checker = self._with_limits(tree, monkeypatch, answer=json.dumps({
            'cpu.max': '50000 100000',
            'memory.high': '536870912',
            'memory.max': '1073741824',
            'pids.max': '64',
            'hierarchy': 'unified',
        }))
        checker._resource_limits()
        asked = [argv for argv in checker.runner.executed if argv[0] in ('/usr/bin/env', 'sudo')]
        assert asked, checker.runner.executed
        assert asked[0][:3] == ['sudo', '--non-interactive', '--user=agent'], asked
        assert any('XDG_RUNTIME_DIR=/run/user/2001' in part for part in asked[0]), asked


class TestTheManager:
    """WHICH manager holds the agent's scope, and whether it can be reached.

    A manager belongs to ONE user and answers that user and nobody else, so
    the scope has to be created in the AGENT's own manager — and the agent's
    manager is the one systemd starts for that account, at the conventional
    `/run/user/<uid>`. The developer may not read the agent's process
    environments, so the directory cannot be ASKED for: it is where that
    manager listens.
    """

    def test_the_agents_manager_is_the_conventional_path(self):
        """The agent is a system account without a login session, so its
        manager is the one systemd starts for it — at `/run/user/<uid>`."""
        assert systemd.agent_runtime_dir(4242) == systemd.Path('/run/user/4242')

    def test_the_session_of_this_process_names_its_own_manager(self, tree, monkeypatch):
        """MEASURED on this host: the session's `XDG_RUNTIME_DIR` is
        `/run/user/1000`, and a check that hard-codes that path answers about
        a directory the launch may never use."""
        runtime = tree.tmp / 'run'
        monkeypatch.setenv('XDG_RUNTIME_DIR', str(runtime))
        assert systemd.own_runtime_dir() == runtime

    def test_without_a_variable_the_conventional_place_is_asked(self, monkeypatch):
        """A container may have the manager without the variable."""
        monkeypatch.delenv('XDG_RUNTIME_DIR', raising=False)
        assert systemd.own_runtime_dir() == systemd.Path(f'/run/user/{os.getuid()}')

    def test_a_directory_with_no_manager_is_not_the_answer(self, tmp_path):
        """The conventional path comes first, and it is only used when it
        ANSWERS: a directory that holds no socket holds no manager."""
        runtime = tmp_path / 'run'
        (runtime / 'systemd').mkdir(parents=True)
        assert not systemd._carries_a_manager_socket(runtime, os.getuid())

    def test_a_socket_that_is_not_a_socket_is_not_a_manager(self, tmp_path):
        """The evidence is a SOCKET: a regular file with the right name is not
        one, and a check that believed it would report a manager that answers
        nothing."""
        runtime = tmp_path / 'run'
        (runtime / 'systemd').mkdir(parents=True)
        (runtime / 'systemd' / 'private').write_text('', encoding='utf-8')
        assert not systemd._carries_a_manager_socket(runtime, os.getuid())

    def test_a_socket_of_another_user_is_not_that_users_manager(self, tmp_path):
        """The manager's socket belongs to the user it answers for: systemd
        creates it as that user, so a socket owned by somebody else is not
        this user's manager."""
        runtime = tmp_path / 'run'
        (runtime / 'systemd').mkdir(parents=True)
        path = runtime / 'systemd' / 'private'
        server = socket.socket(socket.AF_UNIX)
        try:
            server.bind(str(path))
        finally:
            server.close()
        assert stat.S_ISSOCK(os.stat(path).st_mode)
        # The socket is this session's own, so it answers for THIS uid.
        assert systemd._carries_a_manager_socket(runtime, os.getuid())
        assert not systemd._carries_a_manager_socket(runtime, os.getuid() + 1)

    def test_a_plain_file_at_the_socket_path_is_not_a_manager(self, tmp_path, monkeypatch):
        """The PATH is not the proof: a file with the manager's name in it is
        not a manager, and a check that believed it would report a manager
        that answers nothing."""
        runtime = tmp_path / 'run'
        (runtime / 'systemd').mkdir(parents=True)
        (runtime / 'systemd' / 'private').write_text('', encoding='utf-8')
        monkeypatch.setattr(systemd, 'agent_runtime_dir', lambda uid: runtime)
        assert not systemd.manager_socket_present(os.getuid())
        assert not systemd.manager_ready(AGENT, os.getuid(), FakeRunner())

    def test_a_socket_of_another_user_is_not_this_users_manager(self, tmp_path, monkeypatch):
        """The manager's socket belongs to the user it answers for, so a
        socket owned by somebody else is not this user's manager."""
        runtime = tmp_path / 'run'
        (runtime / 'systemd').mkdir(parents=True)
        monkeypatch.setattr(systemd, 'agent_runtime_dir', lambda uid: runtime)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(runtime / 'systemd' / 'private'))
            assert not systemd.manager_ready(AGENT, os.getuid() + 1, FakeRunner())

    def test_a_socket_nobody_listens_on_is_not_a_manager(self, tmp_path, monkeypatch):
        """THE MARK IS NOT THE PROOF. A manager that died leaves its socket
        behind, and a socket nobody listens on cannot create a scope — so
        the manager is not ready, however present its socket is."""
        runtime = tmp_path / 'run'
        (runtime / 'systemd').mkdir(parents=True)
        stale = socket.socket(socket.AF_UNIX)
        stale.bind(str(runtime / 'systemd' / 'private'))
        stale.close()
        monkeypatch.setattr(systemd, 'agent_runtime_dir', lambda uid: runtime)
        assert systemd.manager_socket_present(os.getuid())
        runner = FakeRunner()
        runner.responses = ((('/usr/bin/env',), Result(1, '', 'no manager here')),)
        assert not systemd.manager_ready(AGENT, os.getuid(), runner)

    def test_a_manager_that_creates_a_scope_is_ready(self, tmp_path, monkeypatch):
        """THE PROOF IS A SCOPE. The manager that answers is the one that can
        hold the agent's tree, and it is asked by creating one — the very
        thing the launcher does."""
        runtime = tmp_path / 'run'
        (runtime / 'systemd').mkdir(parents=True)
        monkeypatch.setattr(systemd, 'agent_runtime_dir', lambda uid: runtime)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(runtime / 'systemd' / 'private'))
            assert systemd.manager_ready(AGENT, os.getuid(), FakeRunner())

    def test_the_wait_is_spent_on_a_manager_that_does_not_answer(self, tmp_path, monkeypatch):
        """The wait is for a manager that REALLY works: a socket that is there
        while the scope cannot be created is not a manager yet, and the wait
        is spent on it."""
        runtime = tmp_path / 'run'
        (runtime / 'systemd').mkdir(parents=True)
        monkeypatch.setattr(systemd, 'agent_runtime_dir', lambda uid: runtime)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(runtime / 'systemd' / 'private'))
            runner = FakeRunner()
            runner.responses = ((('/usr/bin/env',), Result(1, '', 'not yet')),)
            assert not systemd.wait_for_manager(AGENT, os.getuid(), runner, timeout=0.05)

    def test_the_wait_does_not_outlive_its_own_deadline(self, tmp_path, monkeypatch):
        """A PROBE THAT HANGS MUST NOT KEEP THE CALLER PAST THE DEADLINE.

        The wait is 15 seconds by contract, so a sudo or a systemd-run that
        never answers must not turn it into an unbounded wait: the probe is
        given the time that is LEFT, and the wait ends when the time is up.
        """
        runtime = tmp_path / 'run'
        (runtime / 'systemd').mkdir(parents=True)
        monkeypatch.setattr(systemd, 'agent_runtime_dir', lambda uid: runtime)
        monkeypatch.setattr(
            systemd, 'scope_probe_argv',
            lambda *a, **k: [sys.executable, '-c', 'import time; time.sleep(30)'],
        )
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(runtime / 'systemd' / 'private'))
            started = time.monotonic()
            ready = systemd.wait_for_manager(
                AGENT, os.getuid(), Runner(), timeout=1.0)
            elapsed = time.monotonic() - started
        assert not ready
        assert elapsed < 10, f'the wait outlived its deadline: {elapsed:.1f}s'

    def test_the_probe_is_given_the_time_that_is_left(self, tmp_path, monkeypatch):
        """EVERY ATTEMPT GETS THE REMAINDER, NOT THE WHOLE BUDGET.

        A probe that is given the whole budget every time would answer the
        question "can this host run the probe" and not the question "is the
        manager ready within the time the caller agreed to wait".
        """
        runtime = tmp_path / 'run'
        (runtime / 'systemd').mkdir(parents=True)
        monkeypatch.setattr(systemd, 'agent_runtime_dir', lambda uid: runtime)
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(runtime / 'systemd' / 'private'))
            runner = FakeRunner()
            runner.responses = ((('/usr/bin/env',), Result(1, '', 'not yet')),)
            assert not systemd.wait_for_manager(
                AGENT, os.getuid(), runner, timeout=1.0)
        assert runner.timeouts, runner.executed
        assert all(t is not None for t in runner.timeouts), runner.timeouts
        assert all(0 < t <= 1.0 for t in runner.timeouts), runner.timeouts
        assert runner.timeouts == sorted(runner.timeouts, reverse=True), runner.timeouts

    def test_everybody_asks_the_manager_the_same_question(self):
        """ONE argv for check, apply and the launcher: the scope that proves
        the manager works is created the same way each time."""
        argv = systemd.scope_probe_argv(AGENT, 2001, 'agent-ready-x', (), systemd.READY_COMMAND)
        assert '--user' in argv and '--scope' in argv, argv
        assert argv[-1] == '/bin/true', argv

    def test_the_tool_is_the_hosts_own(self):
        """Absolute on purpose: it is the HOST's systemd, never whatever the
        agent's PATH would resolve to."""
        assert systemd.SYSTEMD_RUN == '/usr/bin/systemd-run'
        assert isinstance(systemd.systemd_run_available(), bool)

    def test_a_scope_needs_the_tool(self, tree, monkeypatch):
        """The tool that creates the scope has to be there, at the absolute
        path the launcher puts in its argv — a socket on its own is not
        enough."""
        monkeypatch.setattr(systemd, 'SYSTEMD_RUN', str(tree.tmp / 'systemd-run'))
        monkeypatch.setattr(systemd, 'USER_MANAGER_TEMPLATES', ())
        assert not systemd.scope_reachable(os.getuid()), 'no systemd-run: no scope'
        (tree.tmp / 'systemd-run').touch()
        assert systemd.scope_reachable(os.getuid())

    def test_a_manager_that_is_not_running_is_still_reachable(self, tree, monkeypatch):
        """A manager that is not LISTENING is not a manager that cannot be
        reached: `systemd-run --user` starts `user@<uid>.service` on demand.

        MEASURED on this host: the agent's manager was `inactive (dead)` and
        `/run/user/1001` did not exist at all, and `systemd-run --user` as the
        agent started the manager itself — the scope it then created held the
        tree and carried the declared limits.
        """
        monkeypatch.setattr(systemd, 'SYSTEMD_RUN', str(tree.tmp / 'systemd-run'))
        (tree.tmp / 'systemd-run').touch()
        monkeypatch.setattr(systemd, 'USER_MANAGER_TEMPLATES', (str(tree.tmp / 'user@.service'),))
        assert not systemd.scope_reachable(4242), 'nothing here could start a manager'
        (tree.tmp / 'user@.service').touch()
        assert systemd.scope_reachable(4242)

    def test_the_check_and_the_launcher_ask_the_same_question(self, tree, monkeypatch):
        """A check that certifies a host whose `run` refuses is a check that
        lies, so the two predicates have to answer the same."""
        runtime = tree.tmp / 'run'
        (runtime / 'systemd').mkdir(parents=True)
        monkeypatch.setenv('XDG_RUNTIME_DIR', str(runtime))
        monkeypatch.setattr(systemd, 'SYSTEMD_RUN', str(tree.tmp / 'systemd-run'))
        (tree.tmp / 'systemd-run').touch()
        monkeypatch.setattr(systemd, 'USER_MANAGER_TEMPLATES', ())
        assert not systemd.scope_reachable(os.getuid())
        # The manager's mark is a SOCKET, and it belongs to the user it
        # answers for — a plain file that sits there is not a manager.
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(runtime / 'systemd' / 'private'))
            assert systemd.scope_reachable(os.getuid())


class TestTheBusyIdentity:
    """Whether the agent's OWN user manager counts as a session of the agent.

    A manager that lingers runs for as long as the account does, and it is
    idle: it holds no pool and runs no build. So it must not make the
    account look busy — otherwise every later `apply` and `rollback`
    refuses a host the agent is doing nothing on.
    """

    UID = 2001
    #: MEASURED in the guest: the manager — and the `(sd-pam)` helper it
    #: spawns — run in the manager's own `init.scope`.
    MANAGER = '/user.slice/user-2001.slice/user@2001.service/init.scope'
    #: A session of the agent runs in a scope of its own, under the manager.
    SESSION = '/user.slice/user-2001.slice/user@2001.service/app.slice/agent-session-x.scope'

    def _accounts(self, pids):
        accounts = FakeAccounts(
            users={AGENT: PasswdEntry(AGENT, self.UID, self.UID, '/home/agent', '/bin/bash')}
        )
        accounts.running[self.UID] = list(pids)
        return accounts

    def _cfg(self):
        return Config(agent_user=AGENT, dev_name=DEV, dev_home='/home/devel')

    def test_the_manager_of_the_identity_is_not_a_session(self, monkeypatch):
        """The manager and its helper are the account's infrastructure, not
        a session of the agent."""
        monkeypatch.setattr(systemd, 'process_cgroup', lambda pid: self.MANAGER)
        systemd.require_no_running_agent(self._cfg(), self._accounts([10, 11]))

    def test_a_session_of_the_identity_is_busy(self, monkeypatch):
        """A session runs in a scope of its own, and it is the session that
        holds the pool."""
        monkeypatch.setattr(systemd, 'process_cgroup', lambda pid: self.SESSION)
        with pytest.raises(AgentAccountError) as caught:
            systemd.require_no_running_agent(self._cfg(), self._accounts([12]))
        message = str(caught.value)
        assert 'has running processes (pid 12)' in message, message

    def test_a_process_that_is_gone_is_busy(self, monkeypatch):
        """A process that cannot be looked at NOW cannot be declared idle.

        The list was taken a moment ago, and the process was there then. It
        may be gone — but "I could not look" is not "it is idle", and the
        pool must not be changed under a session that may still be running.
        """
        monkeypatch.setattr(systemd, 'process_cgroup', lambda pid: None)
        with pytest.raises(AgentAccountError) as caught:
            systemd.require_no_running_agent(self._cfg(), self._accounts([13]))
        assert 'has running processes (pid 13)' in str(caught.value), str(caught.value)
        assert systemd.sessions_of([13], self.UID) == [13]

    def test_a_process_that_cannot_be_placed_is_busy(self, monkeypatch):
        """A file without a unified line cannot place the process — a legacy
        hierarchy — and a process that cannot be placed is not an idle one."""
        monkeypatch.setattr(systemd, 'process_cgroup', lambda pid: '')
        with pytest.raises(AgentAccountError) as caught:
            systemd.require_no_running_agent(self._cfg(), self._accounts([14]))
        assert 'has running processes (pid 14)' in str(caught.value), str(caught.value)

    def test_a_cgroup_that_cannot_be_read_is_a_refusal(self, monkeypatch):
        """"I could not look" is not "it is gone"."""

        def denied(self, **kwargs):
            raise PermissionError(errno.EACCES, 'Permission denied')

        monkeypatch.setattr(Path, 'read_text', denied)
        with pytest.raises(AgentAccountError) as caught:
            systemd.process_cgroup(15)
        message = str(caught.value)
        assert 'cannot read the cgroup of the process 15' in message, message

    def test_the_manager_is_told_apart_by_its_cgroup(self, monkeypatch):
        monkeypatch.setattr(systemd, 'process_cgroup', lambda pid: self.MANAGER)
        assert systemd.sessions_of([10, 11], self.UID) == []
        monkeypatch.setattr(systemd, 'process_cgroup', lambda pid: self.SESSION)
        assert systemd.sessions_of([10, 11], self.UID) == [10, 11]

    def test_the_manager_of_another_account_is_not_this_ones(self, monkeypatch):
        """The unit is named after the uid, so another account's manager is
        another account's infrastructure."""
        monkeypatch.setattr(systemd, 'process_cgroup', lambda pid: self.MANAGER)
        assert systemd.sessions_of([10], 4242) == [10]

    def test_the_unified_line_is_the_cgroup_path(self, monkeypatch):
        manager = self.MANAGER
        monkeypatch.setattr(Path, 'read_text', lambda path, **kwargs: '0::' + manager + '\n')
        assert systemd.process_cgroup(16) == manager

    def test_a_process_that_does_not_exist_has_no_cgroup(self):
        """A pid that is not there has no `/proc` entry to read."""
        assert systemd.process_cgroup(99999999) is None


def _the_state_of(pid: int) -> str:
    """What the host says about a process -- for a diagnostic that has to
    say WHAT it saw.

    A process that is gone has no state to read, and a process that cannot
    be read has no state either: both say "gone", because both mean the
    question cannot be answered with a state, and the caller wants to know
    that the process is not running.
    """
    try:
        stat = Path(f'/proc/{pid}/stat').read_bytes().decode('utf-8', 'replace')
    except OSError:
        return 'gone'
    return stat.rsplit(') ', 1)[-1].split(' ', 1)[0]


def _the_host_of_the_bound() -> str:
    """The host's own `timeout` and its shell -- for the same reason.

    The bound is coreutils' job, and what it does to a process group is
    coreutils' business: a diagnostic about the bound says WHICH coreutils
    and WHICH shell said it, so the answer is not guessed at afterwards.
    """
    version = ''
    try:
        version = subprocess.run(
            [systemd.TIMEOUT, '--version'], capture_output=True, text=True, timeout=10
        ).stdout.splitlines()[0]
    except (OSError, IndexError, subprocess.SubprocessError):
        version = 'unknown'
    return f'{version}; sh={os.readlink("/bin/sh") if os.path.exists("/bin/sh") else "?"}'


def _still_running(pid: int) -> bool:
    """Whether that process is still running — a zombie is not running.

    The entry can be gone between the question and the read, and a process
    name is bytes: so the read is forgiving, and a process that cannot be
    read is not a running process.
    """
    try:
        stat = Path(f'/proc/{pid}/stat').read_bytes().decode('utf-8', 'replace')
    except OSError:
        return False
    state = stat.rsplit(') ', 1)[-1].split(' ', 1)[0]
    return state != 'Z'


def _the_bound_killed_it(returncode: int) -> bool:
    """Whether the exit status says the BOUND killed the command.

    THE SAME DEATH IS REPORTED IN THREE WAYS, and which one a host gives
    is the host's coreutils and not this tool's business:

    * 124 -- the command ran out of time;
    * -9 -- the process was killed by SIGKILL, which is how Python reports
      a signal;
    * 137 -- the same death as the exit status 128 + the signal, which is
      what a timeout of an older coreutils reports instead of raising the
      signal on itself.

    A test that names only one of them fails on a host that gives another,
    and it fails on the ASSERTION about the death -- not on the bound.
    """
    return returncode in (124, -signal.SIGKILL, 128 + signal.SIGKILL)


class TestTheBound:
    """The bound the manager's command carries — against a REAL process.

    The bound is what keeps the agent's own command from outliving the
    deadline, and the process it has to deal with is one that IGNORES
    SIGTERM: that is what the hard stop is for. And the process it has to
    deal with is a TREE, not a leader: a descendant that holds the pipes
    open would keep the tool waiting long after the question ran out of
    time.
    """

    def _bound_of(self, argv, seconds: float) -> list[str]:
        """The argv of a command that must be dead by now, in seconds."""
        if not systemd.can_bound(5.0):
            pytest.skip('this host has no usable timeout')
        return systemd.bounded_argv(argv, int(time.monotonic_ns() + seconds * 1e9))

    def test_the_bound_kills_the_whole_tree(self, tmp_path):
        """THE BOUND ESCALATES, AND THE WHOLE TREE IS GONE. The command is
        told to stop, and when it does not, it is killed — and the bound is
        spent before the deadline it was given.

        BOTH PROCESSES ARE CHECKED. The shell and the child it left behind
        are two processes, and the promise is about the TREE: a descendant
        that ignores SIGTERM as well has to die with it, or the tool would
        be reporting a bound that left a process running.

        THE BUDGET OF THE RUN IS NOT THE BOUND. The bound is a second and a
        bit, and the seconds above it are the SAFETY NET of the test: a
        runner that is loaded schedules badly, and a test that gives up
        before the bound has had its chance says nothing about the bound.
        So the budget is generous — and the CHECK is not: both processes
        have to be gone, and the bound has to have been spent long before
        the command's own thirty seconds were up.
        """
        leader = tmp_path / 'leader'
        child = tmp_path / 'child'
        # The child IGNORES SIGTERM as well: a bound that only stops the
        # leader would leave it running, and a bound that only stops the
        # leader politely would wait for it forever.
        #
        # The descendant gives up stdout and stderr: it is the LEADER that
        # holds the pipes, and a descendant that held them too would make
        # the run wait for the descendant's own thirty seconds instead of
        # for the bound. A descendant that outlives the bound is then a
        # PLAIN ASSERTION about the process — not a timeout nobody can read.
        inner = f'trap "" TERM; echo $$ > {child}; exec >/dev/null 2>&1; sleep 30'
        script = "trap '' TERM; " + f"echo $$ > {leader}; " + f"sh -c '{inner}' & wait"
        argv = self._bound_of(
            [
                '/bin/sh', '-c', script,
            ],
            1.0,
        )
        started = time.monotonic()
        pids: list[int] = []
        try:
            # THE BUDGET IS THE TEST'S, and it is generous: the bound
            # itself is a second and a bit, and the runner that runs this
            # test may be busy with everything else. The budget is the net
            # under a runner that schedules badly — NOT a part of the
            # promise the bound makes.
            result = run_command(argv, timeout=60.0, check=False)
            elapsed = time.monotonic() - started
            # The command was killed: `timeout` reports the command's death
            # as it was - a signal, or the 124 of a command that ran out of time.
            assert _the_bound_killed_it(result.returncode), result
            # The bound is SPENT, not merely passed at some point: the
            # command is dead when the bound and its grace are spent. The
            # slack above it is what a LOADED host costs the scheduling,
            # and it is far below the thirty seconds the command itself
            # asked for: a bound that did not work would let the command
            # run its own thirty seconds out, and this is a host that is
            # slow — not one that stopped listening.
            spent = 1.0 + systemd.MANAGER_KILL_AFTER
            assert elapsed < spent + 10.0, (elapsed, spent)
            assert leader.exists(), leader
            assert child.exists(), child
            pids = [int(leader.read_text()), int(child.read_text())]
            # The processes are killed; the kernel needs a moment to say
            # so, so the question is asked again for a while - and it is
            # asked about the PROCESSES, not about the command that
            # reported their death.
            deadline = time.monotonic() + 5.0
            while any(_still_running(pid) for pid in pids) and time.monotonic() < deadline:
                time.sleep(0.05)
            assert not any(_still_running(pid) for pid in pids), (
                result.returncode,
                round(elapsed, 2),
                [(pid, _the_state_of(pid)) for pid in pids],
                _the_host_of_the_bound(),
            )
        finally:
            # THE PROCESSES ARE THIS TEST'S TO CLEAN UP, whatever the test
            # said about them: a test that leaves a process behind leaves a
            # runner full of them, one run after another.
            for pid in pids:
                with contextlib.suppress(OSError):
                    os.kill(pid, signal.SIGKILL)

    def test_the_bound_ends_the_command_and_not_a_descendant_that_ignores_the_stop(
        self, tmp_path,
    ):
        """THE BOUND ENDS THE COMMAND. IT IS NOT A TREE KILLER.

        GNU `timeout` escalates to the kill only while the command it
        watches is still running: a leader that stops on the stop signal
        is gone, and the escalation never comes — so a descendant that
        ignores the stop outlives the bound.

        MEASURED on this host: the descendant was still alive after the
        bound in 20 runs out of 20. So the bound promises about the
        COMMAND, and the TREE is the scope's business: `systemctl kill
        --kill-whom=all` is what ends a whole tree, and that is what the
        hard stop uses.
        """
        leader = tmp_path / 'leader'
        child = tmp_path / 'child'
        # The LEADER stops on the stop signal; the DESCENDANT ignores it.
        # The descendant gives up stdout and stderr, so the pipes close
        # when the leader is gone and the wait is not held open by it.
        inner = f'trap "" TERM; echo $$ > {child}; exec >/dev/null 2>&1; sleep 30'
        script = f"echo $$ > {leader}; sh -c '{inner}' & wait"
        argv = self._bound_of(['/bin/sh', '-c', script], 1.0)
        result = run_command(argv, timeout=10.0, check=False)
        # 124 is the command that ran out of time: the leader stopped on
        # the signal, and the bound is done with it.
        assert _the_bound_killed_it(result.returncode), result
        assert leader.exists(), leader
        assert child.exists(), child
        leader_pid = int(leader.read_text())
        child_pid = int(child.read_text())
        try:
            deadline = time.monotonic() + 2.0
            while _still_running(leader_pid) and time.monotonic() < deadline:
                time.sleep(0.05)
            # THE COMMAND IS GONE: that is the bound's promise.
            assert not _still_running(leader_pid), leader_pid
            # AND THE DESCENDANT IS NOT: the escalation never came, because
            # the command it was waiting for was already gone. So the bound
            # is NOT a tree killer — the scope is.
            assert _still_running(child_pid), child_pid
        finally:
            # THE DESCENDANT IS THIS TEST'S TO CLEAN UP: it is the test's
            # own process, in its own group, and nothing else will end it.
            with contextlib.suppress(OSError):
                os.killpg(os.getpgid(child_pid), signal.SIGKILL)
            with contextlib.suppress(OSError):
                os.kill(child_pid, signal.SIGKILL)

    def _the_tree_is_gone_with_a_timeout_of(self, source, tmp_path, monkeypatch):
        """The tree of a command that ignores the stop, under a given
        `timeout` of another family -- and whether the tree is gone."""
        fake = tmp_path / 'timeout'
        fake.write_text(source.format(python=sys.executable))
        fake.chmod(0o755)
        # The script of the bound carries the host's `timeout` by name, so
        # the name is the one that is replaced -- and the replacement is
        # made BEFORE the host is asked, so the question is asked of the
        # fake and not of the real one.
        script = systemd.BOUND_SCRIPT.replace(systemd.TIMEOUT, str(fake))
        monkeypatch.setattr(systemd, 'BOUND_SCRIPT', script)
        monkeypatch.setattr(systemd, 'TIMEOUT', str(fake))
        monkeypatch.setattr(systemd, '_CAPABILITY', None)

        leader = tmp_path / 'leader'
        child = tmp_path / 'child'
        inner = f'trap "" TERM; echo $$ > {child}; exec >/dev/null 2>&1; sleep 30'
        body = "trap '' TERM; " + f"echo $$ > {leader}; sh -c '{inner}' & wait"
        argv = systemd.bounded_argv(
            ['/bin/sh', '-c', body], int(time.monotonic_ns() + 1e9),
        )
        started = time.monotonic()
        pids: list[int] = []
        try:
            result = run_command(argv, timeout=60.0, check=False)
            elapsed = time.monotonic() - started
            assert _the_bound_killed_it(result.returncode), result
            spent = 1.0 + systemd.MANAGER_KILL_AFTER
            assert elapsed < spent + 10.0, (elapsed, spent)
            assert leader.exists(), leader
            assert child.exists(), child
            pids = [int(leader.read_text()), int(child.read_text())]
            deadline = time.monotonic() + 5.0
            while any(_still_running(pid) for pid in pids) and time.monotonic() < deadline:
                time.sleep(0.05)
            # THE WHOLE TREE IS GONE -- and it is gone because of the BOUND,
            # and not because the host's `timeout` was kind enough to
            # signal the group: this host's `timeout` signals the command
            # alone, and the descendant outlived it until the bound ended
            # the group itself.
            assert not any(_still_running(pid) for pid in pids), (
                result.returncode,
                round(elapsed, 2),
                [(pid, _the_state_of(pid)) for pid in pids],
            )
        finally:
            for pid in pids:
                with contextlib.suppress(OSError):
                    os.kill(pid, signal.SIGKILL)

    def test_the_bound_ends_the_tree_even_when_the_host_s_timeout_does_not(
        self, tmp_path, monkeypatch,
    ):
        """THE TREE IS OURS, NOT THE HOST'S. The bound ends the TREE,
        and it does it on every host — not only on the hosts whose
        `timeout` happens to signal the group.

        MEASURED on the runner of the CI: the host's `timeout` was uutils
        coreutils 0.10.0, and its escalation reached the COMMAND alone —
        so a descendant that ignored the stop was still running when the
        bound was spent, and the promise of the bound was not kept there.
        The host's `timeout` is coreutils' business; the TREE is ours.

        So the bound runs the command in a group of its own, and when the
        bound had to KILL the command, that group is killed with it. The
        parent is not in the group, so the parent is still there to report
        the death — and the death it reports is the one the host's
        `timeout` gave.

        THE HOST IS FAKE, AND THE FAKE IS OF ANOTHER FAMILY: it stops and
        kills the command it watches and touches nothing else — which is
        what the host of the runner did.
        """
        fake = tmp_path / 'timeout'
        fake.write_text(A_TIMEOUT_OF_ANOTHER_FAMILY.format(python=sys.executable))
        fake.chmod(0o755)
        # The script of the bound carries the host's `timeout` by name, so
        # the name is the one that is replaced — and the replacement is
        # made BEFORE the host is asked, so the question is asked of the
        # fake and not of the real one.
        script = systemd.BOUND_SCRIPT.replace(systemd.TIMEOUT, str(fake))
        monkeypatch.setattr(systemd, 'BOUND_SCRIPT', script)
        monkeypatch.setattr(systemd, 'TIMEOUT', str(fake))
        monkeypatch.setattr(systemd, '_CAPABILITY', None)

        self._the_tree_is_gone_with_a_timeout_of(
            A_TIMEOUT_OF_ANOTHER_FAMILY, tmp_path, monkeypatch,
        )

    def test_the_bound_ends_the_tree_even_when_the_host_s_timeout_reports_the_escalation_as_124(
        self, tmp_path, monkeypatch,
    ):
        """THE ESCALATION IS NOT READ OUT OF THE STATUS ALONE. A family of
        `timeout` that reports the escalation as 124 says the same thing as
        a family that reports it as 124 when the command merely STOPPED on
        the stop signal -- and the two are different: a command that stopped
        leaves its tree to the SCOPE, and a command that was KILLED does
        not.

        So the bound asks for a WITNESS: the child is watched through a
        pidfd, and the watch ends in the middle of the grace the bound
        asked for -- and a `timeout` that is still alive there has not seen
        the stop yet, so the kill that follows the stop is still to come.
        The tree is gone on this host too.
        """
        self._the_tree_is_gone_with_a_timeout_of(
            A_TIMEOUT_THAT_REPORTS_THE_ESCALATION_AS_124, tmp_path, monkeypatch,
        )

    def test_a_delayed_parent_does_not_read_a_stop_as_an_escalation(
        self, tmp_path, monkeypatch,
    ):
        """THE PARENT'S OWN CLOCK IS NOT THE WITNESS. A parent that is not
        scheduled wakes up late, and a clock read AFTER the wait would say
        the grace is over for a child that stopped long before it.

        So the parent is DELAYED here -- on purpose, and past the grace --
        while the host's `timeout` reports a command that merely STOPPED as
        124, the way a family that calls every timeout a timeout reports it.
        The command stopped on the stop signal, so its tree is the SCOPE's,
        and the descendant that ignores the stop has to outlive the bound.

        THE WITNESS IS THE KERNEL'S, NOT THE PARENT'S: the child is watched
        through a pidfd, and the watch ends in the middle of the grace --
        and the kernel ends it whether the parent is scheduled then or not.
        The child was gone before the watch ended, so the bound saw a STOP
        and left the tree alone. Read out of the parent's own clock, the
        same run would have read the late waking up as an escalation and
        killed the tree of a command that had stopped.
        """
        fake = tmp_path / 'timeout'
        fake.write_text(A_TIMEOUT_OF_ANOTHER_FAMILY.format(python=sys.executable))
        fake.chmod(0o755)
        script = systemd.BOUND_SCRIPT.replace(systemd.TIMEOUT, str(fake))
        monkeypatch.setattr(systemd, 'BOUND_SCRIPT', script)
        monkeypatch.setattr(systemd, 'TIMEOUT', str(fake))
        monkeypatch.setattr(systemd, '_CAPABILITY', None)

        leader = tmp_path / 'leader'
        child = tmp_path / 'child'
        # The LEADER stops on the stop signal; the DESCENDANT ignores it --
        # so the tree that outlives the bound is the scope's business.
        inner = f'trap "" TERM; echo $$ > {child}; exec >/dev/null 2>&1; sleep 30'
        body = f"echo $$ > {leader}; sh -c '{inner}' & wait"
        deadline_ns = int(time.monotonic_ns() + 1e9)
        argv = systemd.bounded_argv(['/bin/sh', '-c', body], deadline_ns)
        process = subprocess.Popen(
            argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        pids: list[int] = []
        try:
            # THE COMMAND HAS STARTED: the fork has happened and the
            # timeout is watching, so the parent is the one to delay.
            waited = time.monotonic() + 5.0
            while not leader.exists() and time.monotonic() < waited:
                time.sleep(0.02)
            assert leader.exists(), leader
            # THE PARENT IS DELAYED: it is stopped, so it is not scheduled
            # while the timeout stops the command and exits with 124 -- and
            # it wakes up long after the grace.
            os.kill(process.pid, signal.SIGSTOP)
            time.sleep(1.0 + systemd.MANAGER_KILL_AFTER + 0.5)
            os.kill(process.pid, signal.SIGCONT)
            assert process.wait(timeout=30) == 124
            assert child.exists(), child
            pids = [int(child.read_text())]
            # THE DESCENDANT IS STILL THERE: the command STOPPED, so the
            # tree it leaves behind is the SCOPE's business -- and the
            # bound did not read its own late waking up as an escalation.
            assert _still_running(pids[0]), (
                pids[0], _the_state_of(pids[0]),
            )
        finally:
            with contextlib.suppress(OSError):
                os.kill(process.pid, signal.SIGCONT)
            with contextlib.suppress(OSError):
                process.kill()
            for pid in pids:
                with contextlib.suppress(OSError):
                    os.killpg(os.getpgid(pid), signal.SIGKILL)
                with contextlib.suppress(OSError):
                    os.kill(pid, signal.SIGKILL)

    def test_a_signal_that_arrives_before_the_group_is_made_still_reaches_the_command(
        self, tmp_path, monkeypatch,
    ):
        """A SIGNAL IS NOT LOST BETWEEN THE FORK AND THE GROUP. The
        handler of the stop signal is installed before the fork, and the
        command runs in a group of its own -- and the group is made after
        the fork. So a signal can arrive in the window where the group is
        not there yet, and the group cannot be signalled.

        A LOST SIGNAL IS A COMMAND THAT RUNS ON: the parent dies of the
        signal, and the command is left without a bound. So the CHILD is
        signalled directly when the group is not there -- and the command
        never runs.

        THE GROUP IS NOT MADE HERE, ON PURPOSE: the script of the bound is
        given a child that does not make a group of its own, so the window
        is the whole run and not a few microseconds of it. The handler is
        the one of the bound -- only the group is missing.
        """
        script = systemd.BOUND_SCRIPT.replace(
            '    os.setpgid(0, 0)\n', '    time.sleep(0.3)\n',
        ).replace(
            '    os.setpgid(pid, pid)\n', '    pass\n',
        )
        monkeypatch.setattr(systemd, 'BOUND_SCRIPT', script)
        ran = tmp_path / 'ran'
        argv = systemd.bounded_argv(
            ['/bin/sh', '-c', f'touch {ran}'], int(time.monotonic_ns() + 5e9),
        )
        process = subprocess.Popen(
            argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            # THE FORK HAS HAPPENED, and the child has not made a group:
            # it is still sleeping where the group would have been made.
            time.sleep(0.15)
            os.kill(process.pid, signal.SIGTERM)
            process.wait(timeout=30)
            # THE CHILD HAD ITS WINDOW: the place where the group would
            # have been made is over, and a child that was not signalled
            # has run the command by now -- so the wait is not a race.
            time.sleep(1.0)
            # THE COMMAND NEVER RAN: the signal reached the child, and the
            # child never got to the command.
            assert not ran.exists(), ran
        finally:
            with contextlib.suppress(OSError):
                process.kill()
            with contextlib.suppress(OSError):
                process.wait(timeout=10)

    def test_the_deadline_is_written_in_the_clock_the_command_reads(self):
        """THE DEADLINE IS IN THE COMMAND'S OWN CLOCK. The command inside
        the transition reads CLOCK_MONOTONIC — the machine-wide monotonic
        clock, which never steps — so the deadline it is handed is a
        MONOTONIC reading and not a wall-clock timestamp.

        A wall-clock deadline would be a number in another domain: a clock
        that can jump (NTP, an administrator, a resumed machine) would move
        the deadline the command sees and not the one the caller waits for,
        and the bound would outlive the very deadline it was written for.
        """
        argv = self._bound_of(['/bin/sh', '-c', 'true'], 5.0)
        deadline = int(argv[3])
        # It is in the future, in the monotonic clock…
        assert deadline > time.monotonic_ns(), deadline
        # …and it is NOT an epoch timestamp: the wall clock is an order of
        # magnitude larger, and a deadline in that domain would be a
        # different moment entirely.
        assert deadline < time.time_ns(), deadline

    def test_the_bound_is_a_deadline_and_not_a_duration(self, tmp_path):
        """THE BOUND IS A DEADLINE, SO A SLOW TRANSITION CANNOT OUTLIVE IT.

        The bound is written inside the transition, and the transition is
        not free — MEASURED on this host: 0.30 s with a cold PAM cache. So
        the question this asks is the one the review asked for: what
        happens when the transition costs MUCH more than the bound assumed?

        Here the transition is a slow start: the bound is written, and the
        command is started a whole second later. A bound that was a
        DURATION would give the command a second more than it was given,
        and the command would outlive its deadline. A bound that is a
        DEADLINE gives the command what is LEFT of it — and here, nothing
        is left, so the command is NOT run at all.
        """
        marker = tmp_path / 'ran'
        argv = self._bound_of(['/bin/sh', '-c', f'touch {marker}'], 2.0)
        # THE SLOW TRANSITION: the deadline passes before the command is
        # even started.
        time.sleep(2.5)
        result = run_command(argv, timeout=10.0, check=False)
        # 125 is the refusal of the bound: there was no room left, so the
        # command was NOT run. A destructive command that cannot be bounded
        # is not sent.
        assert result.returncode == 125, result
        assert not marker.exists(), marker

    def test_a_command_that_starts_inside_the_deadline_dies_by_it(self, tmp_path):
        """THE COMMAND DIES BY THE DEADLINE, NOT AFTER IT. The transition
        took a moment — a slow start, but inside the deadline — and the
        command that follows is dead when the deadline is, and not a second
        later because the transition was slow.
        """
        marker = tmp_path / 'ran'
        argv = self._bound_of(['/bin/sh', '-c', f'touch {marker}; sleep 30'], 3.0)
        started = time.monotonic()
        # THE SLOW TRANSITION, inside the deadline this time.
        time.sleep(1.0)
        result = run_command(argv, timeout=10.0, check=False)
        elapsed = time.monotonic() - started
        assert _the_bound_killed_it(result.returncode), result
        assert marker.exists(), marker
        # The deadline was three seconds from the moment the bound was
        # written — and the command is dead by then, whatever the start
        # cost. The second above it is the host's scheduling.
        assert elapsed < 3.0 + systemd.MANAGER_KILL_AFTER + 1.0, elapsed

    def test_a_deadline_that_is_already_spent_never_runs_the_command(self, tmp_path):
        """A DEADLINE THAT IS SPENT IS REFUSED, NOT LATE.

        The transition may be slow in a way nobody here can bound: the
        `sudo` itself may hang before the command inside it is even
        started. So the bound is written with the deadline, and the command
        reads the clock for itself when it starts: if the deadline is
        already spent by then, the command is NOT run at all.

        That is the difference between a kill that is refused and a kill
        that arrives late: a destructive command that nobody confirmed is
        worse than no command.
        """
        marker = tmp_path / 'ran'
        argv = self._bound_of(['/bin/sh', '-c', f'touch {marker}'], -5.0)
        result = run_command(argv, timeout=10.0, check=False)
        # 125 is the refusal of the bound: there was nothing left, so the
        # command was NOT run.
        assert result.returncode == 125, result
        assert not marker.exists(), marker


class TestTheCapability:
    """THE HOST IS ASKED WHETHER IT CAN BOUND, NOT WHETHER A FILE IS THERE.

    The bound needs the GNU coreutils `timeout`: the process group that
    takes the descendants with it, and `--kill-after`. A `timeout` of
    another family has neither, so a host that has one cannot bound a
    command — and the hard stop has to refuse there, before anything is
    sent.
    """

    def _timeout(self, tmp_path, body: str) -> str:
        """A `timeout` of our own making, that says what it is."""
        script = tmp_path / 'timeout'
        script.write_text('#!/bin/sh\n' + body)
        script.chmod(0o755)
        return str(script)

    def test_the_gnu_timeout_can_bound(self, tmp_path, monkeypatch):
        """The real thing: coreutils, and the options the bound uses."""
        monkeypatch.setattr(systemd, 'TIMEOUT', self._timeout(tmp_path, '''
case "$1" in
  --version) echo "timeout (GNU coreutils) 9.4"; exit 0;;
esac
case "$*" in
  *--kill-after*) exit 0;;
esac
exit 125
'''))
        assert systemd._can_bound(5.0) is True

    def test_a_timeout_of_another_family_cannot_bound(self, tmp_path, monkeypatch):
        """A `timeout` that is there and is not coreutils' cannot bound: it
        has no process group and no `--kill-after`, so the bound would be a
        promise the host cannot keep.
        """
        monkeypatch.setattr(systemd, 'TIMEOUT', self._timeout(tmp_path, '''
case "$1" in
  --version) echo "timeout (BusyBox) 1.36"; exit 0;;
esac
exit 0
'''))
        assert systemd._can_bound(5.0) is False

    def test_a_timeout_that_does_not_understand_the_options_cannot_bound(self, tmp_path, monkeypatch):
        """THE OPTIONS ARE PROBED, NOT ASSUMED. A coreutils old enough not
        to know `--kill-after` is coreutils all the same, and cannot do what
        the bound asks of it.
        """
        monkeypatch.setattr(systemd, 'TIMEOUT', self._timeout(tmp_path, '''
case "$1" in
  --version) echo "timeout (GNU coreutils) 8.20"; exit 0;;
esac
case "$*" in
  *--kill-after*) echo "unrecognized option"; exit 125;;
esac
exit 0
'''))
        assert systemd._can_bound(5.0) is False

    def test_a_host_without_the_python_cannot_bound(self, tmp_path, monkeypatch):
        """The bound is written in a clock the command reads for itself: a
        host without the python that reads it cannot bound a command.
        """
        monkeypatch.setattr(systemd, 'BOUND_PYTHON', str(tmp_path / 'nowhere'))
        assert systemd._can_bound(5.0) is False

    def test_the_host_is_not_asked_until_a_bound_is_wanted(self, monkeypatch):
        """THE HOST IS ASKED LAZILY. Importing the module must not run
        anything: the probe asks two questions with two processes, and a
        command that only prints a report must not pay for them. So the
        answer is asked the first time a bound is wanted — and kept, because
        the host does not change its tools while the tool runs.
        """
        asked = []

        def remember(budget):
            asked.append(1)
            return True

        monkeypatch.setattr(systemd, '_can_bound', remember)
        monkeypatch.setattr(systemd, '_CAPABILITY', None)
        assert systemd.can_bound(5.0) is True
        assert systemd.can_bound(5.0) is True
        assert len(asked) == 1, asked

    def test_the_probe_is_given_the_budget_of_the_question(self, monkeypatch):
        """THE PROBE MAY NOT TAKE MORE THAN THE QUESTION IT IS FOR. The
        host is asked whether it can bound, and the asking runs two
        commands: so it is given what is LEFT of the caller's deadline —
        a probe that spends the whole budget on the question it was to
        enable is a worse answer than no answer.
        """
        budgets = []

        def remember(budget):
            budgets.append(budget)
            return True

        monkeypatch.setattr(systemd, '_can_bound', remember)
        monkeypatch.setattr(systemd, '_CAPABILITY', None)
        assert systemd.can_bound(3.5) is True
        assert budgets == [3.5], budgets

    def test_a_host_that_cannot_be_asked_in_time_cannot_bound(self, monkeypatch):
        """A HOST THAT COULD NOT BE ASKED IN TIME IS NOT A HOST THAT CAN
        BOUND. The probe that ran out of time has NOT answered: so the
        answer is `False`, nothing is sent, and the answer is not kept —
        the next question has a budget of its own.
        """
        monkeypatch.setattr(systemd, '_can_bound', lambda budget: None)
        monkeypatch.setattr(systemd, '_CAPABILITY', None)
        assert systemd.can_bound(5.0) is False
        assert systemd._CAPABILITY is None
        assert systemd.can_bound(0.0) is False

    def test_a_probe_that_times_out_is_not_remembered(self, tmp_path, monkeypatch):
        """A HOST THAT DID NOT ANSWER IN TIME IS NOT REMEMBERED. The
        first question is answered and the second one runs out of the
        budget: that is not an answer, it is a host that was not asked —
        so it may answer the next question, with a budget of its own.
        """
        monkeypatch.setattr(systemd, 'TIMEOUT', self._timeout(tmp_path, '''
case "$1" in
  --version) echo "timeout (GNU coreutils) 9.4"; exit 0;;
esac
exec sleep 30
'''))
        monkeypatch.setattr(systemd, '_CAPABILITY', None)
        assert systemd._can_bound(0.5) is None
        assert systemd.can_bound(0.5) is False
        assert systemd._CAPABILITY is None, 'a host that did not answer was remembered'

    def test_a_timeout_that_cannot_be_run_at_all_cannot_bound(self, tmp_path, monkeypatch):
        """A TOOL THAT CANNOT BE RUN IS AN ANSWER, NOT A CRASH. The file
        is there and it is executable, and running it fails — so the host
        has no usable `timeout`, and the question is `false` rather than a
        traceback out of the verb.
        """
        tool = tmp_path / 'timeout'
        tool.write_text('this is not a program')
        tool.chmod(0o755)
        monkeypatch.setattr(systemd, 'TIMEOUT', str(tool))
        assert systemd._can_bound(5.0) is False

    def test_reading_the_module_asks_the_host_nothing(self):
        """AND NOTHING IS ASKED AT IMPORT. A fresh interpreter that only
        reads the module has asked the host nothing: the capability is
        still unknown when the module has been read.
        """
        code = (
            'import agent_isolation.systemd as systemd;'
            'print(systemd._CAPABILITY)'
        )
        answer = subprocess.run(
            [sys.executable, '-c', code], capture_output=True, text=True, check=True,
        )
        assert answer.stdout.strip() == 'None', answer.stdout
