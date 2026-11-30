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

import json
import os
import subprocess
import sys
import time

import pytest

from agent_isolation import systemd
from agent_isolation.systemd import CONTROL_FILES, expected_value, probe_command, scope_argv

OPT_IN = 'AGENT_ISOLATION_SYSTEMD_TEST'

#: The properties this suite declares, and the values the kernel must report
#: for them. These are the same spellings the host policy uses.
PROPERTIES = (
    ('CPUQuota', '50%'),
    ('MemoryHigh', '512M'),
    ('MemoryMax', '1G'),
    ('TasksMax', '64'),
)


def _skip_reason() -> str:
    """Why this suite should skip, or "" when it was asked for and can run."""
    if os.environ.get(OPT_IN) not in ('1', 'true', 'yes'):
        return f'set {OPT_IN}=1 to run the live systemd suite (needs a user manager)'
    if not systemd.systemd_run_available():
        return 'systemd-run is not installed'
    if not systemd.user_manager_available():
        return 'this session has no systemd user manager'
    return ''


#: Why the suite skips, or "" when it was asked for and can run. Computed once,
#: at import: the manager does not appear or disappear mid-run.
SKIP_REASON = _skip_reason()

pytestmark = pytest.mark.skipif(bool(SKIP_REASON), reason=SKIP_REASON or 'live systemd suite')


def _run(argv):
    """Run ARGV and return the completed process."""
    return subprocess.run(argv, capture_output=True, text=True, check=False)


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
