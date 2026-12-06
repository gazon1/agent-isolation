"""Handing the command over to the agent."""

import errno
import os
import pathlib
import pwd
import signal
import subprocess
import sys
import tempfile
import time

import pytest

from agent_isolation import runner as runner_module
from agent_isolation.accounts import PRIVILEGED_GROUPS, GroupEntry, PasswdEntry
from agent_isolation.errors import AgentAccountError
from agent_isolation.launcher import bin_dirs
from agent_isolation.policy import ExecutionPlan
from agent_isolation.runner import TRUSTED_PATH, Result, Runner
from agent_isolation.systemd import SYSTEMD_RUN
from support.builders import AGENT, DEV, build_launcher
from support.proc import run_command


def scope_of(command):
    """The `systemd-run` part of the launch: the scope's own argv."""
    return command[command.index(SYSTEMD_RUN):]


def handover(command):
    """The command INSIDE the scope: everything after the scope's `--`.

    The launch is now two layers: the `sudo` transition, and the
    `systemd-run --scope` INSIDE it — the scope belongs to the agent's own
    user manager, and a manager answers one user. The tests below are about
    the second layer, so they name it instead of the whole chain.
    """
    scope = scope_of(command)
    return scope[scope.index('--') + 1:]


class TestRun:
    def test_the_command_is_handed_over_with_a_built_environment(self, tree):
        ctx = tree.context()
        launcher = build_launcher(ctx, {'TERM': 'xterm', 'AGENT_TEST_SECRET': 'do-not-leak'})
        command = launcher.command(('id', '-un'))

        assert command[0] == 'sudo', command
        assert f'--user={AGENT}' in command, command
        assert '/usr/bin/env' in command, command
        # The scope is created INSIDE the transition: the agent's own user
        # manager is the one that holds the unit, and a manager answers one
        # user only.
        assert command.index(SYSTEMD_RUN) > command.index('sudo'), command
        assert '--scope' in scope_of(command), command
        assert 'id' in handover(command), command
        joined = ' '.join(command)
        assert 'do-not-leak' not in joined, "the caller's environment must not reach the agent"

    def test_the_agent_gets_its_own_gradle_home(self, tree):
        ctx = tree.context()
        launcher = build_launcher(ctx)
        argv = launcher.command(('true',))
        # Whole assignments: `HOME=/x/home` CONTAINS `HOME=/x`, so a substring test
        # would pass or fail for the wrong reason.
        assert f'GRADLE_USER_HOME={tree.agent_home}/.gradle' in argv, argv
        assert f'HOME={tree.agent_home}' in argv, argv
        assert f'HOME={tree.home}' not in argv, argv

    def test_the_launcher_execs_rather_than_shelling_out(self, tree):
        ctx = tree.context()
        calls = []
        launcher = build_launcher(ctx, execvp=lambda name, argv: calls.append((name, argv)))
        launcher.run(('id',))
        # The exec is the transition, not a shell: the tree is one unit from
        # the first process on, and the unit is created inside it.
        assert calls[0][0] == 'sudo'
        assert SYSTEMD_RUN in calls[0][1]

    def test_an_empty_command_is_refused(self, tree):
        ctx = tree.context()
        with pytest.raises(AgentAccountError) as caught:
            build_launcher(ctx).command(())
        assert 'run needs a command' in str(caught.value), str(caught.value)

    def _launcher_raising(self,tree,  raising):
        ctx = tree.context()

        def execvp(name, argv):
            raise raising

        return build_launcher(ctx, execvp=execvp)

    def test_a_missing_sudo_is_a_refusal_and_not_a_traceback(self, tree):
        """`execvp` only returns by raising, so a failed hand-over is an OSError.

        Before this, `run` let it escape: a raw traceback and exit 1, which the CLI
        documents as "an invariant does not hold" — the wrong answer for a transition
        that never started. `elevate()` already translated the same exception.
        """

        launcher = self._launcher_raising(tree, FileNotFoundError(errno.ENOENT, 'No such file or directory', 'sudo'))
        with pytest.raises(AgentAccountError) as caught:
            launcher.run(('id',))
        message = str(caught.value)
        assert 'cannot start the command as' in message, message
        assert AGENT in message, message
        assert 'sudo' in message, message

    def test_a_permission_error_is_a_refusal(self, tree):

        launcher = self._launcher_raising(tree, PermissionError(errno.EACCES, 'Permission denied'))
        with pytest.raises(AgentAccountError) as caught:
            launcher.run(('id',))
        assert 'cannot start the command as' in str(caught.value), str(caught.value)
        assert 'Permission denied' in str(caught.value), str(caught.value)

    def test_a_not_executable_hand_over_is_a_refusal(self, tree):

        launcher = self._launcher_raising(tree, OSError(errno.ENOEXEC, 'Exec format error'))
        with pytest.raises(AgentAccountError) as caught:
            launcher.run(('id',))
        assert 'Exec format error' in str(caught.value), str(caught.value)

    def test_the_translation_carries_no_original_traceback(self, tree):
        """`from None`: the OSError is replaced, not chained — a user-facing refusal
        should not print a Python traceback above it."""

        launcher = self._launcher_raising(tree, FileNotFoundError(errno.ENOENT, 'No such file or directory', 'sudo'))
        try:
            launcher.run(('id',))
        except AgentAccountError as error:
            assert error.__cause__ is None, 'the OSError must not be chained'
        else:
            self.fail('no refusal raised')

    def test_a_successful_hand_over_still_execs_the_sudo_command(self, tree):
        """The behaviour that must not change: `run` hands over the built command."""
        ctx = tree.context()
        calls = []

        def execvp(name, argv):
            calls.append((name, argv))
            raise SystemExit(0)  # what a real successful execvp does, in effect

        launcher = build_launcher(ctx, execvp=execvp)
        with pytest.raises(SystemExit):
            launcher.run(('id', '-un'))
        assert len(calls) == 1
        name, argv = calls[0]
        assert name == 'sudo'
        assert argv == launcher.command(('id', '-un'))
        # SystemExit is NOT translated: only OSError is the failed-hand-over surface.
        assert f'--user={AGENT}' in argv, argv
        assert SYSTEMD_RUN in argv, argv


class TestAndroidHome:
    """The launcher exports the caller's `ANDROID_HOME` — this issue does not change that.

    Issue #9 moved the SDK out of the developer's home, so an inherited value
    now names a path the agent cannot open. That is a MIGRATION for the caller
    (`export ANDROID_HOME=/opt/agent-toolchains/Android/Sdk`), not a launcher
    change: the issue says the agent launcher is out of scope, and a tool that
    rewrites the caller's environment behind their back is a different tool.
    """

    def test_the_inherited_android_home_is_exported_as_it_is(self, tree):
        """The caller's value wins, exactly as before this issue."""
        ctx = tree.context()
        launcher = build_launcher(ctx, environ={'ANDROID_HOME': str(tree.home / 'Android' / 'Sdk')})
        argv = launcher.command(('true',))
        assert f'ANDROID_HOME={tree.home / "Android" / "Sdk"}' in argv, argv

    def test_the_configured_sdk_is_exported_when_the_caller_has_none(self, tree):
        """No inherited value: the SDK the configuration names is what the agent gets."""
        ctx = tree.context()
        launcher = build_launcher(ctx, environ={})
        argv = launcher.command(('true',))
        assert f'ANDROID_HOME={tree.shared / "Android" / "Sdk"}' in argv, argv


class TestRunPath:
    """`run` must put the REAL install tree before the shims.

    Found on the first live run on this host: the agent's commit died in the
    pre-commit hook with "heavy is not a valid shim". A mise shim is a launcher that
    needs MISE_DATA_DIR and the rest of the developer's mise environment, and `run`
    strips the environment on purpose — so every shim resolved to nothing, while the
    real `mise/installs/github-mokevnin-heavy/<v>/heavy` ran fine.
    """

    def test_the_real_install_dirs_come_before_the_shims(self, tree):

        # The toolchain is a SHARED one, under the host's shared root: the
        # developer's home is closed to the agent (issue #9), so nothing the
        # agent may run can live there any more.
        installs = tree.shared / 'mise' / 'installs'
        binary_tool = installs / 'heavy' / '0'
        binary_tool.mkdir(parents=True)
        (binary_tool / 'heavy').write_text('#!/bin/sh\n', encoding='utf-8')
        toolchain = installs / 'ansible-core' / '2.21.5' / 'bin'
        toolchain.mkdir(parents=True)

        path = bin_dirs(tree.context().cfg)
        entries = path.split(':')
        assert str(toolchain) in entries, 'a tool that keeps a bin/ dir'
        assert str(binary_tool) in entries, 'a tool that drops its binary in the version dir'
        assert entries.index(str(toolchain)) < 1_000

    def test_the_newest_version_comes_first(self, tree):
        """The NEWEST installed version wins, and `1.10` beats `1.9`.

        The first entry on the agent's PATH wins, so the order has to be
        newest-first AND numeric: a plain string sort puts `3.10` before `3.9`
        (wrong either way), and a numeric ASCENDING sort puts `3.9` first and
        resolves every tool to its oldest version. Measured both ways.
        """
        installs = tree.shared / 'mise' / 'installs'
        for version in ('3.9', '3.10', '3.11'):
            (installs / 'python' / version / 'bin').mkdir(parents=True)
        entries = [entry for entry in bin_dirs(tree.context().cfg).split(':') if 'installs/python' in entry]
        versions = [pathlib.Path(entry).parent.name for entry in entries]
        assert versions == ['3.11', '3.10', '3.9'], versions

    def test_a_pre_release_sorts_below_its_release_and_by_number(self, tree):
        """`1.0.0` beats `1.0.0-rc*`, and `rc10` beats `rc2`.

        A text compare puts `rc1` after `rc10`, and treats a pre-release as
        newer than the release it previews. Both were measured wrong before the
        suffix number was compared as a number.
        """
        installs = tree.shared / 'mise' / 'installs'
        for version in ('1.0.0', '1.0.0-rc1', '1.0.0-rc2', '1.0.0-rc10'):
            directory = installs / 'go' / version
            directory.mkdir(parents=True)
            (directory / 'go').write_text('#!/bin/sh\n', encoding='utf-8')
        entries = [entry for entry in bin_dirs(tree.context().cfg).split(':') if 'installs/go/' in entry]
        assert [pathlib.Path(entry).name for entry in entries] == [
            '1.0.0', '1.0.0-rc10', '1.0.0-rc2', '1.0.0-rc1'
        ], entries

    def test_a_shorter_numeric_version_does_not_win_on_length(self, tree):
        """`1.0.1` beats `1.0`, and `3.1` beats `3`.

        A key built from tuples of different length compares by LENGTH first,
        so the shorter version wins — the older one again, through a different
        door. Measured: `1.0` came before `1.0.1`.
        """
        installs = tree.shared / 'mise' / 'installs'
        for version in ('1.0', '1.0.1'):
            (installs / 'zig' / version / 'bin').mkdir(parents=True)
        entries = [entry for entry in bin_dirs(tree.context().cfg).split(':') if 'installs/zig/' in entry]
        assert [pathlib.Path(entry).parent.name for entry in entries] == ['1.0.1', '1.0'], entries

    def test_a_pre_release_identifier_follows_version_precedence(self, tree):
        """`release > rc > beta > alpha`, which no string sort gives.

        Alphabetical order puts `alpha` before `beta`, and both after `rc` — the
        opposite of version precedence. Measured wrong before the identifier
        table existed.
        """
        installs = tree.shared / 'mise' / 'installs'
        for version in ('1.0.0-alpha', '1.0.0-beta', '1.0.0-rc', '1.0.0'):
            directory = installs / 'java' / version
            directory.mkdir(parents=True)
            (directory / 'java').write_text('#!/bin/sh\n', encoding='utf-8')
        entries = [entry for entry in bin_dirs(tree.context().cfg).split(':') if 'installs/java/' in entry]
        assert [pathlib.Path(entry).name for entry in entries] == [
            '1.0.0', '1.0.0-rc', '1.0.0-beta', '1.0.0-alpha'
        ], [pathlib.Path(entry).name for entry in entries]

    def test_a_date_is_ordered_newest_first(self, tree):
        """An ISO date's natural order is OLDEST first — the PATH needs the
        opposite. Measured: the piecewise numeric key put 2024 ahead of 2025."""
        installs = tree.shared / 'mise' / 'installs'
        for version in ('2024-12-01', '2025-01-01'):
            directory = installs / 'terra' / version
            directory.mkdir(parents=True)
            (directory / 'terra').write_text('#!/bin/sh\n', encoding='utf-8')
        entries = [entry for entry in bin_dirs(tree.context().cfg).split(':') if 'installs/terra/' in entry]
        assert [pathlib.Path(entry).name for entry in entries] == ['2025-01-01', '2024-12-01'], entries

    def test_an_all_numeric_date_is_ordered_by_number(self, tree):
        """`YYYYMMDD` is a valid PEP 440 version, and its NUMBER is its

        chronology — so a basic-format date still orders newest-first. The
        reverse is NOT true for a purely numeric hash: nothing in the name says
        which of the two it is, and this pins the behaviour rather than
        pretending the tool can tell them apart.
        """
        installs = tree.shared / 'mise' / 'installs'
        # DIFFERENT LENGTHS on purpose, and a pair that DISAGREES: as text
        # `99` > `100`; as a number 100 > 99. A fixed-width date orders the
        # same either way, so it cannot show which comparison is used.
        for version in ('20240101', '20250101', '99', '100'):
            directory = installs / 'basic' / version
            directory.mkdir(parents=True)
            (directory / 'basic').write_text('#!/bin/sh\n', encoding='utf-8')
        entries = [entry for entry in bin_dirs(tree.context().cfg).split(':') if 'installs/basic/' in entry]
        names = [pathlib.Path(entry).name for entry in entries]
        assert names[:2] == ['20250101', '20240101'], names
        # A NUMERIC comparison puts 100 first; a lexical one puts 99.
        assert names.index('100') < names.index('99'), names

    def test_an_unparseable_name_sorts_after_every_version(self, tree):
        """`latest` and a hex hash are not versions, and they lose to one."""
        installs = tree.shared / 'mise' / 'installs'
        for version in ('3.10', 'latest', 'abc123'):
            directory = installs / 'mix' / version
            directory.mkdir(parents=True)
            (directory / 'mix').write_text('#!/bin/sh\n', encoding='utf-8')
        names = [
            pathlib.Path(entry).name
            for entry in bin_dirs(tree.context().cfg).split(':')
            if 'installs/mix/' in entry
        ]
        assert names[0] == '3.10', names
        assert sorted(names[1:]) == ['abc123', 'latest'], names

    def test_a_text_version_directory_does_not_beat_a_numbered_one(self, tree):
        """`heavy/latest` is an alias an operator made; a numbered install wins.

        A whole-tuple reverse would push the text component in front of every
        numeric one, so `latest` would shadow the real versions beside it.
        """
        installs = tree.shared / 'mise' / 'installs'
        for version in ('0', 'latest'):
            directory = installs / 'heavy' / version
            directory.mkdir(parents=True)
            (directory / 'heavy').write_text('#!/bin/sh\n', encoding='utf-8')
        entries = [entry for entry in bin_dirs(tree.context().cfg).split(':') if 'installs/heavy' in entry]
        assert [pathlib.Path(entry).name for entry in entries] == ['0', 'latest'], entries

    def test_the_shims_are_still_present_but_later(self, tree):
        installs = tree.shared / 'mise' / 'installs'
        version = installs / 'heavy' / '0'
        version.mkdir(parents=True)
        # The single-binary layout is recognised BY the binary being there.
        (version / 'heavy').write_text('#!/bin/sh\n', encoding='utf-8')
        ctx = tree.context()
        argv = build_launcher(ctx).command(('true',))
        path = next(a for a in argv if a.startswith('PATH='))
        assert 'mise/shims' in path, 'a shim that DOES work in the agent env still resolves'
        assert path.index('mise/installs') < path.index('mise/shims'), 'real tree first'


class TestThePathContract:
    """`PATH` is command DISCOVERY, not an execution boundary.

    The plan's executables become DIRECTORIES on the agent's `PATH`, because
    that is the only thing a `PATH` can express — and a directory admitted for
    one approved executable makes its SIBLINGS discoverable too. The list is
    therefore not an allowlist, and these tests pin what it really is: a
    deterministic order, one entry per directory, and a fallback nobody has to
    guess at.
    """

    def _path(self, tree, plan):
        argv = build_launcher(tree.context(), plan=plan).command(('true',))
        return next(a for a in argv if a.startswith('PATH='))[len('PATH='):].split(':')

    def test_the_path_is_deterministic_and_ordered(self, tree):
        """Two launches over the same plan build the same list, in one order.

        The operator's toolchain first (the grant made on the command line),
        then the plan's directories sorted — so a plan that lists its
        executables in another order does not reorder the agent's `PATH`.
        """
        plan = ExecutionPlan(executables=('/opt/b/bin/x', '/opt/a/bin/tool'))
        first = self._path(tree, plan)
        again = self._path(tree, plan)
        assert first == again, 'the same plan must build the same PATH'
        assert first[-2:] == ['/opt/a/bin', '/opt/b/bin'], first
        assert [entry for entry in first if entry.startswith('/opt/')] == ['/opt/a/bin', '/opt/b/bin'], first

    def test_one_entry_per_directory(self, tree):
        """Two executables in one directory name it ONCE, and a directory the
        toolchain already grants is not repeated by the plan."""
        plan = ExecutionPlan(executables=('/opt/a/bin/tool', '/opt/a/bin/other'))
        entries = self._path(tree, plan)
        assert entries.count('/opt/a/bin') == 1, entries
        assert len(entries) == len(set(entries)), entries

    def test_an_approved_executable_does_not_duplicate_a_toolchain_directory(self, tree):
        """The ordinary case: an approved executable that already lives in the
        toolchain's own directory. Naming it again would show the same grant
        twice in a list an operator audits by reading."""
        shims = str(pathlib.Path(tree.context().cfg.shared_root) / 'mise' / 'shims')
        entries = self._path(tree, ExecutionPlan(executables=(f'{shims}/heavy',)))
        assert entries.count(shims) == 1, entries

    def test_a_directory_makes_its_siblings_discoverable(self, tree):
        """The contract the README states: a directory admitted for ONE
        approved executable is a directory, and a sibling is found through it.

        This is why the list is not an execution allowlist — the filesystem ACL
        is what decides what the agent may run.
        """
        (tree.tmp / 'cap' / 'bin').mkdir(parents=True)
        entries = self._path(tree, ExecutionPlan(executables=(str(tree.tmp / 'cap' / 'bin' / 'tool'),)))
        assert str(tree.tmp / 'cap' / 'bin') in entries, entries
        assert 'tool' not in entries, 'PATH names directories, never binaries'

    def test_no_approved_executable_keeps_the_system_path(self, tree):
        """An empty executable list is not deny-all: the plan named no
        capability that has any, and the system directories stay."""
        for plan in (None, ExecutionPlan(executables=())):
            entries = self._path(tree, plan)
            assert entries[-3:] == ['/usr/local/bin', '/usr/bin', '/bin'], entries

    def test_a_plan_with_executables_drops_the_system_directories(self, tree):
        """The other half: once the policy names executables, the system
        directories are gone — that is the narrowing the plan really makes."""
        entries = self._path(tree, ExecutionPlan(executables=('/opt/a/bin/tool',)))
        assert '/usr/bin' not in entries and '/bin' not in entries, entries
        assert '/opt/a/bin' in entries, entries


class TestHeavySlots:
    """`heavy` is a machine-wide semaphore whose slots live in `/tmp/heavy`.

    Found live: that directory belongs to the developer, so the agent could not open
    a slot and `heavy -- <cmd>` died with "Permission denied (os error 13)" — while
    `heavy --help` worked, because it never acquires one. Every `./gw` build and
    every pre-commit hook goes through it.
    """

    def test_the_agent_gets_its_own_slot_directory(self, tree):
        ctx = tree.context()
        argv = build_launcher(ctx).command(('true',))
        heavy = [a for a in argv if a.startswith('HEAVY_DIR=')]
        assert len(heavy) == 1, 'heavy would fall back to /tmp/heavy, which is not ours'
        assert str(tree.agent_home) in heavy[0], 'inside the agent home, so it can write it'


class TestRunnerEnvironment:
    """Privileged subprocesses must not inherit caller-controlled module/path knobs."""

    def test_hostile_env_vars_are_removed_and_path_is_fixed(self):
        runner = Runner(environ={
            'PATH': '/tmp/evil:/usr/bin',
            'PYTHONPATH': '/tmp/evil-modules',
            'PYTHONHOME': '/tmp/evil-python',
            'VIRTUAL_ENV': '/tmp/evil-venv',
            'UV_PYTHON': '/tmp/evil-uv',
            'GIT_DIR': '/tmp/evil-git',
            'ANSIBLE_LIBRARY': '/tmp/evil-ansible',
            'HOME': '/home/dev',
        })
        assert runner.env['PATH'] == TRUSTED_PATH
        for key in ('PYTHONPATH', 'PYTHONHOME', 'VIRTUAL_ENV', 'UV_PYTHON', 'GIT_DIR', 'ANSIBLE_LIBRARY'):
            assert key not in runner.env, key
        assert runner.env['LC_ALL'] == 'C'
        assert runner.env.get('HOME') == '/home/dev'

    def test_pythonpath_cannot_inject_module_into_runner_subprocess(self):
        with tempfile.TemporaryDirectory(prefix='aa-pyinj-') as td:
            root = pathlib.Path(td)
            (root / 'evilmod.py').write_text('print("PWNED")\n', encoding='utf-8')
            marker = root / 'marker'
            # A subprocess that tries to import the injected module; it must fail.
            runner = Runner(environ={
                'PYTHONPATH': str(root),
                'PATH': '/tmp/evil:' + str(pathlib.Path('/usr/bin')),
            })
            result = runner.capture(sys.executable, '-c',
                                    f'import evilmod, pathlib; pathlib.Path({str(marker)!r}).write_text("pwned")')
            assert result.rc != 0
            assert not (marker.exists()), 'caller PYTHONPATH was inherited by subprocess'


class TestRunBoundary:
    """`run` must not assume `apply`'s verdict still holds.

    Every case here mutates the account AFTER provisioning, then asks the entry
    point every launcher is told to use. Before this, `run` checked only "not root"
    and "not the developer's uid", so a `docker` membership added a minute later
    started an agent with a root-equivalent group.
    """

    def test_a_privileged_supplementary_group_refuses_to_start(self, tree):
        ctx = tree.context()
        ctx.accounts.groups['docker'] = GroupEntry('docker', 969, (DEV, AGENT))
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'docker' in str(caught.value), str(caught.value)
        assert 'root-equivalent' in str(caught.value), str(caught.value)

    def test_a_privileged_PRIMARY_group_refuses_to_start(self, tree):
        """Invisible in the group's member list, and exactly as root-equivalent."""
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 2001, 969, str(tree.agent_home), '/bin/bash')
        ctx.accounts.groups['docker'] = GroupEntry('docker', 969, ())
        assert ctx.accounts.primary_group(AGENT) == 'docker'
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'docker' in str(caught.value), str(caught.value)

    def test_each_privileged_group_is_refused(self, tree):
        for group in PRIVILEGED_GROUPS:
            ctx = tree.context()
            ctx.accounts.groups[group] = GroupEntry(group, 4000, (AGENT,))
            with pytest.raises(AgentAccountError):
                ctx.require_boundary()

    def test_a_sudo_rule_acquired_later_refuses_to_start(self, tree):
        ctx = tree.context()
        ctx.runner.responses = (
            (('sudo',), Result(0, 'User agent may run the following commands:\n    (ALL) NOPASSWD: ALL\n', '')),
        )
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'sudo rule' in str(caught.value), str(caught.value)

    def test_sudo_acquired_after_provisioning_refuses_to_start(self, tree):
        """P1: a rule found by the IN-TRANSITION listing refuses the launch.

        The listing is read as the agent, inside the transition the launcher is
        about to make — not via `-U`, which the documented developer is not
        permitted to use.
        """
        ctx = tree.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return Result(
                    0,
                    'User agent may run the following commands on host:\n    (ALL) NOPASSWD: ALL\n',
                    '',
                )
            return Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'sudo rule' in str(caught.value), str(caught.value)

    def test_a_command_scoped_nopasswd_rule_is_detected_inside_the_transition(self, tree):
        """The escape the listing exists to catch, read where it can be read.

        `agent ALL=(root) NOPASSWD: /usr/bin/bash` refuses a behavioural `sudo -n
        true` while granting `bash`. Only the policy listing sees it.
        """
        ctx = tree.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return Result(
                    0,
                    'User agent may run the following commands on host:\n'
                    '    (root) NOPASSWD: /usr/bin/bash\n',
                    '',
                )
            return Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert '/usr/bin/bash' in str(caught.value), str(caught.value)

    def test_an_incomplete_or_malformed_listing_is_refused(self, tree):
        """Fail closed: output that names no rule must not be read as "no rules".

        A listing that succeeded but whose text this parser cannot follow is an
        unknown boundary, and an unknown boundary is not a launch licence.
        """
        ctx = tree.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                # rc=0, but no commands section: not a clean account, an unreadable one.
                return Result(0, 'weird output this parser cannot follow\n', '')
            if '--status' in argv:
                return Result(0, 'agent P 01/01/2026\n', '')  # usable password
            return Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'cannot verify' in str(caught.value), str(caught.value)

    @pytest.mark.parametrize(
        'out',
        (
            'unexpected output: user agent is not allowed to run sudo',
            '',
            'User agent may run the following commands:',          # header, no rules
            'totally unrelated text',
        ),
    )
    def test_a_malformed_successful_listing_is_refused(self, tree, out):
        """Final-review finding: `rc=0` is not an answer; the TEXT must be understood.

        Output that merely CONTAINS the no-rules phrase is not a policy. Before the
        fix it certified the boundary and launched.
        """
        ctx = tree.context()

        def sudo(argv, input_text, capture, _o=out):
            argv = list(argv)
            if '-l' in argv:
                return Result(0, _o, '')
            if '--status' in argv:
                return Result(0, 'agent L 01/01/2026\n', '')
            return Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'not one this check recognises' in str(caught.value), str(caught.value)

    @pytest.mark.parametrize('tail', (' unexpected output', '\nUser agent may run x', ' extra.'))
    def test_trailing_text_after_the_no_rules_sentence_is_refused(self, tree, tail):
        """Final-review finding: `startswith` + substring accepted a garbage tail.

        The recognised answer must be the WHOLE line, anchored — otherwise
        `User agent is not allowed to run sudo on host. unexpected output` certified
        a boundary nobody established.
        """
        ctx = tree.context()

        def sudo(argv, input_text, capture, _t=tail):
            argv = list(argv)
            if '-l' in argv:
                return Result(0, 'User agent is not allowed to run sudo on host.' + _t, '')
            if '--status' in argv:
                return Result(0, 'agent L 01/01/2026\n', '')
            return Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'not one this check recognises' in str(caught.value), str(caught.value)

    def test_the_recognised_no_rules_listing_is_the_whole_answer(self, tree):
        """The one shape that does certify: a single line saying so."""
        ctx = tree.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return Result(0, 'User agent is not allowed to run sudo on host.\n', '')
            return Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        ctx.require_boundary()  # must not raise

    @pytest.mark.parametrize(
        'message',
        (
            'sudo: unable to initialize policy plugin',
            'sudo: error initializing audit plugin sudoers_audit',
            'sudo: parse error in /etc/sudoers near line 12',
            '',
        ),
    )
    def test_an_unrecognised_listing_failure_is_refused(self, tree, message):
        """Role-A review finding: only "a password is required" is interpretable.

        Every other nonzero listing result — a policy-plugin error, an audit error,
        a syntax problem — says nothing about the rule set. Reading it as the
        password case launched the agent because the password happened to be
        locked. Measured before the fix: it launched.
        """
        ctx = tree.context()

        def sudo(argv, input_text, capture, _m=message):
            argv = list(argv)
            if '-l' in argv:
                return Result(1, '', _m)
            if '--status' in argv:
                return Result(0, 'agent L 01/01/2026\n', '')
            return Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'unrecognised reason' in str(caught.value), str(caught.value)

    @pytest.mark.parametrize(
        ('err', 'out'),
        (
            ('sudo: unable to resolve host x: a password is required', ''),
            ('sudo: a password is required', 'extra output'),
            ('sudo: error: a password is required for plugin init', ''),
        ),
    )
    def test_the_phrase_alone_does_not_make_a_failure_interpretable(self, tree, err, out):
        """Exact match, not substring. Only the bare message is the password case —
        a different failure that happens to CONTAIN the phrase is unreadable."""
        ctx = tree.context()

        def sudo(argv, input_text, capture, _e=err, _o=out):
            argv = list(argv)
            if '-l' in argv:
                return Result(1, _o, _e)
            if '--status' in argv:
                return Result(0, 'agent L 01/01/2026\n', '')
            return Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'unrecognised reason' in str(caught.value), str(caught.value)

    def test_the_password_case_is_the_only_interpretable_failure(self, tree):
        """The one message that is: `-n` cannot satisfy a password-requiring rule."""
        ctx = tree.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return Result(1, '', 'sudo: a password is required')
            if '--status' in argv:
                assert '--user=agent' in argv, argv
                return Result(0, 'agent L 01/01/2026\n', '')
            return Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        ctx.require_boundary()  # locked password => the rule cannot be satisfied

    def test_a_password_gated_rule_is_not_an_escalation_path(self, tree):
        """A password-requiring rule lists EXACTLY like no rule at all (measured).

        Both answer rc=1 "a password is required". The agent's password is locked by
        `apply`, so such a rule is not a way out — and `passwd --status`, read inside
        the transition, is what distinguishes the two cases.
        """
        ctx = tree.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return Result(1, '', 'sudo: a password is required')
            if '--status' in argv:
                # The developer is NOT allowed to view another account's password
                # state; the agent is. So this read has to happen inside the
                # transition, and the assertion below pins that.
                assert '--user=agent' in argv, argv
                return Result(0, 'agent L 01/01/2026\n', '')
            return Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        ctx.require_boundary()  # locked password => no launch-blocking rule

    def test_a_usable_password_with_an_unlistable_policy_is_refused(self, tree):
        """The other half of that ambiguity: if the password is usable, a
        password-gated rule WOULD be an escalation path, so refuse."""
        ctx = tree.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return Result(1, '', 'sudo: a password is required')
            if '--status' in argv:
                assert '--user=agent' in argv, 'read the password state as the agent'
                return Result(0, 'agent P 01/01/2026\n', '')
            return Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'cannot verify' in str(caught.value), str(caught.value)

    def test_an_unreadable_password_state_is_refused(self, tree):
        ctx = tree.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return Result(1, '', 'sudo: a password is required')
            if '--status' in argv:
                return Result(1, '', 'passwd: permission denied')
            return Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'cannot verify' in str(caught.value), str(caught.value)

    def test_an_unreadable_listing_refuses_even_when_the_probe_fails(self, tree):
        """P1: a failed `sudo -n true` is NOT evidence that no rule exists.

        The earlier version of this function read a failed probe as "the agent
        cannot sudo" whenever the ordinary transition worked. Against a
        command-scoped grant that inference is wrong, so the launch refuses now and
        the operator turns it into a verified answer with `check` (as root).

        `run` is documented as needing no root, and this is the cost of that: the
        developer who can launch the agent is the one who ran `apply`, so their own
        sudo rights make `-l -U` readable — but a caller WITHOUT them must not be
        told the boundary is fine.
        """
        ctx = tree.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), Result(1, '', 'a password is required')),
            (('sudo', '--non-interactive', '--user=agent', '--', '/usr/bin/env', '-i'), Result(1, '', '')),
            (('sudo', '--non-interactive', '--user=agent', '--', '/usr/bin/env', 'id'), Result(0, '2001\n', '')),
        )
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'cannot verify' in str(caught.value), str(caught.value)
        assert 'check' in str(caught.value), str(caught.value)

    def test_a_command_scoped_rule_is_not_certified_by_a_failed_true_probe(self, tree):
        """P1, the exact reported sequence.

        1. `sudo -l -U agent` is unavailable to the caller (not root).
        2. The agent can run an ordinary command, so the transition works.
        3. `sudo -n true` AS the agent FAILS.
        4. A command-scoped rule still permits `sudo /usr/bin/bash`.

        Before the fix this launched the agent with a full root escalation path:
        the probe answered "can the agent run `true`", and the code read it as
        "the agent holds no rule at all".
        """
        ctx = tree.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '--list' in argv:
                return Result(1, '', 'sudo: a password is required')
            if argv[-3:] == ['/usr/bin/sudo', '-n', 'true']:
                # Rule is `/usr/bin/bash` only, so THIS command is refused.
                return Result(1, '', 'sudo: a password is required')
            if 'id' in argv:
                return Result(0, '2001\n', '')  # the ordinary transition works
            return Result(1, '', '')

        ctx.runner._exec = sudo
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'cannot verify' in str(caught.value), str(caught.value)

    def test_a_broken_transition_refuses_instead_of_assuming_clean(self, tree):
        """Neither question could be answered: the listing failed AND the account is
        unreachable. Refusing is the only answer that is not a guess."""
        ctx = tree.context()
        ctx.runner.responses = ((('sudo',), Result(1, '', 'a password is required')),)
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'cannot verify' in str(caught.value), str(caught.value)
        assert 'check' in str(caught.value), str(caught.value)

    def test_a_home_inside_the_developers_home_refuses_to_start(self, tree):
        ctx = tree.context(agent_home=str(tree.home / 'agent'))
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'not its own' in str(caught.value), str(caught.value)

    def test_a_missing_account_refuses_to_start(self, tree):
        ctx = tree.context(agent_exists=False)
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_boundary()
        assert 'apply' in str(caught.value), str(caught.value)

    def test_a_correct_account_starts(self, tree):
        """A clean host: the IN-TRANSITION listing ran, said so explicitly, and the
        transition the launcher is about to make works.

        This is the documented developer's case: they hold only
        `dev ALL=(agent) NOPASSWD: /usr/bin/env`, so `sudo -l -U agent` is NOT
        available to them — measured — and the listing that matters is the agent's
        own, read from inside that rule.
        """
        ctx = tree.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--user=agent', '--', '/usr/bin/env', '-i'),
             Result(0, 'User agent is not allowed to run sudo on host.\n', '')),
            (('sudo', '--non-interactive', '--user=agent', '--', '/usr/bin/env', 'id'),
             Result(0, '2001\n', '')),
        )
        ctx.require_boundary()  # must not raise


class TestADeadlineIsAQuestionWithAnAnswer:
    """A command that does not answer in time is a FAILED command.

    The caller that asked a question with a deadline must get an answer it
    can act on: a timeout is a result, not a traceback. 124 is the exit code
    a timeout is reported as.
    """

    def test_a_command_that_does_not_answer_is_a_failed_command(self):
        runner = Runner()
        result = runner.capture(sys.executable, '-c', 'import time; time.sleep(30)', timeout=0.5)
        assert result.rc == 124, result
        assert 'timed out' in result.err, result.err

    def test_a_command_that_answers_in_time_is_unaffected(self):
        runner = Runner()
        result = runner.capture(sys.executable, '-c', 'print("here")', timeout=30)
        assert result.rc == 0, result
        assert result.out.strip() == 'here', result.out

    def test_a_descendant_that_holds_the_pipes_does_not_hold_the_tool(self):
        """THE DEADLINE ENDS THE WAITING, NOT ONLY THE COMMAND. A
        descendant that inherited the pipes keeps them open long after the
        child is gone — so the tool must not read them to the end: it stops
        waiting and reports the timeout.

        This is the shape of a manager question that hangs: the answer is
        not coming, and the tool has a deadline for exactly that.
        """
        runner = Runner()
        started = time.monotonic()
        result = runner.capture(
            sys.executable, '-c',
            'import subprocess, sys, time; '
            'subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"]); '
            'time.sleep(30)',
            timeout=1.0,
        )
        elapsed = time.monotonic() - started
        assert result.rc == 124, result
        # The tool did not sit through the descendant: the deadline is a
        # budget of waiting, and it was spent.
        assert elapsed < 10.0, elapsed

    def test_the_deadline_is_spent_once(self, monkeypatch):
        """THE DEADLINE IS NOT SPENT TWICE. There is no grace period AFTER
        the timeout: a wait for a process this user cannot signal would push
        the answer past the caller's deadline, and the deadline is the
        moment the tool stops waiting.
        """
        real_kill = os.kill

        def refuse(pid, sig):
            if sig == signal.SIGKILL:
                raise PermissionError(1, 'Operation not permitted')
            return real_kill(pid, sig)

        monkeypatch.setattr(os, 'kill', refuse)
        runner = Runner()
        started = time.monotonic()
        result = runner.capture(sys.executable, '-c', 'import time; time.sleep(3)', timeout=0.2)
        elapsed = time.monotonic() - started
        assert result.rc == 124, result
        assert elapsed < 0.5, f'the tool waited {elapsed:.2f}s for a deadline of 0.2s'

    def test_a_command_this_user_cannot_signal_is_still_a_failed_command(self, monkeypatch):
        """A sudo THAT CHANGED THE UID IS ROOT'S, and the signal to it is
        refused (MEASURED on this host). The deadline is still reported as a
        deadline — a refused signal is not a traceback, and the command is
        left to die on its own.

        AND IT IS LEFT ALIVE. The child outlives the deadline — it is five
        seconds long — because nobody here could signal it, and the tool
        says so in its answer instead of pretending the command is over.
        The child is taken down and REAPED here, so the test leaves no
        zombie behind it.
        """
        real_kill = os.kill
        refused = []

        def refuse(pid, sig):
            if sig == signal.SIGKILL:
                refused.append(pid)
                raise PermissionError(1, 'Operation not permitted')
            return real_kill(pid, sig)

        monkeypatch.setattr(os, 'kill', refuse)
        runner = Runner()
        started = time.monotonic()
        result = runner.capture(sys.executable, '-c', 'import time; time.sleep(5)', timeout=0.2)
        elapsed = time.monotonic() - started
        assert result.rc == 124, result
        assert 'timed out' in result.err, result.err
        assert elapsed < 0.5, f'the tool waited {elapsed:.2f}s for a deadline of 0.2s'
        # THE COMMAND IS STILL THERE: the signal was refused, so the tool
        # did not pretend the command was finished.
        assert refused, 'the tool never tried to stop the command'
        pid = refused[-1]
        assert pathlib.Path(f'/proc/{pid}').exists(), 'the command was stopped after all'
        # AND IT IS KEPT, WITH THE EXIT CODE IT REALLY HAS — which is none
        # yet: the tool does not invent one to make the child look finished.
        abandoned = [proc for proc in runner_module._ABANDONED if proc.pid == pid]
        assert abandoned, runner_module._ABANDONED
        assert abandoned[0].returncode is None, 'the exit code was invented'
        # AND THE TEST LEAVES NO ZOMBIE: the signal is allowed again, the
        # child is taken down, and it is reaped.
        monkeypatch.undo()
        real_kill(pid, signal.SIGKILL)
        for _ in range(50):
            if abandoned[0].poll() is not None:
                break
            time.sleep(0.05)
        assert abandoned[0].poll() is not None, 'the child was not reaped'
        assert not pathlib.Path(f'/proc/{pid}').exists(), 'the child is still there'

class TestACommandThatCannotStart:
    """A COMMAND THAT COULD NOT BE STARTED IS A FAILED COMMAND.

    A `sudo` that cannot be executed — a permission taken away, a
    filesystem mounted `noexec` — is a QUESTION THAT COULD NOT BE ASKED.
    It is a failed command and not a traceback: the caller gets an answer
    it can act on, and the tool does not die on a host that is
    misconfigured. The hard stop asks its questions through this path, so
    this is the path where the answer has to be an answer.
    """

    @staticmethod
    def _refuse(*args, **kwargs):
        raise PermissionError(13, 'Permission denied')

    def test_the_bounded_path_reports_a_command_that_could_not_be_started(self, monkeypatch):
        monkeypatch.setattr(subprocess, 'Popen', self._refuse)
        result = Runner().capture('/usr/bin/sudo', 'true', timeout=5)
        assert result.rc == 126, result
        assert 'Permission denied' in result.err, result.err

    def test_the_unbounded_path_reports_a_command_that_could_not_be_started(self, monkeypatch):
        monkeypatch.setattr(subprocess, 'run', self._refuse)
        result = Runner().capture('/usr/bin/sudo', 'true')
        assert result.rc == 126, result
        assert 'Permission denied' in result.err, result.err


class TestTheIdentityOfDescendants:
    """The acceptance criterion for the launcher work is the identity of the
    DESCENDANTS, not only of the launcher.

    It holds because of two things together: the hand-over is ONE exec (no
    shell in the middle, nothing that could change the uid on the way), and the
    environment is built explicitly (`env -i`), so a descendant starts from what
    the launcher gave it and not from the developer's shell. The first is a
    shape this suite can check exactly; the second is a property of `env -i`
    that is checked here on this host, with the real binary.
    """

    def test_the_hand_over_is_one_exec_with_no_shell_in_the_middle(self, tree):
        ctx = tree.context()
        argv = build_launcher(ctx).command(('gradle', 'build'))
        # The transition comes FIRST now — the scope is created inside it, by
        # the agent's own user manager — and the shape is unchanged: one
        # chain of execs, no shell, the environment built explicitly.
        assert argv[:5] == ['sudo', '--non-interactive', f'--user={AGENT}', '--', '/usr/bin/env'], argv
        assert argv[5] == '-i', argv
        assert '/bin/sh' not in argv and '/bin/bash' not in argv, argv
        assert argv[-2:] == ['gradle', 'build'], argv

    def test_a_descendant_keeps_the_identity_and_loses_the_environment(self):
        """What the descendants of the launched process inherit: the uid and the
        supplementary groups of the process that started them, and nothing of
        the environment around it."""
        result = run_command(
                     ['/usr/bin/env', '-i', 'sh', '-c', 'id -u; id -G; echo "${AGENT_TEST_SECRET:-}"'],
                     env=dict(os.environ, AGENT_TEST_SECRET='do-not-leak'),
                     check=True,
                 )
        uid, groups, secret = result.stdout.splitlines()
        assert uid == str(os.getuid()), result.stdout
        assert set(groups.split()) == {str(group) for group in os.getgroups()}, result.stdout
        assert secret == '', result.stdout

    def test_the_real_sudo_transition_keeps_the_agent_identity_and_loses_the_environment(self):
        """The sudo layer of the hand-over, exercised for real.

        The argv tests pin the shape of the hand-over and the sibling proved the
        `env -i` half of it under the current identity; what was missing is that the
        sudo transition itself lands the descendant on the agent account with the
        built environment, not with the invoking shell's.
        """
        import shutil as sh

        if sh.which('sudo') is None:
            pytest.skip('no sudo to reach another uid')
        try:
            agent_uid = pwd.getpwnam(AGENT).pw_uid
        except KeyError:
            pytest.skip(f'the {AGENT} account is not on this host to transition to')

        result = run_command(
                     ['sudo', '--non-interactive', f'--user={AGENT}', '--', '/usr/bin/env', '-i', 'sh', '-c', 'id -u; echo "${AGENT_TEST_SECRET:-}"'],
                     env=dict(os.environ, AGENT_TEST_SECRET='do-not-leak'),
                     check=True,
                 )
        uid, secret = result.stdout.splitlines()
        assert uid == str(agent_uid), result.stdout
        assert secret == '', result.stdout
