"""The admission step: the check the AGENT makes, inside the transition.

The race this closes, in the order the reviewer named it: the launcher picked
the PRIVATE pool, its probe found no provisioning lock, `apply` started and
created the shared pool — and the launch went on against a pool nobody else
could see, while the developer counted against the shared budget that had
just appeared. Both sides reported success.

So the decision is checked again from inside the transition, by the agent:
the provisioning side holds the state's lock and refuses while a process of
the agent's uid runs, and the step refuses while that lock is held and while
the pool still looks the way the launcher found it.
"""

import errno
import fcntl
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from agent_isolation import heavy, launcher, session
from agent_isolation.errors import AgentAccountError
from agent_isolation.launcher import Launcher
from agent_isolation.namespace import BWRAP
from support.builders import build_launcher


def make_pool(cfg, slots=4):
    """A pool tree, with the modes the playbook declares."""
    pool = heavy.pool_dir(cfg)
    pool.mkdir(parents=True)
    pool.chmod(heavy.POOL_MODE)
    for name in heavy.slot_names(slots):
        (pool / name).touch()
        (pool / name).chmod(heavy.SLOT_MODE)
    heavy.budget_path(cfg).write_text(str(slots), encoding='utf-8')
    heavy.budget_path(cfg).chmod(heavy.BUDGET_MODE)
    return pool


def hold_the_state_lock(state_dir):
    """The lock `apply` holds for the whole run."""
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_dir / 'lock'
    path.touch()
    handle = os.open(path, os.O_RDWR)
    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return handle


def the_step_argv(command):
    """The argv the step itself is run with, as the launcher built it.

    Up to and including the `--` that separates the step's own options from the
    command it hands over. That separator is the point: the step parses its
    arguments by hand and refuses an unknown one, so a step invocation without
    it reads the sandbox as its own argument and refuses EVERY launch.
    """
    index = command.index(session.MODULE)
    end = command.index(BWRAP)
    assert command[end - 1] == '--', command[end - 3:end + 1]
    return command[index - 3:end]


def heavy_for_the_agent(tree):
    """A `heavy` the AGENT can run, in the shared toolchain the agent sees.

    The real install tree, not a shim: the agent's PATH lists the install
    trees before the shims, and a shim needs the developer's mise
    environment, which `run` drops on purpose.
    """
    binary = tree.shared / 'mise' / 'installs' / 'github-mokevnin-heavy' / 'latest' / 'heavy'
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
    binary.chmod(0o755)
    return binary


class TestTheAdmission:
    """What the step checks, and what it refuses."""

    def test_the_step_goes_on_when_nothing_changed(self, tree):
        """The normal case: the host is quiet and the pool is where the
        launcher found it."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        session.admit(
            lock=ctx.cfg.state_dir / 'lock',
            pool=heavy.pool_dir(ctx.cfg),
            decision='shared',
        )

    def test_the_step_refuses_while_the_host_is_being_changed(self, tree):
        """`apply` holds the state's lock for the WHOLE run, so a held lock
        means the pool may be created or removed right now."""
        ctx = tree.context()
        handle = hold_the_state_lock(ctx.cfg.state_dir)
        try:
            with pytest.raises(AgentAccountError) as caught:
                session.admit(
                    lock=ctx.cfg.state_dir / 'lock',
                    pool=heavy.pool_dir(ctx.cfg),
                    decision='private',
                )
        finally:
            os.close(handle)
        message = str(caught.value)
        assert 'being changed right now' in message, message
        assert str(ctx.cfg.state_dir) in message, message

    def test_the_step_refuses_when_the_pool_appeared_under_a_private_launch(self, tree):
        """The launch committed to the private pool, and the shared pool
        appeared under it. The launch must not go on: the developer counts
        against the shared one and the agent would count against a pool
        nobody else can see."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        with pytest.raises(AgentAccountError) as caught:
            session.admit(
                lock=ctx.cfg.state_dir / 'lock',
                pool=heavy.pool_dir(ctx.cfg),
                decision='private',
            )
        message = str(caught.value)
        assert 'appeared' in message, message
        assert str(heavy.pool_dir(ctx.cfg)) in message, message

    def test_the_step_refuses_when_the_pool_disappeared_under_a_shared_launch(self, tree):
        """The launch counted against the shared pool, and the pool was
        removed under it — by a rollback, which holds the lock for its whole
        run."""
        ctx = tree.context()
        with pytest.raises(AgentAccountError) as caught:
            session.admit(
                lock=ctx.cfg.state_dir / 'lock',
                pool=heavy.pool_dir(ctx.cfg),
                decision='shared',
            )
        message = str(caught.value)
        assert 'not there any more' in message, message

    def test_a_broken_pool_is_a_refusal_and_not_an_absent_one(self, tree):
        """"I could not look" is not "it is not there" — the step reads the
        pool the way the launcher read it."""
        ctx = tree.context()
        pool = heavy.pool_dir(ctx.cfg)
        pool.parent.mkdir(parents=True)
        pool.write_text('not a pool', encoding='utf-8')
        with pytest.raises(AgentAccountError, match='not a real directory'):
            session.admit(lock=ctx.cfg.state_dir / 'lock', pool=pool, decision='private')


class TestTheConcurrentLifecycle:
    """THE ORDERING, as a race between two processes.

    The reviewer's finding was precise: the launcher picks the private pool,
    the probe finds no provisioning lock, `apply` starts and creates the
    shared pool, and the launch goes on against a pool nobody else can see.
    So the step is run as a REAL process, against the REAL lock table, while
    the provisioning side holds the lock and has created the pool.
    """

    def _step_of(self, tree):
        ctx = tree.context()
        command = build_launcher(ctx).command(('make',))
        return ctx, the_step_argv(command)

    def _run(self, step):
        # `step` ends with the launcher's own `--`: the command goes after it.
        return subprocess.run(
            [*step, '/bin/true'],
            capture_output=True,
            text=True,
            timeout=120,
        )

    def test_the_launcher_decided_the_private_pool_before_the_pool_existed(self, tree):
        """The decision the step checks is the launcher's own, and it was
        taken before the pool existed."""
        ctx, step = self._step_of(tree)
        assert '--decision' in step, step
        assert step[step.index('--decision') + 1] == 'private', step
        assert not heavy.pool_dir(ctx.cfg).exists(), 'there was no shared pool yet'

    def test_a_launch_under_a_running_apply_is_refused(self, tree):
        """`apply` holds the lock for the whole run: the step sees the lock
        and refuses, in another process, while it is held."""
        ctx, step = self._step_of(tree)
        handle = hold_the_state_lock(ctx.cfg.state_dir)
        try:
            result = self._run(step)
        finally:
            os.close(handle)
        assert result.returncode == 2, result
        assert 'being changed right now' in result.stderr, result.stderr

    def test_a_launch_under_a_finished_apply_is_refused(self, tree):
        """`apply` finished: the lock is free again and the shared pool is
        there. The launch had decided the private pool, and it must not go
        on against a pool nobody else can see."""
        ctx, step = self._step_of(tree)
        handle = hold_the_state_lock(ctx.cfg.state_dir)
        make_pool(ctx.cfg, slots=2)
        os.close(handle)
        result = self._run(step)
        assert result.returncode == 2, result
        assert 'appeared' in result.stderr, result.stderr

    def test_a_launch_on_a_quiet_host_is_admitted(self, tree):
        """Nothing changed: the step checks, finds nothing, and hands the
        command over."""
        _, step = self._step_of(tree)
        result = self._run(step)
        assert result.returncode == 0, result
        assert result.stderr == '', result.stderr


class TestTheTransition:
    """Where the step sits in the launch."""

    def test_the_step_is_between_the_environment_and_the_namespace(self, tree):
        """It has to see the REAL host — the state's lock and the shared pool
        are both outside the sandbox — and the sandbox has to come after it,
        because the step is what hands the command over."""
        ctx = tree.context()
        command = build_launcher(ctx).command(('make',))
        index = command.index(session.MODULE)
        assert command[index - 2] == '-I', command
        assert command[index - 3] == sys.executable, command
        assert command.index(BWRAP) > index, 'the sandbox comes after the step'
        assert command.index('sudo') < index, 'the step runs as the agent'

    def test_the_step_accepts_the_argv_the_launcher_builds(self, tree):
        """The step parses the launcher's OWN argv, with its own parser.

        This is the check the shape assertions could not make: they searched
        the argv for `--decision` and found it, so an argv the step REFUSES
        still looked right. MEASURED on this host: without the `--` separator
        the step answered "unexpected argument '/usr/bin/bwrap'" and every
        launch died — `run -- id -u` never reached the agent.
        """
        command = build_launcher(tree.context()).command(('make',))
        module = command.index(session.MODULE)
        # The WHOLE tail after the module name, exactly as the step receives it:
        # `--lock ... --decision private -- bwrap <sandbox> ...`.
        lock, pool, decision, handed = session._parse(command[module + 1:])
        assert decision == 'private', handed
        assert str(lock) and str(pool)
        assert handed == [BWRAP, *command[command.index(BWRAP) + 1:]], handed

    def test_the_step_names_the_launchers_decision(self, tree):
        """A host with a shared pool counts against it; a host without one
        counts against the agent's private pool."""
        ctx = tree.context()
        command = build_launcher(ctx).command(('make',))
        assert command[command.index('--decision') + 1] == 'private', command
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        command = build_launcher(ctx).command(('make',))
        assert command[command.index('--decision') + 1] == 'shared', command

    def test_the_step_names_the_state_lock_and_the_shared_pool(self, tree):
        """Both paths are arguments, not environment entries: the
        environment is built for the agent's command."""
        ctx = tree.context()
        command = build_launcher(ctx).command(('make',))
        assert command[command.index('--lock') + 1] == str(ctx.cfg.state_dir / 'lock'), command
        assert command[command.index('--pool') + 1] == str(heavy.pool_dir(ctx.cfg)), command

    def test_a_launch_the_agent_cannot_admit_is_refused(self, tree, monkeypatch):
        """The step runs the tool's own interpreter and package AS the
        agent, so the launcher refuses when the agent cannot reach them."""
        ctx = tree.context()
        monkeypatch.setattr(
            session, 'why_the_agent_cannot_run_the_step', lambda **kwargs: 'the agent cannot run it'
        )
        launcher = Launcher(ctx.cfg, ctx.accounts, {}, isolation=lambda: '', scope=lambda: True)
        with pytest.raises(AgentAccountError, match='the agent cannot run it'):
            launcher.command(('make',))

    def test_a_launch_without_the_agent_account_is_refused(self, tree):
        """The step runs as the agent: without the account there is nothing
        to run it as."""
        ctx = tree.context(agent_exists=False)
        launcher = Launcher(ctx.cfg, ctx.accounts, {}, isolation=lambda: '', scope=lambda: True)
        with pytest.raises(AgentAccountError, match='does not exist'):
            launcher.command(('make',))


class TestTheDescriptor:
    """A command that is a DESCRIPTOR is refused, not carried."""

    def test_a_descriptor_is_refused(self, tree):
        """The caller's `execFd` guarantee cannot survive sudo, `env -i`,
        the admission step and bubblewrap — so the launcher refuses instead
        of pretending to keep it."""
        launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            launcher.command(('/proc/self/fd/3',))

    @pytest.mark.parametrize(
        'alias',
        (
            '/proc/self/fd/3',
            '/proc/thread-self/fd/3',
            '/dev/fd/3',
            '/dev/stdin',
            '/dev/stdout',
            '/dev/stderr',
        ),
    )
    def test_every_alias_of_a_descriptor_is_refused(self, tree, alias):
        """EVERY alias the kernel offers, not the two that are obvious: the
        THREAD's own descriptor table, the `/dev/fd` link, and the three
        standard streams — which are descriptors under another name."""
        launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            launcher.command((alias,))

    def test_a_symlink_to_a_descriptor_is_refused(self, tree, tmp_path):
        """The NAME is the evidence, and a symlink's own target is part of the
        name: a link to a descriptor is a descriptor, whatever the link is
        called."""
        alias = tmp_path / 'tool'
        alias.symlink_to('/proc/self/fd/3')
        launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            launcher.command((str(alias),))

    def test_resolving_the_name_would_not_have_caught_it(self, tree, tmp_path):
        """Path.resolve() is NOT the answer, and this is why: the kernel's
        magic links resolve to the FILE the descriptor holds, so resolving one
        turns a descriptor into an innocent-looking path — and a check built
        on resolve() would let the descriptor through."""
        payload = tmp_path / 'payload'
        payload.write_text('not a tool', encoding='utf-8')
        handle = os.open(payload, os.O_RDONLY)
        try:
            alias = tmp_path / 'tool'
            alias.symlink_to(f'/proc/self/fd/{handle}')
            assert str(alias.resolve()) == str(payload), str(alias.resolve())
            launcher = build_launcher(tree.context())
            with pytest.raises(AgentAccountError, match='is a descriptor'):
                launcher.command((str(alias),))
        finally:
            os.close(handle)

    def _chain(self, tmp_path: Path, links: int, target: str) -> str:
        """A name that points through `links` symlinks and ends at `target`."""
        for index in range(links - 1):
            (tmp_path / f'link{index}').symlink_to(str(tmp_path / f'link{index + 1}'))
        (tmp_path / f'link{links - 1}').symlink_to(target)
        return str(tmp_path / 'link0')

    def test_a_name_that_goes_through_a_symlink_and_back_is_refused(self, tree, tmp_path):
        """A `..` is NOT a lexical operation: the kernel follows the symlink
        FIRST and applies the `..` to the directory it got.

        So `link -> /proc/self/fd` and the name `link/../fd/66` resolves to
        `/proc/self/fd/66` — a descriptor — while the TEXT says
        `fd/66`. A check that normalizes the text answers about a path the
        kernel never resolves, and the descriptor walks in.
        """
        alias = tmp_path / 'link'
        alias.symlink_to('/proc/self/fd')
        launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            launcher.command((f'{alias}/../fd/1',))

    def test_a_symlink_to_the_process_itself_still_names_a_descriptor(self, tree, tmp_path):
        """A link to `/proc/self` is a link to the process's own directory,
        and the path under it reaches the process's own descriptor table."""
        alias = tmp_path / 'self'
        alias.symlink_to('/proc/self')
        launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            launcher.command((f'{alias}/fd/1',))

    def test_a_chain_of_symlinks_to_a_descriptor_is_refused(self, tree, tmp_path):
        """A name that points through symlinks is a descriptor when the chain
        ENDS at one — and the KERNEL reads the chain, so the length of it
        does not matter."""
        alias = self._chain(tmp_path, 3, '/proc/self/fd/1')
        launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            launcher.command((alias,))

    def test_a_chain_longer_than_the_kernel_reads_is_refused(self, tree, tmp_path):
        """A chain the kernel itself gives up on is refused: the name was not
        read to its end, and "not known" is not "known not to be"."""
        alias = self._chain(tmp_path, 60, '/usr/bin/make')
        launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            launcher.command((alias,))

    def test_a_path_the_kernel_may_not_walk_is_not_a_descriptor(self, tree, monkeypatch):
        """A permission is not a magic link.

        The kernel answers EACCES for a name it may not WALK — and a name it
        cannot walk cannot be run either, so the launch fails with the
        kernel's own permission error. Calling that a descriptor would be a
        refusal about the wrong thing: the caller would be told to close a
        descriptor that is not there.
        """
        monkeypatch.setattr(launcher, '_kernel_answer', lambda path: errno.EACCES)
        assert launcher.is_a_descriptor('/home/somebody/private/tool') is False

    def test_a_kernel_that_cannot_answer_at_all_is_refused(self, tree, monkeypatch):
        """A kernel without `openat2` cannot tell — and "not known" is not
        "known not to be", so the launch is refused rather than allowed."""
        monkeypatch.setattr(launcher, '_kernel_answer', lambda path: errno.ENOSYS)
        assert launcher.is_a_descriptor('/usr/bin/make') is True

    def test_a_name_the_kernel_may_not_walk_is_not_a_descriptor(self, tree, tmp_path):
        """The same answer, asked of the kernel itself: a directory the
        caller cannot enter holds a name it cannot resolve, and the kernel
        says so with a permission rather than with a magic link."""
        closed = tmp_path / 'closed'
        closed.mkdir()
        tool = closed / 'tool'
        tool.write_text('#!/bin/sh\n', encoding='utf-8')
        closed.chmod(0o000)
        try:
            assert launcher.is_a_descriptor(str(tool)) is False
        finally:
            closed.chmod(0o700)

    def test_a_symlink_to_a_directory_is_not_a_descriptor(self, tree, tmp_path):
        """The refusal is about the DESCRIPTOR, not about the symlink: a link
        to a directory names a directory."""
        alias = tmp_path / 'dir'
        alias.symlink_to('/usr/bin')
        launcher = build_launcher(tree.context())
        assert launcher.command((str(alias),))[-1] == str(alias)

    @pytest.mark.parametrize(
        'alias',
        (
            '/proc//self/fd/3',
            '/proc/self/./fd/3',
            '/proc/self/fd/../fd/3',
            '/dev//stdin',
            '/dev/./stdout',
        ),
    )
    def test_a_name_the_kernel_resolves_as_a_descriptor_is_refused(self, tree, alias):
        """`.`, `..` and a repeated `/` name the same path, and it is the
        KERNEL that resolves it — so a descriptor spelled differently is the
        same descriptor."""
        launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            launcher.command((alias,))

    def test_an_ordinary_relative_command_is_not_a_descriptor(self, tree):
        """An ordinary command is not a descriptor, and the refusal does not
        reach it: `./gradlew` is a path the developer wrote."""
        launcher = build_launcher(tree.context())
        assert launcher.command(('./gradlew',))[-1] == './gradlew'
        assert launcher.command(('make',))[-1] == 'make'

    def test_the_refusal_names_the_alternative(self, tree):
        """The immutable path under the root-owned shared toolchain is the
        way to ask for an executable the agent cannot change."""
        launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='shared toolchain'):
            launcher.command(('/dev/fd/3',))

    def test_an_ordinary_command_is_not_a_descriptor(self, tree):
        """The refusal is about the DESCRIPTOR, not about the path."""
        command = build_launcher(tree.context()).command(('make',))
        assert command[-1] == 'make', command


class TestTheInstalledTool:
    """Whether the AGENT can run the step at all."""

    @pytest.fixture
    def installation(self):
        """A tool installation the way install.sh leaves it: readable by
        everybody.

        It is built under the temporary root and not under pytest's own
        directory, because pytest's directories are 0700 — and a directory
        the agent cannot walk is a refusal, which is the very thing these
        tests are about.
        """
        root = Path(tempfile.mkdtemp(dir=os.environ.get('TMPDIR') or '/tmp'))
        root.chmod(0o755)
        package = root / 'lib' / 'python3.12' / 'site-packages' / 'agent_isolation'
        package.mkdir(parents=True)
        (package / '__init__.py').write_text('', encoding='utf-8')
        interpreter = root / 'bin' / 'python'
        interpreter.parent.mkdir(parents=True)
        interpreter.write_text('#!/bin/sh\n', encoding='utf-8')
        for path in (root / 'bin', root / 'lib', package.parent, package):
            path.chmod(0o755)
        interpreter.chmod(0o755)
        (package / '__init__.py').chmod(0o644)
        yield interpreter, package
        shutil.rmtree(root, ignore_errors=True)

    def test_a_tool_the_agent_can_reach_is_not_a_problem(self, installation):
        interpreter, package = installation
        assert (
            session.why_the_agent_cannot_run_the_step(
                interpreter=interpreter, package=package, uid=2001, gids=frozenset()
            )
            == ''
        )

    def test_a_checkout_under_the_developers_home_is_a_refusal(self, installation):
        """The developer's home is closed to the agent (issue #9), so a tool
        the agent cannot read is not a tool the agent can run."""
        interpreter, package = installation
        package.chmod(0o700)
        reason = session.why_the_agent_cannot_run_the_step(
            interpreter=interpreter, package=package, uid=2001, gids=frozenset()
        )
        assert 'cannot run' in reason, reason
        assert str(package) in reason, reason

    def test_a_group_the_agent_is_in_may_read_the_tool(self, installation):
        """The agent's groups are the ones `sudo --user` gives it, so a tool
        the agent's group may read is a tool the agent can run."""
        interpreter, package = installation
        package.chmod(0o750)
        assert (
            session.why_the_agent_cannot_run_the_step(
                interpreter=interpreter, package=package, uid=2001, gids=frozenset({os.getgid()})
            )
            == ''
        )


class TestTheStepItself:
    """The step's own entry point."""

    def test_a_miscalled_step_says_so(self, capsys):
        assert session.main(['--lock', '/tmp/lock']) == 2
        assert 'called wrong' in capsys.readouterr().err

    def test_an_unknown_decision_is_refused(self, capsys):
        assert session.main(['--lock', '/tmp/lock', '--pool', '/tmp/pool', '--decision', 'maybe']) == 2
        assert 'shared' in capsys.readouterr().err

    def test_a_step_without_a_command_is_refused(self, capsys):
        assert session.main(['--lock', '/tmp/lock', '--pool', '/tmp/pool', '--decision', 'private']) == 2
        assert 'no command' in capsys.readouterr().err

    def test_a_command_that_cannot_start_is_not_a_traceback(self, capsys):
        code = session.main(
            [
                '--lock',
                '/tmp/lock-that-is-not-held',
                '--pool',
                '/tmp/no-pool-here',
                '--decision',
                'private',
                '--',
                '/nonexistent/command',
            ]
        )
        assert code == 126, code
        assert 'cannot start' in capsys.readouterr().err

    def test_the_arguments_are_parsed_by_hand(self):
        lock, pool, decision, command = session._parse(
            ['--lock', '/a', '--pool', '/b', '--decision', 'shared', '--', 'make', 'all']
        )
        assert (str(lock), str(pool), decision, command) == ('/a', '/b', 'shared', ['make', 'all'])
