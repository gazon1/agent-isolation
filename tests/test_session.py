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

from agent_isolation import executable, heavy, session
from agent_isolation.errors import SELF_NAME, AgentAccountError
from agent_isolation.launcher import Launcher
from agent_isolation.namespace import BWRAP
from agent_isolation.policy import ExecutionPlan, HostLimits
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
        command over.

        The step publishes the session FROM INSIDE the scope, so the id is on
        stderr before the command runs.
        """
        _, step = self._step_of(tree)
        result = self._run(step)
        assert result.returncode == 0, result
        session_id = step[step.index('--session') + 1]
        assert f'{SELF_NAME}: session: {session_id}' in result.stderr, result.stderr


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
        step = session._parse(command[module + 1:])
        assert step.decision == 'private', step.command
        assert str(step.lock) and str(step.pool)
        assert step.command == [BWRAP, *command[command.index(BWRAP) + 1:]], step.command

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
        read to its end, and "not known" is not "known not to be".

        Such a chain is a LOOP as far as the kernel is concerned — the
        second answer is ELOOP again — so the refusal is about the check and
        not about a descriptor.
        """
        alias = self._chain(tmp_path, 60, '/usr/bin/make')
        launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError) as refusal:
            launcher.command((alias,))
        assert 'cannot safely verify the executable path' in str(refusal.value), refusal.value
        assert 'is a descriptor' not in str(refusal.value), refusal.value

    def test_a_permission_the_kernel_answers_is_refused(self, tree, monkeypatch):
        """A permission is not a magic link — and it is not "not a descriptor"
        either.

        The kernel answered EACCES: it could not TELL. The DEVELOPER's
        permission is not the AGENT's — the command runs as the agent, whose
        credentials differ — so the answer the launcher has is no answer at
        all, and "not known" is not "known not to be". The launch is
        refused, and the refusal does not call the name a descriptor: the
        caller would be sent looking for a descriptor that is not there.
        """
        monkeypatch.setattr(executable, 'answer', lambda path, dirfd, resolve=0: errno.EACCES)
        the_launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError) as refusal:
            the_launcher.command(('/home/somebody/private/tool',))
        message = str(refusal.value)
        assert 'cannot safely verify the executable path' in message, message
        assert 'EACCES' in message, message
        assert 'is a descriptor' not in message, message

    def test_a_kernel_that_cannot_answer_at_all_is_refused(self, tree, monkeypatch):
        """A kernel without `openat2` cannot tell — and "not known" is not
        "known not to be", so the launch is refused rather than allowed."""
        monkeypatch.setattr(executable, 'answer', lambda path, dirfd, resolve=0: errno.ENOSYS)
        the_launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='cannot safely verify the executable path'):
            the_launcher.command(('/usr/bin/make',))

    def test_a_name_the_kernel_may_not_walk_is_refused(self, tree, tmp_path):
        """The same answer, asked of the kernel itself: a directory the
        caller cannot enter holds a name it cannot resolve, and the kernel
        says so with a permission rather than with a magic link.

        A permission is still no answer, so the launch is refused — and the
        refusal is about the CHECK, not about a descriptor.
        """
        closed = tmp_path / 'closed'
        closed.mkdir()
        tool = closed / 'tool'
        tool.write_text('#!/bin/sh\n', encoding='utf-8')
        closed.chmod(0o000)
        try:
            launcher = build_launcher(tree.context())
            with pytest.raises(AgentAccountError) as refusal:
                launcher.command((str(tool),))
        finally:
            closed.chmod(0o700)
        assert 'cannot safely verify the executable path' in str(refusal.value), refusal.value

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

    @pytest.mark.parametrize('answer', (errno.EPERM, errno.EACCES, errno.ENOSYS, errno.EINVAL))
    def test_an_answer_that_is_no_answer_refuses_the_launch(self, tree, monkeypatch, answer):
        """The kernel's answer decides, and every answer that is not an
        answer REFUSES the launch.

        `EPERM` may be a seccomp filter refusing `openat2` itself,
        `EACCES` is the DEVELOPER's permission while the command runs as
        the agent, `ENOSYS` is a kernel without `openat2` and `EINVAL`
        is a request the kernel cannot make sense of. None of them says
        "this is not a descriptor", so none of them may let the launch
        through.
        """
        monkeypatch.setattr(executable, 'answer', lambda path, dirfd, resolve=0: answer)
        the_launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError) as refusal:
            the_launcher.command(('make',))
        message = str(refusal.value)
        assert 'cannot safely verify the executable path' in message, message
        assert errno.errorcode[answer] in message, message

    @pytest.mark.parametrize('answer', (errno.ENOENT, errno.ENOTDIR))
    def test_a_name_that_is_not_there_is_not_refused(self, tree, monkeypatch, answer):
        """A name the kernel says is NOT THERE is not a descriptor, and the
        launch is not refused for it."""
        monkeypatch.setattr(executable, 'answer', lambda path, dirfd, resolve=0: answer)
        the_launcher = build_launcher(tree.context())
        assert the_launcher.command(('make',))[-1] == 'make'

    def test_a_symlink_loop_is_refused(self, tree, tmp_path):
        """`ELOOP` is not always a magic link: it is also what a LOOP
        answers.

        So the kernel is asked again, without the refusal of magic links,
        and it answers `ELOOP` again — the name is a loop, and a loop is a
        path the kernel could not resolve SAFELY. That is not a descriptor,
        and the refusal must not claim it is: the caller would be sent
        looking for a descriptor that is not there.
        """
        first = tmp_path / 'a'
        second = tmp_path / 'b'
        first.symlink_to(str(second))
        second.symlink_to(str(first))
        launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError) as refusal:
            launcher.command((str(first),))
        message = str(refusal.value)
        assert 'cannot safely verify the executable path' in message, message
        assert 'is a descriptor' not in message, message

    def test_a_name_that_is_not_utf8_does_not_break_the_check(self, tree):
        """A Linux filename need not be valid UTF-8.

        Python carries such a name with surrogate escapes, so the check has
        to hand the kernel the BYTES it names — `str.encode` raises
        `UnicodeEncodeError` on a name the kernel knows perfectly well.
        """
        name = os.fsdecode(b'/tmp/\xff')
        the_launcher = build_launcher(tree.context())
        try:
            command = the_launcher.command((name,))
        except AgentAccountError as failure:
            message = str(failure)
            assert 'cannot safely verify the executable path' in message or 'is a descriptor' in message, message
        else:
            assert command[-1] == name, command

    def test_the_base_the_command_starts_in_decides(self, tree, tmp_path, monkeypatch):
        """The check resolves the name against the directory the COMMAND will
        start in — not against the directory the launcher happens to run in.

        The worktree holds `alias -> /proc/self` and the command is the
        RELATIVE name `alias/fd/1`: against the worktree the kernel walks
        the magic link, and the launch is refused. The launcher's own
        directory holds no such alias, so a check made there would have
        answered ENOENT — and let the descriptor through.
        """
        work = Path(os.path.realpath(tmp_path / 'base'))
        work.mkdir()
        (work / '.git').mkdir()
        (work / 'alias').symlink_to('/proc/self')
        monkeypatch.setattr(Launcher, '_cwd', lambda self: work)
        the_launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            the_launcher.command(('alias/fd/1',))

    def test_the_same_name_against_another_base_is_not_refused(self, tree, tmp_path):
        """The same relative name, against a base that does not hold the
        alias, is a name that is not there — and that is safe."""
        with_alias = tmp_path / 'with'
        with_alias.mkdir()
        (with_alias / 'alias').symlink_to('/proc/self')
        without = tmp_path / 'without'
        without.mkdir()
        assert executable.verdict('alias/fd/1', with_alias)[0] == executable.DESCRIPTOR
        assert executable.verdict('alias/fd/1', without)[0] == executable.SAFE

    def test_the_same_name_against_a_base_without_the_alias_is_not_refused(self, tree, tmp_path, monkeypatch):
        """The same relative name, launched against a base that does not hold
        the alias, is a name that is not there — and the launch is not
        refused for it.

        The launcher's own directory is not the base either: the command
        starts where the namespace says it starts, and the base is that
        directory.
        """
        plain = Path(os.path.realpath(tmp_path / 'plain'))
        plain.mkdir()
        monkeypatch.setattr(Launcher, '_cwd', lambda self: plain)
        the_launcher = build_launcher(tree.context())
        assert the_launcher.command(('alias/fd/1',))[-1] == 'alias/fd/1'

    def test_an_ordinary_absolute_command_is_not_refused(self, tree):
        """An absolute path is a path: the kernel resolves it the same way
        inside and outside the namespace."""
        launcher = build_launcher(tree.context())
        assert launcher.command(('/usr/bin/make',))[-1] == '/usr/bin/make'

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


class TestThePathResolution:
    """A BARE name is not a path: the PATH decides which file runs."""

    def _descriptor(self, directory: Path, name: str = 'tool') -> Path:
        """A name in a PATH directory that points at a descriptor."""
        directory.mkdir(parents=True, exist_ok=True)
        alias = directory / name
        alias.symlink_to('/proc/self/fd/1')
        return alias

    def test_a_bare_name_is_resolved_through_the_path(self, tree, tmp_path, monkeypatch):
        """The name the developer writes is NOT the file that runs: the PATH
        decides, and the CANDIDATE the PATH holds is what has to be checked.

        A bare name that is not on the PATH is not a safe name either: it is
        simply not the name that will be executed, so the kernel's "not
        there" says nothing about the file the command will really run.
        """
        directory = tmp_path / 'bin'
        self._descriptor(directory)
        monkeypatch.setattr(Launcher, '_path', lambda self: str(directory))
        the_launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            the_launcher.command(('tool',))

    def test_a_capability_that_puts_a_writable_directory_in_the_path_is_checked(self, tree):
        """The case the review names: a CAPABILITY puts a directory the agent
        may WRITE into the PATH, and the agent puts a descriptor there under
        the command's name.

        The name the developer typed is not the file that will run, so the
        candidate the PATH holds is what has to be checked -- and the launch
        is refused BEFORE anything is handed over.
        """
        work = tree.wt / 'bin'
        work.mkdir(parents=True, exist_ok=True)
        (work / 'tool').symlink_to('/proc/self/fd/1')
        plan = ExecutionPlan(executables=(str(work / 'tool'),))
        the_launcher = build_launcher(tree.context(), plan=plan)
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            the_launcher.command(('tool',))

    def test_an_ordinary_command_found_in_a_later_path_directory_runs(self, tree):
        """The control: a command that is NOT a descriptor runs, even when it
        is found in a LATER element of the PATH.

        The check refuses the descriptors in the PATH; it does not refuse the
        PATH.
        """
        work = tree.wt / 'bin'
        work.mkdir(parents=True, exist_ok=True)
        tool = work / 'tool'
        tool.write_text('#!/bin/sh\n', encoding='utf-8')
        tool.chmod(0o755)
        plan = ExecutionPlan(executables=(str(tool),))
        the_launcher = build_launcher(tree.context(), plan=plan)
        assert the_launcher.command(('tool',))[-1] == 'tool'

    def test_the_refusal_names_the_candidate_the_path_holds(self, tree, tmp_path, monkeypatch):
        """The refusal names the FILE, not the bare name: the caller has to
        see which candidate the PATH held."""
        directory = tmp_path / 'bin'
        alias = self._descriptor(directory)
        monkeypatch.setattr(Launcher, '_path', lambda self: str(directory))
        the_launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError) as refusal:
            the_launcher.command(('tool',))
        assert str(alias) in str(refusal.value), refusal.value

    def test_a_later_candidate_is_checked_too(self, tree, tmp_path, monkeypatch):
        """The FIRST candidate is the one execvp takes, but the others are
        candidates all the same: a PATH the command may reach is a PATH the
        launch has to be able to vouch for.

        So a descriptor in a LATER element refuses the launch — and it is not
        a name the command would run today, which is exactly why it is
        checked today.
        """
        first = tmp_path / 'first'
        first.mkdir()
        (first / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        second = tmp_path / 'second'
        self._descriptor(second)
        monkeypatch.setattr(Launcher, '_path', lambda self: f'{first}:{second}')
        the_launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            the_launcher.command(('tool',))

    def test_a_candidate_the_kernel_cannot_answer_is_not_a_safe_candidate(self, tree, tmp_path, monkeypatch):
        """A candidate the kernel could not answer about is refused, even
        when an EARLIER one is fine.

        "Not known" is not "known not to be", and the launch cannot promise
        what it cannot say.
        """
        first = tmp_path / 'first'
        first.mkdir()
        (first / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        second = tmp_path / 'second'
        second.mkdir()
        (second / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        real = executable.answer

        def answer(path, dirfd, resolve=0):
            return errno.EACCES if path.startswith(str(second)) else real(path, dirfd, resolve)

        monkeypatch.setattr(executable, 'answer', answer)
        monkeypatch.setattr(Launcher, '_path', lambda self: f'{first}:{second}')
        the_launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError) as refusal:
            the_launcher.command(('tool',))
        assert 'cannot safely verify the executable path' in str(refusal.value), refusal.value

    def test_a_candidate_that_is_not_there_is_skipped(self, tree, tmp_path, monkeypatch):
        """A candidate that is not there is not a refusal: execvp skips it
        too, and the launch goes on to the next one."""
        empty = tmp_path / 'empty'
        empty.mkdir()
        real = tmp_path / 'real'
        real.mkdir()
        (real / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        monkeypatch.setattr(Launcher, '_path', lambda self: f'{empty}:{real}')
        the_launcher = build_launcher(tree.context())
        assert the_launcher.command(('tool',))[-1] == 'tool'

    def test_an_empty_path_element_is_the_current_directory(self, tree, tmp_path, monkeypatch):
        """An empty element of the PATH is the CURRENT directory — the one
        the command starts in — so it is a candidate like any other."""
        work = Path(os.path.realpath(tmp_path / 'work'))
        work.mkdir()
        (work / '.git').mkdir()
        (work / 'tool').symlink_to('/proc/self/fd/1')
        monkeypatch.setattr(Launcher, '_cwd', lambda self: work)
        monkeypatch.setattr(Launcher, '_path', lambda self: ':')
        the_launcher = build_launcher(tree.context())
        with pytest.raises(AgentAccountError, match='is a descriptor'):
            the_launcher.command(('tool',))

    def test_the_path_that_is_checked_is_the_path_the_agent_gets(self, tree):
        """The PATH the check reads is the PATH the command is given: the
        agent's own, built by the launcher."""
        the_launcher = build_launcher(tree.context())
        path = the_launcher._path()
        assert path, 'the agent gets no PATH at all'
        command = the_launcher.command(('make',))
        assert f'PATH={path}' in command, command


#: The child process of the race: it checks the name, says what the check
#: said, waits for the parent to swap the name, and then executes it.
THE_RACING_CHILD = '''
import os
import sys
import time
from pathlib import Path

from agent_isolation import executable

link, go = sys.argv[1], sys.argv[2]
answer = executable.check(link, "", Path(link).parent)
sys.stdout.write(answer.verdict + "\\n")
sys.stdout.flush()
deadline = time.monotonic() + 30
while not os.path.exists(go):
    if time.monotonic() > deadline:
        raise SystemExit("the parent never swapped the name")
    time.sleep(0.01)
os.execv(link, [link])
'''


class TestThePreliminaryCheck:
    """WHAT THE EXECUTABLE CHECK PROMISES — AND WHAT IT DOES NOT.

    The check is made about the NAME, at the moment it is made: the kernel
    opens it with `O_PATH`, the adapter reads the answer, and the
    descriptor is closed again. Nothing keeps it, so the file that RUNS is
    resolved a second time — by `execvp`, after sudo, the admission step
    and the namespace — and a name in a directory the agent may write can
    be swapped in between.

    So the promise is NOT “the file that runs is the file that was
    checked”. It is “the name was not a descriptor when it was checked” —
    a check of the INPUT, made against the host's filesystem, and not a
    security boundary. These tests fix that promise: the swap the check
    does not survive, and the answer it does give.
    """

    def _script(self, directory: Path, name: str, marker: str) -> Path:
        """A script that says which one it is when it runs."""
        script = directory / name
        script.write_text(f'#!/bin/sh\necho {marker}\n', encoding='utf-8')
        script.chmod(0o755)
        return script

    def test_the_file_that_runs_is_not_the_file_that_was_checked(self, tmp_path):
        """THE RACE, with two processes: one checks the name, the other
        swaps the symlink while the first is between the check and the exec.

        The file that RUNS is not the file that was CHECKED — and the tool
        does not claim it is. The check pinned nothing: it asked about a
        name, and by the time the name was executed it was a different one.
        That is the limit of the check, said out loud: it is a check of the
        INPUT, made against the host's filesystem, and not a security
        boundary (see `executable`).
        """
        self._script(tmp_path, 'first', 'FIRST')
        self._script(tmp_path, 'second', 'SECOND')
        link = tmp_path / 'tool'
        link.symlink_to(tmp_path / 'first')
        go = tmp_path / 'go'
        environment = os.environ.copy()
        source = str(Path(__file__).resolve().parent.parent / 'src')
        environment['PYTHONPATH'] = f"{source}{os.pathsep}{environment.get('PYTHONPATH', '')}"
        child = subprocess.Popen(
            [sys.executable, '-c', THE_RACING_CHILD, str(link), str(go)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=environment,
        )
        try:
            checked = child.stdout.readline().strip()
            assert checked == executable.SAFE, checked
            # The swap: the name now points at another file, and the child
            # is about to execute it.
            link.unlink()
            link.symlink_to(tmp_path / 'second')
            go.touch()
            out, errors = child.communicate(timeout=30)
        finally:
            if child.poll() is None:
                child.kill()
        assert 'SECOND' in out, (out, errors)
        assert 'FIRST' not in out, (out, errors)

    def test_the_answer_follows_the_name_and_not_a_remembered_object(self, tmp_path):
        """THE GUARANTEE, said plainly: the answer is about the NAME, at the
        moment it is asked. The same name is safe while it points at a file
        and a descriptor while it points at one — and the answer does not
        outlive the moment it was made.

        So the promise is “the name was not a descriptor when it was
        checked”, and not “the file that runs is the file that was
        checked”.
        """
        script = self._script(tmp_path, 'tool', 'TOOL')
        link = tmp_path / 'tool-link'
        link.symlink_to(script)
        assert executable.check(str(link), '', tmp_path).verdict == executable.SAFE
        link.unlink()
        link.symlink_to('/proc/self/fd/1')
        assert executable.check(str(link), '', tmp_path).verdict == executable.DESCRIPTOR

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
        # The step runs `python -I -m agent_isolation.session`, so the MODULE
        # is part of what the agent has to be able to read.
        (package / 'session.py').write_text('', encoding='utf-8')
        interpreter = root / 'bin' / 'python'
        interpreter.parent.mkdir(parents=True)
        interpreter.write_text('#!/bin/sh\n', encoding='utf-8')
        for path in (root / 'bin', root / 'lib', package.parent, package):
            path.chmod(0o755)
        interpreter.chmod(0o755)
        (package / '__init__.py').chmod(0o644)
        (package / 'session.py').chmod(0o644)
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

    def test_a_step_the_agent_cannot_import_is_refused(self, installation):
        """The step IS the module: `python -I -m agent_isolation.session`
        imports `session.py`, so a package whose `__init__.py` is readable
        but whose `session.py` is not is a step the agent cannot run.

        The refusal belongs to the PREFLIGHT — before the control is handed
        over to the scope — and not to a permission error deep inside the
        transition, where it says nothing about the real cause.
        """
        interpreter, package = installation
        (package / 'session.py').chmod(0o600)
        reason = session.why_the_agent_cannot_run_the_step(
            interpreter=interpreter, package=package, uid=2001, gids=frozenset()
        )
        assert 'cannot run' in reason, reason
        assert str(package / 'session.py') in reason, reason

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
        step = session._parse(
            ['--lock', '/a', '--pool', '/b', '--decision', 'shared', '--', 'make', 'all']
        )
        assert (str(step.lock), str(step.pool), step.decision, step.command) == (
            '/a',
            '/b',
            'shared',
            ['make', 'all'],
        )

    def test_a_session_that_is_not_an_id_is_refused(self):
        """The id reaches systemd as a unit name, and systemd takes a unit
        name for what it is: so the step checks the name before it is used,
        and a name that is not an id never becomes a unit."""
        with pytest.raises(ValueError, match='not a session id'):
            session._parse(
                [
                    '--lock',
                    '/a',
                    '--pool',
                    '/b',
                    '--decision',
                    'shared',
                    '--session',
                    'not-an-id',
                    '--',
                    'make',
                ]
            )

    def test_a_limit_without_a_value_is_refused(self):
        with pytest.raises(ValueError, match='name=value'):
            session._parse(
                [
                    '--lock',
                    '/a',
                    '--pool',
                    '/b',
                    '--decision',
                    'shared',
                    '--limit',
                    'MemoryMax',
                    '--',
                    'make',
                ]
            )

class TestThePublication:
    """WHERE THE SESSION'S NAME IS PUBLISHED.

    The launcher speaks BEFORE the transition: sudo may not run, the user
    manager may not answer, the scope may never be created — and a client
    that was handed the id of a session that does not exist has to guess
    whether to keep polling.

    So the id is published by the STEP, which runs INSIDE the scope: there
    the session exists, and the agent's command has not started yet.
    """

    def _step_of(self, tree):
        ctx = tree.context()
        command = build_launcher(ctx).command(('make',))
        return ctx, the_step_argv(command)

    def _run(self, step):
        return subprocess.run(
            [*step, '/bin/true'],
            capture_output=True,
            text=True,
            timeout=120,
        )

    def test_the_step_publishes_the_session_from_inside_the_scope(self, tree):
        """The id is on stderr, with the scope it names and the way to stop
        it: the step is inside the scope, so the session it names is one the
        client can really stop."""
        _, step = self._step_of(tree)
        result = self._run(step)
        assert result.returncode == 0, result
        session_id = step[step.index('--session') + 1]
        assert f'{SELF_NAME}: session: {session_id}' in result.stderr, result.stderr
        assert (
            f'{SELF_NAME}: systemd scope: agent-session-{session_id}.scope' in result.stderr
        ), result.stderr
        assert f'{SELF_NAME} session {session_id} --stop' in result.stderr, result.stderr
        assert 'systemctl --user stop ' not in result.stderr, result.stderr

    def test_a_refusal_inside_the_scope_still_leaves_the_session_published(self, tree):
        """The scope EXISTS — the step is IN it — so a refusal that happens
        after that still leaves the client a session it can ask about."""
        ctx, step = self._step_of(tree)
        handle = hold_the_state_lock(ctx.cfg.state_dir)
        try:
            result = self._run(step)
        finally:
            os.close(handle)
        assert result.returncode == 2, result
        session_id = step[step.index('--session') + 1]
        assert f'{SELF_NAME}: session: {session_id}' in result.stderr, result.stderr

    def test_the_session_is_published_before_the_command_starts(self, tree):
        """A command that cannot start is still a PUBLISHED session: the id
        comes before the hand-over, not after it — so the client is never left
        with a session it cannot name."""
        _, step = self._step_of(tree)
        result = subprocess.run(
            [*step, '/nonexistent/command'],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 126, result
        session_id = step[step.index('--session') + 1]
        assert f'{SELF_NAME}: session: {session_id}' in result.stderr, result.stderr

    def test_the_launcher_publishes_no_session_of_its_own(self, tree, capsys):
        """The launcher speaks before the transition, where the scope may
        still be refused — so it says nothing about a session."""
        launcher = build_launcher(
            tree.context(), scope=lambda: True, execvp=lambda name, argv: None
        )
        launcher.run(('true',))
        err = capsys.readouterr().err
        assert 'session:' not in err, err

    def test_the_session_reaches_the_step_by_argv(self, tree):
        """The id travels as an ARGUMENT, like the paths of the check: the
        environment is built for the agent's command, and a variable that
        command may rewrite is not an instruction to the step."""
        launcher = build_launcher(tree.context(), scope=lambda: True)
        command = launcher.command(('make',))
        assert '--session' in command, command
        assert command[command.index('--session') + 1] == launcher.session.value, command
        step = session._parse(command[command.index(session.MODULE) + 1:])
        assert step.session_id == launcher.session.value, step.session_id


class TestThePolicyMayNotSetThePath:
    """THE PATH IS THE LAUNCHER'S.

    The executable check is made against the PATH the launcher builds, and
    the command runs with THAT one — so a policy that set a PATH of its own
    would make the check answer about a file the command never reaches. The
    policy's settings are appended LAST (MEASURED on this host:
    '/usr/bin/env -i A=first A=second' keeps 'A=second'), so such a setting
    would win.
    """

    def test_a_policy_path_is_refused(self, tree):
        """A capability declares the executables it grants, and the launcher
        builds the PATH from them."""
        plan = ExecutionPlan(settings=(('PATH', '/some/other/dir'),))
        with pytest.raises(AgentAccountError, match='PATH'):
            build_launcher(tree.context(), plan=plan).command(('make',))

    def test_the_refusal_names_the_owner(self, tree):
        plan = ExecutionPlan(settings=(('PATH', '/some/other/dir'),))
        with pytest.raises(AgentAccountError) as refusal:
            build_launcher(tree.context(), plan=plan).command(('make',))
        assert "the PATH is the launcher's" in str(refusal.value), refusal.value

    def test_the_name_is_compared_the_way_the_policy_normalizes_it(self, tree):
        """The policy normalizes every setting name to upper case, so there
        is ONE spelling of this variable — and a plan that spells it
        differently is refused too."""
        plan = ExecutionPlan(settings=(('path', '/some/other/dir'),))
        with pytest.raises(AgentAccountError, match='PATH'):
            build_launcher(tree.context(), plan=plan).command(('make',))

    def test_the_ordinary_settings_still_work(self, tree):
        """The refusal is about the launcher's own variables, not about the
        policy's settings in general."""
        plan = ExecutionPlan(settings=(('ANDROID_HOME', '/opt/android'),))
        command = build_launcher(tree.context(), plan=plan).command(('make',))
        assert 'ANDROID_HOME=/opt/android' in command, command

    def test_a_policy_ci_still_works_under_the_command_unit(self, tree):
        """'CI' is a setting the policy is there to fix — under the unit
        'command', where the launcher holds the slot itself."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        plan = ExecutionPlan(settings=(('CI', '1'),))
        limits = HostLimits(heavy_accounting='command')
        command = build_launcher(ctx, plan=plan, limits=limits).command(('make',))
        assert 'CI=1' in command, command

    def test_the_check_and_the_environment_use_one_path(self, tree, monkeypatch):
        """One value: the PATH the executable was checked against is the PATH
        the command is given — so the check answers about the file that
        really runs."""
        seen = []
        real = executable.check

        def check(program, path_value, base):
            seen.append(path_value)
            return real(program, path_value, base)

        monkeypatch.setattr(executable, 'check', check)
        launcher = build_launcher(tree.context())
        command = launcher.command(('make',))
        assert seen == [launcher._path()], seen
        assert f'PATH={seen[0]}' in command, command
