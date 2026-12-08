"""The shared `heavy` pool: the layout, the budget, and what each identity does
with it.

`heavy` is a COOPERATIVE counting semaphore, so everything here is about one
question: do the developer and the agent count against the SAME budget? That
needs one pool, one budget file both of them read, and a directory neither of
them may extend.

The pool's files are ROOT's, and a test that runs as the developer cannot make
root-owned files — so the ownership verdicts are asserted where root exists
(the container suite) and the rest is asserted here.
"""

import contextlib
import errno
import fcntl
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agent_isolation import heavy
from agent_isolation.errors import AgentAccountError
from agent_isolation.policy import ExecutionPlan, HostLimits
from agent_isolation.pool import Pool
from support.builders import SEAM, build_launcher
from support.fakes import CloseThatReleasesAndFails, the_descriptor_is_gone
from support.proc import run_command


def make_pool(cfg, slots=4):
    """A pool tree, with the modes the playbook declares.

    The OWNER is the developer's here, because that is all a test can make.
    The root-owned pool is the container suite's case.
    """
    pool = heavy.pool_dir(cfg)
    pool.mkdir(parents=True)
    pool.chmod(heavy.POOL_MODE)
    for name in heavy.slot_names(slots):
        (pool / name).touch()
        (pool / name).chmod(heavy.SLOT_MODE)
    heavy.budget_path(cfg).write_text(str(slots), encoding='utf-8')
    heavy.budget_path(cfg).chmod(heavy.BUDGET_MODE)
    return pool


def fake_heavy(tmp_path):
    """An executable called `heavy`, and the PATH that finds it."""
    binary = tmp_path / 'bin' / 'heavy'
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
    binary.chmod(0o755)
    return binary


#: `heavy`'s admission, as MEASURED on v0.1.2: open the slot files read/write,
#: take an exclusive `flock` on the first free one, and write the holder record
#: INTO it. A pool whose slots are all busy is refused with 75 — the status
#: `heavy` exits with when it gives up waiting for one.
#:
#: It is a stand-in because `heavy` is a third-party binary and the test suite
#: cannot assume it is installed; the ADMISSION it performs — the `flock` on a
#: slot file — is the real one, and the kernel is the judge.
HEAVY_STAND_IN = '''#!/usr/bin/env python3
import fcntl
import os
import subprocess
import sys

args = sys.argv[1:]
directory = args[args.index('--dir') + 1]
pool = args[args.index('--pool') + 1]
slots = int(args[args.index('--slots') + 1])
command = args[args.index('--') + 1:]
if os.environ.get('HEAVY_HELD') == pool:
    # MEASURED on `heavy` v0.1.2: a command that sees its own pool named in
    # HEAVY_HELD runs at once, WITHOUT taking a slot — that is how a nested
    # command never deadlocks.
    sys.exit(subprocess.run(command).returncode)
for number in range(slots):
    path = os.path.join(directory, pool, 'slot-%d' % number)
    handle = os.open(path, os.O_RDWR)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(handle)
        continue
    os.ftruncate(handle, 0)
    os.write(handle, ('%d\\n' % os.getpid()).encode())
    # The lock is held by THIS process while the command runs: that is what
    # `heavy` does, and what the budget counts.
    sys.exit(subprocess.run(command).returncode)
print("all %d slots of pool '%s' are busy" % (slots, pool), file=sys.stderr)
sys.exit(75)
'''


def heavy_for_the_agent(tree, script=HEAVY_STAND_IN):
    """A `heavy` the AGENT can run, in the shared toolchain the agent sees.

    The real install tree, not a shim: the agent's PATH lists the install
    trees before the shims, and a shim needs the developer's mise environment,
    which `run` drops on purpose.
    """
    binary = tree.shared / 'mise' / 'installs' / 'github-mokevnin-heavy' / 'latest' / 'heavy'
    binary.parent.mkdir(parents=True, exist_ok=True)
    binary.write_text(script, encoding='utf-8')
    binary.chmod(0o755)
    return binary


def the_heavy_command(command, binary):
    """The `heavy` part of a launch: the binary and everything after it."""
    return command[command.index(str(binary)):]


def held_slots(cfg):
    """How many of the pool's slot files the KERNEL says are locked right now.

    The kernel's own answer: the holder of a slot holds an exclusive `flock`
    on the slot file, and `/proc/locks` names it. The number of held slots IS
    the budget in use, so it is what a test measures the budget with.
    """
    locks = heavy.flock_holders()
    assert locks is not None, 'the kernel would not say who holds the locks'
    inodes = {
        os.lstat(heavy.pool_dir(cfg) / f'slot-{number}').st_ino
        for number in heavy.existing_slots(cfg)
    }
    return sum(1 for _, inode in locks if inode in inodes)


class TestTheLayout:
    """What the pool is made of."""

    def test_the_slots_are_numbered_from_zero_and_there_is_one_file_each(self):
        """`heavy` v0.1.2 opens `slot-0 … slot-N-1` and writes the holder record
        INTO the slot file it locked. MEASURED: the pool holds one file per
        slot and no second file beside it. All of them have to exist before a
        participant may open the pool, because the pool directory is not
        writable by the group."""
        names = heavy.slot_names(3)
        assert names == [
            'slot-0',
            'slot-1',
            'slot-2',
        ], names

    def test_the_pool_says_which_names_are_its_own(self):
        """THE POOL'S OWN RULE, IN ONE PLACE.

        `slot-backup` shares the prefix and is not a slot, and `slot-00` is
        a name the pool never wrote. A number of another alphabet --
        `slot-²` -- is not a number the pool writes either: it has to be
        ANSWERED with None, and never with an error, because a rule that
        raises takes the rollback down with it.
        """
        assert heavy.slot_number_of('slot-0') == 0
        assert heavy.slot_number_of('slot-12') == 12
        assert heavy.slot_number_of('slot-backup') is None
        assert heavy.slot_number_of('slot-00') is None
        assert heavy.slot_number_of('slot-²') is None
        assert heavy.slot_number_of('slot-') is None
        assert heavy.slot_number_of('slots') is None
        assert heavy.slot_number_of('slot-3') == 3
        assert heavy.slot_number_of('slot-²') is None

    def test_a_file_that_is_not_a_slot_is_not_counted(self, tmp_path):
        """Only `slot-N` is a slot.

        Counting anything else would give the pool a slot it cannot lock:
        `heavy` only ever opens `slot-N`.
        """
        cfg = _cfg(tmp_path)
        pool = make_pool(cfg, slots=2)
        (pool / 'slot-notes').touch()
        assert heavy.existing_slots(cfg) == [0, 1], heavy.existing_slots(cfg)

    def test_a_slot_that_is_a_link_is_not_a_slot(self, tmp_path):
        """`heavy` opens `slot-N`, so an entry that is a LINK would have it open
        whatever it points at — as the participant that may open the pool.

        So a link is not a slot, and it is not counted as one: the pool that
        holds it is a pool `heavy` cannot open safely, and the entry is named
        instead of being quietly ignored.
        """
        cfg = _cfg(tmp_path)
        pool = make_pool(cfg, slots=2)
        (pool / 'slot-1').unlink()
        (pool / 'slot-1').symlink_to('/etc/passwd')
        assert heavy.existing_slots(cfg) == [0], heavy.existing_slots(cfg)
        assert heavy.entries_that_are_not_slots(cfg) == [pool / 'slot-1']
        assert heavy.slot_files(cfg) == [pool / 'slot-0'], heavy.slot_files(cfg)

    def test_a_slot_that_is_a_directory_is_not_a_slot(self, tmp_path):
        """A directory named `slot-N` is not a file anybody may flock, and it
        is not a slot either."""
        cfg = _cfg(tmp_path)
        pool = make_pool(cfg, slots=2)
        (pool / 'slot-1').unlink()
        (pool / 'slot-1').mkdir()
        assert heavy.existing_slots(cfg) == [0], heavy.existing_slots(cfg)
        assert heavy.entries_that_are_not_slots(cfg) == [pool / 'slot-1']

    def test_the_budget_is_read_from_the_file_and_never_defaulted(self, tmp_path):
        """Two identities that disagree about the size of the pool oversubscribe
        it, so a budget nobody can read is no budget at all."""
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=4)
        assert heavy.read_budget(cfg) == 4
        heavy.budget_path(cfg).write_text('7', encoding='utf-8')
        assert heavy.read_budget(cfg) == 7
        assert heavy.effective_slots(cfg) == 7

    @pytest.mark.parametrize('content', ('', 'many', '0', '-1'))
    def test_a_budget_that_is_not_a_positive_number_is_no_budget(self, tmp_path, content):
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=4)
        heavy.budget_path(cfg).write_text(content, encoding='utf-8')
        assert heavy.read_budget(cfg) is None

    def test_a_dangling_link_at_the_budgets_path_is_not_an_absent_budget(self, tmp_path):
        """The budget's path is asked about, not its target.

        `Path.exists()` follows links, and a link to nothing is a link that
        exists — so a DANGLING link at the budget's path used to read as "no
        budget", and the operator's broken declaration was answered with four
        slots of somebody else's choosing. Two identities that disagree about
        the size of the pool oversubscribe it, so the broken declaration is
        refused instead.
        """
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=4)
        heavy.budget_path(cfg).unlink()
        heavy.budget_path(cfg).symlink_to(tmp_path / 'gone')
        with pytest.raises(AgentAccountError, match='not a plain file'):
            heavy.effective_slots(cfg)
        with pytest.raises(AgentAccountError, match='not a plain file'):
            heavy.shared_environment(cfg)

    def test_a_budget_that_is_a_directory_is_not_a_budget(self, tmp_path):
        """A directory at the budget's path is not a number, and a number the
        two identities can both read has to live in a plain file."""
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=4)
        heavy.budget_path(cfg).unlink()
        heavy.budget_path(cfg).mkdir()
        with pytest.raises(AgentAccountError, match='not a plain file'):
            heavy.effective_slots(cfg)

    def test_a_host_without_a_pool_has_no_shared_environment(self, tmp_path):
        """Nothing to share: the caller falls back to a private pool and says
        so. It is never a default budget."""
        cfg = _cfg(tmp_path)
        assert heavy.shared_environment(cfg) is None

    def test_a_pool_that_is_a_file_is_a_broken_pool_and_not_an_absent_one(self, tmp_path):
        """`Path.is_dir()` answers False for a file, a link AND for every
        error it meets, so a pool replaced by a regular file looked exactly
        like a host with no shared pool. The launcher then fell back to the
        agent's private pool and the agent's build ran with no slot, next to
        a developer's build that held one: the two ran concurrently against a
        budget neither of them was counting."""
        cfg = _cfg(tmp_path)
        heavy.pool_dir(cfg).parent.mkdir(parents=True)
        heavy.pool_dir(cfg).write_text('not a pool', encoding='utf-8')
        with pytest.raises(AgentAccountError, match='not a real directory'):
            heavy.shared_environment(cfg)

    def test_a_dangling_link_at_the_pools_path_is_a_broken_pool(self, tmp_path):
        """A link to nothing is a link that exists, and a link is not a
        directory: the question is asked about the ENTRY."""
        cfg = _cfg(tmp_path)
        heavy.pool_dir(cfg).parent.mkdir(parents=True)
        heavy.pool_dir(cfg).symlink_to(tmp_path / 'gone')
        with pytest.raises(AgentAccountError, match='not a real directory'):
            heavy.shared_environment(cfg)

    def test_a_pool_this_reader_cannot_inspect_is_not_an_absent_pool(self, tmp_path, monkeypatch):
        """"I could not look" is not "it is not there".

        An uninspectable pool used to read as an absent one, and the agent's
        build ran outside the shared budget for the same reason."""
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=2)
        real_lstat = os.lstat

        def refusing_lstat(path, *args, **kwargs):
            if os.fspath(path) == os.fspath(heavy.pool_dir(cfg)):
                raise PermissionError(errno.EACCES, 'Permission denied', os.fspath(path))
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'lstat', refusing_lstat)
        with pytest.raises(AgentAccountError, match='cannot inspect the shared heavy pool'):
            heavy.shared_environment(cfg)

    def test_a_broken_budget_is_a_refusal_and_not_a_default(self, tmp_path):
        """A pool whose budget cannot be read is a pool the two identities would
        disagree about. That is worse than a pool that does not exist."""
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=4)
        heavy.budget_path(cfg).write_text('lots', encoding='utf-8')
        with pytest.raises(AgentAccountError, match='usable slot budget'):
            heavy.shared_environment(cfg)

    def test_the_shared_environment_names_the_pool_by_flags_and_by_environment(self, tmp_path):
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=3)
        assert heavy.shared_environment(cfg) == {
            'HEAVY_DIR': str(heavy.base_dir(cfg)),
            'HEAVY_POOL': 'default',
            'HEAVY_SLOTS': '3',
        }

    def test_the_private_pool_lives_under_the_agents_own_home(self, tmp_path):
        """The fallback is a pool nobody else can reach, which is the honest
        answer for a host that was never provisioned for sharing."""
        cfg = _cfg(tmp_path)
        private = heavy.private_dir(cfg.dev_home / 'agent')
        assert private.is_relative_to(cfg.dev_home / 'agent'), private
        assert private.name == 'heavy-slots', private

    def test_the_declared_modes_are_the_ones_the_design_needs(self, tmp_path):
        """Not group-writable directories, group-writable slot files, a
        read-only budget."""
        cfg = _cfg(tmp_path)
        dirs = heavy.declared_dirs(cfg)
        assert [entry['mode'] for entry in dirs] == ['2750', '2750'], dirs
        assert all(entry['owner'] == 'root' for entry in dirs), dirs
        assert all(entry['group'] == SEAM for entry in dirs), dirs
        files = heavy.declared_slot_files(cfg, slots=2)
        assert all(entry['mode'] == '0660' for entry in files), files
        budget = heavy.declared_budget(cfg, slots=2)
        assert budget['mode'] == '0644', budget
        assert budget['content'] == '2', budget

    def test_a_group_writable_pool_directory_would_let_a_participant_add_a_slot(self):
        """The mode is the enforcement, so the mode is asserted, not assumed."""
        assert not heavy.POOL_MODE & stat.S_IWGRP
        assert not heavy.BASE_MODE & stat.S_IWGRP
        assert heavy.SLOT_MODE & stat.S_IWGRP
        assert not heavy.BUDGET_MODE & (stat.S_IWGRP | stat.S_IWOTH)


class TestTheDevelopersSide:
    """`agent-account heavy -- CMD`: the verb that makes the developer count."""

    def test_a_host_without_a_pool_refuses(self, tree):
        """There is nothing to share, and a private pool the agent cannot see
        would be a pool that only pretends to be shared."""
        ctx = tree.context()
        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': os.defpath})
        with pytest.raises(AgentAccountError, match='no shared heavy pool'):
            pool.command(('make',))

    def test_the_command_is_heavy_with_the_pool_named_by_flags(self, tree, monkeypatch, tmp_path):
        """Flags, not environment variables: the developer keeps their own
        environment, and a flag cannot be lost in it."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=3)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])
        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent)})
        command = pool.command(('make', 'all'))
        assert command == [
            str(binary),
            '--dir', str(heavy.base_dir(ctx.cfg)),
            '--pool', 'default',
            '--slots', '3',
            '--', 'make', 'all',
        ], command

    def test_a_session_without_the_collaboration_group_is_refused(self, tree, monkeypatch, tmp_path):
        """The slot files belong to that group. A group added after the last
        login is in NSS and not in the running session, and a session that
        cannot open a slot file would fail inside `heavy` instead of here."""
        ctx = tree.context()
        make_pool(ctx.cfg)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [])
        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent)})
        with pytest.raises(AgentAccountError, match='does not carry'):
            pool.command(('make',))

    def test_ci_is_refused_because_heavy_would_not_count(self, tree, monkeypatch, tmp_path):
        """`heavy` takes NO slot when CI is set. A command that runs unaccounted
        is the one failure this verb exists to prevent."""
        ctx = tree.context()
        make_pool(ctx.cfg)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])
        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent), 'CI': '1'})
        with pytest.raises(AgentAccountError, match='CI is set'):
            pool.command(('make',))

    def test_a_ci_of_zero_is_refused_too(self, tree, monkeypatch, tmp_path):
        """MEASURED on `heavy` v0.1.2: it skips the slot for ANY non-empty CI —
        `CI=0` and `CI=false` are not exceptions, so they are not here either."""
        ctx = tree.context()
        make_pool(ctx.cfg)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])
        for value in ('0', 'false', ' '):
            pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent), 'CI': value})
            with pytest.raises(AgentAccountError, match='CI is set'):
                pool.command(('make',))

    def test_an_empty_ci_is_not_refused_because_heavy_would_count(self, tree, monkeypatch, tmp_path):
        """MEASURED on `heavy` v0.1.2: an EMPTY `CI=` still takes a slot, so the
        command WOULD count. Refusing it would be a false refusal — as wrong as
        running a command that would not count."""
        ctx = tree.context()
        make_pool(ctx.cfg)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])
        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent), 'CI': ''})
        command = pool.command(('make',))
        assert command[-1] == 'make', command

    def test_a_heavy_held_marker_without_a_real_reservation_is_refused(self, tree, monkeypatch, tmp_path):
        """MEASURED on `heavy` v0.1.2: it takes no second slot when `HEAVY_HELD`
        names the pool it is about to use. The marker is a claim in the
        environment, so it is only believed when the kernel says one of our
        ancestors really holds the slot."""
        ctx = tree.context()
        make_pool(ctx.cfg)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])
        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent), 'HEAVY_HELD': 'default'})
        with pytest.raises(AgentAccountError, match='HEAVY_HELD names the shared pool'):
            pool.command(('make',))

    def test_a_nested_command_under_a_held_slot_is_allowed(self, tree, monkeypatch, tmp_path):
        """The nesting `heavy` designs for: the outer run holds the slot, so the
        inner command is covered by it and takes no second one. The proof is the
        kernel's — an ancestor really holds the `flock` on the slot file."""
        ctx = tree.context()
        make_pool(ctx.cfg)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])
        slot = heavy.pool_dir(ctx.cfg) / 'slot-0'
        handle = os.open(slot, os.O_RDWR)
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent), 'HEAVY_HELD': 'default'})
            command = pool.command(('make',))
            assert command[-1] == 'make', command
        finally:
            os.close(handle)

    def test_a_heavy_held_marker_for_another_pool_does_not_stop_the_command(
        self, tree, monkeypatch, tmp_path
    ):
        """`heavy` skips the slot only when the marker names the pool it is about
        to use; a marker for a different pool leaves the slot to be taken."""
        ctx = tree.context()
        make_pool(ctx.cfg)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])
        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent), 'HEAVY_HELD': 'other'})
        command = pool.command(('make',))
        assert command[-1] == 'make', command

    def test_no_heavy_on_the_path_is_refused(self, tree, monkeypatch):
        ctx = tree.context()
        make_pool(ctx.cfg)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])
        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': '/nonexistent'})
        with pytest.raises(AgentAccountError, match='not on this PATH'):
            pool.command(('make',))

    def test_a_command_that_cannot_start_is_a_refusal_not_a_traceback(self, tree, monkeypatch, tmp_path):
        """`execvp` only returns by raising, so an OSError is the whole surface
        of "the command never started"."""
        ctx = tree.context()
        make_pool(ctx.cfg)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])

        def boom(name, argv):
            raise OSError(13, 'Permission denied')

        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent)}, execvp=boom)
        with pytest.raises(AgentAccountError, match='cannot start heavy'):
            pool.run(('make',))

    def test_the_command_is_handed_to_heavy_by_exec(self, tree, monkeypatch, tmp_path):
        """`exec`, not a subprocess: `heavy` holds the slot while the command
        runs, and its exit code is the command's exit code."""
        ctx = tree.context()
        make_pool(ctx.cfg)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])
        handed = {}

        def execvp(name, argv):
            handed['name'] = name
            handed['argv'] = argv

        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent)}, execvp=execvp)
        pool.run(('make',))
        assert handed['name'] == str(binary), handed
        assert handed['argv'][-1] == 'make', handed


class TestTheAgentsSide:
    """What the transition to the agent does with the pool."""

    def test_the_agent_counts_against_the_shared_pool(self, tree):
        """The same budget, named the same way, from the other side."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=3)
        heavy_for_the_agent(tree)
        command = build_launcher(ctx).command(('make',))
        env = {entry.split('=', 1)[0]: entry.split('=', 1)[1] for entry in command if entry.startswith('HEAVY_')}
        assert env == {
            'HEAVY_DIR': str(heavy.base_dir(ctx.cfg)),
            'HEAVY_POOL': 'default',
            'HEAVY_SLOTS': '3',
        }, env

    def test_a_host_without_a_pool_gives_the_agent_a_private_one(self, tree):
        """A pool nobody else can reach is honest; a pool the agent pretends is
        shared is not."""
        ctx = tree.context()
        command = build_launcher(ctx).command(('make',))
        env = {entry.split('=', 1)[0]: entry.split('=', 1)[1] for entry in command if entry.startswith('HEAVY_')}
        assert env == {'HEAVY_DIR': str(heavy.private_dir(tree.agent_home))}, env
        assert 'HEAVY_POOL' not in env, env

    def test_the_pool_is_bound_read_write_into_the_namespace(self, tree):
        """A participant has to WRITE its holder record INTO the slot file it
        locked; a read-only bind would answer `EROFS` instead of taking the
        slot.

        The BASE is bound, and not the pool directory: `heavy` looks for the
        pool at `$HEAVY_DIR/$HEAVY_POOL`, so the directory that HOLDS the pool
        is the one that has to be inside the namespace.
        """
        ctx = tree.context()
        pool = make_pool(ctx.cfg)
        heavy_for_the_agent(tree)
        command = build_launcher(ctx).command(('make',))
        binds = [tuple(command[i:i + 3]) for i in range(len(command) - 2)]
        assert ('--bind', str(heavy.base_dir(ctx.cfg)), str(heavy.base_dir(ctx.cfg))) in binds, command
        assert pool.is_relative_to(heavy.base_dir(ctx.cfg)), pool


class TestTheAgentCanRunHeavy:
    """The `heavy` the launcher counts on has to be one the AGENT can run.

    `os.access` answers as the DEVELOPER, and the launcher runs as the
    developer: a binary the developer can execute is not a binary the agent
    can. The kernel's rule, asked about the agent's own uid and groups, is
    the only answer that counts — under the unit `build` the agent's builds
    count only when they run through a `heavy` the agent can really start.
    """

    def test_a_heavy_the_agent_cannot_walk_to_is_refused(self, tree):
        """The file may be perfectly executable — by the DEVELOPER. The
        directory on the way to it is closed to the agent, so the agent cannot
        start it, and a build that cannot be counted through `heavy` is a
        build the budget does not see."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        binary = heavy_for_the_agent(tree)
        closed = binary.parent.parent
        closed.chmod(0o700)
        with pytest.raises(AgentAccountError) as error:
            build_launcher(ctx).command(('make',))
        assert 'cannot be run BY THE AGENT' in str(error.value), error.value
        assert str(closed) in str(error.value), error.value

    def test_a_shared_resource_the_agent_cannot_enter_is_refused(self, tree):
        """The boundary of the check: the shared resource itself, and every
        directory from it down to the binary.

        The directories ABOVE the shared resource are the operator's grant —
        the provisioning side writes the traverse entries for them — so the
        launcher checks the tree it hands over, and not the chain above it.
        """
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        closed = tree.shared / 'mise'
        closed.chmod(0o700)
        with pytest.raises(AgentAccountError) as error:
            build_launcher(ctx).command(('make',))
        assert 'cannot be run BY THE AGENT' in str(error.value), error.value
        assert str(closed) in str(error.value), error.value

    def test_a_heavy_the_agent_can_run_is_accepted(self, tree):
        """The other side of the same rule: the agent can walk the tree and
        execute the file, so the launch goes on."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        command = build_launcher(ctx).command(('make',))
        assert command, command


class TestTheAgentsSlot:
    """The agent's command takes a slot of the shared pool — in the unit
    `command`.

    The unit `command` is the one that makes the agent's COMMAND the workload:
    it holds a slot of the shared pool for as long as it runs, and a `heavy`
    inside it is the same workload and takes no second slot. It is NOT the
    default any more (see `TestTheAccountingUnit`), so these tests declare it
    — a test that meant the default would stop testing what it says.
    """

    def test_the_agents_command_runs_under_heavy(self, tree):
        """The pool is named by flags, so the command cannot lose it."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=3)
        binary = heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='command')
        command = build_launcher(ctx, limits=limits).command(('make', 'all'))
        assert the_heavy_command(command, binary) == [
            str(binary),
            '--dir', str(heavy.base_dir(ctx.cfg)),
            '--pool', 'default',
            '--slots', '3',
            '--no-skip-ci',
            '--',
            'make', 'all',
        ], command

    def test_the_agents_command_takes_a_slot_even_with_ci_set(self, tree):
        """MEASURED on `heavy` v0.1.2: it takes NO slot when `CI` is set to a
        non-empty value. The agent's command has to count anyway, so the skip
        is turned off."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        binary = heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='command')
        command = build_launcher(ctx, limits=limits, environ={'CI': '1'}).command(('make',))
        assert '--no-skip-ci' in the_heavy_command(command, binary), command

    def test_a_host_without_a_shared_pool_leaves_the_command_alone(self, tree):
        """There is no budget to keep, and the agent's own commands count
        against its private pool."""
        ctx = tree.context()
        heavy_for_the_agent(tree)
        command = build_launcher(ctx).command(('make',))
        assert command[-1] == 'make', command
        assert 'heavy' not in [entry.rsplit('/', 1)[-1] for entry in command], command

    def test_a_broken_pool_is_refused_and_not_a_private_pool(self, tree):
        """A BROKEN pool is not an ABSENT one.

        The launcher fell back to the agent's private pool whenever the pool
        was not a directory, so a pool that had been replaced by a file left
        the agent's build running with no slot — next to a developer's build
        that held one, against a budget neither of them was counting. A
        command that does not count is worse than a command that never
        started.
        """
        ctx = tree.context()
        heavy_for_the_agent(tree)
        heavy.pool_dir(ctx.cfg).parent.mkdir(parents=True)
        heavy.pool_dir(ctx.cfg).write_text('not a pool', encoding='utf-8')
        with pytest.raises(AgentAccountError, match='not a real directory'):
            build_launcher(ctx).command(('make',))

    def test_a_shared_pool_without_a_heavy_the_agent_can_run_is_refused(self, tree):
        """A command that does not count is worse than a command that never
        started: the launch would leave the agent's build outside the budget
        the developer believes is shared."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        with pytest.raises(AgentAccountError, match="no `heavy` on the agent's PATH at all"):
            build_launcher(ctx).command(('make',))

    def test_a_shim_is_not_a_heavy_the_agent_can_run(self, tree):
        """MEASURED on this host: the mise shim answered "heavy is not a valid
        shim" for the agent, because a shim needs the developer's mise
        environment and `run` drops it on purpose."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        shim = tree.shared / 'mise' / 'shims' / 'heavy'
        shim.parent.mkdir(parents=True, exist_ok=True)
        shim.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        shim.chmod(0o755)
        with pytest.raises(AgentAccountError, match="no `heavy` on the agent's PATH at all"):
            build_launcher(ctx).command(('make',))

    def test_a_command_covered_by_a_slot_we_hold_takes_no_second_one(self, tree):
        """`agent-account heavy -- agent-account run -- CMD` nests: the outer
        run holds a slot, and the agent's command is covered by it. A second
        wait for a pool that is already ours is how a nested command
        deadlocks."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        binary = heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='command')
        slot = heavy.pool_dir(ctx.cfg) / 'slot-0'
        handle = os.open(slot, os.O_RDWR)
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            command = build_launcher(ctx, limits=limits, environ={'HEAVY_HELD': 'default'}).command(('make',))
        finally:
            os.close(handle)
        assert str(binary) not in command, command
        assert command[-1] == 'make', command
        assert 'HEAVY_HELD=default' in command, command

    def test_a_claimed_slot_nobody_holds_is_refused(self, tree):
        """`HEAVY_HELD` is a claim, and a claim the kernel does not back is a
        command that would run unaccounted."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='command')
        with pytest.raises(AgentAccountError, match='HEAVY_HELD names the shared pool'):
            build_launcher(ctx, limits=limits, environ={'HEAVY_HELD': 'default'}).command(('make',))

    def test_a_build_session_under_a_held_slot_is_covered_by_it(self, tree):
        """The same nesting in the unit `build` — and it is a REFUSAL.

        The unit `build` counts every heavy BUILD the agent runs, and the
        marker that would cover those builds exempts EVERY one of them: MEASURED
        on `heavy` v0.1.2, a command that sees its own pool named in
        `HEAVY_HELD` runs at once, WITHOUT taking a slot, and that is true of
        every `heavy` the session runs.

        So a session launched under a held slot would have all of its builds
        exempt from the shared budget: one ancestor's slot would cover an
        unlimited number of concurrent agent builds, and the developer's own
        build would be counted against a budget of one. The pool would keep
        the number while the number stopped meaning anything.

        And the other way round is not an option either: without the marker
        the agent's builds would wait for a slot the ancestor holds, and the
        ancestor waits for the agent — a deadlock, on a pool with one slot.

        So the launch is refused, and the two ways out are named.
        """
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='build')
        slot = heavy.pool_dir(ctx.cfg) / 'slot-0'
        handle = os.open(slot, os.O_RDWR)
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with pytest.raises(AgentAccountError, match='an ancestor of this launch holds a slot'):
                build_launcher(ctx, limits=limits, environ={'HEAVY_HELD': 'default'}).command(('make',))
        finally:
            os.close(handle)

    def test_the_refusal_names_the_two_ways_out(self, tree):
        """A refusal that does not say what to do is half a refusal.

        The agent outside the `heavy` run that holds the slot — then every
        build the agent runs takes a slot of its own — or the unit `command`,
        where the session IS the workload and the ancestor's slot covers it.
        """
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='build')
        slot = heavy.pool_dir(ctx.cfg) / 'slot-0'
        handle = os.open(slot, os.O_RDWR)
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with pytest.raises(AgentAccountError) as error:
                build_launcher(ctx, limits=limits).command(('make',))
        finally:
            os.close(handle)
        assert 'OUTSIDE' in str(error.value), error.value
        assert '`command`' in str(error.value), error.value

    def test_a_refused_session_admits_no_build_at_all(self, tree):
        """The budget is kept by the refusal: ONE slot, held by the ancestor,
        and the session never starts — so nothing is admitted on top of the
        ancestor's build, and the total never exceeds the budget of one."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='build')
        slot = heavy.pool_dir(ctx.cfg) / 'slot-0'
        handle = os.open(slot, os.O_RDWR)
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with pytest.raises(AgentAccountError):
                build_launcher(ctx, limits=limits).command(('make',))
            # The ancestor's build is the ONLY holder: no agent build was
            # admitted, counted or uncounted.
            assert held_slots(ctx.cfg) == 1
        finally:
            os.close(handle)

    def test_concurrent_agent_builds_never_exceed_the_budget(self, tree):
        """The property the ancestor's marker used to break, measured by the
        KERNEL: three builds the agent runs at the same time against a pool of
        two slots.

        Two of them are admitted and hold their slots, and the third is told
        the pool is busy, because the pool has no third slot. The total
        admitted at any one moment never exceeds the budget — and nothing is
        admitted UNCUNTED either, because no marker goes into the session.

        The builds wait at a gate, so all three are certainly in flight at the
        same time: the count is a measurement, not a race.
        """
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        binary = heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='build')
        command = build_launcher(ctx, limits=limits).command(('make',))
        env = {entry.split('=', 1)[0]: entry.split('=', 1)[1] for entry in command if entry.startswith('HEAVY_')}
        assert 'HEAVY_HELD' not in env, env
        gate = tree.tmp / 'gate'
        builds = [
            subprocess.Popen(
                [
                    str(binary),
                    '--dir', env['HEAVY_DIR'],
                    '--pool', env['HEAVY_POOL'],
                    '--slots', env['HEAVY_SLOTS'],
                    '--no-skip-ci',
                    '--', 'sh', '-c', f'while [ ! -e "{gate}" ]; do sleep 0.05; done',
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(3)
        ]
        results: list[int] = []
        try:
            peak = 0
            deadline = time.time() + 30
            while time.time() < deadline:
                peak = max(peak, held_slots(ctx.cfg))
                if peak == 2:
                    break
                time.sleep(0.05)
            # The budget is two slots, and the kernel says two are held.
            assert peak == 2, peak
            gate.write_text('go\n', encoding='utf-8')
            results = [build.wait(timeout=30) for build in builds]
        finally:
            gate.write_text('go\n', encoding='utf-8')
            for build in builds:
                build.kill()
        # Two builds ran, and the third was refused the pool: 75 is the status
        # `heavy` exits with when it gives up waiting for a slot.
        assert sorted(results) == [0, 0, 75], results

    def test_a_build_with_no_slot_held_takes_one_of_its_own(self, tree):
        """The other half of the rule: with nothing held, the agent's builds
        count on their own — that is what the unit `build` is for."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        binary = heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='build')
        command = build_launcher(ctx, limits=limits).command(('make',))
        env = {entry.split('=', 1)[0]: entry.split('=', 1)[1] for entry in command if entry.startswith('HEAVY_')}
        assert 'HEAVY_HELD' not in env, env
        slot = heavy.pool_dir(ctx.cfg) / 'slot-0'
        handle = os.open(slot, os.O_RDWR)
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            busy = run_command(
                       [
                    str(binary),
                    '--dir', env['HEAVY_DIR'],
                    '--pool', env['HEAVY_POOL'],
                    '--slots', env['HEAVY_SLOTS'],
                    '--no-skip-ci',
                    '--', 'true',
                ],
                       timeout=30,
                       check=False,
                   )
        finally:
            os.close(handle)
        assert busy.returncode == 75, busy
        assert 'busy' in busy.stderr, busy


class TestTheAgentsSlotAndTheDevelopers:
    """The two identities against ONE budget, with the kernel as the judge.

    The unit `command` is declared here because it is the one that makes the
    agent's COMMAND the workload — the developer's slot and the agent's slot
    are then the same kind of slot, and the agent's command waits for it.
    """

    def test_a_slot_the_developer_holds_is_a_slot_the_agent_cannot_take(self, tree):
        """The acceptance criterion of the issue, with the real `flock` on a
        real slot file: the developer's slot is the agent's slot, and the
        agent waits for it."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        binary = heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='command')
        command = build_launcher(ctx, limits=limits).command(('true',))
        admission = the_heavy_command(command, binary)
        slot = heavy.pool_dir(ctx.cfg) / 'slot-0'
        handle = os.open(slot, os.O_RDWR)
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            busy = run_command(admission, check=False)
        finally:
            os.close(handle)
        assert busy.returncode == 75, busy
        assert 'busy' in busy.stderr, busy

    def test_a_free_slot_is_a_slot_the_agent_takes(self, tree):
        """And the other half: with the pool free, the agent's command runs."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        binary = heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='command')
        command = build_launcher(ctx, limits=limits).command(('true',))
        admission = the_heavy_command(command, binary)
        taken = run_command(admission, check=False)
        assert taken.returncode == 0, taken
        record = (heavy.pool_dir(ctx.cfg) / 'slot-0').read_text(encoding='utf-8').strip()
        assert record.isdigit(), record


class TestTheAccountingUnit:
    """WHAT the shared budget counts: the agent's command, or its builds.

    The unit is a decision about the MACHINE — how many heavy builds this
    host runs at once — so it is declared by the root-owned host policy, and
    the two units are exclusive:

    * `build` (the default) — every heavy BUILD the agent runs is a workload
      of its own. The session takes no slot, so two builds the agent runs at
      the same time count as two.
    * `command` — the agent's COMMAND is one heavy workload: it holds a slot
      of the shared pool for as long as it runs, and a `heavy` inside it is
      the same workload and takes no second slot. This is the right unit for
      `run -- ./gradlew build`: one build, one slot.

    The default is `build`, and the default is the RIGHT one: issue #14 asks
    that "concurrent developer and agent builds cannot exceed the configured
    cooperative slot budget", and under the unit `command` a session that runs
    four builds at once holds ONE slot — so those four builds run on top of
    the developer's while every participant believes it is counted.
    """

    def test_a_host_with_no_policy_counts_the_build(self, tree):
        """A host with no policy is a host that counts the BUILD.

        The session takes no slot of its own: the budget is about builds, and
        the builds the agent runs are the workloads.
        """
        ctx = tree.context()
        make_pool(ctx.cfg, slots=3)
        binary = heavy_for_the_agent(tree)
        command = build_launcher(ctx).command(('make',))
        assert str(binary) not in command, command
        assert command[-1] == 'make', command

    def test_the_command_unit_holds_one_slot_for_the_whole_session(self, tree):
        """The agent's command IS the workload, so the launcher hands it to
        `heavy` and it takes a slot of the shared budget."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=3)
        binary = heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='command')
        command = build_launcher(ctx, limits=limits).command(('make',))
        assert the_heavy_command(command, binary) == [
            str(binary),
            '--dir', str(heavy.base_dir(ctx.cfg)),
            '--pool', 'default',
            '--slots', '3',
            '--no-skip-ci',
            '--',
            'make',
        ], command

    def test_the_build_unit_leaves_the_session_out_of_the_budget(self, tree):
        """The session is NOT a workload: it holds no slot, and no marker goes
        in, so every `heavy` the agent runs inside it takes a slot of its own.

        This is the whole difference between the two units, and it is what
        makes two builds the agent runs at the same time count as two.
        """
        ctx = tree.context()
        make_pool(ctx.cfg, slots=3)
        binary = heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='build')
        command = build_launcher(ctx, limits=limits).command(('make',))
        assert str(binary) not in command, command
        assert command[-1] == 'make', command
        assert not [entry for entry in command if entry.startswith('HEAVY_HELD=')], command

    def test_the_build_unit_still_names_the_shared_pool(self, tree):
        """The builds count against the SHARED budget, not against a private
        one of the agent's own."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=3)
        heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='build')
        command = build_launcher(ctx, limits=limits).command(('make',))
        env = {entry.split('=', 1)[0]: entry.split('=', 1)[1] for entry in command if entry.startswith('HEAVY_')}
        assert env['HEAVY_POOL'] == 'default', env
        assert env['HEAVY_DIR'] == str(heavy.base_dir(ctx.cfg)), env
        assert env['HEAVY_SLOTS'] == '3', env

    def test_a_build_the_agent_runs_takes_a_slot_of_its_own(self, tree):
        """The proof that the unit does what it says: inside a `build` session
        a `heavy` the agent runs takes a slot — so with ONE slot of the shared
        pool, the second build is told the pool is busy, because the first one
        holds it."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        binary = heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='build')
        command = build_launcher(ctx, limits=limits).command(('make',))
        env = {entry.split('=', 1)[0]: entry.split('=', 1)[1] for entry in command if entry.startswith('HEAVY_')}
        slot = heavy.pool_dir(ctx.cfg) / 'slot-0'
        handle = os.open(slot, os.O_RDWR)
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            busy = run_command(
                       [
                    str(binary),
                    '--dir', env['HEAVY_DIR'],
                    '--pool', env['HEAVY_POOL'],
                    '--slots', env['HEAVY_SLOTS'],
                    '--no-skip-ci',
                    '--', 'true',
                ],
                       check=False,
                   )
        finally:
            os.close(handle)
        assert busy.returncode == 75, busy
        assert 'busy' in busy.stderr, busy

    def test_the_build_unit_without_a_heavy_the_agent_can_run_is_refused(self, tree):
        """The budget would count NOTHING at all: with no `heavy` on the
        agent's PATH, none of its builds could ever take a slot."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        limits = HostLimits(heavy_accounting='build')
        with pytest.raises(AgentAccountError, match="no `heavy` on the agent's PATH at all"):
            build_launcher(ctx, limits=limits).command(('make',))

    def test_a_build_the_agent_runs_takes_a_slot_under_the_default_unit(self, tree):
        """The default unit in action: the session itself takes no slot, so
        the build the agent runs takes one of the pool's — and with the pool's
        only slot taken, that build is told the pool is busy.

        That is the acceptance criterion of issue #14: the agent's builds are
        counted against the SAME budget the developer counts against, one
        build at a time.
        """
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        binary = heavy_for_the_agent(tree)
        command = build_launcher(ctx).command(('make',))
        env = {entry.split('=', 1)[0]: entry.split('=', 1)[1] for entry in command if entry.startswith('HEAVY_')}
        assert env['HEAVY_POOL'] == 'default', env
        slot = heavy.pool_dir(ctx.cfg) / 'slot-0'
        handle = os.open(slot, os.O_RDWR)
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            busy = run_command(
                       [
                    str(binary),
                    '--dir', env['HEAVY_DIR'],
                    '--pool', env['HEAVY_POOL'],
                    '--slots', env['HEAVY_SLOTS'],
                    '--no-skip-ci',
                    '--', 'true',
                ],
                       timeout=30,
                       check=False,
                   )
        finally:
            os.close(handle)
        assert busy.returncode == 75, busy
        assert 'busy' in busy.stderr, busy

    def test_the_default_unit_is_the_one_the_budget_is_about(self):
        """The default is `build`, in the policy and in the launcher.

        The launcher falls back to the same unit when a host has NO policy at
        all, so the code default is what an unprovisioned host gets — and the
        code default has to be the one that keeps concurrent builds inside the
        budget.
        """
        assert HostLimits().heavy_accounting == 'build'

    def test_a_host_with_no_policy_refuses_a_unit_it_cannot_honour(self, tree):
        """The default unit is `build`, so a host with no `heavy` the agent can
        run has a budget that could count nothing at all — and a budget that
        counts nothing is not a budget."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        with pytest.raises(AgentAccountError, match="no `heavy` on the agent's PATH at all"):
            build_launcher(ctx).command(('make',))


class TestTheCiInTheAgentsEnvironment:
    """`CI` under the unit `build` is a silent disable of the accounting.

    MEASURED on `heavy` v0.1.2: `CI` set to a non-empty value makes it run
    the command WITHOUT taking a slot — `CI=1`, `CI=true`, `CI=0` and
    `CI=false` all do it, and an EMPTY `CI=` still takes a slot.

    The developer's side refuses that (see `pool.Pool`), and the agent's side
    used to have no equivalent: under the unit `build` the AGENT runs `heavy`
    itself, so there is no `--no-skip-ci` the launcher could add, and a policy
    that sets `CI` for the agent turned every heavy build the agent ran into an
    uncounted one.
    """

    def test_a_policy_ci_is_refused_under_the_build_unit(self, tree):
        """The refusal names the cause and the two ways out."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        plan = ExecutionPlan(settings=(('CI', '1'),))
        with pytest.raises(AgentAccountError, match='takes NO slot when CI is set'):
            build_launcher(ctx, plan=plan).command(('make',))

    def test_a_policy_ci_is_allowed_under_the_command_unit(self, tree):
        """Under the unit `command` the launcher holds the slot ITSELF and
        passes `--no-skip-ci`, so the policy's `CI` cannot un-count the
        agent's command."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        plan = ExecutionPlan(settings=(('CI', '1'),))
        limits = HostLimits(heavy_accounting='command')
        command = build_launcher(ctx, plan=plan, limits=limits).command(('make',))
        assert '--no-skip-ci' in command, command

    def test_an_empty_ci_is_allowed(self, tree):
        """MEASURED on `heavy` v0.1.2: an EMPTY `CI=` still takes a slot, so an
        empty value is not a disable — and must not be refused."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        plan = ExecutionPlan(settings=(('CI', ''),))
        command = build_launcher(ctx, plan=plan).command(('make',))
        assert 'CI=' in command, command

    def test_the_developers_ci_is_not_carried_into_the_agents_environment(self, tree):
        """The environment handed to the agent is built from scratch, so the
        developer's own `CI` — a shell that happens to run in a CI job — does
        not silently un-count the agent's builds."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        command = build_launcher(ctx, environ={'CI': '1'}).command(('make',))
        assert not [entry for entry in command if entry.startswith('CI=')], command


class TestThePolicyMayNotMoveThePool:
    """The host policy's settings are appended LAST — so they win.

    MEASURED on this host: `/usr/bin/env -i A=first A=second` keeps
    `A=second`, so the last assignment is the one the child sees. That is
    deliberate for the settings the policy is there to fix (a `CI`, an
    `ANDROID_HOME`), and it is a HOLE for the pool's own variables: they say
    which pool the agent counts against, and a policy that set one of them
    would move the agent off the shared budget.
    """

    def test_a_policy_heavy_pool_is_refused(self, tree):
        """`HEAVY_POOL` names the pool the agent counts against."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        plan = ExecutionPlan(settings=(('HEAVY_POOL', 'other'),))
        with pytest.raises(AgentAccountError, match='HEAVY_POOL'):
            build_launcher(ctx, plan=plan).command(('make',))

    def test_a_policy_heavy_dir_is_refused(self, tree):
        """`HEAVY_DIR` is the base the pool is looked up in — a pool of the
        agent's own is a pool the developer does not count against."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        plan = ExecutionPlan(settings=(('HEAVY_DIR', '/tmp/somewhere'),))
        with pytest.raises(AgentAccountError, match='HEAVY_DIR'):
            build_launcher(ctx, plan=plan).command(('make',))

    def test_a_policy_heavy_slots_is_refused(self, tree):
        """`HEAVY_SLOTS` is the ceiling — a policy that raised it would let
        `heavy` ask for more slots than the pool has."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        plan = ExecutionPlan(settings=(('HEAVY_SLOTS', '99'),))
        with pytest.raises(AgentAccountError, match='HEAVY_SLOTS'):
            build_launcher(ctx, plan=plan).command(('make',))

    def test_a_policy_heavy_held_is_refused(self, tree):
        """`HEAVY_HELD` is the marker that exempts EVERY `heavy` the session
        runs — the hole the marker itself is, reached through the policy."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        plan = ExecutionPlan(settings=(('HEAVY_HELD', 'default'),))
        with pytest.raises(AgentAccountError, match='HEAVY_HELD'):
            build_launcher(ctx, plan=plan).command(('make',))

    def test_the_refusal_is_the_same_in_the_command_unit(self, tree):
        """Under the unit `command` the launcher passes `HEAVY_HELD` itself
        when the kernel proves the reservation — so the variable is the
        launcher's there too."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        plan = ExecutionPlan(settings=(('HEAVY_HELD', 'default'),))
        limits = HostLimits(heavy_accounting='command')
        with pytest.raises(AgentAccountError, match='HEAVY_HELD'):
            build_launcher(ctx, plan=plan, limits=limits).command(('make',))

    def test_the_agents_own_pool_variables_survive_a_policy(self, tree):
        """The refusal is the point: the agent's environment names the SHARED
        pool, whatever else the policy sets."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        plan = ExecutionPlan(settings=(('SOME_OTHER_SETTING', 'value'),))
        command = build_launcher(ctx, plan=plan).command(('make',))
        env = {entry.split('=', 1)[0]: entry.split('=', 1)[1] for entry in command if entry.startswith('HEAVY_')}
        assert env['HEAVY_POOL'] == 'default', env
        assert env['HEAVY_DIR'] == str(heavy.base_dir(ctx.cfg)), env
        assert env['HEAVY_SLOTS'] == '2', env
        assert 'SOME_OTHER_SETTING=value' in command, command


class TestTheReservationThatCannotBeChecked:
    """THE KERNEL HAS THREE ANSWERS about our ancestors' reservation.

    It may name one of them, name nobody of ours, or refuse to answer at all
    — `/proc/locks` unreadable, the ancestor chain unwalkable, the holder's
    descriptors unreadable. The third one is NOT the second one: "I could not
    ask" is not "there is none", and a caller that treats it as one launches
    into a budget it cannot vouch for.
    """

    def test_a_proven_absence_is_an_absence(self, tmp_path):
        """Nobody of ours holds a slot: the kernel was asked and said so."""
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=1)
        assert heavy.reservation_outcome(cfg) == heavy.RESERVATION_ABSENT

    def test_a_kernel_that_will_not_answer_is_not_an_absence(self, tmp_path, monkeypatch):
        """`/proc/locks` is not readable: nothing is proven, so nothing may be
        believed."""
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=1)
        monkeypatch.setattr(heavy, 'flock_holders', lambda: None)
        assert heavy.reservation_outcome(cfg) == heavy.RESERVATION_UNKNOWN

    def test_a_chain_that_cannot_be_walked_is_not_an_absence(self, tmp_path, monkeypatch):
        """A parent whose `/proc` entry cannot be read leaves a gap in the
        chain, and a gap hides the very ancestor the question is about."""
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=1)
        monkeypatch.setattr(heavy, 'ancestor_pids', lambda: None)
        assert heavy.reservation_outcome(cfg) == heavy.RESERVATION_UNKNOWN

    def test_a_holder_whose_descriptors_cannot_be_read_is_not_an_absence(self, tmp_path, monkeypatch):
        """The kernel names a holder, but the inode is not an identity: without
        the descriptor the holder can be neither confirmed nor dismissed."""
        cfg = _cfg(tmp_path)
        pool = make_pool(cfg, slots=1)
        inode = os.lstat(pool / 'slot-0').st_ino
        monkeypatch.setattr(heavy, 'flock_holders', lambda: [(os.getpid(), inode)])
        monkeypatch.setattr(heavy, 'holds_open', lambda pid, path: None)
        assert heavy.reservation_outcome(cfg) == heavy.RESERVATION_UNKNOWN

    def test_a_holder_that_opens_the_slot_is_a_proven_reservation(self, tmp_path, monkeypatch):
        """The kernel names the holder AND the holder holds the file open: that
        is a proof, and it is the proof the marker rests on."""
        cfg = _cfg(tmp_path)
        pool = make_pool(cfg, slots=1)
        inode = os.lstat(pool / 'slot-0').st_ino
        monkeypatch.setattr(heavy, 'flock_holders', lambda: [(os.getpid(), inode)])
        monkeypatch.setattr(heavy, 'holds_open', lambda pid, path: True)
        assert heavy.reservation_outcome(cfg) == heavy.RESERVATION_HELD

    def test_a_start_time_that_cannot_be_read_is_not_a_changed_identity(self, tmp_path, monkeypatch):
        """AN IDENTITY THAT COULD NOT BE READ IS NOT AN IDENTITY THAT CHANGED.

        The start time is the part of a process's identity the kernel does not
        reuse, and it is read on BOTH sides of the question. When one of the
        two reads cannot be made -- the process is gone, or this reader is not
        allowed to look at it -- the lock the kernel names may still be our
        ancestor's. So nothing is proven, and the answer is UNKNOWN: a proven
        absence here would send a session that IS covered by a slot into the
        pool for a second one.
        """
        cfg = _cfg(tmp_path)
        pool = make_pool(cfg, slots=1)
        inode = os.lstat(pool / 'slot-0').st_ino
        pid = os.getpid()
        monkeypatch.setattr(heavy, 'flock_holders', lambda: [(pid, inode)])
        monkeypatch.setattr(heavy, 'holds_open', lambda pid, path: True)
        monkeypatch.setattr(heavy, '_starttime', lambda number: None)
        assert heavy.reservation_outcome(cfg) == heavy.RESERVATION_UNKNOWN

    def test_a_slot_that_cannot_be_looked_at_is_not_a_free_slot(self, tmp_path, monkeypatch):
        """A SLOT THAT COULD NOT BE LOOKED AT IS NOT A SLOT THAT IS FREE.

        The kernel named a holder of a lock on that slot's inode, and the slot
        itself cannot be inspected -- so the number of the inode is unknown,
        and the lock cannot be matched to it. Skipping the slot would answer
        "nobody of ours holds a slot", and that is a proof nobody made.
        """
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=1)
        real_stat = os.stat

        def a_slot_that_cannot_be_looked_at(path, *args, **kwargs):
            if str(path).endswith('slot-0'):
                raise PermissionError(errno.EACCES, 'the slot could not be looked at')
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(heavy.os, 'stat', a_slot_that_cannot_be_looked_at)
        monkeypatch.setattr(heavy, 'flock_holders', lambda: [(os.getpid(), 1)])
        assert heavy.reservation_outcome(cfg) == heavy.RESERVATION_UNKNOWN

    def test_a_session_under_a_claim_the_kernel_cannot_check_is_refused(self, tree, monkeypatch):
        """The unit `build`, a marker that names the shared pool, and a kernel
        that will not answer: the reservation may be real, and neither the
        budget nor the deadlock it risks can be ruled out."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='build')
        monkeypatch.setattr(heavy, 'flock_holders', lambda: None)
        with pytest.raises(AgentAccountError, match='could not say whether one of our ancestors'):
            build_launcher(ctx, limits=limits, environ={'HEAVY_HELD': 'default'}).command(('make',))

    def test_a_session_with_no_claim_goes_on_when_the_kernel_cannot_answer(self, tree, monkeypatch):
        """Nobody claims a reservation, so there is nothing to rule out: the
        launch goes on, and the agent's builds each take a slot of their own."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='build')
        monkeypatch.setattr(heavy, 'flock_holders', lambda: None)
        command = build_launcher(ctx, limits=limits).command(('make',))
        assert command[-1] == 'make', command

    def test_a_proven_absence_may_proceed(self, tree):
        """The kernel was asked and named nobody of ours: a proven absence is
        not a refusal, and the session runs."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        heavy_for_the_agent(tree)
        limits = HostLimits(heavy_accounting='build')
        command = build_launcher(ctx, limits=limits, environ={'HEAVY_HELD': 'default'}).command(('make',))
        assert command[-1] == 'make', command

    def test_the_developer_is_refused_a_claim_that_cannot_be_checked(self, tree, monkeypatch, tmp_path):
        """The developer's own verb: a marker nobody can prove is a bare claim,
        and a claim that cannot even be CHECKED is not a claim that is
        disproved."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=1)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])
        monkeypatch.setattr(heavy, 'flock_holders', lambda: None)
        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent), 'HEAVY_HELD': 'default'})
        with pytest.raises(AgentAccountError, match='could not say whether one of our ancestors'):
            pool.command(('make',))


class TestTheProvisioningAdmission:
    """A launch must not fall back to a private pool under a provisioning run.

    The race this closes: `apply` was creating the shared pool while the
    launcher committed to the agent's PRIVATE one — a pool nobody else can
    see. The agent's build then ran uncounted next to the developer's build,
    which counted against the shared budget that was being created, and both
    sides reported success.
    """

    def _hold_the_state_lock(self, ctx):
        """The lock `apply` holds for the whole run."""
        directory = ctx.cfg.state_dir
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / 'lock'
        path.touch()
        handle = os.open(path, os.O_RDWR)
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return handle

    def test_a_launch_during_an_apply_is_refused(self, tree):
        """The way out is to wait for `apply` to finish and launch again."""
        ctx = tree.context()
        handle = self._hold_the_state_lock(ctx)
        try:
            with pytest.raises(AgentAccountError) as caught:
                build_launcher(ctx).command(('make',))
        finally:
            os.close(handle)
        message = str(caught.value)
        assert 'being provisioned' in message, message
        assert str(ctx.cfg.state_dir) in message, message

    def test_a_launch_on_a_quiet_host_is_not_refused(self, tree):
        """The admission costs nothing when nobody is provisioning."""
        ctx = tree.context()
        command = build_launcher(ctx).command(('make',))
        assert command[-1] == 'make', command

    def test_a_launch_against_the_shared_pool_is_not_refused(self, tree):
        """A pool that EXISTS is not a pool that is being created under the
        launch: the launch counts against it."""
        ctx = tree.context()
        make_pool(ctx.cfg, slots=2)
        heavy_for_the_agent(tree)
        handle = self._hold_the_state_lock(ctx)
        try:
            command = build_launcher(ctx).command(('make',))
        finally:
            os.close(handle)
        assert command[-1] == 'make', command

    def test_the_probe_reads_the_kernels_own_lock_table(self, tree):
        """The lock belongs to root and is not readable by the developer, and
        the developer is the one who has to ask — so the answer comes from
        `/proc/locks`, which is world-readable and names every exclusive lock
        on the host."""
        ctx = tree.context()
        path = ctx.cfg.state_dir / 'lock'
        assert not heavy.flock_is_held(path), 'a lock nobody holds is not held'
        handle = self._hold_the_state_lock(ctx)
        try:
            assert heavy.flock_is_held(ctx.cfg.state_dir / 'lock')
        finally:
            os.close(handle)
        assert not heavy.flock_is_held(ctx.cfg.state_dir / 'lock')

    def test_a_lock_that_is_not_there_is_not_held(self, tree):
        """Nobody holds a lock on a path that does not exist: the lock file is
        created by the run that takes it."""
        ctx = tree.context()
        assert not heavy.flock_is_held(ctx.cfg.state_dir / 'lock')

    def test_a_kernel_that_will_not_answer_is_a_refusal(self, tree, monkeypatch):
        """"I could not ask" is not "nobody holds it" — a host that cannot be
        examined is not a host that may be changed."""
        ctx = tree.context()
        self._hold_the_state_lock(ctx)
        monkeypatch.setattr(heavy, 'flock_holders', lambda: None)
        with pytest.raises(AgentAccountError) as caught:
            heavy.flock_is_held(ctx.cfg.state_dir / 'lock')
        assert '/proc/locks' in str(caught.value), str(caught.value)


def _cfg(tmp_path):
    """A configuration whose state directory is a scratch one."""
    from agent_isolation.config import Config

    return Config(
        dev_name='dev',
        dev_home=tmp_path / 'home',
        agent_user='agent',
        agent_group=SEAM,
        state_dir=tmp_path / 'state',
    )


class TestTheHeldSlots:
    """What the KERNEL says about the pool, not what a participant claims.

    The pool's ceiling is the number of slot FILES, so anything that removes a
    slot file has to know whether somebody is holding it. The answer comes from
    `/proc/locks` — the kernel's own list — and not from a marker in the
    environment, which is only a claim.
    """

    def test_a_slot_that_is_locked_is_not_a_free_pool(self, tmp_path, monkeypatch):
        """A real `flock` on the slot file, taken by this process.

        The holder of a `flock` holds the file OPEN, so the open-descriptor
        scan is what names it — the kernel's lock table names the holder too,
        but the retirement skips its own pid there, because the retirement
        holds the locks itself.
        """
        cfg = _cfg(tmp_path)
        pool = make_pool(cfg, slots=2)
        handle = open(pool / 'slot-1', 'r+')  # noqa: SIM115
        monkeypatch.setattr('agent_isolation.heavy.open_holders', lambda paths: [os.getpid()])
        try:
            fcntl.flock(handle, fcntl.LOCK_EX)
            with pytest.raises(AgentAccountError) as caught:
                heavy.prove_the_pool_is_free(heavy.slot_files(cfg), 'be removed')
            assert 'still has a pool file open' in str(caught.value), str(caught.value)
        finally:
            handle.close()

    def test_a_free_slot_is_a_free_pool(self, tmp_path, the_kernel_sees_every_process):
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=2)
        heavy.prove_the_pool_is_free(heavy.slot_files(cfg), 'be removed')

    def test_a_lock_on_another_file_does_not_make_the_pool_busy(self, tmp_path, the_kernel_sees_every_process):
        """The inode alone does not identify a file, so the holder has to hold
        THIS file open."""
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=2)
        other = tmp_path / 'elsewhere'
        other.write_text('', encoding='utf-8')
        handle = open(other, 'r+')  # noqa: SIM115
        try:
            fcntl.flock(handle, fcntl.LOCK_EX)
            heavy.prove_the_pool_is_free(heavy.slot_files(cfg), 'be removed')
        finally:
            handle.close()

    def test_the_budget_file_is_not_a_participant(self, tmp_path):
        """Only the SLOT files carry the admission lock. The budget file next
        to them is read by both identities, and a file that is merely being
        read is not a participant — so it is not in the proof."""
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=2)
        files = heavy.slot_files(cfg)
        assert heavy.budget_path(cfg) not in files, files
        assert all(path.name.startswith('slot-') for path in files), files

    def test_the_surplus_is_the_files_a_smaller_budget_no_longer_covers(self, tmp_path):
        """The ceiling is the number of FILES: a pool of four slot files with a
        budget of two can still hand out four slots, and the number the
        operator edited would be a number nobody enforces."""
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=4)
        assert heavy.surplus_slots(cfg, 2) == [2, 3]
        assert heavy.surplus_slots(cfg, 4) == []
        assert heavy.surplus_slots(cfg, 9) == [], 'a bigger budget covers every file there is'


class TestTheRefusals:
    """The cases in which the command would not count."""

    def test_a_host_without_the_collaboration_group_is_refused(self, tree, monkeypatch, tmp_path):
        """There is no group, so there is no pool to be a member of."""
        ctx = tree.context(seam_exists=False)
        make_pool(ctx.cfg)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])
        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent)})
        with pytest.raises(AgentAccountError, match='no agent-dev group'):
            pool.command(('make',))

    def test_no_command_is_a_refusal(self, tree, monkeypatch, tmp_path):
        ctx = tree.context()
        make_pool(ctx.cfg)
        binary = fake_heavy(tmp_path)
        monkeypatch.setattr(os, 'getgroups', lambda: [2002])
        pool = Pool(ctx.cfg, ctx.accounts, {'PATH': str(binary.parent)})
        with pytest.raises(AgentAccountError, match='needs a command'):
            pool.command(())


#: A child that opens a slot file and takes the lock on it, and waits.
#: It is the participant that arrived while the slot was busy.
BLOCKS_ON_THE_LOCK = """
import fcntl, sys, time
handle = open(sys.argv[1], 'r+')
fcntl.flock(handle, fcntl.LOCK_EX)
time.sleep(60)
"""

#: A child that opens a file and keeps it open, without locking it.
#: It is the participant that opened the slot and has not taken the lock yet.
HOLDS_IT_OPEN = """
import sys, time
handle = open(sys.argv[1], 'r+')
time.sleep(60)
"""


class TestTheAdmission:
    """The pool's own maintenance takes a slot away from the participants.

    A `flock` alone is not an admission mechanism: a participant that opens the
    slot file and WAITS for the lock is not stopped by it, and when the lock is
    released it takes one on an inode that is about to be unlinked. The next
    pool with a fresh file of the same name is then a second lock for one
    logical slot — which is exactly how a pool oversubscribes.

    So the file is the admission point: it is CLOSED to new participants (only
    its owner may open it), LOCKED, and PROVED to have no open descriptor
    anywhere on the host. A proof that cannot be obtained is a refusal, and a
    refusal leaves the host exactly as it found it.
    """

    @staticmethod
    def _slot(tmp_path, mode=0o660):
        """A slot file with the modes the playbook declares."""
        path = tmp_path / 'slot-0'
        path.write_text('', encoding='utf-8')
        path.chmod(mode)
        return path

    @staticmethod
    def _only_these_pids(monkeypatch, *pids):
        """Narrow the kernel's process list to the pids this test names.

        The scan reads `/proc` for EVERY process, and a reader that is not root
        may not look into another user's process — so on an ordinary host the
        scan says "I could not look" for every unprivileged reader. That is
        the tool's real answer, and the tool refuses on it; the tests that
        measure what the scan FINDS need a process list it is allowed to read,
        so they name the processes they care about.
        """
        real_scandir = os.scandir
        wanted = {str(pid) for pid in pids}

        def scandir(path):
            entries = list(real_scandir(path))
            if str(path) == '/proc':
                entries = [entry for entry in entries if entry.name in wanted]
            return iter(entries)

        monkeypatch.setattr(os, 'scandir', scandir)

    def test_the_slot_is_closed_to_new_participants_while_it_is_retired(
        self, tmp_path, the_kernel_sees_every_process
    ):
        """The FILE is the admission point: a slot only its owner may open is a
        slot no participant can enter."""
        slot = self._slot(tmp_path)
        retirement = heavy.Retirement([slot])
        retirement.close()
        try:
            assert stat.S_IMODE(slot.stat().st_mode) == heavy.RETIRED_MODE
        finally:
            retirement.release()

    def test_the_modes_come_back_when_the_retirement_is_over(self, tmp_path, the_kernel_sees_every_process):
        """A retirement that did not happen must not leave a slot closed: the
        file is still there, and a closed file is a slot no participant may
        take."""
        slot = self._slot(tmp_path)
        retirement = heavy.Retirement([slot])
        retirement.close()
        retirement.release()
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660

    def test_a_retirement_that_cannot_be_proven_is_refused_and_changes_nothing(
        self, tmp_path, the_kernel_cannot_see_every_process
    ):
        """A file that cannot be proven free is not a free file, and a refusal
        must leave the host as it found it."""
        slot = self._slot(tmp_path)
        with pytest.raises(AgentAccountError) as caught:
            heavy.Retirement([slot]).close()
        assert 'cannot be proven' in str(caught.value), str(caught.value)
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot must be as it was'

    def test_a_pool_whose_identity_cannot_be_read_is_not_locked_and_is_not_retired(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """A POOL WHOSE IDENTITY CANNOT BE READ IS NOT LOCKED, AND IS NOT RETIRED.

        The lock is taken on the pool's directory, and the retirement cannot
        go on without knowing WHICH directory it locked: a retirement that
        cannot prove the pool it locked would put modes back on a pool it may
        not own. So the identity is asked for at the moment the lock is
        taken, and a kernel that would not say ends the retirement there --
        with the descriptor closed, so that the lock is not held for good.
        """
        slot = self._slot(tmp_path)
        pool = str(tmp_path)
        real_fstat = os.fstat

        def a_kernel_that_would_not_say(number):
            try:
                target = os.readlink(f'/proc/self/fd/{number}')
            except OSError:
                target = ''
            if target == pool:
                raise OSError(errno.EIO, 'the kernel would not say')
            return real_fstat(number)

        monkeypatch.setattr(os, 'fstat', a_kernel_that_would_not_say)
        with pytest.raises(AgentAccountError) as caught:
            heavy.Retirement([slot]).close()
        assert 'cannot tell the pool directory' in str(caught.value), str(caught.value)
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot must be as it was'

        # THE LOCK IS NOT HELD: a second retirement takes it, and the pool is
        # retired as it was before.
        monkeypatch.setattr(os, 'fstat', real_fstat)
        retirement = heavy.Retirement([slot])
        retirement.close()
        try:
            assert stat.S_IMODE(slot.stat().st_mode) == heavy.RETIRED_MODE
        finally:
            retirement.release()

    def test_an_interrupt_in_the_lock_leaves_the_pool_free(self, tmp_path, monkeypatch, the_kernel_sees_every_process):
        """AN INTERRUPT IN THE LOCK LEAVES THE POOL FREE.

        The interrupt landed inside the lock, so the retirement never went on
        -- and the descriptor of the pool's directory is closed there and
        then, so that the pool is not left locked by a retirement that never
        happened. A descriptor left open would hold the lock for good.
        """
        slot = self._slot(tmp_path)
        real_flock = fcntl.flock

        def open_descriptors():
            return len(os.listdir('/proc/self/fd'))

        def an_interrupt(number, operation):
            raise KeyboardInterrupt()

        monkeypatch.setattr(fcntl, 'flock', an_interrupt)
        before = open_descriptors()
        with pytest.raises(KeyboardInterrupt):
            heavy.Retirement([slot]).close()
        assert open_descriptors() == before, 'the descriptor of the pool was left open'

        # THE POOL IS FREE: another retirement takes the lock and goes on.
        monkeypatch.setattr(fcntl, 'flock', real_flock)
        retirement = heavy.Retirement([slot])
        retirement.close()
        try:
            assert stat.S_IMODE(slot.stat().st_mode) == heavy.RETIRED_MODE
        finally:
            retirement.release()

    def test_an_interrupt_in_the_identity_read_leaves_the_pool_free(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """AN INTERRUPT IN THE IDENTITY READ LEAVES THE POOL FREE.

        The lock is taken, and then the identity of the directory it was
        taken on is read. An interrupt that lands in that read must not
        leave the descriptor open: an open descriptor holds the lock for
        good, and the pool would be locked by a retirement that never went
        on. So the descriptor is closed there and then, and the interrupt
        goes on its way.
        """
        slot = self._slot(tmp_path)
        pool = str(tmp_path)
        real_fstat = os.fstat

        def an_interrupt(number):
            try:
                target = os.readlink(f'/proc/self/fd/{number}')
            except OSError:
                target = ''
            if target == pool:
                raise KeyboardInterrupt('the operator interrupted the run')
            return real_fstat(number)

        monkeypatch.setattr(os, 'fstat', an_interrupt)
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(KeyboardInterrupt):
            heavy.Retirement([slot]).close()
        assert len(os.listdir('/proc/self/fd')) == before, 'the descriptor of the pool was left open'

        # THE POOL IS FREE: another retirement takes the lock and goes on.
        monkeypatch.setattr(os, 'fstat', real_fstat)
        retirement = heavy.Retirement([slot])
        retirement.close()
        try:
            assert stat.S_IMODE(slot.stat().st_mode) == heavy.RETIRED_MODE
        finally:
            retirement.release()

    def test_an_interrupted_error_in_the_lock_goes_on_its_way(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """`InterruptedError` IS AN `OSError`, AND AN INTERRUPT IS NOT A REFUSAL.

        The operator's Ctrl-C is not a pool-lock refusal: it goes on its
        way. So the lock that was interrupted is not reported as "the pool
        cannot be locked" -- and the descriptor of the pool's directory is
        closed there and then, so that the pool is not left locked by a
        retirement that never went on.
        """
        slot = self._slot(tmp_path)

        def an_interrupt(number, operation):
            raise InterruptedError('the operator interrupted the run')

        monkeypatch.setattr(fcntl, 'flock', an_interrupt)
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(InterruptedError):
            heavy.Retirement([slot]).close()
        assert len(os.listdir('/proc/self/fd')) == before, 'the descriptor of the pool was left open'

    def test_an_interrupted_error_in_the_identity_read_goes_on_its_way(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE SAME RULE, WHERE THE IDENTITY IS READ.

        The lock is taken, and then the identity of the directory it was
        taken on is read. An interrupt that lands in that read is not an
        ordinary refusal: it goes on its way -- and the descriptor is closed
        there and then, so that the pool is not left locked by a retirement
        that never went on.
        """
        slot = self._slot(tmp_path)
        pool = str(tmp_path)
        real_fstat = os.fstat

        def an_interrupt(number):
            try:
                target = os.readlink(f'/proc/self/fd/{number}')
            except OSError:
                target = ''
            if target == pool:
                raise InterruptedError('the operator interrupted the run')
            return real_fstat(number)

        monkeypatch.setattr(os, 'fstat', an_interrupt)
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(InterruptedError):
            heavy.Retirement([slot]).close()
        assert len(os.listdir('/proc/self/fd')) == before, 'the descriptor of the pool was left open'

    def test_an_interrupted_error_in_the_unlock_goes_on_its_way(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE INTERRUPT GOES ON ITS WAY -- AND THE POOL IS LET GO OF ALL THE SAME.

        The unlock was interrupted, and the operator's Ctrl-C is not a
        cleanup failure: it goes on its way. The directory is closed all
        the same, because the close is what lets go of the lock -- an
        interrupt is not a reason to leave the pool locked.
        """
        slot = self._slot(tmp_path)
        retirement = heavy.Retirement([slot])
        retirement.close()
        real_flock = fcntl.flock

        def an_interrupt(number, operation):
            if operation & fcntl.LOCK_UN:
                raise InterruptedError('the operator interrupted the run')
            return real_flock(number, operation)

        monkeypatch.setattr(fcntl, 'flock', an_interrupt)
        with pytest.raises(InterruptedError):
            retirement.release()

        # THE POOL IS FREE: another retirement takes the lock and goes on.
        monkeypatch.setattr(fcntl, 'flock', real_flock)
        other = heavy.Retirement([slot])
        other.close()
        try:
            assert stat.S_IMODE(slot.stat().st_mode) == heavy.RETIRED_MODE
        finally:
            other.release()

    def test_an_interrupted_look_at_the_pool_is_asked_again(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """A LOOK THAT WAS INTERRUPTED IS ASKED AGAIN.

        The look has no side effect, so the kernel is asked once more -- and
        the interrupt goes on its way when the cleanup is done: an
        interrupt is not a reason to leave the pool's lock held.
        """
        slot = self._slot(tmp_path)
        pool = str(tmp_path)
        retirement = heavy.Retirement([slot])
        retirement.close()
        real_fstat = os.fstat
        asked = {'n': 0}

        def an_interrupt_once(number):
            try:
                target = os.readlink(f'/proc/self/fd/{number}')
            except OSError:
                target = ''
            if target == pool and asked['n'] == 0:
                asked['n'] += 1
                raise InterruptedError('the operator interrupted the run')
            return real_fstat(number)

        monkeypatch.setattr(os, 'fstat', an_interrupt_once)
        with pytest.raises(InterruptedError):
            retirement.release()
        assert asked['n'] == 1, 'the look at the pool was not asked again'

        # THE POOL IS FREE: another retirement takes the lock and goes on.
        monkeypatch.setattr(os, 'fstat', real_fstat)
        other = heavy.Retirement([slot])
        other.close()
        try:
            assert stat.S_IMODE(slot.stat().st_mode) == heavy.RETIRED_MODE
        finally:
            other.release()

    def test_an_interrupt_in_the_close_of_the_pool_does_not_take_the_place_of_the_failure(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE FAILURE THAT WAS ON ITS WAY KEEPS ITS PLACE.

        The pool is locked by somebody else, so the retirement is refused --
        and the descriptor of the pool's directory is let go of on the way
        out. A close that was INTERRUPTED is not a close that happened, so
        the interrupt may not take the place of the refusal: the refusal is
        what the operator has to see, and the operator is told that the
        lock may still be held. And the retirement KEEPS the number it
        owns, so that a later release can let go of it.
        """
        slot = self._slot(tmp_path)
        real_close = os.close

        def a_locked_pool(number, operation):
            raise OSError(errno.EACCES, 'the pool is locked by another retirement')

        def an_interrupt(number):
            raise KeyboardInterrupt('the operator interrupted the run')

        monkeypatch.setattr(fcntl, 'flock', a_locked_pool)
        monkeypatch.setattr(os, 'close', an_interrupt)
        before = len(os.listdir('/proc/self/fd'))
        retirement = heavy.Retirement([slot])
        with pytest.raises(AgentAccountError) as caught:
            retirement.close()
        assert 'already being retired' in str(caught.value), str(caught.value)
        assert any('lock may still be held' in note for note in caught.value.__notes__), (
            caught.value.__notes__
        )
        # THE INTERRUPT IS NOT TEXT: the refusal keeps its place, and the
        # interrupt is raised as its cause -- so the operator's Ctrl-C is
        # an exception and not a piece of a report.
        assert isinstance(caught.value.__cause__, KeyboardInterrupt), caught.value.__cause__
        assert retirement.still_owns_something, 'the retirement gave up the number it owns'

        # THE NUMBER IS STILL OURS: a later release closes it, and the pool
        # is not left locked by a retirement that never went on.
        monkeypatch.setattr(os, 'close', real_close)
        retirement.release()
        assert len(os.listdir('/proc/self/fd')) == before, 'the descriptor of the pool was left open'

    def test_an_interrupt_in_the_close_of_the_pool_does_not_take_the_place_of_the_identity_failure(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE SAME RULE, WHERE THE IDENTITY COULD NOT BE READ.

        The retirement cannot tell the pool's directory apart, so it refuses
        -- and the descriptor is let go of on the way out. A close that was
        INTERRUPTED is not a close that happened: the refusal keeps its
        place, the operator is told that the lock may still be held, and
        the retirement keeps the number it owns.
        """
        slot = self._slot(tmp_path)
        real_fstat = os.fstat
        real_close = os.close

        def a_kernel_that_would_not_say(number):
            raise OSError(errno.EIO, 'the kernel would not say')

        def an_interrupt(number):
            raise KeyboardInterrupt('the operator interrupted the run')

        monkeypatch.setattr(os, 'fstat', a_kernel_that_would_not_say)
        monkeypatch.setattr(os, 'close', an_interrupt)
        retirement = heavy.Retirement([slot])
        with pytest.raises(AgentAccountError) as caught:
            retirement.close()
        assert 'cannot tell the pool directory' in str(caught.value), str(caught.value)
        assert any('lock may still be held' in note for note in caught.value.__notes__), (
            caught.value.__notes__
        )
        assert retirement.still_owns_something, 'the retirement gave up the number it owns'

        monkeypatch.setattr(os, 'fstat', real_fstat)
        monkeypatch.setattr(os, 'close', real_close)
        retirement.release()

    def test_an_interrupt_in_the_close_of_the_descriptor_leaves_the_pool_free(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """AN INTERRUPT IN THE CLOSE OF A DESCRIPTOR LEAVES THE POOL FREE.

        The retirement fails, and the failure is cleaned up: the descriptor
        of the slot is closed and the pool is let go of. A close that was
        INTERRUPTED is not a close that happened, so the number may still be
        open -- and that may not take the place of the failure that is on
        its way, and it may not skip the release of the pool. So the
        descriptor is given to the retirement, the pool is let go of, and
        the operator is told that the descriptor may still be open.
        """
        slot = self._slot(tmp_path)
        real_close = os.close
        real_fchmod = os.fchmod
        interrupted = []

        def a_change_that_cannot_be_made(descriptor, mode):
            raise OSError(errno.EACCES, 'the mode could not be changed')

        def a_close_that_is_interrupted(descriptor):
            # THE FIRST CLOSE IS THE ONE OF THE SLOT'S DESCRIPTOR.
            if not interrupted:
                interrupted.append(descriptor)
                raise KeyboardInterrupt('the operator interrupted the run')
            return real_close(descriptor)

        monkeypatch.setattr(os, 'fchmod', a_change_that_cannot_be_made)
        monkeypatch.setattr(os, 'close', a_close_that_is_interrupted)
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(AgentAccountError) as caught:
            heavy.Retirement([slot]).close()
        assert 'cannot close' in str(caught.value), str(caught.value)
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'

        # THE POOL IS FREE: another retirement takes the lock and goes on.
        monkeypatch.setattr(os, 'close', real_close)
        monkeypatch.setattr(os, 'fchmod', real_fchmod)
        retirement = heavy.Retirement([slot])
        retirement.close()
        try:
            assert stat.S_IMODE(slot.stat().st_mode) == heavy.RETIRED_MODE
        finally:
            retirement.release()

    def test_a_close_that_a_signal_interrupted_leaves_the_descriptor_owned(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """A CLOSE THAT A SIGNAL INTERRUPTED IS NOT A CLOSE THAT HAPPENED.

        `InterruptedError` is an `OSError`, and an ordinary close error means
        the kernel let go of the number all the same -- but a close that was
        interrupted is a close whose outcome nobody knows. So the number is
        NOT given up on: the retirement takes it over, the kernel is asked
        later, and the operator is told that the descriptor may still be
        open.
        """
        slot = self._slot(tmp_path)
        real_close = os.close
        real_fchmod = os.fchmod
        interrupted = []

        def a_change_that_cannot_be_made(descriptor, mode):
            raise OSError(errno.EACCES, 'the mode could not be changed')

        def a_close_that_is_interrupted(descriptor):
            # THE FIRST CLOSE IS THE ONE OF THE SLOT'S DESCRIPTOR.
            if not interrupted:
                interrupted.append(descriptor)
                raise InterruptedError(errno.EINTR, 'the close was interrupted')
            return real_close(descriptor)

        monkeypatch.setattr(os, 'fchmod', a_change_that_cannot_be_made)
        monkeypatch.setattr(os, 'close', a_close_that_is_interrupted)
        before = len(os.listdir('/proc/self/fd'))
        retirement = heavy.Retirement([slot])
        with pytest.raises(AgentAccountError) as caught:
            retirement.close()
        assert 'cannot close' in str(caught.value), str(caught.value)
        assert any('may still be open' in note for note in caught.value.__notes__), (
            caught.value.__notes__
        )

        # THE KERNEL IS ASKED: a later release lets go of the number when it
        # is still ours, and does not close it when it is not -- so nothing
        # is left open.
        monkeypatch.setattr(os, 'close', real_close)
        monkeypatch.setattr(os, 'fchmod', real_fchmod)
        retirement.release()
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'

    def test_a_close_that_a_signal_interrupted_leaves_the_pool_owned(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE POOL'S LOCK IS NOT GIVEN UP ON BY AN INTERRUPTED CLOSE.

        The close of the pool's directory was interrupted, and nobody knows
        but the kernel whether the number went away -- so the ownership is
        KEPT, a later release asks the kernel again, and the operator is
        told that the lock may still be held.
        """
        slot = self._slot(tmp_path)
        real_close = os.close

        def a_close_that_is_interrupted(descriptor):
            try:
                target = os.readlink(f'/proc/self/fd/{descriptor}')
            except OSError:
                target = ''
            if target == str(tmp_path):
                # THE POOL'S DIRECTORY, and not the slot's file.
                raise InterruptedError(errno.EINTR, 'the close was interrupted')
            return real_close(descriptor)

        retirement = heavy.Retirement([slot])
        retirement.close()
        try:
            monkeypatch.setattr(os, 'close', a_close_that_is_interrupted)
            failures = retirement.release()
            assert retirement.still_owns_something, 'the retirement gave up the number it owns'
            assert any('interrupted' in problem for _, problem in failures), failures
        finally:
            monkeypatch.setattr(os, 'close', real_close)
            retirement.release()
        assert not retirement.still_owns_something, 'the retirement still owns something'

    def test_an_interrupt_in_the_change_leaves_a_file_that_carries_another_mode_alone(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """A FILE THAT CARRIES A MODE OF SOMEBODY ELSE IS NOT TOUCHED.

        The interrupt landed in the change of the mode, and the file carries
        NEITHER the mode it had nor the retired one: somebody else changed
        it. That mode is not this retirement's to put back -- so the file is
        left as it is, the record is KEPT, and the operator is told that the
        file was not put back.
        """
        slot = self._slot(tmp_path)
        real_fchmod = os.fchmod
        recorded = []
        cancelled = []

        def an_interrupt(number, mode):
            if mode == heavy.RETIRED_MODE:
                # SOMEBODY ELSE'S MODE. The retirement did not put it there,
                # and it is not the retirement's to take away.
                real_fchmod(number, 0o640)
                raise KeyboardInterrupt('the operator interrupted the run')
            return real_fchmod(number, mode)

        monkeypatch.setattr(os, 'fchmod', an_interrupt)
        retirement = heavy.Retirement(
            [slot],
            on_intent=lambda path, mode, identity, pool, marker: recorded.append(path),
            on_cancelled=cancelled.append,
        )
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(KeyboardInterrupt):
            retirement.close()
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o640, 'the mode of somebody else was put back'
        assert recorded == [slot], 'the intent was not recorded before the change'
        assert cancelled == [], 'the record of the intent was taken back'
        assert any(
            'neither the one it had nor the retired one' in problem
            for _, problem in retirement.failures
        ), retirement.failures

    def test_an_interrupt_in_the_change_leaves_the_file_whole(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """AN INTERRUPT IN THE CHANGE LEAVES THE FILE WHOLE.

        The interrupt landed inside the change of the mode, so whether the
        change happened is not known -- but the descriptor is still open, so
        the question is asked of the file itself: the mode goes back through
        that very descriptor, the pool is left whole, and the record of the
        intent goes back with it. The descriptor is closed as well, so that
        nothing is left open.
        """
        slot = self._slot(tmp_path)
        real_fchmod = os.fchmod
        recorded = []
        cancelled = []

        def an_interrupt(number, mode):
            if mode == heavy.RETIRED_MODE:
                real_fchmod(number, mode)
                raise KeyboardInterrupt('the operator interrupted the run')
            return real_fchmod(number, mode)

        monkeypatch.setattr(os, 'fchmod', an_interrupt)
        retirement = heavy.Retirement(
            [slot],
            on_intent=lambda path, mode, identity, pool, marker: recorded.append(path),
            on_cancelled=cancelled.append,
        )
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(KeyboardInterrupt):
            retirement.close()
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot must be as it was'
        assert recorded == [slot], 'the intent was not recorded before the change'
        assert cancelled == [slot], 'the record of the intent was not taken back'

    def test_an_interrupt_before_the_change_leaves_the_file_whole(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """AN INTERRUPT BEFORE THE CHANGE LEAVES THE FILE WHOLE.

        The interrupt landed before the mode was changed, so the file still
        carries the mode it had: the record of the intent goes back, and
        nothing is left open. A file that was never closed is not a slot the
        pool has lost, and a record that was taken back on a guess cannot
        explain it.
        """
        slot = self._slot(tmp_path)
        real_fchmod = os.fchmod
        recorded = []
        cancelled = []

        def an_interrupt(number, mode):
            if mode == heavy.RETIRED_MODE:
                raise KeyboardInterrupt('the operator interrupted the run')
            return real_fchmod(number, mode)

        monkeypatch.setattr(os, 'fchmod', an_interrupt)
        retirement = heavy.Retirement(
            [slot],
            on_intent=lambda path, mode, identity, pool, marker: recorded.append(path),
            on_cancelled=cancelled.append,
        )
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(KeyboardInterrupt):
            retirement.close()
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot must be as it was'
        assert recorded == [slot], 'the intent was not recorded before the change'
        assert cancelled == [slot], 'the record of the intent was not taken back'

    def test_an_interrupt_before_the_change_leaves_nothing_open(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """AN INTERRUPT BEFORE THE CHANGE LEAVES NOTHING OPEN.

        The interrupt landed before the mode was changed -- while the mode
        the file had was being read -- so nothing was changed and there is
        nothing to put back. The descriptor is closed there and then, so
        that it is not left open with nobody left to close it.
        """
        slot = self._slot(tmp_path)

        def an_interrupt(info):
            raise KeyboardInterrupt('the operator interrupted the run')

        monkeypatch.setattr(heavy, 'mode_of', an_interrupt)
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(KeyboardInterrupt):
            heavy.Retirement([slot]).close()
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot must be as it was'

    def test_a_journal_that_refuses_the_cancellation_leaves_the_slot_whole(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """A JOURNAL THAT REFUSES THE CANCELLATION LEAVES THE SLOT WHOLE.

        The interrupt landed in the change, and the journal refused to take
        the record of the intent back. The refusal must not take the cleanup
        with it: the descriptor is closed and the pool is let go of, the mode
        is put back, and the interrupt goes on its way. The record is KEPT —
        a journal that would not take it back does not know it is gone — and
        the operator is told.
        """
        slot = self._slot(tmp_path)
        real_fchmod = os.fchmod
        recorded = []
        cancelled = []

        def an_interrupt(number, mode):
            if mode == heavy.RETIRED_MODE:
                real_fchmod(number, mode)
                raise KeyboardInterrupt('the operator interrupted the run')
            return real_fchmod(number, mode)

        def a_journal_that_refuses(path):
            cancelled.append(path)
            raise OSError(errno.EIO, 'the journal could not be written')

        monkeypatch.setattr(os, 'fchmod', an_interrupt)
        retirement = heavy.Retirement(
            [slot],
            on_intent=lambda path, mode, identity, pool, marker: recorded.append(path),
            on_cancelled=a_journal_that_refuses,
        )
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(KeyboardInterrupt):
            retirement.close()
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot must be as it was'
        assert recorded == [slot], 'the intent was not recorded before the change'
        assert cancelled == [slot], 'the record of the intent was not taken back'
        assert any('could not be taken back' in problem for _, problem in retirement.failures), (
            retirement.failures
        )

        # THE POOL IS FREE: another retirement takes the lock and goes on.
        monkeypatch.setattr(os, 'fchmod', real_fchmod)
        other = heavy.Retirement([slot])
        other.close()
        try:
            assert stat.S_IMODE(slot.stat().st_mode) == heavy.RETIRED_MODE
        finally:
            other.release()

    def test_a_journal_that_refuses_the_cancellation_keeps_the_refusal(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """A JOURNAL THAT REFUSES THE CANCELLATION KEEPS THE REFUSAL.

        The change could not be made, and the journal refused to take the
        record of the intent back. The refusal of the run is the refusal
        that is on its way: the journal's refusal does not replace it, and
        it does not take the cleanup with it either — the descriptor is
        closed, the pool is let go of, and the operator is told about the
        record that is kept.
        """
        slot = self._slot(tmp_path)
        real_fchmod = os.fchmod
        cancelled = []

        def a_change_that_fails(number, mode):
            if mode == heavy.RETIRED_MODE:
                raise OSError(errno.EIO, 'the mode could not be changed')
            return real_fchmod(number, mode)

        def a_journal_that_refuses(path):
            cancelled.append(path)
            raise OSError(errno.EIO, 'the journal could not be written')

        monkeypatch.setattr(os, 'fchmod', a_change_that_fails)
        retirement = heavy.Retirement([slot], on_cancelled=a_journal_that_refuses)
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(AgentAccountError) as caught:
            retirement.close()
        assert 'cannot close' in str(caught.value), str(caught.value)
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot must be as it was'
        assert cancelled == [slot], 'the record of the intent was not taken back'
        assert any('could not be taken back' in problem for _, problem in retirement.failures), (
            retirement.failures
        )

    def test_a_retirement_refuses_a_link_and_leaves_its_target_alone(self, tmp_path):
        """`chmod` and `open` both FOLLOW a symlink, so retiring a slot file
        that is a link would change the mode of, and open, whatever it points
        at — as root.

        The link is refused, and the target is exactly as it was.
        """
        target = tmp_path / 'target'
        target.write_text('keep me', encoding='utf-8')
        target.chmod(0o644)
        link = tmp_path / 'slot-0'
        link.symlink_to(target)
        with pytest.raises(AgentAccountError) as caught:
            heavy.Retirement([link]).close()
        assert 'not a regular file' in str(caught.value), str(caught.value)
        assert stat.S_IMODE(target.stat().st_mode) == 0o644, 'the target must be as it was'
        assert target.read_text(encoding='utf-8') == 'keep me', 'the target must not be written to'

    def test_the_kernel_refuses_a_link_that_appears_after_the_check(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """The check is not the guard: the file is opened with `O_NOFOLLOW`, so
        a link that appears between the check and the open is refused by the
        kernel — and the target is still untouched.
        """
        target = tmp_path / 'target'
        target.write_text('keep me', encoding='utf-8')
        target.chmod(0o644)
        link = tmp_path / 'slot-0'
        link.symlink_to(target)
        monkeypatch.setattr('agent_isolation.heavy._is_a_plain_file', lambda path: True)
        with pytest.raises(AgentAccountError) as caught:
            heavy.Retirement([link]).close()
        assert 'cannot close' in str(caught.value), str(caught.value)
        assert stat.S_IMODE(target.stat().st_mode) == 0o644, 'the target must be as it was'

    def test_a_retirement_refuses_while_a_process_still_has_the_file_open(
        self, tmp_path, monkeypatch
    ):
        """The holder of a `flock` holds the file open, and so does a process
        that has opened it and is about to take the lock. The second one is
        the case a lock does not stop."""
        slot = self._slot(tmp_path)
        monkeypatch.setattr('agent_isolation.heavy.open_holders', lambda paths: [4242])
        with pytest.raises(AgentAccountError) as caught:
            heavy.Retirement([slot]).close()
        assert 'still has a pool file open' in str(caught.value), str(caught.value)
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot must be as it was'

    def test_a_waiting_participant_is_named_by_the_kernel(self, tmp_path):
        """MEASURED: the kernel marks a blocked lock with `->`, and the pid
        behind it is the participant that is waiting for the slot."""
        slot = self._slot(tmp_path)
        handle = open(slot, 'r+')  # noqa: SIM115
        waiter = subprocess.Popen([sys.executable, '-c', BLOCKS_ON_THE_LOCK, str(slot)])
        try:
            fcntl.flock(handle, fcntl.LOCK_EX)
            inode = slot.stat().st_ino
            claims = None
            for _ in range(50):
                claims = heavy.flock_claims()
                if any(pid == waiter.pid and ino == inode and waiting for pid, ino, waiting in claims or []):
                    break
                time.sleep(0.1)
            assert claims is not None
            assert (waiter.pid, inode, True) in claims, claims
        finally:
            waiter.kill()
            waiter.wait()
            handle.close()

    def test_a_claim_on_another_file_with_the_same_inode_is_not_our_participant(
        self, tmp_path, monkeypatch
    ):
        """The inode is a FILTER, not an identification: inode numbers repeat
        across filesystems, so a claim that names our inode is only believed
        when the claimant holds one of OUR files open.

        The claim here is the kernel's own line for a file that is NOT ours,
        with the inode number of ours — the collision the kernel's table
        cannot rule out on its own."""
        slot = self._slot(tmp_path)
        other = tmp_path / 'elsewhere'
        other.write_text('', encoding='utf-8')
        holder = subprocess.Popen([sys.executable, '-c', HOLDS_IT_OPEN, str(other)])
        try:
            for _ in range(50):
                if heavy._holds_one_of(holder.pid, {(other.stat().st_dev, other.stat().st_ino)}):
                    break
                time.sleep(0.1)
            monkeypatch.setattr(
                'agent_isolation.heavy.flock_claims',
                lambda: [(holder.pid, slot.stat().st_ino, False)],
            )
            heavy.prove_the_kernel_has_no_claim([slot], 'be removed')
        finally:
            holder.kill()
            holder.wait()

    def test_a_claim_the_kernel_will_not_let_us_inspect_is_believed(self, tmp_path, monkeypatch):
        """"I could not look" is not "it is somebody else's file": a claimant
        whose descriptors cannot be read is a claim that may be ours, and a
        claim that may be ours is a refusal."""
        slot = self._slot(tmp_path)
        monkeypatch.setattr(
            'agent_isolation.heavy.flock_claims',
            lambda: [(4242, slot.stat().st_ino, False)],
        )
        monkeypatch.setattr('agent_isolation.heavy._holds_one_of', lambda pid, targets: None)
        with pytest.raises(AgentAccountError) as caught:
            heavy.prove_the_kernel_has_no_claim([slot], 'be removed')
        assert 'holds' in str(caught.value), str(caught.value)

    def test_a_retirement_refuses_when_the_kernel_names_a_waiter(self, tmp_path):
        """A participant that is waiting for the lock holds the file open and
        takes it the moment it is released — so the kernel's own table has to
        be read, not just the lock this process takes."""
        slot = self._slot(tmp_path)
        handle = open(slot, 'r+')  # noqa: SIM115
        waiter = subprocess.Popen([sys.executable, '-c', BLOCKS_ON_THE_LOCK, str(slot)])
        try:
            fcntl.flock(handle, fcntl.LOCK_EX)
            inode = slot.stat().st_ino
            for _ in range(50):
                claims = heavy.flock_claims() or []
                if any(pid == waiter.pid and ino == inode and waiting for pid, ino, waiting in claims):
                    break
                time.sleep(0.1)
            with pytest.raises(AgentAccountError) as caught:
                heavy.prove_the_kernel_has_no_claim([slot], 'be removed')
            assert 'waits for' in str(caught.value), str(caught.value)
        finally:
            waiter.kill()
            waiter.wait()
            handle.close()

    def test_a_participant_that_opened_the_slot_is_found_by_its_inode(self, tmp_path, monkeypatch):
        """The INODE is compared, not the path: a participant that opened the
        file through another path holds the same file, and a path comparison
        would call that slot free."""
        slot = self._slot(tmp_path)
        other = tmp_path / 'slot-0-alias'
        os.link(slot, other)
        holder = subprocess.Popen([sys.executable, '-c', HOLDS_IT_OPEN, str(other)])
        try:
            self._only_these_pids(monkeypatch, holder.pid)
            holders = None
            for _ in range(50):
                holders = heavy.open_holders([slot])
                if holders:
                    break
                time.sleep(0.1)
            assert holders == [holder.pid], holders
        finally:
            holder.kill()
            holder.wait()

    def test_the_scan_says_nobody_when_nobody_holds_the_file(self, tmp_path, monkeypatch):
        slot = self._slot(tmp_path)
        self._only_these_pids(monkeypatch, os.getpid())
        assert heavy.open_holders([slot]) == []

    def test_the_scan_says_nothing_when_the_kernel_will_not_look(self, tmp_path, monkeypatch):
        """A process whose descriptors this reader may not look at makes the
        file unprovable. An unprovable file is not a free file."""
        slot = self._slot(tmp_path)

        def refusing_scandir(path):
            if str(path).endswith('/fd'):
                raise PermissionError(path)
            return real_scandir(path)

        real_scandir = os.scandir
        monkeypatch.setattr(os, 'scandir', refusing_scandir)
        assert heavy.open_holders([slot]) is None

    def test_the_lock_table_that_cannot_be_read_is_not_an_empty_table(self, tmp_path, monkeypatch):
        """"I could not ask" is not "there are none": a caller that treats it as
        an empty answer would conclude that a busy pool is free."""
        monkeypatch.setattr(
            'agent_isolation.heavy.Path.read_text',
            lambda self, **kwargs: (_ for _ in ()).throw(OSError('nope')),
        )
        assert heavy.flock_claims() is None
        assert heavy.flock_holders() is None
        with pytest.raises(AgentAccountError):
            heavy.prove_the_kernel_has_no_claim([_cfg(tmp_path).state_dir / 'slot-0'], 'be removed')


class TestTheInterruptIsNotAnAnswer:
    """AN INTERRUPT IS NOT AN ANSWER, AND NOT A REFUSAL EITHER.

    `InterruptedError` is an `OSError`, so every `except OSError` in the
    tool would read the operator's Ctrl-C as an ordinary failure: a refusal
    to lock the pool, a refusal to close a slot, a look that could not be
    answered -- or an ordinary ANSWER about a file nobody looked at.

    So every place that touches the kernel asks the interrupt apart from the
    ordinary error, and lets it go on its way: the cleanup is not skipped,
    and the operator's Ctrl-C is not swallowed by a report.
    """

    @staticmethod
    def _slot(tmp_path, mode=0o660):
        """A slot file with the modes the playbook declares."""
        path = tmp_path / 'slot-0'
        path.write_text('', encoding='utf-8')
        path.chmod(mode)
        return path

    def test_two_interrupts_are_both_exceptions(self):
        """EVERY INTERRUPT STAYS AN EXCEPTION.

        Two interrupts may land in one cleanup, and the second one is NOT
        written into the first as a NOTE: a note is prose, and the operator's
        second Ctrl-C has to stay an exception -- one the traceback shows and
        one a caller can catch by its type.
        """
        retirement = heavy.Retirement([])
        first = KeyboardInterrupt('the first interrupt')
        second = InterruptedError(errno.EINTR, 'the second interrupt')
        retirement._remember_the_interrupt(first)
        retirement._remember_the_interrupt(second)

        taken = retirement._take_the_interrupt()

        assert isinstance(taken, BaseException), taken
        assert not getattr(taken, '__notes__', []), 'an interrupt must not become a note'
        chain = []
        current = taken
        while current is not None and current not in chain:
            chain.append(current)
            current = current.__cause__ or current.__context__
        assert first in chain, chain
        assert second in chain, chain

    def test_an_interrupted_budget_is_not_a_missing_budget(self, tmp_path, monkeypatch):
        """THE BUDGET WAS NOT READ, SO IT IS NOT ABSENT.

        The budget that could not be read because the operator's signal landed
        is not a budget that is not there: the two identities would disagree
        about the size of the pool, and the one that reads "there is no
        budget" falls back to a private pool. So the interrupt goes on its
        way, and the question is not answered with a guess.
        """
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=2)
        real_read_text = Path.read_text

        def an_interrupt(self_path, *args, **kwargs):
            if str(self_path) == str(heavy.budget_path(cfg)):
                raise InterruptedError(errno.EINTR, 'the budget could not be read')
            return real_read_text(self_path, *args, **kwargs)

        monkeypatch.setattr(Path, 'read_text', an_interrupt)
        with pytest.raises(InterruptedError):
            heavy.read_budget(cfg)

    def test_an_interrupted_budget_entry_is_not_a_missing_budget(self, tmp_path, monkeypatch):
        """THE BUDGET'S ENTRY WAS NOT LOOKED AT, SO IT IS NOT ABSENT.

        `lstat` on the budget was interrupted, and a budget that could not be
        inspected is a budget the two identities would disagree about -- not
        a budget that is not there.
        """
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=2)
        real_lstat = os.lstat

        def an_interrupt(path, *args, **kwargs):
            if str(path) == str(heavy.budget_path(cfg)):
                raise InterruptedError(errno.EINTR, 'the look was interrupted')
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'lstat', an_interrupt)
        with pytest.raises(InterruptedError):
            heavy.budget_entry(cfg)

    def test_an_interrupted_pool_is_not_an_absent_pool(self, tmp_path, monkeypatch):
        """THE POOL WAS NOT LOOKED AT, SO IT IS NOT ABSENT.

        A pool that cannot be inspected is not a pool that is not there: the
        agent would count against a private pool while the developer counts
        against the shared one, and the two would run unaccounted against a
        budget neither of them was counting.
        """
        cfg = _cfg(tmp_path)
        make_pool(cfg, slots=2)
        real_lstat = os.lstat

        def an_interrupt(path, *args, **kwargs):
            if str(path) == str(heavy.pool_dir(cfg)):
                raise InterruptedError(errno.EINTR, 'the look was interrupted')
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'lstat', an_interrupt)
        with pytest.raises(InterruptedError):
            heavy.pool_entry(cfg)

    def test_the_locks_that_could_not_be_read_are_not_no_locks(self, tmp_path, monkeypatch):
        """THE KERNELS LIST OF LOCKS WAS NOT READ, SO IT IS NOT EMPTY.

        `/proc/locks` could not be read because the operator's signal landed,
        and a reader that treats that as "nobody holds a lock" concludes that
        a busy pool is free. So the interrupt goes on its way.
        """
        real_read_text = Path.read_text

        def an_interrupt(self_path, *args, **kwargs):
            if str(self_path) == '/proc/locks':
                raise InterruptedError(errno.EINTR, 'the list could not be read')
            return real_read_text(self_path, *args, **kwargs)

        monkeypatch.setattr(Path, 'read_text', an_interrupt)
        with pytest.raises(InterruptedError):
            heavy.flock_claims()

    def test_the_start_time_that_could_not_be_read_is_not_an_identity(self, tmp_path, monkeypatch):
        """A START TIME THAT COULD NOT BE READ IS NOT AN IDENTITY.

        The start time is the part of a process's identity the kernel does not
        reuse, and it is what tells our ancestor from a process that took its
        pid. A read that was interrupted is not an identity -- and it is not a
        changed one either.
        """
        real_read_text = Path.read_text

        def an_interrupt(self_path, *args, **kwargs):
            if '/stat' in str(self_path):
                raise InterruptedError(errno.EINTR, 'the identity could not be read')
            return real_read_text(self_path, *args, **kwargs)

        monkeypatch.setattr(Path, 'read_text', an_interrupt)
        with pytest.raises(InterruptedError):
            heavy._starttime(os.getpid())

    def test_an_interrupt_in_the_open_of_the_pool_directory_is_not_a_refusal(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE INTERRUPT GOES ON ITS WAY, AND THE POOL IS NOT LOCKED.

        The open of the pool's directory is the first thing the retirement
        does, and an interrupt that lands there is not "the pool directory
        cannot be locked": the operator's Ctrl-C is not a refusal, and the
        pool is not left locked by a retirement that never went on.
        """
        slot = self._slot(tmp_path)
        real_open = os.open

        def an_interrupt(path, *args, **kwargs):
            if str(path) == str(tmp_path):
                raise InterruptedError(errno.EINTR, 'the open was interrupted')
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr(os, 'open', an_interrupt)
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(InterruptedError):
            heavy.Retirement([slot]).close()
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'

        # THE POOL IS FREE: another retirement takes the lock and goes on.
        monkeypatch.setattr(os, 'open', real_open)
        other = heavy.Retirement([slot])
        other.close()
        try:
            assert stat.S_IMODE(slot.stat().st_mode) == heavy.RETIRED_MODE
        finally:
            other.release()

    def test_an_interrupt_in_the_open_of_a_slot_is_not_a_refusal(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """A SLOT THAT COULD NOT BE OPENED IS NOT A SLOT THAT IS REFUSED.

        The operator's Ctrl-C is not "cannot close this file to new
        participants", and the slot is left exactly as it was: the pool is
        let go of on the way out, and the interrupt goes on its way.
        """
        slot = self._slot(tmp_path)
        real_open = os.open

        def an_interrupt(path, *args, **kwargs):
            if str(path) == str(slot):
                raise InterruptedError(errno.EINTR, 'the open was interrupted')
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr(os, 'open', an_interrupt)
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(InterruptedError):
            heavy.Retirement([slot]).close()
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot must be as it was'

    def test_an_interrupt_in_the_look_at_a_slot_leaves_no_descriptor_open(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """AN INTERRUPTED LOOK LEAVES NO DESCRIPTOR OPEN.

        The file was opened, and the look at it was interrupted: the
        descriptor is ours, so it is closed there and then -- and the
        interrupt goes on its way, instead of being read as "the file could
        not be looked at".
        """
        slot = self._slot(tmp_path)
        real_fstat = os.fstat

        def an_interrupt(number):
            try:
                target = os.readlink(f'/proc/self/fd/{number}')
            except OSError:
                target = ''
            if target == str(slot):
                raise InterruptedError(errno.EINTR, 'the look was interrupted')
            return real_fstat(number)

        monkeypatch.setattr(os, 'fstat', an_interrupt)
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(InterruptedError):
            heavy.Retirement([slot]).close()
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot must be as it was'

    def test_an_interrupt_in_the_preliminary_look_at_a_slot_is_not_a_refusal(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE PRELIMINARY LOOK IS A LOOK, AND AN INTERRUPTED ONE IS NOT AN ANSWER.

        The slot is looked at before it is opened, to see whether it is a
        plain file at all. An interrupt that lands in that look is not
        "this is not a regular file": the operator's Ctrl-C goes on its
        way, and the file is not judged at all.
        """
        slot = self._slot(tmp_path)
        real_lstat = os.lstat

        def an_interrupt(path, *args, **kwargs):
            if str(path) == str(slot):
                raise InterruptedError(errno.EINTR, 'the look was interrupted')
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'lstat', an_interrupt)
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(InterruptedError):
            heavy.Retirement([slot]).close()
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot must be as it was'

    def test_an_interrupt_in_the_change_leaves_the_file_whole(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """AN INTERRUPTED CHANGE IS NOT A CHANGE THAT DID NOT HAPPEN.

        `InterruptedError` is an `OSError`, so without this the change that
        was interrupted would be read as one that PROVABLY did not happen --
        and the file would be left closed to new participants with a record
        that says it was never closed. So the question is asked of the file
        itself, through the descriptor that is still open: the change DID
        happen, the mode goes back through that very descriptor, and the
        record goes back with it.
        """
        slot = self._slot(tmp_path)
        real_fchmod = os.fchmod
        recorded = []
        cancelled = []

        def an_interrupt(number, mode):
            if mode == heavy.RETIRED_MODE:
                real_fchmod(number, mode)
                raise InterruptedError(errno.EINTR, 'the change was interrupted')
            return real_fchmod(number, mode)

        monkeypatch.setattr(os, 'fchmod', an_interrupt)
        retirement = heavy.Retirement(
            [slot],
            on_intent=lambda path, mode, identity, pool, marker: recorded.append(path),
            on_cancelled=lambda path: cancelled.append(path),
        )
        before = len(os.listdir('/proc/self/fd'))
        with pytest.raises(InterruptedError):
            retirement.close()
        assert len(os.listdir('/proc/self/fd')) == before, 'a descriptor was left open'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot must be as it was'
        assert recorded == [slot], 'the intent was not recorded before the change'
        assert cancelled == [slot], 'the record of the intent was not taken back'

    def test_an_interrupt_in_the_mode_that_goes_back_is_not_swallowed(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE INTERRUPT OF THE MODE-BACK IS NOT SWALLOWED BY THE REPORT.

        The mode could not be put back, and the reason was an interrupt: the
        operator's Ctrl-C goes on its way when the cleanup is done -- and
        the mode is NOT put back, which is said, because a mode that was not
        put back is a slot that is still closed to new participants.
        """
        slot = self._slot(tmp_path)
        real_fchmod = os.fchmod

        def an_interrupt(number, mode):
            if mode != heavy.RETIRED_MODE:
                raise InterruptedError(errno.EINTR, 'the change was interrupted')
            return real_fchmod(number, mode)

        retirement = heavy.Retirement([slot])
        retirement.close()
        monkeypatch.setattr(os, 'fchmod', an_interrupt)
        with pytest.raises(InterruptedError):
            retirement.release()
        assert stat.S_IMODE(slot.stat().st_mode) == heavy.RETIRED_MODE, 'the mode was put back'
        assert any('could not be put back' in problem for _, problem in retirement.failures), (
            retirement.failures
        )

    def test_a_look_at_a_slot_descriptor_that_was_interrupted_is_asked_again(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE SLOT'S OWN DESCRIPTOR IS ASKED ABOUT AGAIN.

        The number a handle holds may be another file's by the time the
        release comes, so the file behind it is looked at -- and a look that
        was interrupted is asked again, and the interrupt is kept: the
        operator's Ctrl-C goes on its way when the cleanup is done.
        """
        slot = self._slot(tmp_path)
        real_fstat = os.fstat
        asked = {'n': 0}

        def an_interrupt_once(number):
            try:
                target = os.readlink(f'/proc/self/fd/{number}')
            except OSError:
                target = ''
            if target == str(slot):
                asked['n'] += 1
                if asked['n'] == 2:
                    # THE SECOND LOOK AT THE SLOT'S DESCRIPTOR: the one the
                    # release asks to find out whose number it is.
                    raise InterruptedError(errno.EINTR, 'the look was interrupted')
            return real_fstat(number)

        retirement = heavy.Retirement([slot])
        retirement.close()
        monkeypatch.setattr(os, 'fstat', an_interrupt_once)
        with pytest.raises(InterruptedError):
            retirement.release()
        assert asked['n'] == 3, 'the look at the slot was not asked again'

    def test_an_interrupted_close_of_a_descriptor_is_not_swallowed(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """A CLOSE THAT A SIGNAL INTERRUPTED IS KEPT, AND NOT SWALLOWED.

        The retirement failed, and the cleanup closes the descriptor. A close
        that was interrupted is not a close that happened -- so the number is
        kept -- and the interrupt is kept too: it does not take the place of
        the failure that was on its way, and it is NOT TEXT either: it is
        raised as the failure's cause, so that it stays an exception and
        the operator's Ctrl-C is not swallowed by a report.
        """
        slot = self._slot(tmp_path)
        real_close = os.close
        real_fchmod = os.fchmod
        interrupted = []

        def a_change_that_cannot_be_made(descriptor, mode):
            raise OSError(errno.EACCES, 'the mode could not be changed')

        def a_close_that_is_interrupted(descriptor):
            if not interrupted:
                interrupted.append(descriptor)
                raise InterruptedError(errno.EINTR, 'the close was interrupted')
            return real_close(descriptor)

        monkeypatch.setattr(os, 'fchmod', a_change_that_cannot_be_made)
        monkeypatch.setattr(os, 'close', a_close_that_is_interrupted)
        with pytest.raises(AgentAccountError) as caught:
            heavy.Retirement([slot]).close()
        assert 'cannot close' in str(caught.value), str(caught.value)
        cause = caught.value.__cause__
        assert isinstance(cause, InterruptedError), cause

        # THE KERNEL IS ASKED: a later release lets go of the number when it
        # is still ours, and does not close it when it is not.
        monkeypatch.setattr(os, 'close', real_close)
        monkeypatch.setattr(os, 'fchmod', real_fchmod)

    def test_an_interrupted_look_at_a_slot_is_not_an_answer(self, tmp_path, monkeypatch):
        """A LOOK THAT WAS INTERRUPTED IS NOT AN ANSWER.

        The rule that says "is the file gone" is asked of the kernel, and an
        interrupt that lands in that look is not "the file is there": it is
        the operator's Ctrl-C, and it goes on its way. An answer that nobody
        proved is not an answer at all.
        """
        slot = self._slot(tmp_path)

        def an_interrupt(path, *args, **kwargs):
            raise InterruptedError(errno.EINTR, 'the look was interrupted')

        monkeypatch.setattr(os, 'lstat', an_interrupt)
        with pytest.raises(InterruptedError):
            heavy.where_the_slot_is(slot, None)

    def test_an_interrupted_look_at_the_pool_is_not_an_answer(self, tmp_path, monkeypatch):
        """THE POOL THAT CANNOT BE TOLD APART IS NOT A POOL THAT IS NOT THE POOL.

        The directory that holds the slot is compared with the identity the
        record names. An interrupt that lands in that comparison is not
        "this is not the pool": it is the operator's Ctrl-C, and it goes on
        its way, and the record is kept.
        """
        identity = (os.stat(tmp_path).st_dev, os.stat(tmp_path).st_ino)
        real_stat = os.stat

        def an_interrupt(path, *args, **kwargs):
            if str(path) == str(tmp_path):
                raise InterruptedError(errno.EINTR, 'the look was interrupted')
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'stat', an_interrupt)
        with pytest.raises(InterruptedError):
            heavy.the_directory_is_the_pool(tmp_path, identity)

    def test_an_interrupt_in_the_close_of_a_handle_is_not_an_ordinary_close_failure(
        self, tmp_path, the_kernel_sees_every_process
    ):
        """A CLOSE THAT WAS INTERRUPTED IS NOT AN ORDINARY CLOSE FAILURE.

        `InterruptedError` IS an `OSError`, so a close that was interrupted
        used to be read as a close that failed: the operator's Ctrl-C became
        a report about a file that may be closed, and the interrupt itself
        was gone. So the interrupt is asked apart from the ordinary error,
        the handle STAYS in the list -- a close that was interrupted is not
        a close that happened, and a handle given up on here would leave a
        descriptor open with nobody left to close it -- and the interrupt
        goes on its way when the cleanup is done.
        """
        slot = self._slot(tmp_path)
        retirement = heavy.Retirement([slot])
        retirement.close()
        handle, mode, path, _identity = retirement._files[0]
        descriptor = handle.fileno()

        closer = CloseThatReleasesAndFails(
            descriptor,
            error=InterruptedError(errno.EINTR, 'the close was interrupted'),
            releases=False,
        )
        retirement._files[:] = [(closer.handle(), mode, path, None)]
        try:
            # THE INTERRUPT GOES ON ITS WAY: it is not a report about the
            # file, and it is not swallowed by one either.
            with pytest.raises(InterruptedError):
                retirement.release()

            assert retirement._files, 'the handle was given up on although the close did not happen'
            assert not the_descriptor_is_gone(descriptor), 'the descriptor was closed by the interrupt'
            reported = [problem for _path, problem in retirement.failures]
            assert any('could not be closed' in problem for problem in reported), reported
            assert any('still open' in problem for problem in reported), reported
        finally:
            # THE DESCRIPTOR IS CLOSED BY THE TEST: the fake did not let go
            # of it, and nobody else is left to close it.
            os.close(descriptor)
            with contextlib.suppress(OSError):
                handle.close()

    def test_an_interrupt_in_the_look_and_in_the_close_of_a_slot_both_go_on_their_way(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """TWO INTERRUPTS ARE TWO INTERRUPTS, AND NEITHER OF THEM IS TEXT.

        The look at the slot was interrupted, and the close that follows it
        was interrupted too: a close that was interrupted is not a close
        that happened, so the descriptor MAY still be open. The first
        interrupt used to swallow the second one -- the close was made
        inside a `suppress`, which hides an interrupt as well -- and the
        operator was told nothing. So both of them go on their way, and the
        descriptor that may still be open is said.
        """
        slot = self._slot(tmp_path)
        real_fstat = os.fstat
        real_close = os.close
        seen = []

        def an_interrupt(number):
            try:
                target = os.readlink(f'/proc/self/fd/{number}')
            except OSError:
                target = ''
            if target == str(slot):
                raise InterruptedError(errno.EINTR, 'the look was interrupted')
            return real_fstat(number)

        def this_one(descriptor):
            try:
                target = os.readlink(f'/proc/self/fd/{descriptor}')
            except OSError:
                return False
            if target != str(slot):
                return False
            if descriptor not in seen:
                seen.append(descriptor)
            return True

        monkeypatch.setattr(os, 'fstat', an_interrupt)
        closer = CloseThatReleasesAndFails(
            target=this_one,
            error=InterruptedError(errno.EINTR, 'the close was interrupted'),
            releases=False,
        )
        closer.install(monkeypatch)
        try:
            with pytest.raises(InterruptedError) as caught:
                heavy.Retirement([slot]).close()
            # BOTH INTERRUPTS ARE EXCEPTIONS: the one that landed in the
            # close is raised, and the one that landed in the look is its
            # cause.
            assert isinstance(caught.value.__cause__, InterruptedError), caught.value.__cause__
            assert any('may still be open' in note for note in caught.value.__notes__), (
                caught.value.__notes__
            )
            assert seen, 'the descriptor of the slot was not closed'
        finally:
            # THE DESCRIPTOR MAY STILL BE OPEN: the fake did not let go of
            # it, and nobody else is left to close it.
            monkeypatch.setattr(os, 'close', real_close)
            for number in seen:
                with contextlib.suppress(OSError):
                    os.close(number)

    def test_an_interrupt_in_the_journal_is_not_swallowed_and_the_record_is_kept(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE RECORD IS KEPT, AND THE INTERRUPT GOES ON ITS WAY.

        The change did not happen, so the record of the intent has to go back
        with it. A journal that cannot take the record back KEEPS it -- the
        journal does not know that the file was not closed after all -- and
        an interrupt that lands there is the operator's Ctrl-C: it is not a
        report about the journal, and it is not swallowed by one.
        """
        slot = self._slot(tmp_path)
        cancelled = []

        def a_journal_that_cannot_forget(path):
            cancelled.append(path)
            raise InterruptedError(errno.EINTR, 'the journal was interrupted')

        def a_change_that_cannot_be_made(descriptor, mode):
            raise OSError(errno.EACCES, 'the mode could not be changed')

        monkeypatch.setattr(os, 'fchmod', a_change_that_cannot_be_made)
        retirement = heavy.Retirement([slot], on_cancelled=a_journal_that_cannot_forget)
        with pytest.raises(AgentAccountError) as caught:
            retirement.close()
        assert cancelled, 'the journal was not asked to take the record back'
        # THE INTERRUPT IS NOT TEXT: it is the cause of the failure, so the
        # operator's Ctrl-C stays an exception.
        assert isinstance(caught.value.__cause__, InterruptedError), caught.value.__cause__
        reported = [problem for _path, problem in retirement.failures]
        assert any('the record is kept' in problem for problem in reported), reported

    def test_a_look_at_a_slot_that_is_interrupted_twice_is_not_asked_a_third_time(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE LOOK IS ASKED AGAIN ONCE, AND NOT FOR EVER.

        A look that was interrupted has no side effect, so the kernel is
        asked once more -- and it is asked ONCE: an operator's interrupt has
        to go on its way, and a look that keeps being interrupted is an
        answer that could not be given. So the number is not known to be
        anybody else's, the ownership is KEPT -- a handle given up on here
        would leave a descriptor open with nobody left to close it -- and
        the operator is told.
        """
        slot = self._slot(tmp_path)
        retirement = heavy.Retirement([slot])
        retirement.close()
        handle, _mode, _path, _identity = retirement._files[0]
        descriptor = handle.fileno()
        real_fstat = os.fstat
        asked = []

        def an_interrupt(number):
            try:
                target = os.readlink(f'/proc/self/fd/{number}')
            except OSError:
                target = ''
            if target == str(slot):
                asked.append(number)
                raise InterruptedError(errno.EINTR, 'the look was interrupted')
            return real_fstat(number)

        monkeypatch.setattr(os, 'fstat', an_interrupt)
        with pytest.raises(InterruptedError):
            retirement.release()
        # THE LOOK OF THE MODE-BACK, AND THE LOOK OF THE OWNERSHIP CHECK
        # ASKED ONCE MORE: three looks, and not a fourth.
        assert len(asked) == 3, f'the look was asked {len(asked)} times, and it is asked once more'
        assert retirement._files, 'the handle was given up on although the number was not known'
        reported = [problem for _path, problem in retirement.failures]
        assert any('could not be looked at' in problem for problem in reported), reported
        # THE DESCRIPTOR IS STILL OPEN: nobody closed it, and the
        # retirement still owns it.
        assert not the_descriptor_is_gone(descriptor), 'the descriptor was closed although the look failed'
        monkeypatch.setattr(os, 'fstat', real_fstat)
        retirement.release()
        assert the_descriptor_is_gone(descriptor), 'the descriptor was not let go of by the next release'

    def test_a_look_at_the_pool_that_is_interrupted_twice_keeps_the_lock(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE POOL'S LOCK IS NOT LET GO OF WHEN THE NUMBER CANNOT BE TOLD APART.

        The look at the pool's number was interrupted, and it was interrupted
        again when the kernel was asked once more: so the number is not
        known to be anybody else's -- it may be another file's by now -- and
        it is NOT closed again. The ownership is kept, so that a later
        release asks the kernel again, and the operator is told that the
        lock may still be held.
        """
        slot = self._slot(tmp_path)
        retirement = heavy.Retirement([slot])
        retirement.close()
        handle, _mode, _path, _identity = retirement._files[0]
        real_fstat = os.fstat
        asked = []

        def an_interrupt(number):
            try:
                target = os.readlink(f'/proc/self/fd/{number}')
            except OSError:
                target = ''
            if target == str(tmp_path):
                asked.append(number)
                raise InterruptedError(errno.EINTR, 'the look was interrupted')
            return real_fstat(number)

        monkeypatch.setattr(os, 'fstat', an_interrupt)
        with pytest.raises(InterruptedError):
            retirement.release()
        assert len(asked) == 2, f'the look was asked {len(asked)} times, and it is asked twice'
        assert retirement.still_owns_something, 'the retirement gave up the number it owns'
        reported = [problem for _path, problem in retirement.failures]
        assert any('could not be looked at' in problem for problem in reported), reported
        monkeypatch.setattr(os, 'fstat', real_fstat)
        retirement.release()
        with contextlib.suppress(OSError):
            handle.close()


class TestWhatCannotBeInspected:
    """A descriptor that cannot be inspected is not a descriptor that is gone.

    The scan that proves a pool is free reads `/proc/<pid>/fd`. On a hardened
    host — under an LSM, with `hidepid`, or for a process of another uid —
    `stat` on a descriptor can fail with `EPERM`, and the descriptor it hides
    may be the very one that holds our slot. So the two kinds of failure are
    told apart:

    * `ENOENT` and `ESRCH` are the ordinary races of a live machine — the
      descriptor was closed, the process exited — and the descriptor holds
      nothing NOW, so it is skipped;
    * every other error says "I could not look", and the answer to "is the
      pool free" is then "I cannot be told" — which is a refusal, never a
      green light.

    The unsafe direction is the one that matters: a scan that reports a busy
    pool as free lets the maintenance take a slot away under a participant.
    """

    @staticmethod
    def _slot(tmp_path, mode=0o660):
        """A slot file with the modes the playbook declares."""
        path = tmp_path / 'slot-0'
        path.write_text('', encoding='utf-8')
        path.chmod(mode)
        return path

    @staticmethod
    def _only_these_pids(monkeypatch, *pids):
        """Narrow the kernel's process list to the pids this test names."""
        real_scandir = os.scandir
        wanted = {str(pid) for pid in pids}

        def scandir(path):
            entries = list(real_scandir(path))
            if str(path) == '/proc':
                entries = [entry for entry in entries if entry.name in wanted]
            return iter(entries)

        monkeypatch.setattr(os, 'scandir', scandir)

    @staticmethod
    def _stat_raises(monkeypatch, error, only_these):
        """Make `stat` fail for the paths this test names, and only those.

        The errno is what the tool reads, so it has to be the REAL one:
        `FileNotFoundError('x')` carries no errno at all.
        """
        real_stat = os.stat

        def refusing_stat(path, *args, **kwargs):
            if only_these(str(path)):
                number = errno.ENOENT if error is FileNotFoundError else errno.EACCES
                raise error(number, str(path))
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'stat', refusing_stat)

    def test_a_descriptor_the_kernel_will_not_let_us_stat_is_not_a_gone_descriptor(
        self, tmp_path, monkeypatch
    ):
        """`EPERM` on a descriptor is not evidence that the descriptor holds
        nothing: it may be the one that holds our slot. So the scan cannot
        answer, and a pool that cannot be proven free is not a free pool."""
        slot = self._slot(tmp_path)
        holder = subprocess.Popen([sys.executable, '-c', HOLDS_IT_OPEN, str(slot)])
        try:
            self._only_these_pids(monkeypatch, holder.pid)
            self._stat_raises(monkeypatch, PermissionError, lambda path: '/fd/' in path)
            assert heavy.open_holders([slot]) is None
        finally:
            holder.kill()
            holder.wait()

    def test_a_descriptor_that_is_provably_gone_is_skipped(self, tmp_path, monkeypatch):
        """`ENOENT` is the ordinary race: the descriptor was closed, or the
        process exited. It holds nothing now, so the scan may go on."""
        slot = self._slot(tmp_path)
        holder = subprocess.Popen([sys.executable, '-c', HOLDS_IT_OPEN, str(slot)])
        try:
            self._only_these_pids(monkeypatch, holder.pid)
            self._stat_raises(monkeypatch, FileNotFoundError, lambda path: '/fd/' in path)
            assert heavy.open_holders([slot]) == []
        finally:
            holder.kill()
            holder.wait()

    def test_a_claim_from_a_descriptor_we_cannot_inspect_is_believed(self, tmp_path, monkeypatch):
        """The other half of the same rule: a claim that cannot be dismissed
        is a claim that may be ours, and a claim that may be ours is a
        refusal — not "somebody else's file"."""
        slot = self._slot(tmp_path)
        holder = subprocess.Popen([sys.executable, '-c', HOLDS_IT_OPEN, str(slot)])
        try:
            self._stat_raises(monkeypatch, PermissionError, lambda path: '/fd/' in path)
            target = (slot.stat().st_dev, slot.stat().st_ino)
            assert heavy._holds_one_of(holder.pid, {target}) is None
        finally:
            holder.kill()
            holder.wait()

    def test_a_process_that_is_gone_holds_nothing(self, tmp_path):
        """The disappearance race on the PROCESS side: a pid that has exited
        holds nothing, and its claim in the kernel's table is stale."""
        gone = subprocess.Popen([sys.executable, '-c', 'pass'])
        gone.wait()
        assert heavy._holds_one_of(gone.pid, {(0, 0)}) is False

    def test_a_pool_file_the_kernel_will_not_let_us_stat_makes_the_scan_unanswerable(
        self, tmp_path, monkeypatch
    ):
        """A file this reader may not inspect cannot be proven free of an open
        descriptor either — so the scan answers "I cannot be told"."""
        slot = self._slot(tmp_path)
        self._stat_raises(monkeypatch, PermissionError, lambda path: path == str(slot))
        assert heavy.open_holders([slot]) is None

    def test_a_pool_file_the_kernel_will_not_let_us_stat_is_a_refusal(self, tmp_path, monkeypatch):
        """And the kernel's own half of the proof refuses too, for the same
        reason: a claim on a file that cannot be inspected cannot be ruled
        out."""
        slot = self._slot(tmp_path)
        self._stat_raises(monkeypatch, PermissionError, lambda path: path == str(slot))
        with pytest.raises(AgentAccountError) as caught:
            heavy.prove_the_kernel_has_no_claim([slot], 'be removed')
        assert 'cannot be inspected' in str(caught.value), str(caught.value)


#: A child that opens a file, says so, and keeps it open WITHOUT locking it.
#: It is the participant that opened the slot in the window between the
#: retirement's closing of the file and its proof.
OPENS_AND_SAYS_SO = """
import os, sys, time
handle = open(sys.argv[1], 'r+')
with open(sys.argv[2], 'w') as marker:
    marker.write(str(os.getpid()))
time.sleep(60)
"""


class TestTheRetirementThatIsGivenUp:
    """A retirement that does not happen must leave the pool exactly as it
    found it — at EVERY stage, and after the SECOND file as well as the first.

    The stages are: the file is opened, looked at, closed to new participants,
    read into the retirement's own descriptor, locked, and finally proved to
    be empty. A failure at any of them ends the retirement, and the refusal
    puts the modes back — including the mode of the files that were already
    closed, which is the part that is easy to lose.

    AND ONLY ONE RETIREMENT AT A TIME. Two of them would each record the mode
    they found — the second one finds the mode the first one has already
    closed — and each would put back a mode that is not the file's own.
    """

    @staticmethod
    def _slots(tmp_path, count=2, mode=0o660):
        """Slot files with the modes the playbook declares."""
        paths = []
        for number in range(count):
            path = tmp_path / f'slot-{number}'
            path.write_text('', encoding='utf-8')
            path.chmod(mode)
            paths.append(path)
        return paths

    @staticmethod
    def _fail_on(monkeypatch, name, error, only_the_second):
        """Make one call of one os primitive fail — on the second file only.

        The retirement walks the files one after another, so "the second
        file" is "the second call of this primitive". The pool's own lock is
        taken on the DIRECTORY, and the directory is not one of the files, so
        the lock is not affected.
        """
        real = getattr(os, name)
        seen = []

        def failing(*args, **kwargs):
            seen.append(args[0] if args else None)
            if only_the_second and len(seen) == 2:
                raise error(errno.EACCES, 'the second file')
            return real(*args, **kwargs)

        monkeypatch.setattr(os, name, failing)

    def test_a_failure_on_the_second_slot_puts_the_first_one_back(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """The retirement gave up on the SECOND file: the first one was
        already closed to new participants, and it has to be opened again —
        a pool that lost a slot it never took is a pool nobody can use."""
        slots = self._slots(tmp_path, count=2)
        self._fail_on(monkeypatch, 'fchmod', OSError, only_the_second=True)
        with pytest.raises(AgentAccountError) as caught:
            heavy.Retirement(slots).close()
        assert 'cannot close' in str(caught.value), str(caught.value)
        for slot in slots:
            assert stat.S_IMODE(slot.stat().st_mode) == 0o660, f'{slot} must be as it was'

    @pytest.mark.parametrize('stage', ['open', 'fstat', 'fchmod', 'fdopen'])
    def test_every_stage_puts_every_mode_back(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process, stage
    ):
        """A failure at ANY stage of the closing of the files leaves every
        file's mode as it was.

        The stage that fails on the SECOND file is the interesting one: the
        first file was already closed, and the mode that was put back has to
        be the first file's OWN mode.
        """
        slots = self._slots(tmp_path, count=2)
        self._fail_on(monkeypatch, stage, OSError, only_the_second=True)
        with pytest.raises(AgentAccountError):
            heavy.Retirement(slots).close()
        for slot in slots:
            assert stat.S_IMODE(slot.stat().st_mode) == 0o660, f'{slot} must be as it was'

    def test_a_failure_at_the_proof_puts_every_mode_back(
        self, tmp_path, monkeypatch
    ):
        """The closing succeeded and the PROOF did not: a participant is
        inside the file. The refusal still leaves the pool as it was."""
        slots = self._slots(tmp_path, count=2)
        monkeypatch.setattr(heavy, 'open_holders', lambda paths: [4242])
        with pytest.raises(AgentAccountError) as caught:
            heavy.Retirement(slots).close()
        assert 'still has a pool file open' in str(caught.value), str(caught.value)
        for slot in slots:
            assert stat.S_IMODE(slot.stat().st_mode) == 0o660, f'{slot} must be as it was'

    def test_two_retirements_of_one_pool_cannot_run_at_once(
        self, tmp_path, the_kernel_sees_every_process
    ):
        """ONE RETIREMENT AT A TIME, per pool.

        The second one finds the mode the first one has already closed, and
        would put back a mode that is not the file's own. So it is refused —
        the same way the store refuses a second apply while one is running.
        """
        slots = self._slots(tmp_path, count=2)
        first = heavy.Retirement(slots)
        first.close()
        try:
            with pytest.raises(AgentAccountError) as caught:
                heavy.Retirement(slots).close()
            assert 'already being retired' in str(caught.value), str(caught.value)
        finally:
            first.release()
        # And once the first one is over, the next one may retire the pool.
        second = heavy.Retirement(slots)
        second.close()
        second.release()

    def test_a_participant_that_opens_the_slot_during_the_retirement_is_refused(
        self, tmp_path, monkeypatch
    ):
        """THE WINDOW THE LOCK DOES NOT STOP: a participant opens the slot
        after the retirement closed it and waits for the lock.

        The retirement's own lock is taken, and the participant takes no lock
        at all — so the kernel's lock table says nothing, and only the OPEN
        DESCRIPTORS tell that somebody is inside the file. The retirement
        refuses, and puts the modes back.
        """
        slots = self._slots(tmp_path, count=1)
        marker = tmp_path / 'opened'
        participant = subprocess.Popen([sys.executable, '-c', OPENS_AND_SAYS_SO, str(slots[0]), str(marker)])
        try:
            for _ in range(100):
                if marker.exists():
                    break
                time.sleep(0.05)
            assert marker.exists(), 'the participant never opened the slot'
            TestTheAdmission._only_these_pids(monkeypatch, os.getpid(), participant.pid)
            with pytest.raises(AgentAccountError) as caught:
                heavy.Retirement(slots).close()
            assert 'still has a pool file open' in str(caught.value), str(caught.value)
            assert stat.S_IMODE(slots[0].stat().st_mode) == 0o660, 'the slot must be as it was'
        finally:
            participant.kill()
            participant.wait()


class TestTheProcRaces:
    """THE THREE RACES OF THE /proc INSPECTION, and what each of them answers.

    * a pid is REUSED — the process that held a slot is gone and the pid
      belongs to somebody else now, so the kernel's answer is about a
      different process;
    * a process EXITS while its descriptors are being read — it holds nothing
      NOW, and that is a race, not a refusal;
    * an INODE NUMBER REPEATS — across filesystems, so the inode alone does
      not identify a file, and a holder is only believed when it holds the
      file itself open.
    """

    def test_a_pid_that_changed_hands_is_not_our_reservation(self, tmp_path, monkeypatch):
        """THE PID-REUSE RACE: the kernel names a holder by its pid, and a pid
        is given to another process once the first one is gone.

        The start time is the part of the identity the kernel does not reuse,
        so it is read on BOTH sides of the question — and a claim that
        changed hands is not a claim of ours. The answer is then a proven
        absence: our ancestor is gone, and a process that is gone holds
        nothing.
        """
        cfg = _cfg(tmp_path)
        pool = make_pool(cfg, slots=1)
        inode = os.lstat(pool / 'slot-0').st_ino
        pid = os.getpid()
        monkeypatch.setattr(heavy, 'flock_holders', lambda: [(pid, inode)])
        monkeypatch.setattr(heavy, 'holds_open', lambda pid, path: True)
        calls = {}

        def changing_starttime(number):
            calls[number] = calls.get(number, 0) + 1
            return f'{number}-{calls[number]}'

        monkeypatch.setattr(heavy, '_starttime', changing_starttime)
        assert heavy.reservation_outcome(cfg) == heavy.RESERVATION_ABSENT

    def test_a_pid_that_stayed_is_our_reservation(self, tmp_path, monkeypatch):
        """The other side of the same race: the start time did not change, so
        the pid still names the process the chain walked, and the claim is
        proven."""
        cfg = _cfg(tmp_path)
        pool = make_pool(cfg, slots=1)
        inode = os.lstat(pool / 'slot-0').st_ino
        pid = os.getpid()
        monkeypatch.setattr(heavy, 'flock_holders', lambda: [(pid, inode)])
        monkeypatch.setattr(heavy, 'holds_open', lambda pid, path: True)
        monkeypatch.setattr(heavy, '_starttime', lambda number: f'{number}-1')
        assert heavy.reservation_outcome(cfg) == heavy.RESERVATION_HELD

    def test_a_process_that_exits_during_the_inspection_holds_nothing(self, tmp_path, monkeypatch):
        """THE EXIT RACE: the descriptor was listed and the process exited
        before it was looked at.

        That is a race of a live machine, not an unanswerable question: the
        process holds nothing NOW. So the answer is "no", not "I cannot tell"
        — and a refusal here would refuse every pool on a busy host.
        """
        slot = tmp_path / 'slot-0'
        slot.write_text('', encoding='utf-8')
        real_stat = os.stat
        real_listdir = os.listdir

        def listdir(path):
            if str(path) == '/proc/424242/fd':
                return ['3']
            return real_listdir(path)

        def stat(path, *args, **kwargs):
            if str(path) == '/proc/424242/fd/3':
                raise FileNotFoundError(errno.ENOENT, str(path))
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'listdir', listdir)
        monkeypatch.setattr(os, 'stat', stat)
        assert heavy.holds_open(424242, slot) is False

    def test_a_descriptor_that_cannot_be_inspected_is_not_a_free_file(self, tmp_path, monkeypatch):
        """The other side of the same race: the descriptor cannot be LOOKED
        at. It may be the one that holds our slot, so the answer is "I cannot
        tell" — and the caller believes the claim."""
        slot = tmp_path / 'slot-0'
        slot.write_text('', encoding='utf-8')
        real_stat = os.stat
        real_listdir = os.listdir

        def listdir(path):
            if str(path) == '/proc/424242/fd':
                return ['3']
            return real_listdir(path)

        def stat(path, *args, **kwargs):
            if str(path) == '/proc/424242/fd/3':
                raise PermissionError(errno.EACCES, str(path))
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'listdir', listdir)
        monkeypatch.setattr(os, 'stat', stat)
        assert heavy.holds_open(424242, slot) is None

    def test_the_inode_alone_does_not_identify_the_file(self, tmp_path, monkeypatch):
        """THE INODE-REUSE RACE: an inode number repeats across filesystems,
        so the inode is a FILTER and the (device, inode) pair is the
        identification.

        A holder that holds a file with the same inode number on ANOTHER
        device is not the holder of this file, and it is not believed.
        """
        slot = tmp_path / 'slot-0'
        slot.write_text('', encoding='utf-8')
        handle = open(slot, 'r+')  # noqa: SIM115
        try:
            assert heavy.holds_open(os.getpid(), slot) is True
            real_stat = os.stat

            def elsewhere(path, *args, **kwargs):
                if str(path) == str(slot):
                    info = real_stat(path, *args, **kwargs)
                    return os.stat_result(tuple(info)[:2] + (info.st_dev + 1,) + tuple(info)[3:])
                return real_stat(path, *args, **kwargs)

            monkeypatch.setattr(os, 'stat', elsewhere)
            assert heavy.holds_open(os.getpid(), slot) is False
        finally:
            handle.close()


class TestTheCloseThatFailed:
    """A CLOSE THAT FAILED IS REPORTED, AND IT IS NOT TRIED AGAIN.

    The kernel lets go of a descriptor even when the close reports an error,
    and the number it had may be the number of another file by the time the
    next release comes: closing that number again would close a file that
    has nothing to do with this retirement.

    So the close is tried ONCE, the problem is kept, and every release that
    follows reports it. The error is NOT a proof that the file is still held
    open -- what it may mean is a writeback that failed.

    AND THE POOL'S LOCK IS NOT REPORTED AS HELD AFTER THE DIRECTORY WAS
    CLOSED: the lock is let go of by the closing of the directory, and the
    operator is not sent to a lock that is not there.
    """

    @staticmethod
    def _slots(tmp_path, count=1, mode=0o660):
        """Slot files with the modes the playbook declares."""
        paths = []
        for number in range(count):
            path = tmp_path / f'slot-{number}'
            path.write_text('', encoding='utf-8')
            path.chmod(mode)
            paths.append(path)
        return paths

    def test_a_descriptor_that_cannot_be_closed_is_not_closed_again(
        self, tmp_path, the_kernel_sees_every_process
    ):
        """A CLOSE THAT FAILED IS NOT TRIED AGAIN.

        The descriptor is let go of even when the close reports an error, so
        the number it had is worth another file by the next release. A second
        release that closed it again would close THAT file.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        handle, mode, path, _identity = retirement._files[0]
        descriptor = handle.fileno()

        closer = CloseThatReleasesAndFails(descriptor)
        retirement._files[:] = [(closer.handle(), mode, path, None)]

        first = retirement.release()
        assert any('could not be closed' in problem for _, problem in first), first
        assert the_descriptor_is_gone(descriptor), 'the descriptor was not let go of'

        # A file takes the number of the descriptor that was let go of: the
        # kernel hands out the numbers that are free, lowest first.
        others = []
        for _ in range(64):
            other = os.open(slots[0], os.O_RDONLY)
            others.append(other)
            if other == descriptor:
                break
        assert other == descriptor, 'the file did not take the number of the descriptor'

        try:
            second = retirement.release()
            assert any('could not be closed' in problem for _, problem in second), second
            # THE FILE THAT TOOK THE NUMBER IS STILL OPEN: nothing closed it.
            assert os.fstat(other).st_ino == slots[0].stat().st_ino
        finally:
            for number in others:
                os.close(number)
            # The descriptor was let go of by the close that failed, so the
            # file object has nothing left to close.
            with contextlib.suppress(OSError):
                handle.close()

    def test_a_pool_directory_that_cannot_be_closed_is_reported_by_every_release(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE POOL'S DIRECTORY IS NOT CLOSED AGAIN EITHER.

        The number of the descriptor may be the number of another file by the
        time the next release comes, so the close is tried once, and the
        problem is kept: a pool whose directory may still be open is a pool
        the operator has to look at by hand.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        pool_descriptor = retirement._pool

        closer = CloseThatReleasesAndFails(pool_descriptor).install(monkeypatch)
        first = retirement.release()
        assert any("the pool's directory could not be closed" in problem for _, problem in first), first
        assert the_descriptor_is_gone(pool_descriptor), 'the descriptor was not let go of'

        second = retirement.release()
        assert any("the pool's directory could not be closed" in problem for _, problem in second), second
        assert closer.calls == 1, f'the close of the pool was tried {closer.calls} times'

    def test_a_pool_directory_whose_number_belongs_to_another_file_is_not_closed(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE NUMBER IS LOOKED AT BEFORE THE POOL'S DIRECTORY IS CLOSED.

        The number of the pool's descriptor may be the number of another file
        by the time the release comes, and closing that number again would
        close a file that has nothing to do with this retirement. So the
        directory behind the number is looked at first, and the number is not
        closed when it is not the directory the lock was taken on.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        pool_descriptor = retirement._pool

        # Somebody let go of the number behind our back, and another file
        # took it.
        os.close(pool_descriptor)
        other_path = tmp_path / 'another-file'
        other_path.write_text('another\n', encoding='utf-8')
        other = os.open(other_path, os.O_RDONLY)
        try:
            assert other == pool_descriptor, 'the file did not take the number of the descriptor'

            problems = retirement.release()

            assert any('another file' in problem for _, problem in problems), problems
            assert os.fstat(other).st_ino == other_path.stat().st_ino, 'the file was closed by the release'
        finally:
            os.close(other)

    def test_a_handle_that_was_not_closed_is_still_in_the_list(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE HANDLE IS GIVEN UP ON ONLY WHEN THE CLOSE WAS DONE.

        An interrupt that lands before the close leaves the handle in the
        list: a later release can close it, and no descriptor is left open
        with nobody left to close it.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        handle, _mode, _path, _identity = retirement._files[0]
        descriptor = handle.fileno()
        real = heavy.Retirement._close_the_handle

        def interrupting(self, handle, path, identity, failures):
            raise KeyboardInterrupt('the operator interrupted the run')

        monkeypatch.setattr(heavy.Retirement, '_close_the_handle', interrupting)
        with pytest.raises(KeyboardInterrupt):
            retirement.release()
        monkeypatch.setattr(heavy.Retirement, '_close_the_handle', real)

        assert retirement._files, 'the handle was given up on before the close was tried'
        assert not the_descriptor_is_gone(descriptor), 'the descriptor was closed by the interrupt'

        # A LATER RELEASE CLOSES IT: the list is what remembers it.
        retirement.release()
        assert the_descriptor_is_gone(descriptor), 'the descriptor was not let go of'

    def test_a_close_that_failed_and_a_look_that_failed_keeps_the_handle(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """A CLOSE THAT FAILED AND A LOOK THAT FAILED KEEPS THE OWNERSHIP.

        The close reported an error, and then the kernel would not say whose
        number it is: the answer is neither "gone" nor "another file's", so
        the number is NOT closed again -- it may be another file's by now --
        and the handle stays in the list. A handle given up on here would
        leave a descriptor open with nobody left to close it.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        handle, mode, path, _identity = retirement._files[0]
        descriptor = handle.fileno()

        # The close fails and does NOT let go of the descriptor: the file
        # object says it is still open, and the kernel says nothing.
        closer = CloseThatReleasesAndFails(descriptor, releases=False)
        retirement._files[:] = [(closer.handle(), mode, path, None)]

        real_fstat = os.fstat

        def a_kernel_that_would_not_say(number):
            if number == descriptor and closer.calls:
                raise OSError(errno.EIO, 'the kernel would not say')
            return real_fstat(number)

        monkeypatch.setattr(os, 'fstat', a_kernel_that_would_not_say)
        try:
            problems = retirement.release()
            assert any('may still be open' in problem for _, problem in problems), problems
            assert retirement._files, 'the handle was given up on while the kernel said nothing'
            assert retirement.still_owns_something, 'the retirement says it owns nothing'

            # A LATER RELEASE DOES NOT CLOSE THE NUMBER EITHER: the kernel
            # will not say whose number it is, and it may be another file's
            # by now. What it does is keep the handle in the list, so that a
            # release that CAN establish the ownership closes it.
            before = closer.calls
            retirement.release()
            assert closer.calls == before, 'the number was closed while the kernel said nothing'
            assert retirement._files, 'the handle was given up on while the kernel said nothing'
        finally:
            # The fake did not let go of the descriptor -- that is the whole
            # point of it -- so the file object that owns it closes it.
            with contextlib.suppress(OSError):
                handle.close()

    def test_a_mode_is_not_put_back_on_a_descriptor_that_is_another_file_s_now(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """A MODE IS PUT BACK ONLY ON THE FILE THIS RETIREMENT NAMED.

        The close let go of the number and reported an error, and then the
        kernel would not say whose number it was: the handle stayed in the
        list, and the number was free. ANOTHER file took it -- and it carries
        the mode this retirement set, so a mode put back through that number
        would change a file that has nothing to do with this retirement. So
        the file behind the number is looked at, and the answer is compared
        with the identity the retirement recorded when it opened the file.
        """

        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        handle, mode, path, identity = retirement._files[0]
        descriptor = handle.fileno()

        # The close lets go of the number and reports an error all the same,
        # and the file object does NOT know that its number is gone: only the
        # kernel does, and the file object says so by holding the number
        # still. That is the ONE helper for a close that has to fail.
        closer = CloseThatReleasesAndFails(descriptor)
        retirement._files[:] = [
            (closer.handle(knows_it_is_gone=False), mode, path, identity)
        ]

        real_fstat = os.fstat
        def a_kernel_that_would_not_say(number):
            if number == descriptor and closer.released:
                raise OSError(errno.EIO, 'the kernel would not say')
            return real_fstat(number)

        monkeypatch.setattr(os, 'fstat', a_kernel_that_would_not_say)
        try:
            problems = retirement.release()
            assert any('may still be open' in problem for _, problem in problems), problems
            assert retirement._files, 'the handle was given up on while the kernel said nothing'

            # The file object that owned the descriptor does not know that
            # the number is gone, and it closes it when it goes away -- and
            # the number may be another file's by then. So it is closed here,
            # while the number is still free.
            with contextlib.suppress(OSError):
                handle.close()

            # The kernel is asked again now, and it answers.
            monkeypatch.setattr(os, 'fstat', real_fstat)

            # THE NUMBER IS FREE, AND ANOTHER FILE TAKES IT. The pool's own
            # number was free too, so files are opened until one of them
            # holds the number this retirement is holding.
            fillers = []
            taken = None
            for index in range(10):
                candidate = tmp_path / f'another-file-{index}'
                candidate.write_text('not a slot\n', encoding='utf-8')
                # The file has to stay open while the release runs: it is
                # the file that holds the number.
                opened = open(candidate, 'rb')  # noqa: SIM115
                fillers.append(opened)
                if opened.fileno() == descriptor:
                    taken = (candidate, opened)
                    break
            assert taken is not None, 'the number was not taken by another file'
            other, _opened = taken
            # It carries the mode this retirement set, so a mode put back
            # through that number would change this file.
            other.chmod(heavy.RETIRED_MODE)
            try:
                problems = retirement.release()
                assert any(
                    "another file's" in problem for _, problem in problems
                ), problems
                assert stat.S_IMODE(other.stat().st_mode) == heavy.RETIRED_MODE, (
                    'the mode of another file was put back'
                )
            finally:
                for opened in fillers:
                    opened.close()
        finally:
            monkeypatch.setattr(os, 'fstat', real_fstat)

    def test_a_close_that_was_interrupted_keeps_the_handle_for_the_next_release(
        self, tmp_path, the_kernel_sees_every_process
    ):
        """AN INTERRUPTED CLOSE IS NOT A CLOSE THAT HAPPENED.

        The interrupt landed INSIDE the close, so nobody knows whether the
        descriptor went away. The handle therefore stays in the list -- a
        handle that was given up on here would leave a descriptor open with
        nobody left to close it -- and the kernel is asked again by the next
        release, because the kernel is the only one that knows.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        handle, mode, path, _identity = retirement._files[0]
        descriptor = handle.fileno()

        closer = CloseThatReleasesAndFails(
            descriptor,
            error=KeyboardInterrupt('the operator interrupted the run'),
            releases=False,
            times=1,
        )
        retirement._files[:] = [(closer.handle(), mode, path, None)]
        try:
            with pytest.raises(KeyboardInterrupt):
                retirement.release()

            assert retirement._files, 'the handle was given up on although the close did not happen'
            assert not the_descriptor_is_gone(descriptor), 'the descriptor was closed by the interrupt'

            # THE NEXT RELEASE CLOSES IT: the kernel says the descriptor is
            # still ours, and the close is tried again.
            retirement.release()
            assert the_descriptor_is_gone(descriptor), 'the descriptor was not let go of'
        finally:
            # THE FILE OBJECT IS CLOSED, TOO. The fake closed the descriptor
            # for real, and the file object still holds the number: a file
            # object that goes away later would close that number AGAIN, and
            # the number may be another file's by then.
            with contextlib.suppress(OSError):
                handle.close()

    def test_a_close_that_was_interrupted_after_the_descriptor_went_away_is_not_tried_again(
        self, tmp_path, the_kernel_sees_every_process
    ):
        """THE KERNEL DECIDES WHETHER THE DESCRIPTOR WENT AWAY.

        The close let go of the descriptor and was interrupted all the same.
        The number it had may be the number of another file by the time the
        next release comes, so the next release must not close it again: the
        kernel says the number is not a descriptor any more, and that is the
        answer.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        handle, mode, path, _identity = retirement._files[0]
        descriptor = handle.fileno()

        closer = CloseThatReleasesAndFails(
            descriptor,
            error=KeyboardInterrupt('the operator interrupted the run'),
        )
        retirement._files[:] = [(closer.handle(), mode, path, None)]

        with pytest.raises(KeyboardInterrupt):
            retirement.release()

        assert the_descriptor_is_gone(descriptor), 'the descriptor was not let go of'

        # A file takes the number of the descriptor that was let go of.
        others = []
        for _ in range(64):
            other = os.open(slots[0], os.O_RDONLY)
            others.append(other)
            if other == descriptor:
                break
        assert other == descriptor, 'the file did not take the number of the descriptor'

        try:
            retirement.release()
            assert closer.calls == 1, f'the close was tried {closer.calls} times'
            assert os.fstat(other).st_ino == slots[0].stat().st_ino, 'the file was closed by the release'
        finally:
            for number in others:
                os.close(number)
            # The descriptor was let go of by the close that failed, so the
            # file object has nothing left to close.
            with contextlib.suppress(OSError):
                handle.close()

    def test_a_pool_whose_identity_cannot_be_checked_is_not_given_up(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """A LOOK THAT FAILED IS NOT AN ANSWER.

        The identity of the pool's directory could not be read, so the number
        is not known to be anybody else's: it is not closed, the ownership is
        KEPT -- so that a later release can try again -- and the operator is
        told that the lock may still be held.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        pool_descriptor = retirement._pool
        pool_directory = retirement._pool_directory
        real_fstat = os.fstat

        def failing_fstat(descriptor):
            if descriptor == pool_descriptor:
                raise OSError(errno.EIO, 'Input/output error')
            return real_fstat(descriptor)

        monkeypatch.setattr(os, 'fstat', failing_fstat)
        problems = retirement.release()

        assert any('could not be looked at' in problem for _, problem in problems), problems
        assert retirement._pool == pool_descriptor, 'the descriptor was given up on'
        assert retirement._pool_directory == pool_directory, 'the name of the pool was given up on'
        assert not the_descriptor_is_gone(pool_descriptor), 'the descriptor was closed'

        # A LATER RELEASE CLOSES IT: the ownership was kept.
        monkeypatch.setattr(os, 'fstat', real_fstat)
        retirement.release()
        assert the_descriptor_is_gone(pool_descriptor), 'the descriptor was not let go of'

    def test_a_pool_whose_lock_could_not_be_released_is_not_locked_after_the_close(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE CLOSING OF THE DIRECTORY LETS GO OF THE LOCK.

        The unlock failed, and the close that follows lets go of the
        descriptor -- and the lock with it: the pool is not locked, and
        there is nothing to report about a lock that is not held. The unlock
        that failed IS reported -- a release that swallowed it would look
        exactly like a release that succeeded -- and it says that the pool
        is not locked.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        real_flock = fcntl.flock

        def failing_flock(descriptor, operation):
            if operation & fcntl.LOCK_UN:
                raise OSError(errno.EIO, 'the lock could not be released')
            return real_flock(descriptor, operation)

        monkeypatch.setattr(fcntl, 'flock', failing_flock)
        problems = retirement.release()

        assert any('could not be released explicitly' in problem for _, problem in problems), problems
        assert not any('is still held' in problem for _, problem in problems), problems
        assert any('lets go of it' in problem for _, problem in problems), problems

    def test_a_pool_directory_that_cannot_be_closed_is_closed_anyway(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE DIRECTORY IS CLOSED WHATEVER THE UNLOCK DID.

        A release that gave up on the directory would leave it open, and the
        lock it holds would never be let go of. So the close of the
        directory is in a `finally` around the unlock: the unlock may fail
        in more ways than one, and none of them may keep the directory from
        being closed.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        pool_descriptor = retirement._pool
        real_flock = fcntl.flock

        def failing_flock(descriptor, operation):
            if operation & fcntl.LOCK_UN:
                raise ValueError('the unlock failed in a way nobody expected')
            return real_flock(descriptor, operation)

        monkeypatch.setattr(fcntl, 'flock', failing_flock)
        problems = retirement.release()

        assert any('could not be released explicitly' in problem for _, problem in problems), problems
        assert the_descriptor_is_gone(pool_descriptor), 'the directory was not closed'

    def test_a_pool_directory_is_named_where_the_lock_was_taken(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE DIRECTORY THE LOCK WAS TAKEN ON IS THE ONE THAT IS NAMED.

        The release has to name the directory the lock was taken on -- and
        the paths of the retirement may have changed since, so the
        directory cannot be guessed from them.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        pool_descriptor = retirement._pool
        real_flock = fcntl.flock

        def failing_flock(descriptor, operation):
            if operation & fcntl.LOCK_UN:
                raise OSError(errno.EIO, 'the lock could not be released')
            return real_flock(descriptor, operation)

        monkeypatch.setattr(fcntl, 'flock', failing_flock)
        # The paths of the retirement are gone: the release still names the
        # directory the lock was taken on.
        retirement.paths[:] = []
        problems = retirement.release()

        assert problems, problems
        assert any(directory == tmp_path for directory, _ in problems), problems
        assert the_descriptor_is_gone(pool_descriptor), 'the directory was not closed'

    def test_a_descriptor_that_is_not_open_any_more_is_not_a_problem(
        self, tmp_path, the_kernel_sees_every_process
    ):
        """A DESCRIPTOR THAT IS NOT OPEN ANY MORE IS NOT A PROBLEM.

        `EBADF` says the number is not a descriptor: there is nothing left
        to let go of, and a report would send the operator after a
        descriptor that is not open. The mode could not be put back, and
        THAT is said.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        handle, _mode, _path, _identity = retirement._files[0]
        descriptor = handle.fileno()

        # Somebody else closed the descriptor behind our back.
        os.close(descriptor)

        problems = retirement.release()

        assert not any('could not be closed' in problem for _, problem in problems), problems
        assert any('could not be looked at' in problem for _, problem in problems), problems

        # The descriptor was let go of behind the file object's back, so the
        # file object has nothing left to close: saying so keeps the object
        # from trying again when it goes away.
        with contextlib.suppress(OSError):
            handle.close()

    def test_an_interrupted_release_keeps_what_it_found_and_lets_go_of_the_directory(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """AN INTERRUPT IS NOT SWALLOWED, AND IT LOSES NOTHING.

        The release is interrupted while it lets go of the pool. The
        interrupt goes on its way -- it is not a cleanup failure and it is
        not the tool's to swallow -- but the problems that were found
        before it are kept, and the directory is closed all the same.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        pool_descriptor = retirement._pool
        real_flock = fcntl.flock

        def failing_flock(descriptor, operation):
            if operation & fcntl.LOCK_UN:
                raise KeyboardInterrupt('the operator interrupted the run')
            return real_flock(descriptor, operation)

        monkeypatch.setattr(fcntl, 'flock', failing_flock)
        with pytest.raises(KeyboardInterrupt):
            retirement.release()

        assert the_descriptor_is_gone(pool_descriptor), 'the directory was not closed'

    def test_an_interrupted_release_in_the_loop_lets_go_of_the_file_and_the_pool(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """AN INTERRUPT IN THE LOOP LETS GO OF EVERYTHING.

        The interrupt lands while the slots are being walked -- before the
        pool is touched at all. The file that was being walked is closed
        all the same (it was taken out of the list, so no later release
        could close it), and the pool's directory is closed too, so the
        lock is not held after the interrupt.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        pool_descriptor = retirement._pool
        descriptors = [handle.fileno() for handle, _, _, _ in retirement._files]

        real_fchmod = os.fchmod

        def failing_fchmod(descriptor, mode):
            raise KeyboardInterrupt('the operator interrupted the run')

        monkeypatch.setattr(os, 'fchmod', failing_fchmod)
        with pytest.raises(KeyboardInterrupt):
            retirement.release()
        monkeypatch.setattr(os, 'fchmod', real_fchmod)

        for descriptor in descriptors:
            assert the_descriptor_is_gone(descriptor), 'a slot file was left open'
        assert the_descriptor_is_gone(pool_descriptor), 'the directory was left open'

    def test_a_pool_whose_lock_could_not_be_released_is_not_called_locked(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE POOL IS NOT LOCKED AFTER THE DIRECTORY WAS CLOSED.

        The lock is let go of by the closing of the directory, and the kernel
        lets go of the descriptor even when the close reports an error: the
        unlock failed, and that is said -- but the pool is not locked, and the
        operator is not sent to a lock that is not there.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        pool_descriptor = retirement._pool
        real_flock = fcntl.flock

        def failing_flock(descriptor, operation):
            if operation & fcntl.LOCK_UN:
                raise OSError(errno.EIO, 'the lock could not be released')
            return real_flock(descriptor, operation)

        monkeypatch.setattr(fcntl, 'flock', failing_flock)
        CloseThatReleasesAndFails(pool_descriptor).install(monkeypatch)
        problems = retirement.release()

        assert any('could not be released explicitly' in problem for _, problem in problems), problems
        assert not any('is still held' in problem for _, problem in problems), problems
        assert any('lets go of it' in problem for _, problem in problems), problems
        assert the_descriptor_is_gone(pool_descriptor), 'the directory was not let go of'

    def test_a_slot_that_cannot_be_put_back_and_cannot_be_closed_says_both(
        self, tmp_path, monkeypatch, the_kernel_sees_every_process
    ):
        """THE TWO OBLIGATIONS OF ONE SLOT ARE KEPT APART.

        The mode could not be put back, and the file could not be closed:
        both are said, and neither of them takes the other away.
        """
        slots = self._slots(tmp_path)
        retirement = heavy.Retirement(slots)
        retirement.close()
        handle, mode, path, _identity = retirement._files[0]
        descriptor = handle.fileno()

        def failing(descriptor, mode):
            raise OSError(errno.EACCES, 'the mode could not be put back')

        monkeypatch.setattr(os, 'fchmod', failing)
        closer = CloseThatReleasesAndFails(descriptor)
        retirement._files[:] = [(closer.handle(), mode, path, None)]
        try:
            first = retirement.release()
            assert len(first) == 2, first
            assert any('could not be put back' in problem for _, problem in first), first
            assert any('could not be closed' in problem for _, problem in first), first
            assert the_descriptor_is_gone(descriptor), 'the descriptor was not let go of'
        finally:
            # The descriptor was let go of by the close that failed, so the
            # file object has nothing left to close.
            with contextlib.suppress(OSError):
                handle.close()
