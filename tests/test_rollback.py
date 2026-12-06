"""Rollback removes only what the journal says this run created."""

import fcntl
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import replace

import pytest
from click.testing import CliRunner

from agent_isolation import bootstrap, heavy, rollback, systemd
from agent_isolation.accounts import GroupEntry, PasswdEntry
from agent_isolation.bootstrap import BuiltConfig, Deps
from agent_isolation.cli import cli
from agent_isolation.errors import AgentAccountError
from agent_isolation.heavy import base_dir, pool_dir
from agent_isolation.rollback import Rollback, RollbackFacts, plan_rollback
from agent_isolation.runner import Result
from agent_isolation.state import (
    Observation,
    Ownership,
    State,
    StateStore,
    SudoersRecord,
    TargetRecord,
    record_linger,
    record_removed_group,
    record_rolled_back,
    record_target,
)
from agent_isolation.sudoers_fs import read_the_file_at
from support.builders import AGENT, DEV, SEAM, build_provisioner, build_rollback, claims

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

#: A participant that has OPENED a slot file and is waiting for the lock.
#: MEASURED on the real `heavy`: it opens the slot file to take the `flock`, so
#: a participant that has opened it and not yet locked it is exactly the case a
#: held lock does not stop.
HOLDS_IT_OPEN = """
import sys, time
handle = open(sys.argv[1], 'r+')
time.sleep(60)
"""


def _only_this_process(monkeypatch, *pids):
    """Narrow the kernel's process list to the pids this test names.

    The open-descriptor scan reads `/proc` for EVERY process, and a reader
    that is not root may not look into another user's process — so on an
    ordinary host the scan answers "I could not look" for every unprivileged
    reader, and the tool refuses on it. The tests that measure what the scan
    FINDS need a process list it is allowed to read, so they name the
    processes they care about.
    """
    real_scandir = os.scandir
    wanted = {str(pid) for pid in pids}

    def scandir(path):
        entries = list(real_scandir(path))
        if str(path) == '/proc':
            entries = [entry for entry in entries if entry.name in wanted]
        return _Entries(entries)

    monkeypatch.setattr(os, 'scandir', scandir)


class _Entries:
    """What `os.scandir` returns: an iterator, and a context manager.

    `glob` — which the pool's slot names are found with — uses `scandir` as a
    context manager, so a plain iterator is not enough.
    """

    def __init__(self, entries):
        self._entries = list(entries)

    def __iter__(self):
        return iter(self._entries)

    def __enter__(self):
        return iter(self._entries)

    def __exit__(self, *exc):
        return False


def the_pool_claims(ctx, **what):
    """The record of the pool directories: the device and the inode they carry.

    A directory carries no number, so the journal names it by the two the
    filesystem gives it -- and a rollback removes only the directory it made.
    """
    paths = {'heavy-pool': pool_dir(ctx.cfg), 'heavy-base': base_dir(ctx.cfg)}
    records = {}
    for key, disposition in what.items():
        status = paths[key].lstat()
        records[key] = Ownership(
            key=key, disposition=disposition, device=status.st_dev, inode=status.st_ino
        )
    return records


class TestTheLingeringIsRestored:
    """The manager is put back the way it was before apply.

    `apply` enables the lingering, so `rollback` turns it off — but only
    for an account that had no manager of its own before. A manager that
    pre-existed is not this tool's to stop, and a baseline that was never
    recorded is not one to guess at.
    """

    def _rollback(self, tree, capsys, baseline: str | None):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'adopted'})
        if baseline is not None:
            state = record_linger(state, baseline)
        store.save(state)
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        captured = capsys.readouterr()
        return ctx, captured.out, captured.err

    def test_a_baseline_of_yes_leaves_the_manager_alone(self, tree, capsys):
        """The manager pre-existed: it may be serving other processes of that
        account, and it is not this tool's to stop."""
        ctx, _out, err = self._rollback(tree, capsys, 'yes')
        assert ctx.ansible.variables['agent_linger_baseline'] == 'yes'
        assert 'already lingering before apply' in err, err

    def test_a_baseline_of_no_turns_the_lingering_off(self, tree, capsys):
        ctx, _out, _err = self._rollback(tree, capsys, 'no')
        assert ctx.ansible.variables['agent_linger_baseline'] == 'no'

    def test_an_unknown_baseline_is_not_guessed_at(self, tree, capsys):
        """The state was never recorded, so it is not restored — and the
        rollback says so instead of passing over it in silence."""
        ctx, _out, err = self._rollback(tree, capsys, 'unknown')
        assert ctx.ansible.variables['agent_linger_baseline'] == 'unknown'
        assert 'never recorded' in err, err

    def test_a_record_without_a_baseline_is_not_guessed_at(self, tree, capsys):
        """A record written before the baseline existed says the same thing."""
        ctx, _out, err = self._rollback(tree, capsys, None)
        assert ctx.ansible.variables['agent_linger_baseline'] == 'unknown'
        assert 'never recorded' in err, err

    def test_the_marker_that_is_read_back_is_named(self, tree, capsys):
        """The playbook looks for the marker systemd keeps, and it looks for
        the very path the baseline was read from."""
        ctx, _out, _err = self._rollback(tree, capsys, 'no')
        assert ctx.ansible.variables['agent_linger_marker_path'].endswith(f'/{AGENT}')


class TestAnUnknownLingeringKeepsTheAccount:
    """AN UNKNOWN BASELINE IS NOT A BASELINE.

    A record that never said whether the account lingered cannot be undone:
    turning the lingering off would take away a manager this script did not
    start, and leaving it on may leave a manager running that it did. So the
    rollback refuses to remove the account, keeps the journal, and says what
    has to be restored by hand.

    THE DECISION IS THE PLAN'S. It is a value of `AccountAction`, so the
    playbook is told what to do — the refusal does not happen inside Ansible,
    where it would be a condition nobody can read.
    """

    def _saved(self, tree, owned=None, version=3):
        """A host with a journal that says nothing about the lingering."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(version=version, owned=owned or claims(user='created', group='created')))
        return ctx, store

    def test_the_plan_refuses_to_remove_the_account(self, tree, capsys):
        ctx, store = self._saved(tree)
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.remove_user is False
        assert plan.account.restorable is False
        assert plan.destroy_journal is False

    def test_the_playbook_is_told_not_to_remove_the_account(self, tree, capsys):
        ctx, store = self._saved(tree)
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        capsys.readouterr()
        assert not ctx.ansible.variables['agent_remove_user']
        assert ctx.ansible.variables['agent_linger_baseline'] == 'unknown'

    def test_the_journal_is_kept(self, tree, capsys):
        """Nothing is destroyed until every step could run, and a step that
        could not be run is the journal's own survival."""
        ctx, store = self._saved(tree)
        complete = build_rollback(ctx, store).run()
        err = capsys.readouterr().err
        assert not complete, 'a rollback that cannot restore the account is not complete'
        assert store.exists(), 'the journal was destroyed'
        assert 'was kept' in err, err

    def test_the_message_says_what_to_restore_by_hand(self, tree, capsys):
        ctx, store = self._saved(tree)
        build_rollback(ctx, store).run()
        err = capsys.readouterr().err
        assert 'never recorded' in err, err
        assert 'by hand' in err, err

    def test_the_marker_of_a_lingering_account_is_left_alone(self, tree, capsys, monkeypatch):
        """The marker belongs to systemd, and it is not this tool's to remove
        by hand: the rollback does not touch the file itself."""
        marker_dir = tree.tmp / 'linger'
        marker_dir.mkdir()
        (marker_dir / AGENT).write_text('', encoding='utf-8')
        monkeypatch.setattr(systemd, 'LINGER_DIR', marker_dir)
        ctx, store = self._saved(tree)
        build_rollback(ctx, store).run()
        capsys.readouterr()
        assert (marker_dir / AGENT).exists(), 'the marker was removed'

    def test_a_running_manager_is_not_stopped(self, tree, capsys):
        """A manager this script did not start is not this script's to stop —
        the baseline says nothing about it, so nothing is asked of it."""
        ctx, store = self._saved(tree)
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        capsys.readouterr()
        assert ctx.ansible.variables['agent_linger_baseline'] == 'unknown'

    def test_an_adopted_account_is_a_restore_that_cannot_be_confirmed(self, tree, capsys):
        """The apply enables the lingering for an ADOPTED account too, so an
        unknown baseline is just as much of an unknown there: the journal is
        kept, because nothing can confirm that the account is back."""
        ctx, store = self._saved(tree, owned={'user': 'adopted', 'group': 'adopted'})
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.restorable is False
        assert plan.destroy_journal is False

    def test_a_journal_of_the_old_version_keeps_the_account_too(self, tree, capsys):
        """A journal written before the baseline existed is migrated to
        "unknown" — and the account it created is kept, exactly as it is for
        any other unknown."""
        ctx, store = self._saved(tree, version=2)
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.remove_user is False
        assert plan.destroy_journal is False

    def test_a_baseline_of_no_still_removes_the_account(self, tree, capsys):
        """THE CONTROL: a recorded baseline is a baseline, and the rollback
        behaves as it always did."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(owned=claims(user='created', group='created', **{'own-group': 'created'})), 'no'))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_user']
        assert ctx.ansible.variables['agent_linger_baseline'] == 'no'

    def test_a_baseline_of_yes_still_removes_the_account(self, tree, capsys):
        """The control for the other baseline: the manager pre-existed, so
        only the account is this tool's to remove."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(owned=claims(user='created', group='created', **{'own-group': 'created'})), 'yes'))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_user']
        assert ctx.ansible.variables['agent_linger_baseline'] == 'yes'


class TestTheIdentityIsThePermissionToRemove:
    """A record that cannot be confirmed against the host is not a permission
    to remove anything.

    TWO CASES, and neither of them is a permission: a record that names a
    number the host does not carry is a CONFLICT -- somebody else's account
    stands where this tool's used to be -- and a record that names NO number
    is a record from before this tool kept identities, which cannot be
    confirmed at all. In both cases the resource is left as it is, the
    operator is told, and the journal is KEPT.
    """

    def _a_host_with_a_foreign_account(self, tree):
        """The account on the host carries a uid this tool never reserved."""
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 9999, 9999, '/home/agent', '/bin/bash')
        return ctx

    def test_an_account_that_carries_another_number_is_not_removed(self, tree, capsys):
        ctx = self._a_host_with_a_foreign_account(tree)
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(owned=claims(user='created', group='created')), 'no'))
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.remove_user is False
        assert plan.account.restorable is False
        assert plan.destroy_journal is False

    def test_the_journal_is_kept_and_the_operator_is_told(self, tree, capsys):
        ctx = self._a_host_with_a_foreign_account(tree)
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(owned=claims(user='created', group='created')), 'no'))
        complete = build_rollback(ctx, store).run()
        err = capsys.readouterr().err
        assert not complete, 'a rollback that cannot confirm the account is not complete'
        assert store.exists(), 'the journal was destroyed'
        assert 'was kept' in err, err

    def test_a_record_without_an_identity_is_not_removed(self, tree, capsys):
        """A journal from before this tool kept identities names no number at
        all: it cannot be confirmed, so nothing is removed."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(owned={'user': 'created', 'group': 'created'}), 'no'))
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.remove_user is False
        assert plan.account.restorable is False
        assert plan.destroy_journal is False

    def test_a_group_that_carries_another_number_is_not_removed(self, tree, capsys):
        ctx = tree.context()
        ctx.accounts.groups[SEAM] = GroupEntry(SEAM, 7777, (DEV, AGENT))
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(owned=claims(user='created', group='created')), 'no'))
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.remove_group is False
        assert plan.destroy_journal is False

    def test_a_pool_that_is_not_the_directory_this_tool_made_is_not_removed(self, tree, capsys):
        """A directory carries no number: its identity is the device and the
        inode it holds. A pool that took the name after this tool made one is
        somebody else's, and it is left."""
        ctx = tree.context()
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={
            'heavy-pool': Ownership(key='heavy-pool', disposition='created', device=1, inode=2),
        }))
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.remove_heavy_pool is False
        assert plan.destroy_journal is False


class TestTheAccountTakesItsOwnGroupWithIt:
    """THE ACCOUNT TAKES ITS OWN GROUP WITH IT.

    The private group of the agent IS the account's primary group, and
    `userdel` removes that group together with the account when the host
    allows it -- with the account, and not because the playbook asked for
    it. So the account may only be removed when that group is this tool's
    own: a group this tool did not create is not this tool's to take away,
    and a removal that was allowed by a claim about the ACCOUNT would take
    it anyway.
    """

    def _the_journal_of_an_account_this_tool_made(self, tree, own_group=None, own_gid=None):
        """A journal that says the account is ours, and says what it says
        about the private group."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        owned = claims(user='created', group='created')
        if own_group is not None:
            owned['own-group'] = Ownership(
                key='own-group', disposition=own_group, gid=own_gid
            )
        store.save(record_linger(State(owned=owned), 'no'))
        return ctx, store

    def test_an_account_whose_own_group_is_not_ours_is_kept(self, tree, capsys):
        """THE GROUP PREDATES THE APPLY: the rollback did not make it, so it
        may not take it away -- and the account may not go with it."""
        ctx, store = self._the_journal_of_an_account_this_tool_made(tree, own_group='adopted')
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.remove_user is False
        assert plan.account.restorable is False
        assert any('private group' in note for note in plan.account.notes), plan.account.notes

    def test_an_account_whose_own_group_carries_another_number_is_kept(self, tree, capsys):
        """A CONFLICT: the group on the host carries a number that is not the
        one this tool reserved, so it is somebody else's."""
        ctx, store = self._the_journal_of_an_account_this_tool_made(
            tree, own_group='created', own_gid=4242
        )
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.remove_user is False
        assert plan.account.restorable is False

    def test_an_account_whose_own_group_is_ours_is_removed(self, tree, capsys):
        """THE CONTROL: the private group is ours, with the number the
        journal recorded, so the account goes as it always did."""
        ctx, store = self._the_journal_of_an_account_this_tool_made(
            tree, own_group='created', own_gid=2001
        )
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.remove_user is True
        assert plan.account.restorable is True

    def test_an_account_whose_own_group_is_not_there_is_removed(self, tree, capsys):
        """There is no group to take away, so the account may go."""
        ctx, store = self._the_journal_of_an_account_this_tool_made(tree, own_group='adopted')
        del ctx.accounts.groups[AGENT]
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.remove_user is True

    def test_the_playbook_is_told_not_to_remove_the_account(self, tree, capsys):
        ctx, store = self._the_journal_of_an_account_this_tool_made(tree, own_group='adopted')
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        capsys.readouterr()
        assert not ctx.ansible.variables['agent_remove_user']


class TestRollback:
    def test_nothing_to_roll_back_without_a_record(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        build_rollback(ctx, store).run()
        out = capsys.readouterr().out
        assert 'nothing to roll back' in out, out

    def test_an_adopted_account_is_kept(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        _captured = capsys.readouterr()
        err = _captured.err
        assert 'this script adopted it rather than created it' in err, err
        assert not (ctx.ansible.variables['agent_remove_user'])

    def test_a_created_account_is_removed_through_the_playbook(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(owned=claims(user='created', group='created', **{'own-group': 'created'})), 'no'))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        assert ctx.ansible.variables['agent_remove_user']
        assert ctx.ansible.variables['agent_remove_group']

    def test_the_manager_of_the_account_is_named_so_that_it_can_be_stopped(self, tree, capsys):
        """The manager runs in the unit systemd names after the account's uid,
        and it has to be stopped before the account goes — so the rollback
        tells the playbook which uid it is talking about."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned=claims(user='created', group='created')))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        capsys.readouterr()
        assert ctx.ansible.variables['agent_account_uid'] == ctx.accounts.passwd(AGENT).uid

    def test_a_privileged_group_taken_away_comes_back(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'adopted'})
        state = record_removed_group(state, 'docker', 969, False)
        store.save(state)
        rollback = build_rollback(ctx, store)
        ctx.accounts.groups['docker'] = GroupEntry('docker', 969, ())
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']
        restored = [u for u in updates if 'docker' in (u.get('groups') or [])]
        assert restored, 'a group the account held before apply belongs back'

    def test_the_restored_groups_do_not_name_the_seam_group(self, tree, capsys):
        """Found on a live host, not by any unit test before it.

        Rollback deletes the collaboration group FIRST, so any `groups` list that still names it
        is validated against a group that no longer exists —
        "Group agent-dev does not exist" — and the task aborts before the privileged
        groups come back. `append: false` replaces the list, so the seam must simply
        not be in it.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned=claims(user='adopted', group='created'))
        state = record_removed_group(state, 'docker', 969, False)
        state = record_removed_group(state, 'kvm', 36, False)
        store.save(state)
        ctx.accounts.groups['docker'] = GroupEntry('docker', 969, ())
        ctx.accounts.groups['kvm'] = GroupEntry('kvm', 36, ())
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))

        updates = ctx.ansible.variables['agent_user_updates']
        grouped = [u for u in updates if u.get('groups') is not None]
        assert len(grouped) == 1, 'ONE list, not one per restored group'
        assert SEAM not in grouped[0]['groups'], 'the seam is being deleted in the same run'
        assert {'docker', 'kvm'} == set(grouped[0]['groups'])

    def test_a_restored_group_is_visible_as_a_single_update(self, tree, capsys):
        """Two updates each naming the seam is the exact shape that failed live."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned=claims(user='adopted', group='created'))
        state = record_removed_group(state, 'wheel', 10, False)
        store.save(state)
        ctx.accounts.groups['wheel'] = GroupEntry('wheel', 10, ())
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        out = capsys.readouterr().out
        assert 'returning agent to wheel' in out, out

    def test_a_primary_group_taken_away_comes_back_as_the_primary_group(self, tree, capsys):
        """An adopted account whose PRIMARY gid was `docker` must not come back with
        `docker` in the supplementary list: `usermod -G` cannot restore a primary
        gid, so the boundary would be permanently changed for that account.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'adopted'})
        state = record_removed_group(state, 'docker', 969, True)
        store.save(state)
        ctx.accounts.groups['docker'] = GroupEntry('docker', 969, ())
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        out = capsys.readouterr().out

        updates = ctx.ansible.variables['agent_user_updates']
        assert 'primary_group' in str(updates), 'a primary gid is restored as a primary gid'
        assert any(u.get('primary_group') == 'docker' for u in updates), f'the primary group was not restored: {updates}'
        assert "primary group to docker" in out, out
        # And it is NOT smuggled into the supplementary list.
        for update in updates:
            assert 'docker' not in (update.get('groups') or []), 'a primary gid restored through -G is the wrong facet'

    def test_a_primary_group_whose_gid_is_gone_is_skipped(self, tree, capsys):
        """The gid may have been deleted since apply. Naming a group that no longer
        exists aborts the whole task, taking the restorable groups with it."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'adopted'})
        state = record_removed_group(state, 'vanished', 4242, True)
        store.save(state)
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']
        assert not (any(u.get('primary_group') for u in updates)), 'a group that is gone cannot be restored'

    def test_a_primary_group_recreated_with_same_name_but_different_gid_is_not_restored(self, tree, capsys):
        """A same-named group recreated with a different GID is a different identity.
        Rollback must not silently restore the old name as the primary group."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'adopted'})
        state = record_removed_group(state, 'docker', 969, True)
        store.save(state)
        ctx.accounts.groups['docker'] = GroupEntry('docker', 970, ())  # same name, different GID
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        out = capsys.readouterr().out
        updates = ctx.ansible.variables['agent_user_updates']
        assert not any(u.get('primary_group') == 'docker' for u in updates), updates
        assert 'primary group to docker' not in out, out

    def test_a_primary_group_renamed_but_gid_retained_is_not_restored_by_old_name(self, tree, capsys):
        """If the recorded GID exists only under a different name, the old name cannot
        be restored honestly; rollback must skip it."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'adopted'})
        state = record_removed_group(state, 'docker', 969, True)
        store.save(state)
        # GID 969 exists now, but under a different name.
        ctx.accounts.groups.pop('docker', None)
        ctx.accounts.groups['docker-renamed'] = GroupEntry('docker-renamed', 969, ())
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']
        assert not any(u.get('primary_group') for u in updates), updates

    def test_primary_and_supplementary_restorations_are_both_emitted(self, tree, capsys):
        """One adopted account can have held `docker` as its primary AND `wheel` as
        a supplementary membership; both have to come back, through their own facet."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned=claims(user='adopted', group='created'))
        state = record_removed_group(state, 'docker', 969, True)
        state = record_removed_group(state, 'wheel', 10, False)
        store.save(state)
        ctx.accounts.groups['docker'] = GroupEntry('docker', 969, ())
        ctx.accounts.groups['wheel'] = GroupEntry('wheel', 10, ())
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))

        updates = ctx.ansible.variables['agent_user_updates']
        assert any(u.get('primary_group') == 'docker' for u in updates)
        supplementary = [u for u in updates if u.get('groups') is not None]
        assert len(supplementary) == 1
        assert 'wheel' in supplementary[0]['groups'], supplementary[0]['groups']

    def test_a_primary_group_that_is_still_in_place_costs_no_update(self, tree, capsys):
        """Rollback runs against a host that may not have lost it. Re-declaring an
        unchanged primary group is noise that hides a real change."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned=claims(user='adopted', group='created'))
        store.save(state)
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']
        assert not (any(u.get('primary_group') for u in updates))

    def test_an_adopted_account_is_restored_across_every_recorded_facet(self, tree, capsys):
        """The whole adopted-account case in one run: a primary privileged group, a
        supplementary one, the seam this script added, and a lockable password.

        Each facet is restored through its OWN mechanism — `primary_group`,
        `append: false` groups, `password_lock` — and the pieces the script must NOT
        touch (an unrelated group the owner chose) stay out of every list.
        """
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent L 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        state = State(owned=claims(user='adopted', group='created'), passwd='P')
        state = record_removed_group(state, 'docker', 969, True)   # was the PRIMARY gid
        state = record_removed_group(state, 'wheel', 10, False)    # was supplementary
        store.save(state)

        ctx.accounts.groups['docker'] = GroupEntry('docker', 969, ())
        ctx.accounts.groups['wheel'] = GroupEntry('wheel', 10, ())
        # The agent is in the seam now, and in an unrelated group its owner chose.
        ctx.accounts.groups[SEAM] = GroupEntry(SEAM, 2002, (AGENT,))
        ctx.accounts.groups['audio'] = GroupEntry('audio', 63, (AGENT,))

        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']

        assert any(u.get('primary_group') == 'docker' for u in updates), 'the primary gid was not restored'
        grouped = [u for u in updates if u.get('groups') is not None]
        assert len(grouped) == 1
        assert 'wheel' in grouped[0]['groups'], 'the supplementary group did not come back'
        assert 'audio' in grouped[0]['groups'], 'an unrelated group was dropped'
        assert SEAM not in grouped[0]['groups'], 'the seam is deleted in the same run'
        assert any(u.get('password_lock') is False for u in updates), 'the lock apply added was left in place'
        # And nothing removes the account itself.
        assert not (ctx.ansible.variables['agent_remove_user'])
        # The group this script created IS removed.
        assert ctx.ansible.variables['agent_remove_group']

    def test_the_password_lock_is_undone_for_an_adopted_account(self, tree, capsys):
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent L 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='P'))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        out = capsys.readouterr().out
        assert 'unlocking' in out, out
        assert any(u.get('password_lock') is False for u in ctx.ansible.variables['agent_user_updates'])

    def test_a_worktree_this_script_never_provisioned_is_kept(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted'}))
        rollback = build_rollback(ctx, store)
        rollback.run()
        _captured = capsys.readouterr()
        err = _captured.err
        assert 'never provisioned it' in err, err

    def test_a_recorded_target_that_is_gone_is_noted_not_fatal(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted'})
        state = record_target(state, str(tree.tmp / 'gone'), 'tree', None)
        store.save(state)
        build_rollback(ctx, store).run()
        _captured = capsys.readouterr()
        err = _captured.err
        assert 'no longer exists' in err, err

    def test_a_node_snapshot_is_never_scrubbed(self, tree):
        """A node dump covers the target only, so "absent from the dump" is true for
        every child — including files that had the seam before this script ran."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        rollback = build_rollback(ctx, store)
        rollback._scrub(str(tree.wt), TargetRecord(kind='node', dump='x.acl'))
        assert ctx.runner.executed == [], 'a node record must not scrub anything'

    def test_a_tree_snapshot_scrubs_a_path_created_after_it(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        covered = tree.wt / 'old'
        covered.write_text('x', encoding='utf-8')
        new = tree.wt / 'new'
        new.write_text('y', encoding='utf-8')
        name = store.write_dump(str(tree.wt), f'# file: {tree.wt}\n# file: {covered}\n')
        rollback = build_rollback(ctx, store)
        rollback._scrub(str(tree.wt), TargetRecord(kind='tree', dump=name))
        scrubbed = ' '.join(ctx.runner.commands())
        assert str(new) in scrubbed, scrubbed
        assert str(covered) not in scrubbed, 'a covered path is restored, not scrubbed'

    def test_the_scrub_tolerates_a_path_that_vanished(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        name = store.write_dump(str(tree.wt), f'# file: {tree.wt}\n')
        (tree.wt / 'gone').write_text('x', encoding='utf-8')
        ctx.runner.responses = ((('setfacl',), Result(1, '', 'No such file or directory')),)
        rollback = build_rollback(ctx, store)
        # tolerate=True means a non-zero rc does not abort the rollback.
        rollback._scrub(str(tree.wt), TargetRecord(kind='tree', dump=name))


class TestTheSharedPool:
    """The shared `heavy` pool goes only when the JOURNAL says this tool made it.

    A pool that predates `apply` belongs to the host: an administrator who set
    up the budget for both identities must find it untouched by a rollback of
    the account.
    """

    def test_a_pool_this_tool_created_is_removed(self, tree, capsys, the_kernel_sees_every_process):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'heavy-pool': 'created', 'heavy-base': 'created'}))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        assert ctx.ansible.variables['agent_heavy_remove_pool'] is True
        assert ctx.ansible.variables['agent_heavy_remove_base'] is True
        assert ctx.ansible.variables['agent_heavy_pool'] == str(pool_dir(ctx.cfg))
        assert ctx.ansible.variables['agent_heavy_base'] == str(base_dir(ctx.cfg))

    def test_a_pool_that_predates_apply_is_kept(self, tree, capsys, the_kernel_sees_every_process):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'heavy-pool': 'adopted', 'heavy-base': 'adopted'}))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        assert ctx.ansible.variables['agent_heavy_remove_pool'] is False
        assert ctx.ansible.variables['agent_heavy_remove_base'] is False
        assert ctx.ansible.variables['agent_heavy_base'] == str(base_dir(ctx.cfg)), 'the path is still named: the removal is what is refused'

    def test_a_pool_of_ours_under_a_base_that_is_not_ours_is_removed_alone(self, tree, capsys, the_kernel_sees_every_process):
        """The two directories have separate lifetimes, so they have separate
        ownership records: the base predated `apply`, the pool did not. The pool
        goes; the base stays exactly as it was found."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'heavy-pool': 'created', 'heavy-base': 'adopted'}))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        assert ctx.ansible.variables['agent_heavy_remove_pool'] is True
        assert ctx.ansible.variables['agent_heavy_remove_base'] is False, 'the base is the host\'s own'

    def test_the_pool_alone_is_enough_to_roll_back(self, tree, capsys, the_kernel_sees_every_process):
        """The account is gone and nothing else was recorded — but the pool is
        still this tool's, so the rollback must not answer 'nothing to roll back'."""
        ctx = tree.context()
        ctx.accounts.users.pop(AGENT)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'heavy-pool': 'created'}))
        rollback = build_rollback(ctx, store)
        rollback.run()
        out = capsys.readouterr().out
        assert 'nothing to roll back' not in out, out
        assert ctx.ansible.variables['agent_heavy_remove_pool'] is True

    def test_the_pool_is_removed_before_the_record_is_destroyed(self, tree, capsys, the_kernel_sees_every_process):
        """The record is the last thing to go: a failed removal must leave the
        journal behind, or the next rollback finds nothing to remove."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        # The password baseline is journaled, so the rollback is COMPLETE: a
        # rollback that could not restore the password state keeps the journal
        # on purpose, and this test is about the ORDER of the pool's removal
        # and the record's destruction.
        store.save(record_linger(State(owned={'heavy-pool': 'created'}, passwd='L'), 'yes'))
        rollback = build_rollback(ctx, store)
        seen = []
        inner = ctx.ansible.run

        def watched(variables, check=False):
            seen.append(store.exists())
            inner(variables, check=check)

        ctx.ansible.run = watched
        rollback.run()
        assert seen == [True], 'the record must still be there when the playbook is asked to remove the pool'
        assert not store.exists(), 'and it is gone afterwards'

    def test_a_pool_that_is_in_use_is_not_removed(self, tree, capsys, the_kernel_sees_every_process):
        """Removing a slot file somebody holds does not take the lock away from
        them: their build keeps running against an inode nobody else can open,
        and the next pool with a fresh file of the same name is a second lock
        for one logical slot — which is exactly how a pool oversubscribes.

        So the pool goes only when the KERNEL says no participant holds a slot
        of it, and the answer is read before anything is changed.
        """
        ctx = tree.context()
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        slot = pool / 'slot-0'
        slot.touch()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned=the_pool_claims(ctx, **{'heavy-pool': 'created', 'heavy-base': 'created'})))
        handle = open(slot, 'r+')  # noqa: SIM115
        try:
            fcntl.flock(handle, fcntl.LOCK_EX)
            rollback = build_rollback(ctx, store)
            with pytest.raises(AgentAccountError) as caught:
                rollback.run()
            assert 'in use' in str(caught.value), str(caught.value)
            assert not ctx.ansible.calls, 'nothing was played: the host is untouched'
        finally:
            handle.close()

    def test_a_quiescent_pool_is_removed(self, tree, capsys, the_kernel_sees_every_process):
        """The refusal is about a pool that is IN USE: a pool nobody holds is
        removed as before, and its slot files are locked while the playbook
        removes them, so a participant cannot arrive in the gap."""
        ctx = tree.context()
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        (pool / 'slot-0').touch()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned=the_pool_claims(ctx, **{'heavy-pool': 'created', 'heavy-base': 'created'})))
        rollback = build_rollback(ctx, store)
        rollback.run()
        assert ctx.ansible.variables['agent_heavy_remove_pool'] is True

    def test_the_pool_is_closed_to_new_participants_while_the_playbook_removes_it(
        self, tree, capsys, the_kernel_sees_every_process
    ):
        """The FILE is the admission point, and the removal is one of the two
        operations that need it: a slot only its owner may open is a slot no
        participant can enter, so nobody can open a slot in the gap between
        the check and the removal.

        A lock alone does not do this: a participant that opens the file and
        waits for the lock is exactly the case a lock does not stop.
        """
        ctx = tree.context()
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        (pool / 'slot-0').touch()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned=the_pool_claims(ctx, **{'heavy-pool': 'created', 'heavy-base': 'created'})))
        seen = {}
        inner = ctx.ansible.run

        def watched(variables, check=False):
            seen['mode'] = stat.S_IMODE((pool / 'slot-0').stat().st_mode)
            inner(variables, check=check)

        ctx.ansible.run = watched
        rollback = build_rollback(ctx, store)
        rollback.run()
        assert seen.get('mode') == 0o600, seen

    def test_a_pool_that_cannot_be_proven_free_is_not_removed(
        self, tree, capsys, the_kernel_cannot_see_every_process
    ):
        """A file that cannot be proven free is not a free file, and a pool
        that cannot be proven free is not removed."""
        ctx = tree.context()
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        (pool / 'slot-0').touch()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned=the_pool_claims(ctx, **{'heavy-pool': 'created', 'heavy-base': 'created'})))
        rollback = build_rollback(ctx, store)
        with pytest.raises(AgentAccountError) as caught:
            rollback.run()
        assert 'cannot be proven' in str(caught.value), str(caught.value)
        assert not ctx.ansible.calls, 'nothing was played: the host is untouched'

    def test_a_participant_that_has_opened_a_slot_is_refused_before_anything_changes(
        self, tree, capsys, monkeypatch
    ):
        """A participant that has OPENED a slot and is waiting for the lock is
        not stopped by a lock that is held — so the preflight has to look at
        the open descriptors and not only at the kernel's lock table.

        And the refusal comes BEFORE the first change: the rollback that would
        have removed the pool under that participant is the rollback that must
        not restore a single ACL.
        """
        ctx = tree.context()
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        slot = pool / 'slot-0'
        slot.touch()
        holder = subprocess.Popen([sys.executable, '-c', HOLDS_IT_OPEN, str(slot)])
        try:
            for _ in range(50):
                if heavy.open_holders([slot]):
                    break
                time.sleep(0.1)
            _only_this_process(monkeypatch, holder.pid)
            store = StateStore(tree.tmp / 'state')
            store.save(State(owned=the_pool_claims(ctx, **{'heavy-pool': 'created', 'heavy-base': 'created'})))
            rollback = build_rollback(ctx, store)
            with pytest.raises(AgentAccountError) as caught:
                rollback.run()
            assert 'still has a pool file open' in str(caught.value), str(caught.value)
            assert not ctx.ansible.calls, 'nothing was played: the host is untouched'
            assert not ctx.runner.executed, 'and nothing was changed either'
        finally:
            holder.kill()
            holder.wait()

    def test_a_dry_run_asks_the_same_question_and_changes_nothing(
        self, tree, capsys, monkeypatch
    ):
        """A dry run cannot close the pool to new participants — that would
        change the host it is only reporting about — so it asks the SAME
        question read-only, and it refuses the same pools."""
        ctx = tree.context(dry_run=True)
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        slot = pool / 'slot-0'
        slot.touch()
        holder = subprocess.Popen([sys.executable, '-c', HOLDS_IT_OPEN, str(slot)])
        try:
            for _ in range(50):
                if heavy.open_holders([slot]):
                    break
                time.sleep(0.1)
            _only_this_process(monkeypatch, holder.pid)
            store = StateStore(tree.tmp / 'state')
            store.save(State(owned=the_pool_claims(ctx, **{'heavy-pool': 'created', 'heavy-base': 'created'})))
            rollback = build_rollback(ctx, store)
            with pytest.raises(AgentAccountError) as caught:
                rollback.run()
            assert 'still has a pool file open' in str(caught.value), str(caught.value)
            assert not ctx.ansible.calls, 'nothing was played'
            assert stat.S_IMODE(slot.stat().st_mode) != 0o600, 'and no mode was changed'
        finally:
            holder.kill()
            holder.wait()

    def test_the_pool_is_closed_before_the_first_acl_is_restored(self, tree, capsys, the_kernel_sees_every_process):
        """The preflight IS the retirement, and it happens FIRST: the pool is
        closed to participants before the rollback restores anything, so no
        participant can slip in between the check and the removal."""
        ctx = tree.context()
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        (pool / 'slot-0').touch()
        store = StateStore(tree.tmp / 'state')
        state = State(owned=the_pool_claims(ctx, **{'heavy-pool': 'created', 'heavy-base': 'created'}))
        target = tree.tmp / 'worktree'
        target.mkdir()
        state = record_target(state, str(target), 'tree', None)
        store.save(state)
        seen = {}
        inner = ctx.runner.run

        def watched(*argv, **kwargs):
            seen.setdefault('mode', stat.S_IMODE((pool / 'slot-0').stat().st_mode))
            inner(*argv, **kwargs)

        ctx.runner.run = watched
        rollback = build_rollback(ctx, store)
        rollback.run()
        assert seen.get('mode') == 0o600, seen


class TestThePoolIsTakenOnlyWhenItIsConfirmed:
    """THE POOL IS TAKEN FROM A CONFIRMED CLAIM, NOT FROM A CLAIM ALONE.

    The pool is closed to participants before it is removed, and closing it
    changes the mode of the slot files. So it may only be closed when the
    directory on the host is the one this tool made: a pool that was
    replaced -- by a link to somebody else's directory, or by another
    directory -- is somebody else's, and its slot files are not this tool's
    to change.
    """

    @pytest.mark.parametrize("substitute", ["symlink", "directory"])
    def test_a_pool_that_is_not_the_directory_this_tool_made_is_not_taken(
        self, tree, capsys, the_kernel_sees_every_process, substitute
    ):
        ctx = tree.context()
        pool = pool_dir(ctx.cfg)
        pool.parent.mkdir(parents=True, exist_ok=True)
        pool.mkdir()
        status = pool.lstat()
        claim = Ownership(
            key='heavy-pool', disposition='created', device=status.st_dev, inode=status.st_ino
        )
        foreign = pool.parent / 'elsewhere'
        foreign.mkdir()
        (foreign / 'slot-0').touch()
        (foreign / 'slot-0').chmod(0o640)
        pool.rmdir()
        if substitute == 'symlink':
            pool.symlink_to(foreign)
        else:
            # The directory that took the name is somebody else's.
            foreign.rename(pool)
        slot = pool / 'slot-0'
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(owned={'heavy-pool': claim}), 'no'))
        seen = {}
        inner = ctx.ansible.run

        def watched(variables, check=False):
            # The mode WHILE the playbook runs: the retirement closes the
            # slot files before the removal, and puts them back afterwards.
            seen.setdefault('mode', stat.S_IMODE(slot.stat().st_mode))
            inner(variables, check=check)

        ctx.ansible.run = watched

        build_rollback(ctx, store).run()

        assert seen.get('mode') == 0o640, (
            "the mode of somebody else's slot file was changed"
        )
        assert stat.S_IMODE(slot.stat().st_mode) == 0o640, (
            "the mode of somebody else's slot file was changed"
        )
        assert ctx.ansible.variables['agent_heavy_remove_pool'] is False, (
            "somebody else's pool was removed"
        )


class TestTheRunningAgent:
    """The shared pool must not be taken away under a running agent session.

    A session that was started when the pool existed keeps counting against
    it — and a rollback that removes the pool takes that budget away while the
    session is still running. The developer's builds then count against a
    budget that no longer exists, and the agent's session counts against a
    pool that is gone. Neither side is told.

    So the rollback refuses while the agent's account has running processes,
    with the SAME predicate and the SAME message the provisioning side uses:
    one question ("is this identity busy right now?"), one owner, both sides
    refusing.
    """

    def test_rollback_refuses_while_the_agent_has_running_processes(self, tree):
        ctx = tree.context()
        ctx.accounts.running[2001] = [4321, 4322]
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'heavy-pool': 'created'}))
        with pytest.raises(AgentAccountError) as caught:
            build_rollback(ctx, store).run()
        message = str(caught.value)
        assert 'running processes' in message, message
        assert '4321' in message, 'the message names what is running'

    def test_a_refused_rollback_changes_nothing(self, tree):
        """The refusal happens BEFORE the pool is taken away, so the pool is
        still there, still open, and the journal is still there to roll back
        with."""
        ctx = tree.context()
        ctx.accounts.running[2001] = [4321]
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        (pool / 'slot-0').touch()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'heavy-pool': 'created'}))
        with pytest.raises(AgentAccountError):
            build_rollback(ctx, store).run()
        assert pool.is_dir(), 'the pool must still be there'
        assert (pool / 'slot-0').exists(), 'and its slots must not have been retired'
        assert store.exists(), 'the journal must survive a refused rollback'
        assert not ctx.ansible.calls, 'the playbook must not run for a host that is refused'
        mutations = [
            command
            for command in ctx.runner.commands()
            if command.split(' ')[0] in {'setfacl', 'chown', 'chmod', 'userdel', 'groupdel', 'useradd', 'usermod'}
        ]
        assert not mutations, mutations

    def test_rollback_proceeds_when_the_agent_has_nothing_running(self, tree, capsys):
        """A quiet agent is the normal case: the rollback of an account that
        nobody is using."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'heavy-pool': 'created'}))
        build_rollback(ctx, store).run()
        assert ctx.ansible.calls, 'the playbook ran'


class TestPasswordRollback:
    """Rollback restores the ORIGINAL state, and never unlocks what it did not lock."""

    def _rollback(self, tree, capsys, baseline: str, current: str):
        """Returns (the playbook's account updates, stdout + stderr).

        Both streams: the restoration message is stdout, the `nullok` caution is
        stderr, and a test that looked at one of them would miss half the contract.
        """
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, f'agent {current} 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd=baseline))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        _captured = capsys.readouterr()
        out = _captured.out
        err = _captured.err
        return ctx.ansible.variables['agent_user_updates'], out + err

    def test_a_baseline_of_NP_is_restored_to_empty_not_unlocked(self, tree, capsys):
        """Restoring NP is correct — it is what was there — but it must be loud,
        because the account returns to a state `nullok` treats as a login.

        And it is NOT `password_lock: false`: measured on Fedora 43, `usermod`
        refuses that with "unlocking the user's password would result in a
        passwordless account", because a passwordless `L` carries no hash to restore.
        """
        updates, out = self._rollback(tree, capsys, 'NP', 'L')
        assert any(u.get('password_unlock_to_empty') is True for u in updates), \
            'NP must be restored with an empty password'
        assert not any(u.get('password_lock') is False for u in updates), \
            'password_lock: false cannot restore NP — usermod refuses it'
        assert 'NO password before apply' in out
        assert 'nullok' in out

    def test_the_playbook_restores_empty_without_password_lock(self):
        """The task that does it must exist, and must not go through `user`."""
        playbook = (REPO_ROOT / 'src/agent_isolation/ansible/agent-account.yml').read_text(encoding='utf-8')
        assert 'Restore an account that had no password before apply' in playbook
        assert 'password_unlock_to_empty' in playbook
        # It runs a real command as root, so it must be `command` with an argv list,
        # never `shell` with a string the account name could break out of.
        assert 'ansible.builtin.command:' in playbook
        assert '- usermod' in playbook
        assert '--password ", "' not in playbook, 'the empty password must not be a shell string'

    def test_a_baseline_of_L_is_never_unlocked(self, tree, capsys):
        """The regression: an account locked BEFORE this tool must stay locked."""
        updates, out = self._rollback(tree, capsys, 'L', 'L')
        assert not any(u.get('password_lock') is False for u in updates), \
            'rollback unlocked an account that was locked before apply'
        assert 'unlocking' not in out

    def test_an_already_unlocked_account_is_not_unlocked_again(self, tree, capsys):
        """The account was never locked, so there is nothing to undo — and
        unlocking it again would be a change nobody asked for."""
        updates, _ = self._rollback(tree, capsys, 'P', 'P')
        assert not any(u.get('password_lock') is False for u in updates)

    def test_a_dry_run_plans_the_restore_from_the_journaled_baseline(self, tree, capsys):
        """`rollback --dry-run` runs unprivileged and must not read password state
        the plan does not need: the journal already holds the original baseline."""
        ctx = tree.context(dry_run=True)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='NP'))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        _captured = capsys.readouterr()
        out = _captured.out
        err = _captured.err
        updates = ctx.ansible.variables['agent_user_updates']
        assert any(u.get('password_unlock_to_empty') is True for u in updates), updates
        assert 'passwd' not in ' '.join(ctx.runner.commands()), ctx.runner.commands()
        assert 'dry-run' in (out + err), out + err

    def test_a_dry_run_plans_an_unlock_from_the_journaled_baseline(self, tree, capsys):
        """The usable-password baseline plans the unlock the live run would perform."""
        ctx = tree.context(dry_run=True)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='P'))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        out = capsys.readouterr().out
        updates = ctx.ansible.variables['agent_user_updates']
        assert any(u.get('password_lock') is False for u in updates), updates
        assert 'dry-run' in out, out
        assert 'unlocking' not in out, out

    def test_a_dry_run_over_an_unreadable_sudoers_keeps_the_rule(self, tree, capsys):
        """A rootless dry-run cannot read a root-owned sudoers file, so it cannot plan
        the removal — the full rollback path must keep the rule and say so, not fail."""
        ctx = tree.context(dry_run=True)
        sudoers = pathlib.Path(ctx.cfg.sudoers_path)
        sudoers.write_text('agent ALL=(ALL) ALL\n', encoding='utf-8')
        sudoers.chmod(0o000)
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(owned={'user': 'adopted', 'group': 'adopted', 'sudoers': 'created'}, passwd='L'), 'yes'))
        rollback = build_rollback(ctx, store)
        restorable = rollback.run()
        _captured = capsys.readouterr()
        out = _captured.out
        err = _captured.err
        assert 'cannot read' in (out + err), out + err
        assert sudoers.exists(), 'a rootless dry-run must not remove a sudoers file it cannot read'
        assert restorable, 'a kept rule is not a failed rollback'

    def test_sudoers_changed_after_fact_collection_is_not_removed(self, tree, capsys):
        """Execution must re-read sudoers content before removal; a drift after fact
        collection must not cause deletion of unexpected content."""
        ctx = tree.context()
        sudoers = pathlib.Path(ctx.cfg.sudoers_path)
        sudoers.parent.mkdir(parents=True, exist_ok=True)
        sudoers.write_text('agent ALL=(devel) NOPASSWD: /usr/bin/true\n', encoding='utf-8')
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted', 'sudoers': 'created'}))
        rollback = build_rollback(ctx, store)

        facts = rollback.collect_facts()
        plan = rollback.build_plan(facts)
        sudoers.write_text('agent ALL=(ALL) ALL\n', encoding='utf-8')  # drift after collection

        rollback._execute_sudoers(plan.sudoers)
        _captured = capsys.readouterr()
        out = _captured.out
        err = _captured.err
        assert sudoers.exists(), 'drifted sudoers content must not be removed'
        assert 'not what this script wrote' in (out + err), out + err

    def test_sudoers_unreadable_at_execution_time_is_not_removed(self, tree, capsys):
        """A real rollback must not trust stale collected content if the execution-time
        sudoers read fails with PermissionError."""
        ctx = tree.context()
        sudoers = pathlib.Path(ctx.cfg.sudoers_path)
        sudoers.parent.mkdir(parents=True, exist_ok=True)
        sudoers.write_text('agent ALL=(devel) NOPASSWD: /usr/bin/true\n', encoding='utf-8')
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted', 'sudoers': 'created'}))
        rollback = build_rollback(ctx, store)

        facts = rollback.collect_facts()
        plan = rollback.build_plan(facts)

        # The file becomes unreadable AFTER the facts were collected: the
        # execution reads it again, and it cannot.
        sudoers.chmod(0o000)
        rollback._execute_sudoers(plan.sudoers)
        _captured = capsys.readouterr()
        out = _captured.out
        err = _captured.err
        assert sudoers.exists(), 'unverifiable sudoers content must not be removed'
        assert 'cannot verify its current content' in (out + err), out + err

    def test_a_journal_without_a_password_baseline_is_incomplete_not_guessed(self, tree, capsys):
        """No recorded original means the step cannot be planned or performed
        honestly; the rollback must not guess a baseline and unlock or lock."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}))
        rollback = build_rollback(ctx, store)
        restorable = rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        _captured = capsys.readouterr()
        out = _captured.out
        err = _captured.err
        assert not restorable, 'no baseline means the step cannot be resolved, so the rollback is incomplete'
        assert 'no password baseline' in (out + err), out + err
        updates = ctx.ansible.variables['agent_user_updates']
        assert not any('password' in u for u in updates), updates

    def test_a_rollback_without_a_password_baseline_is_incomplete_and_keeps_the_journal(self, tree, capsys):
        """An unresolvable step is an incomplete rollback: the journal is kept, the
        success line does not print, and the command reports the incompleteness instead
        of announcing a rollback it did not run to its end."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}))
        rollback = build_rollback(ctx, store)
        restorable = rollback.run()
        _captured = capsys.readouterr()
        out = _captured.out
        err = _captured.err
        assert not restorable, 'a rollback that could not restore is not complete'
        assert 'no password baseline' in (out + err), out + err
        assert '=== rolled back' not in out, out
        assert store.exists(), 'an incomplete rollback must keep the journal'

    def test_an_adopted_account_that_disappeared_needs_no_password_baseline(self, tree, capsys):
        """An adopted account deleted after apply has no password state left to
        restore, so the cleanup is complete without a baseline: the journal is not
        retained for a step that no longer applies."""
        ctx = tree.context(agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'adopted'})
        state = record_target(state, str(tree.tmp / 'gone'), 'tree', None)
        store.save(state)
        rollback = build_rollback(ctx, store)
        restorable = rollback.run()
        _captured = capsys.readouterr()
        out = _captured.out
        _err = _captured.err
        assert restorable, 'an account that is already gone needs no password baseline'
        assert '=== rolled back' in out, out
        assert not store.exists(), 'a complete cleanup does not keep the journal'

    def test_a_baseline_of_P_with_a_drifted_state_is_incomplete_not_lost(self, tree, capsys):
        """A password state that is neither the recorded baseline nor the lock this
        tool applied is a drift, not a success: the rollback must retain the journal
        instead of discarding the recovery record."""
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent NP 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='P'))
        rollback = build_rollback(ctx, store)
        restorable = rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        _captured = capsys.readouterr()
        _out = _captured.out
        _err = _captured.err
        assert not restorable, 'a drifted password state cannot be restored, so the rollback is incomplete'
        updates = ctx.ansible.variables['agent_user_updates']
        assert not any('password' in u for u in updates), updates

    def test_a_baseline_of_NP_with_a_drifted_state_is_incomplete_not_lost(self, tree, capsys):
        """Baseline NP with a usable-password state drifted in: the same policy, the
        other direction of the mismatch."""
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent P 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='NP'))
        rollback = build_rollback(ctx, store)
        restorable = rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        _captured = capsys.readouterr()
        _out = _captured.out
        _err = _captured.err
        assert not restorable, 'a drifted password state cannot be restored, so the rollback is incomplete'
        updates = ctx.ansible.variables['agent_user_updates']
        assert not any('password' in u for u in updates), updates


class TestRollbackPlanning:
    """Rollback decisions are a pure value over state and observed facts."""

    def _facts(self, **overrides):
        facts = RollbackFacts(
            has_record=True,
            agent_exists=True,
            agent_home='/home/agent',
            group_exists=True,
            own_group_exists=True,
            supplementary_groups=('agent-dev',),
            dev_supplementary_groups=('agent-dev',),
            group_gid={'agent-dev': 2002, 'agent': 2001, 'docker': 969},
            agent_uid=2001,
            passwd_status='L',
            target_observation={'/a': Observation('present', device=1, inode=2)},
            dump_present={'/a': True},
            sudoers_observation=Observation('present', device=1, inode=3),
            sudoers_content='agent ALL=(devel) NOPASSWD: /usr/bin/true',
            pool_paths=('/var/lib/agent-account/heavy/pool/slot-0',),
        )
        return facts.__class__(**{**facts.__dict__, **overrides})

    def test_plan_rollback_is_pure_and_never_plans_deleting_adopted_resources(self):
        state = record_linger(State(
            owned={'user': 'adopted', 'group': 'adopted', 'own-group': 'adopted', 'sudoers': 'adopted'},
            passwd='P',
            grants=[{'path': '/a', 'entity': 'agent', 'etype': 'user'}],
            targets={'/a': {'kind': 'tree', 'dump': 'a.acl'}},
        ), 'yes')
        before = state.model_copy(deep=True)
        facts = self._facts()

        plan = plan_rollback(
            state,
            facts,
            agent=AGENT,
            group=SEAM,
            dev_name=DEV,
            sudoers_path='/etc/sudoers.d/50-agent-account',
            sudoers_rule='agent ALL=(devel) NOPASSWD: /usr/bin/true',
            heavy_base='/var/lib/agent-account/heavy',
            heavy_pool='/var/lib/agent-account/heavy/pool',
            dry_run=False,
        )

        assert state == before
        assert plan.account.remove_user is False
        assert plan.account.remove_group is False
        assert plan.account.remove_own_group is False
        assert plan.sudoers is not None and plan.sudoers.owned is False
        assert plan.destroy_journal is True

    def test_plan_rollback_plans_created_resources_for_removal(self):
        # A shared directory is told apart by the device and the inode it
        # carries, so the record names them and the host reports them.
        state = record_linger(State(
            owned={
                **claims(user='created', group='created', **{'own-group': 'created'}),
                'heavy-pool': Ownership(key='heavy-pool', disposition='created', device=1, inode=101),
                'heavy-base': Ownership(key='heavy-base', disposition='created', device=1, inode=100),
            },
            passwd='L',
        ), 'no')
        plan = plan_rollback(
            state,
            self._facts(
                sudoers_observation=Observation('absent'),
                heavy_base=Observation('present', device=1, inode=100, directory=True),
                heavy_pool=Observation('present', device=1, inode=101, directory=True),
            ),
            agent=AGENT,
            group=SEAM,
            dev_name=DEV,
            sudoers_path='/etc/sudoers.d/50-agent-account',
            sudoers_rule='rule',
            heavy_base='/var/lib/agent-account/heavy',
            heavy_pool='/var/lib/agent-account/heavy/pool',
            dry_run=False,
        )
        assert plan.account.remove_user is True
        assert plan.account.remove_group is True
        assert plan.account.remove_own_group is True
        assert plan.account.remove_heavy_pool is True
        assert plan.account.remove_heavy_base is True
        assert plan.take_pool is True

    def test_missing_password_baseline_makes_plan_not_restorable(self):
        state = State(owned={'user': 'adopted', 'group': 'adopted'})
        plan = plan_rollback(
            state,
            self._facts(passwd_status='L'),
            agent=AGENT,
            group=SEAM,
            dev_name=DEV,
            sudoers_path='/etc/sudoers.d/50-agent-account',
            sudoers_rule='rule',
            heavy_base='/var/lib/agent-account/heavy',
            heavy_pool='/var/lib/agent-account/heavy/pool',
            dry_run=False,
        )
        assert plan.account.restorable is False
        assert plan.destroy_journal is False
        assert any('no password baseline' in note for note in plan.account.notes)

    def test_rollback_plan_nested_collections_are_immutable(self):
        state = State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='P')
        facts = self._facts(group_gid={'agent-dev': 2002, 'docker': 969})
        plan = plan_rollback(
            state,
            facts,
            agent=AGENT,
            group=SEAM,
            dev_name=DEV,
            sudoers_path='/etc/sudoers.d/50-agent-account',
            sudoers_rule='rule',
            heavy_base='/var/lib/agent-account/heavy',
            heavy_pool='/var/lib/agent-account/heavy/pool',
            dry_run=False,
        )
        with pytest.raises((TypeError, AttributeError)):
            plan.account.user_updates[0].groups.append('wheel')  # type: ignore[union-attr]
        with pytest.raises(TypeError):
            facts.group_gid['docker'] = 1  # type: ignore[index]


class TestRollbackCli:
    """The Click verb maps an incomplete rollback onto a non-zero exit."""

    def _invoke_rollback(self, monkeypatch, ctx, store):
        """The real `agent-account rollback` command, with the host faked at the seams."""
        monkeypatch.setattr(bootstrap, "build_config", lambda *a, **k: BuiltConfig(ctx.cfg, ctx.runner))
        monkeypatch.setattr(bootstrap, "elevate", lambda *a, **k: None)
        monkeypatch.setattr(bootstrap, "store", lambda cfg: store)
        monkeypatch.setattr(bootstrap, "rollback", lambda deps, cfg, runner, st: Rollback(cfg, runner, ctx.accounts, ctx.ansible, st))
        return CliRunner().invoke(cli, ["rollback"], obj=Deps())

    def test_the_rollback_command_exits_0_when_the_rollback_completes(self, tree, capsys, monkeypatch):
        """A rollback that ran to its end is a success through the command."""
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent L 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='P'), 'yes'))
        result = self._invoke_rollback(monkeypatch, ctx, store)
        assert result.exit_code == 0, result.output

    def test_the_rollback_command_exits_nonzero_when_the_rollback_is_incomplete(self, tree, capsys, monkeypatch):
        """An unresolvable step is an incomplete rollback: the command must not report
        success, so it exits non-zero and keeps the journal."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}))
        result = self._invoke_rollback(monkeypatch, ctx, store)
        assert result.exit_code == 1, result.output


class TestTheSudoersFileIsRemovedOnlyWhenItIsOurs:
    """The record names the FILE, so a file that took its place is kept.

    Two files can hold the same rule. The bytes are not proof — the identity
    is: the device and the inode of the file this tool created, the change
    time and the size that say it was not touched since, and the digest that
    says the bytes are the ones that were written.
    """

    def _installed(self, tree, capsys):
        """A host where `apply` installed the rule — and the record of it."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        return ctx, store

    def _rolled_back(self, ctx, store, capsys):
        """The rollback's own decision about the rule, and what it said."""
        rollback = build_rollback(ctx, store)
        facts = rollback.collect_facts()
        plan = rollback.build_plan(facts)
        _result = rollback._execute_sudoers(plan.sudoers)
        return capsys.readouterr().err

    def test_the_rule_this_tool_wrote_is_removed(self, tree, capsys):
        ctx, store = self._installed(tree, capsys)
        self._rolled_back(ctx, store, capsys)
        assert not ctx.cfg.sudoers_path.exists(), 'the rule this tool wrote was kept'

    def test_a_file_that_replaced_ours_is_kept(self, tree, capsys):
        """The very same rule in ANOTHER file: a look-alike is not ours."""
        ctx, store = self._installed(tree, capsys)
        path = ctx.cfg.sudoers_path
        path.unlink()
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        err = self._rolled_back(ctx, store, capsys)
        assert path.exists(), 'the file of somebody else was removed'
        assert 'not the one this script created' in err, err

    def test_an_adopted_file_is_kept(self, tree, capsys):
        """A file this tool did not write is not this tool's to remove."""
        ctx = tree.context()
        path = ctx.cfg.sudoers_path
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'},
                         sudoers=SudoersRecord(ownership='adopted')))
        err = self._rolled_back(ctx, store, capsys)
        assert path.exists(), 'an adopted file was removed'
        assert 'adopted' in err, err

    def test_a_file_that_is_taken_over_before_the_removal_is_kept(self, tree, capsys, monkeypatch):
        """The name is taken over between the check and the removal.

        The removal does not unlink the name where it stands: the file is moved
        onto a name of the tool's own first, and what moved is looked at. So
        the file of somebody else is put back and kept.
        """
        ctx, store = self._installed(tree, capsys)
        path = ctx.cfg.sudoers_path
        real_rename = os.rename
        # The file of somebody else exists before the one it takes over, so
        # the two cannot share an inode: a file that is created after the
        # original is gone can be given the very same inode, and a takeover
        # that keeps the inode is not a takeover the tool can see.
        other = path.parent / 'other'
        other.write_text('somebody else\n', encoding='utf-8')

        def taking_rename(source, destination, *args, **kwargs):
            # Somebody else takes the name between the check and the move.
            os.replace(other, source)
            return real_rename(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'rename', taking_rename)
        err = self._rolled_back(ctx, store, capsys)
        assert path.read_text(encoding='utf-8') == 'somebody else\n', 'the file of somebody else was removed'
        assert 'kept' in err, err

    def test_a_record_that_names_no_file_keeps_it(self, tree, capsys):
        """A record written before this tool kept an identity names no file.

        The claim cannot be confirmed, and a rollback that cannot confirm it
        keeps the file: removing somebody else's rule is worse than leaving
        ours behind.
        """
        ctx = tree.context()
        path = ctx.cfg.sudoers_path
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        store = StateStore(tree.tmp / 'state')
        store.save(State.from_json('{"version": 1, "owned": {"sudoers": "created"}}'))
        err = self._rolled_back(ctx, store, capsys)
        assert path.exists(), 'a file that could not be confirmed was removed'
        assert 'cannot confirm which file it created' in err, err

    def test_a_broken_link_in_the_place_of_our_rule_keeps_the_journal(self, tree, capsys):
        """A LINK THAT POINTS NOWHERE IS AN ENTRY ALL THE SAME.

        The name of the rule is taken by a link whose target is gone: the
        file this tool wrote is not there any more, and the name is not free
        either. The rollback cannot confirm that the rule is gone, so the
        journal is kept -- and the name is not called an absence.
        """
        ctx, store = self._installed(tree, capsys)
        path = ctx.cfg.sudoers_path
        path.unlink()
        path.symlink_to(path.parent / 'nowhere')

        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan(rollback.collect_facts())

        assert plan.sudoers is not None, 'a name that is taken was called an absence'
        assert plan.sudoers_unverified is True, 'the rule was called gone without a proof'
        assert plan.destroy_journal is False

        complete = rollback.run()

        assert not complete, 'a rollback that could not confirm the rule is not complete'
        assert store.exists(), 'the journal was destroyed although the rule was not confirmed gone'


class TestTheCompletionOfARollback:
    """A rollback is over when its record says so -- and the record says so
    BEFORE it is removed.

    A power cut between the end of the rollback and the removal of the
    record can bring the record back. A record that comes back says the
    rollback is over, so the next run removes the leftover and does not undo
    the host a second time.
    """

    def _a_store_with_a_snapshot(self, tree, state):
        store = StateStore(tree.tmp / 'state')
        store.save(state)
        store.write_dump('/a/b', 'getfacl output')
        return store

    def test_a_record_that_says_the_rollback_is_over_does_not_undo_the_host_again(self, tree, capsys):
        ctx = tree.context()
        state = State(owned=claims(user='created', group='created'), restore_required=['/a/b'])
        store = self._a_store_with_a_snapshot(tree, record_rolled_back(state))
        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        captured = capsys.readouterr()
        assert complete, 'the leftover record is removed'
        assert not any('setfacl' in command for command in ctx.runner.commands()), ctx.runner.commands()
        assert not ctx.ansible.calls, 'the host must not be changed a second time'
        assert not store.exists(), 'the leftover record must be gone'
        assert 'the rollback had already completed' in captured.out, captured.out

    def test_a_record_that_could_not_be_removed_keeps_the_rollback_incomplete(self, tree, capsys, monkeypatch):
        ctx = tree.context(agent_exists=False)
        state = State(owned={'user': 'adopted', 'group': 'adopted'}, restore_required=['/a/b'])
        state = record_target(state, '/a/b', 'tree', StateStore.dump_name('/a/b'))
        store = self._a_store_with_a_snapshot(tree, state)
        real = shutil.rmtree

        def refuse(path, *args, **kwargs):
            if pathlib.Path(path) == store.acl_dir:
                raise OSError(13, 'Permission denied')
            return real(path, *args, **kwargs)

        monkeypatch.setattr(shutil, 'rmtree', refuse)
        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        captured = capsys.readouterr()
        assert not complete, 'a rollback whose record could not be removed is not complete'
        assert '=== rolled back' not in captured.out, captured.out
        assert 'could not be removed' in (captured.out + captured.err), captured.out + captured.err
        assert store.exists(), 'the record must stay'
        assert State.from_json(store.path.read_text()).rolled_back, (
            'the record must say the rollback is over: it was written before the removal'
        )


class TestAnUnresolvedResourceIsNotAdopted:
    """An unfinished phase that could not attribute a resource leaves it ALONE.

    An unresolved resource is a THIRD state, and it is not the absence of an
    ownership: the account on the host is one this apply could not attribute
    to itself. A rollback that "restored" it would change somebody else's
    account -- its memberships, its primary group and its password -- so it
    is left as it is, and the journal is kept.
    """

    def _a_host_with_a_foreign_account(self, tree):
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 9999, 8888, str(tree.agent_home), '/bin/bash')
        ctx.accounts.groups[SEAM] = GroupEntry(SEAM, 7777, (DEV, AGENT))
        return ctx

    def _the_journal_of_an_unfinished_phase(self, tree):
        store = StateStore(tree.tmp / 'state')
        store.save(State(pending=[Ownership(key="user", disposition="intended", uid=4242)], restore_required=[]))
        return store

    def test_the_account_is_not_removed(self, tree, capsys):
        ctx = self._a_host_with_a_foreign_account(tree)
        store = self._the_journal_of_an_unfinished_phase(tree)
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.remove_user is False
        assert plan.account.restorable is False
        assert plan.destroy_journal is False
        assert plan.unresolved == ("user",)

    def test_the_memberships_the_primary_group_and_the_password_are_left_alone(self, tree, capsys):
        ctx = self._a_host_with_a_foreign_account(tree)
        store = self._the_journal_of_an_unfinished_phase(tree)
        before = (
            ctx.accounts.passwd(AGENT).uid,
            ctx.accounts.passwd(AGENT).gid,
            tuple(ctx.accounts.groups_of(AGENT)),
        )

        complete = build_rollback(ctx, store).run()

        after = (
            ctx.accounts.passwd(AGENT).uid,
            ctx.accounts.passwd(AGENT).gid,
            tuple(ctx.accounts.groups_of(AGENT)),
        )
        assert not complete, 'a rollback that could not attribute the account is not complete'
        assert after == before, 'the foreign account was changed'
        assert not [update for update in build_rollback(ctx, store).build_plan().account.user_updates
                    if update.name == AGENT], (
            'the rollback planned a change of the memberships, the primary group or the password'
        )
        assert not [command for command in ctx.runner.commands() if command.startswith(('usermod', 'userdel'))], (
            ctx.runner.commands()
        )
        assert store.exists(), 'the journal was destroyed although the phase is not settled'

    def _the_journal_of_an_unfinished_private_group(self, tree):
        """An intent for the account's OWN group that could not be attributed."""
        store = StateStore(tree.tmp / 'state')
        store.save(State(
            pending=[Ownership(key="own-group", disposition="intended", gid=4243)],
            restore_required=[],
        ))
        return store

    def _a_host_with_a_foreign_private_group(self, tree):
        """A group named after the agent, carrying a number this apply never reserved."""
        ctx = self._a_host_with_a_foreign_account(tree)
        ctx.accounts.groups[AGENT] = GroupEntry(AGENT, 7777, (DEV,))
        return ctx

    def test_an_unresolved_private_group_is_not_adopted(self, tree, capsys):
        """THE PRIVATE GROUP IS THE ACCOUNT'S OWN GROUP.

        It is the primary group of the account and the owner of its files,
        so a private group that could not be attributed is a group somebody
        else may own -- and the account that wears it is not touched either:
        its memberships, its primary group and its password stay as they are.
        """
        ctx = self._a_host_with_a_foreign_private_group(tree)
        store = self._the_journal_of_an_unfinished_private_group(tree)

        plan = build_rollback(ctx, store).build_plan()

        assert plan.unresolved == ("own-group",)
        assert plan.account.restorable is False
        assert plan.destroy_journal is False
        assert plan.account.remove_user is False
        assert not [update for update in plan.account.user_updates if update.name == AGENT], (
            'the rollback planned a change of the memberships, the primary group or the password'
        )

    def test_the_account_of_an_unresolved_private_group_is_left_alone(self, tree, capsys):
        """The same thing on the host: nothing about the account is changed."""
        ctx = self._a_host_with_a_foreign_private_group(tree)
        store = self._the_journal_of_an_unfinished_private_group(tree)
        before = (
            ctx.accounts.passwd(AGENT).uid,
            ctx.accounts.passwd(AGENT).gid,
            tuple(ctx.accounts.groups_of(AGENT)),
        )

        complete = build_rollback(ctx, store).run()

        after = (
            ctx.accounts.passwd(AGENT).uid,
            ctx.accounts.passwd(AGENT).gid,
            tuple(ctx.accounts.groups_of(AGENT)),
        )
        assert not complete, 'a rollback that could not attribute the private group is not complete'
        assert after == before, 'the account that wears the foreign group was changed'
        assert not [command for command in ctx.runner.commands() if command.startswith(('usermod', 'userdel'))], (
            ctx.runner.commands()
        )
        assert store.exists(), 'the journal was destroyed although the phase is not settled'


class TestAnUnresolvedResourceIsNotRemoved:
    """AN UNRESOLVED RESOURCE IS AUTHORITATIVE: it says the host is not ours.

    The account this apply created may carry the number this apply reserved,
    and it may still not be removed: the private group it wears could not be
    attributed to this apply, and `userdel --remove` takes that group away
    with the account -- a group that belongs to somebody else.
    """

    def _a_host_with_our_own_account(self, tree):
        """The account on the host carries the number this apply reserved."""
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 4242, 8888, str(tree.agent_home), '/bin/bash')
        return ctx

    def _a_host_with_a_foreign_account(self, tree):
        """The account on the host carries a number this apply never reserved."""
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 9999, 8888, str(tree.agent_home), '/bin/bash')
        return ctx

    def _a_host_with_a_foreign_private_group(self, tree):
        """A group named after the agent, carrying a number this apply never reserved."""
        ctx = self._a_host_with_our_own_account(tree)
        ctx.accounts.groups[AGENT] = GroupEntry(AGENT, 7777, (DEV,))
        return ctx

    def test_the_account_of_an_unresolved_private_group_is_not_removed(self, tree, capsys):
        """THE CLAIM IS NOT THE PERMISSION: THE INTENT IS.

        The account carries the uid this apply reserved, so the claim about
        it is confirmed -- and the private group it wears could not be
        attributed to this apply at all. The account stays: `userdel --remove`
        would take that group away with it, and the group is not ours.
        """
        ctx = self._a_host_with_a_foreign_private_group(tree)
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(
            owned={'user': Ownership(key='user', disposition='created', uid=4242)},
            pending=[Ownership(key='own-group', disposition='intended', gid=4243)],
            restore_required=[],
        ), 'no'))

        complete = build_rollback(ctx, store).run()

        assert not complete, 'a rollback that could not attribute a resource is not complete'
        assert ctx.ansible.variables['agent_remove_user'] is False, (
            'the account was removed although the private group it wears is not ours'
        )
        assert ctx.ansible.variables['agent_remove_own_group'] is False, (
            'the private group was removed although it could not be attributed'
        )
        assert store.exists(), 'the journal was destroyed although a resource stayed unresolved'

    def test_an_unresolved_intent_keeps_the_account_the_claim_names(self, tree, capsys):
        """A STICKY CLAIM AND AN UNSETTLED INTENT: the account stays.

        The journal still claims the account, and the phase that was going to
        create it could not attribute it to this apply -- so the account on
        the host is not this tool's to remove.
        """
        ctx = self._a_host_with_our_own_account(tree)
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(
            owned={'user': Ownership(key='user', disposition='created', uid=4242)},
            pending=[Ownership(key='user', disposition='intended', uid=4242)],
            restore_required=[],
        ), 'no'))

        plan = build_rollback(ctx, store).build_plan()

        assert plan.unresolved == ('user',)
        assert plan.account.remove_user is False, (
            'the account was removed although the phase that created it is unresolved'
        )

    def test_the_collaboration_group_of_a_confirmed_claim_goes_all_the_same(self, tree, capsys):
        """THE INTENT SPEAKS ABOUT THE ACCOUNT, NOT ABOUT THE GROUP.

        The collaboration group is this tool's and the host still carries the
        number it reserved, so it goes -- and the account the intent could
        not attribute stays.
        """
        ctx = self._a_host_with_a_foreign_account(tree)
        ctx.accounts.groups[SEAM] = GroupEntry(SEAM, 4243, (DEV, AGENT))
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(
            owned={'group': Ownership(key='group', disposition='created', gid=4243)},
            pending=[Ownership(key='user', disposition='intended', uid=4242)],
            restore_required=[],
        ), 'no'))

        plan = build_rollback(ctx, store).build_plan()

        assert plan.account.remove_group is True, 'the group is ours and the host confirms it'
        assert plan.account.remove_user is False

    def test_the_collaboration_group_goes_while_the_account_with_a_foreign_private_group_stays(self, tree):
        """THE COLLABORATION GROUP IS NOT PART OF THE ACCOUNT.

        The private group could not be attributed to this apply, so the
        account that wears it stays. The collaboration group is a resource of
        its own: this apply created it and the host confirms it -- so it
        goes, and a shared group left behind is the very thing the rollback
        is there to undo.
        """
        ctx = self._a_host_with_a_foreign_private_group(tree)
        ctx.accounts.groups[SEAM] = GroupEntry(SEAM, 4243, (DEV, AGENT))
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(
            owned={'group': Ownership(key='group', disposition='created', gid=4243)},
            pending=[Ownership(key='own-group', disposition='intended', gid=4243)],
            restore_required=[],
        ), 'no'))

        plan = build_rollback(ctx, store).build_plan()

        assert plan.unresolved == ('own-group',)
        assert plan.account.remove_user is False, 'the account wears a group that is not ours'
        assert plan.account.remove_own_group is False
        assert plan.account.remove_group is True, (
            'the collaboration group is a resource of its own and it goes'
        )
        assert any(f'the {SEAM} group goes' in note for note in plan.account.notes), plan.account.notes

    def test_the_private_group_of_an_account_that_is_not_ours_is_not_removed(self, tree):
        """THE GROUP THE ACCOUNT WEARS BELONGS TO THE ACCOUNT.

        The account on the host carries a number this apply never reserved,
        and the phase that was going to create it could not attribute it: the
        account is not this tool's. The private group carries the number this
        apply reserved, so the group IS this tool's -- and it is also the
        group of an account that is not ours, and the account is a member of
        it. So the group stays, the account keeps its membership of it, and
        the operator is told why.
        """
        ctx = self._a_host_with_a_foreign_account(tree)
        ctx.accounts.groups[AGENT] = GroupEntry(AGENT, 4243, (DEV, AGENT))
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(
            owned={'own-group': Ownership(key='own-group', disposition='created', gid=4243)},
            pending=[Ownership(key='user', disposition='intended', uid=4242)],
            restore_required=[],
        ), 'no'))

        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()

        assert plan.unresolved == ('user',)
        assert plan.account.remove_user is False
        assert plan.account.remove_own_group is False, (
            'the private group was taken from an account that is not this tool\'s'
        )
        assert not [update for update in plan.account.user_updates if update.name == AGENT], (
            'the memberships of a foreign account were changed'
        )
        assert any(f'kept the private group {AGENT}' in note for note in plan.account.notes), (
            plan.account.notes
        )

        complete = rollback.run()

        assert not complete, 'a rollback that could not attribute a resource is not complete'
        assert ctx.ansible.variables['agent_remove_user'] is False
        assert ctx.ansible.variables['agent_remove_own_group'] is False, (
            'the private group was removed although the account that wears it is not ours'
        )
        assert store.exists(), 'the journal was destroyed although a resource stayed unresolved'


class TestTheRollbackWritesWhatItConfirmed:
    """THE ROLLBACK WRITES THE IDENTITY IT CONFIRMED.

    An apply that refuses writes nothing at all -- not the host, and not the
    journal. A rollback is different: the identity it confirmed against the
    host is what allows it to remove the resource, and that claim belongs in
    the journal. So it writes the partial settlement: the account it
    confirmed is claimed, and the resource it could not attribute stays an
    intent.
    """

    def _the_journal_of_a_phase_with_a_pool(self, tree):
        store = StateStore(tree.tmp / 'state')
        store.save(State(
            pending=[
                Ownership(key='user', disposition='intended', uid=4242),
                Ownership(key='own-group', disposition='intended', gid=2001),
                Ownership(key='heavy-pool', disposition='intended'),
            ],
            linger='no',
            restore_required=[],
        ))
        return store

    def _a_host_with_our_own_account(self, tree):
        """The account on the host carries the number this apply reserved."""
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 4242, 8888, str(tree.agent_home), '/bin/bash')
        return ctx

    def test_the_journal_claims_the_account_the_rollback_confirmed(self, tree):
        ctx = self._a_host_with_our_own_account(tree)
        store = self._the_journal_of_a_phase_with_a_pool(tree)
        pool_dir(ctx.cfg).mkdir(parents=True)

        complete = build_rollback(ctx, store).run()

        assert not complete, 'a rollback that could not attribute the pool is not complete'
        record = store.load()
        claim = record.ownership('user')
        assert claim.disposition == 'created', record.owned
        assert claim.uid == 4242, record.owned
        assert [resource.key for resource in record.pending] == ['heavy-pool'], (
            'the pool that could not be attributed was settled anyway'
        )
        assert store.exists(), 'the journal was destroyed although a resource stayed unresolved'

    def test_the_account_it_confirmed_is_taken_back(self, tree):
        """The claim is not a piece of bookkeeping: it is the permission."""
        ctx = self._a_host_with_our_own_account(tree)
        store = self._the_journal_of_a_phase_with_a_pool(tree)
        pool_dir(ctx.cfg).mkdir(parents=True)

        build_rollback(ctx, store).run()

        calls = [call for call in ctx.ansible.calls if 'agent_remove_user' in call['variables']]
        assert calls, ctx.ansible.calls
        assert calls[-1]['variables']['agent_remove_user'] is True, (
            'the account the rollback confirmed was not taken back'
        )


class TestTheObservationThePlannerReads:
    """An unknown is never an absence, in the planner either.

    The shared directories are told apart by the device and the inode they
    carry, and those are read from the host. A host that cannot be asked
    leaves the question UNANSWERED, and an unanswered question is not a
    permission to remove anything.
    """

    def _the_journal_of_a_made_pool(self, tree):
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={"heavy-pool": Ownership(key="heavy-pool", disposition="created", device=1, inode=2)}))
        return store

    def test_a_shared_directory_that_could_not_be_checked_is_not_removed(self, tree, capsys):
        ctx = tree.context()
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        store = self._the_journal_of_a_made_pool(tree)
        facts = replace(build_rollback(ctx, store).collect_facts(), heavy_pool=Observation("unknown"))
        plan = build_rollback(ctx, store).build_plan(facts)
        assert plan.account.remove_heavy_pool is False
        assert plan.account.restorable is False
        assert plan.destroy_journal is False

    @pytest.mark.parametrize("substitute", ["file", "symlink"])
    def test_a_pool_that_is_not_the_directory_this_tool_made_is_not_removed(self, tree, capsys, substitute):
        ctx = tree.context()
        pool = pool_dir(ctx.cfg)
        pool.parent.mkdir(parents=True, exist_ok=True)
        if substitute == "file":
            pool.write_text("somebody else's file", encoding="utf-8")
        else:
            target = pool.parent / "elsewhere"
            target.mkdir()
            pool.symlink_to(target)
        store = self._the_journal_of_a_made_pool(tree)

        plan = build_rollback(ctx, store).build_plan()

        assert plan.account.remove_heavy_pool is False
        assert plan.destroy_journal is False
        assert pool.exists(), "somebody else's path was removed"


class TestTheHostThatCouldNotBeAsked:
    """A target or the sudoers file the host would not answer about is left as it is.

    UNKNOWN IS NEVER ABSENT: a path nobody could look at is a path nobody saw.
    So the rollback leaves it alone, keeps the journal -- the snapshot and the
    rule may still be there, and a later rollback may put them back -- and says
    the rollback is incomplete.
    """

    def _a_journal_with_a_target(self, tree, target):
        store = StateStore(tree.tmp / 'state')
        store.save(State(
            owned={'user': 'adopted'},
            targets={str(target): {'kind': 'tree', 'dump': None}},
            restore_required=[str(target)],
        ))
        return store

    def _the_host_answers_for(self, monkeypatch, path, answer):
        """The host cannot be asked about ONE path, and answers for the rest.

        A tree is observed as a directory and a node as a path, so BOTH seams
        are closed for the path the host refuses to answer about.
        """
        real_path = rollback.observe_a_path
        real_directory = rollback.observe_a_directory

        def observed_path(the_path):
            if str(the_path) == str(path):
                return answer
            return real_path(the_path)

        def observed_directory(the_path):
            if str(the_path) == str(path):
                return answer
            return real_directory(the_path)

        monkeypatch.setattr(rollback, 'observe_a_path', observed_path)
        monkeypatch.setattr(rollback, 'observe_a_directory', observed_directory)

    def test_a_target_the_host_would_not_answer_about_is_not_an_absence(self, tree):
        ctx = tree.context()
        store = self._a_journal_with_a_target(tree, '/a')
        facts = replace(
            build_rollback(ctx, store).collect_facts(),
            target_observation={'/a': Observation('unknown')},
        )

        plan = build_rollback(ctx, store).build_plan(facts)

        assert plan.targets[0].path_observation.unknown
        assert plan.inspection_failed is True
        assert plan.destroy_journal is False

    def test_the_target_the_host_would_not_answer_about_is_left_as_it_is(self, tree, capsys, monkeypatch):
        ctx = tree.context()
        target = tree.tmp / 'target'
        target.mkdir()
        store = self._a_journal_with_a_target(tree, target)
        self._the_host_answers_for(monkeypatch, target, Observation('unknown'))

        complete = build_rollback(ctx, store).run()

        assert not complete, 'a rollback that could not ask the host is not complete'
        assert store.exists(), 'the journal was destroyed although the host could not be asked'
        assert not [command for command in ctx.runner.commands() if command.startswith('setfacl')], (
            'the ACL of a target nobody could check was changed'
        )

    def test_the_rule_the_host_would_not_answer_about_is_left_as_it_is(self, tree, capsys, monkeypatch):
        ctx = tree.context()
        path = ctx.cfg.sudoers_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted'}, sudoers=SudoersRecord(ownership='created')))
        self._the_host_answers_for(monkeypatch, path, Observation('unknown'))

        complete = build_rollback(ctx, store).run()

        assert not complete, 'a rollback that could not ask the host is not complete'
        assert path.exists(), 'the rule was removed although the host could not be asked'
        assert store.exists(), 'the journal was destroyed although the host could not be asked'


class TestTheRuleThatCouldNotBeRemovedKeepsTheJournal:
    """A rule that could not be removed is a rule that MAY STILL BE THERE.

    The journal is the one thing that says what is still to be undone, so a
    rollback that could not confirm the rule is gone KEEPS it: the next run
    tries again, and the operator is told what was left alone.
    """

    def _a_host_with_our_own_rule(self, tree):
        """A file with this tool's rule in it, and the record of that file."""
        ctx = tree.context()
        path = pathlib.Path(ctx.cfg.sudoers_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        _content, identity = read_the_file_at(path)
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(
            State(
                owned={'user': 'adopted', 'group': 'adopted', 'sudoers': 'created'},
                passwd='L',
                sudoers=SudoersRecord(
                    ownership='created',
                    device=identity.device,
                    inode=identity.inode,
                    ctime_ns=identity.ctime_ns,
                    size=identity.size,
                    sha256=identity.sha256,
                ),
            ),
            'yes',
        ))
        return ctx, store, path

    def test_a_rule_this_tool_wrote_is_confirmed_gone(self, tree):
        """The file holds this tool's rule, and it is the file this tool
        created: the journal may go with it."""
        ctx, store, _path = self._a_host_with_our_own_rule(tree)

        plan = build_rollback(ctx, store).build_plan()

        assert plan.sudoers_unverified is False
        assert plan.destroy_journal is True

    def test_a_rule_that_could_not_be_read_is_not_confirmed_gone(self, tree):
        """A file that could not be read is not a proof that the rule is gone."""
        ctx, store, path = self._a_host_with_our_own_rule(tree)
        path.chmod(0o000)

        plan = build_rollback(ctx, store).build_plan()

        assert plan.sudoers_unverified is True
        assert plan.destroy_journal is False

    def test_a_rule_that_could_not_be_read_keeps_the_journal(self, tree, capsys):
        """The rule may still be there, so the record that says what is still
        to be undone is KEPT."""
        ctx, store, path = self._a_host_with_our_own_rule(tree)
        path.chmod(0o000)

        complete = build_rollback(ctx, store).run()

        captured = capsys.readouterr()
        assert not complete, 'a rule that may still be there is not a finished rollback'
        assert path.exists(), 'the rule was removed although it could not be verified'
        assert store.exists(), 'the journal was destroyed although the rule may still be there'
        assert 'cannot verify its current content' in captured.err, captured.err

    def test_a_look_alike_that_could_not_be_removed_keeps_the_journal(self, tree, capsys):
        """The very same rule in ANOTHER file: the rule may still be in force,
        so the journal is kept."""
        ctx, store, path = self._a_host_with_our_own_rule(tree)
        path.unlink()
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')

        complete = build_rollback(ctx, store).run()

        captured = capsys.readouterr()
        assert not complete, 'a rule that may still be there is not a finished rollback'
        assert path.exists(), 'the file of somebody else was removed'
        assert store.exists(), 'the journal was destroyed although the rule may still be there'
        assert 'not the one this script created' in captured.err, captured.err

    def test_a_record_that_names_no_file_keeps_the_journal(self, tree, capsys):
        """A record from before this tool kept an identity names no file: the
        rule cannot be confirmed as gone, and the journal is kept."""
        ctx = tree.context()
        path = pathlib.Path(ctx.cfg.sudoers_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(
            State(owned={'user': 'adopted', 'group': 'adopted', 'sudoers': 'created'}, passwd='L'),
            'yes',
        ))

        complete = build_rollback(ctx, store).run()

        captured = capsys.readouterr()
        assert not complete, 'a rule that may still be there is not a finished rollback'
        assert path.exists(), 'a file that could not be confirmed was removed'
        assert store.exists(), 'the journal was destroyed although the rule may still be there'
        assert 'cannot confirm which file it created' in captured.err, captured.err


class TestARecordedTreeThatIsNotATree:
    """A recorded tree is restored as a tree.

    A path that took the name of the tree is somebody else's: the snapshot of
    that tree is not put onto it, and the journal that carries the snapshot is
    KEPT -- the ACL is still to be put back, and only the operator can say
    where.
    """

    def _a_journal_with_a_tree(self, tree, target):
        store = StateStore(tree.tmp / 'state')
        state = State(
            owned={'user': 'adopted', 'group': 'adopted'},
            passwd='L',
            restore_required=[str(target)],
        )
        state = record_target(state, str(target), 'tree', StateStore.dump_name(str(target)))
        store.save(state)
        store.write_dump(str(target), 'getfacl output')
        return store

    def test_a_tree_that_is_now_a_file_is_not_restored(self, tree, capsys):
        """A file took the name of the tree: it is not the tree this tool made."""
        ctx = tree.context()
        target = tree.tmp / 'target'
        target.mkdir()
        store = self._a_journal_with_a_tree(tree, target)
        target.rmdir()
        target.write_text('somebody else\n', encoding='utf-8')

        complete = build_rollback(ctx, store).run()

        captured = capsys.readouterr()
        assert not complete, 'a tree that is not a tree is not a finished rollback'
        assert store.exists(), 'the journal was destroyed although the snapshot was not put back'
        assert not [command for command in ctx.runner.commands() if command.startswith('setfacl')], (
            "the ACL of somebody else's path was changed"
        )
        assert 'not the directory this tool made' in captured.err, captured.err

    def test_a_tree_that_is_now_a_link_is_not_restored(self, tree, capsys):
        """A link took the name: the tree behind it is somebody else's, and a
        link is not a tree."""
        ctx = tree.context()
        target = tree.tmp / 'target'
        target.mkdir()
        elsewhere = tree.tmp / 'elsewhere'
        elsewhere.mkdir()
        store = self._a_journal_with_a_tree(tree, target)
        target.rmdir()
        target.symlink_to(elsewhere)

        complete = build_rollback(ctx, store).run()

        captured = capsys.readouterr()
        assert not complete, 'a tree that is not a tree is not a finished rollback'
        assert store.exists(), 'the journal was destroyed although the snapshot was not put back'
        assert not [command for command in ctx.runner.commands() if command.startswith('setfacl')], (
            "the ACL of somebody else's directory was changed"
        )
        assert 'not the directory this tool made' in captured.err, captured.err

    def test_the_plan_names_the_trees_that_are_not_trees(self, tree):
        """The plan says WHICH targets are conflicts, so the caller decides on
        the paths and not on the wording of a warning."""
        ctx = tree.context()
        target = tree.tmp / 'target'
        target.mkdir()
        store = self._a_journal_with_a_tree(tree, target)
        target.rmdir()
        target.write_text('somebody else\n', encoding='utf-8')

        plan = build_rollback(ctx, store).build_plan()

        assert plan.conflicts == (str(target),)
        assert plan.destroy_journal is False


class TestARecordedNodeThatIsNotADirectory:
    """A recorded node is restored as a node -- and a node is a DIRECTORY.

    EVERY recorded target is a directory this tool granted an ACL on, and
    the ACL belongs to the inode the path named. A link that took the name
    is not that directory, and `setfacl --recursive -x` FOLLOWS a link: it
    would take the entry off somebody else's directory. So the snapshot of
    a node is not put onto a path that is not a directory, and the journal
    that carries it is KEPT.
    """

    def _a_journal_with_a_node(self, tree, target):
        store = StateStore(tree.tmp / 'state')
        state = State(
            owned={'user': 'adopted', 'group': 'adopted'},
            passwd='L',
            restore_required=[str(target)],
        )
        state = record_linger(state, 'no')
        state = record_target(state, str(target), 'node', StateStore.dump_name(str(target)))
        store.save(state)
        store.write_dump(str(target), 'getfacl output')
        return store

    def test_a_node_that_is_now_a_link_is_not_scrubbed(self, tree, capsys):
        """A link took the name: the directory behind it is somebody else's."""
        ctx = tree.context()
        target = tree.tmp / 'target'
        target.mkdir()
        elsewhere = tree.tmp / 'elsewhere'
        elsewhere.mkdir()
        store = self._a_journal_with_a_node(tree, target)
        target.rmdir()
        target.symlink_to(elsewhere)

        complete = build_rollback(ctx, store).run()

        captured = capsys.readouterr()
        assert not complete, 'a node that is not a directory is not a finished rollback'
        assert store.exists(), 'the journal was destroyed although the snapshot was not put back'
        assert not [command for command in ctx.runner.commands() if command.startswith('setfacl')], (
            "the ACL of somebody else's directory was changed"
        )
        assert 'not the directory this tool made' in captured.err, captured.err

    def test_a_node_that_is_now_a_file_is_not_scrubbed(self, tree, capsys):
        """A file took the name: it is not the directory this tool made."""
        ctx = tree.context()
        target = tree.tmp / 'target'
        target.mkdir()
        store = self._a_journal_with_a_node(tree, target)
        target.rmdir()
        target.write_text('somebody else\n', encoding='utf-8')

        complete = build_rollback(ctx, store).run()

        captured = capsys.readouterr()
        assert not complete, 'a node that is not a directory is not a finished rollback'
        assert store.exists(), 'the journal was destroyed although the snapshot was not put back'
        assert not [command for command in ctx.runner.commands() if command.startswith('setfacl')], (
            "the ACL of somebody else's file was changed"
        )
        assert 'not the directory this tool made' in captured.err, captured.err

    def test_the_next_rollback_converges_once_the_operator_settled_the_conflict(self, tree, capsys):
        """The journal is kept for the retry: the operator settles the path by
        hand, and the next rollback puts the snapshot back."""
        ctx = tree.context()
        target = tree.tmp / 'target'
        target.mkdir()
        store = self._a_journal_with_a_node(tree, target)
        target.rmdir()
        target.write_text('somebody else\n', encoding='utf-8')

        assert not build_rollback(ctx, store).run(), 'a conflict is not a finished rollback'
        assert store.exists(), 'the journal was destroyed although the snapshot was not put back'

        # THE OPERATOR SETTLES IT: the file that took the name is gone, and
        # the directory this tool made is there again.
        target.unlink()
        target.mkdir()

        complete = build_rollback(ctx, store).run()

        captured = capsys.readouterr()
        assert complete, f'the rollback did not finish after the conflict was settled: {captured.err}'
        assert not store.exists(), 'the journal was kept although the rollback finished'

    def test_the_plan_names_the_nodes_that_are_not_directories(self, tree):
        """The plan says WHICH targets are conflicts, so the caller decides on
        the paths and not on the wording of a warning."""
        ctx = tree.context()
        target = tree.tmp / 'target'
        target.mkdir()
        store = self._a_journal_with_a_node(tree, target)
        target.rmdir()
        target.symlink_to(tree.tmp / 'elsewhere')

        plan = build_rollback(ctx, store).build_plan()

        assert plan.conflicts == (str(target),)
        assert plan.destroy_journal is False
