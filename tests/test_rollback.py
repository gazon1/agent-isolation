"""Rollback removes only what the journal says this run created."""

import fcntl
import os
import pathlib
import stat
import subprocess
import sys
import time

import pytest
from click.testing import CliRunner

from agent_isolation import bootstrap, heavy, systemd
from agent_isolation.accounts import GroupEntry
from agent_isolation.bootstrap import BuiltConfig, Deps
from agent_isolation.cli import cli
from agent_isolation.errors import AgentAccountError, CompensationStatus
from agent_isolation.heavy import base_dir, pool_dir
from agent_isolation.rollback import Rollback, RollbackFacts, plan_rollback
from agent_isolation.runner import Result
from agent_isolation.state import (
    State,
    StateStore,
    SudoersRecord,
    TargetRecord,
    UndoRequest,
    record_linger,
    record_removed_group,
    record_target,
)
from support.builders import AGENT, DEV, SEAM, build_provisioner, build_rollback

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

#: The IDENTITY the journal records for the resources this tool creates: the
#: uid of the account and the gid of the collaboration group the fake host
#: really has. A record that carries no identity is a record from before the
#: identity was written — and a rollback that cannot confirm a resource KEEPS
#: it, because a name is not a proof.
THE_IDENTITIES = {'user': 2001, 'group': 2002}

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

    def _saved(self, tree, owned=None, version=4):
        """A host with a journal that says nothing about the lingering."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        owned = owned or {'user': 'created', 'group': 'created'}
        # The identity is recorded by the CURRENT journal; a record from
        # before it carries none, and the account it claims is kept.
        identities = THE_IDENTITIES if 'created' in owned.values() else {}
        store.save(State(version=version, owned=owned, identities=identities))
        return ctx, store

    def test_the_plan_refuses_to_remove_the_account(self, tree, capsys):
        ctx, store = self._saved(tree)
        plan = build_rollback(ctx, store).build_plan(store.load())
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
        plan = build_rollback(ctx, store).build_plan(store.load())
        assert plan.account.restorable is False
        assert plan.destroy_journal is False

    def test_a_journal_of_the_old_version_keeps_the_account_too(self, tree, capsys):
        """A journal written before the baseline existed is migrated to
        "unknown" — and the account it created is kept, exactly as it is for
        any other unknown."""
        ctx, store = self._saved(tree, version=2)
        plan = build_rollback(ctx, store).build_plan(store.load())
        assert plan.account.remove_user is False
        assert plan.destroy_journal is False

    def test_a_baseline_of_no_still_removes_the_account(self, tree, capsys):
        """THE CONTROL: a recorded baseline is a baseline, and the rollback
        behaves as it always did."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(owned={'user': 'created', 'group': 'created'}, identities=THE_IDENTITIES), 'no'))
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
        store.save(record_linger(State(owned={'user': 'created', 'group': 'created'}, identities=THE_IDENTITIES), 'yes'))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_user']
        assert ctx.ansible.variables['agent_linger_baseline'] == 'yes'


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
        store.save(record_linger(State(owned={'user': 'created', 'group': 'created'}, identities=THE_IDENTITIES), 'no'))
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
        store.save(State(owned={'user': 'created', 'group': 'created'}, identities=THE_IDENTITIES))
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
        state = State(owned={'user': 'adopted', 'group': 'created'})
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
        state = State(owned={'user': 'adopted', 'group': 'created'})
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
        state = State(owned={'user': 'adopted', 'group': 'created'})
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
        state = State(owned={'user': 'adopted', 'group': 'created'})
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
        state = State(owned={'user': 'adopted', 'group': 'created'}, identities={'group': 2002}, passwd='P')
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
        store.save(State(owned={'heavy-pool': 'created', 'heavy-base': 'created'}))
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
        store.save(State(owned={'heavy-pool': 'created', 'heavy-base': 'created'}))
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
        store.save(State(owned={'heavy-pool': 'created', 'heavy-base': 'created'}))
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
        store.save(State(owned={'heavy-pool': 'created', 'heavy-base': 'created'}))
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
            store.save(State(owned={'heavy-pool': 'created', 'heavy-base': 'created'}))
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
            store.save(State(owned={'heavy-pool': 'created', 'heavy-base': 'created'}))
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
        state = State(owned={'heavy-pool': 'created', 'heavy-base': 'created'})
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

        facts = rollback.collect_facts(store.load())
        plan = rollback.build_plan(store.load(), facts)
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

        facts = rollback.collect_facts(store.load())
        plan = rollback.build_plan(store.load(), facts)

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
            agent_uid=2001,
            agent_home='/home/agent',
            group_exists=True,
            own_group_exists=True,
            supplementary_groups=('agent-dev',),
            dev_supplementary_groups=('agent-dev',),
            group_gid={'agent': 2001, 'agent-dev': 2002, 'docker': 969},
            passwd_status='L',
            target_exists={'/a': True},
            dump_present={'/a': True},
            sudoers_path_exists=True,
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
        state = record_linger(State(
            owned={'user': 'created', 'group': 'created', 'own-group': 'created', 'heavy-pool': 'created', 'heavy-base': 'created'},
            identities={'user': 2001, 'group': 2002, 'own-group': 2001},
            passwd='L',
        ), 'no')
        plan = plan_rollback(
            state,
            self._facts(sudoers_path_exists=False),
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
        facts = rollback.collect_facts(store.load())
        plan = rollback.build_plan(store.load(), facts)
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


class TestTheCompensationUnderFailure:
    """The compensation takes the scope back ONE RESOURCE AT A TIME.

    A resource that cannot be taken back must not take the others with it:
    a compensation that stops at the first failure leaves MORE behind than
    it has to, and the operator then has to work out what is left by hand.
    So every resource is its own run, and a failure is reported and the next
    resource is tried.

    And the report is the answer to "what is the host now?" — the operator
    acts on it, so it names what is still there.
    """

    def _the_undo(self, tree, *, owned=None, observed=None, passwd=None, removed=None,
                  created_private_dirs=(), agent_uid=2001, own_group_gid=2001, group_gid=2002,
                  created_home=False):
        """A rollback that undoes a failed phase, and the host it undoes on.

        The identities are the ones the fake host really has: the account is
        uid 2001, its own group gid 2001 and the collaboration group gid 2002.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        intent = State(
            owned=owned or {'user': 'created', 'group': 'created', 'own-group': 'created'},
            observed_members=observed or {},
            passwd=passwd,
            removed_groups=list(removed or []),
        )
        request = UndoRequest(
            intent=intent,
            account_uid=agent_uid,
            own_group_gid=own_group_gid,
            group_gid=group_gid,
            created_home=created_home,
            created_private_dirs=tuple(created_private_dirs),
        )
        return ctx, build_rollback(ctx, store), request

    def _a_playbook_that_fails_on(self, ctx, step, message='the step failed'):
        """A playbook that refuses ONE step and plays the rest.

        The call is recorded first: the report has to name the resource that
        could not be taken back, and the run has to show that the resources
        after it were tried anyway. And the failed step changed NOTHING on
        the host — a step that failed took nothing away.
        """
        ctx.ansible.fails_on[step] = message

    def _the_steps_that_ran(self, ctx):
        return [call['variables'].get('agent_step') for call in ctx.ansible.calls]

    def _a_pool_with_one_slot(self, ctx):
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        slot = pool / 'slot-0'
        slot.touch()
        slot.chmod(0o660)
        return slot

    # -- the refusals ----------------------------------------------------

    def test_a_running_agent_stops_the_compensation_entirely(self, tree):
        """A session that started while the phase was failing keeps running
        against the pool it started with, so nothing is taken away under it.

        And the compensation is not PARTLY done: it did not run at all.
        """
        ctx, rollback, request = self._the_undo(tree)
        ctx.accounts.running[2001] = [4321]

        report = rollback.compensate(request)

        assert report.status is CompensationStatus.FAILED, report.detail
        assert 'running processes' in report.detail, report.detail
        assert not ctx.ansible.calls, 'the compensation ran under a running agent'

    def test_a_pool_that_is_in_use_is_kept_and_named(self, tree, the_kernel_sees_every_process):
        """The pool cannot be taken away while a participant holds it, and the
        refusal names it — the operator has to know what is still there.
        """
        ctx, rollback, request = self._the_undo(tree, owned={'heavy-pool': 'created', 'heavy-base': 'created'})
        slot = self._a_pool_with_one_slot(ctx)
        handle = open(slot, 'r+')  # noqa: SIM115
        try:
            fcntl.flock(handle, fcntl.LOCK_EX)
            report = rollback.compensate(request)
        finally:
            handle.close()

        assert report.status is CompensationStatus.PARTIAL, report.detail
        assert 'the shared pool was kept' in report.detail, report.detail
        assert 'in use' in report.detail, report.detail
        assert slot.exists(), 'the pool must still be there'

    # -- one resource at a time ------------------------------------------

    def test_an_account_that_cannot_be_removed_does_not_stop_the_other_resources(self, tree):
        """The account fails, and the collaboration group is taken back anyway.

        The account is the one resource the failure is NAMED after, and the
        report says the host is half-provisioned.
        """
        ctx, rollback, request = self._the_undo(tree)
        self._a_playbook_that_fails_on(ctx, 'account', 'the account is busy')

        report = rollback.compensate(request)

        assert report.status is CompensationStatus.PARTIAL, report.detail
        assert 'the account could not be taken back' in report.detail, report.detail
        assert 'the account is busy' in report.detail, report.detail
        assert 'collaboration-group' in self._the_steps_that_ran(ctx), self._the_steps_that_ran(ctx)

    def test_the_private_group_is_kept_when_the_account_survives(self, tree):
        """The private group is the account's PRIMARY group.

        An account that survived the removal still needs it: taking it away
        would leave the account pointing at a group that is not there — a
        broken account instead of a whole one.
        """
        ctx, rollback, request = self._the_undo(tree)
        self._a_playbook_that_fails_on(ctx, 'account', 'the account is busy')

        report = rollback.compensate(request)

        assert 'private-group' not in self._the_steps_that_ran(ctx), self._the_steps_that_ran(ctx)
        assert 'the private group was kept' in report.detail, report.detail

    def test_a_private_group_that_cannot_be_removed_does_not_stop_the_account(self, tree):
        """The private group fails, and the account is taken back anyway."""
        ctx, rollback, request = self._the_undo(tree)
        self._a_playbook_that_fails_on(ctx, 'private-group', 'the group is in use')

        report = rollback.compensate(request)

        assert report.status is CompensationStatus.PARTIAL, report.detail
        assert 'the private group could not be taken back' in report.detail, report.detail
        assert 'account' in self._the_steps_that_ran(ctx), self._the_steps_that_ran(ctx)

    def test_a_collaboration_group_that_cannot_be_removed_is_named(self, tree):
        """The last resource fails, and the report says so."""
        ctx, rollback, request = self._the_undo(tree)
        self._a_playbook_that_fails_on(ctx, 'collaboration-group', 'the group is in use')

        report = rollback.compensate(request)

        assert report.status is CompensationStatus.PARTIAL, report.detail
        assert 'the collaboration group could not be taken back' in report.detail, report.detail

    def test_a_membership_that_cannot_be_restored_is_named(self, tree):
        """The memberships of an ADOPTED account are put back, and a failure
        there is named like any other.
        """
        ctx, rollback, request = self._the_undo(
            tree,
            owned={'user': 'adopted', 'group': 'adopted'},
            observed={'agent:agent-dev': False},
        )
        self._a_playbook_that_fails_on(ctx, 'memberships', 'the account is in use')

        report = rollback.compensate(request)

        # Nothing was taken back: the memberships are the first resource of
        # the scope. But two things were KEPT ON PURPOSE — the lingering,
        # whose state nobody could read, and the password, whose state could
        # not be put back — so the report is PARTIAL: the operator has to know
        # that something is still there.
        assert report.status is CompensationStatus.PARTIAL, report.detail
        assert 'the memberships could not be taken back' in report.detail, report.detail

    def test_a_password_state_that_cannot_be_restored_is_named(self, tree):
        """The password state is a facet of its own, and a failure there is
        named too.
        """
        ctx, rollback, request = self._the_undo(
            tree,
            owned={'user': 'adopted', 'group': 'adopted'},
            observed={'agent:agent-dev': False},
            passwd='NP',
        )
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent L 01/01/2026\n', '')),)
        self._a_playbook_that_fails_on(ctx, 'password', 'the password is locked')

        report = rollback.compensate(request)

        assert report.status is CompensationStatus.PARTIAL, report.detail
        assert 'the password state could not be taken back' in report.detail, report.detail

    def test_a_shared_pool_that_cannot_be_removed_is_named(self, tree, the_kernel_sees_every_process):
        """The pool is the last step, and its failure is named like any other."""
        ctx, rollback, request = self._the_undo(tree, owned={'heavy-pool': 'created', 'heavy-base': 'created'})
        self._a_pool_with_one_slot(ctx)
        self._a_playbook_that_fails_on(ctx, 'shared-pool', 'the pool is busy')

        report = rollback.compensate(request)

        assert report.status is CompensationStatus.PARTIAL, report.detail
        assert 'the shared pool could not be taken back' in report.detail, report.detail

    def test_a_private_state_directory_that_cannot_be_removed_is_named(self, tree):
        """The private state directories are the scope's own, and a failure
        there is named like any other.
        """
        directory = tree.tmp / 'agent' / '.gradle'
        directory.mkdir(parents=True)
        ctx, rollback, request = self._the_undo(tree, created_private_dirs=(str(directory),))
        self._a_playbook_that_fails_on(ctx, 'private-state', 'the directory is busy')

        report = rollback.compensate(request)

        assert report.status is CompensationStatus.PARTIAL, report.detail
        assert 'the private state directories could not be taken back' in report.detail, report.detail

    def test_a_private_state_directory_with_data_in_it_is_kept_and_named(self, tree):
        """The phase creates these directories EMPTY, and the removal is an
        RMDIR.

        A directory that holds data is not this tool's to delete, so it is
        KEPT and the operator is told that it is still there. Nothing is
        handed to the playbook for removal.
        """
        directory = tree.tmp / 'agent' / '.gradle'
        directory.mkdir(parents=True)
        (directory / 'caches').write_text('work' + chr(10), encoding='utf-8')
        ctx, rollback, request = self._the_undo(tree, created_private_dirs=(str(directory),))

        report = rollback.compensate(request)

        assert report.status is CompensationStatus.PARTIAL, report.detail
        assert 'kept the private state directory' in report.detail, report.detail
        assert (directory / 'caches').read_text(encoding='utf-8') == 'work' + chr(10), 'the data was deleted'
        assert 'private-state' not in self._the_steps_that_ran(ctx), self._the_steps_that_ran(ctx)

    def test_the_home_goes_with_the_account_only_when_this_apply_created_it(self, tree):
        """`userdel --remove` takes the home with the account.

        A home that was already there belongs to somebody else, so the
        account goes and the home stays — unless this apply created the home.
        """
        ctx, rollback, request = self._the_undo(tree, created_home=False)
        rollback.compensate(request)

        variables = ctx.ansible.calls[-1]['variables']
        assert variables['agent_remove_user'] is True
        assert variables['agent_remove_home'] is False, 'a home this apply did not create was removed'

        ctx, rollback, request = self._the_undo(tree, created_home=True)
        rollback.compensate(request)

        variables = ctx.ansible.calls[-1]['variables']
        assert variables['agent_remove_home'] is True, 'the home this apply created was left behind'

    # -- the lock --------------------------------------------------------

    def test_the_admission_lock_is_released_even_when_a_step_fails(self, tree, the_kernel_sees_every_process):
        """A failed compensation must not leave the pool closed to the
        participants that are still using it: the slot files go back to the
        mode they had.
        """
        ctx, rollback, request = self._the_undo(tree, owned={'heavy-pool': 'created', 'heavy-base': 'created'})
        slot = self._a_pool_with_one_slot(ctx)
        self._a_playbook_that_fails_on(ctx, 'account', 'the account is busy')

        rollback.compensate(request)

        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the pool was left closed to its participants'
        assert rollback._retirement is None, 'the admission lock was not released'

    def test_the_plain_rollback_releases_the_pool_when_the_account_step_raises(self, tree, the_kernel_sees_every_process):
        """The plain rollback holds the same lock, and its account step can
        raise too — the lock is released on that path as well.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'heavy-pool': 'created', 'heavy-base': 'created'}))
        slot = self._a_pool_with_one_slot(ctx)
        self._a_playbook_that_fails_on(ctx, 'all', 'the playbook failed')

        with pytest.raises(AgentAccountError):
            build_rollback(ctx, store).run()

        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the pool was left closed to its participants'

    # -- the report ------------------------------------------------------

    def test_a_report_that_is_not_completed_says_what_is_still_there(self, tree):
        """The report is what the operator acts on, so it names the
        resources that are still there.
        """
        ctx, rollback, request = self._the_undo(tree)
        self._a_playbook_that_fails_on(ctx, 'account', 'the account is busy')

        report = rollback.compensate(request)

        assert report.completed is False
        assert 'the account could not be taken back' in report.detail, report.detail

    def test_a_refusal_on_purpose_is_a_partial_recovery_and_not_a_failure(self, tree):
        """A resource that was KEPT because it could not be proven is not a
        failure: nothing was broken, something was left alone on purpose.
        """
        _ctx, rollback, request = self._the_undo(tree, agent_uid=9999)

        report = rollback.compensate(request)

        assert report.status is CompensationStatus.PARTIAL, report.detail
        assert 'kept the agent account' in report.detail, report.detail



class TestTheRollbackAndTheCompensationAreTwoOperations:
    """The rollback and the compensation are two OPERATIONS, not two modes.

    The rollback decides from the JOURNAL; the compensation decides from the
    INTENT of the failed phase, and it hands that intent over itself. So
    there is no flag that says which one this is — and no third mode waiting
    behind the next boolean.
    """

    def test_the_rollback_holds_no_state_of_its_own(self, tree):
        """The object does not REMEMBER what it is undoing.

        The state is an ARGUMENT, so one instance cannot answer for another
        operation: a rollback that ran before a compensation cannot answer for
        the compensation, and it does not have to be told to forget.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'created'}))

        rollback = build_rollback(ctx, store)

        assert not hasattr(rollback, 'request'), 'a rollback carries a request it was not given'
        assert not hasattr(rollback, 'state'), 'the rollback holds the state as an attribute'

    def test_the_rollback_decides_from_the_journal(self, tree):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        # The journal holds the baseline of the FIRST apply — the lingering it
        # found, among the rest.
        store.save(State(owned={'user': 'created'}, identities={'user': 2001}, linger='no'))

        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan(store.load())

        assert plan.account.remove_user is True, 'the rollback does not decide from the journal'

    def test_the_compensation_decides_from_the_intent(self, tree):
        """The compensation decides from the INTENT of the failed phase, and
        not from the journal: the journal holds the baseline of the FIRST
        apply, and this phase has to put the host back the way THIS phase
        found it.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted'}))
        intent = State(owned={'user': 'created'})

        rollback = build_rollback(ctx, store)
        request = UndoRequest(intent=intent, account_uid=2001, own_group_gid=2001, group_gid=2002)
        plan = rollback.build_plan(intent, undo=request)

        assert plan.account.remove_user is True, 'the compensation decides from the journal, not from the intent'


class TestTheUndoChecksTheIdentity:
    """The undo removes a resource only while it still carries the identity the
    failed phase was told to give it.

    A name is not a proof: an administrator who created the same account in
    the seconds between the failure and the undo owns it now. So the uid and
    the gids are compared, and a mismatch KEEPS the resource and NAMES it.
    """

    def _facts(self, **overrides):
        facts = RollbackFacts(
            has_record=True,
            agent_exists=True,
            agent_uid=2001,
            agent_home='/home/agent',
            group_exists=True,
            own_group_exists=True,
            supplementary_groups=('agent-dev',),
            dev_supplementary_groups=('agent-dev',),
            group_gid={'agent': 2001, 'agent-dev': 2002, 'docker': 969},
            passwd_status='L',
            target_exists={'/a': True},
            dump_present={'/a': True},
            sudoers_path_exists=True,
            sudoers_content='agent ALL=(devel) NOPASSWD: /usr/bin/true',
            pool_paths=(),
        )
        return facts.__class__(**{**facts.__dict__, **overrides})

    def _the_state(self):
        return State(
            owned={'user': 'created', 'group': 'created', 'own-group': 'created'},
            passwd='L',
        )

    def _the_request(self, **overrides):
        request = UndoRequest(
            intent=self._the_state(),
            account_uid=2001,
            own_group_gid=2001,
            group_gid=2002,
        )
        return request.__class__(**{**request.__dict__, **overrides})

    def _the_plan(self, facts=None, request=None):
        return plan_rollback(
            self._the_state(),
            facts or self._facts(),
            agent=AGENT,
            group=SEAM,
            dev_name=DEV,
            sudoers_path='/etc/sudoers.d/50-agent-account',
            sudoers_rule='rule',
            heavy_base='/var/lib/agent-account/heavy',
            heavy_pool='/var/lib/agent-account/heavy/pool',
            dry_run=False,
            undo=request or self._the_request(),
        )

    def test_an_account_with_another_uid_is_kept_and_named(self):
        """The account is somebody else's now."""
        plan = self._the_plan(facts=self._facts(agent_uid=9999))

        assert plan.account.remove_user is False, 'the account was removed without a proof'
        assert any('kept the agent account' in r for r in plan.account.refusals), plan.account.refusals

    def test_a_private_group_with_another_gid_is_kept_and_named(self):
        """The private group is somebody else's now."""
        facts = self._facts(group_gid={'agent': 4321, 'agent-dev': 2002})
        plan = self._the_plan(facts=facts)

        assert plan.account.remove_own_group is False, 'the private group was removed without a proof'
        assert any('kept the agent group' in r for r in plan.account.refusals), plan.account.refusals

    def test_a_collaboration_group_with_another_gid_is_kept_and_named(self):
        """The seam group is somebody else's now."""
        facts = self._facts(group_gid={'agent': 2001, 'agent-dev': 4321})
        plan = self._the_plan(facts=facts)

        assert plan.account.remove_group is False, 'the collaboration group was removed without a proof'
        assert any('kept the agent-dev group' in r for r in plan.account.refusals), plan.account.refusals

    def test_an_identity_that_is_not_recorded_keeps_the_resource(self):
        """No recorded identity, no removal: the undo cannot prove anything."""
        plan = self._the_plan(request=self._the_request(account_uid=None, own_group_gid=None, group_gid=None))

        assert plan.account.remove_user is False
        assert plan.account.remove_own_group is False
        assert plan.account.remove_group is False
        assert len(plan.account.refusals) == 3, plan.account.refusals

    def test_the_resources_that_match_are_still_removed(self):
        """The check refuses only what it cannot prove."""
        plan = self._the_plan()

        assert plan.account.remove_user is True
        assert plan.account.remove_own_group is True
        assert plan.account.remove_group is True
        assert plan.account.refusals == ()

    def test_the_home_is_removed_only_when_this_apply_created_it(self):
        """The home is not proved by a name.

        The account goes — it is this apply's. The home goes with it only
        when this apply created it: a home that was already there belongs to
        somebody else, and nothing anywhere records what was in it.
        """
        plan = self._the_plan(request=self._the_request(created_home=False))

        assert plan.account.remove_user is True
        assert plan.account.remove_home is False, 'a home this apply did not create was removed'

        plan = self._the_plan(request=self._the_request(created_home=True))

        assert plan.account.remove_home is True, 'the home this apply created was left behind'

