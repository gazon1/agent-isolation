"""Rollback removes only what the journal says this run created."""

import pathlib

from click.testing import CliRunner

from agent_isolation import bootstrap
from agent_isolation.accounts import GroupEntry
from agent_isolation.bootstrap import BuiltConfig, Deps
from agent_isolation.cli import cli
from agent_isolation.rollback import Rollback
from agent_isolation.runner import Result
from agent_isolation.state import State, StateStore, TargetRecord
from support.builders import AGENT, SEAM, build_rollback

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestRollback:
    def test_nothing_to_roll_back_without_a_record(self, tree, quiet):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        _, out, _ = quiet(build_rollback(ctx, store).run)
        assert 'nothing to roll back' in out, out

    def test_an_adopted_account_is_kept(self, tree, quiet):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}))
        rollback = build_rollback(ctx, store)
        _, _, err = quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        assert 'this script adopted it rather than created it' in err, err
        assert not (ctx.ansible.variables['agent_remove_user'])

    def test_a_created_account_is_removed_through_the_playbook(self, tree, quiet):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'created', 'group': 'created'}))
        rollback = build_rollback(ctx, store)
        quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        assert ctx.ansible.variables['agent_remove_user']
        assert ctx.ansible.variables['agent_remove_group']

    def test_a_privileged_group_taken_away_comes_back(self, tree, quiet):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'adopted'})
        state.record_removed_group('docker', 969, False)
        store.save(state)
        rollback = build_rollback(ctx, store)
        ctx.accounts.groups['docker'] = GroupEntry('docker', 969, ())
        quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']
        restored = [u for u in updates if 'docker' in (u.get('groups') or [])]
        assert restored, 'a group the account held before apply belongs back'

    def test_the_restored_groups_do_not_name_the_seam_group(self, tree, quiet):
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
        state.record_removed_group('docker', 969, False)
        state.record_removed_group('kvm', 36, False)
        store.save(state)
        ctx.accounts.groups['docker'] = GroupEntry('docker', 969, ())
        ctx.accounts.groups['kvm'] = GroupEntry('kvm', 36, ())
        rollback = build_rollback(ctx, store)
        quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))

        updates = ctx.ansible.variables['agent_user_updates']
        grouped = [u for u in updates if u.get('groups') is not None]
        assert len(grouped) == 1, 'ONE list, not one per restored group'
        assert SEAM not in grouped[0]['groups'], 'the seam is being deleted in the same run'
        assert {'docker', 'kvm'} == set(grouped[0]['groups'])

    def test_a_restored_group_is_visible_as_a_single_update(self, tree, quiet):
        """Two updates each naming the seam is the exact shape that failed live."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'created'})
        state.record_removed_group('wheel', 10, False)
        store.save(state)
        ctx.accounts.groups['wheel'] = GroupEntry('wheel', 10, ())
        rollback = build_rollback(ctx, store)
        _, out, _ = quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        assert 'returning agent to wheel' in out, out

    def test_a_primary_group_taken_away_comes_back_as_the_primary_group(self, tree, quiet):
        """An adopted account whose PRIMARY gid was `docker` must not come back with
        `docker` in the supplementary list: `usermod -G` cannot restore a primary
        gid, so the boundary would be permanently changed for that account.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'adopted'})
        state.record_removed_group('docker', 969, True)
        store.save(state)
        ctx.accounts.groups['docker'] = GroupEntry('docker', 969, ())
        rollback = build_rollback(ctx, store)
        _, out, _ = quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))

        updates = ctx.ansible.variables['agent_user_updates']
        assert 'primary_group' in str(updates), 'a primary gid is restored as a primary gid'
        assert any(u.get('primary_group') == 'docker' for u in updates), f'the primary group was not restored: {updates}'
        assert "primary group to docker" in out, out
        # And it is NOT smuggled into the supplementary list.
        for update in updates:
            assert 'docker' not in (update.get('groups') or []), 'a primary gid restored through -G is the wrong facet'

    def test_a_primary_group_whose_gid_is_gone_is_skipped(self, tree, quiet):
        """The gid may have been deleted since apply. Naming a group that no longer
        exists aborts the whole task, taking the restorable groups with it."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'adopted'})
        state.record_removed_group('vanished', 4242, True)
        store.save(state)
        rollback = build_rollback(ctx, store)
        quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']
        assert not (any(u.get('primary_group') for u in updates)), 'a group that is gone cannot be restored'

    def test_primary_and_supplementary_restorations_are_both_emitted(self, tree, quiet):
        """One adopted account can have held `docker` as its primary AND `wheel` as
        a supplementary membership; both have to come back, through their own facet."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'created'})
        state.record_removed_group('docker', 969, True)
        state.record_removed_group('wheel', 10, False)
        store.save(state)
        ctx.accounts.groups['docker'] = GroupEntry('docker', 969, ())
        ctx.accounts.groups['wheel'] = GroupEntry('wheel', 10, ())
        rollback = build_rollback(ctx, store)
        quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))

        updates = ctx.ansible.variables['agent_user_updates']
        assert any(u.get('primary_group') == 'docker' for u in updates)
        supplementary = [u for u in updates if u.get('groups') is not None]
        assert len(supplementary) == 1
        assert 'wheel' in supplementary[0]['groups'], supplementary[0]['groups']

    def test_a_primary_group_that_is_still_in_place_costs_no_update(self, tree, quiet):
        """Rollback runs against a host that may not have lost it. Re-declaring an
        unchanged primary group is noise that hides a real change."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'created'})
        store.save(state)
        rollback = build_rollback(ctx, store)
        quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']
        assert not (any(u.get('primary_group') for u in updates))

    def test_an_adopted_account_is_restored_across_every_recorded_facet(self, tree, quiet):
        """The whole adopted-account case in one run: a primary privileged group, a
        supplementary one, the seam this script added, and a lockable password.

        Each facet is restored through its OWN mechanism — `primary_group`,
        `append: false` groups, `password_lock` — and the pieces the script must NOT
        touch (an unrelated group the owner chose) stay out of every list.
        """
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent L 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'created'}, passwd='P')
        state.record_removed_group('docker', 969, True)   # was the PRIMARY gid
        state.record_removed_group('wheel', 10, False)    # was supplementary
        store.save(state)

        ctx.accounts.groups['docker'] = GroupEntry('docker', 969, ())
        ctx.accounts.groups['wheel'] = GroupEntry('wheel', 10, ())
        # The agent is in the seam now, and in an unrelated group its owner chose.
        ctx.accounts.groups[SEAM] = GroupEntry(SEAM, 2002, (AGENT,))
        ctx.accounts.groups['audio'] = GroupEntry('audio', 63, (AGENT,))

        rollback = build_rollback(ctx, store)
        quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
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

    def test_the_password_lock_is_undone_for_an_adopted_account(self, tree, quiet):
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent L 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='P'))
        rollback = build_rollback(ctx, store)
        _, out, _ = quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        assert 'unlocking' in out, out
        assert any(u.get('password_lock') is False for u in ctx.ansible.variables['agent_user_updates'])

    def test_a_worktree_this_script_never_provisioned_is_kept(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted'}))
        rollback = build_rollback(ctx, store)
        _, _, err = quiet(rollback.run)
        assert 'never provisioned it' in err, err

    def test_a_recorded_target_that_is_gone_is_noted_not_fatal(self, tree, quiet):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted'})
        state.targets[str(tree.tmp / 'gone')] = TargetRecord(kind='tree', dump=None)
        store.save(state)
        _, _, err = quiet(build_rollback(ctx, store).run)
        assert 'no longer exists' in err, err

    def test_a_node_snapshot_is_never_scrubbed(self, tree):
        """A node dump covers the target only, so "absent from the dump" is true for
        every child — including files that had the seam before this script ran."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        rollback = build_rollback(ctx, store)
        rollback._scrub(str(tree.wt), TargetRecord(kind='node', dump='x.acl'))
        assert ctx.runner.executed == [], 'a node record must not scrub anything'

    def test_a_tree_snapshot_scrubs_a_path_created_after_it(self, tree, quiet):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        covered = tree.wt / 'old'
        covered.write_text('x', encoding='utf-8')
        new = tree.wt / 'new'
        new.write_text('y', encoding='utf-8')
        name = store.write_dump(str(tree.wt), f'# file: {tree.wt}\n# file: {covered}\n')
        rollback = build_rollback(ctx, store)
        quiet(rollback._scrub, str(tree.wt), TargetRecord(kind='tree', dump=name))
        scrubbed = ' '.join(ctx.runner.commands())
        assert str(new) in scrubbed, scrubbed
        assert str(covered) not in scrubbed, 'a covered path is restored, not scrubbed'

    def test_the_scrub_tolerates_a_path_that_vanished(self, tree, quiet):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        name = store.write_dump(str(tree.wt), f'# file: {tree.wt}\n')
        (tree.wt / 'gone').write_text('x', encoding='utf-8')
        ctx.runner.responses = ((('setfacl',), Result(1, '', 'No such file or directory')),)
        rollback = build_rollback(ctx, store)
        # tolerate=True means a non-zero rc does not abort the rollback.
        quiet(rollback._scrub, str(tree.wt), TargetRecord(kind='tree', dump=name))


class TestPasswordRollback:
    """Rollback restores the ORIGINAL state, and never unlocks what it did not lock."""

    def _rollback(self, tree, quiet, baseline: str, current: str):
        """Returns (the playbook's account updates, stdout + stderr).

        Both streams: the restoration message is stdout, the `nullok` caution is
        stderr, and a test that looked at one of them would miss half the contract.
        """
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, f'agent {current} 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd=baseline))
        rollback = build_rollback(ctx, store)
        _, out, err = quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        return ctx.ansible.variables['agent_user_updates'], out + err

    def test_a_baseline_of_NP_is_restored_to_empty_not_unlocked(self, tree, quiet):
        """Restoring NP is correct — it is what was there — but it must be loud,
        because the account returns to a state `nullok` treats as a login.

        And it is NOT `password_lock: false`: measured on Fedora 43, `usermod`
        refuses that with "unlocking the user's password would result in a
        passwordless account", because a passwordless `L` carries no hash to restore.
        """
        updates, out = self._rollback(tree, quiet, 'NP', 'L')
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

    def test_a_baseline_of_L_is_never_unlocked(self, tree, quiet):
        """The regression: an account locked BEFORE this tool must stay locked."""
        updates, out = self._rollback(tree, quiet, 'L', 'L')
        assert not any(u.get('password_lock') is False for u in updates), \
            'rollback unlocked an account that was locked before apply'
        assert 'unlocking' not in out

    def test_an_already_unlocked_account_is_not_unlocked_again(self, tree, quiet):
        """The account was never locked, so there is nothing to undo — and
        unlocking it again would be a change nobody asked for."""
        updates, _ = self._rollback(tree, quiet, 'P', 'P')
        assert not any(u.get('password_lock') is False for u in updates)

    def test_a_dry_run_plans_the_restore_from_the_journaled_baseline(self, tree, quiet):
        """`rollback --dry-run` runs unprivileged and must not read password state
        the plan does not need: the journal already holds the original baseline."""
        ctx = tree.context(dry_run=True)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='NP'))
        rollback = build_rollback(ctx, store)
        _, out, err = quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']
        assert any(u.get('password_unlock_to_empty') is True for u in updates), updates
        assert 'passwd' not in ' '.join(ctx.runner.commands()), ctx.runner.commands()
        assert 'dry-run' in (out + err), out + err

    def test_a_dry_run_plans_an_unlock_from_the_journaled_baseline(self, tree, quiet):
        """The usable-password baseline plans the unlock the live run would perform."""
        ctx = tree.context(dry_run=True)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='P'))
        rollback = build_rollback(ctx, store)
        _, out, _ = quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']
        assert any(u.get('password_lock') is False for u in updates), updates
        assert 'dry-run' in out, out
        assert 'unlocking' not in out, out

    def test_a_dry_run_over_an_unreadable_sudoers_keeps_the_rule(self, tree, quiet):
        """A rootless dry-run cannot read a root-owned sudoers file, so it cannot plan
        the removal — the full rollback path must keep the rule and say so, not fail."""
        ctx = tree.context(dry_run=True)
        sudoers = pathlib.Path(ctx.cfg.sudoers_path)
        sudoers.write_text('agent ALL=(ALL) ALL\n', encoding='utf-8')
        sudoers.chmod(0o000)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted', 'sudoers': 'created'}, passwd='L'))
        rollback = build_rollback(ctx, store)
        restorable, out, err = quiet(rollback.run)
        assert 'cannot read' in (out + err), out + err
        assert sudoers.exists(), 'a rootless dry-run must not remove a sudoers file it cannot read'
        assert restorable, 'a kept rule is not a failed rollback'

    def test_a_journal_without_a_password_baseline_is_incomplete_not_guessed(self, tree, quiet):
        """No recorded original means the step cannot be planned or performed
        honestly; the rollback must not guess a baseline and unlock or lock."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}))
        rollback = build_rollback(ctx, store)
        restorable, out, err = quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        assert not restorable, 'no baseline means the step cannot be resolved, so the rollback is incomplete'
        assert 'no password baseline' in (out + err), out + err
        updates = ctx.ansible.variables['agent_user_updates']
        assert not any('password' in u for u in updates), updates

    def test_a_rollback_without_a_password_baseline_is_incomplete_and_keeps_the_journal(self, tree, quiet):
        """An unresolvable step is an incomplete rollback: the journal is kept, the
        success line does not print, and the command reports the incompleteness instead
        of announcing a rollback it did not run to its end."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}))
        rollback = build_rollback(ctx, store)
        restorable, out, err = quiet(rollback.run)
        assert not restorable, 'a rollback that could not restore is not complete'
        assert 'no password baseline' in (out + err), out + err
        assert '=== rolled back' not in out, out
        assert store.exists(), 'an incomplete rollback must keep the journal'

    def test_an_adopted_account_that_disappeared_needs_no_password_baseline(self, tree, quiet):
        """An adopted account deleted after apply has no password state left to
        restore, so the cleanup is complete without a baseline: the journal is not
        retained for a step that no longer applies."""
        ctx = tree.context(agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        state = State(owned={'user': 'adopted', 'group': 'adopted'})
        state.targets[str(tree.tmp / 'gone')] = TargetRecord(kind='tree', dump=None)
        store.save(state)
        rollback = build_rollback(ctx, store)
        restorable, out, _err = quiet(rollback.run)
        assert restorable, 'an account that is already gone needs no password baseline'
        assert '=== rolled back' in out, out
        assert not store.exists(), 'a complete cleanup does not keep the journal'

    def test_a_baseline_of_P_with_a_drifted_state_is_incomplete_not_lost(self, tree, quiet):
        """A password state that is neither the recorded baseline nor the lock this
        tool applied is a drift, not a success: the rollback must retain the journal
        instead of discarding the recovery record."""
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent NP 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='P'))
        rollback = build_rollback(ctx, store)
        restorable, _out, _err = quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        assert not restorable, 'a drifted password state cannot be restored, so the rollback is incomplete'
        updates = ctx.ansible.variables['agent_user_updates']
        assert not any('password' in u for u in updates), updates

    def test_a_baseline_of_NP_with_a_drifted_state_is_incomplete_not_lost(self, tree, quiet):
        """Baseline NP with a usable-password state drifted in: the same policy, the
        other direction of the mismatch."""
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent P 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='NP'))
        rollback = build_rollback(ctx, store)
        restorable, _out, _err = quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        assert not restorable, 'a drifted password state cannot be restored, so the rollback is incomplete'
        updates = ctx.ansible.variables['agent_user_updates']
        assert not any('password' in u for u in updates), updates


class TestRollbackCli:
    """The Click verb maps an incomplete rollback onto a non-zero exit."""

    def _invoke_rollback(self, monkeypatch, ctx, store):
        """The real `agent-account rollback` command, with the host faked at the seams."""
        monkeypatch.setattr(bootstrap, "build_config", lambda *a, **k: BuiltConfig(ctx.cfg, ctx.runner))
        monkeypatch.setattr(bootstrap, "elevate", lambda *a, **k: None)
        monkeypatch.setattr(bootstrap, "store", lambda cfg: store)
        monkeypatch.setattr(bootstrap, "rollback", lambda deps, cfg, runner, st: Rollback(cfg, runner, ctx.accounts, ctx.ansible, st))
        return CliRunner().invoke(cli, ["rollback"], obj=Deps())

    def test_the_rollback_command_exits_0_when_the_rollback_completes(self, tree, quiet, monkeypatch):
        """A rollback that ran to its end is a success through the command."""
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent L 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='P'))
        result = self._invoke_rollback(monkeypatch, ctx, store)
        assert result.exit_code == 0, result.output

    def test_the_rollback_command_exits_nonzero_when_the_rollback_is_incomplete(self, tree, quiet, monkeypatch):
        """An unresolvable step is an incomplete rollback: the command must not report
        success, so it exits non-zero and keeps the journal."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}))
        result = self._invoke_rollback(monkeypatch, ctx, store)
        assert result.exit_code == 1, result.output
