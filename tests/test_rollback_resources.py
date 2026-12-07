"""The resources of a rollback: what is there, and what may go.

Three questions, in this order:

* is there anything to roll back at all — the PLAN answers that, and not a
  list of resources written out in the caller;
* what does the host carry NOW, right before a resource goes — the identity
  is read again, because the plan may be a moment older than the removal;
* what happens to the home, which is a resource of its own and not a part of
  the account.
"""

import os
import pathlib

from agent_isolation.accounts import GroupEntry, PasswdEntry
from agent_isolation.state import (
    PendingClaim,
    State,
    StateStore,
    record_linger,
    record_passwd,
    record_sudoers,
)
from agent_isolation.sudoers_fs import read_the_file_at
from support.builders import AGENT, SEAM, build_rollback

#: The numbers the fake host carries: the account is 2001, its private group
#: is 2001 and the collaboration group is 2002.
UID = 2001
OWN_GID = 2001
GROUP_GID = 2002


def _journal(owned=None, proofs=None, created_home=False, pending=None):
    """A journal of an apply that created the account and its groups.

    The PROOFS are what tell our resources from resources somebody else
    made: the uid the account was reserved with, the gid of each group.
    """
    state = State(
        owned=owned if owned is not None else {
            'user': 'created',
            'group': 'created',
            'own-group': 'created',
        },
        proofs=proofs if proofs is not None else {
            'user': str(UID),
            'own-group': str(OWN_GID),
            'group': str(GROUP_GID),
        },
        created_home=created_home,
        pending=pending or {},
    )
    return record_linger(state, 'no')


class TestThePlanDecidesWhetherThereIsWork:
    """Is there anything to roll back? The PLAN answers it.

    A hand-written list of resources in the caller is a second copy of the
    truth, and it forgets the resources nobody thought of. The plan knows
    what it decided to do, so the plan says whether there is work.
    """

    def test_a_journal_that_owns_nothing_is_not_work(self, tree, capsys):
        # The developer is in no group this tool put them in: there is
        # nothing this rollback would change.
        ctx = tree.context(agent_exists=False, seam_members=())
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted'}))
        complete = build_rollback(ctx, store).run()
        out = capsys.readouterr().out
        assert 'nothing to roll back' in out, out
        assert complete
        assert store.exists(), 'the journal was destroyed'

    def test_a_journal_that_owns_the_account_is_work(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal())
        complete = build_rollback(ctx, store).run()
        out = capsys.readouterr().out
        assert 'nothing to roll back' not in out, out
        assert complete
        assert not store.exists(), 'the journal was kept'

    def test_a_claim_the_host_cannot_confirm_is_work(self, tree, capsys):
        """A claim the host could NOT confirm is work too: the resource is on
        the host, it is not ours to remove, and the operator has to look at
        it. A rollback that answered "nothing to roll back" there would be
        answering about the wrong thing.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal(
            owned={'user': 'adopted'},
            proofs={},
            pending={'user': PendingClaim(key='user', fact='')},
        ))
        complete = build_rollback(ctx, store).run()
        captured = capsys.readouterr()
        assert 'nothing to roll back' not in captured.out, captured.out
        assert not complete, 'a rollback with an unresolved claim is not complete'
        assert store.exists(), 'the journal was destroyed'
        assert 'look at it by hand' in captured.err, captured.err


class TestAPendingClaimIsJudgedByWhatTheHostProves:
    """A pending claim is an INTENT, and the two ways it can fail differ.

    A claim the host PROVES is somebody else's is not our work: nothing of
    ours is left there, so the rollback is finished and the journal goes. A
    claim the host cannot tell apart from ours MAY be ours: it is kept, the
    journal is KEPT and the operator is told.

    The rule the sudoers contract writes down, applied to the claims a
    failed apply left behind.
    """

    def _a_host_whose_agent_carries_another_uid(self, tree):
        """The account on the host is provably somebody else's."""
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 9999, 9999, str(tree.agent_home), '/bin/bash')
        return ctx

    def test_a_pending_claim_that_is_provably_foreign_does_not_keep_the_journal(self, tree, capsys):
        ctx = self._a_host_whose_agent_carries_another_uid(tree)
        store = StateStore(tree.tmp / 'state')
        store.save(
            record_passwd(
                _journal(owned={}, proofs={}, pending={'user': PendingClaim(key='user', fact=str(UID))}),
                'P',
            )
        )
        complete = build_rollback(ctx, store).run()
        captured = capsys.readouterr()
        assert complete, "a claim that is provably somebody else's is not our unfinished work"
        assert not store.exists(), 'the journal was destroyed'
        assert 'it is not the one this apply created' in captured.err, captured.err

    def test_a_pending_claim_the_host_cannot_tell_keeps_the_journal(self, tree, capsys):
        """The claim names no number, so the resource cannot be told apart.

        It MAY be the one this apply was about to create — so it is kept, the
        journal is KEPT, and the operator is told to look at it.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(
            record_passwd(
                _journal(owned={}, proofs={}, pending={'user': PendingClaim(key='user', fact='')}),
                'P',
            )
        )
        complete = build_rollback(ctx, store).run()
        captured = capsys.readouterr()
        assert not complete, 'a claim nobody can tell apart is unfinished work'
        assert store.exists(), 'the journal was destroyed'
        assert 'look at it by hand' in captured.err, captured.err


class TestTheIdentitiesAreReadAgainBeforeTheRemoval:
    """The identity of a resource is read NOW, right before it goes.

    The plan was built a moment earlier, and the window between the check
    and the removal cannot be closed. What it CAN do is notice a resource
    that was replaced in between — and keep it.
    """

    def _planned(self, tree):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal())
        rollback = build_rollback(ctx, store)
        return ctx, rollback, rollback.build_plan()

    def test_a_private_group_that_was_replaced_is_kept(self, tree, capsys):
        ctx, rollback, plan = self._planned(tree)
        # The group was replaced after the plan was built: another gid now.
        ctx.accounts.groups[AGENT] = GroupEntry(AGENT, 9999, ())
        rollback._execute_account(plan.account)
        captured = capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_own_group'] is False
        assert 'kept the agent group' in captured.err, captured.err
        assert '9999' in captured.err, captured.err

    def test_the_collaboration_group_is_checked_on_its_own(self, tree, capsys):
        """The two groups are checked SEPARATELY: one of them may not hide
        behind the other.
        """
        ctx, rollback, plan = self._planned(tree)
        ctx.accounts.groups[SEAM] = GroupEntry(SEAM, 9999, ())
        rollback._execute_account(plan.account)
        captured = capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_group'] is False
        assert ctx.ansible.variables['agent_remove_own_group'] is True
        assert 'kept the agent-dev group' in captured.err, captured.err

    def test_a_group_that_cannot_be_read_is_kept(self, tree, capsys):
        ctx, rollback, plan = self._planned(tree)

        def unreadable(name):
            raise OSError(13, 'Permission denied')

        ctx.accounts.group = unreadable
        rollback._execute_account(plan.account)
        captured = capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_own_group'] is False
        assert 'could not be read' in captured.err, captured.err

    def test_a_group_that_is_already_gone_is_not_a_problem(self, tree, capsys):
        ctx, rollback, plan = self._planned(tree)
        ctx.accounts.groups.pop(AGENT)
        rollback._execute_account(plan.account)
        captured = capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_own_group'] is False
        assert 'already gone' in captured.out, captured.out


class TestThePrivateGroupFollowsTheAccount:
    """The private group belongs to the account — while the account uses it.

    The absence of an exception is not a proof that the account is gone: a
    planner may refuse to remove the account because of a uid that does not
    match, and the group would still be taken away from an account that is
    right there.
    """

    def test_a_group_the_account_still_uses_is_kept(self, tree, capsys):
        """The account stays and still points at the group: removing the
        group would leave the account without the group its files are owned
        by.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal(
            owned={'user': 'adopted', 'own-group': 'created'},
            proofs={'own-group': str(OWN_GID)},
        ))
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        captured = capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_own_group'] is False
        assert 'still uses it as its primary group' in captured.err, captured.err

    def test_a_group_the_account_does_not_use_may_go(self, tree, capsys):
        """The account stays, but it does not point at the group any more:
        the group is free to go.
        """
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, UID, 3000, str(tree.agent_home), '/bin/bash')
        store = StateStore(tree.tmp / 'state')
        store.save(_journal(
            owned={'user': 'adopted', 'own-group': 'created'},
            proofs={'own-group': str(OWN_GID)},
        ))
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_own_group'] is True

    def test_an_account_that_was_removed_frees_its_group(self, tree, capsys):
        """The account goes in this very run, so the group it used is free."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal())
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_user'] is True
        assert ctx.ansible.variables['agent_remove_own_group'] is True

    def test_an_account_that_cannot_be_read_keeps_the_group(self, tree, capsys):
        """A state nobody could read is not a proof in either direction — and
        the group is kept.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal())
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()

        def unreadable(name):
            raise OSError(13, 'Permission denied')

        ctx.accounts.passwd = unreadable
        rollback._execute_account(plan.account)
        captured = capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_user'] is False
        assert ctx.ansible.variables['agent_remove_own_group'] is False
        assert 'could not be read' in captured.err, captured.err


class TestTheHomeIsAResourceOfItsOwn:
    """The home is not a part of the account: it is a resource of its own.

    It is OURS only when this apply created it: a home that was already
    there belongs to somebody else, and nothing may take it away.
    """

    def test_a_home_this_apply_created_goes_on_its_own(self, tree, capsys):
        """The home this apply created goes with an rmdir — and the removal of
        the ACCOUNT never takes it: a `userdel --remove` would delete the
        data of an agent along with it.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal(created_home=True))
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_user'] is True
        assert ctx.ansible.variables['agent_remove_home_dir'] is True

    def test_a_home_that_was_there_before_is_never_removed(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal(created_home=False))
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_home_dir'] is False
        assert ctx.ansible.variables['agent_remove_private_dirs'] == []

    def test_an_empty_home_goes_when_the_account_stays(self, tree, capsys):
        """The account this tool adopted stays — and the empty home this tool
        made for it is this tool's to take back.
        """
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal(owned={'user': 'adopted'}, proofs={}, created_home=True))
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_user'] is False
        assert ctx.ansible.variables['agent_remove_home_dir'] is True

    def test_the_home_of_an_account_this_tool_created_is_kept_when_it_holds_data(
        self, tree, capsys
    ):
        """The account this tool created goes, and the home stays: the data in
        it is not this tool's to delete, and the rollback says it is unfinished.
        """
        (tree.agent_home / 'notes.txt').write_text('work', encoding='utf-8')
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal(created_home=True))
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_user'] is True
        assert ctx.ansible.variables['agent_remove_home_dir'] is False
        assert 'holds data this tool did not create' in (plan.account.incomplete or '')

    def test_a_home_that_holds_data_is_kept(self, tree, capsys):
        """Data that appeared in the home after the apply is not this tool's
        to delete — the home stays and the rollback says it is unfinished.
        """
        (tree.agent_home / 'notes.txt').write_text('work', encoding='utf-8')
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal(owned={'user': 'adopted'}, proofs={}, created_home=True))
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        captured = capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_home_dir'] is False
        assert 'holds data this tool did not create' in (plan.account.incomplete or '')
        assert 'kept the home' in captured.err, captured.err

    def test_the_private_directories_go_first(self, tree, capsys):
        """The private state directories this apply made are ours — and they
        go first, so the home they sit in can go after them.
        """
        (tree.agent_home / '.gradle').mkdir()
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal(owned={'user': 'adopted'}, proofs={}, created_home=True))
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_private_dirs'] == [str(tree.agent_home / '.gradle')]
        assert ctx.ansible.variables['agent_remove_home_dir'] is True

    def test_a_private_directory_that_holds_data_is_kept(self, tree, capsys):
        """A directory that holds data is not this tool's to delete — and the
        home that holds it stays too.
        """
        gradle = tree.agent_home / '.gradle'
        gradle.mkdir()
        (gradle / 'cache.bin').write_text('x', encoding='utf-8')
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal(owned={'user': 'adopted'}, proofs={}, created_home=True))
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_private_dirs'] == []
        assert ctx.ansible.variables['agent_remove_home_dir'] is False
        assert 'holds data this tool did not create' in (plan.account.incomplete or '')

    def test_a_home_that_cannot_be_read_is_kept(self, tree, capsys, monkeypatch):
        """A directory nobody may look into is a directory nobody may touch."""
        real = os.listdir

        def listdir(path):
            if str(path) == str(tree.agent_home):
                raise PermissionError(13, 'Permission denied')
            return real(path)

        monkeypatch.setattr(os, 'listdir', listdir)
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal(owned={'user': 'adopted'}, proofs={}, created_home=True))
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        captured = capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_home_dir'] is False
        assert 'could not be read' in captured.err, captured.err

    def test_a_journal_of_the_old_version_keeps_the_home(self, tree):
        """A record written before the home was tracked says nothing about it,
        and the honest answer for it is "the home was there before".
        """
        store = StateStore(tree.tmp / 'state')
        store.save(State(version=5, owned={'user': 'created', 'group': 'created'}))
        state = store.load()
        assert state.version == 7
        assert state.created_home is False

class TestTheAccountDoesNotTakeThePrivateGroupWithIt:
    """`userdel` takes the account's PRIMARY group with it.

    A group this tool ADOPTED is not the tool's to remove: the rollback takes
    a group back only when the journal says it created one. So the account is
    moved onto another group BEFORE it goes — and when it cannot be moved, the
    account stays.
    """

    def _the_rollback_of(self, tree, journal):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(journal)
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        return ctx, plan

    def test_the_account_is_moved_off_a_group_this_tool_adopted(self, tree, capsys):
        ctx, _plan = self._the_rollback_of(
            tree,
            _journal(
                owned={'user': 'created', 'group': 'created', 'own-group': 'adopted'},
                proofs={'user': str(UID)},
            ),
        )
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_user'] is True
        assert ctx.ansible.variables['agent_remove_own_group'] is False
        assert ctx.ansible.variables['agent_move_account_to'] == SEAM

    def test_a_group_this_tool_created_goes_with_the_account(self, tree, capsys):
        """The private group is the tool's to remove: `userdel` taking it with
        the account is what the rollback wants, and nothing is moved.
        """
        ctx, _plan = self._the_rollback_of(tree, _journal())
        capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_own_group'] is True
        assert ctx.ansible.variables['agent_move_account_to'] == ''

    def test_an_account_that_uses_another_group_is_not_moved(self, tree, capsys):
        """The account's PRIMARY group is another one: `userdel` takes nothing
        else with it, so nothing is moved.
        """
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, UID, GROUP_GID, str(tree.agent_home), '/bin/bash')
        store = StateStore(tree.tmp / 'state')
        store.save(
            _journal(
                owned={'user': 'created', 'group': 'created', 'own-group': 'adopted'},
                proofs={'user': str(UID)},
            )
        )
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        rollback._execute_account(plan.account)
        capsys.readouterr()
        assert ctx.ansible.variables['agent_move_account_to'] == ''

    def test_an_account_that_cannot_be_moved_stays(self, tree, capsys):
        """There is no group to move the account onto: the account stays, and
        the rollback says why it stays.
        """
        ctx = tree.context(seam_exists=False)
        store = StateStore(tree.tmp / 'state')
        store.save(
            _journal(
                owned={'user': 'created', 'group': 'created', 'own-group': 'adopted'},
                proofs={'user': str(UID)},
            )
        )
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        why = rollback._execute_account(plan.account)
        captured = capsys.readouterr()
        assert ctx.ansible.variables['agent_remove_user'] is False
        assert ctx.ansible.variables['agent_move_account_to'] == ''
        assert "not this tool's to remove" in (why or '')
        assert 'kept the agent account' in captured.err, captured.err

class TestTheSudoersRuleDecidesWhetherTheRollbackIsFinished:
    """The rule this tool wrote is a resource of the rollback.

    The rollback is finished only when every resource it owns is gone — and
    the rule is one of them. An ADOPTED rule is not this tool's to remove,
    so it does not make the rollback unfinished: the tool owes the host
    nothing about a file it did not write. An OWNED rule that could not be
    taken back does: the rule is still on the host, and a rollback that
    called itself finished would destroy the journal that says so.
    """

    def _installed(self, tree, ownership='created'):
        """A host where the rule is on the disk, and a journal that claims it."""
        ctx = tree.context()
        path = pathlib.Path(ctx.cfg.sudoers_path)
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        store = StateStore(tree.tmp / 'state')
        state = _journal(owned={'user': 'created'})
        identity = read_the_file_at(path)[1] if ownership == 'created' else None
        store.save(record_sudoers(state, ownership, identity))
        return ctx, store, path

    def test_a_rule_that_was_changed_keeps_the_journal(self, tree, capsys):
        """The rule on the disk is not the rule this tool wrote: it is kept,
        and the rollback is NOT finished."""
        ctx, store, path = self._installed(tree)
        path.write_text('somebody else wrote this\n', encoding='utf-8')
        complete = build_rollback(ctx, store).run()
        captured = capsys.readouterr()
        assert not complete, 'a rule this tool created and could not take back is not finished'
        assert store.exists(), 'the journal was destroyed'
        assert 'the sudoers rule is not what this script wrote' in captured.err, captured.err

    def test_a_rule_that_was_replaced_keeps_the_journal(self, tree, capsys):
        """The very same rule in ANOTHER file: the bytes are not the proof,
        the identity is."""
        ctx, store, path = self._installed(tree)
        path.unlink()
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        complete = build_rollback(ctx, store).run()
        captured = capsys.readouterr()
        assert not complete, 'a rule this tool created and could not take back is not finished'
        assert store.exists(), 'the journal was destroyed'
        assert 'the sudoers file there is not the one this script created' in captured.err, captured.err

    def test_a_rule_the_journal_cannot_name_keeps_the_journal(self, tree, capsys):
        """A record written before this tool kept an identity names no file:
        the rule cannot be confirmed as this tool's, so it is kept."""
        ctx = tree.context()
        path = pathlib.Path(ctx.cfg.sudoers_path)
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        store = StateStore(tree.tmp / 'state')
        store.save(record_sudoers(_journal(owned={'user': 'created'}), 'created', None))
        complete = build_rollback(ctx, store).run()
        captured = capsys.readouterr()
        assert not complete, 'a rule that cannot be confirmed is not finished'
        assert store.exists(), 'the journal was destroyed'
        assert 'cannot confirm which sudoers file it created' in captured.err, captured.err

    def test_an_adopted_rule_does_not_keep_the_journal(self, tree, capsys):
        """An adopted rule is not this tool's to remove — and it does not make
        the rollback unfinished."""
        ctx, store, path = self._installed(tree, ownership='adopted')
        complete = build_rollback(ctx, store).run()
        captured = capsys.readouterr()
        assert complete, 'a rule this tool did not write does not make the rollback unfinished'
        assert not store.exists(), 'the journal was kept'
        assert path.exists(), 'an adopted rule was removed'
        assert 'adopted it rather than created it' in captured.err, captured.err

    def test_a_rule_that_is_not_there_does_not_keep_the_journal(self, tree, capsys):
        """A resource that is not on the host is not a failure: there is
        nothing left to remove."""
        ctx, store, path = self._installed(tree)
        path.unlink()
        complete = build_rollback(ctx, store).run()
        assert complete, 'a rule that is not there is nothing to roll back'
        assert not store.exists(), 'the journal was kept'

    def test_the_reason_names_the_resource_that_was_kept(self, tree, capsys):
        """The reason the journal was kept names the resource that is still
        there — and not the first thing that happened to be wrong."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal())
        rollback = build_rollback(ctx, store)
        # The private group was replaced: it is kept, and the rollback is not
        # finished.
        ctx.accounts.groups[AGENT] = GroupEntry(AGENT, 9999, ())
        complete = rollback.run()
        captured = capsys.readouterr()
        assert not complete, 'a kept resource is not a finished rollback'
        assert store.exists(), 'the journal was destroyed'
        assert 'the agent private group on the host is not the one this apply created' in captured.err, captured.err

    def test_a_plan_that_is_not_restorable_always_names_a_reason(self, tree):
        """The summary can only name what the plan wrote down: a plan that is
        not restorable and names no reason would leave the operator with a
        journal and no words."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        store.save(_journal(owned={'user': 'adopted'}))
        plan = build_rollback(ctx, store).build_plan()
        assert plan.account.restorable is False
        assert plan.account.incomplete, 'a plan that is not restorable names no reason'

