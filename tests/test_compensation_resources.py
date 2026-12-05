"""The resources the compensation takes back, one at a time.

The review round that produced this file asked three questions of the undo of
a failed phase:

* the LINGERING of an account the phase only FOUND — the compensation restores
  the state the phase found, and it does not guess a state nobody could read;
* the HOME — a resource of its own when the account stays, and it goes only
  while it holds nothing;
* the PRIVATE GROUP — it goes only while no account depends on it, and the
  dependence is read NOW, not remembered.
"""

import pathlib
import re

from agent_isolation.accounts import PasswdEntry
from agent_isolation.errors import CompensationStatus
from agent_isolation.rollback import UNDO_RESOURCES, UNDO_STEP_ORDER
from agent_isolation.state import RemovedGroup, State, StateStore, UndoRequest
from support.builders import AGENT, build_rollback

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

#: The playbook is data: the steps it knows are read out of it.
PLAYBOOK = (REPO_ROOT / 'src' / 'agent_isolation' / 'ansible' / 'agent-account.yml').read_text(encoding='utf-8')


def _the_undo(
    tree,
    *,
    owned=None,
    observed=None,
    removed=None,
    created_private_dirs=(),
    agent_uid=2001,
    own_group_gid=2001,
    group_gid=2002,
    created_home=False,
    linger='unknown',
):
    """A rollback that undoes a failed phase, and the host it undoes on.

    The identities are the ones the fake host really has: the account is uid
    2001, its own group gid 2001 and the collaboration group gid 2002.
    """
    ctx = tree.context()
    store = StateStore(tree.tmp / 'state')
    intent = State(
        owned=owned or {'user': 'created', 'group': 'created', 'own-group': 'created'},
        observed_members=observed or {},
        removed_groups=list(removed or []),
    )
    request = UndoRequest(
        intent=intent,
        account_uid=agent_uid,
        own_group_gid=own_group_gid,
        group_gid=group_gid,
        created_home=created_home,
        linger=linger,
        created_private_dirs=tuple(created_private_dirs),
    )
    return ctx, build_rollback(ctx, store), request


def _steps(ctx):
    """The steps the compensation ran, in the order it ran them."""
    return [call['variables'].get('agent_step') for call in ctx.ansible.calls]


def _the_step(ctx, step):
    """The variables of ONE step, or None when the step did not run."""
    for call in ctx.ansible.calls:
        if call['variables'].get('agent_step') == step:
            return call['variables']
    return None


def _a_playbook_that_fails_on(ctx, step, message='the step failed'):
    """A playbook that refuses ONE step and plays the rest.

    The failed step changed NOTHING on the host: the fake host answers the
    questions that come after it with the state the failure left behind.
    """
    ctx.ansible.fails_on[step] = message


def _an_account_whose_primary_group_is(ctx, name):
    """The account points at another group — as it does after its own primary
    group was put back.
    """
    gid = ctx.accounts.group(name).gid
    entry = ctx.accounts.passwd(AGENT)
    ctx.accounts.users[AGENT] = PasswdEntry(AGENT, entry.uid, gid, entry.home, entry.shell)


class TestTheCompensationRestoresTheLingering:
    """The LINGERING is a fact about the host as it was, and the compensation
    puts it back that way.

    A lingering that was ALREADY there is not this tool's to turn off, and a
    state that could not be READ is not a state to guess at: "unknown" is not
    "no".
    """

    def test_a_lingering_that_existed_before_the_phase_stays_enabled(self, tree, capsys):
        """The account was ALREADY lingering, and the phase found it that way.

        The compensation puts it back that way: the lingering stays, because a
        manager this tool did not start is not this tool's to stop.
        """
        ctx, rollback, request = _the_undo(
            tree, owned={'user': 'adopted', 'group': 'adopted'}, linger='yes'
        )

        rollback.compensate(request)
        err = capsys.readouterr().err

        assert 'linger' not in _steps(ctx), _steps(ctx)
        assert 'already lingering before this phase' in err, err

    def test_a_lingering_that_was_off_before_the_phase_is_off_again(self, tree):
        """The phase enabled the lingering, and the compensation turns it off
        again: the account is back the way the phase found it.
        """
        ctx, rollback, request = _the_undo(
            tree, owned={'user': 'adopted', 'group': 'adopted'}, linger='no'
        )

        rollback.compensate(request)

        assert 'linger' in _steps(ctx), _steps(ctx)
        assert _the_step(ctx, 'linger')['agent_linger_baseline'] == 'no'

    def test_a_created_account_leaves_no_lingering_behind(self, tree):
        """An account the phase CREATED had no manager before it: its baseline
        is "no" whatever was recorded, and the account goes with its manager.
        """
        ctx, rollback, request = _the_undo(tree, linger='unknown')

        rollback.compensate(request)

        assert 'account' in _steps(ctx), _steps(ctx)
        assert _the_step(ctx, 'account')['agent_linger_baseline'] == 'no'

    def test_an_unreadable_state_is_not_guessed_at(self, tree):
        """Nobody could read the state before the phase.

        So the compensation does not change the lingering at all: turning it
        off would take away a manager this tool did not start, and leaving it
        on may leave a manager running that it did. It says so instead.
        """
        ctx, rollback, request = _the_undo(
            tree, owned={'user': 'adopted', 'group': 'adopted'}, linger='unknown'
        )

        report = rollback.compensate(request)

        assert 'linger' not in _steps(ctx), _steps(ctx)
        assert 'could not be read' in report.detail, report.detail
        assert report.status is CompensationStatus.PARTIAL, report.detail


class TestTheCompensationTakesTheHomeBack:
    """The HOME is a resource of its own when the account stays.

    The account of an ADOPTED account is not this tool's to remove, and the
    home the phase created is not that account's to keep: it is an empty
    directory this tool made, and it goes with an RMDIR — while it holds
    nothing.
    """

    def test_an_empty_home_the_phase_created_is_taken_back(self, tree):
        """The account stays, and the home the phase created goes on its own."""
        ctx, rollback, request = _the_undo(
            tree, owned={'user': 'adopted', 'group': 'adopted'}, created_home=True
        )

        rollback.compensate(request)

        assert 'home' in _steps(ctx), _steps(ctx)
        assert _the_step(ctx, 'home')['agent_remove_home_dir'] is True
        assert _the_step(ctx, 'home')['agent_remove_user'] is False, 'the account went with the home'

    def test_a_home_that_holds_data_is_kept_and_named(self, tree):
        """What is in the home may not be this tool's to delete.

        The data survives, the home is kept, and the report says so: the host
        is half the way back, and the operator has to know what is still there.
        """
        (tree.agent_home / 'work').write_text('data', encoding='utf-8')
        ctx, rollback, request = _the_undo(
            tree, owned={'user': 'adopted', 'group': 'adopted'}, created_home=True
        )

        report = rollback.compensate(request)

        assert 'home' not in _steps(ctx), _steps(ctx)
        assert (tree.agent_home / 'work').read_text(encoding='utf-8') == 'data', 'the data was deleted'
        assert report.status is CompensationStatus.PARTIAL, report.detail
        assert 'kept the home' in report.detail, report.detail

    def test_a_home_that_existed_before_the_apply_is_never_removed(self, tree):
        """It belongs to somebody else: the compensation does not touch it."""
        ctx, rollback, request = _the_undo(
            tree, owned={'user': 'adopted', 'group': 'adopted'}, created_home=False
        )

        rollback.compensate(request)

        assert 'home' not in _steps(ctx), _steps(ctx)

    def test_a_home_that_holds_only_what_the_compensation_removes_goes(self, tree):
        """The private state directories come first, and then the home is
        empty — so the home goes too.
        """
        private = tree.agent_home / '.gradle'
        private.mkdir()
        ctx, rollback, request = _the_undo(
            tree,
            owned={'user': 'adopted', 'group': 'adopted'},
            created_home=True,
            created_private_dirs=(str(private),),
        )

        rollback.compensate(request)

        steps = _steps(ctx)
        assert 'private-state' in steps, steps
        assert 'home' in steps, steps
        assert steps.index('private-state') < steps.index('home'), steps

    def test_the_home_of_a_created_account_goes_with_the_account(self, tree):
        """The account and its home are one removal there: userdel --remove
        takes both, and the home is not taken twice.
        """
        ctx, rollback, request = _the_undo(tree, created_home=True)

        rollback.compensate(request)

        assert _the_step(ctx, 'account')['agent_remove_home'] is True
        assert 'home' not in _steps(ctx), _steps(ctx)


class TestThePrivateGroupIsKeptWhileTheAccountNeedsIt:
    """The private group is the ACCOUNT's group.

    It may be taken back only while no account depends on it, and the
    dependence is read NOW: the planner may have refused to remove the
    account, the removal may have failed, and the primary group may not have
    been put back. A state that cannot be read keeps the group.
    """

    def test_an_account_that_may_not_be_removed_keeps_its_group(self, tree):
        """The account is kept — its uid is not the one this apply created —
        and an account that stays keeps the group it points at.
        """
        ctx, rollback, request = _the_undo(tree, agent_uid=9999)

        report = rollback.compensate(request)

        assert 'account' not in _steps(ctx), _steps(ctx)
        assert 'private-group' not in _steps(ctx), _steps(ctx)
        assert 'the private group was kept' in report.detail, report.detail

    def test_a_primary_group_that_could_not_be_put_back_keeps_the_group(self, tree):
        """The account pointed at a privileged group before the phase, and the
        compensation could not give it back: the account still points at the
        private group, so the private group stays.
        """
        ctx, rollback, request = _the_undo(
            tree,
            owned={'user': 'adopted', 'group': 'adopted', 'own-group': 'created'},
            removed=[RemovedGroup(group='docker', gid=969, primary=True)],
        )
        _a_playbook_that_fails_on(ctx, 'memberships', 'the membership could not be restored')

        report = rollback.compensate(request)

        assert 'private-group' not in _steps(ctx), _steps(ctx)
        assert 'the private group was kept' in report.detail, report.detail

    def test_an_account_that_could_not_be_removed_keeps_its_group(self, tree):
        """The removal failed, so the account is still there — and it still
        needs its group.
        """
        ctx, rollback, request = _the_undo(tree)
        _a_playbook_that_fails_on(ctx, 'account', 'the account is busy')

        report = rollback.compensate(request)

        assert 'private-group' not in _steps(ctx), _steps(ctx)
        assert 'the private group was kept' in report.detail, report.detail

    def test_a_group_nobody_depends_on_goes(self, tree):
        """The account went with the group it pointed at, so nothing depends
        on the private group any more.
        """
        ctx, rollback, request = _the_undo(tree)

        rollback.compensate(request)

        assert 'account' in _steps(ctx), _steps(ctx)
        assert 'private-group' in _steps(ctx), _steps(ctx)

    def test_an_account_that_got_its_primary_group_back_frees_the_group(self, tree):
        """The account points at the group it had before the phase, and it is
        in no other group: the private group this phase created is free.
        """
        ctx, rollback, request = _the_undo(
            tree,
            owned={'user': 'adopted', 'group': 'adopted', 'own-group': 'created'},
            removed=[RemovedGroup(group='docker', gid=969, primary=True)],
        )
        _an_account_whose_primary_group_is(ctx, 'docker')

        rollback.compensate(request)

        assert 'private-group' in _steps(ctx), _steps(ctx)

    def test_a_state_that_cannot_be_read_keeps_the_group(self, tree, monkeypatch):
        """A check that FAILS is not a free group: the group is kept."""
        ctx, rollback, request = _the_undo(tree)
        action = rollback.build_plan(request.intent, undo=request).account

        def unreadable(name):
            raise OSError(13, 'permission denied')

        monkeypatch.setattr(ctx.accounts, 'passwd', unreadable)

        assert rollback._the_private_group_is_free(action) is False


class TestTheOrderAndTheContractAreInOnePlace:
    """The order the scope is taken back in lives HERE, in Python, and the
    playbook is only the executor of the concrete operations.

    So the two cannot drift apart silently: every step the compensation names
    is a step the playbook knows, and every resource the compensation may take
    back is named in the contract — with the condition under which it goes.
    """

    def test_every_step_the_compensation_names_is_a_step_the_playbook_knows(self):
        known = set()
        for line in PLAYBOOK.splitlines():
            match = re.search(r"agent_step in \[(.*)\]", line)
            if match:
                known.update(part.strip().strip("'") for part in match.group(1).split(','))
        missing = [step for step in UNDO_STEP_ORDER if step not in known]
        assert not missing, f'the playbook does not know these steps: {missing}'

    def test_the_contract_names_every_step_and_its_condition(self):
        assert [name for name, _ in UNDO_RESOURCES] == list(UNDO_STEP_ORDER)
        for name, condition in UNDO_RESOURCES:
            assert condition, f'the resource {name} has no condition'

    def test_the_home_comes_after_the_private_state_directories(self):
        """The private state directories live inside the home, and the home is
        only removable while it is empty.
        """
        assert UNDO_STEP_ORDER.index('private-state') < UNDO_STEP_ORDER.index('home')

    def test_the_account_comes_before_the_private_group(self):
        """The private group is the account's own: the account goes first, and
        the group goes only while nothing depends on it.
        """
        assert UNDO_STEP_ORDER.index('account') < UNDO_STEP_ORDER.index('private-group')
