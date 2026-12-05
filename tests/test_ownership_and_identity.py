"""Who owns a resource — and WHICH one it is.

The review round that produced this file asked three questions of the
compensation of a failed phase:

* the HOME of an account that REPLACED the original one: a home belongs to
  whoever USES it, and the identity of that account says who that is;
* the OUTCOME of every resource: the journal follows the compensation's
  answer, and not a second look at the host — a resource that is still there
  is not proof of anything;
* a compensation that could not tell: the claim it leaves behind is not a
  PROVEN one, and no destructive rollback may act on it.
"""

import pytest

from agent_isolation.accounts import PasswdEntry
from agent_isolation.errors import AgentAccountError, ResourceOutcome
from agent_isolation.state import State, StateStore, UndoRequest, record_linger
from support.builders import AGENT, build_provisioner, build_rollback, the_reserved_uid

#: The uid the account on the fake host carries, and the one a phase is told
#: to create. They are the same until a test replaces one of them.
THE_UID = 2001


def _the_steps(ctx):
    """The steps the compensation ran, in the order it ran them."""
    return [call['variables'].get('agent_step') for call in ctx.ansible.calls]


def _a_compensation(tree, *, owned=None, created_home=False, agent_uid=THE_UID):
    """A compensation of a failed phase, and the host it runs on."""
    ctx = tree.context()
    store = StateStore(tree.tmp / 'state')
    intent = State(owned=owned if owned is not None else {'user': 'adopted'})
    request = UndoRequest(
        intent=intent,
        account_uid=agent_uid,
        own_group_gid=None,
        group_gid=None,
        created_home=created_home,
        linger='no',
        created_private_dirs=(),
    )
    return ctx, build_rollback(ctx, store), request


def _a_phase_that_failed(ctx, left_behind=()):
    """A phase that failed, and what it left behind.

    The fake host does not run a playbook, so the test says what the phase
    did before it failed. Only the FIRST call fails — the compensation that
    follows must run.
    """
    real = ctx.ansible.run
    failed = {'done': False}

    def run(variables, check=False):
        real(variables, check=check)
        if failed['done']:
            return
        failed['done'] = True
        for change in left_behind:
            change(ctx, variables)
        raise AgentAccountError('the phase failed')

    ctx.ansible.run = run


def _the_account_became_somebody_elses(host, variables):
    """The account that is on the host now is NOT the one the phase made.

    It carries another uid, and the home it uses is the home the phase
    created — the two facts together are what the compensation has to tell
    apart.
    """
    host.accounts.users[AGENT] = PasswdEntry(AGENT, 9999, 2001, variables['agent_home'], '/bin/bash')


class TestTheHomeFollowsTheAccount:
    """The HOME belongs to whoever USES it.

    The compensation of a failed phase removes the home the phase created —
    but only while the account that uses it is still the account the phase
    was told to create. A REPLACED account is somebody else's now, and its
    home is not this tool's to delete: not even an empty one.
    """

    def test_the_home_of_a_replaced_account_is_kept(self, tree):
        """The account carries another uid, so the home is not ours."""
        ctx, rollback, request = _a_compensation(tree, created_home=True)
        _the_account_became_somebody_elses(ctx, {'agent_home': str(tree.agent_home)})

        report = rollback.compensate(request)

        assert 'home' not in _the_steps(ctx), _the_steps(ctx)
        assert tree.agent_home.exists(), 'the home of somebody else was deleted'
        assert 'kept the home' in report.detail, report.detail

    def test_the_home_of_a_replaced_account_keeps_its_data(self, tree):
        """The data in it is theirs, and the whole directory is theirs."""
        (tree.agent_home / 'their-work').write_text('theirs\n', encoding='utf-8')
        ctx, rollback, request = _a_compensation(tree, created_home=True)
        _the_account_became_somebody_elses(ctx, {'agent_home': str(tree.agent_home)})

        rollback.compensate(request)

        assert (tree.agent_home / 'their-work').read_text(encoding='utf-8') == 'theirs\n', 'the data was deleted'

    def test_the_home_an_adopted_account_got_from_this_phase_goes(self, tree):
        """The account stays, and the home this phase created goes on its own.

        The account is the one the phase was told about — its uid is the one
        the phase found — so the home it uses is the directory this phase
        made, and it goes with an rmdir.
        """
        ctx, rollback, request = _a_compensation(tree, created_home=True)

        rollback.compensate(request)

        assert 'home' in _the_steps(ctx), _the_steps(ctx)
        assert not tree.agent_home.exists(), 'the home this phase created was left behind'

    def test_a_home_that_holds_data_is_kept(self, tree):
        """What is in it may not be this tool's to delete."""
        (tree.agent_home / 'work').write_text('data\n', encoding='utf-8')
        ctx, rollback, request = _a_compensation(tree, created_home=True)

        report = rollback.compensate(request)

        assert 'home' not in _the_steps(ctx), _the_steps(ctx)
        assert (tree.agent_home / 'work').read_text(encoding='utf-8') == 'data\n', 'the data was deleted'
        assert 'kept the home' in report.detail, report.detail

    def test_an_account_that_could_not_be_removed_keeps_its_home(self, tree):
        """The removal failed, so the account — and its home — stay.

        The home goes with the account, and a home that is taken away while
        the account it belongs to is still there is a home somebody else has
        to live in.
        """
        ctx, rollback, request = _a_compensation(
            tree, owned={'user': 'created'}, created_home=True
        )
        ctx.ansible.fails_on['account'] = 'the account is busy'

        report = rollback.compensate(request)

        assert 'home' not in _the_steps(ctx), _the_steps(ctx)
        assert tree.agent_home.exists(), 'the home was deleted while the account was still there'
        assert 'could not be taken back' in report.detail, report.detail


class TestTheOutcomeDecidesTheClaim:
    """The compensation says what became of EACH resource, and the journal
    follows THAT.

    A resource that is still there is not a proof of anything: a second
    administrator may have created the same name in the seconds between the
    failure and the compensation. So the claim survives only where the
    compensation could PROVE that the resource is this tool's.
    """

    def test_the_compensation_says_what_became_of_each_resource(self, tree):
        """One outcome per resource, and the outcome names the resource."""
        _ctx, rollback, request = _a_compensation(tree, owned={'user': 'created'})

        report = rollback.compensate(request)

        assert report.outcome_for('user') is ResourceOutcome.REMOVED, report.outcomes

    def test_a_resource_that_was_removed_loses_its_claim(self, tree):
        """It is gone: there is nothing left to own."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        store = StateStore(tree.tmp / 'state')

        def the_phase_created_the_account(host, variables):
            host.accounts.users[AGENT] = PasswdEntry(
                AGENT, variables['agent_uid'], variables['agent_uid'], variables['agent_home'], '/bin/bash'
            )

        _a_phase_that_failed(ctx, [the_phase_created_the_account])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') is None, saved.owned
        assert saved.identity_of('user') is None, saved.identities

    def test_a_kept_foreign_resource_does_not_keep_its_claim(self, tree):
        """The account on the host is somebody else's, and it is still there.

        The claim about it is DROPPED: a claim that says "created" for an
        account this script never made makes a later rollback delete somebody
        else's account.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        store = StateStore(tree.tmp / 'state')

        _a_phase_that_failed(ctx, [_the_account_became_somebody_elses])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') is None, saved.owned
        assert saved.identity_of('user') is None, saved.identities

    def test_a_kept_resource_of_ours_keeps_its_claim_and_its_identity(self, tree):
        """The removal failed, so the account is still there — and it is still
        OURS.

        The claim AND the identity stay: a later rollback may act on it
        safely, and it knows WHICH account it is.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        store = StateStore(tree.tmp / 'state')
        expected = the_reserved_uid(ctx.cfg, ctx.accounts)

        def the_phase_created_the_account(host, variables):
            host.accounts.users[AGENT] = PasswdEntry(
                AGENT, variables['agent_uid'], variables['agent_uid'], variables['agent_home'], '/bin/bash'
            )

        _a_phase_that_failed(ctx, [the_phase_created_the_account])
        ctx.ansible.fails_on['account'] = 'the account is busy'
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') == 'created', saved.owned
        assert saved.identity_of('user') == expected, saved.identities

    def test_the_identity_of_what_this_tool_created_is_kept_in_the_journal(self, tree):
        """The uid and the gids are RESERVED before the playbook runs, and
        they are written with the claim.

        A record that says "created" without saying WHICH is a record that
        makes a later rollback remove whatever holds the name by then.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        store = StateStore(tree.tmp / 'state')
        expected_uid = the_reserved_uid(ctx.cfg, ctx.accounts)

        build_provisioner(ctx, store).apply()

        # The numbers the playbook was told to create the resources with: the
        # journal says the SAME ones, so a later rollback knows which
        # account it is talking about.
        declaration = ctx.ansible.calls[0]['variables']
        saved = State.from_json(store.path.read_text())
        assert saved.identity_of('user') == expected_uid, saved.identities
        assert saved.identity_of('user') == declaration['agent_uid'], saved.identities
        assert saved.identity_of('group') == declaration['agent_group_gid'], saved.identities
        assert saved.identity_of('own-group') == declaration['agent_gid'], saved.identities

    def test_a_replaced_account_is_not_removed_by_a_later_rollback(self, tree):
        """The journal says "created" and WHICH uid it created.

        The account on the host carries another one: it was replaced, and it
        is somebody else's — so the rollback keeps it and says so.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()

        rollback_ctx = tree.context(roots=(tree.wt,), agent_exists=True)
        rollback_ctx.accounts.users[AGENT] = PasswdEntry(
            AGENT, 9999, 2001, str(tree.agent_home), '/bin/bash'
        )
        rollback = build_rollback(rollback_ctx, store)
        state = store.load()
        plan = rollback.build_plan(state, rollback.collect_facts(state))

        assert plan.account.remove_user is False, 'the rollback would delete an account it never created'
        assert any('kept the agent account' in refusal for refusal in plan.account.refusals), plan.account.refusals

    def test_a_record_without_an_identity_keeps_the_resource(self, tree):
        """A record written before the identity was known says "created" and
        nothing else.

        It cannot confirm that the account on the host is the one this tool
        made, and a resource it cannot confirm is a resource it keeps.
        """
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'created'}))
        rollback_ctx = tree.context(roots=(tree.wt,), agent_exists=True)
        rollback = build_rollback(rollback_ctx, store)
        state = store.load()
        plan = rollback.build_plan(state, rollback.collect_facts(state))

        assert plan.account.remove_user is False, 'the rollback deleted an account it could not confirm'
        assert any('kept the agent account' in refusal for refusal in plan.account.refusals), plan.account.refusals

    def test_a_repeated_apply_does_not_turn_a_kept_resource_into_ours(self, tree):
        """The account on the host was made by somebody else, and the apply
        that follows FINDS it.

        So the claim says "adopted": a resource that was there BEFORE this
        apply cannot be ours, and a claim about it cannot be wrong.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=True)
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 9999, 2001, str(tree.agent_home), '/bin/bash')
        store = StateStore(tree.tmp / 'state')

        build_provisioner(ctx, store).apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') == 'adopted', saved.owned
        assert saved.owns('user') is False, saved.owned


class TestTheRollbackReconcilesTheClaims:
    """The ROLLBACK learns from the host what the compensation learned from
    the phase.

    The same two transitions, in the same words: a resource that belongs to
    somebody else loses the claim, and a resource nobody could confirm keeps
    it as UNRESOLVED — a trail, not a permission.
    """

    def test_a_rollback_that_cannot_confirm_the_account_marks_the_claim_unresolved(self, tree):
        """A record written before the identity was known says "created" and
        nothing else.

        It cannot confirm that the account on the host is the one this tool
        made — so the claim does not stay a proven one: it becomes
        UNRESOLVED, the journal is kept, and the rollback is not complete.
        """
        store = StateStore(tree.tmp / 'state')
        store.save(record_linger(State(owned={'user': 'created'}), 'no'))
        ctx = tree.context(roots=(tree.wt,), agent_exists=True)

        complete = build_rollback(ctx, store).run()

        saved = State.from_json(store.path.read_text())
        assert complete is False, 'a rollback that kept an account it could not confirm is complete'
        assert store.exists(), 'the journal was destroyed'
        assert saved.owned.get('user') == 'unresolved', saved.owned
        assert saved.owns('user') is False, saved.owned

    def test_a_rollback_drops_the_claim_of_an_account_that_became_somebody_elses(self, tree):
        """The account on the host carries another uid: it is not this tool's.

        The claim about it goes — a claim that says "created" for an account
        this script never made makes a later rollback delete somebody else's
        account.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=True)
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 9999, 2001, str(tree.agent_home), '/bin/bash')
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'created'}, identities={'user': THE_UID}))

        build_rollback(ctx, store).run()

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') is None, saved.owned
        assert saved.identity_of('user') is None, saved.identities


class TestAFailedCompensationLeavesNoProvenClaim:
    """Nobody could tell, so nothing is PROVEN.

    A compensation that could not read the host — or one that did not run at
    all — leaves the claims UNRESOLVED: the resource may well be this tool's,
    and no destructive rollback may act on it until somebody has looked at
    the host by hand.
    """

    def test_a_compensation_that_could_not_read_the_host_leaves_no_proven_claim(self, tree):
        """The passwd database stopped answering.

        The compensation cannot tell what is on the host, so it cannot tell
        what is ours — and the claim it leaves behind is not a proven one.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        store = StateStore(tree.tmp / 'state')

        def the_phase_created_the_account_and_the_host_stopped_answering(host, variables):
            host.accounts.users[AGENT] = PasswdEntry(
                AGENT, variables['agent_uid'], variables['agent_uid'], variables['agent_home'], '/bin/bash'
            )

            def unreadable(name):
                raise OSError(5, 'input/output error')

            host.accounts.passwd = unreadable

        _a_phase_that_failed(ctx, [the_phase_created_the_account_and_the_host_stopped_answering])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') == 'unresolved', saved.owned
        assert saved.owns('user') is False, saved.owned

    def test_a_compensation_that_did_not_run_leaves_no_proven_claim(self, tree):
        """A session started while the phase was failing.

        The compensation does not run under it, so it has no opinion about
        any resource — and a claim it did not confirm is not a proven one.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        store = StateStore(tree.tmp / 'state')

        def the_phase_created_the_account_and_a_session_started(host, variables):
            host.accounts.users[AGENT] = PasswdEntry(
                AGENT, variables['agent_uid'], variables['agent_uid'], variables['agent_home'], '/bin/bash'
            )
            host.accounts.running[variables['agent_uid']] = [4242]

        _a_phase_that_failed(ctx, [the_phase_created_the_account_and_a_session_started])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') == 'unresolved', saved.owned
        assert saved.owns('user') is False, saved.owned

    def test_a_rollback_may_not_act_on_an_unresolved_claim(self, tree):
        """The resource is still there, and nobody could tell whose it is.

        So the rollback keeps it: an unresolved claim is a trail, not a
        permission.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        store = StateStore(tree.tmp / 'state')

        def the_phase_created_the_account_and_a_session_started(host, variables):
            host.accounts.users[AGENT] = PasswdEntry(
                AGENT, variables['agent_uid'], variables['agent_uid'], variables['agent_home'], '/bin/bash'
            )
            host.accounts.running[variables['agent_uid']] = [4242]

        _a_phase_that_failed(ctx, [the_phase_created_the_account_and_a_session_started])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        rollback_ctx = tree.context(roots=(tree.wt,), agent_exists=True)
        rollback = build_rollback(rollback_ctx, store)
        state = store.load()
        plan = rollback.build_plan(state, rollback.collect_facts(state))

        assert plan.account.remove_user is False, 'the rollback acted on a claim nobody could confirm'
