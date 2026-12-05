"""The recovery contract: what a partly executed apply leaves behind.

An apply is nine mutating stages, and a failure after any of them leaves the
earlier ones applied. This file is the battery that pins down what each stage
leaves behind — on the host, in the journal, and on the next attempt:

* the journal never claims a resource the host does not have: a "created"
  claim about an account the playbook never made would make a later rollback
  delete somebody else's account;
* a pending claim is an INTENT and not a fact: the rollback confirms it
  against the host before it acts on it, so a resource this apply made is
  undone and a resource somebody else made is kept;
* a retry converges, and the ownership the failed run recorded is not lost;
* `rollback` undoes what the journal records, and only that.
"""

import stat

import pytest

from agent_isolation.accounts import GroupEntry, PasswdEntry
from agent_isolation.errors import AgentAccountError
from agent_isolation.heavy import base_dir, pool_dir
from agent_isolation.runner import Result
from agent_isolation.state import State, StateStore
from support.builders import (
    AGENT,
    build_provisioner,
    build_rollback,
    the_reserved_gid,
    the_reserved_uid,
)

#: The `getfacl` answer every host in this file gives: a real dump, so the
#: snapshot is a snapshot and not an accident.
AN_ACL = '# file: /x\nuser::rwx\n'

#: The sudo listing of a host whose agent holds a rule — the escalation the
#: audit exists to catch.
A_SUDO_RULE = 'User agent may run the following commands:\n    (ALL) ALL\n'


def _a_host(tree, **kwargs):
    """A host whose ACLs can be read."""
    ctx = tree.context(**kwargs)
    ctx.runner.responses = ((('getfacl',), Result(0, AN_ACL, '')),)
    return ctx


def _the_playbook_makes_the_account(ctx, uid, gid, home):
    """The fake host's answer to phase 1: the account and its private group.

    The playbook is the only thing that creates them, and the fake host does
    not play it — so a test that says "phase 1 ran" says it here, with the
    uid and the gid this apply RESERVED. The account is then the one this
    tool made, and a journal that claims it can be checked against the host.
    """
    real = ctx.ansible.run

    def run(variables, check=False):
        result = real(variables, check=check)
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, uid, gid, home, '/bin/bash')
        ctx.accounts.groups[AGENT] = GroupEntry(AGENT, gid, ())
        return result

    ctx.ansible.run = run


def _failing_playbook(ctx, call, message='the playbook failed'):
    """A playbook that fails on the Nth call — one phase of the apply."""
    real = ctx.ansible.run
    calls = {'n': 0}

    def run(variables, check=False):
        calls['n'] += 1
        if calls['n'] == call:
            raise AgentAccountError(f'{message} on call {calls["n"]}')
        return real(variables, check=check)

    ctx.ansible.run = run


def _the_pool_of_four_with_a_budget_of_two(tree):
    """A pool whose budget no longer covers its slot files."""
    pool = tree.tmp / 'state' / 'heavy' / 'default'
    pool.mkdir(parents=True)
    for number in range(4):
        (pool / f'slot-{number}').touch()
    (pool / 'slots').write_text('2\n', encoding='utf-8')
    return pool


def _the_resources_on_the_host(ctx):
    """What the host has, in the words the journal uses."""
    cfg = ctx.cfg
    return {
        'user': ctx.accounts.passwd(cfg.agent_user) is not None,
        'group': ctx.accounts.group(cfg.agent_group) is not None,
        'own-group': ctx.accounts.group(cfg.agent_user) is not None,
        'heavy-base': base_dir(cfg).exists(),
        'heavy-pool': pool_dir(cfg).exists(),
    }


def _assert_the_journal_agrees_with_the_host(ctx, saved):
    """No claim about a resource the host does not have.

    A "created" claim about an account that is not there is a claim
    `rollback` believes — and it would delete somebody else's account. A
    pending claim about a resource that is not there is a claim about
    nothing: the playbook did not make it, so there is nothing to undo.
    """
    there = _the_resources_on_the_host(ctx)
    for key, how in saved.owned.items():
        if how != 'created' or key not in there:
            continue
        assert there[key], f'the journal claims it created the {key}, and the host does not have it'
    for key in saved.pending:
        assert there[key], f'the journal still claims the {key} is about to be created, and the host does not have it'


class TestTheRetirement:
    """The retirement is the FIRST write, and the journal names it before it happens.

    A slot file that this apply closed is a host change nobody can explain
    without a record: the pool lost a slot, and the operator is left with a
    file that only its owner may open. So the paths and the modes are
    recorded BEFORE the files are closed, and the rollback can put the modes
    back.
    """

    def test_a_kill_after_the_retirement_leaves_the_journal_naming_the_closed_slots(
        self, tree, capsys, the_kernel_sees_every_process, monkeypatch
    ):
        """The journal has to explain a closed slot file even when the run never
        got to the end.

        `_apply` and not `apply`: a kill does not run the `finally` that
        lets go of the retirement, and the record is exactly what is left
        behind when it does not.
        """
        pool = _the_pool_of_four_with_a_budget_of_two(tree)
        ctx = _a_host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)

        def failing_snapshot(*args, **kwargs):
            raise AgentAccountError('the snapshot failed')

        monkeypatch.setattr(provisioner, '_snapshot_targets', failing_snapshot)
        with pytest.raises(AgentAccountError):
            provisioner._apply()

        saved = State.from_json(store.path.read_text())
        assert {slot.path for slot in saved.retired} == {str(pool / 'slot-2'), str(pool / 'slot-3')}
        assert {slot.mode for slot in saved.retired} == {0o644}
        for number in (2, 3):
            assert stat.S_IMODE((pool / f'slot-{number}').stat().st_mode) == 0o600

    def test_a_failed_apply_releases_the_retirement_and_forgets_it(
        self, tree, capsys, the_kernel_sees_every_process, monkeypatch
    ):
        """A run that ends without the playbook removing the files leaves the pool
        as it was found — and the journal says nothing about a slot that is
        open again."""
        pool = _the_pool_of_four_with_a_budget_of_two(tree)
        ctx = _a_host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)

        def failing_snapshot(*args, **kwargs):
            raise AgentAccountError('the snapshot failed')

        monkeypatch.setattr(provisioner, '_snapshot_targets', failing_snapshot)
        with pytest.raises(AgentAccountError):
            provisioner.apply()

        for number in range(4):
            assert stat.S_IMODE((pool / f'slot-{number}').stat().st_mode) == 0o644, 'the slot must be as it was'
        assert not store.exists(), 'a failed host was left with a journal'

    def test_the_rollback_puts_the_mode_of_a_closed_slot_back(
        self, tree, capsys, the_kernel_sees_every_process, monkeypatch
    ):
        """A slot closed by a failed apply is a slot the pool lost — so the
        rollback puts its own mode back before it touches anything else."""
        pool = _the_pool_of_four_with_a_budget_of_two(tree)
        ctx = _a_host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)

        def failing_snapshot(*args, **kwargs):
            raise AgentAccountError('the snapshot failed')

        monkeypatch.setattr(provisioner, '_snapshot_targets', failing_snapshot)
        with pytest.raises(AgentAccountError):
            provisioner._apply()
        assert stat.S_IMODE((pool / 'slot-2').stat().st_mode) == 0o600

        rollback = build_rollback(_a_host(tree), store)
        rollback.run()
        for number in (2, 3):
            assert stat.S_IMODE((pool / f'slot-{number}').stat().st_mode) == 0o644, 'the slot was not opened again'
        saved = State.from_json(store.path.read_text())
        assert saved.retired == [], 'the journal still names a slot that is open'


class TestTheSudoersRule:
    """The rule and its claim are ONE operation.

    A file this tool installed and a journal that does not mention it is a
    file nobody owns — and a journal that claims a file nobody can confirm
    is a claim `rollback` would act on. So a failure in either direction
    leaves the host and the record agreeing.
    """

    def test_a_failed_claim_leaves_no_rule_and_no_claim(self, tree, capsys, monkeypatch):
        """The claim could not be written, so the installation is taken back."""
        ctx = _a_host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)

        def refuse(ownership, identity):
            raise AgentAccountError('the claim for the rule could not be written')

        monkeypatch.setattr(provisioner.journal, 'record_sudoers', refuse)
        with pytest.raises(AgentAccountError):
            provisioner.apply()

        assert not ctx.cfg.sudoers_path.exists(), 'the rule was left behind'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, 'the journal claims a file that is not there'


class TestThePhases:
    """The two playbook phases, and the records that follow them."""

    def test_a_failed_phase_one_leaves_no_fact_about_the_account(self, tree, capsys):
        """The playbook that creates the account failed, and it created nothing.

        A claim of "created" for an account this script never made is a
        claim `rollback` believes. So the claim about a resource this apply
        CREATES is a PENDING claim, and one the playbook did not carry out
        is taken back: there is nothing to undo, and a claim about a
        resource that does not exist is a claim nobody should believe.
        """
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        _failing_playbook(ctx, 1)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') is None, 'the failed apply claimed an account it never created'
        assert 'user' not in saved.pending, 'the pending claim about a resource that is not there was kept'
        assert saved.sudoers is not None and saved.sudoers.ownership == 'created', saved.sudoers
        assert saved.targets, 'the snapshots were recorded before the write'

    def test_a_failed_ownership_record_leaves_the_claims_pending(self, tree, capsys, monkeypatch):
        """The claims become facts when the record is written — and until then
        they stay PENDING, which is what the rollback knows how to read."""
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)

        def refuse(plan):
            raise AgentAccountError('the ownership record could not be written')

        monkeypatch.setattr(provisioner, '_record_ownership', refuse)
        with pytest.raises(AgentAccountError):
            provisioner.apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned == {}, 'a claim about a resource that was never confirmed was written'
        assert 'user' in saved.pending, 'the pending claim was dropped'

    def test_a_failed_audit_leaves_the_worktree_untouched(self, tree, capsys):
        """The audit is asked BEFORE the grants are written.

        An agent that can leave its account must not be given the worktree
        first and audited afterwards — so a host whose agent holds a sudo
        rule gets no grant at all, and the failure leaves the worktree as
        it was.
        """
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        ctx.runner.responses = (
            (('getfacl',), Result(0, AN_ACL, '')),
            (('sudo', '--non-interactive', '--list'), Result(0, A_SUDO_RULE, '')),
        )
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()

        assert 'sudo rule' in str(caught.value), str(caught.value)
        assert len(ctx.ansible.calls) == 1, 'phase 2 ran: the worktree was granted'
        saved = State.from_json(store.path.read_text())
        assert saved.owned['user'] == 'created', saved.owned

    def test_a_failed_phase_two_leaves_the_snapshots_and_the_facts(self, tree, capsys):
        """The grants are the last thing the playbook writes, and the snapshots
        are what a rollback needs to put them back."""
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        uid = the_reserved_uid(ctx.cfg, ctx.accounts)
        gid = the_reserved_gid(ctx.cfg, ctx.accounts)
        _the_playbook_makes_the_account(ctx, uid, gid, str(tree.agent_home))
        store = StateStore(tree.tmp / 'state')
        _failing_playbook(ctx, 2)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned['user'] == 'created', saved.owned
        assert str(tree.wt) in saved.targets, saved.targets
        assert saved.targets[str(tree.wt)].dump is not None
        assert store.dump_exists(saved.targets[str(tree.wt)].dump), 'the dump is missing, so rollback cannot restore it'

    def test_a_failed_grants_record_leaves_the_previous_grants(self, tree, capsys, monkeypatch):
        """The record of the grants follows the playbook that wrote them.

        A record written BEFORE the run would claim grants that were never
        written and forget the ones that were — so a failure leaves the
        PREVIOUS grants in the journal, and the next apply reconciles
        against them.
        """
        ctx = _a_host(tree, roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)

        def refuse():
            raise AgentAccountError('the grants record could not be written')

        monkeypatch.setattr(provisioner, '_record_grants', refuse)
        with pytest.raises(AgentAccountError):
            provisioner.apply()

        saved = State.from_json(store.path.read_text())
        assert saved.grants == [], 'grants that were never recorded were recorded'
        assert saved.owned['user'] == 'adopted', saved.owned
        assert saved.targets, 'the snapshots were recorded before the write'

    def test_a_failed_final_audit_leaves_the_grants_recorded(self, tree, capsys, monkeypatch):
        """The final audit is the last thing that happens, and it does not undo
        anything: the grants are recorded, the claims are facts, and the
        operator is told the host is not clean."""
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        uid = the_reserved_uid(ctx.cfg, ctx.accounts)
        gid = the_reserved_gid(ctx.cfg, ctx.accounts)
        _the_playbook_makes_the_account(ctx, uid, gid, str(tree.agent_home))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_audit = provisioner.audit_sudo

        def audit(*, preflight=False, account_expected=False):
            if not preflight:
                raise AgentAccountError('the final audit failed')
            return real_audit(preflight=preflight, account_expected=account_expected)

        monkeypatch.setattr(provisioner, 'audit_sudo', audit)
        with pytest.raises(AgentAccountError):
            provisioner.apply()

        assert len(ctx.ansible.calls) == 2, 'both phases ran'
        saved = State.from_json(store.path.read_text())
        assert saved.owned['user'] == 'created', saved.owned
        assert saved.grants, 'the grants were recorded before the final audit'


#: The nine mutating stages, and the failure that stops each one. Every one of
#: them is a stage the run can die in, and every one of them has to leave a
#: journal that agrees with the host.
STAGES = {
    'the retirement': lambda ctx, provisioner, tree, monkeypatch: monkeypatch.setattr(
        'agent_isolation.heavy.Retirement.close',
        lambda self: (_ for _ in ()).throw(AgentAccountError('the pool cannot be retired')),
    ),
    'the snapshot': lambda ctx, provisioner, tree, monkeypatch: monkeypatch.setattr(
        provisioner, '_snapshot',
        lambda target, kind: (_ for _ in ()).throw(AgentAccountError('the snapshot failed')),
    ),
    'the sudoers rule': lambda ctx, provisioner, tree, monkeypatch: monkeypatch.setattr(
        provisioner.journal, 'record_sudoers',
        lambda ownership, identity: (_ for _ in ()).throw(
            AgentAccountError('the claim for the rule could not be written')
        ),
    ),
    'phase 1': lambda ctx, provisioner, tree, monkeypatch: _failing_playbook(ctx, 1),
    'the ownership record': lambda ctx, provisioner, tree, monkeypatch: monkeypatch.setattr(
        provisioner, '_record_ownership',
        lambda plan: (_ for _ in ()).throw(AgentAccountError('the ownership record failed')),
    ),
    'the audit': lambda ctx, provisioner, tree, monkeypatch: monkeypatch.setattr(
        provisioner, 'audit_sudo',
        lambda **kwargs: (_ for _ in ()).throw(AgentAccountError('the audit failed')),
    ),
    'phase 2': lambda ctx, provisioner, tree, monkeypatch: _failing_playbook(ctx, 2),
    'the grants record': lambda ctx, provisioner, tree, monkeypatch: monkeypatch.setattr(
        provisioner, '_record_grants',
        lambda: (_ for _ in ()).throw(AgentAccountError('the grants record failed')),
    ),
    'the final audit': lambda ctx, provisioner, tree, monkeypatch: monkeypatch.setattr(
        provisioner, 'audit_sudo', _the_final_audit_fails,
    ),
}


def _the_final_audit_fails(*, preflight=False, account_expected=False):
    """The audit at the END of the run fails — and only that one."""
    if not preflight:
        raise AgentAccountError('the final audit failed')


class TestNoFailurePathClaimsWhatItDidNotCreate:
    """A "created" claim is a promise about the host, and it has to be true.

    A journal that claims it created an account that is not there makes a
    later rollback delete somebody else's account — and a pending claim
    about a resource that is not there is a claim about nothing. So every
    stage is failed on purpose, and the journal is read against the host it
    was written for.
    """

    @pytest.mark.parametrize('stage', sorted(STAGES))
    def test_no_failure_path_claims_a_resource_the_host_does_not_have(
        self, tree, capsys, the_kernel_sees_every_process, monkeypatch, stage
    ):
        _the_pool_of_four_with_a_budget_of_two(tree)
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        uid = the_reserved_uid(ctx.cfg, ctx.accounts)
        gid = the_reserved_gid(ctx.cfg, ctx.accounts)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        # The playbook makes the account whenever it runs — so a stage after
        # phase 1 leaves the host the way the journal says it is.
        _the_playbook_makes_the_account(ctx, uid, gid, str(tree.agent_home))
        STAGES[stage](ctx, provisioner, tree, monkeypatch)
        with pytest.raises(AgentAccountError):
            provisioner.apply()

        if not store.exists():
            return  # a run that recorded nothing leaves no journal at all
        saved = State.from_json(store.path.read_text())
        _assert_the_journal_agrees_with_the_host(ctx, saved)


class TestTheRetry:
    """A retry converges — and it does not lose what the failed run made.

    The failed run left a PENDING claim about the account it created. The
    retry finds that account, and the claim has to keep saying that the
    account is OURS: a retry that calls it "adopted" would make the
    rollback keep an account this tool made.
    """

    def _the_failed_apply(self, tree, capsys):
        """An apply whose phase 1 made the account and then failed."""
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        uid = the_reserved_uid(ctx.cfg, ctx.accounts)
        gid = the_reserved_gid(ctx.cfg, ctx.accounts)
        store = StateStore(tree.tmp / 'state')

        def run(variables, check=False):
            ctx.accounts.users[AGENT] = PasswdEntry(AGENT, uid, gid, str(tree.agent_home), '/bin/bash')
            ctx.accounts.groups[AGENT] = GroupEntry(AGENT, gid, ())
            raise AgentAccountError('the playbook failed')

        ctx.ansible.run = run
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
        return store, uid, gid

    def test_the_pending_claim_survives_a_failed_phase_one(self, tree, capsys):
        """The claim about the account this apply created is still PENDING, and
        it carries the uid that tells it apart from somebody else's."""
        store, uid, _gid = self._the_failed_apply(tree, capsys)
        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') is None, 'the failed run claimed the account it never recorded'
        assert saved.pending['user'].fact == str(uid), saved.pending

    def test_a_retry_after_a_failed_phase_one_keeps_the_ownership(self, tree, capsys):
        """The retry finds the account the failed run created, and the journal
        still says it is ours."""
        store, uid, gid = self._the_failed_apply(tree, capsys)

        again = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        again.accounts.users[AGENT] = PasswdEntry(AGENT, uid, gid, str(tree.agent_home), '/bin/bash')
        again.accounts.groups[AGENT] = GroupEntry(AGENT, gid, ())
        build_provisioner(again, store).apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned['user'] == 'created', saved.owned
        assert saved.pending == {}, saved.pending


class TestTheRollbackConfirmsAPendingClaim:
    """A pending claim is an intent, and the rollback does not believe it.

    It confirms the claim against the host first: the account this apply
    made — the one carrying the uid it reserved — is undone, and an
    account somebody else made is kept.
    """

    def _the_failed_apply(self, tree, capsys):
        """An apply whose phase 1 made the account and then failed."""
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        uid = the_reserved_uid(ctx.cfg, ctx.accounts)
        gid = the_reserved_gid(ctx.cfg, ctx.accounts)
        store = StateStore(tree.tmp / 'state')

        def run(variables, check=False):
            ctx.accounts.users[AGENT] = PasswdEntry(AGENT, uid, gid, str(tree.agent_home), '/bin/bash')
            ctx.accounts.groups[AGENT] = GroupEntry(AGENT, gid, ())
            raise AgentAccountError('the playbook failed')

        ctx.ansible.run = run
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
        return store, uid, gid

    def test_the_rollback_removes_the_account_this_apply_created(self, tree, capsys):
        """The account carries the uid this apply reserved, so the host
        confirms the claim — and the rollback undoes it."""
        store, uid, gid = self._the_failed_apply(tree, capsys)

        rollback_ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        rollback_ctx.accounts.users[AGENT] = PasswdEntry(AGENT, uid, gid, str(tree.agent_home), '/bin/bash')
        rollback_ctx.accounts.groups[AGENT] = GroupEntry(AGENT, gid, ())
        rollback = build_rollback(rollback_ctx, store)
        plan = rollback.build_plan(rollback.collect_facts())

        assert plan.confirmed_pending == {'user', 'own-group'}, plan.confirmed_pending
        assert plan.account.remove_user is True, 'the account this apply created was kept'
        rollback.run()
        assert rollback_ctx.ansible.variables['agent_remove_user'] is True

    def test_the_rollback_keeps_an_account_somebody_else_made(self, tree, capsys):
        """The account is there, but it carries ANOTHER uid — so it is not the
        one this apply created, and it is kept."""
        store, uid, gid = self._the_failed_apply(tree, capsys)

        rollback_ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        rollback_ctx.accounts.users[AGENT] = PasswdEntry(AGENT, uid + 1, gid, str(tree.agent_home), '/bin/bash')
        rollback_ctx.accounts.groups[AGENT] = GroupEntry(AGENT, gid, ())
        rollback = build_rollback(rollback_ctx, store)
        plan = rollback.build_plan(rollback.collect_facts())

        assert 'user' not in plan.confirmed_pending, plan.confirmed_pending
        assert plan.account.remove_user is False, 'the rollback would delete an account it never created'
        assert any('not the one this apply created' in note for note in plan.account.notes), plan.account.notes
