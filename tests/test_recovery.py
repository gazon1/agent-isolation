"""The recovery contract: what a partly executed apply leaves behind.

An apply is ten mutating stages, and a failure after any of them leaves the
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

import errno
import os
import stat
import time
from pathlib import Path

import pytest

from agent_isolation import claims
from agent_isolation.accounts import GroupEntry, PasswdEntry
from agent_isolation.errors import AgentAccountError
from agent_isolation.heavy import (
    PUBLISH_PREFIX,
    RETIRED_MODE,
    Retirement,
    base_dir,
    pool_dir,
    publish_directory,
)
from agent_isolation.runner import Result
from agent_isolation.state import (
    Journal,
    PendingClaim,
    RetiredSlot,
    State,
    StateStore,
    record_pending,
)
from support.builders import (
    AGENT,
    SEAM,
    build_provisioner,
    build_rollback,
    the_reserved_gid,
    the_reserved_uid,
)
from support.fakes import CloseThatReleasesAndFails, the_descriptor_is_gone
from support.markers import mark_a_directory, pin_a_file, the_proof_of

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


#: The ten mutating stages, and the failure that stops each one. Every one of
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
    'the heavy directories': lambda ctx, provisioner, tree, monkeypatch: monkeypatch.setattr(
        provisioner, '_create_the_heavy_dirs',
        lambda status: (_ for _ in ()).throw(
            AgentAccountError('the shared pool directories could not be created')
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

        # The heavy directories are OURS too: this apply created them, and
        # the identity it created them with is what says so.
        assert plan.confirmed_pending == {'user', 'own-group', 'heavy-base', 'heavy-pool'}, plan.confirmed_pending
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


# ---------------------------------------------------------------------------
# the closed slots: the journal stays until the mode is back
# ---------------------------------------------------------------------------


def _a_closed_slot(tree, store, with_the_pool=False):
    """A slot file this apply closed, and the journal that names it.

    The journal names the file by its IDENTITY: the mode goes back onto THAT
    file, and not onto whatever the path may point at by then.

    It may also name the POOL the slot was closed in, by its identity: that
    is what a journal written by this tool does, and it is what lets a
    rollback prove that the directory it finds later is the same pool.
    """
    pool = tree.tmp / 'state' / 'heavy' / 'default'
    pool.mkdir(parents=True, exist_ok=True)
    slot = pool / 'slot-0'
    slot.touch()
    slot.chmod(0o600)
    status = slot.stat()
    the_pool = pool.stat()
    # THE PIN: the closed file is pinned, so its inode cannot be handed out
    # to another file, and the rollback can tell the file this apply closed
    # from one that took its place.
    marker = pin_a_file(claims.pin_dir(tree.tmp / 'state'), slot)
    store.save(
        State(
            owned={'group': 'created'},
            retired=[
                RetiredSlot(
                    path=str(slot),
                    mode=0o644,
                    device=status.st_dev,
                    inode=status.st_ino,
                    pool_device=the_pool.st_dev if with_the_pool else None,
                    pool_inode=the_pool.st_ino if with_the_pool else None,
                    marker=marker,
                )
            ],
        )
    )
    return slot


def _the_fchmod_fails_on_the_second_call(monkeypatch):
    """The retirement closes the slot files one after the other, and the second
    one fails: the first one WAS closed, and the operation failed half way."""
    real = os.fchmod
    calls = {'n': 0}

    def failing(descriptor, mode):
        calls['n'] += 1
        if calls['n'] == 2:
            raise OSError(errno.EIO, 'Input/output error')
        return real(descriptor, mode)

    monkeypatch.setattr(os, 'fchmod', failing)


class TestTheClosedSlotIsRestored:
    """A slot file this tool closed is a slot the pool lost.

    The rollback puts the mode back — and it says so when it cannot: a slot
    that is still closed, and a journal that does not name it, is a pool that
    lost a slot nobody can explain. So a restoration that fails KEEPS the
    record and the journal, and the operator is told what is still closed.
    """

    def test_a_mode_that_cannot_be_put_back_keeps_the_journal(self, tree, capsys, monkeypatch):
        """The mode could not be put back: the slot stays closed, the record
        stays, and the journal stays."""
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)

        def failing(descriptor, mode):
            raise OSError(errno.EIO, 'Input/output error')

        monkeypatch.setattr(os, 'fchmod', failing)
        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert complete is False, 'the rollback said it was finished while a slot was still closed'
        assert str(slot) in err, err
        assert 'was not put back' in err, err
        assert store.exists(), 'the journal must survive a slot that could not be restored'
        saved = State.from_json(store.path.read_text())
        assert [record.path for record in saved.retired] == [str(slot)], saved.retired

    def test_a_slot_that_cannot_be_looked_at_keeps_the_journal(self, tree, capsys, monkeypatch):
        """The file could not be stat'ed: nothing was changed, and the record
        of the closed slot still stands."""
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        real_open = os.open
        real_fstat = os.fstat
        opened = {}

        def watching_open(path, flags, *args, **kwargs):
            descriptor = real_open(path, flags, *args, **kwargs)
            if str(path) == str(slot):
                opened['descriptor'] = descriptor
            return descriptor

        def failing_fstat(descriptor):
            if descriptor == opened.get('descriptor'):
                raise OSError(errno.EIO, 'Input/output error')
            return real_fstat(descriptor)

        monkeypatch.setattr(os, 'open', watching_open)
        monkeypatch.setattr(os, 'fstat', failing_fstat)
        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert complete is False, 'the rollback said it was finished while a slot was still closed'
        assert 'could not be looked at' in err, err
        assert store.exists(), 'the journal must survive a slot that could not be restored'

    def test_a_slot_that_cannot_be_closed_is_reported(self, tree, capsys, monkeypatch):
        """A CLOSE THAT FAILED IS A PROBLEM, NOT A CRASH.

        The file is opened again to put a mode back, and the close of that
        descriptor fails: the error is reported, because the caller has to
        know about it, and the mode that was put back stays put back.

        The descriptor is LET GO OF even then -- that is what the kernel
        does -- so the number it had is worth another file, and the close is
        not tried again.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)

        closer = CloseThatReleasesAndFails(path=slot).install(monkeypatch)
        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert 'could not be closed' in err, err
        assert stat.S_IMODE(slot.stat().st_mode) == 0o644, 'the mode was not put back'
        assert complete is False, 'the rollback said it was finished while a close had failed'
        assert closer.calls == 1, f'the close was tried {closer.calls} times'
        assert the_descriptor_is_gone(closer.seen[0]), 'the descriptor was not let go of'

        # The descriptor is let go of, so its number is worth another file --
        # and a rollback that follows does not close that file.
        descriptor = closer.seen[0]
        assert the_descriptor_is_gone(descriptor), 'the descriptor was not let go of'
        other_path = tree.tmp / 'another-file'
        other_path.write_text('another\n', encoding='utf-8')
        other = os.open(other_path, os.O_RDONLY)
        try:
            assert other == descriptor, 'the file did not take the number of the descriptor'
            again = build_rollback(_a_host(tree, agent_exists=False), store)
            again.run()
            assert os.fstat(other).st_ino == other_path.stat().st_ino, 'the file was closed by the rollback'
        finally:
            os.close(other)

    def test_a_slot_whose_close_fails_in_another_way_is_reported(self, tree, capsys, monkeypatch):
        """A CLOSE THAT FAILS IN ANOTHER WAY IS REPORTED TOO.

        The close of the descriptor the rollback opens again to put a mode
        back is caught for `OSError` and for `ValueError`: a close that
        fails in any other way must not escape the reporting and the
        record-keeping, and the mode that was put back stays put back.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)

        closer = CloseThatReleasesAndFails(
            path=slot,
            error=ValueError('the descriptor was not a descriptor any more'),
        ).install(monkeypatch)
        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert 'could not be closed' in err, err
        assert stat.S_IMODE(slot.stat().st_mode) == 0o644, 'the mode was not put back'
        assert complete is False, 'the rollback said it was finished while a close had failed'
        assert closer.calls == 1, f'the close was tried {closer.calls} times'

    def test_an_interrupt_in_the_restoration_goes_on_its_way(self, tree, capsys, monkeypatch):
        """THE OPERATOR'S Ctrl-C IS NOT AN ORDINARY FAILURE OF ONE SLOT.

        The rollback puts the mode back, and the change was interrupted: the
        mode may or may not be back, and the interrupt is not a refusal --
        it goes on its way, and the journal is kept, because the rollback
        did not finish.
        """
        store = StateStore(tree.tmp / 'state')
        _a_closed_slot(tree, store)

        def an_interrupt(descriptor, mode):
            raise InterruptedError(errno.EINTR, 'the change was interrupted')

        monkeypatch.setattr(os, 'fchmod', an_interrupt)
        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        with pytest.raises(InterruptedError):
            rollback.run()
        assert store.exists(), 'the journal must survive an interrupted restoration'

    def test_an_interrupted_close_of_the_descriptor_goes_on_its_way(self, tree, capsys, monkeypatch):
        """A CLOSE THAT A SIGNAL INTERRUPTED IS NOT A CLOSE THAT HAPPENED.

        The descriptor may still be open, and the operator has to know that:
        the note does NOT say the descriptor was let go of all the same,
        because nobody knows that but the kernel. And the interrupt is not
        swallowed by the report -- it goes on its way.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)

        closer = CloseThatReleasesAndFails(
            path=slot,
            error=InterruptedError(errno.EINTR, 'the close was interrupted'),
            releases=False,
        ).install(monkeypatch)
        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        with pytest.raises(InterruptedError):
            rollback.run()
        err = capsys.readouterr().err
        assert 'may still be open' in err, err
        assert 'was let go of all the same' not in err, err
        assert store.exists(), 'the journal must survive an interrupted restoration'

        # THE DESCRIPTOR IS STILL OPEN -- the fake does not release it, and
        # the test closes it, so that it is not left open for good.
        monkeypatch.undo()
        for descriptor in closer.seen:
            os.close(descriptor)

    def test_two_interrupted_closes_are_both_exceptions(self, tree, capsys, monkeypatch):
        """EVERY INTERRUPT OF THE WALK GOES ON ITS WAY, AND NONE OF THEM IS TEXT.

        This apply closed two slots, and the operator's signal landed on both
        closes. Both interrupts are exceptions -- the second one is chained to
        the first, so the traceback shows both -- and NEITHER of them is
        written into a note: a note is prose, and an interrupt has to stay an
        exception.
        """
        store = StateStore(tree.tmp / 'state')
        pool = tree.tmp / 'state' / 'heavy' / 'default'
        pool.mkdir(parents=True, exist_ok=True)
        slots = []
        for number in (0, 1):
            slot = pool / f'slot-{number}'
            slot.touch()
            slot.chmod(0o600)
            status = slot.stat()
            slots.append(
                RetiredSlot(
                    path=str(slot),
                    mode=0o644,
                    device=status.st_dev,
                    inode=status.st_ino,
                    pool_device=None,
                    pool_inode=None,
                    marker=pin_a_file(claims.pin_dir(tree.tmp / 'state'), slot),
                )
            )
        store.save(State(owned={'group': 'created'}, retired=slots))

        real_close = os.close
        kept_open = []

        def an_interrupted_close(number):
            try:
                target = os.readlink(f'/proc/self/fd/{number}')
            except OSError:
                target = ''
            if target.startswith(str(pool)):
                # A CLOSE THAT WAS INTERRUPTED IS NOT A CLOSE THAT HAPPENED,
                # and every close raises an interrupt of its OWN.
                kept_open.append(number)
                raise InterruptedError(errno.EINTR, 'the close was interrupted')
            return real_close(number)

        monkeypatch.setattr(os, 'close', an_interrupted_close)
        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        with pytest.raises(InterruptedError) as caught:
            rollback.run()

        chain = []
        current = caught.value
        while current is not None and current not in chain:
            chain.append(current)
            current = current.__cause__ or current.__context__
        assert len(chain) >= 2, chain
        assert all(isinstance(item, InterruptedError) for item in chain), chain
        assert not getattr(caught.value, '__notes__', []), 'an interrupt must not become a note'
        assert store.exists(), 'the journal must survive an interrupted restoration'

        # THE DESCRIPTORS ARE STILL OPEN -- the close was interrupted, and
        # the test closes them, so that they are not left open for good.
        monkeypatch.undo()
        for descriptor in kept_open:
            os.close(descriptor)

    def test_a_slot_whose_parent_is_not_a_directory_keeps_its_record(self, tree, capsys):
        """A PATH THAT CANNOT BE REACHED IS NOT A FILE THAT IS GONE.

        When one of the parts before the last one is not a directory, the
        kernel says so -- and that answer is about the PATH, not about the
        file the record named: the directory that held the slot may have been
        renamed away, and the file may well be there under another name. So
        the record is kept, and the operator is told that the slot cannot be
        reached.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        pool = slot.parent
        slot.unlink()
        pool.rmdir()
        pool.write_text('', encoding='utf-8')

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert 'cannot be reached' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        if store.exists():
            saved = State.from_json(store.path.read_text())
            assert saved.retired != [], 'the journal forgot a slot that may still be there'

    def test_a_slot_whose_directory_was_renamed_away_keeps_its_record(self, tree, capsys):
        """A DIRECTORY THAT WAS RENAMED AWAY DOES NOT PROVE THE SLOT IS GONE.

        The file is still there -- under another name -- so the record of the
        closed slot is kept, and the operator is told that it cannot be
        reached. The journal is the only thing that can explain a slot that
        is closed to new participants.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        pool = slot.parent
        pool.rename(pool.parent / 'moved-away')

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert 'cannot be reached' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        assert store.exists(), 'the journal was taken away'
        saved = State.from_json(store.path.read_text())
        assert saved.retired != [], 'the journal forgot a slot that may still be there'

    def test_a_slot_whose_pool_was_replaced_by_another_directory_keeps_its_record(
        self, tree, capsys
    ):
        """A DIRECTORY THAT TOOK THE PLACE OF THE POOL IS NOT THE POOL.

        The pool was moved away and an empty directory took its place. The
        name of the slot is gone -- but the file the record named may well be
        there, under another name, in the directory the pool was moved to.
        This record names no pool, so nothing about the directory that is
        found now can prove that it is the pool: the record is KEPT, and the
        operator is told that the pool cannot be proved.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        pool = slot.parent
        pool.rename(pool.parent / 'moved-away')
        pool.mkdir(parents=True, exist_ok=True)

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert 'cannot be proved' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        assert store.exists(), 'the journal was taken away'
        saved = State.from_json(store.path.read_text())
        assert saved.retired != [], 'the journal forgot a slot that may still be there'

    def test_a_slot_without_an_identity_whose_directory_was_renamed_away_keeps_its_record(
        self, tree, capsys
    ):
        """AN OLDER RECORD WITHOUT AN IDENTITY IS KEPT ALL THE SAME.

        The path says WHERE, not WHICH, so the mode is not put back -- and
        the record is kept, because a journal that forgets a closed slot
        cannot explain it. The directory that held the slot was renamed
        away, so the record cannot even be reached: that is said too.
        """
        store = StateStore(tree.tmp / 'state')
        pool = tree.tmp / 'state' / 'heavy' / 'default'
        pool.mkdir(parents=True, exist_ok=True)
        slot = pool / 'slot-0'
        slot.touch()
        slot.chmod(0o600)
        store.save(
            State(
                owned={'group': 'created'},
                retired=[RetiredSlot(path=str(slot), mode=0o644)],
            )
        )
        pool.rename(pool.parent / 'moved-away')

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert 'cannot be reached' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        assert store.exists(), 'the journal was taken away'
        saved = State.from_json(store.path.read_text())
        assert saved.retired != [], 'the journal forgot a slot that may still be there'

    def test_a_directory_that_only_looks_like_the_pool_keeps_its_record(self, tree, capsys):
        """A FILE THAT ONLY LOOKS LIKE A SLOT FILE IS NOT THE POOL'S OWN.

        The pool was moved away and a directory took its place. The
        directory holds a file whose name begins like a slot file's name --
        `slot-backup` is not one of the pool's own files -- and this record
        names no pool, so nothing the directory holds can prove that it is
        the pool: the record of the closed slot is KEPT. The file the record
        named may be there, under another name, in the directory the pool
        was moved to.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        pool = slot.parent
        pool.rename(pool.parent / 'moved-away')
        pool.mkdir(parents=True, exist_ok=True)
        (pool / 'slot-backup').write_text('not a slot\n', encoding='utf-8')

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert 'cannot be proved' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        assert store.exists(), 'the journal was taken away'
        saved = State.from_json(store.path.read_text())
        assert saved.retired != [], 'the journal forgot a slot that may still be there'

    def test_a_directory_with_a_budget_that_says_nothing_keeps_its_record(self, tree, capsys):
        """A FILE WITH THE BUDGET'S NAME IS NOT THE BUDGET.

        The budget is the pool's own file: it says how many slots there are.
        An ordinary file that happens to have the budget's name says nothing
        at all -- and this record names no pool, so nothing the directory
        holds can prove that it is the pool: the record of the closed slot is
        KEPT.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        pool = slot.parent
        pool.rename(pool.parent / 'moved-away')
        pool.mkdir(parents=True, exist_ok=True)
        (pool / 'slots').write_text('not a number\n', encoding='utf-8')

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert 'cannot be proved' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        assert store.exists(), 'the journal was taken away'
        saved = State.from_json(store.path.read_text())
        assert saved.retired != [], 'the journal forgot a slot that may still be there'

    def test_a_pool_that_was_replaced_keeps_the_record_even_when_the_new_one_holds_a_slot(
        self, tree, capsys
    ):
        """THE POOL IS PROVED BY ITS IDENTITY, AND NOT BY WHAT IT HOLDS.

        The pool was moved away and a directory took its place. The new
        directory holds a file called `slot-1` -- a name of the pool's own --
        so the older rule, which asks the directory what it holds, would take
        it for the pool and take the record of the missing `slot-0` back. The
        record names the identity of the pool, and the directory that is found
        now carries one of its own: so the record is KEPT, and the file the
        record named may be there, under another name, in the directory the
        pool was moved to.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store, with_the_pool=True)
        pool = slot.parent
        pool.rename(pool.parent / 'moved-away')
        pool.mkdir(parents=True, exist_ok=True)
        (pool / 'slot-1').write_text('not the pool\n', encoding='utf-8')

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert 'cannot be reached' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        assert store.exists(), 'the journal was taken away'
        saved = State.from_json(store.path.read_text())
        assert saved.retired != [], 'the journal forgot a slot that may still be there'

    def test_a_slot_that_is_gone_is_forgotten_when_the_pool_is_proved(self, tree, capsys):
        """THE FILE IS GONE WHEN THE POOL IS THE SAME POOL.

        The record names the identity of the pool, the directory that is found
        now carries the same one, and the slot file is not there any more: so
        the file is really gone, and the record of it has nothing left to say.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store, with_the_pool=True)
        slot.unlink()

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()

        assert complete is True, 'the rollback did not finish'
        saved = State.from_json(store.path.read_text()) if store.exists() else None
        assert saved is None or saved.retired == [], 'the record of a file that is gone was kept'

    def test_a_slot_found_in_another_directory_is_not_restored(self, tree, capsys):
        """THE MODE GOES BACK ONLY IN THE POOL THIS APPLY CLOSED THE SLOT IN.

        The pool was moved away, and a directory took its place. The file the
        record named is there -- a hard link carries the same identity -- but
        the directory it sits in is NOT the pool: so the mode is not put back,
        the record is KEPT, and the operator is told. The identity of the file
        alone does not say which pool the slot was closed in.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store, with_the_pool=True)
        pool = slot.parent
        moved = pool.parent / 'moved-away'
        pool.rename(moved)
        pool.mkdir(parents=True, exist_ok=True)
        os.link(moved / 'slot-0', pool / 'slot-0')

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()

        err = capsys.readouterr().err
        assert 'not in the pool' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        assert stat.S_IMODE((pool / 'slot-0').stat().st_mode) == 0o600, (
            'the mode of a slot outside the pool was put back'
        )
        saved = State.from_json(store.path.read_text())
        assert saved.retired != [], 'the journal forgot a slot that may still be there'

    def test_a_record_that_names_no_pool_is_kept_whatever_the_directory_holds(self, tree, capsys):
        """A RECORD THAT NAMES NO POOL CANNOT BE PROVED BY THE DIRECTORY.

        The budget that counts the slots is there, and it says a number: the
        directory LOOKS like the pool. But this record was written before the
        pool's identity was tracked, and a directory that took the pool's
        place may hold a budget and slot files of its own -- so what the
        directory holds proves nothing about it. The slot file is not there,
        and the file the record named may be there, under another name, in
        the directory the pool was moved to: so the record is KEPT, and the
        operator is told that the pool cannot be proved.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        pool = slot.parent
        slot.unlink()
        (pool / 'slots').write_text('2\n', encoding='utf-8')

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err

        assert 'cannot be proved' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        saved = State.from_json(store.path.read_text()) if store.exists() else None
        assert saved is None or saved.retired != [], 'the record of a file that may be there was kept'

    def test_a_slot_without_an_identity_whose_parent_is_not_a_directory_keeps_its_record(
        self, tree, capsys
    ):
        """AN OLDER RECORD BEHIND A FILE THAT IS NOT A DIRECTORY IS KEPT.

        The path does not lead to the file, and that is not a proof that the
        file is gone: the directory that held it may have been renamed. The
        record is kept and the operator is told that the slot cannot be
        reached.
        """
        store = StateStore(tree.tmp / 'state')
        pool = tree.tmp / 'state' / 'heavy' / 'default'
        pool.mkdir(parents=True, exist_ok=True)
        slot = pool / 'slot-0'
        slot.touch()
        slot.chmod(0o600)
        store.save(
            State(
                owned={'group': 'created'},
                retired=[RetiredSlot(path=str(slot), mode=0o644)],
            )
        )
        slot.unlink()
        pool.rmdir()
        pool.write_text('', encoding='utf-8')

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert 'cannot be reached' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        assert store.exists(), 'the journal was taken away'
        saved = State.from_json(store.path.read_text())
        assert saved.retired != [], 'the journal forgot a slot that may still be there'

    def test_a_slot_behind_a_dangling_link_keeps_its_record(self, tree, capsys):
        """A PATH THAT CANNOT BE REACHED IS NOT A FILE THAT IS GONE.

        A link among the parts BEFORE the last one that points nowhere
        makes the whole path answer ENOENT -- and that answer is about the
        link, and not about the file the record named: the link may be
        repaired, and the slot may well be there. So the record is kept,
        and the operator is told that the file cannot be told apart.
        """
        store = StateStore(tree.tmp / 'state')
        pool = tree.tmp / 'state' / 'heavy' / 'default'
        pool.mkdir(parents=True, exist_ok=True)
        slot = pool / 'slot-0'
        slot.touch()
        slot.chmod(0o600)
        store.save(
            State(
                owned={'group': 'created'},
                retired=[RetiredSlot(path=str(slot), mode=0o644)],
            )
        )
        # The pool is moved away -- the slot is still there -- and a link that
        # points nowhere takes its place.
        pool.rename(tree.tmp / 'state' / 'heavy' / 'moved')
        pool.symlink_to(tree.tmp / 'state' / 'heavy' / 'nowhere')

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert 'cannot be reached' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        assert store.exists(), 'the journal was taken away'
        saved = State.from_json(store.path.read_text())
        assert saved.retired != [], 'the journal forgot a slot that may still be there'

    def test_the_next_rollback_puts_the_mode_back_once_the_cause_is_gone(self, tree, capsys, monkeypatch):
        """The cause is fixed, and the next rollback finishes the job: the mode
        is back, the record is taken back, and the journal goes."""
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)

        with monkeypatch.context() as broken:

            def failing(descriptor, mode):
                raise OSError(errno.EIO, 'Input/output error')

            broken.setattr(os, 'fchmod', failing)
            assert build_rollback(_a_host(tree, agent_exists=False), store).run() is False
        assert store.exists(), 'the failed rollback kept the journal'

        assert build_rollback(_a_host(tree, agent_exists=False), store).run() is True
        assert stat.S_IMODE(slot.stat().st_mode) == 0o644, 'the slot was not opened again'
        assert not store.exists(), 'a complete rollback keeps no journal'

    def test_a_slot_that_was_replaced_is_not_changed(self, tree, capsys):
        """The file at the path is not the file this apply closed.

        The mode belongs to THAT file, and it does not go onto somebody
        else's file — so the file is left as it is, and the rollback says it
        could not finish.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        slot.unlink()
        slot.touch()
        slot.chmod(0o600)
        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert complete is False, 'the rollback said it was finished while a slot was still closed'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o600, 'the mode of another file was changed'
        assert 'replaced' in err, err
        assert store.exists(), 'the journal must survive a slot that was replaced'


    def test_a_record_without_an_identity_is_not_acted_on(self, tree, capsys):
        """An older journal named the slot, but not WHICH file.

        A path says WHERE, not WHICH: the file at that path cannot be told
        apart from the one this apply closed. So the verdict is UNKNOWN —
        the mode is not changed, the record is kept, and the operator is
        told.
        """
        store = StateStore(tree.tmp / 'state')
        pool = tree.tmp / 'state' / 'heavy' / 'default'
        pool.mkdir(parents=True)
        slot = pool / 'slot-0'
        slot.touch()
        slot.chmod(0o600)
        store.save(
            State(
                version=4,
                owned={'group': 'created'},
                retired=[RetiredSlot(path=str(slot), mode=0o644)],
            )
        )

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert complete is False, 'the rollback said it was finished while a slot was still closed'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o600, 'the mode of an unproven file was changed'
        assert 'names no identity' in err, err
        assert store.exists(), 'the journal must survive a record that names no identity'
        saved = State.from_json(store.path.read_text())
        assert [record.path for record in saved.retired] == [str(slot)], saved.retired

    def test_a_record_that_names_no_pool_is_not_settled_by_a_replacement_directory(
        self, tree, capsys
    ):
        """A DIRECTORY THAT TOOK THE POOL'S PLACE MAY HOLD THE POOL'S OWN FILES.

        The pool was moved away, and a directory took its place -- and it
        holds a file with the pool's own name, `slot-1`. This record names
        no pool, so nothing about that directory proves that it is the pool:
        the closed slot the record names may be there, under another name,
        in the directory the pool was moved to. So the record is KEPT, and
        the operator is told that the pool cannot be proved.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        pool = slot.parent
        moved = pool.parent / 'moved-away'
        pool.rename(moved)
        pool.mkdir(parents=True, exist_ok=True)
        (pool / 'slot-1').write_text('not the pool\n', encoding='utf-8')

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err

        assert 'cannot be proved' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        assert store.exists(), 'the journal was taken away'
        saved = State.from_json(store.path.read_text())
        assert saved.retired != [], 'the journal forgot a slot that may still be there'
        assert stat.S_IMODE((moved / 'slot-0').stat().st_mode) == 0o600, (
            'the mode of the closed slot was put back in a directory that is not the pool'
        )

    def test_a_record_without_an_identity_whose_file_is_gone_is_kept(self, tree, capsys):
        """AN OLDER RECORD IS KEPT, EVEN WHEN THE FILE IS NOT THERE.

        The record names no file, so its mode cannot be put back -- and it
        names no pool either, so nothing about the directory that is found
        now can prove that the file is gone: it may be there, under another
        name, in the directory the pool was moved to. The record is KEPT, and
        the operator is told that the pool cannot be proved.

        THE DIRECTORY STILL LOOKS LIKE THE POOL: it holds the budget that
        counts the slots -- and a directory that took the pool's place may
        hold a budget of its own, so that is not a proof of anything.
        """
        store = StateStore(tree.tmp / 'state')
        pool = tree.tmp / 'state' / 'heavy' / 'default'
        pool.mkdir(parents=True, exist_ok=True)
        (pool / 'slots').write_text('4\n', encoding='utf-8')
        slot = pool / 'slot-0'
        store.save(
            State(
                version=4,
                owned={'group': 'created'},
                retired=[RetiredSlot(path=str(slot), mode=0o644)],
            )
        )

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert 'cannot be proved' in err, err
        assert complete is False, 'the rollback said it was finished while a record was left'
        if store.exists():
            saved = State.from_json(store.path.read_text())
            assert saved.retired != [], 'the journal forgot a slot that may still be there'

    def test_a_mode_that_neither_the_original_nor_the_retired_one_is_not_overwritten(self, tree, capsys):
        """Somebody else changed the mode of the slot this apply closed.

        The mode belongs to this apply, and this apply knows exactly two
        modes: the one the file had, and the one it set. A third mode is
        somebody else's change — so it is not overwritten, the record is
        kept, and the rollback says it is not finished.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        slot.chmod(0o640)

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert complete is False, 'the rollback said it was finished while a slot was still closed'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o640, 'the mode of somebody else was overwritten'
        assert '0640' in err, err
        assert store.exists(), 'the journal must survive a slot that changed its mode'
        saved = State.from_json(store.path.read_text())
        assert [record.path for record in saved.retired] == [str(slot)], saved.retired


class TestTheRetirementRecord:
    """The record of a closed slot belongs to the apply that closed it.

    A later apply that fails must not take it back: the slot is still closed,
    and the journal that explains it is the recovery record of the apply that
    closed it.
    """

    def test_a_second_apply_does_not_take_the_first_apply_record_back(
        self, tree, capsys, the_kernel_sees_every_process, monkeypatch
    ):
        """The apply before this one closed the slot and left the record.

        This apply closes it again and fails half way: the record of the
        first apply is still the recovery record of a closed slot, and it
        stays — with the mode the FIRST apply saw.
        """
        pool = _the_pool_of_four_with_a_budget_of_two(tree)
        ctx = _a_host(tree)
        store = StateStore(tree.tmp / 'state')
        slot = pool / 'slot-2'
        slot.chmod(0o600)
        status = slot.stat()
        store.save(
            State(
                retired=[
                    RetiredSlot(
                        path=str(slot),
                        mode=0o644,
                        device=status.st_dev,
                        inode=status.st_ino,
                        marker=pin_a_file(claims.pin_dir(tree.tmp / 'state'), slot),
                    )
                ]
            )
        )
        provisioner = build_provisioner(ctx, store)
        _the_fchmod_fails_on_the_second_call(monkeypatch)
        with pytest.raises(AgentAccountError):
            provisioner.apply()

        saved = State.from_json(store.path.read_text())
        assert [record.path for record in saved.retired] == [str(slot)], saved.retired
        assert saved.retired[0].mode == 0o644, 'the mode the first apply recorded was overwritten'


# ---------------------------------------------------------------------------
# the proofs: what makes a resource OURS
# ---------------------------------------------------------------------------


def _another_directory_at(path):
    """A DIFFERENT directory at this path.

    The original is moved aside and not deleted: its inode stays taken, so
    the directory that takes its place is provably another object — and a
    test that depends on the filesystem handing out a fresh inode is a test
    that fails on a filesystem that reuses one.
    """
    path.rename(path.with_name(path.name + '-original'))
    path.mkdir(parents=True)


def _another_file_at(path):
    """A DIFFERENT file at this path. The original is moved aside, so the file
    that takes its place is provably another object."""
    path.rename(path.with_name(path.name + '-original'))
    path.write_text('not a directory\n', encoding='utf-8')


class TestTheProofs:
    """A name is not a proof, and neither is a path.

    The journal says what this apply created; the PROOF says what it created
    it AS — a uid, a gid, or the identity of an object. A resource that
    carries another number is somebody else's, and the rollback keeps it.
    """

    def test_a_group_with_another_gid_is_kept(self, tree, capsys):
        """The collaboration group is there, and it carries another gid."""
        ctx = _a_host(tree, agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        ctx.accounts.groups[SEAM] = GroupEntry(SEAM, 4242, ())
        store.save(State(owned={'group': 'created'}, proofs={'group': '4243'}))

        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert ctx.ansible.variables['agent_remove_group'] is False, 'a group somebody else made was removed'
        assert complete is False, 'the rollback said it was finished while a resource was left'
        assert store.exists(), 'the journal must survive a resource that is not ours'
        assert 'not the one this apply created' in err, err

    def test_a_private_group_with_another_gid_is_kept(self, tree, capsys):
        """The account's own group is there, and it carries another gid."""
        ctx = _a_host(tree, agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        seam = ctx.accounts.group(SEAM)
        ctx.accounts.groups[AGENT] = GroupEntry(AGENT, 4242, ())
        store.save(
            State(
                owned={'group': 'created', 'own-group': 'created'},
                proofs={'group': str(seam.gid), 'own-group': '4243'},
            )
        )

        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert ctx.ansible.variables['agent_remove_own_group'] is False, 'a group somebody else made was removed'
        assert complete is False, 'the rollback said it was finished while a resource was left'
        assert store.exists(), 'the journal must survive a resource that is not ours'
        assert 'not the one this apply created' in err, err

    def test_a_pool_that_was_made_again_is_kept(self, tree, capsys):
        """The pool at the path is a pool somebody else made.

        The identity this apply created the pool with is not the identity it
        carries now — so the pool is KEPT, and the journal with it.
        """
        ctx = _a_host(tree, agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        marker = mark_a_directory(pool)
        _another_directory_at(pool)
        store.save(
            State(
                owned={'heavy-pool': 'created'},
                proofs={'heavy-pool': the_proof_of(pool, marker)},
            )
        )

        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert ctx.ansible.variables['agent_heavy_remove_pool'] is False, 'a pool somebody else made was removed'
        assert complete is False, 'the rollback said it was finished while a resource was left'
        assert store.exists(), 'the journal must survive a resource that is not ours'
        assert 'not the one this apply created' in err, err

    def test_a_directory_that_was_replaced_by_another_object_is_kept(self, tree, capsys):
        """The base directory is a FILE now: somebody else put it there."""
        ctx = _a_host(tree, agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        base = base_dir(ctx.cfg)
        base.mkdir(parents=True)
        marker = mark_a_directory(base)
        _another_file_at(base)
        store.save(
            State(
                owned={'heavy-base': 'created'},
                proofs={'heavy-base': the_proof_of(base, marker)},
            )
        )

        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert ctx.ansible.variables['agent_heavy_remove_base'] is False, 'a file somebody else made was removed'
        assert complete is False, 'the rollback said it was finished while a resource was left'
        assert store.exists(), 'the journal must survive a resource that is not ours'
        assert base.read_text(encoding='utf-8') == 'not a directory\n', 'the file was removed'
        assert 'not the one this apply created' in err, err

    def test_a_pending_claim_that_carries_a_path_cannot_be_proven(self, tree, capsys):
        """A claim from before the identities names a PATH.

        A path is a name, and a name can be taken over: the claim cannot be
        proven, so the resource is KEPT, the journal is KEPT, and the
        operator is told.
        """
        ctx = _a_host(tree, agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        store.save(
            State(
                version=4,
                pending={'heavy-pool': PendingClaim(key='heavy-pool', fact=str(pool))},
            )
        )

        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert complete is False, 'the rollback said it was finished while a resource was left'
        assert store.exists(), 'the journal must survive a claim that cannot be proven'
        assert 'cannot confirm' in err, err

    def test_a_retry_does_not_call_a_foreign_pool_ours(self, tree, capsys, the_kernel_sees_every_process):
        """The pool this apply made was taken over by somebody else.

        The retry finds a pool at that path, and it must NOT call it ours:
        "there is a path with that name" is not a proof, and a retry that
        believes it would make a later rollback delete somebody else's pool.
        """
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        uid = the_reserved_uid(ctx.cfg, ctx.accounts)
        gid = the_reserved_gid(ctx.cfg, ctx.accounts)
        _the_playbook_makes_the_account(ctx, uid, gid, str(tree.agent_home))
        store = StateStore(tree.tmp / 'state')
        _failing_playbook(ctx, 1)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        saved = State.from_json(store.path.read_text())
        assert 'heavy-pool' in saved.pending, saved.pending

        _another_directory_at(pool_dir(ctx.cfg))

        again = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        again.accounts.users.update(ctx.accounts.users)
        again.accounts.groups.update(ctx.accounts.groups)
        _the_playbook_makes_the_account(again, uid, gid, str(tree.agent_home))
        build_provisioner(again, store).apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned['heavy-pool'] == 'adopted', saved.owned


class TestThePoolThatIsNotOurs:
    """A pool at the path is not this tool's pool, and the rollback knows it.

    THE POOL IS TAKEN AWAY BEFORE ANYTHING ELSE, and taking it away means
    changing the MODE of the slot files inside it. So the identity of the
    pool is asked twice: when the plan is built, and again right before the
    retirement starts and right before the removal. A pool that was replaced
    in between is somebody else's pool: its slot files keep the modes they
    have, its name stays where it is, and the journal stays too.
    """

    def _a_pool_of_ours(self, tree, ctx, store, *, slots=('slot-0', 'slot-1')):
        """A pool this apply made, and the proof of the identity it carries."""
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        marker = mark_a_directory(pool)
        for name in slots:
            (pool / name).touch()
        store.save(
            State(
                owned={'heavy-pool': 'created'},
                proofs={'heavy-pool': the_proof_of(pool, marker)},
            )
        )
        return pool

    def test_the_slots_of_a_pool_that_was_made_again_keep_their_modes(self, tree, capsys):
        """The pool at the path is somebody else's, with slots in it.

        The modes of its slot files are the modes somebody else chose, and a
        rollback that closed them would change files that are not this
        tool's. So they stay.
        """
        ctx = _a_host(tree, agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        pool = self._a_pool_of_ours(tree, ctx, store)
        _another_directory_at(pool)
        (pool / 'slots').write_text('2\n', encoding='utf-8')
        for name, mode in (('slot-0', 0o640), ('slot-1', 0o604)):
            (pool / name).touch()
            (pool / name).chmod(mode)

        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert stat.S_IMODE((pool / 'slot-0').stat().st_mode) == 0o640, 'the mode of a foreign slot was changed'
        assert stat.S_IMODE((pool / 'slot-1').stat().st_mode) == 0o604, 'the mode of a foreign slot was changed'
        assert (pool / 'slots').exists(), 'the budget of a foreign pool was removed'
        assert complete is False, 'the rollback said it was finished while a resource was left'
        assert store.exists(), 'the journal must survive a resource that is not ours'
        assert 'not the one this apply created' in err, err

    def test_a_pool_that_is_replaced_after_the_plan_is_not_taken_away(self, tree, capsys):
        """THE WINDOW BETWEEN THE PLAN AND THE CHANGE.

        The plan was built when the pool was ours, and the pool at the path
        was replaced before the rollback acted on it. The identity is asked
        AGAIN right before the retirement starts, and the answer is what
        stops it: the slot files of somebody else's pool keep their modes.
        """
        ctx = _a_host(tree, agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        pool = self._a_pool_of_ours(tree, ctx, store)
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        assert plan.take_pool is True, 'the plan was built when the pool was ours'

        _another_directory_at(pool)
        (pool / 'slot-0').touch()
        (pool / 'slot-0').chmod(0o640)
        # THE PLAN IS THE ONE THAT WAS BUILT: the host is asked no question
        # about the pool again, so the rollback acts on what it planned --
        # and the identity it has to check is the one it recorded.
        rollback.build_plan = lambda facts=None: plan
        complete = rollback.run()
        err = capsys.readouterr().err
        assert stat.S_IMODE((pool / 'slot-0').stat().st_mode) == 0o640, 'the mode of a foreign slot was changed'
        assert complete is False, 'the rollback said it was finished while a resource was left'
        assert store.exists(), 'the journal must survive a resource that is not ours'
        assert 'not taken away' in err, err

    def test_a_base_that_is_replaced_after_the_plan_is_not_removed(self, tree, capsys):
        """The same window, for the directory that holds the pools.

        The base is removed by a path, so a base that was replaced in between
        would be somebody else's directory. The identity is asked again right
        before the removal, and the foreign base stays where it is.
        """
        ctx = _a_host(tree, agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        base = base_dir(ctx.cfg)
        base.mkdir(parents=True)
        marker = mark_a_directory(base)
        store.save(
            State(
                owned={'heavy-base': 'created'},
                proofs={'heavy-base': the_proof_of(base, marker)},
            )
        )
        rollback = build_rollback(ctx, store)
        plan = rollback.build_plan()
        assert plan.account.remove_heavy_base is True, 'the plan was built when the base was ours'

        _another_directory_at(base)
        (base / 'somebody-elses-pool').mkdir()
        rollback.build_plan = lambda facts=None: plan
        complete = rollback.run()
        err = capsys.readouterr().err
        assert (base / 'somebody-elses-pool').is_dir(), 'a foreign base was removed'
        assert ctx.ansible.variables['agent_heavy_remove_base'] is False, 'the playbook was told to remove it'
        assert complete is False, 'the rollback said it was finished while a resource was left'
        assert store.exists(), 'the journal must survive a resource that is not ours'
        assert 'not the one this apply created' in err, err

    def test_a_pool_that_is_a_link_is_not_taken_away(self, tree, capsys):
        """A LINK AT THE POOL'S PATH IS NOT A POOL.

        The name is read with `lstat`, so a link is told apart from the
        directory it points at -- and neither the link nor what it leads to
        is this tool's.
        """
        ctx = _a_host(tree, agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        pool = self._a_pool_of_ours(tree, ctx, store)
        elsewhere = tree.tmp / 'somebody-elses-pool'
        elsewhere.mkdir()
        (elsewhere / 'slot-0').touch()
        _another_directory_at(pool)
        pool.rmdir()
        pool.symlink_to(elsewhere, target_is_directory=True)

        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert pool.is_symlink(), 'the link was removed'
        assert (elsewhere / 'slot-0').exists(), 'what the link leads to was touched'
        assert complete is False, 'the rollback said it was finished while a resource was left'
        assert store.exists(), 'the journal must survive a resource that is not ours'
        assert 'not the one this apply created' in err, err

    def test_a_pool_that_is_a_file_is_not_taken_away(self, tree, capsys):
        """A FILE AT THE POOL'S PATH IS NOT A POOL EITHER."""
        ctx = _a_host(tree, agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        pool = self._a_pool_of_ours(tree, ctx, store)
        _another_file_at(pool)

        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert pool.read_text(encoding='utf-8') == 'not a directory\n', 'the file was removed'
        assert complete is False, 'the rollback said it was finished while a resource was left'
        assert store.exists(), 'the journal must survive a resource that is not ours'
        assert 'not the one this apply created' in err, err

    def test_a_pool_that_cannot_be_read_is_kept(self, tree, capsys, monkeypatch):
        """A POOL NOBODY MAY LIST IS NOT AN EMPTY ONE.

        The slot files of a pool nobody may read may be in there, and their
        modes are not this tool's to change. So the pool is kept, the journal
        is kept, and the operator is told.
        """
        ctx = _a_host(tree, agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        pool = self._a_pool_of_ours(tree, ctx, store)
        real_listdir = os.listdir

        def unreadable(path):
            if str(path) == str(pool):
                raise PermissionError(errno.EACCES, 'Permission denied')
            return real_listdir(path)

        monkeypatch.setattr(os, 'listdir', unreadable)
        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert pool.is_dir(), 'the pool was removed'
        assert complete is False, 'the rollback said it was finished while a resource was left'
        assert store.exists(), 'the journal must survive a resource that is not ours'
        assert 'cannot be read' in err, err

    def test_a_pool_whose_identity_cannot_be_read_is_kept(self, tree, capsys, monkeypatch):
        """A LOOK THAT FAILED IS NOT AN ANSWER.

        The identity of the pool could not be read, so nobody can say the pool
        at that path is this tool's -- and a state nobody could confirm is
        kept, together with the journal that says what was left behind.
        """
        ctx = _a_host(tree, agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        pool = self._a_pool_of_ours(tree, ctx, store)
        real_lstat = os.lstat

        def unreadable(path):
            if str(path) == str(pool):
                raise PermissionError(errno.EACCES, 'Permission denied')
            return real_lstat(path)

        monkeypatch.setattr(os, 'lstat', unreadable)
        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert pool.is_dir(), 'the pool was removed'
        assert complete is False, 'the rollback said it was finished while a resource was left'
        assert store.exists(), 'the journal must survive a resource that is not ours'
        assert 'cannot confirm' in err, err


# ---------------------------------------------------------------------------
# the ACL obligation
# ---------------------------------------------------------------------------


class TestTheAclObligation:
    """A snapshot is not an obligation.

    The snapshot is taken before ANY write, so it exists even for an apply
    that never reached the phase that writes the ACLs — and a rollback that
    put it back would take an administrator's change away. So the OBLIGATION
    is recorded before that phase starts, and the rollback restores only
    where the obligation says so.
    """

    #: The stages that fail BEFORE the ACLs are written: the snapshot is
    #: there, and the ACLs were never ours to put back.
    BEFORE = ('the sudoers rule', 'the heavy directories', 'phase 1', 'the audit')
    #: The stages that fail AFTER: the ACLs were written, and they are ours
    #: to put back — even when the phase failed half way.
    AFTER = ('phase 2', 'the final audit')

    @pytest.mark.parametrize('stage', BEFORE + AFTER)
    def test_the_acl_is_restored_only_where_the_apply_wrote_it(
        self, tree, capsys, the_kernel_sees_every_process, monkeypatch, stage
    ):
        """The obligation is what says the ACLs are ours to put back.

        A failure BEFORE the phase that writes them leaves a snapshot and no
        obligation — and the rollback must leave the ACLs alone. A failure
        INSIDE the phase leaves the obligation, and the rollback restores
        what was written.
        """
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        uid = the_reserved_uid(ctx.cfg, ctx.accounts)
        gid = the_reserved_gid(ctx.cfg, ctx.accounts)
        _the_playbook_makes_the_account(ctx, uid, gid, str(tree.agent_home))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        with monkeypatch.context() as broken:
            STAGES[stage](ctx, provisioner, tree, broken)
            with pytest.raises(AgentAccountError):
                provisioner.apply()

        again = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        build_rollback(again, store).run()
        commands = ' '.join(again.runner.commands())
        if stage in self.BEFORE:
            assert 'setfacl' not in commands, commands
        else:
            assert '--restore=-' in commands, commands


# ---------------------------------------------------------------------------
# the retry
# ---------------------------------------------------------------------------


class TestTheRetryConverges:
    """A retry converges — after a failure at ANY stage.

    The recovery is not "the retry does not crash": it is that the retry
    finishes, and that the journal it leaves agrees with the host. A journal
    that claims a resource the host does not have makes a later rollback
    delete somebody else's resource.
    """

    @pytest.mark.parametrize('stage', sorted(STAGES))
    def test_the_retry_converges_after_a_failure_at_any_stage(
        self, tree, capsys, the_kernel_sees_every_process, monkeypatch, stage
    ):
        """Every stage the run can die in, and the retry that follows it."""
        # A pool whose budget no longer covers its slot files: the retirement
        # is the first stage, and it has something to do.
        _the_pool_of_four_with_a_budget_of_two(tree)
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        uid = the_reserved_uid(ctx.cfg, ctx.accounts)
        gid = the_reserved_gid(ctx.cfg, ctx.accounts)
        _the_playbook_makes_the_account(ctx, uid, gid, str(tree.agent_home))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        with monkeypatch.context() as broken:
            STAGES[stage](ctx, provisioner, tree, broken)
            with pytest.raises(AgentAccountError):
                provisioner.apply()

        again = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        again.accounts.users.update(ctx.accounts.users)
        again.accounts.groups.update(ctx.accounts.groups)
        account = ctx.accounts.passwd(AGENT)
        own = ctx.accounts.group(AGENT)
        if account is None:
            uid = the_reserved_uid(again.cfg, again.accounts)
            gid = the_reserved_gid(again.cfg, again.accounts)
        else:
            uid = account.uid
            gid = own.gid if own is not None else gid
        _the_playbook_makes_the_account(again, uid, gid, str(tree.agent_home))
        build_provisioner(again, store).apply()

        saved = State.from_json(store.path.read_text())
        _assert_the_journal_agrees_with_the_host(again, saved)
        assert saved.owned['user'] == 'created', saved.owned
        assert saved.pending == {}, saved.pending


def test_a_pending_claim_with_an_unknown_key_is_refused():
    """A key this tool cannot prove is not a claim about anything.

    The key is checked in ONE place, so the apply and the rollback cannot
    disagree about what a claim is — and a journal that carries a key nobody
    can prove is refused, not read.
    """
    with pytest.raises(AgentAccountError):
        State.from_json('{"version": 5, "pending": {"nonsense": {"key": "nonsense", "fact": "1"}}}')
    with pytest.raises(AgentAccountError):
        record_pending(State(), 'nonsense', '1')


# ---------------------------------------------------------------------------
# the publish: a pool directory is PUBLISHED, and the publish never replaces
# ---------------------------------------------------------------------------


def _the_prepared_leftovers(ctx):
    """The directories a killed publish left behind, if there are any."""
    try:
        entries = list(ctx.cfg.state_dir.iterdir())
    except OSError:
        return []
    return [entry for entry in entries if entry.name.startswith(PUBLISH_PREFIX)]


class TestThePublishProtocol:
    """A pool directory is PUBLISHED, and the publish never replaces a name.

    "mkdir" with "exist_ok" says "the directory is there" — and a directory
    somebody else made between the preflight and the creation would be
    claimed as ours, chmodded, and taken away by a later rollback. So the
    directory is PREPARED under a name of its own, the claim about it is
    written BEFORE it is published, and the publish never replaces a name.
    """

    def test_a_directory_that_appeared_while_the_apply_was_running_is_not_ours(
        self, tree, capsys, monkeypatch
    ):
        """Somebody else's directory is at the path when the publish happens.

        It is not chmodded, not claimed, and not removed — and the
        directory this run prepared goes away with the refusal.
        """
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        real_publish = publish_directory

        def publishing(staging_parent, target, mode, on_prepared=None, marker=None):
            target.mkdir(parents=True)
            target.chmod(0o755)
            return real_publish(
                staging_parent, target, mode, on_prepared=on_prepared, marker=marker
            )

        monkeypatch.setattr('agent_isolation.provision.publish_directory', publishing)
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()

        assert 'did not create it' in str(caught.value), str(caught.value)
        base = base_dir(ctx.cfg)
        assert stat.S_IMODE(base.stat().st_mode) == 0o755, 'a foreign directory was chmodded'
        saved = State.from_json(store.path.read_text())
        assert 'heavy-base' not in saved.pending, saved.pending
        assert 'heavy-base' not in saved.owned, saved.owned
        assert not _the_prepared_leftovers(ctx), 'the prepared directory was left behind'

    def test_the_pool_is_not_published_when_the_claim_cannot_be_recorded(self, tree, monkeypatch):
        """The intent could not be recorded: nothing is published.

        A publish whose intent was not written down is a directory nobody
        can prove — so it does not happen at all, and the directory that
        was prepared goes away with it.
        """
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        real_pending = Journal.pending

        def failing(self, key, fact=''):
            if key == 'heavy-base':
                raise OSError(errno.EIO, 'Input/output error')
            return real_pending(self, key, fact)

        monkeypatch.setattr('agent_isolation.state.Journal.pending', failing)
        with pytest.raises(OSError):
            build_provisioner(ctx, store).apply()

        assert not base_dir(ctx.cfg).exists(), 'the directory was published without a claim'
        assert not _the_prepared_leftovers(ctx), 'the prepared directory was left behind'

    def test_a_failure_between_the_base_and_the_pool_leaves_the_base_journaled(self, tree, monkeypatch):
        """The base was published and the pool was not — and the base is named.

        The claim about the base was written BEFORE it was published, so a
        directory that is on the host is a directory the journal names, with
        the identity of the object that is really there.
        """
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        real_publish = publish_directory

        def publishing(staging_parent, target, mode, on_prepared=None, marker=None):
            if target.name == 'default':
                raise AgentAccountError('the pool could not be published')
            return real_publish(
                staging_parent, target, mode, on_prepared=on_prepared, marker=marker
            )

        monkeypatch.setattr('agent_isolation.provision.publish_directory', publishing)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        base = base_dir(ctx.cfg)
        assert base.is_dir(), 'the base that was published is not there'
        assert not pool_dir(ctx.cfg).exists(), 'the pool was published after it failed'
        saved = State.from_json(store.path.read_text())
        claim = saved.pending.get('heavy-base')
        assert claim is not None, saved.pending
        status = os.lstat(base)
        identity, marker = claims.decode_proof(claim.fact)
        assert identity == (status.st_dev, status.st_ino), claim
        assert marker is not None, claim
        assert claims.read_marker(base).token == marker, claim
        assert 'heavy-pool' not in saved.pending, saved.pending

    def test_the_prepared_directory_of_a_killed_publish_is_swept(self, tree, capsys):
        """A publish that was killed left a prepared directory behind.

        It is this tool's — the name carries a random token and it sits in
        the tool's own state directory — so the next run takes it away.
        """
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        uid = the_reserved_uid(ctx.cfg, ctx.accounts)
        gid = the_reserved_gid(ctx.cfg, ctx.accounts)
        _the_playbook_makes_the_account(ctx, uid, gid, str(tree.agent_home))
        store = StateStore(tree.tmp / 'state')
        leftover = ctx.cfg.state_dir / f'{PUBLISH_PREFIX}killed'
        leftover.mkdir(parents=True)
        (leftover / 'half-a-directory').write_text('not a directory\n', encoding='utf-8')

        build_provisioner(ctx, store).apply()

        assert not leftover.exists(), 'the debris of a killed publish was left behind'


# ---------------------------------------------------------------------------
# the cleanup that did not finish
# ---------------------------------------------------------------------------


def _the_descriptors_of(monkeypatch, paths):
    """The descriptors of these files, as they are opened.

    The retirement holds the slot files open until the run ends, so a
    descriptor is the way to tell "this file" from "some other file" — the
    slot files are the ones this tool closed, and nothing else is.
    """
    real_open = os.open
    watched = set()

    def watching_open(path, flags, *args, **kwargs):
        descriptor = real_open(path, flags, *args, **kwargs)
        if str(path) in paths:
            watched.add(descriptor)
        return descriptor

    monkeypatch.setattr(os, 'open', watching_open)
    return watched


class TestTheCleanupThatDidNotFinish:
    """A retirement that could not put a mode back says so, and keeps its record.

    The mode of a slot file goes back when the run ends. A run that could
    not put it back leaves a pool with a slot nobody may open — and a
    journal that does not name it cannot explain that. So the record is
    KEPT, the run says the cleanup did not finish, and the failure that
    caused the run is not lost by being said twice.
    """

    def test_a_mode_that_cannot_be_put_back_keeps_the_record(
        self, tree, capsys, monkeypatch, the_kernel_sees_every_process
    ):
        """The mode could not be put back: the slot stays closed, the record
        stays, and the run says the cleanup did not finish."""
        pool = _the_pool_of_four_with_a_budget_of_two(tree)
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        _failing_playbook(ctx, 1)
        watched = _the_descriptors_of(
            monkeypatch, {str(pool / 'slot-2'), str(pool / 'slot-3')}
        )
        real_fchmod = os.fchmod

        def failing(descriptor, mode):
            # The CLOSE of a slot uses the retired mode; the RESTORE uses
            # the mode the file had. Only the restore fails here.
            if descriptor in watched and stat.S_IMODE(mode) != RETIRED_MODE:
                raise OSError(errno.EIO, 'Input/output error')
            return real_fchmod(descriptor, mode)

        monkeypatch.setattr(os, 'fchmod', failing)
        with pytest.raises(AgentAccountError) as caught:
            provisioner.apply()

        message = str(caught.value)
        assert 'the apply failed, and the cleanup did not finish' in message, message
        assert 'could not be put back' in message, message
        assert 'the playbook failed' in str(caught.value.__cause__), caught.value.__cause__
        saved = State.from_json(store.path.read_text())
        assert {record.path for record in saved.retired} == {
            str(pool / 'slot-2'),
            str(pool / 'slot-3'),
        }, saved.retired
        assert stat.S_IMODE((pool / 'slot-2').stat().st_mode) == RETIRED_MODE, 'the slot was opened again'

    def test_a_journal_that_refuses_the_settlement_does_not_replace_the_failure(
        self, tree, capsys, monkeypatch, the_kernel_sees_every_process
    ):
        """A JOURNAL THAT REFUSES THE SETTLEMENT DOES NOT REPLACE THE FAILURE.

        The run failed, and the cleanup put the modes back -- and the journal
        refused to forget the slots it had closed. The failure of the run is
        the one the operator has to see, and it carries the traceback that
        says where it happened -- so the refusal is said WITH it, as the
        cause of the answer that goes out, and not in its place. The journal
        was kept, so the mode can still be put back.
        """
        _the_pool_of_four_with_a_budget_of_two(tree)
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        _failing_playbook(ctx, 1)

        def refuse(path):
            raise OSError(errno.EIO, 'the state directory is read-only')

        monkeypatch.setattr(provisioner.journal, 'unretired', refuse)
        with pytest.raises(AgentAccountError) as caught:
            provisioner.apply()

        message = str(caught.value)
        assert 'the apply failed, and the cleanup did not finish' in message, message
        assert 'the state directory is read-only' in message, message
        assert 'the playbook failed' in str(caught.value.__cause__), caught.value.__cause__

    def test_a_slot_that_cannot_be_looked_at_keeps_the_record(
        self, tree, capsys, monkeypatch, the_kernel_sees_every_process
    ):
        """The file could not be stat'ed while the mode was being put back.

        Nothing was changed, and the record of the closed slot still
        stands: the slot is closed to new participants, and the journal is
        what explains that.
        """
        pool = _the_pool_of_four_with_a_budget_of_two(tree)
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        _failing_playbook(ctx, 1)
        watched = _the_descriptors_of(
            monkeypatch, {str(pool / 'slot-2'), str(pool / 'slot-3')}
        )
        held = set()
        real_fdopen = os.fdopen
        real_fstat = os.fstat

        def marking_fdopen(descriptor, *args, **kwargs):
            handle = real_fdopen(descriptor, *args, **kwargs)
            if descriptor in watched:
                held.add(descriptor)
            return handle

        def failing_fstat(descriptor):
            # The file is looked at TWICE: once when it is closed, and once
            # when the mode is put back. Only the second one fails here.
            if descriptor in held:
                raise OSError(errno.EIO, 'Input/output error')
            return real_fstat(descriptor)

        monkeypatch.setattr(os, 'fdopen', marking_fdopen)
        monkeypatch.setattr(os, 'fstat', failing_fstat)
        with pytest.raises(AgentAccountError) as caught:
            provisioner.apply()

        message = str(caught.value)
        assert 'the apply failed, and the cleanup did not finish' in message, message
        assert 'could not be looked at' in message, message
        saved = State.from_json(store.path.read_text())
        assert {record.path for record in saved.retired} == {
            str(pool / 'slot-2'),
            str(pool / 'slot-3'),
        }, saved.retired


# ---------------------------------------------------------------------------
# the refusals of this round: a FIFO, a descriptor that will not close, a
# directory that cannot be looked at, and an intent that could not be written
# ---------------------------------------------------------------------------


class TestTheFifo:
    """A FIFO is refused FAST.

    An open of a FIFO blocks for as long as nobody writes to it: a tool
    that hangs where it has to refuse never says anything at all. So the
    open is non-blocking, and the file that answers it has to be a plain
    file — and the FIFO is not touched.
    """

    def test_a_fifo_that_answers_the_open_is_refused_fast(
        self, tree, capsys, monkeypatch, the_kernel_sees_every_process
    ):
        """A FIFO took the slot's place between the check and the open.

        The retirement refuses it, and it refuses it AT ONCE: the open
        does not wait for a writer that may never come.
        """
        pool = _the_pool_of_four_with_a_budget_of_two(tree)
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        slot = pool / 'slot-2'
        real_open = os.open

        def substituting_open(path, flags, *args, **kwargs):
            if str(path) == str(slot):
                # The slot file is replaced by a FIFO between the check
                # and the open.
                slot.unlink()
                os.mkfifo(slot)
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(os, 'open', substituting_open)
        started = time.monotonic()
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
        assert time.monotonic() - started < 10, 'the refusal took too long: it hung'
        message = str(caught.value)
        assert 'not a regular file' in message, message
        assert stat.S_IMODE(slot.stat().st_mode) != RETIRED_MODE, 'the FIFO was closed to new participants'

    def test_a_fifo_in_the_place_of_a_closed_slot_keeps_the_journal(self, tree, capsys):
        """The slot file is a FIFO now: its mode is not changed, and the
        record of the closed slot stays — a journal that forgets it cannot
        explain a closed slot."""
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        slot.unlink()
        os.mkfifo(slot)
        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert complete is False, 'the rollback said it was finished while a slot was not restored'
        assert 'not a regular file' in err, err
        assert store.exists(), 'the journal must survive a slot that could not be restored'


class TestThePublishThatIsPublished:
    """A publish that succeeded is a published directory, whatever the
    cleanup that follows it does."""

    def test_a_descriptor_that_cannot_be_closed_keeps_the_claim(self, tree, capsys, monkeypatch):
        """The rename succeeded, and the descriptor will not close.

        The directory IS published, and the claim about it STAYS: a local
        cleanup that fails must not turn a published directory into one
        that no record names.
        """
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        opened = {}
        real_open = os.open

        def watching_open(path, flags, *args, **kwargs):
            descriptor = real_open(path, flags, *args, **kwargs)
            if Path(path).name.startswith(PUBLISH_PREFIX):
                opened['descriptor'] = descriptor
            return descriptor

        monkeypatch.setattr(os, 'open', watching_open)
        # The ONE close fake: it lets go of the descriptor and reports the
        # error all the same, which is what the kernel does.
        closer = CloseThatReleasesAndFails(
            target=lambda descriptor: descriptor == opened.get('descriptor'),
            message='Input/output error',
        ).install(monkeypatch)
        provisioner._publish_the_directory('heavy-base', base_dir(ctx.cfg), 0o2750)

        assert base_dir(ctx.cfg).is_dir(), 'the published directory was taken away'
        err = capsys.readouterr().err
        assert 'could not be closed' in err, err
        assert closer.calls == 1, f'the close was tried {closer.calls} times'
        assert the_descriptor_is_gone(opened['descriptor']), 'the descriptor was not let go of'
        saved = State.from_json(store.path.read_text())
        assert 'heavy-base' in saved.pending, saved.pending


class TestTheDirectoryThatCannotBeLookedAt:
    """"I could not look" is not "there is nothing there"."""

    def test_a_state_directory_that_cannot_be_listed_is_not_an_empty_one(self, tree, monkeypatch):
        """The tool's state directory cannot be listed.

        The debris of a killed publish cannot be ruled out, so the run
        refuses — a run that goes on as if the directory were empty is a
        run that publishes on top of somebody else's leftovers.
        """
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        directory = Path(ctx.cfg.state_dir)
        real_iterdir = Path.iterdir

        def failing(self):
            if Path(self) == directory:
                raise PermissionError(errno.EACCES, 'Permission denied')
            return real_iterdir(self)

        monkeypatch.setattr(Path, 'iterdir', failing)
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'cannot inspect' in message, message
        assert 'cannot be ruled out' in message, message


class TestTheIntentThatIsRecordedFirst:
    """The intent is recorded BEFORE the file is closed.

    A slot that is closed and not recorded is a slot nobody can explain —
    so the mode is changed only after the record is written, and the
    record is taken back only when the change provably did not happen.
    """

    def test_an_intent_that_cannot_be_recorded_leaves_the_slot_open(
        self, tree, monkeypatch, the_kernel_sees_every_process
    ):
        """The journal could not record the intent: nothing was closed.

        The mode of every slot file is the mode it had, because nothing
        was changed — and there is no record of a closed slot, because
        no slot was closed.
        """
        pool = _the_pool_of_four_with_a_budget_of_two(tree)
        ctx = _a_host(tree, roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')

        def failing(
            self,
            path,
            mode,
            device=None,
            inode=None,
            pool_device=None,
            pool_inode=None,
            marker=None,
        ):
            raise OSError(errno.EIO, 'Input/output error')

        monkeypatch.setattr('agent_isolation.state.Journal.retired', failing)
        with pytest.raises(OSError):
            build_provisioner(ctx, store).apply()
        for number in (2, 3):
            slot = pool / f'slot-{number}'
            assert stat.S_IMODE(slot.stat().st_mode) != RETIRED_MODE, 'a slot was closed without a record'

    def test_a_mode_change_that_failed_takes_the_record_back(self, tree, monkeypatch):
        """The mode could not be changed, and the file still carries the
        mode it had: the record of the intent goes back."""
        slot = tree.tmp / 'slot-0'
        slot.touch()
        slot.chmod(0o660)
        intents = []
        cancelled = []

        def failing(descriptor, mode):
            raise OSError(errno.EIO, 'Input/output error')

        monkeypatch.setattr(os, 'fchmod', failing)
        retirement = Retirement(
            [slot],
            on_intent=lambda path, mode, identity, pool_identity, marker: intents.append(path),
            on_cancelled=cancelled.append,
        )
        with pytest.raises(AgentAccountError):
            retirement.close()
        assert intents == [slot], intents
        assert cancelled == [slot], 'the record of a change that did not happen was kept'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o660, 'the slot was changed anyway'

    def test_a_mode_change_that_cannot_be_verified_keeps_the_record(self, tree, monkeypatch):
        """The mode could not be changed, and the file could not be looked
        at: nobody can say the change did not happen, so the record
        stays."""
        slot = tree.tmp / 'slot-0'
        slot.touch()
        slot.chmod(0o660)
        cancelled = []
        real_fstat = os.fstat
        real_open = os.open
        opened = {}
        calls = {'n': 0}

        def failing_fchmod(descriptor, mode):
            raise OSError(errno.EIO, 'Input/output error')

        def watching_open(path, flags, *args, **kwargs):
            descriptor = real_open(path, flags, *args, **kwargs)
            if str(path) == str(slot):
                opened['descriptor'] = descriptor
            return descriptor

        def failing_fstat(descriptor):
            if descriptor == opened.get('descriptor'):
                # The file is looked at TWICE: once when it is opened, and
                # once when the change is verified. Only the second one
                # fails here.
                calls['n'] += 1
                if calls['n'] > 1:
                    raise OSError(errno.EIO, 'Input/output error')
            return real_fstat(descriptor)

        monkeypatch.setattr(os, 'open', watching_open)
        monkeypatch.setattr(os, 'fchmod', failing_fchmod)
        monkeypatch.setattr(os, 'fstat', failing_fstat)
        retirement = Retirement([slot], on_cancelled=cancelled.append)
        with pytest.raises(AgentAccountError):
            retirement.close()
        assert cancelled == [], 'the record was taken back although nobody could say the change did not happen'
        assert retirement.failures, retirement.failures


def test_the_stages_in_the_documentation_are_the_stages_of_the_battery():
    """The contract is written down ONCE, and the battery pins it.

    The table in the recovery documentation names the stages the apply
    has, and the battery injects a failure at each of them. If the two
    lists drift apart, the contract is written down for a run that does
    not happen.
    """
    documentation = Path(__file__).resolve().parent.parent / 'docs' / 'recovery.md'
    section = documentation.read_text(encoding='utf-8').split('## The ten stages')[1].split('\n## ')[0]
    stages = []
    for line in section.splitlines():
        if not line.startswith('|'):
            continue
        cells = [cell.strip() for cell in line.strip().strip('|').split('|')]
        if not cells[0] or cells[0] == 'Stage' or set(cells[0]) <= set('-: '):
            continue
        stages.append(cells[0])
    assert stages == list(STAGES), stages


class TestTheMarkerIsTheProof:
    """THE (device, inode) IS NOT A PROOF, AND THE MARKER IS.

    A filesystem hands an inode number out again once the file that had it is
    gone: a file that was deleted, and another file the filesystem gave the
    same number to, carry the same identity. So the identity says which
    object is there NOW, and the marker says WHICH object was made -- and
    the rollback acts on a directory or a file only when the marker agrees.
    """

    def test_the_pin_holds_the_inode_of_the_closed_file(self, tree, store=None):
        """THE PIN HOLDS THE INODE, SO THE INODE CANNOT BE HANDED OUT.

        The pin is a hard link to the closed file: the file stays alive, so
        the filesystem has no inode to give to a stranger. This is what
        makes the identity of a closed slot a proof and not a number.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        recorded = slot.stat().st_ino

        slot.unlink()
        slot.touch()

        assert slot.stat().st_ino != recorded, (
            'the inode of the closed file was handed out again: the pin did not hold it'
        )

    def test_a_file_that_took_the_closed_files_place_is_not_changed(self, tree, capsys):
        """THE MODE BELONGS TO THAT FILE, AND NOT TO THE ONE AFTER IT.

        The file at the path is not the file this apply closed: it is a
        different inode, and the pin says so. So the mode is not put back,
        the record is kept, and the operator is told.
        """
        store = StateStore(tree.tmp / 'state')
        slot = _a_closed_slot(tree, store)
        slot.unlink()
        slot.touch()
        slot.chmod(0o600)

        rollback = build_rollback(_a_host(tree, agent_exists=False), store)
        complete = rollback.run()

        err = capsys.readouterr().err
        assert complete is False, 'the rollback said it was finished while a slot was still closed'
        assert stat.S_IMODE(slot.stat().st_mode) == 0o600, 'the mode of another file was changed'
        assert 'replaced' in err, err
        assert store.exists(), 'the journal must survive a slot that was replaced'

    def test_a_pool_that_was_made_again_is_not_removed(self, tree, capsys):
        """A DIRECTORY THAT TOOK THE POOL'S PLACE IS NOT THE POOL.

        The replacement carries no marker: a marker is written when a
        directory is published, and this directory was not published by this
        apply. So the pool is kept, its slot files keep the modes they have,
        and the journal is kept for the operator.
        """
        ctx = _a_host(tree, agent_exists=False)
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        (pool / 'slot-0').touch()
        (pool / 'slot-0').chmod(0o640)
        store = StateStore(tree.tmp / 'state')
        store.save(
            State(
                owned={'group': 'created', 'heavy-pool': 'created'},
                proofs={'heavy-pool': claims.encode_proof(1, 2, 'the marker of ours')},
            )
        )

        rollback = build_rollback(ctx, store)
        complete = rollback.run()

        err = capsys.readouterr().err
        assert complete is False, 'the rollback said it was finished while the pool was left'
        assert pool.is_dir(), 'the pool of somebody else was removed'
        assert (pool / 'slot-0').exists(), 'the slots of somebody else were removed'
        assert stat.S_IMODE((pool / 'slot-0').stat().st_mode) == 0o640, 'a mode was changed'
        assert store.exists(), 'the journal must survive a pool that was replaced'
        assert 'not the one this apply created' in err, err

    def test_a_pool_whose_marker_cannot_be_read_is_not_removed(self, tree, capsys, monkeypatch):
        """A MARKER THAT CANNOT BE READ IS NOT A MARKER THAT IS ABSENT.

        It is not an absence -- the directory may well be ours -- and it is
        not a confirmation. So the pool is kept, the journal is kept, and
        the operator is told.
        """
        ctx = _a_host(tree, agent_exists=False)
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        (pool / 'slot-0').touch()
        store = StateStore(tree.tmp / 'state')
        token = mark_a_directory(pool)
        store.save(
            State(
                owned={'group': 'created', 'heavy-pool': 'created'},
                proofs={'heavy-pool': the_proof_of(pool, token)},
            )
        )
        real_read_marker = claims.read_marker

        def unreadable(directory):
            if str(directory) == str(pool):
                return claims.Marker(claims.MARKER_UNREADABLE)
            return real_read_marker(directory)

        monkeypatch.setattr(claims, 'read_marker', unreadable)
        rollback = build_rollback(ctx, store)
        complete = rollback.run()

        err = capsys.readouterr().err
        assert complete is False, 'the rollback said it was finished while the pool was left'
        assert pool.is_dir(), 'the pool was removed'
        assert store.exists(), 'the journal must survive a pool whose marker cannot be read'
        assert 'cannot confirm' in err, err

    def test_a_journal_without_markers_keeps_the_pool(self, tree, capsys):
        """AN OLDER JOURNAL PROVES NOTHING, AND PROVES IT SAFELY.

        A record written before this tool kept markers says "created" and
        names a directory: a name is not a proof. So the pool is kept, the
        journal is kept, and the operator is told -- the rollback never
        guesses.
        """
        ctx = _a_host(tree, agent_exists=False)
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        (pool / 'slot-0').touch()
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'group': 'created', 'heavy-pool': 'created'}))

        rollback = build_rollback(ctx, store)
        complete = rollback.run()

        err = capsys.readouterr().err
        assert complete is False, 'the rollback said it was finished while the pool was left'
        assert pool.is_dir(), 'a pool nobody may prove was removed'
        assert (pool / 'slot-0').exists(), 'the slots of a pool nobody may prove were removed'
        assert store.exists(), 'the journal must survive a claim it cannot prove'
        assert 'cannot confirm' in err, err

    def test_the_marker_is_root_s_alone(self, tree):
        """THE AGENT CANNOT PUT A MARKER OF ITS OWN ON THE POOL.

        The marker is a file only root may write, inside a directory the
        agent may not write either: so the agent can neither change the
        marker of the pool nor put a file of its own where the marker is.
        """
        ctx = tree.context()
        pool = pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        pool.chmod(0o2750)
        token = mark_a_directory(pool)

        marker = pool / claims.MARKER_NAME
        # The marker belongs to whoever owns the pool -- root, on the host --
        # and to nobody else: the agent is a different uid.
        assert marker.stat().st_uid == pool.stat().st_uid, 'the marker belongs to somebody else'
        assert stat.S_IMODE(marker.stat().st_mode) == 0o600, 'the marker is not private'
        assert claims.read_marker(pool).token == token, 'the marker does not read back'
        # The pool is not writable by the group and not writable by the
        # others: so the agent cannot replace the marker, and cannot put a
        # file of its own where the marker is.
        mode = stat.S_IMODE(pool.stat().st_mode)
        assert not mode & 0o020, 'the pool is writable by the group'
        assert not mode & 0o002, 'the pool is writable by the others'
