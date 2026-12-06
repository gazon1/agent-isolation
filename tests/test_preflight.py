"""The decisions `apply` makes BEFORE it changes anything.

The preflight reads the host and DECIDES; the phases carry the decisions out.
The decisions themselves are pure functions over explicit facts, so they can be
asked here without root, without a subprocess and without touching the
filesystem — and the ordering they produce is asked of the coordinator itself.
"""

import os
from pathlib import Path

import pytest

from agent_isolation.accounts import AccountUpdate
from agent_isolation.errors import AgentAccountError
from agent_isolation.provision import (
    _entry_status,
    missing_toolchain_refusal,
    needs_own_group,
    optional_toolchain_refusal,
    plan_the_resources,
)
from agent_isolation.state import State, StateStore
from support.builders import build_provisioner


class TestTheOnePlanOfTheResources:
    """What this apply INTENDS to do with every resource it touches.

    The plan is built ONCE, out of the facts the preflight read, and it is
    the only thing that says what the playbook will create and what it will
    find there. A resource is in the CREATE list only when the playbook
    really creates it -- the claim the journal writes afterwards follows the
    plan, and `rollback` believes that claim.
    """

    @staticmethod
    def _plan(**overrides):
        facts = {
            "account_exists": False,
            "group_status": "absent",
            "own_group_status": "absent",
            "create_own_group": True,
            "heavy_status": ("absent", "absent"),
            "expected_uid": 1000,
            "expected_gid": 1000,
        }
        facts.update(overrides)
        return plan_the_resources(**facts)

    def test_a_new_account_on_an_empty_host_creates_everything(self):
        plan = self._plan()
        assert [resource.key for resource in plan.creations] == [
            "user",
            "group",
            "own-group",
            "heavy-base",
            "heavy-pool",
        ]
        assert plan.adoptions == ()

    def test_an_adopted_account_is_never_claimed(self):
        plan = self._plan(
            account_exists=True,
            group_status="verified",
            own_group_status="verified",
            create_own_group=False,
            heavy_status=("verified", "verified"),
        )
        assert [resource.key for resource in plan.adoptions] == [
            "user",
            "group",
            "own-group",
            "heavy-base",
            "heavy-pool",
        ]
        assert plan.creations == ()

    def test_the_group_is_independent_of_the_account(self):
        """A host may carry the collaboration group and no `agent`: claiming the
        group as created there would make rollback delete a group this script
        never made."""
        plan = self._plan(group_status="verified")
        assert {r.key: r.disposition for r in plan.resources}["group"] == "adopted"
        plan = self._plan(
            account_exists=True,
            group_status="absent",
            own_group_status="verified",
            create_own_group=False,
        )
        assert {r.key: r.disposition for r in plan.resources}["group"] == "intended"

    def test_the_private_group_is_only_planned_when_the_playbook_creates_it(self):
        """The private group is created for a NEW account, and for an adopted
        one only when the account is moved onto it. A host that carries the
        account but not the group, and whose primary group is not privileged,
        never gets the group -- so the plan does not put it in the CREATE
        list, and the journal never claims it."""
        plan = self._plan(account_exists=True, create_own_group=False, own_group_status="absent")
        assert "own-group" not in [resource.key for resource in plan.resources]
        assert "own-group" not in [resource.key for resource in plan.creations]

    def test_the_intents_carry_the_numbers_the_apply_reserved(self):
        plan = self._plan()
        intents = {intent.key: intent for intent in plan.intents()}
        assert intents["user"].uid == 1000
        assert intents["own-group"].gid == 1000
        assert intents["heavy-pool"].reserved is None


class TestThePrivateGroup:
    """Does this apply have to CREATE the group named after the agent?"""

    def test_a_new_account_needs_its_own_group(self):
        assert needs_own_group("absent", True, ()) is True

    def test_an_existing_group_is_never_created_again(self):
        assert needs_own_group("verified", True, ()) is False
        assert needs_own_group("verified", False, (AccountUpdate(name="agent", primary_group="agent"),)) is False

    def test_an_adopted_account_needs_it_only_when_the_primary_group_changes(self):
        """`usermod` refuses a group that does not exist — so the group is created
        only when the account is moved onto it."""
        assert needs_own_group("absent", False, (AccountUpdate(name="agent", groups=("seam",)),)) is False
        assert needs_own_group("absent", False, (AccountUpdate(name="agent", primary_group="agent"),)) is True


class TestTheOneVocabulary:
    """One status for every fact about the host: absent, verified, unverifiable."""

    def test_a_group_nobody_could_look_at_is_never_claimed(self):
        """An entry that could not be read is NOT an absent one: claiming it
        would make rollback delete a group this script never made."""
        plan = plan_the_resources(
            account_exists=False,
            group_status="unverifiable",
            own_group_status="unverifiable",
            create_own_group=False,
            heavy_status=("verified", "verified"),
        )
        assert {r.key: r.disposition for r in plan.resources}["group"] == "adopted"

    def test_a_private_group_nobody_could_look_at_is_not_created(self):
        assert needs_own_group("unverifiable", True, ()) is False

    def test_an_entry_that_cannot_be_inspected_is_unverifiable(self, monkeypatch):
        def refusing(path):
            raise OSError(13, 'Permission denied')

        monkeypatch.setattr(os, 'lstat', refusing)
        assert _entry_status(Path('/etc/sudoers.d/50-agent-account')) == 'unverifiable'


class TestTheToolchainRefusals:
    """The declaration of the shared paths, asked before anything is written."""

    def test_nothing_missing_is_no_refusal(self):
        assert missing_toolchain_refusal([], Path('/opt/toolchains')) is None

    def test_a_missing_required_path_names_the_path_and_the_root(self):
        refusal = missing_toolchain_refusal([Path('/opt/toolchains/mise')], Path('/opt/toolchains'))
        assert refusal is not None
        assert '/opt/toolchains/mise' in refusal, refusal
        assert '/opt/toolchains' in refusal, refusal

    def test_an_optional_path_may_be_a_directory(self):
        assert optional_toolchain_refusal(Path('/opt/toolchains/extra'), True) is None

    def test_an_optional_path_that_is_something_else_is_refused(self):
        refusal = optional_toolchain_refusal(Path('/opt/toolchains/extra'), False)
        assert refusal is not None
        assert 'not a directory' in refusal, refusal


class TestThePreflightRefusesBeforeTheFirstWrite:
    """A refusal that is knowable is asked while the host is still untouched."""

    def _refused(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        target = tree.tmp / 'real-sudoers'
        target.write_text(ctx.cfg.sudoers_rule, encoding='utf-8')
        link = tree.tmp / 'sudoers-link'
        link.symlink_to(target)
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': link})
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
        return State.from_json(store.path.read_text()) if store.path.exists() else State()

    def test_a_refused_rule_leaves_nothing_behind(self, tree, capsys):
        """Not one record, not one snapshot: the rule is checked before the
        journal is written at all."""
        saved = self._refused(tree, capsys)
        assert not saved.owned, saved.owned
        assert not saved.targets, saved.targets


class TestTheDecisionsAreTheSameOnEveryPath:
    """The dry run and the real apply decide the SAME thing."""

    def _variables(self, tree, capsys, **kwargs):
        ctx = tree.context(roots=(tree.wt,), **kwargs)
        store = StateStore(tree.tmp / ('state' if not kwargs.get('dry_run') else 'dry-state'))
        build_provisioner(ctx, store).apply()
        return ctx, ctx.ansible.calls[0]['variables']

    def test_the_plan_and_the_apply_agree(self, tree, capsys):
        _dry, planned = self._variables(tree, capsys, dry_run=True)
        _wet, applied = self._variables(tree, capsys)
        for key in ('agent_home', 'agent_create_user', 'agent_user_updates', 'agent_uid', 'agent_gid'):
            assert planned.get(key) == applied.get(key), key

    def test_the_plan_and_the_apply_agree_about_a_new_account(self, tree, capsys):
        """A new account carries the RESERVED numbers, and both paths reserve
        the same ones."""
        _dry, planned = self._variables(tree, capsys, dry_run=True, agent_exists=False)
        _wet, applied = self._variables(tree, capsys, agent_exists=False)
        assert planned['agent_create_user'] is True
        assert planned['agent_uid'] == applied['agent_uid'], 'the plan reserved another uid'
        assert planned['agent_gid'] == applied['agent_gid'], 'the plan reserved another gid'
        assert planned['agent_user_updates'] == applied['agent_user_updates']

    def test_the_journal_records_what_the_decision_says(self, tree, capsys):
        """The pure decision and the applied result are the same answer."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        saved = State.from_json(store.path.read_text())
        plan = plan_the_resources(
            account_exists=True,
            group_status="verified",
            own_group_status="verified",
            create_own_group=False,
            heavy_status=("verified", "verified"),
        )
        expected = {
            resource.key: ("created" if resource.disposition == "intended" else "adopted")
            for resource in plan.resources
            if resource.key in ("user", "group", "own-group")
        }
        assert {key: saved.disposition(key) for key in expected} == expected
