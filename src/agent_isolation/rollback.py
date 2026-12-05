"""`rollback`: the account and its grants go. Nothing the developer owns is touched.

What is removed is what the JOURNAL says this tool created. An account that predated
`apply` survives, and so does a membership `apply` never added.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType

from . import systemd
from .accounts import (
    LOCKABLE_PASSWORD_STATES,
    AccountUpdate,
    PasswdEntry,
    SystemAccounts,
    agent_home,
    parse_password_status,
)
from .acl import dump_paths, walk_below
from .ansible import Ansible
from .config import Config
from .errors import (
    AccountKept,
    AgentAccountError,
    CompensationReport,
    CompensationStatus,
    ResourceOutcome,
    eprint,
)
from .heavy import Retirement, base_dir, pool_dir, prove_the_pool_is_free, slot_files
from .runner import Runner
from .state import Journal, State, StateStore, TargetRecord, UndoRequest
from .sudoers_fs import FileIdentity, read_the_file_at, remove_the_file_at


@dataclass(frozen=True)
class TargetAction:
    """One recorded ACL target: restore its snapshot, or scrub only this tool's entries."""

    path: str
    kind: str
    dump: str | None
    dump_present: bool
    path_exists: bool


@dataclass(frozen=True)
class SudoersAction:
    """What rollback does with the sudoers file this tool may have installed."""

    path: str
    owned: bool
    path_exists: bool
    content: str | None  # None when the file could not be read / not needed
    rule: str
    # The identity of the file this tool CREATED, as it was recorded when the
    # file was installed. None when the record names no file — a record from
    # before this tool kept one — and then the file is KEPT: it cannot be
    # confirmed as this tool's.
    identity: FileIdentity | None = None


def _freeze_value(value: object) -> object:
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze_value(v) for v in value)
    if isinstance(value, tuple):
        return tuple(_freeze_value(v) for v in value)
    if isinstance(value, set):
        return frozenset(_freeze_value(v) for v in value)
    return value


def _freeze_mapping(mapping: Mapping[str, object]) -> Mapping[str, object]:
    """Return a read-only deep-frozen view."""
    if isinstance(mapping, MappingProxyType):
        return MappingProxyType({k: _freeze_value(v) for k, v in mapping.items()})
    return MappingProxyType({k: _freeze_value(v) for k, v in dict(mapping).items()})


@dataclass(frozen=True)
class AccountAction:
    """The account/group/password decisions, derived from journal and host facts."""

    agent: str
    group: str
    agent_home: str
    agent_exists: bool
    remove_user: bool
    remove_group: bool
    remove_own_group: bool
    group_exists: bool
    own_group_exists: bool
    user_updates: tuple[AccountUpdate, ...]
    heavy_base: str
    heavy_pool: str
    remove_heavy_base: bool
    remove_heavy_pool: bool
    restorable: bool
    notes: tuple[str, ...]
    #: The LINGERING the account had before the apply: "yes", "no", or
    #: "unknown". It decides whether the rollback turns the lingering off and
    #: stops the manager: a manager this script did not start is not this
    #: script's to stop.
    linger_baseline: str = "unknown"
    #: WHY the rollback could not be completed, in one sentence — or None
    #: when it was. It is the reason the journal is kept, and the reason the
    #: caller is told the host is not back the way it was.
    incomplete: str | None = None
    #: Whether the HOME goes with the account. Only when this apply created
    #: it: a home that was already there belongs to somebody else, and the
    #: apply refuses such a host before it changes anything.
    remove_home: bool = False
    #: Whether the HOME goes ON ITS OWN, without the account. It is a
    #: resource of its own when this apply created the home and the ACCOUNT
    #: stays: the home of an account this tool did not create may not be
    #: taken away with that account, and an empty directory this tool made is
    #: this tool's to take back.
    remove_home_dir: bool = False
    #: The uid the account must STILL carry for it to be this apply's to
    #: remove. It is checked again right before the removal, so the window
    #: between the check and the change is as small as it can be: a uid is an
    #: identity check AT THE MOMENT it is observed, not a proof of ownership.
    expected_uid: int | None = None
    #: The private state directories the failed phase CREATED, and that are
    #: EMPTY: the only ones the undo removes. A directory that was there
    #: before the phase belongs to the account, and one that holds data is not
    #: this tool's to delete.
    remove_private_dirs: tuple[str, ...] = ()
    #: What was NOT done, and why. A refusal the operator has to see: the undo
    #: could not prove that a resource is the one this tool made, so it kept
    #: it — and it says so.
    refusals: tuple[str, ...] = ()
    #: What the undo knows about the identity of each resource it had to
    #: decide about: "ours", "foreign" or "unknown". The compensation reads
    #: it to say what became of each resource, and the journal reconciles its
    #: claims from that — a resource that is still there is not proof of
    #: anything.
    identity: Mapping[str, str] = field(default_factory=dict)
    #: The claims the journal has to LEARN ABOUT, by journal key: what
    #: became of the resource the claim is about. It is the same vocabulary
    #: the compensation speaks, because the rule is one rule: a resource
    #: that belongs to somebody else loses the claim, a resource nobody
    #: could confirm keeps it as UNRESOLVED.
    claims: tuple[tuple[str, ResourceOutcome], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "identity", _freeze_mapping(self.identity))


#: What a private state directory is, from the undo's point of view.
#: ABSENT: nothing is there — the phase never got to it, and there is nothing
#: to take back. EMPTY: it holds nothing, and the rmdir can take it.
#: OCCUPIED: it holds something, or it is not a directory any more — and the
#: undo does not delete what it cannot prove is its own. UNREADABLE: it could
#: not be looked at, which is not the same as empty.
PRIVATE_DIR_ABSENT = "absent"
PRIVATE_DIR_EMPTY = "empty"
PRIVATE_DIR_OCCUPIED = "occupied"
PRIVATE_DIR_UNREADABLE = "unreadable"


#: The steps of the compensation's account scope, and what each one is called
#: in the operator's words. The report names what is still there, and a name
#: the operator can act on is worth more than a number.
UNDO_SCOPE_NAMES = {
    "memberships": "the memberships",
    "password": "the password state",
    "linger": "the lingering",
    "private-state": "the private state directories",
    "home": "the home",
    "account": "the account",
    "private-group": "the private group",
    "collaboration-group": "the collaboration group",
    "shared-pool": "the shared pool",
}

#: The order the compensation takes the scope back in. It lives HERE, in one
#: place, and the playbook is only the executor of the concrete operations —
#: it says what a step does, and this says when it happens.
#:
#: The order is a set of DEPENDENCIES, not a preference:
#:
#: * the memberships come first, so an account that gets its primary group
#:   back is not left pointing at a group that is about to be removed;
#: * the private state directories come before the home, because they live
#:   inside it and the home is only removable while it is empty;
#: * the account comes before the private group, because the private group is
#:   the account's own — and the group is kept whenever the account turns out
#:   to depend on it still.
UNDO_STEP_ORDER = (
    "memberships",
    "password",
    "linger",
    "private-state",
    "home",
    "account",
    "private-group",
    "collaboration-group",
    "shared-pool",
)

#: The resources a compensation may take back, and the condition under which
#: each one goes. It is the contract of the undo scope, in one place: a
#: resource that is not named here is not taken back, and a resource whose
#: condition does not hold is KEPT and named to the operator.
UNDO_RESOURCES = (
    ("memberships", "restored from the preflight baseline"),
    ("password", "restored from the preflight baseline"),
    ("linger", "restored from the preflight baseline"),
    ("private-state", "the directories this apply created are empty"),
    ("home", "this apply created it, the account that uses it is the one this apply created, and it holds nothing but what this compensation removes"),
    ("account", "the account still carries the identity this apply gave it"),
    ("private-group", "no remaining account depends on the group"),
    ("collaboration-group", "this apply created it"),
    ("shared-pool", "no participant holds the pool"),
)

#: The journal key of every resource the compensation may take back, and the
#: step that takes it back. The journal reconciles its claims from what these
#: steps DID, and both sides have to speak the same names — so the mapping is
#: here, once.
UNDO_RESOURCE_STEPS = {
    "user": "account",
    "own-group": "private-group",
    "group": "collaboration-group",
    "heavy-pool": "shared-pool",
    "heavy-base": "shared-pool",
}

#: What the undo knows about the identity of a resource it was told to create.
#:
#: OURS: it still carries the identity this apply gave it. FOREIGN: it
#: carries another one — it belongs to somebody else now. UNKNOWN: nobody
#: could tell, because the identity was never recorded or could not be read —
#: and an identity nobody could confirm is not a proof in either direction.
IDENTITY_OURS = "ours"
IDENTITY_FOREIGN = "foreign"
IDENTITY_UNKNOWN = "unknown"


def _the_identity(expected: int | None, actual: int | None) -> str:
    """Is the resource still the one this apply created?

    The number this apply gave a resource and the number the host carries now
    are the whole question. Equal: it is ours. Different: it is somebody
    else's — an administrator who created the same name in the seconds between
    the failure and the undo. Unknown: nobody could read either side, and a
    resource that cannot be confirmed is KEPT.
    """
    if expected is None or actual is None:
        return IDENTITY_UNKNOWN
    return IDENTITY_OURS if expected == actual else IDENTITY_FOREIGN


def _the_identity_refusal(what: str, noun: str, verdict: str, expected: int | None, actual: int | None) -> str:
    """Why a resource is kept: its identity did not confirm it.

    The refusal is a sentence the operator reads, and it says WHICH of the
    two failures it was: a number that does not match, or a number nobody
    could read.
    """
    if verdict == IDENTITY_FOREIGN:
        return (
            f"kept the {what}: its {noun} is {actual}, not the {expected} this tool created "
            "— look at it by hand"
        )
    if expected is None:
        return (
            f"kept the {what}: the {noun} this tool created is not recorded, so it cannot be "
            "confirmed as this tool's"
        )
    return (
        f"kept the {what}: its {noun} could not be read, so it cannot be confirmed as this tool's"
    )


def _the_ownership_note(state: State, key: str, noun: str) -> str:
    """Why a resource is kept: this script did not create it, or cannot prove
    that it did.

    An UNRESOLVED claim is not an adopted one. It says a compensation could
    not tell whether this script made the resource — so the resource stays,
    and it stays because nobody has looked at the host by hand yet.
    """
    if state.owned.get(key) == "unresolved":
        return f"kept the {noun}: this script cannot confirm it created it — look at it by hand"
    return f"kept the {noun}: this script adopted it rather than created it"


def _is_a_membership(update: AccountUpdate) -> bool:
    """Does this account update change a MEMBERSHIP?

    The groups the account is in, its primary group, and the lock on its
    password are facets of the account that the playbook reconciles in one
    task. The password that had NO hash to restore is a task of its own.
    """
    return (
        update.groups is not None or update.primary_group is not None or update.password_lock is not None
    )


@dataclass(frozen=True)
class RollbackFacts:
    """Host facts the rollback decision reads. Collected at the boundary."""

    has_record: bool
    agent_exists: bool
    #: The uid the account has NOW. It is the proof that the account in front
    #: of the undo is the one the failed phase created.
    agent_uid: int | None
    agent_home: str
    group_exists: bool
    own_group_exists: bool
    supplementary_groups: tuple[str, ...]
    dev_supplementary_groups: tuple[str, ...]
    group_gid: Mapping[str, int | None]
    passwd_status: str | None  # None when not readable / not needed
    target_exists: Mapping[str, bool]
    dump_present: Mapping[str, bool]
    sudoers_path_exists: bool
    sudoers_content: str | None  # None when unreadable/not needed
    pool_paths: tuple[str, ...]
    #: What every private state directory the failed phase created is: absent,
    #: empty, or occupied. The undo removes the empty ones and keeps the rest.
    private_dir_state: Mapping[str, str] = field(default_factory=dict)
    #: What the agent's HOME is — the same vocabulary the private state
    #: directories use — and the names it holds. The compensation needs both:
    #: the emptiness is what makes an rmdir possible, and the names say
    #: whether the home holds anything but the private directories this
    #: compensation removes.
    home_state: str = PRIVATE_DIR_ABSENT
    home_entries: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "group_gid", _freeze_mapping(self.group_gid))
        object.__setattr__(self, "target_exists", _freeze_mapping(self.target_exists))
        object.__setattr__(self, "dump_present", _freeze_mapping(self.dump_present))
        object.__setattr__(self, "private_dir_state", _freeze_mapping(self.private_dir_state))


@dataclass(frozen=True)
class RollbackPlan:
    """The rollback decisions, before any host mutation.

    Built from persisted state and observed host facts. Execution follows it; it
    does not re-decide policy from missing data.
    """

    agent: str
    group: str
    has_record: bool
    agent_exists: bool
    has_targets: bool
    owns_group: bool
    owns_heavy_pool: bool
    owns_heavy_base: bool
    take_pool: bool
    pool_paths: tuple[str, ...]
    targets: tuple[TargetAction, ...]
    sudoers: SudoersAction | None
    account: AccountAction
    destroy_journal: bool


def plan_rollback(
    state: State,
    facts: RollbackFacts,
    *,
    agent: str,
    group: str,
    dev_name: str,
    sudoers_path: str,
    sudoers_rule: str,
    heavy_base: str,
    heavy_pool: str,
    dry_run: bool,
    undo: UndoRequest | None = None,
) -> RollbackPlan:
    """Decide rollback actions from persisted state and observed facts.

    Pure: it reads only its arguments and returns a plan value. Host facts are
    collected at the infrastructure boundary before calling this.

    `undo` is the REQUEST of an undo of a failed phase, and None for a plain
    rollback. It changes two things: what happens to an account this script
    ADOPTED (the rollback closes the collaboration seam for good, the undo puts
    the account back the way the failed phase found it), and what the undo may
    remove (only what it can prove the phase made). See `_plan_account`.
    """
    targets = tuple(
        TargetAction(
            path=key,
            kind=record.kind,
            dump=record.dump,
            dump_present=facts.dump_present.get(key, False),
            path_exists=facts.target_exists.get(key, False),
        )
        for key, record in state.targets.items()
    )
    sudoers = _plan_sudoers(state, facts, sudoers_path=sudoers_path, sudoers_rule=sudoers_rule)
    account = _plan_account(
        state,
        facts,
        agent=agent,
        group=group,
        dev_name=dev_name,
        heavy_base=heavy_base,
        heavy_pool=heavy_pool,
        dry_run=dry_run,
        undo=undo,
    )
    return RollbackPlan(
        agent=agent,
        group=group,
        has_record=facts.has_record,
        agent_exists=facts.agent_exists,
        has_targets=bool(state.targets),
        owns_group=state.owns("group"),
        owns_heavy_pool=state.owns("heavy-pool"),
        owns_heavy_base=state.owns("heavy-base"),
        take_pool=state.owns("heavy-pool"),
        pool_paths=facts.pool_paths if state.owns("heavy-pool") else (),
        targets=targets,
        sudoers=sudoers,
        account=account,
        destroy_journal=account.restorable,
    )


def _plan_sudoers(
    state: State, facts: RollbackFacts, *, sudoers_path: str, sudoers_rule: str
) -> SudoersAction | None:
    if not facts.sudoers_path_exists:
        return None
    record = state.sudoers
    return SudoersAction(
        path=sudoers_path,
        owned=state.owns("sudoers"),
        path_exists=True,
        content=facts.sudoers_content,
        rule=sudoers_rule,
        identity=record.identity if record is not None else None,
    )


def _plan_account(
    state: State,
    facts: RollbackFacts,
    *,
    agent: str,
    group: str,
    dev_name: str,
    heavy_base: str,
    heavy_pool: str,
    dry_run: bool,
    undo: UndoRequest | None = None,
) -> AccountAction:
    """Decide account/group/password rollback actions from journal and facts.

    `undo` is the one difference between the two ways this decision is used:
    the ROLLBACK closes the collaboration seam for good, and the UNDO puts the
    account back the way the failed phase found it.

    And the undo removes only what it can PROVE: the account, the groups and
    the private state directories go only while they still carry the identity
    the failed phase was told to give them. A resource whose identity does not
    match is kept and named — it may belong to somebody else by now, and a
    name is not a proof.
    """
    updates: list[dict[str, object]] = []
    notes: list[str] = []
    restorable = True
    incomplete: str | None = None

    if not state.owns("user"):
        notes.append(_the_ownership_note(state, "user", f"{agent} account"))
        current = list(facts.supplementary_groups)
        # The ROLLBACK closes the seam: the account keeps its name but loses the
        # collaboration access. The UNDO puts the account back: the seam stays
        # when the baseline says the account held it before the failed phase —
        # the failed phase took it away only if it took it away at all. A seam
        # the failed phase CREATED is removed in the same run, so the list must
        # not name it either way.
        keep_seam = undo is not None and not state.owns("group") and state.was_member(agent, group)
        desired = [g for g in current if g != group or keep_seam]
        restored: list[str] = []
        returned_primary: str | None = None
        for removed in state.removed_groups:
            if removed.primary:
                if removed.gid is None or facts.group_gid.get(removed.group) != removed.gid:
                    continue
                returned_primary = removed.group
            else:
                still_member = removed.group in current
                group_exists = facts.group_gid.get(removed.group) is not None
                if still_member or not group_exists:
                    continue
                if removed.group not in desired:
                    desired.append(removed.group)
                restored.append(removed.group)
        if desired != current:
            updates.append(AccountUpdate(name=agent, groups=tuple(desired), append=False))
        for name in restored:
            notes.append(f"returning {agent} to {name} (it held it before apply)")
        if returned_primary is not None:
            notes.append(
                f"returning {agent}'s primary group to {returned_primary} "
                f"(gid {next(r.gid for r in state.removed_groups if r.group == returned_primary and r.primary)})"
            )
            updates.append(AccountUpdate(name=agent, primary_group=returned_primary))
        baseline = state.passwd
        if facts.agent_exists and baseline is None:
            restorable = False
            notes.append(
                f"note: the journal for {agent} records no password baseline — "
                f"the password state cannot be restored; it is left as it is"
            )
        elif facts.agent_exists and baseline in LOCKABLE_PASSWORD_STATES and (dry_run or facts.passwd_status == "L"):
            if baseline == "NP":
                updates.append(AccountUpdate(name=agent, password_unlock_to_empty=True))
                if dry_run:
                    notes.append(f"[dry-run] would remove the lock from {agent}'s password (it had NO password before apply)")
                    notes.append(f"[dry-run] note: {agent} would be back to having no password — it was passwordless before apply,")
                    notes.append("      which a PAM stack with `nullok` treats as a login")
                else:
                    notes.append(f"removing the lock from {agent}'s password (it had NO password before apply)")
                    notes.append(f"note: {agent} is back to having no password — it was passwordless before apply,")
                    notes.append("      which a PAM stack with `nullok` treats as a login")
            else:
                updates.append(AccountUpdate(name=agent, password_lock=False))
                if dry_run:
                    notes.append(f"[dry-run] would unlock {agent}'s password (it was usable before apply)")
                else:
                    notes.append(f"unlocking {agent}'s password (it was usable before apply)")
        elif (
            facts.agent_exists
            and baseline in LOCKABLE_PASSWORD_STATES
            and not dry_run
            and facts.passwd_status != baseline
        ):
            restorable = False
            notes.append(
                f"note: {agent}'s password state ({facts.passwd_status}) does not match "
                f"the recorded baseline ({baseline}); the rollback is incomplete"
            )

    if not state.owns("group"):
        notes.append(_the_ownership_note(state, "group", f"{group} group"))
        current = list(facts.dev_supplementary_groups)
        if group in current and not state.was_member(dev_name, group):
            updates.append(
                AccountUpdate(
                    name=dev_name, groups=tuple(g for g in current if g != group), append=False
                )
            )

    # THE IDENTITY CHECK. The undo of a failed phase removes only what it can
    # PROVE the phase made: the account, the two groups and the private state
    # directories go only while they still carry the identity the phase was
    # told to give them. A resource whose identity does not match may belong to
    # somebody else by now — an administrator who created the same name in the
    # seconds between the failure and the undo — and it is KEPT and named.
    refusals: list[str] = []
    # The account goes with its HOME — but only when THIS apply created the
    # home. `userdel --remove` takes both, and a home that was already there
    # belongs to somebody else: the apply refuses such a host before it
    # changes anything, so the home of an account it created is its own.
    # The home of an account this apply only FOUND is a resource of its own
    # — see the HOME block below.
    remove_user = state.owns("user") and facts.agent_exists
    remove_home = remove_user and (undo.created_home if undo is not None else True)
    remove_group = state.owns("group") and facts.group_exists
    remove_own_group = state.owns("own-group") and facts.own_group_exists
    # THE IDENTITY, THE SAME QUESTION FOR EVERY RESOURCE. The COMPENSATION
    # knows the identity the failed phase was told to create; the ROLLBACK
    # knows the one the journal recorded. Neither is guessed: a resource
    # whose identity cannot be read is kept, and so is one whose identity
    # does not match — it may belong to somebody else by now, and a name is
    # not a proof.
    if undo is not None:
        expected_uid = undo.account_uid
        expected_own_gid = undo.own_group_gid
        expected_group_gid = undo.group_gid
    else:
        # THE JOURNAL is the source of the identity, and an absent one is not
        # a wildcard: a record that names no identity cannot confirm that the
        # resource is this tool's, and a resource it cannot confirm is one it
        # keeps. shortcut: a journal written before the identity was recorded
        # keeps the account and the groups — upgrade when the host is applied
        # again, and the apply writes the identity it reserved.
        expected_uid = state.identity_of("user")
        expected_own_gid = state.identity_of("own-group")
        expected_group_gid = state.identity_of("group")
    identity = {
        "user": _the_identity(expected_uid, facts.agent_uid),
        "own-group": _the_identity(expected_own_gid, facts.group_gid.get(agent)),
        "group": _the_identity(expected_group_gid, facts.group_gid.get(group)),
        # The two directories of the shared pool carry no number: a
        # directory is this tool's when the phase CREATED it, and that is
        # what the intent says.
        "heavy-pool": IDENTITY_OURS if state.owns("heavy-pool") else IDENTITY_UNKNOWN,
        "heavy-base": IDENTITY_OURS if state.owns("heavy-base") else IDENTITY_UNKNOWN,
    }
    if remove_user and identity["user"] != IDENTITY_OURS:
        remove_user = False
        refusals.append(
            _the_identity_refusal(
                f"{agent} account", "uid", identity["user"], expected_uid, facts.agent_uid
            )
        )
    if remove_own_group and identity["own-group"] != IDENTITY_OURS:
        remove_own_group = False
        refusals.append(
            _the_identity_refusal(
                f"{agent} group",
                "gid",
                identity["own-group"],
                expected_own_gid,
                facts.group_gid.get(agent),
            )
        )
    if remove_group and identity["group"] != IDENTITY_OURS:
        remove_group = False
        refusals.append(
            _the_identity_refusal(
                f"{group} group",
                "gid",
                identity["group"],
                expected_group_gid,
                facts.group_gid.get(group),
            )
        )

    # THE CLAIMS THE JOURNAL HAS TO LEARN ABOUT. The ROLLBACK reconciles
    # them here; the COMPENSATION reconciles them from its own outcome, in
    # the provisioner that owns the intents.
    #
    # Two transitions, and they are the same two the compensation makes: a
    # resource whose identity does not match is NOT this tool's, so the claim
    # goes — a claim that is not true is worse than no claim; and a resource
    # whose identity could not be read is not proven either way, so the claim
    # stays but becomes UNRESOLVED — a trail, not a permission.
    claims: list[tuple[str, ResourceOutcome]] = []
    if undo is None:
        for key, exists in (
            ("user", facts.agent_exists),
            ("own-group", facts.own_group_exists),
            ("group", facts.group_exists),
        ):
            if not state.owns(key) or not exists:
                continue
            verdict = identity[key]
            if verdict == IDENTITY_FOREIGN:
                claims.append((key, ResourceOutcome.RETAINED_UNOWNED))
            elif verdict == IDENTITY_UNKNOWN:
                claims.append((key, ResourceOutcome.FAILED_UNKNOWN))
                # A resource nobody could confirm is KEPT, so the account
                # scope is NOT back the way it was: the rollback is
                # incomplete, the journal is kept, and the operator looks at
                # the host by hand.
                restorable = False
                incomplete = (
                    "the identity of a resource this apply created could not be confirmed, so it "
                    "was kept — look at the account and the groups by hand"
                )

    # The PRIVATE STATE DIRECTORIES. The phase creates them EMPTY, so the
    # undo takes them back with an rmdir and not with a recursive removal: a
    # directory that holds data may not be this tool's, and it is KEPT and
    # named.
    private_dirs: tuple[str, ...] = ()
    if undo is not None:
        removable: list[str] = []
        for directory in undo.created_private_dirs:
            what = facts.private_dir_state.get(directory, PRIVATE_DIR_ABSENT)
            if what == PRIVATE_DIR_EMPTY:
                removable.append(directory)
            elif what == PRIVATE_DIR_OCCUPIED:
                refusals.append(
                    f"kept the private state directory {directory}: it is not empty, so what is "
                    "in it may not be this tool's to delete"
                )
            elif what == PRIVATE_DIR_UNREADABLE:
                refusals.append(
                    f"kept the private state directory {directory}: it could not be read, so what is "
                    "in it may not be this tool's to delete"
                )
        private_dirs = tuple(removable)

    # The LINGERING the account had before the apply decides what the
    # rollback does with the manager. It is a baseline and not a claim about
    # ownership: a manager that pre-existed is not this tool's to stop, and a
    # baseline that was never recorded is not one to guess at.
    if undo is not None:
        # The COMPENSATION restores the baseline THIS phase found, and the
        # phase is the one that changed it: it enables the lingering whether
        # the account is new or adopted. An account the phase CREATED had no
        # manager before the phase, so its baseline is "no" whatever was
        # recorded; an account the phase only FOUND keeps the baseline the
        # preflight read — and the journal's baseline is about the FIRST
        # apply, so it says nothing about this phase.
        linger_baseline = "no" if state.owns("user") else undo.linger
    else:
        linger_baseline = state.linger_baseline
    # The unknown baseline refuses the removal — and the refusal is a value of
    # the plan, not a condition that happens inside Ansible.
    if linger_baseline == "yes":
        notes.append(
            f"kept the {agent} manager alive: it was already lingering before "
            + ("this phase" if undo is not None else "apply")
            + ", and a manager this script did not start is not this script's to stop"
        )
    elif linger_baseline == "unknown":
        if undo is None:
            notes.append(
                f"note: the pre-apply lingering state of {agent} was never recorded, so it "
                "was not restored; the lingering is left as it is"
            )
            # AN UNKNOWN BASELINE IS NOT A BASELINE. The rollback cannot undo a
            # lingering it never saw: turning it off would take away a manager this
            # script did not start, and leaving it on may leave a manager running
            # that it did. So while the account is still there, the rollback REFUSES
            # to remove it and says so: the account stays, the journal stays, and the
            # operator restores the lingering by hand.
            if facts.agent_exists:
                if state.owns("user"):
                    notes.append(
                        f"kept the {agent} account: the pre-apply lingering state was never "
                        "recorded, so the rollback cannot confirm that the account would be "
                        "back the way it was"
                    )
                notes.append(
                    f"note: the {agent} account and its lingering were left as they are: "
                    "restore them by hand, then run the rollback again"
                )
                restorable = False
                incomplete = (
                    f"the pre-apply lingering state of {agent} was never recorded, so the "
                    "rollback cannot confirm that the account is back the way it was"
                )
                # The refusal is the PLAN: the account and its private group stay,
                # and the home stays with them.
                remove_user = False
                remove_own_group = False
        else:
            # The COMPENSATION does not guess either — but it guesses LESS.
            # It does not change a lingering whose original state nobody could
            # read: turning it off would take away a manager this script did
            # not start, and leaving it on may leave a manager running that it
            # did. So the lingering is left alone and the operator is told.
            refusals.append(
                f"kept the {agent} manager as it is: the lingering state before this phase "
                "could not be read, so the compensation does not change it"
            )
    # The home goes WITH the account when the account goes.
    remove_home = remove_home and remove_user

    # THE HOME AS A RESOURCE OF ITS OWN. When the account goes, the home
    # goes with it — the account's own home is the account's to lose. When
    # the account STAYS, the home this apply created is still this tool's to
    # take back: it did not exist before the apply, and the account it
    # belongs to is not this tool's to remove.
    #
    # It goes only while it is EMPTY: the removal is an rmdir, and what is
    # left in it after the private state directories have gone may not be
    # this tool's to delete. A home that was already there is never touched.
    remove_home_dir = False
    if undo is not None and undo.created_home and not remove_user:
        # THE ACCOUNT THAT USES THE HOME. A home is a directory, and a
        # directory belongs to whoever uses it. The account this phase
        # created is the one the phase was told to create: an account that
        # carries another uid is somebody else's account now, and ITS home is
        # not this tool's to delete — not even an empty one. A state that
        # cannot be read keeps the home too: the compensation does not guess
        # whose home it is.
        if facts.agent_exists and identity["user"] != IDENTITY_OURS:
            if identity["user"] == IDENTITY_FOREIGN:
                refusals.append(
                    f"kept the home {facts.agent_home}: the account that uses it carries the uid "
                    f"{facts.agent_uid}, not the {expected_uid} this apply created — it is not this "
                    "tool's to delete"
                )
            else:
                refusals.append(
                    f"kept the home {facts.agent_home}: the account that uses it could not be "
                    "confirmed as the one this apply created, so the home is not this tool's to delete"
                )
        elif facts.home_state == PRIVATE_DIR_ABSENT:
            pass  # nothing to take back: the home is already gone
        elif facts.home_state == PRIVATE_DIR_UNREADABLE:
            refusals.append(
                f"kept the home {facts.agent_home}: it could not be read, so what is in it "
                "may not be this tool's to delete"
            )
        else:
            # Only the private state directories this compensation removes may
            # be in it: they go first, and what is left has to be empty for
            # the rmdir to be allowed at all.
            # The names the home holds are NAMES; the private state
            # directories are PATHS. The comparison is by name.
            taken = {os.path.basename(directory) for directory in private_dirs}
            left = [name for name in facts.home_entries if name not in taken]
            if left:
                refusals.append(
                    f"kept the home {facts.agent_home}: it holds {', '.join(left)}, which is "
                    "not this tool's to delete"
                )
            else:
                remove_home_dir = True
                notes.append(
                    f"removing the home {facts.agent_home}: this apply created it and it "
                    "holds nothing but what this compensation removes"
                )

    return AccountAction(
        agent=agent,
        group=group,
        agent_home=facts.agent_home,
        agent_exists=facts.agent_exists,
        remove_user=remove_user,
        remove_home=remove_home,
        remove_home_dir=remove_home_dir,
        remove_group=remove_group,
        # The account's OWN group belongs to the account: an account that stays
        # keeps the private group it was given, or it is left without the group
        # its files are owned by.
        remove_own_group=remove_own_group,
        group_exists=facts.group_exists,
        own_group_exists=facts.own_group_exists,
        user_updates=tuple(updates),
        heavy_base=heavy_base,
        heavy_pool=heavy_pool,
        remove_heavy_base=state.owns("heavy-base"),
        remove_heavy_pool=state.owns("heavy-pool"),
        restorable=restorable,
        notes=tuple(notes),
        linger_baseline=linger_baseline,
        expected_uid=expected_uid,
        incomplete=incomplete,
        remove_private_dirs=private_dirs,
        refusals=tuple(refusals),
        identity=identity,
        claims=tuple(claims),
    )


def _directory_state(directory: str) -> tuple[str, tuple[str, ...]]:
    """What a directory is, and what it holds.

    (state, names): ABSENT with no names, EMPTY with none, OCCUPIED with
    the names it holds, UNREADABLE with none.

    A directory that cannot be READ is UNREADABLE, not empty: "I could not
    look" is not "it is empty", and an empty-looking directory is exactly
    what a removal would take.
    """
    try:
        with os.scandir(directory) as entries:
            names = tuple(sorted(entry.name for entry in entries))
    except FileNotFoundError:
        return PRIVATE_DIR_ABSENT, ()
    except NotADirectoryError:
        return PRIVATE_DIR_OCCUPIED, ()
    except OSError:
        return PRIVATE_DIR_UNREADABLE, ()
    return (PRIVATE_DIR_EMPTY if not names else PRIVATE_DIR_OCCUPIED), names


def _private_dir_state(directory: str) -> str:
    """What a private state directory is, from the undo's point of view.

    ABSENT: nothing is there — the phase never got to it, and there is
    nothing to take back. EMPTY: it holds nothing, and an rmdir can take it.
    OCCUPIED: it holds something, or it is not a directory any more — and the
    undo does not delete what it cannot prove is its own.
    """
    return _directory_state(directory)[0]


class Rollback:
    """`rollback`. The record decides what goes; the account database only says
    whether it is still there.

    The object carries NO operation state. The state an operation decides
    from is an ARGUMENT of every method — the JOURNAL for a rollback, the
    INTENT of the failed phase for a compensation — so one instance never
    answers for another, and there is no hidden mode to switch.
    """

    def __init__(
        self,
        cfg: Config,
        runner: Runner,
        accounts: SystemAccounts,
        ansible: Ansible,
        store: StateStore,
    ):
        self.cfg = cfg
        self.runner = runner
        self.accounts = accounts
        self.ansible = ansible
        self.store = store
        #: The admission lock the rollback takes while the playbook removes the
        #: pool. It is taken BEFORE anything else is changed, so it is also the
        #: preflight: a refusal here happens before the first mutation.
        self._retirement: Retirement | None = None

    def collect_facts(self, state: State, undo: UndoRequest | None = None) -> RollbackFacts:
        """Collect host facts at the infrastructure boundary.

        The pure planner decides from these facts and the persisted state; it
        does not read the host itself.

        `state` is the state this operation decides from — the JOURNAL for a
        rollback, the INTENT of the failed phase for a compensation — and
        `undo` is the request of that compensation, when there is one. Both
        are ARGUMENTS: the object does not remember which operation ran
        before it, so one instance cannot answer for another.
        """
        cfg = self.cfg
        existing = self.accounts.passwd(cfg.agent_user)
        has_record = self.store.exists()
        agent_home_dir = agent_home(cfg, self.accounts)
        group_gid = {g.name: g.gid for g in self.accounts.all_groups()}
        supplementary_groups = tuple(self.accounts.supplementary_groups(cfg.agent_user)) if existing is not None else ()
        dev_supplementary_groups = tuple(self.accounts.supplementary_groups(cfg.dev_name))

        passwd_status: str | None = None
        baseline = state.passwd
        if (
            existing is not None
            and not state.owns("user")
            and baseline in LOCKABLE_PASSWORD_STATES
            and not cfg.dry_run
        ):
            passwd_status = self._password_state()

        target_exists = {key: os.path.exists(key) for key in state.targets}
        dump_present = {
            key: record.dump is not None and self.store.dump_exists(record.dump)
            for key, record in state.targets.items()
        }

        sudoers_path_exists = cfg.sudoers_path.exists()
        sudoers_content: str | None = None
        if sudoers_path_exists and state.owns("sudoers"):
            try:
                entry = read_the_file_at(cfg.sudoers_path)
            except (PermissionError, AgentAccountError):
                entry = None
            if entry is not None:
                sudoers_content = entry[0]

        pool_paths = tuple(str(p) for p in slot_files(cfg)) if state.owns("heavy-pool") else ()
        # What every private state directory the failed phase created is: the
        # undo removes the empty ones and keeps the rest.
        private_dir_state = {
            directory: _private_dir_state(directory)
            for directory in (undo.created_private_dirs if undo is not None else ())
        }
        # What the agent's HOME is, and what it holds. The compensation needs
        # both to decide whether the home THIS APPLY created may be taken
        # back on its own: the emptiness is what makes an rmdir possible, and
        # the names say whether the home holds anything but the private
        # directories this compensation removes.
        home_state, home_entries = PRIVATE_DIR_ABSENT, ()
        if undo is not None and undo.created_home:
            home_state, home_entries = _directory_state(agent_home_dir)

        return RollbackFacts(
            has_record=has_record,
            agent_exists=existing is not None,
            agent_uid=existing.uid if existing is not None else None,
            agent_home=agent_home_dir,
            group_exists=self.accounts.group(cfg.agent_group) is not None,
            own_group_exists=self.accounts.group(cfg.agent_user) is not None,
            supplementary_groups=supplementary_groups,
            dev_supplementary_groups=dev_supplementary_groups,
            group_gid=group_gid,
            passwd_status=passwd_status,
            target_exists=target_exists,
            dump_present=dump_present,
            sudoers_path_exists=sudoers_path_exists,
            sudoers_content=sudoers_content,
            pool_paths=pool_paths,
            private_dir_state=private_dir_state,
            home_state=home_state,
            home_entries=home_entries,
        )

    def build_plan(
        self,
        state: State,
        facts: RollbackFacts | None = None,
        *,
        undo: UndoRequest | None = None,
    ) -> RollbackPlan:
        """Decide what rollback must do, from persisted state and observed facts.

        The plan is a value: it can be inspected and tested without changing the
        host. Execution follows it; missing facts produce explicit notes/refusal,
        never guessed actions.

        `state` is the state this operation decides from, and `undo` is the
        REQUEST of an undo of a failed phase — None for a plain rollback: the
        account this script adopted is put back the way it was, not closed off,
        and only what the request can prove is removed.
        """
        facts = self.collect_facts(state, undo) if facts is None else facts
        cfg = self.cfg
        return plan_rollback(
            state,
            facts,
            agent=cfg.agent_user,
            group=cfg.agent_group,
            dev_name=cfg.dev_name,
            sudoers_path=str(cfg.sudoers_path),
            sudoers_rule=cfg.sudoers_rule,
            heavy_base=str(base_dir(cfg)),
            heavy_pool=str(pool_dir(cfg)),
            dry_run=cfg.dry_run,
            undo=undo,
        )

    def run(self) -> bool:
        """Undo what apply did, from the record it left.

        Returns True when the rollback ran to its end. Returns False — and keeps the
        journal — when a step could not be completed honestly, so the recovery state
        survives for a later attempt instead of being destroyed by a partial rollback.
        """
        cfg = self.cfg
        state = self.store.load()
        facts = self.collect_facts(state)
        plan = self.build_plan(state, facts)
        # Without a record there is nothing that says what is this script's.
        if not plan.has_record:
            print(f"nothing to roll back: no record of an apply for {cfg.agent_user}")
            return True
        # The ACCOUNT may be gone while this script's own writes are not: a failed
        # `apply` that created the group and then could not create the account left
        # both behind. The record decides what is rolled back — not the passwd database.
        if (
            not plan.agent_exists
            and not plan.has_targets
            and not plan.owns_group
            and not plan.owns_heavy_pool
            and not plan.owns_heavy_base
        ):
            print(f"nothing to roll back: no {cfg.agent_user}")
            return True
        if not plan.agent_exists:
            eprint(f"the {cfg.agent_user} account is already gone; undoing this script's remaining writes")

        # The shared pool is taken away BEFORE anything else changes, and the
        # taking-away IS the proof: a refusal here leaves the host exactly as
        # it was found, and a pool that passes is a pool that is already closed
        # to participants, so nothing can slip in between the check and the
        # removal.
        #
        # And the pool must not be taken away UNDER a running agent session:
        # the session keeps counting against the pool it started with, and
        # the developer's builds would count against a budget that no longer
        # exists. The same precondition the provisioning side enforces — one
        # predicate, one message, both sides refuse.
        systemd.require_no_running_agent(cfg, self.accounts)
        if plan.take_pool:
            self._take_the_pool()
        try:
            # The roots passed to `rollback` are NOT a licence to clean them: a target is
            # this script's only when the RECORD says so.
            recorded_paths = {t.path for t in plan.targets}
            for root in cfg.roots:
                if root.is_dir() and str(root) not in recorded_paths:
                    eprint(f"kept {root}: this script never provisioned it, so its ACL is not ours to change")

            # Every target this script ever touched, not only the roots passed in:
            # undoing wt1 and leaving wt2 writable would then delete the group whose gid
            # those entries name.
            for target in plan.targets:
                if not target.path_exists:
                    eprint(f"note: recorded target {target.path} no longer exists")
                    continue
                record = TargetRecord(kind=target.kind, dump=target.dump)
                if target.dump_present and self._restore(target.path, record):
                    print(f"restored {target.path} (the ACL it had before apply)")
                    self._scrub(target.path, record)
                else:
                    # No snapshot: the entry is ours to remove. `-x` leaves the `mask::`
                    # and the `default:` block it created, which is why a snapshot exists.
                    self.runner.run("setfacl", "--recursive", "-x", f"u:{cfg.agent_user}", "-x", f"d:u:{cfg.agent_user}", target.path)
                    self.runner.run("setfacl", "--recursive", "-x", f"g:{cfg.agent_group}", "-x", f"d:g:{cfg.agent_group}", target.path)

            self._execute_sudoers(plan.sudoers)
            complete = self._execute_account(plan.account)
            # THE CLAIMS THE HOST'S OWN NAMES ANSWERED. The journal is written
            # BEFORE it is destroyed, so a claim that is not true does not
            # survive the rollback that found it, and a claim nobody could
            # confirm survives it as a trail.
            self._reconcile_the_claims(state, plan.account)
            # The record is removed LAST: a failed step above (`userdel` refuses an
            # account with running processes) must leave the snapshots in place, or the
            # next rollback falls back to REMOVING entries instead of restoring them.
            # An unresolvable step is the same shape: nothing is destroyed until every
            # step that could run has run, and the journal is kept when one could not.
            if complete:
                self.store.destroy()
                print("=== rolled back; the worktrees, their branches and their git data were not touched ===")
            else:
                reason = plan.account.incomplete or "its password state could not be restored"
                eprint(f"the journal for {cfg.agent_user} was kept: {reason}, so the rollback is incomplete")
            return complete
        finally:
            self._release_pool()

    def _reconcile_the_claims(self, state: State, action: AccountAction) -> None:
        """The journal learns what the host's own names said.

        Two transitions, and they are the SAME two the compensation makes: a
        resource that belongs to somebody else loses the claim — a claim that
        is not true is worse than no claim — and a resource nobody could
        confirm keeps it as UNRESOLVED, which is a trail and not a
        permission.

        The journal is written BEFORE it is destroyed, so a claim that is
        still true survives the rollback that kept its resource, and a claim
        that is not true does not survive it at all.
        """
        if not action.claims:
            return
        journal = Journal(self.store, state)
        for key, outcome in action.claims:
            if outcome is ResourceOutcome.RETAINED_UNOWNED:
                journal.unowned(key, None)
            else:
                journal.unresolved(key)

    def compensate(self, request: UndoRequest) -> CompensationReport:
        """Take back what a failed phase 1 may have left behind, and REPORT it.

        The state this rollback reads is the INTENT of the failed apply: the
        resources the preflight read as ABSENT are the ones the phase may have
        CREATED, and the resources it read as PRESENT are the ones the phase
        may have CHANGED. The baseline the apply recorded before the phase is
        what puts the second kind back — and it is in the journal already.

        It removes only what the REQUEST lets it prove: the account, the two
        groups and the private state directories go while they still carry the
        identity the phase was told to give them, and a resource whose identity
        does not match is KEPT and named.

        The compensation is the ACCOUNT scope only. The ACL snapshots keep
        their claims in the journal, and the rollback that follows takes them
        back with the checks it already makes; the journal is NOT destroyed
        here, because the failed apply left the snapshots behind and they are
        what that rollback needs.

        The SUDOERS RULE is not among them: it is installed after the phase,
        so a failed phase left no rule and no claim — there is nothing here to
        take back, and no rule that could start to work for whoever takes the
        account's name next.

        The pool is taken away only when nobody is inside it: the same proof
        the rollback asks before it removes one. A pool that cannot be proven
        free is kept, and said so.

        And the pool is not taken away under a running agent session: the
        session counts against the pool it started with. The same precondition
        the provisioning side enforces — one predicate, one message, both sides
        refuse.

        THE REPORT is the answer to "what is the host now?". Three answers:
        COMPLETED when everything in scope was taken back, PARTIAL when some of
        it was taken back or was kept on purpose, and FAILED when nothing in
        scope could be taken back. A compensation that cannot say which one it
        was would have to claim the first one.
        """
        # The COMPENSATION decides from the INTENT of the failed phase, and
        # not from the journal: the journal holds the baseline of the FIRST
        # apply, and this phase has to put the host back the way THIS phase
        # found it.
        state = request.intent
        try:
            systemd.require_no_running_agent(self.cfg, self.accounts)
        except AgentAccountError as error:
            # A session that started while the phase was failing keeps running
            # against the pool it started with, so nothing is taken away under
            # it — and the operator is told the compensation did not run.
            return CompensationReport(
                CompensationStatus.FAILED,
                f"the compensation did not run: {error}",
            )
        facts = self.collect_facts(state, request)
        plan = self.build_plan(state, facts, undo=request)
        action = plan.account
        problems: list[str] = []
        if action.remove_heavy_pool or action.remove_heavy_base:
            try:
                self._retirement = Retirement(slot_files(self.cfg), action="be removed")
                self._retirement.close()
            except AgentAccountError as error:
                eprint(f"kept the shared pool: {error}")
                problems.append(f"the shared pool was kept: {error}")
                self._retirement = None
                action = replace(action, remove_heavy_pool=False, remove_heavy_base=False)
        taken_back = 0
        kept: list[str] = []
        outcomes: dict[str, ResourceOutcome] = {}
        # The resources this phase meant to CREATE: they are the ones the
        # journal holds a claim about, and the ones the outcomes speak about.
        resources = tuple(key for key, how in state.owned.items() if how == "created")
        try:
            taken_back, failures, kept, outcomes = self._execute_the_undo_scope(action, resources)
            problems.extend(failures)
            # What was KEPT ON PURPOSE is part of the report: the operator
            # acts on the report, and a resource that is still there has to
            # be in it — a report that says "everything is the way it was"
            # while a group is still there is a lie.
            problems.extend(kept)
        finally:
            # The admission lock is released on EVERY path out of here — a
            # failed compensation must not leave the pool closed to the
            # participants that are still using it.
            self._release_pool()
        problems.extend(action.refusals)
        if not action.restorable:
            problems.append("the account scope is not fully restored: the password state could not be put back")
        if not problems:
            return CompensationReport(
                CompensationStatus.COMPLETED,
                "the account, the groups, the memberships, the password state and the private "
                "state directories the failed phase created are the way they were",
                tuple(outcomes.items()),
            )
        # PARTIAL when SOMETHING was taken back OR something was kept on
        # purpose, FAILED when nothing was taken back and nothing was kept on
        # purpose: the operator has to know whether the host is half-provisioned
        # or still exactly as the failed phase left it.
        kept_on_purpose = bool(action.refusals) or bool(kept)
        status = (
            CompensationStatus.PARTIAL
            if taken_back or kept_on_purpose
            else CompensationStatus.FAILED
        )
        return CompensationReport(status, "; ".join(problems), tuple(outcomes.items()))

    def _announce(self, action: AccountAction) -> None:
        """Say what the plan decided, ONCE.

        The notes and the refusals belong to the DECISION, not to a run of it:
        the compensation takes the scope back one resource at a time, and a
        refusal printed once per resource would be the same sentence five
        times — which is a message nobody reads.
        """
        for note in action.notes:
            if (
                note.startswith("note:")
                or note.startswith("[dry-run] note:")
                or note.startswith("      ")
                or note.startswith("kept the ")
            ):
                eprint(note)
            else:
                print(note)
        for refusal in action.refusals:
            eprint(refusal)

    def _execute_the_undo_scope(
        self, action: AccountAction, resources: Sequence[str]
    ) -> tuple[int, list[str], list[str], dict[str, ResourceOutcome]]:
        """The compensation's account scope, one resource at a time.

        A resource that cannot be taken back must NOT take the resources
        after it with it: a compensation that stops at the first failure
        leaves MORE behind than it has to, and the operator then has to work
        out what is left by hand. So every resource is its own run, and a
        failure is reported and the next resource is tried.

        Returns how many resources were taken back, what could not be taken
        back, what was KEPT ON PURPOSE — in the operator's words, because
        the report is what they act on — and WHAT BECAME OF EACH RESOURCE.

        That last one is the answer the journal needs. The journal reconciles
        its claims from it and not from a second look at the host: the
        compensation has already looked, and it knows which of its resources
        are still this tool's. A resource that is still there is not proof of
        anything, and a claim the journal keeps for a resource somebody else
        owns is a claim that makes a later rollback delete somebody else's
        account.
        """
        self._announce(action)
        taken_back = 0
        failures: list[str] = []
        kept: list[str] = []
        step_outcomes: dict[str, ResourceOutcome] = {}
        for step in self._undo_steps(action):
            if step == "private-group" and not self._the_private_group_is_free(action):
                # The private group is the ACCOUNT's group. An account that
                # survived — because the planner refused to remove it, or
                # because the removal failed, or because its primary group
                # could not be put back — still needs it, and taking it away
                # would leave the account with a primary group that is not
                # there: a broken account instead of a whole one.
                kept.append(
                    "the private group was kept: the account it belongs to still depends on it, "
                    "and a group that is not there leaves the account broken"
                )
                # It is STILL this tool's group: it was created by this phase
                # and it stays because the account needs it.
                step_outcomes[step] = ResourceOutcome.RETAINED_OWNED
                continue
            try:
                self._execute_account_step(action, step=step)
            except AccountKept as error:
                # A resource that was KEPT ON PURPOSE: the identity it must
                # carry is not the one this apply gave it, so it is not this
                # tool's to remove. It is a decision, and it is named.
                kept.append(f"{UNDO_SCOPE_NAMES[step]} was kept: {error}")
                step_outcomes[step] = ResourceOutcome.RETAINED_UNOWNED
                continue
            except Exception as error:
                failures.append(f"{UNDO_SCOPE_NAMES[step]} could not be taken back: {error}")
                # The identity was CONFIRMED when the plan was built — a step
                # only runs for a resource that is still this tool's — so the
                # resource is ours, and the claim and the identity stay with
                # it: a later rollback may act on it safely.
                step_outcomes[step] = ResourceOutcome.RETAINED_OWNED
                continue
            taken_back += 1
            step_outcomes[step] = ResourceOutcome.REMOVED
        outcomes = {key: self._the_outcome_of(key, action, step_outcomes) for key in resources}
        return taken_back, failures, kept, outcomes

    def _the_outcome_of(
        self, key: str, action: AccountAction, step_outcomes: Mapping[str, ResourceOutcome]
    ) -> ResourceOutcome:
        """What became of ONE resource of the scope.

        A resource that is not on the host any more is GONE — there is
        nothing left to own. A resource whose identity did not confirm it is
        somebody else's, and no ownership claim survives it. A resource whose
        identity could not be read is not proven either way: the claim is
        kept as unresolved, and no destructive rollback may act on it.
        """
        if key == "user" and not action.agent_exists:
            return ResourceOutcome.REMOVED
        if key == "own-group" and not action.own_group_exists:
            return ResourceOutcome.REMOVED
        if key == "group" and not action.group_exists:
            return ResourceOutcome.REMOVED
        step = UNDO_RESOURCE_STEPS.get(key)
        if step is not None and step in step_outcomes:
            return step_outcomes[step]
        verdict = action.identity.get(key, IDENTITY_UNKNOWN)
        if verdict == IDENTITY_FOREIGN:
            return ResourceOutcome.RETAINED_UNOWNED
        if verdict == IDENTITY_UNKNOWN:
            return ResourceOutcome.FAILED_UNKNOWN
        return ResourceOutcome.RETAINED_OWNED

    def _the_private_group_is_free(self, action: AccountAction) -> bool:
        """May the private group go? Only when no account depends on it.

        The account's state is read NOW, and not remembered: the planner may
        have refused to remove the account, the removal may have failed, or
        the primary group may not have been put back — and in every one of
        those cases the group the account points at has to stay.

        A state that cannot be READ is not a free group either: the check
        that fails keeps the group.
        """
        try:
            group = self.accounts.group(action.agent)
            account = self.accounts.passwd(action.agent)
            if group is None or account is None:
                return True
            if account.gid == group.gid:
                # It is the account's PRIMARY group: the account points at it.
                return False
            return action.agent not in self.accounts.supplementary_groups(action.agent)
        except OSError as error:
            eprint(f"kept the {action.agent} group: the account's state could not be read ({error})")
            return False

    def _undo_steps(self, action: AccountAction) -> list[str]:
        """The steps that have something to do, in the order they happen.

        The order is UNDO_STEP_ORDER — one place, in Python — and Ansible is
        only the executor of the concrete operations: it says what a step
        does, and this says when it happens.
        """
        wanted = {
            "memberships": any(_is_a_membership(update) for update in action.user_updates),
            "password": any(update.password_unlock_to_empty for update in action.user_updates),
            # The lingering of an account that STAYS: the account that goes
            # takes its manager with it, and the account step turns the
            # lingering off there.
            "linger": action.linger_baseline == "no" and not action.remove_user,
            "private-state": bool(action.remove_private_dirs),
            "home": action.remove_home_dir,
            "account": action.remove_user,
            "private-group": action.remove_own_group,
            "collaboration-group": action.remove_group,
            "shared-pool": action.remove_heavy_pool or action.remove_heavy_base,
        }
        return [step for step in UNDO_STEP_ORDER if wanted[step]]

    def _take_the_pool(self) -> None:
        """Close the shared pool to new participants and prove it is empty.

        The pool is a directory of slot files the kernel `flock`s, so "taking
        it away" means no participant holds a slot and no participant can take
        one while the files are being removed. The admission lock is held
        across the whole removal: the lock is the GATE, and a slot that is gone
        cannot be locked — so while the lock is held, nobody reaches a slot
        that has been removed and nobody reaches a slot that is about to be.

        A REFUSAL here leaves the pool as it was found: the files stay, the
        modes stay, and the error says who is still holding it. The caller has
        not changed the host yet, so a refusal is a refusal before the first
        mutation.

        THE DRY RUN. A plan must not close the pool on the participants, so
        the dry run holds no lock and changes no mode. It does the same
        OBSERVATION: it reads the kernel's lock table, and it reads the open
        descriptors — because a participant that has the slot file OPEN but
        has not taken the lock yet is exactly the race the pool is built to
        close. So a dry run that would refuse for real refuses in the plan,
        and a plan that would go through says so. No lock held, no mode
        changed: the host it reports about is the host it leaves.
        """
        paths = slot_files(self.cfg)
        if self.cfg.dry_run:
            prove_the_pool_is_free(paths, "be removed")
            return
        self._retirement = Retirement(paths, action="be removed")
        self._retirement.close()

    def _release_pool(self) -> None:
        """Let go of the shared pool's files.

        The modes go back with them: a rollback that did not remove the pool
        must leave a pool that still works, and a closed slot is a slot no
        participant may take.
        """
        if self._retirement is None:
            return
        self._retirement.release()
        self._retirement = None

    def _restore(self, key: str, record: TargetRecord) -> bool:
        """Put a snapshot back. A path named in the dump may be gone by now — a file
        or a whole worktree removed since `apply` is normal and not a failure."""
        if record.dump is None or not self.store.dump_exists(record.dump):
            return False
        if self.cfg.dry_run:
            self.runner.plan(f"setfacl --restore=- --physical {key} < <snapshot of {key}>")
            return True
        result = self.runner.capture(
            "setfacl", "--restore=-", "--physical", input_text=self.store.read_dump(record.dump)
        )
        if result.rc == 0:
            return True
        errors = [e for e in result.err.split("\n") if e.strip() and "No such file or directory" not in e]
        if errors:
            raise AgentAccountError(f"could not restore the ACL of {key}: " + "; ".join(errors))
        eprint(f"note: {key}'s ACL restored in part; some of its paths are gone")
        return True

    def _scrub(self, key: str, record: TargetRecord) -> None:
        """Remove this script's entries from the paths a restore did NOT cover — the
        ones created after the snapshot, which the default entries granted `rwX`."""
        # A `node` snapshot covers the target and nothing under it, so "the dump does
        # not mention this child" is TRUE for every child — including files that had
        # the collaboration group before this script ran. Only a `tree` dump makes absence meaningful.
        if record.kind != "tree" or record.dump is None:
            return
        try:
            covered = dump_paths(self.store.read_dump(record.dump))
        except PermissionError:
            if self.cfg.dry_run:  # the dumps are 0600; the plan cannot be computed unprivileged
                self.runner.plan(f"# (needs root to read the snapshot of {key}: scrub of new paths not listed)")
                return
            raise
        agent, group = self.cfg.agent_user, self.cfg.agent_group
        for entry in walk_below(key):
            path = entry.path
            if path in covered or os.path.islink(path):
                continue
            entries = [f"u:{agent}", f"g:{group}"]
            if os.path.isdir(path):
                entries += [f"d:u:{agent}", f"d:g:{group}"]
            argv = ["setfacl"]
            for entry in entries:
                argv += ["-x", entry]
            # `tolerate`: a path that vanished between the walk and this call must not
            # abort the rollback.
            self.runner.run(*argv, path, tolerate=True)

    def _execute_sudoers(self, action: SudoersAction | None) -> None:
        """Remove the rule — only when the file at the path is THIS TOOL'S file.

        The record says the file was created; the IDENTITY says which file
        that was. A file that took the place of it — with the very same rule
        in it — is somebody else's file, and it is kept. A record from before
        this tool kept an identity names no file at all, so the file is kept
        too: it cannot be confirmed as this tool's.

        The removal does not unlink the name where it stands: the file is moved
        onto a name of this tool's own first, and what moved is looked at. So a
        name that was taken over in the meantime is not removed — the file this
        tool wrote is, and nothing else is.
        """
        if action is None:
            return
        path = Path(action.path)
        if not action.owned:
            eprint(f"kept {path}: this script adopted it rather than created it")
            return
        try:
            entry = read_the_file_at(path)
        except PermissionError:
            # Root-owned sudoers file may be unreadable in dry-run. Keep it.
            if self.cfg.dry_run:
                eprint(
                    f"[dry-run] kept {path}: cannot read the sudoers rule without root, so it could not be verified"
                )
                return
            eprint(f"kept {path}: cannot verify its current content, so it was not removed")
            return
        except AgentAccountError as error:
            eprint(f"kept {path}: {error}")
            return
        if entry is None:
            return
        current, identity = entry
        if current != action.rule:
            eprint(f"kept {path}: its content is not what this script wrote — inspect it by hand")
            return
        if action.identity is None:
            eprint(
                f"kept {path}: this script cannot confirm which file it created — the record "
                "names no file; inspect it by hand"
            )
            return
        if identity != action.identity:
            eprint(
                f"kept {path}: the file there is not the one this script created — it was "
                "changed or replaced; inspect it by hand"
            )
            return

        def remove() -> None:
            # The whole identity is handed on — device, inode, change time,
            # size and digest — and the content is checked again on the file
            # that was MOVED: the check above is a moment earlier, and a file
            # that was changed in place keeps its inode.
            removal = remove_the_file_at(path, action.identity, action.rule)
            if not removal.gone:
                eprint(f"kept {path}: {removal.detail}")

        self.runner.do(f"rm --force {path}", remove)

    def _execute_account(self, action: AccountAction) -> bool:
        """Execute the account rollback plan via Ansible.

        The WHOLE scope in ONE declaration: the rollback is a deliberate act
        and its steps belong together — one run, and a failure is a failure
        of the rollback.
        """
        self._announce(action)
        try:
            self._execute_account_step(action, step="all")
        except AccountKept as error:
            # The identity was confirmed when the plan was built and did not
            # confirm itself now: the account was replaced in between. It is
            # KEPT — and the journal stays, because the host is not the way
            # this tool left it.
            eprint(f"kept the account: {error}")
            return False
        return action.restorable

    def _execute_account_step(self, action: AccountAction, step: str) -> None:
        """One playbook run of the account scope, limited to `step`.

        The DECLARATION is the same one every run carries — the whole scope,
        decided by the same planner. Only the STEP differs: a run may touch
        one resource, so a resource that cannot be taken back does not take
        the resources after it with it.
        """
        # The uid of the account that is still there: the manager's unit
        # is named after it, and the manager has to be stopped before the
        # account can go.
        account = self.accounts.passwd(action.agent)
        # THE IDENTITY, CHECKED AGAIN. The uid was checked when the plan was
        # built, and the plan may be a moment older than the removal. The
        # window between the check and the change cannot be closed — a uid is
        # an identity check AT THE MOMENT it is observed — but it can be
        # made as small as possible, and an account that was replaced in
        # between is KEPT instead of removed.
        if step in ("account", "all") and action.expected_uid is not None and account is not None:
            if account.uid != action.expected_uid:
                raise AccountKept(
                    f"the {action.agent} account is not the one this apply created: its uid is "
                    f"{account.uid}, not the {action.expected_uid} — it was replaced, so it is kept"
                )
        variables = {
            "agent_account_state": "absent",
            "agent_account_uid": account.uid if account is not None else "",
            "agent_user": action.agent,
            "agent_group": action.group,
            "agent_home": action.agent_home,
            "agent_group_exists": action.group_exists,
            "agent_remove_user": action.remove_user,
            # The HOME goes with the account only when this apply created it:
            # `userdel --remove` takes both, and a home that was already
            # there is not this tool's to take away.
            "agent_remove_home": action.remove_home,
            # The HOME as a resource of its own: it goes without the account,
            # with an rmdir, and only while it is empty.
            "agent_remove_home_dir": action.remove_home_dir,
            "agent_remove_group": action.remove_group,
            "agent_remove_own_group": action.remove_own_group,
            "agent_user_updates": [u.as_dict() for u in action.user_updates],
            "agent_acl_grants": [],
            "agent_heavy_base": action.heavy_base,
            "agent_heavy_pool": action.heavy_pool,
            "agent_heavy_remove_base": action.remove_heavy_base,
            "agent_heavy_remove_pool": action.remove_heavy_pool,
            # The baseline the manager is restored to: "no" means the
            # lingering is turned off and the manager stopped, "yes" means
            # both are left alone, and "unknown" means nobody knows what the
            # state was and nothing is pretended.
            "agent_linger_baseline": action.linger_baseline,
            "agent_linger_marker_path": str(systemd.LINGER_DIR / action.agent),
            # The private state directories the failed phase CREATED. Only
            # those: a directory that was there before the phase belongs to
            # the account, and it stays.
            "agent_remove_private_dirs": list(action.remove_private_dirs),
            # WHICH resource this run may touch. "all" is the whole scope.
            "agent_step": step,
        }
        self.ansible.run(variables, check=self.cfg.dry_run)

    # Compatibility wrappers used by existing tests/callers.
    def _sudoers(self) -> None:
        state = self.store.load()
        facts = self.collect_facts(state)
        plan = self.build_plan(state, facts)
        self._execute_sudoers(plan.sudoers)

    def _account_and_groups(self, existing: PasswdEntry | None) -> bool:
        state = self.store.load()
        facts = self.collect_facts(state)
        plan = self.build_plan(state, facts)
        return self._execute_account(plan.account)

    def _password_state(self) -> str:
        """The CURRENT state, read the same fail-closed way `apply` reads it.

        A rollback that could not read the state would otherwise compare an empty
        string, decide not to unlock, and leave an account locked with no
        explanation — the failure mode this returns a refusal for instead.
        """
        return parse_password_status(
            self.runner.capture("passwd", "--status", self.cfg.agent_user), self.cfg.agent_user
        )
