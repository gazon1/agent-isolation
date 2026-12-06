"""`rollback`: the account and its grants go. Nothing the developer owns is touched.

What is removed is what the JOURNAL says this tool created. An account that predated
`apply` survives, and so does a membership `apply` never added.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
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
from .errors import AgentAccountError, eprint
from .heavy import Retirement, base_dir, pool_dir, prove_the_pool_is_free, slot_files
from .recovery import observe_a_directory, observe_a_path, restore_an_unfinished_retirement, settle_the_pending_phase
from .runner import Runner
from .state import Journal, Observation, Ownership, RetirementRecord, SlotRecord, State, StateStore, TargetRecord
from .sudoers_fs import FileIdentity, read_the_file_at, remove_the_file_at


@dataclass(frozen=True)
class TargetAction:
    """One recorded ACL target: restore its snapshot, or scrub only this tool's entries."""

    path: str
    kind: str
    dump: str | None
    dump_present: bool
    #: What the path holds NOW: absent, present, or unknown. An unknown is
    #: never an absence -- the target is left as it is, and the journal that
    #: carries its snapshot is kept.
    path_observation: Observation
    #: The path is there, and it is NOT the directory this tool made: a file, or a
    #: link, took the name. The snapshot of that tree is not put onto it, and
    #: the journal that carries the snapshot is kept.
    conflict: bool = False


@dataclass(frozen=True)
class SudoersAction:
    """What rollback does with the sudoers file this tool may have installed."""

    path: str
    owned: bool
    #: What the path holds NOW: absent, present, or unknown. An unknown is
    #: never an absence -- the rule is left as it is, and the journal is kept.
    path_observation: Observation
    content: str | None  # None when the file could not be read / not needed
    rule: str
    # The identity of the file this tool CREATED, as it was recorded when the
    # file was installed. None when the record names no file — a record from
    # before this tool kept one — and then the file is KEPT: it cannot be
    # confirmed as this tool's.
    identity: FileIdentity | None = None
    # The identity of the file that is there NOW. It is compared with the
    # recorded one: a file that took the place of ours is not ours, and the
    # rule it holds may still be in force.
    current_identity: FileIdentity | None = None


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


@dataclass(frozen=True)
class RollbackFacts:
    """Host facts the rollback decision reads. Collected at the boundary."""

    has_record: bool
    agent_exists: bool
    agent_home: str
    group_exists: bool
    own_group_exists: bool
    supplementary_groups: tuple[str, ...]
    dev_supplementary_groups: tuple[str, ...]
    group_gid: Mapping[str, int | None]
    passwd_status: str | None  # None when not readable / not needed
    #: What every recorded target holds NOW: absent, present, or unknown.
    #: An unknown is never an absence.
    target_observation: Mapping[str, Observation]
    dump_present: Mapping[str, bool]
    #: What the sudoers path holds NOW: absent, present, or unknown. An
    #: unknown is never an absence.
    sudoers_observation: Observation
    sudoers_content: str | None  # None when unreadable/not needed
    pool_paths: tuple[str, ...]
    #: The uid the account carries NOW. It is compared with the uid the
    #: journal recorded, and a difference means the account on the host is
    #: not the one this tool made.
    agent_uid: int | None = None
    #: What the two shared directories hold NOW: absent, present with the
    #: device and the inode they carry, or unknown -- the host could not be
    #: asked. An unknown is never an absence.
    heavy_base: Observation = field(default_factory=lambda: Observation("unknown"))
    heavy_pool: Observation = field(default_factory=lambda: Observation("unknown"))
    #: The identity of the file that is there NOW -- None when the file could
    #: not be read. It is compared with the recorded identity: a rule in a
    #: file that is not the one this tool created may still be in force.
    sudoers_identity: FileIdentity | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "group_gid", _freeze_mapping(self.group_gid))
        object.__setattr__(self, "target_observation", _freeze_mapping(self.target_observation))
        object.__setattr__(self, "dump_present", _freeze_mapping(self.dump_present))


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
    #: The resources an unfinished phase wanted to create and that could NOT
    #: be attributed to this apply. They are left as they are, and the
    #: journal is kept: a rollback that removed them would remove somebody
    #: else's account.
    unresolved: tuple[str, ...] = ()
    #: THE HOST COULD NOT BE ASKED about a recorded target or about the
    #: sudoers file. Those are left as they are, and the journal is KEPT:
    #: the snapshot and the rule may still be there, and a later rollback may
    #: put them back.
    inspection_failed: bool = False
    #: The recorded targets that are NOT the trees this tool made: a file or a
    #: link took the name. Their snapshots are not put onto them, and the
    #: journal that carries the snapshots is KEPT.
    conflicts: tuple[str, ...] = ()
    #: THE RULE THIS TOOL WROTE MAY STILL BE IN FORCE: the file could not be
    #: read, or it is not the file this tool created, or it does not hold
    #: this tool's rule. The journal is KEPT: it is the one thing that says
    #: the rule is still there.
    sudoers_unverified: bool = False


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
) -> RollbackPlan:
    """Decide rollback actions from persisted state and observed facts.

    Pure: it reads only its arguments and returns a plan value. Host facts are
    collected at the infrastructure boundary before calling this.
    """
    # ONLY the targets the write-ahead marked. A snapshot says that the
    # state was READ; the mark says that this apply MAY have changed it, and
    # only a changed target is one a rollback has to put back. A target this
    # apply never wrote keeps whatever the operator made of it.
    planned: list[TargetAction] = []
    for key, record in state.targets.items():
        if state.restore_required is not None and key not in state.restore_required:
            continue
        observation = facts.target_observation.get(key, Observation("unknown"))
        planned.append(
            TargetAction(
                path=key,
                kind=record.kind,
                dump=record.dump,
                dump_present=facts.dump_present.get(key, False),
                path_observation=observation,
                conflict=_is_not_the_directory_this_tool_made(observation),
            )
        )
    targets = tuple(planned)
    sudoers = _plan_sudoers(state, facts, sudoers_path=sudoers_path, sudoers_rule=sudoers_rule)
    unresolved = tuple(resource.key for resource in state.pending)
    account = _plan_account(
        state,
        facts,
        agent=agent,
        group=group,
        dev_name=dev_name,
        heavy_base=heavy_base,
        heavy_pool=heavy_pool,
        dry_run=dry_run,
        unresolved=unresolved,
    )
    # THE POOL IS TAKEN ONLY WHEN IT IS CONFIRMED. A pool this tool made is
    # a directory it can name by its device and its inode; a pool that is
    # absent, unknown or somebody else's is not taken.
    take_pool = account.remove_heavy_pool and facts.heavy_pool.present
    # AN UNKNOWN IS NEVER AN ABSENCE. A target or the sudoers file the host
    # would not answer about is left as it is, and the journal is kept: the
    # rollback could not finish what it was asked to undo.
    inspection_failed = any(target.path_observation.unknown for target in targets) or (
        sudoers is not None and sudoers.path_observation.unknown
    )
    # THE RECORDED TARGETS THAT ARE NOT DIRECTORIES. A path that took the
    # name of a recorded target is somebody else's: the snapshot of that
    # target is not put onto it.
    conflicts = tuple(target.path for target in targets if target.conflict)
    # THE RULE THIS TOOL WROTE MAY STILL BE IN FORCE. A file that could not
    # be read, a record that names no file, a file that took the place of
    # ours: none of them is a proof that the rule is gone, and none of them
    # may take the journal with them. A dry run changes nothing, so it has no
    # rule of its own to leave behind.
    sudoers_unverified = not dry_run and _the_rule_may_still_be_there(sudoers)
    return RollbackPlan(
        agent=agent,
        group=group,
        has_record=facts.has_record,
        agent_exists=facts.agent_exists,
        has_targets=bool(targets),
        owns_group=state.owns("group"),
        owns_heavy_pool=state.owns("heavy-pool"),
        owns_heavy_base=state.owns("heavy-base"),
        # THE POOL IS TAKEN AWAY ONLY WHEN IT IS CONFIRMED AND IT IS GOING.
        # The claim says what this tool made; the host says whether the
        # directory still IS that one. A pool that was replaced -- by a link
        # to somebody else's directory, or by another directory -- is not
        # taken: taking it would close the slot files of a directory this
        # tool never made. And a pool that is not going to be removed is not
        # closed to participants either: there is no removal to protect.
        take_pool=take_pool,
        pool_paths=facts.pool_paths if take_pool else (),
        targets=targets,
        sudoers=sudoers,
        account=account,
        destroy_journal=(
            account.restorable
            and not unresolved
            and not inspection_failed
            and not conflicts
            and not sudoers_unverified
        ),
        unresolved=unresolved,
        inspection_failed=inspection_failed,
        conflicts=conflicts,
        sudoers_unverified=sudoers_unverified,
    )


def _plan_sudoers(
    state: State, facts: RollbackFacts, *, sudoers_path: str, sudoers_rule: str
) -> SudoersAction | None:
    if facts.sudoers_observation.absent:
        return None
    record = state.sudoers
    return SudoersAction(
        path=sudoers_path,
        owned=state.owns("sudoers"),
        path_observation=facts.sudoers_observation,
        content=facts.sudoers_content,
        rule=sudoers_rule,
        identity=record.identity if record is not None else None,
        current_identity=facts.sudoers_identity,
    )


def _observe_a_target(path: Path) -> Observation:
    """How a recorded target is observed: as a directory, WITHOUT following a link.

    EVERY recorded target is a directory this tool granted an ACL on, and
    the ACL belongs to the INODE the path named. A link that took the name
    is not that directory, and `setfacl --recursive -x` FOLLOWS a link: it
    would take the entry off somebody else's directory. So the name is
    asked about ITSELF, and a name that is not a directory is a conflict.
    """
    return observe_a_directory(path)


def _is_not_the_directory_this_tool_made(observed: Observation) -> bool:
    """Whether the path on the host is NOT the directory this tool made.

    A path that is not a directory took the name afterwards, whatever it is.
    """
    return observed.present and observed.directory is False


def _the_rule_may_still_be_there(action: SudoersAction | None) -> bool:
    """Whether the rule this tool wrote may still be in force.

    THE ROLLBACK IS OVER ONLY WHEN THE RULE IS GONE -- or was never ours:
    the file is not there, or it is a file this tool did not write. A file
    that could not be read, a record that names no file, a file that took
    the place of ours, a file that does not hold this tool's rule: none of
    them is a proof that the rule is gone.
    """
    if action is None or not action.owned:
        return False
    if action.content is None:
        return True
    if action.content != action.rule:
        return True
    if action.identity is None:
        return True
    if action.current_identity is None:
        return True
    return action.current_identity != action.identity


def _the_directory_may_be_removed(
    record: Ownership | None, observed: Observation, what: str
) -> tuple[bool, str | None]:
    """Whether a shared directory may be removed, and what to say if it may not.

    THREE ANSWERS, and they are not the same one: the path is GONE (there
    is nothing to remove), the path is there and it IS the directory this
    tool made (it may be removed), and everything else -- it could not be
    checked, it is not a directory, it is a different one -- and none of
    those is a permission to remove anything.
    """
    if observed.absent:
        return True, None
    if observed.unknown:
        return False, (
            f"kept {what}: it could not be checked on the host, so it cannot be confirmed as "
            "this tool's -- it was left as it is"
        )
    if observed.directory is False:
        return False, (
            f"kept {what}: it is not a directory, so it is not the directory this tool made -- "
            "it was left as it is"
        )
    if not _the_directory_is_confirmed(record, (observed.device, observed.inode)):
        return False, _the_note_about_a_directory_that_is_not_confirmed(what, record)
    return True, None


def _is_confirmed(record: Ownership | None, observed: int | None) -> bool:
    """Whether the resource on the host is the one the journal recorded.

    The record has to NAME the number it created, and the host has to carry
    that number: a record without an identity cannot be confirmed at all, and
    a number that differs belongs to somebody else.
    """
    if record is None or observed is None:
        return False
    number = record.reserved
    return number is not None and number == observed


def _the_directory_is_confirmed(record: Ownership | None, observed: tuple[int, int] | None) -> bool:
    """Whether the directory on the host is the one the journal recorded.

    A directory carries no number, so its identity is the device and the
    inode it holds -- and a directory that took the name after this tool made
    one is somebody else's.
    """
    if record is None or observed is None:
        return False
    return record.device == observed[0] and record.inode == observed[1]


def _the_note_about_a_resource_that_is_not_confirmed(
    what: str, record: Ownership | None, observed: int | None
) -> str:
    """What the operator is told about a resource that cannot be confirmed.

    TWO CASES, and they are not the same one: a record that names NO
    identity is a record from before this tool kept one, and a record whose
    identity does not match the host is a CONFLICT -- somebody else's
    resource stands where this tool's used to be. Neither of them is a
    permission to remove anything.
    """
    if record is None or record.reserved is None:
        return (
            f"kept {what}: the journal names no identity for it, so it cannot be confirmed as this "
            "tool's -- it was left as it is"
        )
    return (
        f"kept {what}: it carries {observed} and not the {record.reserved} this tool recorded, so it "
        "is not this tool's -- it was left as it is"
    )


def _the_note_about_a_directory_that_is_not_confirmed(what: str, record: Ownership | None) -> str:
    """What the operator is told about a directory that cannot be confirmed."""
    if record is None or record.inode is None:
        return (
            f"kept {what}: the journal names no identity for it, so it cannot be confirmed as this "
            "tool's -- it was left as it is"
        )
    return f"kept {what}: it is not the directory this tool created -- it was left as it is"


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
    unresolved: tuple[str, ...],
) -> AccountAction:
    """Decide account/group/password rollback actions from journal and facts."""
    updates: list[dict[str, object]] = []
    notes: list[str] = []
    restorable = True
    incomplete: str | None = None

    # THE IDENTITY IS THE PERMISSION TO REMOVE. A record that says "created"
    # is not enough: it has to name the resource it made, and the host has
    # to carry that same resource. A record that names no identity -- one
    # written before this tool kept one -- cannot be confirmed at all, and a
    # record whose identity does not match the host is a CONFLICT: somebody
    # else's resource stands where this tool's used to be. In both cases the
    # resource is left alone, the operator is told, and the journal is kept.
    confirmed_user = True
    if state.owns("user") and facts.agent_exists:
        confirmed_user = _is_confirmed(state.ownership("user"), facts.agent_uid)
        if not confirmed_user:
            restorable = False
            notes.append(
                _the_note_about_a_resource_that_is_not_confirmed(
                    f"the {agent} account", state.ownership("user"), facts.agent_uid
                )
            )
    confirmed_group = True
    if state.owns("group") and facts.group_exists:
        confirmed_group = _is_confirmed(state.ownership("group"), facts.group_gid.get(group))
        if not confirmed_group:
            restorable = False
            notes.append(
                _the_note_about_a_resource_that_is_not_confirmed(
                    f"the {group} group", state.ownership("group"), facts.group_gid.get(group)
                )
            )
    confirmed_own_group = True
    if state.owns("own-group") and facts.own_group_exists:
        confirmed_own_group = _is_confirmed(
            state.ownership("own-group"), facts.group_gid.get(agent)
        )
        if not confirmed_own_group:
            restorable = False
            notes.append(
                _the_note_about_a_resource_that_is_not_confirmed(
                    f"the private group {agent}", state.ownership("own-group"), facts.group_gid.get(agent)
                )
            )
    # THE ACCOUNT TAKES ITS OWN GROUP WITH IT. The private group IS the
    # account's primary group, and `userdel` removes that group when the
    # host allows it -- with the account, and not because the playbook
    # asked for it. So the account may only be removed when that group is
    # this tool's own, or when it is not there any more: a group this tool
    # did not create must not be taken away by a removal that was allowed
    # by a claim about something else.
    own_group_may_be_removed = not facts.own_group_exists or (
        state.owns("own-group") and confirmed_own_group
    )
    remove_heavy_base = state.owns("heavy-base")
    if remove_heavy_base:
        remove_heavy_base, problem = _the_directory_may_be_removed(
            state.ownership("heavy-base"),
            facts.heavy_base,
            f"the shared base directory {heavy_base}",
        )
        if problem is not None:
            restorable = False
            notes.append(problem)
    remove_heavy_pool = state.owns("heavy-pool")
    if remove_heavy_pool:
        remove_heavy_pool, problem = _the_directory_may_be_removed(
            state.ownership("heavy-pool"),
            facts.heavy_pool,
            f"the shared pool {heavy_pool}",
        )
        if problem is not None:
            restorable = False
            notes.append(problem)

    # An UNRESOLVED resource is a THIRD state, and it is NOT the absence of
    # an ownership: the account on the host is one this apply could not
    # attribute to itself. A rollback that "restored" it would change
    # somebody else's account -- its memberships, its primary group and its
    # password -- so it is left ALONE.
    unresolved_user = "user" in unresolved
    unresolved_group = "group" in unresolved
    # THE PRIVATE GROUP IS THE ACCOUNT'S OWN GROUP: it is the primary group
    # of the account and the owner of its files. A private group that could
    # not be attributed is a group somebody else may own, so the account
    # that wears it is not touched either -- its memberships, its primary
    # group and its password stay as they are.
    unresolved_own_group = "own-group" in unresolved
    # THE ACCOUNT IS NOT THIS TOOL'S. Two ways for that to be true: the
    # phase that was going to create it could not attribute it, or the
    # account on the host carries a number this apply never reserved. In
    # both cases the account belongs to somebody else -- and the private
    # group it wears belongs to the account, so it is not taken away.
    account_is_not_ours = unresolved_user or not confirmed_user
    # THE COLLABORATION GROUP IS A RESOURCE OF ITS OWN. The unresolved
    # resource speaks about the resource it names, and about the account
    # that wears a private group -- and it says nothing about the resources
    # it does not name. This apply created the collaboration group and the
    # host confirms it, so the group goes even when the account that shared
    # it stays: leaving a shared group behind is the very thing the rollback
    # is there to undo.
    remove_group = (
        state.owns("group")
        and facts.group_exists
        and confirmed_group
        and not unresolved_group
    )
    if unresolved_user:
        restorable = False
        notes.append(
            f"kept the {agent} account: an unfinished phase wanted to create it and it could not "
            "be attributed to this apply, so it was left as it is -- with its memberships, its "
            "primary group and its password"
        )
    if unresolved_group:
        restorable = False
        notes.append(
            f"kept the {group} group: an unfinished phase wanted to create it and it could not be "
            "attributed to this apply, so it was left as it is"
        )
    if unresolved_own_group:
        restorable = False
        notes.append(
            f"kept the private group {agent}: an unfinished phase wanted to create it and it could "
            "not be attributed to this apply, so it was left as it is"
        )
        if not unresolved_user:
            notes.append(
                f"kept the {agent} account: the private group {agent} could not be attributed to "
                "this apply, so the account was left as it is -- with its memberships, its primary "
                "group and its password"
            )
        if remove_group:
            notes.append(
                f"the {group} group goes: it is a resource of its own and this tool's -- the private "
                "group that could not be attributed does not keep it on the host"
            )
    # THE PRIVATE GROUP IS NOT TAKEN FROM AN ACCOUNT THAT IS NOT OURS. It
    # is the account's own group -- its primary group, and the owner of
    # its files -- so an account that could not be attributed, or that
    # carries somebody else's number, keeps it, with the memberships that
    # come with it.
    if account_is_not_ours and state.owns("own-group") and facts.own_group_exists:
        notes.append(
            f"kept the private group {agent}: the account {agent} is not this tool's, so the group "
            "it wears was left as it is"
        )

    if not state.owns("user") and not unresolved_user and not unresolved_own_group:
        notes.append(f"kept the {agent} account: this script adopted it rather than created it")
        current = list(facts.supplementary_groups)
        desired = [g for g in current if g != group]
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

    if not state.owns("group") and not unresolved_group:
        notes.append(f"kept the {group} group: this script adopted it rather than created it")
        current = list(facts.dev_supplementary_groups)
        if group in current and not state.was_member(dev_name, group):
            updates.append(
                AccountUpdate(
                    name=dev_name, groups=tuple(g for g in current if g != group), append=False
                )
            )

    # The LINGERING the account had before the apply decides what the
    # rollback does with the manager. It is a baseline and not a claim about
    # ownership: a manager that pre-existed is not this tool's to stop, and a
    # baseline that was never recorded is not one to guess at.
    linger_baseline = state.linger_baseline
    # The unknown baseline refuses the removal — and the refusal is a value of
    # the plan, not a condition that happens inside Ansible.
    lingering_unknown = linger_baseline == "unknown" and facts.agent_exists
    if linger_baseline == "yes":
        notes.append(
            f"kept the {agent} manager alive: it was already lingering before apply, "
            "and a manager this script did not start is not this script's to stop"
        )
    elif linger_baseline == "unknown":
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

    # THE ACCOUNT STAYS when its own group is not this tool's. The removal
    # of the account takes that group with it, and a group this tool did
    # not create is not this tool's to take away. The account is left as it
    # is -- with its memberships, its primary group and its password -- and
    # the operator decides what to do with it.
    if (
        not own_group_may_be_removed
        and state.owns("user")
        and facts.agent_exists
        and confirmed_user
        and not lingering_unknown
    ):
        restorable = False
        notes.append(
            f"kept the {agent} account: the private group {agent} is not this tool's, and removing "
            "the account would take that group away with it -- remove the account by hand, and "
            "decide about that group first"
        )

    return AccountAction(
        agent=agent,
        group=group,
        agent_home=facts.agent_home,
        agent_exists=facts.agent_exists,
        # AN UNRESOLVED RESOURCE IS NOT THE ABSENCE OF AN OWNERSHIP: while
        # a resource could not be attributed to this apply, the account that
        # carries it is NOT this tool's to remove -- and neither is the
        # private group the account wears.
        remove_user=(
            state.owns("user")
            and facts.agent_exists
            and not lingering_unknown
            and confirmed_user
            and not unresolved_user
            and not unresolved_own_group
            # A GROUP THAT IS NOT OURS IS NOT TAKEN AWAY WITH THE ACCOUNT.
            and own_group_may_be_removed
        ),
        remove_group=remove_group,
        # The account's OWN group belongs to the account: an account that stays
        # keeps the private group it was given, or it is left without the group
        # its files are owned by. And an account that is NOT this tool's keeps
        # it too: the group it wears is the account's, and taking it away
        # would change somebody else's account.
        remove_own_group=(
            state.owns("own-group")
            and facts.own_group_exists
            and not lingering_unknown
            and confirmed_own_group
            and not unresolved_own_group
            and not account_is_not_ours
        ),
        group_exists=facts.group_exists,
        own_group_exists=facts.own_group_exists,
        user_updates=tuple(updates),
        heavy_base=heavy_base,
        heavy_pool=heavy_pool,
        remove_heavy_base=remove_heavy_base,
        remove_heavy_pool=remove_heavy_pool,
        restorable=restorable,
        notes=tuple(notes),
        linger_baseline=linger_baseline,
        incomplete=incomplete,
    )


class Rollback:
    """`rollback`. The record decides what goes; the account database only says
    whether it is still there."""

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
        #: The journal, so an unfinished phase and an unfinished retirement
        #: can be settled before this rollback undoes anything.
        self.journal = Journal(store, store.load())
        self.state = self.journal.state
        #: The admission lock the rollback takes while the playbook removes the
        #: pool. It is taken BEFORE anything else is changed, so it is also the
        #: preflight: a refusal here happens before the first mutation.
        self._retirement: Retirement | None = None

    def collect_facts(self) -> RollbackFacts:
        """Collect host facts at the infrastructure boundary.

        The pure planner decides from these facts and the persisted state; it
        does not read the host itself.
        """
        cfg, state = self.cfg, self.state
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

        target_observation = {
            key: _observe_a_target(Path(key)) for key in state.targets
        }
        dump_present = {
            key: record.dump is not None and self.store.dump_exists(record.dump)
            for key, record in state.targets.items()
        }

        sudoers_observation = observe_a_path(cfg.sudoers_path)
        sudoers_content: str | None = None
        sudoers_identity: FileIdentity | None = None
        if sudoers_observation.present and state.owns("sudoers"):
            try:
                entry = read_the_file_at(cfg.sudoers_path)
            except (PermissionError, AgentAccountError):
                entry = None
            if entry is not None:
                sudoers_content = entry[0]
                sudoers_identity = entry[1]

        pool_paths = tuple(str(p) for p in slot_files(cfg)) if state.owns("heavy-pool") else ()

        return RollbackFacts(
            has_record=has_record,
            agent_uid=existing.uid if existing is not None else None,
            heavy_base=observe_a_directory(base_dir(cfg)),
            heavy_pool=observe_a_directory(pool_dir(cfg)),
            agent_exists=existing is not None,
            agent_home=agent_home_dir,
            group_exists=self.accounts.group(cfg.agent_group) is not None,
            own_group_exists=self.accounts.group(cfg.agent_user) is not None,
            supplementary_groups=supplementary_groups,
            dev_supplementary_groups=dev_supplementary_groups,
            group_gid=group_gid,
            passwd_status=passwd_status,
            target_observation=target_observation,
            dump_present=dump_present,
            sudoers_observation=sudoers_observation,
            sudoers_content=sudoers_content,
            sudoers_identity=sudoers_identity,
            pool_paths=pool_paths,
        )

    def build_plan(self, facts: RollbackFacts | None = None) -> RollbackPlan:
        """Decide what rollback must do, from persisted state and observed facts.

        The plan is a value: it can be inspected and tested without changing the
        host. Execution follows it; missing facts produce explicit notes/refusal,
        never guessed actions.
        """
        facts = self.collect_facts() if facts is None else facts
        cfg = self.cfg
        return plan_rollback(
            self.state,
            facts,
            agent=cfg.agent_user,
            group=cfg.agent_group,
            dev_name=cfg.dev_name,
            sudoers_path=str(cfg.sudoers_path),
            sudoers_rule=cfg.sudoers_rule,
            heavy_base=str(base_dir(cfg)),
            heavy_pool=str(pool_dir(cfg)),
            dry_run=cfg.dry_run,
        )

    def run(self) -> bool:
        """Undo what apply did, from the record it left.

        Returns True when the rollback ran to its end. Returns False — and keeps the
        journal — when a step could not be completed honestly, so the recovery state
        survives for a later attempt instead of being destroyed by a partial rollback.
        """
        cfg = self.cfg
        self._recover_the_unfinished_work()
        if self.state.rolled_back:
            # The record says the rollback ALREADY removed what this tool
            # made: it is leftover data and not the record of an apply. The
            # host is not touched a second time.
            return self._remove_the_leftover_record("the rollback had already completed")
        facts = self.collect_facts()
        plan = self.build_plan(facts)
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
            and not plan.unresolved
            and not any(
                self.state.owns(key)
                for key in ("user", "group", "own-group", "heavy-base", "heavy-pool", "sudoers")
            )
        ):
            # NOTHING IS LEFT TO UNDO: the record names no resource of this
            # tool's, and nothing is left unresolved. It is leftover data
            # then -- and a rollback that reports success must not leave its
            # recovery data behind: the next run would read it as a journal
            # to undo.
            print(f"nothing to roll back: no {cfg.agent_user}")
            return self._remove_the_leftover_record("there was nothing to roll back")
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
                if target.conflict:
                    # THE PATH IS NOT THE TREE THIS TOOL MADE: a file or a
                    # link took the name. The snapshot of that tree is not put
                    # onto somebody else's path, and the journal that carries
                    # it is kept.
                    eprint(
                        f"kept {target.path}: it is not the directory this tool made, so the ACL it "
                        "had was left as it is"
                    )
                    continue
                if target.path_observation.unknown:
                    eprint(
                        f"note: recorded target {target.path} could not be checked on the host, "
                        "so it was left as it is"
                    )
                    continue
                if target.path_observation.absent:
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

            sudoers_done = self._execute_sudoers(plan.sudoers)
            complete = self._execute_account(plan.account)
            # The record is removed LAST: a failed step above (`userdel` refuses an
            # account with running processes) must leave the snapshots in place, or the
            # next rollback falls back to REMOVING entries instead of restoring them.
            # An unresolvable step is the same shape: nothing is destroyed until every
            # step that could run has run, and the journal is kept when one could not.
            if complete and sudoers_done and plan.destroy_journal:
                # THE ROLLBACK IS OVER, and the record says so BEFORE the
                # record is removed: a record that comes back after a power
                # cut is a record of a rollback that is over, and the next run
                # must not undo the host a second time.
                self.journal.mark_rolled_back()
                problems = self.store.destroy()
                if problems:
                    eprint(
                        "the rollback finished, but its record could not be removed: "
                        + "; ".join(problems)
                    )
                    eprint("the record was kept: run the rollback again to remove it")
                    return False
                print("=== rolled back; the worktrees, their branches and their git data were not touched ===")
            else:
                if plan.unresolved:
                    reason = (
                        "these resources could not be attributed to this apply, so they were left as "
                        "they are: " + ", ".join(plan.unresolved)
                    )
                elif plan.inspection_failed:
                    reason = (
                        "the host could not be asked about a recorded target or about the sudoers "
                        "file, so they were left as they are"
                    )
                elif plan.conflicts:
                    reason = (
                        "these recorded targets are not the directories this tool made, so their ACLs "
                        "were left as they are: " + ", ".join(plan.conflicts)
                    )
                elif not sudoers_done:
                    reason = (
                        "the sudoers rule could not be confirmed as gone, so it may still be there"
                    )
                else:
                    reason = "the rollback could not be completed"
                eprint(
                    f"the journal for {cfg.agent_user} was kept: {plan.account.incomplete or reason}, "
                    "so the rollback is incomplete"
                )
            return complete and sudoers_done and plan.destroy_journal
        finally:
            self._release_pool()

    def _remove_the_leftover_record(self, why: str) -> bool:
        """A record that has nothing left in it is only leftover data.

        It is removed, and the host is NOT touched: the rollback that
        removed what this tool made has already run, and the host is not to
        be undone a second time.
        """
        problems = self.store.destroy()
        if problems:
            eprint(f"{why}, but its record could not be removed: " + "; ".join(problems))
            eprint("the record was kept: run the rollback again to remove it")
            return False
        print(f"{why}; its leftover record was removed")
        return True

    def _recover_the_unfinished_work(self) -> None:
        """Settle what an earlier run left unfinished, before this one undoes anything.

        THE RETIREMENT COMES FIRST: the modes it changed are put back, and a
        mode that cannot be put back is a refusal that says why — a rollback
        that starts on a host it cannot make whole is not a rollback that may
        make it worse.

        THE PHASE COMES SECOND: the resources an unfinished phase was going
        to create are settled against the host. The ones that carry the
        number this apply reserved for them are this tool's, and the ones
        that do not are left alone — with a note for the operator, because a
        rollback that removed them would remove somebody else's account.
        """
        cfg = self.cfg
        if cfg.dry_run:
            # A PLAN changes nothing: not the host, and not the journal.
            record = self.journal.state.retirement
            if record is not None:
                print(
                    f"would put back the mode of {len(record.slots)} slot file(s) an earlier run closed"
                )
            pending = self.journal.state.pending
            if pending:
                print(f"would settle the phase that did not finish ({len(pending)} resources)")
        else:
            problems = restore_an_unfinished_retirement(self.journal)
            if problems:
                raise AgentAccountError(
                    "an earlier run left the shared pool half retired, and the modes could not be put "
                    "back: " + "; ".join(problems) + ". The pool is left as it is: look at the slot "
                    "files by hand before running anything else"
                )
        # THE ROLLBACK WRITES THE PARTIAL SETTLEMENT. The identity it
        # confirmed against the host is what allows it to remove the
        # resource, and that claim belongs in the journal: an apply that
        # refuses writes nothing at all, but a rollback that keeps the
        # journal has to say what it found.
        outcome = settle_the_pending_phase(
            self.journal, self.accounts, self.cfg, dry_run=cfg.dry_run, write_partial=True
        )
        self.state = outcome.state
        for note in outcome.notes:
            eprint(f"note: {note}")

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
        slots = self._retirement.prepare()
        # THE WRITE-AHEAD, and it comes BEFORE the change: the modes the
        # retirement is about to change are the only thing that says what has
        # to be put back, and they live nowhere but in this process. A
        # process that dies between the change and the end would leave a pool
        # with closed slots and no record of what they were.
        self.journal.retirement(
            RetirementRecord(
                action="be removed",
                slots=[
                    SlotRecord(path=str(slot.path), mode=slot.mode, device=slot.device, inode=slot.inode)
                    for slot in slots
                ],
            )
        )
        self._retirement.close()

    def _release_pool(self) -> None:
        """Let go of the shared pool's files.

        The modes go back with them: a rollback that did not remove the pool
        must leave a pool that still works, and a closed slot is a slot no
        participant may take.
        """
        if self._retirement is None:
            return
        problems = self._retirement.release()
        for problem in problems:
            eprint(f"note: {problem}")
        self._retirement = None
        if not problems and self.store.exists():
            # The retirement is over: nothing of it is left to put back. The
            # journal is only written while it is there: a rollback that
            # destroyed it must not bring it back.
            self.journal.clear_retirement()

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

    def _execute_sudoers(self, action: SudoersAction | None) -> bool:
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

        THE ANSWER IS A VALUE: True when the rule this tool wrote is gone —
        or was never ours — and False when it may still be in force. The
        caller decides on that answer and not on the wording of a warning:
        a rule that could not be removed takes the journal with it.
        """
        if action is None:
            return True
        path = Path(action.path)
        if action.path_observation.unknown:
            eprint(
                f"kept {path}: it could not be checked on the host, so the rule may still be there "
                "-- it was left as it is"
            )
            complete = False
        elif not action.owned:
            eprint(f"kept {path}: this script adopted it rather than created it")
            complete = True
        else:
            complete = self._remove_the_rule(path, action)
        # A DRY RUN CHANGES NOTHING: it cannot fail, and a rule it could not
        # verify is left where it is on purpose.
        return complete or self.cfg.dry_run

    def _remove_the_rule(self, path: Path, action: SudoersAction) -> bool:
        """Remove the rule from the file at the path, if it is still ours.

        True when the rule is gone, False when it may still be in force.
        """
        try:
            entry = read_the_file_at(path)
        except PermissionError:
            # Root-owned sudoers file may be unreadable in dry-run. Keep it.
            if self.cfg.dry_run:
                eprint(
                    f"[dry-run] kept {path}: cannot read the sudoers rule without root, so it could not be verified"
                )
                return True
            eprint(f"kept {path}: cannot verify its current content, so it was not removed")
            return False
        except AgentAccountError as error:
            eprint(f"kept {path}: {error}")
            return False
        if entry is None:
            # The file is gone: there is nothing of ours left to remove.
            return True
        current, identity = entry
        if current != action.rule:
            eprint(f"kept {path}: its content is not what this script wrote — inspect it by hand")
            return False
        if action.identity is None:
            eprint(
                f"kept {path}: this script cannot confirm which file it created — the record "
                "names no file; inspect it by hand"
            )
            return False
        if identity != action.identity:
            eprint(
                f"kept {path}: the file there is not the one this script created — it was "
                "changed or replaced; inspect it by hand"
            )
            return False

        removed = True

        def remove() -> None:
            nonlocal removed
            # The whole identity is handed on — device, inode, change time,
            # size and digest — and the content is checked again on the file
            # that was MOVED: the check above is a moment earlier, and a file
            # that was changed in place keeps its inode.
            removal = remove_the_file_at(path, action.identity, action.rule)
            if not removal.gone:
                removed = False
                eprint(f"kept {path}: {removal.detail}")

        self.runner.do(f"rm --force {path}", remove)
        return removed

    def _execute_account(self, action: AccountAction) -> bool:
        """Execute the account rollback plan via Ansible."""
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
        # The uid of the account that is still there: the manager's unit
        # is named after it, and the manager has to be stopped before the
        # account can go.
        account = self.accounts.passwd(action.agent)
        variables = {
            "agent_account_state": "absent",
            "agent_account_uid": account.uid if account is not None else "",
            "agent_user": action.agent,
            "agent_group": action.group,
            "agent_home": action.agent_home,
            "agent_group_exists": action.group_exists,
            "agent_remove_user": action.remove_user,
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
        }
        self.ansible.run(variables, check=self.cfg.dry_run)
        return action.restorable

    # Compatibility wrappers used by existing tests/callers.
    def _sudoers(self) -> None:
        facts = self.collect_facts()
        plan = self.build_plan(facts)
        self._execute_sudoers(plan.sudoers)

    def _account_and_groups(self, existing: PasswdEntry | None) -> bool:
        facts = self.collect_facts()
        plan = self.build_plan(facts)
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
