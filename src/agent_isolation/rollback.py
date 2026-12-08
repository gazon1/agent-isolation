"""`rollback`: the account and its grants go. Nothing the developer owns is touched.

What is removed is what the JOURNAL says this tool created — and what the HOST
confirms about a PENDING claim. A pending claim says what an apply was ABOUT to
create; it is not a fact, and it is acted on only when the host agrees that the
resource is the one this tool made. An account that predated `apply` survives,
and so does a membership `apply` never added.

And `rollback` is not a universal undo: it undoes what the journal records,
and only that. A resource the host cannot confirm as this tool's is KEPT, and
the operator is told where it is.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType

from . import claims, heavy, quarantine, systemd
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
from .config import PRIVATE_DIR_NAMES, Config
from .errors import AgentAccountError, eprint
from .heavy import (
    RETIRED_MODE,
    CouldNotBeLookedAt,
    NotAPlainFile,
    Retirement,
    base_dir,
    descriptor_is_already_gone,
    identity_of,
    open_a_plain_file,
    pool_dir,
    prove_the_pool_is_free,
    slot_files,
    sweep_unpublished,
)
from .runner import Runner
from .state import State, StateStore, TargetRecord, unretired
from .sudoers_fs import FileIdentity, read_the_file_at, remove_the_file_at

#: What a directory holds, in the words the plan reads. Four answers,
#: because "it is not there" and "it could not be looked at" are different
#: things: the first is nothing to undo, the second is a directory nobody
#: may touch.
DIRECTORY_ABSENT = "absent"
DIRECTORY_EMPTY = "empty"
DIRECTORY_OCCUPIED = "occupied"
DIRECTORY_UNREADABLE = "unreadable"


def _what_a_directory_holds(path: str) -> tuple[str, tuple[str, ...]]:
    """What a directory holds, and the names it holds.

    The names matter as much as the answer: the private state directories
    this apply created are among them, and they are the only things a
    rollback may take back out of the directory.
    """
    try:
        entries = tuple(sorted(os.listdir(path)))
    except (FileNotFoundError, NotADirectoryError):
        return DIRECTORY_ABSENT, ()
    except OSError:
        return DIRECTORY_UNREADABLE, ()
    return (DIRECTORY_EMPTY if not entries else DIRECTORY_OCCUPIED), entries


#: Where a recorded slot is: it is there, it is gone, or the path cannot
#: reach it. THE ANSWER COMES FROM THE POOL, in `heavy`: the apply and the
#: rollback ask the same question, and one answer is the one policy.
SLOT_THERE = heavy.SLOT_THERE
SLOT_GONE = heavy.SLOT_GONE
SLOT_UNREACHABLE = heavy.SLOT_UNREACHABLE
SLOT_UNKNOWN = heavy.SLOT_UNKNOWN


def _the_pool_of_the_record(slot) -> tuple[int, int] | None:
    """The identity of the pool the record was written in, when it names it.

    A record written before the pool's identity was tracked names no pool,
    and there is nothing to compare: such a record cannot be proved, and
    the record of it is kept.
    """
    if slot.pool_device is None or slot.pool_inode is None:
        return None
    return (slot.pool_device, slot.pool_inode)


@dataclass(frozen=True)
class TargetAction:
    """One recorded ACL target: restore its snapshot, or scrub only this tool's entries."""

    path: str
    kind: str
    dump: str | None
    dump_present: bool
    path_exists: bool
    #: Whether the ACLs of this path are OURS to put back. A snapshot is
    #: taken before ANY write, so it exists for an apply that never reached
    #: the phase that writes the ACLs — and a rollback that restored it
    #: would take an administrator's change away. The OBLIGATION is a thing
    #: of its own, and the rollback restores only where it says so.
    restore_required: bool = False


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
    #: WHY the rollback could not be completed, in one line — or None
    #: when it was. It is the reason the journal is kept, and the reason the
    #: caller is told the host is not back the way it was.
    incomplete: str | None = None
    #: Whether the HOME goes, on its own: this apply created it, and it is
    #: EMPTY — or it holds nothing but what this rollback takes back. It goes
    #: with an rmdir, and only then: what is in it may be data this tool
    #: never made. The removal of the ACCOUNT never takes it: a
    #: `userdel --remove` would delete the data of an agent along with it.
    remove_home_dir: bool = False
    #: The private state directories this rollback takes back: the ones
    #: inside a home this apply created, and the ones that are EMPTY. A
    #: directory that holds data is not this tool's to delete.
    remove_private_dirs: tuple[str, ...] = ()
    #: The uid the account must STILL carry for it to be this apply's to
    #: remove. It is read again right before the removal, so the window
    #: between the check and the change is as small as it can be: a uid is
    #: an identity check AT THE MOMENT it is observed, not a proof of
    #: ownership.
    expected_uid: int | None = None
    #: The gids the two groups must STILL carry for them to be this apply's
    #: to remove. Each group is read again right before its own removal —
    #: the same rule the uid of the account follows, and the same window.
    expected_own_gid: int | None = None
    expected_group_gid: int | None = None
    #: The identity each heavy directory must STILL carry for it to be this
    #: apply's to remove: the (device, inode) the journal recorded when it
    #: was created, or — for a record written before the proofs came forward
    #: — the identity the host carried when the plan was built. It is read
    #: again right before the removal, so a directory that was replaced in
    #: between is KEPT instead of removed: a path is not a proof.
    heavy_pool_identity: tuple[int, int] | None = None
    heavy_base_identity: tuple[int, int] | None = None
    #: The MARKER each heavy directory must STILL carry for it to be this
    #: apply's to remove: the token that was written into the directory
    #: when it was published. The marker is the proof of ownership; the
    #: identity above is the check that the object at the path is the one
    #: the marker was written into. A directory with no marker to expect is
    #: a directory nobody may remove.
    heavy_pool_marker: str | None = None
    heavy_base_marker: str | None = None
    #: Where the pool and the base were MOVED, when they were moved aside for
    #: the removal. Empty when nothing was moved: a directory that was not
    #: confirmed is not moved, and one that is not there is not moved
    #: either.
    quarantine_pool: str = ""
    quarantine_base: str = ""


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
    target_exists: Mapping[str, bool]
    dump_present: Mapping[str, bool]
    sudoers_path_exists: bool
    sudoers_content: str | None  # None when unreadable/not needed
    pool_paths: tuple[str, ...]
    #: The uid the account has NOW — the number a pending claim is confirmed
    #: against: the account this apply created is the one with the uid this
    #: apply reserved. None when the account is not there, or when it could
    #: not be read.
    agent_uid: int | None = None
    #: The heavy directories' identity as it is NOW: the (device, inode)
    #: each one carries. It is what tells our pool from a pool somebody else
    #: made at the same path — a path is not a proof, and neither is a name.
    heavy_identity: Mapping[str, tuple[int, int] | None] = field(default_factory=dict)
    #: The heavy directories' MARKER as it is NOW: the token the directory
    #: carries, or the answer that it carries none. The marker is the proof
    #: of ownership; the identity says only which object is there.
    heavy_markers: Mapping[str, claims.Marker] = field(default_factory=dict)
    #: The heavy directories whose identity could NOT be read. A claim about
    #: one of them is UNKNOWN, never ABSENT: the resource may well be there.
    heavy_unreadable: frozenset[str] = frozenset()
    #: What the agent's HOME holds: absent, empty, occupied, or unreadable.
    home_state: str = DIRECTORY_ABSENT
    #: The names the home holds. They matter: the private state directories
    #: this apply created are among them, and they are the only things a
    #: rollback may take back out of it.
    home_entries: tuple[str, ...] = ()
    #: What every private state directory of the home holds — the same four
    #: answers, by path. A directory that holds data is not this tool's to
    #: delete, so the answer decides whether it goes.
    private_dir_state: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "group_gid", _freeze_mapping(self.group_gid))
        object.__setattr__(self, "target_exists", _freeze_mapping(self.target_exists))
        object.__setattr__(self, "dump_present", _freeze_mapping(self.dump_present))
        object.__setattr__(self, "heavy_identity", _freeze_mapping(self.heavy_identity))
        object.__setattr__(self, "heavy_markers", _freeze_mapping(self.heavy_markers))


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
    #: Whether the journal names slot files that are closed to new
    #: participants. A closed slot IS something to roll back: the host
    #: lost a slot, and the journal is what says which one.
    has_retired: bool
    owns_group: bool
    #: Whether the journal claims the PRIVATE group as created. It has its
    #: own lifetime from the collaboration group: it belongs to the account,
    #: and the account may stay while the group goes.
    owns_own_group: bool
    owns_heavy_pool: bool
    owns_heavy_base: bool
    take_pool: bool
    pool_paths: tuple[str, ...]
    targets: tuple[TargetAction, ...]
    sudoers: SudoersAction | None
    account: AccountAction
    #: The pending claims the HOST confirmed: the resources this apply made
    #: and the rollback may undo.
    confirmed_pending: frozenset[str] = frozenset()
    #: The pending claims the host did NOT confirm: the resources this apply
    #: was about to create and nobody can show to be its own. They are kept —
    #: and the operator is told, so a rollback that has nothing else to undo
    #: still says that there is something to look at.
    unproven_pending: frozenset[str] = frozenset()

    @property
    def has_work(self) -> bool:
        """Is there anything at all for this rollback to do?

        The question is asked of the PLAN — of what the plan says has to be
        done — and not of a hand-written list of resources in the caller. A
        list like that is a second copy of the truth, and it forgets the
        resources nobody thought of: the private group, the home, the
        sudoers rule.

        The claims the host could not confirm are work too: the resource is
        on the host, it is not ours to remove, and the operator has to look
        at it. A rollback that answered "nothing to roll back" there would
        be answering about the wrong thing.
        """
        account = self.account
        return bool(
            self.agent_exists
            or self.has_targets
            or self.has_retired
            or self.owns_group
            or self.owns_own_group
            or self.owns_heavy_pool
            or self.owns_heavy_base
            or self.take_pool
            or self.confirmed_pending
            or self.unproven_pending
            or (self.sudoers is not None and self.sudoers.owned)
            or account.remove_user
            or account.remove_group
            or account.remove_own_group
            or account.remove_heavy_base
            or account.remove_heavy_pool
            or account.remove_home_dir
            or account.remove_private_dirs
            or account.user_updates
        )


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
    targets = tuple(
        TargetAction(
            path=key,
            kind=record.kind,
            dump=record.dump,
            dump_present=facts.dump_present.get(key, False),
            path_exists=facts.target_exists.get(key, False),
            restore_required=record.restore_required,
        )
        for key, record in state.targets.items()
    )
    sudoers = _plan_sudoers(state, facts, sudoers_path=sudoers_path, sudoers_rule=sudoers_rule)
    verdicts = pending_claims(state, facts, agent=agent, group=group)
    confirmed = frozenset(key for key, verdict in verdicts.items() if verdict == PENDING_CONFIRMED)
    host = _claim_host(facts, agent=agent, group=group)
    account = _plan_account(
        state,
        facts,
        verdicts=verdicts,
        agent=agent,
        group=group,
        dev_name=dev_name,
        heavy_base=heavy_base,
        heavy_pool=heavy_pool,
        dry_run=dry_run,
    )
    ours_heavy_pool = _the_resource_is_ours(state, host, verdicts, "heavy-pool", agent=agent, group=group)
    return RollbackPlan(
        agent=agent,
        group=group,
        has_record=facts.has_record,
        agent_exists=facts.agent_exists,
        has_targets=bool(state.targets),
        has_retired=bool(state.retired),
        owns_group=state.owns("group"),
        owns_own_group=state.owns("own-group"),
        owns_heavy_pool=state.owns("heavy-pool"),
        owns_heavy_base=state.owns("heavy-base"),
        # The pool is taken away when this tool made it AND the host agrees
        # that the pool at that path is the one it made: the SAME answer the
        # account's removal gets. The journal's word alone is not enough — a
        # pool that was replaced at the same path is somebody else's pool,
        # and taking it away would change the modes of files that are not
        # this tool's. A pending claim on its own does not either: a pool
        # that cannot be shown to be ours is not ours to take away.
        take_pool=ours_heavy_pool,
        pool_paths=facts.pool_paths if ours_heavy_pool else (),
        targets=targets,
        sudoers=sudoers,
        account=account,
        confirmed_pending=confirmed,
        unproven_pending=frozenset(
            key for key, verdict in verdicts.items() if verdict in (PENDING_FOREIGN, PENDING_UNKNOWN)
        ),
    )


def _what_a_pending_claim_is_about(key: str, agent: str, group: str) -> str:
    """The resource a pending claim names, in the words the operator reads."""
    if key == "user":
        return f"{agent} account"
    if key == "group":
        return f"{group} group"
    if key == "own-group":
        return f"{agent} private group"
    if key == "heavy-base":
        return "shared pool's base directory"
    if key == "heavy-pool":
        return "shared pool"
    return key


#: The verdicts the host can give about a claim. They live in `claims`,
#: because the apply asks the same question and the two answers may not
#: drift apart.
PENDING_CONFIRMED = claims.CONFIRMED
PENDING_ABSENT = claims.ABSENT
PENDING_FOREIGN = claims.FOREIGN
PENDING_UNKNOWN = claims.UNKNOWN


def _claim_host(facts: RollbackFacts, *, agent: str, group: str) -> claims.ClaimHost:
    """What the host says about the resources a claim could be about.

    Asked ONCE, here, so the answer is a value: the check that reads it is
    the same one the apply reads, and the two cannot drift apart.
    """
    return claims.ClaimHost(
        user_exists=facts.agent_exists,
        user_uid=facts.agent_uid,
        group_exists={group: facts.group_exists, agent: facts.own_group_exists},
        group_gid=dict(facts.group_gid),
        identity=dict(facts.heavy_identity),
        markers=dict(facts.heavy_markers),
        unreadable=facts.heavy_unreadable,
    )


def pending_claims(state: State, facts: RollbackFacts, *, agent: str, group: str) -> dict[str, str]:
    """What the host says about every pending claim this apply left behind.

    A pending claim says what this apply was ABOUT to create. It is not a
    fact, and the rollback acts on it only when the host PROVES it. There
    are four answers:

    * CONFIRMED — the resource is there AND it is the one this apply made:
      the account carries the uid this apply reserved, the groups the gids
      it reserved, the directories the identity it created them with. The
      rollback acts on it;
    * ABSENT — the resource is not on the host: there is nothing to undo;
    * FOREIGN — the resource is there and it is provably NOT the one this
      apply made (another uid, another gid, another inode). It is kept: it
      is not ours;
    * UNKNOWN — the resource is there and it cannot be told apart from the
      one this apply made. It is kept, and the rollback says that it is not
      finished.

    "There is a path with that name" is NOT a proof: a name can be taken
    over by somebody else, and a rollback that believes a name deletes
    somebody else's resource.
    """
    host = _claim_host(facts, agent=agent, group=group)
    return {
        key: claims.check(key, claim.fact, host, agent=agent, group=group)
        for key, claim in state.pending.items()
    }


def _the_resource_is_ours(
    state: State,
    host: claims.ClaimHost,
    verdicts: Mapping[str, str],
    key: str,
    *,
    agent: str,
    group: str,
) -> bool:
    """Whether a resource is OURS — the journal says so, and the host AGREES.

    ONE ANSWER, FOR EVERYBODY WHO ASKS. The plan asks it when it decides
    what to remove, and the pool's own removal asks it again: a pool that is
    taken away on the journal's word alone, while the account's removal asks
    the host, is a pool that may belong to somebody else.

    * a claim the host CONFIRMED is ours — the host proved it;
    * a resource the journal does not claim at all is not ours;
    * a HEAVY directory whose record carries no proof is NOT ours: the
      journal says "created" and names a directory, and a name is not a
      proof — the directory may be one somebody else made, and the
      filesystem hands an inode number out again, so the journal's own
      word is not enough for a directory that is about to be removed;
    * a record of the ACCOUNT or of a GROUP written before the proofs
      carries no proof, and the journal's own word is the proof it always
      was;
    * otherwise the proof is compared with what the host says, and only a
      CONFIRMED (or an ABSENT — there is nothing to undo) answer is ours.
    """
    if verdicts.get(key) == PENDING_CONFIRMED:
        return True
    if not state.owns(key):
        return False
    proof = state.proofs.get(key)
    if not proof:
        # A HEAVY DIRECTORY WITHOUT A PROOF IS NOT OURS. The record says
        # "created" and names a path: the (device, inode) it does not
        # carry cannot be asked for, and the marker that would prove it is
        # not there either — so nothing may be taken away, and the record
        # stays for the operator to settle by hand.
        return key not in ("heavy-base", "heavy-pool")
    verdict = claims.check(key, proof, host, agent=agent, group=group)
    return verdict in (claims.CONFIRMED, claims.ABSENT)


def _the_identity_to_expect(state: State, facts: RollbackFacts, key: str) -> tuple[int, int] | None:
    """The identity a heavy directory must STILL carry to be ours to remove.

    The journal's proof is the identity the object was CREATED with, and it
    is what the directory must still carry. A record written before the
    proofs carries none — and then what the host carried when the plan was
    built is what the directory must still carry, so a directory that was
    replaced in between is caught all the same.
    """
    proof = _the_fact_the_journal_keeps(state, key)
    if proof:
        recorded, _marker = claims.decode_proof(proof)
        if recorded is not None:
            return recorded
    return facts.heavy_identity.get(key)


def _the_fact_the_journal_keeps(state: State, key: str) -> str:
    """The PROOF the journal keeps about a resource -- where it keeps it.

    A resource this apply created is written down TWICE: as a claim, once it
    is a fact, and as a PENDING claim, from before the object exists. A
    publish that was killed between the two leaves the pending claim and no
    fact -- and the pending claim carries the proof all the same, because
    the proof is written BEFORE the object is published. So the proof is
    asked for in both places, and the fact wins when both are there.
    """
    proof = state.proofs.get(key)
    if proof:
        return proof
    claim = state.pending.get(key)
    return claim.fact if claim is not None else ""


def _the_marker_to_expect(state: State, key: str) -> str | None:
    """The MARKER a heavy directory must STILL carry to be ours to remove.

    The marker is the proof of ownership: a random token written into the
    directory when it was published, and kept there in a file only root may
    write. A directory that took the pool's place carries no marker, and a
    marker that cannot be read proves nothing.

    A record written before this tool kept markers names NO marker, and
    there is nothing to fall back on: the identity it does carry says
    which directory is there now, and not which one was made — and a
    filesystem hands an inode number out again. So the answer is None, and
    a directory nobody may prove is KEPT.
    """
    proof = _the_fact_the_journal_keeps(state, key)
    if not proof:
        return None
    _recorded, marker = claims.decode_proof(proof)
    return marker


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


def _the_number_the_journal_records(fact: str | None) -> int | None:
    """The number the journal recorded — the uid or the gid — or None."""
    if not fact:
        return None
    return int(fact) if fact.isdigit() else None


def _the_gid_to_expect(state: State, facts: RollbackFacts, key: str, name: str) -> int | None:
    """The gid a group must STILL carry for it to be this apply's to remove.

    The number the journal recorded is the one the apply reserved, and it is
    the one the group must still carry. A record written before the proofs
    comes forward without one — and then the gid the host carried when the
    plan was built is what the group must still carry, so a group that was
    replaced in between is caught all the same.
    """
    recorded = _the_number_the_journal_records(state.proofs.get(key))
    if recorded is not None:
        return recorded
    return facts.group_gid.get(name)


def _plan_account(
    state: State,
    facts: RollbackFacts,
    *,
    verdicts: Mapping[str, str],
    agent: str,
    group: str,
    dev_name: str,
    heavy_base: str,
    heavy_pool: str,
    dry_run: bool,
) -> AccountAction:
    """Decide account/group/password rollback actions from journal and facts."""
    updates: list[dict[str, object]] = []
    notes: list[str] = []
    restorable = True
    reasons: list[str] = []
    confirmed = {key for key, verdict in verdicts.items() if verdict == PENDING_CONFIRMED}
    host = _claim_host(facts, agent=agent, group=group)

    def ours(key: str) -> bool:
        """Whether a resource is OURS — the journal says so, and the host AGREES.

        The journal says this tool created the resource; the PROOF says what
        it created it AS, and the host has to agree. A resource the host
        cannot confirm is not ours to remove: a name can be taken over by
        somebody else, and a number this apply reserved cannot.

        A record written before the proofs carries no proof at all, and the
        journal's own word is the proof it always was.
        """
        return _the_resource_is_ours(state, host, verdicts, key, agent=agent, group=group)

    ours_user = ours("user")
    ours_group = ours("group")
    ours_own_group = ours("own-group")
    ours_heavy_base = ours("heavy-base")
    ours_heavy_pool = ours("heavy-pool")

    # The resources the journal claims as CREATED and the host does not
    # confirm: they are kept, and the operator is told. The journal's word
    # is not enough — a claim about an account somebody else made is a
    # claim `rollback` would believe, and believing it deletes a resource
    # this tool never created.
    for key in ("user", "group", "own-group", "heavy-base", "heavy-pool"):
        if key in confirmed or not state.owns(key) or ours(key):
            continue
        about = _what_a_pending_claim_is_about(key, agent, group)
        verdict = claims.check(key, state.proofs.get(key, ""), host, agent=agent, group=group)
        if verdict == PENDING_FOREIGN:
            notes.append(f"kept the {about}: it is not the one this apply created, so it was not removed")
        else:
            notes.append(
                f"kept the {about}: the host cannot confirm that it is the one this apply created, "
                "so it was not removed; look at it by hand"
            )
        restorable = False
        reasons.append(f"the {about} on the host is not the one this apply created")

    if not ours_user:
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
            # The reason goes with the note: the rollback is judged by the
            # reason, and a reason that only exists in a note is a reason the
            # summary cannot name.
            reasons.append(
                f"the journal for {agent} records no password baseline, so the password state "
                "cannot be restored"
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
            reasons.append(
                f"{agent}'s password state ({facts.passwd_status}) does not match the recorded "
                f"baseline ({baseline})"
            )

    if not ours_group:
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
            if ours_user:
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
            reasons.append(
                f"the pre-apply lingering state of {agent} was never recorded, so the "
                "rollback cannot confirm that the account is back the way it was"
            )

    # The PENDING claims the host did not confirm: the resources this apply
    # was about to create and the rollback cannot show to be its own. They are
    # KEPT — a resource that cannot be shown to be ours is not ours to remove
    # — and the operator is told, because a resource nobody removes is a
    # resource the operator has to remove by hand.
    #
    # A pending claim is an INTENT, and the two ways it can fail are not the
    # same thing:
    #
    # * FOREIGN — the host PROVES the resource is somebody else's. Nothing
    #   of ours is left there, so this pending claim is not our work and it
    #   does not keep the rollback unfinished. This is the adopted case the
    #   sudoers contract writes down: a resource that is not ours is not an
    #   unfinished action of ours;
    # * UNKNOWN — the host cannot tell the resource apart from ours. It MAY
    #   be ours, so it is kept, the journal is kept and the operator is told:
    #   a resource nobody removes is a resource the operator has to remove by
    #   hand.
    #
    # The claim that says CREATED is judged the other way round: a resource
    # this apply made and the host cannot confirm is unfinished work of ours,
    # FOREIGN or not — the very reason the journal was kept.
    for key, verdict in verdicts.items():
        if verdict in (PENDING_CONFIRMED, PENDING_ABSENT):
            continue
        about = _what_a_pending_claim_is_about(key, agent, group)
        if verdict == PENDING_FOREIGN:
            notes.append(f"kept the {about}: it is not the one this apply created, so it was not removed")
            continue
        notes.append(
            f"kept the {about}: the host cannot confirm that it is the one this apply created, "
            "so it was not removed; look at it by hand"
        )
        restorable = False
        reasons.append(
            f"the {about} is on the host and could not be confirmed as the one this apply created"
        )

    remove_user = ours_user and facts.agent_exists and not lingering_unknown

    # THE HOME AS A RESOURCE OF ITS OWN.
    #
    # The home is OURS only if this apply created it: a home that was
    # already there belongs to somebody else, and nothing may take it away.
    #
    # It goes ON ITS OWN, with an rmdir, and only while it is EMPTY: what
    # is in it may be data this tool never made. It goes the same way
    # whether the account goes with it or not — and the removal of the
    # ACCOUNT never takes it: a `userdel --remove` would delete the data
    # of an agent along with it.
    remove_home_dir = False
    remove_private_dirs: tuple[str, ...] = ()
    if state.created_home:
        if facts.home_state == DIRECTORY_UNREADABLE:
            notes.append(
                f"kept the home {facts.agent_home}: it could not be read, so what is in it "
                "may not be this tool's to delete"
            )
            restorable = False
            reasons.append(f"the home {facts.agent_home} could not be read")
        elif facts.home_state == DIRECTORY_EMPTY:
            # The home is empty: this apply created it and nothing was put
            # in it, so it is this tool's to take back — with an rmdir.
            remove_home_dir = True
            notes.append(
                f"removing the home {facts.agent_home}: this apply created it, and it is empty"
            )
        elif facts.home_state == DIRECTORY_OCCUPIED:
            # The private state directories inside a home this apply made
            # are ours — nothing could have been in them before — and they
            # go first, and only while they are EMPTY.
            # shortcut: a private directory that holds data keeps the home
            # with it — this tool does not remove data it did not write.
            remove_private_dirs = tuple(
                path for path, what in facts.private_dir_state.items() if what == DIRECTORY_EMPTY
            )
            taken = {os.path.basename(path) for path in remove_private_dirs}
            left = [name for name in facts.home_entries if name not in taken]
            if left:
                notes.append(
                    f"kept the home {facts.agent_home}: it holds {', '.join(left)}, which is "
                    "not this tool's to delete"
                )
                restorable = False
                reasons.append(f"the home {facts.agent_home} holds data this tool did not create")
            else:
                remove_home_dir = True
                notes.append(
                    f"removing the home {facts.agent_home}: this apply created it, and it holds "
                    "nothing but what this rollback takes back"
                )

    # THE IDENTITIES, to be read again right before the removal: the uid of
    # the account and the gid of each group. A number the journal records is
    # the one the apply reserved; a record written before the proofs comes
    # forward without one, and then what the host carried when the plan was
    # built is what the resource must still carry.
    expected_uid = _the_number_the_journal_records(state.proofs.get("user"))
    expected_own_gid = _the_gid_to_expect(state, facts, "own-group", agent)
    expected_group_gid = _the_gid_to_expect(state, facts, "group", group)

    return AccountAction(
        agent=agent,
        group=group,
        agent_home=facts.agent_home,
        agent_exists=facts.agent_exists,
        remove_user=remove_user,
        remove_group=ours_group and facts.group_exists,
        # The account's OWN group belongs to the account: an account that stays
        # keeps the private group it was given, or it is left without the group
        # its files are owned by.
        remove_own_group=ours_own_group and facts.own_group_exists and not lingering_unknown,
        group_exists=facts.group_exists,
        own_group_exists=facts.own_group_exists,
        user_updates=tuple(updates),
        heavy_base=heavy_base,
        heavy_pool=heavy_pool,
        remove_heavy_base=ours_heavy_base,
        remove_heavy_pool=ours_heavy_pool,
        restorable=restorable,
        notes=tuple(notes),
        linger_baseline=linger_baseline,
        # EVERY reason, not only the first one: the operator has to know what
        # is left, and the first reason alone does not say it.
        incomplete="; ".join(reasons) if reasons else None,
        remove_home_dir=remove_home_dir,
        remove_private_dirs=remove_private_dirs,
        expected_uid=expected_uid,
        expected_own_gid=expected_own_gid,
        expected_group_gid=expected_group_gid,
        heavy_pool_identity=_the_identity_to_expect(state, facts, "heavy-pool"),
        heavy_base_identity=_the_identity_to_expect(state, facts, "heavy-base"),
        heavy_pool_marker=_the_marker_to_expect(state, "heavy-pool"),
        heavy_base_marker=_the_marker_to_expect(state, "heavy-base"),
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
        self.state = store.load()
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

        # The pool's slot files are a FACT about the pool; whether the pool
        # is OURS is the plan's decision. So they are read whenever the
        # journal says the pool is ours, or claims it is about to be.
        pool_claimed = state.owns("heavy-pool") or "heavy-pool" in state.pending
        pool_paths = tuple(str(p) for p in slot_files(cfg)) if pool_claimed else ()

        # The heavy directories are told apart by their IDENTITY, not by
        # their path: a path can be taken over by somebody else, and a
        # rollback that believes a path removes a directory this tool never
        # made.
        heavy_identity: dict[str, tuple[int, int] | None] = {}
        heavy_markers: dict[str, claims.Marker] = {}
        heavy_unreadable: set[str] = set()
        for key, path in (("heavy-base", base_dir(cfg)), ("heavy-pool", pool_dir(cfg))):
            found, could_not_read = claims.read_identity(path)
            heavy_identity[key] = found
            heavy_markers[key] = claims.read_marker(path)
            if could_not_read:
                heavy_unreadable.add(key)

        # The HOME, as a fact about the host: whether it is there, and what
        # it holds. The rollback may take it back only if this apply created
        # it, and only while it is empty — so the plan needs to know what is
        # in it. And it is read only when the journal says the home may be
        # this tool's: a home that was there before is not looked at all.
        home_state = DIRECTORY_ABSENT
        home_entries: tuple[str, ...] = ()
        private_dir_state: dict[str, str] = {}
        if state.created_home:
            home_state, home_entries = _what_a_directory_holds(agent_home_dir)
            for name in PRIVATE_DIR_NAMES:
                path = f"{agent_home_dir}/{name}"
                private_dir_state[path] = _what_a_directory_holds(path)[0]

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
            heavy_identity=heavy_identity,
            heavy_markers=heavy_markers,
            heavy_unreadable=frozenset(heavy_unreadable),
            home_state=home_state,
            home_entries=home_entries,
            private_dir_state=private_dir_state,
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
        # The debris of a KILLED publish: a directory that was prepared and
        # never published. It is this tool's — the name carries a random
        # token and it sits in the tool's own state directory — and it goes
        # before anything else, so the host is not left with the leftovers
        # of a run that died half way through publishing.
        if not cfg.dry_run:
            for leftover in sweep_unpublished(cfg.state_dir):
                eprint(f"note: removed {leftover}, a directory a killed publish had prepared")
        facts = self.collect_facts()
        plan = self.build_plan(facts)
        # Without a record there is nothing that says what is this script's.
        if not plan.has_record:
            print(f"nothing to roll back: no record of an apply for {cfg.agent_user}")
            return True
        # IS THERE ANYTHING TO DO? The PLAN says so — and not a list of
        # resources written out here, which is a second copy of the truth and
        # forgets the resources nobody thought of: the private group, the
        # home, the sudoers rule.
        #
        # The ACCOUNT may be gone while this script's own writes are not: a
        # failed `apply` that created the group and then could not create the
        # account left both behind. The record decides what is rolled back —
        # not the passwd database. And a claim the host could not confirm is
        # work too: the resource is on the host, it is not ours to remove,
        # and the operator has to be told about it — so the rollback does
        # not answer that there is nothing to roll back.
        if not plan.has_work:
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
        # The slots a failed apply closed are put back BEFORE the pool is
        # touched: a slot that is closed to new participants is a slot the
        # pool lost, and the pool belongs to the host.
        slot_failures = self._restore_the_retired_slots()
        if plan.take_pool:
            pool_take_failures = self._take_the_pool(
                plan.account.heavy_pool_identity, plan.account.heavy_pool_marker
            )
        else:
            pool_take_failures = []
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
                if not target.restore_required:
                    # The snapshot was PREPARED, but the apply never wrote
                    # these ACLs — so it is not ours to put back, and putting
                    # it back would take an administrator's change away.
                    eprint(
                        f"note: kept {target.path}: this apply never wrote its ACLs, "
                        "so the snapshot is not ours to put back"
                    )
                    continue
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

            # THE CRITERION OF COMPLETION, in ONE place: every operation
            # that was planned says whether it is finished, and the rollback
            # is finished when all of them are. A step that kept a resource
            # this tool created says so — and a rollback that called itself
            # finished would destroy the journal that says the resource is
            # still there.
            sudoers_incomplete = self._execute_sudoers(plan.sudoers)
            account_incomplete = self._execute_account(plan.account)
            # THE POOL IS LET GO OF BEFORE THE COMPLETION IS DECIDED. A pool
            # whose directory could not be closed may still hold its lock,
            # and a rollback that called itself finished while the lock is
            # held would destroy the journal that says what is still there.
            pool_failures = self._release_pool()
            pool_outstanding = self._retirement is not None and self._retirement.still_owns_something
            complete = (
                account_incomplete is None
                and sudoers_incomplete is None
                and not slot_failures
                and not pool_take_failures
                and not pool_outstanding
            )
            # The record is removed LAST: a failed step above (`userdel` refuses an
            # account with running processes) must leave the snapshots in place, or the
            # next rollback falls back to REMOVING entries instead of restoring them.
            # An unresolvable step is the same shape: nothing is destroyed until every
            # step that could run has run, and the journal is kept when one could not.
            if complete:
                self.store.destroy()
                print("=== rolled back; the worktrees, their branches and their git data were not touched ===")
                # WHAT THE POOL'S RELEASE FOUND is said even when the
                # rollback is finished: the lock is gone, and the operator
                # still has to know that the unlock did not work.
                for problem in pool_failures:
                    eprint(f"note: {problem}")
            else:
                # EVERY reason, not only the first one: the operator has to
                # know what is left, and the first reason alone does not say
                # it. The account, the sudoers rule and the slot files are
                # separate steps, and each of them may have its own reason.
                reasons = [
                    part
                    for part in (
                        account_incomplete,
                        sudoers_incomplete,
                        *slot_failures,
                        *pool_take_failures,
                        *pool_failures,
                    )
                    if part
                ]
                reason = "; ".join(reasons) or "a step could not be completed"
                eprint(f"the journal for {cfg.agent_user} was kept: {reason}, so the rollback is incomplete")
            return complete
        finally:
            self._release_pool()

    def _take_the_pool(
        self, expected: tuple[int, int] | None, marker: str | None
    ) -> list[str]:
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

        THE POOL IS LOOKED AT BEFORE ANY SLOT FILE IS TOUCHED. Taking the
        pool away means changing the MODE of the slot files inside it, and
        the files at that path belong to the directory that is there now —
        not to the directory this tool made. So the pool's identity is read
        right here, right before the retirement starts: a pool that was
        replaced is somebody else's pool, its slot files keep their modes,
        and the rollback says what it kept. The answer is the same answer
        the account's removal gets — ONE policy, asked in one place.

        The answer is the list of what could not be done — empty when the
        pool was taken away, and the reason when it was not.
        """
        verdict, why = self._the_heavy_directory_verdict(
            pool_dir(self.cfg), expected, marker
        )
        if verdict == claims.ABSENT:
            return []
        if verdict != claims.CONFIRMED:
            return [f"the shared pool was not taken away: {why}"]
        paths = slot_files(self.cfg)
        if self.cfg.dry_run:
            prove_the_pool_is_free(paths, "be removed")
            return []
        self._retirement = Retirement(paths, action="be removed")
        self._retirement.close()
        return []

    def _release_pool(self) -> list[str]:
        """Let go of the shared pool's files.

        The modes go back with them: a rollback that did not remove the pool
        must leave a pool that still works, and a closed slot is a slot no
        participant may take.

        THE OWNERSHIP IS KEPT WHEN SOMETHING IS STILL OURS. A release that
        could not answer whether a number is still ours keeps the descriptor,
        so that a later release can try again -- and a rollback that threw
        the retirement away would throw that chance away with it, and the
        pool's lock would be held for good.

        The answer is the list of what could not be let go of -- empty when
        the pool was let go of -- and it is said to the operator even when the
        rollback is finished: the lock is gone, and the operator still has to
        know that the unlock did not work.
        """
        if self._retirement is None:
            return []
        problems = self._retirement.release()
        if not self._retirement.still_owns_something:
            self._retirement = None
        return [f"{path}: {problem}" for path, problem in problems]

    def _restore_the_retired_slots(self) -> list[str]:
        """Put the mode back on the slot files a failed apply closed.

        The journal names the slots this tool closed, the mode each had
        before it closed them, and the IDENTITY of the file it closed. A
        slot that is still there and still carries the retired mode gets its
        own mode back — through a descriptor opened the way this tool opens
        every file it touches, because `chmod` follows a symlink and a slot
        file that became a link is not a slot file to touch.

        A slot that is gone is not closed any more: the record of it is taken
        back, because a record that says a slot is closed is a record about
        something that is not.

        A slot that is still there is judged by its MODE, and there are
        THREE answers: it already carries the mode it had (there is nothing
        to put back, and the record goes); it carries the retired mode
        (this apply set it, so this apply may put it back); and it carries
        a mode that is neither (somebody else changed it — that mode is NOT
        overwritten, the record is KEPT, and the rollback says it is not
        finished).

        AND A RECORD WITHOUT AN IDENTITY IS NOT ACTED ON. An older journal
        wrote the retired slots without the device and the inode, and a
        path says WHERE, not WHICH: the file at that path cannot be told
        apart from the one this apply closed. So the verdict is UNKNOWN —
        the file is left alone, and the record is kept.

        A slot whose mode could NOT be put back KEEPS its record, and the
        rollback says it is not finished: the file stays closed to new
        participants, and a journal that does not name it cannot explain
        that. The same goes for a slot that was REPLACED: the mode belongs
        to the file this tool closed, and it does not go onto somebody
        else's file.

        The answer is the list of what could not be put back — empty when
        every slot was restored.
        """
        failures: list[str] = []
        #: The interrupts that landed while the slots were walked. An
        #: interrupt is not an ordinary failure of one slot: it is kept
        #: here and goes on its way when the slots are walked -- so that
        #: the other slots are still restored, and the operator's Ctrl-C is
        #: not swallowed by the report.
        interrupts: list[BaseException] = []
        for slot in list(self.state.retired):
            path = Path(slot.path)
            if slot.device is None or slot.inode is None:
                # A record without an identity cannot be matched to a file:
                # the path says WHERE, not WHICH. So the verdict is UNKNOWN
                # — the file is left alone, and the record is kept, because
                # a journal that forgets it cannot explain a closed slot.
                    where = heavy.where_the_slot_is(path, _the_pool_of_the_record(slot))
                    if where == SLOT_GONE:
                        # A FILE THAT IS GONE NEEDS NOTHING: there is no slot
                        # left to lose, and the record of it has nothing left to
                        # say. And a file that is gone is a file the way to it
                        # leads to is open all the way, and the file itself is
                        # not there any more.
                        self._forget_the_retired_slot(slot.path)
                        continue
                    if where == SLOT_UNREACHABLE:
                        # THE PATH DOES NOT LEAD TO THE FILE, AND THAT IS NOT A
                        # PROOF THAT THE FILE IS GONE: the directory that held
                        # it may have been renamed. The record is kept, and the
                        # operator is told that it cannot be reached.
                        failures.append(
                            f"the slot {path} cannot be reached, so the record of it is kept — the "
                            "directory that held it may have been renamed, and the file may be there"
                        )
                        eprint(f"note: {failures[-1]}")
                        continue
                    if where == SLOT_UNKNOWN:
                        # THE POOL THAT HELD THE SLOT CANNOT BE PROVED. An
                        # older journal wrote the record without the pool's
                        # identity, and the directory that is found now may
                        # be a directory that took the pool's place -- so
                        # what it holds says nothing about the file the
                        # record named. The record is kept, and the operator
                        # is told: the file may be there, under another name,
                        # in the directory the pool was moved to.
                        failures.append(
                            f"the slot {path} is not there, and the pool that held it cannot be "
                            "proved — an older journal wrote the record without the pool's "
                            "identity, so the file may be there, under another name, in the "
                            "directory the pool was moved to"
                        )
                        eprint(f"note: {failures[-1]}")
                        continue
                    failures.append(
                        f"the record of the slot {path} names no identity — an older journal wrote it "
                        "without one, and the file at that path cannot be told apart from the one this "
                        "apply closed, so its mode was not changed"
                    )
                    eprint(f"note: {failures[-1]}")
                    continue
            if slot.marker is None:
                # A RECORD WITHOUT A PIN IS NOT A PROOF. The identity says
                # which file is there now, and a filesystem hands an inode
                # number out again — so the file at the path may be one
                # that took the closed file's place. The record is kept,
                # and the operator is told.
                failures.append(
                    f"the record of the slot {path} names no marker — an older journal wrote it "
                    "without one, and the file at that path cannot be told apart from the one this "
                    "apply closed, so its mode was not changed"
                )
                eprint(f"note: {failures[-1]}")
                continue
            try:
                # The file is opened the way this tool opens every file it
                # touches: no symlink is followed, a pipe is not waited for,
                # and the file that answers the open is the file that is
                # looked at.
                descriptor, info = open_a_plain_file(path)
            except FileNotFoundError:
                where = heavy.where_the_slot_is(path, _the_pool_of_the_record(slot))
                if where == SLOT_GONE:
                    # The file is gone: it is not closed to anybody any more, so
                    # the record of it is taken back.
                    self._forget_the_retired_slot(slot.path)
                    continue
                if where == SLOT_UNKNOWN:
                    # THE POOL THAT HELD THE SLOT CANNOT BE PROVED. The file
                    # is not there, and a directory that took the pool's place
                    # may hold files with the pool's own names -- so what the
                    # directory holds says nothing about the file the record
                    # named. The record is kept, and the operator is told.
                    failures.append(
                        f"the slot {path} is not there, and the pool that held it cannot be "
                        "proved — an older journal wrote the record without the pool's "
                        "identity, so the file may be there, under another name, in the "
                        "directory the pool was moved to"
                    )
                    eprint(f"note: {failures[-1]}")
                    continue
                # THE PATH DOES NOT LEAD TO THE FILE, AND THAT IS NOT A PROOF
                # THAT THE FILE IS GONE: a part of the path before the last one
                # is not a directory that is really there, so the directory
                # that held the slot may have been renamed. The record is kept,
                # and the operator is told that it cannot be reached.
                failures.append(
                    f"the slot {path} cannot be reached, so its mode was not put back — the "
                    "directory that held it may have been renamed, and the file may be there"
                )
                eprint(f"note: {failures[-1]}")
                continue
            except NotADirectoryError:
                # The same answer, and for the same reason: the kernel says
                # that one of the parts before the last one is not a directory,
                # and that is an answer about the PATH — not proof that the
                # file this apply closed is gone.
                failures.append(
                    f"the slot {path} cannot be reached, so its mode was not put back — the "
                    "directory that held it may have been renamed, and the file may be there"
                )
                eprint(f"note: {failures[-1]}")
                continue
            except NotAPlainFile:
                failures.append(
                    f"the slot {path} is not a regular file any more, and its mode was not changed"
                )
                eprint(f"note: {failures[-1]}")
                continue
            except CouldNotBeLookedAt as error:
                failures.append(
                    f"the slot {path} could not be looked at ({error}); its mode was not put back"
                )
                eprint(f"note: {failures[-1]}")
                continue
            except InterruptedError:
                # AN INTERRUPT LANDED IN THE OPEN. `InterruptedError` is an
                # `OSError`, so without this branch the operator's Ctrl-C
                # would be read as "the slot could not be reopened" -- an
                # ordinary failure of one slot, in a rollback that would go
                # on as if nothing had happened. The interrupt goes on its
                # way, and the record is kept.
                raise
            except OSError as error:
                failures.append(f"the slot {path} could not be reopened ({error.strerror or error})")
                eprint(f"note: {failures[-1]}; its mode was not put back")
                continue
            restored = False
            try:
                pool_identity = _the_pool_of_the_record(slot)
                if pool_identity is not None and not heavy.the_directory_is_the_pool(
                    path.parent, pool_identity
                ):
                    # THE SLOT WAS NOT FOUND IN THE POOL THIS APPLY CLOSED IT
                    # IN. The file at the path may be the file the record
                    # names -- a hard link carries the same identity -- and
                    # the directory it sits in is not the pool: so the mode
                    # is NOT put back, the record is KEPT, and the operator
                    # is told. A record that names no pool cannot be proved
                    # at all, so its record is kept all the same.
                    failures.append(
                        f"the slot {path} is not in the pool this apply closed it in — its mode was "
                        "not changed"
                    )
                    eprint(f"note: {failures[-1]}")
                    continue
                if identity_of(info) != (slot.device, slot.inode):
                    failures.append(
                        f"the slot {path} is not the file this apply closed — it was replaced; "
                        "its mode was not changed"
                    )
                    eprint(f"note: {failures[-1]}")
                    continue
                # THE PIN IS THE PROOF, and it is asked about AFTER the
                # identity: the identity says which file is there now, and
                # the pin says whether it is the one that was closed. The
                # pin holds the closed file's inode alive, so the inode
                # cannot have been handed out to a stranger — and a file
                # that took the closed file's place is a different inode,
                # which the pin says so.
                pinned, unreadable = claims.read_pin(
                    claims.pin_dir(self.cfg.state_dir), slot.marker
                )
                if unreadable:
                    failures.append(
                        f"the slot {path} cannot be proved — the pin that holds the closed file's "
                        "inode could not be read, so nobody may say what the file at that path is; "
                        "its mode was not changed"
                    )
                    eprint(f"note: {failures[-1]}")
                    continue
                if pinned is None:
                    failures.append(
                        f"the slot {path} cannot be proved — the pin that holds the closed file's "
                        "inode is gone, so the file at that path may be one that took its place; "
                        "its mode was not changed"
                    )
                    eprint(f"note: {failures[-1]}")
                    continue
                if pinned != (slot.device, slot.inode):
                    failures.append(
                        f"the slot {path} is not the file this apply closed — the pin holds another "
                        "file; its mode was not changed"
                    )
                    eprint(f"note: {failures[-1]}")
                    continue
                # The file that answered the open is a plain file — the
                # open refuses anything else — so only the mode is left to
                # judge.
                current = stat.S_IMODE(info.st_mode)
                if current == slot.mode:
                    # It already carries the mode it had: there is nothing to
                    # put back, and the record has nothing left to explain.
                    restored = True
                elif current == RETIRED_MODE:
                    try:
                        os.fchmod(descriptor, slot.mode)
                    except InterruptedError:
                        # AN INTERRUPT LANDED IN THE CHANGE THAT PUTS THE
                        # MODE BACK. The mode may or may not be back, and
                        # the operator's Ctrl-C is not an ordinary failure
                        # of one slot: it goes on its way.
                        raise
                    except OSError as error:
                        failures.append(
                            f"the mode of the slot {path} was not put back ({error.strerror or error})"
                        )
                        eprint(f"note: {failures[-1]}")
                        continue
                    restored = True
                else:
                    # It carries a mode that is neither the one it had nor the
                    # one this apply set: somebody else changed it, and
                    # overwriting that would take their change away.
                    failures.append(
                        f"the slot {path} carries mode {current:04o} — neither the mode it had nor "
                        "the one this apply set, so somebody else changed it and its mode was not "
                        "changed"
                    )
                    eprint(f"note: {failures[-1]}")
                    continue
            finally:
                # A CLOSE THAT FAILED IS A PROBLEM, NOT A CRASH. The kernel
                # lets go of the descriptor even when the close reports an
                # error, so the close is not tried again -- and the error is
                # reported, because the caller has to know about it: the
                # error may mean a writeback that failed, and nothing else
                # says so. The descriptor is NOT held open: the kernel let
                # go of it all the same.
                try:
                    os.close(descriptor)
                except InterruptedError as error:
                    # A CLOSE THAT WAS INTERRUPTED IS NOT A CLOSE THAT
                    # HAPPENED. The descriptor may still be open, and the
                    # operator has to know that -- the note does NOT say the
                    # descriptor was let go of all the same, because nobody
                    # knows that but the kernel.
                    failures.append(
                        f"the slot {path} could not be closed ({error}) — the close was "
                        "interrupted, so the descriptor may still be open"
                    )
                    eprint(f"note: {failures[-1]}")
                    interrupts.append(error)
                except (OSError, ValueError) as error:
                    # A descriptor that is NOT open any more is not a
                    # problem: there is nothing left to let go of, and the
                    # mode is already back.
                    if not descriptor_is_already_gone(error):
                        failures.append(
                            f"the slot {path} could not be closed ({getattr(error, 'strerror', None) or error}) "
                            "— the descriptor was let go of all the same, and the error may mean a "
                            "writeback that failed"
                        )
                        eprint(f"note: {failures[-1]}")
            if restored:
                self._forget_the_retired_slot(slot.path)
        if interrupts:
            # THE INTERRUPT GOES ON ITS WAY. The slots are walked first, so
            # that the pool is left whole as far as it can be -- and the
            # interrupt is not swallowed by the report: it is raised, and
            # the journal is kept, because the rollback did not finish.
            #
            # AND EVERY INTERRUPT OF THIS WALK GOES ON ITS WAY. When more
            # than one landed, the others are CHAINED to the one that is
            # raised and are NOT written into it as notes: a note is prose,
            # and an interrupt has to stay an exception.
            interrupt = interrupts[0]
            for other in interrupts[1:]:
                # THE CHAIN IS EXCEPTIONS ALL THE WAY DOWN. The cause is used
                # and not the context, because the context is what Python
                # fills in for itself when an exception is raised inside a
                # handler -- and here the raised one IS the one that was
                # handled, so its context would say it caused itself.
                other.__cause__ = interrupt
                interrupt = other
            raise interrupt
        return failures

    def _forget_the_retired_slot(self, path: str) -> None:
        """Take the record of a retired slot back: it is not closed any more."""
        # THE PIN GOES WITH THE RECORD -- and it goes AFTER the record is
        # gone. A pin holds the closed file's inode alive, and the record is
        # what names it: a pin that was let go of first would leave a record
        # that names a proof which is not there any more, and the next run
        # would keep a slot it cannot prove. A pin that outlives its record
        # is debris, and debris is swept.
        marker = None
        for slot in self.state.retired:
            if slot.path == path:
                marker = slot.marker
                break
        self.state = unretired(self.state, path)
        self.store.save(self.state)
        claims.drop_pin(claims.pin_dir(self.cfg.state_dir), marker)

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

    def _execute_sudoers(self, action: SudoersAction | None) -> str | None:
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

        IT RETURNS WHY THE RULE IS STILL THERE, or None when there is
        nothing left to do about it. The reason is what the rollback is
        judged by: a rule this tool created and could not take back is work
        that is NOT finished, and a rollback that calls itself finished
        destroys the journal that says the rule is still there.

        An ADOPTED rule is not this tool's to remove, and it does not make
        the rollback unfinished: the tool owes the host nothing about a file
        it did not write.
        """
        if action is None:
            return None
        path = Path(action.path)
        if not action.owned:
            eprint(f"kept {path}: this script adopted it rather than created it")
            return None
        try:
            entry = read_the_file_at(path)
        except PermissionError:
            # Root-owned sudoers file may be unreadable in dry-run. Keep it.
            if self.cfg.dry_run:
                eprint(
                    f"[dry-run] kept {path}: cannot read the sudoers rule without root, so it could not be verified"
                )
                return None
            eprint(f"kept {path}: cannot verify its current content, so it was not removed")
            return "the sudoers rule could not be verified"
        except AgentAccountError as error:
            eprint(f"kept {path}: {error}")
            return "the sudoers rule could not be verified"
        if entry is None:
            # The file is not there: there is nothing left to remove, and a
            # resource that is not on the host is not a failure.
            return None
        current, identity = entry
        if current != action.rule:
            eprint(f"kept {path}: its content is not what this script wrote — inspect it by hand")
            return "the sudoers rule is not what this script wrote"
        if action.identity is None:
            eprint(
                f"kept {path}: this script cannot confirm which file it created — the record "
                "names no file; inspect it by hand"
            )
            return "this script cannot confirm which sudoers file it created"
        if identity != action.identity:
            eprint(
                f"kept {path}: the file there is not the one this script created — it was "
                "changed or replaced; inspect it by hand"
            )
            return "the sudoers file there is not the one this script created"

        failure: list[str] = []

        def remove() -> None:
            # The whole identity is handed on — device, inode, change time,
            # size and digest — and the content is checked again on the file
            # that was MOVED: the check above is a moment earlier, and a file
            # that was changed in place keeps its inode.
            removal = remove_the_file_at(path, action.identity, action.rule)
            if not removal.gone:
                eprint(f"kept {path}: {removal.detail}")
                failure.append(removal.detail)

        self.runner.do(f"rm --force {path}", remove)
        if failure:
            return "the sudoers rule could not be removed"
        return None

    def _the_resources_are_still_ours(self, action: AccountAction) -> AccountAction:
        """The account and the two groups, each checked on its own, right before it goes.

        The identity of a resource was read when the PLAN was built, and the
        plan may be a moment older than the removal. The window between the
        check and the change cannot be closed — a gid is an identity check AT
        THE MOMENT it is observed, not a proof of ownership — but it can be
        made as small as possible, and a resource that was replaced in
        between is KEPT instead of removed.

        THE TWO GROUPS ARE CHECKED SEPARATELY: they have different
        dependencies and different consequences — one is the account's own
        group, the other is the seam the developer works through — and a
        check that lumped them together would let one of them hide behind
        the other.

        A resource that is KEPT because it could not be confirmed leaves the
        rollback unfinished: the claim stays unresolved, the journal stays,
        and the operator is told.
        """
        notes: list[str] = []
        restorable = action.restorable
        incomplete = action.incomplete
        remove_user = action.remove_user
        remove_own_group = action.remove_own_group
        remove_group = action.remove_group
        remove_heavy_base = action.remove_heavy_base
        remove_heavy_pool = action.remove_heavy_pool
        quarantine_base = action.quarantine_base
        quarantine_pool = action.quarantine_pool

        if remove_user:
            verdict = self._the_account_verdict(action)
            if verdict is not None:
                kind, why = verdict
                remove_user = False
                if kind == claims.ABSENT:
                    notes.append(f"the {action.agent} account is already gone")
                else:
                    notes.append(f"kept the {action.agent} account: {why}")
                    restorable = False
                    incomplete = incomplete or (
                        f"the {action.agent} account on the host is not the one this apply created"
                    )

        if remove_own_group:
            verdict = self._the_group_verdict(action.agent, action.expected_own_gid)
            if verdict is not None:
                kind, why = verdict
                remove_own_group = False
                if kind == claims.ABSENT:
                    notes.append(f"the {action.agent} group is already gone")
                else:
                    notes.append(f"kept the {action.agent} group: {why}")
                    restorable = False
                    incomplete = incomplete or (
                        f"the {action.agent} group on the host is not the one this apply created"
                    )
            elif not remove_user:
                # The account stays: the group may still be in use.
                verdict = self._the_private_group_may_go(action)
                if verdict is not None:
                    _kind, why = verdict
                    remove_own_group = False
                    notes.append(f"kept the {action.agent} group: {why}")
                    restorable = False
                    incomplete = incomplete or (
                        f"the {action.agent} group is still in use by the account that stays"
                    )

        if remove_group:
            verdict = self._the_group_verdict(action.group, action.expected_group_gid)
            if verdict is not None:
                kind, why = verdict
                remove_group = False
                if kind == claims.ABSENT:
                    notes.append(f"the {action.group} group is already gone")
                else:
                    notes.append(f"kept the {action.group} group: {why}")
                    restorable = False
                    incomplete = incomplete or (
                        f"the {action.group} group on the host is not the one this apply created"
                    )

        # THE HEAVY DIRECTORIES ARE CHECKED THE SAME WAY, AND LATER: they are
        # the last things to go, and the check happens right before the
        # playbook is asked to remove them. A directory that was replaced in
        # between the plan and the removal is somebody else's directory: it
        # is KEPT, the playbook is NOT told to remove that path, and the
        # journal stays.
        if remove_heavy_pool:
            verdict, why = self._the_heavy_directory_verdict(
                Path(action.heavy_pool), action.heavy_pool_identity, action.heavy_pool_marker
            )
            if verdict == claims.ABSENT:
                notes.append("the shared pool is already gone")
            elif verdict != claims.CONFIRMED:
                remove_heavy_pool = False
                notes.append(f"kept the shared pool: {why}")
                restorable = False
                incomplete = incomplete or (
                    "the shared pool on the host is not the one this apply created"
                )
            else:
                moved = self._take_the_directory_aside(
                    Path(action.heavy_pool), action.heavy_pool_identity, action.heavy_pool_marker
                )
                if moved.moved:
                    quarantine_pool = str(moved.moved_to)
                else:
                    remove_heavy_pool = False
                    notes.append(f"kept the shared pool: {moved.detail}")
                    restorable = False
                    incomplete = incomplete or (
                        "the shared pool could not be taken away, so it was kept"
                    )

        if remove_heavy_base:
            verdict, why = self._the_heavy_directory_verdict(
                Path(action.heavy_base), action.heavy_base_identity, action.heavy_base_marker
            )
            if verdict == claims.ABSENT:
                notes.append("the shared pool's base directory is already gone")
            elif verdict != claims.CONFIRMED:
                remove_heavy_base = False
                notes.append(f"kept the shared pool's base directory: {why}")
                restorable = False
                incomplete = incomplete or (
                    "the shared pool's base directory on the host is not the one this apply created"
                )
            else:
                moved = self._take_the_directory_aside(
                    Path(action.heavy_base), action.heavy_base_identity, action.heavy_base_marker
                )
                if moved.moved:
                    quarantine_base = str(moved.moved_to)
                else:
                    remove_heavy_base = False
                    notes.append(f"kept the shared pool's base directory: {moved.detail}")
                    restorable = False
                    incomplete = incomplete or (
                        "the shared pool's base directory could not be taken away, so it was kept"
                    )

        return replace(
            action,
            remove_user=remove_user,
            remove_own_group=remove_own_group,
            remove_group=remove_group,
            remove_heavy_base=remove_heavy_base,
            remove_heavy_pool=remove_heavy_pool,
            quarantine_base=quarantine_base,
            quarantine_pool=quarantine_pool,
            notes=action.notes + tuple(notes),
            restorable=restorable,
            incomplete=incomplete,
        )

    def _the_heavy_directory_verdict(
        self, path: Path, expected: tuple[int, int] | None, marker: str | None
    ) -> tuple[str, str]:
        """What the host says about a heavy directory RIGHT NOW.

        The MARKER and the identity are read here, at the moment the answer
        is needed, and not remembered from the plan: the same rule the uid
        of the account and the gid of the groups follow, and the same
        window. Four answers:

        * CONFIRMED — the directory carries the marker this apply gave it,
          and the identity it was created with;
        * ABSENT — it is not on the host: there is nothing to undo;
        * FOREIGN — it is there and it is provably somebody else's: it is
          KEPT, and the operator is told;
        * UNKNOWN — it is there and it cannot be told apart from ours, or it
          could not be looked at: it is KEPT, the journal is KEPT, and the
          operator is told.

        THE MARKER IS THE PROOF, and the identity is the check that the
        object at the path is the one the marker was written into. A
        directory that carries no marker is a directory this tool did not
        make -- the (device, inode) alone says only which directory is
        there now, and a filesystem hands an inode number out again.
        A directory whose marker cannot be read is UNKNOWN: nobody may say
        anything about it.

        A SYMLINK AT THE PATH IS NOT THE DIRECTORY. The name is read with
        `lstat`, so a link is told apart from the directory it points at —
        and a link is not a pool, whatever it may lead to.

        A DIRECTORY THAT CANNOT BE READ IS NOT AN EMPTY ONE. The slot files
        of a pool nobody may list are a pool nobody may confirm the contents
        of, and the mode of a file that may be in there is not this tool's to
        change.
        """
        identity, unreadable = claims.read_identity(path)
        if unreadable:
            return claims.UNKNOWN, f"{path} could not be looked at"
        if identity is None:
            return claims.ABSENT, f"{path} is not there any more"
        if marker is None:
            return claims.UNKNOWN, (
                f"no marker of {path} is recorded, so it cannot be confirmed as this tool's — an "
                "older journal wrote no marker, and a directory nobody may prove is kept"
            )
        found = claims.read_marker(path)
        if found.unreadable:
            return claims.UNKNOWN, f"the marker of {path} could not be read"
        if found.absent or found.token != marker:
            return claims.FOREIGN, f"{path} is not the one this apply created — it was replaced"
        if expected is None or identity != expected:
            return claims.FOREIGN, f"{path} is not the one this apply created — it was replaced"
        try:
            os.listdir(path)
        except OSError:
            return claims.UNKNOWN, f"{path} cannot be read"
        return claims.CONFIRMED, ""

    def _take_the_directory_aside(
        self, path: Path, expected: tuple[int, int] | None, marker: str | None
    ) -> quarantine.Quarantined:
        """Move the directory aside, so that what is removed is provably ours.

        THE CHECK AND THE REMOVAL ARE NOT ONE STEP. The identity is read,
        the directory is MOVED into the tool's own quarantine, and the object
        at its NEW name is looked at again: a name can be taken over between
        the check and the change, and an object behind a name that is ours is
        not the object this tool made. The removal that follows is of the
        object in the quarantine — a place nobody else may write in.

        The dry run changes nothing: the directory is named, and the
        playbook is asked what it WOULD remove.
        """
        if self.cfg.dry_run:
            return quarantine.Quarantined(path, "")
        return quarantine.take_the_object_at(
            path,
            expected,
            quarantine=quarantine.quarantine_dir(self.cfg.state_dir),
            marker=marker,
        )

    def _the_account_verdict(self, action: AccountAction) -> tuple[str, str] | None:
        """May the account go? None when it may — and why it may not.

        The uid is read NOW, right before the removal, and not remembered
        from the plan: the same window the groups have, and the same rule. A
        uid that could not be read is a state nobody could confirm — and a
        state nobody could confirm is not a proof in either direction.
        """
        if action.expected_uid is None:
            return None
        try:
            entry = self.accounts.passwd(action.agent)
        except OSError as error:
            return claims.UNKNOWN, f"its uid could not be read ({error})"
        if entry is None:
            return claims.ABSENT, "it is not on the host any more"
        if entry.uid != action.expected_uid:
            return claims.FOREIGN, (
                f"its uid is {entry.uid}, not the {action.expected_uid} this apply created — it was replaced"
            )
        return None

    def _the_group_verdict(self, name: str, expected_gid: int | None) -> tuple[str, str] | None:
        """May this group be taken back? None when it may — and why it may not.

        The gid is read NOW, right before the removal, and not remembered
        from the plan: the same rule the uid of the account follows, and the
        same window. Three answers:

        * it carries the gid this apply gave it — it goes;
        * it is not on the host any more — there is nothing to remove;
        * it carries another gid, or its gid could not be read — it is
          KEPT, the claim stays unresolved, and nothing acts on it.
        """
        try:
            entry = self.accounts.group(name)
        except OSError as error:
            return claims.UNKNOWN, f"its gid could not be read ({error})"
        if entry is None:
            return claims.ABSENT, "it is not on the host any more"
        if expected_gid is None:
            return claims.UNKNOWN, (
                "the gid this tool created is not recorded, so it cannot be confirmed as this tool's"
            )
        if entry.gid != expected_gid:
            return claims.FOREIGN, (
                f"its gid is {entry.gid}, not the {expected_gid} this apply created — it was replaced"
            )
        return None

    def _the_private_group_may_go(self, action: AccountAction) -> tuple[str, str] | None:
        """May the private group go while the account that uses it stays?

        The private group is the ACCOUNT's group, and the rollback takes the
        account and its group in ONE run — the account FIRST, and the group
        after it. An account that goes in that run frees its group.

        An account that STAYS is a different matter: it may still point at
        the group as its primary group, and a group that is not there leaves
        the account broken instead of a whole one. So the state is read NOW,
        and a state that cannot be read keeps the group.
        """
        try:
            entry = self.accounts.passwd(action.agent)
        except OSError as error:
            return claims.UNKNOWN, f"the account that uses it could not be read ({error})"
        if entry is None:
            return None
        try:
            group = self.accounts.group(action.agent)
        except OSError as error:
            return claims.UNKNOWN, f"its gid could not be read ({error})"
        if group is None:
            return None
        if entry.gid == group.gid:
            return claims.FOREIGN, "the account that stays still uses it as its primary group"
        if action.agent in group.members:
            return claims.FOREIGN, "the account that stays is still a member of it"
        return None

    def _the_account_may_go(self, action: AccountAction) -> tuple[str | None, str | None]:
        """Where the account may be moved before it goes — and why it may not.

        `userdel` removes the account's PRIMARY group when that group is named
        after the account and the host allows it (USERGROUPS_ENAB). A group
        this tool ADOPTED is not the tool's to remove, and the rollback takes
        a group back only when the journal says it created one. So the
        account is moved onto another group BEFORE it goes — and when it
        cannot be moved, the account STAYS: a group that goes away with the
        account is a price this tool does not pay for an account it removes.

        The first answer is the group to move the account onto; the second is
        why the account may not go at all.
        """
        if not action.remove_user or action.remove_own_group:
            # The account stays anyway — then there is nothing to move it
            # off; or the private group is the tool's to remove, and
            # `userdel` taking it with the account is what the rollback wants.
            return None, None
        try:
            entry = self.accounts.passwd(action.agent)
        except OSError as error:
            return None, f"the {action.agent} account could not be read ({error})"
        if entry is None:
            return None, None
        try:
            group = self.accounts.group(action.agent)
        except OSError as error:
            return None, f"the {action.agent} group could not be read ({error})"
        if group is None or entry.gid != group.gid:
            # There is no group of that name, or the account's PRIMARY group
            # is another one: `userdel` takes nothing else with it.
            return None, None
        target = self._a_group_the_account_may_go_to(action)
        if target is None:
            return None, (
                f"the {action.agent} account still uses the {action.agent} group as its primary "
                "group, and that group is not this tool's to remove"
            )
        return target, None

    def _a_group_the_account_may_go_to(self, action: AccountAction) -> str | None:
        """The group the account may be moved onto — the collaboration group.

        It is the seam the account already belongs to, and it is there while
        the account is: the collaboration group is removed LAST, after the
        account is gone. A host that does not carry it offers nothing, and
        then the account stays where it is.
        """
        try:
            group = self.accounts.group(action.group)
        except OSError:
            return None
        if group is None:
            return None
        return action.group

    def _execute_account(self, action: AccountAction) -> str | None:
        """Execute the account rollback plan via Ansible.

        IT RETURNS WHY THE ACCOUNT WORK IS NOT FINISHED, or None when it is
        finished. The reason comes from the EXECUTION and not from the plan:
        the plan was built a moment earlier, and the resources that were kept
        are the ones this call decided about.
        """
        # THE IDENTITIES, read again right before the removal: the plan may
        # be a moment older than the change it describes.
        action = self._the_resources_are_still_ours(action)
        # THE ACCOUNT'S OWN GROUP: `userdel` takes the account's PRIMARY
        # group with it, and a group this tool adopted is not the tool's to
        # remove. The account is moved onto another group before it goes —
        # and when it cannot be, the account stays and the rollback says so.
        move_to, why = self._the_account_may_go(action)
        if why is not None:
            action = replace(
                action,
                remove_user=False,
                restorable=False,
                incomplete=action.incomplete or why,
                notes=action.notes + (f"kept the {action.agent} account: {why}",),
            )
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
        try:
            account = self.accounts.passwd(action.agent)
        except OSError:
            # The account could not be read: there is no manager unit to name
            # and no uid to hand to the playbook. The removal it belonged to
            # was already refused by the check above — a state nobody could
            # read is not a state anybody may act on.
            account = None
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
            # The HOME as a resource of its own: it goes with an rmdir, and
            # only while it is empty. The removal of the ACCOUNT never takes
            # it — that would delete the data of an agent along with it.
            "agent_remove_home_dir": action.remove_home_dir,
            # The private state directories the rollback takes back: the ones
            # inside a home this apply created, and the ones that are empty.
            "agent_remove_private_dirs": list(action.remove_private_dirs),
            # The group the account is moved onto before it goes: `userdel`
            # takes the account's PRIMARY group with it, and a group this tool
            # adopted is not the tool's to remove. Empty when the account may
            # go as it is.
            "agent_move_account_to": move_to or "",
            "agent_user_updates": [u.as_dict() for u in action.user_updates],
            "agent_acl_grants": [],
            "agent_heavy_base": action.heavy_base,
            "agent_heavy_pool": action.heavy_pool,
            "agent_heavy_remove_base": action.remove_heavy_base,
            "agent_heavy_remove_pool": action.remove_heavy_pool,
            # WHERE THE DIRECTORIES WERE MOVED TO. The playbook removes what
            # was moved aside — an object in the tool's own quarantine — and
            # never a path that somebody else may have taken over.
            "agent_heavy_quarantine_base": action.quarantine_base,
            "agent_heavy_quarantine_pool": action.quarantine_pool,
            # The baseline the manager is restored to: "no" means the
            # lingering is turned off and the manager stopped, "yes" means
            # both are left alone, and "unknown" means nobody knows what the
            # state was and nothing is pretended.
            "agent_linger_baseline": action.linger_baseline,
            "agent_linger_marker_path": str(systemd.LINGER_DIR / action.agent),
        }
        self.ansible.run(variables, check=self.cfg.dry_run)
        for what, moved in (
            ("shared pool", action.quarantine_pool),
            ("base directory", action.quarantine_base),
        ):
            if moved and not self.cfg.dry_run:
                print(f"the {what} was moved aside to {moved} and is removed there")
        self._the_quarantine_is_emptied()
        return action.incomplete

    def _the_quarantine_is_emptied(self) -> None:
        """The quarantine is this tool's own directory, and it is emptied.

        The playbook removes what was moved aside, and what is left is the
        empty directory the tool made for it. A directory the tool made is
        the tool's to remove -- and one that is NOT empty means something is
        still there, which the operator has to hear about: it is a leftover
        of this rollback and not of the host.
        """
        if self.cfg.dry_run:
            return
        directory = quarantine.quarantine_dir(self.cfg.state_dir)
        try:
            directory.rmdir()
        except FileNotFoundError:
            return
        except OSError:
            eprint(f"note: {directory} still holds what was moved aside — remove it by hand")

    # Compatibility wrappers used by existing tests/callers.
    def _sudoers(self) -> None:
        facts = self.collect_facts()
        plan = self.build_plan(facts)
        self._execute_sudoers(plan.sudoers)

    def _account_and_groups(self, existing: PasswdEntry | None) -> bool:
        facts = self.collect_facts()
        plan = self.build_plan(facts)
        return self._execute_account(plan.account) is None

    def _password_state(self) -> str:
        """The CURRENT state, read the same fail-closed way `apply` reads it.

        A rollback that could not read the state would otherwise compare an empty
        string, decide not to unlock, and leave an account locked with no
        explanation — the failure mode this returns a refusal for instead.
        """
        return parse_password_status(
            self.runner.capture("passwd", "--status", self.cfg.agent_user), self.cfg.agent_user
        )
