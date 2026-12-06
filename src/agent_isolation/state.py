"""What this script CREATED, and the journal that records it AT ONCE.

Ansible makes the host match a declaration; it cannot know that an `agent` account
predated this tool and therefore must survive `rollback`. That difference — created
vs adopted — is this module, and so is the ACL snapshot that is the only thing able
to restore a tree.

One json file, replaced atomically under an flock, plus one `getfacl` dump per
target: no delimiter, escaping or line format to get wrong. The `state` and
`targets` files the fish version wrote are still read.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
import re
import shutil
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator, model_validator

from .config import _absolute_utf8, require_storable
from .errors import AgentAccountError, describe_validation_error
from .sudoers_fs import FileIdentity

#: The lock that keeps two applies from interleaving. It is also the ANSWER to
#: "is this host being changed right now?", which the agent's launch has to
#: ask before it falls back to a private pool.
LOCK_NAME = "lock"


def lock_path(directory: Path) -> Path:
    """The state directory's lock file.

    The lock is held by `apply` and `rollback` for the whole run, so it is
    also the ANSWER to "is this host being changed right now?" — the question
    the agent's launch has to ask before it falls back to a private pool.

    The file itself is `0600` and root-owned, and it stays that way: it is a
    lock, it carries nothing, and the answer it gives is read from the
    KERNEL's lock table (`heavy.flock_is_held`), which needs the file's inode
    and not the file's content.
    """
    return Path(directory) / LOCK_NAME


# ---------------------------------------------------------------------------
# state — what this script CREATED, as opposed to what it reconciled
# ---------------------------------------------------------------------------


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RemovedGroup(_Model):
    """A privileged group taken from a pre-existing agent, so rollback can give it back.

    It records HOW the group was held: a supplementary membership is restored by
    appending to the group list, but an account whose PRIMARY gid was `docker`
    has to come back with `docker` as its primary group.
    """

    group: str
    gid: int | None
    primary: bool


class TargetRecord(_Model):
    kind: Literal["node", "tree"]  # "node": the path alone | "tree": everything under it
    dump: str | None  # file name under acl/, the `getfacl` output from BEFORE apply


# `FileIdentity` is the identity of a file: device, inode, change time (ns),
# size, sha256. It lives BELOW the journal, in the filesystem the sudoers
# protocol speaks through: the journal and the protocol are in the same layer
# and may not import each other, so the boundary between them is the value
# itself.


class SudoersRecord(_Model):
    """The claim for the sudoers file, and the file the claim is about.

    The ownership says whether this tool CREATED the file or only found it
    there. The identity says WHICH file: the device and the inode name it,
    the change time and the size say it was not touched since, and the digest
    says the bytes are the ones that were written.

    A record without an identity is a record from before this tool kept one —
    and a file whose identity was never recorded is a file a rollback KEEPS:
    it cannot be confirmed as this tool's.
    """

    ownership: Literal["created", "adopted"]
    device: int | None = None
    inode: int | None = None
    ctime_ns: int | None = None
    size: int | None = None
    sha256: str | None = None

    @property
    def identity(self) -> FileIdentity | None:
        """The identity of the file — or None when it was never recorded."""
        if None in (self.device, self.inode, self.ctime_ns, self.size, self.sha256):
            return None
        return FileIdentity(self.device, self.inode, self.ctime_ns, self.size, self.sha256)


class GrantRecord(_Model):
    """One ACL entry this tool WROTE, kept so a later apply can take it back.

    A toolchain the operator drops from the configuration must not leave the
    agent's entry behind: that entry is what the agent reaches the resource by,
    so a resource nobody authorizes any more is still reachable. The record is
    the IDENTITY of the entry — where, who, which kind, and whether it covers
    the tree or the default entries — and not its permissions: a grant whose
    permissions changed is still the same entry, and the next one overwrites it.
    """

    path: str
    entity: str
    etype: str
    recursive: bool = False
    default: bool = False

    @field_validator("path")
    @classmethod
    def _path_is_absolute_and_storable(cls, path: str) -> str:
        _absolute_utf8(Path(path))
        require_storable(path)
        return path


#: The resources this tool creates, adopts and removes. "sudoers" was here
#: before version 2: it is MIGRATED into its own field, and the key is only
#: read to do that.
ResourceKey = Literal["user", "group", "own-group", "sudoers", "heavy-pool", "heavy-base"]


class Ownership(_Model):
    """What this tool knows about ONE resource, at every stage of its life.

    ONE model for the whole life of a resource: the INTENT (the number this
    apply reserved before the phase ran), the CLAIM (created or adopted) and
    the IDENTITY the host carries now.

    The identity is what makes a claim CONFIRMABLE. A record that says
    "created" and names no number is a record from before this tool kept
    one: the account on the host cannot be confirmed as the one this tool
    made, and a resource it cannot confirm is a resource it does NOT
    remove.

    The number in an intent is RESERVED, not observed: it is what the
    playbook creates the resource with. The number in a claim is OBSERVED:
    it is what the resource carries now, and the two are compared before
    anything is removed.
    """

    key: ResourceKey
    disposition: Literal["intended", "created", "adopted"]
    uid: int | None = None
    gid: int | None = None
    device: int | None = None
    inode: int | None = None

    @model_validator(mode="before")
    @classmethod
    def _a_word_is_a_disposition(cls, data: Any) -> Any:
        """The word an older record used is the disposition, and nothing else.

        A record written before this tool kept an identity says "created"
        or "adopted" and nothing else. The word is kept, and NO identity is
        invented for it: a resource this record cannot confirm is a
        resource a rollback keeps.
        """
        if isinstance(data, str):
            return {"disposition": data}
        return data

    @property
    def reserved(self) -> int | None:
        """The number this apply reserved for the resource, if it reserved one."""
        return self.uid if self.uid is not None else self.gid

    @property
    def created(self) -> bool:
        """Whether this tool made the resource."""
        return self.disposition == "created"


#: What the host holds NOW for a resource. THREE states, and the third
#: one is not the first one: "absent" (observed to be gone), "present"
#: (found, with the identity and the kind it carries) and "unknown" (the
#: host could not be asked). UNKNOWN IS NEVER ABSENT: a resource nobody
#: could look at is a resource nobody saw.
Presence = Literal["present", "absent", "unknown"]


@dataclass(frozen=True)
class Observation:
    """What the host holds NOW, for one resource.

    The numbers are the identity: the uid of an account, the gid of a
    group. A directory carries none — it is told apart by the device and
    the inode it holds, and by the fact that it IS a directory: a path that
    took the name afterwards is somebody else's, whatever it is.
    """

    presence: Presence
    uid: int | None = None
    gid: int | None = None
    device: int | None = None
    inode: int | None = None
    #: Whether the object that was found is a DIRECTORY. None when the
    #: question does not apply — an account and a group are not directories.
    directory: bool | None = None

    @property
    def present(self) -> bool:
        """Whether the resource was OBSERVED to be there."""
        return self.presence == "present"

    @property
    def absent(self) -> bool:
        """Whether the resource was OBSERVED to be gone."""
        return self.presence == "absent"

    @property
    def unknown(self) -> bool:
        """Whether the host could not be asked."""
        return self.presence == "unknown"

    @property
    def number(self) -> int | None:
        """The number the resource carries: the uid of an account, the gid of a group."""
        return self.uid if self.uid is not None else self.gid


@dataclass(frozen=True)
class RecoveryOutcome:
    """What settling an unfinished phase produced.

    The NOTES are for the operator to read. The UNRESOLVED are for the
    run to DECIDE on: a resource nobody could attribute to this apply is
    not a warning to be parsed out of a sentence — it is a value that says
    "this apply may not go on, and this rollback may not finish".
    """

    state: State
    notes: tuple[str, ...]
    unresolved: tuple[Ownership, ...]


class SlotRecord(_Model):
    """One slot file a retirement closed, and what has to be put back on it.

    The path, the mode it had BEFORE the retirement, and the identity of
    the file it was: a file that took the name afterwards is somebody
    else's, and a mode is put back only on the file it was taken from.
    """

    path: str
    mode: int
    device: int
    inode: int

    @field_validator("path")
    @classmethod
    def _path_is_absolute(cls, path: str) -> str:
        _absolute_utf8(Path(path))
        return path


class RetirementRecord(_Model):
    """The retirement that was in progress when the journal was written.

    Written BEFORE the modes change, so a process that dies between the two
    leaves a record that says which files were closed and what their modes
    were. The next apply or rollback puts them back.
    """

    action: str
    slots: list[SlotRecord]


class State(_Model):
    version: Literal[1, 2, 3, 4, 5, 6] = 6
    # user | group | own-group | heavy-pool | heavy-base -> the record of it:
    # created | adopted, and the identity it carries.
    # "sudoers" was here before version 2: it is MIGRATED into its own field,
    # and the key is only read to do that.
    owned: dict[ResourceKey, Ownership] = {}
    # "subject:group" -> was the subject a member BEFORE the first apply
    observed_members: dict[str, bool] = {}
    passwd: str | None = None  # `passwd -S` state before the first lock: P | L | NP
    removed_groups: list[RemovedGroup] = []
    targets: dict[str, TargetRecord] = {}
    # The targets this apply MAY have changed, so a rollback must restore
    # their snapshot. A snapshot on its own says only that the state was
    # READ: a rollback that restored every snapshot would put back a state
    # over an ACL the operator changed after this apply -- and that change
    # is not this tool's to undo. The write-ahead is PER TARGET and happens
    # BEFORE the mutation that can change it, so a failure after the
    # mutation still leaves the record that says the snapshot has to go back.
    #
    # None means THE RECORD DOES NOT SAY: a record written before the
    # write-ahead existed names no target, and a rollback restores every
    # snapshot it has -- the way it always did. A list says exactly which
    # targets, and an empty list says that this apply changed none of them.
    restore_required: list[str] | None = None
    # The ACL entries the last apply WROTE. The next apply compares them with
    # what it writes now and removes the ones that are no longer declared: a
    # resource the operator dropped must not keep its grant.
    grants: list[GrantRecord] = []
    # The claim for the SUDOERS FILE: its ownership AND the identity of the
    # file it is about. Its own field, because the file is told apart by more
    # than a word: two files can hold the same rule, and only one of them is
    # the one this tool wrote.
    sudoers: SudoersRecord | None = None
    # The LINGERING the account had BEFORE the first apply: "yes", "no", or
    # "unknown" — a state that could not be read. None means that no baseline
    # was ever recorded, which is the same thing as "unknown": a state nobody
    # looked at is not a state of "no".
    #
    # It is a BASELINE and not a claim about ownership: it is a fact about the
    # host as it was, and a rollback that turns off a manager it did not start
    # destroys state this tool never created.
    linger: Literal["yes", "no", "unknown"] | None = None
    # The phase that did not finish, and the resources it was going to
    # create. These are INTENTS and not claims: the phase is not finished,
    # so nothing here says that this tool made them. The next apply and the
    # next rollback settle them FIRST, against what the host holds.
    pending: list[Ownership] = []
    # The retirement that did not finish: the slot files it closed and the
    # modes they had. Written before the modes change, so a process that
    # dies in between leaves the record that says how to put them back.
    retirement: RetirementRecord | None = None
    # The rollback that removed what this tool made is OVER. The record
    # survives then only as LEFTOVER DATA: a power cut between the end of
    # the rollback and the removal of the record can bring it back, and a
    # record that comes back says the rollback is over -- so the next run
    # does not undo the host a second time.
    rolled_back: bool = False

    @model_validator(mode="before")
    @classmethod
    def _an_older_record_is_brought_forward(cls, data: Any) -> Any:
        """A record written before this version is MIGRATED, wherever it comes from.

        The old record said only "created" or "adopted" — it did not say WHICH
        file. The migration keeps that word and adds NO identity: a file whose
        identity was never recorded is a file a rollback keeps, because it
        cannot be confirmed as this tool's.

        And a record that predates the LINGERING baseline comes forward with
        NO baseline: the state of the host before that apply was never
        recorded, and "unknown" is the only honest answer for it. "no" would
        be a claim about a host nobody looked at — and a rollback that
        believed it would turn off a manager it did not start.
        """
        if not isinstance(data, dict):
            return data
        owned = data.get("owned")
        if not isinstance(owned, dict):
            owned = {}
        version = data.get("version")
        migrated = dict(data)
        legacy = "sudoers" in owned
        if legacy or version == 1:
            migrated["owned"] = {key: how for key, how in owned.items() if key != "sudoers"}
            if legacy and migrated.get("sudoers") is None:
                migrated["sudoers"] = {"ownership": owned["sudoers"]}
        if version in (1, 2):
            migrated["version"] = 3
            migrated["linger"] = "unknown"
        if version is not None and version < 4:
            migrated["version"] = 4
            # A record from before the write-ahead existed says NOTHING
            # about what to restore: a rollback restores every snapshot it
            # has, the way it always did. None is that answer.
            #
            # A record with NO version is not an old record: it is a record
            # that was never written (a fresh journal), and it says what it
            # says: this apply changed nothing yet.
            migrated["restore_required"] = None
        if version is not None and version < 5:
            migrated["version"] = 5
            # A record from before the unfinished phase existed names no
            # unfinished phase and no unfinished retirement. Nothing is
            # inferred from them: an empty pending list means "no phase is
            # unfinished", never "the phase finished and made nothing".
            migrated["pending"] = []
            migrated["retirement"] = None
        if version is not None and version < 6:
            migrated["version"] = 6
            # A record from before the identities existed says WHO owns a
            # resource and NOTHING about WHICH one: the numbers and the
            # inodes are simply not there. Nothing is guessed at them — a
            # record without an identity is a resource a rollback KEEPS, and
            # the operator is told which one it left.
            source = migrated["owned"] if isinstance(migrated.get("owned"), dict) else owned
            migrated["owned"] = {
                key: {"disposition": _the_disposition_of(value)}
                for key, value in source.items()
            }
        return migrated

    @field_validator("owned", mode="before")
    @classmethod
    def _an_owned_entry_knows_its_key(cls, owned: Any) -> Any:
        """The key a record is filed under IS the key of the resource.

        An older record says only "created" or "adopted" — the word is the
        disposition, and the key it is filed under says which resource it
        is about.
        """
        if not isinstance(owned, dict):
            return owned
        filled: dict[Any, Any] = {}
        for key, value in owned.items():
            if isinstance(value, str):
                value = {"disposition": value}
            elif isinstance(value, Ownership):
                value = value.model_dump()
            elif isinstance(value, dict):
                value = dict(value)
            value["key"] = key
            filled[key] = value
        return filled

    @field_validator("targets")
    @classmethod
    def _targets_are_absolute_and_storable(cls, targets: dict[str, TargetRecord]) -> dict[str, TargetRecord]:
        for key in targets:
            _absolute_utf8(Path(key))
        return targets

    def owns(self, key: str) -> bool:
        if key == "sudoers":
            return self.sudoers is not None and self.sudoers.ownership == "created"
        record = self.owned.get(key)
        return record is not None and record.disposition == "created"

    def ownership(self, key: str) -> Ownership | None:
        """The record of a resource: the claim AND the identity it carries."""
        return self.owned.get(key)

    def disposition(self, key: str) -> str | None:
        """What the record says about a resource: "created", "adopted" or None."""
        record = self.owned.get(key)
        return record.disposition if record is not None else None

    @property
    def linger_baseline(self) -> Literal["yes", "no", "unknown"]:
        """The lingering a rollback restores: "unknown" when none was recorded.

        A record that carries no baseline — one written before this field
        existed — says "unknown", never "no": "no" is a claim about a host
        somebody looked at, and a rollback that took it for granted would
        turn off a manager it did not start.
        """
        return self.linger if self.linger is not None else "unknown"

    def was_member(self, subject: str, group: str) -> bool:
        return self.observed_members.get(f"{subject}:{group}", False)

    def to_json(self) -> str:
        return self.model_dump_json(indent=2) + "\n"

    @classmethod
    def from_json(cls, text: str) -> State:
        try:
            return cls.model_validate_json(text)
        except ValidationError as error:
            raise AgentAccountError(
                f"the state file is not one this script understands: {describe_validation_error(error)}"
            ) from None


# ---------------------------------------------------------------------------
# pure transitions — the next state, never the same one changed in place
# ---------------------------------------------------------------------------


def _copy_owned(owned: dict[str, Ownership]) -> dict[str, Ownership]:
    return {key: record.model_copy(deep=True) for key, record in owned.items()}


def _copy_targets(targets: dict[str, TargetRecord]) -> dict[str, TargetRecord]:
    return {k: v.model_copy(deep=True) for k, v in targets.items()}


def _copy_removed_groups(groups: list[RemovedGroup]) -> list[RemovedGroup]:
    return [g.model_copy(deep=True) for g in groups]


def _copy_grants(grants: list[GrantRecord]) -> list[GrantRecord]:
    return [g.model_copy(deep=True) for g in grants]


def _next_state(
    state: State,
    *,
    owned: dict[str, Ownership] | None = None,
    observed_members: dict[str, bool] | None = None,
    passwd: str | None = ...,  # type: ignore[assignment]
    removed_groups: list[RemovedGroup] | None = None,
    targets: dict[str, TargetRecord] | None = None,
    restore_required: list[str] | None = ...,  # type: ignore[assignment]
    pending: list[Ownership] | None = None,
    retirement: RetirementRecord | None = ...,  # type: ignore[assignment]
    grants: list[GrantRecord] | None = None,
    sudoers: SudoersRecord | None = ...,  # type: ignore[assignment]
    linger: Literal["yes", "no", "unknown"] | None = ...,  # type: ignore[assignment]
    rolled_back: bool | None = None,
) -> State:
    return State(
        version=state.version,
        owned=_copy_owned(state.owned) if owned is None else _copy_owned(owned),
        observed_members=dict(state.observed_members) if observed_members is None else dict(observed_members),
        passwd=state.passwd if passwd is ... else passwd,  # type: ignore[arg-type]
        removed_groups=_copy_removed_groups(state.removed_groups) if removed_groups is None else _copy_removed_groups(removed_groups),
        targets=_copy_targets(state.targets) if targets is None else _copy_targets(targets),
        restore_required=state.restore_required if restore_required is ... else restore_required,  # type: ignore[arg-type]
        pending=[r.model_copy(deep=True) for r in state.pending] if pending is None else [r.model_copy(deep=True) for r in pending],
        retirement=state.retirement if retirement is ... else retirement,  # type: ignore[arg-type]
        grants=_copy_grants(state.grants) if grants is None else _copy_grants(grants),
        sudoers=state.sudoers if sudoers is ... else sudoers,  # type: ignore[arg-type]
        linger=state.linger if linger is ... else linger,  # type: ignore[arg-type]
        rolled_back=state.rolled_back if rolled_back is None else rolled_back,
    )


def record_owned(state: State, key: str, how: str) -> State:
    """Record that this script created or adopted a resource.

    "created" is sticky and everything else is first-write-wins: a second apply
    over an account this script made sees it as "already there", and recording
    that would make rollback keep what it created.

    The record carries NO identity here: only the phase that CREATED a
    resource knows which one it was. A claim without an identity is a claim
    a rollback cannot confirm, and a resource it cannot confirm is a
    resource it does not remove.
    """
    owned = _copy_owned(state.owned)
    if how == "created":
        owned[key] = Ownership(key=key, disposition="created")
    else:
        owned.setdefault(key, Ownership(key=key, disposition=how))
    return _next_state(state, owned=owned)


def unown(state: State, key: str, previous: str | None = None) -> State:
    """Take back a claim that turned out to be untrue.

    A claim that is not true is WORSE than no claim: `rollback` believes it and
    acts on it. The entry is removed — or put back the way it was before this
    claim, so a sticky record of an earlier apply survives.
    """
    owned = _copy_owned(state.owned)
    if previous is None:
        owned.pop(key, None)
    else:
        owned[key] = Ownership(key=key, disposition=previous)
    return _next_state(state, owned=owned)


def record_sudoers(state: State, ownership: str, identity: FileIdentity | None) -> State:
    """The claim for the sudoers file, and the file the claim is about.

    The identity is written when THIS apply created the file — it is the only
    file this tool can prove it owns. A file that was already there is not this
    tool's file, and a look-alike that took the place of ours must not become
    the file the record is about: so an identity is never replaced by the
    identity of a file this apply did not write.

    A claim of "created" WITHOUT an identity keeps the record it had: the file
    at the path is still the one this tool wrote, and the identity of that file
    is the identity this tool recorded. A claim of "adopted" is a claim about
    somebody else's file, and it holds no identity at all.
    """
    previous = state.sudoers
    if identity is not None:
        record = SudoersRecord(
            ownership=ownership,
            device=identity.device,
            inode=identity.inode,
            ctime_ns=identity.ctime_ns,
            size=identity.size,
            sha256=identity.sha256,
        )
    elif ownership == "adopted":
        record = SudoersRecord(ownership="adopted")
    elif previous is not None:
        record = previous.model_copy(update={"ownership": ownership})
    else:
        record = SudoersRecord(ownership=ownership)
    return _next_state(state, sudoers=record)


def unown_sudoers(state: State, previous: tuple[str, FileIdentity | None] | None) -> State:
    """Take back a claim for the sudoers file that turned out to be untrue.

    The record goes back to what it was before this claim — the file this tool
    wrote, with its identity — or it goes away.
    """
    if previous is None:
        return _next_state(state, sudoers=None)
    ownership, identity = previous
    record = SudoersRecord(ownership=ownership)
    if identity is not None:
        record = SudoersRecord(
            ownership=ownership,
            device=identity.device,
            inode=identity.inode,
            ctime_ns=identity.ctime_ns,
            size=identity.size,
            sha256=identity.sha256,
        )
    return _next_state(state, sudoers=record)


def observe_member(state: State, subject: str, group: str, is_member: bool) -> State:
    """Remember whether a subject was a member before the first apply."""
    key = f"{subject}:{group}"
    if key in state.observed_members:
        return _next_state(state)
    members = dict(state.observed_members)
    members[key] = is_member
    return _next_state(state, observed_members=members)


def record_passwd(state: State, code: str) -> State:
    """Record the password state before the first lock, once."""
    if state.passwd is not None:
        return _next_state(state)
    return _next_state(state, passwd=code)


def record_linger(state: State, value: str) -> State:
    """Record the lingering the account had BEFORE the first apply, once.

    FIRST-WRITE-WINS, like the password baseline: what this records is the
    state before the FIRST apply, and a later apply must not overwrite it
    with what it finds — the lingering it finds is its OWN doing.

    An unreadable state is recorded as "unknown" and STAYS that way: it is
    the honest answer, and a later apply that could read the marker would
    only read what this apply did to it.
    """
    if state.linger is not None:
        return _next_state(state)
    return _next_state(state, linger=value)


def record_removed_group(state: State, group: str, gid: int | None, primary: bool) -> State:
    """Remember a privileged group taken from a pre-existing agent."""
    if any(r.group == group and r.primary == primary for r in state.removed_groups):
        return _next_state(state)
    groups = _copy_removed_groups(state.removed_groups)
    groups.append(RemovedGroup(group=group, gid=gid, primary=primary))
    return _next_state(state, removed_groups=groups)


def record_target(state: State, path: str, kind: str, dump: str | None) -> State:
    """Record the snapshot taken for a target before apply writes it."""
    targets = _copy_targets(state.targets)
    targets[path] = TargetRecord(kind=kind, dump=dump)
    return _next_state(state, targets=targets)


def record_restore_required(state: State, paths: Sequence[str]) -> State:
    """Mark the targets a rollback has to restore -- THE WHOLE LIST, ONCE.

    The WRITE-AHEAD: it happens BEFORE the mutation that can change the
    targets, so a failure after that mutation still leaves the record that
    says the snapshots have to go back.

    The list is ONE update and not one update per target: a write-ahead
    that saved after every target would leave the record naming HALF the
    targets when the save of the third one failed -- a record that says
    "these two may have changed" when the phase that may change them never
    ran. The journal is written once here, so it names the whole set or
    none of it.

    The mark STICKS: a target that was marked stays marked until the
    journal is destroyed. The snapshot it names is the FIRST one -- the
    state before the first apply -- so the mark has to outlive the apply
    that wrote it: a later apply that fails before its own ACL phase
    still leaves a host whose ACLs the first apply changed, and the
    snapshot that puts them back is the only one there is.

    A record that does not say (None) is a record written before the
    write-ahead existed: it names every target it has, and every one of
    them is a snapshot a rollback has to put back. Marking such a record
    changes nothing: it already says everything.
    """
    if state.restore_required is None:
        return state
    required = list(state.restore_required)
    for path in paths:
        if path not in required:
            required.append(path)
    return _next_state(state, restore_required=sorted(required))


#: What the intents of an unfinished phase are called, for the message the
#: operator reads when one of them cannot be attributed to this apply.
_PENDING_NAMES = {
    "user": "the agent account",
    "group": "the collaboration group",
    "own-group": "the private group of the agent",
    "heavy-base": "the shared base directory",
    "heavy-pool": "the shared pool",
}


def the_name_of_a_pending_resource(key: str) -> str:
    """How a resource of an unfinished phase is called to the operator."""
    return _PENDING_NAMES.get(key, key)


def record_pending(state: State, resources: Sequence[Ownership]) -> State:
    """Record the intents of the phase that is about to run -- ONE write.

    The whole set is ONE transition: a write that saved after every
    resource would leave the record naming HALF the intents when the save
    of the third one failed -- a record that says "this phase was going to
    create these" when the phase never started.

    An UNRESOLVED phase is NOT replaced by a new one. The intents that are
    still there say what an earlier apply was going to create and could not
    attribute to itself; overwriting them would lose the conflict, and the
    next run would go on as if nothing had happened.
    """
    if state.pending:
        raise AgentAccountError(
            "the journal already names a phase that did not finish and could not be settled "
            f"({', '.join(resource.key for resource in state.pending)}): it is not replaced -- "
            "resolve it by hand, or run the rollback"
        )
    return _next_state(state, pending=list(resources))


def resolve_pending(
    state: State, facts: Mapping[str, Observation], *, finished: bool = False
) -> RecoveryOutcome:
    """Settle the phase that did not finish.

    THE HOST IS THE EVIDENCE. The phase is not: a phase that ran to the end
    is not a proof that it made what it was going to make, and a resource
    nobody could look at is a resource nobody saw.

    So every intent is settled by what the host holds NOW, and the host
    answers in THREE states -- "present", "absent" and "unknown":

    * a resource that is NOT there was not created. The absence was
      observed, so the intent is settled as "not created" and nothing is
      claimed;
    * a resource nobody could ask about -- "unknown" -- is NOT an absent
      resource. The intent stays, the resource is NOT touched, and the
      operator is told: "I could not look" is not "it is not there";
    * a resource that is there and carries the number this apply RESERVED
      for it was made by this apply: the claim is confirmed, with the
      identity it carries, and a rollback may remove it;
    * a resource that is there and carries ANOTHER number was not made by
      this apply -- the account on the host is somebody else's, or the
      number was taken over. The intent STAYS, the resource is NOT
      touched, and the operator is told to look at it;
    * a resource this apply reserved NO number for -- a directory -- is
      settled by the phase only when the phase RAN TO THE END, and only
      when the thing on the host IS a directory: a path that took the name
      afterwards is somebody else's, whatever it is. A directory that
      exists after an interrupted phase is not proof of anything: nothing
      says this apply made it, and an authorship that cannot be proven is
      left for the operator.

    What stays unresolved is RETURNED, not left in a sentence: the caller
    decides on the resources, not on the wording of a warning.
    """
    owned = _copy_owned(state.owned)
    pending: list[Ownership] = []
    notes: list[str] = []
    for intent in state.pending:
        fact = facts.get(intent.key)
        if fact is None:
            pending.append(intent)
            notes.append(_the_note_about_a_resource_that_was_not_looked_at(intent))
            continue
        if fact.unknown:
            # The host could not be asked. That is NOT an absence: the
            # intent stays, and nobody touches the resource.
            pending.append(intent)
            notes.append(_the_note_about_a_resource_that_could_not_be_checked(intent))
            continue
        if fact.absent:
            # The host was observed and the resource is NOT there: it was
            # not created, and nothing is claimed about it.
            continue
        reserved = intent.reserved
        if reserved is not None:
            if fact.number != reserved:
                pending.append(intent)
                notes.append(_the_note_about_a_number_that_is_not_ours(intent, fact.number))
                continue
            owned[intent.key] = Ownership(
                key=intent.key,
                disposition="created",
                uid=fact.uid,
                gid=fact.gid,
                device=fact.device,
                inode=fact.inode,
            )
            continue
        if fact.directory is not True:
            # The path is there, and it is NOT a directory this apply made:
            # either it is not a directory at all, or the host did not say
            # what kind of thing it is. BOTH are conflicts -- only a
            # directory can be the one this apply made, and an answer
            # that does not say so is not a confirmation.
            pending.append(intent)
            notes.append(_the_note_about_a_path_that_is_not_a_directory(intent, fact.directory))
            continue
        if not finished:
            pending.append(intent)
            notes.append(_the_note_about_a_directory_that_cannot_be_attributed(intent))
            continue
        owned[intent.key] = Ownership(
            key=intent.key,
            disposition="created",
            device=fact.device,
            inode=fact.inode,
        )
    return RecoveryOutcome(
        state=_next_state(state, owned=owned, pending=pending),
        notes=tuple(notes),
        unresolved=tuple(pending),
    )


def _the_note_about_a_number_that_is_not_ours(resource: Ownership, identity: int | None) -> str:
    """What the operator is told about a resource that is not this apply's."""
    name = _PENDING_NAMES.get(resource.key, resource.key)
    return (
        f"{name} is on the host, but it carries the number {identity} and not "
        f"the {resource.reserved} this apply reserved: it cannot be attributed to this apply, "
        "so it was left as it is -- check it by hand"
    )


def _the_note_about_a_resource_that_was_not_looked_at(resource: Ownership) -> str:
    """What the operator is told about a resource nobody could look at."""
    name = _PENDING_NAMES.get(resource.key, resource.key)
    return (
        f"{name} could not be looked at on the host, so it is not known whether this apply "
        "made it: it was left as it is -- check it by hand"
    )


def _the_note_about_a_resource_that_could_not_be_checked(resource: Ownership) -> str:
    """What the operator is told about a resource the host would not answer about."""
    name = _PENDING_NAMES.get(resource.key, resource.key)
    return (
        f"{name} could not be checked on the host, so it is not known whether this apply "
        "made it: it was left as it is -- check it by hand"
    )


def _the_note_about_a_path_that_is_not_a_directory(resource: Ownership, directory: bool | None) -> str:
    """What the operator is told about a path that is not the directory this apply made.

    Two answers, and both are a conflict: the path is there and it is NOT a
    directory, or the host did not say what kind of thing it is. A path this
    apply did not make is left as it is, and the intent stays.
    """
    name = _PENDING_NAMES.get(resource.key, resource.key)
    if directory is False:
        return (
            f"{name} is on the host, but it is not a directory: it is not the directory this apply "
            "made, so it was left as it is -- check it by hand"
        )
    return (
        f"{name} is on the host, but the host did not say what kind of thing it is: it cannot be "
        "confirmed as the directory this apply made, so it was left as it is -- check it by hand"
    )


def _the_note_about_a_directory_that_cannot_be_attributed(resource: Ownership) -> str:
    """What the operator is told about a directory that cannot be attributed."""
    name = _PENDING_NAMES.get(resource.key, resource.key)
    return (
        f"{name} is on the host, but nothing says this apply made it: a directory carries no "
        "number this apply reserved, and the phase that would have made it did not finish. "
        "It was left as it is -- check it by hand"
    )


def _the_disposition_of(value: Any) -> str:
    """The word a record of ownership carries, whatever shape it has."""
    if isinstance(value, str):
        return value
    if isinstance(value, Ownership):
        return value.disposition
    if isinstance(value, dict):
        return value.get("disposition", "adopted")
    return "adopted"


def holds_nothing(state: State) -> bool:
    """Whether the record says nothing at all.

    A run that changed nothing leaves a record that says nothing: no
    claim, no snapshot, no intent and no unfinished retirement. Such a
    record is not worth keeping, and a file that says nothing is a file a
    later rollback would read as a journal to undo.
    """
    return state == State(restore_required=[])


def record_retirement(state: State, record: RetirementRecord) -> State:
    """Record the retirement that is about to close the slot files."""
    return _next_state(state, retirement=record)


def clear_retirement(state: State) -> State:
    """The retirement is over: nothing of it is left to put back."""
    return _next_state(state, retirement=None)


def record_rolled_back(state: State) -> State:
    """Say that the rollback is over: the host is already the way it was.

    The rollback writes this BEFORE it removes its own record. A record
    that comes back after a power cut then says what it means: the rollback
    that removed what this tool made has already run, and the host is not
    to be undone a second time.
    """
    if state.rolled_back:
        return state
    return _next_state(state, rolled_back=True)


def record_grants(state: State, records: Sequence[GrantRecord]) -> State:
    """Replace the grant set with the grants this apply wrote.

    The set REPLACES the previous one: it is the current state of the grants,
    and the next apply revokes whatever it finds here that it does not write
    itself.
    """
    return _next_state(state, grants=_copy_grants(list(records)))


def unescape_var(text: str) -> str:
    """Undo fish's `string escape --style=var` (alnum kept, `_` -> `__`, else `_HH_`)."""
    out = bytearray()
    i = 0
    while i < len(text):
        if text[i] != "_":
            out += text[i].encode("utf-8", "surrogateescape")
            i += 1
        elif text.startswith("__", i):
            out += b"_"
            i += 2
        else:
            hexed = re.match(r"_([0-9A-Fa-f]{2})_", text[i:])
            if hexed:
                out.append(int(hexed.group(1), 16))
                i += len(hexed.group(0))
            else:
                out += b"_"
                i += 1
    return os.fsdecode(bytes(out))


def _fsync_the_directory(path: Path) -> None:
    """Make what a directory HOLDS durable, not only what a file holds.

    An fsync on a file makes its BYTES durable; the name it is found under
    lives in the directory that holds it, and that name is durable only
    after the DIRECTORY is synced. The journal is written with a rename,
    and a rename that was not synced can be lost by a power cut -- with it
    the record of what the last phase created.
    """
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _make_a_durable_directory(path: Path) -> None:
    """Create a directory, and make its NAME durable.

    The name of a directory lives in its parent, so the parent is synced
    after the directory is created: a power cut that loses the name loses
    the directory with everything in it.
    """
    missing: list[Path] = []
    probe = path
    while not probe.exists():
        missing.append(probe)
        probe = probe.parent
    path.mkdir(parents=True, exist_ok=True)
    for created in reversed(missing):
        _fsync_the_directory(created.parent)


def atomic_write(path: Path, text: str, mode: int = 0o644) -> None:
    _make_a_durable_directory(path.parent)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        # The BYTES are on the disk; the NAME they are found under lives in
        # the directory, and the rename is durable only once the directory
        # is synced. This is what makes the journal survive a power cut and
        # not only the death of a process.
        _fsync_the_directory(path.parent)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


class StateStore:
    """`state.json` plus one ACL dump per target, under /var/lib/agent-account.

    The dumps are separate files, not json strings: the Android SDK alone is tens
    of thousands of paths, and every record would otherwise rewrite all of them.
    A dump is the tool's own inverse — `setfacl --restore` puts it back — and is
    named by the sha256 of its path, so no path (`;`, `=`, a newline) can break it.
    """

    def __init__(self, directory: Path, dry_run: bool = False):
        self.directory = Path(directory)
        self.dry_run = dry_run

    @property
    def path(self) -> Path:
        return self.directory / "state.json"

    @property
    def acl_dir(self) -> Path:
        return self.directory / "acl"

    def exists(self) -> bool:
        return self.path.exists() or (self.directory / "state").exists() or (self.directory / "targets").exists()

    def load(self) -> State:
        if self.path.exists():
            return State.from_json(self.path.read_text(encoding="utf-8"))
        if self.exists():
            return self._load_legacy()
        # A journal that does not exist yet says what it says: this apply has
        # changed nothing yet, and every snapshot it takes has to be marked
        # before the ACL phase writes it.
        return State(restore_required=[])

    def save(self, state: State) -> None:
        if self.dry_run:
            return
        _make_a_durable_directory(self.directory)
        os.chmod(self.directory, 0o755)
        atomic_write(self.path, state.to_json())

    @staticmethod
    def dump_name(target: str) -> str:
        return hashlib.sha256(os.fsencode(target)).hexdigest() + ".acl"

    def write_dump(self, target: str, text: str) -> str:
        name = self.dump_name(target)
        _make_a_durable_directory(self.acl_dir)
        # 0755 on the directory, 0600 on the dumps: `rollback --dry-run` runs
        # unprivileged and has to `stat` them to know whether a target has one.
        os.chmod(self.acl_dir, 0o755)
        atomic_write(self.acl_dir / name, text, mode=0o600)
        return name

    def dump_exists(self, name: str) -> bool:
        return (self.acl_dir / name).exists()

    def read_dump(self, name: str) -> str:
        return (self.acl_dir / name).read_text(encoding="utf-8", errors="surrogateescape")

    @contextlib.contextmanager
    def lock(self) -> Iterator[None]:
        """One apply/rollback at a time: two interleaved runs would each snapshot
        the other's half-written grants as "the host's own configuration"."""
        if self.dry_run:
            yield
            return
        self.directory.mkdir(parents=True, exist_ok=True)
        # 0755, and not the umask's idea of it: the state directory holds the
        # SHARED POOL, and both identities read the pool's budget inside it —
        # so it has to be traversable by the developer, and it is not writable
        # by anybody but root.
        os.chmod(self.directory, 0o755)
        descriptor = os.open(lock_path(self.directory), os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise AgentAccountError("another apply/rollback is running (lock held)") from None
            yield
        finally:
            os.close(descriptor)

    def destroy(self) -> list[str]:
        """Remove everything this store wrote, and say what could not be removed.

        THE ORDER IS THE CONTRACT: the snapshots go first and the RECORD goes
        last. A cleanup that fails half way therefore leaves the record -- the
        one thing that says what has to be put back -- and the next run
        retries the cleanup instead of finding a record that describes
        nothing that could be restored.

        THE REMOVAL IS DURABLE: the directory that held a name is synced
        after the name is gone, so a power cut cannot bring back a record
        that was removed. The record goes last, and it goes only when
        everything else is gone.

        THE LOCK FILE STAYS. It is not data: its INODE is the lock, and a
        second file under the same name is a second lock. A cleanup that
        removed it would let the next apply take a lock nobody else holds.

        The problems it could not solve are returned: an empty list means the
        recovery data is gone.
        """
        problems: list[str] = []
        if self.dry_run:
            print(f"# rm --force --recursive {self.directory}/{{state.json,state,targets,acl}}")
            return problems

        def remove_file(path: Path) -> None:
            try:
                path.unlink(missing_ok=True)
            except OSError as error:
                problems.append(f"{path}: {error.strerror or error}")
                return
            # The NAME is what a record is found under, and a name lives in
            # the directory that holds it: the removal is durable only once
            # that directory is synced.
            _fsync_the_directory(path.parent)

        if self.acl_dir.exists():
            try:
                shutil.rmtree(self.acl_dir)
            except OSError as error:
                problems.append(f"{self.acl_dir}: {error.strerror or error}")
            else:
                _fsync_the_directory(self.directory)
        for name in ("state", "targets"):
            remove_file(self.directory / name)
        if problems:
            # The record stays: it is the one thing that says what has to be
            # put back, and the one thing the next run needs.
            return problems
        remove_file(self.path)
        try:
            self.directory.rmdir()
        except OSError:
            # The directory holds the lock file and the shared pool: it stays.
            pass
        else:
            _fsync_the_directory(self.directory.parent)
        return problems

    def _load_legacy(self) -> State:
        """Read what the fish version wrote (`state`, `targets`, `acl/<escaped>.acl`)."""
        # A record from before the write-ahead existed says NOTHING about
        # what to restore: None is that answer, and it is the answer that
        # restores every snapshot, the way it always did.
        state = State(restore_required=None)
        legacy_state = self.directory / "state"
        if legacy_state.exists():
            for line in legacy_state.read_text(encoding="utf-8", errors="surrogateescape").split("\n"):
                f = line.split("\t")
                key = f[0]
                if key in ("user", "group", "own-group") and len(f) >= 2:
                    state = record_owned(state, key, f[1])
                elif key == "sudoers" and len(f) >= 2:
                    # The fish version said only WHO owns the file: there is no
                    # identity in it, so the file cannot be confirmed as ours.
                    state = record_sudoers(state, f[1], None)
                elif key == "member" and len(f) >= 3:
                    state = observe_member(state, f[1], f[2], True)
                elif key in ("removed-group", "removed-primary-group") and len(f) >= 3:
                    gid = int(f[2]) if f[2].isdigit() else None
                    state = record_removed_group(state, f[1], gid, key == "removed-primary-group")
                elif key == "passwd" and len(f) >= 2:
                    state = record_passwd(state, f[1])
        legacy_targets = self.directory / "targets"
        if legacy_targets.exists():
            for line in legacy_targets.read_text(encoding="utf-8", errors="surrogateescape").split("\n"):
                f = line.split("\t")
                if not f[0]:
                    continue
                kind = f[1] if len(f) > 1 and f[1] in ("node", "tree") else "tree"  # no kind: predates it
                name = f"{f[0]}.acl"
                path = unescape_var(f[0])
                require_storable(path)
                state = record_target(state, path, kind, name if self.dump_exists(name) else None)
        return state


class Journal:
    """State mutations that are persisted AT ONCE.

    The record is written before the write it describes: a `useradd` that
    succeeded followed by a record that failed to write leaves an account with
    nothing that says it is this script's, and rollback removes nothing.

    The transitions themselves are pure functions over `State`; this class is
    the persistence boundary that saves the next state and keeps it as the
    current one.
    """

    def __init__(self, store: StateStore, state: State):
        self.store = store
        self.state = state

    def _commit(self, next_state: State) -> None:
        self.store.save(next_state)
        self.state = next_state

    def owned(self, key: str, how: str) -> None:
        self._commit(record_owned(self.state, key, how))

    def unowned(self, key: str, previous: str | None = None) -> None:
        self._commit(unown(self.state, key, previous))

    def previous_ownership(self, key: str) -> Ownership | None:
        """What was recorded for this key BEFORE this apply.

        A claim that has to be taken back needs the value that was there
        before it: the record goes back to what it was, not to nothing.
        """
        return self.state.owned.get(key)

    def previous_sudoers(self) -> tuple[str, FileIdentity | None] | None:
        """What was recorded for the sudoers file BEFORE this apply.

        The ownership and the identity of the file it is about — or None when
        there was no claim at all.
        """
        record = self.state.sudoers
        if record is None:
            return None
        return (record.ownership, record.identity)

    def record_sudoers(self, ownership: str, identity: FileIdentity | None) -> None:
        """The claim for the sudoers file, and the file it is about."""
        self._commit(record_sudoers(self.state, ownership, identity))

    def restore_sudoers(self, previous: tuple[str, FileIdentity | None] | None) -> None:
        """Put the claim for the sudoers file back the way it was."""
        self._commit(unown_sudoers(self.state, previous))

    def observe_member(self, subject: str, group: str, is_member: bool) -> None:
        self._commit(observe_member(self.state, subject, group, is_member))

    def passwd(self, code: str) -> None:
        self._commit(record_passwd(self.state, code))

    def linger(self, value: str) -> None:
        """Record the lingering the account had before the first apply."""
        self._commit(record_linger(self.state, value))

    def removed_group(self, group: str, gid: int | None, primary: bool) -> None:
        self._commit(record_removed_group(self.state, group, gid, primary))

    def target(self, path: str, kind: str, dump: str) -> None:
        self._commit(record_target(self.state, path, kind, dump))

    def restore_required(self, paths: Sequence[str]) -> None:
        """Mark the targets a rollback has to restore -- ONE write for all of them."""
        self._commit(record_restore_required(self.state, paths))

    def pending(self, resources: Sequence[Ownership]) -> None:
        """Record the intents of the phase that is about to run -- ONE write."""
        self._commit(record_pending(self.state, resources))

    def resolve_pending(
        self,
        facts: Mapping[str, Observation],
        *,
        finished: bool = False,
        write_partial: bool = False,
    ) -> RecoveryOutcome:
        """Settle the phase that did not finish.

        Returns what the settlement produced: the state it settled on, the
        notes the operator has to see, and the resources that stayed
        unresolved.

        THE SETTLEMENT IS WRITTEN ONLY WHEN IT IS COMPLETE, unless the
        caller asks for the partial one. A run that refuses has to change
        NOTHING — not the host, and not the journal — so the intents that
        could not be attributed stay as they are, and so do the ones that
        could: the next run settles them again, against the host.

        THE ROLLBACK ASKS FOR THE PARTIAL SETTLEMENT: the identity it
        confirmed against the host is what allows it to remove the resource,
        and that claim belongs in the journal.
        """
        outcome = resolve_pending(self.state, facts, finished=finished)
        if write_partial or not outcome.unresolved:
            self._commit(outcome.state)
        return outcome

    def retirement(self, record: RetirementRecord) -> None:
        """Record the retirement that is about to close the slot files."""
        self._commit(record_retirement(self.state, record))

    def clear_retirement(self) -> None:
        """The retirement is over: nothing of it is left to put back."""
        if self.state.retirement is None:
            return
        self._commit(clear_retirement(self.state))

    def mark_rolled_back(self) -> None:
        """Say that the rollback is over -- BEFORE the record is removed."""
        self._commit(record_rolled_back(self.state))

    def grants(self, records: Sequence[GrantRecord]) -> None:
        self._commit(record_grants(self.state, records))
