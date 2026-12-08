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
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator, model_validator

from .claims import CLAIM_KEYS, ClaimKey
from .config import _absolute_utf8, require_storable
from .durability import make_a_durable_directory, sync_the_directory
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
    # Whether the ACLs of this path are OURS to put back. A snapshot is taken
    # before ANY write, so it exists even for an apply that never reached the
    # phase that writes the ACLs — and a rollback that restored it would put
    # back the state of a tree an administrator changed in the meantime. So
    # the OBLIGATION is a thing of its own, and it is recorded BEFORE the
    # phase that writes the ACLs starts.
    restore_required: bool = False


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


class PendingClaim(_Model):
    """A resource this apply was ABOUT to create, and the fact that proves it is ours.

    A pending claim is NOT a claim. `rollback` does not believe it: it confirms
    it against the host first, and acts only on the resource the host agrees is
    this tool's.

    It exists because a kill cannot be survived. The account would be on the
    host and the journal would know nothing about it, and the rollback that
    follows would have nothing to undo. And it carries the FACT that tells our
    resource from somebody else's — the uid the account was reserved with, the
    gid of the private group — so a rollback removes only what this tool made.
    """

    #: What is about to be created. The keys are the ones this tool knows how
    #: to PROVE: a key outside them is not a claim about anything.
    key: ClaimKey
    #: How the host is asked whether the resource is ours: the uid or the gid
    #: this apply reserved, or the identity of the object it created.
    fact: str = ""


class RetiredSlot(_Model):
    """A slot file this apply CLOSED, and the mode it had before.

    The retirement is a change of the host: the slot file is closed to new
    participants until the playbook removes it. A journal that does not name it
    cannot explain a closed slot file it did not close, and a rollback that
    does not know the mode cannot put it back.
    """

    path: str
    mode: int
    #: The identity of the file that was closed: the device and the inode it
    #: carried. The mode goes back onto THAT file, and not onto whatever a
    #: path may point at by then.
    #:
    #: THE IDENTITY ALONE IS NOT A PROOF, and the MARKER is. A filesystem
    #: hands an inode number out again once the file that had it is gone,
    #: so a file that was deleted and a file that took its place may carry
    #: the same identity: the identity says which file is there now, and
    #: not which file was closed. The MARKER is the proof: it is the name
    #: of a PIN — a hard link to the closed file, kept in a directory only
    #: root may write in. The link holds the inode alive, so the inode
    #: cannot be recycled, and the rollback compares the file at the path
    #: with the pin.
    #:
    #: A record written before this fact comes forward WITHOUT it: such a
    #: record names a path and a number, and it is not a proof of anything.
    #: The rollback keeps the record, changes no mode, and tells the
    #: operator.
    device: int | None = None
    inode: int | None = None
    #: The marker of the closed file: the name of the pin that holds its
    #: inode. None when no pin was made — a record written before this tool
    #: kept pins, or a retirement that could not make one.
    marker: str | None = None
    #: The identity of the DIRECTORY the slot was closed in -- the pool.
    #: The pool is the directory the record belongs to, and a directory that
    #: took its place is not the pool: the file the record named may be there,
    #: under another name, in the directory the pool was moved to. So the
    #: rollback PROVES the directory with this identity, and not by what it
    #: happens to hold -- an unrelated directory that holds a file with a
    #: slot's name is not the pool either.
    #:
    #: A record written before this fact comes forward WITHOUT it: the
    #: identity of the pool was never recorded, and a rollback that guessed
    #: it would take back a record of a file that may still be there.
    pool_device: int | None = None
    pool_inode: int | None = None

    @field_validator("path")
    @classmethod
    def _path_is_absolute_and_storable(cls, path: str) -> str:
        # A RECORD THAT NAMES A PATH THAT IS NOT A PATH IS REFUSED. The
        # rollback walks the path the record names, and it does it as root:
        # a relative path or a path that cannot be recorded exactly is not a
        # path the journal may name, and it is refused where it is read --
        # the same rule the grant records follow.
        _absolute_utf8(Path(path))
        require_storable(path)
        return path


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


class State(_Model):
    version: Literal[1, 2, 3, 4, 5, 6, 7] = 7
    # user | group | own-group | heavy-pool | heavy-base -> created | adopted
    # "sudoers" was here before version 2: it is MIGRATED into its own field,
    # and the key is only read to do that.
    owned: dict[
        Literal["user", "group", "own-group", "sudoers", "heavy-pool", "heavy-base"],
        Literal["created", "adopted"],
    ] = {}
    # "subject:group" -> was the subject a member BEFORE the first apply
    observed_members: dict[str, bool] = {}
    passwd: str | None = None  # `passwd -S` state before the first lock: P | L | NP
    removed_groups: list[RemovedGroup] = []
    targets: dict[str, TargetRecord] = {}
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
    # What this apply was ABOUT to create, and the fact that tells our resource
    # from somebody else's. A PENDING claim is not a claim: `rollback` confirms
    # it against the host before it acts on it. It is what a failed apply leaves
    # behind — a resource on the host and a journal that says what it was.
    pending: dict[str, PendingClaim] = {}
    # The slot files this apply CLOSED, and the mode each had before. The
    # retirement is a change of the host, and a journal that does not name it
    # cannot explain a closed slot file.
    retired: list[RetiredSlot] = []
    # The PROOF that a resource this apply CREATED is ours: the uid, the gid
    # or the identity it was created with. It is what the rollback checks the
    # host against before it removes anything — a name can be taken over by
    # somebody else, and a number this apply reserved cannot.
    #
    # A record written before the proofs comes forward WITHOUT one, and the
    # journal's own word is the proof it always was.
    proofs: dict[str, str] = {}
    # The HOME did not exist before this apply: the apply creates it, and the
    # rollback may take it back ON ITS OWN when the account it belongs to
    # stays. A home that was already there belongs to somebody else, and a
    # rollback that takes it away takes away data this tool never made.
    #
    # A record written before this fact comes forward WITHOUT it: "this
    # apply created the home" is not something an old record says, and a
    # rollback that guessed it would take away a home that was there before.
    created_home: bool = False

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
        if version in (1, 2, 3):
            # A record written before the pending claims and the retired slots
            # comes forward with NEITHER: no pending claim was ever written for
            # it, and no slot file was ever closed by it.
            migrated["version"] = 4
            migrated["pending"] = {}
            migrated["retired"] = []
        if version in (1, 2, 3, 4):
            # A record written before the RESTORE OBLIGATION comes forward with
            # the obligation it always had: every rollback restored the
            # snapshot of every target, and a rollback that stopped doing
            # that would leave the ACLs of an earlier apply behind.
            migrated["version"] = 5
            targets = migrated.get("targets")
            if isinstance(targets, dict):
                migrated["targets"] = {
                    path: {**record, "restore_required": True} if isinstance(record, dict) else record
                    for path, record in targets.items()
                }
        if version in (1, 2, 3, 4, 5):
            # A record written before the home was tracked comes forward
            # WITHOUT the fact: "this apply created the home" is not
            # something an old record says, and the honest answer for it is
            # "no" — the home was there before, so it is not ours to remove.
            # shortcut: a migrated record has no fact about the home, so a
            # rollback keeps a home it cannot prove this apply created.
            migrated["version"] = 6
            migrated["created_home"] = False
        if version in (1, 2, 3, 4, 5, 6):
            # A record written before the POOL'S IDENTITY was tracked comes
            # forward WITHOUT it: the identity of the directory the slot was
            # closed in was never recorded, and such a directory cannot be
            # proved now -- so the record of the slot is kept, and the
            # operator settles it by hand.
            migrated["version"] = 7
        return migrated

    @field_validator("targets")
    @classmethod
    def _targets_are_absolute_and_storable(cls, targets: dict[str, TargetRecord]) -> dict[str, TargetRecord]:
        for key in targets:
            _absolute_utf8(Path(key))
        return targets

    @property
    def empty(self) -> bool:
        """Whether this record says anything at all.

        A run that recorded nothing must not leave a journal behind: a refused
        host is untouched, and an empty state file is a change of the host.
        """
        return not (
            self.owned
            or self.observed_members
            or self.removed_groups
            or self.targets
            or self.grants
            or self.sudoers
            or self.pending
            or self.retired
            or self.passwd is not None
            or self.linger is not None
            or self.created_home
        )

    def owns(self, key: str) -> bool:
        if key == "sudoers":
            return self.sudoers is not None and self.sudoers.ownership == "created"
        return self.owned.get(key) == "created"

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


def _copy_owned(
    owned: dict[str, str],
) -> dict[
    Literal["user", "group", "own-group", "sudoers", "heavy-pool", "heavy-base"],
    Literal["created", "adopted"],
]:
    return dict(owned)


def _copy_targets(targets: dict[str, TargetRecord]) -> dict[str, TargetRecord]:
    return {k: v.model_copy(deep=True) for k, v in targets.items()}


def _copy_removed_groups(groups: list[RemovedGroup]) -> list[RemovedGroup]:
    return [g.model_copy(deep=True) for g in groups]


def _copy_grants(grants: list[GrantRecord]) -> list[GrantRecord]:
    return [g.model_copy(deep=True) for g in grants]


def _copy_pending(pending: dict[str, PendingClaim]) -> dict[str, PendingClaim]:
    return {k: v.model_copy(deep=True) for k, v in pending.items()}


def _copy_retired(retired: list[RetiredSlot]) -> list[RetiredSlot]:
    return [r.model_copy(deep=True) for r in retired]


def _copy_proofs(proofs: dict[str, str]) -> dict[str, str]:
    return dict(proofs)


def _next_state(
    state: State,
    *,
    owned: dict[str, str] | None = None,
    observed_members: dict[str, bool] | None = None,
    passwd: str | None = ...,  # type: ignore[assignment]
    removed_groups: list[RemovedGroup] | None = None,
    targets: dict[str, TargetRecord] | None = None,
    grants: list[GrantRecord] | None = None,
    sudoers: SudoersRecord | None = ...,  # type: ignore[assignment]
    linger: Literal["yes", "no", "unknown"] | None = ...,  # type: ignore[assignment]
    pending: dict[str, PendingClaim] | None = None,
    retired: list[RetiredSlot] | None = None,
    proofs: dict[str, str] | None = None,
    created_home: bool | None = None,
) -> State:
    return State(
        version=state.version,
        owned=_copy_owned(state.owned) if owned is None else _copy_owned(owned),
        observed_members=dict(state.observed_members) if observed_members is None else dict(observed_members),
        passwd=state.passwd if passwd is ... else passwd,  # type: ignore[arg-type]
        removed_groups=_copy_removed_groups(state.removed_groups) if removed_groups is None else _copy_removed_groups(removed_groups),
        targets=_copy_targets(state.targets) if targets is None else _copy_targets(targets),
        grants=_copy_grants(state.grants) if grants is None else _copy_grants(grants),
        sudoers=state.sudoers if sudoers is ... else sudoers,  # type: ignore[arg-type]
        linger=state.linger if linger is ... else linger,  # type: ignore[arg-type]
        pending=_copy_pending(state.pending) if pending is None else _copy_pending(pending),
        retired=_copy_retired(state.retired) if retired is None else _copy_retired(retired),
        proofs=_copy_proofs(state.proofs) if proofs is None else _copy_proofs(proofs),
        created_home=state.created_home if created_home is None else created_home,
    )


def record_owned(state: State, key: str, how: str) -> State:
    """Record that this script created or adopted a resource.

    "created" is sticky and everything else is first-write-wins: a second apply
    over an account this script made sees it as "already there", and recording
    that would make rollback keep what it created.
    """
    owned = _copy_owned(state.owned)
    if how == "created":
        owned[key] = "created"
    else:
        owned.setdefault(key, how)
    return _next_state(state, owned=owned)


def record_created_home(state: State, created: bool) -> State:
    """Record that the home did NOT exist before this apply.

    FIRST-WRITE-WINS, like every other fact here: the home is a fact about
    the host BEFORE the first apply, and a later apply finds the home this
    tool made — which is its own doing, not the state the host was in.

    A home that was already there is recorded as NOT created: it belongs to
    somebody else, and a rollback that took it away would take away data
    this tool never made.
    """
    if state.created_home or not created:
        return _next_state(state)
    return _next_state(state, created_home=True)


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
        owned[key] = previous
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


def record_pending(state: State, key: str, fact: str) -> State:
    """Record what this apply is ABOUT to create, before the stage that makes it.

    It is a pending claim and not a claim: `rollback` does not believe it until
    the host confirms it. What it is FOR is the kill: a playbook that created
    the account and never returned leaves the account on the host, and a
    journal that knows nothing about it is a journal a rollback cannot act on.
    """
    if key not in CLAIM_KEYS:
        raise AgentAccountError(f"unknown pending claim: {key}")
    pending = _copy_pending(state.pending)
    pending[key] = PendingClaim(key=key, fact=fact)
    return _next_state(state, pending=pending)


def record_proof(state: State, key: str, fact: str) -> State:
    """Record the PROOF that a resource this apply created is ours.

    FIRST-WRITE-WINS, like every other fact here: the proof is what the FIRST
    apply reserved, and a later apply must not overwrite it with what it
    finds. A proof that changes is a proof that says something else, and the
    rollback would then remove a resource it cannot show to be ours.
    """
    if not fact or key in state.proofs:
        return _next_state(state)
    proofs = _copy_proofs(state.proofs)
    proofs[key] = fact
    return _next_state(state, proofs=proofs)


def unpending(state: State, key: str) -> State:
    """Take back a pending claim: the resource is not on the host after all."""
    if key not in state.pending:
        return _next_state(state)
    pending = _copy_pending(state.pending)
    pending.pop(key, None)
    return _next_state(state, pending=pending)


def record_retired(
    state: State,
    path: str,
    mode: int,
    device: int | None = None,
    inode: int | None = None,
    pool_device: int | None = None,
    pool_inode: int | None = None,
    marker: str | None = None,
) -> tuple[State, bool]:
    """Record a slot file this apply closed, and the mode it had before.

    FIRST-WRITE-WINS: the first mode recorded for a path is the mode the slot
    had before this tool ever closed it, and a later apply that finds the file
    already closed must not overwrite it with the mode it closed it with.

    The answer says whether the record was NEW. A compensation that takes a
    record back takes back only what THIS run wrote: a record of an earlier
    apply is the recovery record of that apply, and dropping it would leave a
    closed slot file that nobody may open and nobody explains.
    """
    if any(slot.path == path for slot in state.retired):
        return _next_state(state), False
    retired = _copy_retired(state.retired)
    retired.append(
        RetiredSlot(
            path=path,
            mode=mode,
            device=device,
            inode=inode,
            marker=marker,
            pool_device=pool_device,
            pool_inode=pool_inode,
        )
    )
    return _next_state(state, retired=retired), True


def require_restore(state: State, paths: Sequence[str]) -> State:
    """Record that the ACLs of these paths are OURS to put back.

    The OBLIGATION and the SNAPSHOT are two things: the snapshot is taken
    before any write, and the obligation is recorded before the phase that
    writes the ACLs starts. A rollback restores a snapshot only where the
    obligation says so — a snapshot without an obligation is the state of a
    tree an administrator changed in the meantime, and putting it back would
    take their change away.
    """
    targets = _copy_targets(state.targets)
    for path in paths:
        record = targets.get(path)
        if record is None:
            continue
        targets[path] = record.model_copy(update={"restore_required": True})
    return _next_state(state, targets=targets)


def unretired(state: State, path: str) -> State:
    """Forget a slot file: the playbook removed it, so there is nothing to put back."""
    retired = [slot for slot in state.retired if slot.path != path]
    return _next_state(state, retired=retired)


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


def atomic_write(path: Path, text: str, mode: int = 0o644) -> None:
    """Write a file so that neither a kill nor a power loss can leave half of it.

    The file is written under a name of its own, the bytes are flushed, and
    only then does it take the name it was asked for: a reader sees the old
    file or the new one, never a mix.

    THE ORDER IS THE DURABILITY, and it has two parts. The MODE goes on
    BEFORE the last flush, so the file that survives a power loss is the
    file this tool meant to write — bytes and mode together. And the
    DIRECTORY is synced after the rename: the name of the file lives in the
    directory, and a directory that was not synced does not know about a file
    that was put into it.
    """
    # The directory the file goes into is created FIRST, and its name is made
    # durable: a file in a directory the machine forgot is a file that is gone.
    make_a_durable_directory(path.parent)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as handle:
            handle.write(text)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        sync_the_directory(path.parent)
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
        return State()

    def save(self, state: State) -> None:
        if self.dry_run:
            return
        make_a_durable_directory(self.directory)
        os.chmod(self.directory, 0o755)
        atomic_write(self.path, state.to_json())

    @staticmethod
    def dump_name(target: str) -> str:
        return hashlib.sha256(os.fsencode(target)).hexdigest() + ".acl"

    def write_dump(self, target: str, text: str) -> str:
        name = self.dump_name(target)
        # The ACL directory is an ENTRY in the state directory, and the journal
        # names the snapshots inside it: an entry that was not synced is a
        # journal that points at a directory the machine forgot.
        make_a_durable_directory(self.acl_dir)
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
        # The state directory is an ENTRY in its parent, and an entry that was
        # not synced does not survive a power loss: the journal inside it would
        # sit in a directory the machine forgot. The creation is therefore
        # durable — and a directory that is already there costs nothing.
        make_a_durable_directory(self.directory)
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

    def destroy(self) -> None:
        """Remove everything this store wrote. Nothing else in the directory."""

        def remove() -> None:
            for name in ("state.json", "state", "targets", "lock"):
                (self.directory / name).unlink(missing_ok=True)
            shutil.rmtree(self.acl_dir, ignore_errors=True)
            with contextlib.suppress(OSError):
                self.directory.rmdir()

        if self.dry_run:
            print(f"# rm --force --recursive {self.directory}/{{state.json,state,targets,lock,acl}}")
        else:
            remove()

    def _load_legacy(self) -> State:
        """Read what the fish version wrote (`state`, `targets`, `acl/<escaped>.acl`)."""
        state = State()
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

    def previous_ownership(self, key: str) -> str | None:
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

    def grants(self, records: Sequence[GrantRecord]) -> None:
        self._commit(record_grants(self.state, records))

    def pending(self, key: str, fact: str = "") -> None:
        """Record what this apply is about to create, before it creates it."""
        self._commit(record_pending(self.state, key, fact))

    def unpending(self, key: str) -> None:
        """Take back a pending claim: the resource is not on the host."""
        self._commit(unpending(self.state, key))

    def retired(
        self,
        path: str,
        mode: int,
        device: int | None = None,
        inode: int | None = None,
        pool_device: int | None = None,
        pool_inode: int | None = None,
        marker: str | None = None,
    ) -> bool:
        """Record a slot file this apply closed, and the mode it had before.

        Returns whether the record was NEW, so a compensation takes back only
        what this run wrote.
        """
        next_state, is_new = record_retired(
            self.state, path, mode, device, inode, pool_device, pool_inode, marker
        )
        self._commit(next_state)
        return is_new

    def proof(self, key: str, fact: str) -> None:
        """Record the proof that a resource this apply created is ours."""
        self._commit(record_proof(self.state, key, fact))

    def created_home(self, created: bool) -> None:
        """Record that the home did not exist before this apply."""
        self._commit(record_created_home(self.state, created))

    def require_restore(self, paths: Sequence[str]) -> None:
        """Record that the ACLs of these paths are ours to put back."""
        self._commit(require_restore(self.state, paths))

    def unretired(self, path: str) -> None:
        """Forget a slot file the playbook removed."""
        self._commit(unretired(self.state, path))
