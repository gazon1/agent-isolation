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


class State(_Model):
    version: Literal[1, 2, 3, 4] = 4
    # user | group | own-group | heavy-pool | heavy-base -> created | adopted
    # "sudoers" was here before version 2: it is MIGRATED into its own field,
    # and the key is only read to do that.
    #
    # "unresolved" is a claim this tool CANNOT PROVE: the resource is still
    # there and nobody could tell whether it is the one this tool made. It is
    # not ownership — `owns` says no — and it is not the absence of a claim
    # either: the record keeps the trail, and a destructive rollback may not
    # act on it until somebody looks at the host by hand.
    owned: dict[
        Literal["user", "group", "own-group", "sudoers", "heavy-pool", "heavy-base"],
        Literal["created", "adopted", "unresolved"],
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
    # The IDENTITY of the resources this tool claims it CREATED: the uid of
    # the account, the gid of the private group, the gid of the collaboration
    # group. The word "created" says WHO made a resource; the number says
    # WHICH one, and a rollback that removes a resource by NAME alone will
    # remove whatever holds the name by then.
    #
    # The numbers are RESERVED before the resource is created, so they are
    # written before the playbook runs — a kill between the reservation and
    # the creation still leaves a record that says which account this tool
    # was making.
    #
    # A record that carries NO identity is a record from before this field
    # existed, and it is MIGRATED without one: inventing a number would be a
    # lie about a host nobody looked at. A rollback that finds no identity
    # keeps the resource — it cannot confirm the resource is this tool's.
    identities: dict[Literal["user", "group", "own-group"], int] = {}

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
            # The identity of the created resources arrived with version 4.
            # A record from before carries none, and none is invented here.
            # shortcut: a migrated record has no identity, so a rollback keeps
            # the resource it cannot confirm — upgrade when the host is applied
            # again, and the apply writes the identity it reserved.
            migrated["version"] = 4
            migrated["identities"] = {}
        return migrated

    @field_validator("targets")
    @classmethod
    def _targets_are_absolute_and_storable(cls, targets: dict[str, TargetRecord]) -> dict[str, TargetRecord]:
        for key in targets:
            _absolute_utf8(Path(key))
        return targets

    def owns(self, key: str) -> bool:
        if key == "sudoers":
            return self.sudoers is not None and self.sudoers.ownership == "created"
        return self.owned.get(key) == "created"

    def identity_of(self, key: str) -> int | None:
        """The uid or gid this tool gave the resource — or None when it was
        never recorded.

        None is not a wildcard: a resource whose identity is not recorded
        cannot be confirmed as this tool's, and a rollback that cannot
        confirm it keeps it.
        """
        return self.identities.get(key)  # type: ignore[arg-type]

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


class UndoRequest(_Model):
    """What the undo of a FAILED phase is given.

    The INTENT is the state the host WOULD have had if the phase had never run:
    what the phase meant to create, and the baseline it found. It is NOT the
    journal — the journal holds the baseline of the FIRST apply, and a later
    apply runs against a host the first one already changed.

    The identities are what the phase was TOLD to create, and they are the
    answer to "is this really the thing the phase made?": the uid of the
    account, the gid of its private group, and the gid of the collaboration
    group. They are RESERVED before the phase runs and the playbook creates
    the resources WITH them, so they are an intent and not a reading of
    whatever the host holds after the failure. A resource whose identity is
    not the one the phase was told to create is NOT removed — it may belong
    to somebody else by now, and the undo says so instead of guessing.

    The private state directories are the ones that did NOT exist before the
    phase: those are the ones the phase created, and the only ones the undo
    removes. A directory that was there before is the host's, or the account's
    own from an earlier run, and it stays.
    """

    intent: State
    #: The uid the phase was told to give the account it creates.
    account_uid: int | None = None
    #: The gid the phase was told to give the private group it creates.
    own_group_gid: int | None = None
    #: The gid the phase was told to give the collaboration group it creates.
    #: It is RESERVED before the phase runs, and the playbook creates the group
    #: WITH it: a gid read AFTER the failure is the gid of whatever holds the
    #: name by then, and that is not a proof of anything.
    group_gid: int | None = None
    #: The home did not exist before the phase: the phase creates it, and the
    #: compensation may remove it. A home that was already there belongs to
    #: somebody else — the apply refuses such a host — so the compensation
    #: never takes one away.
    created_home: bool = False
    #: The LINGERING the account had BEFORE this phase: "yes", "no", or
    #: "unknown" — a state that could not be read.
    #:
    #: It is the baseline the compensation restores, and it is the reason the
    #: baseline is carried at all: an account that was ALREADY lingering must
    #: keep lingering, and one that was not must get its lingering turned off
    #: again. "unknown" is NOT "no" — a state nobody could read is not a state
    #: this tool may change — so a request that does not say leaves the
    #: lingering alone.
    linger: Literal["yes", "no", "unknown"] = "unknown"
    #: The private state directories the phase created, inside the agent's home.
    created_private_dirs: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# pure transitions — the next state, never the same one changed in place
# ---------------------------------------------------------------------------


def _copy_owned(
    owned: dict[str, str],
) -> dict[
    Literal["user", "group", "own-group", "sudoers", "heavy-pool", "heavy-base"],
    Literal["created", "adopted", "unresolved"],
]:
    return dict(owned)


def _copy_targets(targets: dict[str, TargetRecord]) -> dict[str, TargetRecord]:
    return {k: v.model_copy(deep=True) for k, v in targets.items()}


def _copy_removed_groups(groups: list[RemovedGroup]) -> list[RemovedGroup]:
    return [g.model_copy(deep=True) for g in groups]


def _copy_grants(grants: list[GrantRecord]) -> list[GrantRecord]:
    return [g.model_copy(deep=True) for g in grants]


def _next_state(
    state: State,
    *,
    owned: dict[str, str] | None = None,
    identities: dict[str, int] | None = None,
    observed_members: dict[str, bool] | None = None,
    passwd: str | None = ...,  # type: ignore[assignment]
    removed_groups: list[RemovedGroup] | None = None,
    targets: dict[str, TargetRecord] | None = None,
    grants: list[GrantRecord] | None = None,
    sudoers: SudoersRecord | None = ...,  # type: ignore[assignment]
    linger: Literal["yes", "no", "unknown"] | None = ...,  # type: ignore[assignment]
) -> State:
    return State(
        version=state.version,
        owned=_copy_owned(state.owned) if owned is None else _copy_owned(owned),
        identities=dict(state.identities) if identities is None else dict(identities),
        observed_members=dict(state.observed_members) if observed_members is None else dict(observed_members),
        passwd=state.passwd if passwd is ... else passwd,  # type: ignore[arg-type]
        removed_groups=_copy_removed_groups(state.removed_groups) if removed_groups is None else _copy_removed_groups(removed_groups),
        targets=_copy_targets(state.targets) if targets is None else _copy_targets(targets),
        grants=_copy_grants(state.grants) if grants is None else _copy_grants(grants),
        sudoers=state.sudoers if sudoers is ... else sudoers,  # type: ignore[arg-type]
        linger=state.linger if linger is ... else linger,  # type: ignore[arg-type]
    )


def record_owned(state: State, key: str, how: str) -> State:
    """Record that this script created or adopted a resource.

    "created" is sticky and everything else is first-write-wins: a second apply
    over an account this script made sees it as "already there", and recording
    that would make rollback keep what it created.

    "unresolved" is the one that OVERWRITES: it is the doubt, and a doubt
    about a claim replaces the claim — a resource nobody could confirm is
    this tool's may not be left with a claim that says it is.
    """
    owned = _copy_owned(state.owned)
    if how == "created":
        owned[key] = "created"
    elif how == "unresolved":
        owned[key] = "unresolved"
    else:
        owned.setdefault(key, how)
    return _next_state(state, owned=owned)


def record_identity(state: State, key: str, value: int | None) -> State:
    """The uid or gid this tool gave the resource it claims to have created.

    The number is RESERVED before the resource is created, so it is written
    before the playbook runs: it is the answer to "which account is this?" for
    every later operation, and a later operation that finds no answer keeps
    the resource instead of removing whatever holds the name by then.

    A number nobody reserved is not written: an absent identity is the honest
    answer, and it is not a wildcard.
    """
    if value is None:
        return _next_state(state)
    identities = dict(state.identities)
    identities[key] = value  # type: ignore[assignment]
    return _next_state(state, identities=identities)


def unown(state: State, key: str, previous: str | None = None) -> State:
    """Take back a claim that turned out to be untrue.

    A claim that is not true is WORSE than no claim: `rollback` believes it and
    acts on it. The entry is removed — or put back the way it was before this
    claim, so a sticky record of an earlier apply survives.

    The IDENTITY goes with the claim it belongs to: a number that says "this
    is the account this tool made" is meaningless without the claim, and a
    claim that is not there must not leave a number behind that a later
    operation could mistake for a proof.
    """
    owned = _copy_owned(state.owned)
    identities = dict(state.identities)
    if previous is None:
        owned.pop(key, None)
        identities.pop(key, None)
    else:
        owned[key] = previous
    return _next_state(state, owned=owned, identities=identities)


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
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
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
        self.directory.mkdir(parents=True, exist_ok=True)
        os.chmod(self.directory, 0o755)
        atomic_write(self.path, state.to_json())

    @staticmethod
    def dump_name(target: str) -> str:
        return hashlib.sha256(os.fsencode(target)).hexdigest() + ".acl"

    def write_dump(self, target: str, text: str) -> str:
        name = self.dump_name(target)
        self.acl_dir.mkdir(parents=True, exist_ok=True)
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

    def identity_of(self, key: str) -> int | None:
        """The uid or gid this tool gave the resource it claims to own.

        None when no number was reserved for it: an absent identity is the
        honest answer, and it is not a wildcard — a resource whose identity
        is not recorded cannot be confirmed as this tool's.
        """
        return self.state.identity_of(key)

    def identity(self, key: str, value: int) -> None:
        """The uid or gid this tool gave the resource it claims to own."""
        self._commit(record_identity(self.state, key, value))

    def unresolved(self, key: str) -> None:
        """The claim is kept, but it is NOT a proven claim.

        It is what a compensation that could not read the host leaves
        behind: the resource may well be this tool's, and nobody may remove
        it until somebody has looked at the host by hand.
        """
        self._commit(record_owned(self.state, key, "unresolved"))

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
