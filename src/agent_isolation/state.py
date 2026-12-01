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
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from .config import _absolute_utf8, require_storable
from .errors import AgentAccountError, describe_validation_error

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
    version: Literal[1] = 1
    # user | group | own-group | sudoers | heavy-pool | heavy-base -> created | adopted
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

    @field_validator("targets")
    @classmethod
    def _targets_are_absolute_and_storable(cls, targets: dict[str, TargetRecord]) -> dict[str, TargetRecord]:
        for key in targets:
            _absolute_utf8(Path(key))
        return targets

    def owns(self, key: str) -> bool:
        return self.owned.get(key) == "created"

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


def _next_state(
    state: State,
    *,
    owned: dict[str, str] | None = None,
    observed_members: dict[str, bool] | None = None,
    passwd: str | None = ...,  # type: ignore[assignment]
    removed_groups: list[RemovedGroup] | None = None,
    targets: dict[str, TargetRecord] | None = None,
    grants: list[GrantRecord] | None = None,
) -> State:
    return State(
        version=state.version,
        owned=_copy_owned(state.owned) if owned is None else _copy_owned(owned),
        observed_members=dict(state.observed_members) if observed_members is None else dict(observed_members),
        passwd=state.passwd if passwd is ... else passwd,  # type: ignore[arg-type]
        removed_groups=_copy_removed_groups(state.removed_groups) if removed_groups is None else _copy_removed_groups(removed_groups),
        targets=_copy_targets(state.targets) if targets is None else _copy_targets(targets),
        grants=_copy_grants(state.grants) if grants is None else _copy_grants(grants),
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
                if key in ("user", "group", "own-group", "sudoers") and len(f) >= 2:
                    state = record_owned(state, key, f[1])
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

    def observe_member(self, subject: str, group: str, is_member: bool) -> None:
        self._commit(observe_member(self.state, subject, group, is_member))

    def passwd(self, code: str) -> None:
        self._commit(record_passwd(self.state, code))

    def removed_group(self, group: str, gid: int | None, primary: bool) -> None:
        self._commit(record_removed_group(self.state, group, gid, primary))

    def target(self, path: str, kind: str, dump: str) -> None:
        self._commit(record_target(self.state, path, kind, dump))

    def grants(self, records: Sequence[GrantRecord]) -> None:
        self._commit(record_grants(self.state, records))
