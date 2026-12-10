"""The durable invocation registry: invocation id -> session id.

THE CRASH WINDOW, in the order it happens: the launcher mints a session id
and the admission step publishes it on stderr; the host reads it and writes
it to its own ledger. Between "published" and "written" the coordinator may
die — and a session whose id was never written down is a running tree nobody
can name.

So the launcher records the mapping DURABLY before it hands the process over:
an invocation id the host chose -> the session id the launcher minted. After
a restart the host asks for the session of its invocation and gets the
answer from this registry, not from the line it missed.

The record is written by the developer (the launcher runs as the developer
before the transition). It is one small JSON file per invocation, in a
directory the developer owns. The scope does not survive a reboot, and the
registry does not need to either — the crash window is a coordinator restart,
not a machine reboot.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from .durability import sync_the_directory
from .errors import AgentAccountError
from .session_id import is_session_id

#: Schema version of a registry record. Bumped when the record shape changes.
RECORD_VERSION = 1

#: Environment variable that overrides the registry directory (tests / operators).
REGISTRY_DIR_ENV = "AGENT_ISOLATION_INVOCATIONS_DIR"

#: Invocation ids are protocol names, not filenames. Keep them boring and safe.
INVOCATION_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


def registry_dir() -> Path:
    """Where invocation records live.

    Default: $XDG_RUNTIME_DIR/agent-isolation/invocations (XDG_RUNTIME_DIR must
    exist, be owned by this uid, and have 0700 perms). Override:
    AGENT_ISOLATION_INVOCATIONS_DIR must be an absolute path to a safe per-user
    directory. No /tmp fallback.
    """
    override = os.environ.get(REGISTRY_DIR_ENV)
    if override:
        path = Path(override)
        if not path.is_absolute():
            raise AgentAccountError(f"{REGISTRY_DIR_ENV} must be an absolute path")
        return path
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if not runtime:
        raise AgentAccountError(
            f"invocation registry needs $XDG_RUNTIME_DIR (or set {REGISTRY_DIR_ENV} to a safe per-user directory)"
        )
    runtime_path = Path(runtime)
    _check_owner_private_dir(runtime_path, label="XDG_RUNTIME_DIR")
    return runtime_path / "agent-isolation" / "invocations"


@dataclass(frozen=True)
class InvocationRecord:
    invocation_id: str
    session_id: str
    agent_user: str
    created_at: float

    def as_dict(self) -> dict[str, object]:
        return {
            "version": RECORD_VERSION,
            "invocation_id": self.invocation_id,
            "session_id": self.session_id,
            "agent_user": self.agent_user,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: object) -> InvocationRecord:
        if not isinstance(data, dict):
            raise AgentAccountError("invocation record is not a JSON object")
        version = data.get("version")
        if version != RECORD_VERSION:
            raise AgentAccountError(
                f"invocation record version {version!r} is not supported (expected {RECORD_VERSION})"
            )
        invocation_id = data.get("invocation_id")
        session_id = data.get("session_id")
        agent_user = data.get("agent_user")
        created_at = data.get("created_at")
        if not isinstance(invocation_id, str):
            raise AgentAccountError("invocation record is missing invocation_id")
        invocation_id = validate_invocation_id(invocation_id)
        if not isinstance(session_id, str) or not is_session_id(session_id):
            raise AgentAccountError("invocation record carries an invalid session_id")
        if not isinstance(agent_user, str) or not agent_user:
            raise AgentAccountError("invocation record is missing agent_user")
        if not isinstance(created_at, (int, float)):
            raise AgentAccountError("invocation record is missing created_at")
        return cls(
            invocation_id=invocation_id,
            session_id=session_id,
            agent_user=agent_user,
            created_at=float(created_at),
        )


def validate_invocation_id(invocation_id: object) -> str:
    """Validate an invocation id before it becomes a filename or stderr text."""
    if not isinstance(invocation_id, str) or not INVOCATION_ID_RE.fullmatch(invocation_id):
        raise AgentAccountError(
            "invocation id must match [A-Za-z0-9][A-Za-z0-9._-]{0,127}"
        )
    return invocation_id


def _record_path(directory: Path, invocation_id: str) -> Path:
    invocation_id = validate_invocation_id(invocation_id)
    return directory / f"{invocation_id}.json"


def _fs_error(action: str, path: Path, error: OSError) -> AgentAccountError:
    return AgentAccountError(f"cannot {action} {path}: {error}")




def _reject_symlink_components(path: Path) -> None:
    cur = Path(path.anchor)
    for part in path.parts[1:]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        except OSError as error:
            raise _fs_error("stat invocation registry path", cur, error) from error
        if stat.S_ISLNK(st.st_mode):
            raise AgentAccountError(f"invocation registry path component is a symlink: {cur}")
        if cur != path:
            _check_existing_dir_component(cur)
            if st.st_mode & 0o022:
                # Allow sticky system temp roots like /tmp (root-owned, sticky),
                # but not arbitrary group/world-writable dirs.
                sticky_root_tmp = (st.st_uid == 0 and (st.st_mode & stat.S_ISVTX))
                if not sticky_root_tmp:
                    raise AgentAccountError(
                        f"invocation registry path component {cur} has unsafe permissions {oct(stat.S_IMODE(st.st_mode))}"
                    )


def _check_existing_dir_component(path: Path) -> None:
    """Existing parent components must not be symlinks or unsafe."""
    try:
        st = os.lstat(path)
    except OSError as error:
        raise _fs_error("stat invocation registry path", path, error) from error
    if stat.S_ISLNK(st.st_mode):
        raise AgentAccountError(f"invocation registry path component is a symlink: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise AgentAccountError(f"invocation registry path component is not a directory: {path}")
    if st.st_uid != os.geteuid() and st.st_uid != 0:
        raise AgentAccountError(
            f"invocation registry path component {path} is owned by uid {st.st_uid}, not uid {os.geteuid()} or root"
        )



def _check_owner_private_dir(path: Path, *, label: str) -> None:
    try:
        st = os.lstat(path)
    except OSError as error:
        raise _fs_error(f"stat {label}", path, error) from error
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise AgentAccountError(f"{label} {path} is not a directory")
    if st.st_uid != os.geteuid():
        raise AgentAccountError(f"{label} {path} is owned by uid {st.st_uid}, not uid {os.geteuid()}")
    mode = stat.S_IMODE(st.st_mode)
    if mode != 0o700:
        raise AgentAccountError(f"{label} {path} has unsafe permissions {oct(mode)} (expected 0o700)")


def ensure_registry_dir(path: Path, *, create: bool) -> Path:
    """Validate (and optionally create) the registry directory safely.

    The final directory must be a real directory owned by this uid with mode
    0700. Existing components must not be symlinks. Missing components may be
    created as 0700 only when `create` is True.

    Parent directories are fsynced for every component on the registry path
    (not only components created in this call): a previous call may have
    created a component but crashed before its name was durable.
    """
    raw = Path(path)
    if not raw.is_absolute():
        raise AgentAccountError(f"invocation registry directory must be an absolute path: {path!s}")
    path = Path(os.path.abspath(str(raw)))
    _reject_symlink_components(path)

    if not (path.exists() or path.is_symlink()) and not create:
        raise AgentAccountError(f"invocation registry directory does not exist: {path}")

    cur = Path(path.anchor)
    for part in path.parts[1:]:
        parent = cur
        cur = cur / part
        if cur.is_symlink():
            raise AgentAccountError(f"invocation registry path component is a symlink: {cur}")
        if not cur.exists():
            if not create:
                raise AgentAccountError(f"invocation registry directory does not exist: {path}")
            try:
                os.mkdir(cur, 0o700)
                created = True
            except FileExistsError:
                created = False
            except OSError as error:
                raise _fs_error("create invocation registry directory", cur, error) from error
        else:
            created = False
        # Verify before making the name durable.
        if cur == path:
            _check_owner_private_dir(cur, label="invocation registry directory")
            cst = os.lstat(cur)
        elif created:
            _check_owner_private_dir(cur, label="invocation registry path component")
            cst = os.lstat(cur)
        else:
            _check_existing_dir_component(cur)
            cst = os.lstat(cur)
        # Fsync the parent when this create call changed its contents (mkdir),
        # regardless of owner: root-owned sticky parents like /tmp are
        # permitted for an override and their directory entry must be durable.
        # Also fsync on create when the child is euid-owned (retry hole): a
        # previous create may have mkdir'd this child then failed before
        # fsyncing the parent, even if the parent is root-owned.
        # Lookup (create=False) must not be blocked by a durability fsync.
        must_sync = create and (created or cst.st_uid == os.geteuid())
        if must_sync:
            try:
                sync_the_directory(parent)
            except OSError as error:
                raise _fs_error("sync invocation registry parent", parent, error) from error

    _check_owner_private_dir(path, label="invocation registry directory")
    return path


def _fsync_directory(directory: Path, *, invocation_id: str, path: Path) -> None:
    try:
        sync_the_directory(directory)
    except OSError as error:
        raise AgentAccountError(
            f"invocation {invocation_id!r} was recorded at {path} but directory fsync failed: {error}; "
            "use `agent-account invocation` to confirm before retrying"
        ) from error


def record_invocation(
    directory: Path, *, invocation_id: str, session_id: str, agent_user: str
) -> InvocationRecord:
    """Persist the mapping before the session starts.

    Atomic write: a reader never sees a half-written record. The record is
    fsynced so a coordinator crash after this returns finds it on disk.

    The record is created EXCLUSIVELY: reusing an invocation id is refused.
    After a successful hardlink the invocation is reserved even if a later
    fsync/cleanup fails; callers must look up the record before retrying.
    """
    invocation_id = validate_invocation_id(invocation_id)
    if not isinstance(session_id, str) or not is_session_id(session_id):
        raise AgentAccountError("invocation record carries an invalid session_id")
    if not isinstance(agent_user, str) or not agent_user:
        raise AgentAccountError("invocation record is missing agent_user")
    directory = ensure_registry_dir(directory, create=True)
    record = InvocationRecord(
        invocation_id=invocation_id,
        session_id=session_id,
        agent_user=agent_user,
        created_at=time.time(),
    )
    path = _record_path(directory, invocation_id)
    payload = json.dumps(record.as_dict(), ensure_ascii=False, separators=(",", ":")) + "\n"
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(directory))
    except OSError as error:
        raise _fs_error("create invocation record temp file in", directory, error) from error
    linked = False
    try:
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as error:
            raise _fs_error("write invocation record", Path(tmp_name), error) from error
        try:
            os.link(tmp_name, path)  # atomic no-clobber reservation
            linked = True
        except FileExistsError as error:
            raise AgentAccountError(
                f"invocation {invocation_id!r} is already recorded in {directory}; "
                "ask for its session with `agent-account invocation` instead of starting it again"
            ) from error
        except OSError as error:
            raise _fs_error("commit invocation record", path, error) from error
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)  # committed; stale temp is harmless
        _fsync_directory(directory, invocation_id=invocation_id, path=path)
    except BaseException:
        if not linked:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
        raise
    return record


def _read_record_file(path: Path) -> object:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if nofollow == 0:
        raise AgentAccountError("invocation record reads require O_NOFOLLOW on this platform")
    try:
        fd = os.open(path, flags | nofollow)
    except OSError as error:
        import errno as _errno
        if error.errno == _errno.ELOOP:
            raise AgentAccountError(f"invocation record {path} is a symlink") from error
        raise
    handle = os.fdopen(fd, "r", encoding="utf-8")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AgentAccountError(f"invocation record {path} is not a regular file")
        if st.st_uid != os.geteuid():
            raise AgentAccountError(
                f"invocation record {path} is owned by uid {st.st_uid}, not uid {os.geteuid()}"
            )
        if st.st_mode & 0o077:
            raise AgentAccountError(
                f"invocation record {path} has unsafe permissions {oct(stat.S_IMODE(st.st_mode))}"
            )
        return json.load(handle)
    finally:
        handle.close()


def lookup_invocation(directory: Path, invocation_id: str) -> InvocationRecord:
    """Read the mapping for an invocation id.

    A missing record is a refusal: the caller asked for an invocation this
    launcher never recorded (or the record was lost). "Not found" is not
    silently turned into "no scope".
    """
    invocation_id = validate_invocation_id(invocation_id)
    directory = ensure_registry_dir(directory, create=False)
    path = _record_path(directory, invocation_id)
    try:
        data = _read_record_file(path)
    except FileNotFoundError as error:
        raise AgentAccountError(
            f"no session is recorded for invocation {invocation_id!r} in {directory}"
        ) from error
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise AgentAccountError(f"cannot read invocation record {path}: {error}") from error
    except OSError as error:
        import errno as _errno
        if error.errno == _errno.ELOOP:
            raise AgentAccountError(f"invocation record {path} is a symlink") from error
        raise _fs_error("read invocation record", path, error) from error
    return InvocationRecord.from_dict(data)


def as_json(record: InvocationRecord) -> str:
    return json.dumps(record.as_dict(), ensure_ascii=False, sort_keys=True)
