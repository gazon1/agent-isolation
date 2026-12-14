"""What proves that a resource on the host is THIS TOOL's.

ONE place, because the answer is a policy and not a detail: the apply asks it
when it retries, and the rollback asks it before it removes anything. Two
places would be two policies, and the two would drift apart — and the one that
drifts is the one that deletes an account somebody else made.

A claim is CONFIRMED only when the host PROVES it:

* the account carries the uid this apply RESERVED;
* the private group and the collaboration group carry the gid this apply
  RESERVED;
* the heavy directory carries the MARKER this apply gave it, and the
  (device, inode) it was created with.

THE MARKER, AND WHY THE IDENTITY ALONE IS NOT ENOUGH. A (device, inode)
pair says which object is there NOW — it does not say WHICH object was
there when the journal was written, because a filesystem hands an inode
number out again once the file that had it is gone. So a file that was
deleted, and another file the filesystem gave the same number to, carry
the same identity: the identity alone would tell a rollback that the
stranger's file is the one this tool closed, and the rollback would put the
mode back onto it.

So the proof of a DIRECTORY is a MARKER: a random token, written when the
directory is published, kept INSIDE it in a file only root may write, and
recorded in the journal. A directory that took the pool's place carries no
marker, and a marker that cannot be read is not a proof in either
direction.

THE MARKER OF A SLOT FILE IS A PIN. A slot file is a file, and a file that
is deleted frees its inode for the next one — so the token is kept in a
HARD LINK to it, in a directory only root may write in. The link keeps the
inode alive, so the inode cannot be handed out to a stranger, and the link
is what the rollback compares the file at the path with.

WHY NOT AN EXTENDED ATTRIBUTE. A root-controlled xattr (user.*) would be a
neat place for the token of a file, and for a directory it would do: the
directory is root's alone, so the attribute cannot be forged. But a slot
file is 0660 — the agent may write it, and a file the agent may write may
carry an attribute the agent set. An attribute is then only as trustworthy
as the file it is pinned to, and the file is exactly the thing in question.
The hard link has the opposite property: it lives in a directory only root
may write in, it is made through the descriptor and not through the path,
and it is kept for as long as the journal names it.

Anything else is not a proof, and the four verdicts say which it is:

* CONFIRMED — the host proves it. The rollback may undo it;
* ABSENT — the resource is not on the host. There is nothing to undo;
* FOREIGN — the resource is there and it is provably somebody else's. It is
  KEPT, and the rollback says so;
* UNKNOWN — the resource is there and it cannot be told apart from the one
  this apply made. It is KEPT, the journal is KEPT, and the operator is told.

"I could not tell" is not "it is mine": a claim that cannot be proven must
never become an action, and an UNKNOWN must never become an APPLIED.

AND A RECORD WITHOUT A MARKER IS NOT A PROOF. The journals written before
this tool kept markers say only "created": they name a directory and its
(device, inode), and that is a name and a number, not a proof. Such a
record is UNKNOWN — the resource is kept, the journal is kept, and the
operator is told. A migration that turned an old record into a confirmed
one would hand a stranger's directory to a rollback.
"""

import ctypes
import errno
import os
import secrets
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

#: The resources this tool may claim, and the keys the journal keeps them
#: under. A key outside this list is not a claim about anything this tool
#: knows how to prove.
ClaimKey = Literal["user", "group", "own-group", "heavy-base", "heavy-pool"]

CLAIM_KEYS: tuple[ClaimKey, ...] = ("user", "group", "own-group", "heavy-base", "heavy-pool")

#: The verdicts the host can give about a claim.
CONFIRMED = "confirmed"
ABSENT = "absent"
FOREIGN = "foreign"
UNKNOWN = "unknown"

#: `linkat` constants: link the file a descriptor names, without a pathname
#: between the descriptor and the new hard link.
_AT_FDCWD = -100
_AT_EMPTY_PATH = 0x1000

_LIBC = ctypes.CDLL(None, use_errno=True)

try:
    _LINKAT = _LIBC.linkat
except AttributeError:
    _LINKAT = None
else:
    _LINKAT.restype = ctypes.c_int
    _LINKAT.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    )

#: The name of the file that carries the marker of a DIRECTORY. It lives
#: inside the directory it marks, so the marker dies with the directory: a
#: directory that took its place carries no marker, and a marker that is
#: not there is not a proof of anything.
MARKER_NAME = ".agent-isolation-owner"

#: The name of the directory that holds the PINS of the closed slot files.
#: It lives inside the tool's own state directory: root-owned, mode 0700,
#: and on the same filesystem as the pool it pins.
PINS = "pins"

#: The three answers to "what does the marker of this object say?".
MARKER_READ = "read"
MARKER_ABSENT = "absent"
MARKER_UNREADABLE = "unreadable"


def new_marker() -> str:
    """A marker: a random token nobody else can guess.

    It is not a secret — it is a PROOF. It is written where the agent
    cannot reach it, and it is compared with the one the journal kept.
    """
    return secrets.token_hex(16)


def encode_identity(device: int, inode: int) -> str:
    """The identity of a created object, as the journal keeps it."""
    return f"{device}:{inode}"


def encode_proof(device: int, inode: int, marker: str) -> str:
    """The proof of a created object: its identity AND its marker.

    The identity says which object is there now; the marker says which
    object was created. Both are kept, because both are needed: the marker
    alone would not tell a rollback that the object at the path is the one
    the marker was written into, and the identity alone cannot tell a
    stranger's file from ours.
    """
    return f"{device}:{inode}:{marker}"


def decode_proof(text: str) -> tuple[tuple[int, int] | None, str | None]:
    """The proof back: the identity AND the marker — and None for either.

    A journal written before this tool kept markers carries the identity
    alone. Such a record is NOT a proof: the marker is None, and a caller
    that reads it that way keeps the resource and tells the operator.
    """
    parts = text.split(":")
    if len(parts) == 2:
        return decode_identity(text), None
    if len(parts) != 3:
        return None, None
    device, inode, marker = parts
    identity = decode_identity(f"{device}:{inode}")
    if identity is None or not marker:
        return None, None
    return identity, marker


def decode_identity(text: str) -> tuple[int, int] | None:
    """The identity back — or None when the journal does not carry one.

    A record without an identity is a record about a NAME, and a name can be
    taken by somebody else: it is not a proof of anything.

    AN IDENTITY THAT IS NOT A PAIR OF DECIMAL NUMBERS IS NO IDENTITY. The
    check is done on the ASCII digits alone -- some other characters are
    digits to Python and are not numbers to `int()` -- and a pair that does
    not convert is no identity either: a record that cannot be read is not a
    proof of anything, and never an exception the caller has to catch.
    """
    device, separator, inode = text.partition(":")
    if not separator or not _are_decimal_digits(device) or not _are_decimal_digits(inode):
        return None
    try:
        return int(device), int(inode)
    except ValueError:
        return None


def _are_decimal_digits(text: str) -> bool:
    """Whether the text is a run of ASCII decimal digits.

    `str.isdigit()` is wider than the numbers `int()` reads: a superscript
    two is a digit to Python and is not a number. So the question is asked of
    the ASCII digits alone.
    """
    return bool(text) and text.isascii() and text.isdigit()


def read_identity(path: Path) -> tuple[tuple[int, int] | None, bool]:
    """The (device, inode) of a path — and whether it could be read at all.

    "Not there" and "could not be told" are different answers: the first is
    nothing to undo, the second is a resource nobody may touch.

    AN INTERRUPTED LOOK IS NOT A LOOK THAT FAILED. `InterruptedError` is an
    `OSError`, so without this branch the operator's Ctrl-C would be read as
    "could not be told" — and the claim would be UNKNOWN, and the resource
    would be kept for a reason that is not the reason it was kept. So the
    interrupt goes on its way at once: an observation that was interrupted is
    not an answer, and it does not become one.
    """
    try:
        status = os.lstat(path)
    except FileNotFoundError:
        return None, False
    except InterruptedError:
        raise
    except OSError:
        return None, True
    return (status.st_dev, status.st_ino), False


@dataclass(frozen=True)
class Marker:
    """What the marker of an object says — and whether it could be read.

    Three answers, and they are three different things:

    * READ — the marker is there and its token was read;
    * ABSENT — the object carries no marker at all: it is not the object
      this tool made, and it is KEPT;
    * UNREADABLE — there is a marker and it could not be read: nobody may
      say anything about the object, and it is KEPT.
    """

    state: str
    token: str | None = None

    @property
    def read(self) -> bool:
        """Whether the marker was read — and may be compared."""
        return self.state == MARKER_READ

    @property
    def absent(self) -> bool:
        """Whether the object carries no marker at all."""
        return self.state == MARKER_ABSENT

    @property
    def unreadable(self) -> bool:
        """Whether the marker is there and could not be read."""
        return self.state == MARKER_UNREADABLE


def read_marker(directory: Path) -> Marker:
    """The marker a DIRECTORY carries — read from the file inside it.

    The marker file lives inside the directory it marks, and it is root's
    alone: the pool is not group-writable, so the agent can neither write
    the marker nor put a file of its own where the marker is.

    "Not there" and "could not be read" are different answers, and so is
    "there and it says something else": the first two are UNKNOWN, and the
    third is FOREIGN — the directory is there and it is provably not the
    one this tool made.
    """
    path = directory / MARKER_NAME
    try:
        with open(path, "rb") as handle:
            data = handle.read(4096)
    except FileNotFoundError:
        return Marker(MARKER_ABSENT)
    except NotADirectoryError:
        return Marker(MARKER_ABSENT)
    except InterruptedError:
        raise
    except OSError:
        return Marker(MARKER_UNREADABLE)
    try:
        token = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        return Marker(MARKER_UNREADABLE)
    return Marker(MARKER_READ, token)


def write_marker(directory: Path, token: str) -> None:
    """Write the marker of a DIRECTORY, inside it, where root alone may.

    The file is created and not overwritten: a marker that is already there
    belongs to a directory that was made before, and a token may not be
    stamped onto an object this tool did not create.

    The content is written and synced before the file is closed: a marker
    that is not durable is a marker that may be gone after a power loss,
    and a directory whose marker is gone cannot be confirmed.
    """
    path = directory / MARKER_NAME
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    try:
        os.write(descriptor, token.encode("utf-8") + b"\n")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def pin_dir(state_dir: Path) -> Path:
    """Where the pins of the closed slot files live.

    Inside the tool's own state directory: root-owned, mode 0700, and on
    the same filesystem as the pool — a pin on another filesystem is not a
    pin.
    """
    return state_dir / PINS


def pin_a_descriptor(pins: Path, descriptor: int) -> str:
    """Pin the file a descriptor names, and return the marker's name.

    THE PIN IS A HARD LINK, and that is the whole of it: a link keeps the
    inode alive, so the filesystem cannot hand that inode number out to
    another file while the journal still names ours. A stranger's file
    with the same inode number is then impossible, and the rollback
    compares the file at the path with the pin — and not with a number the
    filesystem may recycle.

    THE LINK IS MADE THROUGH THE DESCRIPTOR, and not through the path: the
    path is free to mean something else by the time the link is made, and
    the descriptor names the file that was opened.
    """
    pins.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(pins, 0o700)
    token = new_marker()
    target = pins / token
    if _LINKAT is None:
        raise OSError(errno.ENOSYS, "linkat is unavailable", target)
    ctypes.set_errno(0)
    result = _LINKAT(
        descriptor,
        b"",
        _AT_FDCWD,
        os.fsencode(target),
        _AT_EMPTY_PATH,
    )
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), target)
    return token


def read_pin(pins: Path, token: str) -> tuple[tuple[int, int] | None, bool]:
    """The identity of a pinned file — and whether the pin could be read.

    None means there is no pin: a journal written before this tool kept
    pins names no pin, and a pin that is gone proves nothing. The flag says
    that the pin could not be looked at, which is not the same as there
    being none.
    """
    path = pins / token
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None, False
    except InterruptedError:
        raise
    except OSError:
        return None, True
    if not stat.S_ISREG(info.st_mode):
        return None, True
    return (info.st_dev, info.st_ino), False


def drop_pin(pins: Path | None, token: str | None) -> None:
    """Let go of a pin: the record that named it is settled.

    A pin that outlives its record keeps an inode alive for nothing, and
    the directory that holds the pins is this tool's own — so the pin goes
    when the record goes.
    """
    if not token or pins is None:
        return
    try:
        os.unlink(pins / token)
    except FileNotFoundError:
        return
    except OSError:
        # A pin that cannot be let go of is debris, and debris is swept by
        # the next run: it holds an inode, and nothing else.
        return


def sweep_pins(pins: Path | None, keep: set[str]) -> int:
    """Let go of the pins that no record names any more.

    A pin holds a closed file's inode alive, and a record is what names it:
    a pin whose record is gone proves nothing, and it holds an inode for
    nothing. So the pins that no record names are swept -- and the pins a
    record DOES name are kept, whatever else is in the directory.

    The answer is how many pins were let go of, so the caller can say it.
    A directory that cannot be listed cannot be swept, and that is not a
    failure: the debris stays, and it is swept by the next run that can.
    """
    if pins is None or not pins.is_dir():
        return 0
    swept = 0
    try:
        entries = list(pins.iterdir())
    except OSError:
        return 0
    for entry in entries:
        if entry.name in keep:
            continue
        try:
            os.unlink(entry)
        except OSError:
            continue
        swept += 1
    return swept


@dataclass(frozen=True)
class ClaimHost:
    """What the host says about the resources a claim could be about.

    The host is asked ONCE, at the boundary, and the answer is a value: the
    check below is a pure function of it, so the apply and the rollback cannot
    disagree about what "ours" means.
    """

    #: The agent account: is it there, and what uid does it carry?
    user_exists: bool = False
    user_uid: int | None = None
    #: The named groups: is each one there, and what gid does it carry?
    group_exists: Mapping[str, bool] = field(default_factory=dict)
    group_gid: Mapping[str, int | None] = field(default_factory=dict)
    #: The heavy directories: the (device, inode) each one carries NOW.
    identity: Mapping[str, tuple[int, int] | None] = field(default_factory=dict)
    #: The heavy directories: the MARKER each one carries NOW. A directory
    #: that carries none is a directory this tool did not make.
    markers: Mapping[str, Marker] = field(default_factory=dict)
    #: The claims whose identity could NOT be read. A claim in this set is
    #: UNKNOWN, never ABSENT: the resource may well be there.
    unreadable: frozenset[str] = frozenset()


def check(key: str, fact: str, host: ClaimHost, *, agent: str, group: str) -> str:
    """The verdict about ONE claimed resource. Pure.

    The fact is what the journal carries: the number this apply reserved, or
    the identity of the object it created. The host says what is there now.
    The verdict is what follows from the two.
    """
    if key == "user":
        if not host.user_exists:
            return ABSENT
        if not fact or host.user_uid is None:
            return UNKNOWN
        return CONFIRMED if str(host.user_uid) == fact else FOREIGN
    if key in ("own-group", "group"):
        name = agent if key == "own-group" else group
        if not host.group_exists.get(name, False):
            return ABSENT
        gid = host.group_gid.get(name)
        if not fact or gid is None:
            return UNKNOWN
        return CONFIRMED if str(gid) == fact else FOREIGN
    if key in ("heavy-base", "heavy-pool"):
        if key in host.unreadable:
            return UNKNOWN
        current = host.identity.get(key)
        if current is None:
            return ABSENT
        recorded, marker = decode_proof(fact)
        if recorded is None or not marker:
            # A RECORD WITHOUT A MARKER IS NOT A PROOF. The journal says
            # "created" and names a directory, and a name is not a proof:
            # the directory may be one somebody else made. So the verdict
            # is UNKNOWN — the resource is kept, and so is the journal.
            return UNKNOWN
        found = host.markers.get(key)
        if found is None or found.unreadable:
            # THE MARKER COULD NOT BE READ. Nobody may say anything about
            # this directory: it is kept, and the operator is told.
            return UNKNOWN
        if found.absent or found.token != marker:
            # THERE IS NO MARKER, OR IT IS ANOTHER ONE. The directory is
            # there and it is provably not the one this tool made.
            return FOREIGN
        if current != recorded:
            # THE MARKER IS OURS AND THE IDENTITY IS NOT. Something copied
            # the marker; a copy is not the object this tool made.
            return FOREIGN
        return CONFIRMED
    # A key this tool does not know how to prove is not a claim at all.
    return UNKNOWN
