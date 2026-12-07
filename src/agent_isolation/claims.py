"""What proves that a resource on the host is THIS TOOL's.

ONE place, because the answer is a policy and not a detail: the apply asks it
when it retries, and the rollback asks it before it removes anything. Two
places would be two policies, and the two would drift apart — and the one that
drifts is the one that deletes an account somebody else made.

A claim is CONFIRMED only when the host PROVES it:

* the account carries the uid this apply RESERVED;
* the private group and the collaboration group carry the gid this apply
  RESERVED;
* the heavy directory carries the (device, inode) this apply created it with.

Anything else is not a proof, and the four verdicts say which it is:

* CONFIRMED — the host proves it. The rollback may undo it;
* ABSENT — the resource is not on the host. There is nothing to undo;
* FOREIGN — the resource is there and it is provably somebody else's. It is
  KEPT, and the rollback says so;
* UNKNOWN — the resource is there and it cannot be told apart from the one
  this apply made. It is KEPT, the journal is KEPT, and the operator is told.

"I could not tell" is not "it is mine": a claim that cannot be proven must
never become an action, and an UNKNOWN must never become an APPLIED.
"""

import os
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


def encode_identity(device: int, inode: int) -> str:
    """The identity of a created object, as the journal keeps it."""
    return f"{device}:{inode}"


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
        recorded = decode_identity(fact)
        if recorded is None:
            return UNKNOWN
        return CONFIRMED if current == recorded else FOREIGN
    # A key this tool does not know how to prove is not a claim at all.
    return UNKNOWN
