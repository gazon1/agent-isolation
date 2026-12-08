"""`quarantine`: move an object aside, so that what is removed is provably ours.

THE WINDOW BETWEEN THE CHECK AND THE REMOVAL CANNOT BE CLOSED BY A CHECK.
An identity is read at one moment, and the name it was read at is free to
mean something else by the time the removal happens: somebody may replace a
directory between the two, and a removal that works on a PATH removes
whatever carries that path by then.

So the object is MOVED before it is removed. The move is a rename into a
directory this tool owns -- root-owned, mode 0700, inside its own state
directory -- and it never replaces a name: `renameat2` with
`RENAME_NOREPLACE` is the whole point, and a name that is taken is a
refusal, not an overwrite.

AND THE OBJECT THAT MOVED IS THE ONE THAT IS LOOKED AT AGAIN. The identity
is read from the object AT ITS NEW NAME, not at the old one: the name was
the thing that could be taken over, and the object behind it is what the
removal has to be about. An object that is not the one that was named is put
back where it was -- under a link that cannot replace anything -- and when
even that cannot be done, it is left in the quarantine and the operator is
told where it is: a recovery record, not a silent loss.
"""

from __future__ import annotations

import os
import secrets
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path

from . import claims, renameat2

#: The name of the directory the objects are moved into. It lives inside the
#: tool's own state directory, so it is on the same filesystem as the heavy
#: directories it holds -- a rename across filesystems is not a rename.
QUARANTINE = "quarantine"


@dataclass(frozen=True)
class Quarantined:
    """What happened to the object that was at a path.

    `moved_to` is where the object went -- and it is set only when the object
    that moved is the one that was named. `detail` says why the object was
    KEPT, in the words the operator reads, and it is empty when the object
    was moved.
    """

    moved_to: Path | None
    detail: str

    @property
    def moved(self) -> bool:
        """Whether the object was moved aside -- and may be removed."""
        return self.moved_to is not None


def quarantine_dir(state_dir: Path) -> Path:
    """The directory the objects are moved into: inside the tool's own state."""
    return state_dir / QUARANTINE


def take_the_object_at(
    path: Path,
    expected: tuple[int, int] | None,
    *,
    quarantine: Path,
    marker: str | None = None,
) -> Quarantined:
    """Move the object at `path` aside -- only when it is the one `expected` names.

    The answer is a value, and it says what ACTUALLY happened: the object was
    moved (and may be removed), or it was KEPT and the reason says why.

    * NOT THERE -- there is nothing to move, and nothing to remove;
    * NOT THE ONE THAT WAS NAMED -- somebody else's object: it is left
      exactly where it is, unchanged;
    * NOT CONFIRMABLE -- the identity or the marker could not be read, or
      none was recorded: a state nobody could confirm is not a proof in
      either direction, and the object is left alone;
    * MOVED -- the object at the path carried the identity that was expected
      AND the marker that was expected, it was moved into the quarantine
      under a name of its own, and the object AT THE NEW NAME was looked at
      again: it is the same object, and only then may it be removed.

    THE MARKER IS CHECKED AS WELL AS THE IDENTITY. The identity says which
    object is there now; the marker says which object was made. An object
    that carries no marker is not the object this tool made, and it is not
    moved: the move is the first half of a removal, and a removal of the
    wrong object is the thing this whole protocol exists to prevent.
    """
    identity, unreadable = claims.read_identity(path)
    if unreadable:
        return Quarantined(None, f"{path} could not be looked at — it was not taken")
    if identity is None:
        return Quarantined(None, f"{path} is not there any more")
    if expected is None:
        return Quarantined(
            None,
            f"the identity of {path} is not recorded, so it cannot be confirmed as this tool's — "
            "it was not taken",
        )
    if marker is None:
        return Quarantined(
            None,
            f"no marker of {path} is recorded, so it cannot be confirmed as this tool's — it was "
            "not taken",
        )
    if identity != expected:
        return Quarantined(
            None,
            f"{path} is not the one this tool created — it was replaced; it was not taken",
        )
    found = claims.read_marker(path)
    if found.unreadable:
        return Quarantined(None, f"the marker of {path} could not be read — it was not taken")
    if found.absent or found.token != marker:
        return Quarantined(
            None,
            f"{path} is not the one this tool created — it carries no marker of ours; it was "
            "not taken",
        )
    try:
        quarantine.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as error:
        return Quarantined(None, f"no quarantine could be made for {path} ({error}) — it was not taken")
    destination = _a_name_of_its_own(quarantine, path.name)
    code = renameat2.answer(path, destination)
    if code != 0:
        return Quarantined(
            None, f"{path} cannot be moved aside ({os.strerror(code)}) — it was not taken"
        )
    moved, unreadable = claims.read_identity(destination)
    if unreadable or moved != expected:
        # THE OBJECT THAT MOVED IS NOT THE ONE THAT WAS NAMED. It goes back
        # where it was, under a link that cannot replace anything -- and if
        # even that cannot be done, it stays in the quarantine and the
        # operator is told where it is. It is never removed on a guess.
        back = renameat2.answer(destination, path)
        if back != 0:
            return Quarantined(
                None,
                f"{path} was moved aside, but the object that moved is not the one that was named — "
                f"it was left at {destination}; look at it by hand",
            )
        return Quarantined(
            None,
            f"{path} is not the one this tool created — it was replaced; it was not taken",
        )
    # THE OBJECT THAT MOVED IS LOOKED AT AGAIN, MARKER AND ALL. The marker
    # is inside the object, so it travels with it -- and a marker that is
    # not there any more says that the object that moved is not the one
    # that was named.
    moved_marker = claims.read_marker(destination)
    if moved_marker.unreadable or moved_marker.absent or moved_marker.token != marker:
        back = renameat2.answer(destination, path)
        if back != 0:
            return Quarantined(
                None,
                f"{path} was moved aside, but the object that moved is not the one that was named — "
                f"it was left at {destination}; look at it by hand",
            )
        return Quarantined(
            None,
            f"{path} is not the one this tool created — it was replaced; it was not taken",
        )
    return Quarantined(destination, "")


def remove_the_quarantined(path: Path) -> str:
    """Remove an object that was moved aside -- and say what could not be done.

    The object is inside the quarantine, which nobody but this tool may write
    in, and it was the object that was named when it was moved there. So the
    removal is of a thing this tool owns.

    The answer is empty when the object is gone, and the reason when it is
    not: an object that stays in the quarantine is an object the operator has
    to look at, and a removal that failed quietly is a removal nobody knows
    about.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return ""
    except OSError as error:
        return f"{path} cannot be looked at ({error}) — remove it by hand"
    try:
        if stat.S_ISDIR(info.st_mode):
            shutil.rmtree(path)
        else:
            os.unlink(path)
    except OSError as error:
        return f"{path} cannot be removed ({error}) — remove it by hand"
    return ""


def _a_name_of_its_own(quarantine: Path, name: str) -> Path:
    """A name inside the quarantine that nothing carries yet.

    The name is random, and the publish that takes it never replaces what is
    there: two rollbacks that quarantine at the same moment cannot land on
    the same name, and the one that loses the race is told so.
    """
    stem = name.lstrip(".") or "object"
    for _ in range(8):
        candidate = quarantine / f"{stem}.{os.getpid()}.{secrets.token_hex(8)}"
        if not candidate.exists():
            return candidate
    return quarantine / f"{stem}.{os.getpid()}.{secrets.token_hex(16)}"
