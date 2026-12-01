"""The filesystem the sudoers protocol needs: names that are read through their
own directory, files that are put onto a name that is free, and files that are
removed only when they are provably the ones this tool wrote.

The protocol (`sudoers`), the journal (`state`) and the rollback all have to
say WHICH file they are talking about, and they may not import each other:
they are in the same layer. So the answers to "what file is this?" and "how is
a file touched without touching somebody else's?" live here, below all of them.

The rules these primitives keep:

* a name is only read through its parent directory, without following a link,
  and the file that was opened is looked at AGAIN — a name can be taken over
  between the look and the open;
* a name is only ever CREATED with a link, which fails on a name that is
  taken, so a file of somebody else's is never replaced;
* a name is only ever REMOVED when the file behind it was proven to be ours,
  and it is moved onto a name of our own first, so the removal happens on a
  name nobody else holds;
* an error is never an absence: only "there is nothing there" is an absence;
* the identity of a file is made in ONE place, from a descriptor: the
  metadata, then the bytes, then the metadata again. A file that was changed
  while it was being read has no identity to be had, and is refused;
* a file that is being installed is HELD OPEN while it is linked: an inode
  that is in use is not given to another file, so a name that was taken over
  cannot wear the device and the inode of the file this apply wrote;
* a name is never unlinked after it was checked: the check and the removal
  are two operations, and the name can be taken over in between. The file is
  moved onto a name of our own, verified there, and only that name is
  removed;
* a link that landed a file of somebody else gives the NAME back, and only
  the name: the file itself lives on where it was, and a name that was taken
  over again is put back, kept, and reported;
* after a link that was made, NOTHING raises: every later error is in the
  result, because a raise would be read as "nothing was installed" — and the
  name would hold the rule with nobody owning it;
* a descriptor that cannot be closed does not undo what was done: the error
  goes into the note of the result, because the result has to say what
  actually happened — and a close is never tried twice.

The threat model, stated so that no stronger promise is made than is kept: a
name can be taken over by any process that may write in the directory — an
unprivileged one, or a privileged one that is not this tool. The primitives
make sure that such a file is never removed and never replaced: it is put
back where it was, and the operator is told where it is. They do NOT protect
against a privileged process that deliberately interferes with the private
directory of this tool while it works — root can change a sudoers rule
anyway, and pretending otherwise would be a lie. What is protected against is
an accidental or careless interference, and a file that took the place of
ours.

One window cannot be closed here. The change time of a file changes when it
is RENAMED, so the whole identity — device, inode, change time, size and
digest — can only be compared BEFORE the file is moved onto a name of our
own. What is compared after the move is everything the move does not touch:
the device and the inode, the size, the digest, the mode and the owner. A
file whose mode was changed under the tool is therefore refused by the
comparison before the move, and a file that was changed in the last moment
is caught by the mode and the owner after it. The kernel primitives that
would close the window completely (`renameat2` with `RENAME_NOREPLACE`,
`openat2` with `O_PATH`) are deliberately not used.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import stat
import tempfile
from pathlib import Path
from typing import Literal, NamedTuple

from .errors import AgentAccountError


class FileIdentity(NamedTuple):
    """The identity of a file: which file it is, and whether it was touched.

    The device and the inode say WHICH file it is, the change time and the
    size say it was not touched since, and the digest says the bytes are the
    ones that were written.

    A value and not a model, because this module is BELOW the journal and the
    protocol: neither may import the other, so the boundary between them is
    the value itself — and the journal keeps the parts as fields of its own,
    so the name here costs the serialization nothing.
    """

    device: int
    inode: int
    ctime_ns: int
    size: int
    sha256: str

    @property
    def which(self) -> tuple[int, int]:
        """The device and the inode: the pair that says WHICH file this is."""
        return (self.device, self.inode)


class Removal(NamedTuple):
    """What became of the file that was to be removed.

    `gone` says whether the file is gone. `reason` says what happened when it
    is not: `replaced` (the name holds another file already), `changed` (the
    file is the one that was named, but it was changed under the tool), `swapped`
    (the file that was moved aside is another file), `moved` (it could not be
    moved onto a name of its own), `unremoved` (it could not be removed),
    `unreadable` (the file cannot be read, so it cannot be verified),
    `looked` (it could not even be looked at). `detail` says what is left, in
    words, with the exact path — and it may also say what went wrong that did
    NOT change the outcome.
    """

    gone: bool
    reason: str
    detail: str


class LinkOutcome(NamedTuple):
    """What the link did to the name it was to make.

    The state says where the name stands:

    * "not_created" — the name does not hold the file this apply wrote:
      nothing was linked, or the link was given back, or the name holds a
      file of somebody else;
    * "created" — the link was made and what landed was verified;
    * "created_but_unverified" — the link was made, but what landed could not
      be verified, and the name could not be given back either: the name
      holds something that could not be called ours, and the operator has to
      take care of it.

    The state is a state and not a word in a sentence, because the caller has
    to KNOW it: a link that was made is a file in the directory `sudo` reads,
    and the caller cannot treat that as a refusal that installed nothing.
    """

    state: Literal["not_created", "created", "created_but_unverified"]
    note: str


class Held(NamedTuple):
    """The file behind a name, as the DESCRIPTOR that opened it saw it.

    The identity is the whole of it: the device and the inode say which file
    it is, the change time and the size say it was not touched since, and the
    digest says the bytes are the ones that were written. The mode and the
    owner are here as well, because they are what a rename does NOT change:
    they are what tells a file that was touched under the tool from one that
    was only moved.
    """

    identity: FileIdentity
    content: str
    mode: int
    uid: int
    gid: int


def read_from_descriptor(fd: int) -> bytes:
    """Read a file through the descriptor that was opened for it.

    The content comes from the object the descriptor refers to, so it is
    the content of that object and of nothing else.
    """
    blocks = []
    while True:
        block = os.read(fd, 65536)
        if not block:
            break
        blocks.append(block)
    return b"".join(blocks)


def identity_of_descriptor(fd: int) -> FileIdentity:
    """The identity of the file a DESCRIPTOR refers to — the whole of it.

    It is read from the descriptor, so no name can point the answer at
    another file. A file that was changed while it was being read is
    refused: its identity would be of two different moments at once.
    """
    return _held_through(fd).identity


def device_and_inode(fd: int) -> tuple[int, int] | None:
    """The device and the inode an open descriptor refers to.

    The pair says WHICH file this is, not what it looks like: two files can
    hold the same bytes and still be two different files, and only the first
    one is ours to remove. It is read from the descriptor, so no name can
    point the answer at another file. None when the descriptor cannot be
    looked at.
    """
    try:
        status = os.fstat(fd)
    except OSError:
        return None
    return (status.st_dev, status.st_ino)


def _open_the_file_at(path: Path) -> int | None:
    """Open the file at `path` — or None when there is nothing there.

    The entry is opened THROUGH its parent directory, so the name cannot be
    swapped for another file between the look and the open: `O_NOFOLLOW`
    refuses a symlink, and the descriptor is the file the directory named.

    The file that answers the open is looked at AGAIN, and it has to be the
    very file the name named a moment ago. A name that was taken over in
    between is refused, not read: the bytes would be of somebody else's file.

    Only a REGULAR file is read. A symlink is somebody else's idea of where
    the rule is, and a FIFO would block the read for ever — so both are
    refused before anything is opened.

    A file that cannot be READ raises `PermissionError`: that is the one
    failure a dry run may run into, because the rule this tool wrote is
    readable by root alone.
    """
    try:
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as error:
        raise AgentAccountError(f"cannot open {path.parent}: {error}") from error
    try:
        try:
            status = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise AgentAccountError(f"cannot look at {path}: {error}") from error
        if stat.S_ISLNK(status.st_mode):
            raise AgentAccountError(
                f"{path} is a symlink; refusing to replace or follow it — inspect it, then remove it by hand"
            )
        if not stat.S_ISREG(status.st_mode):
            raise AgentAccountError(
                f"{path} is not a regular file — refusing to read or replace it; "
                "inspect it, then remove it by hand"
            )
        try:
            descriptor = os.open(
                path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
            )
        except FileNotFoundError:
            return None
        except OSError as error:
            if error.errno == errno.ELOOP:
                raise AgentAccountError(
                    f"{path} is a symlink; refusing to replace or follow it — "
                    "inspect it, then remove it by hand"
                ) from error
            if error.errno in (errno.EACCES, errno.EPERM):
                raise PermissionError(error.errno, error.strerror, str(path)) from error
            raise AgentAccountError(f"cannot open {path}: {error}") from error
        # The name can be taken over between the look and the open, so the file
        # that answered the open is looked at again: it has to be the very
        # file the name named, and a regular one.
        try:
            opened = os.fstat(descriptor)
        except OSError as error:
            # The refusal is what the caller has to hear: a descriptor that
            # cannot be closed does not make the refusal untrue.
            with contextlib.suppress(OSError):
                os.close(descriptor)
            raise AgentAccountError(f"cannot look at {path}: {error}") from error
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
            status.st_dev,
            status.st_ino,
        ):
            with contextlib.suppress(OSError):
                os.close(descriptor)
            raise AgentAccountError(
                f"{path} was taken over while it was being opened — it was not read; "
                "look at it before running this again"
            )
    finally:
        # The directory is only a way in: the answer is the descriptor of the
        # file, and a directory that cannot be closed does not change it.
        with contextlib.suppress(OSError):
            os.close(directory)
    return descriptor


def read_the_file_at(path: Path) -> tuple[str, FileIdentity] | None:
    """The content and the identity of the file at `path` — or None when there
    is none there.

    The content comes from the descriptor the entry was opened through, so it
    is the content of THAT file and of nothing else. The identity is WHAT a
    claim is about: the device and the inode say which file it is, the change
    time and the size say it was not touched since, and the digest says the
    bytes are the ones that were written. Two files can hold the same rule,
    and only one of them is the one this tool wrote.
    """
    held = _held_at(path)
    if held is None:
        return None
    return held.content, held.identity


def identity_of_entry(path: Path) -> tuple[int, int] | None:
    """The device and the inode a NAME points at — or None when there is none there.

    The name is looked at WITHOUT following a symlink: a link is inspected as
    itself, never as whatever it points at. This is what a NAME is worth — a
    hint, checked against a descriptor before anything is acted on.

    An error is not an absence: a name that cannot be looked at is refused,
    because "I cannot see it" and "it is not there" are different facts, and
    only the second one is a reason to go on. A caller that wants the
    best-effort answer has to say so.
    """
    try:
        status = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise AgentAccountError(f"cannot look at {path}: {error}") from error
    return (status.st_dev, status.st_ino)


def _the_metadata_is_the_same(before: os.stat_result, after: os.stat_result) -> bool:
    """Whether the file was still the same file after it was read.

    The change time is the one that matters: the kernel raises it for every
    change of the file, whoever made it. The mode and the owner are compared
    as well, because a filesystem with coarse timestamps may not see two
    changes apart.
    """
    return (
        before.st_dev,
        before.st_ino,
        before.st_ctime_ns,
        before.st_size,
        before.st_mode,
        before.st_uid,
        before.st_gid,
    ) == (
        after.st_dev,
        after.st_ino,
        after.st_ctime_ns,
        after.st_size,
        after.st_mode,
        after.st_uid,
        after.st_gid,
    )


def _held_through(descriptor: int) -> Held:
    """What the descriptor of a file says about it — and whether it held still.

    The metadata is read, then the bytes, then the metadata again. A file that
    was changed while it was being read is NOT the file that was opened: the
    digest and the metadata would be of two different moments, and an identity
    made of both is the identity of nothing. So the answer is refused instead
    of being made up.

    This is the ONE place an identity is made: every other primitive opens
    the file through a descriptor and comes here.
    """
    before = os.fstat(descriptor)
    os.lseek(descriptor, 0, os.SEEK_SET)
    content = read_from_descriptor(descriptor)
    after = os.fstat(descriptor)
    if not _the_metadata_is_the_same(before, after):
        raise AgentAccountError(
            "was changed while it was being read — its content was not verified"
        )
    return Held(
        FileIdentity(
            before.st_dev,
            before.st_ino,
            before.st_ctime_ns,
            before.st_size,
            hashlib.sha256(content).hexdigest(),
        ),
        content.decode("utf-8", errors="replace").strip(),
        before.st_mode,
        before.st_uid,
        before.st_gid,
    )


def _held_at(path: Path) -> Held | None:
    """The file at `path`, as the descriptor that opened it saw it.

    None when there is nothing there. The file is opened through its parent
    directory and without following a link, so the answer is about the file
    the name named and not about whatever was put there in the meantime.
    """
    descriptor = _open_the_file_at(path)
    if descriptor is None:
        return None
    try:
        return _held_through(descriptor)
    except AgentAccountError as error:
        raise AgentAccountError(f"{path} {error}") from error
    finally:
        # What was read does not change when the descriptor cannot be closed.
        with contextlib.suppress(OSError):
            os.close(descriptor)


def _held_in(directory: int, name: str) -> Held:
    """The file `name` in the directory `directory`, as its descriptor saw it.

    The directory is the one this tool made for itself, and it is held open
    while it is used: the name is looked at, opened and removed THROUGH it,
    so the name of the directory itself cannot be taken over in between.
    """
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
    try:
        return _held_through(descriptor)
    finally:
        # What was read does not change when the descriptor cannot be closed.
        with contextlib.suppress(OSError):
            os.close(descriptor)


def link_onto_a_free_name(source: Path, target: Path, expected: tuple[int, int]) -> LinkOutcome:
    """Put the file at `source` onto `target` — and only onto a name that is FREE.

    `os.link` fails with `FileExistsError` when the name is taken, so a file of
    somebody else's is never replaced. The link does not follow a symlink, so a
    name that was taken over by a link does not put the file the link points at
    where `sudo` reads it.

    The source can be swapped between the check and the link, so the file that
    LANDED is compared with the file the source holds NOW. The source is held
    OPEN across the link, because an inode that is in use is not given to
    another file: without that, a name that was taken over could wear the
    device and the inode of the file this apply wrote, and the comparison
    would say that nothing happened. A name that holds a file of somebody
    else is given back: the NAME, and nothing else, and it is given back the
    way every other name is — moved onto a name of this tool's own, looked at
    there, and removed there. A name that was taken over again is put back and
    kept, and the operator is told where it is.

    The temporary name is given up the way every other name is: the file is
    moved onto a name of this tool's own, looked at there, and removed there.
    A name that is taken over between the check and the removal is therefore
    put back and not removed.

    The result says what the link did — the state of the name and the note
    about it. A REFUSAL raises, but only BEFORE the link: nothing is
    installed then, and the caller does not have to ask. Once the link
    exists, every failure is in the result: the caller has to know that the
    name is there, and the name is given back here when it can be.

    The descriptor of the source is closed at the very end, and a close that
    FAILS does not undo the link: the error goes into the note of the result.
    A raise there would be read as "nothing was installed" — and the name
    would hold the rule with nobody owning it.
    """
    # The file is HELD OPEN across the link: an inode that is in use cannot be
    # given to another file, so a name that is taken over cannot wear the
    # device and the inode of the file this apply wrote.
    descriptor = _open_the_file_at(source)
    if descriptor is None or device_and_inode(descriptor) != expected:
        if descriptor is not None:
            # The refusal is what the caller has to hear: a descriptor that
            # cannot be closed does not make the refusal untrue.
            with contextlib.suppress(OSError):
                os.close(descriptor)
        raise AgentAccountError(
            f"{source} is not the file this apply wrote — it was taken over while it was being "
            "written; the file was not installed, look at it before running this again"
        )
    try:
        outcome = _the_link_was_made(source, target, expected)
    except BaseException:
        # The link does not exist then, and the reason has to reach the caller
        # as it is: the close must not hide it.
        with contextlib.suppress(OSError):
            os.close(descriptor)
        raise
    try:
        os.close(descriptor)
    except OSError as error:
        # The link EXISTS: a descriptor that cannot be closed does not undo
        # it. The close is NOT tried again: the state of the descriptor is
        # not known any more, and a second close could hit another file.
        note = f"the descriptor of {source} could not be closed ({error})"
        return LinkOutcome(outcome.state, f"{outcome.note}; {note}" if outcome.note else note)
    return outcome


def _the_link_was_made(source: Path, target: Path, expected: tuple[int, int]) -> LinkOutcome:
    """The link is made — and everything that may fail after it is in the result.

    The name exists from the first line on, so nothing here raises: the caller
    has to know that the name is there — and a name that was made by this link
    is given back here, when it can be.
    """
    os.link(source, target, follow_symlinks=False)
    try:
        after = identity_of_entry(source)
        landed = identity_of_entry(target)
    except (OSError, AgentAccountError) as error:
        return _the_link_could_not_be_verified(source, target, error)
    if landed != expected:
        outcome = _give_the_name_back(source, target)
        # The name does NOT hold the file this apply wrote — the check above
        # said so — so the rule is not installed, whatever is at the name now.
        # But the name may still hold what this link put there: that is not a
        # refusal that installed nothing, and the operator has to hear about it.
        if outcome.state == "not_created":
            return LinkOutcome(
                "not_created",
                f"{target} does not hold the file this apply wrote — it was taken over while it was "
                f"being installed; {outcome.note} — look at it before running this again",
            )
        return LinkOutcome(
            "created_but_unverified",
            f"{target} does not hold the file this apply wrote — it was taken over while it was "
            f"being installed; {outcome.note}",
        )
    if after != expected:
        return LinkOutcome(
            "created",
            f"the temporary file {source} was taken over while the rule was being installed — it is "
            "no longer the file this apply wrote, and it was left alone",
        )
    # The name holds the file this apply wrote, and that was verified. What is
    # left is giving the temporary name up — and THAT may fail, and it may
    # NOT raise: a raise here would be read by the caller as "nothing was
    # installed", and the name WOULD hold the rule.
    try:
        held = _held_at(source)
        if held is None:
            return LinkOutcome("created", f"the temporary file {source} is gone — it was not removed")
        removal = remove_the_file_at(source, held.identity)
    except (OSError, AgentAccountError) as error:
        return LinkOutcome(
            "created",
            f"the temporary file {source} could not be removed ({error}) — remove it by hand",
        )
    if not removal.gone:
        return LinkOutcome(
            "created",
            f"the temporary file {source} could not be removed — {removal.detail}",
        )
    return LinkOutcome("created", removal.detail)


def _give_the_name_back(source: Path, target: Path) -> LinkOutcome:
    """Give the name of a link back — and say what is left of it.

    The name holds the very object the source holds NOW, so the link this
    tool made is what landed: the source was swapped before the link, and a
    file of somebody else was linked. Only the NAME is given back — the file
    itself lives on at the source, where somebody else put it — and it is
    given back the way every other name is: moved onto a name of this tool's
    own, looked at there, and removed there.

    A name that holds something else was taken over again: it is left exactly
    as it is, and the operator is told where it is.

    The state says what was PROVED here: "not_created" when the name provably
    does not hold the file this apply wrote — it is free, or it was given back
    — and "created_but_unverified" when that cannot be shown.
    """
    try:
        held_target = _held_at(target)
        held_source = _held_at(source)
        if held_target is None:
            return LinkOutcome(
                "not_created",
                f"the name {target} was given back — there is nothing there",
            )
        if held_source is None or held_source.identity.which != held_target.identity.which:
            return LinkOutcome(
                "created_but_unverified",
                f"the file that is at {target} is not the file that was at {source}; it was not "
                f"touched — it is at {target}",
            )
        removal = remove_the_file_at(target, held_target.identity)
    except (OSError, AgentAccountError) as error:
        return LinkOutcome(
            "created_but_unverified",
            f"what is at {target} was NOT verified ({error}); the name could not be given back",
        )
    if removal.gone:
        return LinkOutcome(
            "not_created",
            f"the rule was not installed; the name was given back, and the file that was linked "
            f"is at {source}",
        )
    if removal.reason in ("unreadable", "looked"):
        return LinkOutcome(
            "created_but_unverified",
            f"what is at {target} was NOT verified; the name could not be given back — {removal.detail}",
        )
    if removal.reason == "unremoved":
        return LinkOutcome(
            "not_created",
            f"the rule was not installed; the name was given back, but the file that was there "
            f"could not be removed — {removal.detail}",
        )
    return LinkOutcome(
        "not_created",
        f"the rule was not installed; the file that is there was not touched — {removal.detail}",
    )


def _the_link_could_not_be_verified(source: Path, target: Path, error: Exception) -> LinkOutcome:
    """The link was made, but what landed could not be checked.

    The name is given back if it can be: the link this tool made is the only
    thing that may be removed here, and it is removed by its identity. When it
    cannot be given back, the file that is there is left exactly as it is, and
    the operator is told the exact path of it.
    """
    outcome = _give_the_name_back(source, target)
    return LinkOutcome(
        outcome.state,
        f"the link was made, but what landed could not be checked ({error}); {outcome.note}",
    )


def remove_the_file_at(path: Path, expected: FileIdentity, content: str | None = None) -> Removal:
    """Remove the file at `path` — but only the file `expected` names.

    The name is not unlinked where it stands: the file is MOVED onto a name of
    this tool's own first. The move is atomic and it replaces nothing — the
    name it lands on is inside a directory this tool made for itself, and
    nobody else can write in there — and what moved is opened and looked at
    there, through a descriptor, before anything is removed. A file that is
    not the one that was named is put back where it was, under a link that
    cannot replace anything.

    The caller says WHICH file has to go, and it says the WHOLE identity:
    device, inode, change time, size and digest. The change time is part of
    it on purpose — a file whose mode was changed under the tool is a file
    somebody else has touched, and the tool does not remove it. A rename
    changes the change time, so the whole identity is compared BEFORE the
    move; what is compared after it is what a rename does not touch: the
    device and the inode, the size, the digest, the mode and the owner.

    The caller may also say WHAT the file has to hold: the bytes of the file
    that was moved are read through a descriptor and compared, so a file that
    was changed under the tool — in place, inode and all — is put back
    instead of removed.

    The result says what ACTUALLY happened: a file that was removed is gone,
    even when the descriptor of the private directory cannot be closed. The
    error goes into the detail, because a raise there would hide a removal
    that already happened.
    """
    try:
        held = _held_at(path)
    except PermissionError:
        return Removal(
            False, "unreadable", f"the file at {path} cannot be read — it was not removed"
        )
    except OSError as error:
        # A read that failed is not an absence: the file may well be there.
        return Removal(
            False, "unreadable", f"the file at {path} cannot be read ({error}) — it was not removed"
        )
    except AgentAccountError as error:
        return Removal(
            False, "looked", f"{path} cannot be verified ({error}) — the file was not removed"
        )
    if held is None:
        return Removal(True, "", "")
    if held.identity.which != expected.which:
        return Removal(
            False,
            "replaced",
            f"the file at {path} is not the one that was named — it was replaced; it was not removed",
        )
    if held.identity != expected:
        return Removal(
            False,
            "changed",
            f"the file at {path} was changed after it was recorded — it was not removed",
        )
    try:
        private = Path(
            tempfile.mkdtemp(prefix="." + path.name.lstrip(".") + ".", dir=str(path.parent))
        )
    except OSError as error:
        return Removal(
            False,
            "moved",
            f"no name of its own could be made next to {path} ({error}) — remove it by hand",
        )
    aside = private / path.name
    try:
        os.rename(path, aside)
    except FileNotFoundError:
        return Removal(True, "", _remove_the_private_directory(private))
    except OSError as error:
        note = _remove_the_private_directory(private)
        return Removal(
            False,
            "moved",
            f"{path} cannot be moved aside ({error}) — remove it by hand{note}",
        )
    try:
        directory = os.open(private, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as error:
        return Removal(
            False,
            "moved",
            f"the directory {private} cannot be opened ({error}) — the file is at {aside}; "
            "remove it by hand",
        )
    try:
        outcome = _the_moved_file_is_removed(path, private, directory, expected, held, content)
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(directory)
        raise
    problem = ""
    try:
        os.close(directory)
    except OSError as error:
        # The file IS gone, or it is not: a descriptor that cannot be closed
        # does not change that. The result has to say what actually happened,
        # so the error goes into the detail. The close is NOT tried again.
        problem = f"the directory {private} could not be closed ({error})"
    if outcome.gone:
        note = _remove_the_private_directory(private)
        detail = sync_the_directory(path.parent) + note
    else:
        detail = outcome.detail
    if problem:
        detail = f"{detail}; {problem}" if detail else problem
    return Removal(outcome.gone, outcome.reason, detail)


def _the_moved_file_is_removed(
    path: Path,
    private: Path,
    directory: int,
    expected: FileIdentity,
    held: Held,
    content: str | None,
) -> Removal:
    """The file that was MOVED ASIDE is removed — and what is left of it is said.

    The file is now at a name of this tool's own, inside a directory nobody
    else can write in. What is there is looked at again — by identity and by
    content — and only then removed. A file that is not the one that was
    named is put back where it was.
    """
    aside = private / path.name
    try:
        status = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
    except OSError as error:
        return Removal(
            False,
            "moved",
            f"the file that was moved aside to {aside} cannot be looked at ({error}) — "
            "remove it by hand",
        )
    if (status.st_dev, status.st_ino) != expected.which:
        problem = put_the_file_back(path, aside, directory)
        note = _remove_the_private_directory(private)
        return Removal(
            False,
            "swapped",
            f"the file at {path} is another file, not the one that was named — it was put back "
            f"where it was{problem}{note}",
        )
    try:
        moved = _held_in(directory, path.name)
    except OSError as error:
        return Removal(
            False,
            "moved",
            f"the file that was moved aside to {aside} cannot be read ({error}) — "
            "remove it by hand",
        )
    except AgentAccountError as error:
        problem = put_the_file_back(path, aside, directory)
        note = _remove_the_private_directory(private)
        return Removal(
            False,
            "changed",
            f"the file at {path} was changed after it was checked ({error}) — it was put back "
            f"where it was{problem}{note}",
        )
    if (moved.identity.size, moved.identity.sha256) != (
        expected.size,
        expected.sha256,
    ) or (moved.mode, moved.uid, moved.gid) != (
        held.mode,
        held.uid,
        held.gid,
    ):
        problem = put_the_file_back(path, aside, directory)
        note = _remove_the_private_directory(private)
        return Removal(
            False,
            "changed",
            f"the file at {path} was changed after it was checked — it was put back where it "
            f"was{problem}{note}",
        )
    if content is not None and moved.content != content.strip():
        problem = put_the_file_back(path, aside, directory)
        note = _remove_the_private_directory(private)
        return Removal(
            False,
            "changed",
            f"the file at {path} holds other content than the one that was written — it was "
            f"put back where it was{problem}{note}",
        )
    try:
        os.unlink(path.name, dir_fd=directory)
    except OSError as error:
        note = _remove_the_private_directory(private)
        return Removal(
            False,
            "unremoved",
            f"the file at {path} could not be removed ({error}) — it is at {aside}; "
            f"remove it by hand{note}",
        )
    return Removal(True, "", "")


def put_the_file_back(path: Path, aside: Path, directory: int) -> str:
    """Put a file back where it was — without replacing anything.

    The link is made WITHOUT following a symlink, so a link that was
    substituted is put back as a link, not as the file it points at. A path
    that was taken in the meantime is never overwritten: the file stays where
    it was put aside, and the operator is told where it is.

    The private name is given up afterwards, THROUGH the descriptor of the
    directory of this tool: the file lives on under the name it was put back
    at, and the directory can go away.
    """
    try:
        os.link(aside, path, follow_symlinks=False)
    except FileExistsError:
        return f" and {path} was taken by somebody else while it was moved aside; it is at {aside}"
    except OSError as error:
        return f" and it cannot be put back ({error}); it is at {aside}"
    try:
        os.unlink(path.name, dir_fd=directory)
    except OSError as error:
        return f" and the copy at {aside} cannot be removed ({error})"
    return ""


def _remove_the_private_directory(private: Path) -> str:
    """Take the directory of this tool's own away again — or say that it is still there.

    A directory that stays is a directory nobody knows about, in a directory
    `sudo` reads, so the operator is told where it is.
    """
    try:
        os.rmdir(private)
    except OSError as error:
        return f"; the directory {private} could not be removed ({error}) — remove it by hand"
    return ""


def sync_the_directory(directory: Path) -> str:
    """Make a directory entry durable — or say that it could not be.

    A removal that is not synced can come back after a crash, so this is not
    a formality: the caller has to be able to tell the operator that the host
    is not yet in the state the tool believes it is.
    """
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError as error:
        return f"the directory {directory} cannot be synced ({error}) — the change may not survive a crash"
    try:
        os.fsync(fd)
    except OSError as error:
        return f"the directory {directory} cannot be synced ({error}) — the change may not survive a crash"
    finally:
        # The sync is what makes the change durable; a descriptor that cannot
        # be closed does not undo it.
        with contextlib.suppress(OSError):
            os.close(fd)
    return ""
