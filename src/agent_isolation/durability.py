"""Make a write survive a power loss, and not only a killed process.

A `SIGKILL` ends the PROCESS: the bytes the kernel already accepted stay in
the page cache, and the next process reads them. A power loss ends the
MACHINE: the page cache is gone, and what survived is what reached the disk.

So a file that has to survive a power loss needs two things, and they are
not the same thing: its BYTES flushed, and its NAME flushed — because the
name of a file lives in the DIRECTORY that holds it, and a directory that
was not synced does not know about the file that was put into it.

And a directory that has to survive a power loss needs the same two things:
its own contents flushed, and its NAME flushed — because the name of a
directory lives in the parent that holds it.

This module has two things to do, and they are two things to do: sync a
directory, and create a directory whose name is made durable. The journal
and the publisher of the pool both need them, and they are not allowed to
import each other.
"""

from __future__ import annotations

import os
from pathlib import Path


def sync_the_directory(path: Path) -> None:
    """Make the ENTRIES of a directory durable.

    `fsync` on a directory flushes its entries: the names of the files and
    the directories inside it. It is what makes a `rename` survive a power
    loss — the rename changed a directory, and the directory has to be told.

    A filesystem that cannot sync a directory answers with an error, and the
    error is not swallowed: a write that cannot promise durability must not
    look like one that can.
    """
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def make_a_durable_directory(path: Path) -> None:
    """Create the directory — and make its NAME durable.

    A directory that was created but whose ENTRY was not synced is a
    directory the machine may forget: the parent does not know it, so the
    directory — and everything inside it — can be gone while the journal
    says it is there. The worst case is the ACL directory: the journal
    names a snapshot inside it, and a snapshot whose directory was
    forgotten is a rollback that has nothing to restore with.

    So every directory this tool creates is created with its name made
    durable: the parent is synced right after the creation. A CHAIN of
    directories is synced link by link, from the top — each new directory
    is made durable in ITS parent before the next one is created inside
    it.

    And a directory that is ALREADY there costs nothing: no mkdir and no
    sync. A repeated call must not turn into a stream of fsyncs.

    A sync that fails is NOT swallowed: the caller asked for a directory
    that survives a power loss, and a directory that might not is not the
    one it asked for.
    """
    missing: list[Path] = []
    current = Path(path)
    while not current.is_dir():
        missing.append(current)
        parent = current.parent
        if parent == current:
            break
        current = parent
    for directory in reversed(missing):
        try:
            os.mkdir(directory)
        except FileExistsError:
            if not directory.is_dir():
                raise
            # Somebody else made it in the meantime: the entry is theirs,
            # and it still has to be durable.
            sync_the_directory(directory.parent)
            continue
        sync_the_directory(directory.parent)
