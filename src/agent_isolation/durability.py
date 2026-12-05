"""Make a write survive a power loss, and not only a killed process.

A `SIGKILL` ends the PROCESS: the bytes the kernel already accepted stay in
the page cache, and the next process reads them. A power loss ends the
MACHINE: the page cache is gone, and what survived is what reached the disk.

So a file that has to survive a power loss needs two things, and they are
not the same thing: its BYTES flushed, and its NAME flushed — because the
name of a file lives in the DIRECTORY that holds it, and a directory that
was not synced does not know about the file that was put into it.

This is one helper, because there is one thing to do: sync a directory.
The journal and the publisher of the pool both need it, and they are not
allowed to import each other.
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
