"""The markers a test host needs: a directory that carries one, a file that is pinned.

The proof that a heavy directory is this tool's is a MARKER: a random token
written into the directory when it was published. The proof that a closed
slot file is the file this tool closed is a PIN: a hard link to it, in a
directory only root may write in.

The tests build their hosts by hand, so they have to mark them by hand too —
and they have to do it the way the tool does it, or the rollback is right to
keep what it finds.
"""

import os
from pathlib import Path

from agent_isolation import claims
from agent_isolation.heavy import base_dir, pool_dir
from agent_isolation.state import State


def mark_a_directory(directory: Path) -> str:
    """Give a directory the marker this tool's directories carry."""
    token = claims.new_marker()
    claims.write_marker(directory, token)
    return token


def the_proof_of(directory: Path, token: str) -> str:
    """The proof the journal keeps for a directory this tool made."""
    status = os.lstat(directory)
    return claims.encode_proof(status.st_dev, status.st_ino, token)


def pin_a_file(pins: Path, path: Path) -> str:
    """Pin a file, and return the name of the pin that holds it."""
    descriptor = os.open(path, os.O_RDONLY)
    try:
        return claims.pin_a_descriptor(pins, descriptor)
    finally:
        os.close(descriptor)


def a_journal_that_owns(cfg, *keys: str, adopted: tuple[str, ...] = ()) -> State:
    """The journal that says these heavy directories are OURS -- with the proof.

    A record that names a directory and not a marker proves nothing: the
    rollback keeps what it cannot prove, and so does a test that wants the
    pool removed. So a test that says "this pool is ours" has to say it the
    way the tool says it: the directory carries a MARKER, and the journal
    keeps the marker and the identity of the object the marker was written
    into.

    A directory that is not there carries no marker -- and a journal that
    names it is a journal about a name. The proof is written anyway: the
    directory is ABSENT, and there is nothing to undo.
    """
    owned: dict[str, str] = {}
    proofs: dict[str, str] = {}
    for key in keys:
        path = pool_dir(cfg) if key == 'heavy-pool' else base_dir(cfg)
        token = claims.new_marker()
        if path.is_dir():
            claims.write_marker(path, token)
            proofs[key] = the_proof_of(path, token)
        else:
            proofs[key] = claims.encode_proof(0, 0, token)
        owned[key] = 'created'
    # An ADOPTED directory is one this tool did not make: it is named, and
    # it is not ours -- and no marker is stamped onto it, because a marker
    # may not be put onto an object this tool did not create.
    owned.update(dict.fromkeys(adopted, 'adopted'))
    return State(owned=owned, proofs=proofs)
