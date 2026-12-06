"""The unfinished work of an apply, settled against what the host holds.

An apply that is killed leaves two things behind: a phase that did not
finish, and a retirement that did not finish. Both are recorded in the
journal BEFORE the change they describe, and both are settled here — by the
next apply and by the next rollback.

The rules are the same in both places:

* a retirement is PUT BACK: the modes it changed are restored, and a mode
  that cannot be restored is a refusal that says why;
* a phase is SETTLED: the resources it was going to create are looked at on
  the host, and the ones that carry the number this apply reserved for them
  are this tool's. The ones that do not are left alone, and the operator is
  told to look at them: a rollback that removed them would remove somebody
else's account.

The host answers in THREE states, and the third one is not the first one:
ABSENT (observed to be gone), PRESENT (found, with the identity it
carries) and UNKNOWN (the host could not be asked). UNKNOWN IS NEVER
ABSENT: a resource nobody could look at is a resource nobody saw.
"""

from __future__ import annotations

import errno
import stat
from pathlib import Path

from .accounts import SystemAccounts
from .config import Config
from .heavy import SlotFile, base_dir, pool_dir, restore_the_modes_of
from .state import Journal, Observation, RecoveryOutcome, resolve_pending


def collect_the_facts_of_the_pending_phase(
    accounts: SystemAccounts, cfg: Config
) -> dict[str, Observation]:
    """What the host holds NOW, for the resources an unfinished phase wanted to create.

    The IDENTITY of a resource is its number: the uid of an account, the gid
    of a group. A directory carries none, and is told apart by the device and
    the inode it holds — a directory that took the name after this apply made
    one is somebody else's, and the fact says so.
    """
    account = accounts.passwd(cfg.agent_user)
    group = accounts.group(cfg.agent_group)
    own_group = accounts.group(cfg.agent_user)
    return {
        "user": Observation(
            "present" if account is not None else "absent",
            uid=account.uid if account is not None else None,
        ),
        "group": Observation(
            "present" if group is not None else "absent",
            gid=group.gid if group is not None else None,
        ),
        "own-group": Observation(
            "present" if own_group is not None else "absent",
            gid=own_group.gid if own_group is not None else None,
        ),
        "heavy-base": observe_a_directory(base_dir(cfg)),
        "heavy-pool": observe_a_directory(pool_dir(cfg)),
    }


def observe_a_directory(path: Path) -> Observation:
    """What a path holds NOW: absent, present as a directory, or unknown.

    ONLY "it is not there" is an absence, and only when the host said so
    with ENOENT. Every other error — a permission that was refused, an I/O
    error, a stale handle — means the question was NOT answered, and the
    answer is UNKNOWN. An unknown is never an absence: a resource nobody
    could look at is a resource nobody saw.

    A path that is there and is NOT a directory is PRESENT, and it is not
    the directory this tool made: the fact says so, and the caller keeps it.
    """
    try:
        info = path.lstat()
    except OSError as error:
        if error.errno == errno.ENOENT:
            return Observation("absent")
        return Observation("unknown")
    return Observation(
        "present",
        device=info.st_dev,
        inode=info.st_ino,
        directory=stat.S_ISDIR(info.st_mode),
    )


def observe_a_path(path: Path) -> Observation:
    """What a path holds NOW: absent, present, or unknown.

    THE SAME THREE STATES a directory is observed in, for a path of any
    kind: the file at the sudoers path. Only ENOENT is an absence: every
    other error -- a permission that was refused, an I/O error, a stale
    handle -- means the question was NOT answered, and the answer is
    UNKNOWN. An unknown is never an absence: a path nobody could look at
    is a path nobody saw.

    THE NAME IS ASKED ABOUT, NOT WHAT A LINK POINTS AT. A link is an
    entry of its own, and a link that is BROKEN is an entry all the same:
    the name is taken, and the file this tool wrote is not there any more.
    Following the link would call that an absence -- and an absence is what
    ends a rollback and takes the journal with it. So the entry is looked
    at AS ITSELF: a link is PRESENT, and it is not a file this tool wrote.
    """
    try:
        info = path.lstat()
    except OSError as error:
        if error.errno == errno.ENOENT:
            return Observation("absent")
        return Observation("unknown")
    return Observation("present", device=info.st_dev, inode=info.st_ino)


def settle_the_pending_phase(
    journal: Journal,
    accounts: SystemAccounts,
    cfg: Config,
    *,
    finished: bool = False,
    dry_run: bool = False,
    write_partial: bool = False,
) -> RecoveryOutcome:
    """Settle the phase that did not finish.

    THE PHASE THAT RAN TO THE END is settled by what it did: everything it
    was going to create, it created — and the claim carries the identity it
    was observed with, so a later rollback can confirm it. The phase that was
    interrupted is settled by what the HOST holds: a resource that is there
    and carries the number this apply reserved is this apply's, and a
    resource that is not there was never created.

    The settled state is RETURNED, and it is written only when the run is
    not a plan: a plan changes nothing, not even the journal.

    The RESULT is returned as a value: the state it settled on, the notes
    the operator reads, and the resources that stayed UNRESOLVED. A caller
    decides on the resources — an apply that may not go on and a rollback
    that may not finish both read that list, not the wording of a warning.

    Nothing is settled when no phase is unfinished: the journal is not
    written, and the run continues as it was.
    """
    state = journal.state
    if not state.pending:
        return RecoveryOutcome(state=state, notes=(), unresolved=())
    facts = collect_the_facts_of_the_pending_phase(accounts, cfg)
    if dry_run:
        return resolve_pending(state, facts, finished=finished)
    return journal.resolve_pending(facts, finished=finished, write_partial=write_partial)


def restore_an_unfinished_retirement(journal: Journal) -> list[str]:
    """Put back the modes of a retirement that did not finish.

    The record is cleared when the modes are back — or when there was nothing
    to put back: a file that is gone needs nothing, and a file that still
    carries its own mode was never changed.

    A mode that could NOT be put back is a problem, and the record STAYS:
    the next run tries again, and the caller refuses with the reason why.
    """
    record = journal.state.retirement
    if record is None:
        return []
    problems = restore_the_modes_of(
        [SlotFile(Path(slot.path), slot.mode, slot.device, slot.inode) for slot in record.slots]
    )
    if problems:
        return list(problems)
    journal.clear_retirement()
    return []
