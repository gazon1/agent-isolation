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
"""

from __future__ import annotations

from pathlib import Path

from .accounts import SystemAccounts
from .config import Config
from .heavy import SlotFile, base_dir, pool_dir, restore_the_modes_of
from .state import Journal, PendingFact, State, resolve_pending


def collect_the_facts_of_the_pending_phase(accounts: SystemAccounts, cfg: Config) -> dict[str, PendingFact]:
    """What the host holds NOW, for the resources an unfinished phase wanted to create.

    The number a resource carries is its identity: the uid of an account, the
    gid of a group. A directory has none — nothing about a directory says
    whose it is — so it is settled by whether it is there at all.
    """
    account = accounts.passwd(cfg.agent_user)
    group = accounts.group(cfg.agent_group)
    own_group = accounts.group(cfg.agent_user)
    return {
        "user": PendingFact(account is not None, account.uid if account is not None else None),
        "group": PendingFact(group is not None, group.gid if group is not None else None),
        "own-group": PendingFact(own_group is not None, own_group.gid if own_group is not None else None),
        "heavy-base": PendingFact(base_dir(cfg).exists()),
        "heavy-pool": PendingFact(pool_dir(cfg).exists()),
    }


def settle_the_pending_phase(
    journal: Journal,
    accounts: SystemAccounts,
    cfg: Config,
    *,
    finished: bool = False,
    dry_run: bool = False,
) -> tuple[State, list[str]]:
    """Settle the phase that did not finish.

    THE PHASE THAT RAN TO THE END is settled by what it did: everything it
    was going to create, it created. The phase that was interrupted is
    settled by what the HOST holds: a resource that is there and carries
    the number this apply reserved is this apply's, and a resource that is
    not there was never created.

    The settled state is RETURNED, and it is written only when the run is
    not a plan: a plan changes nothing, not even the journal.

    Nothing is settled when no phase is unfinished: the journal is not
    written, and the run continues as it was.
    """
    state = journal.state
    if not state.pending:
        return state, []
    facts = collect_the_facts_of_the_pending_phase(accounts, cfg)
    if dry_run:
        return resolve_pending(state, facts, finished=finished)
    return journal.resolve_pending(facts, finished=finished)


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
