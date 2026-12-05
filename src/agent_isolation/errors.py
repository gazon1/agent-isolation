"""What every refusal is, and the program name the messages tell the user to run.

No Click here: the CLI is the only layer that knows about exit codes and the
user-facing streams. Everything below it raises `AgentAccountError`.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from enum import StrEnum

from pydantic import ValidationError

#: The program's name, for the messages that name the command to run next.
SELF_NAME = "agent-account"


class AgentAccountError(Exception):
    """A refusal or a failed step. The CLI prints it and exits 2."""


class AccountKept(AgentAccountError):
    """A resource that was KEPT ON PURPOSE, and not lost.

    It is not a failure: nothing was broken, and the step did what it was
    asked to do. The resource is still there because it could not be proven to
    be this tool's — its identity is not the one this apply gave it — and
    taking it away would have taken somebody else's resource.

    So the compensation says so in its report: a resource that is still there
    has to be named, or the report claims a host that is not the one.
    """


class CompensationStatus(StrEnum):
    """How far the compensation of a failed phase got.

    THREE answers, because "the failed phase was taken back" and "the failed
    phase was taken back, except for the pool, which was kept on purpose" are
    different facts about the host, and a report that cannot say the second one
    would have to say the first one — which is a lie.
    """

    #: Everything in scope was taken back.
    COMPLETED = "completed"
    #: Some of it was taken back, or some of it was kept on purpose.
    PARTIAL = "partial"
    #: Nothing in scope could be taken back.
    FAILED = "failed"


class ResourceOutcome(StrEnum):
    """What became of ONE resource of a compensated phase.

    The compensation says more than "the host is not the way it was": it says
    what happened to each resource it had to decide about. The journal then
    follows THAT and not a second look at the host — a resource that is still
    there is not proof of anything, and a claim the journal keeps for a
    resource somebody else owns is a claim that makes a later rollback delete
    somebody else's account.

    FOUR answers, because four things can happen to a resource:

    * REMOVED — it is gone, and the claim about it goes with it;
    * RETAINED_OWNED — it is still there and it IS this tool's: the removal
      failed, so the claim AND the identity stay, and a later rollback can
      act on it safely;
    * RETAINED_UNOWNED — it is still there and it is NOT this tool's: the
      identity did not match, so no ownership claim survives it;
    * FAILED_UNKNOWN — nobody could tell: the state could not be read, or the
      removal failed before the identity was confirmed. The claim is not
      proven either way, so it is kept as UNRESOLVED and no destructive
      rollback may act on it.
    """

    REMOVED = "removed"
    RETAINED_OWNED = "retained_owned"
    RETAINED_UNOWNED = "retained_unowned"
    FAILED_UNKNOWN = "failed_unknown"


@dataclass(frozen=True)
class CompensationReport:
    """What the compensation of a failed phase DID, and what it did not do.

    A VALUE, not an exception. The failure of the phase is the error the
    operator sees, and this report is told BESIDE it: the compensation never
    replaces the original failure, and it is never reported as successful
    unless it completed.
    """

    status: CompensationStatus
    #: What was taken back, and — when the status is not COMPLETED — what was
    #: NOT taken back, in the operator's words.
    detail: str
    #: What became of each resource the compensation had to decide about, by
    #: the journal's key. The journal reconciles its claims from THIS and not
    #: from a second look at the host: the compensation already looked, and
    #: it knows which of its resources are still this tool's.
    outcomes: tuple[tuple[str, ResourceOutcome], ...] = ()

    @property
    def completed(self) -> bool:
        """True only when EVERYTHING in scope was taken back."""
        return self.status is CompensationStatus.COMPLETED

    def outcome_for(self, key: str) -> ResourceOutcome | None:
        """What became of the resource under this journal key — or None when
        the compensation had no opinion about it.
        """
        for name, outcome in self.outcomes:
            if name == key:
                return outcome
        return None


def eprint(*args: object, **kwargs: object) -> None:
    print(*args, file=sys.stderr, **kwargs)


def describe_validation_error(error: ValidationError) -> str:
    parts = []
    for item in error.errors(include_url=False):
        where = ".".join(str(part) for part in item["loc"])
        message = item["msg"].removeprefix("Value error, ")
        parts.append(f"{where}: {message}" if where else message)
    return "; ".join(parts)
