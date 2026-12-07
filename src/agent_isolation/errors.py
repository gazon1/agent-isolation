"""What every refusal is, and the program name the messages tell the user to run.

No Click here: the CLI is the only layer that knows about exit codes and the
user-facing streams. Everything below it raises `AgentAccountError`.
"""

from __future__ import annotations

import sys

from pydantic import ValidationError

#: The program's name, for the messages that name the command to run next.
SELF_NAME = "agent-account"


class AgentAccountError(Exception):
    """A refusal or a failed step. The CLI prints it and exits 2."""


def eprint(*args: object, **kwargs: object) -> None:
    print(*args, file=sys.stderr, **kwargs)


def with_the_cause(message: str, error: BaseException) -> str:
    """The message of a refusal, WITH THE CAUSE THAT EXPLAINS IT.

    A refusal is not always the whole story: an interrupt that landed while a
    cleanup was running is raised as the refusal's CAUSE, and the operator has
    to see it -- the refusal says what could not be done, and the cause says
    that the operator's own Ctrl-C is why. So the cause is named in the line
    the operator reads.

    ONLY AN EXPLICIT CAUSE IS NAMED. A `raise ... from None` says "this error
    has no cause", and that is the author's word about it, so nothing is added
    to the message.
    """
    cause = error.__cause__
    if cause is None:
        return message
    return f"{message} (caused by {type(cause).__name__}: {cause})"


def describe_validation_error(error: ValidationError) -> str:
    parts = []
    for item in error.errors(include_url=False):
        where = ".".join(str(part) for part in item["loc"])
        message = item["msg"].removeprefix("Value error, ")
        parts.append(f"{where}: {message}" if where else message)
    return "; ".join(parts)
