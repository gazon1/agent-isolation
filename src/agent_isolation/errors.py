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


def describe_validation_error(error: ValidationError) -> str:
    parts = []
    for item in error.errors(include_url=False):
        where = ".".join(str(part) for part in item["loc"])
        message = item["msg"].removeprefix("Value error, ")
        parts.append(f"{where}: {message}" if where else message)
    return "; ".join(parts)
