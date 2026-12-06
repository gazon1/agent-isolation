"""One way to run a subprocess in the test suite.

Every command goes through here, so the three things a subprocess test has to
get right are decided once:

* argv, never a shell string. A shell is only used where the test is about
  shell behaviour, and then the fixed script and the dynamic arguments stay
  apart.
* a timeout, always. A command that hangs fails the test instead of the run.
  There is no way to turn it off: a timeout is a number of seconds, and None
  is refused.
* a diagnostic. When a command fails, the failure says what ran, how it ended
  and what it said, so nobody has to re-run it by hand to find out.

A timeout and a non-zero exit are DIFFERENT outcomes, so they are DIFFERENT
exceptions: CommandTimeout and CommandFailed. A command that had to be
cancelled says so, and does not look like a command that refused.

The timeout ends the command it started, not the tree that command spawned. A
grandchild that outlives its parent keeps running after the timeout; the helper
does not hunt it down. A test that needs the whole tree gone has to start it
in its own session and signal the group.
"""

from __future__ import annotations

import os
import shlex
import subprocess
from collections.abc import Mapping, Sequence
from typing import Any

#: Long enough for the slow fragments (an install runs for minutes), short
#: enough that a hung command does not hold the suite forever.
DEFAULT_TIMEOUT = 300.0


class CommandFailed(Exception):
    """The command ran and refused: a non-zero exit code."""

    def __init__(self, argv: Sequence[str], returncode: int, stdout: str, stderr: str):
        self.argv = list(argv)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        super().__init__(describe(argv, returncode, stdout, stderr))


class CommandTimeout(Exception):
    """The command was still running when its timeout expired."""

    def __init__(self, argv: Sequence[str], timeout: float, stdout: str = '', stderr: str = ''):
        self.argv = list(argv)
        self.timeout = timeout
        self.stdout = stdout
        self.stderr = stderr
        super().__init__(describe(argv, None, stdout, stderr, timeout=timeout))


def describe(
    argv: Sequence[str],
    returncode: int | None = None,
    stdout: str = '',
    stderr: str = '',
    timeout: float | None = None,
) -> str:
    """The diagnostic block: what ran, how it ended, what it said."""
    lines = [f'command: {shlex.join(str(item) for item in argv)}']
    if timeout is not None:
        lines.append(f'timeout: {timeout}s')
    if returncode is not None:
        lines.append(f'exit code: {returncode}')
    if stdout:
        lines.append(f'stdout:\n{stdout}')
    if stderr:
        lines.append(f'stderr:\n{stderr}')
    return '\n'.join(lines)


def run_command(
    argv: Sequence[str],
    *,
    timeout: float = DEFAULT_TIMEOUT,
    check: bool = True,
    cwd: str | os.PathLike[str] | None = None,
    env: Mapping[str, str] | None = None,
    stdin: Any = None,
    input: str | None = None,
    preexec_fn: Any = None,
) -> subprocess.CompletedProcess[str]:
    """Run argv and return the completed process.

    stdout and stderr are always captured, as text. check=True (the default)
    raises CommandFailed on a non-zero exit; check=False returns the result
    and leaves the exit code to the caller, which is how an EXPECTED refusal is
    tested. A timeout raises CommandTimeout, whatever check says: the command
    did not finish, which is not the same as a refusal.

    The timeout is mandatory. A command that never ends would hang the suite,
    so timeout=None is refused instead of quietly disabling the deadline.
    """
    if timeout is None:
        raise TypeError('the timeout is mandatory: pass a number of seconds, not None')
    if stdin is not None and input is not None:
        raise ValueError(
            'stdin and input cannot be used together: stdin is a stream to read from, '
            'input is text to write to it'
        )
    argv = [str(item) for item in argv]
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            cwd=cwd,
            env=env,
            stdin=stdin,
            input=input,
            preexec_fn=preexec_fn,
        )
    except subprocess.TimeoutExpired as exc:
        raise CommandTimeout(
            argv,
            exc.timeout if exc.timeout is not None else timeout,
            _as_text(exc.stdout),
            _as_text(exc.stderr),
        ) from exc
    if check and result.returncode != 0:
        raise CommandFailed(argv, result.returncode, result.stdout, result.stderr)
    return result


def bounded_run(argv, *, timeout: float):
    """Run argv with a timeout, and answer None when it does not finish.

    A command that does not finish, or does not exist, is not a reason to
    keep the caller waiting: the caller is told nothing and carries on. This
    is what a CLEANUP wants — the scope may be gone, the marker may not be
    removable, and neither is worth holding the suite for.
    """
    try:
        return run_command(argv, check=False, timeout=timeout)
    except (CommandTimeout, OSError):
        return None


def _as_text(value: Any) -> str:
    """What a stream holds, as text: bytes decode, text passes through."""
    if value is None:
        return ''
    if isinstance(value, bytes):
        return value.decode('utf-8', errors='replace')
    return str(value)
