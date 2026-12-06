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

THE TIMEOUT DOES NOT WAIT FOR THE TREE EITHER. A descendant that inherited
stdout keeps the pipe open, and a helper that waited for the end of that pipe
would sit there long after the command it started is gone. So the timeout
ends the WAITING: the command it started is killed and reaped, the pipes are
closed, and whatever a descendant does with them afterwards is the
descendant's own business.

THE TIMEOUT AND THE CLEANUP ARE TWO CLOCKS. The timeout is the deadline of
the COMMAND: when it falls, the helper stops waiting for the command. Ending
the command takes a moment more, and that moment is bounded by its own
grace (CLEANUP_GRACE), so a command that ignores the kill is not waited for
forever either: the helper gives up and says so.

AND A COMMAND THAT COULD NOT BE ENDED IS SAID SO. The timeout and the
cleanup are two facts: a command that is still running after the helper
finished is a leftover of the test, and the test hears about it instead of
being told that the cleanup was done.
"""

from __future__ import annotations

import contextlib
import os
import shlex
import subprocess
from collections.abc import Mapping, Sequence
from typing import Any

#: Long enough for the slow fragments (an install runs for minutes), short
#: enough that a hung command does not hold the suite forever.
DEFAULT_TIMEOUT = 300.0

#: How long the helper waits for a command it has to end to really be gone.
#: It is SEPARATE from the command's timeout on purpose: the timeout says
#: when to stop waiting for the command, and this says how long the ending
#: itself may take. So a call may take its timeout PLUS this grace, and
#: never longer.
CLEANUP_GRACE = 5.0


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


class CommandCleanupFailed(CommandTimeout):
    """The command ran out of time AND could not be ended.

    A TIMEOUT is one fact: the command did not finish in time. Whether the
    helper managed to end it is a SECOND fact, and a different one: a
    command that is still running after the helper is done is a leftover of
    the test, and the test has to hear about it instead of being told that
    the cleanup finished.
    """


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

    The timeout is the deadline of the COMMAND. When it falls the helper
    ends what it started, and that ending may take up to CLEANUP_GRACE more:
    a call may therefore take its timeout plus that grace. A command that
    could not be ended says so with CommandCleanupFailed, which is a
    CommandTimeout with the second fact attached.
    """
    if timeout is None:
        raise TypeError('the timeout is mandatory: pass a number of seconds, not None')
    if stdin is not None and input is not None:
        raise ValueError(
            'stdin and input cannot be used together: stdin is a stream to read from, '
            'input is text to write to it'
        )
    argv = [str(item) for item in argv]
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE if input is not None else stdin,
        text=True,
        cwd=cwd,
        env=env,
        preexec_fn=preexec_fn,
    )
    try:
        out, err = proc.communicate(input=input, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        ended = _end_the_command(proc)
        failure = CommandTimeout if ended else CommandCleanupFailed
        raise failure(
            argv,
            exc.timeout if exc.timeout is not None else timeout,
            _as_text(exc.stdout),
            _as_text(exc.stderr),
        ) from exc
    result = subprocess.CompletedProcess(argv, proc.returncode, out, err)
    if check and result.returncode != 0:
        raise CommandFailed(argv, result.returncode, result.stdout, result.stderr)
    return result


def _end_the_command(proc: subprocess.Popen) -> bool:
    """End a command that ran out of time, and stop waiting for it.

    Returns whether the command is really gone: `False` means the helper
    killed it and it is still there, which the caller has to report.

    THE COMMAND IT STARTED IS KILLED AND REAPED. It is the command the
    helper started, so it is the command the helper ends; the child is
    waited for, so it does not stay behind as a zombie. A child that is
    still there when the wait is over is REPORTED: the helper says it could
    not end what it started, and the caller hears it.

    THE PIPES ARE CLOSED, NOT READ TO THE END. A descendant that inherited
    stdout keeps it open, and reading it to the end would wait for that
    descendant instead of for the command: so the pipes are closed and the
    helper is done. The descendant keeps running - the helper never hunted
    the tree down, and it does not start now.
    """
    with contextlib.suppress(OSError):
        proc.kill()
    try:
        proc.wait(timeout=CLEANUP_GRACE)
    except subprocess.TimeoutExpired:
        ended = False
    else:
        ended = True
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe is not None:
            with contextlib.suppress(OSError):
                pipe.close()
    return ended


def _as_text(value: Any) -> str:
    """What a stream holds, as text: bytes decode, text passes through."""
    if value is None:
        return ''
    if isinstance(value, bytes):
        return value.decode('utf-8', errors='replace')
    return str(value)
