"""Subprocess execution: the only way this tool changes the host.

`Result` and `Runner` know nothing about provisioning. The environment is built,
never inherited, and `--dry-run` lives here so every verb gets it from one place.
"""

from __future__ import annotations

import atexit
import contextlib
import enum
import math
import os
import shlex
import stat
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from process_kit import (
    Cancelled,
    Capped,
    CaptureFailed,
    CommandSpec,
    DirectChildOnly,
    Exited,
    IncompleteCapture,
    LeftRunning,
    ProcessPolicy,
    SpawnFailed,
    SpawnFailureKind,
    StreamMode,
    TimedOut,
    left_running_of,
    run,
    stop_left_running,
)

from .errors import AgentAccountError

#: Runner reports 125 when captured output is not whole. This is not a reserved
#: command status: a real command may also exit 125. The cases are distinguished
#: by the capture diagnostic and by Runner returning no partial output.
CAPTURE_FAILED_RC = 125


class ResultKind(enum.Enum):
    """How Runner obtained a result, independent of the command's exit code."""

    EXITED = "exited"
    SPAWN_FAILED = "spawn_failed"
    TIMED_OUT = "timed_out"
    CAPTURE_INCOMPLETE = "capture_incomplete"
    CAPTURE_FAILED = "capture_failed"
    CAPPED = "capped"


@dataclass(frozen=True)
class Result:
    rc: int
    out: str = ""
    err: str = ""
    kind: ResultKind | None = field(default=None, compare=False)


TRUSTED_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
TRUSTED_TMP_PARENT = Path("/var/lib/agent-isolation")

#: Children this user cannot signal, kept until they die on their own.
#:
#: process-kit hands a child that refused the signal back as a closed
#: `LeftRunning` handle. The Runner keeps the handle and uses only its public
#: pid to ask whether that direct child has ended; the process itself is never
#: signalled or reaped outside the library.
#:
#: They are NOT forgotten: look-at-exit below polls each handle once,
#: best-effort. A child that died by then is reaped through the library;
#: a child that is still running is left to the OS — exit is not a place to
#: wait, and a failed stop is never reported as a stopped child.
_LEFT_RUNNING: list[LeftRunning] = []


def _reap_left_running() -> None:
    """Poll each retained child once at exit, and reap only an exited one.

    This preserves the old at-exit contract: one best-effort look, no second
    signal, no renewed grace period, and no wait for a live process. A direct
    child that has ended is still a zombie, so process-kit can reap it without
    signalling when `stop_left_running` is called. A child that is still alive
    is left untouched for the OS.
    """
    for child in list(_LEFT_RUNNING):
        with contextlib.suppress(Exception):
            if _left_running_exited(child) and stop_left_running(child):
                _LEFT_RUNNING.remove(child)


def _left_running_exited(child: LeftRunning) -> bool:
    """Has this direct child ended, without reaping or signalling it?

    process-kit 0.3.0 exposes the child's pid and `stop_left_running`, but no
    public poll operation. `waitid(WNOWAIT)` is the minimal adapter: it asks
    the kernel about exactly the child the handle owns and leaves it reapable
    for process-kit. A group handle is never treated as an exited child.
    """
    if child.stands_for_group:
        return False
    try:
        state = os.waitid(
            os.P_PID,
            child.pid,
            os.WEXITED | os.WNOHANG | os.WNOWAIT,
        )
    except (ChildProcessError, OSError):
        # Lost ownership is not proof that this run may report a clean stop.
        # Keep the handle and let the library remain the authority.
        return False
    return state is not None and state.si_pid == child.pid


atexit.register(_reap_left_running)


def _retain_left_running(child: LeftRunning | None) -> None:
    """Keep a handed-back child as an owned resource until it is gone.

    The deadline is already spent, so nothing here waits: the handle is
    retained for the one-poll-at-exit path, and it is not discarded just
    because a stop did not take.
    """
    if child is not None:
        _LEFT_RUNNING.append(child)


def trusted_tmp_parent() -> Path:
    """Trusted parent for privileged temporary files.

    Inherited TMPDIR may be writable by the caller (or be in a non-sticky world-
    writable directory), which makes temp file names replaceable. Privileged
    config/vars/staging must live under a trusted 0700 parent. The default
    /var/lib/agent-isolation must be root-owned; an explicit
    AGENT_ISOLATION_TRUSTED_TMP override must be owned by the current euid (used
    by tests/runs in isolated environments). Non-root runs without an override
    use a user-owned 0700 directory under XDG_RUNTIME_DIR or the system temp dir.
    """
    override = os.environ.get("AGENT_ISOLATION_TRUSTED_TMP")
    if override:
        parent = Path(override)
    elif os.geteuid() == 0:
        parent = TRUSTED_TMP_PARENT
    else:
        base = os.environ.get("XDG_RUNTIME_DIR") or tempfile.gettempdir()
        parent = Path(base) / "agent-isolation"
    try:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as error:
        raise AgentAccountError(f"cannot create trusted temp parent {parent}: {error}") from error
    try:
        st = os.lstat(parent)
    except OSError as error:
        raise AgentAccountError(f"cannot stat trusted temp parent {parent}: {error}") from error
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise AgentAccountError(f"trusted temp parent {parent} is not a directory")
    if override or os.geteuid() != 0:
        owner_ok = st.st_uid == os.geteuid()
    else:
        owner_ok = st.st_uid == 0
    if not owner_ok:
        owner = f"uid {os.geteuid()}" if (override or os.geteuid() != 0) else "root"
        raise AgentAccountError(f"trusted temp parent {parent} is owned by uid {st.st_uid}, not {owner}")
    # WRITE is the risk, not traverse. `install.sh` creates this parent 0711 on
    # purpose: the unprivileged build must reach the staging directory it owns
    # inside it, and a 0700 parent makes that impossible (measured on Fedora 43).
    # Traverse alone exposes nothing — the staging directories and this tool's own
    # ansible temp dir are 0700, so a stranger can name a path but not list, enter
    # or alter what is there. The same rule `assert_trusted` applies.
    if st.st_mode & 0o022:
        raise AgentAccountError(f"trusted temp parent {parent} is group/world writable")
    return parent


def _safe_subprocess_env(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """A minimal environment for privileged or security-sensitive subprocesses.

    The caller's environment is untrusted: PATH/PYTHON*/UV*/GIT*/ANSIBLE*/TMPDIR
    can redirect binary, module, or temp-file resolution. We keep a small
    allowlist and set fixed PATH/locale. For root, TMPDIR is forced to a trusted
    root-owned parent; for non-root, inherited TMPDIR is dropped and the system
    default temp directory is used.
    """
    base = dict(os.environ if environ is None else environ)
    allowed = {"HOME", "LANG", "LC_CTYPE", "LC_MESSAGES", "LOGNAME", "SHELL", "TERM", "TZ", "USER"}
    env: dict[str, str] = {}
    for key, value in base.items():
        if key in allowed and not key.startswith(("ANSIBLE_", "GIT_", "PYTHON", "UV_")):
            env[key] = value
    env["PATH"] = TRUSTED_PATH
    lang = env.get("LANG", "")
    if not lang.upper().endswith(("UTF-8", "UTF8")):
        lang = "C.UTF-8"
    env["LANG"] = lang
    env["LC_ALL"] = "C"
    if os.geteuid() == 0 or os.environ.get("AGENT_ISOLATION_TRUSTED_TMP"):
        env["TMPDIR"] = str(trusted_tmp_parent())
    else:
        env["TMPDIR"] = tempfile.gettempdir()
    return env


class Runner:
    """The only way this script changes the host, and the owner of --dry-run.

    `run` changes state: under --dry-run it prints the command and does nothing,
    otherwise it executes it and FAILS when it fails. `capture` only reads and
    always executes, dry-run or not (the plan has to be computed from the host).
    `do` is `run` for steps that are not a command (removing the state files).
    """

    def __init__(self, dry_run: bool = False, environ: Mapping[str, str] | None = None):
        self.dry_run = dry_run
        self.env = _safe_subprocess_env(environ)

    # the single seam a test replaces
    def _exec(
        self,
        argv: Sequence[str],
        input_text: str | None,
        capture: bool,
        timeout: float | None = None,
    ) -> Result:
        """Run the command and answer with its result.

        `timeout` is the caller's DEADLINE, in seconds: a command that does
        not answer in time is a FAILED command and not a traceback, so a
        caller that asked a question with a deadline gets an answer it can
        act on. 124 is the exit code a timeout is reported as.

        THE DEADLINE IS A WAIT, NOT A KILL. The shared process library (process-kit)
        runs the direct child under DirectChildOnly: the child is killed when it can
        be, and the answer returns on time. A child this user cannot signal is left
        to die on its own and retained for best-effort later polling/reaping (including
        the existing one-poll-at-exit behavior).
        """
        data = None if input_text is None else input_text.encode("utf-8", "surrogateescape")
        # The streams the old code chose: inherited only for a plain `run`
        # with nothing to feed it. As soon as output is wanted back — by
        # `capture`, or by a stdin payload the old unbounded path captured
        # alongside — both streams are pipes.
        streams = (
            StreamMode.INHERITED
            if not capture and data is None
            else StreamMode.CAPTURED
        )
        # A zero or negative number is the old immediate-timeout contract.
        # Other invalid values are validation errors: process-kit raises for
        # them, and Runner must not disguise that exception as a timeout.
        expired = False
        if isinstance(timeout, int) and not isinstance(timeout, bool):
            expired = timeout <= 0
        elif isinstance(timeout, float):
            expired = math.isfinite(timeout) and timeout <= 0
        if expired:
            return Result(
                124,
                "",
                f"{shlex.join(argv)}: timed out after {timeout}s",
                ResultKind.TIMED_OUT,
            )
        try:
            raw = run(
                CommandSpec(argv[0], argv[1:], env=self.env),
                # DirectChildOnly, explicitly: no new session or process
                # group, best-effort direct-child signal only, and no cap —
                # nothing here turns on a byte limit the old code did not have.
                ProcessPolicy(strategy=DirectChildOnly(), timeout=timeout, streams=streams),
                stdin=data,
                inherit_stdin=data is None,
            )
        except BaseException as error:
            # process-kit raises for refusals and failures that are not an
            # ordinary spawn failure: an unsupported host, a broken internal
            # invariant, an invalid policy. Keep any child the error carries
            # for later cleanup, but do not disguise the exception as 126.
            _retain_left_running(left_running_of(error))
            raise
        _retain_left_running(raw.left_running)
        if isinstance(raw.outcome, SpawnFailed):
            if raw.outcome.kind is SpawnFailureKind.MISSING_EXECUTABLE:
                return Result(127, "", f"{argv[0]}: command not found", ResultKind.SPAWN_FAILED)
            return Result(126, "", f"{argv[0]}: {raw.outcome.message}", ResultKind.SPAWN_FAILED)
        if isinstance(raw.outcome, TimedOut):
            # No partial output on timeout, as before: the deadline is the
            # answer, and the diagnostic names it.
            return Result(
                124,
                "",
                f"{shlex.join(argv)}: timed out after {timeout}s",
                ResultKind.TIMED_OUT,
            )
        if isinstance(raw.outcome, Cancelled):
            # Runner has no cancellation source. A cancelled outcome here is
            # a library/adaptor disagreement, not a timeout and not a result.
            raise RuntimeError("process-kit returned Cancelled, but Runner supplied no cancellation")
        if isinstance(raw.outcome, IncompleteCapture):
            # The child may have exited 0, but a descendant still held a pipe
            # open: the bytes are a prefix, not the command's answer.
            return Result(
                CAPTURE_FAILED_RC,
                "",
                f"{shlex.join(argv)}: output capture incomplete",
                ResultKind.CAPTURE_INCOMPLETE,
            )
        if isinstance(raw.outcome, CaptureFailed):
            # A pipe failed under process-kit. The child's exit status, even
            # 0, says nothing about output that never reached us.
            return Result(
                CAPTURE_FAILED_RC,
                "",
                f"{shlex.join(argv)}: output capture failed",
                ResultKind.CAPTURE_FAILED,
            )
        if isinstance(raw.outcome, Capped):
            # No cap is set above, but a capped prefix must fail closed too.
            return Result(
                CAPTURE_FAILED_RC,
                "",
                f"{shlex.join(argv)}: output capture was capped",
                ResultKind.CAPPED,
            )
        if not isinstance(raw.outcome, Exited):
            raise RuntimeError(f"process-kit returned an unknown outcome: {raw.outcome!r}")
        if raw.returncode is None:
            raise RuntimeError("process-kit returned Exited without an exit status")
        return Result(
            raw.returncode,
            raw.stdout.decode("utf-8", "surrogateescape"),
            raw.stderr.decode("utf-8", "surrogateescape"),
            ResultKind.EXITED,
        )

    def plan(self, line: str) -> None:
        """A line of the plan: printed under --dry-run, silent otherwise."""
        if self.dry_run:
            print(line)

    def run(self, *argv: str, tolerate: bool = False) -> None:
        # `tolerate` is the explicit opt-in for a step whose failure is expected
        # and harmless. It is never silent: the step is still printed under --dry-run.
        if self.dry_run:
            print(shlex.join(argv))
            return
        result = self._exec(argv, None, capture=False)
        if result.rc != 0 and not tolerate:
            raise AgentAccountError(f"step failed ({result.rc}): {shlex.join(argv)}")

    def capture(
        self,
        *argv: str,
        input_text: str | None = None,
        timeout: float | None = None,
    ) -> Result:
        """Read the answer of a command, with a deadline if the caller has one.

        The deadline is handed to the seam only when there IS one, so a test
        that replaces the seam does not have to know about it.
        """
        if timeout is None:
            return self._exec(argv, input_text, capture=True)
        return self._exec(argv, input_text, capture=True, timeout=timeout)

    def do(self, label: str, fn: Callable[[], None]) -> None:
        if self.dry_run:
            print(f"# {label}")
        else:
            fn()
