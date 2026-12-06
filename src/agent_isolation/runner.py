"""Subprocess execution: the only way this tool changes the host.

`Result` and `Runner` know nothing about provisioning. The environment is built,
never inherited, and `--dry-run` lives here so every verb gets it from one place.
"""

from __future__ import annotations

import atexit
import contextlib
import os
import shlex
import stat
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .errors import AgentAccountError


@dataclass(frozen=True)
class Result:
    rc: int
    out: str = ""
    err: str = ""


TRUSTED_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
TRUSTED_TMP_PARENT = Path("/var/lib/agent-isolation")

#: Children this user cannot signal, kept until they die on their own.
#:
#: They are NOT forgotten: a forgotten `Popen` is a warning at collection
#: time, and a warning is not a lifecycle. So they stay here — and they are
#: looked at at exit: a child of ours that has died is a ZOMBIE until
#: somebody waits for it, and the only somebody here is us. That look is ONE
#: poll, and it is not a wait: a child that is still running at exit is left
#: to the OS, not waited for here.
_ABANDONED: list[subprocess.Popen] = []


def _reap_abandoned() -> None:
    """Reap the children we could not kill, IF they are gone.

    One poll each, at exit: the ones that have died by then are reaped, and
    the ones that have not are left alone — this never waits for a process
    that is still running, because exit is not the place to wait.
    """
    for proc in _ABANDONED:
        with contextlib.suppress(Exception):
            proc.poll()


atexit.register(_reap_abandoned)


def _give_up(proc: subprocess.Popen) -> None:
    """Stop waiting for a command that ran out of time.

    THE CHILD IS KILLED WHEN IT CAN BE. A process this user does not own —
    a `sudo` that changed the uid — refuses the signal, and asking twice
    does not help: so it is left to die on its own.

    THE DEADLINE IS SPENT ONCE. There is NO grace period after the timeout:
    the caller's deadline is the moment the tool stops waiting, and a wait
    for a process it may not even be able to signal would push the answer
    PAST that moment. The child is reaped if it is already gone, and a child
    that is still there is KEPT — not forgotten, and not renumbered.

    THE PIPES ARE CLOSED, NOT WAITED FOR. A descendant that inherited stdout
    keeps it open, and reading it to the end would hold the tool here long
    after the question ran out of time.
    """
    with contextlib.suppress(ProcessLookupError, PermissionError):
        proc.kill()
    if proc.poll() is None:
        # The child is still there and it is not ours to kill: it is KEPT,
        # with the exit code it really has — which is none yet. The result
        # of the CALL is the timeout, and that is a different fact, told to
        # the caller in the `Result`, not written onto the process.
        _ABANDONED.append(proc)
    for pipe in (proc.stdout, proc.stderr):
        if pipe is not None:
            with contextlib.suppress(OSError):
                pipe.close()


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

        THE DEADLINE IS A WAIT, NOT A KILL. `subprocess` cannot interrupt
        the creation of a process, and the process it started may be one
        this user cannot signal — a `sudo` that changed the uid is ROOT's
        from the first instruction. So the deadline ends the WAITING: the
        child is killed when it can be, and the pipes are closed rather
        than waited for, because a descendant that inherited stdout would
        otherwise hold the tool here long after the question ran out of
        time.
        """
        data = None if input_text is None else input_text.encode("utf-8", "surrogateescape")
        if timeout is not None:
            return self._exec_bounded(list(argv), data, timeout)
        try:
            proc = subprocess.run(
                list(argv),
                input=data,
                env=self.env,
                stdout=subprocess.PIPE if (capture or data is not None) else None,
                stderr=subprocess.PIPE if (capture or data is not None) else None,
                check=False,
            )
        except FileNotFoundError:
            return Result(127, "", f"{argv[0]}: command not found")
        except OSError as error:
            # THE COMMAND COULD NOT BE STARTED: a permission that was taken
            # away, a filesystem mounted `noexec`, a name that is not a
            # command at all. A question that could not be asked is a
            # FAILED question and not a traceback: the caller gets an
            # answer it can act on, and the tool does not die on a host that
            # is misconfigured. 126 is what a command that cannot be run
            # is reported as.
            return Result(126, "", f"{argv[0]}: {error}")
        # Decode with surrogateescape: a path byte that is not valid UTF-8 must not
        # be dropped from `getfacl`'s output on the way to a snapshot.
        return Result(
            proc.returncode,
            proc.stdout.decode("utf-8", "surrogateescape") if proc.stdout is not None else "",
            proc.stderr.decode("utf-8", "surrogateescape") if proc.stderr is not None else "",
        )

    def _exec_bounded(self, argv: list[str], data: bytes | None, timeout: float) -> Result:
        """Run a command that has a deadline, and stop waiting when it is spent.

        THE CHILD IS KILLED WHEN IT CAN BE, AND THE WAIT ENDS ANYWAY. A
        descendant that inherited the pipes — a grandchild that keeps stdout
        open — would keep `communicate` waiting long after the child is
        gone, so the pipes are CLOSED rather than waited for: the caller is
        told the answer it asked for, and the tool stops waiting.

        A CHILD THIS USER CANNOT SIGNAL IS LEFT TO DIE ON ITS OWN. The
        signal is refused (a `sudo` that changed the uid is ROOT's), and a
        process that ignores a signal cannot be made to leave by asking
        twice: so it is abandoned, and the answer is still the answer.
        """
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE if data is not None else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self.env,
            )
        except FileNotFoundError:
            return Result(127, "", f"{argv[0]}: command not found")
        except OSError as error:
            # THE SAME RULE AS THE UNBOUNDED PATH: a command that cannot be
            # started is a failed command, and the deadline this path was
            # given is the deadline of a QUESTION — a question that could
            # not be asked is `unknown`, never a traceback.
            return Result(126, "", f"{argv[0]}: {error}")
        try:
            out, err = proc.communicate(data, timeout=timeout)
        except subprocess.TimeoutExpired:
            _give_up(proc)
            # The command did not answer in time. It is a failed command, and
            # the caller is told so — the deadline was the question, and the
            # answer is "it did not answer".
            return Result(124, "", f"{shlex.join(argv)}: timed out after {timeout}s")
        return Result(
            proc.returncode,
            out.decode("utf-8", "surrogateescape") if out is not None else "",
            err.decode("utf-8", "surrogateescape") if err is not None else "",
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
