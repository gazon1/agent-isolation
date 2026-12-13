"""The shared process library, pinned to the immutable release.

The library is the mechanics this repository's Runner uses (issue #86).
This file is the PARITY between it and the Runner: the same real command,
asked of both, must get the same answer - and where they are not the same,
the difference must be a fact both of them can name.

The library is pinned to a RELEASE and not to a branch: the answers below are
the answers of that release, and not the answers of whatever a branch said
today.
"""

from __future__ import annotations

import math
import os
import signal
import subprocess
import sys
import textwrap
import time

from process_kit import (
    CommandSpec,
    DirectChildOnly,
    Exited,
    ProcessPolicy,
    SpawnFailed,
    SpawnFailureKind,
    StreamMode,
    TimedOut,
    run,
    stop_left_running,
)

from agent_isolation import runner as runner_module
from agent_isolation.runner import Runner


def _through_the_library(argv, *, env, timeout=30.0):
    """One real command through the library, with this repository's policy.

    The direct child and not a group: the Runner promises its callers ONE
    child, and a group kill would reach processes it never promised to stop.
    """
    return run(
        CommandSpec(argv[0], argv[1:], env=env),
        ProcessPolicy(strategy=DirectChildOnly(), timeout=timeout, streams=StreamMode.CAPTURED),
    )


def test_the_library_answers_a_real_command_the_way_the_runner_does():
    argv = ("sh", "-c", "printf out; printf err >&2; exit 3")
    runner = Runner()
    theirs = runner.capture(*argv)
    ours = _through_the_library(argv, env=runner.env)

    assert isinstance(ours.outcome, Exited)
    assert ours.returncode == theirs.rc == 3
    assert ours.stdout == theirs.out.encode("utf-8", "surrogateescape")
    assert ours.stderr == theirs.err.encode("utf-8", "surrogateescape")
    # And the capture is the WHOLE output, not a prefix of it.
    assert ours.complete


def test_a_missing_executable_is_a_spawn_failure_and_not_an_exit_status():
    argv = ("agent-isolation-no-such-command",)
    runner = Runner()
    theirs = runner.capture(*argv)
    ours = _through_the_library(argv, env=runner.env)

    # The Runner's own vocabulary: 127 is a command that is not there.
    assert theirs.rc == 127, theirs
    # The library's: the child never started, so there is no status to report.
    assert isinstance(ours.outcome, SpawnFailed)
    assert ours.outcome.kind is SpawnFailureKind.MISSING_EXECUTABLE
    assert ours.returncode is None


def test_a_deadline_ends_the_waiting_and_carries_no_exit_status():
    argv = ("sh", "-c", "sleep 30")
    runner = Runner()
    started = time.monotonic()
    theirs = runner.capture(*argv, timeout=0.5)
    elapsed = time.monotonic() - started
    ours = _through_the_library(argv, env=runner.env, timeout=0.5)

    # The Runner answers a question that ran out of time with 124.
    assert theirs.rc == 124, theirs
    # And it answers it ON TIME: the deadline ends the WAITING.
    assert elapsed < 10, elapsed
    # The library says the same thing in its own words: the child did not
    # finish on its own, so it has no exit status to report.
    assert isinstance(ours.outcome, TimedOut)
    assert ours.returncode is None


def test_the_direct_child_is_a_plain_child_and_not_a_group_of_its_own():
    # The Runner promises its callers ONE child: a process this user cannot
    # signal - a sudo that changed the uid - is beyond them, and a group of
    # its own would be a promise the Runner never made.
    argv = (sys.executable, "-c", "import os; print(os.getpgid(0))")
    runner = Runner()
    ours = _through_the_library(argv, env=runner.env)

    assert ours.stdout.strip() == str(os.getpgid(0)).encode()


def test_the_child_gets_exactly_the_environment_it_was_given():
    # The Runner builds a sanitized environment and never inherits the
    # caller's: the library must not add a single variable to it.
    argv = (
        sys.executable,
        "-c",
        "import os; print(chr(10).join(f'{k}={v}' for k, v in sorted(os.environ.items())))",
    )
    runner = Runner()
    ours = _through_the_library(argv, env=runner.env)
    expected = "\n".join(f"{key}={value}" for key, value in sorted(runner.env.items())) + "\n"

    assert ours.stdout.decode("utf-8", "surrogateescape") == expected


def test_an_unsignalable_child_is_retained_and_reaped_at_the_later_poll(monkeypatch):
    """A child that refused the deadline's signal is HANDED BACK, not lost.

    The Runner must keep the library's handle until the child is confirmed
    gone, and the later best-effort ask must then stop and reap it. The
    deadline itself must not wait for it: the answer comes back on time
    with the child still alive.
    """
    real_kill = os.kill
    refused = []

    def refuse(pid, sig):
        if sig == signal.SIGKILL:
            refused.append(pid)
            raise PermissionError(1, "Operation not permitted")
        return real_kill(pid, sig)

    monkeypatch.setattr(os, "kill", refuse)
    started = time.monotonic()
    result = Runner().capture(sys.executable, "-c", "import time; time.sleep(5)", timeout=0.2)
    elapsed = time.monotonic() - started

    assert result.rc == 124, result
    assert "timed out" in result.err, result.err
    assert elapsed < 0.5, elapsed
    assert refused, "the runner never tried to stop the command"
    pid = refused[-1]
    assert os.path.exists(f"/proc/{pid}"), "the child was stopped after all"
    retained = [child for child in runner_module._LEFT_RUNNING if child.pid == pid]
    assert retained, runner_module._LEFT_RUNNING

    # The later poll: signals allowed again, the retained handle is stopped
    # and reaped through the library's own operation.
    monkeypatch.undo()
    assert stop_left_running(retained[0]) is True
    assert not os.path.exists(f"/proc/{pid}")


def test_an_unsignalable_child_survives_the_parents_exit_without_being_waited_for():
    """The other half of the hand-off: the child outlives the parent's exit.

    Retention must not wait at exit either. A short-lived parent that
    retains an unsignalable child and exits must exit promptly, leaving
    the child running (not waited for, not claimed stopped) for the OS.
    """
    snippet = textwrap.dedent(
        """
        import os, signal, sys, time
        sys.path.insert(0, sys.argv[1])
        from agent_isolation.runner import Runner
        real_kill = os.kill
        def refuse(pid, sig):
            if sig == signal.SIGKILL:
                raise PermissionError(1, "Operation not permitted")
            return real_kill(pid, sig)
        os.kill = refuse
        result = Runner().capture(sys.executable, "-c", "import time; time.sleep(30)", timeout=0.2)
        print(result.rc, flush=True)
        """
    )
    src = os.path.dirname(runner_module.__file__)
    # runner_module lives in src/agent_isolation; the parent process needs
    # the same import path the suite uses (`src` on PYTHONPATH via uv).
    root = os.path.dirname(os.path.dirname(src))
    started = time.monotonic()
    done = subprocess.run(
        [sys.executable, "-c", snippet, root],
        capture_output=True,
        text=True,
        timeout=30,
    )
    elapsed = time.monotonic() - started
    assert done.returncode == 0, done.stderr
    assert "124" in done.stdout, done.stdout
    # The parent retained the child, asked once at exit (refused), and left.
    # It did not wait out the child's 30 seconds.
    assert elapsed < 10, elapsed


def test_run_inherits_streams_and_capture_captures_them(capfd):
    """`run()` with no input inherits; `capture()` captures both streams."""
    runner = Runner()
    runner._exec(("sh", "-c", "printf out; printf err >&2; exit 0"), None, capture=False)
    seen = capfd.readouterr()
    assert seen.out == "out", seen
    assert seen.err == "err", seen

    result = Runner().capture("sh", "-c", "printf out; printf err >&2; exit 0")
    seen = capfd.readouterr()
    assert seen.out == "", seen
    assert seen.err == "", seen
    assert (result.rc, result.out, result.err) == (0, "out", "err"), result


def test_a_stdin_payload_is_fed_and_its_output_captured():
    """A payload means the output is wanted back, as the old path did."""
    result = Runner()._exec(
        (sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read().upper())"),
        "hello\n",
        capture=False,
    )
    assert (result.rc, result.out) == (0, "HELLO\n"), result


def test_invalid_utf8_bytes_survive_the_round_trip():
    """Captured bytes decode with surrogateescape, invalid bytes kept."""
    result = Runner().capture(sys.executable, "-c", "import os; os.write(1, b'bad\\xffname')")
    assert result.rc == 0, result
    assert result.out.encode("utf-8", "surrogateescape") == b"bad\xffname", result.out


def test_a_spent_deadline_is_a_timeout_without_starting_anything():
    result = Runner().capture("sh", "-c", "exit 0", timeout=0)
    assert result.rc == 124, result
    assert "timed out" in result.err, result.err


def test_a_deadline_nobody_could_mean_is_answered_not_raised():
    """`math.inf`/`nan` timeouts are refused by the library at its boundary;
    at ours they are a spent deadline — answered 124 without starting
    anything, never a traceback out of `capture`."""
    for bad in (0, -1.0, math.inf, math.nan, True):
        result = Runner().capture("sh", "-c", "exit 0", timeout=bad)  # type: ignore[arg-type]
        assert result.rc == 124, (bad, result)


def test_a_permission_failure_maps_to_126_and_missing_to_127(tmp_path):
    not_executable = tmp_path / "not-a-command"
    not_executable.write_text("echo hi\n")
    not_executable.chmod(0o644)
    denied = Runner().capture(str(not_executable))
    assert denied.rc == 126, denied
    missing = Runner().capture("agent-isolation-no-such-command")
    assert missing.rc == 127, missing


def test_dry_run_run_prints_without_executing_but_capture_still_executes(capfd, tmp_path):
    marker = tmp_path / "did-not-run"
    runner = Runner(dry_run=True)
    runner.run("sh", "-c", f"touch {marker}")
    seen = capfd.readouterr()
    assert f"touch {marker}" in seen.out, seen
    assert not marker.exists(), "dry-run executed the command"

    result = runner.capture("sh", "-c", "printf ran")
    assert (result.rc, result.out) == (0, "ran"), result
