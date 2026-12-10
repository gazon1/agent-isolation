"""The shared process library, pinned to the immutable release.

The library is the mechanics this repository's Runner will use (issue #86).
This file is the PARITY between it and the Runner that is here now: the same
real command, asked of both, must get the same answer - and where they are
not the same, the difference must be a fact both of them can name.

The library is pinned to a RELEASE and not to a branch: the answers below are
the answers of that release, and not the answers of whatever a branch said
today.
"""

from __future__ import annotations

import os
import sys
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
)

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
