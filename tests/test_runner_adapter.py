"""Runner's process-kit outcome mapping, isolated from real process behavior.

These fakes cross the same boundary as `process_kit.run`: they prove how Runner
maps outcomes that a public, deterministic integration test cannot manufacture
without damaging the host or racing process-kit internals.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from process_kit import (
    Cancelled,
    Capped,
    CaptureFailed,
    Exited,
    IncompleteCapture,
    RawResult,
    SpawnFailed,
    SpawnFailureKind,
)

from agent_isolation.runner import CAPTURE_FAILED_RC, Result, ResultKind, Runner


def test_result_without_a_kind_does_not_claim_the_command_exited():
    synthetic = Result(124, '', 'the destructive question has no deadline')

    assert synthetic.kind is None
    assert Result(1, 'out', 'err') == Result(1, 'out', 'err', ResultKind.EXITED)


@pytest.mark.parametrize(
    ('outcome', 'kind', 'message'),
    [
        (IncompleteCapture(), ResultKind.CAPTURE_INCOMPLETE, 'output capture incomplete'),
        (CaptureFailed(), ResultKind.CAPTURE_FAILED, 'output capture failed'),
        (Capped(), ResultKind.CAPPED, 'output capture was capped'),
    ],
)
def test_capture_failures_have_a_machine_readable_kind(monkeypatch, outcome, kind, message):
    def failed(*args, **kwargs):
        return RawResult(
            outcome=outcome,
            stdout=b'partial stdout',
            stderr=b'partial stderr',
            returncode=0,
        )

    monkeypatch.setattr('agent_isolation.runner.run', failed)
    result = Runner().capture('/usr/bin/true')

    assert result.rc == CAPTURE_FAILED_RC, result
    assert result.kind is kind, result
    assert result.out == '', result
    assert message in result.err, result.err


def test_cancelled_outcome_is_a_diagnostic_error(monkeypatch):
    def cancelled(*args, **kwargs):
        return RawResult(outcome=Cancelled())

    monkeypatch.setattr('agent_isolation.runner.run', cancelled)
    with pytest.raises(RuntimeError, match='Cancelled'):
        Runner().capture('/usr/bin/true')


def test_unknown_outcome_is_an_invariant_error(monkeypatch):
    def unknown(*args, **kwargs):
        return SimpleNamespace(
            outcome=object(),
            stdout=b'',
            stderr=b'',
            returncode=0,
            left_running=None,
        )

    monkeypatch.setattr('agent_isolation.runner.run', unknown)
    with pytest.raises(RuntimeError, match='unknown outcome'):
        Runner().capture('/usr/bin/true')


def test_exited_without_a_status_is_an_invariant_error(monkeypatch):
    def missing_status(*args, **kwargs):
        return SimpleNamespace(
            outcome=Exited(),
            stdout=b'',
            stderr=b'',
            returncode=None,
            left_running=None,
        )

    monkeypatch.setattr('agent_isolation.runner.run', missing_status)
    with pytest.raises(RuntimeError, match='without an exit status'):
        Runner().capture('/usr/bin/true')


@pytest.mark.parametrize(
    ('failure', 'rc'),
    [
        (SpawnFailed(SpawnFailureKind.MISSING_EXECUTABLE, message='No such file'), 127),
        (SpawnFailed(SpawnFailureKind.PERMISSION_DENIED, message='Permission denied'), 126),
        (SpawnFailed(SpawnFailureKind.OTHER, message='not executable'), 126),
    ],
)
def test_spawn_failure_kinds_map_to_the_existing_statuses(monkeypatch, failure, rc):
    def failed(*args, **kwargs):
        return RawResult(outcome=failure)

    monkeypatch.setattr('agent_isolation.runner.run', failed)
    result = Runner().capture('/usr/bin/true')

    assert result.rc == rc, result
    assert result.kind is ResultKind.SPAWN_FAILED, result


def test_an_unexpected_oserror_is_not_disguised_as_a_spawn_failure(monkeypatch):
    error = FileNotFoundError(2, 'No such file or directory', '/missing/working-directory')

    def failed(*args, **kwargs):
        raise error

    monkeypatch.setattr('agent_isolation.runner.run', failed)
    with pytest.raises(FileNotFoundError) as caught:
        Runner().capture('/usr/bin/true')

    assert caught.value is error
