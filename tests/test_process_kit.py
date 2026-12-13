"""Runner's integration contract with process-kit.

The library's own mechanics are tested in the pgroups repository. Here a real
command goes through `Runner`, and the assertions are about the `Result` its
caller sees.
"""

from __future__ import annotations

import contextlib
import os
import shlex
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import process_kit.capture
import pytest
from process_kit import LeftRunning

from agent_isolation import runner as runner_module
from agent_isolation.runner import CAPTURE_FAILED_RC, Result, Runner

_SRC = str(Path(__file__).resolve().parents[1] / 'src')

_UNSIGNALABLE_HELPER = textwrap.dedent(
    """
    import os, shlex, signal, sys
    sys.path.insert(0, sys.argv[1])
    from agent_isolation.runner import Runner

    pid_file, mode = sys.argv[2], sys.argv[3]
    real_kill = os.kill
    refused = 0

    def kill(pid, sig):
        global refused
        if sig == signal.SIGKILL and (mode == 'always' or refused == 0):
            refused += 1
            raise PermissionError(1, 'Operation not permitted')
        return real_kill(pid, sig)

    os.kill = kill
    command = "printf '%s' $$ > " + shlex.quote(pid_file) + '; exec sleep 60'
    result = Runner().capture('/bin/sh', '-c', command, timeout=1.0)
    print(result.rc, flush=True)
    """
)


def _run_unsignalable_helper(pid_file: Path, mode: str) -> subprocess.CompletedProcess[str]:
    """Run the refusal in its own process, with a deadline the test controls.

    A Runner that waited for the 60-second child would miss this deadline and
    fail, without asserting that the host has any particular speed.
    """
    try:
        return subprocess.run(
            [sys.executable, '-c', _UNSIGNALABLE_HELPER, _SRC, str(pid_file), mode],
            capture_output=True,
            text=True,
            timeout=20,
        )
    except subprocess.TimeoutExpired as error:
        pytest.fail(f'the Runner waited past its external deadline: {error}')


def _pid(pid_file: Path) -> int:
    deadline = time.monotonic() + 5
    while not pid_file.exists():
        if time.monotonic() >= deadline:
            pytest.fail(f'the test child did not publish its pid in {pid_file}')
        time.sleep(0.01)
    return int(pid_file.read_text(encoding='utf-8'))


def _alive(pid: int) -> bool:
    return Path(f'/proc/{pid}').exists()


def _kill_and_wait(pid: int, timeout: float = 10.0) -> None:
    """Terminate this test's child through a pidfd, then wait for its removal."""
    try:
        descriptor = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        with contextlib.suppress(ProcessLookupError):
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
    finally:
        os.close(descriptor)
    deadline = time.monotonic() + timeout
    while _alive(pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _alive(pid), f'test child {pid} was left behind'


def test_runner_passes_only_its_cleaned_environment():
    runner = Runner(
        environ={
            'HOME': '/home/runner',
            'PYTHONPATH': '/tmp/injected',
            'PATH': '/tmp/injected-bin',
        }
    )
    argv = (
        sys.executable,
        '-c',
        "import os; print(chr(10).join(f'{k}={v}' for k, v in sorted(os.environ.items())))",
    )
    result = runner.capture(*argv)
    expected = '\n'.join(f'{key}={value}' for key, value in sorted(runner.env.items())) + '\n'

    assert result == Result(0, expected, ''), result


def test_run_inherits_streams_and_capture_returns_them(capfd):
    runner = Runner()
    runner.run('/bin/sh', '-c', 'printf out; printf err >&2')
    seen = capfd.readouterr()
    assert (seen.out, seen.err) == ('out', 'err'), seen

    result = runner.capture('/bin/sh', '-c', 'printf out; printf err >&2')
    seen = capfd.readouterr()
    assert (seen.out, seen.err) == ('', ''), seen
    assert result == Result(0, 'out', 'err'), result


def test_input_text_reaches_the_command():
    result = Runner().capture(
        sys.executable,
        '-c',
        'import sys; sys.stdout.write(sys.stdin.read().upper())',
        input_text='hello\n',
    )

    assert result == Result(0, 'HELLO\n', ''), result


def test_invalid_utf8_bytes_survive_surrogateescape():
    result = Runner().capture(
        sys.executable,
        '-c',
        "import os; os.write(1, b'bad\\xffname')",
    )

    assert result.rc == 0, result
    assert result.out.encode('utf-8', 'surrogateescape') == b'bad\xffname', result.out


def test_dry_run_run_prints_without_executing_but_capture_still_executes(capfd, tmp_path):
    marker = tmp_path / 'did-not-run'
    runner = Runner(dry_run=True)
    runner.run('/bin/sh', '-c', f'touch {shlex.quote(str(marker))}')
    seen = capfd.readouterr()
    assert f'touch {marker}' in seen.out, seen
    assert not marker.exists(), 'dry-run executed the command'

    result = runner.capture('/bin/sh', '-c', 'printf ran')
    assert result == Result(0, 'ran', ''), result


def test_a_missing_command_is_127_and_a_command_that_cannot_run_is_126(tmp_path):
    missing = Runner().capture('agent-isolation-no-such-command')
    assert missing.rc == 127, missing
    assert 'command not found' in missing.err, missing.err

    command = tmp_path / 'not-executable'
    command.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
    command.chmod(0o644)
    denied = Runner().capture(str(command))
    assert denied.rc == 126, denied
    assert 'Permission denied' in denied.err, denied.err


def test_a_timeout_is_124():
    result = Runner().capture(sys.executable, '-c', 'import time; time.sleep(60)', timeout=1.0)

    assert result.rc == 124, result
    assert 'timed out' in result.err, result.err


def test_a_finished_command_with_a_descendant_holding_stdout_is_not_success(tmp_path):
    pid_file = tmp_path / 'grandchild.pid'
    release = tmp_path / 'release'
    os.mkfifo(release)
    grandchild = textwrap.dedent(
        """
        import os, sys
        pid_file, ready_fd, release = sys.argv[1], int(sys.argv[2]), sys.argv[3]
        open(pid_file, 'w').write(str(os.getpid()))
        os.write(ready_fd, b'1')
        os.close(ready_fd)
        open(release, 'rb').read(1)
        """
    )
    command = textwrap.dedent(
        f"""
        import os, subprocess, sys
        ready, notify = os.pipe()
        subprocess.Popen(
            [sys.executable, '-c', {grandchild!r}, {str(pid_file)!r}, str(notify), {str(release)!r}],
            pass_fds=(notify,),
        )
        os.close(notify)
        assert os.read(ready, 1) == b'1'
        os.close(ready)
        print('partial', end='', flush=True)
        """
    )
    pid = None
    try:
        result = Runner().capture(sys.executable, '-c', command)
        pid = _pid(pid_file)

        assert result == Result(
            CAPTURE_FAILED_RC,
            '',
            f'{shlex.join((sys.executable, "-c", command))}: output capture incomplete',
        ), result
        assert _alive(pid), 'the descendant should still be holding stdout'
    finally:
        if pid is None and pid_file.exists():
            pid = _pid(pid_file)
        if pid is not None:
            _kill_and_wait(pid)


def test_a_stream_read_failure_is_not_success(monkeypatch):
    real_read = process_kit.capture.Pipe.read
    reads = 0

    def fail_after_first_read(pipe):
        nonlocal reads
        reads += 1
        if reads == 1:
            return real_read(pipe)
        pipe.failed = True
        return None

    # The public API has no fault switch; inject the operating-system read
    # failure at the pipe while a real child runs. The assertions below are
    # still about Runner's result, not about the library's internals.
    monkeypatch.setattr(process_kit.capture.Pipe, 'read', fail_after_first_read)
    result = Runner().capture(
        sys.executable,
        '-c',
        "import os; os.write(1, b'partial'); os.write(2, b'no')",
    )

    assert result.rc == CAPTURE_FAILED_RC == 125, result
    assert result.out == '', result
    assert 'output capture failed' in result.err, result.err


def test_a_normal_nonzero_exit_keeps_its_status_and_output():
    result = Runner().capture('/bin/sh', '-c', 'printf out; printf err >&2; exit 7')

    assert result == Result(7, 'out', 'err'), result


def test_a_complete_capture_keeps_the_exit_status_and_every_byte():
    payload = 'x' * (256 * 1024)
    result = Runner().capture(
        sys.executable,
        '-c',
        f"import sys; sys.stdout.write('x' * {len(payload)})",
    )

    assert result == Result(0, payload, ''), (result.rc, len(result.out), result.err)


def test_an_exception_retains_its_child_for_later_cleanup(monkeypatch):
    process = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
    handle = LeftRunning(process)
    failure = RuntimeError('the library failed on its own side')
    failure.left_running = handle

    def fail(*args, **kwargs):
        raise failure

    monkeypatch.setattr(runner_module, 'run', fail)
    try:
        with pytest.raises(RuntimeError) as caught:
            Runner().capture('/usr/bin/true')
        assert caught.value is failure

        runner_module._reap_left_running()
        process.wait(timeout=10)
        assert process.returncode is not None
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


def test_an_unsignalable_child_is_retained_and_reaped_at_the_later_poll(tmp_path):
    pid_file = tmp_path / 'child.pid'
    pid = None
    try:
        done = _run_unsignalable_helper(pid_file, 'once')
        pid = _pid(pid_file)

        assert done.returncode == 0, done.stderr
        assert done.stdout.strip() == '124', done.stdout
        assert not _alive(pid), 'the later at-exit cleanup did not reap the child'
    finally:
        if pid is None and pid_file.exists():
            pid = _pid(pid_file)
        if pid is not None:
            _kill_and_wait(pid)


def test_an_unsignalable_child_survives_the_parents_exit_without_being_waited_for(tmp_path):
    pid_file = tmp_path / 'child.pid'
    pid = None
    try:
        done = _run_unsignalable_helper(pid_file, 'always')
        pid = _pid(pid_file)

        assert done.returncode == 0, done.stderr
        assert done.stdout.strip() == '124', done.stdout
        assert _alive(pid), 'the refused signal was reported as a stopped child'
    finally:
        if pid is None and pid_file.exists():
            pid = _pid(pid_file)
        if pid is not None:
            _kill_and_wait(pid)
