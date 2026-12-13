"""Runner's integration contract with process-kit.

The library's own lifecycle and capture mechanics are tested in pgroups. Here
real commands go through `Runner`, and the assertions are about the public
`Result` and process cleanup its caller can observe.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import shlex
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from agent_isolation.runner import CAPTURE_FAILED_RC, Result, Runner

_SRC = str(Path(__file__).resolve().parents[1] / 'src')

_WAITING_CHILD = textwrap.dedent(
    """
    import os, sys
    pid_file, release = sys.argv[1], sys.argv[2]
    stat = open('/proc/self/stat').read()
    start = stat[stat.rfind(')') + 2:].split()[19]
    with open(pid_file, 'w') as stream:
        stream.write(f'{os.getpid()} {start}')
    with open(release, 'rb') as stream:
        stream.read(1)
    """
)

_INCOMPLETE_HELPER = textwrap.dedent(
    """
    import json, sys
    sys.path.insert(0, sys.argv[1])
    from agent_isolation.runner import Runner

    result = Runner().capture(sys.executable, '-c', sys.argv[2])
    print(json.dumps({'rc': result.rc, 'out': result.out, 'err': result.err}), flush=True)
    """
)

_TIMEOUT_HELPER = textwrap.dedent(
    """
    import json, sys
    sys.path.insert(0, sys.argv[1])
    from agent_isolation.runner import Runner

    result = Runner().capture(sys.executable, '-c', sys.argv[2], sys.argv[3], sys.argv[4], timeout=2.0)
    print(json.dumps({'rc': result.rc, 'out': result.out, 'err': result.err}), flush=True)
    """
)

_UNSIGNALABLE_HELPER = textwrap.dedent(
    """
    import atexit, os, shlex, signal, sys
    from pathlib import Path

    sys.path.insert(0, sys.argv[1])
    pid_file = Path(sys.argv[2])
    release = Path(sys.argv[3])
    mode = sys.argv[4]
    child_script = sys.argv[5]

    def after_runner_cleanup():
        try:
            pid, start = map(int, pid_file.read_text().split())
            raw = Path(f'/proc/{pid}/stat').read_text()
        except (OSError, ValueError):
            observed = 'gone'
        else:
            fields = raw[raw.rfind(')') + 2:].split()
            same_process = int(fields[19]) == start
            observed = 'running' if same_process and fields[0] not in ('Z', 'X', 'x') else 'gone'
        pid_file.with_name('after-cleanup').write_text(observed)

    # Registered before Runner, so it runs after Runner's own atexit callback.
    atexit.register(after_runner_cleanup)

    from agent_isolation.runner import Runner

    real_kill = os.kill

    def kill(pid, sig):
        if sig == signal.SIGKILL:
            raise PermissionError(1, 'Operation not permitted')
        return real_kill(pid, sig)

    os.kill = kill
    result = Runner().capture(
        sys.executable,
        '-c',
        child_script,
        str(pid_file),
        str(release),
        timeout=2.0,
    )
    print(result.rc, flush=True)

    if mode == 'finish':
        with open(release, 'wb', buffering=0) as stream:
            stream.write(b'x')
        pid, _start = map(int, pid_file.read_text().split())
        os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
    """
)


def _run_helper(script: str, *args: str, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    """Run a blocking scenario in its own process with a test-owned deadline."""
    try:
        return subprocess.run(
            [sys.executable, '-c', script, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        pytest.fail(f'the helper process exceeded its external deadline: {error}')


def _process_stat(pid: int) -> tuple[str, int] | None:
    try:
        raw = Path(f'/proc/{pid}/stat').read_text(encoding='utf-8')
    except OSError:
        return None
    fields = raw[raw.rfind(')') + 2:].split()
    try:
        return fields[0], int(fields[19])
    except (IndexError, ValueError):
        return None


def _published_identity(pid_file: Path, timeout: float = 5.0) -> tuple[int, int] | None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            pid, start = map(int, pid_file.read_text(encoding='utf-8').split())
            return pid, start
        except (OSError, ValueError):
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.01)


def _identity(pid_file: Path) -> tuple[int, int]:
    identity = _published_identity(pid_file)
    if identity is None:
        pytest.fail(f'the test child did not publish its pid in {pid_file}')
    return identity


def _is_same_running_process(identity: tuple[int, int]) -> bool:
    pid, start = identity
    stat = _process_stat(pid)
    return stat is not None and stat[1] == start and stat[0] not in ('Z', 'X', 'x')


def _pidfd(identity: tuple[int, int]) -> int | None:
    """Open a pidfd only if the number still names the expected process."""
    pid, start = identity
    try:
        descriptor = os.pidfd_open(pid)
    except ProcessLookupError:
        return None
    stat = _process_stat(pid)
    if stat is None or stat[1] != start:
        os.close(descriptor)
        return None
    return descriptor


def _kill_and_wait(identity: tuple[int, int], timeout: float = 10.0) -> None:
    """Kill this exact process through a pidfd, then wait for its identity to go."""
    descriptor = _pidfd(identity)
    if descriptor is None:
        return
    try:
        with contextlib.suppress(ProcessLookupError):
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
    finally:
        os.close(descriptor)

    pid, start = identity
    deadline = time.monotonic() + timeout
    while True:
        stat = _process_stat(pid)
        if stat is None or stat[1] != start:
            return
        if time.monotonic() >= deadline:
            pytest.fail(f'test child {pid} was left running or zombie')
        time.sleep(0.05)


def _cleanup_published(pid_file: Path) -> None:
    identity = _published_identity(pid_file, timeout=1.0)
    if identity is not None:
        _kill_and_wait(identity)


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


@pytest.mark.parametrize('timeout', [0, 0.0, -1, -0.5])
def test_a_spent_timeout_is_immediate_124_without_starting(timeout, tmp_path):
    marker = tmp_path / 'ran'
    command = f"open({str(marker)!r}, 'w').write('ran')"
    result = Runner().capture(sys.executable, '-c', command, timeout=timeout)

    assert result.rc == 124, result
    assert 'timed out' in result.err, result.err
    assert not marker.exists(), 'a spent deadline started the command'


@pytest.mark.parametrize('timeout', [True, False, math.nan, math.inf, -math.inf, '1.0'])
def test_an_invalid_timeout_is_a_validation_error_without_starting(timeout, tmp_path):
    marker = tmp_path / 'ran'
    command = f"open({str(marker)!r}, 'w').write('ran')"

    with pytest.raises(ValueError):
        Runner().capture(sys.executable, '-c', command, timeout=timeout)

    assert not marker.exists(), 'an invalid timeout started the command'


def test_a_real_timeout_is_124_and_stops_the_child(tmp_path):
    pid_file = tmp_path / 'child.pid'
    release = tmp_path / 'release'
    os.mkfifo(release)
    identity = None
    try:
        done = _run_helper(_TIMEOUT_HELPER, _SRC, _WAITING_CHILD, str(pid_file), str(release))
        identity = _identity(pid_file)
        payload = json.loads(done.stdout)

        assert done.returncode == 0, done.stderr
        assert payload['rc'] == 124, payload
        assert 'timed out' in payload['err'], payload
        assert not _is_same_running_process(identity), 'the timed-out child is still running'
    finally:
        if identity is None:
            _cleanup_published(pid_file)
        else:
            _kill_and_wait(identity)


def test_a_finished_command_with_a_descendant_holding_stdout_is_not_success(tmp_path):
    pid_file = tmp_path / 'grandchild.pid'
    command_pid_file = tmp_path / 'command.pid'
    release = tmp_path / 'release'
    os.mkfifo(release)
    grandchild = textwrap.dedent(
        """
        import os, sys
        pid_file, ready_fd, release = sys.argv[1], int(sys.argv[2]), sys.argv[3]
        stat = open('/proc/self/stat').read()
        start = stat[stat.rfind(')') + 2:].split()[19]
        with open(pid_file, 'w') as stream:
            stream.write(f'{os.getpid()} {start}')
        os.write(ready_fd, b'1')
        os.close(ready_fd)
        with open(release, 'rb') as stream:
            stream.read(1)
        """
    )
    command = textwrap.dedent(
        f"""
        import os, subprocess, sys
        stat = open('/proc/self/stat').read()
        start = stat[stat.rfind(')') + 2:].split()[19]
        with open({str(command_pid_file)!r}, 'w') as stream:
            stream.write(f'{{os.getpid()}} {{start}}')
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
    identity = None
    try:
        done = _run_helper(_INCOMPLETE_HELPER, _SRC, command)
        identity = _identity(pid_file)
        payload = json.loads(done.stdout)

        assert done.returncode == 0, done.stderr
        assert payload == {
            'rc': CAPTURE_FAILED_RC,
            'out': '',
            'err': f'{shlex.join((sys.executable, "-c", command))}: output capture incomplete',
        }, payload
        assert _is_same_running_process(identity), 'the descendant should still hold stdout'
    finally:
        _cleanup_published(command_pid_file)
        if identity is None:
            _cleanup_published(pid_file)
        else:
            _kill_and_wait(identity)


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


def test_an_unsignalable_child_is_retained_and_reaped_at_the_later_poll(tmp_path):
    pid_file = tmp_path / 'child.pid'
    release = tmp_path / 'release'
    os.mkfifo(release)
    identity = None
    try:
        done = _run_helper(
            _UNSIGNALABLE_HELPER,
            _SRC,
            str(pid_file),
            str(release),
            'finish',
            _WAITING_CHILD,
        )
        identity = _identity(pid_file)

        assert done.returncode == 0, done.stderr
        assert done.stdout.strip() == '124', done.stdout
        assert (tmp_path / 'after-cleanup').read_text(encoding='utf-8') == 'gone'
    finally:
        if identity is None:
            _cleanup_published(pid_file)
        else:
            _kill_and_wait(identity)


def test_an_unsignalable_child_survives_the_parents_exit_without_being_waited_for(tmp_path):
    pid_file = tmp_path / 'child.pid'
    release = tmp_path / 'release'
    os.mkfifo(release)
    identity = None
    try:
        done = _run_helper(
            _UNSIGNALABLE_HELPER,
            _SRC,
            str(pid_file),
            str(release),
            'live',
            _WAITING_CHILD,
        )
        identity = _identity(pid_file)

        assert done.returncode == 0, done.stderr
        assert done.stdout.strip() == '124', done.stdout
        assert (tmp_path / 'after-cleanup').read_text(encoding='utf-8') == 'running'
        assert _is_same_running_process(identity), 'the refused signal was reported as stopped'
    finally:
        if identity is None:
            _cleanup_published(pid_file)
        else:
            _kill_and_wait(identity)
