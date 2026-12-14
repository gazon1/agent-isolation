"""Runner's public integration contract with process-kit.

The library's own signal order, pipe internals and handle state machine live in
pgroups. These tests drive real children through `Runner` and observe only the
public result or an externally visible process lifetime.
"""

from __future__ import annotations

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

from agent_isolation.runner import CAPTURE_FAILED_RC, TRUSTED_PATH, Result, ResultKind, Runner

_SRC = str(Path(__file__).resolve().parents[1] / 'src')

_HELPER_RUNTIME = textwrap.dedent(
    """
    import ctypes, json, os, signal, sys, threading, time
    from pathlib import Path

    def _set_subreaper():
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(36, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), 'cannot become a child subreaper')

    def _stat(pid):
        try:
            raw = Path(f'/proc/{pid}/stat').read_text()
        except OSError:
            return None
        fields = raw[raw.rfind(')') + 2:].split()
        try:
            return fields[0], int(fields[19])
        except (IndexError, ValueError):
            return None

    def _identity(path):
        try:
            return tuple(map(int, Path(path).read_text().split()))
        except (OSError, TypeError, ValueError):
            return None

    def _signal_and_reap(identity, timeout=10.0):
        pid, start = identity
        stat = _stat(pid)
        if stat is None or stat[1] != start:
            return
        if stat[0] not in ('Z', 'X', 'x'):
            if hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'):
                try:
                    descriptor = os.pidfd_open(pid)
                except ProcessLookupError:
                    pass
                else:
                    try:
                        current = _stat(pid)
                        if current is not None and current[1] == start:
                            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
                    finally:
                        os.close(descriptor)
            else:
                try:
                    os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                except ChildProcessError:
                    pass
                else:
                    current = _stat(pid)
                    if current is not None and current[1] == start:
                        os.kill(pid, signal.SIGKILL)

        deadline = time.monotonic() + timeout
        while True:
            try:
                waited, _ = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                pass
            else:
                if waited == pid:
                    return
            stat = _stat(pid)
            if stat is None or stat[1] != start:
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f'test child {pid} was not reaped')
            time.sleep(0.01)

    def _cleanup(path):
        identity = _identity(path)
        if identity is not None:
            _signal_and_reap(identity)

    def _direct_children(pid):
        try:
            text = Path(f'/proc/{pid}/task/{pid}/children').read_text()
        except OSError:
            return ()
        return tuple(int(value) for value in text.split())

    def _cleanup_all_children():
        failures = []
        for pid in _direct_children(os.getpid()):
            stat = _stat(pid)
            if stat is not None:
                try:
                    _signal_and_reap((pid, stat[1]))
                except Exception as error:
                    failures.append(f'{pid}: {error}')
        if failures:
            raise RuntimeError('; '.join(failures))

    def _watchdog(done, seconds, paths):
        if done.wait(seconds):
            return
        failures = []
        for path in paths:
            try:
                _cleanup(path)
            except Exception as error:
                failures.append(f'{path}: {error}')
        try:
            _cleanup_all_children()
        except Exception as error:
            failures.append(f'adopted children: {error}')
        finally:
            if failures:
                print('; '.join(failures), file=sys.stderr, flush=True)
            os._exit(70)

    def _start_watchdog(seconds, paths):
        done = threading.Event()
        thread = threading.Thread(target=_watchdog, args=(done, seconds, paths), daemon=True)
        thread.start()
        return done

    _set_subreaper()
    """
)

_DESCENDANT_HELPER = _HELPER_RUNTIME + textwrap.dedent(
    """
    sys.path.insert(0, sys.argv[1])
    from agent_isolation.runner import Runner

    command_pid_file, grandchild_pid_file = Path(sys.argv[2]), Path(sys.argv[3])
    timeout = None if sys.argv[7] == 'none' else float(sys.argv[7])
    watchdog = _start_watchdog(10.0, [grandchild_pid_file, command_pid_file])

    def _observed_state(path):
        identity = _identity(path)
        if identity is None:
            return 'missing'
        stat = _stat(identity[0])
        if stat is None or stat[1] != identity[1]:
            return 'gone'
        if stat[0] in ('Z', 'X', 'x'):
            return 'zombie'
        return 'running'

    def _await_stopped(path, timeout=5.0):
        deadline = time.monotonic() + timeout
        while True:
            state = _observed_state(path)
            if state in ('gone', 'zombie') or time.monotonic() >= deadline:
                return state
            # SIGKILL is asynchronous; waitid(WNOWAIT) keeps ownership with
            # process-kit while this helper observes that the signal took.
            identity = _identity(path)
            if identity is not None:
                try:
                    os.waitid(os.P_PID, identity[0], os.WEXITED | os.WNOHANG | os.WNOWAIT)
                except ChildProcessError:
                    pass
            time.sleep(0.01)

    try:
        result = Runner().capture(
            sys.executable,
            '-c',
            sys.argv[4],
            str(command_pid_file),
            str(grandchild_pid_file),
            sys.argv[5],
            sys.argv[6],
            **({} if timeout is None else {'timeout': timeout}),
        )
        # Observe both processes before this helper cleans up either one. If
        # Runner signalled the descendant through the direct child's group,
        # the descendant is gone here and the external test can tell.
        state = {
            'rc': result.rc,
            'out': result.out,
            'err': result.err,
            'kind': None if result.kind is None else result.kind.value,
            'command': _await_stopped(command_pid_file),
            'grandchild': _observed_state(grandchild_pid_file),
        }
        print(json.dumps(state), flush=True)
    finally:
        try:
            _cleanup(grandchild_pid_file)
        finally:
            try:
                _cleanup(command_pid_file)
            finally:
                watchdog.set()
    """
)

_UNSIGNALABLE_HELPER = _HELPER_RUNTIME + textwrap.dedent(
    """
    import atexit

    sys.path.insert(0, sys.argv[1])
    pid_file = Path(sys.argv[2])
    release = Path(sys.argv[3])
    mode = sys.argv[4]
    child_script = sys.argv[5]
    watchdog = _start_watchdog(10.0, [pid_file])

    def stop_watchdog():
        watchdog.set()

    def cleanup_child():
        _cleanup(pid_file)

    def observe_after_runner_cleanup():
        identity = _identity(pid_file)
        if identity is None:
            observed = 'gone'
        else:
            stat = _stat(identity[0])
            if stat is None or stat[1] != identity[1]:
                observed = 'gone'
            elif stat[0] in ('Z', 'X', 'x'):
                observed = 'zombie'
            else:
                observed = 'running'
        pid_file.with_name('after-cleanup').write_text(observed)

    # Registered before Runner, so LIFO order is:
    # Runner cleanup, observe, kill/reap, stop watchdog.
    atexit.register(stop_watchdog)
    atexit.register(cleanup_child)
    atexit.register(observe_after_runner_cleanup)

    from agent_isolation.runner import Runner

    real_kill = os.kill
    kill_attempts = 0

    def kill(pid, sig):
        global kill_attempts
        if sig == signal.SIGKILL:
            kill_attempts += 1
            if kill_attempts == 1:
                # The deadline's first signal is refused. A second stop signal
                # would now take, making an incorrect atexit cleanup observable.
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
        pid, _start = _identity(pid_file)
        os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
    elif mode == 'zero-pid':
        import types
        from agent_isolation import runner as runner_module

        real_waitid = os.waitid
        target_pid = _identity(pid_file)[0]

        def waitid_with_zero_pid(idtype, pid, options):
            if (
                idtype == os.P_PID
                and pid == target_pid
                and options & os.WNOHANG
                and options & os.WNOWAIT
            ):
                return types.SimpleNamespace(si_pid=0)
            return real_waitid(idtype, pid, options)

        runner_module.os.waitid = waitid_with_zero_pid
    elif mode == 'crash':
        raise RuntimeError('simulated helper crash')
    """
)

_EXCEPTION_HANDLE_HELPER = _HELPER_RUNTIME + textwrap.dedent(
    """
    import atexit

    sys.path.insert(0, sys.argv[1])
    pid_file = Path(sys.argv[2])
    release = Path(sys.argv[3])
    child_script = sys.argv[4]
    watchdog = _start_watchdog(10.0, [pid_file])

    def stop_watchdog():
        watchdog.set()

    def cleanup_child():
        _cleanup(pid_file)

    def observe_after_runner_cleanup():
        identity = _identity(pid_file)
        if identity is None:
            observed = 'gone'
        else:
            stat = _stat(identity[0])
            if stat is None or stat[1] != identity[1]:
                observed = 'gone'
            elif stat[0] in ('Z', 'X', 'x'):
                observed = 'zombie'
            else:
                observed = 'running'
        pid_file.with_name('after-cleanup').write_text(observed)

    # Runner registers its poll when imported, so the LIFO order is: Runner
    # poll, observe, fallback cleanup, watchdog stop.
    atexit.register(stop_watchdog)
    atexit.register(cleanup_child)
    atexit.register(observe_after_runner_cleanup)

    from agent_isolation import runner as runner_module
    from agent_isolation.runner import Runner

    real_kill = os.kill
    kill_attempts = 0

    def kill(pid, sig):
        global kill_attempts
        if sig == signal.SIGKILL:
            kill_attempts += 1
            if kill_attempts == 1:
                raise PermissionError(1, 'Operation not permitted')
        return real_kill(pid, sig)

    os.kill = kill
    real_run = runner_module.run

    def fail_after_start(command, policy, **kwargs):
        raw = real_run(command, policy, **kwargs)
        assert raw.left_running is not None, raw
        error = RuntimeError('simulated failure after spawn')
        error.left_running = raw.left_running
        raise error

    runner_module.run = fail_after_start
    try:
        Runner().capture(
            sys.executable,
            '-c',
            child_script,
            str(pid_file),
            str(release),
            timeout=2.0,
        )
    except RuntimeError as error:
        assert str(error) == 'simulated failure after spawn', error
    else:
        raise AssertionError('Runner did not propagate the post-spawn failure')

    print('retained', flush=True)
    with open(release, 'wb', buffering=0) as stream:
        stream.write(b'x')
    pid, _start = _identity(pid_file)
    os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
    """
)

_WAITING_CHILD = textwrap.dedent(
    """
    import os, sys
    pid_file, release = sys.argv[1], sys.argv[2]
    stat = open('/proc/self/stat').read()
    start = stat[stat.rfind(')') + 2:].split()[19]
    with open(pid_file, 'w') as stream:
        stream.write(f'{os.getpid()} {start}')
    print('partial', end='', flush=True)
    with open(release, 'rb') as stream:
        stream.read(1)
    """
)

_STDIN_HELPER = textwrap.dedent(
    """
    import sys
    sys.path.insert(0, sys.argv[1])
    from agent_isolation.runner import Runner

    marker = sys.argv[2]
    result = Runner().capture(
        sys.executable,
        '-c',
        "import pathlib, sys; pathlib.Path(sys.argv[1]).write_text(sys.stdin.read())",
        marker,
    )
    print(result.rc, flush=True)
    """
)


def _descendant_command(
    command_pid_file: Path,
    grandchild_pid_file: Path,
    release: Path,
    hold: Path,
    *,
    direct_child_stays: bool,
) -> str:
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
    direct_tail = (
        '        with open(hold, \'rb\') as stream:\n'
        '            stream.read(1)\n'
        if direct_child_stays
        else ''
    )
    return textwrap.dedent(
        f"""
        import os, subprocess, sys
        command_pid_file, grandchild_pid_file, release, hold = sys.argv[1:5]
        stat = open('/proc/self/stat').read()
        start = stat[stat.rfind(')') + 2:].split()[19]
        with open(command_pid_file, 'w') as stream:
            stream.write(f'{{os.getpid()}} {{start}}')
        ready, notify = os.pipe()
        subprocess.Popen(
            [sys.executable, '-c', {grandchild!r}, grandchild_pid_file, str(notify), release],
            pass_fds=(notify,),
        )
        os.close(notify)
        assert os.read(ready, 1) == b'1'
        os.close(ready)
        print('partial', end='', flush=True)
{direct_tail}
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


def _same_process_exists(identity: tuple[int, int]) -> bool:
    pid, start = identity
    stat = _process_stat(pid)
    return stat is not None and stat[1] == start


def _signal_identity(identity: tuple[int, int]) -> bool:
    pid, start = identity
    if hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'):
        try:
            descriptor = os.pidfd_open(pid)
        except ProcessLookupError:
            return False
        try:
            stat = _process_stat(pid)
            if stat is None or stat[1] != start:
                return False
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
            return True
        finally:
            os.close(descriptor)

    try:
        os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return False
    stat = _process_stat(pid)
    if stat is None or stat[1] != start:
        return False
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return False
    return True


def _kill_and_wait(identity: tuple[int, int], timeout: float = 10.0) -> None:
    """Kill this exact process and reap it when this process is its subreaper."""
    if not _signal_identity(identity):
        return
    pid, start = identity
    deadline = time.monotonic() + timeout
    while True:
        try:
            waited, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass
        else:
            if waited == pid:
                return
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


def test_runner_passes_only_its_cleaned_environment(monkeypatch):
    monkeypatch.setenv('HOME', '/home/runner')
    monkeypatch.setenv('PYTHONPATH', '/tmp/injected')
    monkeypatch.setenv('PATH', '/tmp/injected-bin')
    monkeypatch.setenv('AGENT_ISOLATION_TEST_SENTINEL', 'must-not-leak')
    runner = Runner()

    assert runner.env['PATH'] == TRUSTED_PATH
    assert runner.env['HOME'] == '/home/runner'
    assert 'PYTHONPATH' not in runner.env
    assert 'AGENT_ISOLATION_TEST_SENTINEL' not in runner.env

    argv = (
        sys.executable,
        '-c',
        "import os; print(chr(10).join(f'{k}={v}' for k, v in sorted(os.environ.items())))",
    )
    result = runner.capture(*argv)
    child_env = dict(line.split('=', 1) for line in result.out.splitlines())

    assert result.rc == 0, result
    assert child_env == runner.env
    assert child_env['PATH'] == TRUSTED_PATH
    assert child_env['HOME'] == '/home/runner'
    assert 'PYTHONPATH' not in child_env
    assert 'AGENT_ISOLATION_TEST_SENTINEL' not in child_env


def test_run_inherits_streams_and_capture_returns_them(capfd):
    runner = Runner()
    runner.run('/bin/sh', '-c', 'printf out; printf err >&2')
    seen = capfd.readouterr()
    assert (seen.out, seen.err) == ('out', 'err'), seen

    result = runner.capture('/bin/sh', '-c', 'printf out; printf err >&2')
    seen = capfd.readouterr()
    assert (seen.out, seen.err) == ('', ''), seen
    assert result == Result(0, 'out', 'err'), result


def test_capture_without_payload_keeps_inherited_stdin(tmp_path):
    marker = tmp_path / 'stdin.txt'
    done = subprocess.run(
        [sys.executable, '-c', _STDIN_HELPER, _SRC, str(marker)],
        input='inherited-stdin\n',
        capture_output=True,
        text=True,
        timeout=20,
    )

    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == '0', done.stdout
    assert marker.read_text(encoding='utf-8') == 'inherited-stdin\n'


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
    assert missing.kind is ResultKind.SPAWN_FAILED, missing
    assert 'command not found' in missing.err, missing.err

    command = tmp_path / 'not-executable'
    command.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
    command.chmod(0o644)
    denied = Runner().capture(str(command))
    assert denied.rc == 126, denied
    assert denied.kind is ResultKind.SPAWN_FAILED, denied
    assert 'Permission denied' in denied.err, denied.err


def test_an_exec_format_error_is_126(tmp_path):
    command = tmp_path / 'bad-format'
    command.write_bytes(b'not an executable format\n')
    command.chmod(0o755)

    result = Runner().capture(str(command))

    assert result.rc == 126, result
    assert result.kind is ResultKind.SPAWN_FAILED, result
    assert 'Exec format error' in result.err, result.err


def test_a_real_child_exit_125_keeps_its_output():
    # 125 is also Runner's capture-failure status. The command's own status is
    # still a command status when process-kit reports a complete capture.
    result = Runner().capture('/bin/sh', '-c', 'printf out; printf err >&2; exit 125')

    assert result == Result(125, 'out', 'err'), result
    assert result.kind is ResultKind.EXITED, result


def test_a_normal_nonzero_exit_keeps_its_status_and_output():
    result = Runner().capture('/bin/sh', '-c', 'printf out; printf err >&2; exit 7')

    assert result == Result(7, 'out', 'err'), result
    assert result.kind is ResultKind.EXITED, result


@pytest.mark.parametrize('timeout', [0, 0.0, -1, -0.5])
def test_a_spent_timeout_is_immediate_124_without_starting(timeout, tmp_path):
    marker = tmp_path / 'ran'
    command = f"open({str(marker)!r}, 'w').write('ran')"
    result = Runner().capture(sys.executable, '-c', command, timeout=timeout)

    assert result.rc == 124, result
    assert result.kind is ResultKind.TIMED_OUT, result
    assert 'timed out' in result.err, result.err
    assert not marker.exists(), 'a spent deadline started the command'


@pytest.mark.parametrize('timeout', [True, False, math.nan, math.inf, -math.inf, '1.0'])
def test_an_invalid_timeout_is_a_validation_error_without_starting(timeout, tmp_path):
    marker = tmp_path / 'ran'
    command = f"open({str(marker)!r}, 'w').write('ran')"

    with pytest.raises(ValueError):
        Runner().capture(sys.executable, '-c', command, timeout=timeout)

    assert not marker.exists(), 'an invalid timeout started the command'


def test_a_real_timeout_with_a_pipe_holder_is_124_without_partial_output(tmp_path):
    command_pid_file = tmp_path / 'command.pid'
    grandchild_pid_file = tmp_path / 'grandchild.pid'
    release = tmp_path / 'release'
    hold = tmp_path / 'hold'
    os.mkfifo(release)
    os.mkfifo(hold)
    command = _descendant_command(
        command_pid_file,
        grandchild_pid_file,
        release,
        hold,
        direct_child_stays=True,
    )
    command_identity = grandchild_identity = None
    try:
        done = _run_helper(
            _DESCENDANT_HELPER,
            _SRC,
            str(command_pid_file),
            str(grandchild_pid_file),
            command,
            str(release),
            str(hold),
            '2.0',
        )
        command_identity = _identity(command_pid_file)
        grandchild_identity = _identity(grandchild_pid_file)
        payload = json.loads(done.stdout)

        assert done.returncode == 0, done.stderr
        assert payload['rc'] == 124, payload
        assert payload['kind'] == ResultKind.TIMED_OUT.value, payload
        assert payload['out'] == '', payload
        assert 'timed out' in payload['err'], payload
        assert payload['command'] in ('gone', 'zombie'), payload
        assert payload['grandchild'] == 'running', payload
        assert not _same_process_exists(command_identity)
        assert not _same_process_exists(grandchild_identity)
    finally:
        _cleanup_published(command_pid_file)
        _cleanup_published(grandchild_pid_file)


def test_a_finished_command_with_a_descendant_holding_stdout_is_not_success(tmp_path):
    command_pid_file = tmp_path / 'command.pid'
    grandchild_pid_file = tmp_path / 'grandchild.pid'
    release = tmp_path / 'release'
    hold = tmp_path / 'hold'
    os.mkfifo(release)
    os.mkfifo(hold)
    command = _descendant_command(
        command_pid_file,
        grandchild_pid_file,
        release,
        hold,
        direct_child_stays=False,
    )
    command_identity = grandchild_identity = None
    try:
        done = _run_helper(
            _DESCENDANT_HELPER,
            _SRC,
            str(command_pid_file),
            str(grandchild_pid_file),
            command,
            str(release),
            str(hold),
            'none',
        )
        command_identity = _identity(command_pid_file)
        grandchild_identity = _identity(grandchild_pid_file)
        payload = json.loads(done.stdout)

        assert done.returncode == 0, done.stderr
        assert payload['rc'] == CAPTURE_FAILED_RC, payload
        assert payload['kind'] == ResultKind.CAPTURE_INCOMPLETE.value, payload
        assert payload['out'] == '', payload
        assert payload['err'].endswith(': output capture incomplete'), payload
        assert payload['command'] in ('gone', 'zombie'), payload
        assert payload['grandchild'] == 'running', payload
        assert not _same_process_exists(command_identity)
        assert not _same_process_exists(grandchild_identity)
    finally:
        _cleanup_published(command_pid_file)
        _cleanup_published(grandchild_pid_file)


def test_a_complete_capture_keeps_the_exit_status_and_every_byte():
    # process-kit 0.4.0 has no default cap; 4 MiB is large enough to catch one.
    payload = 'x' * (4 * 1024 * 1024)
    result = Runner().capture(
        sys.executable,
        '-c',
        f"import sys; sys.stdout.write('x' * {len(payload)})",
    )

    assert result == Result(0, payload, ''), (result.rc, len(result.out), result.err)
    assert result.kind is ResultKind.EXITED, result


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
        assert not _same_process_exists(identity)
    finally:
        _cleanup_published(pid_file)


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
        assert not _same_process_exists(identity), 'the helper did not clean its live child'
    finally:
        _cleanup_published(pid_file)


def test_zero_pid_from_waitid_does_not_mean_the_live_child_exited(tmp_path):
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
            'zero-pid',
            _WAITING_CHILD,
        )
        identity = _identity(pid_file)

        assert done.returncode == 0, done.stderr
        assert done.stdout.strip() == '124', done.stdout
        assert (tmp_path / 'after-cleanup').read_text(encoding='utf-8') == 'running'
        assert not _same_process_exists(identity), 'the helper did not clean its live child'
    finally:
        _cleanup_published(pid_file)


def test_a_crashing_helper_still_cleans_up_its_live_child(tmp_path):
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
            'crash',
            _WAITING_CHILD,
        )
        identity = _identity(pid_file)

        assert done.returncode != 0, done.stdout
        assert 'simulated helper crash' in done.stderr, done.stderr
        assert (tmp_path / 'after-cleanup').read_text(encoding='utf-8') == 'running'
        assert not _same_process_exists(identity)
    finally:
        _cleanup_published(pid_file)


def test_a_post_spawn_exception_keeps_the_left_running_handle(tmp_path):
    pid_file = tmp_path / 'child.pid'
    release = tmp_path / 'release'
    os.mkfifo(release)
    identity = None
    try:
        done = _run_helper(
            _EXCEPTION_HANDLE_HELPER,
            _SRC,
            str(pid_file),
            str(release),
            _WAITING_CHILD,
        )
        identity = _identity(pid_file)

        assert done.returncode == 0, done.stderr
        assert done.stdout.strip() == 'retained', done.stdout
        assert (tmp_path / 'after-cleanup').read_text(encoding='utf-8') == 'gone'
        assert not _same_process_exists(identity)
    finally:
        _cleanup_published(pid_file)


def test_parallel_helpers_cleanup_only_their_own_children(tmp_path):
    scenarios = []
    try:
        for name in ('first', 'second'):
            directory = tmp_path / name
            directory.mkdir()
            pid_file = directory / 'child.pid'
            release = directory / 'release'
            os.mkfifo(release)
            process = subprocess.Popen(
                [
                    sys.executable,
                    '-c',
                    _UNSIGNALABLE_HELPER,
                    _SRC,
                    str(pid_file),
                    str(release),
                    'live',
                    _WAITING_CHILD,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            scenarios.append((process, pid_file))

        identities = [_identity(pid_file) for _, pid_file in scenarios]
        for process, _pid_file in scenarios:
            stdout, stderr = process.communicate(timeout=20)
            assert process.returncode == 0, stderr
            assert stdout.strip() == '124', stdout

        for (_process, pid_file), identity in zip(scenarios, identities, strict=True):
            observed = pid_file.with_name('after-cleanup').read_text(encoding='utf-8')
            assert observed == 'running', observed
            assert not _same_process_exists(identity)
    finally:
        for process, _pid_file in scenarios:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
        for _process, pid_file in scenarios:
            _cleanup_published(pid_file)
