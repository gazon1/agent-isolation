"""The contract of the one subprocess helper the suite uses.

These are the properties every call in the suite relies on: argv, not a shell
string; a timeout that cannot be switched off; a non-zero exit that is not the
same outcome as a command that never finished; and a failure that says what
happened.
"""

import contextlib
import os
import pathlib
import shlex
import signal
import subprocess
import time

import pytest

from support.proc import (
    CommandCleanupFailed,
    CommandFailed,
    CommandTimeout,
    describe,
    run_command,
)


def _own_process_group() -> None:
    """Put the command in a process group of its own.

    The helper cancels the command it started. A tree that shares the group of
    the test runner cannot be cleaned up afterwards, so the tree gets a group
    of its own and the test signals that group when it is done.
    """
    os.setsid()


def _group_processes(pgid: int) -> dict[int, str]:
    """The pids that still belong to the group, with their process state.

    The state is the field right after the comm field of /proc/<pid>/stat:
    'R' running, 'S' sleeping, 'Z' zombie and so on. The group of a process
    is the field after that.
    """
    processes: dict[int, str] = {}
    for entry in pathlib.Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / 'stat').read_text()
        except OSError:
            continue
        # The comm field is in brackets and may contain spaces, so the fields
        # after it are read from the last bracket onwards.
        fields = stat.rsplit(')', 1)[-1].split()
        if len(fields) < 3:
            continue
        try:
            if int(fields[2]) == pgid:
                processes[int(entry.name)] = fields[0]
        except ValueError:
            continue
    return processes


def _running_pids(pgid: int) -> list[int]:
    """The pids of the group that are still running.

    A zombie is gone: it has stopped executing and only waits to be reaped,
    so a zombie of the tree is not a leftover of the tree. Every other state
    counts as still running.
    """
    return sorted(pid for pid, state in _group_processes(pgid).items() if state != 'Z')


def _kill_the_group(group_file: pathlib.Path, timeout: float = 10.0) -> list[int]:
    """Kill whatever is left of the tree the test started, and wait for it.

    The group id is read from a file the tree wrote itself, and the group of
    the test runner is never signalled: a wrong group id would kill the test
    run instead of the tree.

    The signal is not the end of the cleanup. The wait that follows is what
    turns the cleanup into a fact: the pids of the group are polled until
    none of them is running any more, or the wait is over.

    A zombie counts as gone (see _running_pids): it is not executing
    anything, so it is not a leftover of the tree.

    Returns the pids that were still running when the wait ended. An empty
    list means the group really is gone. The function never raises: a group
    id that cannot be read is reported as an empty list, and the group of the
    test runner is reported as still running, because it was not touched.
    """
    try:
        pgid = int(group_file.read_text().strip())
    except (OSError, ValueError):
        return []
    if pgid <= 1:
        return []
    if pgid == os.getpgid(0):
        return _running_pids(pgid)
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGKILL)
    deadline = time.monotonic() + timeout
    while True:
        running = _running_pids(pgid)
        if not running or time.monotonic() >= deadline:
            return running
        time.sleep(0.05)


class TestTheHelper:
    def test_a_successful_command_returns_its_output(self):
        result = run_command(['sh', '-c', 'printf hello'])
        assert result.returncode == 0
        assert result.stdout == 'hello'

    def test_a_refusal_is_reported_with_its_code_and_output(self):
        with pytest.raises(CommandFailed) as caught:
            run_command(['sh', '-c', 'printf out; printf err >&2; exit 3'])
        assert caught.value.returncode == 3
        assert 'out' in caught.value.stdout
        assert 'err' in caught.value.stderr

    def test_an_expected_refusal_is_left_to_the_caller(self):
        """A refusal the test EXPECTS is not a failure of the helper."""
        result = run_command(['sh', '-c', 'exit 3'], check=False)
        assert result.returncode == 3

    def test_a_timeout_is_a_different_outcome_from_a_refusal(self):
        with pytest.raises(CommandTimeout) as caught:
            run_command(['sh', '-c', 'sleep 5'], timeout=0.5)
        assert caught.value.timeout == 0.5

    def test_the_diagnostic_says_what_ran_and_how_it_ended(self):
        with pytest.raises(CommandFailed) as caught:
            run_command(['sh', '-c', 'printf boom >&2; exit 1'])
        message = str(caught.value)
        assert 'sh -c' in message
        assert 'exit code: 1' in message
        assert 'boom' in message

    def test_a_timeout_diagnostic_says_the_timeout(self):
        with pytest.raises(CommandTimeout) as caught:
            run_command(['sh', '-c', 'sleep 5'], timeout=0.5)
        assert 'timeout: 0.5s' in str(caught.value)

    def test_the_timeout_cannot_be_switched_off(self):
        """A timeout is mandatory: None would hang the suite instead of failing it."""
        with pytest.raises(TypeError):
            run_command(['sh', '-c', 'printf hello'], timeout=None)

    def test_stdin_and_input_cannot_be_used_together(self):
        """The two ways of feeding a command are two ways, not one.

        `subprocess.run` refuses the pair with a ValueError of its own, and
        that refusal names an argument the caller did not think about. The
        helper says it instead, in its own words.
        """
        with pytest.raises(ValueError, match='stdin and input'):
            run_command(['cat'], stdin=subprocess.PIPE, input='hello')

    def test_the_command_is_an_argv_and_not_a_shell_string(self):
        """A shell would expand the glob; an argv does not."""
        result = run_command(['printf', '%s', '$HOME'])
        assert result.stdout == '$HOME'

    def test_the_diagnostic_formatter_says_the_same_thing(self):
        message = describe(['ls', '/nowhere'], 2, '', 'no such file')
        assert 'command: ls /nowhere' in message
        assert 'exit code: 2' in message
        assert 'no such file' in message


class TestTheProcessTree:
    """What a timeout ends, and what it leaves running.

    The helper cancels the command it started. It does not go looking for the
    processes that command spawned: a shell script that leaves a child behind
    leaves it behind. A test that needs the whole tree gone starts it in its
    own session, signals the group and waits until nothing of the group is
    running any more.
    """

    def test_a_timeout_ends_the_command_it_started(self, tmp_path):
        marker = tmp_path / 'the-direct-child.txt'
        with pytest.raises(CommandTimeout):
            run_command(['sh', '-c', f'sleep 3; printf alive > {shlex.quote(str(marker))}'], timeout=0.5)
        time.sleep(1.0)
        assert not marker.exists()

    def test_a_timeout_leaves_the_processes_that_command_spawned(self, tmp_path):
        """The documented limit: a grandchild outlives its parent's timeout.

        The tree runs in a process group of its own, so the test can take the
        leftovers with it when it is done. The limit itself is unchanged: the
        timeout ends the command it started, and nothing else.

        The tree keeps a sleeper alive until the cleanup, so the cleanup is
        proved on a tree that is really still running.
        """
        marker = tmp_path / 'the-grandchild.txt'
        group = tmp_path / 'the-group.txt'
        try:
            with pytest.raises(CommandTimeout):
                run_command(
                    [
                        'sh', '-c',
                        f'echo $$ > {shlex.quote(str(group))}; '
                        f'(sleep 1; printf alive > {shlex.quote(str(marker))}) & '
                        'sleep 30 >/dev/null 2>&1 & wait',
                    ],
                    timeout=0.5,
                    preexec_fn=_own_process_group,
                )
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not marker.exists():
                time.sleep(0.1)
            assert marker.exists()
        finally:
            survivors = _kill_the_group(group)
        assert not survivors, f'the cleanup left the tree running: {survivors}'

    def test_a_shell_command_that_spawns_a_tree_is_cancelled_at_its_root(self, tmp_path):
        """The root of the tree dies; the tree under it keeps running.

        The command is a shell that builds three levels: itself, a child that
        waits, and a grandchild that writes a file after the timeout is long
        over. The timeout cancels the root, so the root never writes its own
        file - but the grandchild is not the root's business any more, and it
        does write its own.

        The tree runs in a process group of its own, so what is left of it is
        taken with it when the test is done.
        """
        group = tmp_path / 'the-group.txt'
        script = (
            f'echo $$ > {shlex.quote(str(group))}; '
            'sh -c "sleep 2; printf alive > the-grandchild.txt" & '
            'sleep 30 >/dev/null 2>&1 & '
            'sleep 2; printf alive > the-root.txt'
        )
        try:
            with pytest.raises(CommandTimeout):
                run_command(
                    ['sh', '-c', script],
                    timeout=0.5,
                    cwd=str(tmp_path),
                    preexec_fn=_own_process_group,
                )

            grandchild = tmp_path / 'the-grandchild.txt'
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline and not grandchild.exists():
                time.sleep(0.1)
            assert grandchild.exists(), 'the grandchild outlived the timeout of its root'
            time.sleep(1.0)
            assert not (tmp_path / 'the-root.txt').exists(), 'the root kept running past its timeout'
        finally:
            survivors = _kill_the_group(group)
        assert not survivors, f'the cleanup left the tree running: {survivors}'

    def test_a_timeout_does_not_wait_for_a_descendant_that_holds_stdout(self, tmp_path):
        """A descendant that inherited stdout keeps the pipe open.

        The timeout ends the command it started, and the helper is done at
        that moment: it does not sit there waiting for the end of a pipe a
        descendant is holding. The descendant keeps running - the helper
        never hunted the tree down - so the test takes it with it when it
        is done.
        """
        group = tmp_path / 'the-group.txt'
        try:
            started = time.monotonic()
            with pytest.raises(CommandTimeout):
                run_command(
                    [
                        'sh', '-c',
                        f'echo $$ > {shlex.quote(str(group))}; '
                        # this one inherits stdout and holds it open
                        'sleep 30 & '
                        'sleep 30',
                    ],
                    timeout=0.5,
                    preexec_fn=_own_process_group,
                )
            elapsed = time.monotonic() - started
            assert elapsed < 10.0, f'the helper waited {elapsed:.1f}s for a descendant\'s pipe'
        finally:
            survivors = _kill_the_group(group)
        assert not survivors, f'the cleanup left the tree running: {survivors}'

    def test_a_timeout_leaves_no_zombie_behind(self, tmp_path):
        """The command the helper started is REAPED, not left as a zombie.

        A child that has stopped executing but was never waited for stays in
        the process table as a zombie: it is not running, but it is not gone
        either. The helper waits for the child it killed, so its own child
        does not stay behind.
        """
        marker = tmp_path / 'the-child.txt'
        with pytest.raises(CommandTimeout):
            run_command(
                ['sh', '-c', f'echo $$ > {shlex.quote(str(marker))}; sleep 30'],
                timeout=0.5,
            )
        child = int(marker.read_text().strip())
        assert not pathlib.Path(f'/proc/{child}').exists(), 'the child was left behind as a zombie'

    def test_a_command_that_could_not_be_ended_is_reported(self, monkeypatch):
        """A TIMEOUT AND A CLEANUP ARE TWO FACTS.

        A command that outlives its own SIGKILL is not something a test can
        be told nothing about: the helper says the cleanup did not finish,
        so the test fails with that said out loud.
        """

        class Stubborn:
            """A process that does not die, and says so."""

            stdin = stdout = stderr = None

            def communicate(self, input=None, timeout=None):
                raise subprocess.TimeoutExpired('stubborn', timeout)

            def kill(self):
                pass

            def wait(self, timeout=None):
                raise subprocess.TimeoutExpired('stubborn', timeout)

            def poll(self):
                return None

        monkeypatch.setattr(subprocess, 'Popen', lambda *args, **kwargs: Stubborn())
        with pytest.raises(CommandCleanupFailed):
            run_command(['sh', '-c', 'sleep 5'], timeout=0.5)
