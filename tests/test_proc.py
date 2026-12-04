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
import time

import pytest

from support.proc import CommandFailed, CommandTimeout, describe, run_command


def _own_process_group() -> None:
    """Put the command in a process group of its own.

    The helper cancels the command it started. A tree that shares the group of
    the test runner cannot be cleaned up afterwards, so the tree gets a group
    of its own and the test signals that group when it is done.
    """
    os.setsid()


def _kill_the_group(group_file: pathlib.Path) -> None:
    """Kill whatever is left of the tree the test started.

    The group id is read from a file the tree wrote itself, and the group of
    the test runner is never signalled: a wrong group id would kill the test
    run instead of the tree.
    """
    try:
        pgid = int(group_file.read_text().strip())
    except (OSError, ValueError):
        return
    if pgid <= 1 or pgid == os.getpgid(0):
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGKILL)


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
    own session and signals the group.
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
        """
        marker = tmp_path / 'the-grandchild.txt'
        group = tmp_path / 'the-group.txt'
        try:
            with pytest.raises(CommandTimeout):
                run_command(
                    [
                        'sh', '-c',
                        f'echo $$ > {shlex.quote(str(group))}; '
                        f'(sleep 1; printf alive > {shlex.quote(str(marker))}) & wait',
                    ],
                    timeout=0.5,
                    preexec_fn=_own_process_group,
                )
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not marker.exists():
                time.sleep(0.1)
            assert marker.exists()
        finally:
            _kill_the_group(group)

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
            _kill_the_group(group)
