"""The fixtures every test module can ask for.

One, and it is about the TEST's own machine, not the tool's:

* `tree` — the filesystem a test works on: the developer's home, the agent's
  home, one worktree and its common git dir. Function scoped, because a test
  that writes to it must not see another test's leftovers.

Output is captured by pytest itself: a test asks for `capsys` (or `capfd`
when a subprocess inherits the pytest file descriptors) and reads what the
call printed. There is no wrapper around the capture — the fixture would only
decide, on the test's behalf, which stream to look at.

And two more about the KERNEL's answer, for the shared pool's retirement:

* `the_kernel_sees_every_process` — the open-descriptor scan, answered by a
  reader that may look into every process on the host.
* `the_kernel_cannot_see_every_process` — the same scan, answered by a reader
  that may not.
"""

import os
import pathlib

import pytest

from support.builders import Tree
from support.release_evidence import describe_the_run

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

#: The line that says which checkout this run is from. It is asked of git
#: BEFORE the first test runs, so it describes the run and not the state the
#: run left behind.
_the_run: str | None = None

#: The baseline a run reproduces, when the run IS a baseline run. A baseline
#: log names two commits - the baseline and the checkout it ran in - and the
#: gate asks git about both.
BASELINE_COMMIT = 'AGENT_ISOLATION_BASELINE_COMMIT'


def pytest_sessionstart(session):
    """Say which checkout this run is from, before anything runs.

    The line goes into the log the run leaves behind, and the gate reads it
    back: a record that names a harness commit is a declaration, and this
    is the fact it is checked against.
    """
    global _the_run
    try:
        _the_run = describe_the_run(REPO_ROOT, os.environ.get(BASELINE_COMMIT))
    except Exception:
        # A checkout without git cannot say which commit it is, so it says
        # nothing: a log without the line is a log the gate refuses.
        _the_run = None


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    """Write the provenance into the log the run leaves behind.

    The terminal summary is the one part of a pytest run that is written
    whatever the run did, so the line is in the log of a passing run and of
    a failing one alike.
    """
    if _the_run is not None:
        terminalreporter.write_line(_the_run)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """Keep the outcome of a test phase on the item itself.

    A fixture that runs after the test needs to know whether the test failed —
    that is the moment the diagnostics are worth collecting. pytest reports
    the outcome, but nothing hangs it off the item for a fixture to read.

    The EXCEPTION is kept as well, and the FIRST one wins: a teardown that
    fails afterwards must not overwrite the reason the case failed.
    """
    outcome = yield
    outcome.get_result()
    if call.excinfo is not None and getattr(item, 'aa_error', None) is None:
        item.aa_error = call.excinfo.value


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """The on-disk tree a test starts from. See `support.builders.Tree`.

    The test starts IN the worktree, because the launcher starts where the
    developer started: `run` reads the current directory to find the tree the
    launch may write.
    """
    tree = Tree(tmp_path)
    monkeypatch.chdir(tree.wt)
    return tree


@pytest.fixture
def the_kernel_sees_every_process(monkeypatch):
    """The open-descriptor scan answered the way root answers it.

    The scan reads `/proc/<pid>/fd` for EVERY process on the host, and a reader
    that is not root may not look into another user's process: on this host the
    scan answers "I could not look" for every unprivileged reader, because the
    host has processes of other uids.

    The tool runs `apply` and `rollback` as root, where the scan is complete,
    and it REFUSES when it is not — a file that cannot be proven free is not a
    free file. So the tests that exercise the happy path ask for the answer
    root would get: nobody has the file open.

    A test that wants the refusal asks for `the_kernel_cannot_see_every_process`.
    """
    monkeypatch.setattr("agent_isolation.heavy.open_holders", lambda paths: [])


@pytest.fixture
def the_kernel_cannot_see_every_process(monkeypatch):
    """The open-descriptor scan answered the way an unprivileged reader answers it.

    None is the answer that means "I could not look", and it is the answer that
    makes the tool refuse: a file that cannot be proven free is not a free
    file.
    """
    monkeypatch.setattr("agent_isolation.heavy.open_holders", lambda paths: None)
