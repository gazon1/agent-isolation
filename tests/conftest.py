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

import pytest

from support.builders import Tree


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """Keep the outcome of a test phase on the item itself.

    A fixture that runs after the test needs to know whether the test failed —
    that is the moment the diagnostics are worth collecting. pytest reports
    the outcome, but nothing hangs it off the item for a fixture to read.
    """
    outcome = yield
    report = outcome.get_result()
    item.aa_report = report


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
