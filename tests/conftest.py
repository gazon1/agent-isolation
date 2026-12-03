"""The fixtures every test module can ask for.

Two, and both are about the TEST's own machine, not the tool's:

* `tree` — the filesystem a test works on: the developer's home, the agent's
  home, one worktree and its common git dir. Function scoped, because a test
  that writes to it must not see another test's leftovers.
* `quiet` — run something that prints and hand back what it printed, captured
  by pytest's own `capsys` instead of a hand-rolled redirect.

And two more about the KERNEL's answer, for the shared pool's retirement:

* `the_kernel_sees_every_process` — the open-descriptor scan, answered by a
  reader that may look into every process on the host.
* `the_kernel_cannot_see_every_process` — the same scan, answered by a reader
  that may not.
"""

import pytest

from support.builders import Tree


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    """Remember how the test went, so a teardown can see it.

    A cleanup that fails must not REPLACE the failure the test already has —
    the original error is the one worth reading. So the teardown needs to know
    whether the test itself failed, and this is where it learns it.
    """
    report = yield
    item.agent_isolation_report = report
    return report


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
def quiet(capsys):
    """Run `fn` and return `(result, stdout, stderr)`.

    The capture is pytest's; this only says WHICH call is the interesting one.
    """

    def run(fn, *args, **kwargs):
        capsys.readouterr()  # anything printed before this call is not this call's
        result = fn(*args, **kwargs)
        captured = capsys.readouterr()
        return result, captured.out, captured.err

    return run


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
