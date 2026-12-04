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

from agent_isolation import systemd
from support.builders import Tree


@pytest.fixture(autouse=True)
def the_agent_manager_answers(monkeypatch):
    """The agent's own user manager answers, on every host a test builds.

    `apply` waits for that manager and REFUSES when it does not answer: that
    is what makes a successful apply mean a host that can run the agent. A
    test host has no systemd, so the answer is given here -- without it every
    apply would wait out the real timeout and then refuse. A test that wants
    the refusal asks for the other answer: it patches this one back.
    """
    monkeypatch.setattr(systemd, 'wait_for_manager', lambda uid, timeout=0: True)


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
