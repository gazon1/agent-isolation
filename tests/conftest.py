"""The fixtures every test module can ask for.

Two, and both are about the TEST's own machine, not the tool's:

* `tree` — the filesystem a test works on: the developer's home, the agent's
  home, one worktree and its common git dir. Function scoped, because a test
  that writes to it must not see another test's leftovers.
* `quiet` — run something that prints and hand back what it printed, captured
  by pytest's own `capsys` instead of a hand-rolled redirect.
"""

import pytest

from support.builders import Tree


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
