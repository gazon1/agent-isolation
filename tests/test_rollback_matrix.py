"""Where a rollback can stop, and what it must leave behind.

A rollback that dies half-way leaves the host in a state nobody wrote down,
which is worse than a rollback that refuses. So every boundary an `apply` can
die at is a scenario here, and every scenario answers the SAME five questions:

* what did the command exit with?
* what is the final state of the thing that failed?
* was the journal kept — it is the recovery state?
* was anything that is not this tool's destroyed?
* can the rollback be repeated, and does the second run agree?

The scenarios are the boundaries of `apply` — the journal, the account, the
ACL, the sudoers rule, the temporary file an install left behind — and of
`rollback` itself: a restore that stopped half-way.

The two failure exits are DIFFERENT answers and both are honest: 1 is a
rollback that ran and could not finish (the journal is kept, so a later
attempt can), 2 is a step that raised (the same).
"""

import pathlib
from collections.abc import Callable
from dataclasses import dataclass, field

import pytest
from click.testing import CliRunner

from agent_isolation import bootstrap
from agent_isolation.bootstrap import BuiltConfig, Deps
from agent_isolation.cli import cli
from agent_isolation.rollback import Rollback
from agent_isolation.runner import Result
from agent_isolation.state import State, StateStore, SudoersRecord, record_linger, record_target
from agent_isolation.sudoers_fs import read_the_file_at
from support.builders import Host, Tree

FOREIGN_TEXT = "not ours\n"


@dataclass
class Setup:
    """What one scenario hands the shared harness."""

    ctx: Host
    store: StateStore
    #: A file that is not this tool's — it must survive the rollback untouched.
    foreign: pathlib.Path
    foreign_text: str = FOREIGN_TEXT


@dataclass(frozen=True)
class Scenario:
    """One failure boundary, and what it must answer."""

    name: str
    build: Callable[[Tree], Setup]
    exit_code: int
    journal_kept: bool
    second_exit_code: int
    check: Callable[[Setup, str], None] = field(default=lambda setup, output: None)


#: The identity the journal records for the resources this tool creates: the
#: uid of the account and the gid of the collaboration group the fake host
#: really has. A journal that carries no identity cannot confirm a resource,
#: and a rollback that cannot confirm one keeps it.
THE_IDENTITIES = {"user": 2001, "group": 2002}


def _a_journal_that_may_be_undone(state: State) -> State:
    """A journal an `apply` really wrote.

    An apply records the LINGERING the account had before it, and a rollback
    that does not know it cannot undo the account: the account and the
    manager it kept are one thing, and half of it is not a restore. So the
    scenarios here carry the baseline a real apply writes — the account had
    no manager of its own — and the rollback may take it away.
    """
    return record_linger(state, "no")

def _foreign_file(tree: Tree) -> pathlib.Path:
    """A file that belongs to somebody else."""
    path = tree.tmp / "somebody-elses"
    path.write_text(FOREIGN_TEXT, encoding="utf-8")
    return path


def _invoke(monkeypatch, ctx: Host, store: StateStore):
    """The real `agent-account rollback` command, with the host faked at the seams."""
    monkeypatch.setattr(bootstrap, "build_config", lambda *a, **k: BuiltConfig(ctx.cfg, ctx.runner))
    monkeypatch.setattr(bootstrap, "elevate", lambda *a, **k: None)
    monkeypatch.setattr(bootstrap, "store", lambda cfg: store)
    monkeypatch.setattr(
        bootstrap,
        "rollback",
        lambda deps, cfg, runner, st: Rollback(cfg, runner, ctx.accounts, ctx.ansible, st),
    )
    return CliRunner().invoke(cli, ["rollback"], obj=Deps())


# ---------------------------------------------------------------------------
# the boundaries
# ---------------------------------------------------------------------------


def _before_the_journal(tree: Tree) -> Setup:
    """`apply` died before it wrote the journal: nothing says what is ours."""
    ctx = tree.context()
    store = StateStore(tree.tmp / "state")
    return Setup(ctx, store, _foreign_file(tree))


def _check_before_the_journal(setup: Setup, output: str) -> None:
    assert "nothing to roll back" in output, output
    assert setup.ctx.ansible.calls == [], "a rollback with no record changed something"


def _after_the_journal(tree: Tree) -> Setup:
    """`apply` died right after the journal: the group is ours, the account never was."""
    ctx = tree.context(agent_exists=False)
    store = StateStore(tree.tmp / "state")
    store.save(State(owned={"group": "created"}, identities={"group": 2002}))
    return Setup(ctx, store, _foreign_file(tree))


def _check_after_the_journal(setup: Setup, output: str) -> None:
    assert "already gone" in output, output
    variables = setup.ctx.ansible.variables
    assert variables["agent_remove_group"] is True, variables
    assert variables["agent_remove_user"] is False, variables


def _after_the_account(tree: Tree) -> Setup:
    """`apply` died after the account was created."""
    ctx = tree.context()
    store = StateStore(tree.tmp / "state")
    store.save(
        _a_journal_that_may_be_undone(
            State(owned={"user": "created", "group": "created"}, identities=THE_IDENTITIES, passwd="P")
        )
    )
    return Setup(ctx, store, _foreign_file(tree))


def _check_after_the_account(setup: Setup, output: str) -> None:
    variables = setup.ctx.ansible.variables
    assert variables["agent_remove_user"] is True, variables
    assert variables["agent_remove_group"] is True, variables


def _after_the_acl(tree: Tree) -> Setup:
    """`apply` died after the ACL was granted: the entry is ours to take back."""
    ctx = tree.context()
    store = StateStore(tree.tmp / "state")
    state = _a_journal_that_may_be_undone(
        State(owned={"user": "created", "group": "created"}, identities=THE_IDENTITIES, passwd="P")
    )
    state = record_target(state, str(tree.wt), "tree", None)
    store.save(state)
    return Setup(ctx, store, _foreign_file(tree))


def _check_after_the_acl(setup: Setup, output: str) -> None:
    commands = " ".join(setup.ctx.runner.commands())
    assert "setfacl --recursive -x u:agent" in commands, commands


def _with_the_rule_installed(tree: Tree) -> Setup:
    """`apply` installed the sudoers rule and recorded the file it wrote."""
    ctx = tree.context()
    path = ctx.cfg.sudoers_path
    path.write_text(ctx.cfg.sudoers_rule, encoding="utf-8")
    _content, identity = read_the_file_at(path)
    store = StateStore(tree.tmp / "state")
    store.save(
        _a_journal_that_may_be_undone(
            State(
                owned={"user": "created", "group": "created"},
                identities=THE_IDENTITIES,
                passwd="P",
                sudoers=SudoersRecord(
                    ownership="created",
                    device=identity.device,
                    inode=identity.inode,
                    ctime_ns=identity.ctime_ns,
                    size=identity.size,
                    sha256=identity.sha256,
                ),
            )
        )
    )
    return Setup(ctx, store, _foreign_file(tree))


def _check_after_the_sudoers(setup: Setup, output: str) -> None:
    assert not setup.ctx.cfg.sudoers_path.exists(), "the rule this tool wrote was kept"


def _with_a_leftover_temporary_file(tree: Tree) -> Setup:
    """The install died while it cleaned up: its temporary file is still there.

    The temporary file is not in the journal, so it is not this tool's to
    remove — the rollback undoes the rule and leaves the leftover alone.
    """
    setup = _with_the_rule_installed(tree)
    leftover = setup.ctx.cfg.sudoers_path.parent / (setup.ctx.cfg.sudoers_path.name + ".7f3a.tmp")
    leftover.write_text("half-written\n", encoding="utf-8")
    setup.foreign = leftover
    setup.foreign_text = "half-written\n"
    return setup


def _a_partial_restore(tree: Tree) -> Setup:
    """A restore that stopped half-way: one target came back, the other did not."""
    ctx = tree.context()
    store = StateStore(tree.tmp / "state")
    restored = tree.tmp / "restored"
    restored.mkdir()
    broken = tree.tmp / "broken"
    broken.mkdir()
    good = store.write_dump(str(restored), f"# file: {restored}\n")
    bad = store.write_dump(str(broken), f"# file: {broken}\n")
    state = _a_journal_that_may_be_undone(
        State(owned={"user": "created", "group": "created"}, identities=THE_IDENTITIES, passwd="P")
    )
    state = record_target(state, str(restored), "tree", good)
    state = record_target(state, str(broken), "tree", bad)
    store.save(state)
    real_exec = ctx.runner._exec

    def exec_(argv, input_text, capture):
        # The restore of ONE target fails; the other one is restored.
        if tuple(argv[:2]) == ("setfacl", "--restore=-") and str(broken) in (input_text or ""):
            return Result(1, "", "setfacl: Cannot open: Permission denied")
        return real_exec(argv, input_text, capture)

    ctx.runner._exec = exec_
    return Setup(ctx, store, _foreign_file(tree))


def _check_a_partial_restore(setup: Setup, output: str) -> None:
    assert "restored" in output, output
    assert "could not restore the ACL" in output, output
    assert setup.ctx.ansible.calls == [], "the account was removed by a rollback that failed"


SCENARIOS = (
    Scenario("before_the_journal", _before_the_journal, 0, False, 0, _check_before_the_journal),
    Scenario("after_the_journal", _after_the_journal, 0, False, 0, _check_after_the_journal),
    Scenario("after_the_account", _after_the_account, 0, False, 0, _check_after_the_account),
    Scenario("after_the_acl", _after_the_acl, 0, False, 0, _check_after_the_acl),
    Scenario("after_the_sudoers", _with_the_rule_installed, 0, False, 0, _check_after_the_sudoers),
    Scenario(
        "the_leftover_temporary_file",
        _with_a_leftover_temporary_file,
        0,
        False,
        0,
        _check_after_the_sudoers,
    ),
    Scenario("a_partial_restore", _a_partial_restore, 2, True, 2, _check_a_partial_restore),
)


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s.name for s in SCENARIOS])
def test_the_failure_boundary(scenario, tree, monkeypatch):
    """One boundary, one rollback, and the five answers it must give."""
    setup = scenario.build(tree)

    result = _invoke(monkeypatch, setup.ctx, setup.store)
    assert result.exit_code == scenario.exit_code, result.output
    scenario.check(setup, result.output)

    # The journal is the recovery state: it is kept when the rollback could
    # not finish, and it is gone when it could.
    assert setup.store.exists() is scenario.journal_kept, "the journal was not as it must be"

    # Nothing that is not this tool's was destroyed.
    assert setup.foreign.exists(), "a file that is not this tool's was removed"
    assert setup.foreign.read_text(encoding="utf-8") == setup.foreign_text

    # And the rollback can be repeated: a finished one has nothing left to do,
    # and a refused one refuses the same way.
    again = _invoke(monkeypatch, setup.ctx, setup.store)
    assert again.exit_code == scenario.second_exit_code, again.output
    assert setup.store.exists() is scenario.journal_kept, "the journal changed on the second run"
    assert setup.foreign.exists(), "the second run destroyed a file that is not this tool's"
