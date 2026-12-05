"""What a kill leaves behind, at every durable boundary of an apply.

A `SIGKILL` cannot be caught, so nothing the tool does can prepare for one.
The battery in `test_recovery.py` injects EXCEPTIONS and proves the contract
for those; this file kills a real process at the points where the tool
writes something durable, and then runs the recovery and looks at the host.

Every checkpoint is a boundary: something was written, or something was
deliberately not. The recovery has to finish the job from whatever the kill
left behind — and the check is not only that the recovery says it finished:
the FILES, the ACCOUNTS, the ACLs and the JOURNAL are looked at as well.

WHAT IS NOT COVERED is written down in `docs/recovery.md`: the audits
change nothing durable, and a kill INSIDE a journal write leaves the journal
as it was — which is the atomicity of the write, not a boundary of its own.
"""

from __future__ import annotations

import os
import signal
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from agent_isolation.heavy import PUBLISH_PREFIX, RETIRED_MODE, SLOT_MODE, base_dir, pool_dir
from agent_isolation.state import State, StateStore
from support.builders import AGENT, build_rollback
from support.crash import (
    CHECKPOINTS,
    THE_PUBLISH_CHECKPOINTS,
    THE_RECOVERY_CHECKPOINT,
    THE_RETIREMENT_CHECKPOINTS,
    THE_STATE_FILE,
    TheHostState,
    the_host,
)

#: The child that is killed.
CHILD = Path(__file__).resolve().parent / "support" / "crash_child.py"

#: The mode a slot file carries after each retirement checkpoint: the change
#: did not happen yet, the change happened, and the change was put back.
THE_MODE_AFTER = {
    "the retirement intent is written": SLOT_MODE,
    "the mode is changed": RETIRED_MODE,
    THE_RECOVERY_CHECKPOINT: SLOT_MODE,
}


def _the_scenario(tree, checkpoint: str) -> None:
    """The host the child starts from."""
    if checkpoint in THE_PUBLISH_CHECKPOINTS:
        # The pool is not there yet, so the apply publishes it.
        return
    pool = tree.tmp / "state" / "heavy" / "default"
    pool.mkdir(parents=True)
    for number in range(4):
        slot = pool / f"slot-{number}"
        slot.touch()
        # The slot files are group read/write: that is the mode a slot
        # file has, and the mode the retirement puts back.
        os.chmod(slot, SLOT_MODE)
    (pool / "slots").write_text("2\n", encoding="utf-8")


def _run_the_child(root: Path, checkpoint: str, stage: str = "apply") -> subprocess.CompletedProcess:
    """Run the tool in a child, and let it die where it was told to."""
    return subprocess.run(
        [sys.executable, str(CHILD), str(root), checkpoint, stage],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def _the_journal(tree) -> State:
    """What the journal says, or an empty one when it says nothing."""
    path = tree.tmp / "state" / "state.json"
    if not path.exists():
        return State()
    return State.from_json(path.read_text(encoding="utf-8"))


def _the_debris(tree) -> list[str]:
    """The prepared directories a killed publish left behind."""
    directory = tree.tmp / "state"
    if not directory.exists():
        return []
    return sorted(entry.name for entry in directory.iterdir() if entry.name.startswith(PUBLISH_PREFIX))


class TestAKillAtEveryDurableBoundary:
    """The kill cannot be caught, so the host has to speak for itself."""

    @pytest.mark.parametrize("checkpoint", CHECKPOINTS)
    def test_a_kill_leaves_a_host_the_recovery_can_finish(self, tree, capsys, checkpoint):
        """The apply is killed at the checkpoint, and the recovery finishes."""
        _the_scenario(tree, checkpoint)
        if checkpoint == THE_RECOVERY_CHECKPOINT:
            # This boundary is in the RECOVERY, so it takes two kills: an
            # apply that is killed with the slot closed, and then a
            # recovery that is killed with the mode back and the record
            # still in the journal.
            self._the_child_dies(tree, "the mode is changed")
            self._the_child_dies(tree, THE_RECOVERY_CHECKPOINT, stage="recovery")
        else:
            self._the_child_dies(tree, checkpoint)
        ctx = the_host(tree.tmp)
        saved = _the_journal(tree)
        self._the_kill_left(tree, ctx, saved, checkpoint)
        # And the recovery takes it from there.
        store = StateStore(tree.tmp / "state")
        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert complete is True, f"the recovery did not finish:\n{err}"
        assert not store.exists(), "the journal was kept after a finished recovery"
        assert _the_debris(tree) == [], "the debris of the killed publish is still there"
        self._the_recovery_finished(tree, ctx, checkpoint)

    def _the_child_dies(self, tree, checkpoint: str, stage: str = "apply") -> None:
        """The child really died, and it died where it was told to."""
        result = _run_the_child(tree.tmp, checkpoint, stage)
        assert result.returncode == -signal.SIGKILL, (
            f"the child was not killed at {checkpoint}:\n{result.stderr[-2000:]}"
        )

    def _the_kill_left(self, tree, ctx, saved: State, checkpoint: str) -> None:
        """What the kill left on the host and in the journal."""
        if checkpoint in THE_PUBLISH_CHECKPOINTS:
            self._the_publish_left(ctx, saved, checkpoint)
        elif checkpoint in THE_RETIREMENT_CHECKPOINTS:
            self._the_retirement_left(tree, saved, checkpoint)
        elif checkpoint == "the snapshots are taken":
            self._the_snapshots_left(tree, ctx, saved)
        elif checkpoint == "the sudoers rule is installed":
            self._the_sudoers_left(ctx, saved)
        elif checkpoint == "the account is created and the claim is not settled":
            self._the_account_left(ctx, saved)
        elif checkpoint == "the ACLs are written and the grants are not recorded":
            self._the_acls_left(ctx, saved)

    def _the_recovery_finished(self, tree, ctx, checkpoint: str) -> None:
        """What the host looks like after the recovery took it from there."""
        if checkpoint in THE_PUBLISH_CHECKPOINTS:
            # The directory the killed run published is OURS — the journal
            # names it and the host confirms it — so the recovery takes it.
            ours = checkpoint in ("the rename is done", "between the base and the pool publish")
            assert ctx.ansible.variables["agent_heavy_remove_base"] is ours, ctx.ansible.variables
        elif checkpoint == "the snapshots are taken":
            # This apply never wrote the ACLs, so the snapshot is not ours
            # to put back: the obligation says so.
            restores = [c for c in ctx.runner.commands() if c.startswith("setfacl --restore")]
            assert not restores, f"the ACLs were restored although this apply never wrote them: {restores}"
        elif checkpoint == "the sudoers rule is installed":
            assert not ctx.cfg.sudoers_path.exists(), "the sudoers file this tool wrote is still there"
        elif checkpoint == "the account is created and the claim is not settled":
            variables = ctx.ansible.variables
            assert variables["agent_account_state"] == "absent", variables
            assert variables["agent_remove_user"] is True, variables
            assert variables["agent_remove_own_group"] is True, variables
        elif checkpoint == "the ACLs are written and the grants are not recorded":
            state = TheHostState(tree.tmp / THE_STATE_FILE)
            assert not state.has_an_entry_of(AGENT), "the ACL entries of the agent are still there"
        if checkpoint not in THE_PUBLISH_CHECKPOINTS:
            # The slots the retirement closed are open again.
            slot = tree.tmp / "state" / "heavy" / "default" / "slot-2"
            mode = stat.S_IMODE(slot.stat().st_mode)
            assert mode == SLOT_MODE, f"the slot carries mode {mode:04o} after the recovery"

    def _the_publish_left(self, ctx, saved: State, checkpoint: str) -> None:
        """What the kill left of the publish."""
        published = base_dir(ctx.cfg).exists()
        if checkpoint in ("the rename is done", "between the base and the pool publish"):
            assert published, "the directory was not published"
            assert "heavy-base" in saved.pending, saved.pending
        else:
            assert not published, "the directory was published before it was claimed"
        if checkpoint == "the pending claim is written":
            assert "heavy-base" in saved.pending, saved.pending
        if checkpoint == "between the base and the pool publish":
            assert not pool_dir(ctx.cfg).exists(), "the pool was published too"
            assert "heavy-pool" not in saved.pending, saved.pending
        if checkpoint == "the staging directory is created":
            assert "heavy-base" not in saved.pending, saved.pending

    def _the_retirement_left(self, tree, saved: State, checkpoint: str) -> None:
        """What the kill left of the retirement."""
        slot = tree.tmp / "state" / "heavy" / "default" / "slot-2"
        assert saved.retired, "the closed slot is not named in the journal"
        mode = stat.S_IMODE(slot.stat().st_mode)
        assert mode == THE_MODE_AFTER[checkpoint], f"the slot carries mode {mode:04o}"

    def _the_snapshots_left(self, tree, ctx, saved: State) -> None:
        """The dumps are on the disk, and nothing else was written."""
        assert saved.targets, "the snapshots are not named in the journal"
        store = StateStore(tree.tmp / "state")
        for path, record in saved.targets.items():
            assert record.dump is not None, f"the snapshot of {path} names no dump"
            assert store.dump_exists(record.dump), f"the dump of {path} is not on the disk"
            assert not record.restore_required, "the ACLs are ours to put back before phase 2 ran"
        assert not saved.sudoers, "the sudoers rule was installed before the snapshots"
        assert ctx.accounts.passwd(AGENT) is None, "the account was created before the snapshots"

    def _the_sudoers_left(self, ctx, saved: State) -> None:
        """The rule is in the file, and the journal names the file."""
        path = ctx.cfg.sudoers_path
        assert path.exists(), "the sudoers rule is not in the file"
        assert ctx.cfg.sudoers_rule in path.read_text(encoding="utf-8"), "the file does not hold the rule"
        assert saved.sudoers is not None, "the journal does not name the sudoers file"
        assert saved.sudoers.identity is not None, "the journal names no identity for the sudoers file"
        assert ctx.accounts.passwd(AGENT) is None, "the account was created before the sudoers rule"

    def _the_account_left(self, ctx, saved: State) -> None:
        """The account is on the host, and the claim about it is still pending."""
        account = ctx.accounts.passwd(AGENT)
        assert account is not None, "the account the killed run made is not on the host"
        claim = saved.pending.get("user")
        assert claim is not None, "the journal does not name the account this apply was about to create"
        assert claim.fact == str(account.uid), "the claim does not carry the uid the account has"
        assert not saved.owns("user"), "the account is a fact already: the ownership record was written"

    def _the_acls_left(self, ctx, saved: State) -> None:
        """The ACLs were changed, and the grants are not recorded."""
        assert ctx.host_state.has_an_entry_of(AGENT), "the ACLs were not changed by the phase that writes them"
        assert saved.targets, "the targets are not named in the journal"
        for path, record in saved.targets.items():
            assert record.restore_required, f"the obligation to put the ACLs of {path} back was not recorded"
        assert not saved.grants, "the grants were recorded before the phase that writes the ACLs"
