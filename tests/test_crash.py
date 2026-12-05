"""What a kill leaves behind, at every durable boundary of an apply.

A `SIGKILL` cannot be caught, so nothing the tool does can prepare for one.
The battery in `test_recovery.py` injects EXCEPTIONS and proves the contract
for those; this file kills a real process at the points where the tool
writes something durable, and then runs the recovery and looks at the host.

Every checkpoint is a boundary: something was written, or something was
deliberately not. The recovery has to finish the job from whatever the kill
left behind.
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
from support.builders import build_rollback
from support.crash import (
    CHECKPOINTS,
    THE_PUBLISH_CHECKPOINTS,
    THE_RECOVERY_CHECKPOINT,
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
        cfg = ctx.cfg
        saved = _the_journal(tree)
        if checkpoint in THE_PUBLISH_CHECKPOINTS:
            self._the_publish_left(cfg, saved, checkpoint)
        else:
            self._the_retirement_left(tree, saved, checkpoint)
        # And the recovery takes it from there.
        store = StateStore(tree.tmp / "state")
        rollback = build_rollback(ctx, store)
        complete = rollback.run()
        err = capsys.readouterr().err
        assert complete is True, f"the recovery did not finish:\n{err}"
        assert not store.exists(), "the journal was kept after a finished recovery"
        assert _the_debris(tree) == [], "the debris of the killed publish is still there"
        if checkpoint in THE_PUBLISH_CHECKPOINTS:
            # The directory the killed run published is OURS — the journal
            # names it and the host confirms it — so the recovery takes it.
            ours = checkpoint in ("the rename is done", "between the base and the pool publish")
            assert ctx.ansible.variables["agent_heavy_remove_base"] is ours, ctx.ansible.variables
        else:
            slot = tree.tmp / "state" / "heavy" / "default" / "slot-2"
            mode = stat.S_IMODE(slot.stat().st_mode)
            assert mode == SLOT_MODE, f"the slot carries mode {mode:04o} after the recovery"

    def _the_child_dies(self, tree, checkpoint: str, stage: str = "apply") -> None:
        """The child really died, and it died where it was told to."""
        result = _run_the_child(tree.tmp, checkpoint, stage)
        assert result.returncode == -signal.SIGKILL, (
            f"the child was not killed at {checkpoint}:\n{result.stderr[-2000:]}"
        )

    def _the_publish_left(self, cfg, saved: State, checkpoint: str) -> None:
        """What the kill left of the publish."""
        published = base_dir(cfg).exists()
        if checkpoint in ("the rename is done", "between the base and the pool publish"):
            assert published, "the directory was not published"
            assert "heavy-base" in saved.pending, saved.pending
        else:
            assert not published, "the directory was published before it was claimed"
        if checkpoint == "the pending claim is written":
            assert "heavy-base" in saved.pending, saved.pending
        if checkpoint == "between the base and the pool publish":
            assert not pool_dir(cfg).exists(), "the pool was published too"
            assert "heavy-pool" not in saved.pending, saved.pending
        if checkpoint == "the staging directory is created":
            assert "heavy-base" not in saved.pending, saved.pending

    def _the_retirement_left(self, tree, saved: State, checkpoint: str) -> None:
        """What the kill left of the retirement."""
        slot = tree.tmp / "state" / "heavy" / "default" / "slot-2"
        assert saved.retired, "the closed slot is not named in the journal"
        mode = stat.S_IMODE(slot.stat().st_mode)
        assert mode == THE_MODE_AFTER[checkpoint], f"the slot carries mode {mode:04o}"
