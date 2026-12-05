"""An apply that is KILLED at a chosen point, and the host it leaves behind.

A `SIGKILL` cannot be caught, so the tool cannot prepare for one, and no
test that injects an EXCEPTION says anything about it. The only way to know
what a kill leaves behind is to kill a real process and look at the host
afterwards.

So the checkpoints are injected from OUTSIDE the tool: the child process
patches one function of the tool, and that patch kills the process where the
checkpoint is. The tool itself carries no crash-point instrumentation — a
tool that knows where it may be killed is a tool that behaves differently
when it is.

Every checkpoint is a DURABLE BOUNDARY: something was written, or something
was deliberately not. The child runs the whole apply from the start and dies
at ITS checkpoint, so the states the checkpoints leave are comparable.

ONE CHECKPOINT IS IN THE RECOVERY, NOT IN THE APPLY: the mode of a closed
slot is put back and the record of it is not deleted yet. That boundary
belongs to the rollback, so the child that dies there runs the ROLLBACK —
after an apply that was killed at the checkpoint before it.
"""

from __future__ import annotations

import os
import signal
from pathlib import Path

from agent_isolation import renameat2
from agent_isolation.heavy import PUBLISH_PREFIX, RETIRED_MODE
from agent_isolation.state import Journal
from support.builders import make_context

#: The checkpoints a kill can happen at.
CHECKPOINTS = (
    'the staging directory is created',
    'the pending claim is written',
    'the rename is done',
    'between the base and the pool publish',
    'the retirement intent is written',
    'the mode is changed',
    'the mode is back and the record is not deleted',
)

#: The checkpoints that happen while the pool directories are published.
THE_PUBLISH_CHECKPOINTS = CHECKPOINTS[:4]

#: The checkpoint that belongs to the RECOVERY: the mode is back and the
#: record of the closed slot is still in the journal.
THE_RECOVERY_CHECKPOINT = "the mode is back and the record is not deleted"


def kill_here() -> None:
    """Kill this process where it stands: no handler, no cleanup, no finally."""
    os.kill(os.getpid(), signal.SIGKILL)


def the_host(root: Path, **kwargs):
    """The fake host a crash run works on, built from the tree's root.

    The parent builds the SAME host for the recovery run, so the two runs
    agree about the machine they are talking about.
    """
    kwargs.setdefault("dev_home", root / "home")
    kwargs.setdefault("shared_root", root / "shared")
    kwargs.setdefault("agent_home", str(root / "agent"))
    kwargs.setdefault("agent_exists", False)
    kwargs.setdefault("roots", (root / "wt",))
    kwargs.setdefault("common_dir", root / "wt" / ".git")
    kwargs.setdefault("state_dir", str(root / "state"))
    kwargs.setdefault("sudoers_path", str(root / "sudoers"))
    ctx = make_context(**kwargs)
    # The ACLs are READ, and the fake answers every read with a dump.
    from agent_isolation.runner import Result

    ctx.runner.responses = ((("getfacl",), Result(0, "# file: /x\nuser::rwx\n", "")),)
    return ctx


def patch_the_checkpoint(checkpoint: str, stage: str = "apply") -> None:
    """Make the tool die at this checkpoint.

    The STAGE says which run dies: the apply, or the recovery that follows
    it. The boundary is the same either way — something was written, or
    something was deliberately not.
    """
    if stage == "recovery":
        if checkpoint != THE_RECOVERY_CHECKPOINT:
            raise ValueError(f"unknown recovery checkpoint: {checkpoint}")
        _the_record_is_not_deleted()
        return
    if checkpoint == "the staging directory is created":
        _the_staging_directory_is_created()
    elif checkpoint == "the pending claim is written":
        _the_pending_claim_is_written()
    elif checkpoint == "the rename is done":
        _the_rename_is_done()
    elif checkpoint == "between the base and the pool publish":
        _between_the_publishes()
    elif checkpoint == "the retirement intent is written":
        _the_mode_change(before=True)
    elif checkpoint == "the mode is changed":
        _the_mode_change(before=False)
    elif checkpoint == THE_RECOVERY_CHECKPOINT:
        raise ValueError(f"the checkpoint {checkpoint} belongs to the recovery, not to the apply")
    else:
        raise ValueError(f"unknown checkpoint: {checkpoint}")


def _the_staging_directory_is_created() -> None:
    """The prepared directory is on the disk, and nobody has heard of it."""
    real = os.mkdir

    def mkdir(path, *args, **kwargs):
        real(path, *args, **kwargs)
        if Path(path).name.startswith(PUBLISH_PREFIX):
            kill_here()

    os.mkdir = mkdir


def _the_pending_claim_is_written() -> None:
    """The claim about the directory is in the journal, and it is not published."""
    real = Journal.pending

    def pending(self, key, fact=""):
        real(self, key, fact)
        if key == "heavy-base":
            kill_here()

    Journal.pending = pending


def _the_rename_is_done() -> None:
    """The directory is published, and the journal names it."""
    real = renameat2.answer

    def answer(source, target):
        code = real(source, target)
        if code == 0:
            kill_here()
        return code

    renameat2.answer = answer


def _between_the_publishes() -> None:
    """The base is published, and the pool is not."""
    from agent_isolation.provision import Provisioner

    real = Provisioner._publish_the_directory

    def publish(self, key, path, mode):
        identity = real(self, key, path, mode)
        kill_here()
        return identity

    Provisioner._publish_the_directory = publish


def _the_mode_change(before: bool) -> None:
    """The slot file: the intent is written, and the mode is or is not changed."""
    real = os.fchmod

    def fchmod(descriptor, mode):
        if mode == RETIRED_MODE:
            if not before:
                real(descriptor, mode)
            kill_here()
        return real(descriptor, mode)

    os.fchmod = fchmod


def _the_record_is_not_deleted() -> None:
    """The mode is back, and the journal still says the slot is closed.

    The rollback takes the record back through the module-level function it
    imported, so THAT is what is patched — the journal's own method is not
    the one the recovery calls.
    """
    from agent_isolation import rollback

    def unretired(state, path):
        kill_here()

    rollback.unretired = unretired
