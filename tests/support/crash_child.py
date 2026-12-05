"""The child process: an apply that is killed at the checkpoint it was given.

It is a child because the kill cannot be caught: the process has to really
die, and only a process can really die. The parent runs the recovery after
it and looks at the host.

The child runs the APPLY, or — for the one checkpoint that belongs to the
recovery — the ROLLBACK that follows a killed apply.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

#: The tests directory, so that `support` is importable in the child.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent_isolation.accounts import GroupEntry, PasswdEntry
from agent_isolation.state import StateStore
from support.builders import (
    AGENT,
    build_provisioner,
    build_rollback,
    the_reserved_gid,
    the_reserved_uid,
)
from support.crash import patch_the_checkpoint, the_host


def main() -> None:
    root = Path(sys.argv[1])
    checkpoint = sys.argv[2]
    stage = sys.argv[3] if len(sys.argv) > 3 else "apply"
    os.chdir(root / "wt")
    import agent_isolation.heavy as heavy

    # The scan of the open descriptors is answered the way root answers it:
    # nobody has the slot files open.
    heavy.open_holders = lambda paths: []
    ctx = the_host(root)
    store = StateStore(root / "state")
    if stage == "recovery":
        rollback = build_rollback(ctx, store)
        patch_the_checkpoint(checkpoint, stage="recovery")
        rollback.run()
        return
    uid = the_reserved_uid(ctx.cfg, ctx.accounts)
    gid = the_reserved_gid(ctx.cfg, ctx.accounts)
    _the_playbook_makes_the_account(ctx, uid, gid, str(root / "agent"))
    provisioner = build_provisioner(ctx, store)
    patch_the_checkpoint(checkpoint)
    provisioner.apply()


def _the_playbook_makes_the_account(ctx, uid: int, gid: int, home: str) -> None:
    """The fake host's answer to phase 1: the account and its private group."""
    real = ctx.ansible.run

    def run(variables, check=False):
        result = real(variables, check=check)
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, uid, gid, home, "/bin/bash")
        ctx.accounts.groups[AGENT] = GroupEntry(AGENT, gid, ())
        return result

    ctx.ansible.run = run


if __name__ == "__main__":
    main()
