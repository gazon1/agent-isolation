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
from support.crash import _the_entry_of, patch_the_checkpoint, the_host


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
    """The fake host's answer to the two phases of the playbook.

    Phase 1 creates the account and its private group, and phase 2 writes
    the ACL grants. Both are written to the STATE FILE as well, so a kill
    leaves them behind: the recovery has to meet the account the killed run
    made, and the ACLs the killed run changed.
    """
    real = ctx.ansible.run

    def run(variables, check=False):
        result = real(variables, check=check)
        grants = variables.get("agent_acl_grants") or []
        if grants:
            _the_phase_two_writes_the_grants(ctx, grants)
            return result
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, uid, gid, home, "/bin/bash")
        ctx.accounts.groups[AGENT] = GroupEntry(AGENT, gid, ())
        ctx.host_state.add_user(AGENT, uid, gid, home)
        ctx.host_state.add_group(AGENT, gid)
        return result

    ctx.ansible.run = run


def _the_phase_two_writes_the_grants(ctx, grants) -> None:
    """The ACLs the second phase writes, the way `setfacl` would write them."""
    for grant in grants:
        entry = _the_entry_of(grant)
        path = grant.get("path", "")
        if grant.get("state") == "absent":
            ctx.host_state.remove(path, [entry])
            continue
        ctx.host_state.add(path, entry)


if __name__ == "__main__":
    main()
