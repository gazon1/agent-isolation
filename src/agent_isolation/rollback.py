"""`rollback`: the account and its grants go. Nothing the developer owns is touched.

What is removed is what the JOURNAL says this tool created. An account that predated
`apply` survives, and so does a membership `apply` never added.
"""

from __future__ import annotations

import os

from .accounts import (
    LOCKABLE_PASSWORD_STATES,
    PasswdEntry,
    SystemAccounts,
    agent_home,
    in_group,
    parse_password_status,
)
from .acl import dump_paths, walk_below
from .ansible import Ansible
from .config import Config
from .errors import AgentAccountError, eprint
from .heavy import Retirement, base_dir, held_slots, pool_dir
from .runner import Runner
from .state import StateStore, TargetRecord


class Rollback:
    """`rollback`. The record decides what goes; the account database only says
    whether it is still there."""

    def __init__(
        self,
        cfg: Config,
        runner: Runner,
        accounts: SystemAccounts,
        ansible: Ansible,
        store: StateStore,
    ):
        self.cfg = cfg
        self.runner = runner
        self.accounts = accounts
        self.ansible = ansible
        self.store = store
        self.state = store.load()
        #: The admission lock the pool's own maintenance takes while the
        #: playbook removes the pool.
        self._retirement: Retirement | None = None

    def run(self) -> None:
        cfg, state, accounts = self.cfg, self.state, self.accounts
        existing = accounts.passwd(cfg.agent_user)
        # Without a record there is nothing that says what is this script's.
        if not self.store.exists():
            print(f"nothing to roll back: no record of an apply for {cfg.agent_user}")
            return
        # The ACCOUNT may be gone while this script's own writes are not: a failed
        # `apply` that created the group and then could not create the account left
        # both behind. The record decides what is rolled back — not the passwd database.
        if existing is None and not state.targets and not state.owns("group") and not state.owns("heavy-pool") and not state.owns("heavy-base"):
            print(f"nothing to roll back: no {cfg.agent_user}")
            return
        if existing is None:
            eprint(f"the {cfg.agent_user} account is already gone; undoing this script's remaining writes")

        # The shared pool is removed only when it is demonstrably QUIESCENT.
        # This check comes BEFORE any change, so a refused rollback leaves the
        # host exactly as it was.
        if state.owns("heavy-pool"):
            self._refuse_a_busy_pool()

        # The roots passed to `rollback` are NOT a licence to clean them: a target is
        # this script's only when the RECORD says so.
        for root in cfg.roots:
            if root.is_dir() and str(root) not in state.targets:
                eprint(f"kept {root}: this script never provisioned it, so its ACL is not ours to change")

        # Every target this script ever touched, not only the roots passed in:
        # undoing wt1 and leaving wt2 writable would then delete the group whose gid
        # those entries name.
        for key, record in state.targets.items():
            if not os.path.exists(key):
                eprint(f"note: recorded target {key} no longer exists")
                continue
            if self._restore(key, record):
                print(f"restored {key} (the ACL it had before apply)")
                self._scrub(key, record)
            else:
                # No snapshot: the entry is ours to remove. `-x` leaves the `mask::`
                # and the `default:` block it created, which is why a snapshot exists.
                self.runner.run("setfacl", "--recursive", "-x", f"u:{cfg.agent_user}", "-x", f"d:u:{cfg.agent_user}", key)
                self.runner.run("setfacl", "--recursive", "-x", f"g:{cfg.agent_group}", "-x", f"d:g:{cfg.agent_group}", key)

        self._sudoers()
        self._account_and_groups(existing)
        # The record is removed LAST: a failed step above (`userdel` refuses an
        # account with running processes) must leave the snapshots in place, or the
        # next rollback falls back to REMOVING entries instead of restoring them.
        self.store.destroy()
        print("=== rolled back; the worktrees, their branches and their git data were not touched ===")

    def _refuse_a_busy_pool(self) -> None:
        """Refuse to remove the shared pool while a participant is in it.

        Removing a slot file that somebody holds does not take the lock away
        from them: their build keeps running against an inode nobody else can
        open, and the next pool with a fresh file of the same name is a second
        lock for one logical slot — which is exactly how a pool oversubscribes.

        So the pool is removed only when the kernel says no participant holds a
        slot of it. The kernel's answer is the one that counts, and it is read
        before anything is changed.

        And when the kernel cannot be asked, there is no answer to read: the
        pool is NOT removed. "I could not look" and "nobody is in there" are
        different facts, and only the second one may remove a pool.
        """
        held = held_slots(self.cfg)
        if held is None:
            raise AgentAccountError(
                "the kernel will not say whether the shared heavy pool is in use (/proc/locks cannot "
                "be read), so it cannot be proven that no participant holds a slot of it. Run this as "
                "root, or stop the agent sessions and the developer builds that use the pool, and "
                "roll back again."
            )
        if not held:
            return
        busy = ", ".join(f"slot-{number} (pid {pid})" for number, pid in sorted(held.items()))
        raise AgentAccountError(
            f"the shared heavy pool is in use: {busy}. Removing the pool now would leave that build "
            "counting against a slot nobody can see. Stop the agent sessions and the developer builds "
            "that use the pool, and roll back again."
        )

    def _lock_the_pool(self) -> None:
        """Close the shared pool to new participants, and prove nobody is in it.

        The check above reads the kernel; this asks the kernel to HOLD the
        files, and it also stops anybody from ENTERING them: every file of the
        pool is closed to the participants before it is locked, so a
        participant that arrives in the gap between the check and the removal
        cannot open a slot and wait for the lock either.

        And it proves the pool is empty: a lock says that nobody holds the
        file NOW, which is not the same as "nobody can hold it". The open
        descriptors are the proof, and a proof that cannot be obtained is a
        refusal.

        The pool stays closed until the playbook has removed it.
        """
        cfg = self.cfg
        # A pool that is not on the disk has nothing to close and nothing to
        # prove: the journal says this tool made it, and the directory it made
        # is gone. That is not a reason to refuse — the removal below removes
        # what is there, which is nothing — and it is not a reason to crash with
        # a FileNotFoundError, which says nothing about the pool at all.
        directory = pool_dir(cfg)
        paths = sorted(
            path
            for path in (directory.iterdir() if directory.is_dir() else [])
            if path.is_file() and not path.is_symlink()
        )
        self._retirement = Retirement(paths, action="be removed")
        self._retirement.close()

    def _release_pool(self) -> None:
        """Let go of the shared pool's files."""
        if self._retirement is None:
            return
        self._retirement.release()
        self._retirement = None

    def _restore(self, key: str, record: TargetRecord) -> bool:
        """Put a snapshot back. A path named in the dump may be gone by now — a file
        or a whole worktree removed since `apply` is normal and not a failure."""
        if record.dump is None or not self.store.dump_exists(record.dump):
            return False
        if self.cfg.dry_run:
            self.runner.plan(f"setfacl --restore=- --physical {key} < <snapshot of {key}>")
            return True
        result = self.runner.capture(
            "setfacl", "--restore=-", "--physical", input_text=self.store.read_dump(record.dump)
        )
        if result.rc == 0:
            return True
        errors = [e for e in result.err.split("\n") if e.strip() and "No such file or directory" not in e]
        if errors:
            raise AgentAccountError(f"could not restore the ACL of {key}: " + "; ".join(errors))
        eprint(f"note: {key}'s ACL restored in part; some of its paths are gone")
        return True

    def _scrub(self, key: str, record: TargetRecord) -> None:
        """Remove this script's entries from the paths a restore did NOT cover — the
        ones created after the snapshot, which the default entries granted `rwX`."""
        # A `node` snapshot covers the target and nothing under it, so "the dump does
        # not mention this child" is TRUE for every child — including files that had
        # the collaboration group before this script ran. Only a `tree` dump makes absence meaningful.
        if record.kind != "tree" or record.dump is None:
            return
        try:
            covered = dump_paths(self.store.read_dump(record.dump))
        except PermissionError:
            if self.cfg.dry_run:  # the dumps are 0600; the plan cannot be computed unprivileged
                self.runner.plan(f"# (needs root to read the snapshot of {key}: scrub of new paths not listed)")
                return
            raise
        agent, group = self.cfg.agent_user, self.cfg.agent_group
        for entry in walk_below(key):
            path = entry.path
            if path in covered or os.path.islink(path):
                continue
            entries = [f"u:{agent}", f"g:{group}"]
            if os.path.isdir(path):
                entries += [f"d:u:{agent}", f"d:g:{group}"]
            argv = ["setfacl"]
            for entry in entries:
                argv += ["-x", entry]
            # `tolerate`: a path that vanished between the walk and this call must not
            # abort the rollback.
            self.runner.run(*argv, path, tolerate=True)

    def _sudoers(self) -> None:
        path = self.cfg.sudoers_path
        if not path.exists():
            return
        if not self.state.owns("sudoers"):
            eprint(f"kept {path}: this script adopted it rather than created it")
        elif path.read_text(encoding="utf-8").strip() == self.cfg.sudoers_rule:
            self.runner.do(f"rm --force {path}", lambda: path.unlink(missing_ok=True))
        else:
            eprint(f"kept {path}: its content is not what this script wrote — inspect it by hand")

    def _account_and_groups(self, existing: PasswdEntry | None) -> None:
        """Removal of the account and the group, decided from the journal and
        performed by the playbook — `state: absent` only for what this script created."""
        cfg, state = self.cfg, self.state
        agent, group = cfg.agent_user, cfg.agent_group
        updates: list[dict[str, object]] = []

        if state.owns("user"):
            # The removal itself is the playbook's `Remove the agent account this
            # tool created` task, driven by `agent_remove_user` — not a facet here.
            pass
        else:
            eprint(f"kept the {agent} account: this script adopted it rather than created it")
            # A membership `apply` did not add is not `apply`'s to remove.
            # ONE list, computed once. Two separate updates each naming the seam
            # failed on a live host: rollback deletes the collaboration group first, so the
            # second declaration was validated against a group that no longer exists
            # — "Group agent-dev does not exist" — and the privileged groups never
            # came back. `append: false` REPLACES the list, so the seam must simply
            # not be in it, and every restored group must be in this same list.
            current = self.accounts.supplementary_groups(agent)
            desired = [g for g in current if g != group]
            restored: list[str] = []
            returned_primary: str | None = None
            for removed in state.removed_groups:
                if removed.primary:
                    # Held as the PRIMARY gid, so it comes back as the primary gid.
                    if removed.gid is None or self.accounts.group_by_gid(removed.gid) is None:
                        continue
                    returned_primary = removed.group
                    print(f"returning {agent}'s primary group to {removed.group} (gid {removed.gid})")
                else:
                    if in_group(self.accounts, removed.group, agent) or self.accounts.group(removed.group) is None:
                        continue
                    if removed.group not in desired:
                        desired.append(removed.group)
                    restored.append(removed.group)
            if desired != current:
                updates.append({"name": agent, "groups": desired, "append": False})
            for name in restored:
                print(f"returning {agent} to {name} (it held it before apply)")
            if returned_primary is not None:
                updates.append({"name": agent, "primary_group": returned_primary})
            # And the password state: `apply` locked a usable password, which is right
            # for the boundary and wrong to keep on an account it is leaving.
            #
            # The baseline decides, not the current state alone. `P` and `NP` were
            # both lockable, so both are restored — and an account recorded as `L` is
            # NEVER unlocked, no matter what `apply` found, because a lock that
            # predates this tool is its owner's, not ours to remove. That is the
            # difference the old `state.passwd == "P"` comparison lost.
            #
            # NP cannot be restored with `password_lock: false` — measured on Fedora
            # 43: `usermod` refuses ("unlocking the user's password would result in a
            # passwordless account") because a passwordless `L` has no hash to bring
            # back. It is reproduced with an empty password instead, which is the
            # state `passwd -d` leaves behind.
            if state.passwd in LOCKABLE_PASSWORD_STATES and self._password_state() == "L":
                if state.passwd == "NP":
                    updates.append({"name": agent, "password_unlock_to_empty": True})
                    print(f"removing the lock from {agent}'s password (it had NO password before apply)")
                    eprint(f"note: {agent} is back to having no password — it was passwordless before apply,")
                    eprint("      which a PAM stack with `nullok` treats as a login")
                else:
                    updates.append({"name": agent, "password_lock": False})
                    print(f"unlocking {agent}'s password (it was usable before apply)")

        if not state.owns("group"):
            eprint(f"kept the {group} group: this script adopted it rather than created it")
            current = self.accounts.supplementary_groups(cfg.dev_name)
            # Only when this script added it. The developer's OTHER groups are not
            # in the list because `append: false` replaces it — so the list is the
            # current one minus the seam, read in the same pass.
            # shortcut: read-modify-write, so a group added between the read and the
            # task would be dropped; upgrade if rollback ever runs while people are
            # edited concurrently (it is a single-operator repair tool today).
            if group in current and not state.was_member(cfg.dev_name, group):
                updates.append({"name": cfg.dev_name, "groups": [g for g in current if g != group], "append": False})

        variables = {
            "agent_account_state": "absent",
            "agent_user": agent,
            "agent_group": group,
            "agent_home": agent_home(self.cfg, self.accounts),
            "agent_group_exists": self.accounts.group(group) is not None,
            "agent_remove_user": state.owns("user") and existing is not None,
            "agent_remove_group": state.owns("group") and self.accounts.group(group) is not None,
            # The account's OWN group is removed by name, separately from the seam
            # group: `userdel --remove` deletes it only when USERGROUPS_ENAB is yes,
            # so rollback asks whether it is still there and declares its removal.
            "agent_remove_own_group": state.owns("own-group") and self.accounts.group(agent) is not None,
            "agent_user_updates": updates,
            # The snapshot restored the entries; the playbook must not re-write them.
            "agent_acl_grants": [],
            # The shared `heavy` pool: removed only when the JOURNAL says this tool
            # created it. The pool and the base that holds it are SEPARATE
            # ownership units, because they have separate lifetimes: a base that
            # predated `apply` may hold a pool this tool created, and then the
            # pool goes and the base stays exactly as it was found.
            # The playbook does it before `store.destroy()`, whose `rmdir` would
            # otherwise leave the `heavy/` directory behind.
            "agent_heavy_base": str(base_dir(cfg)),
            "agent_heavy_pool": str(pool_dir(cfg)),
            "agent_heavy_remove_base": state.owns("heavy-base"),
            "agent_heavy_remove_pool": state.owns("heavy-pool"),
        }
        # The pool's slot files are held while the playbook removes the pool, so
        # the removal cannot happen under a participant that arrives now.
        if state.owns("heavy-pool") and not cfg.dry_run:
            self._lock_the_pool()
        try:
            self.ansible.run(variables, check=cfg.dry_run)
        finally:
            self._release_pool()

    def _password_state(self) -> str:
        """The CURRENT state, read the same fail-closed way `apply` reads it.

        A rollback that could not read the state would otherwise compare an empty
        string, decide not to unlock, and leave an account locked with no
        explanation — the failure mode this returns a refusal for instead.
        """
        return parse_password_status(
            self.runner.capture("passwd", "--status", self.cfg.agent_user), self.cfg.agent_user
        )
