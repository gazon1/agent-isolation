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
    require_no_running_agent,
)
from .acl import dump_paths, walk_below
from .ansible import Ansible
from .config import Config
from .errors import AgentAccountError, eprint
from .heavy import Retirement, base_dir, pool_dir, prove_the_pool_is_free, slot_files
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
        #: The admission lock the rollback takes while the playbook removes the
        #: pool. It is taken BEFORE anything else is changed, so it is also the
        #: preflight: a refusal here happens before the first mutation.
        self._retirement: Retirement | None = None

    def run(self) -> bool:
        """Undo what apply did, from the record it left.

        Returns True when the rollback ran to its end. Returns False — and keeps the
        journal — when a step could not be completed honestly, so the recovery state
        survives for a later attempt instead of being destroyed by a partial rollback.
        """
        cfg, state, accounts = self.cfg, self.state, self.accounts
        existing = accounts.passwd(cfg.agent_user)
        # Without a record there is nothing that says what is this script's.
        if not self.store.exists():
            print(f"nothing to roll back: no record of an apply for {cfg.agent_user}")
            return True
        # The ACCOUNT may be gone while this script's own writes are not: a failed
        # `apply` that created the group and then could not create the account left
        # both behind. The record decides what is rolled back — not the passwd database.
        if existing is None and not state.targets and not state.owns("group") and not state.owns("heavy-pool") and not state.owns("heavy-base"):
            print(f"nothing to roll back: no {cfg.agent_user}")
            return True
        if existing is None:
            eprint(f"the {cfg.agent_user} account is already gone; undoing this script's remaining writes")

        # The shared pool is taken away BEFORE anything else changes, and the
        # taking-away IS the proof: a refusal here leaves the host exactly as
        # it was found, and a pool that passes is a pool that is already closed
        # to participants, so nothing can slip in between the check and the
        # removal.
        #
        # And the pool must not be taken away UNDER a running agent session:
        # the session keeps counting against the pool it started with, and
        # the developer's builds would count against a budget that no longer
        # exists. The same precondition the provisioning side enforces — one
        # predicate, one message, both sides refuse.
        require_no_running_agent(cfg, accounts)
        if state.owns("heavy-pool"):
            self._take_the_pool()
        try:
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
            complete = self._account_and_groups(existing)
            # The record is removed LAST: a failed step above (`userdel` refuses an
            # account with running processes) must leave the snapshots in place, or the
            # next rollback falls back to REMOVING entries instead of restoring them.
            # An unresolvable step is the same shape: nothing is destroyed until every
            # step that could run has run, and the journal is kept when one could not.
            if complete:
                self.store.destroy()
                print("=== rolled back; the worktrees, their branches and their git data were not touched ===")
            else:
                eprint(f"the journal for {cfg.agent_user} was kept: its password state could not be restored, so the rollback is incomplete")
            return complete
        finally:
            # The pool stays closed and locked until the playbook has removed it.
            # A rollback that failed restores the modes, so a pool that was NOT
            # removed is a pool that still works.
            self._release_pool()

    def _take_the_pool(self) -> None:
        """Take the shared pool away — or refuse, before anything is changed.

        THE PREFLIGHT IS THE RETIREMENT. There is no separate "is the pool
        busy?" question and no separate answer to keep in step with it: the
        question is asked once, with the predicate the removal itself uses.

        Removing a slot file that somebody holds does not take the lock away
        from them: their build keeps running against an inode nobody else can
        open, and the next pool with a fresh file of the same name is a second
        lock for one logical slot — which is exactly how a pool oversubscribes.
        And a participant that has OPENED the file and is waiting for the lock
        is not stopped by a lock that is held, so "nobody holds the lock" was
        never the whole question: the open descriptors are part of it, and so
        are the waiters.

        So the pool is CLOSED (every slot file becomes owner-only, which no
        participant may open), LOCKED, and PROVEN empty — in that order, and
        before a single ACL is restored or a single account is touched. A
        refusal at any step puts the modes back, so a refusal leaves the host
        exactly as it was found. The pool stays closed and locked until the
        playbook has removed it.

        A DRY RUN cannot close a file to new participants — that would change
        the host it is only reporting about — so it asks the SAME question
        read-only: the kernel's lock table (holders AND waiters) and the open
        descriptors. Same predicate, same refusal, no mutation.
        """
        paths = slot_files(self.cfg)
        if self.cfg.dry_run:
            prove_the_pool_is_free(paths, "be removed")
            return
        self._retirement = Retirement(paths, action="be removed")
        self._retirement.close()

    def _release_pool(self) -> None:
        """Let go of the shared pool's files.

        The modes go back with them: a rollback that did not remove the pool
        must leave a pool that still works, and a closed slot is a slot no
        participant may take.
        """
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
        else:
            try:
                current = path.read_text(encoding="utf-8").strip()
            except PermissionError:
                # The sudoers file this tool writes is root-owned, so reading it is a
                # privileged step. A rootless `--dry-run` cannot read it and so cannot
                # plan the removal — keep the rule and say so instead of failing.
                if self.cfg.dry_run:
                    eprint(f"[dry-run] kept {path}: cannot read the sudoers rule without root, so it could not be verified")
                    return
                raise
            if current == self.cfg.sudoers_rule:
                self.runner.do(f"rm --force {path}", lambda: path.unlink(missing_ok=True))
            else:
                eprint(f"kept {path}: its content is not what this script wrote — inspect it by hand")

    def _account_and_groups(self, existing: PasswdEntry | None) -> bool:
        """Removal of the account and the group, decided from the journal and
        performed by the playbook — `state: absent` only for what this script created.

        Returns True when the rollback could be carried out to its end, and False when
        a step could not be resolved honestly — the caller then keeps the journal
        instead of destroying it as part of an incomplete rollback.
        """
        cfg, state = self.cfg, self.state
        agent, group = cfg.agent_user, cfg.agent_group
        updates: list[dict[str, object]] = []
        restorable = True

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
            baseline = state.passwd
            if existing is not None and baseline is None:
                # No recorded original, and the account still in place: the step cannot
                # be planned or performed honestly, and guessing would either leave a
                # locked account in place or unlock one that was never locked. Report it
                # and touch nothing rather than assume a baseline — and leave the record
                # itself alone, because destroying it would make a still-locked account
                # unrecoverable. An account that is ALREADY gone has no password state
                # left to restore, so the cleanup is complete without a baseline.
                restorable = False
                eprint(
                    f"note: the journal for {agent} records no password baseline — "
                    f"the password state cannot be restored; it is left as it is"
                )
            elif existing is not None and baseline in LOCKABLE_PASSWORD_STATES and (self.cfg.dry_run or self._password_state() == "L"):
                if baseline == "NP":
                    updates.append({"name": agent, "password_unlock_to_empty": True})
                    if self.cfg.dry_run:
                        # The plan is built from the journaled baseline; the host is
                        # not asked for a password state it does not need to know.
                        print(f"[dry-run] would remove the lock from {agent}'s password (it had NO password before apply)")
                        eprint(f"[dry-run] note: {agent} would be back to having no password — it was passwordless before apply,")
                        eprint("      which a PAM stack with `nullok` treats as a login")
                    else:
                        print(f"removing the lock from {agent}'s password (it had NO password before apply)")
                        eprint(f"note: {agent} is back to having no password — it was passwordless before apply,")
                        eprint("      which a PAM stack with `nullok` treats as a login")
                else:
                    updates.append({"name": agent, "password_lock": False})
                    if self.cfg.dry_run:
                        print(f"[dry-run] would unlock {agent}'s password (it was usable before apply)")
                    else:
                        print(f"unlocking {agent}'s password (it was usable before apply)")
            elif existing is not None and baseline in LOCKABLE_PASSWORD_STATES and not self.cfg.dry_run and self._password_state() != baseline:
                # The password state is neither the recorded baseline nor the lock this
                # tool applied — it drifted externally — so restoring is no longer honest,
                # and dropping the record would turn the mismatch into a silent success.
                restorable = False
                eprint(f"note: {agent}'s password state ({self._password_state()}) does not match the recorded baseline ({baseline}); the rollback is incomplete")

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
        # The pool's slot files are already closed and locked: `run` took the
        # pool away before it touched anything else, so the removal cannot
        # happen under a participant that arrives now.
        self.ansible.run(variables, check=cfg.dry_run)
        return restorable

    def _password_state(self) -> str:
        """The CURRENT state, read the same fail-closed way `apply` reads it.

        A rollback that could not read the state would otherwise compare an empty
        string, decide not to unlock, and leave an account locked with no
        explanation — the failure mode this returns a refusal for instead.
        """
        return parse_password_status(
            self.runner.capture("passwd", "--status", self.cfg.agent_user), self.cfg.agent_user
        )
