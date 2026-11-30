"""`apply`: the account, its ACLs, and the journal that records what it made.

Every refusal and every journal write happens BEFORE the playbook runs, so a
refused host is untouched and a rollback has a record to work from. The playbook
owns the declared system state; this owns the decisions Ansible cannot make —
which resources may be removed, what the ACLs were, and who wrote the sudoers file.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import shlex
import tempfile
from pathlib import Path
from typing import IO

from .accounts import (
    LOCKABLE_PASSWORD_STATES,
    PRIVILEGED_GROUPS,
    PasswdEntry,
    SystemAccounts,
    agent_home,
    foreign_members,
    in_group,
    parse_password_status,
    parse_sudo_rules,
    require_own_home,
)
from .acl import calculate_grants, mask_covers_grant, parse_getfacl
from .ansible import Ansible
from .config import SUDO_COMMAND, Config, require_storable
from .errors import SELF_NAME, AgentAccountError, eprint
from .git import Git
from .heavy import (
    base_dir,
    declared_budget,
    declared_dirs,
    declared_slot_files,
    effective_slots,
    pool_dir,
    surplus_slots,
)
from .runner import Runner
from .state import Journal, RemovedGroup, StateStore


class Provisioner:
    """`apply`. Gets exactly what it uses: the configuration, the two infrastructure
    seams it has to run and read, the declarative half, git, and its journal."""

    def __init__(
        self,
        cfg: Config,
        runner: Runner,
        accounts: SystemAccounts,
        git: Git,
        ansible: Ansible,
        store: StateStore,
    ):
        self.cfg = cfg
        self.runner = runner
        self.accounts = accounts
        self.git = git
        self.ansible = ansible
        self.store = store
        self.state = store.load()
        self.journal = Journal(store, self.state)
        #: The slot files a shrinking pool retires, held open (and locked) while
        #: the playbook removes them.
        self._surplus_locks: list[IO[bytes]] = []

    def apply(self) -> None:
        cfg = self.cfg
        agent_home_dir = agent_home(self.cfg, self.accounts)
        # Asked before the first write: `apply` chmods this path and installs the
        # agent's private state in it.
        require_own_home(self.cfg, self.accounts, agent_home_dir)
        print(f"=== agent account: {cfg.agent_user} (group {cfg.agent_group}) for {cfg.dev_name} ===")

        account = self.accounts.passwd(cfg.agent_user)
        # Every refusal and every record happens BEFORE the playbook runs, so a
        # refused host is untouched and rollback has a record to work from.
        removed = self._record_account(account)
        self._record_heavy_pool()
        # The pool may have to SHRINK, and a slot file that a participant holds
        # must not be retired under them: the lock is taken here and held until
        # the playbook has removed the file.
        self._lock_surplus_slots()
        updates = self._record_memberships(account, removed)
        # Sudo preflight before provisioning: adopted accounts are checked before
        # any write. Newly created accounts are checked after identity/group setup
        # but before granting worktree access.
        if account is not None:
            self.audit_sudo(preflight=True)
        self._snapshot_targets(agent_home_dir)
        self._install_sudoers()
        group_exists = self.accounts.group(cfg.agent_group) is not None
        if cfg.dry_run and not group_exists:
            # Ansible cannot declare this in check mode (it validates the group on
            # an existing account, and the group task above only "would create" it),
            # so the plan says it here. Still one code path: the playbook performs
            # exactly these memberships.
            for update in updates:
                if "groups" not in update:
                    continue
                state = " --append" if update.get("append") else ""
                print(f"usermod{state} --groups {','.join(update['groups'])} {update['name']}")
        if cfg.dry_run:
            if account is None:
                # `setfacl` resolves the entry's NAME while it plans, so a host without
                # the account cannot be asked what the grant would be. The plan says it
                # in the shell form the reader can check, like the memberships above.
                for grant in self._grants():
                    recurse = "--recursive " if grant["recursive"] else ""
                    # `default:` is a PREFIX of the entry, not a field after the entity.
                    default = "default:" if grant["default"] else ""
                    entity = f"{default}{grant['etype']}:{grant['entity']}"
                    if grant.get("state") == "absent":
                        # The denial of the shared store's `config` and `hooks`: printed
                        # too, because a plan that hides a removal is not the plan.
                        print(f"setfacl {recurse}-x {entity} {grant['path']}")
                        continue
                    mask = " --no-mask" if grant.get("preserve_mask") else ""
                    print(f"setfacl{mask} {recurse}--modify {entity}:{grant['permissions']} {grant['path']}")
            self.ansible.run(self._variables(agent_home_dir, account, updates), check=True)
            print("=== plan only; re-run without --dry-run as root to apply ===")
            self._release_surplus_slots()
            return

        # Phase 1: identity/group/home/private dirs/memberships, no worktree ACL grants.
        self.ansible.run(
            self._variables(agent_home_dir, account, updates, include_acl_grants=False),
            check=False,
        )
        if account is None:
            # Newly created account: verify effective sudo permissions after
            # identity/group setup and before granting worktree access.
            self.audit_sudo(preflight=True, account_expected=True)
        # Phase 2: grant worktree/SDK/toolchain ACLs after sudo preflight.
        self.ansible.run(
            self._variables(agent_home_dir, self.accounts.passwd(cfg.agent_user), updates, include_acl_grants=True),
            check=False,
        )
        # Defense in depth: final audit after all provisioning.
        self.audit_sudo()
        self._release_surplus_slots()
        roots = " ".join(shlex.quote(str(r)) for r in cfg.roots)
        print(f"=== done; verify with: {SELF_NAME} check {roots} ===")

    def _grants(self) -> list[dict[str, object]]:
        """The declaration, with the two host questions this verb can answer.

        `common_dirs` is resolved for every authorized root ONCE: the calculation
        needs what git reports and must not run git itself.
        """
        return calculate_grants(
            self.cfg,
            common_dirs={root: self.git.common_dir(root) for root in self.cfg.roots},
            covered=lambda path, needed, default: mask_covers_grant(
                self.runner, self.cfg, path, needed, default
            ),
        )

    def _record_account(self, account: PasswdEntry | None) -> list[RemovedGroup]:
        """Everything about the ACCOUNT that must be known before it is written."""
        cfg = self.cfg
        if account is None:
            self.journal.owned("user", "created")
            # The group is INDEPENDENT of the account: a host may carry the collaboration group
            # and no `agent`. Recording it as created without asking made rollback
            # delete a group this script never made.
            self.journal.owned("group", "created" if self.accounts.group(cfg.agent_group) is None else "adopted")
            # `useradd --user-group` creates a group named `agent`; it is recorded
            # like any other adoption, BEFORE the account that will own it.
            self.journal.owned("own-group", "created" if self.accounts.group(cfg.agent_user) is None else "adopted")
            return []

        print(
            f"account exists: {account.name} (uid {account.uid}, home {account.home}, shell {account.shell})"
            " — adopted, not created by this script"
        )
        self.journal.owned("user", "adopted")
        self.journal.owned("group", "created" if self.accounts.group(cfg.agent_group) is None else "adopted")
        self.journal.owned("own-group", "adopted" if self.accounts.group(cfg.agent_user) else "created")
        if account.shell.endswith(("/nologin", "/false")):
            raise AgentAccountError(f"{cfg.agent_user} has no shell ({account.shell}); an agent cannot run in it")

        # "No password, so no login" is the invariant, and a NEW account has it by
        # construction — an existing one may not. The state before the lock is
        # recorded, because a lock is not undone by symmetry either. An unreadable
        # or unknown state refuses here: this is the record rollback restores from,
        # and a guessed baseline would unlock an account that was never locked.
        self.journal.passwd(
            parse_password_status(
                self.runner.capture("passwd", "--status", cfg.agent_user), cfg.agent_user
            )
        )

        # A pre-existing account that still holds a privileged group is the whole
        # boundary defeated — `docker` alone is root-equivalent. `apply` is what a
        # human re-runs, so it reconciles instead of only reporting.
        removed: list[RemovedGroup] = []
        primary = self.accounts.primary_group(cfg.agent_user)
        for group in PRIVILEGED_GROUPS:
            if not in_group(self.accounts, group, cfg.agent_user):
                continue
            entry = self.accounts.group(group)
            held_as_primary = primary == group
            self.journal.removed_group(group, entry.gid if entry else None, held_as_primary)
            removed.append(RemovedGroup(group=group, gid=entry.gid if entry else None, primary=held_as_primary))
        return removed

    def _lock_surplus_slots(self) -> None:
        """Hold every slot file the budget no longer covers, while it is retired.

        The pool's ceiling is the NUMBER OF SLOT FILES, so a budget that
        shrinks has to take the surplus files with it — a pool of four slot
        files with a budget of two can still hand out four slots, and the
        number the operator edited would be a number nobody enforces.

        The file is LOCKED while the playbook removes it. Removing a file
        somebody holds does not take the lock away from them: their build
        would keep running against an inode nobody else can open, and the next
        pool with a fresh file of the same name would be a second lock for one
        logical slot — which is exactly how a pool oversubscribes. So a slot
        that is in use is a REFUSAL, and the host is left untouched.

        The lock is held for the whole run, and released when it ends.
        """
        cfg = self.cfg
        if cfg.dry_run:
            # A plan changes nothing, so it holds nothing: a participant must
            # not be kept out of the pool by a plan.
            for number in surplus_slots(cfg, effective_slots(cfg)):
                print(f"rm {pool_dir(cfg) / f'slot-{number}'} (the budget no longer covers it)")
            return
        for number in surplus_slots(cfg, effective_slots(cfg)):
            path = pool_dir(cfg) / f"slot-{number}"
            try:
                # Not a context manager: the file has to stay open (and
                # locked) for the whole run.
                handle = open(path, "r+")  # noqa: SIM115
            except OSError as error:
                self._release_surplus_slots()
                raise AgentAccountError(f"cannot open {path} to retire it: {error}") from error
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                handle.close()
                self._release_surplus_slots()
                raise AgentAccountError(
                    f"the shared pool cannot shrink while slot-{number} is in use — a participant holds "
                    "it, and retiring the file now would leave that build counting against a slot nobody "
                    "can see. Stop the builds that use the pool and run apply again."
                ) from error
            self._surplus_locks.append(handle)

    def _release_surplus_slots(self) -> None:
        """Let go of the slot files this run retired."""
        while self._surplus_locks:
            self._surplus_locks.pop().close()

    def _record_heavy_pool(self) -> None:
        """Whether the shared `heavy` pool, and the base that holds it, are ours.

        Recorded BEFORE the playbook creates them, and recorded SEPARATELY: the
        two directories have independent lifetimes. A base directory that
        predated `apply` may hold a pool this tool created — and then rollback
        has to remove that pool and LEAVE the base exactly as it found it. One
        ownership unit for the whole tree cannot say that, and would either
        leave a pool of ours behind or delete a base that was not ours.
        """
        cfg = self.cfg
        self.journal.owned("heavy-base", "created" if not base_dir(cfg).exists() else "adopted")
        self.journal.owned("heavy-pool", "created" if not pool_dir(cfg).exists() else "adopted")

    def _record_memberships(self, account: PasswdEntry | None, removed: list[RemovedGroup]) -> list[dict[str, object]]:
        """The `user` facets the playbook applies, computed here because the DECISION
        (which group may stay, what it was before) is the journal's, not Ansible's."""
        cfg = self.cfg
        # The group is the collaboration seam: both identities, NOBODY ELSE. A
        # pre-existing member would silently receive the same recursive write access
        # to every authorized worktree. Reported, not removed: it may be somebody's
        # deliberate configuration.
        foreign = foreign_members(self.cfg, self.accounts)
        if foreign:
            raise AgentAccountError(
                f"{cfg.agent_group} already holds {', '.join(foreign)} — "
                f"it is documented as {cfg.dev_name} and {cfg.agent_user} only"
            )
        subjects = (cfg.dev_name, cfg.agent_user)
        # Recorded BEFORE the membership changes: a rollback that deleted a
        # membership this script did not add would remove the developer from a group
        # they chose.
        for subject in subjects:
            self.journal.observe_member(subject, cfg.agent_group, in_group(self.accounts, cfg.agent_group, subject))

        updates: list[dict[str, object]] = []
        # The agent is RECONCILED to exactly {seam} minus the privileged groups: that
        # is the boundary, and a pre-existing `docker`/`wheel`/`kvm` is the thing
        # this whole change exists to remove. `append: false` with the full list, so
        # the same task both adds the seam and drops a privileged group, and a second
        # apply is a no-op because the list already matches.
        agent_groups = [
            g
            for g in self.accounts.supplementary_groups(cfg.agent_user)
            if g not in PRIVILEGED_GROUPS and g != cfg.agent_group
        ]
        updates.append({"name": cfg.agent_user, "groups": [*agent_groups, cfg.agent_group], "append": False})

        # The DEVELOPER only ever gains the seam. `append: true` is not a convenience
        # here, it is the safety property: an `append: false` with a computed list
        # replaces everything the developer is in, so one stale read of the group
        # database would drop them from `wheel`/`docker`/`kvm` and lock them out of
        # their own machine.
        if cfg.agent_group not in self.accounts.supplementary_groups(cfg.dev_name):
            updates.append({"name": cfg.dev_name, "groups": [cfg.agent_group], "append": True})

        if account is not None:
            primary = self.accounts.primary_group(cfg.agent_user)
            if primary in PRIVILEGED_GROUPS:
                # The new primary group has to exist; an account somebody else
                # created may not have one of its own.
                updates.append({"name": cfg.agent_user, "primary_group": cfg.agent_user})
            # BOTH usable states are locked, and `NP` is the one that used to slip
            # through: "no password" is not "locked", it is one `nullok` line in the
            # PAM stack away from a login. `L` is left untouched — re-locking is a
            # no-op, and scheduling it would make the journal's baseline look like
            # something `apply` wrote when it did not.
            state = parse_password_status(
                self.runner.capture("passwd", "--status", cfg.agent_user), cfg.agent_user
            )
            if state in LOCKABLE_PASSWORD_STATES:
                updates.append({"name": cfg.agent_user, "password_lock": True})
        return updates

    def _snapshot_targets(self, agent_home_dir: str) -> None:
        """`getfacl`'s own output BEFORE the playbook writes, so rollback can put it back.

        Snapshot EVERY target before writing to ANY of them. Two passes, not one
        interleaved loop: a repository nested inside another authorized root lies
        within the outer tree's recursive dump, so a snapshot taken after the outer
        grant had already written there records the collaboration group as the "previous"
        state — and rollback then reintroduces the grant.

        Hand-written records failed three times: `--modify` OVERWRITES a named entry
        that was already there, `-x` leaves `mask::` behind and takes the whole
        `default:` block with it. The dump is the inverse.
        """
        cfg = self.cfg
        targets: list[tuple[Path, str]] = [(cfg.dev_home, "node")]  # the `--x` grant is not recursive
        # The intermediate directories get a `--x` grant too, so they are snapshotted
        # as a node: a tree dump would be enormous and is not what is written.
        for parent in cfg.toolchain_parents:
            if parent.is_dir() and (parent, "node") not in targets:
                targets.append((parent, "node"))
        for directory in cfg.read_dirs:
            if directory.is_dir():
                targets.append((directory, "tree"))
        for root in cfg.roots:
            for target in (root, self.git.common_dir(root)):
                if (target, "tree") not in targets:
                    targets.append((target, "tree"))
        for target, kind in targets:
            self._snapshot(target, kind)

    def _snapshot(self, target: Path, kind: str) -> None:
        flags = ["--absolute-names", "--physical"] + (["--recursive"] if kind == "tree" else [])
        key = str(target)
        require_storable(key)
        if self.cfg.dry_run:
            # The plan is the playbook's: nothing is written, so nothing needs a
            # snapshot, and the dump would be the state this dry run never changed.
            self.runner.plan(f"# would snapshot: getfacl {' '.join(flags)} {shlex.quote(key)}")
            return
        record = self.state.targets.get(key)
        # The FIRST snapshot is the one taken before `apply` ever ran: a second apply
        # would otherwise record the state `apply` itself wrote. A `tree` dump COVERS
        # a `node` one, so a record is upgraded, never narrowed.
        upgrade = record is not None and kind == "tree" and record.kind != "tree"
        if record is not None and record.dump is not None and not upgrade:
            return
        result = self.runner.capture("getfacl", *flags, key)
        if result.rc != 0:
            detail = (result.err or result.out).strip() or f"exit {result.rc}"
            raise AgentAccountError(f"could not snapshot the ACL of {target}: {detail}")
        if result.out.strip() and not parse_getfacl(result.out) and "# file:" not in result.out:
            raise AgentAccountError(f"could not snapshot the ACL of {target}: unexpected getfacl output")
        if upgrade:
            eprint(f"note: {target} was recorded as '{record.kind}'; upgraded to tree")
        self.journal.target(key, kind, self.store.write_dump(key, result.out))

    def _install_sudoers(self) -> None:
        """One rule: the DEVELOPER may re-execute /usr/bin/env AS the agent.

        The account being sandboxed is the one that must hold no sudo right of its
        own. A file this script does not own is never replaced, and the new one is
        validated BEFORE it lands where sudo reads it.

        This one resource is NOT declared in the playbook: `template` would replace
        the target without asking who wrote it, and the path is shared.
        """
        path, rule = self.cfg.sudoers_path, self.cfg.sudoers_rule
        if self.cfg.dry_run:
            self.runner.plan(f"printf '%s\\n' {shlex.quote(rule)} > {shlex.quote(str(path))}")
            return
        if path.exists() or path.is_symlink():
            if path.is_symlink():
                raise AgentAccountError(
                    f"{path} is a symlink; refusing to replace or follow it — inspect it, then remove it by hand"
                )
            # One matching line is not proof: a file that ALSO holds other
            # administrators' grants would lose them. It is ours only when it is
            # exactly this one rule — and then it is ADOPTION, not authorship.
            try:
                current = path.read_text(encoding="utf-8").strip()
            except OSError as error:
                raise AgentAccountError(f"cannot read {path}: {error}") from error
            if current != rule:
                raise AgentAccountError(
                    f"{path} holds content this script did not write — inspect it, then remove it by hand"
                )
            self.journal.owned("sudoers", "adopted")
        else:
            self.journal.owned("sudoers", "created")
        # A UNIQUE temporary file, in the target's own directory (so the rename is
        # atomic on one filesystem), created with mkstemp.
        #
        # The fixed `<target>.tmp` this used to use came with
        # `unlink(missing_ok=True)`, which deleted a file of that name whether or not
        # this script created it — an administrator's own file, or another run's. And
        # two concurrent applies shared one path, so one could rename the other's
        # half-written content into place. `mkstemp` is O_EXCL in effect: the name is
        # ours because the kernel just made it.
        #
        # The mode is set on the DESCRIPTOR before anything is written, so the rule is
        # never readable by anyone but root, not even between write and chmod. sudo
        # ignores include-dir names containing a dot, so a `tmp` suffix is safe.
        fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
        tmp = Path(tmp_name)
        try:
            os.fchmod(fd, 0o440)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(rule + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            if self.runner.capture("visudo", "--check", "--file", str(tmp)).rc != 0:
                raise AgentAccountError(f"{path} does not parse")
            # Nothing about the EXISTING file has been touched until here: the check
            # passed, so the replacement cannot leave sudo without a working rule.
            os.replace(tmp, path)
            # The rename is durable only once the DIRECTORY entry is, too.
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except BaseException:
            # Only the file this call created; never a path we merely guessed.
            with contextlib.suppress(OSError):
                tmp.unlink()
            raise

    def _variables(
        self,
        agent_home_dir: str,
        account: PasswdEntry | None,
        updates: list[dict[str, object]],
        *,
        include_acl_grants: bool = True,
    ) -> dict:
        cfg = self.cfg
        created = account is None
        return {
            "agent_account_state": "present",
            "agent_user": cfg.agent_user,
            "agent_group": cfg.agent_group,
            "agent_home": agent_home_dir,
            "agent_create_user": created,
            "agent_create_group": self.accounts.group(cfg.agent_group) is None,
            "agent_private_dirs": [
                f"{agent_home_dir}/.gradle",
                f"{agent_home_dir}/.android",
                f"{agent_home_dir}/.cache",
            ],
            "agent_group_exists": self.accounts.group(cfg.agent_group) is not None,
            "agent_user_exists": account is not None,
            "agent_user_updates": updates,
            "agent_acl_grants": self._grants() if include_acl_grants else [],
            # The shared `heavy` pool. The slot budget is the one this host
            # already has, so an operator's own number survives a re-apply.
            "agent_heavy_base": str(base_dir(cfg)),
            "agent_heavy_pool": str(pool_dir(cfg)),
            "agent_heavy_dirs": declared_dirs(cfg),
            "agent_heavy_slot_files": declared_slot_files(cfg, effective_slots(cfg)),
            # The slot files the budget no longer covers. The pool's ceiling is
            # the NUMBER of slot files, so a budget that shrinks has to take
            # the surplus with it: a pool of four files with a budget of two
            # can still hand out four slots. They are removed before the new
            # budget is written, so a pool that cannot be shrunk keeps the
            # budget it had.
            "agent_heavy_surplus_slots": [
                str(pool_dir(cfg) / f"slot-{number}") for number in surplus_slots(cfg, effective_slots(cfg))
            ],
            "agent_heavy_budget": declared_budget(cfg, effective_slots(cfg)),
            "agent_heavy_remove_pool": False,
            "agent_heavy_remove_base": False,
        }

    def audit_sudo(self, *, preflight: bool = False, account_expected: bool = False) -> None:
        """The escalation this change forbids: a sudo rule for `agent`, or one that
        reaches it through the collaboration group.

        Preflight runs before provisioning work that would grant worktree access.
        For a missing account there is nothing to audit yet. An unreadable answer
        is a warning only for the final post-provisioning audit; a preflight that
        cannot verify effective sudo rights refuses to continue.
        """
        agent = self.cfg.agent_user
        account = self.accounts.passwd(agent)
        if account is None and not account_expected:
            return
        result = self.runner.capture("sudo", "--non-interactive", "--list", f"--other-user={agent}")
        if result.rc != 0:
            probe = self.runner.capture(
                "sudo", "--non-interactive", f"--user={agent}", "--",
                SUDO_COMMAND, "-i", "PATH=/usr/local/bin:/usr/bin:/bin",
                "/usr/bin/sudo", "-n", "true",
            )
            if probe.rc == 0:
                raise AgentAccountError(f"{agent} CAN run sudo — it can leave its account")
            listing = (result.err or result.out or "").lower()
            definitely_absent = "unknown user" in listing or "no such user" in listing
            if preflight and not definitely_absent:
                raise AgentAccountError(
                    f"{agent}'s sudo rights cannot be verified before provisioning; "
                    f"run as root or verify with '{SELF_NAME} check' before apply"
                )
            if not definitely_absent:
                eprint(f"note: {agent}'s sudo rights are unverified here (needs root to read);")
                eprint(f"      run '{SELF_NAME} check' after provisioning")
            return
        rules = parse_sudo_rules(result.out)
        if rules:
            raise AgentAccountError(f"{agent} holds a sudo rule; it can leave its account: " + "; ".join(rules))
