"""`apply`: the account, its ACLs, and the journal that records what it made.

Every refusal and every journal write happens BEFORE the playbook runs, so a
refused host is untouched and a rollback has a record to work from. The playbook
owns the declared system state; this owns the decisions Ansible cannot make —
which resources may be removed, what the ACLs were, and who wrote the sudoers file.
"""

from __future__ import annotations

import contextlib
import os
import shlex
import stat
import tempfile
from pathlib import Path
from typing import NamedTuple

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
    require_no_running_agent,
    require_own_home,
)
from .acl import (
    AclEntry,
    AclReader,
    PathFacts,
    calculate_grants,
    default_write_grants,
    hard_linked_paths,
    mask_covers_grant,
    parse_getfacl,
    path_facts,
    revoked_grants,
    symlink_targets,
    system_user_name,
    traverses_without_ours,
    ungranted_directory_links,
    writable_paths,
    write_grants,
)
from .ansible import Ansible
from .config import SUDO_COMMAND, Config, is_absent, is_inside_home, require_storable
from .errors import SELF_NAME, AgentAccountError, eprint
from .git import Git
from .heavy import (
    Retirement,
    base_dir,
    declared_budget,
    declared_dirs,
    declared_slot_files,
    effective_slots,
    entries_that_are_not_slots,
    pool_dir,
    surplus_slots,
)
from .runner import Runner
from .state import GrantRecord, Journal, RemovedGroup, StateStore


def _entry_is_absent(path: Path) -> bool:
    """Is this path ABSENT as an ENTRY?

    `lstat`, not `stat` and not `Path.exists()`: a symlink is an entry that
    IS THERE — it is only its target that is somewhere else — and
    `Path.exists()` follows the link, so a link with no target behind it
    would be reported as absent and then adopted as ours.

    An entry that cannot be inspected is NOT absent: it is there, and
    something about it is not for us to decide.
    """
    try:
        os.lstat(path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


class SnapshotTarget(NamedTuple):
    """One path `apply` snapshots before it writes, and how deeply.

    `path` is the path the ACL is read from. `kind` is `node` for a single
    path's ACL and `tree` for a recursive dump of the directory under it.
    """

    path: Path
    kind: str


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
        #: The admission lock the pool's own maintenance takes while the
        #: playbook retires the slot files the budget no longer covers.
        self._retirement: Retirement | None = None
        # The grants are computed once and kept: the removals are the difference
        # between what the last apply wrote and what this one writes, and the
        # journal is updated with the result.
        self._grant_list: list[dict[str, object]] | None = None
        # The ACLs are read from the kernel's own xattr. The agent's uid is
        # mapped to the agent's name even when the account is not in the passwd
        # database yet, so a grant to it is recognised as a grant to it.
        agent = accounts.passwd(cfg.agent_user)
        agent_uid = agent.uid if agent is not None else None
        self.acls = AclReader(
            user_name=lambda uid: cfg.agent_user if uid == agent_uid else system_user_name(uid),
            group_name=self._group_name,
        )

    def apply(self) -> None:
        """Run `apply`, and let go of the pool's admission lock whatever
        happens.

        The lock is held across the whole run — the slot files stay closed to
        new participants until the playbook has removed them — so it has to be
        released on every path out of here, including the ones that raise.
        """
        try:
            self._apply()
        finally:
            self._release_surplus_slots()

    def _apply(self) -> None:
        cfg = self.cfg
        agent_home_dir = agent_home(self.cfg, self.accounts)
        # Asked before the first write: `apply` chmods this path and installs the
        # agent's private state in it.
        require_own_home(self.cfg, self.accounts, agent_home_dir)
        print(f"=== agent account: {cfg.agent_user} (group {cfg.agent_group}) for {cfg.dev_name} ===")

        account = self.accounts.passwd(cfg.agent_user)
        # A REQUIRED shared resource that is not there is a refusal, and it happens
        # BEFORE the first write: the host asked for a toolchain the agent needs,
        # and skipping it silently left a provisioned-looking host whose agent
        # could not run its toolchain.
        missing = cfg.missing_required
        if missing:
            raise AgentAccountError(
                "required shared path is missing: "
                + ", ".join(str(directory) for directory in missing)
                + f" — a toolchain the agent needs has to live under {cfg.shared_root} "
                "(move it there, or bind-mount it there), not in the developer's home"
            )
        for directory in cfg.optional_toolchain_dirs:
            if is_absent(directory):
                print(f"note: optional shared path is absent, as declared: {directory}")
            elif not directory.is_dir():
                # Present, but NOT a directory: a malformed declaration. An
                # optional resource may be ABSENT; it may not be something else,
                # and skipping it silently would hide the mistake. A DANGLING
                # symlink is such a mistake too: the link is there, the
                # toolchain behind it is not, and `Path.exists()` follows the
                # link — so absence is asked about the entry, not the target.
                raise AgentAccountError(
                    f"optional shared path is not a directory: {directory} — a toolchain has to be a directory"
                )
        # The shared toolchain belongs to the HOST: the agent reads it and runs it,
        # and never writes it. A shared path the agent can write is a path it can
        # replace the toolchain in — and the read-only ACL on the toolchain does
        # not protect its parent, because a rename needs write on the DIRECTORY.
        # `apply` never changes the shared root's ownership or mode (that is the
        # host's business), so the only honest answer to a path the agent can
        # write is to refuse and name it — BEFORE the first write.
        #
        # The shared tree is weighed FIRST: a toolchain the agent can replace is
        # the more urgent of the two refusals, and the agent's OWN uid is what
        # both questions are asked about — a host whose agent owns the developer's
        # home would otherwise be reported as a home problem while the writable
        # toolchain underneath it went unnamed.
        self._refuse_writable_shared()
        # The developer's home is the boundary this whole change is about: the
        # old grant on it is removed below, and that only closes the home when
        # the home is closed for everybody else too. A world-traversable home
        # leaves the agent the ordinary traverse permission, so it is refused
        # here, BEFORE the first write.
        self._refuse_traversable_home()
        # The pool's own path has to be a real directory before anything is
        # written: the playbook resolves it, and a symlink there would have
        # the ownership and the mode of whatever it points at changed.
        self._refuse_a_pool_path_that_is_not_a_directory()
        # An entry in the shared pool that is named like a slot and is not a
        # plain file is a file `heavy` would open instead of a slot — and the
        # maintenance that shrinks the pool would follow it, as root. Refused
        # here too, before the first write.
        self._refuse_a_pool_that_holds_something_else()
        # The agent's workloads must be STOPPED before the pool is provisioned:
        # a session that is running now keeps running against the pool it
        # started with — the agent's PRIVATE one — while the developer counts
        # against the shared one that has just appeared. The two would
        # oversubscribe the machine, and both sides would report success.
        #
        # It is asked HERE, in the preflight, and not only before the
        # playbook: every other refusal in this block happens before the
        # first write, and this one was asked after the journal had already
        # recorded the account, the pool and the memberships — so a refused
        # host was NOT untouched. The second check below the preflight is
        # kept, because the preflight and the playbook are minutes apart.
        require_no_running_agent(cfg, self.accounts)
        # The pool may have to SHRINK, and a slot file that a participant holds
        # must not be retired under them. The slot files are CLOSED to new
        # participants here — and proved to be empty — and they stay closed
        # until the playbook has removed them.
        #
        # THE RETIREMENT IS A PREFLIGHT, AND IT COMES BEFORE THE JOURNAL IS
        # WRITTEN. A retirement can be REFUSED: a participant may hold the
        # slot, a descriptor may still be open, or the file may not be
        # inspectable at all. It used to run AFTER `_record_account()` and
        # `_record_heavy_pool()` had already persisted the ownership records,
        # so a refused apply left a journal that claimed an ownership the run
        # never established — and "a refused host is untouched" was not true
        # of it. The order is the fix: everything that can refuse comes first.
        self._retire_surplus_slots()
        # The seam is the collaboration group, and it is documented as the
        # developer and the agent ONLY: a third member would receive the same
        # recursive write access to every authorized worktree. That is asked
        # here too, before the first record — a refusal after the records is a
        # refusal that left something behind.
        self._refuse_foreign_members()
        # Every refusal and every record happens BEFORE the playbook runs, so a
        # refused host is untouched and rollback has a record to work from.
        removed = self._record_account(account)
        self._record_heavy_pool()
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
            return

        # Phase 1: identity/group/home/private dirs/memberships, no worktree ACL grants.
        # The SECOND check of the same precondition: the preflight above ran
        # before the journal was written, and this is the last moment before
        # the host is changed. A session that started in between is stopped
        # here, not after the pool appeared under it.
        require_no_running_agent(cfg, self.accounts)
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
        # The journal remembers what was granted — AFTER the playbook ran, so a
        # failed apply leaves the previous record in place and the next apply
        # reconciles against it. A record written before the run would claim
        # grants that were never written and forget the ones that were.
        self._record_grants()
        # Defense in depth: final audit after all provisioning.
        self.audit_sudo()
        roots = " ".join(shlex.quote(str(r)) for r in cfg.roots)
        print(f"=== done; verify with: {SELF_NAME} check {roots} ===")

    def _agent_groups(self) -> list[str]:
        """Every group the agent is in AFTER this apply.

        The seam group counts even when it does not exist yet: `apply` puts the
        agent IN it, so a root the seam group owns is a root the agent can
        write the moment the apply is done.
        """
        return sorted({*self.accounts.groups_of(self.cfg.agent_user), self.cfg.agent_group})

    def _refuse_traversable_home(self) -> None:
        """The developer's home must not be traversable by the agent.

        This apply removes the OLD traverse grant on the home — but on a home
        that is world-traversable (0755) the agent keeps the ORDINARY traverse
        permission, and every world-readable file under it (`.gitconfig`,
        `.envrc`, the mode-0644 dotfiles) is reachable anyway. Removing the
        grant is not enough: the home itself has to be closed, and `apply` says
        so BEFORE the first write instead of provisioning a boundary that does
        not hold and reporting success.

        The agent's OWN entry is not counted: this apply removes it, so it
        cannot be the way in afterwards. What stays is what the MODE and the
        other named entries grant — and those are the host's business, not this
        tool's, so they are named and refused rather than silently fixed.

        The OWNERSHIP counts too: a home the agent owns is a home the agent
        walks into with the OWNER's traverse bit, whatever the mode says about
        the world and the group — and it can re-chmod its own directory if the
        mode says no.
        """
        cfg = self.cfg
        agent_groups = self._agent_groups()
        try:
            status = os.stat(cfg.dev_home)
        except OSError:
            return
        mode = status.st_mode
        reason: str | None = None
        agent = self.accounts.passwd(cfg.agent_user)
        if agent is not None and status.st_uid == agent.uid:
            reason = (
                f"is owned by {cfg.agent_user} (uid {agent.uid}), so the agent is its owner and "
                f"traverses it with the owner bit (mode {mode & 0o777:04o})"
            )
        elif mode & 0o001:
            reason = f"is world-traversable (mode {mode & 0o777:04o})"
        elif mode & 0o010:
            owner = self.accounts.group_by_gid(status.st_gid)
            name = owner.name if owner is not None else str(status.st_gid)
            if name in agent_groups:
                reason = f"is traversable by the group {name} (mode {mode & 0o777:04o}), and {cfg.agent_user} is in it"
        if reason is None:
            for entry in self._acl_entries(cfg.dev_home, f"{cfg.agent_user} may traverse it"):
                if entry.default:
                    continue
                if (
                    entry.tag == "group"
                    and entry.qualifier
                    and entry.qualifier in agent_groups
                    and "x" in entry.effective_perms
                ):
                    reason = f"has an ACL entry that lets {entry.qualifier} traverse it: {entry}"
                    break
        if reason is None:
            return
        raise AgentAccountError(
            f"the developer's home must not be traversable by {cfg.agent_user}: {cfg.dev_home} {reason}. "
            "The agent may walk into the home and open every world-readable file under it, so close the "
            "home (0700, or 0750 with a group the agent is not in) before applying"
        )

    def _refuse_a_pool_path_that_is_not_a_directory(self) -> None:
        """A pool path that is not a real directory stops the whole apply,
        before the first write.

        The playbook makes the base and the pool with `state=directory` and
        then declares their owner, their group and their mode. Ansible
        RESOLVES the path it was given: a symlink at that path is followed,
        and the mode and the owner are then set on whatever it points at. So a
        link planted where the pool belongs would change the ownership and the
        mode of a directory the host never asked to change — and the pool
        itself would never exist, because the playbook thought it was there.

        `lstat`, not `stat`: the question is about the ENTRY. `stat` follows
        the link and would report the TARGET — a perfectly good directory
        somewhere else — as the pool.

        So a path that is there and is not a real directory is refused, HERE:
        before the journal writes and before the playbook runs, so a refused
        host is untouched.
        """
        for path in (base_dir(self.cfg), pool_dir(self.cfg)):
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                continue
            except OSError as error:
                raise AgentAccountError(
                    f"the shared pool's directory cannot be inspected: {path} "
                    f"({error.strerror or error}) — and a path that cannot be inspected cannot be "
                    "provisioned safely, because the playbook would resolve it as a directory to "
                    "change. Take the entry away, or fix its permissions, and try again."
                ) from error
            if stat.S_ISDIR(info.st_mode):
                continue
            kind = "a symlink" if stat.S_ISLNK(info.st_mode) else "not a directory"
            raise AgentAccountError(
                f"the shared pool's path is {kind}: {path} — the base and the pool have to be real "
                "directories. Ansible resolves the path it is given and then sets the owner and the "
                "mode on what it finds, so a symlink here would change the ownership and the mode of "
                "whatever it points at, and the pool itself would never be made. Take the entry away, "
                "or point the pool at a real directory, and try again."
            )

    def _refuse_a_pool_that_holds_something_else(self) -> None:
        """An entry that is NAMED like a slot and is not a plain file stops the
        whole apply, before the first write.

        `heavy` opens `slot-N`, so a link there is not a slot: it is a file the
        pool opens INSTEAD of a slot — as the participant that may open the
        pool. And the maintenance that shrinks the pool would `chmod` and
        `open` it, and both of those FOLLOW a link: the retirement would
        change the mode of, and open, whatever it points at, as root.

        So such a pool is not operated on at all. The way out is the one the
        refusal names: take the entry away, or take the whole pool away, and
        let `apply` make it again.
        """
        rogue = entries_that_are_not_slots(self.cfg)
        if not rogue:
            return
        raise AgentAccountError(
            f"the shared pool holds entries that are not slot files: "
            f"{', '.join(str(path) for path in rogue)} — a slot file has to be a plain file. "
            "`chmod` and `open` follow a symlink, so the maintenance that shrinks the pool would "
            "change the mode of, and open, whatever such an entry points at; `heavy` would open it "
            "as well. Remove those entries, or take the whole pool away, and try again."
        )

    def _refuse_writable_shared(self) -> None:
        """A shared path the agent can write is refused, before the first write.

        Four ways to get there, and all of them are the HOST's mistake rather
        than ours:

        * the path is WORLD-WRITABLE, so the agent may put a file of its own in
          it. A sticky directory (`/tmp`) is exempt: there, only the owner of an
          entry may rename it, so the agent cannot replace somebody else's
          toolchain.
        * the path is GROUP-WRITABLE and the agent is in the owning group. The
          agent keeps its non-privileged supplementary groups, so a shared root
          of `root:developers 0775` hands the agent the directory. The seam
          group counts too: `apply` puts the agent IN it, so a root the seam
          group owns and can write is writable by the agent after the apply.
        * the path is OWNED BY THE AGENT, so the agent may write it as its owner.
        * a NAMED ACL entry gives the agent (or one of its groups) write —
          `user:agent:rw-` does it whatever the mode says.

        The mode, the owner and the ACL are read from the host, not from the ACL
        text this tool writes: an ACL grant cannot take a write bit away, so
        this is the only place the answer can come from.
        """
        cfg = self.cfg
        agent = self.accounts.passwd(cfg.agent_user)
        agent_groups = self._agent_groups()
        problems: list[str] = []
        for path in cfg.shared_paths:
            try:
                status = os.stat(path)
            except OSError:
                continue
            mode = status.st_mode
            if agent is not None and status.st_uid == agent.uid:
                problems.append(f"{path} is owned by {cfg.agent_user}")
                continue
            entries = self._acl_entries(path, f"{cfg.agent_user} may write it")
            # A DEFAULT entry hands write to the files created in this directory
            # NEXT: the toolchain the host installs in the shared root would be
            # writable by the agent, while the tree reads as read-only now.
            # It is weighed even in a sticky directory — the sticky bit says
            # nothing about the CONTENTS of a file.
            for entry in default_write_grants(
                entries,
                cfg.agent_user,
                agent_groups,
                self._group_name(status.st_gid),
                setgid=bool(mode & 0o2000),
            ):
                problems.append(
                    f"{path} has a default ACL entry that lets {cfg.agent_user} write the files "
                    f"created in it: {entry}"
                )
            if mode & 0o1000 and stat.S_ISDIR(mode):
                # A sticky directory: an entry there may only be removed or
                # renamed by the owner of THAT entry, so the agent cannot
                # replace the host's toolchain whatever the write bits say.
                # The default entry above is still weighed: the files the host
                # creates here are writable by the agent when the default ACL
                # says so.
                continue
            if mode & 0o002:
                problems.append(f"{path} is world-writable (mode {mode & 0o777:04o})")
            if mode & 0o020:
                owner = self.accounts.group_by_gid(status.st_gid)
                name = owner.name if owner is not None else str(status.st_gid)
                if name in agent_groups:
                    problems.append(
                        f"{path} is group-writable by {name} (mode {mode & 0o777:04o}), "
                        f"and {cfg.agent_user} is in that group"
                    )
            for entry in write_grants(entries, cfg.agent_user, agent_groups):
                problems.append(f"{path} has an ACL entry that lets {cfg.agent_user} write: {entry}")
        # The grant on a shared resource is RECURSIVE: the agent reaches
        # everything under it. A grant cannot TAKE AWAY a write bit that was
        # already there, so a world-writable file INSIDE the toolchain stays
        # writable — and a writable toolchain file is a toolchain the agent can
        # replace, however careful the root of that toolchain is.
        home_problems: list[str] = []
        ungranted: list[str] = []
        hard_links: list[str] = []
        granted = [str(cfg.grant_target(directory)) for directory in cfg.shared_dirs]
        for directory in cfg.shared_dirs:
            if not directory.is_dir():
                continue
            target = cfg.grant_target(directory)
            facts = self._shared_tree_facts(target)
            for writable in writable_paths(
                facts,
                cfg.agent_user,
                agent.uid if agent is not None else None,
                agent_groups,
            ):
                problems.append(f"{writable.path} (under {target}) {writable.reason}")
            # A HARD-LINKED file shares its inode, and the grant on a shared
            # resource is written on the inode: the file's other name — the one
            # in the developer's home, say — would carry the agent's entry too,
            # and the agent would read that file THROUGH the toolchain. The
            # other name is not something this tool can see.
            for path in hard_linked_paths(facts):
                hard_links.append(f"{path} (under {target})")
            # A SYMLINK inside the toolchain that points at the home hands the
            # agent the home's files THROUGH the toolchain: the kernel follows
            # the link, and the grant on the resource is recursive.
            for link in symlink_targets(facts):
                if is_inside_home(link.target, cfg.dev_home):
                    home_problems.append(
                        f"{link.path} (under {target}) is a symlink to {link.target}, which is inside the "
                        f"developer's home ({cfg.dev_home})"
                    )
            # A directory symlink that leaves the granted trees: the recursive
            # grant covers the tree it was applied to and nothing else, so the
            # target is a tree the agent was never granted — and cannot
            # traverse either, because no grant of ours reaches it.
            for link in ungranted_directory_links(facts, granted):
                if is_inside_home(link.target, cfg.dev_home):
                    continue
                ungranted.append(
                    f"{link.path} (under {target}) is a symlink to {link.target}, which is not inside "
                    "any shared resource this apply grants"
                )
        if problems:
            raise AgentAccountError(
                "the shared toolchain must not be writable by the agent: "
                + "; ".join(problems)
                + " — the shared root belongs to the host (root:root 0755): the agent reads and "
                "executes the toolchain, and never writes it"
            )
        if home_problems:
            raise AgentAccountError(
                "a shared resource must not reach into the developer's home: "
                + "; ".join(home_problems)
                + " — the grant on a shared resource is recursive and the kernel follows a symlink, "
                f"so a link into the home would hand {cfg.agent_user} the home's files; remove the "
                "link or move the resource out of the way of the home"
            )
        if hard_links:
            raise AgentAccountError(
                "a shared resource must not hold a hard-linked file: "
                + "; ".join(hard_links)
                + " — a hard link shares its inode, and the grant on a shared resource is written on "
                f"the inode: the file's other name — the one in the developer's home, say — would "
                f"carry {cfg.agent_user}'s entry too, and the agent would read that file through the "
                "toolchain; copy the file instead of linking it"
            )
        if ungranted:
            raise AgentAccountError(
                "a shared resource must not reach outside the granted trees: "
                + "; ".join(ungranted)
                + " — the grant on a shared resource is recursive and covers that tree only, so a "
                f"directory link to anywhere else — or to a directory that merely holds it — gives "
                f"{cfg.agent_user} a tree it was never granted (and cannot traverse it either); "
                f"move the target under {cfg.shared_root} or point the configuration at it"
            )

    def _shared_tree_facts(self, target: Path) -> list[PathFacts]:
        """The facts of every path UNDER a shared resource.

        A tree whose ACL cannot be read is a REFUSAL, not an empty tree: the
        mode bits do not say whether a named entry hands the agent write, so
        an unreadable tree is a toolchain whose permissions were never
        examined — the same question `mask_covers_grant` refuses to guess.
        """
        return path_facts(target, self._group_name, self.acls)

    def _acl_of(self, path: str) -> tuple[AclEntry, ...]:
        """The ACL entries of ONE path, read from the host.

        The source is the kernel's own xattr — one syscall, no subprocess. It
        is asked for every path of the audited tree, and for the TARGET of a
        symlink, which usually lies outside that tree and whose entries are the
        ones that decide whether the agent can write THROUGH the link.
        """
        return self.acls.entries(path)

    def _group_name(self, gid: int) -> str:
        """The name of the group with this gid — the gid itself when unknown."""
        owner = self.accounts.group_by_gid(gid)
        return owner.name if owner is not None else str(gid)

    def _acl_entries(self, path: Path, question: str) -> list[AclEntry]:
        """The directory's OWN ACL entries — or a REFUSAL.

        Read from the host, because the mode bits do not tell the whole story:
        a named entry hands the agent write access whatever the mode says.

        An ACL that cannot be read is NOT an empty ACL. The mode bits do not
        say whether a named entry hands the agent traversal or write, and
        "not read" is not "clean" — so an unreadable ACL stops the apply
        instead of passing it: the preflights below weigh these entries to
        decide whether the agent may reach the home or write the toolchain,
        and a guess there is a boundary that does not hold.
        """
        try:
            return list(self.acls.entries(str(path)))
        except AgentAccountError as error:
            raise AgentAccountError(
                f"{path}: its ACL cannot be read ({error}), so whether {question} is unverified"
            ) from error

    def _grants(self) -> list[dict[str, object]]:
        """The declaration, with the two host questions this verb can answer.

        `common_dirs` is resolved for every authorized root ONCE: the calculation
        needs what git reports and must not run git itself.

        The list is computed ONCE and kept: the removals below are the
        difference between what the last apply wrote and what this one writes,
        and the journal is updated with the result — so the second call has to
        see the same list, not a recomputed one.
        """
        if self._grant_list is None:
            self._grant_list = self._compute_grants()
        return self._grant_list

    def _compute_grants(self) -> list[dict[str, object]]:
        """What this apply writes, and what it takes back.

        A resource the operator drops from the configuration must not keep the
        agent's entry: the entry IS the way the agent reaches it, so a resource
        nobody authorizes any more would still be reachable — the agent keeps
        capabilities the configuration no longer declares. The journal says what
        the last apply wrote, and the difference is written FIRST: a tree
        removal takes the entry off the tree's root as well, and a grant written
        afterwards puts back what the configuration still declares.
        """
        current = calculate_grants(
            self.cfg,
            common_dirs={root: self.git.common_dir(root) for root in self.cfg.roots},
            covered=lambda path, needed, default: mask_covers_grant(
                self._acl_of, self.cfg, path, needed, default
            ),
            traversable=self._traversable,
        )
        revoked = [
            grant
            for grant in revoked_grants(self._granted_before(), current)
            # A path that is not there has nothing to revoke, and Ansible would
            # fail the whole task on a path that does not exist.
            if Path(str(grant["path"])).exists()
        ]
        for grant in revoked:
            print(
                f"revoking a grant this tool wrote earlier: "
                f"{'default:' if grant['default'] else ''}{grant['etype']}:{grant['entity']} "
                f"on {grant['path']}"
            )
        return [*revoked, *current]

    def _granted_before(self) -> list[dict[str, object]]:
        """The entries the last apply wrote, as the journal kept them."""
        return [
            {
                "path": record.path,
                "entity": record.entity,
                "etype": record.etype,
                "recursive": record.recursive,
                "default": record.default,
            }
            for record in self.state.grants
        ]

    def _record_grants(self) -> None:
        """The journal remembers what this apply granted.

        Only the entries that were GRANTED are recorded: a removal is not a
        grant, and a repair entry (`state: absent`) says the entry must not be
        there. The next apply compares this list with what it declares and
        takes back what is no longer declared.
        """
        self.journal.grants(
            [
                GrantRecord(
                    path=str(grant["path"]),
                    entity=str(grant["entity"]),
                    etype=str(grant["etype"]),
                    recursive=bool(grant["recursive"]),
                    default=bool(grant["default"]),
                )
                for grant in self._grants()
                if grant.get("state") != "absent"
            ]
        )

    def _traversable(self, path: Path) -> bool:
        """Whether the agent already walks through this directory on the host's own.

        The answer decides whether a traverse grant of ours is written there at
        all: where the host opens the way by itself, an entry of ours would be a
        second and persistent way in — and it would outlive the operator closing
        that directory again.
        """
        cfg = self.cfg
        agent = self.accounts.passwd(cfg.agent_user)
        groups = sorted({*self.accounts.groups_of(cfg.agent_user), cfg.agent_group})
        try:
            status = path.stat()
            entries = self._acl_entries(path, "whether the agent can traverse it")
        except (OSError, AgentAccountError) as error:
            raise AgentAccountError(
                f"{path}: the directory on the way to the shared toolchain could not be read ({error}), "
                "so whether the agent can traverse it is unknown"
            ) from error
        facts = PathFacts(
            path=str(path),
            uid=status.st_uid,
            gid=status.st_gid,
            mode=status.st_mode,
            group_name=self._group_name(status.st_gid),
            entries=tuple(entries),
        )
        return traverses_without_ours(
            facts, agent.uid if agent is not None else None, groups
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

        # A locked password is the invariant, and a NEW account has to be locked to
        # get it; an existing one may not. The state before the lock is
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

    def _retire_surplus_slots(self) -> None:
        """Take the slot files the budget no longer covers away from the pool.

        The pool's ceiling is the NUMBER OF SLOT FILES, so a budget that
        shrinks has to take the surplus files with it — a pool of four slot
        files with a budget of two can still hand out four slots, and the
        number the operator edited would be a number nobody enforces.

        Removing a file somebody holds does not take the lock away from them:
        their build would keep running against an inode nobody else can open,
        and the next pool with a fresh file of the same name would be a second
        lock for one logical slot — which is exactly how a pool oversubscribes.

        And taking the lock is not enough on its own: a participant that opens
        the file and WAITS for the lock is not stopped by a lock, and when the
        lock is released it takes one on an inode that is about to be unlinked.
        So the file is CLOSED to new participants (owner-only), LOCKED, and
        PROVED to have no open descriptor anywhere on the host — and it stays
        closed until the playbook has removed it. A pool that cannot be
        retired this way is a REFUSAL, and the host is left untouched.

        And an entry that is NAMED like a slot but is not a plain file stops
        the whole thing before it starts: `chmod` and `open` follow a symlink,
        so retiring one would change the mode of, and open, whatever it points
        at — as root. `heavy` would open it too, as the participant that may
        open the pool. Such a pool is not operated on at all — and the
        retirement refuses such a file on its own, whatever the caller did.
        """
        cfg = self.cfg
        surplus = surplus_slots(cfg, effective_slots(cfg))
        if not surplus:
            return
        paths = [pool_dir(cfg) / f"slot-{number}" for number in surplus]
        if cfg.dry_run:
            # A plan changes nothing, so it holds nothing: a participant must
            # not be kept out of the pool by a plan.
            for path in paths:
                print(f"rm {path} (the budget no longer covers it)")
            return
        self._retirement = Retirement(paths)
        self._retirement.close()

    def _release_surplus_slots(self) -> None:
        """Let go of the slot files this run retired."""
        if self._retirement is None:
            return
        self._retirement.release()
        self._retirement = None

    def _record_heavy_pool(self) -> None:
        """Whether the shared `heavy` pool, and the base that holds it, are ours.

        Recorded BEFORE the playbook creates them, and recorded SEPARATELY: the
        two directories have independent lifetimes. A base directory that
        predated `apply` may hold a pool this tool created — and then rollback
        has to remove that pool and LEAVE the base exactly as it found it. One
        ownership unit for the whole tree cannot say that, and would either
        leave a pool of ours behind or delete a base that was not ours.

        "Created" and "adopted" are asked about the ENTRY, with `lstat`:
        `Path.exists()` follows a symlink, so a link at the pool's path would
        be reported as "there" and adopted — and the playbook would then
        resolve that link as the directory it owns. A path that is not there
        AT ALL is the only thing this tool may claim it made; everything else
        is adopted, and a symlink is refused before it gets that far.
        """
        cfg = self.cfg
        self.journal.owned("heavy-base", "created" if _entry_is_absent(base_dir(cfg)) else "adopted")
        self.journal.owned("heavy-pool", "created" if _entry_is_absent(pool_dir(cfg)) else "adopted")

    def _refuse_foreign_members(self) -> None:
        """The seam group is the developer's and the agent's — nobody else.

        The group is the collaboration seam: both identities, NOBODY ELSE. A
        pre-existing member would silently receive the same recursive write
        access to every authorized worktree. Reported, not removed: it may be
        somebody's deliberate configuration.

        Asked in the PREFLIGHT, before the journal is written: a refusal that
        comes after the records is a refusal that left something behind.
        """
        foreign = foreign_members(self.cfg, self.accounts)
        if not foreign:
            return
        raise AgentAccountError(
            f"{self.cfg.agent_group} already holds {', '.join(foreign)} — "
            f"it is documented as {self.cfg.dev_name} and {self.cfg.agent_user} only"
        )

    def _record_memberships(self, account: PasswdEntry | None, removed: list[RemovedGroup]) -> list[dict[str, object]]:
        """The `user` facets the playbook applies, computed here because the DECISION
        (which group may stay, what it was before) is the journal's, not Ansible's."""
        cfg = self.cfg
        # The seam is the collaboration group: both identities, NOBODY ELSE. The
        # preflight asks it too, before the journal is written — and it is
        # asked AGAIN here, so that no path can record a membership for a
        # group that holds a stranger. One predicate, one message, two
        # places to ask it.
        self._refuse_foreign_members()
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
        targets: list[SnapshotTarget] = [
            SnapshotTarget(cfg.dev_home, "node")
        ]  # the removed grant is not recursive
        # The intermediate directories get a `--x` grant too, so they are snapshotted
        # as a node: a tree dump would be enormous and is not what is written.
        for parent in cfg.toolchain_parents:
            if parent.is_dir() and SnapshotTarget(parent, "node") not in targets:
                targets.append(SnapshotTarget(parent, "node"))
        for directory in cfg.shared_dirs:
            if directory.is_dir():
                # The REAL directory, like the grant: `getfacl --physical` on a
                # symlink fails with ELOOP, and the grant lands on the target —
                # so the snapshot has to be of the target.
                targets.append(SnapshotTarget(cfg.grant_target(directory), "tree"))
        for root in cfg.roots:
            for target in (root, self.git.common_dir(root)):
                if SnapshotTarget(target, "tree") not in targets:
                    targets.append(SnapshotTarget(target, "tree"))
        for snapshot in targets:
            self._snapshot(snapshot.path, snapshot.kind)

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
