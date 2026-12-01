"""`apply`: the account, its ACLs, and the journal that records what it made.

Every refusal and every journal write happens BEFORE the playbook runs, so a
refused host is untouched and a rollback has a record to work from. The playbook
owns the declared system state; this owns the decisions Ansible cannot make —
which resources may be removed, what the ACLs were, and who wrote the sudoers file.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import functools
import os
import shlex
import stat
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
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
    AclGrant,
    AclReader,
    PathFacts,
    calculate_grants,
    default_write_grants,
    hard_linked_paths,
    parse_getfacl,
    path_facts,
    playbook_grants,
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
from .state import GrantRecord, Journal, RemovedGroup, State, StateStore

#: The first uid a NEW agent account may take. The uid is RESERVED here — the
#: account is created WITH it — because a uid that is in no passwd database is
#: not a uid nobody owns: the files of a deleted account keep its numbers, and
#: the next account created takes them.
FIRST_FREE_UID = 1000

#: The first gid the agent's OWN group may take. The same argument as the uid,
#: one level down: a gid that is in no group database is not a gid nobody owns,
#: and a group that owns a directory opens it for everybody in it.
FIRST_FREE_GID = 1000

#: How many paths the ownership scan may look at before it gives up. The scan
#: is what makes the reservation trustworthy, so a scope it cannot finish
#: reading is a REFUSAL, not a guess.
OWNERSHIP_SCAN_LIMIT = 200_000

#: `AT_FDCWD`: "the directory the path itself is in". The move below names both
#: sides of it, so neither side is resolved through a directory descriptor
#: somebody else could hold.
_AT_FDCWD = -100

#: `RENAME_NOREPLACE`: the move fails with `EEXIST` instead of replacing what
#: is already there. This is the flag that makes a move unable to destroy a
#: file of somebody else's.
_RENAME_NOREPLACE = 1


@functools.lru_cache(maxsize=1)
def _the_move_that_never_replaces() -> Callable[..., int] | None:
    """The kernel call that moves a file onto a name that is FREE.

    `renameat2(..., RENAME_NOREPLACE)` is the only move that cannot destroy
    what is already there: `os.rename` replaces, so a name somebody else took
    in the meantime would be destroyed by it — and so would a file of
    somebody else's that a placeholder of this script's was replaced with.

    `None` when the kernel has no such call. The caller then does NOT move:
    refusing is safe, overwriting somebody else's file is not.
    """
    try:
        library = ctypes.CDLL(None, use_errno=True)
        call = library.renameat2
    except (AttributeError, OSError):
        return None
    call.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    call.restype = ctypes.c_int
    return call


def _rename_without_replacing(source: Path, target: Path) -> None:
    """Move `source` onto `target` — and only onto a name that is free.

    The move is ONE kernel call: the file is never under two names at once,
    and a name that is taken is never replaced. `FileExistsError` says the
    name is taken and the caller may try another one; any other `OSError`
    says the move did not happen at all.
    """
    call = _the_move_that_never_replaces()
    if call is None:
        raise OSError(errno.ENOSYS, "the kernel cannot move a file without replacing one")
    result = call(
        _AT_FDCWD, os.fsencode(source), _AT_FDCWD, os.fsencode(target), _RENAME_NOREPLACE
    )
    if result == 0:
        return
    code = ctypes.get_errno()
    raise OSError(code, os.strerror(code), str(target))


class AccountPlan(NamedTuple):
    """What the apply INTENDS to do to the account, and the baseline it records.

    Computed before anything is written: this is a reading of the host, and the
    journal records it only once every reading has succeeded. A record written
    before the observations is a claim about a host nobody has looked at yet —
    and `rollback` believes such a claim.
    """

    #: (key, how) for `journal.owned`: whether this tool CREATED the resource or
    #: merely adopted it.
    ownership: tuple[tuple[str, str], ...]
    #: The password state the account had before this apply, when there is one.
    passwd_code: str | None
    #: The privileged groups this apply takes back, and the gid they had.
    removed: tuple[RemovedGroup, ...]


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
        self.journal = Journal(store, store.load())
        #: The admission lock the pool's own maintenance takes while the
        #: playbook retires the slot files the budget no longer covers.
        self._retirement: Retirement | None = None
        # The grants are computed once and kept: the removals are the difference
        # between what the last apply wrote and what this one writes, and the
        # journal is updated with the result.
        self._grant_list: tuple[AclGrant, ...] | None = None
        # The common git directory of every authorized root, resolved ONCE: the
        # facts are read from the same store the declaration is written for.
        self._common_dirs: dict[Path, Path] = {}
        # The groups the agent will be in AFTER this apply — the identity the
        # declaration is calculated for. See `_planned_agent_groups`.
        self._planned_groups: list[str] | None = None
        # The uid the agent will have AFTER this apply — the identity the
        # declaration is calculated for. See `_planned_agent_uid`.
        self._planned_uid: int | None = None
        # The gid the agent's OWN group will have AFTER this apply. See
        # `_planned_agent_gid`.
        self._planned_gid: int | None = None
        # The uids and gids that own files in the audited scope but are in no
        # database: the numbers a DELETED account left behind. See
        # `_stale_owner_ids`.
        self._stale_owners: tuple[frozenset[int], frozenset[int]] | None = None
        # The ACLs are read from the kernel's own xattr. The agent's uid is
        # mapped to the agent's name even when the account is not in the passwd
        # database yet, so a grant to it is recognised as a grant to it.
        #
        # The uid is read THROUGH `_agent_uid()` on every name, because it is
        # RESERVED, not observed: a uid that is in no passwd database may still
        # own a directory, and the calculation has to know that the agent will
        # be that owner.
        self.acls = AclReader(
            user_name=lambda uid: cfg.agent_user if uid == self._agent_uid() else system_user_name(uid),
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
        # The PLAN: what this apply INTENDS to do to the account and the groups.
        # It is a reading of the host, and NOTHING is recorded yet: a record
        # written before the observations would claim an account this script may
        # never create — and `rollback` believes such a claim.
        plan = self._plan_account(account)
        updates, members = self._plan_memberships(account, plan.passwd_code)
        # The IDENTITY the declaration is calculated for: the uid the account
        # will have and the groups it will be in. Both are decided BEFORE the
        # host is observed, because a uid that is in no passwd database may
        # still own a directory — and the account is created WITH the uid, so
        # the calculation and the playbook talk about the same person.
        self._planned_uid = self._planned_agent_uid(account)
        # The gid is reserved ONLY when the private group is really created
        # below: a gid nobody will use is a number nobody asked for, and
        # reserving it would make this apply scan the ownership scope — and
        # refuse the host — over an identity that does not exist.
        self._planned_gid = (
            self._planned_agent_gid() if self._needs_own_group(account is None, updates) else None
        )
        self._planned_groups = self._planned_agent_groups(account, updates)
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
        # The DECLARATION is computed ONCE, BEFORE the first thing that touches
        # the host. The observations it needs are the host's own, so a host that
        # cannot be observed — a git metadata directory that cannot be read, a
        # mask that would grow over somebody else's entry — is refused while the
        # host is still untouched, instead of after the account, the groups and
        # the private directories are already in place. The same immutable
        # declaration is what both playbook phases are given.
        #
        # It is computed before the POOL preflight below too: the retirement
        # there closes the slot files, and a declaration computed after a
        # mutation would be a declaration about a host this run has already
        # changed.
        self._grants()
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
        # inspectable at all. It used to run AFTER the ownership records had
        # already been persisted, so a refused apply left a journal that
        # claimed an ownership the run never established — and "a refused host
        # is untouched" was not true of it. The order is the fix: everything
        # that can refuse comes first, and the journal is written afterwards.
        self._retire_surplus_slots()
        # The seam is the collaboration group, and it is documented as the
        # developer and the agent ONLY: a third member would receive the same
        # recursive write access to every authorized worktree. That is asked
        # here too, before the first record — a refusal after the records is a
        # refusal that left something behind. The plan asked it as well, when
        # the memberships were computed: one predicate, one message, two
        # places to ask it.
        self._refuse_foreign_members()
        # Sudo preflight before provisioning: adopted accounts are checked before
        # any write. Newly created accounts are checked after identity/group setup
        # but before granting worktree access.
        if account is not None:
            self.audit_sudo(preflight=True)
        self._snapshot_targets(agent_home_dir)
        # The SUDOERS RULE is checked BEFORE the baseline is recorded: the file
        # this apply installs can be refused (a symlink, a file somebody else
        # wrote, a rule that does not parse), and a refusal after the record
        # would leave a sticky "created" for an account this apply never made.
        # The check itself writes nothing but a temporary file, which it removes.
        sudoers_ownership = self._check_sudoers()
        # The BASELINE is recorded NOW: every reading has succeeded, and the
        # first mutation has not happened yet. A record written earlier would
        # claim an account this script may never create — and a later rollback
        # would delete an account somebody else made, because the claim is
        # STICKY.
        self._persist_plan(plan, members)
        # The POOL's ownership is recorded separately, and at the same moment:
        # the base directory and the pool directory have independent lifetimes,
        # and both are recorded before the playbook creates them.
        self._record_heavy_pool()
        self._install_sudoers(sudoers_ownership)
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
        if cfg.dry_run and account is None:
            # The uid and the primary group the account will have: both are
            # DECIDED here, and the plan says so, because they are what the
            # calculation was done for.
            print(
                f"note: {cfg.agent_user} will be created with uid {self._agent_uid()} "
                f"and the private group {cfg.agent_user}"
            )
        if cfg.dry_run:
            if account is None:
                # `setfacl` resolves the entry's NAME while it plans, so a host without
                # the account cannot be asked what the grant would be. The plan says it
                # in the shell form the reader can check, like the memberships above.
                for grant in self._grants():
                    recurse = "--recursive " if grant.recursive else ""
                    # `default:` is a PREFIX of the entry, not a field after the entity.
                    default = "default:" if grant.default else ""
                    entity = f"{default}{grant.etype}:{grant.entity}"
                    if grant.state == "absent":
                        # The denial of the shared store's `config` and `hooks`: printed
                        # too, because a plan that hides a removal is not the plan.
                        print(f"setfacl {recurse}-x {entity} {grant.path}")
                        continue
                    mask = " --no-mask" if grant.preserve_mask else ""
                    print(f"setfacl{mask} {recurse}--modify {entity}:{grant.permissions} {grant.path}")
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

    def _agent_uid(self) -> int | None:
        """The uid the agent has — or will have, when it is reserved already.

        The RESERVED uid is what the calculation is done for: the account is
        created with it, so a directory the agent will own is a directory this
        apply can see while the host is still untouched.
        """
        if self._planned_uid is not None:
            return self._planned_uid
        agent = self.accounts.passwd(self.cfg.agent_user)
        return agent.uid if agent is not None else None

    def _planned_agent_uid(self, account: PasswdEntry | None) -> int | None:
        """The uid the account WILL have, decided BEFORE the grants are calculated.

        A uid that is in no passwd database is NOT a uid nobody owns: the files
        of a deleted account keep its numbers, and the next account created
        takes them. So the number is not predicted — it is RESERVED here, and
        the playbook creates the account WITH it. The calculation and the
        account then talk about the same identity, and a directory the agent
        will own is caught by the preflight instead of discovered afterwards.
        """
        if account is not None:
            return account.uid
        used = self._taken_uids()
        stale_uids, _ = self._stale_owner_ids()
        candidate = FIRST_FREE_UID
        while candidate in used or candidate in stale_uids:
            candidate += 1
        return candidate

    def _taken_uids(self) -> set[int]:
        """The uids that are TAKEN, whoever owns them.

        Every account of the host owns its uid, and uid 0 is root's. A uid
        that is in no passwd database is a different question — the files
        answer that one, and `_stale_owner_ids` looks it up.
        """
        uids = {entry.uid for entry in self.accounts.all_passwd()}
        uids.add(0)
        return uids

    def _planned_agent_gid(self) -> int | None:
        """The gid the agent's OWN group will have.

        The private group is created BY NAME, and its gid is reserved here for
        the same reason the uid is: a gid that is in no group database may still
        own a directory, and a group that owns a directory opens it for every
        member - the agent included. So the number is reserved, the playbook
        creates the group WITH it, and the ACL reader resolves it to the
        group's name while the group does not exist yet.

        A gid is TAKEN when the group database names it, when it is the PRIMARY
        gid of an account — a passwd entry may name a gid no group record
        carries, and that number still owns the account's files — when it is
        root's group, or when the files in the scope say so.
        """
        existing = self.accounts.group(self.cfg.agent_user)
        if existing is not None:
            return existing.gid
        used = self._taken_gids()
        _, stale_gids = self._stale_owner_ids()
        candidate = FIRST_FREE_GID
        while candidate in used or candidate in stale_gids:
            candidate += 1
        return candidate

    def _ownership_roots(self) -> list[tuple[Path, int | None]]:
        """The paths whose OWNERSHIP the reservation has to know, and how deep.

        The scope is where the leftovers of a DELETED account are: the
        directory that holds the homes (a home directory whose owner is in no
        passwd database is the clearest sign of a deleted account) and the
        shared toolchain. The homes are read ONE level deep — a home directory
        says by itself who owns it, and a directory of a live account holds
        that account's own files — while the toolchain is read through.

        The root directory itself is never a scope: `/` holds no homes, and
        reading it would mean reading the whole filesystem.

        A scope that cannot be read is a REFUSAL, not an empty scope: a scan
        that skipped what it could not see is a scan that GUESSES, and the
        guess is an ownership the agent inherits.
        """
        cfg = self.cfg
        roots: list[tuple[Path, int | None]] = []
        # The directory that holds the homes: the developer's home lives there,
        # and so do the homes of the other accounts of the host — the leftovers
        # of a DELETED account among them.
        roots.append((Path(cfg.dev_home).parent, 1))
        roots.append((Path(cfg.shared_root), None))
        unique: list[tuple[Path, int | None]] = []
        for path, depth in roots:
            resolved = self._resolve_scope(path)
            if resolved is None:
                continue
            if resolved not in [known for known, _ in unique]:
                unique.append((resolved, depth))
        return unique

    def _resolve_scope(self, path: Path) -> Path | None:
        """The scope to read — or None when there is NOTHING there.

        Three answers have to stay apart, because they mean three different
        things to the reservation:

        * there is NO scope: the path is not there, so there is nothing to
          read and nothing to refuse;
        * there is no scope BY RULE: the filesystem root holds no homes, and
          reading it would mean reading the whole filesystem;
        * the scope cannot be READ: it is there, and this apply cannot see
          what it holds. That is a REFUSAL — a reservation made from a scope
          that was not read is the guess this code refuses to make.
        """
        try:
            resolved = path.resolve()
        except OSError as error:
            raise AgentAccountError(
                f"cannot resolve the ownership scope {path}: {error} — the uid/gid "
                "cannot be reserved safely; inspect the path, then run this again"
            ) from error
        if resolved.parent == resolved:
            # The filesystem root: no scope by rule.
            return None
        try:
            status = os.stat(resolved)
        except FileNotFoundError:
            # Nothing there: no scope, and nothing to refuse.
            return None
        except OSError as error:
            raise AgentAccountError(
                f"cannot read the ownership scope {resolved}: {error} — the uid/gid "
                "cannot be reserved safely; inspect the path, then run this again"
            ) from error
        if not stat.S_ISDIR(status.st_mode):
            raise AgentAccountError(
                f"the ownership scope {resolved} is not a directory — the uid/gid "
                "cannot be reserved safely; inspect the path, then run this again"
            )
        return resolved

    def _stale_owner_ids(self) -> tuple[frozenset[int], frozenset[int]]:
        """The uids and gids that own files but are in NO database.

        A deleted account keeps its numbers in the files it left behind, and
        the next account created takes them. The passwd and group databases
        do not say so - the FILES do. So the scope is read, and the numbers
        that own something without belonging to anybody are the ones the
        reservation has to skip.

        A scope too large to read is a REFUSAL: a reservation that cannot be
        verified is exactly the guess this code refuses to make. So is a scope
        that cannot be READ — `os.walk` skips a directory it may not list
        unless it is told otherwise, and a scan that silently skipped what it
        could not see would call a leftover number FREE. A scope that is GONE
        is neither of those: there is nothing there to own anything, so it is
        skipped — see `_scan_error`.

        The ROOT of a scope is part of the scope: a directory owned by a
        leftover number owns it just as much as the entries under it do, and
        the directory that holds the homes is a directory like any other.
        """
        if self._stale_owners is not None:
            return self._stale_owners
        known_uids = self._taken_uids()
        known_gids = self._taken_gids()
        owners: set[tuple[int, int]] = set()
        seen = 0
        for root, depth in self._ownership_roots():
            # The root inode itself: `os.walk` yields it as the first entry,
            # but the loop below only reads its CHILDREN.
            status = self._lstat_owner(root)
            seen += 1
            self._scan_limit(seen, root)
            if status is not None:
                owners.add((status.st_uid, status.st_gid))
            for level, (directory, subdirectories, files) in enumerate(
                os.walk(root, followlinks=False, onerror=self._scan_error)
            ):
                if depth is not None and level >= depth:
                    # One level deep is enough: the directory says who owns it.
                    subdirectories[:] = []
                    files[:] = []
                    continue
                for name in list(subdirectories) + list(files):
                    path = Path(directory) / name
                    status = self._lstat_owner(path)
                    seen += 1
                    self._scan_limit(seen, root)
                    if status is None:
                        continue
                    owners.add((status.st_uid, status.st_gid))
        # Only a COMPLETE scan is cached: a half-read scope must not be
        # remembered as the answer.
        self._stale_owners = (
            frozenset(uid for uid, _gid in owners if uid not in known_uids),
            frozenset(gid for _uid, gid in owners if gid not in known_gids),
        )
        return self._stale_owners

    def _lstat_owner(self, path: Path) -> os.stat_result | None:
        """The ownership of one path — or None when the entry vanished.

        A path that cannot be read is a REFUSAL: the scan has to know who owns
        what it read, and a path it could not read is a path it knows nothing
        about. A path that is GONE is not a failure: it vanished between the
        listing and the stat, and there is nothing left to own.
        """
        try:
            return path.lstat()
        except FileNotFoundError:
            return None
        except OSError as error:
            raise AgentAccountError(
                f"cannot read the ownership of {path}: {error} — the uid/gid "
                "cannot be reserved safely; inspect the path, then run this again"
            ) from error

    def _scan_limit(self, seen: int, root: Path) -> None:
        """The bound on the work the scan may do."""
        if seen > OWNERSHIP_SCAN_LIMIT:
            raise AgentAccountError(
                f"the ownership scope under {root} is too large to verify "
                f"({seen} paths) - the uid cannot be reserved safely; "
                "clean up the stale accounts or narrow the scope"
            )

    def _scan_error(self, error: OSError) -> None:
        """A directory of the scope could not be listed: the scan is incomplete.

        `os.walk` calls this for every error it meets while listing a
        directory — and skips the directory otherwise. A skipped directory may
        hold the files of a DELETED account, and a number that owns them is
        exactly the number this reservation must not hand out. So the scan
        ends in a refusal instead of in a guess.

        A directory that is GONE is a different answer, and it is the answer
        the rest of the scan already gives: there is nothing there to own
        anything, and the entry vanished between the listing and the read —
        exactly what `_lstat_owner` sees when a path disappears under it. So
        it is SKIPPED, like the vanished entries around it, and the scan goes
        on. A refusal is for a scope that is THERE and cannot be read.
        """
        if isinstance(error, FileNotFoundError):
            eprint(
                "note: the ownership scope "
                f"{error.filename or 'an entry'} vanished while it was read; "
                "there is nothing there to own anything, so it is skipped"
            )
            return
        raise AgentAccountError(
            f"cannot read the ownership scope: {error} — the uid/gid cannot be "
            "reserved safely; inspect the path, then run this again"
        ) from error

    def _taken_gids(self) -> set[int]:
        """The gids that are TAKEN, whoever owns them.

        The group database says which groups exist. The passwd database says
        something the group database may not: the PRIMARY gid of an account is
        in use even when no group record carries it — a passwd entry may name a
        gid the group database does not know, and that number still owns the
        account's files.

        gid 0 is root's group. It is never free, and saying so here keeps the
        property from depending on where the allocation starts.
        """
        gids = {group.gid for group in self.accounts.all_groups()}
        gids |= {entry.gid for entry in self.accounts.all_passwd()}
        gids.add(0)
        return gids

    def _planned_agent_groups(
        self, account: PasswdEntry | None, updates: list[dict[str, object]]
    ) -> list[str]:
        """The groups the agent WILL be in once this apply is done.

        The declaration is calculated for the identity this apply leaves behind,
        not the one it found: the playbook reconciles the agent's groups — the
        privileged ones go, the seam comes — and `check`, which runs afterwards,
        reads the identity that is left. Calculating for the OLD identity would
        declare grants `check` does not expect, and withhold the ones it does.

        The PRIMARY group counts too: `check` reads it as part of the agent's
        groups, and a directory owned by it opens the way for the agent. A NEW
        account is given the PRIVATE group — the one named after the user —
        and the playbook says so BY NAME, so the answer does not depend on the
        host's `USERGROUPS_ENAB` or on its default group. An account whose
        primary group is privileged is given the private group here too, and the
        playbook ensures that group exists before it moves the account onto it.
        """
        cfg = self.cfg
        primary = self.accounts.primary_group(cfg.agent_user) if account is not None else cfg.agent_user
        supplementary: set[str] = set()
        for update in updates:
            if update.get("name") != cfg.agent_user:
                continue
            if "primary_group" in update:
                primary = str(update["primary_group"])
            if "groups" in update:
                groups = {str(group) for group in update["groups"]}
                # `append: false` REPLACES the list, `append: true` adds to it.
                supplementary = groups if not update.get("append") else supplementary | groups
        return sorted({primary, *supplementary})

    def _declared_agent_groups(self) -> list[str]:
        """The groups the declaration is calculated for."""
        if self._planned_groups is not None:
            return list(self._planned_groups)
        return self._agent_groups()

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
        agent_groups = self._declared_agent_groups()
        try:
            status = os.stat(cfg.dev_home)
        except OSError:
            return
        mode = status.st_mode
        reason: str | None = None
        agent_uid = self._agent_uid()
        if agent_uid is not None and status.st_uid == agent_uid:
            reason = (
                f"is owned by {cfg.agent_user} (uid {agent_uid}), so the agent is its owner and "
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
        agent_uid = self._agent_uid()
        agent_groups = self._declared_agent_groups()
        problems: list[str] = []
        for path in cfg.shared_paths:
            try:
                status = os.stat(path)
            except OSError:
                continue
            mode = status.st_mode
            if agent_uid is not None and status.st_uid == agent_uid:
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
                agent_uid,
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
        """The name of the group with this gid — the gid itself when unknown.

        The RESERVED gid of the agent's own group is mapped to that group's
        name, exactly as the reserved uid is mapped to the agent's name: the
        group does not exist yet, but a directory owned by the gid the group
        WILL have is a directory the agent's group owns.
        """
        if self._planned_gid is not None and gid == self._planned_gid:
            return self.cfg.agent_user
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

    def _shared_grant_targets(self) -> list[Path]:
        """The shared resources this apply grants, as the paths their ACL lands on.

        The ACL lands on the REAL directory, so a symlink toolchain is named by its
        target. An optional resource that is not there grants nothing; a required one
        was refused before this point, so its absence never reaches the list.
        """
        optional = set(self.cfg.optional_toolchain_dirs)
        targets: list[Path] = []
        for directory in self.cfg.shared_dirs:
            if directory in optional and is_absent(directory):
                continue
            if not directory.is_dir():
                # A REQUIRED resource that is missing was refused before this point.
                continue
            target = self.cfg.grant_target(directory)
            if target not in targets:
                targets.append(target)
        return targets

    def _common_dir(self, root: Path) -> Path:
        """The common git directory of ONE root, resolved ONCE.

        Git reports it, and the facts below are read from the very store the
        declaration is written for: resolved twice, the two answers could be two
        different stores — a linked worktree's pointer moved in between — and the
        declaration would then name one while the facts came from the other.
        """
        cached = self._common_dirs.get(root)
        if cached is None:
            cached = self.git.common_dir(root)
            self._common_dirs[root] = cached
        return cached

    def _common_dir_map(self) -> dict[Path, Path]:
        """The common git directory of every authorized root."""
        return {root: self._common_dir(root) for root in self.cfg.roots}

    def _grant_facts(self, common_dirs: Mapping[Path, Path]) -> dict[str, PathFacts]:
        """The host observations the grant calculation asks about, keyed by path.

        Collected here — at the infrastructure boundary, before the first write — so
        the calculation itself stays a pure function of what it is given. A path that
        cannot be read is a REFUSAL, not an absence: the answer is surfaced, and the
        apply stops rather than grant on a guess.

        `common_dirs` is the map the calculation is given, so the facts come from
        the same git store the declaration names.
        """
        facts: dict[str, PathFacts] = {}

        def observe(path: Path) -> PathFacts | None:
            found = self._path_facts(path)
            if found is not None:
                facts[str(path)] = found
            return found

        for parent in self.cfg.toolchain_parents:
            observe(parent)
        for target in self._shared_grant_targets():
            observe(target)
        for root in self.cfg.roots:
            observe(root)
            common = common_dirs.get(root)
            if common is None:
                continue
            for writable in ("objects", "refs", "logs", "worktrees"):
                observe(common / writable)
            dot_git = root / ".git"
            if dot_git.is_file() and not dot_git.is_symlink():
                observe(dot_git)
            for denied in (common / "config", common / "hooks"):
                observe(denied)
        return facts

    def _path_facts(self, path: Path) -> PathFacts | None:
        """The ACL facts of one path, or None when it is not there.

        An ACL that cannot be read is not an absence: it raises, and the caller
        surfaces it rather than granting on a guess.

        A stat that cannot be taken is the same refusal, for the same reason: a
        path that exists but cannot be inspected — a parent that denies traversal,
        a permission error the kernel will not pass — is not an absence the caller
        may read as one, or a required intermediate would be silently skipped and
        the traverse grant owed for it never written.
        """
        try:
            status = path.stat()
        except FileNotFoundError:
            # A path that is not there is an absence; the callers weigh optional
            # paths against it. Any other failure to read is a refusal.
            return None
        except OSError as error:
            raise AgentAccountError(
                f"{path}: it cannot be inspected ({error}), so whether it is there can not be told"
            ) from error
        return PathFacts(
            path=str(path),
            uid=status.st_uid,
            gid=status.st_gid,
            mode=status.st_mode,
            group_name=self._group_name(status.st_gid),
            entries=tuple(self._acl_entries(path, "whether the agent can write it")),
        )

    def _grants(self) -> tuple[AclGrant, ...]:
        """The declaration, with the two host questions this verb can answer.

        `common_dirs` is resolved for every authorized root ONCE: the calculation
        needs what git reports and must not run git itself.

        The declaration is computed ONCE and kept: the removals below are the
        difference between what the last apply wrote and what this one writes,
        and the journal is updated with the result — so the second call has to
        see the same list, not a recomputed one. It is kept as it was computed:
        an immutable collection cannot be re-ordered on the way out.

        It is computed BEFORE the first mutation — `apply` asks for it while the
        host is still untouched — and both playbook phases are given this same
        answer.
        """
        if self._grant_list is None:
            self._grant_list = self._compute_grants()
        return self._grant_list

    def _compute_grants(self) -> tuple[AclGrant, ...]:
        """What this apply writes, and what it takes back.

        A resource the operator drops from the configuration must not keep the
        agent's entry: the entry IS the way the agent reaches it, so a resource
        nobody authorizes any more would still be reachable — the agent keeps
        capabilities the configuration no longer declares. The journal says what
        the last apply wrote, and the difference is written FIRST: a tree
        removal takes the entry off the tree's root as well, and a grant written
        afterwards puts back what the configuration still declares.

        The host questions the calculation asks — does a mask already cover, does
        the host open the way — are answered from facts collected here, before the
        first write, and a question that could not be answered stops the apply
        instead of letting it grant on a guess.
        """
        current = calculate_grants(
            self.cfg,
            common_dirs=self._common_dir_map(),
            toolchain_parents=tuple(self.cfg.toolchain_parents),
            shared=self._shared_grant_targets(),
            facts=self._grant_facts(self._common_dir_map()),
            agent_uid=self._agent_uid(),
            agent_groups=self._declared_agent_groups(),
            missing_required=self.cfg.missing_required,
        )
        revoked = [
            grant
            for grant in revoked_grants(self._granted_before(), current)
            # A path that is not there has nothing to revoke, and Ansible would
            # fail the whole task on a path that does not exist.
            if Path(grant.path).exists()
        ]
        for grant in revoked:
            print(
                f"revoking a grant this tool wrote earlier: "
                f"{'default:' if grant.default else ''}{grant.etype}:{grant.entity} "
                f"on {grant.path}"
            )
        return (*revoked, *current)

    @property
    def state(self) -> State:
        """The current journal state (read-only view for callers/tests)."""
        return self.journal.state

    def _granted_before(self) -> list[AclGrant]:
        """The entries the last apply wrote, as the journal kept them."""
        return [
            AclGrant(
                path=record.path,
                entity=record.entity,
                etype=record.etype,
                recursive=record.recursive,
                default=record.default,
                state="present",
            )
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
                    path=grant.path,
                    entity=grant.entity,
                    etype=grant.etype,
                    recursive=grant.recursive,
                    default=grant.default,
                )
                for grant in self._grants()
                if grant.state != "absent"
            ]
        )

    def _traversable(self, path: Path) -> bool:
        """Whether the agent already walks through this directory on the host's own.

        The answer decides whether a traverse grant of ours is written there at
        all: where the host opens the way by itself, an entry of ours would be a
        second and persistent way in — and it would outlive the operator closing
        that directory again.
        """
        groups = self._declared_agent_groups()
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
        return traverses_without_ours(facts, self._agent_uid(), groups)

    def _plan_account(self, account: PasswdEntry | None) -> AccountPlan:
        """Everything about the ACCOUNT that must be known before it is written.

        Nothing is recorded here: this is the plan, and the plan becomes a
        record only once every reading of the host has succeeded.
        """
        cfg = self.cfg
        ownership: list[tuple[str, str]] = []
        if account is None:
            ownership.append(("user", "created"))
            # The group is INDEPENDENT of the account: a host may carry the collaboration group
            # and no `agent`. Recording it as created without asking made rollback
            # delete a group this script never made.
            ownership.append(("group", "created" if self.accounts.group(cfg.agent_group) is None else "adopted"))
            # The PRIVATE group — the one named after the user — is created by the
            # playbook, and it is recorded like any other adoption, BEFORE the
            # account that will own it.
            ownership.append(("own-group", "created" if self.accounts.group(cfg.agent_user) is None else "adopted"))
            return AccountPlan(tuple(ownership), None, ())

        print(
            f"account exists: {account.name} (uid {account.uid}, home {account.home}, shell {account.shell})"
            " — adopted, not created by this script"
        )
        ownership.append(("user", "adopted"))
        ownership.append(("group", "created" if self.accounts.group(cfg.agent_group) is None else "adopted"))
        ownership.append(("own-group", "adopted" if self.accounts.group(cfg.agent_user) else "created"))
        if account.shell.endswith(("/nologin", "/false")):
            raise AgentAccountError(f"{cfg.agent_user} has no shell ({account.shell}); an agent cannot run in it")

        # A locked password is the invariant, and a NEW account has to be locked to
        # get it; an existing one may not. The state before the lock is
        # recorded, because a lock is not undone by symmetry either. An unreadable
        # or unknown state refuses here: this is the record rollback restores from,
        # and a guessed baseline would unlock an account that was never locked.
        passwd_code = parse_password_status(
            self.runner.capture("passwd", "--status", cfg.agent_user), cfg.agent_user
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
            removed.append(RemovedGroup(group=group, gid=entry.gid if entry else None, primary=held_as_primary))
        return AccountPlan(tuple(ownership), passwd_code, tuple(removed))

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

    def _plan_memberships(
        self, account: PasswdEntry | None, passwd_code: str | None
    ) -> tuple[list[dict[str, object]], tuple[tuple[str, str, bool], ...]]:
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
        # The membership BASELINE: what was true before this apply changed it. A
        # rollback that deleted a membership this script did not add would remove
        # the developer from a group they chose.
        members = tuple(
            (subject, cfg.agent_group, in_group(self.accounts, cfg.agent_group, subject))
            for subject in subjects
        )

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
                # created may not have one of its own. The playbook ensures it —
                # by name, before the account is moved onto it.
                updates.append({"name": cfg.agent_user, "primary_group": cfg.agent_user})
            # BOTH usable states are locked, and `NP` is the one that used to slip
            # through: "no password" is not "locked", it is one `nullok` line in the
            # PAM stack away from a login. `L` is left untouched — re-locking is a
            # no-op, and scheduling it would make the journal's baseline look like
            # something `apply` wrote when it did not.
            # The password state is the one `_plan_account` OBSERVED — it is not
            # asked again: two reads of the same question can disagree, and the
            # journal and the plan have to describe the same host.
            if passwd_code in LOCKABLE_PASSWORD_STATES:
                updates.append({"name": cfg.agent_user, "password_lock": True})
        return updates, members

    def _persist_plan(
        self, plan: AccountPlan, members: tuple[tuple[str, str, bool], ...]
    ) -> None:
        """The baseline, recorded NOW — after every reading, before the first write.

        The record is what `rollback` acts on, and it is STICKY: a "created" that
        was written for an account this script never created makes a later
        rollback delete somebody else's account. So it is written when the plan
        is about to be REALISED, and not one moment earlier.
        """
        for key, how in plan.ownership:
            self.journal.owned(key, how)
        if plan.passwd_code is not None:
            self.journal.passwd(plan.passwd_code)
        for removed in plan.removed:
            self.journal.removed_group(removed.group, removed.gid, removed.primary)
        for subject, group, is_member in members:
            self.journal.observe_member(subject, group, is_member)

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
            for target in (root, self._common_dir(root)):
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

    def _check_sudoers(self) -> str | None:
        """Everything that can REFUSE the sudoers rule, asked BEFORE the record.

        The rule is checked here, while the journal still holds nothing: a
        refusal after the baseline was recorded would leave a sticky "created"
        for an account this apply never created — and `rollback` believes the
        record. The check writes nothing but a temporary file, which it
        removes again.

        It answers the same question the install does — is the target ours to
        replace, and does the rule parse — and returns how the file is to be
        recorded: `adopted` when it already holds exactly this rule,
        `created` when it is not there at all, and None when there is nothing
        to record (a dry run).

        The record itself is written by `_install_sudoers`, and only once the
        file is in place: a claim on a file that never landed is a claim
        `rollback` would act on.
        """
        path, rule = self.cfg.sudoers_path, self.cfg.sudoers_rule
        if self.cfg.dry_run:
            return None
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
            ownership = "adopted"
        else:
            ownership = "created"
        # The rule has to PARSE before it lands where sudo reads it. The check
        # runs on a temporary copy in the target's own directory, so the
        # question is asked about the very bytes that would be installed — and
        # the copy is gone before this method returns.
        fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(rule + "\n")
            if self.runner.capture("visudo", "--check", "--file", str(tmp)).rc != 0:
                raise AgentAccountError(f"{path} does not parse")
        finally:
            with contextlib.suppress(OSError):
                tmp.unlink()
        return ownership

    def _install_sudoers(self, ownership: str | None) -> None:
        """One rule: the DEVELOPER may re-execute /usr/bin/env AS the agent.

        The account being sandboxed is the one that must hold no sudo right of its
        own. A file this script does not own is never replaced, and the new one is
        validated BEFORE it lands where sudo reads it.

        This one resource is NOT declared in the playbook: `template` would replace
        the target without asking who wrote it, and the path is shared.

        The refusals were already asked by `_check_sudoers`, before the
        baseline was recorded, and the bytes installed here are the very bytes
        that were validated: the same rule, written the same way. So the
        installation has no refusal of its own left, and the ownership is
        recorded only AFTER the file is in place — a claim on a file that never
        landed is a claim `rollback` would act on.

        The file and the claim are ONE operation: when the claim cannot be
        persisted, the installation is taken back, so the host and the record
        always agree about the file. See `_claim_the_installed_file`.
        """
        path, rule = self.cfg.sudoers_path, self.cfg.sudoers_rule
        if self.cfg.dry_run:
            self.runner.plan(f"printf '%s\\n' {shlex.quote(rule)} > {shlex.quote(str(path))}")
            return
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
        renamed = False
        # A copy of the descriptor is kept open from the very beginning, so the
        # identity of the file this apply created is always readable — even
        # when the write itself fails — and no name can point the answer at
        # another file. It is closed in the `finally` below.
        keep = os.dup(fd)
        try:
            os.fchmod(fd, 0o440)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(rule + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            # The identity of the file this apply wrote, read from the DESCRIPTOR
            # it wrote it through: the device and the inode of that very object.
            # A name can be pointed at another file at any moment, a descriptor
            # cannot, so this pair is what the file this apply is about to
            # install IS — and what a later take-back measures it against.
            written = self._identity_of_fd(keep)
            if written is None:
                raise AgentAccountError(
                    f"the file {tmp} was written to could not be identified — run this again"
                )
            # The NAME of that file could have been taken by somebody else
            # while it was being written. Only a file that IS the one this
            # apply wrote is allowed to land where sudo reads it, so the name
            # is checked against the descriptor before the file is moved into
            # place.
            if self._identity_of_entry(tmp) != written:
                raise AgentAccountError(
                    f"{tmp} is not the file this apply wrote — it was taken over "
                    "while it was being written; the file was not installed, "
                    "look at it before running this again"
                )
            # Nothing about the EXISTING file has been touched until here: the rule
            # was validated by `_check_sudoers`, so the replacement cannot leave sudo
            # without a working rule.
            os.replace(tmp, path)
            renamed = True
            # The file that LANDED is checked against the descriptor it was
            # written through. The NAME of the temporary file could have been
            # taken between the check above and the rename, and then the rename
            # installs somebody else's file where sudo reads it. Only the file
            # this apply wrote may stay there: anything else is moved OUT of
            # the include directory — it is not this script's to remove — and
            # the operator is told where it went.
            if self._identity_of_entry(path) != written:
                raise self._refuse_a_file_that_is_not_ours(
                    path, "it was taken over while it was being installed"
                )
            # The file IS installed. The claim is a fact NOW, and it is written
            # before the directory is synced: a crash — or a failing fsync —
            # between the two leaves the file and the claim consistent, and no
            # installed file that the journal does not know about.
            if ownership is not None:
                self._claim_the_installed_file(path, rule, ownership, keep)
            # The rename is durable only once the DIRECTORY entry is, too.
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except BaseException:
            # Only the file this call created; never a path we merely guessed.
            # After the rename there is no temporary file left to remove: the
            # file is installed, and the journal says so. And the name is only
            # removed when it still holds the file this apply created: a name
            # that was taken over is somebody else's file. The identity comes
            # from the descriptor, so this holds even when the write itself is
            # what failed.
            if not renamed:
                ours = self._identity_of_fd(keep)
                if ours is not None and self._identity_of_entry(tmp) == ours:
                    with contextlib.suppress(OSError):
                        tmp.unlink()
            raise
        finally:
            with contextlib.suppress(OSError):
                os.close(keep)

    def _identity_of_fd(self, fd: int) -> tuple[int, int] | None:
        """The device and the inode an open descriptor refers to.

        The pair says WHICH file this is, not what it looks like: two files can
        hold the same bytes and still be two different files, and only the
        first one is ours to remove. It is read from the descriptor, so no name
        can point the answer at another file.
        """
        try:
            status = os.fstat(fd)
        except OSError:
            return None
        return (status.st_dev, status.st_ino)

    def _identity_of_entry(self, path: Path) -> tuple[int, int] | None:
        """The device and the inode a NAME points at — or None.

        The name is looked at WITHOUT following a symlink: a link is inspected
        as itself, never as whatever it points at. This is what a NAME is worth
        — a hint, checked against a descriptor before anything is acted on.
        """
        try:
            status = os.stat(path, follow_symlinks=False)
        except OSError:
            return None
        return (status.st_dev, status.st_ino)

    def _pin_the_entry(self, path: Path) -> tuple[int, tuple[int, int]] | None:
        """Hold the file a NAME points at, and say WHICH file it is.

        A NAME is a promise about a file, and the promise can be broken at any
        moment: the name can be pointed at another file, and the number of the
        file it pointed at before can be handed to that other file. A
        comparison of two names can therefore compare two files that are not
        the same file at all.

        A DESCRIPTOR cannot be pointed at another file. And while it is open,
        the inode it refers to is ALIVE — the kernel cannot hand its number to
        another file — so the pair read from it is about ONE file for as long
        as it is held. Two identities compared while the first is pinned are
        two files, not two numbers that may happen to coincide.

        The entry is opened WITHOUT following a symlink: a link is taken as
        itself, never as whatever it points at. `O_PATH` opens it without
        reading it, so the file itself is not touched — only its identity is
        read. The caller closes the descriptor.
        """
        try:
            descriptor = os.open(path, getattr(os, "O_PATH", 0) | os.O_NOFOLLOW)
        except OSError:
            return None
        identity = self._identity_of_fd(descriptor)
        if identity is None:
            with contextlib.suppress(OSError):
                os.close(descriptor)
            return None
        return descriptor, identity

    def _identity_of_the_file_that_landed(self, path: Path) -> tuple[int, int] | None:
        """The identity of the file that LANDED — read from a descriptor.

        The name is looked up, the file is opened, and the answer comes from
        the descriptor. A name that was taken over in the meantime points at
        another file, and this reads the OTHER one: the answer is about the
        file that is really there, not about the number a name is worth.
        """
        pinned = self._pin_the_entry(path)
        if pinned is None:
            return None
        descriptor, identity = pinned
        with contextlib.suppress(OSError):
            os.close(descriptor)
        return identity

    def _claim_the_installed_file(
        self,
        path: Path,
        rule: str,
        ownership: str,
        keep: int,
    ) -> None:
        """The claim of a file that IS installed — or the installation is undone.

        The file and the claim have to agree. A file nobody owns is a file a
        `rollback` keeps, and a claim on a file that is not there is a claim
        `rollback` would act on. The claim is written AFTER the rename — a
        claim on a file that never landed is worse than no claim — so the two
        can only disagree for one reason: the record itself could not be
        persisted.

        Then the operation is UNDONE, and the two agree again:

        * this apply CREATED the file — it was not there a moment ago — so the
          file is taken back and the host is what it was;
        * this apply ADOPTED the file — it was already there, with exactly
          these bytes — so there is nothing to take back: the file holds what
          it held, and the next apply records it as adopted, which is what
          `rollback` does with an adopted file anyway.

        Either way there is never an installed file the journal knows nothing
        about.

        `keep` is the descriptor this apply wrote the rule through. It is what
        the take-back measures the file against: a descriptor cannot be
        pointed at another file, so the answer to "is this still our file?"
        does not depend on a name.

        The claim itself is checked on both sides. Before it is written, the
        file at the path is compared with the descriptor — the claim says
        "the file at this path is this script's", and it must not say that
        about somebody else's file. And after it is written, the same
        comparison is made again: a claim that has become untrue is taken
        back, because a claim `rollback` believes is worse than no claim.
        """
        installed = self._identity_of_fd(keep)
        if installed is None or self._identity_of_entry(path) != installed:
            raise self._refuse_a_file_that_is_not_ours(
                path, "it was taken over while the claim for it was being written"
            )
        previous = self.journal.state.owned.get("sudoers")
        try:
            self.journal.owned("sudoers", ownership)
        except BaseException as error:
            if ownership == "created":
                removed, problem = self._take_the_installed_file_back(path, rule, keep)
                if not removed or problem:
                    raise AgentAccountError(
                        f"the sudoers rule was installed at {path} but its ownership "
                        f"could not be recorded ({error}); {problem or 'the file was not removed'} "
                        "— inspect the file, then run this again"
                    ) from error
            raise
        # The claim is written, and it says that the file at this path is
        # this script's. It has to STILL be true: a claim that is not true is
        # worse than no claim, because `rollback` believes it. So it is taken
        # back — and the file that took the place is moved out of the
        # directory where sudo reads the rule.
        if self._identity_of_entry(path) != installed:
            try:
                self.journal.unowned("sudoers", previous)
            except BaseException as error:
                raise AgentAccountError(
                    f"{path} was taken over after the claim for it was written, and the "
                    f"claim could not be taken back ({error}) — remove {path} by hand, "
                    "then run this again"
                ) from error
            raise self._refuse_a_file_that_is_not_ours(
                path, "it was taken over after the claim for it was written"
            )

    def _take_the_installed_file_back(
        self, path: Path, rule: str, keep: int
    ) -> tuple[bool, str]:
        """Move the installed file somewhere private, check THAT it is ours, and only then remove it.

        WHAT this apply installed is decided by the DESCRIPTOR it wrote the
        rule through (`keep`), not by any name: the device and the inode are
        read from that descriptor, so nothing that happens to the name of the
        file can change the answer.

        The file is moved into a PRIVATE directory — mode 0700, a name of its
        own, in the directory the rule lives in, so the move stays on one
        filesystem — and everything that happens to the file afterwards happens
        THROUGH that directory's descriptor: the move, the opening, the check
        and the removal. Whoever can only write in the directory the rule
        lives in cannot substitute anything in the private place.

        What is checked is the object that was OPENED: it is identified by
        the descriptor it was opened with, not by a separate look at its name,
        so there is no window between "looking at the name" and "opening the
        name". The content is read from that same descriptor.

        Before the removal the name is checked once more: the file is removed
        only while the name still points at the very object that was opened
        and read. If it does not, the file is left alone and the operator is
        told. After the removal the removal is PROVEN, by the link count of
        the descriptor that was read: the file this apply installed has no
        name left.

        A file that is not this apply's is put back where it was, under a link
        of its own name, so it cannot overwrite a file that appeared there in
        the meantime.

        Returns whether the file this apply installed is gone, and what is
        left of it in words.
        """
        installed = self._identity_of_fd(keep)
        if installed is None:
            return False, (
                f"the identity of the file this apply installed could not be read "
                f"— remove {path} by hand"
            )
        try:
            # A private place of our own: nobody but the owner of this
            # directory can put anything in it. Its name carries a dot, so
            # sudo ignores it in an include directory.
            place, directory, identity, held = self._make_a_private_place(path.parent)
        except AgentAccountError as error:
            return False, f"{error} — remove {path} by hand"
        removed = False
        problem = ""
        try:
            removed, problem = self._take_the_file_out_of_the_private_place(
                path, rule, directory, place, installed
            )
        finally:
            # The place is removed BY NAME, and only while the name is ours.
            cleanup = self._remove_the_private_place(place, directory, identity)
            with contextlib.suppress(OSError):
                os.close(directory)
            # The place is held until it is gone: while it is held, the number
            # of the directory this apply made cannot be handed to another
            # directory.
            with contextlib.suppress(OSError):
                os.close(held)
        if cleanup:
            problem = f"{problem}; {cleanup}" if problem else cleanup
        # The move, the removal and the removal of the private place all change
        # the directory the rule lives in, so that directory is synced.
        sync = self._sync_the_directory(path.parent)
        if sync:
            problem = f"{problem}; {sync}" if problem else sync
        return removed, problem

    def _make_a_private_place(self, parent: Path) -> tuple[Path, int, tuple[int, int], int]:
        """A private directory of this apply's own — opened and identified, or refused.

        The place is where a file that is not this apply's is moved to, so it
        has to be a directory nobody else can put anything into. It is made
        with a name the kernel just created, and it is a directory of mode
        0700 owned by this script's own user: a directory that is not that is
        refused outright, and nothing is moved into it.

        The directory is HELD right away, by a descriptor, and it stays held
        until the place is removed. A held inode is alive: the kernel cannot
        hand its number to another directory, so a directory that takes the
        name has a number of its own, and every comparison of identities from
        here on is a comparison of TWO FILES and not of two numbers that may
        happen to coincide.

        The name is read again after the place is held, and once more after
        the place is opened: a name that was taken over in between is caught,
        and the private place is then not used at all. A place that was taken
        over BEFORE it could be held is caught by the checks that follow: the
        place has to be a private directory of this script's own — mode 0700,
        its own owner, empty — and a directory of somebody else is not.

        Everything that happens in the place afterwards happens THROUGH the
        descriptor that opened it.

        A REFUSAL never removes the place by its name. A name can be taken
        over, and a removal by the name would then destroy the directory that
        took it — somebody else's directory, with somebody else's files in
        it. The kernel has no "remove this directory only if it is this one",
        so a place whose identity could not be established is LEFT where it
        is, for the operator, and every refusal closes what it opened.
        """
        try:
            place = Path(
                tempfile.mkdtemp(prefix=".agent-isolation-taken-back.", dir=str(parent))
            )
        except OSError as error:
            raise AgentAccountError(
                f"no private place to move a file aside could be made ({error})"
            ) from error
        # The place is HELD: the descriptor keeps the inode alive, so the
        # number of this directory cannot be handed to another directory.
        pinned = self._pin_the_entry(place)
        if pinned is None:
            # The place cannot be identified, so it cannot be removed BY NAME:
            # without an identity there is no way to tell our directory from
            # the one that took its name, and a removal that might destroy
            # somebody else's directory is not made. The place is LEFT where
            # it is, for the operator.
            raise AgentAccountError(
                f"the private place {place} cannot be identified — it was left where it "
                "is; look for it by hand"
            )
        held, identity = pinned
        directory: int | None = None
        try:
            try:
                directory = os.open(place, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except OSError as error:
                raise AgentAccountError(
                    f"the private place {place} cannot be opened ({error}) — it was left "
                    "where it is; look for it by hand"
                ) from error
            opened = self._identity_of_fd(directory)
            if opened is None:
                # The identity of the opened place cannot be read: that is not
                # the same as a takeover, and the refusal says what is known.
                raise AgentAccountError(
                    f"the private place {place} cannot be identified while it is being "
                    "opened — nothing was moved into it; look for it by hand"
                )
            if opened != identity:
                raise AgentAccountError(
                    f"the private place {place} was taken over while it was being opened — "
                    "nothing was moved into it; look for it by hand"
                )
            # The name is looked at once more. The place is HELD, so the number of
            # the directory this apply made cannot be handed to another directory:
            # a directory that took the name in the meantime has a number of its
            # own, and the comparison decides. A name that cannot be READ is not
            # the same as a name that holds something else, and the refusal says
            # which of the two it is.
            try:
                current = os.stat(place, follow_symlinks=False)
            except OSError as error:
                raise AgentAccountError(
                    f"the private place {place} cannot be identified after it was opened "
                    f"({error}) — nothing was moved into it; look for it by hand"
                ) from error
            if (current.st_dev, current.st_ino) != identity:
                raise AgentAccountError(
                    f"the private place {place} was taken over after it was opened — "
                    "nothing was moved into it; look for it by hand"
                )
            try:
                status = os.fstat(directory)
            except OSError as error:
                raise AgentAccountError(
                    f"the private place {place} cannot be checked ({error}) — it was left "
                    "where it is; look for it by hand"
                ) from error
            if status.st_mode & 0o777 != 0o700 or status.st_uid != os.geteuid():
                raise AgentAccountError(
                    f"the private place {place} is not a private directory of this script's "
                    f"own (mode {oct(status.st_mode & 0o777)}, owner {status.st_uid}) — "
                    "nothing was moved into it"
                )
            try:
                entries = os.listdir(directory)
            except OSError as error:
                raise AgentAccountError(
                    f"the private place {place} cannot be listed ({error}) — it was left "
                    "where it is; look for it by hand"
                ) from error
            if entries:
                raise AgentAccountError(
                    f"the private place {place} was not empty when it was opened — "
                    "nothing was moved into it"
                )
        except BaseException:
            # Every refusal closes what it opened: a descriptor left open is a
            # descriptor that leaks, and the place that was opened is not used
            # by anybody afterwards.
            if directory is not None:
                with contextlib.suppress(OSError):
                    os.close(directory)
            with contextlib.suppress(OSError):
                os.close(held)
            raise
        # The place stays HELD until it is removed: the number of this
        # directory cannot be handed to another directory while it lives, so
        # every later comparison of identities decides.
        return place, directory, identity, held

    def _remove_the_private_place(
        self, place: Path, directory: int, identity: tuple[int, int]
    ) -> str:
        """The private place is removed by the name that STILL HOLDS IT.

        A name on its own is not enough: the name can be taken over while the
        directory itself is renamed away, and then the name holds somebody
        else's directory. So the place is looked up by its OWN identity — the
        parent is scanned for the entry that still holds the directory this
        apply opened — and that entry, and only that entry, is removed. A name
        that holds somebody else's directory is left alone, and so is a name
        our directory was moved away from.

        A place that still holds a file is left for the operator — that file
        is theirs. The removal is then PROVEN by the descriptor: a directory
        that was removed has no name left, so the link count of the descriptor
        drops to zero.

        The LAST look at the name and the removal itself are two steps, and
        that gap cannot be closed: there is no "remove this directory only if
        it is this one" in the kernel. Only an actor who can put entries into
        the directory the rule lives in can use that gap — root, for a rule
        in /etc/sudoers.d — and such an actor can write any rule there
        anyway.
        """
        try:
            entries = os.listdir(directory)
        except OSError as error:
            return f"the private place {place} cannot be listed ({error})"
        if entries:
            return (
                f"the private place {place} still holds {', '.join(sorted(entries))} — "
                "it was not removed"
            )
        target, problem = self._where_the_private_place_is(place, identity)
        if problem:
            return problem
        if target is not None:
            # The name that still holds our directory, looked at once more,
            # right before it is removed.
            try:
                current = os.stat(target, follow_symlinks=False)
            except OSError as error:
                return f"the private place {target} cannot be checked ({error})"
            if (current.st_dev, current.st_ino) != identity:
                return f"the private place {target} was taken over — it was not removed"
            try:
                os.rmdir(target)
            except OSError as error:
                return f"the private place {target} cannot be removed ({error})"
            try:
                left = os.fstat(directory).st_nlink
            except OSError as error:
                return (
                    f"the private place {target} was removed but cannot be checked ({error})"
                )
            if left != 0:
                return (
                    f"the private place {target} that was removed was not the one this apply "
                    "made — look at it before running this again"
                )
        else:
            # Our directory is not in the parent under any name. If it is
            # gone altogether, there is nothing of ours left to remove; if it
            # is alive, it was moved away and only the operator can find it.
            try:
                left = os.fstat(directory).st_nlink
            except OSError as error:
                return f"the private place {place} cannot be checked ({error})"
            if left != 0:
                return (
                    f"the private place {place} was moved away — it was not removed; "
                    "look for it by hand"
                )
        if os.path.lexists(place):
            return (
                f"the private place {place} was taken over — it was not removed; "
                "look at it by hand"
            )
        return ""

    def _where_the_private_place_is(
        self, place: Path, identity: tuple[int, int]
    ) -> tuple[Path | None, str]:
        """The entry in the parent that STILL HOLDS the private place.

        The parent is scanned and every entry is looked at by its own
        identity, so a name that was taken over — the name our directory was
        renamed away from — is never mistaken for the directory itself.
        """
        parent = place.parent
        try:
            names = os.listdir(parent)
        except OSError as error:
            return None, f"the private place {place} cannot be looked for ({error})"
        for name in names:
            entry = parent / name
            try:
                status = os.stat(entry, follow_symlinks=False)
            except OSError:
                continue
            if (status.st_dev, status.st_ino) == identity:
                return entry, ""
        return None, ""

    def _refuse_a_file_that_is_not_ours(self, path: Path, why: str) -> AgentAccountError:
        """The refusal for a file at the rule's path that is NOT this apply's.

        The file is moved out of the directory where sudo reads the rule, if
        that can be done safely — it is never removed, it is not this
        script's to remove. When it cannot be moved aside, the refusal says
        so as an UNRESOLVED state: a file nobody validated is still where
        sudo reads it, and only the operator can end that.
        """
        moved, where = self._park_a_file_that_is_not_ours(path)
        if moved:
            return AgentAccountError(
                f"{path} does not hold the file this apply wrote — {why}; the rule was "
                f"not installed; {where}"
            )
        return AgentAccountError(
            f"{path} does not hold the file this apply wrote — {why}; the rule was not "
            f"installed; UNRESOLVED: {where}"
        )

    def _park_a_file_that_is_not_ours(self, path: Path) -> tuple[bool, str]:
        """Move a file that is not this apply's OUT of the place sudo reads.

        It is moved into a private directory of this apply's making, where it
        stays: it is not this script's to remove. When that private place
        cannot be made — or cannot be used — the file is given a NAME of its
        own in the same directory instead: a name with a dot in it, which sudo
        ignores in an include directory. The file itself is never removed
        either way.

        Returns whether the file is out of the place where sudo reads the
        rule, and what was done about it.
        """
        try:
            place, directory, identity, held = self._make_a_private_place(path.parent)
        except AgentAccountError as error:
            return self._move_the_file_out_of_the_way(path, str(error))
        except OSError as error:
            # A failure of the filesystem is a REFUSAL, not a crash: the file
            # that is not this apply's is still moved out of the place where
            # sudo reads it, by a name of its own.
            return self._move_the_file_out_of_the_way(
                path, f"no private place could be made ({error})"
            )
        problem = ""
        try:
            os.rename(path, "entry", dst_dir_fd=directory)
        except OSError as error:
            problem = f"it cannot be moved into a private place ({error})"
        finally:
            cleanup = self._remove_the_private_place(place, directory, identity)
            with contextlib.suppress(OSError):
                os.close(directory)
            with contextlib.suppress(OSError):
                os.close(held)
        if problem:
            moved, where = self._move_the_file_out_of_the_way(path, problem)
            if cleanup:
                return moved, f"{where}; {cleanup}"
            return moved, where
        sync = self._sync_the_directory(path.parent)
        where = (
            "the file that is not this script's was moved out of the include directory; "
            f"it is at {place / 'entry'} — remove it by hand"
        )
        if sync:
            where = f"{where}; {sync}"
        return True, where

    def _move_the_file_out_of_the_way(self, path: Path, why: str) -> tuple[bool, str]:
        """Give a file that is not this apply's a name of its own, in place.

        A private place may not be available; a NAME will do. The name
        carries a dot, so sudo ignores it in an include directory. The file
        is MOVED, not removed: a move cannot destroy a file, and the move
        lands on a name that is free, so nothing of somebody else's is ever
        overwritten by it.

        Returns whether the file is out of the place where sudo reads the
        rule, and what was done about it.
        """
        moved, where = self._give_the_file_a_name_of_its_own(path, why)
        if moved:
            return True, (
                "the file that is not this script's was moved out of the include "
                f"directory — {where} ({why})"
            )
        return False, (
            "a file that is not this script's is not confirmed to be out of the place "
            f"where sudo reads it ({path}) — {where}; remove it by hand before running "
            "this again"
        )

    def _give_the_file_a_name_of_its_own(self, path: Path, why: str) -> tuple[bool, str]:
        """Give a file that is not this apply's a name of its own, in place.

        A private place may not be available; a NAME will do. The name
        carries a dot, so sudo ignores it in an include directory.

        The file is MOVED, never removed: a move cannot destroy a file. The
        move is the kernel's `renameat2` with `RENAME_NOREPLACE`, so it lands
        on a name that is FREE: a name somebody else took in the meantime is
        never replaced, and this script's own placeholder is not needed at
        all — there is nothing of somebody else's that the move could
        overwrite.

        What is moved is looked at before and after the move, and BOTH
        identities have to be readable and equal for the move to count:

        * a file whose identity cannot be read is NOT moved — a file that
          cannot be identified is not this script's to move;
        * a file whose identity cannot be read AFTER the move is left where
          it landed, and the refusal says the state is unresolved;
        * a file that took the name in the meantime is not destroyed either:
          it goes back where it was, and the move is refused.

        The identity BEFORE the move is read from a DESCRIPTOR, not from a
        name: the file is pinned while the move is made, so its inode is
        alive and its number cannot be handed to the file that took its
        place. The identity AFTER the move is read from a descriptor too, so
        the two answers are about two files and not about two numbers that
        may happen to coincide.

        Returns whether the file is out of the place where sudo reads the
        rule, and what was done about it.
        """
        for attempt in range(8):
            candidate = path.parent / f".{path.name}.not-ours-{os.getpid()}-{attempt}"
            if self._identity_of_entry(path) is None:
                # A file that cannot be identified is not this script's to
                # move: moving it would be moving somebody else's file
                # without knowing which file that is.
                return False, (
                    f"it cannot be identified, so it was not moved — look at {path} by hand"
                )
            pinned = self._pin_the_entry(path)
            if pinned is None:
                # The file cannot be HELD, so it cannot be pinned: the
                # identity of the file that is moved could not be held
                # against the file that took its place.
                return False, (
                    f"it cannot be held, so it was not moved — look at {path} by hand"
                )
            descriptor, expected = pinned
            try:
                try:
                    _rename_without_replacing(path, candidate)
                except FileExistsError:
                    # Somebody else has that name: it is left alone, untouched,
                    # and the next name is tried.
                    continue
                except OSError as error:
                    return False, f"it cannot be given a name of its own ({error})"
                landed = self._identity_of_the_file_that_landed(candidate)
                if landed is None:
                    # The file IS moved, but what landed cannot be identified.
                    # The destination is kept as it is — nothing is removed —
                    # and the refusal says the state is unresolved.
                    return False, (
                        f"it was moved to {candidate}, but the file there cannot be identified "
                        f"— look at {candidate} by hand"
                    )
                if landed != expected:
                    # A file took the name while the move was made. It is not
                    # destroyed: it goes back where it was, and the move is
                    # refused.
                    try:
                        _rename_without_replacing(candidate, path)
                    except FileExistsError:
                        return False, (
                            f"a file that is not this script's took the name {path} while it "
                            f"was being moved; it is now at {candidate} — look at both by hand"
                        )
                    except OSError as error:
                        return False, (
                            f"a file that is not this script's took the name {path} while it "
                            f"was being moved; it is now at {candidate} and cannot be put "
                            f"back ({error}) — look at both by hand"
                        )
                    return False, (
                        f"a file that is not this script's took the name {path} while it was "
                        "being moved — nothing was moved; look at it by hand"
                    )
                return True, f"it is now called {candidate}"
            finally:
                with contextlib.suppress(OSError):
                    os.close(descriptor)
        return False, f"it cannot be given a name of its own ({why})"


    def _take_the_file_out_of_the_private_place(
        self,
        path: Path,
        rule: str,
        directory: int,
        quarantine: Path,
        installed: tuple[int, int],
    ) -> tuple[bool, str]:
        """The move, the check and the removal — all through the private directory.

        Every step names the file INSIDE the private place, with the private
        place's own descriptor, so no name outside it is ever acted on.
        """
        try:
            os.rename(path, "entry", dst_dir_fd=directory)
        except FileNotFoundError:
            # Already gone: there is nothing to take back.
            return True, ""
        except OSError as error:
            return False, f"{path} cannot be moved aside ({error}) — remove it by hand"
        try:
            opened = os.open("entry", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        except OSError as error:
            # A link cannot even be opened without following it, and a file
            # this apply installed is a plain file.
            return self._put_the_unexpected_entry_back(
                path,
                directory,
                quarantine,
                f"it cannot be opened as the file this apply installed ({error})",
            )
        try:
            moved = self._identity_of_fd(opened)
            if moved is None:
                return self._put_the_unexpected_entry_back(
                    path, directory, quarantine, "it cannot be identified"
                )
            if moved != installed:
                # Not the file this apply installed: it goes back where it was,
                # under a link of its own name, so it cannot overwrite a file
                # that appeared there in the meantime.
                return self._put_the_unexpected_entry_back(
                    path,
                    directory,
                    quarantine,
                    f"it is another file (device {moved[0]}, inode {moved[1]}), not the one this apply installed",
                )
            content = self._read_from_descriptor(opened)
            if content.strip() != rule:
                # Our own inode, but the bytes are not ours: it was changed
                # under us. It is not removed either — the tool does not know
                # what the file is now.
                return self._put_the_unexpected_entry_back(
                    path, directory, quarantine, "its content is not the rule this apply wrote"
                )
            # The last look at the NAME: the file is removed only while the
            # name still points at the very object that was opened and read.
            # This is the check that closes the window between the read and
            # the removal: whatever happened to the name in between, the
            # name is looked at AGAIN, and only a name that still holds the
            # file this apply wrote is removed.
            try:
                current = os.stat("entry", dir_fd=directory, follow_symlinks=False)
            except OSError as error:
                return False, (
                    f"the file this apply installed is at {quarantine / 'entry'} and cannot be "
                    f"checked ({error}) — remove it by hand"
                )
            if (current.st_dev, current.st_ino) != installed:
                return self._put_the_unexpected_entry_back(
                    path,
                    directory,
                    quarantine,
                    "it was replaced while it was being checked",
                )
            # The DESCRIPTOR says how many names the file that was read has.
            # The name was just checked, so it has at least this one; more than
            # one means it also has a name somewhere else, and then the entry
            # in this private place is not provably the only name of the file
            # that was read, so it is not removed. It stays HERE, where sudo
            # does not read it, and the operator is told where it is.
            try:
                links = os.fstat(opened).st_nlink
            except OSError as error:
                return False, (
                    f"the file this apply installed is at {quarantine / 'entry'} and cannot be "
                    f"checked ({error}) — remove it by hand"
                )
            if links > 1:
                # It has a name somewhere else: the entry in this private
                # place is not provably the only name of the file that was
                # read, so it is not removed. It stays HERE, where sudo does
                # not read it, and the operator is told where it is.
                return False, (
                    f"the file this apply installed is at {quarantine / 'entry'} and has "
                    f"{links} names, so it cannot be told apart from another copy of it — "
                    "remove it by hand"
                )
            try:
                os.unlink("entry", dir_fd=directory)
            except OSError as error:
                return False, (
                    f"the file this apply installed is at {quarantine / 'entry'} and cannot be removed "
                    f"({error}) — remove it by hand"
                )
            # The removal is PROVEN, not assumed: the descriptor that was
            # read has no name left, and it had exactly one before. If it
            # still has a name, the name that was removed was not its own.
            # What could still be substituted here is the name INSIDE this
            # private place — and the place is a directory of mode 0700 that
            # this apply made, so nobody but its owner can write in it.
            try:
                left = os.fstat(opened).st_nlink
            except OSError as error:
                return False, (
                    f"the entry that was removed in {quarantine} cannot be checked ({error}) — "
                    "look at it before running this again"
                )
            if left != 0:
                return False, (
                    f"the entry that was removed in {quarantine} was not the file this apply "
                    f"installed — the file this apply installed is not at "
                    f"{quarantine / 'entry'} any more — look at it before running this again"
                )
            with contextlib.suppress(OSError):
                os.fsync(directory)
        finally:
            with contextlib.suppress(OSError):
                os.close(opened)
        return True, ""

    def _put_the_unexpected_entry_back(
        self, path: Path, directory: int, quarantine: Path, why: str
    ) -> tuple[bool, str]:
        """An entry that is not this apply's goes back where it was — or is kept.

        The link is made WITHOUT following a symlink, so a link that was
        substituted is put back as a link, not as the file it points at. A
        path that was taken in the meantime is never overwritten: the entry
        stays in the private place and the operator is told where it is.
        """
        try:
            os.link("entry", path, src_dir_fd=directory, follow_symlinks=False)
        except FileExistsError:
            return False, (
                f"the file at {path} is not this script's ({why}), and {path} was taken by "
                f"somebody else while it was moved aside; the file is at {quarantine / 'entry'} "
                "— move it back by hand"
            )
        except (OSError, NotImplementedError) as error:
            return False, (
                f"the file at {path} is not this script's ({why}) and cannot be put back "
                f"({error}); it is at {quarantine / 'entry'} — move it back by hand"
            )
        with contextlib.suppress(OSError):
            os.unlink("entry", dir_fd=directory)
        return False, (
            f"the file at {path} is not this script's ({why}); it was put back where it was "
            "— look at it before running this again"
        )

    def _read_from_descriptor(self, fd: int) -> str:
        """Read a file through the descriptor that was opened for it.

        The content comes from the object the descriptor refers to, so it is
        the content of that object and of nothing else.
        """
        blocks = []
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            blocks.append(block)
        return b"".join(blocks).decode("utf-8", errors="replace")

    def _sync_the_directory(self, directory: Path) -> str:
        """Make a directory entry durable — or say that it could not be.

        A removal that is not synced can come back after a crash, so this is
        not a formality: the caller has to be able to tell the operator that
        the host is not yet in the state the tool believes it is.
        """
        try:
            fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as error:
            return f"the directory {directory} cannot be synced ({error}) — the change may not survive a crash"
        return ""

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
        variables = {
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
            "agent_acl_grants": list(playbook_grants(self._grants())) if include_acl_grants else [],
            # The PRIVATE group — the primary group of a new account, and the
            # group an adopted account is moved onto when its primary group is
            # privileged. It is declared BY NAME, so the primary group does not
            # depend on the host's own account-creation policy.
            "agent_create_own_group": self._needs_own_group(created, updates),
            "agent_own_group_exists": self.accounts.group(cfg.agent_user) is not None,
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
        if variables["agent_create_own_group"]:
            # The gid the private group is CREATED with. It is reserved here for
            # the same reason the uid is: a gid that is in no group database may
            # still own a directory, and the group that owns a directory opens
            # it for every member — the agent included.
            variables["agent_gid"] = self._planned_gid
        if created:
            # The uid a NEW account is created with. It is RESERVED before the
            # grants are calculated, so the calculation and the account are the
            # same identity — and it is only sent when an account is created:
            # an adopted account keeps the uid it has.
            variables["agent_uid"] = self._agent_uid()
        return variables

    def _needs_own_group(self, created: bool, updates: list[dict[str, object]]) -> bool:
        """Does the private group have to be CREATED for this apply?

        A new account needs it — it is the account's primary group. An adopted
        account needs it only when its primary group is being changed onto it,
        because `usermod` refuses a group that does not exist.
        """
        if self.accounts.group(self.cfg.agent_user) is not None:
            return False
        if created:
            return True
        return any("primary_group" in update for update in updates)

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
