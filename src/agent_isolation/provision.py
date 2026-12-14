"""`apply`: the account, its ACLs, and the journal that records what it made.

Every refusal and every journal write happens BEFORE the playbook runs, so a
refused host is untouched and a rollback has a record to work from. The playbook
owns the declared system state; this owns the decisions Ansible cannot make —
which resources may be removed, what the ACLs were, and who wrote the sudoers file.

THE RECOVERY CONTRACT. An apply is NOT atomic: it is ten mutating stages, and
a failure after any of them leaves the earlier ones applied. What every stage
changes, what the journal says after it, what a failure leaves behind, and
what a retry does are written down ONCE — in `docs/recovery.md`. That file is
the contract this module implements, and the battery in
`tests/test_recovery.py` pins it down: one test per stage, and a test that
says the two lists are the same list.

A PENDING claim is not a claim: `rollback` confirms it against the host before
it acts on it, so a resource this apply made is undone and a resource somebody
else made is kept. And `rollback` is NOT a universal undo: it undoes what the
journal records, and only that.
"""

from __future__ import annotations

import os
import shlex
import stat
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Literal, NamedTuple

from . import claims, heavy, systemd
from .accounts import (
    LOCKABLE_PASSWORD_STATES,
    PRIVILEGED_GROUPS,
    AccountUpdate,
    PasswdEntry,
    SystemAccounts,
    agent_home,
    foreign_members,
    in_group,
    parse_password_status,
    parse_sudo_rules,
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
from .config import PRIVATE_DIR_NAMES, SUDO_COMMAND, Config, is_absent, is_inside_home, require_storable
from .errors import SELF_NAME, AgentAccountError, eprint
from .git import Git
from .heavy import (
    BASE_MODE,
    POOL_MODE,
    Retirement,
    base_dir,
    declared_budget,
    declared_dirs,
    declared_slot_files,
    effective_slots,
    entries_that_are_not_slots,
    pool_dir,
    publish_directory,
    surplus_slots,
    sweep_unpublished,
)
from .runner import Runner
from .state import GrantRecord, Journal, RemovedGroup, State, StateStore
from .sudoers import SudoersCheck, SudoersPromoter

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


#: The ONE vocabulary the preflight speaks about the host: the entry is not
#: there ("absent"), it is there and it was read ("verified"), or it is there
#: and could NOT be read — so nothing about it may be assumed ("unverifiable").
Status = Literal["absent", "verified", "unverifiable"]


class Preflight(NamedTuple):
    """What this apply decided BEFORE it changed anything.

    The host is read once, in the preflight, and the answers are kept here:
    the identity the calculation was done for, the memberships the playbook
    applies, the ownership the journal records and the sudoers rule that is
    about to be installed. Every refusal that could be known is raised BEFORE
    this value exists — a refusal after it would leave the host touched.

    Every field that reports the PRESENCE of a fact about the host speaks
    the one status vocabulary: "absent" (the entry is not there), "verified"
    (it is there and it was read) and "unverifiable" (it is there, but it
    could not be read, so nothing about it may be assumed). The LINGERING is
    a state, not a presence, and keeps its own "yes"/"no"/"unknown". The
    SUDOERS rule is the one field that carries more than a status: its check
    says what is at the path AND how the file is to be recorded, so the dry
    run's "nothing to record" is a field of a value and not a fourth meaning
    of a string.
    """

    #: The home the agent gets, and the account as it was BEFORE this apply.
    agent_home: str
    account: PasswdEntry | None
    #: Whether the collaboration group is already there.
    group_status: Status
    #: Whether the shared pool's BASE and its POOL were absent before this
    #: apply — the two ownership units have independent lifetimes, and the
    #: claim is about the moment BEFORE the playbook created them.
    heavy_status: tuple[Status, Status]
    #: The home did NOT exist before this apply: the playbook creates it,
    #: and the rollback may take it back ON ITS OWN when the account it
    #: belongs to stays. A home that was already there is not this tool's to
    #: take away, and this field is how the journal says so.
    home_created: bool
    #: The account plan and the memberships, as decided in the preflight.
    plan: AccountPlan
    updates: tuple[AccountUpdate, ...]
    members: tuple[tuple[str, str, bool], ...]
    #: The LINGERING the account had before this apply: "yes", "no", or
    #: "unknown" — a state that could not be read. It is read in the preflight,
    #: because it is a fact about the host as it was, and the journal records
    #: it before the first mutation.
    linger: str
    #: The SUDOERS rule: what the check found at the path, and how it is to
    #: be recorded. A dry run records nothing, and says so — its ownership
    #: is None, which is not one of the three statuses of a host fact.
    sudoers: SudoersCheck


def account_ownership(
    created: bool, group_status: Status, own_group_status: Status
) -> tuple[tuple[str, str], ...]:
    """The (key, how) pairs the journal records for the account and its groups.

    Pure: the facts are read once, in the preflight, and the answer is the same
    whether the account is new or adopted. The group is INDEPENDENT of the
    account: a host may carry the collaboration group and no `agent`, and
    recording it as created without asking would make rollback delete a group
    this script never made.

    Only an ABSENT group is this tool's to create: a group that is there, or
    a group nobody could look at, is not a group this script may claim.
    """
    return (
        ("user", "created" if created else "adopted"),
        ("group", "adopted" if group_status != "absent" else "created"),
        ("own-group", "adopted" if own_group_status != "absent" else "created"),
    )


def needs_own_group(
    own_group_status: Status, created: bool, updates: tuple[AccountUpdate, ...]
) -> bool:
    """Does the private group have to be CREATED for this apply?

    A new account needs it — it is the account's primary group. An adopted
    account needs it only when its primary group is being changed onto it,
    because `usermod` refuses a group that does not exist.

    Pure: the facts are the group's status, whether the account is new, and
    the membership updates — no host, no account database.
    """
    if own_group_status != "absent":
        return False
    return created or any(update.primary_group is not None for update in updates)


def missing_toolchain_refusal(missing: Sequence[Path], shared_root: Path) -> str | None:
    """The refusal for a REQUIRED shared path that is not there — or None.

    Pure: the facts are the paths that are missing and the root they have to
    live under. A missing one is an error, not a skipped line: the host asked
    for a toolchain the agent needs, and a silent skip left a provisioned-looking
    host whose agent could not run its toolchain.
    """
    if not missing:
        return None
    return (
        "required shared path is missing: "
        + ", ".join(str(directory) for directory in missing)
        + f" — a toolchain the agent needs has to live under {shared_root} "
        "(move it there, or bind-mount it there), not in the developer's home"
    )


def optional_toolchain_refusal(directory: Path, is_directory: bool) -> str | None:
    """The refusal for an optional shared path that is there and is NOT a
    directory — or None.

    Pure: the fact is what the path is. An optional resource may be ABSENT; it
    may not be something else, and skipping it silently would hide the
    mistake. A DANGLING symlink is such a mistake too: the link is there, the
    toolchain behind it is not.
    """
    if is_directory:
        return None
    return f"optional shared path is not a directory: {directory} — a toolchain has to be a directory"


def _entry_status(path: Path) -> Status:
    """What is known about this path AS AN ENTRY.

    `lstat`, not `stat` and not `Path.exists()`: a symlink is an entry that
    IS THERE — it is only its target that is somewhere else — and
    `Path.exists()` follows the link, so a link with no target behind it
    would be reported as absent and then adopted as ours.

    An entry that cannot be inspected is NOT absent: it is there, and
    something about it is not for us to decide — so the answer is
    "unverifiable", and nothing about it may be assumed.
    """
    try:
        os.lstat(path)
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unverifiable"
    return "verified"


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
        wait_for_manager: Callable[[int], bool] | None = None,
        linger_state: Callable[[str], str] | None = None,
    ):
        self.cfg = cfg
        self.runner = runner
        self.accounts = accounts
        self.git = git
        self.ansible = ansible
        self.store = store
        #: Whether the agent's own user manager really accepts a scope. It is
        #: a seam, like the runner and the accounts: the answer comes from
        #: systemd on a host, and from the host a test builds in a test.
        self.wait_for_manager = wait_for_manager or (
            lambda uid: systemd.wait_for_manager(self.cfg.agent_user, uid, self.runner)
        )
        #: Whether the account lingers — the SEPARATE question, and the one
        #: the manager's answer does not answer: a manager that is running
        #: because a session of the agent's happens to be open stops with it.
        self.linger_state = linger_state or systemd.linger_state
        self.journal = Journal(store, store.load())
        #: Whether the journal was there BEFORE this run. A run that records
        #: nothing must not leave a journal behind — a refused host is
        #: untouched, and an empty state file is a change of the host.
        self._journal_existed = store.exists()
        #: The sudoers rule and the protocol that promotes it. The coordinator
        #: keeps the ORDER — check before the record, install after it — and the
        #: protocol keeps the guarantees: see `agent_isolation.sudoers`.
        self.sudoers = SudoersPromoter(
            cfg.sudoers_path, cfg.sudoers_rule, runner, self.journal, dry_run=cfg.dry_run
        )
        #: The admission lock the pool's own maintenance takes while the
        #: playbook retires the slot files the budget no longer covers.
        self._retirement: Retirement | None = None
        #: The slot files THIS run closed — and only those. A record of an
        #: earlier apply is that apply's recovery record, and a run must not
        #: take it back.
        self._retired: list[str] = []
        #: The identity of the heavy directories THIS run created: the proof
        #: that tells our pool from a pool somebody else made at the same path.
        self._heavy_identity: dict[str, str] = {}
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
        # The gid the COLLABORATION group will have AFTER this apply. See
        # `_reserved_group_gid`.
        self._planned_group_gid: int | None = None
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
        except BaseException as error:
            try:
                failures = self._release_surplus_slots()
            except BaseException as cleanup:
                # THE CLEANUP DOES NOT REPLACE THE FAILURE. The failure of
                # the run is the one the operator has to see, and it carries
                # the traceback that says where it happened -- so a cleanup
                # that failed is said with it, as the CAUSE of the answer
                # that goes out, and not in its place. The journal was kept,
                # so the mode can still be put back.
                raise AgentAccountError(
                    "the apply failed, and the cleanup did not finish: "
                    f"{cleanup} — the journal was kept, so the mode can still be put back"
                ) from error
            if failures:
                # The cleanup did not finish, and the run that failed says
                # so — with the failure that caused it still as the CAUSE,
                # so nothing is lost by saying it twice.
                raise AgentAccountError(
                    "the apply failed, and the cleanup did not finish: "
                    + "; ".join(f"{path} {reason}" for path, reason in failures)
                    + " — the journal was kept, so the mode can still be put back"
                ) from error
            self._forget_the_empty_journal()
            raise
        failures = self._release_surplus_slots()
        if failures:
            raise AgentAccountError(
                "the cleanup did not finish: "
                + "; ".join(f"{path} {reason}" for path, reason in failures)
                + " — the journal was kept, so the mode can still be put back"
            )
        self._forget_the_empty_journal()

    def _apply(self) -> None:
        """The ORDER of the run, and nothing else.

        The preflight decides and refuses → the snapshots and the baseline are
        written → the sudoers rule is installed → the claims about what this
        apply is about to create are written → the playbook runs its two
        phases → the claims about what it found are recorded → the grants are
        recorded → the host is verified.
        """
        cfg = self.cfg
        # THE PINS THAT NO RECORD NAMES ARE SWEPT FIRST. A pin holds a
        # closed file's inode alive, and a record is what names it: a pin
        # whose record is gone proves nothing, and it holds an inode for
        # nothing. The pins the journal DOES name are kept.
        claims.sweep_pins(
            claims.pin_dir(cfg.state_dir),
            {slot.marker for slot in self.journal.state.retired if slot.marker},
        )
        preflight = self._preflight()
        account = preflight.account
        updates = preflight.updates
        agent_home_dir = preflight.agent_home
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
        #
        # It is also the FIRST WRITE of the run — it closes the slot files —
        # so every refusal the preflight knows was asked before the host was
        # touched.
        self._retire_surplus_slots()
        # The SNAPSHOTS come first: they are the state the mutations below
        # overwrite, and a rollback without them cannot put anything back.
        self._snapshot_targets(agent_home_dir)
        # The BASELINE is recorded NOW: every reading has succeeded, and the
        # first mutation has not happened yet. It holds FACTS about the host
        # as it was — the password state, the privileged groups taken back,
        # the memberships observed — and no claim about ownership: a claim
        # about a resource that does not exist yet is a claim `rollback`
        # believes, and it would delete an account this script never made.
        self._persist_plan(preflight.plan, preflight.members, preflight.linger, preflight.home_created)
        self.sudoers.install(preflight.sudoers)
        if cfg.dry_run and preflight.group_status == "absent":
            # Ansible cannot declare this in check mode (it validates the group on
            # an existing account, and the group task above only "would create" it),
            # so the plan says it here. Still one code path: the playbook performs
            # exactly these memberships.
            for update in updates:
                if update.groups is None:
                    continue
                state = " --append" if update.append else ""
                print(f"usermod{state} --groups {','.join(update.groups)} {update.name}")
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
        systemd.require_no_running_agent(cfg, self.accounts)
        # The heavy directories are created HERE, and not by the playbook: the
        # IDENTITY of what this tool created is the proof that tells our pool
        # from a pool somebody else made at the same path — and a playbook
        # cannot say WHICH object it made.
        self._create_the_heavy_dirs(preflight.heavy_status)
        # The claims about the resources this apply is about to CREATE are
        # written BEFORE the playbook — they are INTENTS, and they are what
        # a kill cannot take with it: the account would be on the host and
        # the journal would know nothing about it, and the rollback that
        # follows would have nothing to undo.
        self._record_pending_claims(preflight.plan)
        try:
            self.ansible.run(
                self._variables(agent_home_dir, account, updates, include_acl_grants=False),
                check=False,
            )
        except BaseException as error:
            # The playbook failed. A pending claim about a resource that is not
            # on the host is taken back — there is nothing to undo, and a claim
            # about a resource that does not exist is a claim `rollback` would
            # believe. A pending claim about a resource that IS there stays:
            # the playbook made it, and the rollback has to know.
            #
            # The settlement is a WRITE of the journal, and a write can fail:
            # a full disk, a read-only state directory. That failure must NOT
            # replace the failure the playbook failed with — the playbook's
            # error is what the operator has to see, and it carries the
            # traceback that says where it happened. So the settlement is
            # ISOLATED, and its failure is told as a NOTE on the error that
            # goes out.
            try:
                self._settle_the_pending_claims()
            except Exception as settlement_error:
                self._the_journal_write_failed(error, settlement_error)
            raise
        # The claims about the resources this apply FOUND are written HERE —
        # after the playbook. A resource that was there BEFORE this apply
        # cannot be ours, and a claim about it cannot be wrong. The claims
        # about the resources the playbook CREATED are written here too: they
        # are facts now, and the pending claims they came from are dropped.
        self._record_ownership(preflight.plan)
        self._record_heavy_pool(preflight.heavy_status)
        self._drop_the_pending_claims()
        # The surplus slots the playbook removed are gone: there is nothing to
        # put the mode back on, and a record that names a file that is not
        # there is a record about nothing.
        self._forget_the_removed_slots()
        if account is None:
            # Newly created account: verify effective sudo permissions after
            # identity/group setup and before granting worktree access.
            self.audit_sudo(preflight=True, account_expected=True)
        # The ACLs are OURS to put back from HERE on: the phase below writes
        # them, and a phase that fails half way leaves them changed. The
        # OBLIGATION is recorded BEFORE the phase starts — a snapshot on its
        # own is not one, and a rollback that restored the snapshot of an
        # apply that never wrote an ACL would take an administrator's change
        # away.
        self.journal.require_restore(list(self.journal.state.targets))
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
        # The host is READY only when the agent's own manager answers: the
        # launcher refuses to run without one, so an apply that ended without
        # it would report a host that cannot work. The wait is HERE, at the
        # END: the manager starts asynchronously, and a check that runs right
        # after the apply would meet a host that is not ready yet.
        self._require_the_agent_manager()
        roots = " ".join(shlex.quote(str(r)) for r in cfg.roots)
        print(f"=== done; verify with: {SELF_NAME} check {roots} ===")

    def _preflight(self) -> Preflight:
        """Everything this apply DECIDES before it changes anything.

        The host is READ here, and only here: the identity the calculation is
        done for, the memberships the playbook applies, the ownership the
        journal records and the sudoers rule that is about to be installed.
        Every refusal that could be known is raised HERE, while the host is
        still untouched — nothing in this method leaves a change behind.
        """
        cfg = self.cfg
        agent_home_dir = agent_home(cfg, self.accounts)
        # Asked before the first write: `apply` chmods this path and installs the
        # agent's private state in it.
        require_own_home(cfg, self.accounts, agent_home_dir)
        # The home as a FACT about the host BEFORE this apply: the playbook
        # creates it, so a home that was not there is this tool's — and a
        # rollback may take it back on its own. A home that WAS there belongs
        # to somebody else, and nothing may take it away.
        home_created = not os.path.exists(agent_home_dir)
        print(f"=== agent account: {cfg.agent_user} (group {cfg.agent_group}) for {cfg.dev_name} ===")

        account = self.accounts.passwd(cfg.agent_user)
        # A REQUIRED shared resource that is not there is a refusal, and it happens
        # BEFORE the first write: the host asked for a toolchain the agent needs,
        # and skipping it silently left a provisioned-looking host whose agent
        # could not run its toolchain.
        refusal = missing_toolchain_refusal(cfg.missing_required, cfg.shared_root)
        if refusal:
            raise AgentAccountError(refusal)
        for directory in cfg.optional_toolchain_dirs:
            if is_absent(directory):
                print(f"note: optional shared path is absent, as declared: {directory}")
                continue
            # Present, but NOT a directory: a malformed declaration. An
            # optional resource may be ABSENT; it may not be something else,
            # and skipping it silently would hide the mistake. A DANGLING
            # symlink is such a mistake too: the link is there, the
            # toolchain behind it is not, and `Path.exists()` follows the
            # link — so absence is asked about the entry, not the target.
            refusal = optional_toolchain_refusal(directory, directory.is_dir())
            if refusal:
                raise AgentAccountError(refusal)
        # The GROUPS are asked ONCE: the ownership the journal records and the
        # decision about the private group are both made from these facts, and
        # a second read could disagree with the first.
        group_status, own_group_status = self._group_facts()
        # The PLAN: what this apply INTENDS to do to the account and the groups.
        # It is a reading of the host, and NOTHING is recorded yet: a record
        # written before the observations would claim an account this script may
        # never create — and `rollback` believes such a claim.
        plan = self._plan_account(account, group_status, own_group_status)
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
            self._planned_agent_gid() if needs_own_group(own_group_status, account is None, updates) else None
        )
        # The COLLABORATION group gets a reserved gid for the same reason:
        # it is a group that owns directories, and a group that owns a
        # directory opens it for every member — the agent included. Without
        # a number of its own, its ownership could not be PROVED, and a
        # claim that cannot be proven is a claim nobody may act on.
        self._planned_group_gid = self._reserved_group_gid() if group_status == "absent" else None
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
        # It is computed before the POOL preflight too: the retirement closes
        # the slot files, and a declaration computed after that write would be
        # a declaration about a host this run has already changed.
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
        # host was NOT untouched. The second check, the one before the
        # playbook, is kept, because the preflight and the playbook are
        # minutes apart.
        systemd.require_no_running_agent(cfg, self.accounts)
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
        # The SUDOERS RULE is checked BEFORE anything is written: the file
        # this apply installs can be refused (a symlink, a file somebody else
        # wrote, a rule that does not parse), and a refusal after the record
        # would leave a sticky "created" for an account this apply never made.
        # The check itself writes nothing but a temporary file, which it removes.
        sudoers = self.sudoers.check()
        # The POOL's two ownership units are read BEFORE the playbook creates
        # them: the claim is about the moment before, and the pool that is
        # there after the playbook ran would look like a pool somebody else
        # made.
        heavy_status = (
            _entry_status(base_dir(cfg)),
            _entry_status(pool_dir(cfg)),
        )
        return Preflight(
            agent_home=agent_home_dir,
            account=account,
            group_status=group_status,
            heavy_status=heavy_status,
            plan=plan,
            updates=updates,
            members=members,
            home_created=home_created,
            linger=self._linger_baseline(account),
            sudoers=sudoers,
        )

    def _linger_baseline(self, account: PasswdEntry | None) -> str:
        """The lingering the account had BEFORE this apply.

        An account this tool CREATES had no manager of its own, so it had no
        lingering to begin with: the baseline is "no". For an ADOPTED account
        the marker systemd keeps is the answer — and a marker that could not
        be READ is "unknown", never "no": a rollback that believed an
        unreadable state would turn off a manager it did not start.
        """
        if account is None or self.journal.state.owns("user"):
            return "no"
        return systemd.linger_state(self.cfg.agent_user)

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

    def _reserved_group_gid(self) -> int:
        """The gid the COLLABORATION group will be created with.

        The same reservation the private group gets, and the same reason: a
        gid that is in no group database may still own a directory. The
        private group's own reservation is not free either — the two groups
        are created in the same run, and two groups with one gid are one
        gid.
        """
        used = self._taken_gids()
        if self._planned_gid is not None:
            used.add(self._planned_gid)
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
            return os.lstat(path)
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
        self, account: PasswdEntry | None, updates: tuple[AccountUpdate, ...]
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
            if update.name != cfg.agent_user:
                continue
            if update.primary_group is not None:
                primary = update.primary_group
            if update.groups is not None:
                groups = set(update.groups)
                # `append: false` REPLACES the list, `append: true` adds to it.
                supplementary = groups if not update.append else supplementary | groups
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

    def _group_facts(self) -> tuple[Status, Status]:
        """Whether the collaboration group and the agent's OWN group are there.

        Read ONCE, in the preflight: the ownership the journal records and the
        decision about the private group are both made from these facts, and
        two reads of the same question can disagree.

        The group database answers "there is one" or "there is none", and it
        never guesses: a database it cannot read raises, and the apply stops
        there instead of claiming a group it did not see.
        """
        return (
            "verified" if self.accounts.group(self.cfg.agent_group) is not None else "absent",
            "verified" if self.accounts.group(self.cfg.agent_user) is not None else "absent",
        )

    def _plan_account(
        self,
        account: PasswdEntry | None,
        group_status: Status,
        own_group_status: Status,
    ) -> AccountPlan:
        """Everything about the ACCOUNT that must be known before it is written.

        Nothing is recorded here: this is the plan, and the plan becomes a
        record only once every reading of the host has succeeded.

        The ownership is DECIDED by `account_ownership`, over facts the
        preflight read: the account is new or not, and the two groups are
        there or not.
        """
        cfg = self.cfg
        ownership = account_ownership(account is None, group_status, own_group_status)
        if account is None:
            return AccountPlan(ownership, None, ())

        print(
            f"account exists: {account.name} (uid {account.uid}, home {account.home}, shell {account.shell})"
            " — adopted, not created by this script"
        )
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
        return AccountPlan(ownership, passwd_code, tuple(removed))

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
        # The retirement names the files it is ABOUT to close BEFORE it
        # closes them: the journal is written from inside the retirement,
        # through a descriptor that is open, so it names the file that is
        # about to be closed — and the identity that file carries — and not
        # whatever the path may point at by then. A slot that is closed and
        # not recorded is a slot nobody can explain.
        self._retirement = Retirement(
            paths,
            on_intent=self._record_the_intent,
            on_cancelled=self._forget_the_intent,
            pins=claims.pin_dir(cfg.state_dir),
        )
        try:
            self._retirement.close()
        except BaseException as error:
            # The retirement puts the modes back when it gives up, so nothing
            # was changed — and the record is taken back with it. Only the
            # record THIS run wrote, and only the one whose mode really went
            # back: a slot whose mode could NOT be put back keeps its record,
            # because the file is still closed to new participants and the
            # journal is what explains that.
            try:
                self._forget_the_restored_slots(self._retirement.failures)
            except Exception as settlement_error:
                self._the_journal_write_failed(error, settlement_error)
            raise

    def _record_the_intent(
        self,
        path: Path,
        mode: int,
        identity: tuple[int, int],
        pool_identity: tuple[int, int] | None = None,
        marker: str | None = None,
    ) -> None:
        """The slot file this run is ABOUT to close, and the mode it has now.

        It is called BEFORE the file is closed — a slot that is closed and
        not recorded is a slot nobody can explain — and while the file is
        still open, so the journal names the file that is about to be closed
        and not whatever the path may point at by then.

        It names it by its IDENTITY: the mode goes back onto that file, and
        not onto whatever the path may point at by then. And it names the POOL
        it was closed in by its identity too: a rollback that finds a
        directory where the pool was has to PROVE that it is the same
        directory, and not a directory that took the pool's place.

        The mode is the one the slot has BEFORE this tool closes it, and the
        FIRST one wins: a later apply that finds the file already closed must
        not record the closed mode as the original one. So the answer says
        whether the record was NEW, and only a NEW record is one this run
        wrote — and one this run may take back.
        """
        if self.journal.retired(
            str(path),
            mode,
            identity[0],
            identity[1],
            pool_identity[0] if pool_identity else None,
            pool_identity[1] if pool_identity else None,
            marker,
        ):
            self._retired.append(str(path))

    def _forget_the_intent(self, path: Path) -> None:
        """The file was not closed after all, so the record goes back.

        Only a record THIS run wrote goes back: the record of an earlier
        apply is that apply's recovery record, and a run whose change did
        not happen must not take it away.
        """
        key = str(path)
        if key not in self._retired:
            return
        self._retired.remove(key)
        pin = self._the_pin_of(key)
        self.journal.unretired(key)
        claims.drop_pin(claims.pin_dir(self.cfg.state_dir), pin)

    def _the_pin_of(self, path: str) -> str | None:
        """The pin a record of a closed slot names, if it names one.

        A pin holds the closed file's inode alive, and the record names it.
        When the record goes -- the file was never closed, or the playbook
        removed it -- the pin has nothing left to prove, and it goes with
        the record: a pin that outlives its record keeps an inode alive for
        nothing.
        """
        for slot in self.journal.state.retired:
            if slot.path == path:
                return slot.marker
        return None

    def _forget_the_removed_slots(self) -> None:
        """The retired slots the playbook removed: there is nothing to put back.

        THE PATH DOES NOT RESOLVE IS NOT THE FILE IS GONE: the record is
        taken back only when the file is PROVABLY gone -- the same rule the
        settlement of a failed restoration uses.

        AND A RECORD THAT CANNOT BE PROVED IS KEPT, AND THE OPERATOR IS
        TOLD WHY. An older journal wrote the record without the pool's
        identity, and there is nothing to compare: the directory that is
        found now may be the pool, and it may be a directory that took the
        pool's place -- so the file the record named is not proved gone, and
        the record is kept. A run that ends with a record it cannot settle
        has to say so, and not leave the operator to find the journal and
        work it out alone: a record the tool cannot settle is settled by
        hand, and a record that is thrown away is not.
        """
        for slot in list(self.journal.state.retired):
            where = heavy.where_the_slot_is(
                Path(slot.path), self._the_pool_of_the_record(slot.path)
            )
            if where == heavy.SLOT_GONE:
                pin = slot.marker
                self.journal.unretired(slot.path)
                claims.drop_pin(claims.pin_dir(self.cfg.state_dir), pin)
                continue
            if where == heavy.SLOT_UNKNOWN:
                eprint(
                    f"note: the record of the retired slot {slot.path} is kept — the pool that "
                    "held it cannot be proved, so the file may be there under another name, in "
                    "the directory the pool was moved to. Settle the record by hand."
                )

    def _release_surplus_slots(self) -> list[tuple[Path, str]]:
        """Let go of the slot files this run retired.

        The modes go back with them: a run that ends without the playbook
        removing the files leaves the pool as it was found. And the journal
        takes the record of the retirement back with it — the slots are not
        closed any more, and a record that says they are is a record about
        something that is not there.

        BUT NOT THE RECORD OF A SLOT WHOSE MODE COULD NOT BE PUT BACK. The
        file is still closed to new participants, and a journal that does
        not name it cannot explain that — so the record stays, and the
        answer says which file it is about.
        """
        if self._retirement is None:
            return []
        # The list is the retirement's own, and it is kept across releases:
        # so it is copied before anything is added to it, or the same
        # problem would be reported twice.
        failures = list(self._retirement.release())
        if self._retirement.still_owns_something:
            # THE OWNERSHIP IS NOT GIVEN UP ON. A retirement that could not
            # answer whether a number is still ours STILL OWNS that number,
            # and the retirement is the only thing that can let go of it: so
            # it is NOT thrown away here -- it stays, so that a later
            # release can ask the kernel again -- and the operator is told
            # that the pool's lock may still be held.
            failures.append(
                (
                    self._the_pool_directory(),
                    "the retirement could not let go of everything it held, so the pool's lock "
                    "may still be held",
                )
            )
        else:
            self._retirement = None
        self._forget_the_restored_slots(failures)
        self._retired = []
        return failures

    def _the_pool_directory(self) -> Path:
        """The directory the pool's lock was taken on.

        The retirement names it, because the paths of the slots may have
        changed since -- and a directory that cannot be named is the one
        the slots live in.
        """
        directory = self._retirement.pool_directory if self._retirement is not None else None
        if directory is not None:
            return directory
        if self._retirement is not None and self._retirement.paths:
            return self._retirement.paths[0].parent
        return Path('.')

    def _forget_the_restored_slots(self, failures: list[tuple[Path, str]]) -> None:
        """Take back the records of the slots whose mode was put back.

        A record goes back only when there is nothing left to restore: the
        mode is back, or the file is gone. A slot whose mode could NOT be
        put back KEEPS its record — the file is still closed to new
        participants, and the journal is what explains that.

        Only the records THIS run wrote: the record of an earlier apply is
        that apply's recovery record, and a run that ends without closing
        anything must not take it back.
        """
        unrestored = {str(path) for path, _reason in failures}
        for path in self._retired:
            if path in unrestored and not self._the_slot_is_provably_gone(path):
                continue
            pin = self._the_pin_of(path)
            self.journal.unretired(path)
            claims.drop_pin(claims.pin_dir(self.cfg.state_dir), pin)

    def _the_slot_is_provably_gone(self, path: str) -> bool:
        """Whether the slot file is PROVABLY gone.

        THE ANSWER COMES FROM THE POOL. The rule is the pool's own, and it
        lives with the pool: the apply and the rollback ask the same
        question of the same file, and one answer is the one policy.

        THE PATH DOES NOT RESOLVE IS NOT THE FILE IS GONE. The directory
        that held the slot may have been renamed, and the file may well be
        there under another name -- so the file is gone only when the way to
        it is open all the way, the directory that held it is still the
        pool, and the only thing missing is the file itself.

        A LINK THAT POINTS NOWHERE IS AN ENTRY ALL THE SAME: the NAME is
        asked about, and not what the name points at. A broken link is not
        a file that is gone.
        """
        return heavy.where_the_slot_is(Path(path), self._the_pool_of_the_record(path)) == heavy.SLOT_GONE

    def _the_pool_of_the_record(self, path: str) -> tuple[int, int] | None:
        """The identity of the pool the record of this slot names.

        A record written before the pool's identity was tracked names no
        pool, and there is nothing to compare: such a record cannot be
        proved, so the record of the slot is kept.
        """
        for slot in self.journal.state.retired:
            if slot.path != path:
                continue
            if slot.pool_device is None or slot.pool_inode is None:
                return None
            return (slot.pool_device, slot.pool_inode)
        return None

    def _forget_the_empty_journal(self) -> None:
        """A journal that records nothing is not a journal.

        A run that was refused before it recorded anything leaves a state file
        that says nothing at all: the host is untouched, and the file is not
        part of the host's state either. A journal that DOES record something —
        a baseline, a snapshot, a claim — is kept: it is the record a rollback
        works from.
        """
        if self._journal_existed:
            return
        if not self.journal.state.empty:
            return
        self.store.path.unlink(missing_ok=True)

    def _create_the_heavy_dirs(self, status_before: tuple[Status, Status]) -> None:
        """Create the shared pool's directories — so their IDENTITY is ours.

        The playbook creates them too, but a playbook cannot say WHICH object
        it made: it says "the directory is there", and a path can be taken
        over by somebody else. So the directories are created HERE, and the
        identity of what was created is recorded — and that identity is what
        the rollback checks before it takes the pool away.

        A directory that was ALREADY there is not created, and its identity
        is not recorded: this tool did not make it, and the journal says so.

        AND THE CREATION IS A PUBLISH, NOT A MKDIR. "mkdir" with
        "exist_ok" says "the directory is there" — and a directory somebody
        else made between the preflight and this moment would be claimed as
        ours, chmodded and taken away by a later rollback. So the directory
        is PREPARED under a name of its own, the claim about it is written
        BEFORE it is published, and the publish never replaces a name: a
        directory that appeared in the meantime stays theirs, unchanged and
        unclaimed.
        """
        cfg = self.cfg
        # The debris of a killed publish: a prepared directory that was
        # never published. It is this tool's, and it goes before the next
        # one is prepared.
        sweep_unpublished(cfg.state_dir)
        for key, path, mode, status in (
            ("heavy-base", base_dir(cfg), BASE_MODE, status_before[0]),
            ("heavy-pool", pool_dir(cfg), POOL_MODE, status_before[1]),
        ):
            if status != "absent":
                continue
            # THE MARKER IS MINE NOW, and it is written into the directory
            # before it is published: a directory that is visible under its
            # own name carries it from the moment it is visible. The proof
            # the journal keeps is the identity AND the marker -- the
            # identity says which object is there now, and the marker says
            # which object was made.
            marker = claims.new_marker()
            identity = self._publish_the_directory(key, path, mode, marker)
            self._heavy_identity[key] = claims.encode_proof(*identity, marker)

    def _publish_the_directory(
        self, key: str, path: Path, mode: int, marker: str | None = None
    ) -> tuple[int, int]:
        """Create this pool directory, and record the claim BEFORE it exists.

        The claim carries the identity of the object this process created —
        the (device, inode) it made — and a rename does not change what the
        object IS. So the journal knows the pool's inode before the pool is
        visible under its own name, and a kill between the two leaves a
        directory that was never published and a journal that says the
        publish was in flight.

        A publish that finds the name taken is a REFUSAL: the directory at
        that path is not this tool's, it is not changed, and the claim about
        it is taken back.
        """
        if marker is None:
            marker = claims.new_marker()

        def the_intent_is_recorded(staging: Path, identity: tuple[int, int]) -> None:
            self.journal.pending(key, claims.encode_proof(*identity, marker))

        try:
            return publish_directory(
                self.cfg.state_dir,
                path,
                mode,
                on_prepared=the_intent_is_recorded,
                marker=marker,
            )
        except BaseException as error:
            try:
                self.journal.unpending(key)
            except Exception as settlement_error:
                self._the_journal_write_failed(error, settlement_error)
            raise

    def _record_pending_claims(self, plan: AccountPlan) -> None:
        """What this apply is ABOUT to create, written BEFORE the playbook runs.

        A pending claim is not a claim: `rollback` does not believe it until
        the host confirms it. It is written before the playbook because a
        claim written after it is a claim a KILL can take with it: the account
        would be on the host and the journal would know nothing about it, and
        the rollback that follows would have nothing to undo.

        Each claim carries the PROOF that tells our resource from somebody
        else's: the uid the account is reserved with, the gid of the private
        group, and the gid of the collaboration group. A resource the host
        cannot confirm is NOT ours: the rollback keeps it, and it says so.

        THE HEAVY DIRECTORIES ARE NOT CLAIMED HERE. They are claimed by the
        PUBLISH that creates them — before they are visible under their own
        names. A claim has to be written before the object it is about
        exists, and these objects exist before this stage.
        """
        for key, how in plan.ownership:
            if how != "created":
                continue
            self.journal.pending(key, self._the_fact_of(key))

    def _the_fact_of(self, key: str) -> str:
        """The PROOF that a resource is OURS — the number this apply reserved.

        It is what the claim carries, and what the rollback checks the host
        against: the uid, the gid, or the identity of the object this apply
        created. A claim without one cannot be proven, and a claim that
        cannot be proven is a claim nobody may act on.
        """
        if key == "user":
            uid = self._agent_uid()
            return str(uid) if uid is not None else ""
        if key == "own-group":
            return str(self._planned_gid) if self._planned_gid is not None else ""
        if key == "group":
            return str(self._planned_group_gid) if self._planned_group_gid is not None else ""
        if key in ("heavy-base", "heavy-pool"):
            return self._heavy_identity.get(key, "")
        return ""

    def _the_journal_write_failed(self, error: BaseException, failure: Exception) -> None:
        """A journal write that failed while another failure was on its way out.

        The failure that is going out is the one the operator has to see: it
        is the failure of the PHASE, and it carries the traceback that says
        where it happened. A journal write that failed on the way out does
        not replace it — the write's failure is told as a NOTE on it, and
        the operator is told that the journal may hold claims in an
        intermediate state: claims no rollback may act on until somebody has
        looked at the host by hand.

        The journal is NOT reconciled in that case: the claims it holds are
        still pending, and a pending claim is not a claim — the rollback
        confirms it against the host before it acts on it.
        """
        message = (
            f"the journal could not be written ({failure}); the journal may hold claims in an "
            "intermediate state, and no rollback may act on them until somebody has looked at "
            "the host by hand"
        )
        error.add_note(message)
        eprint(f"error: {message}")

    def _settle_the_pending_claims(self) -> None:
        """The pending claims, after the playbook failed.

        A pending claim about a resource that is NOT on the host is taken back:
        there is nothing to undo, and a claim about a resource that does not
        exist is a claim `rollback` would believe.

        A pending claim about a resource that IS on the host stays: the
        playbook made it, and the rollback has to know that it is ours. It
        stays PENDING — the rollback confirms it against the host before it
        removes anything — so a resource somebody else made in the meantime is
        kept, and the operator is told it is there.
        """
        host = self._claim_host()
        for key, claim in list(self.journal.state.pending.items()):
            verdict = claims.check(key, claim.fact, host, agent=self.cfg.agent_user, group=self.cfg.agent_group)
            if verdict != claims.ABSENT:
                continue
            self.journal.unpending(key)

    def _drop_the_pending_claims(self) -> None:
        """The pending claims that became facts.

        The facts are written BEFORE the pending claims are dropped: a journal
        that dropped them first and died before the claims were written would
        leave a resource on the host that nothing claims.
        """
        for key in list(self.journal.state.pending):
            self.journal.unpending(key)

    def _the_pending_claim_is_ours(self, key: str) -> bool:
        """Is the resource on the host the one a PENDING claim is about?

        A pending claim carries the PROOF that tells our resource from
        somebody else's: the uid, the gid, the identity. So a claim that is
        still pending when a LATER apply finds the resource is about the
        resource this tool made — and the claim has to keep saying so.

        Without this, a retry demotes what the failed run created: the
        account is there, the plan calls it "adopted", and the journal
        forgets that it was ours. The rollback then keeps an account this
        tool made, and the leak the pending claim was written to close comes
        back through the front door.

        A resource the host cannot CONFIRM is not ours: the claim is about a
        number this apply reserved, and a resource with another number is
        somebody else's. "There is a path with that name" is not a proof — so
        an UNKNOWN claim never becomes "created" on a retry.
        """
        claim = self.journal.state.pending.get(key)
        if claim is None:
            return False
        host = self._claim_host()
        verdict = claims.check(key, claim.fact, host, agent=self.cfg.agent_user, group=self.cfg.agent_group)
        return verdict == claims.CONFIRMED

    def _claim_host(self) -> claims.ClaimHost:
        """What the host says about the resources a claim could be about.

        Asked ONCE, here, so the answer is a value: the check that reads it
        is the same one the rollback reads, and the two cannot drift apart.
        """
        cfg = self.cfg
        account = self.accounts.passwd(cfg.agent_user)
        seam = self.accounts.group(cfg.agent_group)
        own = self.accounts.group(cfg.agent_user)
        identity: dict[str, tuple[int, int] | None] = {}
        markers: dict[str, claims.Marker] = {}
        unreadable: set[str] = set()
        for key, path in (("heavy-base", base_dir(cfg)), ("heavy-pool", pool_dir(cfg))):
            found, could_not_read = claims.read_identity(path)
            identity[key] = found
            markers[key] = claims.read_marker(path)
            if could_not_read:
                unreadable.add(key)
        return claims.ClaimHost(
            user_exists=account is not None,
            user_uid=account.uid if account is not None else None,
            group_exists={cfg.agent_group: seam is not None, cfg.agent_user: own is not None},
            group_gid={
                cfg.agent_group: seam.gid if seam is not None else None,
                cfg.agent_user: own.gid if own is not None else None,
            },
            identity=identity,
            markers=markers,
            unreadable=frozenset(unreadable),
        )

    def _require_the_agent_manager(self) -> None:
        """Insist on a manager that works, and on the lingering that keeps it.

        TWO QUESTIONS, AND BOTH MUST BE ANSWERED.

        The LINGERING is the mark systemd keeps, and it is what says the
        manager stays alive after the last session of the account ends. A
        manager that is running because a session happens to be open is a
        manager that stops with it — and the agent's account is a system
        account without a login session, so such a manager is never there.

        The MANAGER is asked whether it really accepts a scope — the very
        thing the launcher does, in the very manager the launcher will
        reach. A socket is not an answer: a manager that died leaves its
        socket behind, and a socket nobody listens on is not a manager.

        The lingering that starts the manager is ASYNCHRONOUS: the socket
        appears a moment after the playbook returned, and a check that asks
        before then meets a host that cannot hold a scope yet. So the
        manager is WAITED for, up to the timeout.

        A manager that does not answer is a REFUSAL of this apply. The
        launcher refuses to run without that manager, so an apply that ended
        without it would report a host that cannot work -- and a successful
        apply MEANS the account lingers AND its manager creates scopes.

        NOTHING is taken back here. The account, the grants and the journal
        stay as they are, so the state can be continued: the manager may be
        starting slowly, and a later apply waits for it again. An automatic
        rollback would delete the account of a host that is one slow boot
        away from working.
        """
        account = self.accounts.passwd(self.cfg.agent_user)
        if account is None:
            return
        state = self.linger_state(self.cfg.agent_user)
        waited = f"{systemd.MANAGER_WAIT_SECONDS:.0f}s"
        if state != "yes":
            raise AgentAccountError(
                f"the account {self.cfg.agent_user} does not linger (the lingering state is "
                f"{state}), so its user manager stops with the last session of the account "
                f"and the agent cannot run. The launcher refuses to run without that "
                f"manager, so this apply is not finished. Nothing was taken back: run "
                f"{SELF_NAME} apply again once the host can keep the manager alive, or "
                f"{SELF_NAME} rollback, to continue from here"
            )
        if self.wait_for_manager(account.uid):
            return
        raise AgentAccountError(
            f"the user manager of {self.cfg.agent_user} did not accept a scope within "
            f"{waited}, although the account lingers. The launcher refuses to run without "
            f"that manager, so this apply is not finished. Nothing was taken back: run "
            f"{SELF_NAME} apply again, or {SELF_NAME} rollback, to continue from here"
        )

    def _record_ownership(self, plan: AccountPlan) -> None:
        """The claims about the account and its groups that this apply FOUND.

        The claim says whether this script CREATED the resource or only found
        it there, and `rollback` believes it. A resource that was there
        BEFORE this apply cannot be ours, so its claim follows the playbook
        that confirmed it; the claims about the resources this apply CREATED
        were pending before the playbook ran (see `_record_pending_claims`),
        and they are facts now.

        A resource that a PENDING claim is still about is a resource THIS
        TOOL made: the retry of a failed apply finds the account the failed
        run created. So the claim stays "created" — the retry must not
        demote what the failed run made, or the rollback keeps an account
        this tool made.
        """
        for key, how in plan.ownership:
            if how == "adopted" and self._the_pending_claim_is_ours(key):
                how = "created"
            if how == "created":
                self._record_the_proof(key)
            self.journal.owned(key, how)

    def _record_heavy_pool(self, status_before: tuple[Status, Status]) -> None:
        """Whether the shared `heavy` pool, and the base that holds it, are ours.

        Recorded SEPARATELY: the two directories have independent lifetimes. A
        base directory that predated `apply` may hold a pool this tool created
        — and then rollback has to remove that pool and LEAVE the base exactly
        as it found it. One ownership unit for the whole tree cannot say that,
        and would either leave a pool of ours behind or delete a base that was
        not ours.

        "Created" and "adopted" are asked about the moment BEFORE the
        playbook ran: a path that was not there AT ALL is the only thing this
        tool may claim it made; everything else is adopted. The "created" ones
        were pending claims before the playbook; they are facts now.
        """
        for key, status in (("heavy-base", status_before[0]), ("heavy-pool", status_before[1])):
            how = "created" if status == "absent" else "adopted"
            if how == "adopted" and self._the_pending_claim_is_ours(key):
                how = "created"
            if how == "created":
                self._record_the_proof(key)
            self.journal.owned(key, how)

    def _record_the_proof(self, key: str) -> None:
        """The PROOF that a resource this apply CREATED is ours.

        It is the fact the pending claim carried: the number this apply
        reserved, or the identity of the object it made. A later apply must
        not overwrite it — the proof is what the FIRST apply reserved, and a
        proof that changes is a proof that says something else.
        """
        if self.journal.state.proofs.get(key):
            return
        claim = self.journal.state.pending.get(key)
        fact = claim.fact if claim is not None and claim.fact else self._the_fact_of(key)
        if fact:
            self.journal.proof(key, fact)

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
    ) -> tuple[tuple[AccountUpdate, ...], tuple[tuple[str, str, bool], ...]]:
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

        updates: list[AccountUpdate] = []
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
        updates.append(
            AccountUpdate(
                name=cfg.agent_user, groups=(*agent_groups, cfg.agent_group), append=False
            )
        )

        # The DEVELOPER only ever gains the seam. `append: true` is not a convenience
        # here, it is the safety property: an `append: false` with a computed list
        # replaces everything the developer is in, so one stale read of the group
        # database would drop them from `wheel`/`docker`/`kvm` and lock them out of
        # their own machine.
        if cfg.agent_group not in self.accounts.supplementary_groups(cfg.dev_name):
            updates.append(
                AccountUpdate(name=cfg.dev_name, groups=(cfg.agent_group,), append=True)
            )

        if account is not None:
            primary = self.accounts.primary_group(cfg.agent_user)
            if primary in PRIVILEGED_GROUPS:
                # The new primary group has to exist; an account somebody else
                # created may not have one of its own. The playbook ensures it —
                # by name, before the account is moved onto it.
                updates.append(AccountUpdate(name=cfg.agent_user, primary_group=cfg.agent_user))
            # BOTH usable states are locked, and `NP` is the one that used to slip
            # through: "no password" is not "locked", it is one `nullok` line in the
            # PAM stack away from a login. `L` is left untouched — re-locking is a
            # no-op, and scheduling it would make the journal's baseline look like
            # something `apply` wrote when it did not.
            # The password state is the one `_plan_account` OBSERVED — it is not
            # asked again: two reads of the same question can disagree, and the
            # journal and the plan have to describe the same host.
            if passwd_code in LOCKABLE_PASSWORD_STATES:
                updates.append(AccountUpdate(name=cfg.agent_user, password_lock=True))
        return tuple(updates), members

    def _persist_plan(
        self,
        plan: AccountPlan,
        members: tuple[tuple[str, str, bool], ...],
        linger: str,
        home_created: bool,
    ) -> None:
        """The baseline, recorded NOW — after every reading, before the first write.

        These are FACTS about the host as it was: the password state before the
        first lock, the privileged groups this apply takes back, who was a
        member before the first apply, and the lingering the account had. The
        claim about WHO owns the account and its groups is not here: it is
        written after the playbook has created them.

        The lingering is a FACT and not a claim about ownership, so it is not
        taken back when the playbook fails: a baseline that was dropped would
        leave a later rollback guessing whether the manager it finds was
        there before this tool ran.
        """
        if plan.passwd_code is not None:
            self.journal.passwd(plan.passwd_code)
        for removed in plan.removed:
            self.journal.removed_group(removed.group, removed.gid, removed.primary)
        for subject, group, is_member in members:
            self.journal.observe_member(subject, group, is_member)
        self.journal.linger(linger)
        # The home: a fact about the host BEFORE this apply, and the only
        # thing that says whether the home this apply leaves behind is one
        # it may take back.
        self.journal.created_home(home_created)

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


    def _variables(
        self,
        agent_home_dir: str,
        account: PasswdEntry | None,
        updates: tuple[AccountUpdate, ...],
        *,
        include_acl_grants: bool = True,
    ) -> dict:
        cfg = self.cfg
        created = account is None
        # The group facts are asked HERE, and not taken from the preflight:
        # the playbook runs in two phases, and the second one has to see the
        # group the first one created. The preflight's copy of the facts is
        # for the journal and the plan.
        variables = {
            "agent_account_state": "present",
            "agent_user": cfg.agent_user,
            "agent_group": cfg.agent_group,
            "agent_home": agent_home_dir,
            "agent_create_user": created,
            "agent_create_group": self.accounts.group(cfg.agent_group) is None,
            "agent_private_dirs": [
                f"{agent_home_dir}/{name}" for name in PRIVATE_DIR_NAMES
            ],
            "agent_group_exists": self.accounts.group(cfg.agent_group) is not None,
            "agent_user_exists": account is not None,
            "agent_user_updates": [update.as_dict() for update in updates],
            "agent_acl_grants": list(playbook_grants(self._grants())) if include_acl_grants else [],
            # The PRIVATE group — the primary group of a new account, and the
            # group an adopted account is moved onto when its primary group is
            # privileged. It is declared BY NAME, so the primary group does not
            # depend on the host's own account-creation policy.
            "agent_create_own_group": needs_own_group(
                "verified" if self.accounts.group(cfg.agent_user) is not None else "absent",
                created,
                updates,
            ),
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
        if variables["agent_create_group"]:
            # The gid the COLLABORATION group is CREATED with. Reserved for
            # the same reason — and it is what lets the rollback PROVE that
            # the group on the host is the one this apply created, instead of
            # trusting a name anybody may have taken over.
            variables["agent_group_gid"] = self._planned_group_gid
        if created:
            # The uid a NEW account is created with. It is RESERVED before the
            # grants are calculated, so the calculation and the account are the
            # same identity — and it is only sent when an account is created:
            # an adopted account keeps the uid it has.
            variables["agent_uid"] = self._agent_uid()
        return variables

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
