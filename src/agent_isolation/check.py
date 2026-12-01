"""`check`: every acceptance criterion as a verdict. Needs no root.

Three outcomes, not two — a check that could not answer is not a check that passed,
which is why `Report` has UNVERIFIED and the exit code distinguishes it.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

from .accounts import (
    PRIVILEGED_GROUPS,
    SUDO_COMMAND,
    SystemAccounts,
    agent_home,
    agent_uid,
    classify_sudo_listing,
    foreign_members,
    home_problem,
    in_group,
)
from .acl import (
    AclEntry,
    AclGrant,
    AclReader,
    AclSpec,
    PathFacts,
    bits_cover,
    calculate_grants,
    find_entry,
    hard_linked_paths,
    home_read_grant,
    owner_group_of,
    path_facts,
    revoked_grants,
    self_contained_index,
    symlink_targets,
    system_user_name,
    traverses_without_ours,
    ungranted_directory_links,
    writable_paths,
)
from .config import Config, is_absent, is_inside_home
from .errors import SELF_NAME, AgentAccountError
from .git import Git
from .heavy import base_dir, budget_path, entries_that_are_not_slots, existing_slots, pool_dir, read_budget
from .policy import ExecutionPlan, read_host_limits
from .runner import Result, Runner
from .state import StateStore
from .systemd import (
    CONTROL_FILES,
    agent_runtime_dir,
    expected_value,
    probe_command,
    scope_argv,
    scope_reachable,
)

#: Representative files in the developer's home that are world-readable on an
#: ordinary host. They are the EVIDENCE for "the agent cannot open a known file in
#: the home": a denied directory listing is not enough, because a listing can be
#: denied for the wrong reason while the file itself is still open.
HOME_PROBE_FILES = (".gitconfig", ".bashrc", ".profile", ".envrc", ".netrc")


#: How many files the toolchain probe looks at. A toolchain tree is large and
#: `check` must not become a disk scan — but a bounded scan that finds nothing
#: is a finding, not a skip.
SAMPLE_LIMIT = 500

#: How long the execute probe waits for a toolchain binary. The binary is
#: started to see whether the kernel accepts it, not to get work done, so a
#: program that waits for input must not hang `check`.
EXECUTE_TIMEOUT = 10

#: What a refused exec looks like. The exit code alone cannot tell it apart
#: from a program that ran and exited with the same code, so the wording the
#: shell and `env` use is read too.
EXEC_REFUSED = (
    "No such file or directory",
    "cannot execute",
    "Exec format error",
    "Permission denied",
    "failed to run command",
)


class SharedSample(NamedTuple):
    """The files the kernel probe asks about, taken from a shared tree.

    `binary` is an executable file in the tree, `runtime` is a NON-executable
    one, and `whole_tree` says whether the walk saw the WHOLE tree. `whole_tree` False
    means the bound stopped it — and then "no executable found" is not the same
    answer as "there is none here", because the executable may sit further down.
    """

    binary: Path | None
    runtime: Path | None
    whole_tree: bool


class SharedTreeFacts(NamedTuple):
    """The audited facts of a shared tree, and why there are none.

    `facts` are the facts of every path UNDER the tree. `problem` is the reason
    the answer could not be given — a tree whose ACL could not be read is not a
    tree without writable files.
    """

    facts: list[PathFacts]
    problem: str | None


def sample_shared_files(
    directory: Path, limit: int = SAMPLE_LIMIT
) -> SharedSample:
    """One executable and one regular file inside a shared tree, for the kernel probe.

    A grant that says "the agent may read this directory" is a claim about a
    DIRECTORY. What the agent actually needs is to run a binary and to read a
    runtime file, so the probe asks about files. The walk is bounded: a toolchain
    tree is large and `check` must not become a disk scan.

    The runtime file is the one the tree actually holds — a NON-executable file.
    When there is none, the answer is `None`, not the executable standing in for
    it: a probe that reports "the agent can read the runtime file" while it read
    the binary itself is a claim nobody made.
    """
    binary: Path | None = None
    runtime: Path | None = None
    seen = 0
    for dirpath, dirnames, filenames in os.walk(directory):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            try:
                mode = path.stat().st_mode
            except OSError:
                continue
            seen += 1
            if binary is None and mode & 0o111:
                binary = path
            if runtime is None and not mode & 0o111:
                runtime = path
            if binary is not None and runtime is not None:
                # Both samples found: the rest of the tree cannot change the answer.
                return SharedSample(binary, runtime, True)
            if seen >= limit:
                return SharedSample(binary, runtime, False)
    return SharedSample(binary, runtime, True)


# Verdict levels. NOTE is informational; PASS/FAIL/UNVERIFIED are required
# security verdicts and participate in the exit-code contract.
PASS = "PASS"
FAIL = "FAIL"
NOTE = "NOTE"
UNVERIFIED = "UNVERIFIED"
REQUIRED_LEVELS = frozenset({PASS, FAIL, UNVERIFIED})


@dataclass(frozen=True)
class CheckItem:
    """One verdict: immutable, and separate from how it is rendered."""

    level: str
    message: str

    @property
    def required(self) -> bool:
        return self.level in REQUIRED_LEVELS


# Backward-compatible name: older code and tests import Verdict.
Verdict = CheckItem


@dataclass(frozen=True)
class CheckResult:
    """The completed check outcome. Immutable; evaluation is pure."""

    items: tuple[CheckItem, ...]

    @property
    def failures(self) -> tuple[str, ...]:
        return tuple(item.message for item in self.items if item.level == FAIL)

    @property
    def failed(self) -> bool:
        return any(item.level == FAIL for item in self.items)

    @property
    def unverified_checks(self) -> tuple[str, ...]:
        return tuple(item.message for item in self.items if item.level == UNVERIFIED)

    def count(self, level: str) -> int:
        return sum(1 for item in self.items if item.level == level)

    @property
    def exit_code(self) -> int:
        return evaluate_exit_code(self)


def evaluate_exit_code(result: CheckResult) -> int:
    """Map a completed result to the documented CLI exit code.

    Pure: no I/O, no host access, no rendering. Required UNVERIFIED is never a
    pass; exit 0 means every required invariant passed.
    """
    if result.failed:
        return 1
    if result.unverified_checks:
        return 3
    return 0


def render_check_item(item: CheckItem) -> str:
    return f"{item.level} {item.message}"


def render_summary(result: CheckResult) -> list[str]:
    """The summary lines for a completed result. Pure; does not mutate result."""
    passes = result.count(PASS)
    unverified = len(result.unverified_checks)
    if result.failed:
        return [
            f"=== {len(result.failures)} invariant(s) DO NOT hold "
            f"({passes} passed, {unverified} unverified) ==="
        ]
    if unverified:
        lines = [
            f"=== {unverified} check(s) could NOT be verified "
            f"({passes} passed) — the boundary is not certified ==="
        ]
        lines.extend(f"    unverified: {message}" for message in result.unverified_checks)
        lines.append(f"=== re-run as root to verify them: sudo -n {SELF_NAME} check ... ===")
        return lines
    return [f"=== every invariant holds ({passes} checks) ==="]


class Report:
    """Mutable collector used during a check run.

    It keeps the old live-printing interface for compatibility with existing
    checks/tests, and produces an immutable `CheckResult` snapshot for pure
    evaluation and rendering.
    """

    def __init__(self, *, emit: bool = True) -> None:
        self.verdicts: list[CheckItem] = []
        self._emit = emit

    def _add(self, level: str, message: str) -> None:
        item = CheckItem(level, message)
        self.verdicts.append(item)
        if self._emit:
            print(render_check_item(item))

    def ok(self, message: str) -> None:
        self._add(PASS, message)

    def fail(self, message: str) -> None:
        self._add(FAIL, message)

    def note(self, message: str) -> None:
        self._add(NOTE, message)

    def unverified(self, message: str) -> None:
        self._add(UNVERIFIED, message)

    @property
    def failures(self) -> list[str]:
        return [verdict.message for verdict in self.verdicts if verdict.level == FAIL]

    @property
    def failed(self) -> bool:
        return any(verdict.level == FAIL for verdict in self.verdicts)

    @property
    def unverified_checks(self) -> list[str]:
        return [verdict.message for verdict in self.verdicts if verdict.level == UNVERIFIED]

    def count(self, level: str) -> int:
        return sum(1 for verdict in self.verdicts if verdict.level == level)

    def snapshot(self) -> CheckResult:
        return CheckResult(items=tuple(self.verdicts))


class Checker:
    """`check`. Reads the host and prints verdicts; changes nothing, so it needs no
    git store to write to — only the same worktree predicate `apply` used."""

    def __init__(self, cfg: Config, runner: Runner, accounts: SystemAccounts, git: Git,
                 plan: ExecutionPlan | None = None):
        self.cfg = cfg
        self.runner = runner
        self.accounts = accounts
        self.git = git
        #: The resolved plan, when there is one. The devices it names are a
        #: promise the host has to keep, so the check asks the kernel whether
        #: it does.
        self.plan = plan
        self.report = Report()
        # The ACLs are read from the kernel's own xattr — one syscall per path,
        # no subprocess. The agent's uid is mapped to the agent's name even when
        # the account is not in the passwd database, so a grant to it is
        # recognised as a grant to it.
        agent = accounts.passwd(cfg.agent_user)
        agent_uid = agent.uid if agent is not None else None
        self.acls = AclReader(
            user_name=lambda uid: cfg.agent_user if uid == agent_uid else system_user_name(uid),
            group_name=self._group_name,
        )
        # The common git directory of every authorized root, resolved ONCE: the
        # facts are read from the same store the declaration names.
        self._common_dirs: dict[Path, Path] = {}
        # Set by the first probe that shows the transition itself works. Every "the
        # agent could NOT do X" verdict is meaningless without it: an agent that can
        # run nothing at all also cannot run `sudo`, and reporting that as a PASS
        # would certify a wall as a door.
        self.transition_ok = False
        # Set when the sudo RULE LISTING was actually read. A behavioural probe can
        # only ever answer "this command is authorized", never "no rule exists", so
        # `cannot run sudo` is a PASS only on top of an inspected policy.
        self.sudo_rules_verified = False

    def collect(self) -> None:
        """Collect observations and evaluate them into verdicts.

        Ordering is preserved: later probes depend on earlier observations
        (`transition_ok`, `sudo_rules_verified`).
        """
        self._account()
        self._privileged_groups()
        self._seam()
        self._sudo_rules()
        self._acls()
        self._stale_grants()
        self._transition()
        # And now ask the KERNEL, not `getfacl`: access(2) also weighs SELinux, the
        # modes of every parent directory and the mount options.
        self._behaviour_probes()
        self._shared_pool()
        self._resource_limits()

    def result(self) -> CheckResult:
        return self.report.snapshot()

    def run(self) -> int:
        self.collect()
        result = self.result()
        for line in render_summary(result):
            print(line)
        return result.exit_code

    def _verdict(self) -> int:
        """Compatibility wrapper: evaluate and render the current report."""
        result = self.result()
        for line in render_summary(result):
            print(line)
        return result.exit_code

    # -- identities ---------------------------------------------------------

    def _account(self) -> None:
        cfg, report = self.cfg, self.report
        account = self.accounts.passwd(cfg.agent_user)
        if account is None:
            report.fail(f"no {cfg.agent_user} account — run '{SELF_NAME} apply'")
            return
        dev = self.accounts.passwd(cfg.dev_name)
        if account.uid == 0:
            report.fail(f"{cfg.agent_user} has uid 0 — that is root")
        elif dev is not None and account.uid == dev.uid:
            report.fail(f"{cfg.agent_user} has the developer's uid {account.uid}")
        else:
            report.ok(f"{cfg.agent_user} is a distinct unprivileged uid ({account.uid})")
        if account.shell.endswith(("/nologin", "/false")):
            report.fail(f"{cfg.agent_user} cannot run a shell")
        else:
            report.ok(f"{cfg.agent_user} has a shell")
        problem = home_problem(self.cfg, self.accounts, account.home)
        if problem:
            report.fail(f"{cfg.agent_user}'s home: {problem}")
        else:
            report.ok(f"{cfg.agent_user}'s home is its own ({account.home})")

    def _privileged_groups(self) -> None:
        for group in PRIVILEGED_GROUPS:
            if in_group(self.accounts, group, self.cfg.agent_user):
                self.report.fail(f"{self.cfg.agent_user} is in {group} (root-equivalent or device-owning)")
            else:
                self.report.ok(f"{self.cfg.agent_user} is not in {group}")

    def _seam(self) -> None:
        cfg, report, accounts = self.cfg, self.report, self.accounts
        agent_in = in_group(accounts, cfg.agent_group, cfg.agent_user)
        dev_in = in_group(accounts, cfg.agent_group, cfg.dev_name)
        if agent_in and dev_in:
            report.ok(f"both identities are in {cfg.agent_group}")
        elif agent_in:
            # A FAIL, not a note. The documented invariant is that the collaboration
            # group holds the developer AND the agent; when the developer is missing,
            # the agent is in a group nobody else belongs to, so the worktree grants
            # reach no collaborator at all — the seam does not exist.
            #
            # This is read from NSS (`groups_of`), not from the running session, so
            # it is a fact about the host rather than a stale login: a developer who
            # really was added shows up here immediately. The earlier NOTE claimed
            # otherwise ("group membership applies on next login") and `_verdict`
            # ignored NOTE, so `check` could print "every invariant holds" and exit 0
            # for a host whose seam was half-formed.
            report.fail(
                f"{cfg.agent_group} does not hold {cfg.dev_name} — the collaboration seam "
                f"needs both identities; run '{SELF_NAME} apply' to add them"
            )
        else:
            report.fail(f"{cfg.agent_group} does not hold {cfg.agent_user}")
        # Only the documented two: a third member holds the same recursive write
        # access to every authorized worktree and to the clone's git store.
        foreign = foreign_members(cfg, accounts)
        if foreign:
            report.fail(
                f"{cfg.agent_group} also holds {', '.join(foreign)} — "
                f"it is documented as {cfg.dev_name} and {cfg.agent_user} only"
            )
        elif agent_in or dev_in:
            report.ok(f"{cfg.agent_group} holds only {cfg.dev_name} and {cfg.agent_user}")

    def _sudo_rules(self) -> None:
        agent = self.cfg.agent_user
        result = self.runner.capture("sudo", "--non-interactive", "--list", f"--other-user={agent}")
        if result.rc != 0:
            # Reading another user's rules needs root. This is a SECURITY boundary
            # that was not examined, so it is UNVERIFIED — not a NOTE and never a
            # PASS. Measured consequence of the old NOTE: an unprivileged `check` on
            # a host where `agent` had acquired `ALL=(ALL) NOPASSWD: ALL` printed
            # "every invariant holds" and exited 0, so automation read a successful
            # exit code as a verified boundary.
            self.report.unverified(
                f"{agent}'s sudo rights UNVERIFIED (needs root): sudo -n -l -U {agent}"
            )
            return
        # `rc == 0` is not an answer by itself: the TEXT has to be understood before
        # it certifies anything. An empty or unrecognised successful answer used to
        # report PASS, which is a boundary this run never examined.
        listing = classify_sudo_listing(result.out)
        if listing.rules:
            self.report.fail(
                f"{agent} holds a sudo rule — it can leave its account: " + "; ".join(listing.rules)
            )
            return
        if not listing.understood:
            self.report.unverified(
                f"{agent}'s sudo rights UNVERIFIED: the listing is not one this check "
                f"recognises — run as root and inspect `sudo -n -l -U {agent}` by hand"
            )
            return
        self.sudo_rules_verified = True
        self.report.ok(f"{agent} holds no sudo rule")

    # -- ACLs ---------------------------------------------------------------

    def read_acl(self, path: Path) -> list[AclEntry]:
        """The ACL of one path, read from the kernel's own xattr.

        A path whose ACL cannot be read is an answer this check does not have:
        the mode bits do not say whether a named entry hands the agent write, so
        the caller is told rather than handed an empty ACL.
        """
        return list(self.acls.entries(str(path)))

    def _group_name(self, gid: int) -> str:
        """The name of the group with this gid — the gid itself when unknown."""
        owner = self.accounts.group_by_gid(gid)
        return owner.name if owner is not None else str(gid)

    def _parent_facts(self, parent: Path) -> PathFacts | None:
        """The facts of ONE intermediate directory — or None when unreadable.

        An ACL that cannot be read is not an empty ACL: the mode bits do not
        say whether a named entry hands the agent traversal, so an unreadable
        directory is reported UNVERIFIED rather than weighed on a guess.
        """
        try:
            status = parent.stat()
            entries = self.read_acl(parent)
        except (OSError, AgentAccountError) as error:
            self.report.unverified(
                f"{parent}: the ACL of the directory on the way to the shared toolchain could not be "
                f"read ({error}), so whether the agent can traverse it is unverified"
            )
            return None
        return PathFacts(
            path=str(parent),
            uid=status.st_uid,
            gid=status.st_gid,
            mode=status.st_mode,
            group_name=self._group_name(status.st_gid),
            entries=tuple(entries),
        )

    def check_grant(
        self,
        target: Path,
        grant: AclSpec,
        default_grant: AclSpec | None = None,
        writer: str = "the next write",
    ) -> None:
        report = self.report
        if not target.exists():
            report.fail(f"missing path: {target}")
            return
        try:
            entries = self.read_acl(target)
        except AgentAccountError as error:
            report.fail(str(error))
            return
        is_dir = target.is_dir()
        # The entry has to be EFFECTIVE, not merely present: the ACL mask constrains
        # every named entry. A `group:agent-dev:rwx` under `mask::r-x` is a read-only
        # worktree.
        entry = find_entry(entries, grant)
        if entry is None:
            report.fail(f"{target}: no '{grant}' — the agent cannot reach it")
        elif bits_cover(entry.effective_perms, grant.perms, is_dir):
            report.ok(f"{target}: {grant}")
        else:
            report.fail(
                f"{target}: '{grant}' is present but the ACL mask limits it to '{entry.effective_perms}' "
                f"— a '{grant.perms}' operation would fail"
            )
        if default_grant is None:
            return
        entry = find_entry(entries, default_grant)
        if entry is None:
            report.fail(f"{target}: no '{default_grant}' — a file {writer} writes lands unreachable")
        elif bits_cover(entry.effective_perms, default_grant.perms, is_dir):
            report.ok(f"{target}: {default_grant}")
        else:
            report.fail(
                f"{target}: '{default_grant}' is limited to '{entry.effective_perms}' "
                f"— a file {writer} writes lands unreachable"
            )

    def check_denied(self, target: Path, grant: AclSpec) -> None:
        """The entry must be ABSENT, access and default.

        `config` picks `core.hooksPath` and every other setting for later git
        invocations, and `hooks/` holds programs git runs as the DEVELOPER. A grant
        on either is the privilege path back across the boundary this account exists
        to create.
        """
        if not target.exists():
            return
        try:
            entries = self.read_acl(target)
        except AgentAccountError as error:
            self.report.fail(str(error))
            return
        live = [
            str(entry)
            for entry in entries
            if (entry.tag, entry.qualifier) == (grant.tag, grant.qualifier) and "w" in entry.perms
        ]
        if live:
            self.report.fail(
                f"{target}: '{grant.tag}:{grant.qualifier}' can WRITE it ({', '.join(live)}) — "
                "an agent that writes it can run code as the developer"
            )
        else:
            self.report.ok(f"{target}: no write grant for '{grant.tag}:{grant.qualifier}'")

    def _stale_grants(self) -> None:
        """A grant this tool wrote earlier that the configuration no longer declares.

        The tool remembers what it granted: a toolchain the operator moves or
        drops must not keep the agent's entry, because the entry IS the way the
        agent reaches it. `apply` takes those entries back; this is the READ
        side of the same question — a host where one is still there is a host
        where the agent keeps capabilities nobody authorized any more.

        The journal says what was written, and the current declaration says
        what is declared now. Without the journal there is nothing to compare,
        and the check says nothing rather than certifying a host it cannot see.
        """
        try:
            state = StateStore(self.cfg.state_dir).load()
        except (OSError, AgentAccountError) as error:
            self.report.unverified(
                f"the journal in {self.cfg.state_dir} could not be read ({error}), so whether a grant "
                "from an earlier configuration is still in place is unverified"
            )
            return
        if not state.grants:
            return
        current = self._declared_grants()
        if current is None:
            return
        history = [
            AclGrant(
                path=record.path,
                entity=record.entity,
                etype=record.etype,
                recursive=record.recursive,
                default=record.default,
                state="present",
            )
            for record in state.grants
        ]
        for grant in revoked_grants(history, current):
            path = Path(grant.path)
            if not path.exists():
                # Nothing there, nothing to revoke.
                continue
            try:
                entries = self.read_acl(path)
            except AgentAccountError as error:
                self.report.unverified(
                    f"{path}: the ACL could not be read ({error}), so whether the grant of an earlier "
                    "configuration is still in place is unverified"
                )
                continue
            spec = AclSpec(grant.etype, grant.entity, "", grant.default)
            entry = find_entry(entries, spec)
            if entry is None:
                continue
            self.report.fail(
                f"{path}: '{entry}' is a grant from an earlier configuration that is no longer declared "
                f"— {self.cfg.agent_user} keeps access nobody authorized; run '{SELF_NAME} apply' to "
                "take it back"
            )

    def _common_dir(self, root: Path) -> Path:
        """The common git directory of ONE root, resolved ONCE.

        Git reports it, and the facts below are read from the very store the
        declaration names: resolved twice, the two answers could be two different
        stores — a linked worktree's pointer moved in between — and the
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

    def _declared_grants(self) -> tuple[AclGrant, ...] | None:
        """The ACL entries the current configuration declares.

        The calculation is the production one, run over the FACTS this check has
        read: the mask question and the host-open-the-way question are asked of
        the entries the host actually carries, so the declaration compared against
        the journal is the declaration `apply` would write.
        """
        try:
            common_dirs = self._common_dir_map()
            return calculate_grants(
                self.cfg,
                common_dirs=common_dirs,
                toolchain_parents=tuple(self.cfg.toolchain_parents),
                shared=self._shared_grant_targets(),
                facts=self._declared_facts(common_dirs),
                agent_uid=self._agent_uid(),
                agent_groups=self._agent_groups(),
                missing_required=self.cfg.missing_required,
            )
        except AgentAccountError as error:
            self.report.unverified(
                f"the current configuration could not be turned into its ACL declarations ({error}), "
                "so a grant from an earlier configuration cannot be told apart from a current one"
            )
            return None

    def _agent_uid(self) -> int | None:
        """The agent's uid on this host, or None when the account is not there yet."""
        agent = self.accounts.passwd(self.cfg.agent_user)
        return agent.uid if agent is not None else None

    def _agent_groups(self) -> list[str]:
        """Every group the agent is in, the collaboration seam included."""
        return sorted({*self.accounts.groups_of(self.cfg.agent_user), self.cfg.agent_group})

    def _shared_grant_targets(self) -> list[Path]:
        """The shared resources this check grants, as the paths their ACL lands on.

        The ACL lands on the REAL directory, so a symlink toolchain is named by its
        target. An optional resource that is not there grants nothing; a required one
        was refused before this point, so its absence never reaches the list.
        """
        optional = set(self.cfg.optional_toolchain_dirs)
        targets: list[Path] = []
        for directory in self.cfg.shared_dirs:
            if directory in optional and not directory.is_dir():
                continue
            if not directory.is_dir():
                continue
            target = self.cfg.grant_target(directory)
            if target not in targets:
                targets.append(target)
        return targets

    def _declared_facts(self, common_dirs: Mapping[Path, Path]) -> dict[str, PathFacts]:
        """The host observations the declaration calculation asks about, as this check read them.

        Collected here — at the boundary that read them — so the calculation
        itself stays a pure function of what it is given. A path that cannot be
        read is not an absence: the answer is surfaced, and the comparison says so
        rather than granting on a guess.

        `common_dirs` is the map the calculation is given, so the facts come from
        the same git store the declaration names.
        """
        facts: dict[str, PathFacts] = {}

        def observe(path: Path) -> None:
            found = self._facts_of(path)
            if found is not None and str(path) not in facts:
                facts[str(path)] = found

        for parent in self.cfg.toolchain_parents:
            observe(parent)
        for directory in self.cfg.shared_dirs:
            if directory in set(self.cfg.optional_toolchain_dirs) and not directory.is_dir():
                continue
            if not directory.is_dir():
                continue
            observe(self.cfg.grant_target(directory))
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

    def _facts_of(self, path: Path) -> PathFacts | None:
        """The facts of ONE path, or None when it is not there.

        An ACL that cannot be read is not an absence: it raises, and the caller
        surfaces it rather than weighing a path it cannot see.

        A path that is NOT there is an absence, and not a failure to look: the
        git metadata directories are optional — an ordinary repository has no
        `worktrees/` — and a repository without one is provisioned correctly.
        Reporting that as UNVERIFIED would fail a host that is exactly as it
        should be.
        """
        try:
            status = path.stat()
        except FileNotFoundError:
            return None
        except OSError as error:
            self.report.unverified(
                f"{path}: the path could not be inspected ({error}), so its ACL is unverified"
            )
            return None
        try:
            entries = self.read_acl(path)
        except (OSError, AgentAccountError) as error:
            self.report.unverified(
                f"{path}: the ACL of the directory on the way to the shared toolchain could not be read "
                f"({error}), so whether the agent can traverse it is unverified"
            )
            return None
        return PathFacts(
            path=str(path),
            uid=status.st_uid,
            gid=status.st_gid,
            mode=status.st_mode,
            group_name=self._group_name(status.st_gid),
            entries=tuple(entries),
        )

    def _acls(self) -> None:
        cfg, report = self.cfg, self.report
        agent, group = cfg.agent_user, cfg.agent_group
        # The developer's home carries NO grant for the agent. Not a traverse bit,
        # not a read bit, nothing: a traverse grant there made every world-readable
        # file under it reachable (`.gitconfig`, `.envrc`), which is the broad
        # access this design removed.
        try:
            home_entries = self.read_acl(cfg.dev_home)
        except AgentAccountError as error:
            report.fail(str(error))
            home_entries = []
        reaching = [
            str(entry)
            for entry in home_entries
            if (entry.tag, entry.qualifier) in (("user", agent), ("group", group))
        ]
        if reaching:
            report.fail(
                f"{cfg.dev_home} grants {agent} access ({', '.join(reaching)}) — the developer's home "
                f"must stay closed; run '{SELF_NAME} apply' to remove the grant"
            )
        else:
            report.ok(f"{cfg.dev_home} carries no grant for {agent}, access or default")
        # A home the AGENT owns is a home the agent walks into with the
        # OWNER's traverse bit, whatever the mode says about the world and the
        # group — and it can re-chmod its own directory. No ACL entry is
        # needed for that, so the scan above cannot see it.
        agent_account = self.accounts.passwd(agent)
        try:
            home_status = cfg.dev_home.stat()
        except OSError:
            home_status = None
        if (
            agent_account is not None
            and home_status is not None
            and home_status.st_uid == agent_account.uid
        ):
            report.fail(
                f"{cfg.dev_home} is owned by {agent} (uid {agent_account.uid}) — the agent is the owner "
                "of the developer's home, so it traverses it with the owner bit and can re-chmod it"
            )
        # What a NEW file in the home inherits, not a scan for named `r` entries:
        # the named-only predicate was measured to pass a home carrying
        # `default:other::r--`, which makes every file created there mode 644
        # through the traverse grant. See `home_read_grant`.
        read_grants = home_read_grant(
            home_entries,
            agent,
            self.accounts.groups_of(agent),
            owner_group=owner_group_of(cfg.dev_home),
        )
        if read_grants:
            report.fail(
                f"{cfg.dev_home} lets {agent} read files created in it; the home is meant to stay "
                "closed (the traverse grant only opens the path): " + "; ".join(read_grants)
            )
        else:
            report.ok(f"{cfg.dev_home} carries no read grant, access or default")

        read = AclSpec("user", agent, "r-x")
        agent_account = self.accounts.passwd(agent)
        agent_groups = sorted({*self.accounts.groups_of(agent), group})
        for parent in cfg.toolchain_parents:
            if not parent.is_dir():
                continue
            # The traverse grant on an intermediate directory, where the host's
            # own permissions do not open the way. Where they DO open it, an
            # entry of ours would be a second, persistent way in — and it would
            # keep the agent walking a directory the operator closed afterwards.
            facts = self._parent_facts(parent)
            if facts is None:
                continue
            if traverses_without_ours(
                facts, agent_account.uid if agent_account is not None else None, agent_groups
            ):
                entry = find_entry(facts.entries, AclSpec("user", agent, "--x"))
                if entry is None:
                    report.ok(f"{parent}: the host's own permissions open the way")
                else:
                    report.fail(
                        f"{parent}: '{entry}' is an entry of ours on a path the host already opens — "
                        "it holds the way open after the operator closes that directory again"
                    )
                continue
            # Without the grant the leaf is unreachable and only the kernel probe notices.
            self.check_grant(parent, AclSpec("user", agent, "--x"))
        for directory in cfg.read_dirs:
            if not directory.is_dir():
                # A REQUIRED shared resource that is not there. `apply` refuses it;
                # a host that lost it must not read as provisioned.
                report.fail(
                    f"required shared path is missing: {directory} — a toolchain the agent needs "
                    f"has to live under {cfg.shared_root}"
                )
                continue
            # The DEFAULT entry too: `apply` writes it, and a host whose default
            # was removed still passes an access-only check while every file the
            # toolchain installs next is unreachable.
            # The REAL directory, like the grant: the ACL of a symlinked
            # toolchain lives on its target, and that is the object to ask about.
            self.check_grant(cfg.grant_target(directory), read, read.as_default(), "read-only tool")
        for directory in cfg.optional_toolchain_dirs:
            if is_absent(directory):
                # OPTIONAL: absent on purpose, so its absence is not a failure.
                # `is_absent` asks about the ENTRY, not the target: a dangling
                # symlink is present-but-broken, and `Path.exists()` follows
                # the link — so it would be reported as absent and the broken
                # installation would stay hidden.
                report.ok(f"optional shared path is absent, as declared: {directory}")
                continue
            if not directory.is_dir():
                # Present, but NOT a directory: a malformed declaration, not an
                # absent one — reported as absent, the mistake stays hidden.
                report.fail(
                    f"optional shared path is not a directory: {directory} — a toolchain has to be a directory"
                )
                continue
            self.check_grant(cfg.grant_target(directory), read, read.as_default(), "read-only tool")

        # The grant on a shared resource is RECURSIVE: the agent reaches
        # everything under it. A grant cannot TAKE AWAY a write bit that was
        # already there, so a world-writable file INSIDE the toolchain stays
        # writable — and the root of the toolchain cannot see it. The toolchain
        # the agent is given is the host's, all the way down.
        granted = [str(cfg.grant_target(directory)) for directory in cfg.shared_dirs]
        for directory in cfg.shared_dirs:
            if not directory.is_dir():
                continue
            # The REAL directory, like the grant: the ACL of a symlinked
            # toolchain lives on its target, and `getfacl --physical` on the
            # link itself fails with ELOOP.
            tree = self._shared_tree_facts(cfg.grant_target(directory))
            if tree.problem is not None:
                report.unverified(
                    f"{directory}: the ACL of the shared toolchain could not be read ({tree.problem}), "
                    "so whether the agent can write inside it is unverified"
                )
                continue
            # The ROOT's own facts: the tree audit walks what is UNDER the shared
            # root, and the root's own entries are weighed by `apply` — a
            # default entry there says what the toolchain the host installs in
            # it NEXT will carry. A check that skipped the root would read the
            # very tree `apply` refuses as clean.
            target = cfg.grant_target(directory)
            try:
                root_status = target.stat()
                root_entries = self.read_acl(target)
            except (OSError, AgentAccountError) as error:
                report.unverified(
                    f"{target}: the ACL of the shared toolchain could not be read ({error}), "
                    "so whether the agent can write inside it is unverified"
                )
                continue
            facts = [
                PathFacts(
                    path=str(target),
                    uid=root_status.st_uid,
                    gid=root_status.st_gid,
                    mode=root_status.st_mode,
                    group_name=self._group_name(root_status.st_gid),
                    entries=tuple(root_entries),
                ),
                *tree.facts,
            ]
            agent_account = self.accounts.passwd(agent)
            agent_groups = sorted({*self.accounts.groups_of(agent), group})
            for writable in writable_paths(
                facts,
                agent,
                agent_account.uid if agent_account is not None else None,
                agent_groups,
            ):
                report.fail(
                    f"{agent} CAN write {writable.path} ({writable.reason}) — it is inside the shared "
                    "toolchain, and a writable file there is a toolchain the agent can replace"
                )
            # A HARD-LINKED file shares its inode, and the grant on a shared
            # resource is written on the inode: the file's other name — the one
            # in the developer's home, say — would carry the agent's entry too,
            # and the agent would read that file THROUGH the toolchain. The
            # other name is not something this tool can see, so the file is a
            # refusal rather than a grant.
            for linked in hard_linked_paths(facts):
                report.fail(
                    f"{linked} is a hard-linked file (it has another name elsewhere) — the grant on a "
                    f"shared resource is written on the inode, so {agent} would read that file "
                    "through the toolchain; copy the file instead of linking it"
                )
            # A SYMLINK inside the toolchain that points at the home hands the
            # agent the home's files THROUGH the toolchain: the kernel follows
            # the link, and the grant on the resource is recursive.
            for link in symlink_targets(facts):
                if is_inside_home(link.target, cfg.dev_home):
                    report.fail(
                        f"{link.path} is a symlink to {link.target}, which is inside the developer's home "
                        f"({cfg.dev_home}) — the grant on a shared resource is recursive and the kernel "
                        f"follows the link, so {agent} would reach the home's files through the toolchain"
                    )
            # A directory symlink that LEAVES the granted trees: the recursive
            # grant covers the tree it was applied to and nothing else, so the
            # target is a tree the agent was never granted — and cannot traverse
            # either, because no grant of ours reaches it.
            for link in ungranted_directory_links(facts, granted):
                if is_inside_home(link.target, cfg.dev_home):
                    continue
                report.fail(
                    f"{link.path} is a symlink to {link.target}, which is not inside any shared "
                    f"resource the agent is granted — the recursive grant covers the tree it is "
                    f"applied to, so {agent} reaches a tree it was never granted (and cannot "
                    f"traverse it either)"
                )

        # The paths the agent is given access to, but NOT the roots of the trees
        # audited above: the shared root and the directories on the way to it.
        # `apply` weighs every one of them, and a check that weighed less would
        # read the very tree `apply` refuses as clean. The shared root is where
        # the host installs the toolchain, so a default entry there says what the
        # toolchain files created in it NEXT will carry.
        audited = {cfg.grant_target(directory) for directory in cfg.shared_dirs}
        extra_paths = [
            path for path in cfg.shared_paths if cfg.grant_target(path) not in audited
        ]
        if extra_paths:
            agent_account = self.accounts.passwd(agent)
            agent_groups = sorted({*self.accounts.groups_of(agent), group})
            extra_facts: list[PathFacts] = []
            for path in extra_paths:
                target = cfg.grant_target(path)
                try:
                    status = target.stat()
                    entries = self.read_acl(target)
                except (OSError, AgentAccountError) as error:
                    report.unverified(
                        f"{target}: the ACL could not be read ({error}), so whether the agent can "
                        "write there is unverified"
                    )
                    continue
                extra_facts.append(
                    PathFacts(
                        path=str(target),
                        uid=status.st_uid,
                        gid=status.st_gid,
                        mode=status.st_mode,
                        group_name=self._group_name(status.st_gid),
                        entries=tuple(entries),
                    )
                )
            for writable in writable_paths(
                extra_facts,
                agent,
                agent_account.uid if agent_account is not None else None,
                agent_groups,
            ):
                report.fail(
                    f"{agent} CAN write {writable.path} ({writable.reason}) — it is a path on the way "
                    "to the shared toolchain, and `apply` refuses a shared path the agent can write"
                )

        # A writable worktree over a read-only object store is a worktree an agent
        # cannot commit in, so the common git dir is checked too.
        write = AclSpec("group", group, "rwx")
        for root in cfg.roots:
            # The same predicate `apply` uses: a bare repo answers
            # `--git-common-dir` with "." and used to pass here.
            if not self.git.is_worktree(root):
                report.fail(f"{root} is not a git worktree")
                continue
            try:
                common = self._common_dir(root)
            except AgentAccountError as error:
                report.fail(str(error))
                continue
            self.check_grant(root, write, write.as_default(), "git")
            # `.git` itself is `r-x`, NOT `rwx`: write on the directory is what lets
            # a fresh `config.lock` be renamed over `config`. `apply` has always
            # written it that way; `check` asking for `rwx` failed every correctly
            # provisioned host — measured on the first live apply.
            #
            # The DEFAULT entry is asked for only where `apply` writes one: a plain
            # worktree keeps its index at `.git/index`, a linked one under
            # `worktrees/` (already granted). The SAME predicate `apply` uses, so a
            # correct host cannot fail `check` — measured on the live run.
            #
            # The root is the REAL one: the configuration resolves it once, so a
            # worktree reached through a symlink is compared with the common
            # directory git reports for that same real path.
            read = AclSpec("group", group, "r-x")
            own_index = self_contained_index(common, root)
            self.check_grant(
                common, read, read.as_default() if own_index else None, "git"
            )
            # ...while the directories git actually writes must be writable.
            for writable in ("objects", "refs", "logs", "worktrees"):
                directory = common / writable
                if directory.is_dir():
                    self.check_grant(directory, write, write.as_default(), "git")
            # And the two paths that must NOT be writable there. A plan that denies
            # them and a check that never looks would certify the escalation.
            self.check_denied(common / "config", AclSpec("group", group, "rwX"))
            self.check_denied(common / "hooks", AclSpec("group", group, "rwX"))
            dot_git = root / ".git"
            if dot_git.is_file() and not dot_git.is_symlink():
                self.check_denied(dot_git, AclSpec("group", group, "rwX"))
                self.check_denied(dot_git, AclSpec("user", agent, "rwX"))
                try:
                    st = os.lstat(dot_git)
                except OSError as error:
                    report.fail(f"{dot_git}: cannot stat linked worktree pointer: {error}")
                    continue
                if st.st_mode & 0o022:
                    report.fail(f"{dot_git}: linked worktree pointer is group/world writable")
                else:
                    report.ok(f"{dot_git}: linked worktree pointer is not group/world writable")
                agent_entry = self.accounts.passwd(agent)
                if agent_entry is not None and st.st_uid == agent_entry.uid:
                    report.fail(f"{dot_git}: linked worktree pointer is owned by {agent}")
                else:
                    report.ok(f"{dot_git}: linked worktree pointer is not owned by {agent}")

    # -- behaviour ----------------------------------------------------------

    def _as_agent(self, *argv: str, stdin_text: str | None = None) -> Result:
        cfg = self.cfg
        return self.runner.capture(
            "sudo", "--non-interactive", f"--user={cfg.agent_user}", "--",
            SUDO_COMMAND, "-i", f"HOME={agent_home(self.cfg, self.accounts)}", "PATH=/usr/local/bin:/usr/bin:/bin", *argv,
            input_text=stdin_text,
        )

    def _shared_tree_facts(self, target: Path) -> SharedTreeFacts:
        """The facts of every path UNDER a shared resource.

        The second value is the reason the answer could not be given — a tree
        whose ACL could not be read is not a tree without writable files.
        """
        try:
            return SharedTreeFacts(path_facts(target, self._group_name, self.acls), None)
        except AgentAccountError as error:
            return SharedTreeFacts([], str(error))

    def agent_can(self, path: Path, bits: str) -> bool:
        """Ask `access(2)` — through `test` as the agent — one bit at a time.

        `test -r` alone passes on a mode-0644 directory that cannot be entered at
        all, so READ and TRAVERSE are separate questions.
        """
        return all(self._as_agent("test", f"-{bit}", str(path)).rc == 0 for bit in bits)

    def _is_device_node(self, path: Path) -> bool:
        """Is this path a DEVICE node at all?

        `--dev-bind` binds what the path resolves to, so a path under /dev that
        resolves to an ordinary file would put that file into the namespace.
        The question is about the OBJECT, so it is asked of the object: the
        mode, not the name.
        """
        try:
            mode = path.stat().st_mode
        except OSError:
            return False
        return stat.S_ISCHR(mode) or stat.S_ISBLK(mode)

    def _execute_as_agent(self, binary: Path) -> str:
        """Did the kernel EXECUTE this binary as the agent? `executed`/`cannot`/`unknown`.

        The binary is STARTED, not asked about: `access(2)` answers about the
        permission bits, and a file can carry them and still be unstartable — a
        script with no interpreter, a binary whose dynamic loader is gone, a
        file that is not an executable at all.

        It is started with no arguments and with a deadline, because the point
        is whether the kernel accepts it, not what it does. A program that
        waits for input must not hang `check`, so it is killed; a program that
        was killed proves it STARTED, which is the question here, so that is
        not a failure but an UNVERIFIED answer.

        Its stdin is an EMPTY pipe, not the terminal: the binary belongs to the
        agent, not to the developer's session, and it must not eat what the
        developer is typing.

        The verdict is read from the exit code AND the wording: a refused exec
        is `126`/`127` with the shell's "cannot execute" wording, while a
        program that ran and exited on its own may well use those codes too.
        """
        timeout = shutil.which("timeout")
        if timeout is None:
            # Without a deadline there is no safe way to start a program.
            return "unknown"
        result = self._as_agent(
            timeout, "--kill-after=2", str(EXECUTE_TIMEOUT), str(binary), stdin_text=""
        )
        if result.rc in (126, 127) and any(word in result.err for word in EXEC_REFUSED):
            return "cannot"
        if result.rc in (124, 137):
            # `timeout` killed it: it started, and it did not finish.
            return "unknown"
        return "executed"

    def _transition(self) -> None:
        agent = self.cfg.agent_user
        result = self._as_agent("id", "-u")
        if result.rc != 0:
            self.report.fail(f"cannot run a command as {agent} — the sudoers rule is missing or wrong")
            return
        ran_as = result.out.strip()
        if ran_as == str(agent_uid(self.cfg, self.accounts)):
            self.report.ok(f"a command runs as {agent} (uid {ran_as})")
            self.transition_ok = True
        else:
            self.report.fail(f"a command ran as uid {ran_as}, not {agent}")

    def _behaviour_probes(self) -> None:
        cfg, report = self.cfg, self.report
        agent = cfg.agent_user
        if not self.transition_ok:
            report.note("behavioural permissions unverified: the transition itself does not work yet")
            # A boundary that was not examined is not a boundary that holds. The
            # write access to the shared toolchain is one, so it is named as
            # UNVERIFIED rather than quietly left out of the report.
            report.unverified(
                f"{agent}'s write access to the shared toolchain is UNVERIFIED (needs root to run "
                f"a command as the agent): sudo -n -u {agent} test -w <shared path>"
            )
            if self.plan and self.plan.devices:
                report.unverified(
                    f"{agent}'s access to the devices the plan names "
                    f"({', '.join(self.plan.devices)}) is UNVERIFIED (needs root to run a command as "
                    f"the agent): sudo -n -u {agent} test -r <device> -a -w <device>"
                )
            return

        # An OPTIONAL toolchain that is PRESENT is a toolchain like any other:
        # it is granted, it is audited for writes, so the kernel has to be asked
        # whether the agent can actually USE it. Only its ABSENCE is optional —
        # a present one that SELinux, a mount option or a missing interpreter
        # makes unusable is a broken toolchain, and a check that never asked
        # would report success.
        present_optional = tuple(
            directory for directory in cfg.optional_toolchain_dirs if directory.is_dir()
        )
        for path in (*cfg.read_dirs, *present_optional):
            if not path.exists():
                continue
            if self.agent_can(path, "rx"):
                report.ok(f"{agent} can read and traverse {path} (kernel, not ACL text)")
            else:
                report.fail(
                    f"{agent} cannot read or traverse {path} — the ACL is present but the kernel refuses "
                    "(SELinux, a parent directory's mode, or a mount option)"
                )
        # A shared toolchain is not USABLE because a directory can be listed. The
        # agent has to be able to EXECUTE a binary in it and READ a file in it —
        # that is what "the toolchain works" means, and it is what the ACL is for.
        # Only the TOOLCHAINS are asked for an executable: a read-only DATA
        # resource named by the project plan holds files to read, and a
        # directory of datasets with nothing to run in it is a perfectly good
        # one — asking it for a binary would fail a valid configuration.
        for directory in (*cfg.executable_dirs, *present_optional):
            if not directory.is_dir():
                continue
            sample = sample_shared_files(directory)
            if sample.binary is None:
                # The probe found NOTHING to run. Skipping the two checks below
                # would certify a toolchain whose usability was never shown — a
                # check that could not answer must not pass. Measured on a shared
                # directory holding only data files: the ACL half said PASS and
                # nothing had been executed.
                #
                # An OPTIONAL resource that is PRESENT is not exempt: only its
                # ABSENCE is optional. It is granted, it is audited, and a
                # toolchain with nothing to run in it is a broken toolchain —
                # certifying it would report success for a resource that cannot
                # do its job.
                if sample.whole_tree:
                    report.fail(
                        f"no executable file was found under {directory} — the toolchain is granted, "
                        "but there is nothing to run, so its usability is not proven. Point the "
                        "toolchain at the directory that holds the executables, or declare the "
                        "resource optional"
                    )
                else:
                    report.unverified(
                        f"no executable file was found in the first {SAMPLE_LIMIT} files under "
                        f"{directory} — the tree is larger than the probe looks at, so the "
                        "toolchain's usability is not proven either way"
                    )
                continue
            binary = sample.binary
            if not self.agent_can(binary, "x"):
                report.fail(
                    f"{agent} cannot execute {binary} — the toolchain is granted but not usable"
                )
            else:
                report.ok(f"{agent} can execute {binary} (kernel, not ACL text)")
                # `test -x` asks `access(2)`, which answers about the PERMISSION
                # BITS and not about the file: a script whose interpreter is
                # missing and a binary whose loader is gone both pass it and
                # fail when they run. Only running it answers the question the
                # toolchain is actually asked about.
                verdict = self._execute_as_agent(binary)
                if verdict == "cannot":
                    report.fail(
                        f"{agent} cannot START {binary} — the kernel refused to execute it "
                        "(missing interpreter, missing loader, or not an executable file)"
                    )
                elif verdict == "unknown":
                    report.unverified(
                        f"{binary} started as {agent} but did not finish — it proves the kernel "
                        "could start it, not what it does, so its usability is not proven either way"
                    )
                else:
                    report.ok(f"{agent} ran {binary} (the kernel started it, not just the ACL text)")
            runtime = sample.runtime
            if runtime is None:
                # The tree holds ONLY executables — there is no runtime file to
                # read. The executable is what there is, so the read probe asks
                # about it, and says that is what it asked about.
                report.note(
                    f"no non-executable file under {directory}; the read probe used the executable {binary}"
                )
                runtime = binary
            if not self.agent_can(runtime, "r"):
                report.fail(
                    f"{agent} cannot read {runtime} — the toolchain is granted but not usable"
                )
            else:
                report.ok(f"{agent} can read {runtime} (kernel, not ACL text)")
        for root in cfg.roots:
            if not root.is_dir():
                continue
            if self.agent_can(root, "wx"):
                report.ok(f"{agent} can write and traverse {root} (kernel, not ACL text)")
            else:
                report.fail(f"{agent} cannot write or traverse {root} — the grant is present but the kernel refuses")

        # The shared toolchain is the HOST's data: the agent reads it and runs it,
        # and never writes it. A shared root the agent can write is a shared root
        # it can put its own files in — and a toolchain directory the agent can
        # write is a toolchain it can replace. The read-only ACL on the toolchain
        # does NOT protect its parent: a rename needs write on the DIRECTORY, not
        # on the file it replaces. The README's `root:root 0755` is an instruction
        # to the operator, not an invariant this tool enforces, so the kernel is
        # asked about every directory the agent is given access to.
        for path in cfg.shared_paths:
            if self.agent_can(path, "w"):
                report.fail(
                    f"{agent} CAN write {path} — it can replace the host's toolchain there; the "
                    "shared root has to belong to the host (root:root 0755) and be writable by "
                    "nobody but the host"
                )
            else:
                report.ok(f"{agent} cannot write {path} (kernel, not ACL text)")

        # The developer's home. A traverse grant there made every world-readable
        # file under it reachable, so the agent must not be able to traverse it AT
        # ALL — and the evidence is a KNOWN file it cannot open, not a listing it
        # failed to get.
        if self.agent_can(cfg.dev_home, "x"):
            report.fail(
                f"{agent} CAN traverse {cfg.dev_home} — every world-readable file under it is then reachable. "
                "The home must not be world-traversable (0700 or 0750) and must carry no ACL entry for the agent"
            )
        else:
            report.ok(f"{agent} cannot traverse {cfg.dev_home}")
        probed = 0
        for name in HOME_PROBE_FILES:
            candidate = cfg.dev_home / name
            if not candidate.is_file():
                continue
            probed += 1
            if self.agent_can(candidate, "r"):
                report.fail(f"{agent} CAN read {candidate} — the boundary does not hold")
            else:
                report.ok(f"{agent} cannot read {candidate}")
        if not probed:
            # Nothing to open. The traverse probe above still answers the question,
            # but it is a NOTE: the file-level evidence was not collected.
            report.note(
                f"no representative file in {cfg.dev_home} to probe "
                f"({', '.join(HOME_PROBE_FILES)}); the traverse check above still applies"
            )

        # What the traverse grant on `$HOME` means for a secret directory: `test -r`
        # on the DIRECTORY answers "can it list this", so traversal is checked
        # separately and every file inside is probed on its own. A mode-0711 `.ssh`
        # answers `test -r` with 0 while a 0644 `id_rsa` inside is readable — the
        # probe has to catch that, not the listing.
        for secret in (cfg.dev_home / ".ssh", cfg.dev_home / ".gnupg"):
            if not secret.exists():
                continue
            if self.agent_can(secret, "r"):
                report.fail(f"{agent} CAN list {secret} — the boundary does not hold")
            else:
                report.ok(f"{agent} cannot list {secret}")
            if self.agent_can(secret, "x"):
                report.fail(f"{agent} CAN traverse {secret} — a world-readable file inside it is then reachable")
            else:
                report.ok(f"{agent} cannot traverse {secret}")
            for name in sorted(os.listdir(secret)) if os.access(secret, os.R_OK) else []:
                entry = secret / name
                if entry.is_file() and self.agent_can(entry, "r"):
                    report.fail(f"{agent} CAN read {entry} — the boundary does not hold")
                elif entry.is_file():
                    report.ok(f"{agent} cannot read {entry}")

        # A behavioural probe answers "can the agent run THIS command", not "does
        # the agent hold ANY rule" — against `agent ALL=(root) NOPASSWD:
        # /usr/bin/bash`, `sudo -n true` fails while `sudo /usr/bin/bash` succeeds.
        # So a failed probe is only a PASS when the RULE LISTING (which needs root,
        # and `_sudo_rules` has already reported on it) actually answered; without
        # that it is a boundary that was not examined.
        if self._as_agent("sudo", "-n", "true").rc == 0:
            report.fail(f"{agent} CAN run sudo — it can leave its account")
        elif self.sudo_rules_verified:
            report.ok(f"{agent} cannot run sudo")
        else:
            report.unverified(
                f"{agent}'s ability to run sudo UNVERIFIED (needs root to read its rules): "
                f"sudo -n -l -U {agent}"
            )
        # `docker` is root-equivalent even without sudo.
        if shutil.which("docker"):
            if self._as_agent("docker", "ps").rc == 0:
                report.fail(f"{agent} CAN talk to the docker daemon — that is root equivalent")
            else:
                report.ok(f"{agent} cannot use docker")
        if Path("/dev/kvm").exists():
            if self._as_agent("test", "-w", "/dev/kvm").rc == 0:
                report.fail(f"{agent} CAN write /dev/kvm — the emulator boundary is open")
            else:
                report.ok(f"{agent} cannot write /dev/kvm")

        # The devices the PLAN names. `--dev-bind` makes a node VISIBLE inside
        # the namespace and grants nothing: measured on this host, the same
        # process got the same answers inside and outside, so the access
        # decision is the HOST's, applied to the agent's real uid and groups.
        # The kernel is asked here, as the agent, because a plan that promises
        # a device the agent cannot open is a promise the host does not keep —
        # and `run` refuses such a launch.
        #
        # THE SAME REQUIREMENT AS `run`: the node has to BE a device node, and
        # the agent has to be able to OPEN it read/write. A device capability
        # means the node can be used as a device — `/dev/kvm` opened read-only
        # is not a hypervisor — so read/write is what the capability is.
        for device in self.plan.devices if self.plan else ():
            path = Path(device)
            if not path.exists():
                report.fail(f"the plan names {device}, which this host does not have")
            elif not self._is_device_node(path):
                report.fail(
                    f"the plan names {device}, which is not a device node — `run` refuses it, "
                    "because `--dev-bind` binds what the path resolves to"
                )
            elif self.agent_can(path, "rw"):
                report.ok(f"{agent} can open {device} read/write (kernel, not the plan's word for it)")
            else:
                report.fail(
                    f"{agent} CANNOT open {device} read/write — the plan declares it, and the "
                    "namespace grants no access the host does not"
                )

    # -- the shared `heavy` pool --------------------------------------------

    def _pool_file(
        self,
        path: Path,
        gid: int | None,
        *,
        group_writable: bool,
        group_readable: bool = False,
        directory: bool = False,
    ) -> None:
        """One entry of the shared pool: who owns it, and who may write it.

        ROOT owns every entry, because an entry either identity can REPLACE is
        an entry the budget is not written in: a replaced slot file is a second
        inode, and two inodes are two locks, which is exactly how a pool
        oversubscribes.

        The group may WRITE the slot files (both identities have to open them
        and take the `flock`) and may NOT write the directories or the budget
        file: a group-writable directory is a directory a participant can put a
        slot file of its own into, and a group-writable budget is a ceiling one
        identity can raise for the other.

        A slot file has to be group READABLE as well: MEASURED on `heavy`
        v0.1.2, it opens a slot file read/write, so a slot the group may write
        but not read is a slot `heavy` cannot open at all.

        The world may write nothing at all. A world-writable shared lock
        directory is the one thing this pool may never become.
        """
        report = self.report
        try:
            info = os.lstat(path)
        except OSError as error:
            report.fail(f"{path}: cannot stat ({error.strerror or error})")
            return
        if directory and not stat.S_ISDIR(info.st_mode):
            report.fail(f"{path} is not a directory")
            return
        if not directory and not stat.S_ISREG(info.st_mode):
            report.fail(f"{path} is not a regular file")
            return
        if info.st_uid != 0:
            report.fail(f"{path} is owned by uid {info.st_uid}, not by root")
        if gid is not None and info.st_gid != gid:
            report.fail(
                f"{path} is not owned by the {self.cfg.agent_group} group (gid {info.st_gid}, "
                f"expected {gid})"
            )
        if info.st_mode & stat.S_IWOTH:
            report.fail(f"{path} is world writable — a shared lock directory never is")
        elif group_writable:
            if not info.st_mode & stat.S_IWGRP:
                report.fail(f"{path} is not group writable — neither identity could open it")
        elif info.st_mode & stat.S_IWGRP:
            report.fail(f"{path} is group writable — a participant could change the pool itself")
        if group_readable and not info.st_mode & stat.S_IRGRP:
            report.fail(
                f"{path} is not group readable — `heavy` opens a slot file read/write, so the group "
                "has to be able to read it as well as write it"
            )

    def _shared_pool(self) -> None:
        """The pool the developer and the agent both count against.

        Every verdict here is about a SHARED directory, so the rules are the
        shared ones: root owns it, the collaboration group may use it, and
        nobody may extend it. The budget is one file both identities read, so
        the two cannot disagree about how many slots there are.

        A pool that is NOT THERE is a NOTE, not a failure: the launcher falls
        back to the agent's own private pool and says so on the way out, so
        nothing is silently shared and nothing is silently broken. A pool that
        IS there and is not what it has to be IS a failure — that is a broken
        budget, and a broken budget is how a pool oversubscribes.
        """
        cfg, report = self.cfg, self.report
        group = self.accounts.group(cfg.agent_group)
        gid = group.gid if group else None
        base, pool = base_dir(cfg), pool_dir(cfg)
        # A LINK at the pool's path is a failure of its own, and it is asked
        # about the ENTRY: `Path.is_dir()` follows the link, so a link with no
        # directory behind it would be reported as "not provisioned" — a note —
        # and a link with one would be inspected as if it were the pool.
        # `apply` refuses such a path, and so does this.
        #
        # The three answers are told apart: an entry that is NOT THERE is
        # absence, an entry that is there and is not a real directory is a
        # FAILURE, and an entry this reader CANNOT INSPECT is neither — it is
        # UNVERIFIED, because "I could not look" is not "it is not there". The
        # old handler caught every `OSError` and carried on, so an
        # uninspectable pool fell through to the "not provisioned" NOTE and a
        # broken pool was reported as an ordinary unprovisioned host.
        absent: list[Path] = []
        for path in (base, pool):
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                absent.append(path)
                continue
            except OSError as error:
                report.unverified(
                    f"cannot inspect {path} ({error.strerror or error}) — whether the shared heavy "
                    "pool is provisioned is unverified"
                )
                return
            if stat.S_ISLNK(info.st_mode):
                report.fail(
                    f"{path} is a symlink — the pool's path has to be a real directory, and a link "
                    "there would have the ownership and the mode of whatever it points at changed"
                )
                return
            if not stat.S_ISDIR(info.st_mode):
                report.fail(
                    f"{path} is not a real directory — the pool's path has to be a directory, and a "
                    "file, a link or a device there is a broken pool, not an absent one"
                )
                return
        if absent:
            report.note(
                f"the shared heavy pool is not provisioned ({pool}) — the agent counts against its own "
                f"private pool, so the developer and the agent do NOT share a budget; run "
                f"'{SELF_NAME} apply' to create one"
            )
            return
        self._pool_file(base, gid, group_writable=False, directory=True)
        self._pool_file(pool, gid, group_writable=False, directory=True)
        budget = read_budget(cfg)
        if budget is None:
            report.fail(
                f"{budget_path(cfg)} does not carry a usable slot budget — the shared pool is broken; "
                "remove it and re-run apply, or put the slot count back into the file"
            )
            return
        slots = existing_slots(cfg)
        # An entry that is NAMED like a slot and is not a plain file is named
        # before the count is compared: `heavy` opens `slot-N`, so a link
        # there is a file the pool opens instead of a slot, and the count
        # would say "the budget agrees" about a pool that is not one.
        rogue = entries_that_are_not_slots(cfg)
        if rogue:
            for path in rogue:
                report.fail(
                    f"{path} is not a regular file — the pool holds plain slot files, or `heavy` opens "
                    "whatever such an entry points at"
                )
            return
        # The slot files ARE the budget: `heavy` creates the ones that are
        # missing, and it cannot create them in a directory the group may not
        # write — so a pool whose files and whose budget disagree is a pool
        # where a participant waits for a slot that will never arrive.
        if slots != list(range(budget)):
            report.fail(
                f"the pool holds slot file(s) {slots or '[]'} and the budget says {budget} — the slot "
                "files must be slot-0 … slot-N-1, or `heavy` cannot open the pool"
            )
            return
        for number in slots:
            # The slot file is the lock AND the holder record: `heavy` opens it
            # read/write, flocks it, and writes the pid, the timestamp and the
            # command into it. So it has to be readable and writable by the
            # participant — and it has to be there already, because creating it
            # needs write permission on the DIRECTORY, which the group does not
            # have, and must not have.
            self._pool_file(pool / f"slot-{number}", gid, group_writable=True, group_readable=True)
        self._pool_file(budget_path(cfg), gid, group_writable=False)
        report.ok(f"the shared heavy pool holds {budget} slot(s) at {pool}")
        if not self.transition_ok:
            report.note(
                "the agent's access to the pool is unverified: the transition itself does not work yet"
            )
            return
        # The kernel, not the modes: what `heavy` does is open the slot file
        # read/write — the flock is taken on it, and the holder record is
        # written INTO it. Both identities have to be able to do that, and only
        # the kernel can answer it.
        #
        # EVERY slot is probed, not just the first one: the modes are a
        # declaration and the kernel is the fact, and a slot the modes call
        # group read/write can still be unreachable — a different mount, a
        # different parent directory, SELinux — while its neighbours are not.
        unreachable = [
            pool / f"slot-{number}" for number in slots if not self.agent_can(pool / f"slot-{number}", "rw")
        ]
        if unreachable:
            report.fail(
                f"{self.cfg.agent_user} cannot open {', '.join(str(slot) for slot in unreachable)} "
                "read/write — the modes say so, the kernel does not (SELinux, a parent directory's mode, "
                "or a mount option)"
            )
        else:
            report.ok(
                f"{self.cfg.agent_user} can open every one of the {len(slots)} slot(s) read/write "
                "(kernel, not modes)"
            )
        # The budget is a file BOTH identities read: it is how the developer
        # and the agent agree on how many slots there are. A budget the agent
        # cannot read is a budget the two identities cannot agree on — one of
        # them counts against a number the other never saw. The mode says
        # 0644; the kernel is asked.
        if not self.agent_can(budget_path(cfg), "r"):
            report.fail(
                f"{self.cfg.agent_user} cannot read {budget_path(cfg)} — the budget is the file both "
                "identities count against, and a budget one of them cannot read is a budget they can "
                "disagree about"
            )
        else:
            report.ok(f"{self.cfg.agent_user} can read {budget_path(cfg)} (the shared budget)")

    # -- the resource limits ------------------------------------------------

    def _manager_available(self) -> bool | None:
        """Whether the AGENT's own manager can hold the scope, or None.

        The scope is what makes the agent's process tree a unit, so the manager
        is needed for every launch — with or without limits.

        It is the SAME predicate the launcher uses: the tool that creates the
        scope has to be there, at the absolute path the launcher puts in its
        argv, AND the manager has to be able to hold it. A socket on its own
        is not enough, and a check that certifies a host whose `run` refuses
        is a check that lies.

        THE AGENT'S MANAGER, AND NOT THE DEVELOPER'S: a manager belongs to ONE
        user and answers that user and nobody else, so a scope created in the
        developer's manager does not hold the agent's tree — MEASURED on this
        host: the unit was gone (`LoadState=not-found`) after the uid
        transition, the agent's process sat in the session scope systemd gives
        a process that changed its uid, and the declared limits were not
        applied to it (`memory.max` = `max`).

        None when it CANNOT BE ESTABLISHED: the agent's account is not on the
        host, or its processes could not be read, so the directory their
        manager listens in is not known here. "I cannot be told" is neither a
        yes nor a no, and a check that turns it into a no reports a host as
        broken that may be perfectly fine.
        """
        agent = self.accounts.passwd(self.cfg.agent_user)
        if agent is None:
            return False
        return scope_reachable(agent.uid)

    def _scope_probe(self, properties: Sequence[tuple[str, str]]) -> Result:
        """Create a scope as the AGENT and run the probe inside it.

        The probe runs in the agent's OWN user manager: that is the manager
        the launcher creates the agent's scope in, and a verdict about a
        different manager would be about a different host — and, worse, about
        a manager that cannot hold the tree at all.

        So the manager is ADDRESSED the way the launcher will address it: the
        scope is created INSIDE the `sudo` transition, by the identity that
        owns it, with the agent's own runtime directory in the environment.
        That is the production path itself, and the probe is the same command
        the launch runs — only the command inside the scope is a reader
        instead of the agent's work.

        AND THERE IS NO FALLBACK. A check that answers about a manager the
        launch will never reach certifies a launch that cannot start: the
        launch reaches the agent's own manager, and if that one is gone the
        launch refuses. So the probe asks that manager and reports what it
        says.
        """
        cfg = self.cfg
        agent = self.accounts.passwd(cfg.agent_user)
        if agent is None:
            return Result(rc=1, out="", err=f"no {cfg.agent_user} account")
        unit = f"agent-check-{os.getpid()}"
        scope = scope_argv(unit, properties, probe_command())
        directory = agent_runtime_dir(agent.uid)
        if os.geteuid() == agent.uid:
            # The agent's own session: the manager is right there, and it is
            # the one the launcher will reach — so it is the only one the
            # probe may ask. A fallback would certify a manager the launch
            # will never use.
            argv = ("/usr/bin/env", f"XDG_RUNTIME_DIR={directory}", *scope)
        else:
            # As anybody else — the developer or root: the agent's manager,
            # reached AS the agent, because systemd's user manager only
            # answers the user it belongs to. The transition is the one the
            # launch itself uses, so it needs no rule of its own.
            argv = (
                "sudo", "--non-interactive", f"--user={cfg.agent_user}", "--",
                "/usr/bin/env", "-i", f"XDG_RUNTIME_DIR={directory}", *scope,
            )
        return self.runner.capture(*argv)

    def _resource_limits(self) -> None:
        """Whether the limits the host policy declares are ENFORCED.

        The declaration is a request; the cgroup is the answer. So a scope is
        created with the SAME properties and the kernel's own limits are read
        back from INSIDE it — a scope cannot be told to stay after its command
        exits (`--remain-after-exit` is refused in scope mode), so it is gone
        before `systemctl show` could ask it anything.

        The probe runs as the AGENT, in the agent's own user manager: that is
        the manager the launcher creates the agent's scope in, and a verdict
        about a different manager would be about a different host — and about
        a manager that cannot hold the agent's tree at all.
        """
        cfg, report = self.cfg, self.report
        try:
            limits = read_host_limits(cfg.host_policy_path)
        except AgentAccountError as error:
            report.fail(f"the host policy's resource limits cannot be trusted: {error}")
            return
        available = self._manager_available()
        if available is None:
            report.unverified(
                f"the {self.cfg.agent_user} account's systemd user manager could not be established "
                "here — the account is not on this host, so the directory the manager listens in is "
                "not known to this check"
            )
            return
        if not available:
            report.fail(
                f"the {self.cfg.agent_user} account has no systemd user manager (or no systemd-run to "
                "reach it with), so an agent session cannot be tracked and terminated as a unit — "
                "`run` will refuse"
            )
            return
        if limits is None:
            # The scope is checked even when the policy declares no limits: it is
            # not only the cap, it is the unit that owns the agent's process
            # tree. A host that cannot hold one is a host whose `run` refuses,
            # and a check that passes such a host certifies a lifecycle
            # management that does not work.
            result = self._scope_probe(())
            if result.rc == 3:
                # The manager the launch will reach could not be established:
                # the boundary was not examined, and that is not a pass and
                # not a failure.
                report.unverified(
                    f"the scope could not be examined here: {(result.err or result.out).strip()} — "
                    "the agent's manager, which the launch will reach, is not known to this check"
                )
                return
            if result.rc != 0:
                detail = (result.err or result.out).strip() or f"exit {result.rc}"
                report.fail(
                    f"a scope cannot be created here: systemd-run failed ({detail}) — `run` will refuse"
                )
                return
            report.note(
                "the host policy declares no resource limits — an agent session runs in a scope "
                "without a cap (`heavy` coordinates, it does not cap). The scope is the unit that "
                "tracks and terminates the agent's process tree, and that does not need a "
                "controller: it works on every hierarchy"
            )
            report.ok("a scope can be created here, so the agent's process tree is one unit")
            return
        result = self._scope_probe(limits.systemd_properties())
        if result.rc == 3:
            report.unverified(
                f"the declared limits could not be examined here: {(result.err or result.out).strip()} — "
                "the agent's manager, which the launch will reach, is not known to this check"
            )
            return
        if result.rc != 0:
            detail = (result.err or result.out).strip() or f"exit {result.rc}"
            report.fail(f"the declared limits could not be enforced here: systemd-run failed ({detail})")
            return
        lines = result.out.strip().splitlines()
        try:
            observed = json.loads(lines[-1])
        except (ValueError, IndexError):
            report.fail(f"the declared limits could not be read back: {result.out.strip()!r}")
            return
        hierarchy = observed.get("hierarchy")
        if hierarchy != "unified":
            # The probe reads the UNIFIED hierarchy's files. A host that runs
            # the legacy (v1) controllers — or a hybrid of the two — has no
            # `cpu.max` and no `memory.max` to read.
            #
            # AND THE MANAGER THAT HOLDS THIS SCOPE IS THE AGENT'S OWN USER
            # MANAGER, so the limits are not merely unverifiable here: systemd
            # does not grant the controllers to an unprivileged service on the
            # legacy hierarchy at all (systemd.resource-control(5): "access to
            # the specified controllers will not be granted to unprivileged
            # services on the legacy hierarchy, even when requested"), and on a
            # hybrid host this tool cannot establish which controllers the
            # manager applies. So the answer is UNVERIFIED, not FAIL — the
            # limits are DECLARED to systemd, and this tool does not read the
            # v1 path back — and the LAUNCH refuses a host that declares
            # limits it cannot enforce.
            which = "the legacy cgroup v1" if hierarchy == "legacy" else (
                "a hybrid" if hierarchy == "hybrid" else "an unknown"
            )
            report.unverified(
                f"this host runs {which} cgroup hierarchy, not the unified cgroup v2 one, so the "
                "declared limits cannot be read back from the cgroup's own files — and a systemd USER "
                "manager may not enforce resource control there at all: systemd.resource-control(5) "
                "says the controllers are not granted to unprivileged services on the legacy "
                "hierarchy, even when requested. The limits are DECLARED to systemd; they are not "
                "VERIFIED here, and `run` will REFUSE a launch that declares limits on this "
                "hierarchy. The scope itself still tracks and terminates the agent's process tree "
                "as a unit."
            )
            return
        for name, value in limits.systemd_properties():
            control = CONTROL_FILES[name]
            expected = expected_value(name, value)
            actual = observed.get(control)
            if actual == expected:
                report.ok(f"{control} = {actual} — {name}={value} is enforced by the cgroup")
            else:
                report.fail(
                    f"{control} is {actual!r}, not {expected!r} — the declared {name}={value} is not "
                    "what the kernel enforces"
                )
