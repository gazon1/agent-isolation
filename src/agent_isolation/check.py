"""`check`: every acceptance criterion as a verdict. Needs no root.

Three outcomes, not two — a check that could not answer is not a check that passed,
which is why `Report` has UNVERIFIED and the exit code distinguishes it.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
from collections.abc import Sequence
from pathlib import Path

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
    AclSpec,
    bits_cover,
    find_entry,
    home_read_grant,
    owner_group_of,
    parse_getfacl,
)
from .config import Config
from .errors import SELF_NAME, AgentAccountError
from .git import Git
from .heavy import base_dir, budget_path, existing_slots, pool_dir, read_budget
from .policy import read_host_limits
from .runner import Result, Runner
from .systemd import CONTROL_FILES, expected_value, probe_command, scope_argv, scope_creatable


class Report:
    """Three outcomes, not two. The THIRD one is why this is not a bool.

    A check that could not answer is not a check that passed. Collapsing "unknown"
    into "PASS" certifies an unverified security boundary, and collapsing it into
    "FAIL" reports a correctly provisioned host as broken. They are different facts
    and they get different exit codes.

    Only the SECURITY-BOUNDARY verdicts use UNVERIFIED. A note about the developer's
    group membership, or about behaviour probes that could not run because the
    transition is broken, describes the RUN rather than an unchecked boundary — and
    in the transition case a FAIL already reports the real problem.
    """

    def __init__(self) -> None:
        self.verdicts: list[tuple[str, str]] = []

    def _add(self, level: str, message: str) -> None:
        self.verdicts.append((level, message))
        print(f"{level} {message}")

    def ok(self, message: str) -> None:
        self._add("PASS", message)

    def fail(self, message: str) -> None:
        self._add("FAIL", message)

    def note(self, message: str) -> None:
        self._add("NOTE", message)

    def unverified(self, message: str) -> None:
        self._add("UNVERIFIED", message)

    @property
    def failures(self) -> list[str]:
        return [m for level, m in self.verdicts if level == "FAIL"]

    @property
    def failed(self) -> bool:
        return bool(self.failures)

    @property
    def unverified_checks(self) -> list[str]:
        return [m for level, m in self.verdicts if level == "UNVERIFIED"]

    def count(self, level: str) -> int:
        return sum(1 for name, _ in self.verdicts if name == level)


class Checker:
    """`check`. Reads the host and prints verdicts; changes nothing, so it needs no
    git store to write to — only the same worktree predicate `apply` used."""

    def __init__(self, cfg: Config, runner: Runner, accounts: SystemAccounts, git: Git):
        self.cfg = cfg
        self.runner = runner
        self.accounts = accounts
        self.git = git
        self.report = Report()
        # Set by the first probe that shows the transition itself works. Every "the
        # agent could NOT do X" verdict is meaningless without it: an agent that can
        # run nothing at all also cannot run `sudo`, and reporting that as a PASS
        # would certify a wall as a door.
        self.transition_ok = False
        # Set when the sudo RULE LISTING was actually read. A behavioural probe can
        # only ever answer "this command is authorized", never "no rule exists", so
        # `cannot run sudo` is a PASS only on top of an inspected policy.
        self.sudo_rules_verified = False

    def run(self) -> int:
        self._account()
        self._privileged_groups()
        self._seam()
        self._sudo_rules()
        self._acls()
        self._transition()
        # And now ask the KERNEL, not `getfacl`: access(2) also weighs SELinux, the
        # modes of every parent directory and the mount options.
        self._behaviour_probes()
        self._shared_pool()
        self._resource_limits()
        return self._verdict()

    def _verdict(self) -> int:
        """The exit code, and a summary that says which kind of answer this is.

        Checked before "every invariant holds", because a run with an unexamined
        boundary must not print that sentence. 3 is deliberately not 1: a caller
        needs to tell "the boundary is broken" from "the boundary was not examined",
        and automation that treats 0 as "verified" must not see it here.
        """
        report = self.report
        passes = report.count("PASS")
        unverified = len(report.unverified_checks)
        if report.failed:
            print(
                f"=== {len(report.failures)} invariant(s) DO NOT hold "
                f"({passes} passed, {unverified} unverified) ==="
            )
            return 1
        if unverified:
            print(
                f"=== {unverified} check(s) could NOT be verified "
                f"({passes} passed) — the boundary is not certified ==="
            )
            for message in report.unverified_checks:
                print(f"    unverified: {message}")
            print(f"=== re-run as root to verify them: sudo -n {SELF_NAME} check ... ===")
            return 3
        print(f"=== every invariant holds ({passes} checks) ===")
        return 0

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
        rules, understood = classify_sudo_listing(result.out)
        if rules:
            self.report.fail(f"{agent} holds a sudo rule — it can leave its account: " + "; ".join(rules))
            return
        if not understood:
            self.report.unverified(
                f"{agent}'s sudo rights UNVERIFIED: the listing is not one this check "
                f"recognises — run as root and inspect `sudo -n -l -U {agent}` by hand"
            )
            return
        self.sudo_rules_verified = True
        self.report.ok(f"{agent} holds no sudo rule")

    # -- ACLs ---------------------------------------------------------------

    def read_acl(self, path: Path) -> list[AclEntry]:
        result = self.runner.capture("getfacl", "--absolute-names", str(path))
        if result.rc != 0:
            detail = (result.err or result.out).strip() or f"exit {result.rc}"
            raise AgentAccountError(f"{path}: cannot read ACLs with getfacl ({detail})")
        # Output that is neither entries nor `# file:` headers is not an empty ACL:
        # it is an answer we could not read, and calling it "no entry" reported a
        # FAIL for the wrong reason on a host where `getfacl` misbehaved.
        entries = parse_getfacl(result.out)
        if result.out.strip() and not entries and "# file:" not in result.out:
            raise AgentAccountError(
                f"{path}: cannot read ACLs with getfacl (unexpected output)"
            )
        return entries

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

    def _acls(self) -> None:
        cfg, report = self.cfg, self.report
        agent, group = cfg.agent_user, cfg.agent_group
        self.check_grant(cfg.dev_home, AclSpec("user", agent, "--x"))
        # What a NEW file in the home inherits, not a scan for named `r` entries:
        # the named-only predicate was measured to pass a home carrying
        # `default:other::r--`, which makes every file created there mode 644
        # through the traverse grant. See `home_read_grant`.
        try:
            home_entries = self.read_acl(cfg.dev_home)
        except AgentAccountError as error:
            report.fail(str(error))
            home_entries = []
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
        for parent in cfg.toolchain_parents:
            if parent.is_dir():
                # The traverse grant on an intermediate directory; without it the
                # leaf is unreachable and only the kernel probe notices.
                self.check_grant(parent, AclSpec("user", agent, "--x"))
        for directory in cfg.read_dirs:
            if directory.is_dir():
                # The DEFAULT entry too: `apply` writes it, and a host whose default
                # was removed still passes an access-only check while every file the
                # toolchain installs next is unreachable.
                self.check_grant(directory, read, read.as_default(), "read-only tool")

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
                common = self.git.common_dir(root)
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
            # `worktrees/` (already granted). Same predicate as `calculate_grants`, so a
            # correct host cannot fail `check` — measured on the live run.
            read = AclSpec("group", group, "r-x")
            self_contained_index = common == Path(os.path.realpath(root)) / ".git"
            self.check_grant(
                common, read, read.as_default() if self_contained_index else None, "git"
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
            dot_git = Path(os.path.realpath(root)) / ".git"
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

    def _as_agent(self, *argv: str) -> Result:
        cfg = self.cfg
        return self.runner.capture(
            "sudo", "--non-interactive", f"--user={cfg.agent_user}", "--",
            SUDO_COMMAND, "-i", f"HOME={agent_home(self.cfg, self.accounts)}", "PATH=/usr/local/bin:/usr/bin:/bin", *argv,
        )

    def agent_can(self, path: Path, bits: str) -> bool:
        """Ask `access(2)` — through `test` as the agent — one bit at a time.

        `test -r` alone passes on a mode-0644 directory that cannot be entered at
        all, so READ and TRAVERSE are separate questions.
        """
        return all(self._as_agent("test", f"-{bit}", str(path)).rc == 0 for bit in bits)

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
            return

        for path in cfg.read_dirs:
            if not path.exists():
                continue
            if self.agent_can(path, "rx"):
                report.ok(f"{agent} can read and traverse {path} (kernel, not ACL text)")
            else:
                report.fail(
                    f"{agent} cannot read or traverse {path} — the ACL is present but the kernel refuses "
                    "(SELinux, a parent directory's mode, or a mount option)"
                )
        for root in cfg.roots:
            if not root.is_dir():
                continue
            if self.agent_can(root, "wx"):
                report.ok(f"{agent} can write and traverse {root} (kernel, not ACL text)")
            else:
                report.fail(f"{agent} cannot write or traverse {root} — the grant is present but the kernel refuses")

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
        if not base.is_dir() or not pool.is_dir():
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

    # -- the resource limits ------------------------------------------------

    def _manager_available(self) -> bool:
        """Whether the developer can hold the agent's scope.

        The scope is what makes the agent's process tree a unit, so the manager
        is needed for every launch — with or without limits.

        It is the SAME predicate the launcher uses: the tool that creates the
        scope has to be there, at the absolute path the launcher puts in its
        argv, AND the manager has to be there. A socket on its own is not
        enough, and a check that certifies a host whose `run` refuses is a
        check that lies.
        """
        dev = self.accounts.passwd(self.cfg.dev_name)
        return dev is not None and scope_creatable(dev.uid)

    def _scope_probe(self, properties: Sequence[tuple[str, str]]) -> Result:
        """Create a scope as the DEVELOPER and run the probe inside it.

        The probe runs in the developer's own user manager: that is the manager
        the launcher creates the agent's scope in, and a verdict about a
        different manager would be about a different host.
        """
        cfg = self.cfg
        dev = self.accounts.passwd(cfg.dev_name)
        if dev is None:
            return Result(rc=1, out="", err=f"no {cfg.dev_name} account")
        runtime = f"/run/user/{dev.uid}"
        unit = f"agent-check-{os.getpid()}"
        scope = scope_argv(unit, properties, probe_command())
        if os.geteuid() == dev.uid:
            # The developer's own session: the manager is right there.
            argv = ("/usr/bin/env", f"XDG_RUNTIME_DIR={runtime}", *scope)
        else:
            # As root: the developer's manager, reached as the developer —
            # systemd's user manager only answers the user it belongs to.
            argv = (
                "sudo", "--non-interactive", f"--user={cfg.dev_name}", "--",
                "/usr/bin/env", "-i", f"XDG_RUNTIME_DIR={runtime}", *scope,
            )
        return self.runner.capture(*argv)

    def _resource_limits(self) -> None:
        """Whether the limits the host policy declares are ENFORCED.

        The declaration is a request; the cgroup is the answer. So a scope is
        created with the SAME properties and the kernel's own limits are read
        back from INSIDE it — a scope cannot be told to stay after its command
        exits (`--remain-after-exit` is refused in scope mode), so it is gone
        before `systemctl show` could ask it anything.

        The probe runs as the DEVELOPER, in the developer's own user manager:
        that is the manager the launcher creates the agent's scope in, and a
        verdict about a different manager would be about a different host.
        """
        cfg, report = self.cfg, self.report
        try:
            limits = read_host_limits(cfg.host_policy_path)
        except AgentAccountError as error:
            report.fail(f"the host policy's resource limits cannot be trusted: {error}")
            return
        if not self._manager_available():
            report.fail(
                "the developer has no systemd user manager (or no systemd-run to reach it with), so an "
                "agent session cannot be tracked and terminated as a unit — `run` will refuse"
            )
            return
        if limits is None:
            # The scope is checked even when the policy declares no limits: it is
            # not only the cap, it is the unit that owns the agent's process
            # tree. A host that cannot hold one is a host whose `run` refuses,
            # and a check that passes such a host certifies a lifecycle
            # management that does not work.
            result = self._scope_probe(())
            if result.rc != 0:
                detail = (result.err or result.out).strip() or f"exit {result.rc}"
                report.fail(
                    f"a scope cannot be created here: systemd-run failed ({detail}) — `run` will refuse"
                )
                return
            report.note(
                "the host policy declares no resource limits — an agent session runs in a scope "
                "without a cap (`heavy` coordinates, it does not cap)"
            )
            report.ok("a scope can be created here, so the agent's process tree is one unit")
            return
        result = self._scope_probe(limits.systemd_properties())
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
