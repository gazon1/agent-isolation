"""The host's identities: passwd/group records, and the boundary they define.

The records come through NSS (`pwd`/`grp`), so sssd/ldap accounts count too. The
predicates below are PURE readings of those records: `apply` refusing a host and
`check` reporting on it call the same function, which is what keeps the two from
disagreeing. None of them changes anything.
"""

from __future__ import annotations

import errno
import grp
import os
import pwd
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

from .config import SUDO_COMMAND, Config, is_within
from .errors import SELF_NAME, AgentAccountError
from .runner import Result, Runner

# Root-equivalent or device-owning. `docker` alone defeats every file permission;
# `disk` exposes block devices, `lxd`/`incus-admin` grant container-root paths.
PRIVILEGED_GROUPS = ("wheel", "docker", "kvm", "disk", "lxd", "incus-admin")
#: The `passwd --status` states this tool understands. P and NP are both usable
#: credentials and both get locked; L is already locked and is left alone.
PASSWORD_STATES = ("P", "L", "NP")
#: The subset that `apply` must lock. NP at the end of a pipe is not "locked",
#: it is "no password" — one `nullok` PAM line away from a login.
LOCKABLE_PASSWORD_STATES = ("P", "NP")


@dataclass(frozen=True)
class PasswdEntry:
    name: str
    uid: int
    gid: int
    home: str
    shell: str


@dataclass(frozen=True)
class GroupEntry:
    name: str
    gid: int
    members: tuple[str, ...]


class SystemAccounts:
    """The passwd/group databases, through NSS (so sssd/ldap accounts count too)."""

    @staticmethod
    def _pw(p: pwd.struct_passwd) -> PasswdEntry:
        return PasswdEntry(p.pw_name, p.pw_uid, p.pw_gid, p.pw_dir, p.pw_shell)

    @staticmethod
    def _gr(g: grp.struct_group) -> GroupEntry:
        return GroupEntry(g.gr_name, g.gr_gid, tuple(g.gr_mem))

    def passwd(self, name: str) -> PasswdEntry | None:
        try:
            return self._pw(pwd.getpwnam(name))
        except KeyError:
            return None

    def group(self, name: str) -> GroupEntry | None:
        try:
            return self._gr(grp.getgrnam(name))
        except KeyError:
            return None

    def group_by_gid(self, gid: int) -> GroupEntry | None:
        try:
            return self._gr(grp.getgrgid(gid))
        except KeyError:
            return None

    def all_passwd(self) -> list[PasswdEntry]:
        return [self._pw(p) for p in pwd.getpwall()]

    def processes_of(self, uid: int) -> list[int]:
        """Every process that runs as UID, as the kernel says.

        The question the preconditions ask: is this identity busy right now?
        A process directory in `/proc` belongs to the process's REAL user, so
        the answer is one `stat` per process — and it is the answer for the
        whole host, not only for the processes this reader may look at.

        TWO OUTCOMES, and only one of them is a list.

        A process that DISAPPEARS while the list is being read is not there
        any more: it is skipped, because a process that is gone cannot be
        holding anything.

        A process this reader CANNOT INSPECT is not a process that is gone.
        "I could not look" is not "there are none": an empty list is the
        answer "this identity is idle", and the precondition that depends on
        it is the one that keeps the shared pool from being changed under a
        live session. So every error that is NOT a disappearance is a
        REFUSAL — the enumeration of `/proc` itself included.
        """
        pids: list[int] = []
        try:
            entries = list(os.scandir("/proc"))
        except OSError as error:
            raise AgentAccountError(
                f"cannot enumerate the processes of this host: {error.strerror or error}. "
                "\"I could not look\" is not \"there are none\": an identity whose processes cannot "
                "be listed cannot be declared idle, and the shared pool must not be changed under "
                "a session that may still be running."
            ) from None
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                owner = entry.stat().st_uid
            except OSError as error:
                if error.errno in (errno.ENOENT, errno.ESRCH):
                    continue
                raise AgentAccountError(
                    f"cannot inspect the process {entry.name}: {error.strerror or error}. "
                    "\"I could not look\" is not \"it is gone\": a process this reader cannot "
                    "inspect may still be holding the pool, and the shared pool must not be changed "
                    "under a session that may still be running."
                ) from None
            if owner != uid:
                continue
            pids.append(int(entry.name))
        return pids

    def groups_of(self, name: str) -> list[str]:
        """EVERY group of the identity — primary first — like `id -Gn`.

        `getent group` lists supplementary members only: an account whose primary
        gid is `docker` does not appear there at all, and a primary group is
        exactly as root-equivalent as a supplementary one.
        """
        entry = self.passwd(name)
        if entry is None:
            return []
        names = []
        for gid in os.getgrouplist(name, entry.gid):
            group = self.group_by_gid(gid)
            if group is not None:
                names.append(group.name)
        return names

    def supplementary_groups(self, name: str) -> list[str]:
        """The groups `usermod -G` manages: everything except the primary one."""
        entry = self.passwd(name)
        if entry is None:
            return []
        primary = self.group_by_gid(entry.gid)
        return [g for g in self.groups_of(name) if primary is None or g != primary.name]

    def primary_group(self, name: str) -> str | None:
        entry = self.passwd(name)
        group = self.group_by_gid(entry.gid) if entry else None
        return group.name if group else None

    def current_user(self) -> str:
        return pwd.getpwuid(os.geteuid()).pw_name


#: The permission bits the kernel's own rule is asked about: write is 2,
#: read is 4, execute is 1.
WRITE = 2
READ = 4
EXEC = 1


def may_use(path: Path, uid: int, gids: frozenset[int], want: int) -> bool:
    """May the identity (UID, GIDS) use PATH the way WANT says?

    The permission bits are read the way the kernel reads them: the OWNER's
    bits when the identity owns the file, the GROUP's bits when one of its
    groups owns it, and the OTHER bits for everybody else. `stat` follows
    links, which is what the kernel does when the path is opened — a
    symlinked interpreter is the interpreter it points at.

    ONE implementation, because the answers have to agree: the admission step
    asks it about the tool the agent has to run, and the device check asks it
    about the node the plan promises the agent. Two copies of the kernel's
    rule would drift, and a drift here is a boundary that holds on one side
    of the tool and not on the other.
    """
    try:
        entry = os.stat(path)
    except OSError:
        return False
    mode = entry.st_mode
    if entry.st_uid == uid:
        bits = (mode >> 6) & 7
    elif entry.st_gid in gids:
        bits = (mode >> 3) & 7
    else:
        bits = mode & 7
    return bool(bits & want)


def device_problem(device: Path, uid: int, gids: frozenset[int]) -> str:
    """Why the identity CANNOT open DEVICE on this host, or "" when it can.

    THE NAMESPACE GRANTS NO ACCESS THE HOST DOES NOT. MEASURED on this host
    with bubblewrap 0.12.0: the same process, outside the namespace and
    inside it, got the SAME answers — `/dev/kvm` (root:kvm 0660) opened
    read-write because the caller is in the `kvm` group, `/dev/loop0`
    (root:disk 0660) was refused with EACCES because the caller is not in the
    `disk` group, and `/etc/shadow` (root, 0000) was refused inside the
    namespace as well. A node bound with `--dev-bind` appears inside as
    `nobody:nobody` with the host's mode bits, and the access decision is
    still the HOST's: the owner/group/other rule, applied to the identity's
    real uid and groups.

    So a device the agent may not open on the host stays unopenable inside,
    and a plan that names one promises a capability the agent does not have.

    The node also has to BE a device: `--dev-bind` binds what the path
    resolves to, so a path under /dev that resolves to an ordinary file
    would put that file into the namespace.
    """
    try:
        entry = os.stat(device)
    except FileNotFoundError:
        return "this host has no such device"
    except OSError as error:
        return f"it cannot be looked at ({error.strerror or error})"
    if not stat.S_ISCHR(entry.st_mode) and not stat.S_ISBLK(entry.st_mode):
        return "it is not a device node"
    if may_use(device, uid, gids, READ):
        return ""
    owner = pwd.getpwuid(entry.st_uid).pw_name if _known_uid(entry.st_uid) else str(entry.st_uid)
    group = grp.getgrgid(entry.st_gid).gr_name if _known_gid(entry.st_gid) else str(entry.st_gid)
    return (
        f"the agent may not open it: it is {owner}:{group} {entry.st_mode & 0o7777:04o}, and the "
        "agent's own uid and groups get none of it"
    )


def _known_uid(uid: int) -> bool:
    try:
        pwd.getpwuid(uid)
    except KeyError:
        return False
    return True


def _known_gid(gid: int) -> bool:
    try:
        grp.getgrgid(gid)
    except KeyError:
        return False
    return True


def parse_password_status(result: Result, name: str) -> str:
    """`passwd --status` as one of P/L/NP, or a refusal.

    The three states are not interchangeable and the difference is the whole
    boundary:

    * `P` — a usable password. `apply` locks it.
    * `NP` — NO password at all. This is NOT "already safe": on a PAM stack that
      permits empty passwords (`nullok`) it is a login, and the account is reachable
      without a secret. It is locked like `P`.
    * Locking `NP` is therefore the conservative policy: it takes the account out of
      the usable-credential set whatever the host's active PAM configuration does with
      empty passwords.
    * `L` — locked. Left alone, because re-locking is a no-op that would overwrite
      the journal's record of the ORIGINAL state.

    Anything else — a non-zero exit, an unparseable line, a state this code does not
    know — REFUSES. The previous version ignored the return code and only looked for
    `P`, so an unreadable or malformed answer silently scheduled no lock at all and
    the account kept whatever access it had.
    """
    if result.rc != 0:
        detail = (result.err or result.out).strip() or f"exit {result.rc}"
        raise AgentAccountError(
            f"cannot read {name}'s password state ({detail}); refusing to guess whether it must be locked"
        )
    parts = result.out.split()
    state = parts[1] if len(parts) > 1 else ""
    if state not in PASSWORD_STATES:
        raise AgentAccountError(
            f"cannot read {name}'s password state: `passwd --status` answered {result.out.strip()!r}, "
            f"expected one of {'/'.join(PASSWORD_STATES)}"
        )
    return state


#: sudo's complete "you may not run it" answer, and nothing else on the line.
_NO_SUDO_RE = re.compile(r"^User \S+ is not allowed to run sudo on \S+\.$")


class SudoListing(NamedTuple):
    """What a `sudo -l` listing says: the rules, and whether the text was understood.

    `rules` are the commands the account may run as root. `understood` says the
    listing was one of the two shapes this tool recognises — `False` means the
    text was unreadable, and an unreadable listing never certifies a boundary.
    """

    rules: list[str]
    understood: bool


def classify_sudo_listing(text: str) -> SudoListing:
    """The rules a `sudo -l` listing names, and whether the text was UNDERSTOOD.

    `parse_sudo_rules` returning `[]` is ambiguous on its own: "no rules" for a
    recognised listing, "unreadable" for anything else. Both callers must tell
    those apart, so the distinction lives here instead of being re-derived.

    Exactly two shapes are recognised, and each must be the WHOLE answer:

      * `<...> may run the following commands ...` plus at least one rule line;
      * a single line saying the account may not run sudo:
        `User agent is not allowed to run sudo on <host>.`

    Anything else — empty output, a header with no rules, or output that merely
    contains the phrase (`unexpected output: user agent is not allowed to run
    sudo`) — is unreadable, and unreadable never certifies a boundary.
    """
    rules = parse_sudo_rules(text)
    if rules:
        return SudoListing(rules, True)
    # The WHOLE answer, anchored: `User <name> is not allowed to run sudo on <host>.`
    # `startswith("User ")` plus a substring accepted a trailing garbage line, which
    # is exactly the "unexpected output" shape this function exists to reject.
    if _NO_SUDO_RE.match(text.strip()):
        return SudoListing([], True)
    return SudoListing([], False)


def parse_sudo_rules(text: str) -> list[str]:
    """The rule lines of `sudo -l`: those after "may run the following commands".

    The question is "is there a rule at all", not "does it look dangerous": a
    password-required, command-scoped run-as rule matches none of NOPASSWD,
    "(ALL" or a trailing ALL and would otherwise read as a clean account.
    """
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if "may run the following commands" in line:
            return [
                rule.strip()
                for rule in lines[i + 1 :]
                if rule.strip() and not rule.startswith("User ") and not rule.lstrip().startswith("may run")
            ]
    return []


# ---------------------------------------------------------------------------
# the facts a verb needs about an identity
# ---------------------------------------------------------------------------


def agent_home(cfg: Config, accounts: SystemAccounts) -> str:
    entry = accounts.passwd(cfg.agent_user)
    return entry.home if entry and entry.home else f"/home/{cfg.agent_user}"


def agent_uid(cfg: Config, accounts: SystemAccounts) -> int | None:
    entry = accounts.passwd(cfg.agent_user)
    return entry.uid if entry else None


def in_group(accounts: SystemAccounts, group: str, member: str) -> bool:
    return group in accounts.groups_of(member)


def foreign_members(cfg: Config, accounts: SystemAccounts) -> list[str]:
    """Every member of the collaboration group other than the developer and the agent.

    ONE predicate, so `apply` refusing a host and `check` reporting it cannot
    disagree. BOTH sources: the group's member list, and every account whose
    PRIMARY gid is the group (invisible in the member list).
    """
    group = accounts.group(cfg.agent_group)
    if group is None:
        return []
    members = list(group.members)
    members += [p.name for p in accounts.all_passwd() if p.gid == group.gid]
    allowed = {cfg.dev_name, cfg.agent_user}
    return sorted({m for m in members if m and m not in allowed})


def home_problem(cfg: Config, accounts: SystemAccounts, home: str) -> str:
    """Why the agent's home is unusable, or "" when it is fine.

    ONE predicate, so `apply` and `check` cannot disagree. An adopted `agent`
    whose passwd entry points at `/`, or into the developer's home, makes
    `apply` chmod 700 and install `.gradle`/`.android`/`.cache` INSIDE it —
    the exact separation this script exists to create, undone by one stale
    record.
    """
    if not home:
        return "it has no home directory in the passwd database"
    if not home.startswith("/"):
        return f"it is not absolute: {home}"
    resolved = os.path.realpath(home)
    if resolved == "/":
        return "it is / — apply would write the agent's state into the root"
    # Refuse obvious system/unsafe locations for adopted homes.
    unsafe_prefixes = (
        "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var/lib",
        "/proc", "/sys", "/dev", "/boot", "/run", "/srv", "/media", "/mnt",
    )
    for prefix in unsafe_prefixes:
        if is_within(resolved, prefix):
            return f"it is under system path {prefix} ({resolved}) — not a dedicated private home"
    if resolved == "/home" or resolved.startswith("/home/"):
        agent_home_default = f"/home/{cfg.agent_user}"
        if resolved != agent_home_default and not resolved.startswith(agent_home_default + "/"):
            return f"it is under /home but not the agent's own home ({resolved})"
    dev_home = str(cfg.dev_home)
    for forbidden in {dev_home, os.path.realpath(dev_home)}:
        if is_within(resolved, forbidden):
            return f"it is inside the developer's home ({resolved}) — it is the same identity's files"
    try:
        st = os.lstat(home)
    except FileNotFoundError:
        # Missing home is allowed for a fresh account; useradd/playbook creates it.
        return ""
    except OSError as error:
        return f"cannot stat {home}: {error}"
    if stat.S_ISLNK(st.st_mode):
        return f"it is a symlink ({home}) — refusing unsafe adopted home"
    if not stat.S_ISDIR(st.st_mode):
        return f"it is not a directory ({home})"
    agent = accounts.passwd(cfg.agent_user)
    if agent is not None and st.st_uid not in (agent.uid, 0, os.geteuid()):
        return f"it is owned by uid {st.st_uid}, not {cfg.agent_user} or root"
    if st.st_mode & 0o077:
        return f"it is group/world accessible (mode {stat.S_IMODE(st.st_mode):#o})"
    return ""


def require_own_home(cfg: Config, accounts: SystemAccounts, home: str) -> None:
    problem = home_problem(cfg, accounts, home)
    if problem:
        raise AgentAccountError(f"{cfg.agent_user}'s home: {problem}")


def require_no_running_agent(cfg: Config, accounts: SystemAccounts) -> None:
    """The agent's account must have NO running processes.

    A session that is running now keeps running against the pool that existed
    when it started. So the shared pool must not be created or removed under
    one: the developer's builds then count against a budget the agent's build
    does not count against, and the two oversubscribe the machine — which is
    exactly what the pool exists to prevent. It was invisible: both sides
    reported success.

    The precondition lives HERE, in the module that owns the question ("is
    this identity busy right now?"), so the provisioning side and the
    rollback side cannot drift apart on it: one predicate, one message, and
    both of them refuse.

    An account that does not exist yet cannot have processes — that is the
    first apply, and there is nothing to stop.

    The answer comes from the KERNEL, and a scan that could not be made is a
    REFUSAL: `processes_of` raises when `/proc` cannot be enumerated or a
    process cannot be inspected, because "I could not look" is not "this
    identity is idle" — and an idle identity is the answer that lets the pool
    be changed.
    """
    entry = accounts.passwd(cfg.agent_user)
    if entry is None:
        return
    pids = accounts.processes_of(entry.uid)
    if not pids:
        return
    listed = ", ".join(str(pid) for pid in sorted(pids)[:8])
    raise AgentAccountError(
        f"the agent's account ({cfg.agent_user}) has running processes (pid {listed}) — the shared "
        "heavy pool must not be changed under a session that would not count against it: that "
        "session would keep running against the pool it started with while the developer counts "
        "against the shared one, and the two would oversubscribe the machine. Stop the agent's "
        "sessions and run again."
    )


def require_unprivileged_uid(cfg: Config, accounts: SystemAccounts) -> None:
    """The invariant the whole boundary rests on: the agent is NOT root and
    NOT the developer. An `agent` that already existed with uid 0 would
    otherwise be provisioned as unprivileged and `run` would execute as root.
    """
    agent = cfg.agent_user
    entry = accounts.passwd(agent)
    if entry is None:  # a fresh host has no account yet
        return
    if entry.uid == 0:
        raise AgentAccountError(f"{agent} has uid 0 — that is root, not an unprivileged agent")
    dev = accounts.passwd(cfg.dev_name)
    if dev is not None and entry.uid == dev.uid:
        raise AgentAccountError(f"{agent} has the developer's uid {entry.uid} — it is the same identity")


def require_boundary(cfg: Config, accounts: SystemAccounts, runner: Runner) -> None:
    """`run` re-checks the boundary it is about to rely on — at LAUNCH time.

    `apply`'s result is not a fact that stays true. An administrator, or another
    configuration tool, can add `agent` to `docker` a minute after provisioning;
    `run` is the entry point every launcher is told to use, so it is where the
    check has to happen. Without this, the prescribed way to start an agent
    happily starts one with a root-equivalent group.

    Everything here is a REFUSAL, not a fix: `run` has no root and must not try
    to reconcile a boundary it did not provision.
    """
    agent = cfg.agent_user
    entry = accounts.passwd(agent)
    if entry is None:
        raise AgentAccountError(f"no {agent} account — run '{SELF_NAME} apply' first")

    # EVERY group, primary first: a primary `docker` is invisible in the group's
    # member list and exactly as root-equivalent.
    privileged = [g for g in accounts.groups_of(agent) if g in PRIVILEGED_GROUPS]
    if privileged:
        raise AgentAccountError(
            f"{agent} is in {', '.join(privileged)} — root-equivalent or device-owning; "
            f"run '{SELF_NAME} apply' to reconcile it"
        )

    # The home is where `run` points GRADLE_USER_HOME and ANDROID_USER_HOME: a
    # home inside the developer's own would make the agent write the tree its
    # next build reads.
    problem = home_problem(cfg, accounts, entry.home)
    if problem:
        raise AgentAccountError(f"{agent}'s home is not its own: {problem}")

    # The account must not be able to use sudo, and the ONLY trustworthy way to ask
    # that is to read the agent's own policy FROM INSIDE the transition.
    #
    # Asking the unprivileged developer to inspect the agent (`sudo -l -U agent`)
    # looked simpler and was WRONG: `sudoers(5)` grants `-U` to root, to holders of
    # the list privilege, and to users allowed to run any command as root — none of
    # which the documented developer has. Measured on a host whose developer holds
    # exactly the rule this tool writes:
    #
    #     $ sudo -n -l -U agent
    #     Sorry, user dev is not allowed to execute 'list' as agent
    #
    # so that check refused the documented `run` path outright.
    #
    # Inside the transition, `sudo -n -l` asks for the agent's own policy and needs
    # no privilege beyond the one `run` is about to use anyway. A behavioural probe
    # (`sudo -n true`) is NOT a substitute: a command-scoped grant
    # `agent ALL=(root) NOPASSWD: /usr/bin/bash` refuses `true` while granting
    # `bash`, so "this command failed" never means "no rule exists".
    #
    # The one ambiguity left is that a rule requiring a PASSWORD lists exactly like
    # no rule at all — both answer `rc=1`, "a password is required" (measured). The
    # agent's password state separates them: this tool locks the agent's password,
    # and a locked account cannot satisfy a password prompt, so a rule that demands
    # one is not an escalation path. If the ratio is unreadable, refuse.
    listing = runner.capture(
        "sudo", "--non-interactive", f"--user={agent}", "--",
        SUDO_COMMAND, "-i", "PATH=/usr/local/bin:/usr/bin:/bin", "LC_ALL=C",
        "/usr/bin/sudo", "-n", "-l",
    )
    listed = parse_sudo_rules(listing.out)
    if listed:
        raise AgentAccountError(
            f"{agent} holds a sudo rule — it can leave its account: " + "; ".join(listed)
        )
    if listing.rc == 0:
        # The listing RAN, so its text has to be UNDERSTOOD before it certifies
        # anything: `parse_sudo_rules()` returning `[]` means "no rules" only for the
        # two recognised shapes. Empty output, a header with no rules, or output that
        # merely contains the phrase is an unexamined boundary, not a clean one.
        listing_text = classify_sudo_listing(listing.out)
        if listing_text.rules:
            raise AgentAccountError(
                f"{agent} holds a sudo rule — it can leave its account: " + "; ".join(listing_text.rules)
            )
        if not listing_text.understood:
            raise AgentAccountError(
                f"cannot verify {agent}'s sudo rights: the listing is not one this check "
                f"recognises — run '{SELF_NAME} check' (as root)"
            )
    else:
        # `-n -l` could not list. EXACTLY ONE failure is interpretable: the account
        # holds a rule that demands a password, which `-n` cannot satisfy, and whose
        # text sudo does not print. Measured, that is the one case where a rule and
        # no rule are indistinguishable:
        #
        #     sudo: a password is required
        #
        # ANY other failure — a policy-plugin error, an audit error, a syntax
        # problem, a message this code does not recognise — says nothing about the
        # rule set. Treating it as the password case was a fail-open: measured as
        # "sudo: unable to initialize policy plugin" launching the agent because the
        # password happened to be locked.
        # Exact, not substring. Measured on a host with the documented narrow rule:
        # both the no-rule case and the password-rule case answer the SAME bytes —
        # rc=1, empty stdout, stderr exactly `sudo: a password is required`. So exact
        # matching cannot tell them apart (the password-state check below does); it
        # exists so that a DIFFERENT failure which merely contains the phrase, or
        # prints anything alongside it, is not misread as this one.
        if (listing.out.strip() or listing.err.strip() != "sudo: a password is required"):
            raise AgentAccountError(
                f"cannot verify {agent}'s sudo rights: the policy listing failed for an "
                f"unrecognised reason ({(listing.err or listing.out).strip()[:120]}) — "
                f"run '{SELF_NAME} check' (as root)"
            )

        # The password case is only safe because a locked password cannot satisfy the
        # prompt. That holds for local password authentication; `passwd --status`
        # does not speak for an external directory or a second-factor module, so this
        # is the assumption the boundary rests on and it is stated, not hidden.
        #
        # Read INSIDE the transition: the developer may not view another account's
        # password state ("You may not view or modify password information for
        # agent"), while the agent may read its own — measured.
        status = runner.capture(
            "sudo", "--non-interactive", f"--user={agent}", "--",
            SUDO_COMMAND, "-i", "PATH=/usr/local/bin:/usr/bin:/bin", "LC_ALL=C",
            "passwd", "--status",
        )
        if status.rc != 0:
            raise AgentAccountError(
                f"cannot verify {agent}'s sudo rights: its policy needs a password and its "
                f"password state could not be read — run '{SELF_NAME} check' (as root)"
            )
        state = parse_password_status(status, agent)
        if state != "L":
            raise AgentAccountError(
                f"cannot verify {agent}'s sudo rights: the policy needs a password and the "
                f"password is {state}, so the agent could satisfy it — run "
                f"'{SELF_NAME} check' (as root)"
            )

    # The transition works, which `run` relies on next.
    transition = runner.capture(
        "sudo", "--non-interactive", f"--user={agent}", "--", SUDO_COMMAND, "id", "-u"
    )
    if transition.rc != 0:
        raise AgentAccountError(
            f"cannot reach the {agent} account to exercise its sudo transition: "
            f"run '{SELF_NAME} check' (needs root) to see why it is broken"
        )

