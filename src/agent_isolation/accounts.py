"""The host's identities: passwd/group records, and the boundary they define.

The records come through NSS (`pwd`/`grp`), so sssd/ldap accounts count too. The
predicates below are PURE readings of those records: `apply` refusing a host and
`check` reporting on it call the same function, which is what keeps the two from
disagreeing. None of them changes anything.
"""

from __future__ import annotations

import grp
import os
import pwd
import stat
from dataclasses import dataclass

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




def parse_password_status(result: Result, name: str) -> str:
    """`passwd --status` as one of P/L/NP, or a refusal.

    The three states are not interchangeable and the difference is the whole
    boundary:

    * `P` — a usable password. `apply` locks it.
    * `NP` — NO password at all. This is NOT "already safe": on a PAM stack that
      permits empty passwords (`nullok`) it is a login, and the account is reachable
      without a secret. It is locked like `P`.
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

    # And the account must not be able to use sudo. Two questions, because either
    # alone has a hole:
    #
    # 1. What the RULES say: `sudo -n -l -U`. Reading another user's rules needs
    #    root, and the caller of `run` is not root, so this usually cannot answer.
    #    It stays as the cheap path when it can.
    # 2. Whether it actually WORKS: exec a non-interactive `sudo` AS the agent.
    #    That is the property itself, and it needs no root to ask. It is also the
    #    only check that cannot be defeated by a rule the listing would not show.
    #
    # An unreadable listing is NOT evidence of safety — an earlier version of this
    # function continued on it, so an administrator who added
    # `agent ALL=(ALL) NOPASSWD: ALL` after provisioning produced an agent that
    # `run` started happily, because the listing failed for lack of root.
    rules_verified = False
    listing = runner.capture("sudo", "--non-interactive", "--list", f"--other-user={agent}")
    if listing.rc == 0:
        rules = parse_sudo_rules(listing.out)
        if rules:
            raise AgentAccountError(
                f"{agent} holds a sudo rule — it can leave its account: " + "; ".join(rules)
            )
        rules_verified = True

    # The sudo is named by ABSOLUTE PATH and the PATH is set explicitly: `env
    # sudo` would resolve through the agent's PATH, where mise puts shims, and a
    # rule scoped to `/usr/bin/sudo` would then be probed through a different
    # binary. This asks the question the launcher's own argv asks.
    probe = runner.capture(
        "sudo", "--non-interactive", f"--user={agent}", "--",
        SUDO_COMMAND, "-i", "PATH=/usr/local/bin:/usr/bin:/bin", "/usr/bin/sudo", "-n", "true",
    )
    if probe.rc == 0:
        raise AgentAccountError(f"{agent} CAN run sudo — it can leave its account")

    # A refusal from the probe means one of two things and they are not the same:
    # the agent cannot sudo (good), or the transition itself is broken (unknown).
    # The transition is the same invocation `run` is about to make, so re-ask it:
    # if a plain command does run, the sudo refusal above was a real answer.
    transition = runner.capture(
        "sudo", "--non-interactive", f"--user={agent}", "--", SUDO_COMMAND, "id", "-u"
    )
    if transition.rc != 0:
        if rules_verified:
            return  # the listing answered for it; the probe could not be asked
        raise AgentAccountError(
            f"cannot verify {agent}'s sudo rights, and cannot reach the account to ask: "
            f"run '{SELF_NAME} check' (needs root) to see why the transition is broken"
        )

