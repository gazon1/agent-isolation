#!/usr/bin/env python3
"""The take-back of the HOME and the private group, driven INSIDE a container.

This file runs in the container, as root, with the repository mounted at
`/src` and `PYTHONPATH=/src/src`. It uses the REAL playbook, the REAL
`apply` and the REAL `rollback`: the only thing it decides is the
SCENARIO — what the host looks like before the apply, which of the host's
own binaries is broken, and what the host does between the apply and the
rollback.

Why a driver and not a test that talks to the container over the shell:
the facts these cases assert on are the HOST's answers about itself
(`getent passwd`, `getent group`, the entries on disk), and reading them
from inside the container keeps them independent of the tool's own opinion
of the host — and the tool's opinion is what is under test.

Every scenario prints ONE line, prefixed with `RESULT:`, so the test
never has to parse the tool's own output to find it.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pwd
import shutil
import subprocess
import sys
from pathlib import Path

from agent_isolation import bootstrap
from agent_isolation.accounts import SystemAccounts
from agent_isolation.config import Config
from agent_isolation.runner import Runner
from agent_isolation.state import StateStore

#: The host every scenario starts from.
DEV = "devel"
DEV_HOME = Path("/home/devel")
#: The authorized worktree. It is OUTSIDE the developer's home on purpose:
#: the home carries no grant for the agent, so a worktree under it could not
#: be reached, and `apply` refuses such a root before it writes anything.
WORKTREE = Path("/srv/agent-work")
AGENT = "agent"
AGENT_HOME = Path("/home/agent")
#: The collaboration group — the seam between the developer and the agent.
SEAM = "agent-dev"
#: The agent's OWN group: the private one, named after the user.
PRIVATE_GROUP = "agent"
#: A privileged group. Holding it is root-equivalent, so `apply` takes it back.
PRIVILEGED = "docker"
#: An ordinary group: the account of a host that had it before this tool.
ORDINARY = "staff"
STATE_DIR = Path("/var/lib/agent-account")
SUDOERS = Path("/etc/sudoers.d/50-agent-account")
SHARED_ROOT = Path("/opt/agent-toolchains")
#: The host's own login.defs. `userdel` reads it, and one scenario
#: needs a host that reads it differently — so the original is kept
#: and every scenario starts from it again.
LOGIN_DEFS = Path("/etc/login.defs")
LOGIN_DEFS_ORIGINAL = LOGIN_DEFS.read_bytes() if LOGIN_DEFS.exists() else None
RESULT_PREFIX = "RESULT:"

#: The wrapper that stands in front of a host binary that is broken. Ansible
#: asks `usermod --help` whether `--append` is supported BEFORE it writes
#: anything, so that one call always goes through — a broken `usermod` that
#: could not answer would fail the task for a different reason than the one
#: the scenario is about.
WRAPPER = """#!/bin/sh
# The host's own {name} is broken for this run.
REAL="{real}"
for arg in "$@"; do
  case "$arg" in
    --help) exec "$REAL" "$@" ;;
  esac
done
{rule}
exec "$REAL" "$@"
"""

#: The ways the host's own binary can break. Each one fails a DIFFERENT task
#: of the real playbook, which is what makes them different boundaries:
#:
#:   groups   the account's own group list — the membership update;
#:   grants   the ACL grants — the last phase of the apply.
RULES = {
    "always": 'echo "{name}: the host is busy" >&2\nexit 1',
    # The home this tool made cannot be taken away: the host refuses to
    # remove THAT directory and removes the others as usual. It is the
    # refusal a busy filesystem gives, and the real rmdir stands behind
    # the wrapper.
    "home": (
        'for arg in "$@"; do\n'
        '  case "$arg" in\n'
        '    /home/agent) echo "rmdir: failed to remove /home/agent: Device or resource busy" >&2; exit 1 ;;\n'
        '  esac\n'
        'done'
    ),
    "groups": (
        'for arg in "$@"; do\n'
        '  case "$arg" in\n'
        '    -G*) echo "{name}: the host is busy" >&2; exit 1 ;;\n'
        '  esac\n'
        'done'
    ),
}

#: The systemd answers this host can give. The container has no systemd at
#: all — `systemctl` is not installed — and the playbook asks it ONE
#: question it cannot do without: is the agent's manager still running?
#: A question that cannot be READ is a question that stops the removal
#: ("the state before apply could not be restored, so the account is left
#: alone"), and the removal of an account the failed phase created is the
#: whole point of these scenarios.
#:
#: So the harness answers it the way this host really stands: there is no
#: manager on a container, so no unit is active. `is-active` says so the
#: way systemd says it — "inactive" and status 3 — and `stop` has nothing
#: to stop.
SYSTEMCTL = """#!/bin/sh
# This host has no systemd: there is no manager on it, so no unit is active.
case "$1" in
  is-active) echo inactive; exit 3 ;;
  stop) exit 0 ;;
esac
exit 0
"""


def sh(script: str, *, check: bool = True) -> str:
    """Run a shell script on the host, as root."""
    result = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, check=False)
    if check and result.returncode != 0:
        raise SystemExit(f"the host setup failed: {script}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def the_systemd_answers() -> None:
    """Give this host the systemd answers it really stands for.

    The container has no systemd, so `systemctl` is not installed and the
    playbook cannot read the state of the agent's manager: it would refuse
    every removal, and the account the failed phase created would stay on
    the host. The harness puts a `systemctl` in front of the host that
    answers the one question the playbook asks — is the unit still
    active? — the way this host really stands: there is no manager on a
    container, so no unit is active.

    The host's own `systemctl` stays on the host under its own name, the
    way `break_binary` keeps the binary it stands in front of.
    """
    real = Path("/usr/sbin") / "systemctl"
    backup = Path("/usr/sbin") / "systemctl.real"
    if real.exists() and not backup.exists():
        shutil.move(real, backup)
    wrapper = Path("/usr/sbin") / "systemctl"
    wrapper.write_text(SYSTEMCTL, encoding="utf-8")
    os.chmod(wrapper, 0o755)


#: The binaries this harness broke, and where the host's own copy stands.
BROKEN: dict[str, Path] = {}


def restore_binaries() -> None:
    """Give the host its own binaries back.

    A broken binary belongs to the scenario that broke it: the next one
    starts from a host that answers as it did before. Without this the
    first scenario's broken usermod would answer for every scenario after
    it, and every one of them would fail for the same wrong reason.
    """
    for wrapper, backup in list(BROKEN.items()):
        path = Path(wrapper)
        if path.exists():
            path.unlink()
        if backup.exists():
            shutil.move(str(backup), str(path))
    BROKEN.clear()


def break_binary(name: str, rule: str, *, directory: str = "/usr/sbin") -> None:
    """Make the host's own binary fail — the way a busy or broken host fails one.

    The real binary stays on the host under its own name; the wrapper in
    front of it refuses the calls this scenario needs refused.
    """
    real = Path(directory) / name
    backup = Path(directory) / f"{name}.real"
    if not backup.exists():
        shutil.move(real, backup)
    wrapper = Path(directory) / name
    wrapper.write_text(
        WRAPPER.format(name=name, real=backup, rule=RULES[rule].format(name=name)),
        encoding="utf-8",
    )
    os.chmod(wrapper, 0o755)
    BROKEN[str(wrapper)] = backup


def base_host() -> None:
    """The host every scenario starts from: a developer, a shared root, a worktree."""
    the_systemd_answers()
    restore_binaries()
    restore_login_defs()
    for path in (STATE_DIR, WORKTREE, SHARED_ROOT):
        shutil.rmtree(path, ignore_errors=True)
    SUDOERS.unlink(missing_ok=True)
    for name in (AGENT, PRIVATE_GROUP, SEAM, PRIVILEGED, ORDINARY):
        sh(f"userdel -r {name} 2>/dev/null || true")
        sh(f"groupdel {name} 2>/dev/null || true")
    shutil.rmtree(AGENT_HOME, ignore_errors=True)
    SHARED_ROOT.mkdir(parents=True, exist_ok=True)
    os.chmod(SHARED_ROOT, 0o755)
    WORKTREE.mkdir(parents=True, exist_ok=True)
    sh(f"git init -q {WORKTREE}")
    entry = pwd.getpwnam(DEV)
    os.chown(WORKTREE, entry.pw_uid, entry.pw_gid)


def an_adopted_agent(*, primary: str | None = None, home: bool = True, password: str = "usable") -> None:
    """An account somebody ELSE created: the tool adopts it, and may not remove it.

    `primary=None` is the account with the group a host's own `useradd`
    makes for it — the group named after the account, and the account's
    own primary one. That is what an ordinary host looks like, and the
    tool adopts that group as well.

    `primary="docker"` is the account whose primary group is PRIVILEGED:
    the tool has to give such an account a group of its own, and it
    creates one.

    `home=False` is the account WITHOUT a home directory: the passwd entry
    names one, and the directory is not there. That is the case where the
    home the apply makes is a home the apply owns.

    Only the groups the scenario names are created here: the collaboration
    group and the private group are the tool's to create, and a group that
    is already there is a group the tool adopts.
    """
    if primary is not None:
        sh(f"groupadd -f {primary}")
    if home:
        AGENT_HOME.mkdir(parents=True, exist_ok=True)
        os.chmod(AGENT_HOME, 0o700)
    if primary is None:
        sh(f"useradd {'-m' if home else '-M'} -d {AGENT_HOME} -U -s /bin/bash {AGENT}")
    else:
        sh(f"useradd {'-m' if home else '-M'} -d {AGENT_HOME} -g {primary} -s /bin/bash {AGENT}")
    if password == "usable":
        sh(f"echo '{AGENT}:secret' | chpasswd")
    else:
        sh(f"passwd -d {AGENT}")


def restore_login_defs() -> None:
    """Give the host its own login.defs back.

    A scenario that changes it changes it for the next one as well, and
    the next one has to start from the host as it really stands.
    """
    if LOGIN_DEFS_ORIGINAL is not None:
        LOGIN_DEFS.write_bytes(LOGIN_DEFS_ORIGINAL)


def usergroups_enab(enabled: bool) -> None:
    """Set USERGROUPS_ENAB the way a host may have it.

    `userdel` reads this setting: with it on, `userdel` removes the group
    named after the account it removes — and the rollback has to know
    what the host does, not what the host usually does.
    """
    text = LOGIN_DEFS.read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if not line.startswith("USERGROUPS_ENAB")]
    lines.append("USERGROUPS_ENAB " + ("yes" if enabled else "no"))
    LOGIN_DEFS.write_text(chr(10).join(lines) + chr(10), encoding="utf-8")

# -- the scenarios -----------------------------------------------------------
#
# Every scenario is a pair: the host as it stands BEFORE the apply, and what
# the host does BETWEEN the apply and the rollback. The second half is what
# makes the boundary real: a resource that is replaced, a home that is
# emptied by hand, a directory that stops accepting changes.


def the_account_and_the_home_were_created() -> None:
    """SCENARIO A: the tool creates the account and the home.

    The membership task fails, so the apply stops AFTER the account, the
    home and the two groups are on the host. The rollback has to take them
    all back.
    """
    base_host()
    break_binary("usermod", "groups")


def the_account_was_there_and_the_home_was_not() -> None:
    """SCENARIO B: the account existed, the home did not.

    The apply makes the home for an account it adopted. The rollback keeps
    the account and takes the empty home back on its own.
    """
    base_host()
    an_adopted_agent(home=False)
    break_binary("usermod", "groups")


def the_adopted_account_had_a_home_with_data() -> None:
    """SCENARIO C: the adopted account's home was there, with data in it.

    The home is not the tool's: neither the home nor the data in it may go.
    """
    base_host()
    an_adopted_agent(home=True)
    (AGENT_HOME / "notes.txt").write_text("somebody else's work\n", encoding="utf-8")
    break_binary("usermod", "groups")


def the_account_stays_and_the_private_group_is_needed() -> None:
    """SCENARIO D: the account stays, and it still uses the private group.

    The account is adopted and its primary group is privileged, so the
    apply creates the private group and moves the account onto it. The
    rollback keeps the account, and it may not take a group the account
    still uses.
    """
    base_host()
    an_adopted_agent(primary=PRIVILEGED, home=False)


def the_sudoers_rule_was_changed() -> None:
    """The sudoers rule this tool wrote is changed by somebody else.

    The bytes are not the proof, the identity is: a rule that was changed
    in place keeps its inode and its name, and the rollback may not remove
    a file it cannot confirm.
    """
    base_host()
    break_binary("usermod", "groups")


def the_private_group_was_replaced() -> None:
    """The private group carries another gid AFTER the apply made it.

    The account is adopted and it stays, and the private group the apply
    made for it is given another gid. The group on the host is not the one
    this apply created any more, so the rollback does not remove it — and
    it says so.
    """
    base_host()
    an_adopted_agent(primary=PRIVILEGED, home=False)


def the_home_was_removed_by_hand() -> None:
    """The home is gone before the rollback starts.

    A resource that is not on the host is not a failure: there is nothing
    left to take back.
    """
    base_host()
    an_adopted_agent(home=False)
    break_binary("usermod", "groups")


def the_account_was_removed_by_hand() -> None:
    """The account is gone before the rollback starts.

    The apply stopped after it made the account, the groups and the
    sudoers rule, and then somebody removed the account by hand. The
    criterion of completion is not the account: this script's other writes
    are still on the host, and they are taken back.
    """
    base_host()
    break_binary("usermod", "groups")


def the_home_holds_data() -> None:
    """The home this apply created holds data.

    The home goes with an rmdir, and only while it is empty: what is in
    it may be data this tool never made.
    """
    base_host()
    an_adopted_agent(home=False)
    break_binary("usermod", "groups")


def the_home_cannot_be_removed() -> None:
    """The home this apply made cannot be removed: the host refuses it.

    The removal of the home is a real rmdir on a real host, and the host
    refuses that one directory. A removal that failed is not a removal:
    the home stays, the journal stays, and the operator is told.
    """
    base_host()
    an_adopted_agent(home=False)
    break_binary("rmdir", "home", directory="/usr/bin")


def the_account_was_created_and_the_home_holds_data() -> None:
    """SCENARIO E: the tool made the account AND the home, and the home

    holds data afterwards.

    The account is the tool's to remove, and it goes. The home is the
    tool's too — but it holds data now, and the rmdir takes a directory
    only while it is empty. So the home stays, the rollback is unfinished,
    and the journal stays.
    """
    base_host()
    break_binary("usermod", "groups")


def the_private_group_was_there_before_the_apply() -> None:
    """SCENARIO F: the private group is the host's own.

    The account is the tool's, and it goes. The private group was there
    before the apply, so it is NOT the tool's to remove — and `userdel`
    would take it with the account on a host that removes the group of
    the account it removes. The account is moved off the group first, and
    the group survives.
    """
    base_host()
    sh(f"groupadd -g 64999 {PRIVATE_GROUP}")
    break_binary("usermod", "groups")


def the_private_group_was_there_before_the_apply_on_a_host_that_keeps_groups() -> None:
    """SCENARIO F2: the same, on a host that keeps the group itself.

    USERGROUPS_ENAB is off here, so `userdel` leaves the group alone.
    The outcome is the same — and it is the same because the decision is
    the tool's, not the host's: the rollback does not read this setting
    to decide what it may remove.
    """
    base_host()
    usergroups_enab(False)
    sh(f"groupadd -g 64999 {PRIVATE_GROUP}")
    break_binary("usermod", "groups")

#: What the host does BETWEEN the apply and the rollback. The scenario picks
#: one; the default is "nothing happened".
BETWEEN = {
    "the sudoers rule was changed": lambda: SUDOERS.write_text(
        "somebody else wrote this\n", encoding="utf-8"
    ),
    # The gid is CHANGED and not the group replaced by another one: the
    # account that is still there has this group as its primary one, and a
    # group that cannot be deleted is a group that was not replaced.
    "the private group was replaced": lambda: sh(f"groupmod -g 64999 {PRIVATE_GROUP}"),
    "the home was removed by hand": lambda: shutil.rmtree(AGENT_HOME, ignore_errors=True),
    "the home holds data": lambda: (AGENT_HOME / "a-file.txt").write_text(
        "somebody else's work\n", encoding="utf-8"
    ),
    # The tool made the account and the home, and the home holds data
    # afterwards.
    "the account was created and the home holds data": lambda: (AGENT_HOME / "a-file.txt").write_text(
        "somebody else's work\n", encoding="utf-8"
    ),
    # The account is gone before the rollback starts: this script's other
    # writes are still on the host, and they are what the rollback takes
    # back.
    "the account was removed by hand": lambda: sh(f"userdel -r {AGENT} 2>/dev/null || true"),
}

SCENARIOS = {
    "the account and the home were created": the_account_and_the_home_were_created,
    "the account was there and the home was not": the_account_was_there_and_the_home_was_not,
    "the adopted account had a home with data": the_adopted_account_had_a_home_with_data,
    "the account stays and the private group is needed": (
        the_account_stays_and_the_private_group_is_needed
    ),
    "the sudoers rule was changed": the_sudoers_rule_was_changed,
    "the private group was replaced": the_private_group_was_replaced,
    "the home was removed by hand": the_home_was_removed_by_hand,
    "the home holds data": the_home_holds_data,
    "the home cannot be removed": the_home_cannot_be_removed,
    "the account was removed by hand": the_account_was_removed_by_hand,
    "the account was created and the home holds data": (
        the_account_was_created_and_the_home_holds_data
    ),
    "the private group was there before the apply": the_private_group_was_there_before_the_apply,
    "the private group was there before the apply on a host that keeps groups": (
        the_private_group_was_there_before_the_apply_on_a_host_that_keeps_groups
    ),
}


# -- the run -----------------------------------------------------------------


def build() -> tuple[Config, bootstrap.Deps, Runner, StateStore]:
    """The real configuration of this host, and the real collaborators."""
    cfg = Config(
        agent_user=AGENT,
        agent_group=SEAM,
        shared_root=SHARED_ROOT,
        state_dir=STATE_DIR,
        sudoers_path=SUDOERS,
        dev_name=DEV,
        dev_home=DEV_HOME,
        roots=(WORKTREE,),
        dry_run=False,
        # The image installs Ansible in /usr/sbin, and the collections in the
        # distribution's own directory — the installation's, not the caller's.
        ansible_playbook=Path("/usr/sbin/ansible-playbook"),
        ansible_collections_path="/usr/share/ansible/collections",
    )
    deps = bootstrap.Deps(accounts=SystemAccounts(), state_dir=STATE_DIR, sudoers_path=SUDOERS)
    runner = Runner(False)
    store = StateStore(STATE_DIR, False)
    return cfg, deps, runner, store


def apply_the_phase(cfg: Config, deps: bootstrap.Deps, runner: Runner, store: StateStore) -> dict:
    """Run the REAL apply, and report what it did and what it left behind."""
    provisioner = bootstrap.provisioner(deps, cfg, runner, store)
    failure: dict[str, object] | None = None
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            provisioner.apply()
        except BaseException as error:
            failure = {
                "type": type(error).__name__,
                "message": str(error),
            }
    return {
        "failed": failure is not None,
        "error": failure,
        "output": out.getvalue()[-4000:],
    }


def the_rollback(cfg: Config, deps: bootstrap.Deps, runner: Runner, store: StateStore) -> dict:
    """Run the REAL rollback, and report whether it finished."""
    out, err = io.StringIO(), io.StringIO()
    complete = False
    failure: dict[str, object] | None = None
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            complete = bootstrap.rollback(deps, cfg, runner, store).run()
        except BaseException as error:
            failure = {"type": type(error).__name__, "message": str(error)}
    return {
        "complete": bool(complete),
        "failed": failure is not None,
        "error": failure,
        "output": out.getvalue()[-4000:],
        "stderr": err.getvalue()[-4000:],
    }


def the_host_facts() -> dict:
    """What the host says about itself — not what the tool thinks of it."""
    passwd = sh(f"getent passwd {AGENT} || true").strip()
    private = sh(f"getent group {PRIVATE_GROUP} || true").strip()
    seam = sh(f"getent group {SEAM} || true").strip()
    home_entries = sorted(os.listdir(AGENT_HOME)) if AGENT_HOME.is_dir() else []
    return {
        "account": passwd,
        "account_exists": bool(passwd),
        "account_uid": int(passwd.split(":")[2]) if passwd else None,
        "account_primary_gid": int(passwd.split(":")[3]) if passwd else None,
        "home_exists": AGENT_HOME.is_dir(),
        "home_entries": home_entries,
        "home_owner": (os.stat(AGENT_HOME).st_uid if AGENT_HOME.is_dir() else None),
        "private_group": private,
        "private_group_exists": bool(private),
        "private_group_gid": int(private.split(":")[2]) if private else None,
        "collaboration_group": seam,
        "collaboration_group_exists": bool(seam),
        "sudoers_exists": SUDOERS.exists(),
        "journal_exists": (STATE_DIR / "state.json").exists(),
    }


def run_scenario(name: str) -> dict:
    """Run one scenario from the top and report what the host looks like after."""
    SCENARIOS[name]()
    cfg, deps, runner, store = build()
    applied = apply_the_phase(cfg, deps, runner, store)
    after_apply = the_host_facts()
    between = BETWEEN.get(name)
    if between is not None:
        between()
    rolled = the_rollback(cfg, deps, runner, store)
    facts = the_host_facts()
    # THE SECOND ROLLBACK: a rollback that did not finish may be run
    # again, and the second run must not take anything the first one did
    # not take — and must not lose what the first one could not finish.
    again = the_rollback(cfg, deps, runner, store)
    facts_again = the_host_facts()
    return {
        "scenario": name,
        "apply": applied,
        "after_apply": after_apply,
        "rollback": rolled,
        "facts": facts,
        "again": again,
        "facts_again": facts_again,
    }


def main() -> int:
    """Run the named scenarios and print one result line for each."""
    wanted = sys.argv[1:] or list(SCENARIOS)
    unknown = [name for name in wanted if name not in SCENARIOS]
    if unknown:
        print(f"unknown scenario: {', '.join(unknown)}", file=sys.stderr)
        return 2
    for name in wanted:
        print(RESULT_PREFIX + json.dumps(run_scenario(name)), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

