#!/usr/bin/env python3
"""The undo of a failed phase, driven INSIDE a container.

This file runs in the container, as root, with the repository mounted at
`/src` and `PYTHONPATH=/src/src`. It uses the REAL playbook, the REAL
`apply` and the REAL `rollback`: the only thing it decides is the
SCENARIO — what the host looks like before the apply, and which of the
host's own binaries is broken.

Why a driver and not a test that talks to the container over the shell:
the facts the test asserts on are the HOST's answers about itself
(`getent passwd`, `id -Gn`, `passwd --status`, the entries on disk), and
reading them from inside the container keeps them independent of the
tool's own opinion of the host — and the tool's opinion is what is under
test.

The result is printed as ONE line, prefixed with `RESULT:`, so the test
never has to parse the tool's own output to find it.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pwd
import shutil
import stat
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
STATE_DIR = Path("/var/lib/agent-account")
SUDOERS = Path("/etc/sudoers.d/50-agent-account")
SHARED_ROOT = Path("/opt/agent-toolchains")
POOL_BASE = STATE_DIR / "heavy"
POOL = POOL_BASE / "default"
BUDGET = POOL / "slots"
PRIVATE_DIRS = (".gradle", ".android", ".cache")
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

#: The ways the host's `usermod` can break. Each one fails a DIFFERENT task
#: of the real playbook, which is what makes them different boundaries:
#:
#:   groups   the account's own group list — the membership update;
#:   append   the APPEND of a membership — the developer's seam membership,
#:            which the phase adds AFTER the account's own group list;
#:   primary  the account's primary group — the move off a privileged group.
#:
#: The playbook loops over the account's facets, and Ansible carries on
#: with the NEXT item after one fails: the phase that failed at the primary
#: move still locked the password after it. That is the point of these
#: scenarios — the phase leaves more behind than the failing task alone
#: would, and the undo has to look at the HOST rather than at the failure.
RULES = {
    "always": 'echo "{name}: the host is busy" >&2\nexit 1',
    "groups": (
        'has_append=0\n'
        'for arg in "$@"; do\n'
        '  [ "$arg" = "-a" ] && has_append=1\n'
        'done\n'
        'for arg in "$@"; do\n'
        '  case "$arg" in\n'
        '    -G*) [ "$has_append" = 0 ] && {{ echo "{name}: the host is busy" >&2; exit 1; }} ;;\n'
        '  esac\n'
        'done'
    ),
    "append": (
        'for arg in "$@"; do\n'
        '  if [ "$arg" = "-a" ]; then echo "{name}: the host is busy" >&2; exit 1; fi\n'
        'done'
    ),
    "primary": (
        'for arg in "$@"; do\n'
        '  if [ "$arg" = "-g" ]; then echo "{name}: the host is busy" >&2; exit 1; fi\n'
        'done'
    ),
}


def sh(script: str, *, check: bool = True) -> str:
    """Run a shell script on the host, as root."""
    result = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, check=False)
    if check and result.returncode != 0:
        raise SystemExit(f"the host setup failed: {script}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def base_host() -> None:
    """The host every scenario starts from: a developer, a shared root, a worktree."""
    the_systemd_answers()
    shutil.rmtree(STATE_DIR, ignore_errors=True)
    shutil.rmtree(WORKTREE, ignore_errors=True)
    SUDOERS.unlink(missing_ok=True)
    SHARED_ROOT.mkdir(parents=True, exist_ok=True)
    os.chmod(SHARED_ROOT, 0o755)
    WORKTREE.mkdir(parents=True, exist_ok=True)
    sh(f"git init -q {WORKTREE}")
    entry = pwd.getpwnam(DEV)
    os.chown(WORKTREE, entry.pw_uid, entry.pw_gid)


def the_agent_home() -> None:
    """The agent's home, the way a host that already had one would have it."""
    AGENT_HOME.mkdir(parents=True, exist_ok=True)
    os.chmod(AGENT_HOME, 0o700)


def an_adopted_agent(*, primary: str, password: str, privileged_as_member: bool = False) -> None:
    """An account somebody ELSE created: the tool adopts it, and may not remove it.

    The account is in the privileged group — as the PRIMARY group, which is
    the case `apply` has to move it off — and it is already a member of the
    collaboration group, so the seam it held before the apply is one the
    undo has to put back.

    `privileged_as_member` puts the privileged group in the SUPPLEMENTARY
    list instead: that is the membership the account's own group list
    takes away, and the one the undo has to give back.
    """
    the_agent_home()
    sh(f"groupadd -f {SEAM}")
    sh(f"groupadd -f {PRIVILEGED}")
    sh(f"groupadd -f {PRIVATE_GROUP}")
    sh(f"useradd -m -d {AGENT_HOME} -g {primary} -s /bin/bash {AGENT}")
    sh(f"usermod -aG {SEAM} {AGENT}")
    if privileged_as_member:
        sh(f"usermod -aG {PRIVILEGED} {AGENT}")
    if password == "usable":
        sh(f"echo '{AGENT}:secret' | chpasswd")
    else:
        sh(f"passwd -d {AGENT}")


def an_adopted_pool() -> None:
    """The shared pool as a PREVIOUS apply left it: the base, the pool, the budget, the slots."""
    POOL.mkdir(parents=True, exist_ok=True)
    for number in range(1, 5):
        slot = POOL / f"slot-{number}"
        slot.touch()
        os.chmod(slot, 0o660)
    BUDGET.write_text("4\n", encoding="utf-8")
    os.chmod(BUDGET, 0o644)
    os.chmod(POOL, 0o2750)
    os.chmod(POOL_BASE, 0o2750)


def break_binary(name: str, rule: str) -> None:
    """Make the host's own binary fail — the way a busy or broken host fails one.

    The real binary stays on the host under its own name; the wrapper in
    front of it refuses the calls this scenario needs refused.
    """
    real = Path("/usr/sbin") / name
    backup = Path("/usr/sbin") / f"{name}.real"
    if not backup.exists():
        shutil.move(real, backup)
    wrapper = Path("/usr/sbin") / name
    wrapper.write_text(
        WRAPPER.format(name=name, real=backup, rule=RULES[rule].format(name=name)),
        encoding="utf-8",
    )
    os.chmod(wrapper, 0o755)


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


def scenario_the_account_could_not_be_created() -> None:
    """The account task fails: the host's `useradd` is broken.

    The two group tasks ran before it, so the phase leaves the collaboration
    group and the private group behind — and nothing else.
    """
    break_binary("useradd", "always")


def scenario_the_private_state_could_not_be_made() -> None:
    """The private state task fails: a FILE stands where the Gradle home has to be.

    The task that creates the agent's private directories cannot make a
    directory out of a file.

    The account is somebody ELSE's: the tool adopts it, and its home is the
    one the operator gave it. The compensation may not take that home with
    the account — this run did not create it — so the file in it stays.
    """
    an_adopted_agent(primary=PRIVATE_GROUP, password="usable")
    (AGENT_HOME / ".gradle").write_text("this is a file, not the agent's Gradle home\n", encoding="utf-8")


def scenario_the_home_was_there_before_the_apply() -> None:
    """The home is on the disk, and the account is not.

    The home belongs to somebody else: the tool refuses such a host BEFORE
    the first write, because `userdel --remove` would take the files in it
    with the account the phase creates. Nothing is written, and the file in
    the home stays where it was.
    """
    the_agent_home()
    (AGENT_HOME / ".gradle").write_text("this is a file, not the agent's Gradle home\n", encoding="utf-8")


def scenario_the_memberships_could_not_be_applied() -> None:
    """The membership task fails: the host's `usermod` refuses the group list.

    By then the phase has created the account, the two groups, the home and
    the private state directories — everything but the memberships.
    """
    break_binary("usermod", "groups")


def scenario_the_account_was_adopted() -> None:
    """The account is somebody else's, and the phase fails while it moves it.

    The account is adopted, so the undo may not remove it. The phase fails
    at the move onto the private group, which means the private group it
    created is left behind — and the password, which the phase locks AFTER
    the failed item, is left locked too.
    """
    an_adopted_agent(primary=PRIVILEGED, password="usable")
    break_binary("usermod", "primary")


def scenario_the_adopted_account_had_no_password() -> None:
    """The account is somebody else's, had NO password, and the phase fails after it.

    The password that had NO hash to restore is a task of its own, and the
    phase locks the account on the way. The undo has to put the password
    back the way it was: no password at all.
    """
    an_adopted_agent(primary=PRIVILEGED, password="none")
    break_binary("usermod", "primary")


def scenario_the_privileged_group_was_taken_back() -> None:
    """The phase takes a privileged membership away, and the host fails afterwards.

    The account is adopted and holds `docker` as an ordinary member. The
    phase reconciles the account's group list to the seam alone, so the
    privileged membership goes with it — and the NEXT task fails. The undo
    has to give the membership back.
    """
    an_adopted_agent(primary=PRIVATE_GROUP, password="usable", privileged_as_member=True)
    break_binary("usermod", "append")


def scenario_the_pool_was_there_before() -> None:
    """The shared pool was there before the apply, and the phase fails.

    The pool belongs to somebody else now: the undo may not take it away.
    """
    an_adopted_pool()
    break_binary("usermod", "groups")


SCENARIOS = {
    "the account could not be created": scenario_the_account_could_not_be_created,
    "the private state could not be made": scenario_the_private_state_could_not_be_made,
    "the home was there before the apply": scenario_the_home_was_there_before_the_apply,
    "the memberships could not be applied": scenario_the_memberships_could_not_be_applied,
    "the account was adopted": scenario_the_account_was_adopted,
    "the adopted account had no password": scenario_the_adopted_account_had_no_password,
    "the privileged group was taken back": scenario_the_privileged_group_was_taken_back,
    "the pool was there before": scenario_the_pool_was_there_before,
}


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
    """Run the REAL apply, and report what it did and what it left behind.

    The compensation's own report is observed, not guessed: the undo the
    composition root wired is wrapped, and the report it returned is kept.
    """
    provisioner = bootstrap.provisioner(deps, cfg, runner, store)
    wired = provisioner.undo
    reports: list[dict[str, str]] = []

    def observed(request):
        report = wired(request)
        reports.append({"status": str(report.status), "detail": report.detail})
        return report

    provisioner.undo = observed
    failure: dict[str, object] | None = None
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            provisioner.apply()
        except BaseException as error:
            failure = {
                "type": type(error).__name__,
                "message": str(error),
                "notes": list(getattr(error, "__notes__", [])),
            }
    return {
        "error": failure,
        "compensation": reports,
        "stdout": out.getvalue(),
        "stderr": err.getvalue(),
    }


def rollback_the_host(cfg: Config, deps: bootstrap.Deps, runner: Runner, store: StateStore) -> dict:
    """Run the REAL rollback, with the journal the failed apply left behind."""
    rollback = bootstrap.rollback(deps, cfg, runner, store)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            complete = rollback.run()
        except BaseException as error:
            return {
                "complete": False,
                "error": {"type": type(error).__name__, "message": str(error)},
                "stdout": out.getvalue(),
                "stderr": err.getvalue(),
            }
    return {"complete": bool(complete), "error": None, "stdout": out.getvalue(), "stderr": err.getvalue()}


def entry_kind(path: Path) -> str:
    """What is at this path: absent, a directory, a file, a link, or something else."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unreadable"
    if stat.S_ISDIR(info.st_mode):
        return "dir"
    if stat.S_ISREG(info.st_mode):
        return "file"
    if stat.S_ISLNK(info.st_mode):
        return "link"
    return "other"


def passwd_entry(name: str) -> dict | None:
    """What the passwd database says about this name."""
    try:
        entry = pwd.getpwnam(name)
    except KeyError:
        return None
    return {"uid": entry.pw_uid, "gid": entry.pw_gid, "home": entry.pw_dir, "shell": entry.pw_shell}


def group_entry(name: str) -> dict | None:
    """What the group database says about this name."""
    result = sh(f"getent group {name}", check=False)
    if not result.strip():
        return None
    fields = result.strip().split(":")
    return {"gid": int(fields[2]), "members": fields[3].split(",") if fields[3] else []}


def groups_of(name: str) -> list[str]:
    """The groups this name is in — the host's own answer, `id -Gn`."""
    result = sh(f"id -Gn {name}", check=False)
    return sorted(result.split())


def password_status(name: str) -> str | None:
    """The password state the host reports: P, NP, L, or nothing at all.

    `passwd --status` prints the NAME first and the state second:
    "agent P 08/04/2026 0 99999 7 -1". The state is the second field.
    """
    result = sh(f"passwd --status {name}", check=False)
    if not result.strip():
        return None
    fields = result.split()
    return fields[1] if len(fields) > 1 else None


def journal() -> dict:
    """The journal the apply left behind, and what it claims."""
    path = STATE_DIR / "state.json"
    if not path.exists():
        return {"exists": False, "owned": {}, "sudoers": None, "passwd": None}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        "exists": True,
        "owned": data.get("owned", {}),
        "sudoers": data.get("sudoers"),
        "passwd": data.get("passwd"),
        "observed_members": data.get("observed_members", {}),
    }


def facts() -> dict:
    """What the HOST says about itself — its own tools, not the tool's opinion."""
    return {
        "account": passwd_entry(AGENT),
        "groups": {name: group_entry(name) for name in (SEAM, PRIVATE_GROUP, PRIVILEGED)},
        "agent_groups": groups_of(AGENT),
        "dev_groups": groups_of(DEV),
        "password": password_status(AGENT),
        "home": entry_kind(AGENT_HOME),
        "private_dirs": {name: entry_kind(AGENT_HOME / name) for name in PRIVATE_DIRS},
        "pool": {
            "base": POOL_BASE.is_dir(),
            "pool": POOL.is_dir(),
            "budget": BUDGET.read_text(encoding="utf-8").strip() if BUDGET.is_file() else None,
            "slots": sorted(path.name for path in POOL.glob("slot-*")),
        },
        "sudoers": SUDOERS.read_text(encoding="utf-8").strip() if SUDOERS.exists() else None,
        "journal": journal(),
    }


def main(argv: list[str]) -> int:
    """Set the host up, run the apply, read the host, run the rollback, read it again."""
    if len(argv) != 2 or argv[1] not in SCENARIOS:
        print(f"usage: {argv[0]} <scenario>", file=sys.stderr)
        print("scenarios: " + ", ".join(sorted(SCENARIOS)), file=sys.stderr)
        return 2
    name = argv[1]
    base_host()
    SCENARIOS[name]()
    cfg, deps, runner, store = build()
    before = facts()
    applied = apply_the_phase(cfg, deps, runner, store)
    after = facts()
    rolled = rollback_the_host(cfg, deps, runner, store)
    result = {
        "scenario": name,
        "before": before,
        "apply": applied,
        "after": after,
        "rollback": rolled,
        "after_rollback": facts(),
    }
    print(RESULT_PREFIX + json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
