"""The admission step: the check the AGENT makes, inside the transition.

THE RACE, in the order it happened: the launcher decided that this host has
no shared pool and committed the session to the agent's PRIVATE one; the
provisioning run started a moment later, took the state's lock and created
the shared pool; the session went on against a pool nobody else could see,
while the developer's build counted against the shared budget that had just
appeared. Both sides reported success, and the budget was not a budget.

The probe that was supposed to catch it — "is the state's lock held?" — is a
READ-ONLY question, and a read-only question cannot stop the other side from
starting. So the decision is checked again by the AGENT, inside the
transition, after the launcher has committed and before the agent's command
starts:

    sudo --user=agent -- env -i ... <python> -I -m agent_isolation.session \\
        --lock <the state lock> --pool <the shared pool> \\
        --decision shared|private -- bwrap ...

The step runs as the agent, so it is a process of the agent's uid from its
first instruction — and it stays that process for the whole session, because
it execs the sandbox. That is what makes the two sides mutually exclusive:

* `apply` and `rollback` hold the state's lock for the WHOLE run, and they
  REFUSE while a process of the agent's uid is running;
* the step REFUSES while that lock is held, and REFUSES when the pool no
  longer looks the way the launcher decided.

Whichever side moves first, the other finds the evidence: a launch finds the
lock, a provisioning finds the process. The window that is left — the
milliseconds between the provisioning's own process check and the agent's
first process — ends in a LOUD refusal by this step, never in a silent split.

THE STEP DOES NOT DECIDE. The launcher decides which pool the session counts
against, because the sandbox's mounts depend on that answer; the step only
CHECKS that the host still looks the way the launcher found it. A decision
made here would be a decision the mounts do not know about.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Literal

from . import heavy
from .errors import SELF_NAME, AgentAccountError, eprint

#: The module the step runs as. Named in ONE place, so the launcher and the
#: step cannot drift apart.
MODULE = "agent_isolation.session"

#: What the launcher decided about the shared pool.
Decision = Literal["shared", "private"]

#: The permission bits the checks are about: read is 4, execute is 1.
READ = 4
EXEC = 1

#: A refusal is exit 2, like every other refusal this tool frames. A command
#: that could not be STARTED is 126, the shell's own answer for that.
REFUSAL_EXIT = 2
CANNOT_EXECUTE_EXIT = 126


def step_argv(*, lock: Path, pool: Path, decision: Decision) -> list[str]:
    """The argv of the admission step, as the launcher builds it.

    The interpreter is `sys.executable` — the tool's own, never a PATH
    lookup — so the step runs the same code the launcher decided with, and
    `sudo`'s `secure_path` cannot substitute another one.

    `-I` is the isolated mode: no `PYTHONPATH`, no user site, no current
    directory on the path. The step is run by the AGENT, in an environment the
    launcher has already emptied, and the only thing it may import is the
    tool's own package.

    The paths come as ARGV, not as environment entries: the environment is
    built for the agent's command, and a variable the agent's command may
    rewrite is not an instruction to the step.
    """
    return [
        sys.executable,
        "-I",
        "-m",
        MODULE,
        "--lock",
        str(lock),
        "--pool",
        str(pool),
        "--decision",
        decision,
    ]


def admit(*, lock: Path, pool: Path, decision: Decision) -> None:
    """The admission check itself. A refusal raises `AgentAccountError`.

    TWO QUESTIONS, and both of them are refusals, never warnings:

    * is the state's lock held? `apply` and `rollback` hold it for the whole
      run, so a held lock means the host is being changed RIGHT NOW — and a
      launch that went on now would count against a pool that is about to
      change under it;
    * does the pool still look the way the launcher decided? The launcher
      decided before the transition, and the transition takes time.

    The order matters: the lock first, because a provisioning run in flight
    is the dangerous one — it has not created the pool yet, so the second
    question would not see it.
    """
    if heavy.flock_is_held(lock):
        raise AgentAccountError(
            f"the host is being changed right now: {lock} is locked, so an apply or a rollback is "
            "running. This launch would count against a pool that is about to change under it — "
            "wait for the run to finish and start the command again."
        )
    entry = heavy.pool_entry_at(pool)
    if decision == "shared" and entry is None:
        raise AgentAccountError(
            f"the shared heavy pool {pool} is not there any more, so this launch cannot count "
            "against it: it was removed while the launch was starting. Run the command again — it "
            "will pick the pool this host has now."
        )
    if decision == "private" and entry is not None:
        raise AgentAccountError(
            f"the shared heavy pool {pool} appeared while this launch was starting, so this launch "
            "cannot go on against the agent's private pool: the developer counts against the shared "
            "one and the agent would count against a pool nobody else can see, and the two would "
            "oversubscribe the machine. Run the command again — it will count against the shared "
            "pool."
        )


def why_the_agent_cannot_run_the_step(*, interpreter: Path, package: Path, uid: int, gids: frozenset[int]) -> str:
    """Why the AGENT cannot run the admission step, or "" when it can.

    The step runs the tool's own interpreter and the tool's own package, as
    the agent. So both have to be reachable by the agent: the agent is not
    the developer and not root, and the developer's home is closed to the
    agent (issue #9). A checkout under the developer's home is therefore not
    a place the agent can run the tool from — and a launch that went on
    would die inside `sudo` with a permission error that says nothing about
    the real cause.

    The question is asked about the AGENT's own rights — its uid and its
    groups — because those are the rights `sudo --user` gives it: the
    developer running the launcher is not the identity the step runs as.
    """
    problems = []
    for directory in _ancestors(interpreter.parent):
        if not _may_use(directory, uid, gids, EXEC):
            problems.append(f"{directory} cannot be walked by uid {uid}")
    if not _may_use(interpreter, uid, gids, EXEC):
        problems.append(f"{interpreter} cannot be executed by uid {uid}")
    for directory in _ancestors(package.parent):
        if not _may_use(directory, uid, gids, EXEC):
            problems.append(f"{directory} cannot be walked by uid {uid}")
    if not _may_use(package.parent, uid, gids, EXEC | READ):
        problems.append(f"{package.parent} cannot be read by uid {uid}")
    if not _may_use(package, uid, gids, EXEC | READ):
        problems.append(f"{package} cannot be read by uid {uid}")
    if not _may_use(package / "__init__.py", uid, gids, READ):
        problems.append(f"{package / '__init__.py'} cannot be read by uid {uid}")
    if not problems:
        return ""
    return (
        f"the agent cannot run this tool's admission step: {'; '.join(problems)}. The step runs the "
        "tool's own interpreter and package as the agent, so both have to be readable by the agent "
        "— install the tool where the agent can reach it (install.sh puts it under /usr/local), not "
        "from a checkout under the developer's home: the home is closed to the agent."
    )


def _ancestors(directory: Path) -> list[Path]:
    """DIRECTORY and every directory above it, from the root down."""
    return list(reversed(directory.parents)) + [directory]


def _may_use(path: Path, uid: int, gids: frozenset[int], want: int) -> bool:
    """May the identity (UID, GIDS) use PATH the way WANT says?

    The permission bits are read the way the kernel reads them: the OWNER's
    bits when the identity owns the file, the GROUP's bits when one of its
    groups owns it, and the OTHER bits for everybody else. `stat` follows
    links, which is what the kernel does when the path is opened — a
    symlinked interpreter is the interpreter it points at.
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


def main(argv: Sequence[str] | None = None) -> int:
    """The step's entry point: check, and hand the command over.

    The command is handed over with `exec`, so the step's process BECOMES
    the sandbox: one process tree, one pid, and the agent's uid holds the
    session from the first instruction to the last. That is what the
    provisioning side's own precondition looks for.
    """
    try:
        lock, pool, decision, command = _parse(argv)
    except ValueError as error:
        eprint(f"{SELF_NAME}: the admission step was called wrong: {error}")
        return REFUSAL_EXIT
    try:
        admit(lock=lock, pool=pool, decision=decision)
    except AgentAccountError as error:
        eprint(f"{SELF_NAME}: {error}")
        return REFUSAL_EXIT
    if not command:
        eprint(f"{SELF_NAME}: the admission step has no command to hand over to")
        return REFUSAL_EXIT
    try:
        os.execv(command[0], command)
    except OSError as error:
        eprint(f"{SELF_NAME}: cannot start {command[0]} ({error.strerror or error})")
        return CANNOT_EXECUTE_EXIT
    return CANNOT_EXECUTE_EXIT  # pragma: no cover - execv does not return


def _parse(argv: Sequence[str] | None) -> tuple[Path, Path, Decision, list[str]]:
    """The step's own arguments: what to check, and what to hand over.

    Parsed by hand, because the step is run by the agent and the agent's
    environment is empty: there is no configuration file to read, and a
    mis-called step has to say so instead of guessing.
    """
    arguments = list(sys.argv[1:] if argv is None else argv)
    lock: Path | None = None
    pool: Path | None = None
    decision: str | None = None
    command: list[str] = []
    index = 0
    while index < len(arguments):
        item = arguments[index]
        if item == "--":
            command = arguments[index + 1 :]
            break
        if item in ("--lock", "--pool", "--decision"):
            if index + 1 >= len(arguments):
                raise ValueError(f"{item} needs a value")
            value = arguments[index + 1]
            if item == "--lock":
                lock = Path(value)
            elif item == "--pool":
                pool = Path(value)
            else:
                decision = value
            index += 2
            continue
        raise ValueError(f"unexpected argument {item!r}")
    if lock is None or pool is None or decision is None:
        raise ValueError("--lock, --pool and --decision are all required")
    if decision not in ("shared", "private"):
        raise ValueError(f"--decision must be 'shared' or 'private', not {decision!r}")
    return lock, pool, decision, command  # type: ignore[return-value]


if __name__ == "__main__":  # pragma: no cover - the step's own entry point
    sys.exit(main())
