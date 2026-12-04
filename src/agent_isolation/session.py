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
from typing import Literal, NamedTuple

from . import heavy, systemd
from .acl import EXEC, READ, may_use
from .errors import SELF_NAME, AgentAccountError, eprint

#: The module the step runs as. Named in ONE place, so the launcher and the
#: step cannot drift apart.
MODULE = "agent_isolation.session"

#: What the launcher decided about the shared pool.
Decision = Literal["shared", "private"]

#: A refusal is exit 2, like every other refusal this tool frames. A command
#: that could not be STARTED is 126, the shell's own answer for that.
REFUSAL_EXIT = 2
CANNOT_EXECUTE_EXIT = 126


class Step(NamedTuple):
    """What the step was told: the check to make, and the session to publish."""

    lock: Path
    pool: Path
    decision: Decision
    session_id: str
    agent: str
    limits: tuple[tuple[str, str], ...]
    command: list[str]


def step_argv(
    *,
    lock: Path,
    pool: Path,
    decision: Decision,
    session_id: str = "",
    agent: str = "",
    limits: Sequence[tuple[str, str]] = (),
) -> list[str]:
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
        *_session_arguments(session_id=session_id, agent=agent, limits=limits),
    ]


def _session_arguments(*, session_id: str, agent: str, limits: Sequence[tuple[str, str]]) -> list[str]:
    """The step's own arguments about the session it runs in.

    They travel as ARGV, like the paths of the check: the environment is
    built for the agent's command, and a variable that command may rewrite is
    not an instruction to the step.
    """
    arguments: list[str] = []
    if session_id:
        arguments += ["--session", session_id]
    if agent:
        arguments += ["--agent", agent]
    for name, value in limits:
        arguments += ["--limit", f"{name}={value}"]
    return arguments


def _publish(step: Step) -> None:
    """The lines the session publishes, from inside its own scope.

    THE SCOPE EXISTS NOW: the step runs inside it, so the session it names is
    a session the client can stop. The launcher cannot publish these lines
    itself -- it would publish them BEFORE the transition, where the scope may
    still be refused -- and a client that was handed the id of a session that
    does not exist has to guess whether to keep polling.

    So the id is published HERE, before the check and before the hand-over:
    a refusal that happens after the scope was created still leaves the
    client a session it can ask about, and a launch that never reached the
    scope leaves it none.
    """
    if not step.session_id:
        return
    eprint(f"{SELF_NAME}: session: {step.session_id}")
    unit = systemd.scope_name(systemd.unit_name(systemd.SessionId(step.session_id)))
    limits = ", ".join(f"{name}={value}" for name, value in step.limits)
    eprint(
        f"{SELF_NAME}: systemd scope: {unit} "
        f"(the agent's process tree is one unit, in {step.agent}'s own user manager; "
        f"stop it with `{SELF_NAME} session {step.session_id} --stop`)"
        + (f" — limits: {limits}" if limits else "")
    )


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

    And the MODULE the step runs is part of the question: the step IS
    `python -I -m agent_isolation.session`, so a package the agent may
    enter but not import is a step the agent cannot run — and the refusal
    belongs here, before the control is handed over to the scope.

    The question is asked about the AGENT's own rights — its uid and its
    groups — because those are the rights `sudo --user` gives it: the
    developer running the launcher is not the identity the step runs as.
    """
    problems = []
    for directory in _ancestors(interpreter.parent):
        if not may_use(directory, uid, gids, EXEC):
            problems.append(f"{directory} cannot be walked by uid {uid}")
    if not may_use(interpreter, uid, gids, EXEC):
        problems.append(f"{interpreter} cannot be executed by uid {uid}")
    for directory in _ancestors(package.parent):
        if not may_use(directory, uid, gids, EXEC):
            problems.append(f"{directory} cannot be walked by uid {uid}")
    if not may_use(package.parent, uid, gids, EXEC | READ):
        problems.append(f"{package.parent} cannot be read by uid {uid}")
    if not may_use(package, uid, gids, EXEC | READ):
        problems.append(f"{package} cannot be read by uid {uid}")
    if not may_use(package / "__init__.py", uid, gids, READ):
        problems.append(f"{package / '__init__.py'} cannot be read by uid {uid}")
    # The MODULE the step runs is the step: `python -I -m agent_isolation.session`
    # imports this file, so a package whose `__init__.py` is readable but whose
    # `session.py` is not is a step the agent cannot run — and the refusal has to
    # come here, before the control is handed over to the scope.
    if not may_use(package / "session.py", uid, gids, READ):
        problems.append(f"{package / 'session.py'} cannot be read by uid {uid}")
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


def main(argv: Sequence[str] | None = None) -> int:
    """The step's entry point: publish the session, check, hand the command over.

    The command is handed over with `exec`, so the step's process BECOMES
    the sandbox: one process tree, one pid, and the agent's uid holds the
    session from the first instruction to the last. That is what the
    provisioning side's own precondition looks for.

    THE SESSION IS PUBLISHED HERE, and not by the launcher: the step runs
    INSIDE the scope, so the session it names is one the client can really
    stop (see `_publish`).
    """
    try:
        step = _parse(argv)
    except ValueError as error:
        eprint(f"{SELF_NAME}: the admission step was called wrong: {error}")
        return REFUSAL_EXIT
    _publish(step)
    try:
        admit(lock=step.lock, pool=step.pool, decision=step.decision)
    except AgentAccountError as error:
        eprint(f"{SELF_NAME}: {error}")
        return REFUSAL_EXIT
    if not step.command:
        eprint(f"{SELF_NAME}: the admission step has no command to hand over to")
        return REFUSAL_EXIT
    try:
        os.execv(step.command[0], step.command)
    except OSError as error:
        eprint(f"{SELF_NAME}: cannot start {step.command[0]} ({error.strerror or error})")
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
    session_id = ""
    agent = ""
    limits: list[tuple[str, str]] = []
    command: list[str] = []
    index = 0
    while index < len(arguments):
        item = arguments[index]
        if item == "--":
            command = arguments[index + 1 :]
            break
        if item in ("--lock", "--pool", "--decision", "--session", "--agent", "--limit"):
            if index + 1 >= len(arguments):
                raise ValueError(f"{item} needs a value")
            value = arguments[index + 1]
            if item == "--lock":
                lock = Path(value)
            elif item == "--pool":
                pool = Path(value)
            elif item == "--decision":
                decision = value
            elif item == "--session":
                session_id = value
            elif item == "--agent":
                agent = value
            else:
                name, separator, limit = value.partition("=")
                if not separator or not name or not limit:
                    raise ValueError(f"--limit needs a name=value pair, not {value!r}")
                limits.append((name, limit))
            index += 2
            continue
        raise ValueError(f"unexpected argument {item!r}")
    if lock is None or pool is None or decision is None:
        raise ValueError("--lock, --pool and --decision are all required")
    if decision not in ("shared", "private"):
        raise ValueError(f"--decision must be 'shared' or 'private', not {decision!r}")
    if session_id and not systemd.is_session_id(session_id):
        raise ValueError(f"--session is not a session id: {session_id!r}")
    return Step(lock, pool, decision, session_id, agent, tuple(limits), command)


if __name__ == "__main__":  # pragma: no cover - the step's own entry point
    sys.exit(main())
