#!/usr/bin/env python3
"""agent_isolation.cli — the dedicated unprivileged account coding agents run as.

    agent-account apply --dry-run ~/work/wt1        # the plan, no root
    agent-account apply ~/work/wt1 ~/work/wt2       # root: creates it
    agent-account check ~/work/wt1                  # the verdict, no root
    agent-account plan --project ~/work/wt1        # the resolved execution plan, no root
    agent-account run -- git status                 # a command AS the agent
    agent-account heavy -- ./gradlew build          # a command in the shared heavy pool
    agent-account rollback                          # removes the account

THE PRIVILEGED HALF RUNS INSTALLED CODE

`apply` and `rollback` re-execute `sudo -- <sys.executable> -I -m agent_isolation`,
and both the interpreter and the module come from `install.sh`'s root-owned venv.
`ansible-playbook` and its collections are resolved from that same installation.

`-I` (isolated) rather than `-E`: `-E` only ignores PYTHON* variables and leaves the
CURRENT DIRECTORY on `sys.path`, so `-m agent_isolation` run from a directory holding
a decoy package imports the decoy — as root. `-I` also drops the user site while
keeping the interpreter's own venv, which is where the dependencies live.

Nothing on the caller's PATH, nothing in the caller's checkout, and no caller-supplied
Ansible or collection path is executed with elevated privileges (agent-isolation #5).
There is no `--ansible-playbook`, no `--ansible-collections` and no
`ANSIBLE_COLLECTIONS_PATH` input: a collection directory is Python code, so naming one
would be a root execution primitive.

WHY

Today an agent is often the developer: uid 1000, the groups `wheel`, `kvm` and
`docker`, and (on a Fedora host) the SELinux domain `unconfined_t`. Every process
boundary a host isolation design builds starts from a uid that owns the files it is
protecting — and `docker` membership
is root-equivalent, so a file permission means nothing against an agent that can
run `docker --privileged -v /:/host`. This script is the "somebody else" the rest
of the guard needs.

WHAT IT CREATES, AND NOTHING ELSE

  user `agent`      no password, so no login; a real /bin/bash, because a coding
                    agent has to run commands
  group `agent-dev`  narrow: the developer and `agent`. It is the collaboration
                    seam for the authorized worktrees
  ACLs              --x to traverse the developer home (path access, never a
                    listing), rX on the Android SDK and the toolchain, and
                    rwX + a default rwX on the authorized worktree roots
  sudoers           one line: the DEVELOPER may re-execute /usr/bin/env AS
                    `agent`, which is what `run` uses. `agent` gets no sudo rule
                    at all, so an agent cannot leave the account.
  heavy pool        one directory the developer and the agent both lock in, and
                    a slot budget both of them count against, so the two take
                    turns on the machine instead of doubling the load

WHAT IT DELIBERATELY DOES NOT DO

  - It does not share the developer's Gradle home. `run` points GRADLE_USER_HOME
    at the agent's own home: the honest price of "the agent cannot write what the
    developer's build reads".
  - It does not move, copy or re-own an SDK or a toolchain. They are read where they
    live, and a host with neither configures neither.
  - It does not change any agent's launcher IN THIS REPOSITORY. The desktop
    application's PTY daemon and `gazon1/pi-afk-runner` live in their own
    repositories; what they must do is stated in README.md ("Coding-agent
    launchers"): exec `agent-account run`, and start no agent process themselves.

THE ONE COST, STATED

Traversing `$HOME` (--x) lets `agent` open any file under it whose own mode
allows it — `.gitconfig`, `.envrc`, the mode-0644 dotfiles. It does not let it
list the home. The secrets stay shut (the home is 0700, `~/.ssh` and `.gnupg` are
0700), but a dotfile that was unreachable from outside becomes reachable, which is
why the authorized worktree root is recommended outside the home
(`--allow-in-home` opts in, loudly). It goes away when the home needs no shared SDK.

Exit codes: 0 every invariant holds and every security boundary was verified;
1 at least one invariant does not hold; 2 usage/error; 3 nothing failed but at
least one security boundary could not be examined (an unprivileged `check` cannot
read another user's sudo rules), so the host is NOT certified.

HOW THE WORK IS SPLIT

`ansible/agent-account.yml` owns the declared system state — the group,
the account, its home and private directories, its memberships, its ACLs, and the
reverse of each. The package owns everything Ansible cannot decide:

  - WHICH resources may be removed. Ansible makes the host match a declaration;
    it cannot know that an `agent` account predated this tool and therefore must
    survive `rollback`. That difference — created vs adopted — is the journal
    (`state.py`, driven by `provision.py` and `rollback.py`).
  - ACL SNAPSHOTS. `getfacl`'s own output before `apply` writes is the only thing
    that can restore a tree, and it is not a declared state (`provision.py`).
  - sudoers OWNERSHIP. The path is shared with whoever else may have written it.
  - The VERDICTS. `check` asks the kernel (access(2), SELinux, mount options) and
    `sudo -l`; none of that is declared state (`check.py`).
  - The TRANSITION. `run` execs `sudo --user` with a built environment
    (`launcher.py`).
  - The SHARED POOL. One directory both identities lock in, and one slot
    budget both of them count against (`heavy.py` for the layout, `pool.py` for
    the developer's side of it).
  - The RESOLVED PLAN. The project manifest (untrusted, in the project) and the
    root-owned host policy (the trust anchor) resolve to ONE plan; `apply` grants
    its filesystem half and `run` builds the environment from its command half,
    so the two cannot disagree about what was allowed (`policy.py`).

THIS FILE IS THE COMMAND LINE

Click commands and options, the refusal-to-exit-code mapping, and nothing else.
`bootstrap.py` builds the dependency graph; the workflows are the modules
above; each of them receives exactly the collaborators it uses through its
constructor. `pyproject.toml` states the direction as Import Linter contracts.

PORTING NOTES

  - The root half is re-executed as `sudo -- <sys.executable> -I -m agent_isolation`.
    The interpreter is `sys.executable` — the installed venv, never a PATH lookup —
    so sudo's secure_path is irrelevant and no developer-installed interpreter can
    be substituted.

  - Ansible and its collections are resolved by `resolve_ansible()` from
    `sys.prefix`, in the ROOT half, not by the caller. Measured twice: passing them
    as arguments let a caller-supplied collection directory reach root, and asking
    `ansible-playbook --version` reported the path under the CALLER's HOME, which is
    why the elevated half could not resolve `ansible.posix` at all.
    `install.sh` puts both in the installation.

  - pydantic validates what comes from outside: the command line (`Config`) and
    the state file (`State`). It cannot carry a lone surrogate, so a path that is
    not valid UTF-8 is refused up front instead of being corrupted in the record.

  - Every subprocess runs with LC_ALL=C (so `sudo -l`, `getfacl`, `passwd -S` are
    parsed in one language) and without GIT_* variables.

  - State is ONE json file, replaced atomically under an flock, plus one `getfacl`
    dump per target: no delimiter, escaping or line format to get wrong. The
    `state` and `targets` files the fish version wrote are still read.

See README.md for the supported interface, install layout and rollback.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

import click

from . import bootstrap
from .accounts import require_boundary, require_unprivileged_uid
from .errors import SELF_NAME, AgentAccountError
from .git import validate_roots

# ---------------------------------------------------------------------------
# command line
# ---------------------------------------------------------------------------


class Refusal(click.ClickException):
    """A refusal or a failed step: `agent-account: <message>` on stderr, exit 2."""

    exit_code = 2

    def show(self, file: object = None) -> None:
        click.echo(f"agent-account: {self.message}", err=True)


class AgentGroup(click.Group):
    """Where an application refusal becomes a CLI exit code. Nothing below the CLI
    raises `click.ClickException`, and nothing here knows what a refusal means."""

    def invoke(self, ctx: click.Context) -> object:
        try:
            return super().invoke(ctx)
        except AgentAccountError as error:
            raise Refusal(str(error)) from error


def agent_options(command: Callable) -> Callable:
    options = [
        click.option("--dev", metavar="USER", help="The interactive developer. Default: $SUDO_USER, then the caller."),
        click.option("--agent-user", envvar="AGENT_USER", default="agent", show_default=True, show_envvar=True),
        click.option("--agent-group", envvar="AGENT_GROUP", default="agent-dev", show_default=True, show_envvar=True),
        click.option(
            "--sdk-dir", "sdk_dir_rel", envvar="SDK_DIR_REL", default=None,
            help="A read-only SDK the agent needs, relative to the developer's home. Default: none.",
        ),
        click.option(
            "--toolchain", "toolchain_rels", multiple=True, envvar="AGENT_TOOLCHAIN",
            metavar="REL", help="A read-only toolchain directory, relative to the developer's home. Repeatable.",
        ),
    ]  # fmt: skip
    for option in reversed(options):
        command = option(command)
    return command


roots_argument = click.argument("roots", nargs=-1, type=click.Path(path_type=Path, resolve_path=True))
dry_run_option = click.option("--dry-run", is_flag=True, help="Print the plan; change nothing. Needs no root.")
def project_option(required: bool = False) -> Callable:
    """`--project`: the project whose manifest is read and resolved against the
    root-owned host policy.

    Required by `plan`, which has nothing to say without a project; optional
    everywhere else, where a tool that was not given one behaves exactly as it
    did before manifests existed.
    """
    return click.option(
        "--project",
        metavar="DIR",
        type=click.Path(path_type=Path, resolve_path=True),
        required=required,
        help="The project whose manifest is read and resolved against the root-owned host policy.",
    )


@click.group(
    cls=AgentGroup,
    context_settings={"help_option_names": ["-h", "--help"]},
    epilog="Exit codes: 0 every invariant holds and every boundary was verified, 1 at least one does not hold, 2 usage or error, 3 a boundary could not be verified.",
)
@click.pass_context
def cli(ctx: click.Context) -> None:
    """The dedicated unprivileged account coding agents run as."""
    if ctx.obj is None:
        ctx.obj = bootstrap.Deps()


@cli.command()
@agent_options
@dry_run_option
@click.option(
    "--allow-in-home", is_flag=True,
    help="Accept a worktree inside the developer's home (opens its world-readable dotfiles to the agent).",
)  # fmt: skip
@project_option()
@roots_argument
@click.pass_obj
def apply(deps: bootstrap.Deps, dry_run: bool, allow_in_home: bool, roots: tuple[Path, ...],
         project: Path | None, **identity: object) -> None:
    """Create or reconcile the account and authorize the worktree ROOTS.

    Needs root: re-executes itself through sudo, so there is one password prompt and
    the plan cannot drift from what runs.
    """
    # The plan is resolved BEFORE the configuration, because it says which hosts
    # the agent may read: the read-only half of the plan is granted like an SDK.
    plan = bootstrap.project_plan(deps, project, roots)
    cfg, runner = bootstrap.build_config(
        deps, roots=roots, dry_run=dry_run, allow_in_home=allow_in_home,
        project=project, plan=plan, **identity
    )
    require_unprivileged_uid(cfg, deps.accounts)
    # Everything that can refuse, refuses before the first write.
    validate_roots(cfg, bootstrap.git(deps, cfg, runner))
    bootstrap.elevate(deps, cfg, "apply")
    # The command holds the LOCK, not the store: one apply/rollback at a time.
    store = bootstrap.store(cfg)
    with store.lock():
        bootstrap.provisioner(deps, cfg, runner, store).apply()


@cli.command()
@agent_options
@project_option()
@roots_argument
@click.pass_obj
def check(deps: bootstrap.Deps, roots: tuple[Path, ...], project: Path | None,
         **identity: object) -> None:
    """Print a verdict on every invariant. Needs no root.

    Exits 3, not 0, when a security boundary could not be examined — reading
    another user's sudo rules needs root. Run through sudo to get a 0.
    """
    plan = bootstrap.project_plan(deps, project, roots)
    cfg, runner = bootstrap.build_config(
        deps, roots=roots, needs_ansible=False, project=project, plan=plan, **identity
    )
    click.get_current_context().exit(bootstrap.checker(deps, cfg, runner).run())


@cli.command()
@project_option(required=True)
@click.pass_obj
def plan(deps: bootstrap.Deps, project: Path) -> None:
    """Print the resolved execution plan for a PROJECT. Needs no root.

    The plan is what the manifest asked for, narrowed to what the root-owned
    host policy allows: the commands the agent may run, the hosts it may read
    and the project tree it may write. `apply` grants the filesystem half and
    `run` builds the environment from the command half, so what this prints is
    what both of them use.
    """
    resolved = bootstrap.project_plan(deps, project, None)
    assert resolved is not None  # `--project` is required, so there is always a plan
    click.echo(resolved.as_json())


@cli.command(context_settings={"ignore_unknown_options": True, "allow_interspersed_args": False})
@agent_options
@click.option(
    "--allow-in-home", is_flag=True,
    help="Accept a worktree inside the developer's home (opens its world-readable dotfiles to the agent).",
)  # fmt: skip
@project_option()
@click.argument("command", nargs=-1, type=click.UNPROCESSED)
@click.pass_obj
def run(deps: bootstrap.Deps, command: tuple[str, ...], project: Path | None, allow_in_home: bool, **identity: object) -> None:
    """Run COMMAND as the agent (needs no root, gains none): run -- CMD [ARGS...]

    Refuses to start when the agent's sudo rights cannot be INSPECTED — a
    command-scoped rule would let it become root while a behavioural probe said
    otherwise. Reading them needs root, so a caller without it gets a refusal
    pointing at `check`; the developer who ran `apply` has the rights already.

    With `--project`, the agent's PATH and environment come from the resolved
    plan, so the manifest decides what the launched process may run.

    `--allow-in-home` is the same opt-in `apply` demands for a root inside the
    developer's home: without it the ACL layer refuses that root, and the
    namespace refuses to bind it writable — the launch says so.
    """
    plan = bootstrap.project_plan(deps, project, None)
    cfg, runner = bootstrap.build_config(
        deps, roots=(), needs_ansible=False, allow_in_home=allow_in_home,
        project=project, plan=plan, **identity
    )
    # The invariant belongs on the verb that EXECUTES, not only on the one that
    # provisions: `run -- id` must not answer uid 0 — and must not start an agent
    # that acquired `docker` since `apply` ran.
    require_unprivileged_uid(cfg, deps.accounts)
    require_boundary(cfg, deps.accounts, runner)
    bootstrap.launcher(deps, cfg, os.environ, plan, runner).run(command)


@cli.command(context_settings={"ignore_unknown_options": True, "allow_interspersed_args": False})
@agent_options
@click.argument("command", nargs=-1, type=click.UNPROCESSED)
@click.pass_obj
def heavy(deps: bootstrap.Deps, command: tuple[str, ...], **identity: object) -> None:
    """Run COMMAND holding a slot in the SHARED heavy pool: heavy -- CMD [ARGS...]

    The agent counts against the same pool, so a heavy build waits for the
    agent's and the agent's waits for yours. Needs no root.

    Refuses when the command would not count: when this host has no shared
    pool, when this session does not carry the collaboration group the pool's
    slot files belong to, and when `CI` is set (`heavy` runs a command without
    a slot when CI is set, which is right for an unattended build and wrong
    here).
    """
    cfg, _runner = bootstrap.build_config(deps, roots=(), needs_ansible=False, **identity)
    bootstrap.pool(deps, cfg, os.environ).run(command)


@cli.command()
@agent_options
@dry_run_option
@roots_argument
@click.pass_obj
def rollback(deps: bootstrap.Deps, dry_run: bool, roots: tuple[Path, ...],
            **identity: object) -> None:
    """Undo what apply did, from the record it left. Needs root."""
    cfg, runner = bootstrap.build_config(deps, roots=roots, dry_run=dry_run, **identity)
    bootstrap.elevate(deps, cfg, "rollback")
    store = bootstrap.store(cfg)
    with store.lock():
        bootstrap.rollback(deps, cfg, runner, store).run()


def main() -> None:
    cli(prog_name=SELF_NAME)


if __name__ == "__main__":
    main()
