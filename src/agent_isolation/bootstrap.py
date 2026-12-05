"""Process composition: the trusted environment, and the object graph.

The ONE place that knows which concrete dependency each verb gets. The privileged
half re-executes the installed module (`-I -m agent_isolation`), so it builds its own
graph here from the same factories and NOTHING crosses the sudo boundary.

Explicit factories, not a container: `apply` needs SEVEN objects (`Config`,
`Runner`, `SystemAccounts`, `Git`, `Ansible`, `StateStore`, `Provisioner`) and every
one is constructed once per process. A DI framework would restate these constructors in
provider declarations and still could not express the one lifecycle that matters —
`StateStore.lock()`, which the verb must hold across several steps.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple

from pydantic import ValidationError

from .accounts import SystemAccounts
from .ansible import Ansible
from .check import Checker
from .config import DEFAULT_HOST_POLICY_PATH, DEFAULT_STATE_DIR, DEFAULT_SUDOERS_PATH, Config
from .errors import AgentAccountError, CompensationReport, describe_validation_error
from .git import Git
from .launcher import Launcher
from .policy import ExecutionPlan, read_host_limits, resolve_project
from .pool import Pool
from .provision import Provisioner
from .rollback import Rollback
from .runner import Runner
from .state import StateStore, UndoRequest
from .systemd import Scopes


@dataclass
class Deps:
    """The host, as the commands see it. Tests hand in fakes through `obj=`."""

    accounts: SystemAccounts = field(default_factory=SystemAccounts)
    runner_factory: Callable[[bool], Runner] = Runner
    execvp: Callable[[str, list[str]], object] = os.execvp
    geteuid: Callable[[], int] = os.geteuid
    state_dir: Path = DEFAULT_STATE_DIR
    sudoers_path: Path = DEFAULT_SUDOERS_PATH
    #: The root-owned host policy. A test points it at a file of its own; the
    #: installed tool never names anything else.
    host_policy_path: Path = DEFAULT_HOST_POLICY_PATH
    #: The test seam: a fake declares nothing to Ansible and records the variables
    #: a real run would have handed the playbook.
    ansible_factory: Callable[[Config, Runner], Ansible] = Ansible


class Developer(NamedTuple):
    """The interactive developer: their user name and their home.

    `name` is the account the agent is isolated FROM. `home` is the directory
    the agent must not reach — the boundary issue #9 closes.
    """

    name: str
    home: Path


class AnsibleInstall(NamedTuple):
    """Where this installation keeps Ansible.

    `playbook` is the playbook this installation ships. `collections` is the
    directory holding the collections the playbook needs — resolved from the
    INSTALLATION, never from the caller's environment.
    """

    playbook: Path
    collections: str


class BuiltConfig(NamedTuple):
    """The validated configuration, and the runner built for it.

    Both are process state: every verb needs exactly this pair, and nothing
    below needs to know how the environment was resolved.
    """

    config: Config
    runner: Runner


def resolve_dev(accounts: SystemAccounts, requested: str | None) -> Developer:
    """The interactive developer. Under sudo it is the caller (`SUDO_USER`); neither
    may be root, because a root-owned home is not the home this provision means."""
    name = requested or os.environ.get("SUDO_USER") or accounts.current_user()
    if name == "root":
        raise AgentAccountError("name the developer: --dev <user>")
    entry = accounts.passwd(name)
    if entry is None or not entry.home:
        raise AgentAccountError(f"no such user: {name}")
    return Developer(name, Path(entry.home))


def trusted_bin(name: str) -> Path:
    """A binary from THIS installation, never from the caller's PATH.

    `uv tool install` puts `ansible-playbook` beside the interpreter that runs this
    file, so both halves of the `sudo` transition execute root-owned code. A PATH
    lookup would resolve to whatever the caller's shell happens to hold — the hole
    issue #5 closes.

    `sys.prefix`, NOT `Path(sys.executable).resolve().parent`: the venv's `python`
    is a symlink to the base interpreter, so resolving it walks OUT of the venv and
    looks for `ansible-playbook` beside CPython — measured as "is missing — the
    installation is incomplete" on a correctly installed tool.
    """
    candidate = Path(sys.prefix) / "bin" / name
    if not candidate.is_file():
        raise AgentAccountError(f"{candidate} is missing — the installation is incomplete; reinstall the tool")
    return candidate


def resolve_ansible() -> AnsibleInstall:
    """Where Ansible and its collections are. Both come from the INSTALLATION.

    There is no `--ansible-playbook`, no `--ansible-collections` and no
    `ANSIBLE_COLLECTIONS_PATH` here, and that is the fix rather than an omission
    (issue #5). Measured: `ANSIBLE_COLLECTIONS_PATH=/tmp/evil
    agent-account apply` reached root as `--ansible-collections /tmp/evil`, because
    the value travelled from the unprivileged caller through the re-execution.

    That is arbitrary code execution as root: Ansible collections carry Python
    modules and plugins, so a collection directory under a writable path is a root
    execution primitive. Ansible's own docs are explicit that the path is resolved
    from the config placement, and `--version` reports the path under the CALLER's
    HOME — which is also why the root half could not resolve `ansible.posix` at all
    before the installation's own directory was used.

    A consumer that needs a different Ansible installs it here.
    """
    found = trusted_bin("ansible-playbook")
    collections = Path(sys.prefix).parent / "collections"
    if not (collections / "ansible_collections").is_dir():
        raise AgentAccountError(
            f"{collections}/ansible_collections is missing — the installation is incomplete; "
            "reinstall the tool (install.sh installs ansible.posix there)"
        )
    return AnsibleInstall(found, str(collections))


def reexec_command(cfg: Config, verb: str) -> list[str]:
    """The root half re-executes the INSTALLED module, so `apply` needs one password
    prompt and the plan cannot drift from what runs. The interpreter is NAMED, not
    found: sudo's secure_path has no developer-installed interpreters. Every setting
    is passed explicitly, because sudo drops the environment.

    `-I` (isolated), not `-E`. `-E` only ignores PYTHON* variables: it leaves the
    CURRENT DIRECTORY in `sys.path`, so `python -E -m agent_isolation` run from a
    directory containing an `agent_isolation/` package imports THAT one. Measured
    from a scratch directory holding a decoy package: `-E` printed the decoy's
    output, `-I` ignored it. `-I` also implies `-E`, and it drops the user site
    while keeping the interpreter's own venv — which is where `uv tool install`
    puts `click`/`pydantic`/`ansible-core`, so the installed dependencies still
    import. Both the interpreter and the module are the installed ones, so the
    root half runs root-owned code and the caller's tree is never executed
    (issue #5)."""
    argv = [
        "sudo", "--", sys.executable, "-I", "-m", "agent_isolation", verb,
        "--dev", cfg.dev_name,
        "--agent-user", cfg.agent_user,
        "--agent-group", cfg.agent_group,
        "--toolchain-root", str(cfg.shared_root),
    ]  # fmt: skip
    if cfg.sdk_dir_spec:
        argv += ["--sdk-dir", cfg.sdk_dir_spec]
    for spec in cfg.toolchain_specs:
        argv += ["--toolchain", spec]
    for spec in cfg.optional_toolchain_specs:
        argv += ["--optional-toolchain", spec]
    # The project travels with the transition: the privileged half resolves the
    # plan for ITSELF, from the manifest and the root-owned policy, so the grants
    # it writes cannot be dictated by the unprivileged caller.
    if cfg.project is not None:
        argv += ["--project", str(cfg.project)]

    return argv + ["--", *map(str, cfg.roots)]


def project_plan(
    deps: Deps,
    project: Path | None,
    authorized_roots: Sequence[Path] | None = None,
) -> ExecutionPlan | None:
    """The plan for a project, resolved from its manifest and the host policy.

    `authorized_roots` is the set of worktree roots the caller has authorized:
    `apply` and `check` pass the roots they were given, so a project that asks
    for a writable tree nobody authorized is refused. `run` and `plan` pass
    `None`: they grant nothing, so they have no business asking.

    The plan is resolved in BOTH halves of the `sudo` transition, and the
    privileged half resolves it again for itself. That is deliberate: the plan
    says which grants the root half writes, so it must come from the documents,
    not from the unprivileged caller that asked for them.

    The privileged half also checks that the host policy really is the trust
    anchor — a real file, owned by root, that nobody else can write. The
    unprivileged half does not demand it: it shapes the agent's own
    environment, and it grants nothing.
    """
    if project is None:
        return None
    return resolve_project(
        project,
        deps.host_policy_path,
        authorized_roots,
        require_trusted_policy=deps.geteuid() == 0,
    )


def build_config(
    deps: Deps,
    *,
    dev: str | None,
    agent_user: str,
    agent_group: str,
    toolchain_root: str,
    sdk_dir_spec: str | None,
    toolchain_specs: Sequence[str],
    optional_toolchain_specs: Sequence[str],
    roots: Sequence[Path],
    dry_run: bool = False,
    needs_ansible: bool = True,
    project: Path | None = None,
    plan: ExecutionPlan | None = None,
) -> BuiltConfig:
    """The validated configuration, and the runner built for its dry-run mode.

    Both come from here because both are process state: every verb needs exactly
    this pair, and nothing below needs to know how the environment was resolved.
    """
    developer = resolve_dev(deps.accounts, dev)
    # Only the verbs that run the playbook need the installation's Ansible. `check`
    # and `run` must keep working on a host whose install is damaged — a verdict and
    # a launch do not depend on it, and refusing there would hide the real problem.
    ansible = (
        resolve_ansible()
        if needs_ansible
        else AnsibleInstall(Config.model_fields["ansible_playbook"].default, "")
    )
    try:
        cfg = Config(
            agent_user=agent_user,
            agent_group=agent_group,
            shared_root=Path(toolchain_root),
            sdk_dir_spec=sdk_dir_spec or None,
            toolchain_specs=tuple(toolchain_specs),
            optional_toolchain_specs=tuple(optional_toolchain_specs),
            state_dir=deps.state_dir,
            sudoers_path=deps.sudoers_path,
            host_policy_path=deps.host_policy_path,
            dev_name=developer.name,
            dev_home=developer.home,
            roots=tuple(roots),
            dry_run=dry_run,
            ansible_playbook=ansible.playbook,
            ansible_collections_path=ansible.collections,
            project=project,
            # The plan's read-only half, granted exactly like an SDK or a
            # toolchain: `rX` on the tree, probed by the kernel in `check`.
            read_paths=plan.read_only_paths if plan else (),
        )
    except ValidationError as error:
        raise AgentAccountError(describe_validation_error(error)) from error
    return BuiltConfig(cfg, deps.runner_factory(cfg.dry_run))


def git(deps: Deps, cfg: Config, runner: Runner) -> Git:
    return Git(runner, accounts=deps.accounts, agent_user=cfg.agent_user)


def store(cfg: Config) -> StateStore:
    """The journal store for this process. The command holds its lock, not this."""
    return StateStore(cfg.state_dir, cfg.dry_run)


def provisioner(deps: Deps, cfg: Config, runner: Runner, store: StateStore) -> Provisioner:
    """The apply, and the undo of a failed phase 1.

    The undo is wired HERE, in the composition root, because `provision` and
    `rollback` are siblings and may not import each other. The apply says what
    a failed phase MEANT to create — the intent, and the identity it was told
    to create — and the rollback decides what to do about each resource; the
    decision about what to put back stays in the one place that already makes
    it.

    The undo REPORTS what it did, and the report is what the apply tells the
    operator about the host it left behind.
    """
    ansible = deps.ansible_factory(cfg, runner)

    def undo(request: UndoRequest) -> CompensationReport:
        return Rollback(cfg, runner, deps.accounts, ansible, store).compensate(request)

    return Provisioner(cfg, runner, deps.accounts, git(deps, cfg, runner), ansible, store, undo=undo)


def checker(deps: Deps, cfg: Config, runner: Runner, plan: ExecutionPlan | None = None) -> Checker:
    """The checker, with the plan it has to certify.

    The plan names the devices the agent is promised, and the check asks the
    kernel whether the agent can really open them: a plan that promises a
    device the agent cannot open is a promise the host does not keep.
    """
    return Checker(cfg, runner, deps.accounts, git(deps, cfg, runner), plan)


def launcher(
    deps: Deps,
    cfg: Config,
    environ: Mapping[str, str],
    plan: ExecutionPlan | None = None,
    runner: Runner | None = None,
) -> Launcher:
    """The launcher, with the `Git` it needs to find a worktree's boundary.

    The namespace mirrors the Git boundary the ACL layer granted, so it has to
    ask the same question the same way: `Git.common_dir`, never a path the
    caller supplied.

    The resource limits come from the ROOT-OWNED host policy and from nowhere
    else: a limit the project names is a request, and a request from an
    untrusted document is not a policy. A policy that cannot be trusted is
    refused here rather than obeyed — a limit an unprivileged user can rewrite
    is a limit that user can raise.
    """
    try:
        limits = read_host_limits(deps.host_policy_path)
    except AgentAccountError as error:
        raise AgentAccountError(f"the host policy's resource limits cannot be trusted: {error}") from None
    return Launcher(
        cfg,
        deps.accounts,
        environ,
        deps.execvp,
        plan,
        git(deps, cfg, runner if runner is not None else deps.runner_factory(cfg.dry_run)),
        limits=limits,
    )


def scopes(deps: Deps, agent_user: str, runner: Runner) -> Scopes:
    """The launched sessions' scopes, and the two questions asked about them.

    The LIFECYCLE NEEDS NO CONFIGURATION. A scope lives in the agent's own
    manager, so all it takes is which account that is and how to ask it — not
    the provisioning settings, the toolchain roots or the SDK: an environment
    variable about an SDK has nothing to say about stopping a session.
    """
    return Scopes(agent_user, deps.accounts, runner)


def pool(deps: Deps, cfg: Config, environ: Mapping[str, str]) -> Pool:
    """The shared `heavy` pool, from the developer's side."""
    return Pool(cfg, deps.accounts, environ, deps.execvp)


def rollback(deps: Deps, cfg: Config, runner: Runner, store: StateStore) -> Rollback:
    return Rollback(cfg, runner, deps.accounts, deps.ansible_factory(cfg, runner), store)

def elevate(deps: Deps, cfg: Config, verb: str) -> None:
    """Re-execute the installed module through sudo, when the verb needs root.

    `execvp` only returns by RAISING, so an OSError here is the whole surface of "the
    transition never started": 127 not on PATH, 126 not executable, EPERM. It is an
    application refusal (exit 2), not a failed invariant. A sudo that RUNS and then
    fails is not this case — this process IS sudo, and its own exit code is the
    honest answer.
    """
    if cfg.dry_run or deps.geteuid() == 0:
        return
    command = reexec_command(cfg, verb)
    try:
        deps.execvp(command[0], command)
    except OSError as error:
        raise AgentAccountError(f"cannot elevate to root ({error.strerror or error}): {' '.join(command)}") from None
