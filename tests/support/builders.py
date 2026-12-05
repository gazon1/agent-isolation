"""The host a test built, and the builders that wire the workflows from it.

`Context` used to be this — and it was a Service Locator: every workflow took
it and reached for whatever it wanted. Production no longer has one, so each
workflow is constructed from the pieces below. `Host` exists so a test can
still name those pieces once; it is TEST-ONLY and holds no lookup method.
"""

import importlib
import os
import pathlib

from agent_isolation.accounts import (
    GroupEntry,
    PasswdEntry,
    agent_home,
    agent_uid,
    foreign_members,
    home_problem,
    in_group,
    require_boundary,
    require_own_home,
    require_unprivileged_uid,
)
from agent_isolation.acl import PathFacts, calculate_grants
from agent_isolation.check import Checker
from agent_isolation.config import Config
from agent_isolation.errors import CompensationReport
from agent_isolation.git import Git
from agent_isolation.launcher import Launcher
from agent_isolation.provision import FIRST_FREE_GID, FIRST_FREE_UID, Provisioner
from agent_isolation.rollback import Rollback
from agent_isolation.runner import Result
from agent_isolation.state import UndoRequest
from support.fakes import AGENT, DEV, SEAM, FakeAccounts, FakeAclReader, FakeRunner, RecordingAnsible


def make_context(
    *,
    dev_home,
    shared_root=None,
    agent_home='/home/agent',
    agent_exists=True,
    seam_exists=True,
    seam_members=(DEV, AGENT),
    agent_groups=(),
    roots=(),
    project=None,
    dry_run=False,
    is_worktree=True,
    common_dir=None,
    playbook='/usr/bin/ansible-playbook',
    state_dir='/var/lib/agent-account',
    sudoers_path='/etc/sudoers.d/50-agent-account',
    sdk_dir_spec='Android/Sdk',
    toolchain_specs=('mise', 'bin'),
    optional_toolchain_specs=(),
    read_paths=(),
):
    """A `Context` wired to fakes. This is the fixture every test builds on.

    The SDK and the toolchain are named HERE because the tool assumes neither:
    they are `--sdk-dir`/`--toolchain` flags, and an unset one is skipped. A test
    that wants a host without them passes `sdk_dir_spec=None, toolchain_specs=()`.

    The paths are relative to the SHARED ROOT, not to the developer's home: the
    home is closed to the agent (issue #9), so a toolchain there would be
    unreachable. `shared_root` is where they actually live.
    """
    users = {
        DEV: PasswdEntry(DEV, 1000, 1000, str(dev_home), '/bin/bash'),
    }
    groups = {
        'devel': GroupEntry('devel', 1000, ()),
        'wheel': GroupEntry('wheel', 10, (DEV,)),
        'docker': GroupEntry('docker', 969, (DEV,)),
        'kvm': GroupEntry('kvm', 36, (DEV,)),
    }
    if agent_exists:
        users[AGENT] = PasswdEntry(AGENT, 2001, 2001, agent_home, '/bin/bash')
        groups[AGENT] = GroupEntry(AGENT, 2001, ())
    if seam_exists:
        groups[SEAM] = GroupEntry(SEAM, 2002, tuple(seam_members))
    for group in agent_groups:
        entry = groups.get(group) or GroupEntry(group, 3000, ())
        groups[group] = GroupEntry(entry.name, entry.gid, tuple(entry.members) + (AGENT,))

    accounts = FakeAccounts(users, groups)
    runner = FakeRunner(dry_run=dry_run)
    if not is_worktree:
        runner.responses = ((('git', '-C'), Result(1, 'false\n', '')),)
    elif common_dir is not None:
        base_exec = runner._exec

        def git_exec(argv, input_text, capture):
            if '--git-common-dir' in argv:
                runner.executed.append(list(argv))
                return Result(0, f'{common_dir}\n', '')
            if '--is-inside-work-tree' in argv:
                runner.executed.append(list(argv))
                return Result(0, 'true\n', '')
            return base_exec(argv, input_text, capture)

        runner._exec = git_exec

    cfg = Config(
        dev_name=DEV,
        dev_home=dev_home,
        shared_root=pathlib.Path(shared_root) if shared_root else pathlib.Path('/opt/agent-toolchains'),
        agent_user=AGENT,
        agent_group=SEAM,
        agent_home=pathlib.Path(agent_home) if agent_home else None,
        roots=tuple(roots),
        project=project,
        dry_run=dry_run,
        state_dir=pathlib.Path(state_dir),
        sudoers_path=pathlib.Path(sudoers_path),
        ansible_playbook=pathlib.Path(playbook),
        sdk_dir_spec=sdk_dir_spec,
        toolchain_specs=tuple(toolchain_specs),
        optional_toolchain_specs=tuple(optional_toolchain_specs),
        read_paths=tuple(pathlib.Path(path) for path in read_paths),
    )
    return Host(
        cfg,
        runner,
        accounts,
        Git(runner, accounts=accounts, agent_user=AGENT),
        RecordingAnsible(cfg, runner, accounts),
    )


class Host:
    """The host a test built, as the fixture hands it around."""

    def __init__(self, cfg, runner, accounts, git, ansible):
        self.cfg = cfg
        self.runner = runner
        self.accounts = accounts
        self.git = git
        self.ansible = ansible

    # The predicates the old bag offered, delegated to the functions that own
    # them. A test asserting on a refusal reads the same way it used to.
    def agent_home(self):
        return agent_home(self.cfg, self.accounts)

    def agent_uid(self):
        return agent_uid(self.cfg, self.accounts)

    def in_group(self, group, member):
        return in_group(self.accounts, group, member)

    def foreign_members(self):
        return foreign_members(self.cfg, self.accounts)

    def home_problem(self, home):
        return home_problem(self.cfg, self.accounts, home)

    def require_own_home(self, home):
        return require_own_home(self.cfg, self.accounts, home)

    def require_unprivileged_uid(self):
        return require_unprivileged_uid(self.cfg, self.accounts)

    def require_boundary(self):
        return require_boundary(self.cfg, self.accounts, self.runner)


class Tree:
    """The on-disk tree a test starts from.

    The developer's home (closed to the agent), the SHARED ROOT the toolchains
    live in, the agent's home, one worktree and the common git dir that belongs
    to it. `context()` wires a host around this tree; the paths are named so a
    test can say "the home" and mean it.
    """

    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.home = tmp_path / 'home'
        self.home.mkdir(mode=0o700)
        # A representative WORLD-READABLE file in the developer's home. The agent
        # must not be able to open it: that is the evidence the boundary holds,
        # and a denied directory listing is not.
        dotfile = self.home / '.gitconfig'
        dotfile.write_text('[user]\n\tname = devel\n', encoding='utf-8')
        dotfile.chmod(0o644)
        self.agent_home = tmp_path / 'agent'
        self.agent_home.mkdir(mode=0o700, parents=True)
        # The SHARED ROOT: where the toolchains live, now that the developer's
        # home is closed to the agent (issue #9). It is a host-owned directory
        # OUTSIDE the home, and it is where a toolchain is moved into (or
        # bind-mounted into).
        self.shared = tmp_path / 'shared'
        for rel in ('Android/Sdk', 'mise', 'bin'):
            (self.shared / rel).mkdir(parents=True)
            # Every shared resource holds something the agent can RUN and
            # something it can READ. A required resource with nothing to run in
            # it is a misconfiguration, and `check` says so — so the fixture is
            # a realistic one rather than an empty directory.
            tools = self.shared / rel / 'bin'
            tools.mkdir()
            tool = tools / 'tool'
            tool.write_text('#!/bin/sh\n', encoding='utf-8')
            tool.chmod(0o755)
            runtime = tools / 'tool.ini'
            runtime.write_text('[settings]\n', encoding='utf-8')
            runtime.chmod(0o644)
        self.wt = tmp_path / 'wt'
        self.wt.mkdir()
        self.common = tmp_path / 'wt' / '.git'
        self.common.mkdir()
        # A real common git dir carries these; the denial below has to have
        # something to deny, and `apply` skips what is not there.
        (self.common / 'config').write_text('[core]\n', encoding='utf-8')
        (self.common / 'hooks').mkdir()
        (self.common / 'hooks' / 'pre-commit').write_text('#!/bin/sh\n', encoding='utf-8')
        (self.common / 'objects').mkdir()

    def context(self, **kwargs):
        kwargs.setdefault('dev_home', self.home)
        kwargs.setdefault('shared_root', self.shared)
        kwargs.setdefault('agent_exists', True)
        if kwargs['agent_exists']:
            kwargs.setdefault('agent_home', str(self.agent_home))
        else:
            # A fresh account has NO home yet. The tree's agent directory exists
            # for the tests that need one, and pointing a fresh account at it
            # would look like a directory this script did not create — which the
            # preflight refuses on purpose.
            kwargs.setdefault('agent_home', str(self.tmp / 'agent-not-created-yet'))
        kwargs.setdefault('common_dir', self.common)
        # Neither the real state directory nor the real sudoers file: a test that
        # writes /etc needs root, and one that CAN write it mutates the machine.
        kwargs.setdefault('state_dir', str(self.tmp / 'state'))
        kwargs.setdefault('sudoers_path', str(self.tmp / 'sudoers'))
        return make_context(**kwargs)


# The four workflows, built from a Host exactly as bootstrap builds them. Tests
# name the workflow, not the argument list, so a constructor change is one edit.


def build_provisioner(host, store, *, fake_acls: bool = True, undo=None,
                      wait_for_manager=None, linger_state=None):
    """The apply, wired the way `bootstrap` wires it — the undo of a failed
    phase included.

    The fake host has a manager that ANSWERS and an account that LINGERS:
    `apply` asks both questions — the account lingers, and the agent's own user
    manager really accepts a scope — and refuses when either answer is no. A host
    built by a test has no systemd to ask, so the answers live here. A test that
    wants a refusal hands in a `wait_for_manager` or a `linger_state` of its own.

    The undo is the ROLLBACK's decision, so the test host builds the same
    object graph the composition root builds: the apply says what the failed
    phase meant to create, and the rollback decides what to do about it.

    `undo` replaces that collaborator with one of the test's own — a test that
    is about WHAT the apply does with the compensation, and not about the
    compensation itself, hands in its own.
    """
    if undo is None:
        def undo(request: UndoRequest) -> CompensationReport:
            return Rollback(host.cfg, host.runner, host.accounts, host.ansible, store).compensate(request)

    provisioner = Provisioner(
        host.cfg,
        host.runner,
        host.accounts,
        host.git,
        host.ansible,
        store,
        undo=undo,
        wait_for_manager=wait_for_manager or (lambda uid: True),
        linger_state=linger_state or (lambda user: "yes"),
    )
    if fake_acls:
        provisioner.acls = FakeAclReader(host.runner)
    return provisioner


def build_checker(host, plan=None):
    checker = Checker(host.cfg, host.runner, host.accounts, host.git, plan)
    checker.acls = FakeAclReader(host.runner)
    return checker


def build_rollback(host, store):
    """The rollback, wired the way `bootstrap` wires it.

    The compensation of a failed phase is a METHOD of this same object —
    `compensate(request)` — and not a second kind of rollback: the two
    operations are told apart by the call, not by a flag.
    """
    return Rollback(host.cfg, host.runner, host.accounts, host.ansible, store)


def build_launcher(host, environ=None, execvp=None, plan=None, isolation=None, git=None, scope=None, limits=None, admission=None):
    kwargs = {}
    if execvp is not None:
        kwargs['execvp'] = execvp
    if plan is not None:
        kwargs['plan'] = plan
    # The Git the namespace asks for the worktree's boundary, the same one the
    # ACL layer asks. A test that needs a REAL repository hands in a real
    # `Git` instead of the fake one.
    kwargs['git'] = git if git is not None else host.git
    # The launcher refuses a hand-over it cannot isolate. The tests that are
    # about something else need a host that HAS bubblewrap, so the refusal is
    # answered here; the tests that are about the refusal pass the real check.
    kwargs['isolation'] = isolation if isolation is not None else (lambda: '')
    # The systemd scope: the launcher refuses a launch it cannot track as a
    # unit, so the default here is a host that CAN hold one. The tests that
    # are about the refusal pass `scope=lambda: False`.
    kwargs['scope'] = scope if scope is not None else (lambda: True)
    # The admission step: the launcher refuses a launch whose agent cannot run
    # the step. The tests run from a CHECKOUT — under the developer's home,
    # which is closed to the agent — so the default here is a host whose
    # tool the agent can reach; the tests that are about the refusal pass the
    # real answer.
    kwargs['admission'] = admission if admission is not None else (lambda: '')
    if limits is not None:
        kwargs['limits'] = limits
    return Launcher(host.cfg, host.accounts, environ or {}, **kwargs)


def the_numbers_the_scope_owns(cfg):
    """The uids and gids that own something in the scope the reservation reads.

    The scope is the directory that holds the homes — read ONE level deep —
    and the shared toolchain — read through. It is the scope the reservation
    asks about, and this asks it the same question: which numbers own
    something there, whoever owns them.

    The files of the machine the test runs on are in that scope too, and
    they are owned by the user who runs the test. On a host where that user
    is in no passwd database of the fake, those numbers are numbers nobody
    owns — so the reservation skips them, and the number it hands out is
    not a constant.
    """
    uids: set[int] = set()
    gids: set[int] = set()

    def remember(status):
        uids.add(status.st_uid)
        gids.add(status.st_gid)

    roots = (
        (pathlib.Path(cfg.dev_home).parent, 1),
        (pathlib.Path(cfg.shared_root), None),
    )
    for root, depth in roots:
        try:
            root = root.resolve()
        except OSError:
            continue
        if not root.is_dir():
            continue
        try:
            remember(root.lstat())
        except OSError:
            continue
        for level, (directory, subdirectories, files) in enumerate(os.walk(root, followlinks=False)):
            if depth is not None and level >= depth:
                subdirectories[:] = []
                files[:] = []
                continue
            for name in list(subdirectories) + list(files):
                try:
                    remember((pathlib.Path(directory) / name).lstat())
                except OSError:
                    continue
    return uids, gids


def the_taken_numbers(cfg, accounts):
    """The numbers that are TAKEN on this host, whoever owns them.

    An account owns its uid, a group owns its gid, the primary gid of an
    account is in use even when no group record carries it, and the FILES in
    the scope own their numbers even when no database names them. A test
    that hard-codes a number asks about the machine the test runs on; this
    asks about the host the test built.
    """
    scope_uids, scope_gids = the_numbers_the_scope_owns(cfg)
    uids = {entry.uid for entry in accounts.all_passwd()} | {0} | scope_uids
    gids = {group.gid for group in accounts.all_groups()} | {0} | scope_gids
    gids |= {entry.gid for entry in accounts.all_passwd()}
    return uids, gids


def the_first_free_number(taken, start):
    """The first number that is not taken."""
    candidate = start
    while candidate in taken:
        candidate += 1
    return candidate


def the_reserved_uid(cfg, accounts):
    """The uid the reservation hands out on THIS host.

    The reservation is a property of the host, not a constant: the number
    depends on who owns what in the scope the reservation reads, and the
    machine the test runs on is part of that scope. So the expected number is
    ASKED for, the same way the provisioner asks for it — and a test that
    hard-codes 1001 asks about the machine the test was written on.
    """
    taken_uids, _ = the_taken_numbers(cfg, accounts)
    return the_first_free_number(taken_uids, FIRST_FREE_UID)


def the_reserved_gid(cfg, accounts):
    """The gid the reservation hands out on THIS host. See `the_reserved_uid`."""
    _, taken_gids = the_taken_numbers(cfg, accounts)
    return the_first_free_number(taken_gids, FIRST_FREE_GID)


def declared_grants(host):
    """The declaration `apply` writes, with the host questions resolved as it does.

    The host questions — does a mask already cover the grant, does the host open
    the way — are answered from the FACTS the fake host holds, the way the
    production boundary collects them before the first write.
    """
    cfg = host.cfg
    facts: dict[str, PathFacts] = {}
    reader = FakeAclReader(host.runner)
    agent = host.accounts.passwd(cfg.agent_user)
    groups = sorted({*host.accounts.groups_of(cfg.agent_user), cfg.agent_group})

    def observe(path) -> None:
        try:
            status = path.stat()
        except OSError:
            # Not there: the question has no answer, so the grant has none to ask about.
            return
        owner = host.accounts.group_by_gid(status.st_gid)
        facts[str(path)] = PathFacts(
            path=str(path),
            uid=status.st_uid,
            gid=status.st_gid,
            mode=status.st_mode,
            group_name=owner.name if owner is not None else str(status.st_gid),
            entries=tuple(reader.entries(str(path))),
        )

    for parent in cfg.toolchain_parents:
        observe(parent)
    optional = set(cfg.optional_toolchain_dirs)
    targets: list = []
    for directory in cfg.shared_dirs:
        if directory in optional and not directory.is_dir():
            continue
        if not directory.is_dir():
            continue
        target = cfg.grant_target(directory)
        if target not in targets:
            targets.append(target)
        observe(target)
    for root in cfg.roots:
        observe(root)
        for writable in ("objects", "refs", "logs", "worktrees"):
            observe(host.git.common_dir(root) / writable)
        dot_git = root / ".git"
        if dot_git.is_file() and not dot_git.is_symlink():
            observe(dot_git)
        for denied in (host.git.common_dir(root) / "config", host.git.common_dir(root) / "hooks"):
            observe(denied)
    return calculate_grants(
        cfg,
        common_dirs={root: host.git.common_dir(root) for root in cfg.roots},
        toolchain_parents=tuple(cfg.toolchain_parents),
        shared=targets,
        facts=facts,
        agent_uid=agent.uid if agent is not None else None,
        agent_groups=groups,
        missing_required=cfg.missing_required,
    )


def module_source(name: str) -> str:
    """The source of one module, for the tests that pin a shape rather than a value.

    Split out of `cli.py`, so the assertion has to name the module that owns the
    code: reading `cli.py` for `Ansible`'s cwd would now pass for the wrong reason.
    """
    return pathlib.Path(importlib.import_module('agent_isolation.' + name).__file__).read_text(encoding='utf-8')
