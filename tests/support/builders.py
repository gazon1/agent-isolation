"""The host a test built, and the builders that wire the workflows from it.

`Context` used to be this — and it was a Service Locator: every workflow took
it and reached for whatever it wanted. Production no longer has one, so each
workflow is constructed from the pieces below. `Host` exists so a test can
still name those pieces once; it is TEST-ONLY and holds no lookup method.
"""

import importlib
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
from agent_isolation.acl import calculate_grants, mask_covers_grant
from agent_isolation.check import Checker
from agent_isolation.config import Config
from agent_isolation.git import Git
from agent_isolation.launcher import Launcher
from agent_isolation.provision import Provisioner
from agent_isolation.rollback import Rollback
from agent_isolation.runner import Result
from support.fakes import AGENT, DEV, SEAM, FakeAccounts, FakeRunner, RecordingAnsible


def make_context(
    *,
    dev_home,
    agent_home='/home/agent',
    agent_exists=True,
    seam_exists=True,
    seam_members=(DEV, AGENT),
    agent_groups=(),
    roots=(),
    project=None,
    dry_run=False,
    allow_in_home=False,
    is_worktree=True,
    common_dir=None,
    playbook='/usr/bin/ansible-playbook',
    state_dir='/var/lib/agent-account',
    sudoers_path='/etc/sudoers.d/50-agent-account',
    sdk_dir_rel='Android/Sdk',
    toolchain_rels=('.local/share/mise', '.local/bin'),
):
    """A `Context` wired to fakes. This is the fixture every test builds on.

    The SDK and the toolchain are named HERE because the tool assumes neither:
    they are `--sdk-dir`/`--toolchain` flags, and an unset one is skipped. A test
    that wants a host without them passes `sdk_dir_rel=None, toolchain_rels=()`.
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
        agent_user=AGENT,
        agent_group=SEAM,
        roots=tuple(roots),
        project=project,
        dry_run=dry_run,
        allow_in_home=allow_in_home,
        state_dir=pathlib.Path(state_dir),
        sudoers_path=pathlib.Path(sudoers_path),
        ansible_playbook=pathlib.Path(playbook),
        sdk_dir_rel=sdk_dir_rel,
        toolchain_rels=toolchain_rels,
    )
    return Host(
        cfg,
        runner,
        accounts,
        Git(runner, accounts=accounts, agent_user=AGENT),
        RecordingAnsible(cfg, runner),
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

    The developer's home (with an SDK and a toolchain), the agent's home, one
    worktree and the common git dir that belongs to it. `context()` wires a
    host around this tree; the paths are named so a test can say "the home" and
    mean it.
    """

    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.home = tmp_path / 'home'
        self.agent_home = tmp_path / 'agent'
        self.agent_home.mkdir(mode=0o700, parents=True)
        for rel in ('Android/Sdk', '.local/share/mise', '.local/bin'):
            (self.home / rel).mkdir(parents=True)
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
        kwargs.setdefault('agent_home', str(self.agent_home))
        kwargs.setdefault('agent_exists', True)
        kwargs.setdefault('common_dir', self.common)
        # Neither the real state directory nor the real sudoers file: a test that
        # writes /etc needs root, and one that CAN write it mutates the machine.
        kwargs.setdefault('state_dir', str(self.tmp / 'state'))
        kwargs.setdefault('sudoers_path', str(self.tmp / 'sudoers'))
        return make_context(**kwargs)


# The four workflows, built from a Host exactly as bootstrap builds them. Tests
# name the workflow, not the argument list, so a constructor change is one edit.


def build_provisioner(host, store):
    return Provisioner(host.cfg, host.runner, host.accounts, host.git, host.ansible, store)


def build_checker(host):
    return Checker(host.cfg, host.runner, host.accounts, host.git)


def build_rollback(host, store):
    return Rollback(host.cfg, host.runner, host.accounts, host.ansible, store)


def build_launcher(host, environ=None, execvp=None, plan=None, isolation=None, git=None, scope=None, limits=None):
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
    # The systemd scope: a host with no user manager is the default here, so
    # the launch is the command itself. The tests that are about the scope
    # pass `scope=lambda: True` and the ones about the limits pass `limits`.
    kwargs['scope'] = scope if scope is not None else (lambda: False)
    if limits is not None:
        kwargs['limits'] = limits
    return Launcher(host.cfg, host.accounts, environ or {}, **kwargs)


def declared_grants(host):
    """The declaration `apply` writes, with the host questions resolved as it does."""
    return calculate_grants(
        host.cfg,
        common_dirs={root: host.git.common_dir(root) for root in host.cfg.roots},
        covered=lambda path, needed, default: mask_covers_grant(
            host.runner, host.cfg, path, needed, default
        ),
    )


def module_source(name: str) -> str:
    """The source of one module, for the tests that pin a shape rather than a value.

    Split out of `cli.py`, so the assertion has to name the module that owns the
    code: reading `cli.py` for `Ansible`'s cwd would now pass for the wrong reason.
    """
    return pathlib.Path(importlib.import_module('agent_isolation.' + name).__file__).read_text(encoding='utf-8')
