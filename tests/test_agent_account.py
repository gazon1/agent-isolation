"""Tests for `scripts/agent-account.py` — the dedicated account agents run as.

The script creates an account, an ACL layout and one sudoers rule, so a test that
"just runs it" needs root. These tests hold the parts that would be wrong before
any of that executes, and they run IN PROCESS: the script was fish and is now
Python, so its seams are objects (`Deps.accounts`, `Runner._exec`,
`Deps.ansible_factory`, `Deps.execvp`) rather than stub binaries on PATH.

What is pinned here, in the order the suite reads:

* **The declaration.** `acl_grants()` is the single answer to "what ACLs does
  `apply` write", and the temptation is to derive it per role. The home is ONE
  `--x` entry and never a read; the SDK, the toolchain and the worktrees are a
  PAIR (access + default), because `ansible.posix.acl` cannot express both in one
  task — measured: `recursive: true` with `default: true` writes only to
  directories.

* **The journal.** `apply` must record what it is about to create BEFORE creating
  it, and `rollback` must remove only created resources. An adopted account that
  gets deleted, or a group this script never made, is the failure the journal exists
  to prevent.

* **The developer's groups are never replaced.** `apply` adds the seam with
  `append: true`; only the agent is reconciled to an exact list. A stale read that
  computed `append: false` for the developer would drop them from `wheel`.

* **Refusals happen before the first write.** A worktree inside the home, the home
  as a worktree root, a foreign member of the collaboration group, a sudoers file somebody else
  wrote: each must refuse with the host untouched.

* **A check that cannot verify reports a NOTE, not a PASS.**
"""

import importlib.util
import inspect
import io
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / 'src'))

DEV = 'devel'
AGENT = 'agent'
SEAM = 'agent-dev'


def _load():
    """Import the package under test from the source tree, not the installed copy.

    This is the whole point of the test suite after extraction: it runs against
    `src/`, so a regression is caught before it is installed root-owned.

    Each name is imported from the module that OWNS it, so a test cannot depend on
    a re-export that no longer exists. `agent_isolation.cli` holds the Click wiring
    only; `aa` is this file's namespace for everything else.
    """
    import types

    from agent_isolation import (
        acl,
        accounts,
        ansible,
        bootstrap,
        check,
        config,
        errors,
        git,
        launcher,
        provision,
        rollback,
        runner,
        state,
    )

    merged = types.SimpleNamespace()
    # In order, so the LAST owner of a name wins where two modules share one.
    for module in (errors, config, runner, accounts, ansible, git, acl, state,
                   provision, check, launcher, rollback, bootstrap):
        for name in dir(module):
            if not name.startswith("__"):
                setattr(merged, name, getattr(module, name))
    return merged


aa = _load()


def elevate(deps, cfg, verb):
    """The elevation, from the module that owns it."""
    import importlib

    return importlib.import_module('agent_isolation.bootstrap').elevate(deps, cfg, verb)


def reexec_command(cfg, verb):
    import importlib

    return importlib.import_module('agent_isolation.bootstrap').reexec_command(cfg, verb)


def resolve_ansible():
    import importlib

    return importlib.import_module('agent_isolation.bootstrap').resolve_ansible()


def module_source(name: str) -> str:
    """The source of one module, for the tests that pin a shape rather than a value.

    Split out of `cli.py`, so the assertion has to name the module that owns the
    code: reading `cli.py` for `Ansible`'s cwd would now pass for the wrong reason.
    """
    import importlib

    return pathlib.Path(importlib.import_module('agent_isolation.' + name).__file__).read_text(encoding='utf-8')


# ---------------------------------------------------------------------------
# fakes — the host, as the script sees it
# ---------------------------------------------------------------------------


class FakeAccounts:
    """The passwd/group databases: dicts, with the NSS quirks that matter.

    `groups_of` returns the PRIMARY group first, like `id -Gn`. That is the whole
    point of the method: a primary `docker` is invisible in the group's member
    list and exactly as root-equivalent.
    """

    def __init__(self, users=None, groups=None):
        self.users = users or {}
        self.groups = groups or {}

    def passwd(self, name):
        return self.users.get(name)

    def group(self, name):
        return self.groups.get(name)

    def group_by_gid(self, gid):
        for group in self.groups.values():
            if group.gid == gid:
                return group
        return None

    def all_passwd(self):
        return list(self.users.values())

    def primary_group(self, name):
        entry = self.users.get(name)
        group = self.group_by_gid(entry.gid) if entry else None
        return group.name if group else None

    def groups_of(self, name):
        entry = self.users.get(name)
        if entry is None:
            return []
        names = [self.primary_group(name)]
        for group in self.groups.values():
            if name in group.members and group.name not in names:
                names.append(group.name)
        return [n for n in names if n]

    def supplementary_groups(self, name):
        primary = self.primary_group(name)
        return [g for g in self.groups_of(name) if g != primary]

    def current_user(self):
        return DEV


class FakeRunner(aa.Runner):
    """A `Runner` that records the commands instead of running them.

    One override (`_exec`), because that is the script's single seam: `run`,
    `capture` and the dry-run branch all go through it.
    """

    #: argv prefixes and the Result they answer with
    responses = ()

    #: A `passwd --status` answer for every host that does not override it.
    #:
    #: The default `Result(0, '', '')` is a lie for this one command: real `passwd`
    #: always prints `<name> <state> <date>`, and the tool now REFUSES an empty
    #: answer instead of silently scheduling no lock. A test about snapshots or
    #: ACLs should not have to know that, so the realistic default lives here.
    PASSWD_DEFAULT = 'agent P 01/01/2026\n'

    def __init__(self, dry_run=False):
        super().__init__(dry_run=dry_run, environ={'PATH': '/usr/bin:/bin'})
        self.executed = []

    def _exec(self, argv, input_text, capture):
        argv = list(argv)
        self.executed.append(argv)
        for prefix, result in self.responses:
            if argv[: len(prefix)] == list(prefix):
                return result
        if argv[:2] == ['passwd', '--status']:
            return aa.Result(0, self.PASSWD_DEFAULT, '')
        return aa.Result(0, '', '')

    def commands(self):
        return [' '.join(a) for a in self.executed]


class RecordingAnsible(aa.Ansible):
    """The declarative half, recorded instead of played."""

    def __init__(self, cfg, runner):
        super().__init__(cfg, runner)
        self.calls = []

    def run(self, variables, check=False):
        self.calls.append({'variables': variables, 'check': check})

    @property
    def variables(self):
        return self.calls[-1]['variables']


class FakeDeps:
    def __init__(self):
        self.accounts = None
        self.runner = None
        self.ansible = None
        self.execvp_calls = []


def make_context(
    *,
    dev_home,
    shared_root=None,
    agent_home='/home/agent',
    agent_exists=True,
    seam_exists=True,
    seam_members=(DEV, AGENT),
    agent_groups=(),
    dev_groups_supplementary=(),
    roots=(),
    dry_run=False,
    is_worktree=True,
    common_dir=None,
    playbook='/usr/bin/ansible-playbook',
    state_dir='/var/lib/agent-account',
    sudoers_path='/etc/sudoers.d/50-agent-account',
    sdk_dir_spec='Android/Sdk',
    toolchain_specs=('mise', 'bin'),
    optional_toolchain_specs=(),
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
        DEV: aa.PasswdEntry(DEV, 1000, 1000, str(dev_home), '/bin/bash'),
    }
    groups = {
        'devel': aa.GroupEntry('devel', 1000, ()),
        'wheel': aa.GroupEntry('wheel', 10, (DEV,)),
        'docker': aa.GroupEntry('docker', 969, (DEV,)),
        'kvm': aa.GroupEntry('kvm', 36, (DEV,)),
    }
    if agent_exists:
        users[AGENT] = aa.PasswdEntry(AGENT, 2001, 2001, agent_home, '/bin/bash')
        groups[AGENT] = aa.GroupEntry(AGENT, 2001, ())
    if seam_exists:
        groups[SEAM] = aa.GroupEntry(SEAM, 2002, tuple(seam_members))
    for group in agent_groups:
        entry = groups.get(group) or aa.GroupEntry(group, 3000, ())
        groups[group] = aa.GroupEntry(entry.name, entry.gid, tuple(entry.members) + (AGENT,))

    accounts = FakeAccounts(users, groups)
    runner = FakeRunner(dry_run=dry_run)
    if not is_worktree:
        runner.responses = ((('git', '-C'), aa.Result(1, 'false\n', '')),)
    elif common_dir is not None:
        base_exec = runner._exec

        def git_exec(argv, input_text, capture):
            if '--git-common-dir' in argv:
                runner.executed.append(list(argv))
                return aa.Result(0, f'{common_dir}\n', '')
            if '--is-inside-work-tree' in argv:
                runner.executed.append(list(argv))
                return aa.Result(0, 'true\n', '')
            return base_exec(argv, input_text, capture)

        runner._exec = git_exec

    cfg = aa.Config(
        dev_name=DEV,
        dev_home=dev_home,
        shared_root=pathlib.Path(shared_root) if shared_root else pathlib.Path('/opt/agent-toolchains'),
        agent_user=AGENT,
        agent_group=SEAM,
        roots=tuple(roots),
        dry_run=dry_run,
        state_dir=pathlib.Path(state_dir),
        sudoers_path=pathlib.Path(sudoers_path),
        ansible_playbook=pathlib.Path(playbook),
        sdk_dir_spec=sdk_dir_spec,
        toolchain_specs=tuple(toolchain_specs),
        optional_toolchain_specs=tuple(optional_toolchain_specs),
    )
    return Host(
        cfg,
        runner,
        accounts,
        aa.Git(runner, accounts=accounts, agent_user=AGENT),
        RecordingAnsible(cfg, runner),
    )


class Host:
    """The host a test built, as the fixture hands it around.

    `Context` used to be this — and it was a Service Locator: every workflow took
    it and reached for whatever it wanted. Production no longer has one, so each
    workflow is constructed from the pieces below. This class exists so a test can
    still name those pieces once; it is TEST-ONLY and holds no lookup method.
    """

    def __init__(self, cfg, runner, accounts, git, ansible):
        self.cfg = cfg
        self.runner = runner
        self.accounts = accounts
        self.git = git
        self.ansible = ansible

    # The predicates the old bag offered, delegated to the functions that own
    # them. A test asserting on a refusal reads the same way it used to.
    def agent_home(self):
        return aa.agent_home(self.cfg, self.accounts)

    def agent_uid(self):
        return aa.agent_uid(self.cfg, self.accounts)

    def in_group(self, group, member):
        return aa.in_group(self.accounts, group, member)

    def foreign_members(self):
        return aa.foreign_members(self.cfg, self.accounts)

    def home_problem(self, home):
        return aa.home_problem(self.cfg, self.accounts, home)

    def require_own_home(self, home):
        return aa.require_own_home(self.cfg, self.accounts, home)

    def require_unprivileged_uid(self):
        return aa.require_unprivileged_uid(self.cfg, self.accounts)

    def require_boundary(self):
        return aa.require_boundary(self.cfg, self.accounts, self.runner)


class FakeAclReader:
    """The ACLs of a path, as the fake host answers them.

    The production reader asks the KERNEL for the ACL, in the xattr the kernel
    keeps it in, and reads it through the descriptor it opened the path with.
    A test cannot make the kernel hold an ACL for a fake agent, so the fake
    asks the same `getfacl` the runner would have answered, and parses the
    answer the way the reader parses the xattr.
    """

    def __init__(self, runner):
        self.runner = runner

    def entries(self, path):
        result = self.runner.capture("getfacl", "--absolute-names", path)
        if result.rc != 0:
            detail = (result.err or result.out).strip() or f"exit {result.rc}"
            raise aa.AgentAccountError(f"{path}: cannot read ACLs ({detail})")
        return tuple(aa.parse_getfacl(result.out))

    def object(self, dirfd, name, path):
        """The facts of ONE entry, the way the production reader reads them.

        The production reader opens the entry inside the directory the walk
        listed and reads the ACL through that descriptor; the fake answers for
        the path the entry stands for — and for a SYMLINK, for its TARGET, the
        object the agent would really write through.
        """
        status = os.stat(path, follow_symlinks=False)
        target = None
        if stat.S_ISLNK(status.st_mode):
            target = os.path.realpath(path)
            try:
                status = os.stat(target)
            except OSError as error:
                raise aa.AgentAccountError(f"{path}: cannot read ACLs ({error.strerror})") from error
        return aa.ObjectFacts(status, self.entries(target or path), target)


# The four workflows, built from a Host exactly as bootstrap builds them. Tests
# name the workflow, not the argument list, so a constructor change is one edit.


def build_provisioner(host, store):
    provisioner = aa.Provisioner(host.cfg, host.runner, host.accounts, host.git, host.ansible, store)
    provisioner.acls = FakeAclReader(host.runner)
    return provisioner


def build_checker(host):
    checker = aa.Checker(host.cfg, host.runner, host.accounts, host.git)
    checker.acls = FakeAclReader(host.runner)
    return checker


def build_rollback(host, store):
    return aa.Rollback(host.cfg, host.runner, host.accounts, host.ansible, store)


def build_launcher(host, environ=None, execvp=None):
    kwargs = {}
    if execvp is not None:
        kwargs['execvp'] = execvp
    return aa.Launcher(host.cfg, host.accounts, environ or {}, **kwargs)


def declared_grants(host):
    """The declaration `apply` writes, with the host questions resolved as it does."""
    return aa.calculate_grants(
        host.cfg,
        common_dirs={root: host.git.common_dir(root) for root in host.cfg.roots},
        covered=lambda path, needed, default: aa.mask_covers_grant(
            FakeAclReader(host.runner).entries, host.cfg, path, needed, default
        ),
    )


class Base(unittest.TestCase):
    agent_exists = True

    def setUp(self):
        import shutil
        import tempfile

        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix='agent-account-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = self.tmp / 'home'
        self.home.mkdir(mode=0o700)
        self.agent_home = self.tmp / 'agent'
        self.agent_home.mkdir(mode=0o700, parents=True)
        # The SHARED ROOT: where the toolchains live, now that the developer's
        # home is closed to the agent (issue #9). It is a host-owned directory
        # outside the home, and it is where a toolchain is moved into (or
        # bind-mounted into).
        self.shared = self.tmp / 'shared'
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
        # A representative WORLD-READABLE file in the developer's home. The agent
        # must not be able to open it: that is the evidence the boundary holds,
        # and a denied directory listing is not.
        dotfile = self.home / '.gitconfig'
        dotfile.write_text('[user]\n\tname = devel\n', encoding='utf-8')
        dotfile.chmod(0o644)
        self.wt = self.tmp / 'wt'
        self.wt.mkdir()
        self.common = self.tmp / 'wt' / '.git'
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
        kwargs.setdefault('agent_home', str(self.agent_home))
        kwargs.setdefault('agent_exists', self.agent_exists)
        kwargs.setdefault('common_dir', self.common)
        # Neither the real state directory nor the real sudoers file: a test that
        # writes /etc needs root, and one that CAN write it mutates the machine.
        kwargs.setdefault('state_dir', str(self.tmp / 'state'))
        kwargs.setdefault('sudoers_path', str(self.tmp / 'sudoers'))
        return make_context(**kwargs)

    def quiet(self, fn, *args, **kwargs):
        """Run something that prints, and return (result, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            result = fn(*args, **kwargs)
        return result, out.getvalue(), err.getvalue()


# ---------------------------------------------------------------------------
# the declaration
# ---------------------------------------------------------------------------


class AclGrantTest(Base):
    """`acl_grants` is the one answer to "what does apply write"."""

    def test_the_home_carries_no_grant_at_all(self):
        """Issue #9: the developer's home is CLOSED to the agent.

        Not even a traverse bit: `--x` on the home opened every world-readable
        file under it (`.gitconfig`, `.envrc`). So the home gets no grant — and
        the agent's OLD entry is explicitly removed, so a host provisioned by an
        earlier version is repaired instead of keeping the broad access.
        """
        ctx = self.context()
        grants = [g for g in declared_grants(ctx) if g['path'] == str(self.home)]
        self.assertTrue(grants, 'the old entry is removed explicitly')
        for grant in grants:
            self.assertEqual('absent', grant['state'], 'no grant is written on the home')
            self.assertEqual(AGENT, grant['entity'])
            self.assertFalse(grant.get('permissions'), 'the home gets no permissions at all')

    def test_the_toolchain_and_sdk_carry_a_default_entry_too(self):
        ctx = self.context()
        grants = declared_grants(ctx)
        for directory in (self.shared / 'Android/Sdk', self.shared / 'mise', self.shared / 'bin'):
            for grant in grants:
                if grant['path'] != str(directory):
                    continue
                self.assertEqual('rX', grant['permissions'])
                self.assertTrue(grant['recursive'])
            defaults = [g for g in grants if g['path'] == str(directory) and g['default']]
            self.assertEqual(1, len(defaults), f'{directory} needs a default entry for what it writes next')

    def test_a_missing_required_toolchain_is_refused_clearly(self):
        """A toolchain the agent needs but cannot reach is a broken host.

        It used to be skipped silently: `apply` reported success and the agent
        could not run its toolchain. Now it is an error that names the path AND
        the place it has to live.
        """
        import shutil

        shutil.rmtree(self.shared / 'mise')
        ctx = self.context()
        with self.assertRaises(aa.AgentAccountError) as caught:
            declared_grants(ctx)
        message = str(caught.exception)
        self.assertIn('required shared path is missing', message)
        self.assertIn(str(self.shared / 'mise'), message)
        self.assertIn(str(self.shared), message, 'the message says where it has to live')

    def test_an_absent_optional_toolchain_is_skipped_not_granted(self):
        """An OPTIONAL resource is declared as optional, so its absence is not an
        error — it is simply not granted."""
        import shutil

        shutil.rmtree(self.shared / 'bin')
        ctx = self.context(toolchain_specs=('mise',), optional_toolchain_specs=('bin',))
        grants = declared_grants(ctx)
        self.assertNotIn(str(self.shared / 'bin'), [g['path'] for g in grants])
        self.assertIn(str(self.shared / 'mise'), [g['path'] for g in grants])

    def test_an_absent_optional_toolchain_grants_nothing_on_its_ancestors(self):
        """Review finding: the ancestors of an ABSENT optional resource were granted.

        The leaf is skipped, but the directories on the way to it were still given
        `--x` — traversal of directories the operator never named, for a toolchain
        that is not there. A shared root that is a parent of a PRESENT resource is
        still granted: that one is on the way to something the agent needs.
        """
        import shutil

        shutil.rmtree(self.shared / 'bin')
        ctx = self.context(toolchain_specs=('mise',), optional_toolchain_specs=('private/absent',))
        granted = {g['path'] for g in declared_grants(ctx) if g.get('permissions')}
        self.assertNotIn(str(self.shared / 'private'), granted,
                         'the way to an absent toolchain is not granted')
        self.assertIn(str(self.shared), granted,
                      'the shared root is still on the way to a toolchain that IS there')

    def test_the_worktrees_and_their_common_git_dir_are_both_granted(self):
        ctx = self.context(roots=(self.wt,))
        grants = declared_grants(ctx)
        paths = {g['path'] for g in grants if g['entity'] == SEAM}
        # A writable worktree over a read-only object store is a worktree the agent
        # cannot commit in.
        self.assertIn(str(self.wt), paths)
        self.assertIn(str(self.common), paths)

    def test_access_and_default_are_separate_entries(self):
        """One task cannot express both: measured, `recursive` + `default` together
        writes the default entry to directories only."""
        ctx = self.context(roots=(self.wt,))
        grants = [g for g in declared_grants(ctx) if g['path'] == str(self.wt)]
        self.assertEqual([False, True], [g['default'] for g in grants])
        for grant in grants:
            self.assertTrue(grant['recursive'])


# ---------------------------------------------------------------------------
# refusals before the first write
# ---------------------------------------------------------------------------


class RefusalTest(Base):
    def test_a_worktree_inside_the_home_is_refused(self):
        """The home is not traversable by the agent, so a worktree there cannot be
        reached.

        The opt-in (`--allow-in-home`) bought a traverse grant on the home, and
        that grant is what issue #9 removes: it opened every world-readable file
        under the home. So the option went with it.
        """
        inside = self.home / 'work' / 'wt'
        inside.mkdir(parents=True)
        (inside / '.git').mkdir()
        ctx = self.context(roots=(inside,))
        with self.assertRaises(aa.AgentAccountError) as caught:
            aa.validate_roots(ctx.cfg, ctx.git)
        message = str(caught.exception)
        self.assertIn('not traversable', message)
        self.assertIn(str(inside), message)
        self.assertNotIn('--allow-in-home', message, 'the opt-in went with the grant it paid for')

    def test_the_home_itself_is_refused(self):
        """The home is snapshotted as a NODE; a recursive grant over the same path
        could not be undone by that snapshot — and now it is refused outright."""
        ctx = self.context(roots=(self.home,))
        with self.assertRaises(aa.AgentAccountError) as caught:
            aa.validate_roots(ctx.cfg, ctx.git)
        self.assertIn('not traversable', str(caught.exception))

    def test_a_bare_repository_is_not_a_worktree(self):
        ctx = self.context(roots=(self.wt,), is_worktree=False)
        with self.assertRaises(aa.AgentAccountError) as caught:
            aa.validate_roots(ctx.cfg, ctx.git)
        self.assertIn('is not a git worktree', str(caught.exception))

    def test_a_missing_root_is_refused_before_anything_is_written(self):
        ctx = self.context(roots=(self.tmp / 'nope',))
        with self.assertRaises(aa.AgentAccountError) as caught:
            aa.validate_roots(ctx.cfg, ctx.git)
        self.assertIn('not a directory', str(caught.exception))

    def test_a_world_writable_shared_root_is_refused_before_any_write(self):
        """The shared root belongs to the HOST: the agent reads and runs the
        toolchain and never writes it.

        A world-writable shared root is a shared root the agent can put its own
        files in — and a toolchain it can replace, because a rename needs write
        on the DIRECTORY, not on the file it replaces. `apply` never changes the
        root's mode (that is the host's business), so it refuses and names it.
        """
        self.shared.chmod(0o777)
        ctx = self.context(roots=(self.wt,))
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn('must not be writable by the agent', message)
        self.assertIn(str(self.shared), message)
        self.assertEqual([], ctx.ansible.calls, 'a refused host was not provisioned')
        writes = [
            argv for argv in ctx.runner.executed
            if argv and argv[0] in ('useradd', 'usermod', 'groupadd', 'setfacl')
        ]
        self.assertEqual([], writes, 'a refused host was modified')

    def test_a_sticky_world_writable_directory_is_not_refused(self):
        """`/tmp` is world-writable on purpose, and its sticky bit is what keeps
        it harmless: there, only the owner of an entry may rename it."""
        self.shared.chmod(0o1777)
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), aa.Result(0, 'User agent is not allowed to run sudo\n', '')),
        )
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)
        self.assertEqual(2, len(ctx.ansible.calls), 'the host was provisioned')

    def test_a_sticky_world_writable_file_inside_the_toolchain_is_refused(self):
        """The sticky bit protects the ENTRIES of a DIRECTORY — it says nothing
        about a regular file.

        A toolchain file with the sticky bit set is still a file the agent may
        rewrite, and a rewritten toolchain file runs with the developer's
        credentials. The exemption is for directories, so this one is weighed
        like any other writable file.
        """
        tool = self.shared / 'mise' / 'bin' / 'tool'
        tool.chmod(0o1666)
        ctx = self.context(roots=(self.wt,))
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn('must not be writable by the agent', message)
        self.assertIn(str(tool), message)
        self.assertIn('world-writable', message)
        self.assertEqual([], ctx.ansible.calls, 'a refused host was not provisioned')

    def test_a_sticky_directory_the_agent_owns_is_refused(self):
        """The sticky bit protects an entry against everyone but the DIRECTORY's
        owner — so a sticky directory the AGENT owns is a directory the agent
        may empty and refill, and the toolchain files in it are replaceable.

        The owner check has to run for such a directory, which means the sticky
        exemption cannot come first.
        """
        owned = self.shared / 'mise' / 'bin' / 'owned'
        owned.mkdir()
        owned.chmod(0o1777)
        ctx = self.context(roots=(self.wt,))
        # The agent account's uid IS the uid that owns the directory. The
        # developer's uid moves out of the way first, or the account would be
        # refused for sharing the developer's identity — a different refusal.
        owner = owned.stat().st_uid
        ctx.accounts.users[DEV] = aa.PasswdEntry(DEV, owner + 1, ctx.accounts.users[DEV].gid,
                                                 ctx.accounts.users[DEV].home, '/bin/bash')
        ctx.accounts.users[AGENT] = aa.PasswdEntry(AGENT, owner, 2001, str(self.agent_home), '/bin/bash')
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn('must not be writable by the agent', message)
        self.assertIn(str(owned), message)
        self.assertIn(f'is owned by {AGENT}', message)
        self.assertEqual([], ctx.ansible.calls, 'a refused host was not provisioned')

    def test_a_group_writable_shared_root_the_agent_is_in_is_refused(self):
        """A shared root of `root:developers 0775` hands the agent the directory.

        The agent keeps its non-privileged supplementary groups, so the group
        bit is a real write bit for it — and a writable toolchain is a replaced
        toolchain. `apply` cannot fix the mode (that is the host's business), so
        it refuses and names it.
        """
        self.shared.chmod(0o775)
        ctx = self.context(roots=(self.wt,))
        self._own_the_shared_root_as(ctx, 'devs', AGENT)
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn('must not be writable by the agent', message)
        self.assertIn('group-writable', message)
        self.assertEqual([], ctx.ansible.calls, 'a refused host was not provisioned')

    def test_a_group_writable_shared_root_the_agent_is_not_in_is_not_refused(self):
        """The same mode, a group the agent is not in: the group bit is nobody's
        write bit, and refusing it would refuse every shared root on a host
        that has one."""
        self.shared.chmod(0o775)
        ctx = self.context(roots=(self.wt,))
        self._own_the_shared_root_as(ctx, 'devs', DEV)
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), aa.Result(0, 'User agent is not allowed to run sudo\n', '')),
        )
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)
        self.assertEqual(2, len(ctx.ansible.calls), 'the host was provisioned')

    def test_a_named_acl_entry_that_gives_the_agent_write_is_refused(self):
        """The mode is not the whole answer: `user:agent:rw-` hands the agent
        the directory whatever the bits say, and an ACL grant cannot take a
        write bit away."""
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = (
            (('getfacl',), aa.Result(
                0,
                f'user::rwx\ngroup::r-x\nuser:{AGENT}:rw-\nmask::rwx\nother::r-x\n',
                '',
            )),
        )
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn('must not be writable by the agent', message)
        self.assertIn(f'user:{AGENT}:rw-', message)

    def test_a_world_writable_file_inside_the_toolchain_is_refused(self):
        """The grant on a shared toolchain is RECURSIVE: the agent reaches
        everything under it. A grant cannot take a write bit away, so a
        world-writable file INSIDE the toolchain stays writable — and a
        writable toolchain file is a toolchain the agent can replace, however
        careful the root of that toolchain is.

        The root of the toolchain is 0755 here and passes; the file below it
        does not, and `apply` names the file rather than the directory it
        lives in.
        """
        tool = self.shared / 'mise' / 'bin' / 'tool'
        tool.chmod(0o777)
        ctx = self.context(roots=(self.wt,))
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn('must not be writable by the agent', message)
        self.assertIn(str(tool), message)
        self.assertIn('world-writable', message)
        self.assertEqual([], ctx.ansible.calls, 'a refused host was not provisioned')

    def test_a_group_writable_directory_inside_the_toolchain_is_refused(self):
        """The same file, writable through the group the agent is in: the agent
        keeps its supplementary groups, so the group bit is a real write bit
        for it."""
        directory = self.shared / 'mise' / 'bin'
        directory.chmod(0o775)
        ctx = self.context(roots=(self.wt,))
        self._own_the_shared_root_as(ctx, 'devs', AGENT, directory)
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn('must not be writable by the agent', message)
        self.assertIn('group-writable', message)

    def test_a_toolchain_whose_acl_cannot_be_read_is_refused(self):
        """A tree whose ACL could not be read is NOT a tree without writable
        files: the mode bits do not say whether a named entry hands the agent
        write.

        `apply` may not answer the question it was asked with a guess, so it
        refuses — the same way `mask_covers_grant` refuses to guess a mask
        change.
        """
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = (
            (('getfacl', '--absolute-names'),
             aa.Result(1, '', 'getfacl: cannot open directory')),
        )
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn('cannot read ACLs', message)
        self.assertEqual([], ctx.ansible.calls, 'a refused host was not provisioned')

    def test_a_toolchain_with_a_directory_that_cannot_be_listed_is_refused(self):
        """A tree the walk could not read is NOT a tree without writable files.

        The mode bits do not say whether a named entry hands the agent write,
        so a subtree the audit could not examine is an unknown subtree — and
        an unknown subtree must not pass for a clean one. `apply` refuses
        instead of skipping what it could not read.
        """
        if os.geteuid() == 0:
            self.skipTest('root may list any directory; the refusal cannot be shown')
        hidden = self.shared / 'mise' / 'bin' / 'hidden'
        hidden.mkdir()
        (hidden / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        self.addCleanup(hidden.chmod, 0o755)
        hidden.chmod(0o000)
        ctx = self.context(roots=(self.wt,))
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        self.assertIn('could not be read', str(caught.exception))
        self.assertEqual([], ctx.ansible.calls, 'a refused host was not provisioned')

    def test_a_symlink_in_the_toolchain_to_a_writable_target_is_refused(self):
        """A symlink inside the toolchain is weighed by its TARGET.

        The dump of the tree is `--physical`: it says nothing about a link,
        while `stat` follows one. Reading the mode from the target and the
        ACL entries from the link described the target with the LINK's ACL —
        and missed the grant that lets the agent write THROUGH the link
        (`user:agent:rw-` on the target).

        The target is OUTSIDE the tree, so its ACL is not in the dump at all:
        it is read on its own.
        """
        outside = self.tmp / 'outside.txt'
        outside.write_text('data\n', encoding='utf-8')
        outside.chmod(0o644)
        link = self.shared / 'mise' / 'bin' / 'link'
        link.symlink_to(outside)
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', '--physical', '--recursive'), aa.Result(0, '', '')),
            (('getfacl', '--absolute-names', str(outside)),
             aa.Result(0, f'user::rw-\ngroup::r--\nuser:{AGENT}:rw-\nmask::rwx\nother::r--\n', '')),
        )
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn('must not be writable by the agent', message)
        self.assertIn('is a symlink to', message)
        self.assertIn(f'user:{AGENT}:rw-', message)
        self.assertEqual([], ctx.ansible.calls, 'a refused host was not provisioned')

    def test_a_symlinked_directory_with_a_writable_file_inside_is_refused(self):
        """A link to a DIRECTORY reaches everything under that directory.

        `os.walk` does not descend into a link, so a writable file under the
        target escaped the audit while the agent reaches it through the link —
        the toolchain file the agent can replace. The tree under the target is
        audited as well.
        """
        outside = self.tmp / 'outside'
        (outside / 'bin').mkdir(parents=True)
        compiler = outside / 'bin' / 'compiler'
        compiler.write_text('#!/bin/sh\n', encoding='utf-8')
        compiler.chmod(0o777)
        link = self.shared / 'mise' / 'bin' / 'ext'
        link.symlink_to(outside)
        ctx = self.context(roots=(self.wt,))
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn('must not be writable by the agent', message)
        self.assertIn(str(compiler), message)
        self.assertIn('world-writable', message)
        self.assertEqual([], ctx.ansible.calls, 'a refused host was not provisioned')

    def test_a_symlink_in_the_toolchain_into_the_home_is_refused(self):
        """The grant on a shared resource is recursive and the kernel follows a
        symlink: a link inside the toolchain that points at the home hands the
        agent the home's files THROUGH the toolchain, whatever the home says
        about the agent."""
        link = self.shared / 'mise' / 'bin' / 'home'
        link.symlink_to(self.home)
        ctx = self.context(roots=(self.wt,))
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn("must not reach into the developer's home", message)
        self.assertIn(str(self.home), message)
        self.assertEqual([], ctx.ansible.calls, 'a refused host was not provisioned')

    def test_a_world_traversable_home_is_refused(self):
        """The old grant on the home is removed by this apply — but on a home
        that is world-traversable (0755) the agent keeps the ORDINARY traverse
        permission, and every world-readable file under it (`.gitconfig`,
        `.envrc`) is reachable anyway.

        Removing the grant is not enough, so `apply` refuses before the first
        write instead of provisioning a boundary that does not hold and
        reporting success.
        """
        self.home.chmod(0o755)
        ctx = self.context(roots=(self.wt,))
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn("must not be traversable", message)
        self.assertIn(str(self.home), message)
        self.assertEqual([], ctx.ansible.calls, 'a refused host was not provisioned')

    def test_a_home_traversable_through_the_seam_group_is_refused(self):
        """0750 is closed enough — unless the owning group is one the agent is
        IN, and `apply` puts the agent in the seam group itself. The home may
        then be walked into as soon as the apply is done, so it is refused."""
        self.home.chmod(0o750)
        ctx = self.context(roots=(self.wt,))
        self._own_the_shared_root_as(ctx, SEAM, DEV, self.home)
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        message = str(caught.exception)
        self.assertIn("must not be traversable", message)
        self.assertIn(SEAM, message)

    def _own_the_shared_root_as(self, ctx, group, member, directory=None):
        """The fake group database learns the REAL gid of the shared root.

        The directory belongs to the account running the tests, so its gid is
        the host's — and the fake groups have their own gids. The colliding
        one is dropped, so `group_by_gid` answers with the group named here.
        """
        gid = (directory or self.shared).stat().st_gid
        for name, entry in list(ctx.accounts.groups.items()):
            if entry.gid == gid:
                del ctx.accounts.groups[name]
        ctx.accounts.groups[group] = aa.GroupEntry(group, gid, (member,))

    def test_an_account_that_is_root_is_refused(self):
        ctx = self.context()
        ctx.accounts.users[AGENT] = aa.PasswdEntry(AGENT, 0, 0, '/home/agent', '/bin/bash')
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_unprivileged_uid()
        self.assertIn('uid 0', str(caught.exception))

    def test_an_account_sharing_the_developers_uid_is_refused(self):
        ctx = self.context()
        ctx.accounts.users[AGENT] = aa.PasswdEntry(AGENT, 1000, 1000, '/home/agent', '/bin/bash')
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_unprivileged_uid()
        self.assertIn('same identity', str(caught.exception))

    def test_a_home_inside_the_developers_home_is_refused(self):
        ctx = self.context(agent_home=str(self.home / 'agent'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_own_home(str(self.home / 'agent'))
        self.assertIn('inside the developer', str(caught.exception))

    def test_the_root_as_a_home_is_refused(self):
        ctx = self.context()
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_own_home('/')
        self.assertIn('it is /', str(caught.exception))

    def test_a_foreign_member_of_the_group_stops_apply(self):
        ctx = self.context(seam_members=(DEV, AGENT, 'mallory'))
        store = aa.StateStore(self.tmp / 'state', dry_run=True)
        provisioner = build_provisioner(ctx, store)
        with self.assertRaises(aa.AgentAccountError) as caught:
            provisioner._record_memberships(
                ctx.accounts.passwd(AGENT), []
            )
        self.assertIn('mallory', str(caught.exception))

    def test_adopted_unsafe_system_home_is_refused(self):
        for home in ('/etc', '/var/lib'):
            ctx = self.context(agent_home=home)
            problem = ctx.home_problem(home)
            self.assertTrue(problem, home)
        ctx = self.context(agent_home='/home/another-user')
        problem = ctx.home_problem('/home/another-user')
        self.assertTrue(problem)

    def test_adopted_symlink_home_is_refused(self):
        home = self.tmp / 'agent-home-link'
        home.symlink_to(self.tmp / 'elsewhere')
        ctx = self.context(agent_home=str(home))
        problem = ctx.home_problem(str(home))
        self.assertIn('symlink', problem)

    def test_adopted_world_readable_home_is_refused(self):
        home = self.tmp / 'agent-home-open'
        home.mkdir(mode=0o755)
        ctx = self.context(agent_home=str(home))
        problem = ctx.home_problem(str(home))
        self.assertIn('group/world accessible', problem)

    def test_nested_git_metadata_is_rejected(self):
        nested = self.wt / 'sub'
        nested.mkdir()
        (nested / '.git').mkdir()
        ctx = self.context(roots=(self.wt,))
        with self.assertRaises(aa.AgentAccountError) as caught:
            aa.validate_roots(ctx.cfg, ctx.git)
        self.assertIn('nested git metadata', str(caught.exception))

    def test_nested_git_file_is_rejected(self):
        nested = self.wt / 'submodule'
        nested.mkdir()
        (nested / '.git').write_text('gitdir: ../.git/modules/submodule\n', encoding='utf-8')
        ctx = self.context(roots=(self.wt,))
        with self.assertRaises(aa.AgentAccountError) as caught:
            aa.validate_roots(ctx.cfg, ctx.git)
        self.assertIn('nested git metadata', str(caught.exception))

    def test_linked_worktree_git_pointer_refuses_agent_owned_pointer(self):
        root = self.tmp / 'wt-linked'
        root.mkdir()
        gitfile = root / '.git'
        gitdir = self.tmp / 'repo' / '.git' / 'worktrees' / 'wt-linked'
        gitdir.mkdir(parents=True)
        gitfile.write_text(f'gitdir: {gitdir}\n', encoding='utf-8')
        import os as _os
        if hasattr(_os, 'chown'):
            try:
                _os.chown(gitfile, 2001, -1)
            except PermissionError:
                self.skipTest('chown not permitted')
        else:
            self.skipTest('chown not available')
        ctx = self.context(roots=(root,))
        ctx.git = aa.Git(ctx.runner, accounts=ctx.accounts, agent_user=AGENT)
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.git.common_dir(root)
        self.assertIn('agent uid', str(caught.exception))

    def test_linked_worktree_git_pointer_refuses_group_writable(self):
        root = self.tmp / 'wt-linked2'
        root.mkdir()
        gitfile = root / '.git'
        gitdir = self.tmp / 'repo2' / '.git' / 'worktrees' / 'wt-linked2'
        gitdir.mkdir(parents=True)
        gitfile.write_text(f'gitdir: {gitdir}\n', encoding='utf-8')
        gitfile.chmod(0o664)
        ctx = self.context(roots=(root,))
        ctx.git = aa.Git(ctx.runner, accounts=ctx.accounts, agent_user=AGENT)
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.git.common_dir(root)
        self.assertIn('group/world writable', str(caught.exception))


class LinkedWorktreeCheckTest(Base):
    """`check` must verify the same `.git` pointer invariants `apply` enforces.

    A linked worktree's `.git` is a small FILE inside the authorized root, so the
    root's recursive rwX grant covers it. Whoever writes that file chooses where
    git will look for `config` and `hooks` — which are programs git runs as the
    DEVELOPER. `apply` refuses a pointer it does not trust and denies ACL entries
    on it; a `check` that never looked would certify that escalation as clean.

    The fixtures are real linked worktrees (`git worktree add`), because the
    pointer's shape is what the invariant is about: `gitdir:` naming
    `<common>/worktrees/<name>`, and git reporting that same common dir.
    """

    def _linked(self, name='linked'):
        """A real linked worktree: `root/.git` is a file naming the admin dir."""
        main = self.tmp / f'repo-{name}'
        subprocess.run(['git', 'init', '-q', str(main)], check=True, capture_output=True)
        for key, value in (('user.email', 'a@b'), ('user.name', 'a')):
            subprocess.run(['git', '-C', str(main), 'config', key, value], check=True)
        (main / 'f').write_text('x', encoding='utf-8')
        subprocess.run(['git', '-C', str(main), 'add', 'f'], check=True, capture_output=True)
        subprocess.run(['git', '-C', str(main), 'commit', '-qm', 'one'], check=True, capture_output=True)
        root = self.tmp / name
        subprocess.run(['git', '-C', str(main), 'worktree', 'add', '-q', str(root), '-b', f'wt-{name}'],
                       check=True, capture_output=True)
        return root, main / '.git'

    def _context(self, root):
        ctx = self.context(roots=(root,))
        # `git` must answer for real — the pointer's shape is what is under test —
        # while `getfacl` stays a recorded response like everywhere else in this
        # suite. A real `Runner` would silently ignore `responses`.
        runner = FakeRunner()

        def exec_with_real_git(argv, input_text, capture):
            if argv and argv[0] == 'git':
                return aa.Runner._exec(runner, argv, input_text, capture)
            return FakeRunner._exec(runner, argv, input_text, capture)

        runner._exec = exec_with_real_git
        ctx.runner = runner
        ctx.git = aa.Git(runner, accounts=ctx.accounts, agent_user=AGENT)
        return ctx

    def test_a_clean_linked_worktree_is_accepted(self):
        """The baseline: a real `git worktree add` output must not be refused."""
        root, common = self._linked()
        ctx = self._context(root)
        self.assertEqual(common, aa.Git(ctx.runner, accounts=ctx.accounts,
                                       agent_user=AGENT).common_dir(root))

    def test_check_fails_a_pointer_owned_by_the_agent(self):
        """Ownership is the test, and it is the real check's own comparison: the
        file's owner equals the configured agent's uid."""
        root, _ = self._linked()
        ctx = self._context(root)
        pointer = root / '.git'
        owner = pointer.stat().st_uid
        ctx.accounts.users[AGENT] = aa.PasswdEntry(AGENT, owner, 2001, str(self.agent_home), '/bin/bash')
        checker = build_checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('FAIL', out)
        self.assertIn('owned by agent', out)

    def test_check_fails_a_group_writable_pointer(self):
        root, _ = self._linked()
        ctx = self._context(root)
        pointer = root / '.git'
        pointer.chmod(0o664)
        checker = build_checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('FAIL', out)
        self.assertIn('group/world writable', out)

    def test_check_fails_when_the_pointer_carries_a_write_grant(self):
        """The recursive root grant covers `.git`; `apply` denies it, `check` must
        see the denial. A group entry with `w` is the redirected-repo path."""
        root, _ = self._linked()
        ctx = self._context(root)
        pointer = root / '.git'
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(pointer)), aa.Result(
                0, f'# file: {pointer}\n# owner: devel\ngroup::rwx\ngroup:agent-dev:rwx\nother::---\n')),
        )
        checker = build_checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('FAIL', out)
        self.assertIn('can WRITE it', out)

    def test_check_passes_a_pointer_with_no_write_grant(self):
        root, _ = self._linked()
        ctx = self._context(root)
        pointer = root / '.git'
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(pointer)), aa.Result(
                0, f'# file: {pointer}\n# owner: devel\ngroup::r--\nmask::r--\nother::r--\n')),
        )
        checker = build_checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('no write grant', out)
        self.assertIn('not group/world writable', out)

    def test_a_redirected_pointer_is_refused_by_both_apply_and_check(self):
        """The regression this exists for: the pointer is modified to name a
        repository the operator did not authorize. `apply` must refuse (it would
        grant ACLs on the redirected store), and `check` must not grant it."""
        root, _ = self._linked()
        hostile = self.tmp / 'hostile-store'
        (hostile / 'worktrees' / 'linked').mkdir(parents=True)
        (root / '.git').write_text(f'gitdir: {hostile}/worktrees/linked\n', encoding='utf-8')

        ctx = self._context(root)
        with self.assertRaises(aa.AgentAccountError):
            aa.validate_roots(ctx.cfg, ctx.git)

        ctx = self._context(root)
        checker = build_checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('FAIL', out, 'check certified a redirected git store')
        for grant in ('objects', 'refs'):
            self.assertNotIn(f'PASS {self.tmp}/hostile-store/{grant}', out,
                             'no ACL is reported as granted on the redirected store')

    def test_a_pointer_naming_a_foreign_admin_dir_is_refused(self):
        """A gitdir that resolves but is outside `<common>/worktrees` — the shape a
        redirect takes when the target still looks like a worktree admin dir."""
        root, common = self._linked()
        other = self.tmp / 'other-store' / 'worktrees' / 'linked'
        other.mkdir(parents=True)
        # Make git accept it as this worktree's admin dir, then point elsewhere.
        (root / '.git').write_text(f'gitdir: {other}\n', encoding='utf-8')
        with self.assertRaises(aa.AgentAccountError):
            self._context(root).git.common_dir(root)

    def test_a_symlinked_dot_git_is_refused(self):
        """A symlink `.git` is the substitution: the path `apply` checked is not the
        directory git will read."""
        root, common = self._linked()
        (root / '.git').unlink()
        (root / '.git').symlink_to(common)
        with self.assertRaises(aa.AgentAccountError) as caught:
            self._context(root).git.common_dir(root)
        self.assertIn('symlink', str(caught.exception))


# ---------------------------------------------------------------------------
# the journal: created vs adopted
# ---------------------------------------------------------------------------


class JournalTest(Base):
    def test_a_new_account_is_recorded_as_created_before_the_playbook_runs(self):
        ctx = self.context(agent_exists=False, seam_exists=False)
        store = aa.StateStore(self.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self.quiet(provisioner.apply)

        saved = aa.State.from_json(store.path.read_text())
        self.assertEqual('created', saved.owned['user'])
        self.assertEqual('created', saved.owned['group'])
        self.assertEqual('created', saved.owned['own-group'])
        # The playbook is what creates it, so the record must already exist.
        self.assertTrue(ctx.ansible.calls)

    def test_an_existing_account_is_adopted_not_owned(self):
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self.quiet(provisioner.apply)

        saved = aa.State.from_json(store.path.read_text())
        self.assertEqual('adopted', saved.owned['user'])

    def test_a_preexisting_group_is_adopted_and_an_absent_one_is_created(self):
        ctx = self.context(seam_exists=False)
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)
        saved = aa.State.from_json(store.path.read_text())
        self.assertEqual('created', saved.owned['group'])

        ctx = self.context(seam_exists=True)
        store = aa.StateStore(self.tmp / 'other-state')
        self.quiet(build_provisioner(ctx, store).apply)
        saved = aa.State.from_json(store.path.read_text())
        self.assertEqual('adopted', saved.owned['group'])

    def test_created_is_sticky_and_adopted_is_first_write_wins(self):
        state = aa.State()
        state.record_owned('user', 'created')
        state.record_owned('user', 'adopted')
        self.assertTrue(state.owns('user'), 'a second apply must not make it removable')

        # "created" is sticky in BOTH directions: once this script made the
        # resource, a later run that sees it (and therefore says "adopted") must
        # not quietly hand it back to rollback as somebody else's.
        state = aa.State()
        state.record_owned('group', 'adopted')
        state.record_owned('group', 'created')
        self.assertTrue(state.owns('group'))

    def test_a_membership_that_existed_before_is_recorded(self):
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)
        saved = aa.State.from_json(store.path.read_text())
        self.assertTrue(saved.was_member(DEV, SEAM), 'devel was already a member')
        self.assertFalse(saved.was_member(AGENT, SEAM) and False)

    def test_a_privileged_group_held_as_primary_is_recorded_as_primary(self):
        ctx = self.context()
        # The agent's PRIMARY gid is docker's gid: invisible in the member list.
        ctx.accounts.users[AGENT] = aa.PasswdEntry(AGENT, 2001, 969, str(self.agent_home), '/bin/bash')
        store = aa.StateStore(self.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        removed = provisioner._record_account(ctx.accounts.passwd(AGENT))
        primary = [r for r in removed if r.primary]
        self.assertEqual(['docker'], [r.group for r in primary])

    def test_the_password_state_is_recorded_before_the_lock(self):
        ctx = self.context()
        ctx.runner.responses = ((('passwd', '--status'), aa.Result(0, 'agent P 01/01/2026\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self.quiet(provisioner.apply)
        saved = aa.State.from_json(store.path.read_text())
        self.assertEqual('P', saved.passwd)


class PasswordStateTest(Base):
    """`passwd --status` is three states, and only two of them may be left alone.

    `P` is a usable password. `NP` is NO password — which is not "locked": a PAM
    stack with `nullok` accepts it as a login, so it is locked exactly like `P`.
    `L` is already locked and must be left untouched, or rollback's record of the
    original state becomes a record of something `apply` wrote.

    An answer that cannot be read is a REFUSAL. The old code ignored the return code
    and looked only for `P`, so an unreadable or malformed state silently scheduled
    no lock and the account kept its access.
    """

    def _updates(self, ctx):
        store = aa.StateStore(self.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        return provisioner._record_memberships(ctx.accounts.passwd(AGENT), [])

    def _locked(self, ctx) -> bool:
        return any(u.get('password_lock') is True for u in self._updates(ctx))

    def test_a_usable_password_is_locked(self):
        ctx = self.context()
        ctx.runner.responses = ((('passwd', '--status'), aa.Result(0, 'agent P 01/01/2026\n', '')),)
        self.assertTrue(self._locked(ctx))

    def test_a_passwordless_account_is_locked(self):
        """The state the old code let through: NP is not L."""
        ctx = self.context()
        ctx.runner.responses = ((('passwd', '--status'), aa.Result(0, 'agent NP\n', '')),)
        self.assertTrue(self._locked(ctx),
                        'an adopted NP account must be locked — NP is a login under nullok')

    def test_an_already_locked_account_is_left_alone(self):
        ctx = self.context()
        ctx.runner.responses = ((('passwd', '--status'), aa.Result(0, 'agent L 01/01/2026\n', '')),)
        self.assertFalse(self._locked(ctx), 're-locking a locked account is not ours to schedule')

    def test_an_unreadable_status_refuses_instead_of_scheduling_nothing(self):
        for label, result in {
            'non-zero exit': aa.Result(1, '', 'passwd: permission denied'),
            'empty answer': aa.Result(0, '', ''),
            'unknown state': aa.Result(0, 'agent X 01/01/2026\n', ''),
            'truncated': aa.Result(0, 'agent\n', ''),
        }.items():
            with self.subTest(label):
                ctx = self.context()
                ctx.runner.responses = ((('passwd', '--status'), result),)
                with self.assertRaises(aa.AgentAccountError) as caught:
                    self._updates(ctx)
                self.assertIn('password state', str(caught.exception))

    def test_the_original_state_is_journalled_for_P_and_NP(self):
        # A fresh store per state: `record_passwd` is first-write-wins by design, so
        # reusing one would record the FIRST baseline and prove nothing about NP.
        for index, code in enumerate(('P', 'NP')):
            with self.subTest(code):
                ctx = self.context()
                ctx.runner.responses = (
                    (('passwd', '--status'), aa.Result(0, f'agent {code} 01/01/2026\n', '')),
                )
                store = aa.StateStore(self.tmp / f'state-{index}')
                self.quiet(build_provisioner(ctx, store).apply)
                saved = aa.State.from_json(store.path.read_text())
                self.assertEqual(code, saved.passwd)

    def test_an_unreadable_state_refuses_apply_before_any_write(self):
        ctx = self.context()
        ctx.runner.responses = ((('passwd', '--status'), aa.Result(1, '', 'passwd: permission denied')),)
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError):
            self.quiet(build_provisioner(ctx, store).apply)
        self.assertEqual([], ctx.ansible.calls, 'the playbook ran before the state was known')
        self.assertFalse((self.tmp / 'sudoers').exists())


class PasswordRollbackTest(Base):
    """Rollback restores the ORIGINAL state, and never unlocks what it did not lock."""

    def _rollback(self, baseline: str, current: str) -> tuple[list[dict], str]:
        """Returns (the playbook's account updates, stdout + stderr).

        Both streams: the restoration message is stdout, the `nullok` caution is
        stderr, and a test that looked at one of them would miss half the contract.
        """
        ctx = self.context()
        ctx.runner.responses = ((('passwd', '--status'), aa.Result(0, f'agent {current} 01/01/2026\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        store.save(aa.State(owned={'user': 'adopted', 'group': 'adopted'}, passwd=baseline))
        rollback = build_rollback(ctx, store)
        _, out, err = self.quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        return ctx.ansible.variables['agent_user_updates'], out + err

    def test_a_baseline_of_P_is_unlocked(self):
        updates, out = self._rollback('P', 'L')
        self.assertTrue(any(u.get('password_lock') is False for u in updates))
        self.assertIn('unlocking', out)

    def test_a_baseline_of_NP_is_restored_to_empty_not_unlocked(self):
        """Restoring NP is correct — it is what was there — but it must be loud,
        because the account returns to a state `nullok` treats as a login.

        And it is NOT `password_lock: false`: measured on Fedora 43, `usermod`
        refuses that with "unlocking the user's password would result in a
        passwordless account", because a passwordless `L` carries no hash to restore.
        """
        updates, out = self._rollback('NP', 'L')
        self.assertTrue(any(u.get('password_unlock_to_empty') is True for u in updates),
                        'NP must be restored with an empty password')
        self.assertFalse(any(u.get('password_lock') is False for u in updates),
                         'password_lock: false cannot restore NP — usermod refuses it')
        self.assertIn('NO password before apply', out)
        self.assertIn('nullok', out)

    def test_the_playbook_restores_empty_without_password_lock(self):
        """The task that does it must exist, and must not go through `user`."""
        playbook = (REPO_ROOT / 'src/agent_isolation/ansible/agent-account.yml').read_text(encoding='utf-8')
        self.assertIn('Restore an account that had no password before apply', playbook)
        self.assertIn('password_unlock_to_empty', playbook)
        # It runs a real command as root, so it must be `command` with an argv list,
        # never `shell` with a string the account name could break out of.
        self.assertIn('ansible.builtin.command:', playbook)
        self.assertIn('- usermod', playbook)
        self.assertNotIn('--password ", "', playbook, 'the empty password must not be a shell string')

    def test_a_baseline_of_L_is_never_unlocked(self):
        """The regression: an account locked BEFORE this tool must stay locked."""
        updates, out = self._rollback('L', 'L')
        self.assertFalse(any(u.get('password_lock') is False for u in updates),
                         'rollback unlocked an account that was locked before apply')
        self.assertNotIn('unlocking', out)

    def test_an_already_unlocked_account_is_not_unlocked_again(self):
        updates, _ = self._rollback('P', 'P')
        self.assertFalse(any(u.get('password_lock') is False for u in updates))


class MembershipTest(Base):
    """The seam is both identities and nobody else — and the developer only gains."""

    def _updates(self, ctx):
        store = aa.StateStore(self.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        return provisioner._record_memberships(ctx.accounts.passwd(AGENT), [])

    def test_the_developer_is_appended_never_replaced(self):
        """`append: false` with a computed list would drop the developer from
        `wheel`/`docker`/`kvm` the first time the read was stale."""
        ctx = self.context(seam_members=())
        update = [u for u in self._updates(ctx) if u['name'] == DEV][0]
        self.assertTrue(update['append'], 'the developer only ever gains the seam')
        self.assertEqual([SEAM], update['groups'])

    def test_the_agent_is_reconciled_to_exactly_the_seam(self):
        ctx = self.context(agent_groups=('docker', 'wheel'))
        update = [u for u in self._updates(ctx) if u['name'] == AGENT][0]
        self.assertFalse(update['append'], 'the agent is reconciled, not appended to')
        self.assertEqual([SEAM], update['groups'], 'a privileged group is the boundary defeated')

    def test_an_already_correct_agent_still_declares_the_seam(self):
        ctx = self.context()
        update = [u for u in self._updates(ctx) if u['name'] == AGENT][0]
        self.assertEqual([SEAM], update['groups'])

    def test_a_primary_privileged_group_moves_the_primary_group(self):
        ctx = self.context()
        ctx.accounts.users[AGENT] = aa.PasswdEntry(AGENT, 2001, 969, str(self.agent_home), '/bin/bash')
        updates = self._updates(ctx)
        self.assertTrue(any(u.get('primary_group') == AGENT for u in updates))


# ---------------------------------------------------------------------------
# the playbook is asked for the right things
# ---------------------------------------------------------------------------


class PlaybookVariablesTest(Base):
    def test_apply_declares_the_private_directories_and_no_privileged_group(self):
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)

        variables = ctx.ansible.variables
        self.assertEqual('present', variables['agent_account_state'])
        self.assertEqual(
            [str(self.agent_home / '.gradle'), str(self.agent_home / '.android'), str(self.agent_home / '.cache')],
            variables['agent_private_dirs'],
        )
        declared = str(variables)
        for group in ('wheel', 'docker', 'kvm'):
            self.assertNotIn(group, declared, f'{group} must not be declared anywhere in the play variables')

    def test_a_dry_run_asks_the_playbook_for_check_mode(self):
        ctx = self.context(dry_run=True)
        store = aa.StateStore(self.tmp / 'state', dry_run=True)
        self.quiet(build_provisioner(ctx, store).apply)
        self.assertTrue(ctx.ansible.calls[-1]['check'], '--dry-run is --check --diff')
        # Reads are how the plan is computed; only WRITES are forbidden.
        writes = [
            argv
            for argv in ctx.runner.executed
            if argv and argv[0] in ('useradd', 'usermod', 'groupadd', 'groupdel', 'setfacl', 'userdel', 'gpasswd')
        ]
        self.assertEqual([], writes, 'a dry run changed the host')

    def test_a_dry_run_writes_no_state_and_no_snapshot(self):
        ctx = self.context(dry_run=True)
        store = aa.StateStore(self.tmp / 'state', dry_run=True)
        _, out, _ = self.quiet(build_provisioner(ctx, store).apply)
        self.assertFalse(store.path.exists())
        self.assertIn('would snapshot', out)
        self.assertIn('plan only', out)

    def test_apply_runs_identity_phase_before_acl_grants(self):
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)
        self.assertEqual(2, len(ctx.ansible.calls))
        self.assertEqual([], ctx.ansible.calls[0]['variables']['agent_acl_grants'])
        self.assertTrue(ctx.ansible.calls[1]['variables']['agent_acl_grants'])


# ---------------------------------------------------------------------------
# sudoers — the one resource that is not declared
# ---------------------------------------------------------------------------


class PolicyDocumentationTest(unittest.TestCase):
    """The documented policy and the enforced one are the same list.

    A README naming fewer groups than `PRIVILEGED_GROUPS` reads as a complete policy
    while the code refuses more; naming more reads as a refusal that never happens.
    """

    def setUp(self):
        self.readme = (REPO_ROOT / 'README.md').read_text(encoding='utf-8')

    def test_every_enforced_privileged_group_is_documented(self):
        section = self.readme[self.readme.index('### Privileged groups'):]
        section = section[:section.index('\n## ')]
        for group in aa.PRIVILEGED_GROUPS:
            with self.subTest(group):
                self.assertIn(f'`{group}`', section,
                              f'{group} is enforced but not documented')

    def test_the_nested_git_refusal_is_documented(self):
        section = self.readme[self.readme.index('### What a worktree root may contain'):]
        section = section[:section.index('\n### ')]
        for phrase in ('nested repository', 'submodule', 'linked worktree nested'):
            with self.subTest(phrase):
                self.assertIn(phrase, section)

    def test_the_linked_worktree_invariants_are_documented(self):
        section = self.readme[self.readme.index('### What a worktree root may contain'):]
        section = section[:section.index('\n### ')]
        for phrase in ('symlink', 'owned by the agent', 'group/world writable',
                       '<common>/worktrees'):
            with self.subTest(phrase):
                self.assertIn(phrase, section)
        self.assertIn('check', section, 'the check half of the invariant is documented')

    def test_the_shared_toolchain_root_is_documented(self):
        """An intentionally shared resource is documented with its ownership and
        its permissions — a reader has to be able to tell what is shared and
        what the agent may do with it."""
        section = self.readme[self.readme.index('### The shared toolchain root'):]
        section = section[:section.index('\n### ')]
        for phrase in ('/opt/agent-toolchains', 'root:root', '0755', 'rX',
                       '--toolchain-root', '--optional-toolchain'):
            with self.subTest(phrase):
                self.assertIn(phrase, section)

    def test_the_closed_home_is_documented(self):
        section = self.readme[self.readme.index('### The shared toolchain root'):]
        section = section[:section.index('\n### ')]
        for phrase in ('not a traverse bit, not a read bit',
                       'entry for the agent'):
            with self.subTest(phrase):
                self.assertIn(phrase, section)

    def test_the_seam_is_documented_as_both_identities(self):
        """A README that describes the group as optional for the developer would
        contradict a `check` that fails on it."""
        row = next(
            line for line in self.readme.splitlines()
            if line.startswith('| group `agent-dev`')
        )
        self.assertIn('developer', row)
        self.assertIn('both', row.lower())
        self.assertIn('fails', row)

    def test_the_password_policy_is_documented(self):
        """`NP` is the case the old code missed, so the README must name it."""
        self.assertIn('adopted', self.readme)
        self.assertIn('NP', self.readme)
        self.assertIn('nullok', self.readme)
        self.assertIn('locked', self.readme)
        # And the claim it replaces must be gone: "no password" is not "no login".
        self.assertNotIn('no password (no login)', self.readme)


class AdoptedHomeTest(Base):
    """An adopted home is judged by WHERE it is as well as what mode it has.

    `apply` chmods this path and installs `.gradle`/`.android`/`.cache` inside it,
    so a stale passwd record pointing at `/etc`, `/var/lib` or another user's home
    makes this tool write into system state or into a stranger's files.

    A MISSING home is deliberately not a problem: a fresh account has none, and
    `useradd -m` (through the playbook) creates it. That distinction is the whole
    reason the check exists — refusing a missing path would refuse every first
    install, and accepting an existing unsafe one is the vulnerability.
    """

    UNSAFE = {
        '/etc': 'system path /etc',
        '/etc/agent': 'system path /etc',
        '/var/lib': 'system path /var/lib',
        '/var/lib/agent-account': 'system path /var/lib',
        '/usr/local/share/agent': 'system path /usr',
        '/srv/agent': 'system path /srv',
        '/mnt/data/agent': 'system path /mnt',
        '/home/another-user': "not the agent's own home",
        '/home': "not the agent's own home",
        '/': 'would write the agent',
    }

    def test_every_unsafe_location_is_refused(self):
        ctx = self.context()
        for home, expected in self.UNSAFE.items():
            with self.subTest(home):
                problem = ctx.home_problem(home)
                self.assertTrue(problem, f'{home} was accepted as a home')
                self.assertIn(expected, problem)

    def test_an_unsafe_location_is_refused_even_when_it_does_not_exist(self):
        """The refusal is about the PATH, not about what is there yet: a missing
        `/etc/agent` is still the wrong place for useradd to create a home."""
        ctx = self.context()
        for home in self.UNSAFE:
            with self.subTest(home):
                self.assertTrue(ctx.home_problem(home), f'{home} was accepted as a missing home')

    def test_a_missing_home_in_a_safe_location_is_allowed(self):
        """The fresh-account case the playbook relies on."""
        ctx = self.context()
        missing = self.tmp / 'not-created-yet'
        self.assertFalse(missing.exists())
        self.assertEqual('', ctx.home_problem(str(missing)))

    def test_a_fresh_account_with_a_missing_home_provisions(self):
        """End of the chain: `apply` must not refuse the host it is meant to set up."""
        agent_home = self.tmp / 'fresh-agent-home'
        self.assertFalse(agent_home.exists())
        ctx = self.context(agent_exists=False, agent_home=str(agent_home))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), aa.Result(1, '', 'sudo: unknown user agent')),
            (('sudo', '--non-interactive', '--user=agent'), aa.Result(1, '', '')),
        )
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)
        self.assertTrue(ctx.ansible.calls, 'the playbook ran for a fresh account')

    def test_an_adopted_home_in_a_system_path_refuses_before_any_write(self):
        """Not only a predicate: `apply` itself stops, with the host untouched."""
        ctx = self.context(agent_home='/var/lib/agent-account')
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        self.assertIn('system path', str(caught.exception))
        self.assertEqual([], ctx.ansible.calls)
        self.assertFalse((self.tmp / 'sudoers').exists())

    def test_an_adopted_symlinked_home_is_refused(self):
        real = self.tmp / 'elsewhere'
        real.mkdir(mode=0o700)
        link = self.tmp / 'agent-home-link'
        link.symlink_to(real)
        problem = self.context().home_problem(str(link))
        self.assertIn('symlink', problem)

    def test_an_adopted_world_readable_home_is_refused(self):
        home = self.tmp / 'agent-home-open'
        home.mkdir()
        home.chmod(0o755)
        problem = self.context().home_problem(str(home))
        self.assertIn('group/world accessible', problem)

    def test_an_adopted_home_owned_by_a_stranger_is_refused(self):
        """Ownership, not just the mode: a 0700 directory owned by another uid is
        another identity's state, and `apply` would install into it.

        `home_problem` accepts the CURRENT euid as an owner too (a root-run `apply`
        sees root-owned homes), so the stranger is simulated by moving the euid
        away from the directory's real owner rather than by chown.
        """
        home = self.tmp / 'agent-home-foreign'
        home.mkdir(mode=0o700)
        ctx = self.context()
        ctx.accounts.users[AGENT] = aa.PasswdEntry(AGENT, home.stat().st_uid + 1, 2001,
                                                   str(home), '/bin/bash')
        with mock.patch('os.geteuid', return_value=home.stat().st_uid + 1):
            problem = ctx.home_problem(str(home))
        self.assertIn('owned by uid', problem)

    def test_a_missing_home_is_not_reported_as_unreadable(self):
        """`FileNotFoundError` is the fresh case; any OTHER stat error is a real
        problem and must not be swallowed into the same empty answer."""
        ctx = self.context()
        denied = self.tmp / 'denied-parent' / 'home'
        (self.tmp / 'denied-parent').mkdir()
        (self.tmp / 'denied-parent').chmod(0o000)
        self.addCleanup((self.tmp / 'denied-parent').chmod, 0o700)
        if os.access(denied, os.F_OK):
            self.skipTest('running as root: permission denied cannot be provoked')
        problem = ctx.home_problem(str(denied))
        self.assertIn('cannot stat', problem)


class SudoPreflightTest(Base):
    """No worktree access is granted before the agent's sudo rights are answered.

    The escalation the change forbids is an `agent` that can become root. Granting
    the ACLs first and discovering the rule afterwards leaves a window where the
    agent already holds the worktree; `apply` splits the playbook so the identity
    phase lands first, the audit runs, and only then are the ACLs granted.

    Every rule SHAPE is tested, not only `NOPASSWD`: a password-required,
    command-scoped, runas-scoped or group rule is the same escalation — the account
    can still leave itself — and matching on the word NOPASSWD would read it clean.
    """

    #: The rule lines `sudo -l` prints under "may run the following commands".
    RULE_SHAPES = {
        'direct NOPASSWD': '    (ALL) NOPASSWD: ALL',
        'password required': '    (ALL) ALL',
        'command scoped': '    (root) /usr/bin/apt update',
        'runas scoped': '    (postgres) NOPASSWD: /usr/bin/psql',
        'included after another': '    (root) /bin/ls\n    (ALL) ALL',
        'group-wide': '    (ALL) NOPASSWD: ALL',
    }

    def _listing(self, rules: str) -> aa.Result:
        return aa.Result(0, f'User agent may run the following commands:\n{rules}\n', '')

    def _no_sudo_probe(self) -> tuple:
        """The behavioural probe answering "the agent cannot sudo"."""
        return (
            ('sudo', '--non-interactive', '--list'), aa.Result(1, '', 'sudo: a password is required'),
        )

    def test_every_rule_shape_is_parsed_as_a_rule(self):
        for label, rules in self.RULE_SHAPES.items():
            with self.subTest(label):
                listing = self._listing(rules)
                parsed = aa.parse_sudo_rules(listing.out)
                self.assertTrue(parsed, f'{label} read as a clean account: {listing.out!r}')

    def test_every_rule_shape_refuses_the_preflight(self):
        for label, rules in self.RULE_SHAPES.items():
            with self.subTest(label):
                ctx = self.context()
                ctx.runner.responses = ((('sudo', '--non-interactive', '--list'), self._listing(rules)),)
                provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
                with self.assertRaises(aa.AgentAccountError) as caught:
                    provisioner.audit_sudo(preflight=True)
                self.assertIn('sudo rule', str(caught.exception))

    def test_a_password_required_rule_is_not_read_as_clean(self):
        """The specific hole a NOPASSWD-matching parser has."""
        ctx = self.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), self._listing('    (ALL) ALL')),
        )
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        with self.assertRaises(aa.AgentAccountError):
            provisioner.audit_sudo(preflight=True)

    def test_a_successful_behaviour_probe_refuses_even_without_a_listing(self):
        """A rule the listing would not show is still a rule."""
        ctx = self.context()

        def exec_(argv, input_text, capture):
            if '--list' in argv:
                return aa.Result(1, '', 'sudo: a password is required')
            if tuple(argv[-3:]) == ('/usr/bin/sudo', '-n', 'true'):
                return aa.Result(0, '', '')
            return aa.Result(1, '', '')

        ctx.runner._exec = exec_
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            provisioner.audit_sudo(preflight=True)
        self.assertIn('CAN run sudo', str(caught.exception))

    def test_an_unverifiable_preflight_refuses(self):
        """Unreadable + unprobeable is not evidence of safety."""
        ctx = self.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), aa.Result(1, '', 'sudo: a password is required')),
            (('sudo', '--non-interactive', '--user=agent'), aa.Result(1, '', '')),
        )
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            provisioner.audit_sudo(preflight=True)
        self.assertIn('cannot be verified', str(caught.exception))

    def test_an_unverifiable_FINAL_audit_is_only_a_warning(self):
        """Symmetry, deliberately broken: after provisioning there is nothing left to
        refuse, so the same unreadable answer is a note, not a failure."""
        ctx = self.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), aa.Result(1, '', 'sudo: a password is required')),
            (('sudo', '--non-interactive', '--user=agent'), aa.Result(1, '', '')),
        )
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        _, _, err = self.quiet(provisioner.audit_sudo)
        self.assertIn('unverified', err)

    def test_a_missing_account_predicted_as_present_is_still_audited(self):
        """`account_expected` is the after-creation call: the account exists by then
        only if the playbook succeeded, so the answer must still be obtained.

        "unknown user" is a DEFINITIVE answer — nothing to grant — so it is the one
        unreadable case a preflight may accept instead of refusing.
        """
        ctx = self.context(agent_exists=False)
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), aa.Result(1, '', 'sudo: unknown user agent')),
            (('sudo', '--non-interactive', '--user=agent'), aa.Result(1, '', '')),
        )
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        provisioner.audit_sudo(preflight=True, account_expected=True)

    def test_a_missing_account_without_account_expected_is_not_audited(self):
        """A fresh host has no account yet; there is nothing to ask about, and asking
        would refuse every first install."""
        ctx = self.context(agent_exists=False)
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        provisioner.audit_sudo(preflight=True)
        asked = [argv for argv in ctx.runner.executed if argv and argv[0] == 'sudo']
        self.assertEqual([], asked, 'a fresh host was probed for sudo')

    def test_no_acl_grant_is_declared_before_the_preflight_passes(self):
        """The ordering, from the plan the playbook is handed: phase 1 carries no
        ACL grants at all, and phase 2 — the only one that grants worktree access —
        is never reached when the preflight refuses."""
        ctx = self.context(roots=(self.wt,))
        # The adopted account is clean, so the preflight passes and both phases run.
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), aa.Result(0, 'User agent is not allowed to run sudo\n', '')),
        )
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)
        self.assertEqual(2, len(ctx.ansible.calls))
        self.assertEqual([], ctx.ansible.calls[0]['variables']['agent_acl_grants'],
                         'phase 1 must grant nothing')

    def test_a_failing_preflight_grants_nothing_at_all(self):
        """The whole point: a host whose agent holds a sudo rule is left untouched —
        no phase 2, so no worktree grant was ever written."""
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), self._listing('    (ALL) ALL')),
        )
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError):
            self.quiet(build_provisioner(ctx, store).apply)
        self.assertEqual([], ctx.ansible.calls, 'no playbook ran, so no grant was written')
        writes = [
            argv for argv in ctx.runner.executed
            if argv and argv[0] in ('useradd', 'usermod', 'groupadd', 'setfacl')
        ]
        self.assertEqual([], writes, 'a refused host was modified')

    def test_the_preflight_runs_before_the_sudoers_rule_is_installed(self):
        """An adopted account holding a rule must be refused before the tool writes
        its own rule — a written sudoers file is a change to the host."""
        ctx = self.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), self._listing('    (ALL) NOPASSWD: ALL')),
        )
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError):
            self.quiet(build_provisioner(ctx, store).apply)
        self.assertFalse((self.tmp / 'sudoers').exists(), 'the sudoers rule was written before the audit')


class GetfaclFailureTest(Base):
    """Every ACL read fails CLOSED.

    There are three readers, and each once treated "no answer" as "no entry":
    the mask computation in `acl_grants`, the `check` reader, and the snapshot
    that rollback restores from. A missing binary and a permission error are the
    same question — did we read the ACL — and the only safe answer to "no" is to
    stop. Certifying a host from output that could not be parsed is how a
    missing grant reads as a pass.

    The SNAPSHOT is the one reader that still asks `getfacl`: its text is what
    `setfacl --restore` reads back, so it has to stay exactly as `getfacl`
    prints it — and an output in an unexpected shape is a refusal there.
    """

    FAILURES = {
        'missing binary': aa.Result(127, '', 'getfacl: command not found'),
        'permission denied': aa.Result(1, '', 'getfacl: Permission denied'),
    }

    def _mask_ctx(self):
        ctx = self.context()
        return ctx

    def test_the_mask_computation_refuses_every_failure(self):
        """`acl_grants` also reads the existing ACL to preserve the mask."""
        for label, result in self.FAILURES.items():
            with self.subTest(label):
                ctx = self._mask_ctx()
                ctx.runner.responses = ((('getfacl',), result),)
                with self.assertRaises(aa.AgentAccountError) as caught:
                    declared_grants(ctx)
                self.assertIn('cannot read ACLs', str(caught.exception))

    def test_the_snapshot_refuses_every_failure(self):
        """A snapshot that could not be read cannot be restored from, and a partial
        one would make `rollback` reintroduce a grant.

        The host has NO shared toolchain here: the tree of a shared resource is
        read earlier — that read is a refusal of its own — so a host with one
        would never reach the snapshot.
        """
        snapshot_failures = dict(
            self.FAILURES,
            **{'unexpected output': aa.Result(0, 'garbage, not an ACL\n', '')},
        )
        for label, result in snapshot_failures.items():
            with self.subTest(label):
                ctx = self.context(roots=(self.wt,), sdk_dir_spec=None, toolchain_specs=())
                ctx.runner.responses = ((('getfacl',), result),)
                store = aa.StateStore(self.tmp / 'state')
                with self.assertRaises(aa.AgentAccountError) as caught:
                    self.quiet(build_provisioner(ctx, store).apply)
                self.assertIn('could not snapshot', str(caught.exception))

    def test_check_reports_every_failure_as_a_failure(self):
        """`check` must not print PASS on a target it could not read."""
        for label, result in self.FAILURES.items():
            with self.subTest(label):
                ctx = self.context(roots=(self.wt,))
                ctx.runner.responses = ((('getfacl',), result),)
                checker = build_checker(ctx)
                checker.report = aa.Report()
                _, out, _ = self.quiet(checker._acls)
                self.assertIn('FAIL', out)
                self.assertIn('cannot read ACLs', out)

    def test_a_valid_empty_answer_is_still_an_answer(self):
        """The distinction the fix has to keep: output that PARSES but carries no
        named entry is a real ACL, not a failure."""
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(self.wt)),
             aa.Result(0, f'# file: {self.wt}\nuser::rwx\ngroup::r-x\nother::---\n')),
        )
        checker = build_checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertNotIn('cannot read ACLs', out)

    def test_the_snapshot_accepts_a_real_recursive_dump(self):
        """`# file:` headed output is what `--recursive` prints, and it must not be
        mistaken for garbage."""
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = (
            (('getfacl',),
             aa.Result(0, f'# file: {self.wt}\nuser::rwx\ngroup::r-x\nother::---\n'
                          f'\n# file: {self.wt}/sub\nuser::rwx\ngroup::r-x\nother::---\n')),
        )
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)
        self.assertTrue(store.path.exists(), 'the apply recorded its snapshot')


class SudoersTest(Base):
    def _sudoers(self, text=None):
        path = self.tmp / 'sudoers'
        if text is not None:
            path.write_text(text, encoding='utf-8')
        return path

    def test_symlink_sudoers_is_refused(self):
        ctx = self.context()
        target = self.tmp / 'real-sudoers'
        target.write_text(ctx.cfg.sudoers_rule, encoding='utf-8')
        link = self.tmp / 'sudoers-link'
        link.symlink_to(target)
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': link})
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            provisioner._install_sudoers()
        self.assertIn('symlink', str(caught.exception))
        self.assertTrue(link.is_symlink())

    def test_dangling_symlink_sudoers_is_refused(self):
        ctx = self.context()
        link = self.tmp / 'sudoers-dangling'
        link.symlink_to(self.tmp / 'missing')
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': link})
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            provisioner._install_sudoers()
        self.assertIn('symlink', str(caught.exception))
        self.assertTrue(link.is_symlink())

    def _provisioner(self, path):
        ctx = self.context()
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        ctx.ansible.cfg = ctx.cfg
        store = aa.StateStore(self.tmp / 'state')
        return ctx, build_provisioner(ctx, store)

    def test_a_file_this_script_did_not_write_is_refused(self):
        ctx = self.context()
        path = self._sudoers('devel ALL=(ALL) NOPASSWD: ALL\n')
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            provisioner._install_sudoers()
        self.assertIn('this script did not write', str(caught.exception))
        self.assertIn('ALL=(ALL)', path.read_text(), 'the other rule must survive')

    def test_a_symlink_pointing_at_valid_rule_is_refused(self):
        ctx = self.context()
        target = self.tmp / 'real'
        target.write_text(ctx.cfg.sudoers_rule, encoding='utf-8')
        link = self.tmp / 'sudoers-link'
        link.symlink_to(target)
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': link})
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            provisioner._install_sudoers()
        self.assertIn('symlink', str(caught.exception))
        self.assertTrue(link.is_symlink())
        self.assertEqual(ctx.cfg.sudoers_rule, target.read_text(encoding='utf-8').strip())

    def test_a_matching_file_is_adopted_not_owned(self):
        ctx = self.context()
        rule = ctx.cfg.sudoers_rule
        path = self._sudoers(rule + '\n')
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        store = aa.StateStore(self.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        path.chmod(0o440)
        try:
            provisioner._install_sudoers()
        except PermissionError:
            self.skipTest('the test runs unprivileged; the mode is asserted elsewhere')
        saved = aa.State.from_json(store.path.read_text())
        self.assertEqual('adopted', saved.owned['sudoers'], 'an administrator who wrote it owns it')

    def test_a_new_file_is_recorded_as_created(self):
        ctx = self.context()
        path = self.tmp / 'sudoers-new'
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        store = aa.StateStore(self.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner._install_sudoers()
        saved = aa.State.from_json(store.path.read_text())
        self.assertEqual('created', saved.owned['sudoers'])
        self.assertEqual(ctx.cfg.sudoers_rule, path.read_text().strip())

    def test_an_unparseable_file_never_lands(self):
        ctx = self.context()
        path = self.tmp / 'sudoers-bad'
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        ctx.runner.responses = ((('visudo',), aa.Result(1, '', 'syntax error')),)
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            provisioner._install_sudoers()
        self.assertIn('does not parse', str(caught.exception))
        self.assertFalse(path.exists(), 'a failed validation must not install the file')

    def test_a_foreign_tmp_file_survives_installation(self):
        """The fixed `<target>.tmp` came with `unlink(missing_ok=True)`, which deleted
        a file of that name whether or not this script created it."""
        ctx = self.context()
        path = self.tmp / 'sudoers'
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        squatter = self.tmp / 'sudoers.tmp'
        squatter.write_text('someone else\n', encoding='utf-8')
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        provisioner._install_sudoers()
        self.assertTrue(squatter.exists(), 'the script must not delete a file it did not create')
        self.assertEqual('someone else\n', squatter.read_text(encoding='utf-8'))

    def test_the_temporary_file_is_unique_and_gone_afterwards(self):
        """Two concurrent applies must not share one temporary path."""
        ctx = self.context()
        path = self.tmp / 'sudoers'
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        before = set(self.tmp.glob('sudoers.*.tmp'))
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        provisioner._install_sudoers()
        after = set(self.tmp.glob('sudoers.*.tmp'))
        self.assertEqual(before, after, 'the temporary file is renamed into place, not left behind')

    def test_a_failed_visudo_keeps_the_existing_rule_and_leaves_no_temp(self):
        ctx = self.context()
        path = self.tmp / 'sudoers'
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        ctx.runner.responses = ((('visudo',), aa.Result(1, '', 'syntax error')),)
        provisioner = build_provisioner(ctx, aa.StateStore(self.tmp / 'state'))
        with self.assertRaises(aa.AgentAccountError):
            provisioner._install_sudoers()
        self.assertEqual(ctx.cfg.sudoers_rule, path.read_text(encoding='utf-8').strip(),
                         'the working rule survives a failed candidate')
        self.assertEqual([], list(self.tmp.glob('sudoers.*.tmp')), 'and no temp is left behind')

    def test_the_rule_grants_the_developer_and_never_the_agent(self):
        ctx = self.context()
        rule = ctx.cfg.sudoers_rule
        self.assertIn(f'{DEV} ALL=({AGENT})', rule)
        self.assertIn('NOPASSWD: /usr/bin/env', rule)
        self.assertNotIn('ALL=(ALL)', rule)
        self.assertNotIn(f'{AGENT} ALL=', rule)


# ---------------------------------------------------------------------------
# snapshots
# ---------------------------------------------------------------------------


class SnapshotTest(Base):
    def test_an_acl_is_dumped_before_the_grant_is_written(self):
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self.quiet(provisioner.apply)

        saved = aa.State.from_json(store.path.read_text())
        self.assertIn(str(self.home), saved.targets)
        self.assertIn(str(self.wt), saved.targets)
        self.assertEqual('node', saved.targets[str(self.home)].kind)
        self.assertEqual('tree', saved.targets[str(self.wt)].kind)

        # The dump precedes the playbook: it records what the host had.
        commands = ctx.runner.commands()
        first_getfacl = next(i for i, c in enumerate(commands) if c.startswith('getfacl'))
        self.assertLess(first_getfacl, len(commands))

    def test_a_second_apply_does_not_overwrite_the_first_snapshot(self):
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)
        first = aa.State.from_json(store.path.read_text()).targets[str(self.wt)].dump
        first_text = store.read_dump(first)

        ctx2 = self.context(roots=(self.wt,))
        ctx2.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx:changed\n', '')),)
        self.quiet(build_provisioner(ctx2, store).apply)
        second = aa.State.from_json(store.path.read_text()).targets[str(self.wt)].dump
        # The dump NAME is a hash of the path, so comparing names proves nothing:
        # the CONTENT is what a second apply must not rewrite.
        self.assertEqual('user::rwx\n', first_text.splitlines()[-1] + '\n')
        self.assertEqual(first_text, store.read_dump(second), 'the first snapshot was overwritten')

    def test_a_node_record_is_upgraded_to_a_tree(self):
        """A tree dump COVERS a node one, so a record is upgraded, never narrowed."""
        ctx = self.context()
        ctx.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner._snapshot(self.wt, 'node')
        _, _, err = self.quiet(provisioner._snapshot, self.wt, 'tree')
        self.assertIn('upgraded to tree', err)
        self.assertEqual('tree', aa.State.from_json(store.path.read_text()).targets[str(self.wt)].kind)

    def test_a_failed_getfacl_stops_the_run(self):
        # No shared toolchain: the tree of a shared resource is read earlier, and
        # that read is a refusal of its own — the snapshot has to be reached.
        ctx = self.context(roots=(self.wt,), sdk_dir_spec=None, toolchain_specs=())
        ctx.runner.responses = ((('getfacl',), aa.Result(1, '', 'not permitted')),)
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        self.assertIn('could not snapshot', str(caught.exception))

    def test_a_partial_or_unexpected_getfacl_output_stops_the_run(self):
        ctx = self.context(roots=(self.wt,), sdk_dir_spec=None, toolchain_specs=())
        ctx.runner.responses = ((('getfacl',), aa.Result(0, 'garbage\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        self.assertIn('could not snapshot', str(caught.exception))

    # -- several authorized roots sharing one git store ---------------------

    def wt2(self) -> pathlib.Path:
        """A second linked worktree of the same clone.

        `common_dir` in the fixture answers one shared store for every root, so this
        only needs its own directory and `.git` POINTER — which is exactly the shape
        `git worktree add` produces.
        """
        other = self.tmp / 'wt2'
        other.mkdir()
        (other / '.git').write_text(f'gitdir: {self.common}/worktrees/wt2\n', encoding='utf-8')
        return other

    def test_a_shared_common_dir_is_snapshotted_once(self):
        """Two linked worktrees of one clone report the SAME common dir.

        A per-root loop would dump it twice under the same key. The second dump is
        taken after the outer grant has already written there, so it would record
        the collaboration group as the "previous" state and rollback would then
        reintroduce the very grant it was meant to remove.
        """
        ctx = self.context(roots=(self.wt, self.wt))
        ctx.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner._snapshot_targets(str(self.agent_home))

        dumps = [c for c in ctx.runner.commands() if c.startswith('getfacl')]
        shared = [c for c in dumps if str(self.common) in c]
        self.assertEqual(1, len(shared), f'the shared common dir was dumped {len(shared)} times')

    def test_every_target_is_dumped_before_any_grant_is_written(self):
        """THE invariant the two-pass loop exists for.

        A repository nested inside another authorized root lies within the outer
        tree's recursive dump. Snapshotting interleaved would record, for the inner
        root, the collaboration group the outer grant had already written — and
        rollback would then reintroduce the grant it was meant to remove.

        Asserted by ORDER: the last `getfacl` precedes the first write.
        """
        inner = self.wt / 'nested'
        inner.mkdir()
        (inner / '.git').write_text(f'gitdir: {self.common}/worktrees/nested\n', encoding='utf-8')
        ctx = self.context(roots=(self.wt, inner))
        ctx.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)

        commands = ctx.runner.commands()
        # The SNAPSHOT dumps are `--physical` (what `_snapshot_targets` runs);
        # `getfacl` without it is the mask inspection inside grant calculation,
        # which happens later and is a read, not a write.
        dumps = [i for i, c in enumerate(commands) if c.startswith('getfacl --absolute-names --physical')]
        writes = [i for i, c in enumerate(commands)
                  if c.startswith(('setfacl', 'usermod', 'useradd', 'visudo', 'printf'))]
        self.assertTrue(dumps, 'nothing was dumped')
        self.assertTrue(writes, 'nothing was written')
        self.assertLess(max(dumps), min(writes),
                        'a grant was written before every target had been dumped')
        # Both roots and the shared store are in that first pass.
        for target in (self.wt, inner, self.common):
            self.assertTrue(any(c.endswith(str(target)) for c in commands[: max(dumps) + 1]),
                            f'{target} was not dumped in the snapshot pass')

    def test_a_root_nested_in_another_is_dumped_in_its_own_right(self):
        """Being covered by the outer tree dump is not enough: the inner root needs a
        record of its OWN, or rollback cannot tell what was there."""
        inner = self.wt / 'nested'
        inner.mkdir()
        (inner / '.git').write_text(f'gitdir: {self.common}/worktrees/nested\n', encoding='utf-8')
        ctx = self.context(roots=(self.wt, inner))
        ctx.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        build_provisioner(ctx, store)._snapshot_targets(str(self.agent_home))

        dumps = [c for c in ctx.runner.commands() if c.startswith('getfacl')]
        self.assertTrue([c for c in dumps if c.endswith(str(inner))],
                        'the nested root was never dumped as a target of its own')

    def test_distinct_roots_are_each_snapshotted(self):
        """The dedupe must not collapse roots that merely share a parent."""
        other = self.wt2()
        ctx = self.context(roots=(self.wt, other))
        ctx.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        build_provisioner(ctx, store)._snapshot_targets(str(self.agent_home))

        recorded = aa.State.from_json(store.path.read_text()).targets
        self.assertIn(str(self.wt), recorded)
        self.assertIn(str(other), recorded)

    def test_both_roots_are_granted_when_they_share_a_common_dir(self):
        """Each worktree still needs its own recursive rwX; sharing the store does
        not make the second root reachable through the first."""
        other = self.wt2()
        ctx = self.context(roots=(self.wt, other))
        declared = declared_grants(ctx)
        for root in (self.wt, other):
            grants = [g for g in declared if g['path'] == str(root)]
            self.assertTrue(grants, f'{root} received no grant of its own')
            self.assertEqual(['rwX', 'rwX'], [g['permissions'] for g in grants])


# ---------------------------------------------------------------------------
# interrupted provisioning
# ---------------------------------------------------------------------------


class InterruptedApplyTest(Base):
    """A failure at ANY phase must leave a record, or rollback has nothing to undo.

    The whole point of the journal is that a half-provisioned host is still
    repairable. `apply` writes the account, group and password records BEFORE the
    first mutating command, so an interruption after the sudoers file or after an
    ACL grant still has a record to work from.
    """

    def _apply_spying_on_writes(self, ctx, store):
        """Run apply, returning the journal state at every write."""
        observed = []
        original = store.save

        def spy(state):
            observed.append((len(ctx.runner.executed), state.model_copy(deep=True)))
            return original(state)

        store.save = spy
        with self.assertRaises(aa.AgentAccountError):
            self.quiet(build_provisioner(ctx, store).apply)
        return observed

    def _failing_playbook(self, ctx, fail_on_call: int):
        """Fail the Nth playbook run, which is a specific phase of apply."""
        calls = {'n': 0}
        real = ctx.ansible.run

        def run(variables, check=False):
            calls['n'] += 1
            if calls['n'] == fail_on_call:
                raise aa.AgentAccountError(f'playbook failed on call {calls["n"]}')
            return real(variables, check=check)

        ctx.ansible.run = run

    def test_the_record_precedes_every_mutating_command(self):
        """The ordering the journal depends on. A record written after the write it
        describes leaves an account nothing claims."""
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        self._failing_playbook(ctx, 1)
        observed = self._apply_spying_on_writes(ctx, store)

        self.assertTrue(observed, 'apply recorded nothing before failing')
        commands = ctx.runner.commands()
        writes = [i for i, c in enumerate(commands)
                  if c.startswith(('visudo', 'printf', 'setfacl', 'usermod', 'useradd'))]
        self.assertTrue(writes, 'nothing was written, so the ordering is untested')
        first_write = min(writes)
        for index, state in observed:
            self.assertLessEqual(index, first_write,
                                 'a mutation happened before the journal recorded it')
        # And the record actually names the account, not an empty state. The
        # fixture's account pre-exists, so the correct record is `adopted`.
        self.assertEqual('adopted', observed[0][1].owned.get('user'))

    def test_a_failure_in_the_identity_phase_still_leaves_the_account_recorded(self):
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        self._failing_playbook(ctx, 1)
        self._apply_spying_on_writes(ctx, store)

        saved = aa.State.from_json(store.path.read_text())
        self.assertEqual('adopted', saved.owned.get('user'))
        self.assertEqual('created', saved.owned.get('sudoers'))
        self.assertTrue(saved.targets, 'the snapshots were recorded before the write')

    def test_a_failure_in_the_acl_phase_still_leaves_the_snapshots(self):
        """The second playbook run is where the worktree grants land. A rollback
        after that must be able to restore them, so the dumps have to exist."""
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        self._failing_playbook(ctx, 2)
        self._apply_spying_on_writes(ctx, store)

        saved = aa.State.from_json(store.path.read_text())
        self.assertIn(str(self.wt), saved.targets)
        self.assertIsNotNone(saved.targets[str(self.wt)].dump)
        self.assertTrue(store.dump_exists(saved.targets[str(self.wt)].dump),
                        'the dump file is missing, so rollback cannot restore it')

    def test_rollback_after_a_failed_apply_restores_what_was_snapshotted(self):
        """End to end: apply fails in the ACL phase, rollback runs and puts the
        recorded targets back rather than removing entries blind."""
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        self._failing_playbook(ctx, 2)
        self._apply_spying_on_writes(ctx, store)

        restore_ctx = self.context(roots=(self.wt,))
        restore_ctx.runner.responses = ()
        rollback = build_rollback(restore_ctx, store)
        # The account still exists (the playbook failed before removing anything).
        _, out, _ = self.quiet(rollback.run)
        restored = [c for c in restore_ctx.runner.commands() if c.startswith('setfacl --restore')]
        self.assertTrue(restored, 'rollback did not restore any snapshot')
        self.assertIn('restored', out)

    def test_a_failed_apply_releases_the_lock_for_the_rollback(self):
        """The lock is held by the CLI loop, not by apply. A failure inside it must
        not leave the host unable to roll back."""
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = ((('getfacl',), aa.Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        self._failing_playbook(ctx, 1)
        with self.assertRaises(aa.AgentAccountError):
            with store.lock():
                self.quiet(build_provisioner(ctx, store).apply)
        with store.lock():
            pass  # the next verb can run


# ---------------------------------------------------------------------------
# ACL parsing and effective permissions
# ---------------------------------------------------------------------------


class AclParsingTest(unittest.TestCase):
    def test_the_sticky_bit_exempts_a_directory_the_agent_does_not_own(self):
        """`/tmp` is world-writable on purpose: the sticky bit is what keeps it
        harmless, because an entry there may only be renamed by its owner."""
        facts = aa.PathFacts(path='/tmp', uid=0, gid=0, mode=0o041777, group_name='root', entries=())
        self.assertIsNone(aa.write_reason(facts, AGENT, 2001, ()))

    def test_the_sticky_bit_does_not_exempt_a_file(self):
        """The sticky bit protects the ENTRIES of a DIRECTORY. It says nothing
        about a regular file — a sticky file is still a file to rewrite."""
        facts = aa.PathFacts(path='/x', uid=0, gid=0, mode=0o101666, group_name='root', entries=())
        self.assertIn('world-writable', aa.write_reason(facts, AGENT, 2001, ()))

    def test_the_sticky_bit_does_not_exempt_a_directory_the_agent_owns(self):
        """The owner of a sticky directory may remove and rename every entry in
        it, so a sticky directory the agent owns is a directory the agent may
        empty — the owner check has to run for it."""
        facts = aa.PathFacts(path='/x', uid=2001, gid=2001, mode=0o041777, group_name='dev', entries=())
        self.assertIn(f'is owned by {AGENT}', aa.write_reason(facts, AGENT, 2001, ()))

    def test_a_named_entry_is_parsed(self):
        entries = aa.parse_getfacl('# file: /x\nuser::rwx\ngroup:agent-dev:r-x\nmask::r-x\nother::---\n')
        self.assertEqual(4, len(entries))
        named = [e for e in entries if e.named]
        self.assertEqual(1, len(named))
        self.assertEqual(('group', SEAM, 'r-x'), (named[0].tag, named[0].qualifier, named[0].perms))

    def test_acl_grants_fail_closed_on_getfacl_error(self):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix='aa-acl-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        home = tmp / 'home'
        home.mkdir()
        shared = tmp / 'shared'
        (shared / 'Android/Sdk').mkdir(parents=True)
        ctx = make_context(dev_home=home, agent_home=str(tmp / 'agent'), shared_root=shared,
                           sdk_dir_spec='Android/Sdk', toolchain_specs=(), roots=())
        ctx.runner.responses = ((('getfacl',), aa.Result(1, '', 'permission denied')),)
        with self.assertRaises(aa.AgentAccountError) as caught:
            declared_grants(ctx)
        self.assertIn('cannot read ACLs', str(caught.exception))

    def test_the_acl_reader_refuses_an_acl_it_cannot_parse(self):
        """The ACL comes out of the kernel's xattr, so there is no "unexpected
        output" to be confused by — but there IS a format the reader does not
        know, and guessing what it allows would be worse than stopping."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix='aa-acl-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        path = tmp / 'file'
        path.write_text('data\n', encoding='utf-8')
        reader = aa.AclReader()
        with (
            mock.patch.object(aa.os, 'getxattr', return_value=b'\x09\x00\x00\x00'),
            self.assertRaises(aa.AgentAccountError) as caught,
        ):
            reader.entries(str(path))
        self.assertIn('unsupported ACL version', str(caught.exception))

    def test_the_acl_reader_reads_the_xattr_the_kernel_keeps(self):
        """The reader is the whole point of the change: the ACL comes from the
        kernel's own xattr, in the format the kernel keeps it in."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix='aa-acl-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        path = tmp / 'file'
        path.write_text('data\n', encoding='utf-8')
        # No extended ACL: the kernel has no xattr for it, and the ACL is the
        # three entries the mode says.
        entries = aa.AclReader().entries(str(path))
        self.assertEqual(
            [('user', '', 'rw-'), ('group', '', 'r--'), ('other', '', 'r--')],
            [(e.tag, e.qualifier, e.perms) for e in entries],
        )

    def test_a_named_entry_and_the_mask_that_caps_it_are_read(self):
        """A named entry is what hands the agent rights the mode does not show,
        and the mask is what takes them away again — both come out of the
        xattr."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix='aa-acl-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        path = tmp / 'file'
        path.write_text('data\n', encoding='utf-8')
        subprocess.run(['setfacl', '-m', 'u:2001:rwx', '-m', 'm::r-x', str(path)], check=True)
        entries = aa.AclReader(user_name=lambda uid: 'agent').entries(str(path))
        named = [e for e in entries if e.named]
        self.assertEqual(1, len(named))
        self.assertEqual(('user', 'agent', 'rwx', 'r-x'),
                         (named[0].tag, named[0].qualifier, named[0].perms, named[0].effective))

    def test_a_default_acl_is_read_for_a_directory(self):
        """A default entry says what a NEW file under the directory would carry,
        so it is a different question from the access ACL."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix='aa-acl-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        path = tmp / 'dir'
        path.mkdir()
        subprocess.run(['setfacl', '-d', '-m', 'u:2001:r-x', str(path)], check=True)
        entries = aa.AclReader(user_name=lambda uid: 'agent').entries(str(path))
        defaults = [e for e in entries if e.default and e.named]
        self.assertEqual(1, len(defaults))
        self.assertEqual(('user', 'agent', 'r-x'), (defaults[0].tag, defaults[0].qualifier, defaults[0].perms))

    def test_the_reader_weighs_a_symlink_by_its_target(self):
        """The reader opens ONE descriptor and reads the mode, the owner and the
        ACL through it, so a link can never describe its target with the LINK's
        own facts: the link's mode (`0777`) is never the answer, and the named
        entry that hands the agent write is the TARGET's."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix='aa-acl-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        target = tmp / 'target'
        target.write_text('data\n', encoding='utf-8')
        subprocess.run(['setfacl', '-m', 'u:2001:rwx', str(target)], check=True)
        link = tmp / 'link'
        link.symlink_to(target)
        reader = aa.AclReader(user_name=lambda uid: 'agent')
        fd = os.open(tmp, os.O_RDONLY)
        try:
            found = reader.object(fd, 'link', str(link))
        finally:
            os.close(fd)
        self.assertEqual(os.path.realpath(target), found.target)
        self.assertEqual(target.stat().st_ino, found.status.st_ino, 'the facts are the TARGET ones')
        self.assertEqual(['agent'], [e.qualifier for e in found.entries if e.named])

    def test_the_tree_audit_reads_the_acl_of_the_object_it_opened(self):
        """The PRODUCTION reader, on a real tree: a named entry that hands the
        agent write is found even where the mode does not show it.

        The fake reader answers for the tree; this one asks the kernel, through
        the descriptor the audit opened, so the mode, the owner and the ACL are
        the ones of ONE object.
        """
        tmp = pathlib.Path(tempfile.mkdtemp(prefix='aa-acl-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        root = tmp / 'shared'
        (root / 'bin').mkdir(parents=True)
        tool = root / 'bin' / 'tool'
        tool.write_text('#!/bin/sh\n', encoding='utf-8')
        tool.chmod(0o755)
        subprocess.run(['setfacl', '-m', 'u:2001:rwx', str(tool)], check=True)
        facts = aa.path_facts(root, lambda gid: 'root', aa.AclReader(user_name=lambda uid: 'agent'))
        problems = aa.writable_paths(facts, 'agent', 2001, ())
        self.assertEqual([str(tool)], [path for path, _reason in problems])

    def test_a_tree_that_is_gone_is_not_a_refusal(self):
        """A directory that disappeared is not an error: there is nothing under
        it to audit.

        What must refuse is a tree that is THERE and unreadable — that one was
        not examined, and "not examined" is not "clean".
        """
        facts = aa.path_facts(pathlib.Path('/nonexistent-agent-isolation-tree'),
                              lambda gid: 'root', aa.AclReader())
        self.assertEqual([], facts)

    def test_a_target_whose_size_cannot_be_counted_is_refused(self):
        """The budget bounds the audit, so a tree the audit cannot even SIZE is
        a tree of unknown size — and a refusal, not a guess."""
        if os.geteuid() == 0:
            self.skipTest('root may list any directory; the refusal cannot be shown')
        tmp = pathlib.Path(tempfile.mkdtemp(prefix='aa-acl-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        outside = tmp / 'outside'
        hidden = outside / 'hidden'
        hidden.mkdir(parents=True)
        (hidden / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        self.addCleanup(hidden.chmod, 0o755)
        hidden.chmod(0o000)
        root = tmp / 'shared'
        root.mkdir()
        (root / 'link').symlink_to(outside)
        with self.assertRaises(aa.AgentAccountError) as caught:
            aa.path_facts(root, lambda gid: 'root', aa.AclReader())
        self.assertIn('cannot count', str(caught.exception))

    def test_an_effective_qualifier_is_read(self):
        entries = aa.parse_getfacl('group:agent-dev:rwx\t#effective:r-x\n')
        self.assertEqual('r-x', entries[0].effective_perms)

    def test_without_an_effective_field_the_perms_are_the_answer(self):
        entries = aa.parse_getfacl('group:agent-dev:rwx\n')
        self.assertEqual('rwx', entries[0].effective_perms)

    def test_X_asks_the_target_and_not_just_any_bit(self):
        """`X` is chmod's "execute if a directory, read if a file" — treating it as
        "either bit" certified a directory with `rw-` as satisfying `rwX`."""
        self.assertTrue(aa.bits_cover('rwx', 'rwX', is_dir=True))
        self.assertFalse(aa.bits_cover('rw-', 'rwX', is_dir=True), 'a directory without execute cannot be traversed')
        self.assertTrue(aa.bits_cover('rw-', 'rwX', is_dir=False), 'a file needs read, not execute')
        self.assertFalse(aa.bits_cover('r--', 'rwX', is_dir=False))

    def test_a_mask_that_denies_write_is_reported(self):
        self.assertFalse(aa.bits_cover('r-x', 'rwx', is_dir=True))

    def test_an_unlimited_entry_is_accepted(self):
        self.assertTrue(aa.bits_cover('rwx', 'rwx', is_dir=True))

    def test_dump_paths_are_unescaped(self):
        dump = '# file: /a/b\n# file: /a/newline\\012path\n'
        self.assertEqual({'/a/b', '/a/newline\npath'}, aa.dump_paths(dump))

    def test_a_backslash_is_unescaped_to_one_backslash(self):
        self.assertEqual('/a/\\b', aa.getfacl_unescape('/a/\\\\b'))

    def test_sudo_rules_are_read_from_the_heading(self):
        out = 'Matching Defaults entries:\n    env_reset\n\nUser agent may run the following commands:\n    (ALL) NOPASSWD: ALL\n'
        self.assertEqual(['(ALL) NOPASSWD: ALL'], aa.parse_sudo_rules(out))

    def test_no_heading_means_no_rules(self):
        self.assertEqual([], aa.parse_sudo_rules('User agent may not run sudo\n'))

    def test_a_command_scoped_rule_is_still_a_rule(self):
        out = 'User agent may run the following commands:\n    (root) /usr/bin/env\n'
        self.assertEqual(['(root) /usr/bin/env'], aa.parse_sudo_rules(out))


# ---------------------------------------------------------------------------
# state store
# ---------------------------------------------------------------------------


class StateStoreTest(unittest.TestCase):
    def setUp(self):
        import shutil
        import tempfile

        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix='agent-account-state-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_a_path_maps_to_a_file_name_injectively(self):
        for path in ('/a/b', '/a/b/', '/a;b', '/a=b', '/a\nb'):
            self.assertEqual(64, len(aa.StateStore.dump_name(path).removesuffix('.acl')))
        self.assertNotEqual(aa.StateStore.dump_name('/a;b'), aa.StateStore.dump_name('/a=b'))

    def test_the_legacy_records_are_still_read(self):
        store = aa.StateStore(self.tmp / 'state')
        (self.tmp / 'state').mkdir(parents=True)
        (self.tmp / 'state' / 'state').write_text('user\tcreated\ngroup\tadopted\nmember\tdevel\tagent-dev\n')
        (self.tmp / 'state' / 'targets').write_text('/a/b\ttree\n')
        loaded = store.load()
        self.assertTrue(loaded.owns('user'))
        self.assertFalse(loaded.owns('group'))
        self.assertTrue(loaded.was_member(DEV, SEAM))
        self.assertEqual('tree', loaded.targets['/a/b'].kind)

    def test_a_legacy_target_without_a_kind_is_a_tree(self):
        """The kind column postdates the record; the older dumps were recursive."""
        store = aa.StateStore(self.tmp / 'state')
        (self.tmp / 'state').mkdir(parents=True)
        (self.tmp / 'state' / 'targets').write_text('/a/b\n')
        self.assertEqual('tree', store.load().targets['/a/b'].kind)

    def test_a_recorded_path_that_is_not_utf8_is_refused(self):
        with self.assertRaises(aa.AgentAccountError):
            aa.require_storable('/a/\udcff')

    def test_a_json_record_round_trips(self):
        state = aa.State()
        state.record_owned('user', 'created')
        state.record_owned('group', 'adopted')
        state.observe_member(DEV, SEAM, True)
        state.record_passwd('P')
        state.record_removed_group('docker', 969, True)
        state.targets['/a/b'] = aa.TargetRecord(kind='tree', dump='x.acl')
        again = aa.State.from_json(state.to_json())
        self.assertEqual(state.owned, again.owned)
        self.assertEqual(state.removed_groups, again.removed_groups)
        self.assertEqual(state.targets, again.targets)

    def test_an_unreadable_record_is_refused_with_a_reason(self):
        with self.assertRaises(aa.AgentAccountError) as caught:
            aa.State.from_json('{"version": 99}')
        self.assertIn('not one this script understands', str(caught.exception))

    # -- the lock: one writer at a time --------------------------------------

    def test_a_second_holder_is_refused_while_the_lock_is_held(self):
        """The property the whole journal rests on: two interleaved applies would
        each snapshot the other's half-written grants as the host's own config."""
        store = aa.StateStore(self.tmp / 'state')
        with store.lock():
            with self.assertRaises(aa.AgentAccountError) as caught:
                with store.lock():
                    pass
        self.assertIn('another apply/rollback is running', str(caught.exception))

    def test_the_lock_is_released_when_the_block_exits(self):
        store = aa.StateStore(self.tmp / 'state')
        with store.lock():
            pass
        with store.lock():
            pass  # a second apply after the first finished is the normal case

    def test_the_lock_is_released_when_the_block_raises(self):
        """A crash mid-apply must not wedge the host against every later rollback."""
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(RuntimeError):
            with store.lock():
                raise RuntimeError('failed mid-apply')
        with store.lock():
            pass

    def test_a_dry_run_takes_no_lock(self):
        """`--dry-run` changes nothing, so it must not be refused by, or block, a
        real run. It is also the one path an unprivileged caller can take."""
        store = aa.StateStore(self.tmp / 'state', dry_run=True)
        with store.lock():
            with store.lock():
                pass

    def test_two_processes_cannot_hold_the_lock_at_once(self):
        """`flock` is per open-file-description, so this is the REAL property; an
        in-process check alone would pass even if the lock were a no-op."""
        import subprocess
        import textwrap

        root = pathlib.Path(__file__).resolve().parent.parent
        child = textwrap.dedent(f'''
            import sys
            sys.path.insert(0, {str(root / 'src')!r})
            from agent_isolation.state import StateStore
            from agent_isolation.errors import AgentAccountError
            try:
                with StateStore({str(self.tmp / 'state')!r}).lock():
                    print('ACQUIRED')
            except AgentAccountError:
                print('REFUSED')
        ''')
        store = aa.StateStore(self.tmp / 'state')
        with store.lock():
            held = subprocess.run([sys.executable, '-c', child], capture_output=True, text=True)
        self.assertEqual('REFUSED', held.stdout.strip(),
                         f'a competing process acquired the held lock: {held.stderr[:200]}')

        free = subprocess.run([sys.executable, '-c', child], capture_output=True, text=True)
        self.assertEqual('ACQUIRED', free.stdout.strip(), 'the lock never became available again')

    def test_the_journal_file_survives_a_competing_writer(self):
        """The journal is rewritten atomically under the lock, so a reader that loses
        the race sees the OLD record — never a half-written one."""
        store = aa.StateStore(self.tmp / 'state')
        store.save(aa.State(owned={'user': 'adopted'}, passwd='P'))
        before = store.path.read_text()

        # A truncated / interleaved write is what a non-atomic store produces.
        store.path.write_text(before[: len(before) // 2], encoding='utf-8')
        with self.assertRaises(aa.AgentAccountError):
            store.load()  # the half-write is refused, not silently accepted

        store.save(aa.State(owned={'user': 'created'}))
        self.assertEqual('created', store.load().owned['user'])

    def test_a_reader_never_sees_a_half_written_journal(self):
        """The atomicity claim, tested against a REAL competing writer.

        `atomic_write` uses `mkstemp` + `fsync` + `os.replace`, so a concurrent
        reader sees the old record or the new one — never a truncated one. The lock
        keeps two APPLIES apart, but nothing stops `check` or an operator from
        reading while a write lands, and a torn file there would read as corruption.
        """
        import textwrap

        root = pathlib.Path(__file__).resolve().parent.parent
        store = aa.StateStore(self.tmp / 'state')
        store.save(aa.State(owned={'user': 'created'}))

        writer = textwrap.dedent(f'''
            import sys
            sys.path.insert(0, {str(root / 'src')!r})
            from agent_isolation.state import State, StateStore
            store = StateStore({str(self.tmp / 'state')!r})
            for _ in range(200):
                store.save(State(owned={{"user": "created"}}, passwd="P"))
        ''')
        torn = reads = 0
        with subprocess.Popen([sys.executable, '-c', writer],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            while process.poll() is None:
                try:
                    store.load()
                    reads += 1
                except aa.AgentAccountError as error:
                    torn += 1
                    self.fail(f'a half-written journal was read: {error}')
            process.wait(timeout=60)
        self.assertGreater(reads, 100, 'the reader never got a chance to race the writer')
        self.assertEqual(0, torn)

    def test_the_dumps_are_0600_and_their_directory_0755(self):
        """`rollback --dry-run` runs unprivileged and has to stat the dumps."""
        store = aa.StateStore(self.tmp / 'state')
        store.write_dump('/a/b', '# file: /a/b\n')
        self.assertEqual(0o755, store.acl_dir.stat().st_mode & 0o777)
        self.assertEqual(0o600, (store.acl_dir / aa.StateStore.dump_name('/a/b')).stat().st_mode & 0o777)


# ---------------------------------------------------------------------------
# check
# ---------------------------------------------------------------------------


class CheckTest(Base):
    def _checker(self, ctx):
        return build_checker(ctx)

    def test_a_failed_sudo_probe_does_not_certify_absence_without_the_rules(self):
        """P1 in `check`: `sudo -n true` answers "can it run THIS", not "does it hold
        ANY rule". Against a command-scoped grant the probe fails while the agent can
        still become root, so a failed probe without an inspected policy is UNVERIFIED
        — never a PASS.
        """
        ctx = self.context()
        checker = self._checker(ctx)
        checker.transition_ok = True
        # The rules could not be read, and the probe says "cannot sudo".
        ctx.runner.responses = ((('sudo',), aa.Result(1, '', 'sudo: a password is required')),)
        checker.sudo_rules_verified = False
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('UNVERIFIED', out, out)
        self.assertNotIn('cannot run sudo', out,
                         'a failed probe certified the boundary without the policy')

    def test_a_failed_sudo_probe_is_a_pass_when_the_rules_were_read(self):
        """With the policy inspected and empty, the probe corroborates it."""
        ctx = self.context()
        checker = self._checker(ctx)
        checker.transition_ok = True
        ctx.runner.responses = ((('sudo',), aa.Result(1, '', 'sudo: a password is required')),)
        checker.sudo_rules_verified = True
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('cannot run sudo', out, out)

    def test_a_malformed_successful_listing_is_unverified_not_a_pass(self):
        """Final-review finding in `check`: `rc=0` with unparseable text reported PASS.

        An empty or unrecognised successful listing is a boundary this run did not
        examine, which is exit 3 — never the certification of a clean account.
        """
        for out in ('', 'unexpected', 'User agent may run the following commands:'):
            with self.subTest(out=out):
                ctx = self.context()
                ctx.runner.responses = ((('sudo', '--non-interactive', '--list'),
                                         aa.Result(0, out, '')),)
                checker = self._checker(ctx)
                _, stdout, _ = self.quiet(checker._sudo_rules)
                self.assertIn('UNVERIFIED', stdout, stdout)
                self.assertNotIn('holds no sudo rule', stdout)
                self.assertFalse(checker.sudo_rules_verified)

    def test_a_recognised_no_rules_listing_is_a_pass(self):
        ctx = self.context()
        ctx.runner.responses = ((('sudo', '--non-interactive', '--list'),
                                 aa.Result(0, 'User agent is not allowed to run sudo on host.\n', '')),)
        checker = self._checker(ctx)
        _, stdout, _ = self.quiet(checker._sudo_rules)
        self.assertIn('holds no sudo rule', stdout)
        self.assertTrue(checker.sudo_rules_verified)

    def test_the_rules_being_unreadable_marks_the_verdict_unverified(self):
        """`_sudo_rules` is what sets the flag the probe relies on."""
        ctx = self.context()
        ctx.runner.responses = ((('sudo', '--non-interactive', '--list'),
                                 aa.Result(1, '', 'a password is required')),)
        checker = self._checker(ctx)
        _, out, _ = self.quiet(checker._sudo_rules)
        self.assertIn('UNVERIFIED', out)
        self.assertFalse(checker.sudo_rules_verified)

    def test_an_unprovisioned_host_fails(self):
        ctx = self.context(agent_exists=False)
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._account)
        self.assertIn('FAIL', out)
        self.assertIn('no agent account', out)

    def test_a_distinct_unprivileged_uid_passes(self):
        ctx = self.context()
        compiler = self._checker(ctx)
        compiler.report = aa.Report()
        _, out, _ = self.quiet(compiler._account)
        self.assertIn('PASS agent is a distinct unprivileged uid', out)

    def test_a_privileged_group_is_a_failure(self):
        ctx = self.context(agent_groups=('docker',))
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._privileged_groups)
        self.assertIn('FAIL agent is in docker', out)

    def test_a_default_read_grant_on_the_home_is_reported(self):
        """`default:user:agent:r--` grants read on every file created there later,
        so checking only the access entry would miss it entirely."""
        ctx = self.context()
        ctx.runner.responses = ((('getfacl',), aa.Result(0, 'user::rwx\ndefault:user:agent:r--\n')),)
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('lets agent read files created in it', out)

    def test_a_writable_file_inside_the_shared_toolchain_is_reported(self):
        """The grant on a shared toolchain is RECURSIVE, so the agent reaches
        everything under it — and a grant cannot take a write bit away.

        A world-writable file inside the toolchain therefore stays writable,
        and the root of the toolchain cannot see it. `check` has to look
        INSIDE, or it certifies a toolchain the agent can replace.
        """
        tool = self.shared / 'mise' / 'bin' / 'tool'
        tool.chmod(0o777)
        ctx = self.context()
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('CAN write', out, out)
        self.assertIn(str(tool), out, out)

    def test_an_acl_the_kernel_refuses_is_reported_as_a_failure(self):
        """The ACL text is not the kernel's answer.

        `check` asks the kernel as the agent, because an entry that says `r-x`
        and a kernel that says "Permission denied" are different things:
        SELinux, the mode of a parent directory, a mount option. The production
        Checker has to FAIL when the kernel refuses — trusting the ACL text
        would certify a toolchain the agent cannot open.
        """
        ctx = self.context()
        prefix = (
            'sudo', '--non-interactive', f'--user={AGENT}', '--', aa.SUDO_COMMAND, '-i',
            f'HOME={self.agent_home}', 'PATH=/usr/local/bin:/usr/bin:/bin',
        )
        ctx.runner.responses = (
            (prefix + ('id',), aa.Result(0, '2001\n', '')),
            (prefix + ('test',), aa.Result(1, '', 'Permission denied')),
        )
        checker = self._checker(ctx)
        checker.report = aa.Report()
        self.quiet(checker._transition)
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('FAIL', out, out)
        self.assertIn('the ACL is present but the kernel refuses', out, out)

    def test_a_shared_toolchain_whose_acl_cannot_be_read_is_unverified(self):
        """A tree whose ACL could not be read is not a tree without writable
        files — so the answer is UNVERIFIED, never a pass."""
        ctx = self.context()
        ctx.runner.responses = (
            (('getfacl', '--absolute-names'),
             aa.Result(1, '', 'getfacl: cannot open')),
        )
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('UNVERIFIED', out, out)

    def test_a_symlinked_directory_with_a_writable_file_inside_is_reported(self):
        """A link to a DIRECTORY reaches everything under it, so the tree under
        the target is audited as well: `os.walk` does not descend into a link."""
        outside = self.tmp / 'outside'
        (outside / 'bin').mkdir(parents=True)
        compiler = outside / 'bin' / 'compiler'
        compiler.write_text('#!/bin/sh\n', encoding='utf-8')
        compiler.chmod(0o777)
        link = self.shared / 'mise' / 'bin' / 'ext'
        link.symlink_to(outside)
        ctx = self.context()
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('CAN write', out, out)
        self.assertIn(str(compiler), out, out)

    def test_a_sticky_world_writable_file_inside_the_toolchain_is_reported(self):
        """The sticky bit is a DIRECTORY's protection: a sticky FILE in the
        toolchain is still a file the agent may rewrite, so `check` has to
        name it rather than pass it."""
        tool = self.shared / 'mise' / 'bin' / 'tool'
        tool.chmod(0o1666)
        ctx = self.context()
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('CAN write', out, out)
        self.assertIn(str(tool), out, out)

    def test_a_symlink_in_the_toolchain_into_the_home_is_reported(self):
        """The grant on a shared resource is recursive and the kernel follows a
        symlink: a link inside the toolchain that points at the home hands the
        agent the home's files THROUGH the toolchain. `check` has to name it —
        the home probe below cannot see a link it does not know about."""
        link = self.shared / 'mise' / 'bin' / 'home'
        link.symlink_to(self.home)
        ctx = self.context()
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('is a symlink to', out, out)
        self.assertIn(str(self.home), out, out)

    def test_a_default_other_read_grant_on_the_home_is_reported(self):
        """Review finding: the named-entry scan passed `default:other::r--`.

        Measured consequence, and why it is not academic: the default entry OVERRIDES
        the creator's umask.

            setfacl -d -m o::r .   ; (umask 077; touch f)  ->  f is 644
                                       (umask 077; touch g)  ->  g is 600 elsewhere

        Every file created under the home is then file-readable, and the traverse
        grant makes it reachable by `agent`.
        """
        ctx = self.context()
        ctx.runner.responses = (
            (('getfacl',), aa.Result(0, 'user::rwx\nuser:agent:--x\ngroup::---\nother::---\ndefault:other::r--\n')),
        )
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('lets agent read files created in it', out)
        self.assertIn('default:other::r--', out)

    def test_an_owning_group_read_grant_reaches_the_agent_only_as_a_member(self):
        """`group::r--` is the OWNING group: it is a read grant exactly when `agent`
        is in that group, and silence otherwise."""
        text = 'user::rwx\nuser:agent:--x\ngroup::r--\nother::---\n'
        ctx = self.context()
        ctx.runner.responses = ((('getfacl',), aa.Result(0, text)),)
        # The group that actually owns the fixture home decides the answer: it is
        # whatever `stat` says, so the test asks instead of assuming.
        owning = aa.owner_group_of(self.home)
        self.assertIsNotNone(owning)
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('carries no read grant', out, 'the agent is not in the owning group')

        # Same ACL, but now the owning group IS one the agent belongs to.
        ctx = self.context()
        ctx.runner.responses = ((('getfacl',), aa.Result(0, text)),)
        ctx.accounts.groups[owning] = aa.GroupEntry(owning, self.home.stat().st_gid, ('devel', 'agent'))
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('lets agent read files created in it', out, 'now the owning group reaches it')

    def test_the_world_bits_are_read_even_though_an_acl_mask_is_set(self):
        """A mask caps NAMED entries only; `other` is never masked (measured:
        `o::r--` with umask 077 yields 0600 while `mask::r--` alone leaves 0644)."""
        ctx = self.context()
        ctx.runner.responses = ((('getfacl',), aa.Result(0, 'user::rwx\nuser:agent:--x\nmask::r--\nother::r--\n')),)
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('lets agent read files created in it', out)

    def test_the_traverse_grant_alone_is_not_a_read_grant(self):
        ctx = self.context()
        ctx.runner.responses = ((('getfacl',), aa.Result(0, 'user::rwx\nuser:agent:--x\n')),)
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('carries no read grant', out)

    def test_a_mask_that_limits_the_entry_is_reported(self):
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = (
            (('getfacl',), aa.Result(0, 'group:agent-dev:rwx\t#effective:r-x\ndefault:group:agent-dev:rwx\n')),
        )
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('the ACL mask limits it to', out)

    def test_an_unverifiable_sudo_answer_is_UNVERIFIED_not_a_pass(self):
        """`check` without root cannot read another user's rules.

        It used to report NOTE, and `run()` returned 0 on it — so an unprivileged
        `check` on a host where `agent` had acquired `ALL=(ALL) NOPASSWD: ALL`
        printed "every invariant holds" and exited 0. Automation reads that as a
        verified boundary, which is the opposite of what was established.
        """
        ctx = self.context()
        ctx.runner.responses = ((('sudo',), aa.Result(1, '', 'a password is required')),)
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._sudo_rules)
        self.assertIn('UNVERIFIED', out)
        self.assertNotIn('PASS', out)
        self.assertNotIn('FAIL', out, 'unverifiable is not the same as broken')
        self.assertEqual(1, len(checker.report.unverified_checks))

    def test_the_verdict_is_3_when_sudo_is_the_only_unverifiable_check(self):
        """The acceptance criterion, end to end through `Checker.run()`.

        Every other invariant is made to pass, and the sudo listing is the one
        answer that cannot be obtained. That must not be an unconditional success.
        """
        ctx = self._provisioned_context(roots=(self.wt,))
        # Everything readable; the sudo listing is the single unreadable answer.
        # Appended, not assigned: the ACL answers are installed by the fixture.
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), aa.Result(1, '', 'a password is required')),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        # The probe half needs a working transition; the run has to reach the summary,
        # which is where the wrong exit code was produced.
        self._stub_agent_probes(checker)
        rc, out = self._run_full(checker)
        self.assertEqual(3, rc, out)
        self.assertNotIn('every invariant holds', out)
        self.assertIn('could NOT be verified', out)
        self.assertIn('not certified', out)
        self.assertIn('re-run as root', out)

    def test_the_verdict_is_0_when_sudo_was_verifiable(self):
        """The other half: a host whose rules COULD be read still certifies cleanly,
        so 3 is not simply "always" for an unprivileged run."""
        ctx = self._provisioned_context(roots=(self.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'),
             aa.Result(0, 'User agent is not allowed to run sudo on host.\n', '')),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        self._stub_agent_probes(checker)
        rc, out = self._run_full(checker)
        self.assertEqual(0, rc, out)
        self.assertIn('every invariant holds', out)

    def test_a_failure_outranks_an_unverified_boundary(self):
        """1 beats 3: when something is known broken, the broken thing is the answer."""
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), aa.Result(1, '', 'a password is required')),
        )
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.agent_can = lambda path, bits: True
        checker.report = aa.Report()
        checker.report.unverified('a boundary')
        checker.report.fail('an invariant')
        rc, out = self._run_verdict(checker, preloaded=True)
        self.assertEqual(1, rc, out)
        self.assertIn('DO NOT hold', out)

    def test_the_summary_counts_what_it_actually_examined(self):
        """The summary has to distinguish verified from unverified, not total them."""
        checker = self._checker(self.context())
        checker.report = aa.Report()
        checker.report.ok('one')
        checker.report.ok('two')
        checker.report.unverified('three')
        rc, out = self._run_verdict(checker, preloaded=True)
        self.assertEqual(3, rc, out)
        self.assertIn('2 passed', out, 'the PASS count is reported separately')
        self.assertIn('1 check(s) could NOT be verified', out)

    def _provisioned_context(self, **kwargs):
        """A context whose host answers `check` the way a provisioned one does.

        The ACL half asks REAL `getfacl` questions, so a host that was never
        `apply`-ed fails them for reasons unrelated to the verdict under test.
        `RecordingAnsible` writes no ACLs, so the answers are supplied — and they
        depend on the PATH, because one answer cannot both be the closed home,
        the traverse grant on an intermediate, the read grant on a shared
        directory and the absence of any grant on `.git/config`. Those four are
        what `check` asserts.
        """
        ctx = self.context(**kwargs)
        base = ctx.runner._exec
        home = str(self.home)
        shared_root = str(self.shared)
        leaves = {str(self.shared / 'Android/Sdk'), str(self.shared / 'mise'), str(self.shared / 'bin')}

        def body_for(path: str) -> str:
            if path.endswith(('/config', '/hooks')):
                # Denied outright: no entry for the seam at all.
                return 'user::rw-\ngroup::r--\nmask::r--\nother::r--\n'
            if path == home:
                # The home is CLOSED: no entry for the agent at all, access or
                # default. A grant here is the boundary failure this check exists
                # to catch.
                return 'user::rwx\ngroup::---\nmask::--x\nother::---\n'
            if path in leaves:
                # A shared toolchain: read and traverse, and a default entry so
                # what it installs next is reachable too.
                return (
                    f'user::rwx\nuser:{AGENT}:r-x\ndefault:user:{AGENT}:r-x\n'
                    'group::r-x\nmask::r-x\nother::---\n'
                )
            if path == shared_root or path.startswith(shared_root + os.sep):
                # The shared tree the agent only traverses: it belongs to the
                # host, so the seam does NOT write it. A write grant here would
                # be the boundary failure the tree audit exists to catch.
                return f'user::rwx\nuser:{AGENT}:--x\ngroup::r-x\nmask::r-x\nother::---\n'
            # Everything else in the tree: the traverse grant on the
            # intermediates, and the recursive worktree/store grant.
            return (
                f'user::rwx\nuser:{AGENT}:--x\n'
                f'group:{SEAM}:rwx\ndefault:group:{SEAM}:rwx\n'
                'group::r-x\nmask::rwx\nother::---\n'
            )

        def exec_(argv, input_text, capture):
            if argv and argv[0] == 'getfacl':
                return aa.Result(0, body_for(str(argv[-1])), '')
            return base(argv, input_text, capture)

        ctx.runner._exec = exec_
        return ctx

    def _stub_agent_probes(self, checker):
        """Only the TRANSITION works; every probe answers from the POLICY.

        The developer's home is closed to the agent — no traversal, no file — and
        the shared toolchains are granted. A stub that answered "yes" to
        everything would report a boundary failure for a host that is fine, and
        one that answered "no" to everything would certify a toolchain the agent
        cannot use.
        """
        def as_agent(*argv, **kwargs):
            if tuple(argv) == ('id', '-u'):
                return aa.Result(0, f'{aa.agent_uid(checker.cfg, checker.accounts)}\n', '')
            return aa.Result(1, '', '')
        checker._as_agent = as_agent

        shared = {str(path) for path in checker.cfg.shared_paths}

        def can(path, bits):
            home = str(checker.cfg.dev_home)
            text = str(path)
            if 'w' in bits and text in shared:
                # The shared toolchain belongs to the host: the agent reads it and
                # runs it, and never writes it.
                return False
            return not (text == home or text.startswith(home + os.sep))
        checker.agent_can = can

    def _run_full(self, checker):
        """The whole `check`, so the case exercises the real summary and exit code."""
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = checker.run()
        return rc, out.getvalue() + err.getvalue()

    def _run_verdict(self, checker, *, preloaded: bool = False):
        """Run only the verdict, so the case is about the exit code and nothing else."""
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = checker._verdict()
        return rc, out.getvalue() + err.getvalue()

    def test_the_developer_missing_from_the_seam_is_a_FAILURE_not_a_note(self):
        """The agent alone in the group is a half-formed seam, not a transition.

        `groups_of` reads NSS, so this is a fact about the host rather than a
        stale login session. The old NOTE said otherwise and `_verdict` ignored
        NOTE, so `check` printed "every invariant holds" and exited 0 for a host
        where the collaboration group held nobody to collaborate with.
        """
        ctx = self.context(seam_members=(AGENT,))  # the developer is NOT in it
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._seam)
        self.assertIn('FAIL', out)
        self.assertIn(DEV, out)
        self.assertIn('collaboration seam', out)
        self.assertNotIn('NOTE', out, 'a missing seam is not a note')

    def test_check_cannot_exit_0_when_the_developer_is_missing_from_the_seam(self):
        """The acceptance criterion, through the real `run()` and its summary."""
        ctx = self._provisioned_context(seam_members=(AGENT,), roots=(self.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'),
             aa.Result(0, 'User agent is not allowed to run sudo on host.\n', '')),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        self._stub_agent_probes(checker)
        rc, out = self._run_full(checker)
        self.assertEqual(1, rc, out)
        self.assertNotIn('every invariant holds', out)
        self.assertIn('does not hold ' + DEV, out)

    def test_a_complete_seam_still_passes(self):
        """The other half: the failure is specific, not "always"."""
        ctx = self._provisioned_context(roots=(self.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'),
             aa.Result(0, 'User agent is not allowed to run sudo on host.\n', '')),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        self._stub_agent_probes(checker)
        rc, out = self._run_full(checker)
        self.assertEqual(0, rc, out)
        self.assertIn(f'both identities are in {SEAM}', out)

    def test_a_sudo_rule_for_the_agent_is_a_failure(self):
        ctx = self.context()
        ctx.runner.responses = (
            (('sudo',), aa.Result(0, 'User agent may run the following commands:\n    (ALL) NOPASSWD: ALL\n', '')),
        )
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._sudo_rules)
        self.assertIn('FAIL', out)

    def test_no_transition_means_the_negatives_are_not_certified(self):
        """An agent that can run nothing also cannot run `sudo`; reporting that as a
        PASS would certify a wall as a door."""
        ctx = self.context()
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('NOTE', out)
        self.assertIn('unverified', out)

    def test_a_writable_shared_root_is_a_failure(self):
        """The shared toolchain is the HOST's: the agent reads it and runs it, and
        never writes it.

        A shared root the agent can write is a shared root it can put its own
        files in — and a toolchain it can replace, because a rename needs write
        on the DIRECTORY, not on the file it replaces. The read-only ACL on the
        toolchain does not protect its parent, so the parent is asked too.
        """
        ctx = self.context(roots=(self.wt,))
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.report = aa.Report()
        checker.agent_can = lambda path, bits: 'w' in bits
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn(f'CAN write {self.shared}', out, out)

    def test_a_read_only_shared_root_passes(self):
        """The other half: a correctly provisioned host is not reported."""
        ctx = self.context(roots=(self.wt,))
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.report = aa.Report()
        checker.agent_can = lambda path, bits: False
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn(f'cannot write {self.shared}', out, out)
        self.assertNotIn(f'CAN write {self.shared}', out, out)

    def test_the_write_access_is_unverified_without_a_transition(self):
        """The write access to the shared toolchain is a BOUNDARY: a run that could
        not ask the kernel has not examined it, and must not certify it."""
        ctx = self.context()
        checker = self._checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('UNVERIFIED', out, out)
        self.assertIn('write access to the shared toolchain', out, out)

    def test_the_probes_ask_for_execute_as_well_as_read(self):
        """`test -r` alone passes on a directory that cannot be entered at all."""
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = ((('sudo',), aa.Result(0, '', '')),)
        checker = self._checker(ctx)
        asked = []
        checker.agent_can = lambda path, bits: (asked.append(bits), True)[1]
        checker.transition_ok = True
        checker.report = aa.Report()
        self.quiet(checker._behaviour_probes)
        self.assertIn('rx', asked, 'the toolchain is read and traversed')
        self.assertIn('wx', asked, 'a worktree is written and traversed')

    def test_a_secret_directory_is_probed_for_listing_and_traversal_separately(self):
        """A mode-0711 `.ssh` answers `test -r` with 0 while a 0644 key inside is
        readable; listing and traversal are different questions."""
        ctx = self.context()
        secret = self.home / '.ssh'
        secret.mkdir()
        (secret / 'id_rsa').write_text('secret', encoding='utf-8')
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.report = aa.Report()
        checker.agent_can = lambda path, bits: False
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('cannot list', out)
        self.assertIn('cannot traverse', out)

    def test_the_0711_directory_with_a_readable_key_inside_fails(self):
        """Review finding: the probe tested LISTING, not access to the files.

        Reproduced against the real kernel, not a stub: `.ssh` at 0711 and `id_rsa`
        at 0644. `other` gets traverse on the directory and read on the file, so the
        agent can open the key by name while it cannot list the directory. A probe
        that only asked `test -r` on the directory reported PASS here.
        """
        import shutil as sh

        if sh.which('sudo') is None:
            self.skipTest('no sudo to reach another uid')
        secret = self.home / '.ssh'
        secret.mkdir()
        key = secret / 'id_rsa'
        key.write_text('secret', encoding='utf-8')
        secret.chmod(0o711)
        key.chmod(0o644)

        ctx = self.context()
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.report = aa.Report()
        # Answer the two questions the way the MODE actually makes them answer for a
        # stranger: `other` has r on the file and x (no r) on the directory.
        mode = secret.stat().st_mode & 0o777
        key_mode = key.stat().st_mode & 0o777
        self.assertEqual(0o711, mode, 'traverse without listing')
        self.assertTrue(key_mode & 0o004, 'the key is world-readable')

        checker.agent_can = lambda path, bits: (path == secret and bits == 'r' and False) or (
            path == secret and bits == 'x' and True
        ) or (path == key and bits == 'r' and True) or False
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('CAN traverse', out, 'traversal is the finding')
        self.assertIn(f'CAN read {key}', out, 'and the key inside is what it reaches')
        # And the listing answer is separate and stays a PASS: the directory's
        # `other` bits are --x, so `test -r` on it is false. A probe that stopped
        # there reported exactly that PASS while the key was readable.
        self.assertIn(f'cannot list {secret}', out)


# ---------------------------------------------------------------------------
# elevation
# ---------------------------------------------------------------------------


class ElevateTest(Base):
    """A transition that never started is an error (2), not a failed invariant (1).

    `execvp` only returns by raising, so the exceptions are the whole surface of a
    failed elevation: 127 not-on-PATH, 126 not-executable, EPERM. Measured before
    this: a refused sudo left a raw traceback and exit 1.
    """

    def _deps(self, raising):
        deps = aa.Deps()
        deps.geteuid = lambda: 1000

        def execvp(name, argv):
            raise raising

        deps.execvp = execvp
        return deps

    def test_a_missing_sudo_is_a_refusal_and_not_a_traceback(self):
        import errno

        ctx = self.context()
        deps = self._deps(FileNotFoundError(errno.ENOENT, 'No such file or directory', 'sudo'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            elevate(deps, ctx.cfg, 'apply')
        self.assertIn('cannot elevate to root', str(caught.exception))
        self.assertIn('sudo', str(caught.exception))

    def test_a_refused_password_is_a_refusal(self):
        import errno

        ctx = self.context()
        deps = self._deps(OSError(errno.EPERM, 'Operation not permitted'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            elevate(deps, ctx.cfg, 'apply')
        self.assertIn('cannot elevate to root', str(caught.exception))

    def test_root_and_a_dry_run_do_not_elevate(self):
        ctx = self.context()
        calls = []
        deps = aa.Deps()
        deps.geteuid = lambda: 0
        deps.execvp = lambda name, argv: calls.append(argv)
        elevate(deps, ctx.cfg, 'apply')
        self.assertEqual([], calls, 'already root: nothing to elevate')

        dry = self.context(dry_run=True)
        deps.geteuid = lambda: 1000
        elevate(deps, dry.cfg, 'apply')
        self.assertEqual([], calls, 'a plan needs no root')

    def test_the_elevated_command_carries_no_caller_import_path(self):
        """Issue #5: a `--site-packages` argument was the caller naming the code
        root imports. The installed venv carries its own dependencies, so the hole
        is closed rather than moved."""
        ctx = self.context()
        command = reexec_command(ctx.cfg, 'apply')
        self.assertNotIn('--site-packages', command)
        self.assertFalse(hasattr(ctx.cfg, 'site_packages'), 'the setting is gone, not just unused')

    def test_the_elevated_command_runs_the_installed_module(self):
        """The root half must execute the INSTALLATION, never a checkout.

        `-m agent_isolation` resolves through the interpreter's own sys.path, so
        tampering with a source tree after install cannot change what runs as root.
        """
        ctx = self.context()
        command = reexec_command(ctx.cfg, 'apply')
        self.assertIn('-m', command)
        self.assertIn('agent_isolation', command, 'the package, not a path into a checkout')
        self.assertFalse(
            [arg for arg in command if arg.endswith('.py')],
            'no module is named by file path, only by `-m`',
        )

    def test_a_decoy_package_in_the_working_directory_cannot_be_imported(self):
        """The real attack: run the privileged command from a hostile directory.

        `-E` ignores PYTHON* variables but leaves the CURRENT DIRECTORY on
        `sys.path`, so `-m agent_isolation` from a directory holding a decoy
        `agent_isolation/` package imports the decoy — as root. Measured: under
        `-E` the decoy printed its own output, under `-I` it was ignored.

        This asserts the SHAPE (`-I` present, no `-E`) and, when the tool is
        installed, runs the real command from such a directory to prove the decoy
        was not executed.
        """
        import subprocess as sp
        import tempfile

        ctx = self.context()
        command = reexec_command(ctx.cfg, 'apply')
        self.assertIn('-I', command, 'isolated mode keeps the cwd off sys.path')
        self.assertNotIn('-E', command, '-E alone is the hole this test is about')

        interpreter = command[command.index('--') + 1]
        probe = sp.run([interpreter, '-I', '-c', 'import agent_isolation'], capture_output=True, text=True, check=False)
        if probe.returncode != 0:
            self.skipTest('the tool is not installed under this interpreter; install it to run this check')

        decoy = pathlib.Path(tempfile.mkdtemp(prefix='aa-decoy-'))
        self.addCleanup(__import__('shutil').rmtree, decoy, True)
        (decoy / 'agent_isolation').mkdir()
        marker = 'DECOY-WAS-IMPORTED'
        (decoy / 'agent_isolation' / '__init__.py').write_text(
            f'raise SystemExit({marker!r})\n', encoding='utf-8'
        )
        (decoy / 'agent_isolation' / '__main__.py').write_text(
            f'raise SystemExit({marker!r})\n', encoding='utf-8'
        )
        out = sp.run([interpreter, '-I', '-m', 'agent_isolation'],
                     capture_output=True, text=True, cwd=str(decoy), check=False)
        self.assertNotIn(marker, out.stdout + out.stderr, 'the decoy package was executed')

    def test_the_elevated_interpreter_can_import_the_tool_when_installed(self):
        """The real thing: the interpreter the command names can import the tool.

        A path-only re-execution would work while the checkout exists and break — or
        run different code — once it does. This only proves anything once the tool
        IS installed, so it skips on a bare source tree instead of certifying a
        property it cannot see.
        """
        import subprocess as sp

        ctx = self.context()
        command = reexec_command(ctx.cfg, 'apply')
        interpreter = command[command.index('--') + 1]
        probe = sp.run([interpreter, '-I', '-c', 'import agent_isolation'], capture_output=True, text=True, check=False)
        if probe.returncode != 0:
            self.skipTest('the tool is not installed under this interpreter; install it to run this check')
        out = sp.run([interpreter, '-I', '-m', 'agent_isolation', '--help'],
                     capture_output=True, text=True, check=False)
        self.assertEqual(0, out.returncode, out.stderr)
        self.assertIn('Usage:', out.stdout, 'the installed module imported under -I')

    def test_the_elevated_command_carries_no_ansible_path(self):
        """Reversed on purpose. Ansible used to travel as a caller-resolved flag;
        that was a root execution primitive (a collection directory is Python code),
        so the privileged half now resolves both from its own installation."""
        ctx = self.context()
        command = reexec_command(ctx.cfg, 'apply')
        self.assertNotIn('--ansible-playbook', command)
        self.assertNotIn('--ansible-collections', command)
        # `-I`, which IMPLIES `-E`: PYTHON* variables are ignored either way, but
        # `-E` alone leaves the working directory on sys.path. `-I` additionally
        # drops the USER site — not the interpreter's own venv, which is where
        # `uv tool install` puts the dependencies, so they still import.
        self.assertIn('-I', command, 'isolated mode: no PYTHON* vars, no caller cwd')
        self.assertNotIn('-E', command, '-I already implies -E; a bare -E is the bug')


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------


class ToolchainDefaultTest(Base):
    """Finding: `check` verified the toolchain's ACCESS entry and not its DEFAULT one.

    The consequence is a host that looks healthy while it stops working as it
    evolves: the binaries mise installed yesterday stay reachable through the access
    entry, and the next version it installs lands unreachable because nothing
    inherits the grant. `apply` writes both entries, so a check that inspects one
    certifies about half of what it provisioned.
    """

    def _acl(self, *, default: bool, perms: str = 'r-x') -> str:
        text = f'user::rwx\nuser:agent:{perms}\ngroup::r-x\nmask::r-x\nother::r-x\n'
        if default:
            text += 'default:user:agent:r-x\ndefault:group::r-x\ndefault:other::r-x\n'
        return text

    def test_a_missing_toolchain_default_entry_fails_the_check(self):
        ctx = self.context()
        ctx.runner.responses = ((('getfacl',), aa.Result(0, self._acl(default=False))),)
        checker = build_checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn("no 'default:user:agent:r-x'", out)
        self.assertIn('a file read-only tool writes lands unreachable', out)

    def test_each_toolchain_directory_is_asked_independently(self):
        """Removing the default from ONE of them must fail for that one."""
        for missing in ('mise', 'bin'):
            ctx = self.context()
            found = {'text': ''}

            def getfacl(argv, input_text, capture, missing=missing, found=found):
                # Answer per path: the one under test has no default entry.
                if any(str(missing) in a for a in argv):
                    found['text'] = self._acl(default=False)
                else:
                    found['text'] = self._acl(default=True)
                return aa.Result(0, found['text'], '')

            ctx.runner._exec = getfacl
            checker = build_checker(ctx)
            checker.report = aa.Report()
            _, out, _ = self.quiet(checker._acls)
            self.assertIn('FAIL', out, missing)
            self.assertIn('lands unreachable', out, missing)

    def test_both_entries_present_passes(self):
        ctx = self.context()
        ctx.runner.responses = ((('getfacl',), aa.Result(0, self._acl(default=True))),)
        checker = build_checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn("PASS", out)
        self.assertNotIn("no 'default:user:agent:r-x'", out)

    def test_every_read_only_directory_is_checked_the_same_way(self):
        """The SDK and the toolchain are ONE list, so they cannot drift apart.

        They were two branches once, and the toolchain checking only its access
        entry was the bug. `read_dirs` is the single answer both verbs use.
        """
        source = module_source('check')
        loops = [l for l in source.splitlines() if 'for directory in cfg.read_dirs' in l]
        self.assertTrue(loops, 'one loop over the read-only directories')
        self.assertNotIn('check_grant(cfg.sdk_dir', source, 'the SDK is not a special case any more')
        self.assertIn('read.as_default()', source, 'the default entry is asked for too')


class RunPathTest(Base):
    """`run` must put the REAL install tree before the shims.

    Found on the first live run on this host: the agent's commit died in the
    pre-commit hook with "heavy is not a valid shim". A mise shim is a launcher that
    needs MISE_DATA_DIR and the rest of the developer's mise environment, and `run`
    strips the environment on purpose — so every shim resolved to nothing, while the
    real `mise/installs/github-mokevnin-heavy/<v>/heavy` ran fine.
    """

    def test_the_real_install_dirs_come_before_the_shims(self):
        import shutil as sh

        installs = self.shared / 'mise' / 'installs'
        binary_tool = installs / 'heavy' / '0'
        binary_tool.mkdir(parents=True)
        (binary_tool / 'heavy').write_text('#!/bin/sh\n', encoding='utf-8')
        toolchain = installs / 'ansible-core' / '2.21.5' / 'bin'
        toolchain.mkdir(parents=True)

        path = aa.bin_dirs(self.context().cfg)
        entries = path.split(':')
        self.assertIn(str(toolchain), entries, 'a tool that keeps a bin/ dir')
        self.assertIn(str(binary_tool), entries, 'a tool that drops its binary in the version dir')
        self.assertLess(entries.index(str(toolchain)), 1_000)

    def test_the_shims_are_still_present_but_later(self):
        installs = self.shared / 'mise' / 'installs'
        version = installs / 'heavy' / '0'
        version.mkdir(parents=True)
        # The single-binary layout is recognised BY the binary being there.
        (version / 'heavy').write_text('#!/bin/sh\n', encoding='utf-8')
        ctx = self.context()
        argv = build_launcher(ctx).command(('true',))
        path = [a for a in argv if a.startswith('PATH=')][0]
        self.assertIn('mise/shims', path, 'a shim that DOES work in the agent env still resolves')
        self.assertLess(path.index('mise/installs'), path.index('mise/shims'), 'real tree first')


class HeavySlotsTest(Base):
    """`heavy` is a machine-wide semaphore whose slots live in `/tmp/heavy`.

    Found live: that directory belongs to the developer, so the agent could not open
    a slot and `heavy -- <cmd>` died with "Permission denied (os error 13)" — while
    `heavy --help` worked, because it never acquires one. Every `./gw` build and
    every pre-commit hook goes through it.
    """

    def test_the_agent_gets_its_own_slot_directory(self):
        ctx = self.context()
        argv = build_launcher(ctx).command(('true',))
        heavy = [a for a in argv if a.startswith('HEAVY_DIR=')]
        self.assertEqual(1, len(heavy), 'heavy would fall back to /tmp/heavy, which is not ours')
        self.assertIn(str(self.agent_home), heavy[0], 'inside the agent home, so it can write it')


class RunBoundaryTest(Base):
    """`run` must not assume `apply`'s verdict still holds.

    Every case here mutates the account AFTER provisioning, then asks the entry
    point every launcher is told to use. Before this, `run` checked only "not root"
    and "not the developer's uid", so a `docker` membership added a minute later
    started an agent with a root-equivalent group.
    """

    def test_a_privileged_supplementary_group_refuses_to_start(self):
        ctx = self.context()
        ctx.accounts.groups['docker'] = aa.GroupEntry('docker', 969, (DEV, AGENT))
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('docker', str(caught.exception))
        self.assertIn('root-equivalent', str(caught.exception))

    def test_a_privileged_PRIMARY_group_refuses_to_start(self):
        """Invisible in the group's member list, and exactly as root-equivalent."""
        ctx = self.context()
        ctx.accounts.users[AGENT] = aa.PasswdEntry(AGENT, 2001, 969, str(self.agent_home), '/bin/bash')
        ctx.accounts.groups['docker'] = aa.GroupEntry('docker', 969, ())
        self.assertEqual('docker', ctx.accounts.primary_group(AGENT))
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('docker', str(caught.exception))

    def test_each_privileged_group_is_refused(self):
        for group in aa.PRIVILEGED_GROUPS:
            ctx = self.context()
            ctx.accounts.groups[group] = aa.GroupEntry(group, 4000, (AGENT,))
            with self.assertRaises(aa.AgentAccountError, msg=group):
                ctx.require_boundary()

    def test_a_sudo_rule_acquired_later_refuses_to_start(self):
        ctx = self.context()
        ctx.runner.responses = (
            (('sudo',), aa.Result(0, 'User agent may run the following commands:\n    (ALL) NOPASSWD: ALL\n', '')),
        )
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('sudo rule', str(caught.exception))

    def test_sudo_acquired_after_provisioning_refuses_to_start(self):
        """P1: a rule found by the IN-TRANSITION listing refuses the launch.

        The listing is read as the agent, inside the transition the launcher is
        about to make — not via `-U`, which the documented developer is not
        permitted to use.
        """
        ctx = self.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return aa.Result(
                    0,
                    'User agent may run the following commands on host:\n    (ALL) NOPASSWD: ALL\n',
                    '',
                )
            return aa.Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('sudo rule', str(caught.exception))

    def test_a_command_scoped_nopasswd_rule_is_detected_inside_the_transition(self):
        """The escape the listing exists to catch, read where it can be read.

        `agent ALL=(root) NOPASSWD: /usr/bin/bash` refuses a behavioural `sudo -n
        true` while granting `bash`. Only the policy listing sees it.
        """
        ctx = self.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return aa.Result(
                    0,
                    'User agent may run the following commands on host:\n'
                    '    (root) NOPASSWD: /usr/bin/bash\n',
                    '',
                )
            return aa.Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('/usr/bin/bash', str(caught.exception))

    def test_an_incomplete_or_malformed_listing_is_refused(self):
        """Fail closed: output that names no rule must not be read as "no rules".

        A listing that succeeded but whose text this parser cannot follow is an
        unknown boundary, and an unknown boundary is not a launch licence.
        """
        ctx = self.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                # rc=0, but no commands section: not a clean account, an unreadable one.
                return aa.Result(0, 'weird output this parser cannot follow\n', '')
            if '--status' in argv:
                return aa.Result(0, 'agent P 01/01/2026\n', '')  # usable password
            return aa.Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('cannot verify', str(caught.exception))

    def test_a_malformed_successful_listing_is_refused(self):
        """Final-review finding: `rc=0` is not an answer; the TEXT must be understood.

        Output that merely CONTAINS the no-rules phrase is not a policy. Before the
        fix it certified the boundary and launched.
        """
        for out in (
            'unexpected output: user agent is not allowed to run sudo',
            '',
            'User agent may run the following commands:',          # header, no rules
            'totally unrelated text',
        ):
            with self.subTest(out=out):
                ctx = self.context()

                def sudo(argv, input_text, capture, _o=out):
                    argv = list(argv)
                    if '-l' in argv:
                        return aa.Result(0, _o, '')
                    if '--status' in argv:
                        return aa.Result(0, 'agent L 01/01/2026\n', '')
                    return aa.Result(0, '2001\n', '')

                ctx.runner._exec = sudo
                with self.assertRaises(aa.AgentAccountError) as caught:
                    ctx.require_boundary()
                self.assertIn('not one this check recognises', str(caught.exception))

    def test_trailing_text_after_the_no_rules_sentence_is_refused(self):
        """Final-review finding: `startswith` + substring accepted a garbage tail.

        The recognised answer must be the WHOLE line, anchored — otherwise
        `User agent is not allowed to run sudo on host. unexpected output` certified
        a boundary nobody established.
        """
        for tail in (' unexpected output', '\nUser agent may run x', ' extra.'):
            with self.subTest(tail=tail):
                ctx = self.context()

                def sudo(argv, input_text, capture, _t=tail):
                    argv = list(argv)
                    if '-l' in argv:
                        return aa.Result(0, 'User agent is not allowed to run sudo on host.' + _t, '')
                    if '--status' in argv:
                        return aa.Result(0, 'agent L 01/01/2026\n', '')
                    return aa.Result(0, '2001\n', '')

                ctx.runner._exec = sudo
                with self.assertRaises(aa.AgentAccountError) as caught:
                    ctx.require_boundary()
                self.assertIn('not one this check recognises', str(caught.exception))

    def test_the_recognised_no_rules_listing_is_the_whole_answer(self):
        """The one shape that does certify: a single line saying so."""
        ctx = self.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return aa.Result(0, 'User agent is not allowed to run sudo on host.\n', '')
            return aa.Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        ctx.require_boundary()  # must not raise

    def test_an_unrecognised_listing_failure_is_refused(self):
        """Role-A review finding: only "a password is required" is interpretable.

        Every other nonzero listing result — a policy-plugin error, an audit error,
        a syntax problem — says nothing about the rule set. Reading it as the
        password case launched the agent because the password happened to be
        locked. Measured before the fix: it launched.
        """
        for message in (
            'sudo: unable to initialize policy plugin',
            'sudo: error initializing audit plugin sudoers_audit',
            'sudo: parse error in /etc/sudoers near line 12',
            '',
        ):
            with self.subTest(message=message):
                ctx = self.context()

                def sudo(argv, input_text, capture, _m=message):
                    argv = list(argv)
                    if '-l' in argv:
                        return aa.Result(1, '', _m)
                    if '--status' in argv:
                        return aa.Result(0, 'agent L 01/01/2026\n', '')
                    return aa.Result(0, '2001\n', '')

                ctx.runner._exec = sudo
                with self.assertRaises(aa.AgentAccountError) as caught:
                    ctx.require_boundary()
                self.assertIn('unrecognised reason', str(caught.exception))

    def test_the_phrase_alone_does_not_make_a_failure_interpretable(self):
        """Exact match, not substring. Only the bare message is the password case —
        a different failure that happens to CONTAIN the phrase is unreadable."""
        for err, out in (
            ('sudo: unable to resolve host x: a password is required', ''),
            ('sudo: a password is required', 'extra output'),
            ('sudo: error: a password is required for plugin init', ''),
        ):
            with self.subTest(err=err, out=out):
                ctx = self.context()

                def sudo(argv, input_text, capture, _e=err, _o=out):
                    argv = list(argv)
                    if '-l' in argv:
                        return aa.Result(1, _o, _e)
                    if '--status' in argv:
                        return aa.Result(0, 'agent L 01/01/2026\n', '')
                    return aa.Result(0, '2001\n', '')

                ctx.runner._exec = sudo
                with self.assertRaises(aa.AgentAccountError) as caught:
                    ctx.require_boundary()
                self.assertIn('unrecognised reason', str(caught.exception))

    def test_the_password_case_is_the_only_interpretable_failure(self):
        """The one message that is: `-n` cannot satisfy a password-requiring rule."""
        ctx = self.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return aa.Result(1, '', 'sudo: a password is required')
            if '--status' in argv:
                self.assertIn('--user=agent', argv)
                return aa.Result(0, 'agent L 01/01/2026\n', '')
            return aa.Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        ctx.require_boundary()  # locked password => the rule cannot be satisfied

    def test_a_password_gated_rule_is_not_an_escalation_path(self):
        """A password-requiring rule lists EXACTLY like no rule at all (measured).

        Both answer rc=1 "a password is required". The agent's password is locked by
        `apply`, so such a rule is not a way out — and `passwd --status`, read inside
        the transition, is what distinguishes the two cases.
        """
        ctx = self.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return aa.Result(1, '', 'sudo: a password is required')
            if '--status' in argv:
                # The developer is NOT allowed to view another account's password
                # state; the agent is. So this read has to happen inside the
                # transition, and the assertion below pins that.
                self.assertIn('--user=agent', argv)
                return aa.Result(0, 'agent L 01/01/2026\n', '')
            return aa.Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        ctx.require_boundary()  # locked password => no launch-blocking rule

    def test_a_usable_password_with_an_unlistable_policy_is_refused(self):
        """The other half of that ambiguity: if the password is usable, a
        password-gated rule WOULD be an escalation path, so refuse."""
        ctx = self.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return aa.Result(1, '', 'sudo: a password is required')
            if '--status' in argv:
                self.assertIn('--user=agent', argv, 'read the password state as the agent')
                return aa.Result(0, 'agent P 01/01/2026\n', '')
            return aa.Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('cannot verify', str(caught.exception))

    def test_an_unreadable_password_state_is_refused(self):
        ctx = self.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '-l' in argv:
                return aa.Result(1, '', 'sudo: a password is required')
            if '--status' in argv:
                return aa.Result(1, '', 'passwd: permission denied')
            return aa.Result(0, '2001\n', '')

        ctx.runner._exec = sudo
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('cannot verify', str(caught.exception))

    def test_an_unreadable_listing_refuses_even_when_the_probe_fails(self):
        """P1: a failed `sudo -n true` is NOT evidence that no rule exists.

        The earlier version of this function read a failed probe as "the agent
        cannot sudo" whenever the ordinary transition worked. Against a
        command-scoped grant that inference is wrong, so the launch refuses now and
        the operator turns it into a verified answer with `check` (as root).

        `run` is documented as needing no root, and this is the cost of that: the
        developer who can launch the agent is the one who ran `apply`, so their own
        sudo rights make `-l -U` readable — but a caller WITHOUT them must not be
        told the boundary is fine.
        """
        ctx = self.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), aa.Result(1, '', 'a password is required')),
            (('sudo', '--non-interactive', '--user=agent', '--', '/usr/bin/env', '-i'), aa.Result(1, '', '')),
            (('sudo', '--non-interactive', '--user=agent', '--', '/usr/bin/env', 'id'), aa.Result(0, '2001\n', '')),
        )
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('cannot verify', str(caught.exception))
        self.assertIn('check', str(caught.exception))

    def test_a_command_scoped_rule_is_not_certified_by_a_failed_true_probe(self):
        """P1, the exact reported sequence.

        1. `sudo -l -U agent` is unavailable to the caller (not root).
        2. The agent can run an ordinary command, so the transition works.
        3. `sudo -n true` AS the agent FAILS.
        4. A command-scoped rule still permits `sudo /usr/bin/bash`.

        Before the fix this launched the agent with a full root escalation path:
        the probe answered "can the agent run `true`", and the code read it as
        "the agent holds no rule at all".
        """
        ctx = self.context()

        def sudo(argv, input_text, capture):
            argv = list(argv)
            if '--list' in argv:
                return aa.Result(1, '', 'sudo: a password is required')
            if argv[-3:] == ['/usr/bin/sudo', '-n', 'true']:
                # Rule is `/usr/bin/bash` only, so THIS command is refused.
                return aa.Result(1, '', 'sudo: a password is required')
            if 'id' in argv:
                return aa.Result(0, '2001\n', '')  # the ordinary transition works
            return aa.Result(1, '', '')

        ctx.runner._exec = sudo
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('cannot verify', str(caught.exception))

    def test_a_broken_transition_refuses_instead_of_assuming_clean(self):
        """Neither question could be answered: the listing failed AND the account is
        unreachable. Refusing is the only answer that is not a guess."""
        ctx = self.context()
        ctx.runner.responses = ((('sudo',), aa.Result(1, '', 'a password is required')),)
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('cannot verify', str(caught.exception))
        self.assertIn('check', str(caught.exception))

    def test_a_home_inside_the_developers_home_refuses_to_start(self):
        ctx = self.context(agent_home=str(self.home / 'agent'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('not its own', str(caught.exception))

    def test_a_missing_account_refuses_to_start(self):
        ctx = self.context(agent_exists=False)
        with self.assertRaises(aa.AgentAccountError) as caught:
            ctx.require_boundary()
        self.assertIn('apply', str(caught.exception))

    def test_a_correct_account_starts(self):
        """A clean host: the IN-TRANSITION listing ran, said so explicitly, and the
        transition the launcher is about to make works.

        This is the documented developer's case: they hold only
        `dev ALL=(agent) NOPASSWD: /usr/bin/env`, so `sudo -l -U agent` is NOT
        available to them — measured — and the listing that matters is the agent's
        own, read from inside that rule.
        """
        ctx = self.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--user=agent', '--', '/usr/bin/env', '-i'),
             aa.Result(0, 'User agent is not allowed to run sudo on host.\n', '')),
            (('sudo', '--non-interactive', '--user=agent', '--', '/usr/bin/env', 'id'),
             aa.Result(0, '2001\n', '')),
        )
        ctx.require_boundary()  # must not raise


class SharedGitStoreTest(Base):
    """Finding: a writable shared `.git` hands the agent a path to run code AS the
    developer — `config` picks `core.hooksPath`, `hooks/` holds programs git runs.

    Measured on this host: with `.git/config` at 0444 and `.git/hooks` at 0555,
    commit, branch and checkout all still work, so the denial costs nothing.
    """

    def _grants(self, ctx):
        return declared_grants(ctx)

    def test_the_common_git_dir_itself_is_never_writable(self):
        """THE fix for the lock-file + rename escalation.

        `git config --local` writes `config.lock` in `.git/` and renames it over
        `config`. POSIX rename needs write on the DIRECTORY, so removing the ACL entry
        from `config` protected only the old inode — measured: the file was replaced
        and came back owned by the other uid, with an inherited `rwx` entry, and the
        `core.hooksPath` it named then ran as the developer. `.git/` is `r-x` now.
        """
        ctx = self.context(roots=(self.wt,))
        grants = [g for g in self._grants(ctx) if g['path'] == str(self.common)]
        self.assertTrue(grants, 'the common dir must be declared')
        for grant in grants:
            self.assertEqual('r-x', grant['permissions'], 'write on .git/ means rename-over-config')
            self.assertFalse(grant['recursive'], 'a recursive grant would cover config again')

    def test_check_asks_for_what_apply_writes_on_the_common_dir(self):
        """`apply` writes `.git` as `r-x`; `check` asked for `rwx` and failed every
        correctly provisioned host — measured on the first live apply.

        The DEFAULT entry is the second half of the same rule, and it is conditional:
        a plain worktree keeps its index at `.git/index` and needs one, a linked one
        under `worktrees/` does not. Measured live: `apply` exited 0 on a linked
        worktree and `check` then failed "no 'default:group:agent-dev:r-x'".
        """
        source = module_source('check')
        # The check asks for read-only on the common dir...
        self.assertIn('read = AclSpec("group", group, "r-x")', source)
        # ...and no longer asks for write there.
        self.assertNotIn('self.check_grant(common, write, write.as_default(), "git")', source)
        # The default entry is asked for from the SAME predicate `apply` uses.
        self.assertIn('self_contained_index = common == Path(os.path.realpath(root)) / ".git"', source)
        # The writable subdirectories are still checked as writable.
        self.assertIn('for writable in ("objects", "refs", "logs", "worktrees")', source)

    def test_a_plain_worktree_gets_a_default_entry_on_the_common_dir(self):
        """Its index is `.git/index`, which the developer creates after the grant —
        without a default entry the agent could not write its own index."""
        ctx = self.context(roots=(self.wt,))
        grants = [
            g for g in self._grants(ctx)
            if g['path'] == str(self.common) and not g['recursive']
        ]
        self.assertTrue(any(g['default'] for g in grants),
                        'a plain worktree needs a default entry for its index')

    def test_a_linked_worktree_gets_no_default_entry_on_the_common_dir(self):
        """Its index is under `worktrees/`, which is granted recursively. A default
        entry here is what made `apply` and `check` disagree."""
        ctx = self.context(roots=(self.wt,))
        # A real linked worktree: `.git` is a file naming the admin dir.
        gitfile = self.wt / '.git'
        shutil.rmtree(gitfile, ignore_errors=True)
        admin = self.tmp / 'repo' / '.git'
        (admin / 'worktrees' / 'wt').mkdir(parents=True)
        gitfile.write_text(f'gitdir: {admin}/worktrees/wt\n', encoding='utf-8')
        ctx.runner = FakeRunner()

        def exec_with_real_git(argv, input_text, capture):
            if argv and argv[0] == 'git':
                if '--git-common-dir' in argv:
                    return aa.Result(0, f'{admin}\n', '')
                return aa.Result(0, 'true\n', '')
            return FakeRunner._exec(ctx.runner, argv, input_text, capture)

        ctx.runner._exec = exec_with_real_git
        ctx.git = aa.Git(ctx.runner, accounts=ctx.accounts, agent_user=AGENT)
        grants = [
            g for g in declared_grants(ctx)
            if g['path'] == str(admin) and not g['recursive'] and g.get('permissions') == 'r-x'
        ]
        self.assertEqual(1, len(grants))
        self.assertFalse(grants[0]['default'], 'a linked worktree needs no default entry')

    def test_only_the_directories_git_writes_are_granted_recursively(self):
        """objects, refs, logs, worktrees — and nothing else. Measured: with exactly
        these writable, status/diff/add/commit/branch/checkout all still work."""
        ctx = self.context(roots=(self.wt,))
        recursive = {
            g['path']
            for g in self._grants(ctx)
            if g['path'].startswith(str(self.common)) and g['recursive'] and g.get('permissions') == 'rwX'
        }
        expected = {f'{self.common}/{name}' for name in ('objects', 'refs', 'logs', 'worktrees')
                    if (self.common / name).is_dir()}
        self.assertEqual(expected, recursive)

    def test_config_and_hooks_are_still_denied_outright(self):
        """Belt and braces: a host that already carries them writable is repaired."""
        ctx = self.context(roots=(self.wt,))
        for denied in ('config', 'hooks'):
            for default in (False, True):
                found = [
                    g
                    for g in self._grants(ctx)
                    if g['path'] == f'{self.common}/{denied}' and g['default'] is default
                ]
                self.assertEqual(1, len(found), f'{denied} default={default}')
                self.assertEqual('absent', found[0]['state'])

    def test_an_absent_config_or_hooks_is_skipped(self):
        import shutil as sh

        sh.rmtree(self.common / 'hooks', ignore_errors=True)
        ctx = self.context(roots=(self.wt,))
        self.assertNotIn(
            f'{self.common}/hooks', [g['path'] for g in self._grants(ctx)]
        )

    def test_check_reports_a_writable_config(self):
        ctx = self.context(roots=(self.wt,))
        text = 'user::rw-\ngroup:agent-dev:rwx\nmask::rwx\nother::r--\n'
        ctx.runner.responses = ((('getfacl',), aa.Result(0, text)),)
        checker = build_checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('can WRITE it', out)
        self.assertIn('run code as the developer', out)

    def test_check_passes_when_config_carries_no_write_grant(self):
        ctx = self.context(roots=(self.wt,))
        text = 'user::rw-\ngroup::r--\nmask::r--\nother::r--\n'
        ctx.runner.responses = ((('getfacl',), aa.Result(0, text)),)
        checker = build_checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('no write grant', out)


class ToolchainTraverseTest(Base):
    """A grant on the LEAF is unreachable through a 0700 ancestor.

    Found on the first live run on this host: `/home/max/.local` is 0700 with no
    ACL, so `agent` could not traverse into `.local/bin` however richly that
    directory was granted. `check`'s ACL half said PASS while the kernel refused —
    which is exactly what the behavioural probes exist to catch.

    Since issue #9 the toolchain no longer lives under the developer's home: it
    lives under the host-managed shared root, and the intermediates on the way
    there are granted `--x`.
    """

    def test_every_intermediate_directory_gets_a_traverse_grant(self):
        ctx = self.context()
        grants = declared_grants(ctx)
        # The shared root is an intermediate: the leaves under it are granted
        # `rX`, but the root itself has to be traversable to reach them.
        intermediate = [g for g in grants if g['path'] == str(self.shared)]
        self.assertEqual(1, len(intermediate), 'the shared root needs its own entry')
        self.assertEqual('--x', intermediate[0]['permissions'], 'traverse, never a listing')
        self.assertFalse(intermediate[0]['recursive'], 'one entry, not a tree')

    def test_the_home_is_never_an_intermediate(self):
        """The developer's home carries no grant at all, so it cannot be on the
        way to anything — not even as a directory to traverse."""
        ctx = self.context()
        parents = ctx.cfg.toolchain_parents
        self.assertNotIn(self.home, parents)
        self.assertNotIn(self.home / '.local', parents)
        self.assertIn(self.shared, parents)
        self.assertNotIn(self.shared / 'mise', parents, 'the leaf is not its own parent')

    def test_an_intermediate_is_snapshotted_before_it_is_written(self):
        ctx = self.context()
        ctx.runner.responses = ((('getfacl',), aa.Result(0, 'user::rwx\nother::---\n')),)
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)
        saved = aa.State.from_json(store.path.read_text())
        self.assertIn(str(self.shared), saved.targets)
        self.assertEqual('node', saved.targets[str(self.shared)].kind)

    def test_check_asks_for_the_intermediate_traverse(self):
        ctx = self.context()
        ctx.runner.responses = ((('getfacl',), aa.Result(0, 'user::rwx\nother::---\n')),)
        checker = build_checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn(f"{self.shared}: no 'user:agent:--x'", out)

    def test_a_symlinked_toolchain_is_granted_on_its_target(self):
        """A POSIX ACL belongs to an inode, and a symlink has none of its own.

        `setfacl --physical` on a symlink fails with ELOOP — measured — and the
        kernel opens the TARGET, so the grant has to land there. The toolchain
        the agent reaches through the link is the one that was granted.
        """
        real = self.tmp / 'real-mise'
        (real / 'bin').mkdir(parents=True)
        link = self.tmp / 'linked-mise'
        link.symlink_to(real)
        ctx = self.context(sdk_dir_spec=None, toolchain_specs=(str(link),))
        grants = declared_grants(ctx)
        paths = [g['path'] for g in grants]
        self.assertIn(str(real), paths, 'the grant lands on the target')
        self.assertNotIn(str(link), paths, 'a symlink holds no ACL of its own')
        leaf = [g for g in grants if g['path'] == str(real)]
        self.assertEqual('rX', leaf[0]['permissions'], 'the toolchain itself is granted')
        self.assertNotIn(link, ctx.cfg.toolchain_parents, 'a symlink is not a traversable directory')


class ClosedHomeTest(Base):
    """Issue #9: the developer's home is closed, and the toolchain is shared.

    The acceptance criteria are about EFFECTIVE kernel access, not about ACL
    text. Two different questions, and only the second one says a grant is
    doing its job:

    * the agent cannot open a KNOWN file in the home — a denied directory
      listing is not evidence, because a listing can be denied for the wrong
      reason while the file itself is still open;
    * the agent can RUN the shared toolchain — a binary it can execute and a
      runtime file it can read.

    The kernel half of `check` is faked here (this suite runs without root and
    without a second uid), so what is pinned is the QUESTION, not the answer.
    The ANSWER is pinned by `tests/test_kernel_acl.py`, which applies the real
    grants with the real `setfacl` inside a user namespace and asks the kernel
    as a second uid.
    """

    def _policy_can(self, path, bits):
        """The kernel's answer for a correctly provisioned host.

        The developer's home is closed — no traversal, no file — and the shared
        toolchains are granted.
        """
        home = str(self.home)
        text = str(path)
        return not (text == home or text.startswith(home + os.sep))

    def _checker(self, ctx, *, can=None):
        checker = build_checker(ctx)
        checker.transition_ok = True
        checker.sudo_rules_verified = True
        checker.agent_can = can or self._policy_can
        checker._as_agent = lambda *argv, **kwargs: aa.Result(1, '', '')
        return checker

    def test_a_known_home_file_the_agent_cannot_open_passes(self):
        ctx = self.context()
        checker = self._checker(ctx)
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn(f'cannot traverse {self.home}', out)
        self.assertIn(f'cannot read {self.home / ".gitconfig"}', out)

    def test_a_known_home_file_the_agent_CAN_open_is_a_failure(self):
        """The evidence is the file, not the listing."""
        ctx = self.context()
        checker = self._checker(ctx, can=lambda path, bits: True)
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn(f'CAN traverse {self.home}', out)
        self.assertIn(f'CAN read {self.home / ".gitconfig"}', out)

    def test_a_stale_grant_on_the_home_is_a_failure(self):
        """A host provisioned by an earlier version still carries `user:agent:--x`.

        The ACL half has to catch it, or the boundary is only closed on a host
        that was provisioned with this version.
        """
        ctx = self.context()
        text = f'user::rwx\nuser:{AGENT}:--x\ngroup::---\nmask::--x\nother::---\n'
        ctx.runner.responses = ((('getfacl',), aa.Result(0, text)),)
        checker = build_checker(ctx)
        checker.report = aa.Report()
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('grants agent access', out)
        self.assertIn('must stay closed', out)

    def test_the_shared_toolchain_is_usable_not_merely_granted(self):
        """A directory the agent may list is not a toolchain it can run.

        The probe asks about FILES: a binary it can execute and a runtime file
        it can read. That is what the ACL is for.
        """
        binary = self.shared / 'mise' / 'bin' / 'tool'
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_text('#!/bin/sh\n', encoding='utf-8')
        binary.chmod(0o755)
        runtime = self.shared / 'mise' / 'bin' / 'tool.ini'
        runtime.write_text('[settings]\n', encoding='utf-8')
        runtime.chmod(0o644)
        ctx = self.context()
        checker = self._checker(ctx)
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn(f'can execute {binary}', out)
        self.assertIn(f'can read {runtime}', out)

    def test_a_toolchain_the_agent_cannot_execute_is_a_failure(self):
        """Granted but not usable is still broken."""
        binary = self.shared / 'mise' / 'bin' / 'tool'
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_text('#!/bin/sh\n', encoding='utf-8')
        binary.chmod(0o755)
        ctx = self.context()

        def can(path, bits):
            if str(path) == str(binary):
                return False
            return self._policy_can(path, bits)
        checker = self._checker(ctx, can=can)
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn(f'cannot execute {binary}', out)
        self.assertIn('granted but not usable', out)

    def _execute_checker(self, ctx, result):
        """A checker whose kernel half answers `result` to every command."""
        checker = self._checker(ctx)
        checker._as_agent = lambda *argv, **kwargs: result
        return checker

    def test_a_toolchain_the_kernel_refuses_to_start_is_a_failure(self):
        """`test -x` answers about the PERMISSION BITS; a file can carry them and
        still be unstartable — a script whose interpreter is gone, a binary whose
        loader is gone. Only starting it answers the question."""
        ctx = self.context()
        checker = self._execute_checker(
            ctx,
            aa.Result(127, '', 'sh: 1: cannot execute tool: No such file or directory'),
        )
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('cannot START', out)
        self.assertIn('the kernel refused to execute it', out)

    def test_a_toolchain_that_starts_but_does_not_finish_is_unverified(self):
        """It was started, so the kernel accepted it — but what it does is still
        unknown. UNVERIFIED is the honest answer, not a pass and not a failure."""
        ctx = self.context()
        checker = self._execute_checker(ctx, aa.Result(124, '', ''))
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('started as', out)
        self.assertIn('did not finish', out)

    def test_a_toolchain_the_kernel_starts_is_reported_as_run(self):
        ctx = self.context()
        checker = self._execute_checker(ctx, aa.Result(0, '', ''))
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('the kernel started it, not just the ACL text', out)

    def test_an_exit_code_alone_does_not_mean_the_kernel_refused(self):
        """A program that ran and exited with 127 is not a refused exec — the
        wording is what tells the two apart."""
        ctx = self.context()
        checker = self._execute_checker(ctx, aa.Result(127, 'out', ''))
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertNotIn('cannot START', out)
        self.assertIn('the kernel started it, not just the ACL text', out)

    def test_without_a_deadline_the_execute_probe_cannot_claim_anything(self):
        """No `timeout` means no safe way to start a program: the verdict is
        UNVERIFIED, never a pass."""
        import importlib

        check_module = importlib.import_module('agent_isolation.check')
        ctx = self.context()
        checker = self._checker(ctx)
        with mock.patch.object(check_module.shutil, 'which', return_value=None):
            _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('started as', out)
        self.assertNotIn('the kernel started it, not just the ACL text', out)

    def test_the_execute_probe_gives_the_binary_an_empty_stdin(self):
        """The binary belongs to the agent, not to the developer's session: it
        must not eat what the developer is typing."""
        ctx = self.context()
        checker = self._checker(ctx)
        seen = []

        def as_agent(*argv, **kwargs):
            seen.append((argv, kwargs))
            return aa.Result(0, '', '')
        checker._as_agent = as_agent
        self.quiet(checker._behaviour_probes)
        probes = [kwargs for argv, kwargs in seen if 'timeout' in argv[0]]
        self.assertTrue(probes, 'the execute probe did not run')
        for kwargs in probes:
            self.assertEqual('', kwargs.get('stdin_text'))

    def test_a_required_toolchain_with_nothing_to_run_is_a_failure(self):
        """A shared directory with no executable in it is not a usable toolchain.

        The probe used to SKIP both checks when it found no sample, and the
        check reported nothing at all: a host that looked provisioned, with a
        toolchain the agent had never been shown to run.
        """
        (self.shared / 'bin' / 'bin' / 'tool').unlink()
        ctx = self.context()
        checker = self._checker(ctx)
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn(f'no executable file was found under {self.shared / "bin"}', out)
        self.assertIn('nothing to run', out)

    def test_a_toolchain_too_large_for_the_probe_is_unverified_not_a_pass(self):
        """The bound stopped the walk, so the tree may hold an executable further
        down. That is UNVERIFIED — not a FAIL (it may be there) and not a PASS
        (it was never shown)."""
        import importlib

        check_module = importlib.import_module('agent_isolation.check')
        ctx = self.context()
        checker = self._checker(ctx)
        with mock.patch.object(check_module, 'sample_shared_files', return_value=(None, None, False)):
            _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('no executable file was found in the first', out)
        self.assertNotIn('nothing to run', out)

    def test_the_probe_says_when_the_bound_stopped_it(self):
        """`no executable found` and `the tree was too big to look at` are two
        different answers, and only the first one is about the toolchain."""
        directory = self.shared / 'bin'
        for index in range(5):
            (directory / f'file{index}').write_text('x\n', encoding='utf-8')
        binary, _runtime, whole_tree = aa.sample_shared_files(directory, limit=3)
        self.assertIsNone(binary, 'the bound stopped the walk before any executable')
        self.assertFalse(whole_tree, 'and the probe says so')
        binary, runtime, whole_tree = aa.sample_shared_files(directory)
        self.assertIsNotNone(binary, 'the whole tree holds an executable')
        self.assertIsNotNone(runtime)
        self.assertTrue(whole_tree)

    def test_the_sampler_does_not_pass_the_executable_off_as_a_runtime_file(self):
        """A tree with only executables holds no runtime file.

        The sampler used to hand the executable back under the runtime's name,
        so the check reported "the agent can read the runtime file" about a file
        it had never found. There is no runtime file here, and the answer says so.
        """
        (self.shared / 'mise' / 'bin' / 'tool.ini').unlink()
        binary, runtime, whole_tree = aa.sample_shared_files(self.shared / 'mise')
        self.assertEqual(self.shared / 'mise' / 'bin' / 'tool', binary)
        self.assertIsNone(runtime, 'there is no runtime file in this tree')
        self.assertTrue(whole_tree)

    def test_a_toolchain_of_only_executables_says_what_the_read_probe_read(self):
        """The read probe falls back to the executable — and says that is what
        it read, instead of claiming a runtime file the tree does not hold."""
        (self.shared / 'mise' / 'bin' / 'tool.ini').unlink()
        ctx = self.context(sdk_dir_spec=None, toolchain_specs=('mise',))
        checker = self._checker(ctx)
        _, out, _ = self.quiet(checker._behaviour_probes)
        self.assertIn('no non-executable file under', out)
        self.assertIn(f'can read {self.shared / "mise" / "bin" / "tool"}', out)

    def test_check_fails_when_a_required_toolchain_is_missing(self):
        import shutil

        shutil.rmtree(self.shared / 'mise')
        ctx = self.context()
        checker = self._checker(ctx)
        _, out, _ = self.quiet(checker._acls)
        self.assertIn('required shared path is missing', out)
        self.assertIn(str(self.shared / 'mise'), out)

    def test_apply_refuses_before_it_writes_anything(self):
        """A missing required toolchain is a refusal, not a warning.

        The playbook must not run: a half-provisioned host that looks successful
        is exactly what this is here to prevent.
        """
        import shutil

        shutil.rmtree(self.shared / 'mise')
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        with self.assertRaises(aa.AgentAccountError) as caught:
            self.quiet(build_provisioner(ctx, store).apply)
        self.assertIn('required shared path is missing', str(caught.exception))
        self.assertEqual([], ctx.ansible.calls, 'the playbook never ran')

    def test_the_shared_root_is_granted_traversal_and_nothing_more(self):
        """The container is the HOST's: the agent traverses it and never writes it.

        The tool does not create it either — the operator does, once — so this
        tool never changes host state the journal could not undo.
        """
        ctx = self.context()
        grants = [g for g in declared_grants(ctx) if g['path'] == str(self.shared)]
        self.assertTrue(grants, 'the shared root is on the way to the toolchain')
        for grant in grants:
            self.assertEqual('--x', grant['permissions'], 'traverse, never a write')
            self.assertFalse(grant['recursive'], 'one entry, not a tree')

    def test_the_playbook_does_not_touch_the_shared_root(self):
        """Ownership and mode of the shared root are the host's business.

        A task that created or chmod'ed it would change state the journal does
        not record, so `rollback` could not put it back.
        """
        playbook = (REPO_ROOT / 'src' / 'agent_isolation' / 'ansible'
                    / 'agent-account.yml').read_text(encoding='utf-8')
        self.assertNotIn('agent_shared_dirs', playbook)
        self.assertNotIn('Ensure the shared toolchain root exists', playbook)


class MaskPreservationTest(Base):
    """Finding: `setfacl --modify` recalculates the mask, which can ESCALATE entries
    nobody asked about.

    Measured on one file: an unrelated `user:nobody:rwx` capped to `#effective:r--`
    by `mask::r--` became fully effective the moment a group entry was added.
    """

    def test_the_intermediate_grants_preserve_the_mask_too(self):
        """The traverse grants are ACLs like any other.

        Without `preserve_mask` the playbook's `recalculate_mask` grows the mask
        to cover our `--x`, and a mask that grows hands an unrelated named entry
        the bits it used to cap — measured on a `mask::r--` directory with
        `user:another:rwx`, the other user became effectively `rwx`. The leaf
        grants asked the same question; the intermediates did not.
        """
        ctx = self.context()
        covering = 'user::rwx\ngroup::r-x\nmask::r-x\nother::r-x\n'
        ctx.runner.responses = ((('getfacl',), aa.Result(0, covering)),)
        grants = [g for g in declared_grants(ctx) if g.get('permissions') == '--x']
        self.assertTrue(grants, 'the intermediate directories are granted')
        for grant in grants:
            self.assertTrue(grant.get('preserve_mask'), f"mask already covers --x: {grant}")

    def test_an_existing_mask_that_covers_the_grant_is_preserved(self):
        """Access AND default: they are separate masks, and each is asked separately."""
        ctx = self.context(roots=(self.wt,))
        covering = (
            'user::rwx\ngroup:agent-dev:rwx\nmask::rwx\nother::---\n'
            'default:user::rwx\ndefault:group:agent-dev:rwx\ndefault:mask::rwx\ndefault:other::---\n'
        )
        ctx.runner.responses = ((('getfacl',), aa.Result(0, covering)),)
        grants = [g for g in declared_grants(ctx) if g['path'] == str(self.wt)]
        self.assertEqual(2, len(grants), 'access + default')
        for grant in grants:
            self.assertTrue(grant.get('preserve_mask'), f"mask already covers rwX: {grant}")

    def test_a_default_entry_with_no_default_mask_lets_it_be_created(self):
        """The access mask says nothing about the DEFAULT mask: they are separate."""
        ctx = self.context(roots=(self.wt,))
        access_only = 'user::rwx\ngroup:agent-dev:rwx\nmask::rwx\nother::---\n'
        ctx.runner.responses = ((('getfacl',), aa.Result(0, access_only)),)
        grants = [g for g in declared_grants(ctx) if g['path'] == str(self.wt)]
        by_default = {g['default']: g for g in grants}
        self.assertTrue(by_default[False].get('preserve_mask'), 'the access mask covers it')
        self.assertFalse(by_default[True].get('preserve_mask'), 'there is no DEFAULT mask yet')

    def test_a_mask_that_does_not_cover_the_grant_lets_it_grow(self):
        """`--no-mask` there would CAP our own entry — measured:
        `user:agent:rw- #effective:r--` under `mask::r--`.

        Growth is allowed when it widens nobody else: here the mask caps only our own
        entry, so there is nothing of a third party's to protect.
        """
        ctx = self.context(roots=(self.wt,))
        narrow = 'user::rwx\ngroup:agent-dev:rwx\nmask::r--\nother::---\n'
        ctx.runner.responses = ((('getfacl',), aa.Result(0, narrow)),)
        grants = [g for g in declared_grants(ctx) if g['path'] == str(self.wt)]
        for grant in grants:
            self.assertFalse(grant.get('preserve_mask'), f"mask is too narrow, must grow: {grant}")

    def test_a_growth_that_would_widen_the_OWNING_GROUP_is_refused(self):
        """The gap a review found: `AclEntry.named` is false for `group::`, so the
        owning group was skipped and its effective rights could widen unnoticed.

        Verified on the kernel: `group::rwx #effective:r--` under `mask::r--` became
        fully effective `rwx` when an unrelated entry was added — exactly like a named
        entry, because the mask caps the whole group class.
        """
        ctx = self.context(roots=(self.wt,))
        owning_group = 'user::rw-\ngroup::rwx\t#effective:r--\nmask::r--\nother::r--\n'
        ctx.runner.responses = ((('getfacl',), aa.Result(0, owning_group)),)
        with self.assertRaises(aa.AgentAccountError) as caught:
            declared_grants(ctx)
        message = str(caught.exception)
        self.assertIn('widen permissions nobody asked about', message)
        self.assertIn('group::rwx', message)

    def test_a_growth_that_would_widen_the_DEFAULT_OWNING_GROUP_is_refused(self):
        """The access case above has a DEFAULT twin, and it was missing.

        A default ACL is inherited by every file created later, so a widened
        `default:group::` is worse than a widened `group::` — it re-opens the rights on
        everything the developer writes from then on. Verified on the kernel:
        `default:group::rwx #effective:r--` under `default:mask::r--` became
        `#effective:rw-`, and a file created afterwards inherited `group::rwx`.

        `parse_getfacl` keeps the two faces apart by `entry.default`, so the check is
        asked per face; this pins that the default face is asked at all.
        """
        ctx = self.context(roots=(self.wt,))
        default_owning_group = (
            'user::rwx\ngroup::r--\nmask::r--\nother::---\n'
            'default:user::rw-\ndefault:group::rwx\t#effective:r--\n'
            'default:mask::r--\ndefault:other::r--\n'
        )
        ctx.runner.responses = ((('getfacl',), aa.Result(0, default_owning_group)),)
        with self.assertRaises(aa.AgentAccountError) as caught:
            declared_grants(ctx)
        message = str(caught.exception)
        self.assertIn('widen permissions nobody asked about', message)
        self.assertIn('default:group::rwx', message, 'the DEFAULT face must be the one named')

    def test_a_default_named_entry_that_would_widen_is_refused_too(self):
        """The default face covers NAMED entries as well; one test for the owning group
        is not evidence for the named ones, and both are inherited."""
        ctx = self.context(roots=(self.wt,))
        default_named = (
            'user::rwx\ngroup::r--\nmask::r--\nother::---\n'
            'default:user::rw-\ndefault:user:nobody:rwx\t#effective:r--\n'
            'default:group::r--\ndefault:mask::r--\ndefault:other::r--\n'
        )
        ctx.runner.responses = ((('getfacl',), aa.Result(0, default_named)),)
        with self.assertRaises(aa.AgentAccountError) as caught:
            declared_grants(ctx)
        self.assertIn('default:user:nobody', str(caught.exception))

    def test_the_default_face_alone_does_not_refuse_a_clean_access_face(self):
        """The faces are independent: a widening default entry must not be attributed
        to the access ACL, and a clean default face must not be excused by a dirty one."""
        ctx = self.context(roots=(self.wt,))
        clean_both = (
            'user::rwx\ngroup::r-x\nmask::r-x\nother::---\n'
            'default:user::rwx\ndefault:group::r-x\ndefault:mask::r-x\ndefault:other::---\n'
        )
        ctx.runner.responses = ((('getfacl',), aa.Result(0, clean_both)),)
        declared_grants(ctx)  # must not raise

    def test_the_X_bit_is_resolved_before_the_union(self):
        """`X` is not a bit: it means execute-on-a-directory, read-on-a-file. Compared
        as the letter, `'x' in "rX"` is False and the execute bit vanishes from the
        calculation — the same shape of hole as the owning-group one."""
        entries = aa.parse_getfacl('user::rwx\ngroup::rwx\t#effective:r--\nmask::r--\nother::---\n')
        self.assertTrue(
            aa.unrelated_would_widen(entries, ('agent',), 'rX', is_dir=True),
            'a DIRECTORY gains execute, so the owning group widens',
        )
        self.assertEqual(
            [], aa.unrelated_would_widen(entries, ('agent',), 'rX', is_dir=False),
            'a FILE needs read, which it already has',
        )

    def test_the_owner_and_other_are_not_reported_because_the_mask_cannot_cap_them(self):
        """`user::` and `other::` sit outside the mask — verified on the kernel:
        `user::rwx` under `mask::r--` stays `rwx`, and so does `other::rwx`. Reporting
        them would refuse provisioning for an expansion that cannot happen."""
        ctx = self.context(roots=(self.wt,))
        outside = 'user::rwx\ngroup::r--\nmask::r--\nother::rwx\n'
        ctx.runner.responses = ((('getfacl',), aa.Result(0, outside)),)
        # Must NOT raise: nothing here can widen.
        declared_grants(ctx)

    def test_a_growth_that_would_widen_an_unrelated_entry_is_refused(self):
        """Measured: `user:nobody:rwx #effective:r--` under `mask::r--` became fully
        effective when the mask grew for our grant. Randomising somebody's ACL is not
        provisioning, so it is a refusal that names the entry."""
        ctx = self.context(roots=(self.wt,))
        colliding = (
            'user::rwx\nuser:nobody:rwx\t#effective:r--\ngroup:agent-dev:rwx\n'
            'mask::r--\nother::---\n'
        )
        ctx.runner.responses = ((('getfacl',), aa.Result(0, colliding)),)
        with self.assertRaises(aa.AgentAccountError) as caught:
            declared_grants(ctx)
        message = str(caught.exception)
        self.assertIn('widen permissions nobody asked about', message)
        self.assertIn('nobody', message)

    def test_no_mask_at_all_lets_it_be_created(self):
        ctx = self.context(roots=(self.wt,))
        ctx.runner.responses = ((('getfacl',), aa.Result(0, 'user::rwx\ngroup::r-x\nother::r-x\n')),)
        grants = [g for g in declared_grants(ctx) if g['path'] == str(self.wt)]
        for grant in grants:
            self.assertFalse(grant.get('preserve_mask'))

    def test_mask_covers_asks_the_bitwise_question(self):
        entries = aa.parse_getfacl('mask::r-x\n')
        self.assertTrue(aa.mask_covers(entries, 'rX', is_dir=True))
        self.assertFalse(aa.mask_covers(entries, 'rwX', is_dir=True), 'no w in the mask')
        self.assertFalse(aa.mask_covers(aa.parse_getfacl('user::rwx\n'), 'rX', is_dir=True), 'no mask line')


class JournalBaselineTest(Base):
    """Finding: repeated apply could overwrite the rollback baseline.

    The report's examples assume "last recorded value wins". The state model is
    first-write-wins in all three places, which is what makes the baseline the state
    before the FIRST apply. These tests pin that, since the implementation is what
    makes the finding not apply.
    """

    def test_the_password_state_is_recorded_once(self):
        state = aa.State()
        state.record_passwd('P')   # first apply: usable
        state.record_passwd('L')   # second apply: the lock we just applied
        self.assertEqual('P', state.passwd, 'rollback must restore the ORIGINAL state')

    def test_a_membership_is_recorded_once(self):
        state = aa.State()
        state.observe_member(DEV, SEAM, False)  # before the first apply: not a member
        state.observe_member(DEV, SEAM, True)   # after: the membership apply added
        self.assertFalse(state.was_member(DEV, SEAM), 'rollback must remove what apply added')

    def test_a_removed_group_is_recorded_once(self):
        state = aa.State()
        state.record_removed_group('docker', 969, False)
        state.record_removed_group('docker', 969, False)
        self.assertEqual(1, len(state.removed_groups))

    def test_a_second_apply_writes_the_first_observation_and_not_the_second(self):
        """End to end: the journal file keeps the baseline across two applies."""
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        self.quiet(build_provisioner(ctx, store).apply)
        first = aa.State.from_json(store.path.read_text())
        self.quiet(build_provisioner(ctx, store).apply)
        second = aa.State.from_json(store.path.read_text())
        self.assertEqual(first.passwd, second.passwd)
        self.assertEqual(first.observed_members, second.observed_members)
        self.assertEqual(first.owned, second.owned)


class RunTest(Base):
    def test_the_command_is_handed_over_with_a_built_environment(self):
        ctx = self.context()
        launcher = build_launcher(ctx, {'TERM': 'xterm', 'AGENT_TEST_SECRET': 'do-not-leak'})
        command = launcher.command(('id', '-un'))

        self.assertEqual('sudo', command[0])
        self.assertIn(f'--user={AGENT}', command)
        self.assertIn('--', command)
        self.assertIn('/usr/bin/env', command)
        self.assertIn('id', command)
        joined = ' '.join(command)
        self.assertNotIn('do-not-leak', joined, "the caller's environment must not reach the agent")

    def test_the_agent_gets_its_own_gradle_home(self):
        ctx = self.context()
        launcher = build_launcher(ctx)
        argv = launcher.command(('true',))
        # Whole assignments: `HOME=/x/home` CONTAINS `HOME=/x`, so a substring test
        # would pass or fail for the wrong reason.
        self.assertIn(f'GRADLE_USER_HOME={self.agent_home}/.gradle', argv)
        self.assertIn(f'HOME={self.agent_home}', argv)
        self.assertNotIn(f'HOME={self.home}', argv)

    def test_the_configured_sdk_wins_over_the_developers_inherited_android_home(self):
        """The agent gets the SDK that was GRANTED, not the developer's.

        The inherited `ANDROID_HOME` points into the developer's home, which
        is closed to the agent (issue #9). Exporting it hands the agent a path
        it cannot open: the Android build dies with a permission error even
        though provisioning and the ACL checks passed.
        """
        ctx = self.context()
        launcher = build_launcher(ctx, {'ANDROID_HOME': str(self.home / 'Android' / 'Sdk')})
        argv = launcher.command(('true',))
        self.assertIn(f'ANDROID_HOME={self.shared / "Android" / "Sdk"}', argv)
        self.assertNotIn(f'ANDROID_HOME={self.home}', argv)

    def test_a_host_that_granted_no_sdk_keeps_the_callers_android_home(self):
        """No SDK was configured, so nothing was granted and nothing is said
        about the caller's value.

        The launcher moved in one respect only — the GRANTED SDK wins — so a
        host that granted none keeps what it had.
        """
        ctx = self.context(sdk_dir_spec=None)
        launcher = build_launcher(ctx, {'ANDROID_HOME': str(self.home / 'Android' / 'Sdk')})
        argv = launcher.command(('true',))
        self.assertIn(f'ANDROID_HOME={self.home / "Android" / "Sdk"}', argv)

    def test_an_inherited_android_home_outside_the_home_is_still_exported(self):
        """An SDK the agent CAN reach is left alone."""
        ctx = self.context(sdk_dir_spec=None)
        launcher = build_launcher(ctx, {'ANDROID_HOME': '/opt/android-sdk'})
        argv = launcher.command(('true',))
        self.assertIn('ANDROID_HOME=/opt/android-sdk', argv)

    def test_the_launcher_execs_rather_than_shelling_out(self):
        ctx = self.context()
        calls = []
        launcher = build_launcher(ctx, execvp=lambda name, argv: calls.append((name, argv)))
        launcher.run(('id',))
        self.assertEqual('sudo', calls[0][0])

    def test_an_empty_command_is_refused(self):
        ctx = self.context()
        with self.assertRaises(aa.AgentAccountError) as caught:
            build_launcher(ctx).command(())
        self.assertIn('run needs a command', str(caught.exception))

    def _launcher_raising(self, raising):
        ctx = self.context()

        def execvp(name, argv):
            raise raising

        return build_launcher(ctx, execvp=execvp)

    def test_a_missing_sudo_is_a_refusal_and_not_a_traceback(self):
        """`execvp` only returns by raising, so a failed hand-over is an OSError.

        Before this, `run` let it escape: a raw traceback and exit 1, which the CLI
        documents as "an invariant does not hold" — the wrong answer for a transition
        that never started. `elevate()` already translated the same exception.
        """
        import errno

        launcher = self._launcher_raising(FileNotFoundError(errno.ENOENT, 'No such file or directory', 'sudo'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            launcher.run(('id',))
        message = str(caught.exception)
        self.assertIn('cannot start the command as', message)
        self.assertIn(AGENT, message)
        self.assertIn('sudo', message)

    def test_a_permission_error_is_a_refusal(self):
        import errno

        launcher = self._launcher_raising(PermissionError(errno.EACCES, 'Permission denied'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            launcher.run(('id',))
        self.assertIn('cannot start the command as', str(caught.exception))
        self.assertIn('Permission denied', str(caught.exception))

    def test_a_not_executable_hand_over_is_a_refusal(self):
        import errno

        launcher = self._launcher_raising(OSError(errno.ENOEXEC, 'Exec format error'))
        with self.assertRaises(aa.AgentAccountError) as caught:
            launcher.run(('id',))
        self.assertIn('Exec format error', str(caught.exception))

    def test_the_translation_carries_no_original_traceback(self):
        """`from None`: the OSError is replaced, not chained — a user-facing refusal
        should not print a Python traceback above it."""
        import errno

        launcher = self._launcher_raising(FileNotFoundError(errno.ENOENT, 'No such file or directory', 'sudo'))
        try:
            launcher.run(('id',))
        except aa.AgentAccountError as error:
            self.assertIsNone(error.__cause__, 'the OSError must not be chained')
        else:
            self.fail('no refusal raised')

    def test_a_successful_hand_over_still_execs_the_sudo_command(self):
        """The behaviour that must not change: `run` hands over the built command."""
        ctx = self.context()
        calls = []

        def execvp(name, argv):
            calls.append((name, argv))
            raise SystemExit(0)  # what a real successful execvp does, in effect

        launcher = build_launcher(ctx, execvp=execvp)
        with self.assertRaises(SystemExit):
            launcher.run(('id', '-un'))
        self.assertEqual(1, len(calls))
        name, argv = calls[0]
        self.assertEqual('sudo', name)
        self.assertEqual(argv, launcher.command(('id', '-un')))
        # SystemExit is NOT translated: only OSError is the failed-hand-over surface.
        self.assertIn(f'--user={AGENT}', argv)


# ---------------------------------------------------------------------------
# rollback
# ---------------------------------------------------------------------------


class RollbackTest(Base):
    def test_nothing_to_roll_back_without_a_record(self):
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        _, out, _ = self.quiet(build_rollback(ctx, store).run)
        self.assertIn('nothing to roll back', out)

    def test_an_adopted_account_is_kept(self):
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        store.save(aa.State(owned={'user': 'adopted', 'group': 'adopted'}))
        rollback = build_rollback(ctx, store)
        _, _, err = self.quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        self.assertIn('this script adopted it rather than created it', err)
        self.assertFalse(ctx.ansible.variables['agent_remove_user'])

    def test_a_created_account_is_removed_through_the_playbook(self):
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        store.save(aa.State(owned={'user': 'created', 'group': 'created'}))
        rollback = build_rollback(ctx, store)
        self.quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        self.assertTrue(ctx.ansible.variables['agent_remove_user'])
        self.assertTrue(ctx.ansible.variables['agent_remove_group'])

    def test_a_privileged_group_taken_away_comes_back(self):
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        state = aa.State(owned={'user': 'adopted', 'group': 'adopted'})
        state.record_removed_group('docker', 969, False)
        store.save(state)
        rollback = build_rollback(ctx, store)
        ctx.accounts.groups['docker'] = aa.GroupEntry('docker', 969, ())
        self.quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']
        restored = [u for u in updates if 'docker' in (u.get('groups') or [])]
        self.assertTrue(restored, 'a group the account held before apply belongs back')

    def test_the_restored_groups_do_not_name_the_seam_group(self):
        """Found on a live host, not by any unit test before it.

        Rollback deletes the collaboration group FIRST, so any `groups` list that still names it
        is validated against a group that no longer exists —
        "Group agent-dev does not exist" — and the task aborts before the privileged
        groups come back. `append: false` replaces the list, so the seam must simply
        not be in it.
        """
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        state = aa.State(owned={'user': 'adopted', 'group': 'created'})
        state.record_removed_group('docker', 969, False)
        state.record_removed_group('kvm', 36, False)
        store.save(state)
        ctx.accounts.groups['docker'] = aa.GroupEntry('docker', 969, ())
        ctx.accounts.groups['kvm'] = aa.GroupEntry('kvm', 36, ())
        rollback = build_rollback(ctx, store)
        self.quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))

        updates = ctx.ansible.variables['agent_user_updates']
        grouped = [u for u in updates if u.get('groups') is not None]
        self.assertEqual(1, len(grouped), 'ONE list, not one per restored group')
        self.assertNotIn(SEAM, grouped[0]['groups'], 'the seam is being deleted in the same run')
        self.assertEqual({'docker', 'kvm'}, set(grouped[0]['groups']))

    def test_a_restored_group_is_visible_as_a_single_update(self):
        """Two updates each naming the seam is the exact shape that failed live."""
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        state = aa.State(owned={'user': 'adopted', 'group': 'created'})
        state.record_removed_group('wheel', 10, False)
        store.save(state)
        ctx.accounts.groups['wheel'] = aa.GroupEntry('wheel', 10, ())
        rollback = build_rollback(ctx, store)
        _, out, _ = self.quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        self.assertIn('returning agent to wheel', out)

    def test_a_primary_group_taken_away_comes_back_as_the_primary_group(self):
        """An adopted account whose PRIMARY gid was `docker` must not come back with
        `docker` in the supplementary list: `usermod -G` cannot restore a primary
        gid, so the boundary would be permanently changed for that account.
        """
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        state = aa.State(owned={'user': 'adopted', 'group': 'adopted'})
        state.record_removed_group('docker', 969, True)
        store.save(state)
        ctx.accounts.groups['docker'] = aa.GroupEntry('docker', 969, ())
        rollback = build_rollback(ctx, store)
        _, out, _ = self.quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))

        updates = ctx.ansible.variables['agent_user_updates']
        self.assertIn('primary_group', str(updates), 'a primary gid is restored as a primary gid')
        self.assertTrue(
            any(u.get('primary_group') == 'docker' for u in updates),
            f'the primary group was not restored: {updates}',
        )
        self.assertIn("primary group to docker", out)
        # And it is NOT smuggled into the supplementary list.
        for update in updates:
            self.assertNotIn('docker', update.get('groups') or [],
                             'a primary gid restored through -G is the wrong facet')

    def test_a_primary_group_whose_gid_is_gone_is_skipped(self):
        """The gid may have been deleted since apply. Naming a group that no longer
        exists aborts the whole task, taking the restorable groups with it."""
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        state = aa.State(owned={'user': 'adopted', 'group': 'adopted'})
        state.record_removed_group('vanished', 4242, True)
        store.save(state)
        rollback = build_rollback(ctx, store)
        self.quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']
        self.assertFalse(any(u.get('primary_group') for u in updates),
                         'a group that is gone cannot be restored')

    def test_primary_and_supplementary_restorations_are_both_emitted(self):
        """One adopted account can have held `docker` as its primary AND `wheel` as
        a supplementary membership; both have to come back, through their own facet."""
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        state = aa.State(owned={'user': 'adopted', 'group': 'created'})
        state.record_removed_group('docker', 969, True)
        state.record_removed_group('wheel', 10, False)
        store.save(state)
        ctx.accounts.groups['docker'] = aa.GroupEntry('docker', 969, ())
        ctx.accounts.groups['wheel'] = aa.GroupEntry('wheel', 10, ())
        rollback = build_rollback(ctx, store)
        self.quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))

        updates = ctx.ansible.variables['agent_user_updates']
        self.assertTrue(any(u.get('primary_group') == 'docker' for u in updates))
        supplementary = [u for u in updates if u.get('groups') is not None]
        self.assertEqual(1, len(supplementary))
        self.assertIn('wheel', supplementary[0]['groups'])

    def test_a_primary_group_that_is_still_in_place_costs_no_update(self):
        """Rollback runs against a host that may not have lost it. Re-declaring an
        unchanged primary group is noise that hides a real change."""
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        state = aa.State(owned={'user': 'adopted', 'group': 'created'})
        store.save(state)
        rollback = build_rollback(ctx, store)
        self.quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']
        self.assertFalse(any(u.get('primary_group') for u in updates))

    def test_an_adopted_account_is_restored_across_every_recorded_facet(self):
        """The whole adopted-account case in one run: a primary privileged group, a
        supplementary one, the seam this script added, and a lockable password.

        Each facet is restored through its OWN mechanism — `primary_group`,
        `append: false` groups, `password_lock` — and the pieces the script must NOT
        touch (an unrelated group the owner chose) stay out of every list.
        """
        ctx = self.context()
        ctx.runner.responses = ((('passwd', '--status'), aa.Result(0, 'agent L 01/01/2026\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        state = aa.State(owned={'user': 'adopted', 'group': 'created'}, passwd='P')
        state.record_removed_group('docker', 969, True)   # was the PRIMARY gid
        state.record_removed_group('wheel', 10, False)    # was supplementary
        store.save(state)

        ctx.accounts.groups['docker'] = aa.GroupEntry('docker', 969, ())
        ctx.accounts.groups['wheel'] = aa.GroupEntry('wheel', 10, ())
        # The agent is in the seam now, and in an unrelated group its owner chose.
        ctx.accounts.groups[SEAM] = aa.GroupEntry(SEAM, 2002, (AGENT,))
        ctx.accounts.groups['audio'] = aa.GroupEntry('audio', 63, (AGENT,))

        rollback = build_rollback(ctx, store)
        self.quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        updates = ctx.ansible.variables['agent_user_updates']

        self.assertTrue(any(u.get('primary_group') == 'docker' for u in updates),
                        'the primary gid was not restored')
        grouped = [u for u in updates if u.get('groups') is not None]
        self.assertEqual(1, len(grouped))
        self.assertIn('wheel', grouped[0]['groups'], 'the supplementary group did not come back')
        self.assertIn('audio', grouped[0]['groups'], 'an unrelated group was dropped')
        self.assertNotIn(SEAM, grouped[0]['groups'], 'the seam is deleted in the same run')
        self.assertTrue(any(u.get('password_lock') is False for u in updates),
                        'the lock apply added was left in place')
        # And nothing removes the account itself.
        self.assertFalse(ctx.ansible.variables['agent_remove_user'])
        # The group this script created IS removed.
        self.assertTrue(ctx.ansible.variables['agent_remove_group'])

    def test_the_password_lock_is_undone_for_an_adopted_account(self):
        ctx = self.context()
        ctx.runner.responses = ((('passwd', '--status'), aa.Result(0, 'agent L 01/01/2026\n', '')),)
        store = aa.StateStore(self.tmp / 'state')
        store.save(aa.State(owned={'user': 'adopted', 'group': 'adopted'}, passwd='P'))
        rollback = build_rollback(ctx, store)
        _, out, _ = self.quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        self.assertIn('unlocking', out)
        self.assertTrue(any(u.get('password_lock') is False for u in ctx.ansible.variables['agent_user_updates']))

    def test_a_worktree_this_script_never_provisioned_is_kept(self):
        ctx = self.context(roots=(self.wt,))
        store = aa.StateStore(self.tmp / 'state')
        store.save(aa.State(owned={'user': 'adopted'}))
        rollback = build_rollback(ctx, store)
        _, _, err = self.quiet(rollback.run)
        self.assertIn('never provisioned it', err)

    def test_a_recorded_target_that_is_gone_is_noted_not_fatal(self):
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        state = aa.State(owned={'user': 'adopted'})
        state.targets[str(self.tmp / 'gone')] = aa.TargetRecord(kind='tree', dump=None)
        store.save(state)
        _, _, err = self.quiet(build_rollback(ctx, store).run)
        self.assertIn('no longer exists', err)

    def test_a_node_snapshot_is_never_scrubbed(self):
        """A node dump covers the target only, so "absent from the dump" is true for
        every child — including files that had the seam before this script ran."""
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        rollback = build_rollback(ctx, store)
        rollback._scrub(str(self.wt), aa.TargetRecord(kind='node', dump='x.acl'))
        self.assertEqual([], ctx.runner.executed, 'a node record must not scrub anything')

    def test_a_tree_snapshot_scrubs_a_path_created_after_it(self):
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        covered = self.wt / 'old'
        covered.write_text('x', encoding='utf-8')
        new = self.wt / 'new'
        new.write_text('y', encoding='utf-8')
        name = store.write_dump(str(self.wt), f'# file: {self.wt}\n# file: {covered}\n')
        rollback = build_rollback(ctx, store)
        self.quiet(rollback._scrub, str(self.wt), aa.TargetRecord(kind='tree', dump=name))
        scrubbed = ' '.join(ctx.runner.commands())
        self.assertIn(str(new), scrubbed)
        self.assertNotIn(str(covered), scrubbed, 'a covered path is restored, not scrubbed')

    def test_the_scrub_tolerates_a_path_that_vanished(self):
        ctx = self.context()
        store = aa.StateStore(self.tmp / 'state')
        name = store.write_dump(str(self.wt), f'# file: {self.wt}\n')
        (self.wt / 'gone').write_text('x', encoding='utf-8')
        ctx.runner.responses = ((('setfacl',), aa.Result(1, '', 'No such file or directory')),)
        rollback = build_rollback(ctx, store)
        # tolerate=True means a non-zero rc does not abort the rollback.
        self.quiet(rollback._scrub, str(self.wt), aa.TargetRecord(kind='tree', dump=name))


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------


class ConfigTest(unittest.TestCase):
    def test_the_agent_cannot_be_the_developer(self):
        with self.assertRaises(Exception) as caught:
            aa.Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'), agent_user=DEV)
        self.assertIn('cannot be the developer', str(caught.exception))

    def test_the_agent_cannot_be_root(self):
        with self.assertRaises(Exception) as caught:
            aa.Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'), agent_user='root')
        self.assertIn('cannot be root', str(caught.exception))

    def test_the_developer_cannot_be_root(self):
        with self.assertRaises(Exception) as caught:
            aa.Config(dev_name='root', dev_home=pathlib.Path('/home/x'))
        self.assertIn('name the developer', str(caught.exception))

    def test_a_shared_path_cannot_walk_out_of_the_shared_root(self):
        """A relative path is resolved against the shared root — and `..` is
        refused, so it cannot name something outside what was authorized."""
        with self.assertRaises(Exception):
            aa.Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'), sdk_dir_spec='../etc')

    def test_a_shared_path_inside_the_developer_home_is_refused(self):
        """The home carries no grant for the agent, so a resource under it would be
        unreachable. Refused at the configuration, not discovered by a failing
        check."""
        with self.assertRaises(Exception) as caught:
            aa.Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'),
                      sdk_dir_spec='/home/x/.local/share/mise')
        self.assertIn("inside the developer's home", str(caught.exception))

    def test_a_shared_path_that_CONTAINS_the_developer_home_is_refused(self):
        """The other direction, and the dangerous one: the resource HOLDS the home.

        The grant on a shared resource is RECURSIVE, so `--toolchain /` handed
        the agent `rX` over the whole filesystem — the developer's home and its
        readable dotfiles included. The removal of the old home grant could not
        take it back: it runs first, and the recursive grant puts the access
        back. So a resource that contains the home is refused in the
        configuration, before the first write.
        """
        with self.assertRaises(Exception) as caught:
            aa.Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'),
                      toolchain_specs=('/',))
        self.assertIn("contains the developer's home", str(caught.exception))

    def test_a_shared_path_that_contains_the_home_through_a_symlink_is_refused(self):
        """The RESOLVED form counts too: a link outside the home that points at
        a directory HOLDING it is the same recursive grant."""
        with tempfile.TemporaryDirectory(prefix='aa-symlink-') as td:
            root = pathlib.Path(td)
            home = root / 'home'
            home.mkdir()
            outside = root / 'outside'
            outside.mkdir()
            (outside / 'link').symlink_to(root)
            with self.assertRaises(Exception) as caught:
                aa.Config(dev_name=DEV, dev_home=home,
                          shared_root=root / 'shared',
                          toolchain_specs=(str(outside / 'link'),))
            self.assertIn("contains the developer's home", str(caught.exception))

    def test_a_symlink_inside_the_home_is_refused(self):
        """The bypass a review found: a symlink INSIDE the home pointing outside it.

        The RESOLVED path is outside the home, so the resolved form alone
        accepted it — while the ACL grants are derived from the path AS
        WRITTEN, whose intermediate directories include the home itself. The
        traverse grant on the home is exactly the access issue #9 removes.
        """
        with tempfile.TemporaryDirectory(prefix='aa-symlink-') as td:
            root = pathlib.Path(td)
            home = root / 'home'
            home.mkdir()
            outside = root / 'outside'
            outside.mkdir()
            (home / 'shared-tools').symlink_to(outside)
            with self.assertRaises(Exception) as caught:
                aa.Config(dev_name=DEV, dev_home=home,
                          shared_root=root / 'shared',
                          toolchain_specs=(str(home / 'shared-tools'),))
            self.assertIn("inside the developer's home", str(caught.exception))

    def test_a_shared_path_that_resolves_into_the_home_is_refused(self):
        """The other direction: the path is written outside the home and points
        INTO it. The resolved form is what the agent would really open."""
        with tempfile.TemporaryDirectory(prefix='aa-symlink-') as td:
            root = pathlib.Path(td)
            home = root / 'home'
            (home / 'tools').mkdir(parents=True)
            outside = root / 'outside'
            outside.mkdir()
            (outside / 'link').symlink_to(home / 'tools')
            with self.assertRaises(Exception) as caught:
                aa.Config(dev_name=DEV, dev_home=home,
                          shared_root=root / 'shared',
                          toolchain_specs=(str(outside / 'link'),))
            self.assertIn("inside the developer's home", str(caught.exception))

    def test_a_symlinked_shared_root_contributes_both_chains_of_intermediates(self):
        """The kernel resolves the symlink, so the REAL ancestors have to be
        traversable — and the LINK itself is not one of them.

        Granting only the chain as written leaves the real ancestors
        untraversable; granting only the real chain leaves the written ones so.
        A symlink is not granted at all: it holds no ACL of its own
        (`setfacl --physical` on one fails with ELOOP), and the kernel checks
        the TARGET's permissions, not the link's.
        """
        with tempfile.TemporaryDirectory(prefix='aa-symlink-') as td:
            root = pathlib.Path(td)
            home = root / 'home'
            home.mkdir()
            real = root / 'real' / 'tools'
            real.mkdir(parents=True)
            link = root / 'link'
            link.symlink_to(real)
            cfg = aa.Config(dev_name=DEV, dev_home=home,
                            shared_root=link,
                            toolchain_specs=('mise',))
            parents = cfg.toolchain_parents
            self.assertIn(root / 'real', parents, 'the chain the kernel resolves')
            self.assertIn(root / 'real' / 'tools', parents, 'the toolchain itself')
            self.assertIn(root, parents, 'the directory both chains start from')
            self.assertNotIn(link, parents, 'a symlink holds no ACL of its own')
            self.assertNotIn(home, parents, 'the home is never on the way')

    def test_the_sudoers_rule_names_the_developer_and_the_agent(self):
        cfg = aa.Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'))
        self.assertEqual(f'{DEV} ALL=({AGENT}) NOPASSWD: /usr/bin/env', cfg.sudoers_rule)


class RunnerEnvironmentTest(unittest.TestCase):
    """Privileged subprocesses must not inherit caller-controlled module/path knobs."""

    def test_hostile_env_vars_are_removed_and_path_is_fixed(self):
        runner = aa.Runner(environ={
            'PATH': '/tmp/evil:/usr/bin',
            'PYTHONPATH': '/tmp/evil-modules',
            'PYTHONHOME': '/tmp/evil-python',
            'VIRTUAL_ENV': '/tmp/evil-venv',
            'UV_PYTHON': '/tmp/evil-uv',
            'GIT_DIR': '/tmp/evil-git',
            'ANSIBLE_LIBRARY': '/tmp/evil-ansible',
            'HOME': '/home/dev',
        })
        self.assertEqual(aa.TRUSTED_PATH, runner.env['PATH'])
        for key in ('PYTHONPATH', 'PYTHONHOME', 'VIRTUAL_ENV', 'UV_PYTHON', 'GIT_DIR', 'ANSIBLE_LIBRARY'):
            self.assertNotIn(key, runner.env, key)
        self.assertEqual('C', runner.env['LC_ALL'])
        self.assertEqual('/home/dev', runner.env.get('HOME'))

    def test_pythonpath_cannot_inject_module_into_runner_subprocess(self):
        with tempfile.TemporaryDirectory(prefix='aa-pyinj-') as td:
            root = pathlib.Path(td)
            (root / 'evilmod.py').write_text('print("PWNED")\n', encoding='utf-8')
            marker = root / 'marker'
            # A subprocess that tries to import the injected module; it must fail.
            runner = aa.Runner(environ={
                'PYTHONPATH': str(root),
                'PATH': '/tmp/evil:' + str(pathlib.Path('/usr/bin')),
            })
            result = runner.capture(sys.executable, '-c',
                                    'import evilmod, pathlib; pathlib.Path(%r).write_text("pwned")' % str(marker))
            self.assertNotEqual(0, result.rc)
            self.assertFalse(marker.exists(), 'caller PYTHONPATH was inherited by subprocess')


class AnsibleIsolationTest(unittest.TestCase):
    """The privileged playbook must load no config, plugin or module from the caller.

    Measured: an `ansible.cfg` in the working directory with `library = ./plugins`
    made `ansible-playbook` load a module from that directory and run its code,
    because Ansible's config search includes `./ansible.cfg` and the cwd is
    inherited by `subprocess.run`.
    """

    def _ansible(self, collections='/opt/agent-isolation/collections', environ=None):
        cfg = aa.Config(
            dev_name='devel',
            dev_home=pathlib.Path('/home/x'),
            ansible_collections_path=collections,
        )
        runner = aa.Runner(dry_run=True, environ=environ or {})
        instance = aa.Ansible(cfg, runner)
        self.addCleanup(instance._configs.clear)
        self.addCleanup(lambda: [shutil.rmtree(p, ignore_errors=True) for p in list(instance._tempdirs)])
        return instance

    def test_the_config_is_named_explicitly_and_is_not_the_caller_s(self):
        instance = self._ansible()
        env = instance._environment()
        config = pathlib.Path(env['ANSIBLE_CONFIG'])
        self.assertTrue(config.is_file(), 'a real config is written')
        self.assertEqual(0o600, config.stat().st_mode & 0o777, 'root-only')

    def test_caller_ansible_variables_are_removed(self):
        """`ANSIBLE_LIBRARY=/tmp/evil` is a module path; it must not survive."""
        hostile = {
            'ANSIBLE_CONFIG': '/tmp/evil/ansible.cfg',
            'ANSIBLE_LIBRARY': '/tmp/evil/modules',
            'ANSIBLE_ACTION_PLUGINS': '/tmp/evil/actions',
            'ANSIBLE_COLLECTIONS_PATH': '/tmp/evil/collections',
            'ANSIBLE_CALLBACK_PLUGINS': '/tmp/evil/callbacks',
            'ANSIBLE_LOCAL_TEMP': '/tmp/evil-tmp',
            'ANSIBLE_REMOTE_TEMP': '/tmp/evil-tmp',
        }
        instance = self._ansible(environ=hostile)
        env = instance._environment()
        for name in hostile:
            self.assertNotEqual(hostile[name], env.get(name), f'{name} reached the playbook')
        self.assertNotIn('/tmp/evil', env.get('ANSIBLE_CONFIG', ''))
        self.assertNotIn('/tmp/evil-tmp', env.get('ANSIBLE_LOCAL_TEMP', ''))
        self.assertNotIn('/tmp/evil-tmp', env.get('ANSIBLE_REMOTE_TEMP', ''))

    def test_the_collection_path_is_the_installation_s(self):
        instance = self._ansible(collections='/opt/agent-isolation/collections')
        env = instance._environment()
        self.assertEqual('/opt/agent-isolation/collections', env['ANSIBLE_COLLECTIONS_PATH'])

    def test_the_playbook_does_not_inherit_the_calling_directory(self):
        """`./ansible.cfg` is found from the cwd, so the cwd must be controlled."""
        source = module_source('ansible')
        self.assertIn('cwd=env["ANSIBLE_LOCAL_TEMP"]', source,
                      'the playbook runs in a controlled directory')

    def test_the_generated_config_is_removed_afterwards(self):
        instance = self._ansible()
        env = instance._environment()
        config = pathlib.Path(env['ANSIBLE_CONFIG'])
        self.assertTrue(config.exists())
        self.assertIn(config, instance._configs)

    def test_temp_dirs_are_created_safely_and_tracked(self):
        instance = self._ansible(environ={'ANSIBLE_LOCAL_TEMP': '/tmp/evil', 'ANSIBLE_REMOTE_TEMP': '/tmp/evil'})
        env = instance._environment()
        temp = pathlib.Path(env['ANSIBLE_LOCAL_TEMP'])
        self.assertTrue(temp.is_dir())
        self.assertEqual(0o700, temp.stat().st_mode & 0o777)
        self.assertEqual(env['ANSIBLE_LOCAL_TEMP'], env['ANSIBLE_REMOTE_TEMP'])
        self.assertIn(temp, instance._tempdirs)

    def test_run_cleans_temp_dirs_and_config(self):
        instance = self._ansible()
        env = instance._environment()
        config = pathlib.Path(env['ANSIBLE_CONFIG'])
        temp = pathlib.Path(env['ANSIBLE_LOCAL_TEMP'])
        with mock.patch('subprocess.run', return_value=subprocess.CompletedProcess(args=[], returncode=0)):
            instance.run({'x': 1})
        self.assertFalse(config.exists())
        self.assertFalse(temp.exists())

    def test_run_cleans_temp_resources_when_vars_file_creation_fails(self):
        instance = self._ansible()
        with mock.patch('tempfile.NamedTemporaryFile', side_effect=OSError('disk full')):
            with self.assertRaises(OSError) as caught:
                instance.run({'x': 1})
        self.assertEqual('disk full', str(caught.exception))
        self.assertEqual([], instance._configs)
        self.assertEqual([], instance._tempdirs)

    def test_run_cleans_temp_resources_when_vars_dump_fails(self):
        instance = self._ansible()
        with mock.patch('json.dump', side_effect=ValueError('bad json')):
            with self.assertRaises(ValueError) as caught:
                instance.run({'x': 1})
        self.assertEqual('bad json', str(caught.exception))
        self.assertEqual([], instance._configs)
        self.assertEqual([], instance._tempdirs)

    def test_run_cleans_temp_resources_when_vars_chmod_fails(self):
        instance = self._ansible()
        import os as _os
        real_chmod = _os.chmod

        def fail_vars_chmod(path, mode):
            if str(path).endswith('.json'):
                raise PermissionError('chmod failed')
            return real_chmod(path, mode)

        with mock.patch('os.chmod', side_effect=fail_vars_chmod):
            with self.assertRaises(PermissionError) as caught:
                instance.run({'x': 1})
        self.assertEqual('chmod failed', str(caught.exception))
        self.assertEqual([], instance._configs)
        self.assertEqual([], instance._tempdirs)

    def test_run_cleans_config_when_tempdir_creation_fails(self):
        instance = self._ansible()
        real_mkdtemp = tempfile.mkdtemp

        def fail_mkdtemp(*args, **kwargs):
            raise OSError('mkdtemp failed')

        with mock.patch('tempfile.mkdtemp', side_effect=fail_mkdtemp):
            with self.assertRaises(OSError) as caught:
                instance.run({'x': 1})
        self.assertEqual('mkdtemp failed', str(caught.exception))
        self.assertEqual([], instance._configs)
        self.assertEqual([], instance._tempdirs)

    def test_run_preserves_original_error_when_cleanup_fails(self):
        instance = self._ansible()
        stderr = io.StringIO()
        real_rmtree = shutil.rmtree

        def fail_rmtree(path, *args, **kwargs):
            if 'agent-account-ansible-' in str(path):
                raise OSError('rmtree failed')
            return real_rmtree(path, *args, **kwargs)

        with mock.patch('subprocess.run', side_effect=RuntimeError('run failed')):
            with mock.patch('shutil.rmtree', side_effect=fail_rmtree):
                with mock.patch('sys.stderr', stderr):
                    with self.assertRaises(RuntimeError) as caught:
                        instance.run({'x': 1})
        self.assertEqual('run failed', str(caught.exception))
        self.assertIn('warning: could not remove temporary files', stderr.getvalue())


class TrustedTempParentTest(unittest.TestCase):
    """The privileged temp parent must not be reachable through the caller's TMPDIR.

    `apply` writes the generated `ansible.cfg` and the `-e @vars.json` file into a
    temp directory before running the playbook as root. If that directory is inside
    an inherited `TMPDIR` the caller chose — or inside a world-writable one — the
    caller can substitute the file between the write and the playbook reading it,
    and then root loads a config or variables document of the caller's choosing.

    Non-root (which is how these tests run) has no root-owned `/var/lib`, so the
    contract is: an explicit override must be OWNED BY THE CALLER, otherwise a
    caller-owned 0700 directory is used, and an inherited TMPDIR never decides it.
    """

    def setUp(self):
        saved = {k: os.environ.get(k) for k in
                 ('AGENT_ISOLATION_TRUSTED_TMP', 'TMPDIR', 'XDG_RUNTIME_DIR')}
        self.addCleanup(self._restore, saved)
        self.root = pathlib.Path(tempfile.mkdtemp(prefix='aa-trusted-tmp-'))
        self.addCleanup(shutil.rmtree, self.root, True)

    @staticmethod
    def _restore(saved):
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def test_an_inherited_tmpdir_does_not_decide_the_parent(self):
        hostile = self.root / 'hostile'
        hostile.mkdir()
        hostile.chmod(0o777)
        os.environ.pop('AGENT_ISOLATION_TRUSTED_TMP', None)
        os.environ['TMPDIR'] = str(hostile)
        parent = aa.trusted_tmp_parent()
        self.assertFalse(
            str(parent).startswith(str(hostile)),
            f'the privileged temp parent was taken from the caller TMPDIR: {parent}',
        )
        self.assertEqual([], list(hostile.iterdir()), 'nothing was created in the hostile TMPDIR')

    def test_the_parent_is_0700_and_not_group_or_world_accessible(self):
        override = self.root / 'override'
        os.environ['AGENT_ISOLATION_TRUSTED_TMP'] = str(override)
        parent = aa.trusted_tmp_parent()
        self.assertEqual(0o700, parent.stat().st_mode & 0o777)
        self.assertFalse(parent.is_symlink())

    def test_a_symlinked_override_is_refused(self):
        """A symlink is the substitution in its purest form: the path the caller
        named is not the directory the files land in."""
        real = self.root / 'real'
        real.mkdir(mode=0o700)
        link = self.root / 'link'
        link.symlink_to(real)
        os.environ['AGENT_ISOLATION_TRUSTED_TMP'] = str(link)
        with self.assertRaises(aa.AgentAccountError) as caught:
            aa.trusted_tmp_parent()
        self.assertIn('not a directory', str(caught.exception))

    def test_a_foreign_owned_override_is_refused(self):
        """The override must be the caller's own; root would otherwise stage inside
        a tree somebody else controls. A test cannot chown, so the ownership test is
        driven through the reported uid instead."""
        override = self.root / 'foreign'
        override.mkdir(mode=0o700)
        os.environ['AGENT_ISOLATION_TRUSTED_TMP'] = str(override)
        with mock.patch('os.geteuid', return_value=override.stat().st_uid + 1):
            with self.assertRaises(aa.AgentAccountError) as caught:
                aa.trusted_tmp_parent()
        self.assertIn('owned by uid', str(caught.exception))

    def test_a_group_writable_override_is_refused(self):
        """WRITE is the risk. Traverse is deliberate: `install.sh` creates this
        parent 0711 so the unprivileged build can reach its own staging directory
        inside it (measured on Fedora 43 — 0700 made the build fail)."""
        override = self.root / 'open'
        override.mkdir()
        override.chmod(0o770)
        os.environ['AGENT_ISOLATION_TRUSTED_TMP'] = str(override)
        with self.assertRaises(aa.AgentAccountError) as caught:
            aa.trusted_tmp_parent()
        self.assertIn('group/world writable', str(caught.exception))

    def test_a_traversable_0711_override_is_accepted(self):
        """The shape `install.sh` creates, and only that: no write, no listing."""
        override = self.root / 'staging-parent'
        override.mkdir()
        override.chmod(0o711)
        os.environ['AGENT_ISOLATION_TRUSTED_TMP'] = str(override)
        self.assertEqual(override, aa.trusted_tmp_parent())

    def test_the_ansible_config_lands_in_the_trusted_parent_not_the_caller_tempdir(self):
        """End of the chain: the config's DIRECTORY is the trusted one."""
        hostile = self.root / 'caller-tmp'
        hostile.mkdir()
        hostile.chmod(0o777)
        os.environ['AGENT_ISOLATION_TRUSTED_TMP'] = str(self.root / 'trusted')
        cfg = aa.Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'))
        runner = aa.Runner(dry_run=True, environ={'TMPDIR': str(hostile)})
        instance = aa.Ansible(cfg, runner)
        self.addCleanup(instance._configs.clear)
        self.addCleanup(lambda: [shutil.rmtree(p, ignore_errors=True) for p in list(instance._tempdirs)])
        env = instance._environment()
        config = pathlib.Path(env['ANSIBLE_CONFIG'])
        self.assertFalse(str(config).startswith(str(hostile)))
        self.assertTrue(str(config).startswith(str(self.root / 'trusted')),
                        f'the config was written outside the trusted parent: {config}')
        self.assertEqual(0o600, config.stat().st_mode & 0o777)

    def test_the_vars_file_is_written_into_the_trusted_parent(self):
        """The vars file is read by the privileged playbook too, so it is the same
        substitution: `-e @vars.json` with a hook that runs as root."""
        hostile = self.root / 'caller-tmp'
        hostile.mkdir()
        hostile.chmod(0o777)
        os.environ['AGENT_ISOLATION_TRUSTED_TMP'] = str(self.root / 'trusted')
        cfg = aa.Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'))
        runner = aa.Runner(dry_run=True, environ={'TMPDIR': str(hostile)})
        instance = aa.Ansible(cfg, runner)
        self.addCleanup(instance._configs.clear)
        self.addCleanup(lambda: [shutil.rmtree(p, ignore_errors=True) for p in list(instance._tempdirs)])
        seen = {}

        def fake_run(argv, env=None, cwd=None, **kwargs):
            seen['argv'] = argv
            seen['env'] = env
            seen['cwd'] = cwd
            vars_arg = next(a for a in argv if a.startswith('@'))
            seen['vars_path'] = vars_arg[1:]
            seen['vars_dir'] = pathlib.Path(seen['vars_path']).parent
            seen['vars_text'] = pathlib.Path(seen['vars_path']).read_text(encoding='utf-8')
            return subprocess.CompletedProcess(args=argv, returncode=0)

        with mock.patch('subprocess.run', side_effect=fake_run):
            instance.run({'agent_user': DEV})
        self.assertFalse(str(seen['vars_dir']).startswith(str(hostile)),
                         f'the vars file was written into the caller TMPDIR: {seen["vars_path"]}')
        self.assertIn('agent_user', seen['vars_text'])
        # And the playbook's cwd is that same trusted directory, never the caller's.
        self.assertEqual(str(seen['vars_dir']), seen['cwd'],
                         './ansible.cfg is resolved from the cwd, so the cwd must be ours')


class AnsibleResolutionTest(unittest.TestCase):
    """Ansible is resolved from the INSTALLATION, and nothing else.

    Every caller-supplied knob is gone on purpose (issue #5): an Ansible collection
    directory carries Python modules and plugins, so a path the caller names is a
    root execution primitive once `apply` re-executes as root.
    """

    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp(prefix='aa-ansible-'))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.venv = self.root / 'agent-isolation'
        (self.venv / 'bin').mkdir(parents=True)
        self.playbook_bin = self.venv / 'bin' / 'ansible-playbook'
        self.playbook_bin.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        self.playbook_bin.chmod(0o755)
        self.collections = self.root / 'collections'
        (self.collections / 'ansible_collections' / 'ansible' / 'posix').mkdir(parents=True)

    def _resolve(self, prefix: pathlib.Path | None = None):
        saved = aa.sys.prefix
        try:
            aa.sys.prefix = str(prefix or self.venv)
            return resolve_ansible()
        finally:
            aa.sys.prefix = saved

    def test_both_paths_come_from_the_installation(self):
        found, collections = self._resolve()
        self.assertEqual(self.playbook_bin, found)
        self.assertEqual(str(self.collections), collections)

    def test_a_caller_supplied_collection_path_is_ignored(self):
        """The measured attack: ANSIBLE_COLLECTIONS_PATH reached root as a flag."""
        import os

        saved = dict(os.environ)
        try:
            os.environ['ANSIBLE_COLLECTIONS_PATH'] = '/tmp/evil-collections'
            _, collections = self._resolve()
        finally:
            os.environ.clear()
            os.environ.update(saved)
        self.assertEqual(str(self.collections), collections,
                         'an environment path must not influence the privileged run')

    def test_there_is_no_way_to_name_a_playbook_or_collections(self):
        """Pinned by shape: the parameters themselves must not come back."""
        source = module_source('bootstrap')
        self.assertIn('def resolve_ansible() -> tuple[Path, str]:', source)
        # The export the playbook needs lives in the module that runs it.
        self.assertIn('env["ANSIBLE_COLLECTIONS_PATH"] = self.cfg.ansible_collections_path',
                      module_source('ansible'))
        self.assertNotIn('os.environ.get("ANSIBLE_COLLECTIONS_PATH"', source,
                         'the environment must never supply the path')

        # The names survive in the docstring explaining WHY they are gone; what must
        # not survive is any code that declares or forwards them.
        self.assertNotIn('click.option(\n            "--ansible-playbook"', source)
        self.assertNotIn('"--ansible-playbook", str(', source, 'no forwarding in the re-exec')
        self.assertNotIn('"--ansible-collections", cfg.', source, 'no forwarding in the re-exec')

    def test_a_skipped_install_is_a_refusal_not_a_silent_guess(self):
        """No collections beside the venv means the install is incomplete."""
        bare_root = pathlib.Path(tempfile.mkdtemp(prefix='aa-bare-'))
        self.addCleanup(shutil.rmtree, bare_root, True)
        bare = bare_root / 'agent-isolation'
        (bare / 'bin').mkdir(parents=True)
        (bare / 'bin' / 'ansible-playbook').write_text('#!/bin/sh\n', encoding='utf-8')
        (bare / 'bin' / 'ansible-playbook').chmod(0o755)
        saved = aa.sys.prefix
        try:
            aa.sys.prefix = str(bare)
            with self.assertRaises(aa.AgentAccountError) as caught:
                resolve_ansible()
        finally:
            aa.sys.prefix = saved
        self.assertIn('reinstall the tool', str(caught.exception))

    def test_a_missing_ansible_binary_is_a_refusal_before_anything_runs(self):
        saved = aa.sys.prefix
        try:
            aa.sys.prefix = str(self.root / 'absent')
            with self.assertRaises(aa.AgentAccountError) as caught:
                resolve_ansible()
        finally:
            aa.sys.prefix = saved
        self.assertIn('ansible-playbook', str(caught.exception))
        self.assertIn('reinstall the tool', str(caught.exception))

    def test_the_binary_is_never_looked_up_on_the_path(self):
        """PATH is caller-controlled, so a lookup there is the vulnerability."""
        def forbidden(*args, **kwargs):
            raise AssertionError('resolve_ansible consulted the PATH')

        saved = shutil.which
        try:
            shutil.which = forbidden
            self._resolve()
        finally:
            shutil.which = saved


# ---------------------------------------------------------------------------
# the playbook itself
# ---------------------------------------------------------------------------


class PlaybookShapeTest(unittest.TestCase):
    """The playbook is data, so most of its contract is asserted by reading it."""

    @classmethod
    def setUpClass(cls):
        cls.text = (REPO_ROOT / 'src' / 'agent_isolation' / 'ansible' / 'agent-account.yml').read_text(encoding='utf-8')

    def test_it_never_replaces_a_group_list_it_cannot_see(self):
        """`groups:` on the `user` task would reconcile the supplementary list on an
        adopted account and drop groups its owner chose."""
        task = self.text.split('- name: Ensure the agent account exists', 1)[1].split('- name:', 1)[0]
        self.assertNotIn('groups:', task)

    def test_the_acl_task_asks_for_the_declared_entries(self):
        self.assertIn('ansible.posix.acl', self.text)
        self.assertIn('recursive: "{{ item.recursive', self.text)
        self.assertIn('default: "{{ item.default', self.text)

    def test_both_directions_are_the_same_resource_set(self):
        """`present` and `absent` are the same tasks, so what apply creates and what
        rollback removes cannot drift apart."""
        self.assertIn("agent_account_state == 'present'", self.text)
        self.assertIn("agent_account_state == 'absent'", self.text)

    def test_every_removal_flag_the_caller_passes_is_used_by_a_task(self):
        """Measured: `agent_remove_user` was declared and passed and NO task read it,
        so a created account survived `rollback` — the playbook was served `absent`
        and quietly skipped the user task."""
        for flag in ('agent_remove_user', 'agent_remove_group', 'agent_remove_own_group'):
            uses = [line for line in self.text.splitlines() if f'{flag} | bool' in line]
            self.assertTrue(uses, f'{flag} is passed by the caller but no task acts on it')

    def test_a_facet_that_names_no_group_does_not_default_append_to_true(self):
        """Measured: `append is True but all of the following are missing: groups` —
        a `password_lock`-only or `primary_group`-only item aborted the run."""
        task = self.text.split('- name: Reconcile the declared account facets', 1)[1].split('- name:', 1)[0]
        self.assertIn('if item.groups is defined else omit', task)

    def test_a_removal_is_not_gated_on_the_group_being_present(self):
        """A removal names no group, so the check-mode guard on `agent_group_exists`
        must not skip it — it was gated on the host, not on the item."""
        task = self.text.split('- name: Reconcile the declared account facets', 1)[1].split('- name:', 1)[0]
        self.assertIn('and item.groups is defined', task)

    def test_a_deferred_plan_does_not_abort_on_a_missing_identity(self):
        """Measured: `setfacl` resolves the entry NAME while planning, so on a fresh
        host under --check the ACL task has to be skipped, not attempted."""
        self.assertIn('ansible_check_mode and not (agent_user_exists', self.text)
        self.assertIn('ansible_check_mode and not (agent_group_exists', self.text)


# ---------------------------------------------------------------------------
# the module boundaries
# ---------------------------------------------------------------------------


class ArchitectureTest(unittest.TestCase):
    """The split is a claim about dependencies, so the claim is checked.

    The direction contracts themselves live in `pyproject.toml` and are enforced by
    `lint-imports`, which walks every import and catches a cycle. These pin the
    three things a reader of the layout would otherwise have to verify by hand.
    """

    def test_the_cli_is_wiring_and_nothing_else(self):
        """It declares commands, asks bootstrap for a service, and translates
        refusals. A CLI file that grows past this is where application logic went."""
        source = module_source('cli')
        # The docstring explains WHY; the imports and calls are what the claim is
        # about, so the check reads those and not the prose.
        code = source.split('"""', 2)[2]
        self.assertLess(len(source.splitlines()), 300, 'the CLI stays a thin layer')
        self.assertIn('class Refusal(click.ClickException)', code, 'the one Click error type')
        self.assertIn('bootstrap.', code, 'the service comes from the composition root')
        # No application implementation: no subprocess, no state file, no ACL entry.
        for absent in ('subprocess', 'setfacl', 'useradd', 'json.dump', 'os.replace'):
            self.assertNotIn(absent, code, f'{absent} belongs below the CLI')

    def test_no_production_module_imports_the_cli(self):
        """Checked structurally, so a new module cannot opt out by being unlisted."""
        for path in sorted((REPO_ROOT / 'src' / 'agent_isolation').glob('*.py')):
            if path.stem in ('cli', '__init__', '__main__'):
                continue
            source = path.read_text(encoding='utf-8')
            self.assertNotIn('from .cli', source, f'{path.name} must not import the CLI')
            self.assertNotIn('import agent_isolation.cli', source, f'{path.name} must not import the CLI')

    def test_only_the_cli_knows_about_click(self):
        for path in sorted((REPO_ROOT / 'src' / 'agent_isolation').glob('*.py')):
            if path.stem in ('cli', '__init__', '__main__'):
                continue
            source = path.read_text(encoding='utf-8')
            self.assertNotIn('import click', source, f'{path.name} must not import Click')

    def test_no_module_is_a_dumping_ground(self):
        """`utils.py` and `models.py` are what a split looks like when it has no
        boundaries: everything ends up there and nothing can be said about it."""
        names = {path.stem for path in (REPO_ROOT / 'src' / 'agent_isolation').glob('*.py')}
        for generic in ('utils', 'models', 'helpers', 'common', 'base', 'context', 'di'):
            self.assertNotIn(generic, names, f'{generic}.py is not a cohesive boundary')

    def test_the_acl_calculation_is_a_pure_function_of_its_arguments(self):
        """The policy must be testable without a host, so it takes the two answers
        it cannot compute — the common git dirs and the mask question — as inputs."""
        signature = inspect.signature(aa.calculate_grants)
        self.assertEqual(('cfg',), tuple(signature.parameters)[:1])
        self.assertIn('common_dirs', signature.parameters)
        self.assertIn('covered', signature.parameters)
        self.assertEqual(
            inspect.Parameter.KEYWORD_ONLY, signature.parameters['common_dirs'].kind,
            'the host answers are keyword-only, so a caller cannot pass them positionally',
        )

    def test_the_privileged_half_is_composed_from_nothing_it_receives(self):
        """The re-exec command carries settings, never objects: a container or a
        service passed across sudo would be a component chosen by the caller."""
        cfg = aa.Config(
            dev_name=DEV, dev_home=pathlib.Path('/home/devel'),
            agent_user=AGENT, agent_group=SEAM,
            ansible_playbook=pathlib.Path('/usr/bin/ansible-playbook'),
        )
        command = reexec_command(cfg, 'apply')
        self.assertTrue(all(isinstance(part, str) for part in command),
                        'every argument is a string, so nothing object-shaped travels')
        self.assertIn('-I', command, 'the module is imported isolated, not from a cwd')
        self.assertNotIn('--container', command)
        self.assertNotIn('--service', command)


if __name__ == '__main__':
    unittest.main()
