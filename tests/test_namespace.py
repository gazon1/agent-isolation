"""The filesystem VIEW: the namespace, and what it really does to the host.

Two kinds of test, and the second kind is the one that matters:

* the argv the launcher builds — the shape of the contract;
* the real `bwrap`, run on this host, against the argv the launcher built —
  the contract itself.

The second kind is the boundary the issue asks for: a denied read of a known
path, a read-only resource that cannot be written, a worktree that can be, and
a host where the namespace cannot be built at all.
"""

import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from agent_isolation import acl
from agent_isolation.acl import AclEntry, system_user_name
from agent_isolation.errors import AgentAccountError
from agent_isolation.git import Git
from agent_isolation.namespace import (
    BWRAP,
    MECHANISM,
    NAMESPACE_KNOBS,
    RUNTIME_DIRECTORIES,
    runtime_baseline,
    unavailable_reason,
)
from agent_isolation.policy import ExecutionPlan, read_manifest
from agent_isolation.runner import Runner
from support.builders import build_launcher, declared_grants, make_context
from support.fakes import AGENT, FakeDeviceReader, device_facts


def _namespace_works() -> bool:
    """Can this host build a user namespace at all?

    Measured, not assumed: a disabled `max_user_namespaces`, or an AppArmor
    profile that refuses unprivileged namespaces, makes bubblewrap fail — and a
    test that assumes otherwise is a test that fails on somebody else's
    machine.

    The probe is the namespace the launcher really builds — the runtime
    baseline, not a read-only copy of the whole host — so a host that can hold
    one can hold the other.
    """
    try:
        result = subprocess.run(
            [BWRAP, "--unshare-user", "--die-with-parent", *runtime_baseline(), "--proc", "/proc", "--dev", "/dev", "true"],
            capture_output=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


needs_bubblewrap = pytest.mark.skipif(
    not _namespace_works(), reason="bubblewrap cannot build a user namespace on this host"
)


def namespace_of(command):
    """The bubblewrap invocation and the environment the launcher built.

    Taken out of the launcher's own argv, so the test exercises the boundary
    the tool builds and not a hand-written imitation of it.
    """
    start = command.index(BWRAP)
    end = command.index("--", start)
    env = {}
    for part in command[command.index("-i") + 1 : start]:
        name, _, value = part.partition("=")
        env[name] = value
    return [BWRAP, *command[start + 1 : end]], env


def mounts(argv):
    """The mounts the namespace asks for, as (option, source, destination)."""
    found = []
    index = 0
    while index < len(argv):
        option = argv[index]
        if option in ("--bind", "--ro-bind", "--dev-bind"):
            found.append((option, argv[index + 1], argv[index + 2]))
            index += 3
        elif option == "--tmpfs":
            found.append((option, argv[index + 1], argv[index + 1]))
            index += 2
        else:
            index += 1
    return found


def inside(command, script):
    """Run a script INSIDE the namespace the launcher built."""
    argv, env = namespace_of(command)
    return subprocess.run(
        [*argv, "--", "/bin/sh", "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def plan_for(tree):
    return ExecutionPlan(read_write_paths=(tree.wt,))


def _undeclared_host_directory(argv):
    """A host directory that the namespace does NOT carry, or None.

    Picked from the namespace's own argv rather than hard-coded: a directory
    that happens to be an ANCESTOR of a declared path is created inside the
    namespace — the mount point's parents are — so only a directory nothing
    points into is really hidden.
    """
    destinations = [Path(destination) for _, _, destination in mounts(argv)]
    for candidate in ('/var/lib', '/opt', '/srv', '/root', '/mnt', '/media'):
        path = Path(candidate)
        if not path.is_dir():
            continue
        if any(path == destination or path in destination.parents for destination in destinations):
            continue
        return candidate
    return None


def _git(cwd, *args):
    subprocess.run(['git', *args], cwd=cwd, check=True, capture_output=True, text=True)


@dataclass
class Repository:
    """A real repository: a plain worktree with a commit, and a linked one."""

    tmp: Path
    main: Path
    linked: Path
    common: Path


@pytest.fixture
def repository(tmp_path):
    """A real git repository.

    The Git boundary is only measurable against a real one: a plain worktree
    keeps its index in `.git/` itself, a linked one in `.git/worktrees/<name>/`,
    and that difference decides what git can do inside the namespace.
    """
    main = tmp_path / 'main'
    main.mkdir()
    _git(main, 'init', '-b', 'main')
    _git(main, 'config', 'user.email', 'developer@example.com')
    _git(main, 'config', 'user.name', 'Developer')
    (main / 'file.txt').write_text('work\n', encoding='utf-8')
    _git(main, 'add', 'file.txt')
    _git(main, 'commit', '-m', 'first')
    linked = tmp_path / 'linked'
    _git(main, 'worktree', 'add', '-b', 'feature', str(linked))
    return Repository(tmp=tmp_path, main=main, linked=linked, common=main / '.git')


def host_for(repository, roots=()):
    """A host around a real repository: the developer's home, the agent's home
    and the SHARED ROOT the toolchains live in.

    The toolchains are under the shared root and not in the developer's home:
    the home carries no grant for the agent (issue #9), so a resource inside it
    would be unreachable.
    """
    home = repository.tmp / 'home'
    agent_home = repository.tmp / 'agent'
    shared = repository.tmp / 'shared'
    for relative in ('Android/Sdk', 'mise', 'bin'):
        (shared / relative).mkdir(parents=True)
    # The developer's home EXISTS: the namespace hides it behind a tmpfs, and
    # `bwrap --tmpfs <path>` mounts over a path it can create — under the
    # read-only host root it cannot. A home that was never made was a test
    # that measured bubblewrap's refusal to create a mount point instead of
    # the boundary under test. On a host where unprivileged namespaces work,
    # that failure looked like a broken boundary; where they do not, the test
    # was skipped and nobody saw it.
    home.mkdir()
    agent_home.mkdir(mode=0o700)
    return make_context(
        dev_home=home,
        agent_home=str(agent_home),
        shared_root=shared,
        roots=roots,
    )


def real_git(host):
    """The Git that asks this host, not the fake one: a repository's common
    directory is a fact about the repository."""
    return Git(Runner(), accounts=host.accounts, agent_user=AGENT)


class TestTheShapeOfTheNamespace:
    """What the launcher asks bubblewrap for."""

    def test_the_developers_home_is_hidden_and_the_approved_resources_come_back(self, tree):
        """The home is an empty tmpfs; the SDK and the toolchains are bound back
        into it, read-only."""
        ctx = tree.context()
        command = build_launcher(ctx, plan=plan_for(tree)).command(('true',))
        asked = mounts(namespace_of(command)[0])

        assert ('--tmpfs', str(tree.home), str(tree.home)) in asked, asked
        for directory in ctx.cfg.read_dirs:
            assert ('--ro-bind', str(directory), str(directory)) in asked, asked
        # Nothing of the developer's home is bound back WRITABLE.
        writable = [entry for entry in asked if entry[0] == '--bind' and entry[1].startswith(str(tree.home))]
        assert writable == [], writable

    def test_the_worktree_is_writable_and_the_git_boundary_is_the_acl_one(self, tree):
        """The tree is read-write; the common directory is read-only, its four
        git subdirectories are not, and `config` and `hooks` are not either."""
        ctx = tree.context()
        command = build_launcher(ctx, plan=plan_for(tree)).command(('true',))
        asked = mounts(namespace_of(command)[0])

        assert ('--bind', str(tree.wt), str(tree.wt)) in asked, asked
        assert ('--ro-bind', str(tree.common), str(tree.common)) in asked, asked
        assert ('--bind', str(tree.common / 'objects'), str(tree.common / 'objects')) in asked, asked
        for protected in ('config', 'hooks'):
            path = tree.common / protected
            assert ('--ro-bind', str(path), str(path)) in asked, asked

    def test_the_agent_home_and_the_private_directories(self, tree):
        """The agent keeps its own home, and gets a private /tmp and /dev."""
        ctx = tree.context()
        argv = namespace_of(build_launcher(ctx, plan=plan_for(tree)).command(('true',)))[0]
        asked = mounts(argv)

        assert ('--bind', str(tree.agent_home), str(tree.agent_home)) in asked, asked
        assert ('--tmpfs', '/tmp', '/tmp') in asked, asked
        assert '--dev' in argv, argv

    def test_the_mechanism_is_reported(self, tree, capsys):
        """The launcher says what it is enforcing, before the hand-over."""
        ctx = tree.context()
        build_launcher(ctx, execvp=lambda name, argv: None, plan=plan_for(tree)).run(('true',))
        assert MECHANISM in capsys.readouterr().err

    def test_the_host_root_is_not_bound_and_the_runtime_baseline_is_named(self, tree):
        """The whole host is not exposed; the system the agent runs on is.

        A read-only binding of `/` would still SHOW the agent every file the
        developer keeps, and visibility is what the boundary is about. So the
        runtime baseline is a list of paths, and the host root is not among
        them.
        """
        ctx = tree.context()
        argv = namespace_of(build_launcher(ctx, plan=plan_for(tree)).command(('true',)))[0]
        asked = mounts(argv)

        assert ('--ro-bind', '/', '/') not in asked, asked
        assert not any(source == '/' and destination == '/' for _, source, destination in asked), asked
        destinations = {destination for _, _, destination in asked}
        for directory in RUNTIME_DIRECTORIES:
            if Path(directory).exists():
                # Bound at its OWN path: the namespace keeps the conventional
                # name, and the SOURCE is the host's own layout under it.
                assert directory in destinations, asked
        # And the process tree's own /proc: without it a program cannot find
        # its own pid, its limits or its cgroup.
        assert '--proc' in argv and argv[argv.index('--proc') + 1] == '/proc', argv

    def test_the_runtime_baseline_names_only_paths_that_exist(self):
        """A baseline entry that the host does not have is skipped, not bound.

        The baseline is read from the host, so it carries the host's own
        layout: a host that keeps its libraries somewhere else gets them from
        there, and a host without `/etc/machine-id` does not get one.
        """
        baseline = runtime_baseline()

        for option, source, destination in mounts([*baseline, "--", "true"]):
            assert option == '--ro-bind', baseline
            assert Path(source).exists(), baseline
            assert Path(destination).exists(), baseline


class TestTheWritableTrees:
    """What the launch may write — with a plan and without one."""

    def test_a_launch_without_a_plan_may_still_write_the_worktree_it_starts_in(self, tree, monkeypatch):
        """Without a project manifest there is no resolved policy to say which
        tree may be written, and a namespace that made the whole host
        read-only would take away the write the ACL layer grants the roots it
        was applied to. The tree the developer launched from is that tree."""
        monkeypatch.chdir(tree.wt)
        ctx = tree.context()
        asked = mounts(namespace_of(build_launcher(ctx).command(('true',)))[0])

        assert ('--bind', str(tree.wt), str(tree.wt)) in asked, asked

    def test_a_launch_from_a_subdirectory_writes_the_worktree_it_is_in(self, tree, monkeypatch):
        """A directory inside a worktree belongs to that worktree.

        Git writes into the worktree's ROOT and the ACL layer was applied to
        that root, so a launch from `wt/src` must bind `wt`. It used to look
        for `.git` in the directory itself, found none, and mounted nothing
        writable — and the developer's home, hidden behind the namespace's
        tmpfs, then hid the worktree the agent was sent to work in.
        """
        sub = tree.wt / 'src'
        sub.mkdir()
        monkeypatch.chdir(sub)
        ctx = tree.context()
        argv = namespace_of(build_launcher(ctx).command(('true',)))[0]
        asked = mounts(argv)

        assert ('--bind', str(tree.wt), str(tree.wt)) in asked, asked
        # And the agent still starts where the developer was.
        assert Path(argv[argv.index('--chdir') + 1]) == sub, argv

    def test_the_tree_the_launch_is_for_is_written_and_not_the_one_it_starts_in(self, tree, tmp_path, monkeypatch):
        """The project the launch names is the writable tree.

        The directory the developer happens to sit in is not it, and it must
        not become writable behind the plan's back: `run --project tree` from
        another worktree is a launch FOR `tree`, and the plan decides what it
        may write.
        """
        other = tmp_path / 'other'
        (other / '.git').mkdir(parents=True)
        monkeypatch.chdir(other)
        ctx = tree.context(project=str(tree.wt))

        asked = mounts(namespace_of(build_launcher(ctx, plan=plan_for(tree)).command(('true',)))[0])
        assert ('--bind', str(tree.wt), str(tree.wt)) in asked, asked
        assert ('--bind', str(other), str(other)) not in asked, asked

        # A plan that names NO writable tree still has one: the project the
        # launch is for — the tree the ACL layer was applied to.
        asked = mounts(namespace_of(build_launcher(ctx, plan=ExecutionPlan()).command(('true',)))[0])
        assert ('--bind', str(tree.wt), str(tree.wt)) in asked, asked
        assert ('--bind', str(other), str(other)) not in asked, asked

    def test_a_plan_cannot_bind_the_developers_home_writable(self, tree):
        """The home is the tmpfs the namespace hides behind.

        A plan that names it is not enough: the ACL layer never authorizes the
        home as a root, and a bind would put the home back — the very view this
        tool exists to take away.
        """
        (tree.home / '.git').mkdir()
        ctx = tree.context()
        plan = ExecutionPlan(read_write_paths=(tree.home,))
        asked = mounts(namespace_of(build_launcher(ctx, plan=plan).command(('true',)))[0])

        assert ('--bind', str(tree.home), str(tree.home)) not in asked, asked
        assert ('--tmpfs', str(tree.home), str(tree.home)) in asked, asked

    def test_a_plan_cannot_bind_a_piece_of_the_home_writable(self, tree):
        """A tree inside the home is refused — from the plan exactly as from the
        launch's own directory.

        The ACL layer refuses such a root outright, and the opt-in that used to
        bring it back is gone with the grant it paid for (issue #9): the home is
        closed to the agent, with no consent to reopen it.
        """
        project = tree.home / 'project'
        project.mkdir()
        (project / '.git').mkdir()
        ctx = tree.context()
        plan = ExecutionPlan(read_write_paths=(project,))
        asked = mounts(namespace_of(build_launcher(ctx, plan=plan).command(('true',)))[0])

        assert ('--bind', str(project), str(project)) not in asked, asked
        assert ('--bind', str(tree.home), str(tree.home)) not in asked, asked

    def test_a_plan_cannot_bind_a_tree_that_is_not_a_worktree(self, tree, tmp_path):
        """A root must be a git worktree — `validate_roots` refuses anything
        else, and the namespace refuses it the same way."""
        plain = tmp_path / 'plain'
        plain.mkdir()
        ctx = tree.context()
        plan = ExecutionPlan(read_write_paths=(plain,))
        asked = mounts(namespace_of(build_launcher(ctx, plan=plan).command(('true',)))[0])

        assert ('--bind', str(plain), str(plain)) not in asked, asked

    def test_a_symlinked_git_metadata_directory_cannot_become_a_writable_mount(self, tree, tmp_path):
        """A `.git` that is a symlink is refused, exactly as the ACL layer
        refuses it.

        The ACL layer applies its grants physically, so a symlinked metadata
        path carries no grant — and the namespace must not hand the agent one
        either: the launch is refused, and no mount is made.
        """
        target = tmp_path / 'elsewhere'
        (target / 'objects').mkdir(parents=True)
        (target / 'config').write_text('[core]\n', encoding='utf-8')
        worktree = tmp_path / 'wt2'
        worktree.mkdir()
        (worktree / '.git').symlink_to(target)

        ctx = make_context(
            dev_home=tree.home,
            agent_home=str(tree.agent_home),
            common_dir=target,
            state_dir=str(tmp_path / 'state'),
            sudoers_path=str(tmp_path / 'sudoers'),
        )
        plan = ExecutionPlan(read_write_paths=(worktree,))

        with pytest.raises(AgentAccountError) as caught:
            build_launcher(ctx, plan=plan).command(('true',))
        assert 'symlink' in str(caught.value), str(caught.value)

    def test_a_tree_that_was_never_provisioned_is_bound_but_not_authorized(self, repository):
        """The namespace does not know the provisioning state, and it must not
        pretend to.

        `run` is given no roots, so it cannot tell a provisioned tree from an
        unprovisioned one: it binds the tree the policy named, and the KERNEL's
        ACLs are what refuse the write. A writable mount is a mount flag, not a
        grant.
        """
        host = host_for(repository)
        plan = ExecutionPlan(read_write_paths=(repository.main,))
        asked = mounts(
            namespace_of(build_launcher(host, plan=plan, git=real_git(host)).command(('true',)))[0]
        )

        assert ('--bind', str(repository.main), str(repository.main)) in asked, asked

    def test_the_launch_says_which_tree_it_could_not_make_writable(self, tree, capsys):
        """A report that hid the dropped tree would be a report the agent cannot
        trust."""
        (tree.home / '.git').mkdir()
        ctx = tree.context()
        plan = ExecutionPlan(read_write_paths=(tree.home,))
        build_launcher(ctx, execvp=lambda name, argv: None, plan=plan).run(('true',))

        assert str(tree.home) in capsys.readouterr().err

    def test_the_launch_says_when_its_own_tree_is_not_writable(self, tree, monkeypatch, capsys):
        """The launch's own tree answers to the ACL layer's rules too — and the
        launch says so.

        A launch that silently mounted nothing writable would look like a
        working one: the agent would start, and every write would fail.
        """
        project = tree.home / 'project'
        project.mkdir()
        (project / '.git').mkdir()
        monkeypatch.chdir(project)
        ctx = tree.context()
        build_launcher(ctx, execvp=lambda name, argv: None).run(('true',))

        assert str(project) in capsys.readouterr().err

    def test_the_run_verb_offers_no_in_home_opt_in(self):
        """`apply` refuses a root inside the home outright, so `run` must not
        offer a way back in: the option is gone with the grant it paid for."""
        from agent_isolation.cli import cli

        options = {param.name for param in cli.commands['run'].params}

        assert 'allow_in_home' not in options, options

    def test_a_refused_plan_tree_does_not_fall_back_to_the_launchs_own_tree(self, tree):
        """The plan named a tree; substituting another one would hand the agent
        a write the resolved policy never named.

        The plan asks for the home, the ACL layer refuses it, so the launch has
        no writable tree at all — not the project the launch is for.
        """
        (tree.home / '.git').mkdir()
        ctx = tree.context(project=tree.wt)
        plan = ExecutionPlan(read_write_paths=(tree.home,))
        asked = mounts(namespace_of(build_launcher(ctx, plan=plan).command(('true',)))[0])

        assert ('--bind', str(tree.wt), str(tree.wt)) not in asked, asked
        assert ('--bind', str(tree.home), str(tree.home)) not in asked, asked

    def test_a_worktree_inside_the_developers_home_is_not_bound_writable(self, tree, monkeypatch):
        """The home is hidden by default, and a piece of it does not come back
        writable behind the operator's back: the ACL layer refuses such a root
        without the opt-in, and the namespace refuses it the same way."""
        project = tree.home / 'project'
        project.mkdir()
        (project / '.git').mkdir()
        monkeypatch.chdir(project)
        ctx = tree.context()
        asked = mounts(namespace_of(build_launcher(ctx).command(('true',)))[0])

        assert ('--bind', str(project), str(project)) not in asked, asked

    def test_nothing_brings_the_worktree_back(self, tree, monkeypatch):
        """There is no opt-in left to speak for the home: the ACL layer refuses
        an in-home root, and the namespace refuses it the same way."""
        project = tree.home / 'project'
        project.mkdir()
        (project / '.git').mkdir()
        monkeypatch.chdir(project)
        ctx = tree.context()
        asked = mounts(namespace_of(build_launcher(ctx).command(('true',)))[0])

        assert ('--bind', str(project), str(project)) not in asked, asked

    def test_the_git_boundary_is_the_one_the_acl_layer_grants(self, tree):
        """The common directory is `r-x` for the ACL layer, and the namespace
        binds it read-only for the same reason: the namespace mirrors the
        layer, it never narrows it and never widens it."""
        ctx = tree.context(roots=(tree.wt,))
        grants = declared_grants(ctx)
        common = [g for g in grants if g.path == str(tree.common) and not g.recursive]

        assert [g.permissions for g in common] == ['r-x'], common


class TestTheRefusal:
    """A launch that cannot be isolated is not a launch."""

    def test_a_manifest_cannot_carry_bubblewrap_arguments(self, tmp_path):
        """The project may NAME things; it may not tell the host how to mount
        them. A manifest that carries arguments is a refusal, not a default."""
        manifest = tmp_path / '.agent-isolation.yaml'
        manifest.write_text('version: 1\nbwrap_args:\n  - --bind\n', encoding='utf-8')
        with pytest.raises(AgentAccountError) as caught:
            read_manifest(manifest)
        assert 'bwrap_args' in str(caught.value), str(caught.value)

    def test_a_host_without_bubblewrap_refuses_instead_of_launching(self, tree, monkeypatch):
        monkeypatch.setattr('agent_isolation.namespace.BWRAP', '/usr/bin/there-is-no-bwrap-here')
        monkeypatch.chdir(tree.wt)
        ctx = tree.context()
        calls = []
        launcher = build_launcher(
            ctx,
            execvp=lambda name, argv: calls.append((name, argv)),
            isolation=unavailable_reason,
        )
        with pytest.raises(AgentAccountError) as caught:
            launcher.run(('true',))
        message = str(caught.value)
        assert 'filesystem isolation is not available' in message, message
        assert calls == [], 'the hand-over must not happen without the namespace'

    def test_the_reason_names_the_missing_binary(self):
        assert 'bubblewrap' in unavailable_reason() or unavailable_reason() == ''

    def test_a_knob_that_says_zero_refuses_the_launch(self, monkeypatch):
        """Both knobs count: the general limit and the Debian-family switch
        that turns unprivileged namespaces off for everybody but root."""
        for knob in NAMESPACE_KNOBS:
            monkeypatch.setattr(
                'agent_isolation.namespace._knob', lambda path, knob=knob: '0' if path == knob else None
            )
            reason = unavailable_reason()
            assert 'unprivileged user namespaces are disabled' in reason, reason
            assert knob in reason, reason

    def test_a_kernel_without_the_knobs_is_not_a_host_without_namespaces(self, monkeypatch):
        """A knob this kernel does not have is not a refusal: the namespace may
        well be buildable."""
        monkeypatch.setattr('agent_isolation.namespace._knob', lambda path: None)
        assert unavailable_reason() == ''


class TestTheRealBoundary:
    """The namespace, run for real on this host."""

    @needs_bubblewrap
    def test_the_developers_home_is_invisible_and_the_worktree_is_writable(self, tree):
        """The known path the agent may not see is gone; the tree it may write
        is not."""
        (tree.home / 'secret').write_text('the developer token\n', encoding='utf-8')
        tool = tree.shared / 'bin' / 'bin' / 'tool'
        (tree.wt / 'file.txt').write_text('work\n', encoding='utf-8')
        (tree.common / 'objects').mkdir(exist_ok=True)

        ctx = tree.context()
        command = build_launcher(ctx, plan=plan_for(tree)).command(('true',))
        result = inside(
            command,
            f"""
            echo "secret=$(cat {tree.home}/secret 2>&1)"
            echo "tool=$(cat {tool} 2>&1)"
            echo "write-tool=$(echo x >> {tool} 2>&1 && echo ok)"
            echo "write-worktree=$(echo x >> {tree.wt}/file.txt 2>&1 && echo ok)"
            echo "write-config=$(echo x >> {tree.common}/config 2>&1 && echo ok)"
            echo "write-objects=$(echo x > {tree.common}/objects/blob 2>&1 && echo ok)"
            echo "write-agent-home=$(echo x > {tree.agent_home}/note 2>&1 && echo ok)"
            """,
        )
        assert result.returncode == 0, result.stderr
        printed = dict(
            line.split("=", 1) for line in result.stdout.strip().splitlines() if "=" in line
        )

        # The developer's own file is not there at all: the home is empty.
        assert 'No such file' in printed['secret'], printed
        # The approved toolchain is there, and it is read-only.
        assert printed['tool'].strip() == '#!/bin/sh', printed
        assert 'ok' not in printed['write-tool'], printed
        # The worktree is writable, and so are the four git directories.
        assert printed['write-worktree'] == 'ok', printed
        assert printed['write-objects'] == 'ok', printed
        # `config` is not: writing it is how a hook gets a program to run.
        assert 'ok' not in printed['write-config'], printed
        # The agent's own home keeps working.
        assert printed['write-agent-home'] == 'ok', printed

    @needs_bubblewrap
    def test_a_launch_from_a_subdirectory_reaches_the_worktree(self, tree, monkeypatch):
        """A launch that starts inside a worktree still writes in it.

        The mount is the worktree's ROOT, so the write lands in the
        developer's own tree and the agent starts where the developer was.
        """
        sub = tree.wt / 'src'
        sub.mkdir()
        (sub / 'file.txt').write_text('work\n', encoding='utf-8')
        monkeypatch.chdir(sub)
        ctx = tree.context()
        command = build_launcher(ctx).command(('true',))
        result = inside(command, f'echo x >> {sub}/file.txt; echo "write=$?"; pwd')

        assert result.returncode == 0, result.stderr
        assert 'write=0' in result.stdout, result.stdout
        assert (sub / 'file.txt').read_text(encoding='utf-8') == 'work\nx\n'
        assert str(sub) in result.stdout, result.stdout

    def test_a_tree_that_contains_the_developers_home_is_refused(self, tree, monkeypatch):
        """A bind over the home puts the home back.

        The home is the tmpfs the namespace hides behind. A writable tree that
        CONTAINS it would be mounted over that tmpfs, and the developer's own
        files would come back — visible, and writable.
        """
        home = tree.wt / 'home'
        home.mkdir()
        for relative in ('Android/Sdk', '.local/share/mise', '.local/bin'):
            (home / relative).mkdir(parents=True)
        (home / 'secret').write_text('the developer token\n', encoding='utf-8')
        monkeypatch.chdir(tree.wt)
        ctx = tree.context(dev_home=home)
        asked = mounts(namespace_of(build_launcher(ctx).command(('true',)))[0])

        assert ('--bind', str(tree.wt), str(tree.wt)) not in asked, asked

    @needs_bubblewrap
    def test_a_tree_that_contains_the_developers_home_does_not_bring_it_back(self, tree, monkeypatch):
        """The home stays invisible even when a tree contains it.

        The tmpfs is mounted first and the writable bind comes later, so a
        bind over the home would cover it — and the developer's secret would
        be there to be read.
        """
        home = tree.wt / 'home'
        home.mkdir()
        for relative in ('Android/Sdk', '.local/share/mise', '.local/bin'):
            (home / relative).mkdir(parents=True)
        (home / 'secret').write_text('the developer token\n', encoding='utf-8')
        monkeypatch.chdir(tree.wt)
        ctx = tree.context(dev_home=home)
        command = build_launcher(ctx).command(('true',))
        result = inside(command, f'echo "secret=$(cat {home}/secret 2>&1)"')

        assert result.returncode == 0, result.stderr
        assert 'No such file' in result.stdout, result.stdout

    @needs_bubblewrap
    def test_a_plan_that_names_the_developers_home_does_not_bring_it_back(self, tree):
        """The plan cannot undo the hiding: the home stays invisible even when
        the plan asks for it by name."""
        (tree.home / 'secret').write_text('the developer token\n', encoding='utf-8')
        (tree.home / '.git').mkdir()
        ctx = tree.context()
        plan = ExecutionPlan(read_write_paths=(tree.home,))
        command = build_launcher(ctx, plan=plan).command(('true',))
        result = inside(command, f'echo "secret=$(cat {tree.home}/secret 2>&1)"')

        assert result.returncode == 0, result.stderr
        assert 'No such file' in result.stdout, result.stdout

    @needs_bubblewrap
    def test_the_declared_paths_are_readable_and_the_undeclared_ones_are_not(self, tree):
        """The namespace exposes the DECLARED paths, and nothing else.

        The issue asks for a view that exposes only the declared paths, so the
        host root is not bound at all: the runtime baseline is named, path by
        path, and a path nobody declared is simply not in the namespace.

        Measured on this host, inside the namespace the launcher builds: the
        declared runtime files are there to be read, and a host directory that
        no declaration names is not there at all.
        """
        ctx = tree.context()
        command = build_launcher(ctx, plan=plan_for(tree)).command(('true',))
        argv = namespace_of(command)[0]
        hidden = _undeclared_host_directory(argv)
        if hidden is None:
            pytest.skip('this host has no directory the namespace could hide')
        result = inside(
            command,
            f"""
            echo "passwd=$(cat /etc/passwd 2>&1 | head -1)"
            echo "hidden=$(ls {hidden} 2>&1)"
            echo "shadow=$(cat /etc/shadow 2>&1)"
            """,
        )
        assert result.returncode == 0, result.stderr
        printed = dict(
            line.split("=", 1) for line in result.stdout.strip().splitlines() if "=" in line
        )
        # A declared runtime file is there, and it is readable.
        assert printed['passwd'].strip(), printed
        # An undeclared host path is not there at all — not hidden, ABSENT.
        assert 'No such file' in printed['hidden'], printed
        # And the password hashes are not among the declared files.
        assert 'No such file' in printed['shadow'], printed

    @needs_bubblewrap
    def test_the_host_outside_the_developers_home_is_not_visible(self, tree):
        """A path the operator never declared is not in the namespace.

        The developer's home is hidden, and so is the rest of the host: the
        boundary is a list of declared paths, not a read-only view of
        everything the developer keeps. The write is refused as well, because
        the path is not there to be written to.
        """
        home = Path.home()
        if str(home).startswith('/tmp'):
            pytest.skip(f'the home of this test run is inside the namespace\'s private /tmp: {home}')
        probe = home / '.agent-isolation-visibility-probe'
        try:
            probe.write_text('host\n', encoding='utf-8')
        except OSError:
            pytest.skip(f'cannot write a probe file in {home}')
        try:
            ctx = tree.context()
            command = build_launcher(ctx, plan=plan_for(tree)).command(('true',))
            result = inside(
                command,
                f"""
                echo "read=$(cat {probe} 2>&1)"
                echo "write=$( (echo x >> {probe}) 2>&1 && echo ok)"
                """,
            )
            assert result.returncode == 0, result.stderr
            printed = dict(
                line.split("=", 1) for line in result.stdout.strip().splitlines() if "=" in line
            )
            # Not visible: the file is not in the namespace at all.
            assert 'No such file' in printed['read'], printed
            # And not changeable, for the same reason.
            assert 'ok' not in printed['write'], printed
        finally:
            probe.unlink(missing_ok=True)

    @needs_bubblewrap
    def test_a_write_to_the_hidden_home_never_reaches_the_developers_home(self, tree):
        """The developer's home is a tmpfs of the namespace's own: what the
        agent writes there is its own, and the developer never sees it."""
        (tree.home / 'secret').write_text('the developer token\n', encoding='utf-8')
        ctx = tree.context()
        command = build_launcher(ctx, plan=plan_for(tree)).command(('true',))
        result = inside(command, f'echo x > {tree.home}/newfile')
        assert result.returncode == 0, result.stderr
        assert not (tree.home / 'newfile').exists(), 'the developer home was modified'
        assert (tree.home / 'secret').read_text(encoding='utf-8') == 'the developer token\n'


class TestTheGitWorkflow:
    """Git, inside the namespace, against a real repository.

    The boundary the ACL layer draws is the boundary git feels: git writes its
    metadata by lock-and-rename, and a rename needs write on the DIRECTORY.
    So what the agent can do with git is decided by one directory — `.git/`
    itself — and by the four subdirectories the layer grants `rwX`.
    """

    def test_a_malformed_git_metadata_path_cannot_become_a_writable_mount(self, repository, tmp_path):
        """A `.git` that names nothing is not a worktree.

        The launch is refused rather than mounting a tree whose Git boundary
        would be a guess.
        """
        broken = tmp_path / 'broken'
        broken.mkdir()
        (broken / '.git').write_text('gitdir: /nowhere\n', encoding='utf-8')
        host = host_for(repository)
        plan = ExecutionPlan(read_write_paths=(broken,))

        with pytest.raises(AgentAccountError) as caught:
            build_launcher(host, plan=plan, git=real_git(host)).command(('true',))
        assert 'worktree' in str(caught.value), str(caught.value)

    @needs_bubblewrap
    def test_a_linked_worktree_does_the_whole_git_workflow(self, repository, monkeypatch):
        """Where the ACL layer grants the whole workflow, the namespace grants
        it too.

        A LINKED worktree keeps its index under `.git/worktrees/<name>/` —
        one of the four directories the layer grants `rwX` — so git's writes
        land where the layer says they may.
        """
        monkeypatch.chdir(repository.linked)
        host = host_for(repository)
        plan = ExecutionPlan(read_write_paths=(repository.linked,))
        command = build_launcher(host, plan=plan, git=real_git(host)).command(('true',))
        result = inside(
            command,
            f"""
            cd {repository.linked}
            echo changed >> file.txt
            git add file.txt; echo "add=$?"
            git -c user.email=developer@example.com -c user.name=Developer commit -m second; echo "commit=$?"
            git checkout -b another; echo "branch=$?"
            """,
        )
        printed = dict(
            line.split("=", 1) for line in result.stdout.strip().splitlines() if "=" in line
        )

        assert printed['add'] == '0', result.stdout + result.stderr
        assert printed['commit'] == '0', result.stdout + result.stderr
        assert printed['branch'] == '0', result.stdout + result.stderr
        # And the writes reached the developer's repository, not a copy of it.
        assert 'another' in _git_out(repository.main, 'branch', '--list', 'another')
        assert len(_git_out(repository.main, 'log', '--oneline', '--all').strip().splitlines()) == 2

    @needs_bubblewrap
    def test_a_plain_worktree_cannot_stage_and_the_acl_layer_denies_it_too(self, repository, monkeypatch):
        """`.git/` is `r-x` for the ACL layer, so the index lock cannot be
        created there EITHER: the namespace denies the operation the layer
        denies, and the layer's own grant says so."""
        monkeypatch.chdir(repository.main)
        host = host_for(repository, roots=(repository.main,))
        plan = ExecutionPlan(read_write_paths=(repository.main,))
        command = build_launcher(host, plan=plan, git=real_git(host)).command(('true',))
        result = inside(
            command,
            f"""
            cd {repository.main}
            echo changed >> file.txt
            git status --porcelain > /dev/null; echo "status=$?"
            git add file.txt 2> /tmp/err; echo "add=$?"
            tail -1 /tmp/err
            """,
        )
        printed = dict(
            line.split("=", 1) for line in result.stdout.strip().splitlines() if "=" in line
        )

        # Reading the repository works; writing its index does not.
        assert printed['status'] == '0', result.stdout + result.stderr
        assert printed['add'] != '0', result.stdout + result.stderr
        assert 'index.lock' in result.stdout, result.stdout
        # And the layer draws the same line: `.git/` is `r-x`, so there is no
        # write on the directory a lock file needs.
        from agent_isolation.acl import PathFacts, calculate_grants

        status = repository.main.stat()
        # A gid that no group record carries is the gid itself, the way the
        # production reader answers it: the directory of the test is owned by
        # the user who runs the test, and that number is not in the fake
        # database on every host.
        owner = host.accounts.group_by_gid(status.st_gid)
        facts = {
            str(repository.main): PathFacts(
                path=str(repository.main),
                uid=status.st_uid,
                gid=status.st_gid,
                mode=status.st_mode,
                group_name=owner.name if owner is not None else str(status.st_gid),
                entries=(),
            ),
        }
        grants = calculate_grants(
            host.cfg,
            common_dirs={repository.main: repository.common},
            toolchain_parents=tuple(host.cfg.toolchain_parents),
            shared=[],
            facts=facts,
            agent_uid=host.agent_uid(),
            agent_groups=sorted({*host.accounts.groups_of(host.cfg.agent_user), host.cfg.agent_group}),
            missing_required=(),
        )
        common = [
            grant
            for grant in grants
            if grant.path == str(repository.common) and not grant.recursive
        ]
        assert [grant.permissions for grant in common] == ['r-x'], common

    @needs_bubblewrap
    def test_a_launch_without_a_plan_writes_the_worktree_it_starts_in(self, repository, monkeypatch):
        """Without a manifest there is no resolved policy to say which tree may
        be written — and the tree the developer launched from is the one the
        ACL layer was applied to."""
        monkeypatch.chdir(repository.linked)
        host = host_for(repository)
        command = build_launcher(host, git=real_git(host)).command(('true',))
        result = inside(
            command,
            f"""
            echo x >> {repository.linked}/file.txt; echo "write=$?"
            echo x >> {repository.main}/file.txt; echo "next=$?"
            """,
        )
        printed = dict(
            line.split("=", 1) for line in result.stdout.strip().splitlines() if "=" in line
        )

        assert printed['write'] == '0', result.stdout + result.stderr
        # The write reached the developer's worktree.
        assert (repository.linked / 'file.txt').read_text(encoding='utf-8').endswith('x\n')
        # And the tree NEXT to it did not: it is not the developer's to write,
        # so the namespace did not carry it.
        assert (repository.main / 'file.txt').read_text(encoding='utf-8') == 'work\n'


def _git_out(cwd, *args):
    result = subprocess.run(['git', *args], cwd=cwd, check=True, capture_output=True, text=True)
    return result.stdout


class TestTheDevices:
    """The devices the plan names: a capability the agent has to HAVE.

    `--dev-bind` makes a node VISIBLE inside the namespace and grants nothing:
    measured on this host with bubblewrap 0.12.0: the same process, outside
    the namespace and inside it, got the SAME answers — `/dev/kvm`
    (root:kvm 0660) opened read-write because the caller was in the `kvm`
    group, `/dev/loop0` (root:disk 0660) was refused with EACCES because it
    was not, and `/etc/shadow` was refused inside as well. The access decision
    is the HOST's, applied to the agent's real uid and groups.

    So a plan that names a device the agent cannot open promises a capability
    the agent does not have, and the launch is refused.

    AND THE CAPABILITY IS READ/WRITE: a node the agent may only read is a node
    it cannot use the way a device is used.

    AND THE RULE SEES THE ACL: a POSIX ACL entry for the agent on that one
    node is the operator's way out, and a rule that read the mode bits alone
    would refuse exactly the grant the operator made.
    """

    def _reader(self, monkeypatch, facts):
        monkeypatch.setattr(acl, 'AclReader', lambda *args, **kwargs: FakeDeviceReader(facts))

    def test_a_plan_that_names_a_device_the_agent_cannot_open_is_refused(self, tree, monkeypatch):
        self._reader(monkeypatch, device_facts(0o660))
        ctx = tree.context()
        plan = ExecutionPlan(read_write_paths=(tree.wt,), devices=('/dev/kvm',))
        with pytest.raises(AgentAccountError) as caught:
            build_launcher(ctx, plan=plan).command(('true',))
        message = str(caught.value)
        assert 'devices the agent cannot open' in message, message
        assert '/dev/kvm' in message, message

    def test_a_device_the_agent_may_only_read_is_refused(self, tree, monkeypatch):
        """A device capability means the node can be OPENED read/write."""
        self._reader(monkeypatch, device_facts(0o444))
        ctx = tree.context()
        plan = ExecutionPlan(read_write_paths=(tree.wt,), devices=('/dev/kvm',))
        with pytest.raises(AgentAccountError) as caught:
            build_launcher(ctx, plan=plan).command(('true',))
        message = str(caught.value)
        assert 'devices the agent cannot open' in message, message
        assert 'read/write' in message, message

    def test_a_device_the_agent_may_open_is_launched(self, tree, monkeypatch):
        self._reader(monkeypatch, device_facts(0o666))
        ctx = tree.context()
        plan = ExecutionPlan(read_write_paths=(tree.wt,), devices=('/dev/null',))
        command = build_launcher(ctx, plan=plan).command(('true',))
        argv, _env = namespace_of(command)
        assert '--dev-bind' in argv, argv

    def test_an_acl_entry_hands_the_agent_the_device(self, tree, monkeypatch):
        """THE OPERATOR'S WAY OUT: an ACL entry for the agent on that one node."""
        entries = (
            AclEntry('user', '', 'rw-'),
            AclEntry('user', system_user_name(2001), 'rw-'),
            AclEntry('group', '', '---'),
            AclEntry('mask', '', 'rw-'),
            AclEntry('other', '', '---'),
        )
        self._reader(monkeypatch, device_facts(0o660, entries=entries))
        ctx = tree.context()
        plan = ExecutionPlan(read_write_paths=(tree.wt,), devices=('/dev/kvm',))
        command = build_launcher(ctx, plan=plan).command(('true',))
        argv, _env = namespace_of(command)
        assert '--dev-bind' in argv, argv

    def test_a_plan_without_devices_is_not_about_devices(self, tree):
        ctx = tree.context()
        command = build_launcher(ctx, plan=ExecutionPlan(read_write_paths=(tree.wt,))).command(('true',))
        argv, _env = namespace_of(command)
        assert '--dev-bind' not in argv, argv
