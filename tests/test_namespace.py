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

import pytest

from agent_isolation.errors import AgentAccountError
from agent_isolation.namespace import BWRAP, MECHANISM, unavailable_reason
from agent_isolation.policy import ExecutionPlan, read_manifest
from support.builders import build_launcher


def _namespace_works() -> bool:
    """Can this host build a user namespace at all?

    Measured, not assumed: a disabled `max_user_namespaces`, or an AppArmor
    profile that refuses unprivileged namespaces, makes bubblewrap fail — and a
    test that assumes otherwise is a test that fails on somebody else's
    machine.
    """
    try:
        result = subprocess.run(
            [BWRAP, "--unshare-user", "--ro-bind", "/", "/", "--dev", "/dev", "true"],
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


class TestTheRealBoundary:
    """The namespace, run for real on this host."""

    @needs_bubblewrap
    def test_the_developers_home_is_invisible_and_the_worktree_is_writable(self, tree):
        """The known path the agent may not see is gone; the tree it may write
        is not."""
        (tree.home / 'secret').write_text('the developer token\n', encoding='utf-8')
        (tree.home / '.local' / 'bin' / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        (tree.wt / 'file.txt').write_text('work\n', encoding='utf-8')
        (tree.common / 'objects').mkdir(exist_ok=True)

        ctx = tree.context()
        command = build_launcher(ctx, plan=plan_for(tree)).command(('true',))
        result = inside(
            command,
            f"""
            echo "secret=$(cat {tree.home}/secret 2>&1)"
            echo "tool=$(cat {tree.home}/.local/bin/tool 2>&1)"
            echo "write-tool=$(echo x >> {tree.home}/.local/bin/tool 2>&1 && echo ok)"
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
