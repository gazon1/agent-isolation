"""Elevation, and the privileged temp parent it hands the tool."""

import errno
import os
import pathlib
import subprocess

import pytest

from agent_isolation.ansible import Ansible
from agent_isolation.bootstrap import Deps, elevate, reexec_command
from agent_isolation.config import Config
from agent_isolation.errors import AgentAccountError
from agent_isolation.runner import Runner, trusted_tmp_parent
from support.builders import DEV


class TestElevate:
    """A transition that never started is an error (2), not a failed invariant (1).

    `execvp` only returns by raising, so the exceptions are the whole surface of a
    failed elevation: 127 not-on-PATH, 126 not-executable, EPERM. Measured before
    this: a refused sudo left a raw traceback and exit 1.
    """

    def _deps(self, raising):
        deps = Deps()
        deps.geteuid = lambda: 1000

        def execvp(name, argv):
            raise raising

        deps.execvp = execvp
        return deps

    def test_a_missing_sudo_is_a_refusal_and_not_a_traceback(self, tree):

        ctx = tree.context()
        deps = self._deps(FileNotFoundError(errno.ENOENT, 'No such file or directory', 'sudo'))
        with pytest.raises(AgentAccountError) as caught:
            elevate(deps, ctx.cfg, 'apply')
        assert 'cannot elevate to root' in str(caught.value), str(caught.value)
        assert 'sudo' in str(caught.value), str(caught.value)

    def test_a_refused_password_is_a_refusal(self, tree):

        ctx = tree.context()
        deps = self._deps(OSError(errno.EPERM, 'Operation not permitted'))
        with pytest.raises(AgentAccountError) as caught:
            elevate(deps, ctx.cfg, 'apply')
        assert 'cannot elevate to root' in str(caught.value), str(caught.value)

    def test_root_and_a_dry_run_do_not_elevate(self, tree):
        ctx = tree.context()
        calls = []
        deps = Deps()
        deps.geteuid = lambda: 0
        deps.execvp = lambda name, argv: calls.append(argv)
        elevate(deps, ctx.cfg, 'apply')
        assert calls == [], 'already root: nothing to elevate'

        dry = tree.context(dry_run=True)
        deps.geteuid = lambda: 1000
        elevate(deps, dry.cfg, 'apply')
        assert calls == [], 'a plan needs no root'

    def test_the_elevated_command_carries_no_caller_import_path(self, tree):
        """Issue #5: a `--site-packages` argument was the caller naming the code
        root imports. The installed venv carries its own dependencies, so the hole
        is closed rather than moved."""
        ctx = tree.context()
        command = reexec_command(ctx.cfg, 'apply')
        assert '--site-packages' not in command, command
        assert not (hasattr(ctx.cfg, 'site_packages')), 'the setting is gone, not just unused'

    def test_the_elevated_command_carries_the_project(self, tree):
        """The privileged half resolves the plan for ITSELF, from the manifest and
        the root-owned policy — so it has to know WHICH project."""
        ctx = tree.context()
        cfg = ctx.cfg.model_copy(update={'project': tree.wt})
        command = reexec_command(cfg, 'apply')
        assert '--project' in command, command
        assert command[command.index('--project') + 1] == str(tree.wt), command

    def test_the_elevated_command_runs_the_installed_module(self, tree):
        """The root half must execute the INSTALLATION, never a checkout.

        `-m agent_isolation` resolves through the interpreter's own sys.path, so
        tampering with a source tree after install cannot change what runs as root.
        """
        ctx = tree.context()
        command = reexec_command(ctx.cfg, 'apply')
        assert '-m' in command, command
        assert 'agent_isolation' in command, 'the package, not a path into a checkout'
        assert not ([arg for arg in command if arg.endswith('.py')]), 'no module is named by file path, only by `-m`'

    def test_a_decoy_package_in_the_working_directory_cannot_be_imported(self, tree):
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

        ctx = tree.context()
        command = reexec_command(ctx.cfg, 'apply')
        assert '-I' in command, 'isolated mode keeps the cwd off sys.path'
        assert '-E' not in command, '-E alone is the hole this test is about'

        interpreter = command[command.index('--') + 1]
        probe = sp.run([interpreter, '-I', '-c', 'import agent_isolation'], capture_output=True, text=True, check=False)
        if probe.returncode != 0:
            pytest.skip('the tool is not installed under this interpreter; install it to run this check')

        decoy = tree.tmp / 'decoy'
        (decoy / 'agent_isolation').mkdir(parents=True)
        marker = 'DECOY-WAS-IMPORTED'
        (decoy / 'agent_isolation' / '__init__.py').write_text(
            f'raise SystemExit({marker!r})\n', encoding='utf-8'
        )
        (decoy / 'agent_isolation' / '__main__.py').write_text(
            f'raise SystemExit({marker!r})\n', encoding='utf-8'
        )
        out = sp.run([interpreter, '-I', '-m', 'agent_isolation'],
                     capture_output=True, text=True, cwd=str(decoy), check=False)
        assert marker not in out.stdout + out.stderr, 'the decoy package was executed'

    def test_the_elevated_interpreter_can_import_the_tool_when_installed(self, tree):
        """The real thing: the interpreter the command names can import the tool.

        A path-only re-execution would work while the checkout exists and break — or
        run different code — once it does. This only proves anything once the tool
        IS installed, so it skips on a bare source tree instead of certifying a
        property it cannot see.
        """
        import subprocess as sp

        ctx = tree.context()
        command = reexec_command(ctx.cfg, 'apply')
        interpreter = command[command.index('--') + 1]
        probe = sp.run([interpreter, '-I', '-c', 'import agent_isolation'], capture_output=True, text=True, check=False)
        if probe.returncode != 0:
            pytest.skip('the tool is not installed under this interpreter; install it to run this check')
        out = sp.run([interpreter, '-I', '-m', 'agent_isolation', '--help'],
                     capture_output=True, text=True, check=False)
        assert out.returncode == 0, out.stderr
        assert 'Usage:' in out.stdout, 'the installed module imported under -I'

    def test_the_elevated_command_carries_no_ansible_path(self, tree):
        """Reversed on purpose. Ansible used to travel as a caller-resolved flag;
        that was a root execution primitive (a collection directory is Python code),
        so the privileged half now resolves both from its own installation."""
        ctx = tree.context()
        command = reexec_command(ctx.cfg, 'apply')
        assert '--ansible-playbook' not in command, command
        assert '--ansible-collections' not in command, command
        # `-I`, which IMPLIES `-E`: PYTHON* variables are ignored either way, but
        # `-E` alone leaves the working directory on sys.path. `-I` additionally
        # drops the USER site — not the interpreter's own venv, which is where
        # `uv tool install` puts the dependencies, so they still import.
        assert '-I' in command, 'isolated mode: no PYTHON* vars, no caller cwd'
        assert '-E' not in command, '-I already implies -E; a bare -E is the bug'


class TestTrustedTempParent:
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

    @pytest.fixture
    def root(self, tmp_path):
        root = tmp_path / 'aa-trusted-tmp'
        root.mkdir()
        return root

    def test_an_inherited_tmpdir_does_not_decide_the_parent(self, root, monkeypatch):
        hostile = root / 'hostile'
        hostile.mkdir()
        hostile.chmod(0o777)
        monkeypatch.delenv('AGENT_ISOLATION_TRUSTED_TMP', raising=False)
        monkeypatch.setenv('TMPDIR', str(hostile))
        parent = trusted_tmp_parent()
        assert not (str(parent).startswith(str(hostile))), f'the privileged temp parent was taken from the caller TMPDIR: {parent}'
        assert list(hostile.iterdir()) == [], 'nothing was created in the hostile TMPDIR'

    def test_the_parent_is_0700_and_not_group_or_world_accessible(self, root, monkeypatch):
        override = root / 'override'
        monkeypatch.setenv('AGENT_ISOLATION_TRUSTED_TMP', str(override))
        parent = trusted_tmp_parent()
        assert parent.stat().st_mode & 0o777 == 0o700
        assert not (parent.is_symlink())

    def test_a_symlinked_override_is_refused(self, root, monkeypatch):
        """A symlink is the substitution in its purest form: the path the caller
        named is not the directory the files land in."""
        real = root / 'real'
        real.mkdir(mode=0o700)
        link = root / 'link'
        link.symlink_to(real)
        monkeypatch.setenv('AGENT_ISOLATION_TRUSTED_TMP', str(link))
        with pytest.raises(AgentAccountError) as caught:
            trusted_tmp_parent()
        assert 'not a directory' in str(caught.value), str(caught.value)

    def test_a_foreign_owned_override_is_refused(self, root, monkeypatch):
        """The override must be the caller's own; root would otherwise stage inside
        a tree somebody else controls. A test cannot chown, so the ownership test is
        driven through the reported uid instead."""
        override = root / 'foreign'
        override.mkdir(mode=0o700)
        monkeypatch.setenv('AGENT_ISOLATION_TRUSTED_TMP', str(override))
        monkeypatch.setattr(os, 'geteuid', lambda: override.stat().st_uid + 1)
        with pytest.raises(AgentAccountError) as caught:
            trusted_tmp_parent()
        assert 'owned by uid' in str(caught.value), str(caught.value)

    def test_a_group_writable_override_is_refused(self, root, monkeypatch):
        """WRITE is the risk. Traverse is deliberate: `install.sh` creates this
        parent 0711 so the unprivileged build can reach its own staging directory
        inside it (measured on Fedora 43 — 0700 made the build fail)."""
        override = root / 'open'
        override.mkdir()
        override.chmod(0o770)
        monkeypatch.setenv('AGENT_ISOLATION_TRUSTED_TMP', str(override))
        with pytest.raises(AgentAccountError) as caught:
            trusted_tmp_parent()
        assert 'group/world writable' in str(caught.value), str(caught.value)

    def test_a_traversable_0711_override_is_accepted(self, root, monkeypatch):
        """The shape `install.sh` creates, and only that: no write, no listing."""
        override = root / 'staging-parent'
        override.mkdir()
        override.chmod(0o711)
        monkeypatch.setenv('AGENT_ISOLATION_TRUSTED_TMP', str(override))
        assert override == trusted_tmp_parent()

    def test_the_ansible_config_lands_in_the_trusted_parent_not_the_caller_tempdir(self, root, monkeypatch):
        """End of the chain: the config's DIRECTORY is the trusted one."""
        hostile = root / 'caller-tmp'
        hostile.mkdir()
        hostile.chmod(0o777)
        monkeypatch.setenv('AGENT_ISOLATION_TRUSTED_TMP', str(root / 'trusted'))
        cfg = Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'))
        runner = Runner(dry_run=True, environ={'TMPDIR': str(hostile)})
        instance = Ansible(cfg, runner)
        env = instance._environment()
        config = pathlib.Path(env['ANSIBLE_CONFIG'])
        assert not (str(config).startswith(str(hostile)))
        assert str(config).startswith(str(root / 'trusted')), f'the config was written outside the trusted parent: {config}'
        assert config.stat().st_mode & 0o777 == 0o600

    def test_the_vars_file_is_written_into_the_trusted_parent(self, root, monkeypatch):
        """The vars file is read by the privileged playbook too, so it is the same
        substitution: `-e @vars.json` with a hook that runs as root."""
        hostile = root / 'caller-tmp'
        hostile.mkdir()
        hostile.chmod(0o777)
        monkeypatch.setenv('AGENT_ISOLATION_TRUSTED_TMP', str(root / 'trusted'))
        cfg = Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'))
        runner = Runner(dry_run=True, environ={'TMPDIR': str(hostile)})
        instance = Ansible(cfg, runner)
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

        monkeypatch.setattr(subprocess, 'run', fake_run)
        instance.run({'agent_user': DEV})
        assert not (str(seen['vars_dir']).startswith(str(hostile))), f'the vars file was written into the caller TMPDIR: {seen["vars_path"]}'
        assert 'agent_user' in seen['vars_text'], seen['vars_text']
        # And the playbook's cwd is that same trusted directory, never the caller's.
        assert str(seen['vars_dir']) == seen['cwd'], './ansible.cfg is resolved from the cwd, so the cwd must be ours'
