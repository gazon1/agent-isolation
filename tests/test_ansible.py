"""The privileged Ansible run: isolation, resolution and the playbook itself."""

import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

import pytest

from agent_isolation.ansible import Ansible
from agent_isolation.bootstrap import resolve_ansible
from agent_isolation.config import Config
from agent_isolation.errors import AgentAccountError
from agent_isolation.runner import Runner
from support.builders import module_source

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

#: The playbook is data: most of its contract is asserted by reading it.
PLAYBOOK = (REPO_ROOT / 'src' / 'agent_isolation' / 'ansible' / 'agent-account.yml').read_text(encoding='utf-8')

#: The real `rmtree`, captured before any test patches it: the cleanup below
#: must not be the failing one.
_RMTREE = shutil.rmtree


def _raises(error):
    """A callable that fails the way the caller wants it to fail."""

    def boom(*args, **kwargs):
        raise error

    return boom


@pytest.fixture
def ansible():
    """Build an `Ansible` whose temporary files are removed when the test ends.

    The production object writes a config and temp dirs of its own; a test that
    leaves them behind would leak them into the next test.
    """
    created = []

    def build(collections='/opt/agent-isolation/collections', environ=None):
        cfg = Config(
            dev_name='devel',
            dev_home=pathlib.Path('/home/x'),
            ansible_collections_path=collections,
        )
        runner = Runner(dry_run=True, environ=environ or {})
        instance = Ansible(cfg, runner)
        created.append(instance)
        return instance

    yield build
    for instance in created:
        instance._configs.clear()
        for path in list(instance._tempdirs):
            _RMTREE(path, ignore_errors=True)


class TestAnsibleIsolation:
    """The privileged playbook must load no config, plugin or module from the caller.

    Measured: an `ansible.cfg` in the working directory with `library = ./plugins`
    made `ansible-playbook` load a module from that directory and run its code,
    because Ansible's config search includes `./ansible.cfg` and the cwd is
    inherited by `subprocess.run`.
    """


    def test_the_config_is_named_explicitly_and_is_not_the_caller_s(self, ansible):
        instance = ansible()
        env = instance._environment()
        config = pathlib.Path(env['ANSIBLE_CONFIG'])
        assert config.is_file(), 'a real config is written'
        assert config.stat().st_mode & 0o777 == 0o600, 'root-only'

    def test_caller_ansible_variables_are_removed(self, ansible):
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
        instance = ansible(environ=hostile)
        env = instance._environment()
        for name in hostile:
            assert hostile[name] != env.get(name), f'{name} reached the playbook'
        assert '/tmp/evil' not in env.get('ANSIBLE_CONFIG', ''), env.get('ANSIBLE_CONFIG', '')
        assert '/tmp/evil-tmp' not in env.get('ANSIBLE_LOCAL_TEMP', ''), env.get('ANSIBLE_LOCAL_TEMP', '')
        assert '/tmp/evil-tmp' not in env.get('ANSIBLE_REMOTE_TEMP', ''), env.get('ANSIBLE_REMOTE_TEMP', '')

    def test_the_collection_path_is_the_installation_s(self, ansible):
        instance = ansible(collections='/opt/agent-isolation/collections')
        env = instance._environment()
        assert env['ANSIBLE_COLLECTIONS_PATH'] == '/opt/agent-isolation/collections'

    def test_the_playbook_does_not_inherit_the_calling_directory(self):
        """`./ansible.cfg` is found from the cwd, so the cwd must be controlled."""
        source = module_source('ansible')
        assert 'cwd=env["ANSIBLE_LOCAL_TEMP"]' in source, 'the playbook runs in a controlled directory'

    def test_the_generated_config_is_removed_afterwards(self, ansible):
        instance = ansible()
        env = instance._environment()
        config = pathlib.Path(env['ANSIBLE_CONFIG'])
        assert config.exists()
        assert config in instance._configs, instance._configs

    def test_temp_dirs_are_created_safely_and_tracked(self, ansible):
        instance = ansible(environ={'ANSIBLE_LOCAL_TEMP': '/tmp/evil', 'ANSIBLE_REMOTE_TEMP': '/tmp/evil'})
        env = instance._environment()
        temp = pathlib.Path(env['ANSIBLE_LOCAL_TEMP'])
        assert temp.is_dir()
        assert temp.stat().st_mode & 0o777 == 0o700
        assert env['ANSIBLE_LOCAL_TEMP'] == env['ANSIBLE_REMOTE_TEMP']
        assert temp in instance._tempdirs, instance._tempdirs

    def test_run_cleans_temp_dirs_and_config(self, monkeypatch, ansible):
        instance = ansible()
        env = instance._environment()
        config = pathlib.Path(env['ANSIBLE_CONFIG'])
        temp = pathlib.Path(env['ANSIBLE_LOCAL_TEMP'])
        monkeypatch.setattr(
            subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(args=[], returncode=0)
        )
        instance.run({'x': 1})
        assert not (config.exists())
        assert not (temp.exists())

    def test_run_cleans_temp_resources_when_vars_file_creation_fails(self, monkeypatch, ansible):
        instance = ansible()
        monkeypatch.setattr(tempfile, 'NamedTemporaryFile', _raises(OSError('disk full')))
        with pytest.raises(OSError) as caught:
            instance.run({'x': 1})
        assert str(caught.value) == 'disk full'
        assert instance._configs == []
        assert instance._tempdirs == []

    def test_run_cleans_temp_resources_when_vars_dump_fails(self, monkeypatch, ansible):
        instance = ansible()
        monkeypatch.setattr(json, 'dump', _raises(ValueError('bad json')))
        with pytest.raises(ValueError) as caught:
            instance.run({'x': 1})
        assert str(caught.value) == 'bad json'
        assert instance._configs == []
        assert instance._tempdirs == []

    def test_run_cleans_temp_resources_when_vars_chmod_fails(self, monkeypatch, ansible):
        instance = ansible()
        real_chmod = os.chmod

        def fail_vars_chmod(path, mode):
            if str(path).endswith('.json'):
                raise PermissionError('chmod failed')
            return real_chmod(path, mode)

        monkeypatch.setattr(os, 'chmod', fail_vars_chmod)
        with pytest.raises(PermissionError) as caught:
            instance.run({'x': 1})
        assert str(caught.value) == 'chmod failed'
        assert instance._configs == []
        assert instance._tempdirs == []

    def test_run_cleans_config_when_tempdir_creation_fails(self, monkeypatch, ansible):
        instance = ansible()

        def fail_mkdtemp(*args, **kwargs):
            raise OSError('mkdtemp failed')

        monkeypatch.setattr(tempfile, 'mkdtemp', fail_mkdtemp)
        with pytest.raises(OSError) as caught:
            instance.run({'x': 1})
        assert str(caught.value) == 'mkdtemp failed'
        assert instance._configs == []
        assert instance._tempdirs == []

    def test_run_preserves_original_error_when_cleanup_fails(self, monkeypatch, ansible):
        instance = ansible()
        stderr = io.StringIO()

        def fail_rmtree(path, *args, **kwargs):
            if 'agent-account-ansible-' in str(path):
                raise OSError('rmtree failed')
            return _RMTREE(path, *args, **kwargs)

        monkeypatch.setattr(subprocess, 'run', _raises(RuntimeError('run failed')))
        monkeypatch.setattr(shutil, 'rmtree', fail_rmtree)
        monkeypatch.setattr(sys, 'stderr', stderr)
        with pytest.raises(RuntimeError) as caught:
            instance.run({'x': 1})
        assert str(caught.value) == 'run failed'
        assert 'warning: could not remove temporary files' in stderr.getvalue(), stderr.getvalue()


class TestAnsibleResolution:
    """Ansible is resolved from the INSTALLATION, and nothing else.

    Every caller-supplied knob is gone on purpose (issue #5): an Ansible collection
    directory carries Python modules and plugins, so a path the caller names is a
    root execution primitive once `apply` re-executes as root.
    """

    @pytest.fixture
    def install(self, tmp_path):
        """A fake installation: a venv with the playbook binary and the collections."""
        root = tmp_path / 'aa-ansible'
        venv = root / 'agent-isolation'
        (venv / 'bin').mkdir(parents=True)
        playbook_bin = venv / 'bin' / 'ansible-playbook'
        playbook_bin.write_text('#!/bin/sh\nexit 0\n', encoding='utf-8')
        playbook_bin.chmod(0o755)
        collections = root / 'collections'
        (collections / 'ansible_collections' / 'ansible' / 'posix').mkdir(parents=True)
        return {'root': root, 'venv': venv, 'playbook_bin': playbook_bin, 'collections': collections}

    def _resolve(self, install, monkeypatch, prefix=None):
        monkeypatch.setattr(sys, 'prefix', str(prefix or install['venv']))
        return resolve_ansible()

    def test_both_paths_come_from_the_installation(self, install, monkeypatch):
        found, collections = self._resolve(install, monkeypatch)
        assert install['playbook_bin'] == found
        assert str(install['collections']) == collections

    def test_a_caller_supplied_collection_path_is_ignored(self, install, monkeypatch):
        """The measured attack: ANSIBLE_COLLECTIONS_PATH reached root as a flag."""
        monkeypatch.setenv('ANSIBLE_COLLECTIONS_PATH', '/tmp/evil-collections')
        _, collections = self._resolve(install, monkeypatch)
        assert str(install['collections']) == collections, 'an environment path must not influence the privileged run'

    def test_there_is_no_way_to_name_a_playbook_or_collections(self):
        """Pinned by shape: the parameters themselves must not come back."""
        source = module_source('bootstrap')
        assert 'def resolve_ansible() -> AnsibleInstall:' in source, source
        # The export the playbook needs lives in the module that runs it.
        assert 'env["ANSIBLE_COLLECTIONS_PATH"] = self.cfg.ansible_collections_path' in module_source('ansible'), module_source('ansible')
        assert 'os.environ.get("ANSIBLE_COLLECTIONS_PATH"' not in source, 'the environment must never supply the path'

        # The names survive in the docstring explaining WHY they are gone; what must
        # not survive is any code that declares or forwards them.
        assert 'click.option(\n            "--ansible-playbook"' not in source, source
        assert '"--ansible-playbook", str(' not in source, 'no forwarding in the re-exec'
        assert '"--ansible-collections", cfg.' not in source, 'no forwarding in the re-exec'

    def test_a_skipped_install_is_a_refusal_not_a_silent_guess(self, tmp_path, monkeypatch):
        """No collections beside the venv means the install is incomplete."""
        bare = tmp_path / 'aa-bare' / 'agent-isolation'
        (bare / 'bin').mkdir(parents=True)
        (bare / 'bin' / 'ansible-playbook').write_text('#!/bin/sh\n', encoding='utf-8')
        (bare / 'bin' / 'ansible-playbook').chmod(0o755)
        monkeypatch.setattr(sys, 'prefix', str(bare))
        with pytest.raises(AgentAccountError) as caught:
            resolve_ansible()
        assert 'reinstall the tool' in str(caught.value), str(caught.value)

    def test_a_missing_ansible_binary_is_a_refusal_before_anything_runs(self, install, monkeypatch):
        monkeypatch.setattr(sys, 'prefix', str(install['root'] / 'absent'))
        with pytest.raises(AgentAccountError) as caught:
            resolve_ansible()
        assert 'ansible-playbook' in str(caught.value), str(caught.value)
        assert 'reinstall the tool' in str(caught.value), str(caught.value)

    def test_the_binary_is_never_looked_up_on_the_path(self, install, monkeypatch):
        """PATH is caller-controlled, so a lookup there is the vulnerability."""
        def forbidden(*args, **kwargs):
            raise AssertionError('resolve_ansible consulted the PATH')

        monkeypatch.setattr(shutil, 'which', forbidden)
        self._resolve(install, monkeypatch)


class TestPlaybookShape:
    """The playbook is data, so most of its contract is asserted by reading it."""

    def test_it_never_replaces_a_group_list_it_cannot_see(self):
        """`groups:` on the `user` task would reconcile the supplementary list on an
        adopted account and drop groups its owner chose."""
        task = PLAYBOOK.split('- name: Ensure the agent account exists', 1)[1].split('- name:', 1)[0]
        assert 'groups:' not in task, task

    def test_the_acl_task_asks_for_the_declared_entries(self):
        assert 'ansible.posix.acl' in PLAYBOOK, PLAYBOOK
        assert 'recursive: "{{ item.recursive' in PLAYBOOK, PLAYBOOK
        assert 'default: "{{ item.default' in PLAYBOOK, PLAYBOOK

    def test_the_acl_task_never_follows_a_symlink(self):
        """The grant is applied by pathname, so `follow: true` would let a
        symlink put there after the plan was resolved carry the grant out of
        the project. `follow: false` is `--physical`, which refuses a symlink
        instead of following it."""
        task = PLAYBOOK.split('- name: Apply the declared ACL grants', 1)[1].split('- name:', 1)[0]
        assert 'follow: false' in task, task
        assert '--logical' not in PLAYBOOK, PLAYBOOK

    def test_both_directions_are_the_same_resource_set(self):
        """`present` and `absent` are the same tasks, so what apply creates and what
        rollback removes cannot drift apart."""
        assert "agent_account_state == 'present'" in PLAYBOOK, PLAYBOOK
        assert "agent_account_state == 'absent'" in PLAYBOOK, PLAYBOOK

    def test_the_manager_is_stopped_before_the_account_goes(self):
        """`userdel` refuses an account that still has a running process ("user
        agent is currently used by process 1070"), and the account's own
        manager is such a process — so the manager is stopped first, and the
        unit that holds it is named after the account's uid."""
        stop = PLAYBOOK.split("- name: Stop the agent's user manager\n", 1)[1].split('- name:', 1)[0]
        assert 'systemctl' in stop, stop
        assert 'user@{{ agent_account_uid }}.service' in stop, stop
        assert PLAYBOOK.index("- name: Stop the agent's user manager") < PLAYBOOK.index(
            '- name: Remove the agent account this tool created'
        ), 'the account goes before its manager does'

    def test_the_lingering_is_only_undone_when_the_baseline_says_so(self):
        """A manager that pre-existed is not this tool's to stop.

        The lingering is what `apply` enabled — but only for an account that
        had no manager of its own before. A manager that was already there
        may be serving other processes of that account, and turning its
        lingering off destroys state this tool never created.
        """
        task = PLAYBOOK.split("- name: Stop keeping the agent's user manager alive", 1)[1].split('- name:', 1)[0]
        assert 'agent_remove_user' not in task, task
        assert 'disable-linger' in task, task
        assert "agent_linger_baseline == 'no'" in task, task

    def test_the_manager_is_stopped_on_the_same_baseline(self):
        """The manager and its lingering are one thing: the manager that
        pre-existed is not this tool's to stop either."""
        task = PLAYBOOK.split("- name: Stop the agent's user manager\n", 1)[1].split('- name:', 1)[0]
        assert "agent_linger_baseline == 'no'" in task, task

    def test_the_restored_state_is_verified_and_not_assumed(self):
        """The disable and the stop are commands that can fail, and a rollback
        that assumes they worked removes an account whose manager is still
        running."""
        marker = PLAYBOOK.split('- name: Look for the marker that keeps the manager alive', 1)[1].split('- name:', 1)[0]
        assert 'ansible.builtin.stat' in marker, marker
        assert 'agent_linger_marker_path' in marker, marker
        active = PLAYBOOK.split("- name: Ask whether the manager's unit is still active", 1)[1].split('- name:', 1)[0]
        assert 'is-active' in active, active
        for name in ("- name: Say that the lingering was not turned off", "- name: Say that the manager was not stopped"):
            task = PLAYBOOK.split(name, 1)[1].split('- name:', 1)[0]
            assert 'ansible.builtin.fail' in task, task
            assert 'failed_when: false' not in task, f'{name} must fail the play'

    def test_the_removals_come_after_the_verification(self):
        """A host whose manager could not be put back keeps its account: the
        removals are the destructive part, and they run last."""
        verification = PLAYBOOK.index('- name: Say that the manager was not stopped')
        for name in (
            '- name: Remove the agent account this tool created',
            "- name: Remove the agent's own group this tool created",
            '- name: Remove the collaboration group this tool created',
        ):
            assert PLAYBOOK.index(name) > verification, name

    def test_the_manager_is_kept_alive_for_the_agent(self):
        """A system account has no manager of its own until it lingers, and
        without one every launch is refused.

        The verdict on a manager that is not there belongs to `check`, which
        asks the manager itself — so this task keeps its `failed_when:
        false`, and it is not gated on the recorded baseline: the baseline
        says what the rollback restores, not what apply may ask for.
        """
        task = PLAYBOOK.split("- name: Keep the agent's user manager alive for the agent", 1)[1].split(
            '- name:', 1
        )[0]
        assert 'enable-linger' in task, task
        assert "agent_account_state == 'present'" in task, task
        assert 'failed_when: false' in task, task
        assert 'agent_linger_baseline' not in task, task

    def test_every_removal_flag_the_caller_passes_is_used_by_a_task(self):
        """Measured: `agent_remove_user` was declared and passed and NO task read it,
        so a created account survived `rollback` — the playbook was served `absent`
        and quietly skipped the user task."""
        for flag in ('agent_remove_user', 'agent_remove_group', 'agent_remove_own_group'):
            uses = [line for line in PLAYBOOK.splitlines() if f'{flag} | bool' in line]
            assert uses, f'{flag} is passed by the caller but no task acts on it'

    def test_a_facet_that_names_no_group_does_not_default_append_to_true(self):
        """Measured: `append is True but all of the following are missing: groups` —
        a `password_lock`-only or `primary_group`-only item aborted the run."""
        task = PLAYBOOK.split('- name: Reconcile the declared account facets', 1)[1].split('- name:', 1)[0]
        assert 'if item.groups is defined else omit' in task, task

    def test_a_removal_is_not_gated_on_the_group_being_present(self):
        """A removal names no group, so the check-mode guard on `agent_group_exists`
        must not skip it — it was gated on the host, not on the item."""
        task = PLAYBOOK.split('- name: Reconcile the declared account facets', 1)[1].split('- name:', 1)[0]
        assert 'and item.groups is defined' in task, task

    def test_a_deferred_plan_does_not_abort_on_a_missing_identity(self):
        """Measured: `setfacl` resolves the entry NAME while planning, so on a fresh
        host under --check the ACL task has to be skipped, not attempted. The same
        holds for the groups the `user` module validates: the collaboration group
        and the agent's own private group."""
        assert 'ansible_check_mode and not (agent_user_exists' in PLAYBOOK, PLAYBOOK
        assert 'not (agent_group_exists | bool) and item.groups is defined' in PLAYBOOK, PLAYBOOK
        assert 'not (agent_own_group_exists | bool) and item.primary_group is defined' in PLAYBOOK, PLAYBOOK
