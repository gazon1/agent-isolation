"""The manifest may only NAME things, and the host policy is what a name means.

Two documents, one trust boundary: the manifest lives in the project (so
anybody who can write the project can write it) and the host policy is
root-owned outside every checkout (so it is the only authority). These tests
pin the refusals on the untrusted side and the resolution on the trusted side,
because the whole design rests on the manifest being unable to widen what the
host granted.
"""

import errno
import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from agent_isolation.bootstrap import Deps, build_config, project_plan
from agent_isolation.cli import cli
from agent_isolation.errors import AgentAccountError
from agent_isolation.policy import (
    MANIFEST_NAME,
    ExecutionPlan,
    assert_trusted_host_policy,
    read_host_limits,
    read_host_policy,
    read_manifest,
    resolve,
    resolve_project,
)
from support.builders import AGENT, DEV, SEAM, build_launcher

POLICY = """\
version: 1
capabilities:
  git:
    executables:
      - /usr/bin/git
    settings:
      GIT_CONFIG_NOSYSTEM: "1"
  build:
    executables:
      - /opt/tools/gradle
resources:
  tree:
    paths:
      - path: "."
        mode: read-write
    git_common_dir: read-write
  sdk:
    paths:
      - path: /opt/android-sdk
        mode: read-only
"""


def write(path, text):
    """A file with this text in it, and its path."""
    path.write_text(text, encoding='utf-8')
    return path


def project(tmp_path, manifest=None, policy=POLICY):
    """A project directory and a host policy file, where a test may write both."""
    root = tmp_path / 'project'
    root.mkdir()
    if manifest is not None:
        write(root / MANIFEST_NAME, manifest)
    policy_path = write(tmp_path / 'policy.yaml', policy) if policy is not None else tmp_path / 'absent.yaml'
    return root, policy_path


def sdk_policy(tmp_path, mode='read-only'):
    """The policy of the tests, with the SDK pointing at a directory that is there.

    A resource path that is not there is a refusal, so the tests that grant the
    SDK have to point it at a directory that exists.
    """
    directory = tmp_path / 'sdk'
    directory.mkdir(exist_ok=True)
    return POLICY.replace('/opt/android-sdk', str(directory)).replace('mode: read-only', f'mode: {mode}')


class TestTheManifest:
    """The untrusted document: names only, and every refusal says why."""

    def test_a_manifest_that_carries_a_path_is_refused(self, tmp_path):
        """A path in the manifest would be the project naming its own authority."""
        root, policy_path = project(tmp_path, manifest='version: 1\npaths:\n  - /etc\n')
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'paths' in str(caught.value), str(caught.value)

    def test_the_same_name_twice_is_refused(self, tmp_path):
        """A name asked for twice is ambiguous, and an ambiguous request is a
        refusal rather than a choice."""
        root, policy_path = project(tmp_path, manifest='version: 1\ncapabilities: [git, git]\n')
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'twice' in str(caught.value), str(caught.value)

    def test_a_name_the_host_policy_does_not_define_is_refused(self, tmp_path):
        """And the refusal names what IS allowed, so the fix is one edit."""
        root, policy_path = project(tmp_path, manifest='version: 1\ncapabilities: [docker]\n')
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'docker' in str(caught.value), str(caught.value)
        assert 'git' in str(caught.value), str(caught.value)

    def test_a_host_policy_with_a_duplicate_key_is_refused(self, tmp_path):
        """PyYAML keeps the LAST of two identical keys and says nothing, so a
        policy that declares `git` twice would have two meanings."""
        doubled = """\
version: 1
capabilities:
  git:
    executables:
      - /usr/bin/git
  git:
    executables:
      - /usr/bin/curl
"""
        root, policy_path = project(tmp_path, manifest='version: 1\ncapabilities: [git]\n', policy=doubled)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'duplicate key' in str(caught.value), str(caught.value)

    def test_a_document_with_an_unhashable_key_is_refused(self, tmp_path):
        """YAML allows a sequence as a key and Python does not. Two such keys
        are not duplicates, so the refusal must say which reason it is."""
        root, policy_path = project(tmp_path, manifest='? [a]\n: 1\n? [b]\n: 2\n')
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        message = str(caught.value)
        assert 'unhashable key' in message, message
        assert 'duplicate key' not in message, message

    def test_a_path_that_walks_out_of_the_project_is_refused(self, tmp_path):
        """`..` in a resource path would let the project reach a host directory."""
        escaping = POLICY.replace('path: "."', 'path: "../elsewhere"')
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [tree]\n', policy=escaping)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'out of its own directory' in str(caught.value), str(caught.value)

    def test_a_relative_path_that_leaves_the_project_through_a_symlink_is_refused(self, tmp_path):
        """The project owns its tree, so it can put a symlink where a directory
        is expected. `..` is refused lexically; the symlink is refused by the
        resolved path, so a read grant cannot follow one out of the tree."""
        policy = 'version: 1\nresources:\n  sdk:\n    paths:\n      - path: vendor\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [sdk]\n', policy=policy)
        (root / 'vendor').symlink_to('/etc')
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'outside the project' in str(caught.value), str(caught.value)


class TestTheValidators:
    """The bounds that keep a name from becoming a path to somewhere else."""

    def _refusal(self, tmp_path, policy):
        root, policy_path = project(tmp_path, manifest='version: 1\n', policy=policy)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        return str(caught.value)

    def test_an_executable_must_be_an_absolute_path(self, tmp_path):
        """A relative executable would be resolved against whatever directory
        the tool happened to run in."""
        message = self._refusal(tmp_path, 'version: 1\ncapabilities:\n  git:\n    executables: [git]\n')
        assert 'absolute path' in message, message

    def test_a_device_must_be_under_dev(self, tmp_path):
        message = self._refusal(
            tmp_path, 'version: 1\ncapabilities:\n  gpu:\n    devices: [/etc/passwd]\n'
        )
        assert 'device node under /dev' in message, message

    def test_a_setting_must_be_a_name(self, tmp_path):
        message = self._refusal(
            tmp_path, 'version: 1\ncapabilities:\n  git:\n    settings:\n      "not a name": "x"\n'
        )
        assert 'environment variable name' in message, message

    def test_a_setting_value_may_not_carry_a_newline(self, tmp_path):
        message = self._refusal(
            tmp_path, 'version: 1\ncapabilities:\n  git:\n    settings:\n      GIT: "a\\nb"\n'
        )
        assert 'newline' in message, message

    def test_a_setting_name_that_is_not_a_string_is_refused(self, tmp_path):
        """YAML keys are not always strings, and a numeric one would be an
        AttributeError rather than a refusal."""
        message = self._refusal(
            tmp_path, 'version: 1\ncapabilities:\n  git:\n    settings:\n      123: "x"\n'
        )
        assert 'must be a string' in message, message

    def test_two_spellings_of_one_setting_are_refused(self, tmp_path):
        """`Path` and `PATH` would be two settings, and the last one would win."""
        message = self._refusal(
            tmp_path,
            'version: 1\ncapabilities:\n  git:\n    settings:\n      path: "/a"\n      PATH: "/b"\n',
        )
        assert 'declared twice' in message, message

    def test_a_read_only_git_common_dir_is_refused(self, tmp_path):
        """The shared Git directory is either written or not granted; a
        read-only half of it is not a mode it has."""
        message = self._refusal(
            tmp_path,
            'version: 1\nresources:\n  tree:\n    paths:\n      - path: "."\n        mode: read-only\n'
            '    git_common_dir: read-only\n',
        )
        assert 'write boundary' in message, message

    def test_a_document_that_is_not_a_mapping_is_refused(self, tmp_path):
        root, policy_path = project(tmp_path, manifest='version: 1\n', policy='- just\n- a list\n')
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'must be a mapping' in str(caught.value), str(caught.value)

    def test_a_document_that_cannot_be_read_is_a_refusal(self, tmp_path):
        with pytest.raises(AgentAccountError) as caught:
            read_manifest(tmp_path / 'absent.yaml')
        assert 'cannot read' in str(caught.value), str(caught.value)


class TestTheTrustAnchor:
    """The policy says what a name means, so only root may change it."""

    def test_a_policy_nobody_else_can_change_is_trusted(self, tmp_path):
        """The positive case: the file and its directory belong to the owner and
        are not writable by group or other."""
        _, policy_path = project(tmp_path, manifest='version: 1\n')
        assert_trusted_host_policy(policy_path, owner_uid=os.geteuid())

    def test_a_host_policy_that_is_a_symlink_is_refused(self, tmp_path):
        """A symlink is a way to make the path point somewhere else later."""
        _, policy_path = project(tmp_path, manifest='version: 1\n')
        real = write(tmp_path / 'real.yaml', POLICY)
        policy_path.unlink()
        policy_path.symlink_to(real)
        with pytest.raises(AgentAccountError) as caught:
            assert_trusted_host_policy(policy_path, owner_uid=os.geteuid())
        assert 'symlink' in str(caught.value), str(caught.value)

    def test_a_world_writable_host_policy_is_refused(self, tmp_path):
        """Somebody who can write the policy decides what the agent may run."""
        _, policy_path = project(tmp_path, manifest='version: 1\n')
        policy_path.chmod(0o666)
        with pytest.raises(AgentAccountError) as caught:
            assert_trusted_host_policy(policy_path, owner_uid=os.geteuid())
        assert 'writable by group or other' in str(caught.value), str(caught.value)

    def test_a_host_policy_owned_by_somebody_else_is_refused(self, tmp_path):
        """The owner of the policy is the one whose word it is."""
        _, policy_path = project(tmp_path, manifest='version: 1\n')
        with pytest.raises(AgentAccountError) as caught:
            assert_trusted_host_policy(policy_path, owner_uid=os.geteuid() + 1)
        assert 'not by uid' in str(caught.value), str(caught.value)

    def test_an_ancestor_somebody_else_can_write_is_refused(self, tmp_path):
        """An ancestor somebody else may write lets that somebody RENAME the
        directory the policy sits in and put another one there."""
        directory = tmp_path / 'nested'
        directory.mkdir()
        policy_path = write(directory / 'policy.yaml', POLICY)
        directory.chmod(0o777)
        with pytest.raises(AgentAccountError) as caught:
            assert_trusted_host_policy(policy_path, owner_uid=os.geteuid())
        assert 'writable by group or other' in str(caught.value), str(caught.value)

    def test_a_sticky_ancestor_is_trusted(self, tmp_path):
        """A sticky directory is the one writable ancestor that is not a way in:
        there, only the owner of an entry may replace that entry."""
        directory = tmp_path / 'sticky'
        directory.mkdir()
        policy_path = write(directory / 'policy.yaml', POLICY)
        directory.chmod(0o1777)
        assert_trusted_host_policy(policy_path, owner_uid=os.geteuid())

    def test_the_privileged_half_demands_the_trust_anchor(self, tmp_path):
        """The half that writes the grants is the half that must check the
        document they come from."""
        root, policy_path = project(tmp_path, manifest='version: 1\n')
        policy_path.chmod(0o666)
        deps = Deps(geteuid=lambda: 0, host_policy_path=policy_path)
        with pytest.raises(AgentAccountError) as caught:
            project_plan(deps, root)
        assert 'host policy' in str(caught.value), str(caught.value)

    def test_the_unprivileged_half_does_not_demand_it(self, tmp_path):
        """It grants nothing, so it only shapes the agent's own environment."""
        root, policy_path = project(tmp_path, manifest='version: 1\n')
        policy_path.chmod(0o666)
        deps = Deps(geteuid=lambda: 1000, host_policy_path=policy_path)
        assert project_plan(deps, root) is not None

    def test_an_untrusted_policy_is_refused_even_when_it_declares_no_limits(self, tmp_path):
        """The trust is demanded of the FILE, not of its contents: a policy that
        declares no limits is still the operator's word, and a file an
        unprivileged user can rewrite is not the operator's word at all.

        Only a policy that is genuinely NOT THERE gives the no-limits default."""
        _, policy_path = project(tmp_path, manifest='version: 1\n', policy='version: 1\n')
        policy_path.chmod(0o666)
        with pytest.raises(AgentAccountError) as caught:
            read_host_limits(policy_path, owner_uid=os.geteuid())
        assert 'writable by group or other' in str(caught.value), str(caught.value)

    def test_an_absent_policy_declares_no_limits(self, tmp_path):
        """No policy at all is not a broken policy: the host behaves exactly as
        it did before limits existed."""
        assert read_host_limits(tmp_path / 'absent.yaml', owner_uid=os.geteuid()) is None

    def test_a_policy_this_reader_cannot_inspect_is_not_an_absent_policy(self, tmp_path, monkeypatch):
        """"I could not look" is not "it is not there".

        The question used to be asked with `os.path.lexists`, which answers
        False for every error but ENOENT — so a policy under a directory the
        developer may not traverse looked exactly like a host that declares no
        limits, and the agent ran UNCAPPED. A cap that cannot be read is a cap
        that cannot be applied, so the launch is refused.
        """
        _, policy_path = project(tmp_path, manifest='version: 1\n', policy='version: 1\n')
        real_lstat = os.lstat

        def refusing_lstat(path, *args, **kwargs):
            if os.fspath(path) == os.fspath(policy_path):
                raise PermissionError(errno.EACCES, 'Permission denied', os.fspath(path))
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'lstat', refusing_lstat)
        with pytest.raises(AgentAccountError) as caught:
            read_host_limits(policy_path, owner_uid=os.geteuid())
        assert 'cannot inspect the host policy' in str(caught.value), str(caught.value)

    def test_a_trusted_policy_without_limits_declares_no_limits(self, tmp_path):
        _, policy_path = project(tmp_path, manifest='version: 1\n', policy='version: 1\n')
        assert read_host_limits(policy_path, owner_uid=os.geteuid()) is None

    def test_a_policy_with_a_lowercase_memory_suffix_is_refused_before_the_launch(self, tmp_path):
        """The limit is read at the launch, so an invalid one has to be refused
        where it is written — not at systemd's parser, half a launch later.

        MEASURED on this host (systemd 259): `MemoryMax=192.192t` is "Failed to
        parse MemoryMax= value '192.192t': Invalid argument". The policy used
        to accept the lowercase spelling and normalise it, so the host policy
        promised a limit that systemd never applied.
        """
        _, policy_path = project(
            tmp_path,
            manifest='version: 1\n',
            policy='version: 1\nlimits:\n  memory_max: 512m\n',
        )
        with pytest.raises(AgentAccountError) as caught:
            read_host_limits(policy_path, owner_uid=os.geteuid())
        assert 'UPPERCASE' in str(caught.value), str(caught.value)

    def test_a_policy_with_an_uppercase_memory_suffix_is_accepted(self, tmp_path):
        _, policy_path = project(
            tmp_path,
            manifest='version: 1\n',
            policy='version: 1\nlimits:\n  memory_max: 512M\n',
        )
        limits = read_host_limits(policy_path, owner_uid=os.geteuid())
        assert limits is not None
        assert limits.memory_max == '512M'


class TestThePlan:
    """The trusted side: the host policy says what a name is worth."""

    def test_an_unknown_resource_name_is_refused(self, tmp_path):
        """The same rule as for a capability: the policy is the authority."""
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [nope]\n')
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'nope' in str(caught.value), str(caught.value)
        assert 'tree' in str(caught.value), str(caught.value)

    def test_a_device_is_recorded_in_the_plan(self, tmp_path):
        """The ACL layer does not enforce devices — the host does — so the plan
        documents them rather than pretending to grant them."""
        policy = 'version: 1\ncapabilities:\n  gpu:\n    devices: [/dev/dri/card0]\n'
        root, policy_path = project(tmp_path, manifest='version: 1\ncapabilities: [gpu]\n', policy=policy)
        plan = resolve_project(root, policy_path)
        assert plan.devices == ('/dev/dri/card0',), plan

    def test_a_read_only_path_becomes_a_read_grant(self, tmp_path):
        """Read-only host paths are granted like an SDK: `rX`, never `rwX`."""
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [sdk]\n', policy=sdk_policy(tmp_path))
        plan = resolve_project(root, policy_path)
        assert [str(path) for path in plan.read_only_paths] == [str(tmp_path / 'sdk')], plan
        assert plan.read_write_paths == (), plan

    def test_only_the_project_tree_may_be_written(self, tmp_path):
        """A writable host path would be a grant this tool has no mechanism for."""
        writable = sdk_policy(tmp_path, mode='read-write')
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [sdk]\n', policy=writable)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'only the project tree may be written' in str(caught.value), str(caught.value)

    def test_a_writable_tree_nobody_authorized_is_refused(self, tmp_path):
        """`apply` grants the roots it was given, so a project asking for a
        writable tree outside them gets a refusal, not a silent absence."""
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [tree]\n')
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path, authorized_roots=[tmp_path / 'elsewhere'])
        assert 'not an authorized root' in str(caught.value), str(caught.value)

    def test_no_host_policy_allows_nothing(self, tmp_path):
        """The policy is the authority, and its absence is not permission."""
        root, policy_path = project(tmp_path, manifest='version: 1\ncapabilities: [git]\n', policy=None)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'does not define' in str(caught.value), str(caught.value)

    def test_the_git_common_dir_boundary_must_cover_the_project_tree(self, tmp_path):
        """The shared Git directory belongs to the tree it serves."""
        stray = """\
version: 1
resources:
  other:
    paths:
      - path: /opt/elsewhere
        mode: read-only
    git_common_dir: read-write
"""
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [other]\n', policy=stray)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'does not cover the project tree' in str(caught.value), str(caught.value)

    def test_a_read_only_path_that_overlaps_an_authorized_root_is_refused(self, tmp_path):
        """The ACL would answer silently: a named-user `rX` wins over the group
        `rwX` of the operator's root, so the agent would lose the write the
        operator authorized. Two answers to one question are a refusal."""
        policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [vendor]\n', policy=policy)
        (root / 'vendor').mkdir()
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path, authorized_roots=[root])
        assert 'overlaps the authorized root' in str(caught.value), str(caught.value)

    def test_a_read_only_path_inside_an_authorized_root_is_refused(self, tmp_path):
        """The same conflict, one level down: the recursive read grant covers
        the subtree the operator said was writable."""
        policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [vendor]\n', policy=policy)
        (root / 'vendor').mkdir()
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path, authorized_roots=[root / 'vendor'])
        assert 'overlaps the authorized root' in str(caught.value), str(caught.value)

    def test_an_absolute_path_is_canonicalized_before_the_overlap_check(self, tmp_path):
        """A symlink in the host policy must not hide an overlap with an
        authorized root: the ACL would follow it to a place nobody checked."""
        alias = tmp_path / 'alias'
        alias.symlink_to(tmp_path)
        policy = f'version: 1\nresources:\n  alias:\n    paths:\n      - path: {alias}\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [alias]\n', policy=policy)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path, authorized_roots=[root])
        assert 'overlaps the authorized root' in str(caught.value), str(caught.value)

    def test_a_symlink_loop_is_a_refusal_and_not_a_traceback(self, tmp_path):
        """The manifest is untrusted input, so even a loop in the filesystem
        has to come out as a refusal with exit code 2."""
        policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [vendor]\n', policy=policy)
        (root / 'vendor').symlink_to(root / 'vendor')
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'cannot resolve' in str(caught.value), str(caught.value)

    def test_a_resource_path_that_is_a_file_is_refused(self, tmp_path):
        """The ACL layer grants directories; a file would be listed in the
        plan as authorized and never granted."""
        policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [vendor]\n', policy=policy)
        write(root / 'vendor', 'not a directory')
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'not a directory' in str(caught.value), str(caught.value)

    def test_an_absolute_resource_path_that_is_not_there_is_refused(self, tmp_path):
        """A path that is not there would be listed in the plan as authorized
        and never granted: the plan would lie about what the agent may read."""
        policy = 'version: 1\nresources:\n  sdk:\n    paths:\n      - path: /opt/nonexistent-sdk\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [sdk]\n', policy=policy)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'does not exist' in str(caught.value), str(caught.value)

    def test_a_project_relative_resource_path_that_is_not_there_is_refused(self, tmp_path):
        """The same rule for a path of the project: it must be a directory that
        is there, not one the policy hopes for."""
        policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [vendor]\n', policy=policy)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'does not exist' in str(caught.value), str(caught.value)

    def test_a_host_path_whose_ancestor_somebody_else_can_write_is_refused(self, tmp_path):
        """The ACL is applied by pathname and root writes it, so an ancestor
        somebody else may rename is a way to point the grant at another
        directory between the resolution and the write."""
        shared = tmp_path / 'shared'
        (shared / 'sdk').mkdir(parents=True)
        shared.chmod(0o777)
        policy = f'version: 1\nresources:\n  sdk:\n    paths:\n      - path: {shared}/sdk\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [sdk]\n', policy=policy)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'writable by group or other' in str(caught.value), str(caught.value)

    def test_a_host_path_owned_by_somebody_else_is_refused(self, tmp_path):
        """The host that owns the policy owns the paths it grants: a path that
        somebody else owns is a path that somebody else can point elsewhere."""
        directory = tmp_path / 'sdk'
        directory.mkdir()
        policy = f'version: 1\nresources:\n  sdk:\n    paths:\n      - path: {directory}\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [sdk]\n', policy=policy)
        with pytest.raises(AgentAccountError) as caught:
            resolve(
                read_manifest(root / MANIFEST_NAME),
                read_host_policy(policy_path),
                root,
                trusted_uid=os.geteuid() + 1,
            )
        assert 'owned by uid' in str(caught.value), str(caught.value)

    def test_a_project_tree_under_a_directory_somebody_else_can_write_is_refused(self, tmp_path):
        """The project tree is the operator's, but it may sit under a directory
        anybody may rename — and the ACL is applied by pathname, so a rename
        between the resolution and the write points the grant elsewhere."""
        shared = tmp_path / 'shared'
        root = shared / 'project'
        (root / 'vendor').mkdir(parents=True)
        shared.chmod(0o777)
        policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor\n        mode: read-only\n'
        write(root / MANIFEST_NAME, 'version: 1\nresources: [vendor]\n')
        policy_path = write(tmp_path / 'policy.yaml', policy)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'writable by group or other' in str(caught.value), str(caught.value)

    def test_a_world_writable_project_tree_is_refused(self, tmp_path):
        """Inside the project the agent owns nothing, but a world-writable
        directory is writable by anybody — and the agent is anybody."""
        policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [vendor]\n', policy=policy)
        (root / 'vendor').mkdir()
        root.chmod(0o777)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'writable by group or other' in str(caught.value), str(caught.value)

    def test_a_world_writable_directory_inside_the_project_is_refused(self, tmp_path):
        """The agent may put a symlink where a directory is expected, and
        `--physical` protects the last component only: a world-writable
        directory in the middle of the path is enough to point the grant
        somewhere else."""
        policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor/lib\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [vendor]\n', policy=policy)
        (root / 'vendor' / 'lib').mkdir(parents=True)
        (root / 'vendor').chmod(0o777)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'writable by group or other' in str(caught.value), str(caught.value)

    def test_a_group_writable_project_tree_is_refused(self, tmp_path):
        """The agent is in the group of the developer, so a directory the team
        shares is a directory the agent may write — and an entry it may rename
        is a path it may point elsewhere."""
        policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [vendor]\n', policy=policy)
        (root / 'vendor').mkdir()
        root.chmod(0o775)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'writable by group or other' in str(caught.value), str(caught.value)

    def test_a_group_writable_ancestor_of_the_project_tree_is_refused(self, tmp_path):
        """The exception stops at the project tree: above it the host rule
        applies, and a group-writable directory there may be renamed by a
        member of that group — the grant would land somewhere else."""
        shared = tmp_path / 'shared'
        root = shared / 'project'
        (root / 'vendor').mkdir(parents=True)
        shared.chmod(0o775)
        policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor\n        mode: read-only\n'
        write(root / MANIFEST_NAME, 'version: 1\nresources: [vendor]\n')
        policy_path = write(tmp_path / 'policy.yaml', policy)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'writable by group or other' in str(caught.value), str(caught.value)

    def test_a_sticky_world_writable_ancestor_is_granted(self, tmp_path):
        """A sticky directory is the one exception to both write rules, whatever
        its mode: there, only the owner of an entry may replace that entry, and
        the agent owns no entry of the chain — `/tmp` is such a directory."""
        sticky = tmp_path / 'sticky'
        sdk = sticky / 'sdk'
        sdk.mkdir(parents=True)
        sticky.chmod(0o1777)
        policy = f'version: 1\nresources:\n  sdk:\n    paths:\n      - path: {sdk}\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [sdk]\n', policy=policy)
        plan = resolve_project(root, policy_path)
        assert plan.read_only_paths == (sdk,), plan.read_only_paths

    def test_a_sticky_directory_with_an_entry_of_the_project_owner_is_refused(self, tmp_path):
        """The sticky bit stops anybody from replacing an entry that is not
        theirs, but the owner of the entry may replace it — so the entry below
        a sticky directory must be one the host owns. `/tmp` is such a
        directory, and a project tree in it is an entry of the operator."""
        root = Path(tempfile.mkdtemp(dir='/tmp'))
        try:
            (root / 'vendor').mkdir()
            write(root / MANIFEST_NAME, 'version: 1\nresources: [vendor]\n')
            policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor\n        mode: read-only\n'
            policy_path = write(tmp_path / 'policy.yaml', policy)
            with pytest.raises(AgentAccountError) as caught:
                resolve(
                    read_manifest(root / MANIFEST_NAME),
                    read_host_policy(policy_path),
                    root,
                    trusted_uid=0,
                )
            assert 'sticky directory' in str(caught.value), str(caught.value)
        finally:
            shutil.rmtree(root)

    def test_a_manifest_that_is_not_a_file_is_refused(self, tmp_path):
        """Something that is not a file sits where the manifest belongs: that
        is not a project without a manifest, it is a manifest that cannot be
        read, and an empty plan would hide it."""
        root, policy_path = project(tmp_path, manifest='version: 1\n')
        (root / MANIFEST_NAME).unlink()
        (root / MANIFEST_NAME).mkdir()
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'not a regular file' in str(caught.value), str(caught.value)

    def test_an_ancestor_of_the_project_tree_owned_by_the_project_owner_is_refused(self, tmp_path):
        """Above the project tree the host rule applies, and the owner of the
        project tree is not trusted there: they may rename an entry of it, and
        the grant is written by root, so it would land on a directory of the
        host that they cannot read. The trusted uid is not the owner here, so
        the ancestor belongs to somebody the host does not trust."""
        shared = tmp_path / 'shared'
        root = shared / 'project'
        (root / 'vendor').mkdir(parents=True)
        policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor\n        mode: read-only\n'
        write(root / MANIFEST_NAME, 'version: 1\nresources: [vendor]\n')
        policy_path = write(tmp_path / 'policy.yaml', policy)
        with pytest.raises(AgentAccountError) as caught:
            resolve(
                read_manifest(root / MANIFEST_NAME),
                read_host_policy(policy_path),
                root,
                trusted_uid=os.geteuid() + 1,
            )
        assert 'owned by uid' in str(caught.value), str(caught.value)
        assert str(shared) in str(caught.value), str(caught.value)

    def test_a_project_tree_inside_an_authorized_root_is_refused(self, tmp_path):
        """The agent may write inside an authorized root, so it can rename the
        project tree out of the way and let the grant land somewhere else."""
        policy = 'version: 1\nresources:\n  tree:\n    paths:\n      - path: "."\n        mode: read-write\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [tree]\n', policy=policy)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path, authorized_roots=[root, root.parent])
        assert 'ancestor' in str(caught.value), str(caught.value)

    def test_the_granted_path_is_the_canonical_one(self, tmp_path):
        """The ACL layer applies a pathname, so the plan hands it the resolved
        path and not the spelling the manifest used."""
        policy = 'version: 1\nresources:\n  vendor:\n    paths:\n      - path: vendor\n        mode: read-only\n'
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [vendor]\n', policy=policy)
        (root / 'real').mkdir()
        (root / 'vendor').symlink_to(root / 'real')
        plan = resolve_project(root, policy_path)
        assert plan.read_only_paths == (root / 'real',), plan.read_only_paths

    def test_the_same_documents_produce_the_same_plan(self, tmp_path):
        """Two runs over one pair of documents must agree byte for byte, or
        `apply` and `run` can grant different things."""
        root, policy_path = project(
            tmp_path, manifest='version: 1\ncapabilities: [build, git]\nresources: [sdk]\n', policy=sdk_policy(tmp_path)
        )
        first = resolve_project(root, policy_path)
        second = resolve_project(root, policy_path)
        assert first.as_json() == second.as_json()
        assert list(first.executables) == sorted(first.executables), first.executables

    def test_two_capabilities_that_disagree_about_a_setting_are_refused(self, tmp_path):
        """The order the manifest lists them in is not a precedence rule anybody
        wrote down, so two meanings are a refusal rather than a coin toss."""
        policy = """\
version: 1
capabilities:
  git:
    settings:
      GIT_CONFIG_NOSYSTEM: "1"
  build:
    settings:
      GIT_CONFIG_NOSYSTEM: "0"
"""
        root, policy_path = project(tmp_path, manifest='version: 1\ncapabilities: [git, build]\n', policy=policy)
        with pytest.raises(AgentAccountError) as caught:
            resolve_project(root, policy_path)
        assert 'disagree' in str(caught.value), str(caught.value)

    def test_an_empty_plan_leaves_the_operator_grant_alone(self, tmp_path, tree):
        """The roots the operator named are their own grant: no manifest and no
        host policy do not take them away, and the plan does not carry them."""
        ctx = tree.context()
        root, policy_path = project(tmp_path, policy=None)
        plan = resolve_project(root, policy_path)
        cfg, _ = build_config(
            Deps(accounts=ctx.accounts),
            dev=DEV,
            agent_user=AGENT,
            agent_group=SEAM,
            toolchain_root=str(tree.shared),
            sdk_dir_spec=None,
            toolchain_specs=(),
            optional_toolchain_specs=(),
            roots=(root,),
            needs_ansible=False,
            project=root,
            plan=plan,
        )
        assert plan == ExecutionPlan(), plan
        assert cfg.roots == (root,), cfg.roots

    def test_a_project_without_a_manifest_resolves_to_nothing(self, tmp_path):
        """A tool that was not given a manifest behaves exactly as it did
        before manifests existed."""
        root, policy_path = project(tmp_path)
        assert resolve_project(root, policy_path) == ExecutionPlan()

    def test_the_read_grant_reaches_the_configuration(self, tmp_path, tree):
        """The plan's read-only half has to become an ACL grant, or the plan
        would only be a document."""
        ctx = tree.context()
        root, policy_path = project(tmp_path, manifest='version: 1\nresources: [sdk]\n', policy=sdk_policy(tmp_path))
        plan = resolve_project(root, policy_path)
        cfg, _ = build_config(
            Deps(accounts=ctx.accounts),
            dev=DEV,
            agent_user=AGENT,
            agent_group=SEAM,
            toolchain_root=str(tree.shared),
            sdk_dir_spec=None,
            toolchain_specs=(),
            optional_toolchain_specs=(),
            roots=(),
            needs_ansible=False,
            project=root,
            plan=plan,
        )
        assert str(tmp_path / 'sdk') in [str(path) for path in cfg.read_dirs], cfg.read_dirs


class TestTheLauncher:
    """The plan's command half: what the agent may run, and with what."""

    def test_the_approved_executables_replace_the_system_path(self, tree, tmp_path):
        """PATH is the only thing that can say what may be run, so with a plan
        the system directories are gone."""
        ctx = tree.context()
        plan = ExecutionPlan(executables=('/opt/tools/gradle',))
        argv = build_launcher(ctx, plan=plan).command(('gradle',))
        path = next(part for part in argv if part.startswith('PATH='))
        assert '/opt/tools' in path, path
        assert '/usr/bin' not in path, path

    def test_the_policy_settings_come_last(self, tree):
        """The root-owned policy fixes the environment, so its settings win over
        what the tool would have chosen on its own."""
        ctx = tree.context()
        plan = ExecutionPlan(executables=('/usr/bin/git',), settings=(('GIT_CONFIG_NOSYSTEM', '1'),))
        argv = build_launcher(ctx, plan=plan).command(('git',))
        assert 'GIT_CONFIG_NOSYSTEM=1' in argv, argv
        path_at = next(index for index, part in enumerate(argv) if part.startswith('PATH='))
        assert argv.index('GIT_CONFIG_NOSYSTEM=1') > path_at, argv

    def test_a_plan_without_executables_leaves_the_path_alone(self, tree):
        """A manifest that names no capability does not narrow anything: the
        tool behaves as it did before manifests existed."""
        ctx = tree.context()
        argv = build_launcher(ctx, plan=ExecutionPlan()).command(('true',))
        path = next(part for part in argv if part.startswith('PATH='))
        assert '/usr/bin' in path, path


class TestTheCommandLine:
    """The verbs: `plan` prints what the pair resolves to, and a refusal is a
    refusal (exit 2), not a traceback."""

    def test_the_plan_verb_prints_the_resolved_plan(self, tmp_path):
        root, policy_path = project(
            tmp_path, manifest='version: 1\ncapabilities: [git]\nresources: [sdk]\n', policy=sdk_policy(tmp_path)
        )
        result = CliRunner().invoke(
            cli,
            ['plan', '--project', str(root)],
            obj=Deps(host_policy_path=policy_path),
        )
        assert result.exit_code == 0, result.output
        printed = json.loads(result.output)
        assert printed['executables'] == ['/usr/bin/git'], printed
        assert printed['read_only_paths'] == [str(tmp_path / 'sdk')], printed

    def test_a_refusal_is_exit_code_two(self, tmp_path):
        root, policy_path = project(tmp_path, manifest='version: 1\ncapabilities: [docker]\n')
        result = CliRunner().invoke(
            cli,
            ['plan', '--project', str(root)],
            obj=Deps(host_policy_path=policy_path),
        )
        assert result.exit_code == 2, result.output
        assert 'docker' in result.output, result.output

    def test_the_plan_is_resolved_from_the_documents_not_the_caller(self, tmp_path):
        """The privileged half re-resolves the plan for itself, so the grants it
        writes come from the documents."""
        root, policy_path = project(tmp_path, manifest='version: 1\ncapabilities: [git]\n')
        deps = Deps(host_policy_path=policy_path)
        plan = project_plan(deps, root)
        assert plan.executables == ('/usr/bin/git',), plan
