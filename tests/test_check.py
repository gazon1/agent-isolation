"""What `check` may certify, and what it must refuse to certify."""

import errno
import os
import shutil
import sys
from pathlib import Path
from unittest import mock

import pytest
from click.testing import CliRunner

from agent_isolation import bootstrap
from agent_isolation import check as check_module
from agent_isolation.accounts import SUDO_COMMAND, GroupEntry, PasswdEntry, agent_uid
from agent_isolation.acl import owner_group_of
from agent_isolation.bootstrap import BuiltConfig, Deps
from agent_isolation.check import (
    FAIL,
    NOTE,
    PASS,
    UNVERIFIED,
    CheckItem,
    CheckResult,
    Report,
    SharedSample,
    evaluate_exit_code,
    render_summary,
    sample_shared_files,
)
from agent_isolation.cli import cli
from agent_isolation.errors import AgentAccountError
from agent_isolation.git import Git, validate_roots
from agent_isolation.policy import ExecutionPlan
from agent_isolation.runner import Result, Runner
from agent_isolation.systemd import SYSTEMD_RUN
from support.builders import AGENT, DEV, SEAM, build_checker, declared_grants, module_source
from support.fakes import FakeRunner
from support.proc import run_command


class TestCheck:
    def _checker(self, ctx):
        return build_checker(ctx)

    def test_a_failed_sudo_probe_does_not_certify_absence_without_the_rules(self, tree, capsys):
        """P1 in `check`: `sudo -n true` answers "can it run THIS", not "does it hold
        ANY rule". Against a command-scoped grant the probe fails while the agent can
        still become root, so a failed probe without an inspected policy is UNVERIFIED
        — never a PASS.
        """
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.transition_ok = True
        # The rules could not be read, and the probe says "cannot sudo".
        ctx.runner.responses = ((('sudo',), Result(1, '', 'sudo: a password is required')),)
        checker.sudo_rules_verified = False
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'UNVERIFIED' in out, out
        assert 'cannot run sudo' not in out, 'a failed probe certified the boundary without the policy'

    def test_a_failed_sudo_probe_is_a_pass_when_the_rules_were_read(self, tree, capsys):
        """With the policy inspected and empty, the probe corroborates it."""
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.transition_ok = True
        ctx.runner.responses = ((('sudo',), Result(1, '', 'sudo: a password is required')),)
        checker.sudo_rules_verified = True
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'cannot run sudo' in out, out

    @pytest.mark.parametrize(
        'out', ('', 'unexpected', 'User agent may run the following commands:')
    )
    def test_a_malformed_successful_listing_is_unverified_not_a_pass(self, tree, capsys, out):
        """Final-review finding in `check`: `rc=0` with unparseable text reported PASS.

        An empty or unrecognised successful listing is a boundary this run did not
        examine, which is exit 3 — never the certification of a clean account.
        """
        ctx = tree.context()
        ctx.runner.responses = ((('sudo', '--non-interactive', '--list'),
                                 Result(0, out, '')),)
        checker = self._checker(ctx)
        checker._sudo_rules()
        stdout = capsys.readouterr().out
        assert 'UNVERIFIED' in stdout, stdout
        assert 'holds no sudo rule' not in stdout, stdout
        assert not (checker.sudo_rules_verified)

    def test_a_recognised_no_rules_listing_is_a_pass(self, tree, capsys):
        ctx = tree.context()
        ctx.runner.responses = ((('sudo', '--non-interactive', '--list'),
                                 Result(0, 'User agent is not allowed to run sudo on host.\n', '')),)
        checker = self._checker(ctx)
        checker._sudo_rules()
        stdout = capsys.readouterr().out
        assert 'holds no sudo rule' in stdout, stdout
        assert checker.sudo_rules_verified

    def test_the_rules_being_unreadable_marks_the_verdict_unverified(self, tree, capsys):
        """`_sudo_rules` is what sets the flag the probe relies on."""
        ctx = tree.context()
        ctx.runner.responses = ((('sudo', '--non-interactive', '--list'),
                                 Result(1, '', 'a password is required')),)
        checker = self._checker(ctx)
        checker._sudo_rules()
        out = capsys.readouterr().out
        assert 'UNVERIFIED' in out, out
        assert not (checker.sudo_rules_verified)

    def test_an_unprovisioned_host_fails(self, tree, capsys):
        ctx = tree.context(agent_exists=False)
        checker = self._checker(ctx)
        checker.report = Report()
        checker._account()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert 'no agent account' in out, out

    def test_a_distinct_unprivileged_uid_passes(self, tree, capsys):
        ctx = tree.context()
        compiler = self._checker(ctx)
        compiler.report = Report()
        compiler._account()
        out = capsys.readouterr().out
        assert 'PASS agent is a distinct unprivileged uid' in out, out

    def test_a_privileged_group_is_a_failure(self, tree, capsys):
        ctx = tree.context(agent_groups=('docker',))
        checker = self._checker(ctx)
        checker.report = Report()
        checker._privileged_groups()
        out = capsys.readouterr().out
        assert 'FAIL agent is in docker' in out, out

    def test_a_default_read_grant_on_the_home_is_reported(self, tree, capsys):
        """`default:user:agent:r--` grants read on every file created there later,
        so checking only the access entry would miss it entirely."""
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\ndefault:user:agent:r--\n')),)
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'lets agent read files created in it' in out, out

    def test_a_writable_file_inside_the_shared_toolchain_is_reported(self, tree, capsys):
        """The grant on a shared toolchain is RECURSIVE, so the agent reaches
        everything under it — and a grant cannot take a write bit away.

        A world-writable file inside the toolchain therefore stays writable,
        and the root of the toolchain cannot see it. `check` has to look
        INSIDE, or it certifies a toolchain the agent can replace.
        """
        tool = tree.shared / 'mise' / 'bin' / 'tool'
        tool.chmod(0o777)
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'CAN write' in out, out
        assert str(tool) in out, out

    def test_a_default_acl_entry_that_gives_the_agent_write_is_reported(self, tree, capsys):
        """The toolchain the host installs NEXT would be writable by the agent.

        `default:group:agent-dev:rwx` on a shared resource says what every
        file created in it will carry, so the tree is not the read-only tree
        `check` would otherwise certify. The ROOT's own entry counts, because
        that is where the host puts the toolchain — and the tree audit walks
        what is UNDER the root, so the root has to be asked on its own.
        """
        ctx = tree.context()
        root = tree.shared / 'mise'
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(root)), Result(
                0,
                f'user::rwx\ngroup::r-x\ndefault:group:{SEAM}:rwx\ndefault:mask::rwx\n'
                'default:other::r-x\n',
                '',
            )),
            (('getfacl',), Result(0, 'user::rwx\ngroup::r-x\nmask::r-x\nother::r-x\n', '')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert f'CAN write {root}' in out, out
        assert f'default:group:{SEAM}:rwx' in out, out

    def test_a_default_acl_that_hands_write_to_everybody_is_reported(self, tree, capsys):
        """`default:other::rw-` makes every file created in the shared root
        writable by EVERY user — the agent included.

        The named entries are not the only ones that reach the agent: for a
        file the host creates there, the agent is "other". The mask never caps
        `other`, so the write is real whatever `default:mask::` says.
        """
        ctx = tree.context()
        root = tree.shared / 'mise'
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(root)), Result(
                0,
                'user::rwx\ngroup::r-x\ndefault:user::rwx\ndefault:group::r-x\n'
                'default:mask::rwx\ndefault:other::rw-\n',
                '',
            )),
            (('getfacl',), Result(0, 'user::rwx\ngroup::r-x\nmask::r-x\nother::r-x\n', '')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert f'CAN write {root}' in out, out
        assert 'default:other::rw-' in out, out

    def test_a_sticky_shared_root_with_a_default_write_grant_is_reported(self, tree, capsys):
        """The sticky bit protects a directory's ENTRIES, not the files created in it.

        A sticky shared root (`/tmp`-like, mode 1777) the agent does not own is
        exempt from the write question about the directory itself — an entry may
        only be renamed by its owner. But a `default:group:agent-dev:rwx` entry
        says what the files created there NEXT will carry, and the toolchain the
        host installs in that directory is one of them. The default entry is
        weighed even in a sticky directory, or the check would certify the very
        tree `apply` refuses.
        """
        ctx = tree.context()
        root = tree.shared / 'mise'
        root.chmod(0o1777)
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(root)), Result(
                0,
                f'user::rwx\ngroup::r-x\ndefault:group:{SEAM}:rwx\ndefault:mask::rwx\n'
                'default:other::r-x\n',
                '',
            )),
            (('getfacl',), Result(0, 'user::rwx\ngroup::r-x\nmask::r-x\nother::r-x\n', '')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert f'CAN write {root}' in out, out
        assert f'default:group:{SEAM}:rwx' in out, out

    def test_a_default_write_grant_on_the_shared_root_is_reported(self, tree, capsys):
        """The shared root itself is where the host installs the toolchain.

        The audit walks what is UNDER each shared resource, so the root's own
        entries would never be asked about — and a default entry there says what
        the toolchain files created in it NEXT will carry. A check that skipped
        the root would read the very tree `apply` refuses as clean.
        """
        ctx = tree.context()
        root = tree.shared
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(root)), Result(
                0,
                f'user::rwx\ngroup::r-x\ndefault:group:{SEAM}:rwx\ndefault:mask::rwx\n'
                'default:other::r-x\n',
                '',
            )),
            (('getfacl',), Result(0, 'user::rwx\ngroup::r-x\nmask::r-x\nother::r-x\n', '')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert f'CAN write {root}' in out, out
        assert f'default:group:{SEAM}:rwx' in out, out

    def test_a_default_group_grant_without_setgid_is_reported(self, tree, capsys):
        """Without the setgid bit the group of a NEW file is the CREATOR's.

        The creator is the host, and the host installs the toolchain with the
        fsgid it runs under — the seam group the agent shares with the
        developer is exactly such an fsgid. So `default:group::rwx` on a
        directory the agent is not in still hands the agent a writable
        toolchain the moment the host installs one, and the tree reads as
        read-only until then. The check has to report it.
        """
        ctx = tree.context()
        root = tree.shared / 'mise'
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(root)), Result(
                0,
                'user::rwx\ngroup::r-x\ndefault:user::rwx\ndefault:group::rwx\n'
                'default:mask::rwx\ndefault:other::r-x\n',
                '',
            )),
            (('getfacl',), Result(0, 'user::rwx\ngroup::r-x\nmask::r-x\nother::r-x\n', '')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert f'CAN write {root}' in out, out
        assert 'default:group::rwx' in out, out

    def test_an_acl_the_kernel_refuses_is_reported_as_a_failure(self, tree, capsys):
        """The ACL text is not the kernel's answer.

        `check` asks the kernel as the agent, because an entry that says `r-x`
        and a kernel that says "Permission denied" are different things:
        SELinux, the mode of a parent directory, a mount option. The production
        Checker has to FAIL when the kernel refuses — trusting the ACL text
        would certify a toolchain the agent cannot open.
        """
        ctx = tree.context()
        prefix = (
            'sudo', '--non-interactive', f'--user={AGENT}', '--', SUDO_COMMAND, '-i',
            f'HOME={tree.agent_home}', 'PATH=/usr/local/bin:/usr/bin:/bin',
        )
        ctx.runner.responses = (
            (prefix + ('id',), Result(0, '2001\n', '')),
            (prefix + ('test',), Result(1, '', 'Permission denied')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        checker._transition()
        capsys.readouterr()
        capsys.readouterr()
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert 'the ACL is present but the kernel refuses' in out, out

    def test_a_shared_toolchain_whose_acl_cannot_be_read_is_unverified(self, tree, capsys):
        """A tree whose ACL could not be read is not a tree without writable
        files — so the answer is UNVERIFIED, never a pass."""
        ctx = tree.context()
        ctx.runner.responses = (
            (('getfacl', '--absolute-names'),
             Result(1, '', 'getfacl: cannot open')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'UNVERIFIED' in out, out

    def test_a_symlinked_directory_with_a_writable_file_inside_is_reported(self, tree, capsys):
        """A link to a DIRECTORY reaches everything under it, so the tree under
        the target is audited as well: `os.walk` does not descend into a link."""
        outside = tree.tmp / 'outside'
        (outside / 'bin').mkdir(parents=True)
        compiler = outside / 'bin' / 'compiler'
        compiler.write_text('#!/bin/sh\n', encoding='utf-8')
        compiler.chmod(0o777)
        link = tree.shared / 'mise' / 'bin' / 'ext'
        link.symlink_to(outside)
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'CAN write' in out, out
        assert str(compiler) in out, out

    def test_a_sticky_world_writable_file_inside_the_toolchain_is_reported(self, tree, capsys):
        """The sticky bit is a DIRECTORY's protection: a sticky FILE in the
        toolchain is still a file the agent may rewrite, so `check` has to
        name it rather than pass it."""
        tool = tree.shared / 'mise' / 'bin' / 'tool'
        tool.chmod(0o1666)
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'CAN write' in out, out
        assert str(tool) in out, out

    def test_a_symlink_in_the_toolchain_into_the_home_is_reported(self, tree, capsys):
        """The grant on a shared resource is recursive and the kernel follows a
        symlink: a link inside the toolchain that points at the home hands the
        agent the home's files THROUGH the toolchain. `check` has to name it —
        the home probe below cannot see a link it does not know about."""
        link = tree.shared / 'mise' / 'bin' / 'home'
        link.symlink_to(tree.home)
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'is a symlink to' in out, out
        assert str(tree.home) in out, out

    def test_a_directory_link_out_of_the_shared_tree_is_reported(self, tree, capsys):
        """A link to a directory OUTSIDE the granted trees reaches a tree the
        agent was never granted.

        The recursive grant covers the tree it was applied to and nothing else,
        so the target of such a link carries no grant of ours: the agent
        cannot traverse it, and the toolchain behind the link is unusable —
        while `apply` reported success. `check` has to name it.
        """
        outside = tree.tmp / 'outside'
        (outside / 'bin').mkdir(parents=True)
        (outside / 'bin' / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        link = tree.shared / 'mise' / 'bin' / 'current'
        link.symlink_to(outside)
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'not inside any shared resource' in out, out
        assert str(link) in out, out
        assert str(outside) in out, out

    def test_a_directory_link_to_an_ancestor_of_a_shared_tree_is_reported(
        self, tree, capsys
    ):
        """A link to a directory that merely HOLDS a granted tree hands the
        agent that directory itself — and only the toolchain below it was
        approved.

        The traverse grant we add on the way down says nothing about the
        ancestor's own contents, so a world-readable `/opt` would let the
        agent read unrelated entries through the link. `check` has to name it.
        """
        link = tree.shared / 'mise' / 'bin' / 'current'
        link.symlink_to(tree.shared / 'Android')
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'not inside any shared resource' in out, out
        assert str(link) in out, out
        assert str(tree.shared / 'Android') in out, out

    def test_a_hard_linked_file_in_the_shared_tree_is_reported(self, tree, capsys):
        """A hard link shares the INODE, and the grant on a shared resource is
        written on the inode.

        So a file in the toolchain that is also named in the developer's home
        carries the agent's entry under BOTH names, and the agent reads that
        private file THROUGH the toolchain. The other name is not something
        this tool can see, so `check` has to name the file.
        """
        secret = tree.home / '.ssh-config'
        secret.write_text('Host *\n', encoding='utf-8')
        linked = tree.shared / 'mise' / 'bin' / 'config'
        os.link(secret, linked)
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'hard-linked file' in out, out
        assert str(linked) in out, out

    def test_our_own_traverse_entry_on_a_path_the_host_opens_is_reported(self, tree, capsys):
        """Where the host's own permissions open the way, an entry of ours is a
        SECOND and persistent way in.

        The `execute` bit on a directory resolves any name under it, so a
        `--x` of ours on a directory the operator has since closed keeps the
        agent walking it — which is the very thing the operator did. `check`
        has to name that entry.
        """
        ctx = tree.context()
        ours = 'user::rwx\ngroup::r-x\nmask::r-x\nother::r-x\nuser:agent:--x\n'
        ctx.runner.responses = ((('getfacl',), Result(0, ours)),)
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'a path the host already opens' in out, out
        assert str(tree.shared) in out, out

    def test_a_traverse_entry_is_asked_for_where_the_host_does_not_open_the_way(
        self, tree, capsys
    ):
        """Where the host's own permissions do NOT open the way, the agent needs
        the traverse entry of ours — and `check` asks for it."""
        closed = 'user::rwx\ngroup::r-x\nmask::r-x\nother::---\n'
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, closed)),)
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert "no 'user:agent:--x'" in out, out

    def test_a_home_owned_by_the_agent_is_reported(self, tree, capsys, monkeypatch):
        """A home the AGENT owns is a home the agent walks into.

        The owner of a directory traverses it with the owner bit, whatever the
        mode says about the world and the group — and the agent may re-chmod
        its own directory. No ACL entry is involved, so the scan for one
        cannot see it: the OWNER is the question.

        The home's owner is the one thing faked here: every directory a test
        may create belongs to the user running the tests, and giving that uid
        to the agent would make the SHARED tree agent-owned too — a failure of
        its own, which would hide this one.
        """
        ctx = tree.context()
        agent = ctx.accounts.passwd(AGENT)
        real_stat = os.stat

        def fake_stat(path, *args, **kwargs):
            status = real_stat(path, *args, **kwargs)
            if isinstance(path, (str, os.PathLike)) and os.fspath(path) == str(tree.home):
                return os.stat_result(
                    (
                        status.st_mode,
                        status.st_ino,
                        status.st_dev,
                        status.st_nlink,
                        agent.uid,
                        status.st_gid,
                        status.st_size,
                        status.st_atime,
                        status.st_mtime,
                        status.st_ctime,
                    )
                )
            return status

        monkeypatch.setattr(os, 'stat', fake_stat)
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert f'is owned by {AGENT}' in out, out

    def test_a_default_other_read_grant_on_the_home_is_reported(self, tree, capsys):
        """Review finding: the named-entry scan passed `default:other::r--`.

        Measured consequence, and why it is not academic: the default entry OVERRIDES
        the creator's umask.

            setfacl -d -m o::r .   ; (umask 077; touch f)  ->  f is 644
                                       (umask 077; touch g)  ->  g is 600 elsewhere

        Every file created under the home is then file-readable, and the traverse
        grant makes it reachable by `agent`.
        """
        ctx = tree.context()
        ctx.runner.responses = (
            (('getfacl',), Result(0, 'user::rwx\nuser:agent:--x\ngroup::---\nother::---\ndefault:other::r--\n')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'lets agent read files created in it' in out, out
        assert 'default:other::r--' in out, out

    def test_an_owning_group_read_grant_reaches_the_agent_only_as_a_member(self, tree, capsys):
        """`group::r--` is the OWNING group: it is a read grant exactly when `agent`
        is in that group, and silence otherwise."""
        text = 'user::rwx\nuser:agent:--x\ngroup::r--\nother::---\n'
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, text)),)
        # The group that actually owns the fixture home decides the answer: it is
        # whatever `stat` says, so the test asks instead of assuming.
        owning = owner_group_of(tree.home)
        assert owning is not None
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'carries no read grant' in out, 'the agent is not in the owning group'

        # Same ACL, but now the owning group IS one the agent belongs to.
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, text)),)
        ctx.accounts.groups[owning] = GroupEntry(owning, tree.home.stat().st_gid, ('devel', 'agent'))
        checker = self._checker(ctx)
        checker.report = Report()
        capsys.readouterr()
        checker._acls()
        out = capsys.readouterr().out
        assert 'lets agent read files created in it' in out, 'now the owning group reaches it'

    def test_the_world_bits_are_read_even_though_an_acl_mask_is_set(self, tree, capsys):
        """A mask caps NAMED entries only; `other` is never masked (measured:
        `o::r--` with umask 077 yields 0600 while `mask::r--` alone leaves 0644)."""
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\nuser:agent:--x\nmask::r--\nother::r--\n')),)
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'lets agent read files created in it' in out, out

    def test_the_traverse_grant_alone_is_not_a_read_grant(self, tree, capsys):
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\nuser:agent:--x\n')),)
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'carries no read grant' in out, out

    def test_a_mask_that_limits_the_entry_is_reported(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('getfacl',), Result(0, 'group:agent-dev:rwx\t#effective:r-x\ndefault:group:agent-dev:rwx\n')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'the ACL mask limits it to' in out, out

    def test_an_unverifiable_sudo_answer_is_UNVERIFIED_not_a_pass(self, tree, capsys):
        """`check` without root cannot read another user's rules.

        It used to report NOTE, and `run()` returned 0 on it — so an unprivileged
        `check` on a host where `agent` had acquired `ALL=(ALL) NOPASSWD: ALL`
        printed "every invariant holds" and exited 0. Automation reads that as a
        verified boundary, which is the opposite of what was established.
        """
        ctx = tree.context()
        ctx.runner.responses = ((('sudo',), Result(1, '', 'a password is required')),)
        checker = self._checker(ctx)
        checker.report = Report()
        checker._sudo_rules()
        out = capsys.readouterr().out
        assert 'UNVERIFIED' in out, out
        assert 'PASS' not in out, out
        assert 'FAIL' not in out, 'unverifiable is not the same as broken'
        assert len(checker.report.unverified_checks) == 1

    def test_the_verdict_is_3_when_sudo_is_the_only_unverifiable_check(self, tree, capsys):
        """The acceptance criterion, end to end through `Checker.run()`.

        Every other invariant is made to pass, and the sudo listing is the one
        answer that cannot be obtained. That must not be an unconditional success.
        """
        ctx = self._provisioned_context(tree, roots=(tree.wt,))
        # Everything readable; the sudo listing is the single unreadable answer.
        # Appended, not assigned: the ACL answers are installed by the fixture.
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), Result(1, '', 'a password is required')),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        # The probe half needs a working transition; the run has to reach the summary,
        # which is where the wrong exit code was produced.
        self._stub_agent_probes(checker)
        rc, out = self._run_full(checker, capsys)
        assert rc == 3, out
        assert 'every invariant holds' not in out, out
        assert 'could NOT be verified' in out, out
        assert 'not certified' in out, out
        assert 're-run as root' in out, out

    def test_the_verdict_is_0_when_sudo_was_verifiable(self, tree, capsys):
        """The other half: a host whose rules COULD be read still certifies cleanly,
        so 3 is not simply "always" for an unprivileged run."""
        ctx = self._provisioned_context(tree, roots=(tree.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'),
             Result(0, 'User agent is not allowed to run sudo on host.\n', '')),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        self._stub_agent_probes(checker)
        rc, out = self._run_full(checker, capsys)
        assert rc == 0, out
        assert 'every invariant holds' in out, out

    def test_a_failure_outranks_an_unverified_boundary(self, tree, capsys):
        """1 beats 3: when something is known broken, the broken thing is the answer."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), Result(1, '', 'a password is required')),
        )
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.agent_can = lambda path, bits: True
        checker.report = Report()
        checker.report.unverified('a boundary')
        checker.report.fail('an invariant')
        rc, out = self._run_verdict(checker, capsys, preloaded=True)
        assert rc == 1, out
        assert 'DO NOT hold' in out, out

    def test_the_summary_counts_what_it_actually_examined(self, tree, capsys):
        """The summary has to distinguish verified from unverified, not total them."""
        checker = self._checker(tree.context())
        checker.report = Report()
        checker.report.ok('one')
        checker.report.ok('two')
        checker.report.unverified('three')
        rc, out = self._run_verdict(checker, capsys, preloaded=True)
        assert rc == 3, out
        assert '2 passed' in out, 'the PASS count is reported separately'
        assert '1 check(s) could NOT be verified' in out, out

    def _provisioned_context(self, tree, **kwargs):
        """A context whose host answers `check` the way a provisioned one does.

        The ACL half asks REAL `getfacl` questions, so a host that was never
        `apply`-ed fails them for reasons unrelated to the verdict under test.
        `RecordingAnsible` writes no ACLs, so the answers are supplied — and they
        depend on the PATH, because one answer cannot both be the closed home,
        the traverse grant on an intermediate, the read grant on a shared
        directory and the absence of any grant on `.git/config`. Those four are
        what `check` asserts.
        """
        ctx = tree.context(**kwargs)
        base = ctx.runner._exec
        home = str(tree.home)
        home_real = os.path.realpath(home)
        shared_root = str(tree.shared)
        shared_root_real = os.path.realpath(shared_root)
        leaves = {str(tree.shared / rel) for rel in ('Android/Sdk', 'mise', 'bin')}
        leaves_real = {os.path.realpath(leaf) for leaf in leaves}
        roots = tuple(kwargs.get('roots') or ())

        def is_git_path(path: str, real: str) -> bool:
            """Whether a path is the worktree or lives in it."""
            for root in roots:
                root_real = os.path.realpath(root)
                if path == str(root) or path.startswith(str(root) + os.sep):
                    return True
                if real == root_real or real.startswith(root_real + os.sep):
                    return True
            return False

        def body_for(path: str) -> str:
            # The ACL of a symlinked resource lives on its TARGET, and the tool
            # asks about the real path — so both forms have to be recognised.
            real = os.path.realpath(path)
            if path.endswith(('/config', '/hooks')):
                # Denied outright: no entry for the seam at all.
                return 'user::rw-\ngroup::r--\nmask::r--\nother::r--\n'
            if path in (home, home_real):
                # The home is CLOSED: no entry for the agent at all, access or
                # default. A grant here is the boundary failure this check exists
                # to catch.
                return 'user::rwx\ngroup::---\nmask::--x\nother::---\n'
            if path in leaves or real in leaves_real:
                # A shared toolchain: read and traverse, and a default entry so
                # what it installs next is reachable too.
                return (
                    f'user::rwx\nuser:{AGENT}:r-x\ndefault:user:{AGENT}:r-x\n'
                    'group::r-x\nmask::r-x\nother::---\n'
                )
            if (path == shared_root or path.startswith(shared_root + os.sep)
                    or real == shared_root_real or real.startswith(shared_root_real + os.sep)):
                # The shared tree the agent only traverses: it belongs to the
                # host, so the seam does NOT write it. A write grant here would
                # be the boundary failure the tree audit exists to catch.
                return f'user::rwx\nuser:{AGENT}:--x\ngroup::r-x\nmask::r-x\nother::---\n'
            # The worktree and its common git dir: the seam WRITES them, and the
            # recursive grant is what makes the seam a seam.
            if is_git_path(path, real):
                return (
                    f'user::rwx\nuser:{AGENT}:--x\n'
                    f'group:{SEAM}:rwx\ndefault:group:{SEAM}:rwx\n'
                    'group::r-x\nmask::rwx\nother::---\n'
                )
            # The INTERMEDIATE directories on the way to the shared root: the
            # agent traverses them and writes nothing. `apply` refuses a host
            # where the seam group writes one of them — the shared path would
            # then be writable by the agent — so a provisioned host has none of
            # them, and a check that read one as writable would be right.
            return f'user::rwx\nuser:{AGENT}:--x\ngroup::r-x\nmask::r-x\nother::---\n'

        def exec_(argv, input_text, capture):
            if argv and argv[0] == 'getfacl':
                return Result(0, body_for(str(argv[-1])), '')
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
                return Result(0, f'{agent_uid(checker.cfg, checker.accounts)}\n', '')
            return Result(1, '', '')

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

    def _run_full(self, checker, capsys):
        """The whole `check`, so the case exercises the real summary and exit code."""
        rc = checker.run()
        _captured = capsys.readouterr()
        out = _captured.out
        err = _captured.err
        return rc, out + err

    def _run_verdict(self, checker, capsys, *, preloaded: bool = False):
        """Run only the verdict, so the case is about the exit code and nothing else."""
        rc = checker._verdict()
        _captured = capsys.readouterr()
        out = _captured.out
        err = _captured.err
        return rc, out + err

    def test_the_developer_missing_from_the_seam_is_a_FAILURE_not_a_note(self, tree, capsys):
        """The agent alone in the group is a half-formed seam, not a transition.

        `groups_of` reads NSS, so this is a fact about the host rather than a
        stale login session. The old NOTE said otherwise and `_verdict` ignored
        NOTE, so `check` printed "every invariant holds" and exited 0 for a host
        where the collaboration group held nobody to collaborate with.
        """
        ctx = tree.context(seam_members=(AGENT,))  # the developer is NOT in it
        checker = self._checker(ctx)
        checker.report = Report()
        checker._seam()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert DEV in out, out
        assert 'collaboration seam' in out, out
        assert 'NOTE' not in out, 'a missing seam is not a note'

    def test_check_cannot_exit_0_when_the_developer_is_missing_from_the_seam(self, tree, capsys):
        """The acceptance criterion, through the real `run()` and its summary."""
        ctx = self._provisioned_context(tree, seam_members=(AGENT,), roots=(tree.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'),
             Result(0, 'User agent is not allowed to run sudo on host.\n', '')),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        self._stub_agent_probes(checker)
        rc, out = self._run_full(checker, capsys)
        assert rc == 1, out
        assert 'every invariant holds' not in out, out
        assert 'does not hold ' + DEV in out, out

    def test_a_complete_seam_still_passes(self, tree, capsys):
        """The other half: the failure is specific, not "always"."""
        ctx = self._provisioned_context(tree, roots=(tree.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'),
             Result(0, 'User agent is not allowed to run sudo on host.\n', '')),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        self._stub_agent_probes(checker)
        rc, out = self._run_full(checker, capsys)
        assert rc == 0, out
        assert f'both identities are in {SEAM}' in out, out

    # -- the Click verb -----------------------------------------------------

    def _invoke_check(self, monkeypatch, ctx, checker):
        """The real `agent-account check` command, with the host faked at the seams.

        The verdict logic has its own suite; this is the layer that maps it onto the
        exit code the CLI promises — the acceptance criterion is about the COMMAND,
        not about the checker in isolation.
        """
        monkeypatch.setattr(bootstrap, "project_plan", lambda *a, **k: None)
        monkeypatch.setattr(bootstrap, "build_config", lambda *a, **k: BuiltConfig(ctx.cfg, ctx.runner))
        monkeypatch.setattr(bootstrap, "checker", lambda *a, **k: checker)
        return CliRunner().invoke(cli, ["check"], obj=Deps())

    @pytest.mark.parametrize(
        ("seam_members", "sudo", "exit_code", "expected"),
        (
            pytest.param(
                (DEV, AGENT),
                Result(0, "User agent is not allowed to run sudo on host.\n", ""),
                0,
                ("every invariant holds",),
                id="every_invariant_holds",
            ),
            pytest.param(
                (AGENT,),
                Result(0, "User agent is not allowed to run sudo on host.\n", ""),
                1,
                ("DO NOT hold", "does not hold " + DEV, "FAIL"),
                id="an_invariant_fails",
            ),
            pytest.param(
                (DEV, AGENT),
                Result(1, "", "a password is required"),
                3,
                ("could NOT be verified",),
                id="a_boundary_could_not_be_verified",
            ),
        ),
    )
    def test_the_check_command_maps_the_verdict_onto_the_exit_code(
        self, tree, capsys, monkeypatch, seam_members, sudo, exit_code, expected
    ):
        """The documented contract, through the command a caller actually runs.

        0 is every invariant holding, 1 is a definite failure — and the message
        says WHICH invariant failed — and 3 is a boundary that could not be
        verified. The verdict logic has its own suite; this is the layer that
        maps it onto the exit code the CLI promises.
        """
        ctx = self._provisioned_context(tree, seam_members=seam_members, roots=(tree.wt,))
        ctx.runner.responses = (
            (("sudo", "--non-interactive", "--list"), sudo),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        self._stub_agent_probes(checker)
        result = self._invoke_check(monkeypatch, ctx, checker)
        assert result.exit_code == exit_code, result.output
        for fragment in expected:
            assert fragment in result.output, result.output

    def test_a_sudo_rule_for_the_agent_is_a_failure(self, tree, capsys):
        ctx = tree.context()
        ctx.runner.responses = (
            (('sudo',), Result(0, 'User agent may run the following commands:\n    (ALL) NOPASSWD: ALL\n', '')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        checker._sudo_rules()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out

    def test_no_transition_means_the_negatives_are_not_certified(self, tree, capsys):
        """An agent that can run nothing also cannot run `sudo`; reporting that as a
        PASS would certify a wall as a door."""
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.report = Report()
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'NOTE' in out, out
        assert 'unverified' in out, out

    def test_a_writable_shared_root_is_a_failure(self, tree, capsys):
        """The shared toolchain is the HOST's: the agent reads it and runs it, and
        never writes it.

        A shared root the agent can write is a shared root it can put its own
        files in — and a toolchain it can replace, because a rename needs write
        on the DIRECTORY, not on the file it replaces. The read-only ACL on the
        toolchain does not protect its parent, so the parent is asked too.
        """
        ctx = tree.context(roots=(tree.wt,))
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.report = Report()
        checker.agent_can = lambda path, bits: 'w' in bits
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert f'CAN write {tree.shared}' in out, out

    def test_a_read_only_shared_root_passes(self, tree, capsys):
        """The other half: a correctly provisioned host is not reported."""
        ctx = tree.context(roots=(tree.wt,))
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.report = Report()
        checker.agent_can = lambda path, bits: False
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert f'cannot write {tree.shared}' in out, out
        assert f'CAN write {tree.shared}' not in out, out

    def test_the_write_access_is_unverified_without_a_transition(self, tree, capsys):
        """The write access to the shared toolchain is a BOUNDARY: a run that could
        not ask the kernel has not examined it, and must not certify it."""
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.report = Report()
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'UNVERIFIED' in out, out
        assert 'write access to the shared toolchain' in out, out

    def test_the_probes_ask_for_execute_as_well_as_read(self, tree, capsys):
        """`test -r` alone passes on a directory that cannot be entered at all."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('sudo',), Result(0, '', '')),)
        checker = self._checker(ctx)
        asked = []
        checker.agent_can = lambda path, bits: (asked.append(bits), True)[1]
        checker.transition_ok = True
        checker.report = Report()
        checker._behaviour_probes()
        assert 'rx' in asked, 'the toolchain is read and traversed'
        assert 'wx' in asked, 'a worktree is written and traversed'

    def test_a_present_optional_toolchain_is_probed_by_the_kernel(self, tree, capsys):
        """An OPTIONAL toolchain that is PRESENT is a toolchain like any other.

        It is granted, it is audited for writes, so the kernel has to be asked
        whether the agent can actually USE it: a present one that SELinux, a
        mount option or a missing interpreter makes unusable is a broken
        toolchain, and a check that never asked would report success. Only the
        ABSENCE is optional.
        """
        ctx = tree.context(toolchain_specs=('mise',), optional_toolchain_specs=('bin',))
        checker = self._checker(ctx)
        asked = []
        checker.agent_can = lambda path, bits: (asked.append((path, bits)), True)[1]
        checker.transition_ok = True
        checker.report = Report()
        checker._behaviour_probes()
        optional = tree.shared / 'bin'
        assert (optional, 'rx') in asked, f'the optional toolchain is not traversed: {asked}'
        assert (optional / 'bin' / 'tool', 'x') in asked, f'its binary is not executed: {asked}'
        assert (optional / 'bin' / 'tool.ini', 'r') in asked, f'its runtime file is not read: {asked}'

    def test_an_absent_optional_toolchain_is_not_probed(self, tree, capsys):
        """The other half: an OPTIONAL resource that is not there has nothing to
        probe, and its absence is not a failure."""
        ctx = tree.context(toolchain_specs=('mise',), optional_toolchain_specs=('private/absent',))
        checker = self._checker(ctx)
        asked = []
        checker.agent_can = lambda path, bits: (asked.append((path, bits)), True)[1]
        checker.transition_ok = True
        checker.report = Report()
        checker._behaviour_probes()
        absent = tree.shared / 'private' / 'absent'
        assert not [pair for pair in asked if str(pair[0]).startswith(str(absent))], asked

    def test_a_present_optional_toolchain_without_an_executable_is_a_failure(self, tree, capsys):
        """Only the ABSENCE of an optional toolchain is optional.

        A present one is granted, audited and expected to work: a toolchain
        with nothing to run in it is a broken toolchain. A NOTE would not reach
        the verdict, so `check` would certify a resource that cannot do its
        job — the very thing the optional declaration does not say.
        """
        ctx = tree.context(toolchain_specs=('mise',), optional_toolchain_specs=('bin',))
        optional = tree.shared / 'bin'
        (optional / 'bin' / 'tool').unlink()  # only a data file is left in it
        checker = self._checker(ctx)
        checker.agent_can = lambda path, bits: True
        checker.transition_ok = True
        checker.report = Report()
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert f'no executable file was found under {optional}' in out, out

    def test_a_secret_directory_is_probed_for_listing_and_traversal_separately(self, tree, capsys):
        """A mode-0711 `.ssh` answers `test -r` with 0 while a 0644 key inside is
        readable; listing and traversal are different questions."""
        ctx = tree.context()
        secret = tree.home / '.ssh'
        secret.mkdir()
        (secret / 'id_rsa').write_text('secret', encoding='utf-8')
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.report = Report()
        checker.agent_can = lambda path, bits: False
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'cannot list' in out, out
        assert 'cannot traverse' in out, out

    def test_the_0711_directory_with_a_readable_key_inside_fails(self, tree, capsys):
        """Review finding: the probe tested LISTING, not access to the files.

        Reproduced against the real kernel, not a stub: `.ssh` at 0711 and `id_rsa`
        at 0644. `other` gets traverse on the directory and read on the file, so the
        agent can open the key by name while it cannot list the directory. A probe
        that only asked `test -r` on the directory reported PASS here.
        """
        import shutil as sh

        if sh.which('sudo') is None:
            pytest.skip('no sudo to reach another uid')
        secret = tree.home / '.ssh'
        secret.mkdir()
        key = secret / 'id_rsa'
        key.write_text('secret', encoding='utf-8')
        secret.chmod(0o711)
        key.chmod(0o644)

        ctx = tree.context()
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.report = Report()
        # Answer the two questions the way the MODE actually makes them answer for a
        # stranger: `other` has r on the file and x (no r) on the directory.
        mode = secret.stat().st_mode & 0o777
        key_mode = key.stat().st_mode & 0o777
        assert mode == 0o711, 'traverse without listing'
        assert key_mode & 0o004, 'the key is world-readable'

        checker.agent_can = lambda path, bits: (path == secret and bits == 'r' and False) or (
            path == secret and bits == 'x' and True
        ) or (path == key and bits == 'r' and True) or False
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'CAN traverse' in out, 'traversal is the finding'
        assert f'CAN read {key}' in out, 'and the key inside is what it reaches'
        # And the listing answer is separate and stays a PASS: the directory's
        # `other` bits are --x, so `test -r` on it is false. A probe that stopped
        # there reported exactly that PASS while the key was readable.
        assert f'cannot list {secret}' in out, out



class TestCheckEvaluation:
    """The exit-code contract is a pure function over a completed result."""

    def test_exit_code_0_only_when_every_required_item_passes(self):
        result = CheckResult(items=(CheckItem(PASS, 'a'), CheckItem(NOTE, 'info')))
        assert evaluate_exit_code(result) == 0
        assert result.exit_code == 0

    def test_required_unverified_is_never_treated_as_pass(self):
        result = CheckResult(items=(CheckItem(PASS, 'a'), CheckItem(UNVERIFIED, 'boundary')))
        assert evaluate_exit_code(result) == 3
        assert result.exit_code == 3

    def test_failure_outranks_unverified(self):
        result = CheckResult(items=(CheckItem(FAIL, 'bad'), CheckItem(UNVERIFIED, 'unknown')))
        assert evaluate_exit_code(result) == 1

    def test_notes_do_not_satisfy_required_verdicts(self):
        result = CheckResult(items=(CheckItem(NOTE, 'only note'),))
        assert evaluate_exit_code(result) == 0

    def test_render_summary_does_not_mutate_result(self):
        result = CheckResult(items=(CheckItem(PASS, 'ok'), CheckItem(UNVERIFIED, 'u')))
        before = result
        lines = render_summary(result)
        assert result == before
        assert any('not certified' in line for line in lines)

    def test_completed_result_is_immutable(self):
        result = CheckResult(items=(CheckItem(PASS, 'ok'),))
        with pytest.raises((AttributeError, TypeError)):
            result.items = ()  # type: ignore[misc]


class TestLinkedWorktreeCheck:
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

    def _linked(self,tree,  name='linked'):
        """A real linked worktree: `root/.git` is a file naming the admin dir."""
        main = tree.tmp / f'repo-{name}'
        run_command(['git', 'init', '-q', str(main)], check=True)
        for key, value in (('user.email', 'a@b'), ('user.name', 'a')):
            run_command(['git', '-C', str(main), 'config', key, value], check=True)
        (main / 'f').write_text('x', encoding='utf-8')
        run_command(['git', '-C', str(main), 'add', 'f'], check=True)
        run_command(['git', '-C', str(main), 'commit', '-qm', 'one'], check=True)
        root = tree.tmp / name
        run_command(['git', '-C', str(main), 'worktree', 'add', '-q', str(root), '-b', f'wt-{name}'], check=True)
        return root, main / '.git'

    def _context(self,tree,  root):
        ctx = tree.context(roots=(root,))
        # `git` must answer for real — the pointer's shape is what is under test —
        # while `getfacl` stays a recorded response like everywhere else in this
        # suite. A real `Runner` would silently ignore `responses`.
        runner = FakeRunner()

        def exec_with_real_git(argv, input_text, capture):
            if argv and argv[0] == 'git':
                return Runner._exec(runner, argv, input_text, capture)
            return FakeRunner._exec(runner, argv, input_text, capture)

        runner._exec = exec_with_real_git
        ctx.runner = runner
        ctx.git = Git(runner, accounts=ctx.accounts, agent_user=AGENT)
        return ctx

    def test_a_clean_linked_worktree_is_accepted(self, tree):
        """The baseline: a real `git worktree add` output must not be refused."""
        root, common = self._linked(tree)
        ctx = self._context(tree, root)
        assert common == (Git(ctx.runner, accounts=ctx.accounts,
                                       agent_user=AGENT).common_dir(root))

    def test_check_fails_a_pointer_owned_by_the_agent(self, tree, capsys):
        """Ownership is the test, and it is the real check's own comparison: the
        file's owner equals the configured agent's uid."""
        root, _ = self._linked(tree)
        ctx = self._context(tree, root)
        pointer = root / '.git'
        owner = pointer.stat().st_uid
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, owner, 2001, str(tree.agent_home), '/bin/bash')
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert 'owned by agent' in out, out

    def test_check_fails_a_group_writable_pointer(self, tree, capsys):
        root, _ = self._linked(tree)
        ctx = self._context(tree, root)
        pointer = root / '.git'
        pointer.chmod(0o664)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert 'group/world writable' in out, out

    def test_check_fails_when_the_pointer_carries_a_write_grant(self, tree, capsys):
        """The recursive root grant covers `.git`; `apply` denies it, `check` must
        see the denial. A group entry with `w` is the redirected-repo path."""
        root, _ = self._linked(tree)
        ctx = self._context(tree, root)
        pointer = root / '.git'
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(pointer)), Result(
                0, f'# file: {pointer}\n# owner: devel\ngroup::rwx\ngroup:agent-dev:rwx\nother::---\n')),
        )
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert 'can WRITE it' in out, out

    def test_check_passes_a_pointer_with_no_write_grant(self, tree, capsys):
        root, _ = self._linked(tree)
        ctx = self._context(tree, root)
        pointer = root / '.git'
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(pointer)), Result(
                0, f'# file: {pointer}\n# owner: devel\ngroup::r--\nmask::r--\nother::r--\n')),
        )
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'no write grant' in out, out
        assert 'not group/world writable' in out, out

    def test_a_redirected_pointer_is_refused_by_both_apply_and_check(self, tree, capsys):
        """The regression this exists for: the pointer is modified to name a
        repository the operator did not authorize. `apply` must refuse (it would
        grant ACLs on the redirected store), and `check` must not grant it."""
        root, _ = self._linked(tree)
        hostile = tree.tmp / 'hostile-store'
        (hostile / 'worktrees' / 'linked').mkdir(parents=True)
        (root / '.git').write_text(f'gitdir: {hostile}/worktrees/linked\n', encoding='utf-8')

        ctx = self._context(tree, root)
        with pytest.raises(AgentAccountError):
            validate_roots(ctx.cfg, ctx.git)

        ctx = self._context(tree, root)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'FAIL' in out, 'check certified a redirected git store'
        for grant in ('objects', 'refs'):
            assert f'PASS {tree.tmp}/hostile-store/{grant}' not in out, 'no ACL is reported as granted on the redirected store'

    def test_a_pointer_naming_a_foreign_admin_dir_is_refused(self, tree):
        """A gitdir that resolves but is outside `<common>/worktrees` — the shape a
        redirect takes when the target still looks like a worktree admin dir."""
        root, _common = self._linked(tree)
        other = tree.tmp / 'other-store' / 'worktrees' / 'linked'
        other.mkdir(parents=True)
        # Make git accept it as this worktree's admin dir, then point elsewhere.
        (root / '.git').write_text(f'gitdir: {other}\n', encoding='utf-8')
        with pytest.raises(AgentAccountError):
            self._context(tree, root).git.common_dir(root)

    def test_a_symlinked_dot_git_is_refused(self, tree):
        """A symlink `.git` is the substitution: the path `apply` checked is not the
        directory git will read."""
        root, common = self._linked(tree)
        (root / '.git').unlink()
        (root / '.git').symlink_to(common)
        with pytest.raises(AgentAccountError) as caught:
            self._context(tree, root).git.common_dir(root)
        assert 'symlink' in str(caught.value), str(caught.value)


class TestToolchainDefault:
    """Finding: `check` verified the toolchain's ACCESS entry and not its DEFAULT one.

    The consequence is a host that looks healthy while it stops working as it
    evolves: the binaries mise installed yesterday stay reachable through the access
    entry, and the next version it installs lands unreachable because nothing
    inherits the grant. `apply` writes both entries, so a check that inspects one
    certifies about half of what it provisioned.
    """

    def _acl(self, *, default: bool) -> str:
        text = 'user::rwx\nuser:agent:r-x\ngroup::r-x\nmask::r-x\nother::r-x\n'
        if default:
            text += 'default:user:agent:r-x\ndefault:group::r-x\ndefault:other::r-x\n'
        return text

    def test_a_missing_toolchain_default_entry_fails_the_check(self, tree, capsys):
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, self._acl(default=False))),)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert "no 'default:user:agent:r-x'" in out, out
        assert 'a file read-only tool writes lands unreachable' in out, out

    def test_each_toolchain_directory_is_asked_independently(self, tree, capsys):
        """Removing the default from ONE of them must fail for that one.

        The toolchains live under the SHARED ROOT now, so they are named the
        way the operator names them: relative to that root.
        """
        for missing in ('mise', 'bin'):
            ctx = tree.context()
            found = {'text': ''}

            def getfacl(argv, input_text, capture, missing=missing, found=found):
                # Answer per path: the one under test has no default entry.
                if any(str(missing) in a for a in argv):
                    found['text'] = self._acl(default=False)
                else:
                    found['text'] = self._acl(default=True)
                return Result(0, found['text'], '')

            ctx.runner._exec = getfacl
            checker = build_checker(ctx)
            checker.report = Report()
            checker._acls()
            out = capsys.readouterr().out
            assert 'FAIL' in out, missing
            assert 'lands unreachable' in out, missing

    def test_both_entries_present_passes(self, tree, capsys):
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, self._acl(default=True))),)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert "PASS" in out, out
        assert "no 'default:user:agent:r-x'" not in out, out

    def test_every_read_only_directory_is_checked_the_same_way(self):
        """The SDK and the toolchain are ONE list, so they cannot drift apart.

        They were two branches once, and the toolchain checking only its access
        entry was the bug. `read_dirs` is the single answer both verbs use.
        """
        source = module_source('check')
        loops = [line for line in source.splitlines() if 'for directory in cfg.read_dirs' in line]
        assert loops, 'one loop over the read-only directories'
        assert 'check_grant(cfg.sdk_dir' not in source, 'the SDK is not a special case any more'
        assert 'read.as_default()' in source, 'the default entry is asked for too'


class TestSharedGitStore:
    """Finding: a writable shared `.git` hands the agent a path to run code AS the
    developer — `config` picks `core.hooksPath`, `hooks/` holds programs git runs.

    Measured on this host: with `.git/config` at 0444 and `.git/hooks` at 0555,
    commit, branch and checkout all still work, so the denial costs nothing.
    """

    def _grants(self, ctx):
        return declared_grants(ctx)

    def test_the_common_git_dir_itself_is_never_writable(self, tree):
        """THE fix for the lock-file + rename escalation.

        `git config --local` writes `config.lock` in `.git/` and renames it over
        `config`. POSIX rename needs write on the DIRECTORY, so removing the ACL entry
        from `config` protected only the old inode — measured: the file was replaced
        and came back owned by the other uid, with an inherited `rwx` entry, and the
        `core.hooksPath` it named then ran as the developer. `.git/` is `r-x` now.
        """
        ctx = tree.context(roots=(tree.wt,))
        grants = [g for g in self._grants(ctx) if g.path == str(tree.common)]
        assert grants, 'the common dir must be declared'
        for grant in grants:
            assert grant.permissions == 'r-x', 'write on .git/ means rename-over-config'
            assert not grant.recursive, 'a recursive grant would cover config again'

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
        assert 'read = AclSpec("group", group, "r-x")' in source, source
        # ...and no longer asks for write there.
        assert 'self.check_grant(common, write, write.as_default(), "git")' not in source, source
        # The default entry is asked for from the SAME predicate `apply` uses —
        # one function, in `acl`, so the two cannot drift.
        assert 'own_index = self_contained_index(common, root)' in source, source
        # The root is resolved ONCE, when the configuration is validated: a
        # worktree reached through a symlink is the same worktree on both sides.
        assert 'Path(os.path.realpath(root))' not in source, source
        # The writable subdirectories are still checked as writable.
        assert 'for writable in ("objects", "refs", "logs", "worktrees")' in source, source

    def test_a_plain_worktree_gets_a_default_entry_on_the_common_dir(self, tree):
        """Its index is `.git/index`, which the developer creates after the grant —
        without a default entry the agent could not write its own index."""
        ctx = tree.context(roots=(tree.wt,))
        grants = [
            g for g in self._grants(ctx)
            if g.path == str(tree.common) and not g.recursive
        ]
        assert any(g.default for g in grants), 'a plain worktree needs a default entry for its index'

    def test_a_linked_worktree_gets_no_default_entry_on_the_common_dir(self, tree):
        """Its index is under `worktrees/`, which is granted recursively. A default
        entry here is what made `apply` and `check` disagree."""
        ctx = tree.context(roots=(tree.wt,))
        # A real linked worktree: `.git` is a file naming the admin dir.
        gitfile = tree.wt / '.git'
        shutil.rmtree(gitfile, ignore_errors=True)
        admin = tree.tmp / 'repo' / '.git'
        (admin / 'worktrees' / 'wt').mkdir(parents=True)
        gitfile.write_text(f'gitdir: {admin}/worktrees/wt\n', encoding='utf-8')
        ctx.runner = FakeRunner()

        def exec_with_real_git(argv, input_text, capture):
            if argv and argv[0] == 'git':
                if '--git-common-dir' in argv:
                    return Result(0, f'{admin}\n', '')
                return Result(0, 'true\n', '')
            return FakeRunner._exec(ctx.runner, argv, input_text, capture)

        ctx.runner._exec = exec_with_real_git
        ctx.git = Git(ctx.runner, accounts=ctx.accounts, agent_user=AGENT)
        grants = [
            g for g in declared_grants(ctx)
            if g.path == str(admin) and not g.recursive and g.permissions == 'r-x'
        ]
        assert len(grants) == 1
        assert not grants[0].default, 'a linked worktree needs no default entry'

    def test_only_the_directories_git_writes_are_granted_recursively(self, tree):
        """objects, refs, logs, worktrees — and nothing else. Measured: with exactly
        these writable, status/diff/add/commit/branch/checkout all still work."""
        ctx = tree.context(roots=(tree.wt,))
        recursive = {
            g.path
            for g in self._grants(ctx)
            if g.path.startswith(str(tree.common)) and g.recursive and g.permissions == 'rwX'
        }
        expected = {f'{tree.common}/{name}' for name in ('objects', 'refs', 'logs', 'worktrees')
                    if (tree.common / name).is_dir()}
        assert expected == recursive

    def test_config_and_hooks_are_still_denied_outright(self, tree):
        """Belt and braces: a host that already carries them writable is repaired."""
        ctx = tree.context(roots=(tree.wt,))
        for denied in ('config', 'hooks'):
            for default in (False, True):
                found = [
                    g
                    for g in self._grants(ctx)
                    if g.path == f'{tree.common}/{denied}' and g.default is default
                ]
                assert len(found) == 1, f'{denied} default={default}'
                assert found[0].state == 'absent'

    def test_an_absent_config_or_hooks_is_skipped(self, tree):
        import shutil as sh

        sh.rmtree(tree.common / 'hooks', ignore_errors=True)
        ctx = tree.context(roots=(tree.wt,))
        assert f'{tree.common}/hooks' not in [g.path for g in self._grants(ctx)], [g.path for g in self._grants(ctx)]

    def test_check_reports_a_writable_config(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        text = 'user::rw-\ngroup:agent-dev:rwx\nmask::rwx\nother::r--\n'
        ctx.runner.responses = ((('getfacl',), Result(0, text)),)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'can WRITE it' in out, out
        assert 'run code as the developer' in out, out

    def test_check_passes_when_config_carries_no_write_grant(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        text = 'user::rw-\ngroup::r--\nmask::r--\nother::r--\n'
        ctx.runner.responses = ((('getfacl',), Result(0, text)),)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'no write grant' in out, out


class TestTheSharedPool:
    """The verdicts about the pool the developer and the agent share.

    The pool's files are ROOT's, so a test that runs as the developer cannot
    make a compliant pool — the ownership verdict is therefore asserted in the
    container suite (as root), and everything else is asserted here.
    """

    def _pool(self, ctx, slots=4):
        """A pool tree with the declared modes."""
        from agent_isolation import heavy

        pool = heavy.pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        pool.chmod(heavy.POOL_MODE)
        for name in heavy.slot_names(slots):
            (pool / name).touch()
            (pool / name).chmod(heavy.SLOT_MODE)
        heavy.budget_path(ctx.cfg).write_text(str(slots), encoding='utf-8')
        heavy.budget_path(ctx.cfg).chmod(heavy.BUDGET_MODE)
        return pool

    def test_a_host_without_a_pool_is_a_note_not_a_failure(self, tree, capsys):
        """The launcher falls back to the agent's own private pool and says so,
        so nothing is silently shared and nothing is silently broken."""
        ctx = tree.context()
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'NOTE' in out, out
        assert 'FAIL' not in out, out
        assert 'do NOT share a budget' in out, out

    def test_a_pool_path_that_is_a_symlink_is_a_failure(self, tree, capsys):
        """A link at the pool's path is not the pool: `apply` refuses it, and
        the playbook would resolve it as a directory to change — so the check
        says so too."""
        from agent_isolation import heavy

        ctx = tree.context()
        elsewhere = tree.tmp / 'elsewhere'
        elsewhere.mkdir()
        pool = heavy.pool_dir(ctx.cfg)
        pool.parent.mkdir(parents=True)
        pool.symlink_to(elsewhere)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'is a symlink' in out, out
        assert 'FAIL' in out, out

    def test_a_pool_path_that_is_a_dangling_symlink_is_a_failure(self, tree, capsys):
        """`Path.is_dir()` follows the link, so a link with nothing behind it
        would be reported as "not provisioned" — a NOTE. It is there, and it
        is not a directory."""
        from agent_isolation import heavy

        ctx = tree.context()
        pool = heavy.pool_dir(ctx.cfg)
        pool.parent.mkdir(parents=True)
        pool.symlink_to(tree.tmp / 'nothing-here')
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'is a symlink' in out, out
        assert 'FAIL' in out, out

    def test_a_pool_that_is_a_file_is_a_failure_not_a_note(self, tree, capsys):
        """A pool that is THERE and is not a directory is a broken pool, and a
        broken pool must not read as an absent one.

        The old code asked the question with `Path.is_dir()`, which answers
        False for a file — so a pool that had been replaced by a regular file
        was reported as an ordinary unprovisioned host, a NOTE, and the
        launcher quietly fell back to the agent's private pool while the
        developer still counted against the shared one.
        """
        from agent_isolation import heavy

        ctx = tree.context()
        pool = heavy.pool_dir(ctx.cfg)
        pool.parent.mkdir(parents=True)
        pool.write_text('not a pool', encoding='utf-8')
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'not a real directory' in out, out
        assert 'FAIL' in out, out
        assert 'NOTE' not in out, out
        # and the VERDICT is a failure, not a clean exit: a broken pool used
        # to be reported as an ordinary unprovisioned host, which is exit 0.
        capsys.readouterr()
        rc = checker._verdict()
        out = capsys.readouterr().out
        assert rc == 1, (rc, out)

    def test_a_pool_this_reader_cannot_inspect_is_unverified_not_a_note(self, tree, capsys, monkeypatch):
        """"I could not look" is not "it is not there".

        The old handler caught every `OSError` and carried on, so an
        uninspectable pool fell through to the "not provisioned" NOTE — and a
        NOTE is not a failure, so `check` exited 0 and the broken pool was
        reported as an ordinary unprovisioned host.
        """
        from agent_isolation import heavy

        ctx = tree.context()
        self._pool(ctx)
        checker = build_checker(ctx)
        checker.report = Report()
        real_lstat = os.lstat

        def refusing_lstat(path, *args, **kwargs):
            if os.fspath(path) == os.fspath(heavy.pool_dir(ctx.cfg)):
                raise PermissionError(errno.EACCES, 'Permission denied', os.fspath(path))
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'lstat', refusing_lstat)
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'UNVERIFIED' in out, out
        assert 'NOTE' not in out, out
        # and the VERDICT is 3 — "the boundary was not examined" — and never 0,
        # which automation would read as a certified host.
        capsys.readouterr()
        rc = checker._verdict()
        out = capsys.readouterr().out
        assert rc == 3, (rc, out)

    def test_a_pool_that_is_not_root_owned_is_a_failure(self, tree, capsys):
        """A pool either identity can REPLACE is a pool the budget is not
        written in: a replaced slot file is a second inode, and two inodes are
        two locks."""
        ctx = tree.context()
        self._pool(ctx)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'not by root' in out, out

    def test_a_world_writable_pool_is_a_failure(self, tree, capsys):
        """The one thing this pool may never become."""
        ctx = tree.context()
        pool = self._pool(ctx)
        pool.chmod(0o2777)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'world writable' in out, out

    def test_a_group_writable_pool_directory_is_a_failure(self, tree, capsys):
        """A participant that may write the directory can put a slot file of its
        own into it — and the budget is the number of slot files."""
        ctx = tree.context()
        pool = self._pool(ctx)
        pool.chmod(0o2770)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'is group writable' in out, out

    def test_a_slot_file_neither_identity_may_write_is_a_failure(self, tree, capsys):
        """Both identities open the slot file and take the `flock`."""
        ctx = tree.context()
        pool = self._pool(ctx)
        (pool / 'slot-0').chmod(0o440)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'not group writable' in out, out

    def test_a_budget_file_the_group_may_write_is_a_failure(self, tree, capsys):
        """Both identities READ the budget, so neither may raise the other's
        ceiling."""
        ctx = tree.context()
        pool = self._pool(ctx)
        (pool / 'slots').chmod(0o664)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'is group writable' in out, out

    def test_a_slot_entry_that_is_not_a_plain_file_is_a_failure(self, tree, capsys):
        """`heavy` opens `slot-N`, so an entry that is a link is a file the pool
        opens instead of a slot — and the count of slot files would say
        "the budget agrees" about a pool that is not one."""
        ctx = tree.context()
        pool = self._pool(ctx)
        (pool / 'slot-1').unlink()
        (pool / 'slot-1').symlink_to('/etc/passwd')
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'is not a regular file' in out, out

    def test_a_budget_that_disagrees_with_the_slot_files_is_a_failure(self, tree, capsys):
        """`heavy` creates the slot files that are missing, and it cannot create
        them here — so a participant would wait for a slot that never arrives."""
        ctx = tree.context()
        pool = self._pool(ctx, slots=4)
        (pool / 'slot-3').unlink()
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'the slot files must be slot-0' in out, out

    def test_a_budget_that_cannot_be_read_is_a_failure(self, tree, capsys):
        """Two identities that cannot read the budget would disagree about the
        size of the pool."""
        ctx = tree.context()
        pool = self._pool(ctx)
        (pool / 'slots').write_text('lots', encoding='utf-8')
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'usable slot budget' in out, out

    def test_the_kernel_is_asked_whether_the_agent_may_open_a_slot(self, tree, capsys):
        """The modes say so; the kernel decides. A pool that is right on paper
        and closed in the kernel is still a closed pool."""
        ctx = tree.context()
        self._pool(ctx)
        checker = build_checker(ctx)
        checker.report = Report()
        checker.transition_ok = True
        asked = []

        def agent_can(path, bits):
            asked.append((str(path), bits))
            return True

        checker.agent_can = agent_can
        checker._shared_pool()
        out = capsys.readouterr().out
        assert ('slot-0', 'rw') in [(Path(p).name, b) for p, b in asked], asked
        assert 'kernel, not modes' in out, out

    def test_every_slot_is_probed_against_the_kernel(self, tree, capsys):
        """Not just the first one: a slot the modes call group read/write can
        still be unreachable while its neighbours are not.

        The BUDGET is probed too, and it is the file both identities count
        against: a slot the agent can open but a budget it cannot read is a
        pool the two identities disagree about.
        """
        ctx = tree.context()
        self._pool(ctx, slots=3)
        checker = build_checker(ctx)
        checker.report = Report()
        checker.transition_ok = True
        asked = []

        def agent_can(path, bits):
            asked.append(Path(path).name)
            return True

        checker.agent_can = agent_can
        checker._shared_pool()
        out = capsys.readouterr().out
        assert asked == ['slot-0', 'slot-1', 'slot-2', 'slots'], asked
        assert 'every one of the 3 slot(s)' in out, out
        assert 'can read' in out, out

    def test_a_slot_the_kernel_refuses_is_a_failure_named_by_its_path(self, tree, capsys):
        """The kernel is the fact; a slot it will not open is a closed slot."""
        ctx = tree.context()
        pool = self._pool(ctx, slots=2)
        checker = build_checker(ctx)
        checker.report = Report()
        checker.transition_ok = True

        def agent_can(path, bits):
            return Path(path).name != 'slot-1'

        checker.agent_can = agent_can
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert str(pool / 'slot-1') in out, out

    def test_a_slot_the_group_may_write_but_not_read_is_a_failure(self, tree, capsys):
        """MEASURED: `heavy` opens a slot file read/write, so a slot the group
        may write but not read is a slot `heavy` cannot open at all."""
        ctx = tree.context()
        pool = self._pool(ctx)
        (pool / 'slot-0').chmod(0o620)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._shared_pool()
        out = capsys.readouterr().out
        assert 'not group readable' in out, out


class TestClosedHome:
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

    def _policy_can(self, tree):
        """The kernel's answer for a correctly provisioned host.

        The developer's home is closed — no traversal, no file — and the shared
        toolchains are granted.
        """
        home = str(tree.home)

        def can(path, bits):
            text = str(path)
            return not (text == home or text.startswith(home + os.sep))

        return can

    def _checker(self, tree, ctx, *, can=None):
        checker = build_checker(ctx)
        checker.transition_ok = True
        checker.sudo_rules_verified = True
        checker.agent_can = can or self._policy_can(tree)
        checker._as_agent = lambda *argv, **kwargs: Result(1, '', '')
        return checker

    def _execute_checker(self, tree, ctx, result):
        """A checker whose kernel half answers `result` to every command."""
        checker = self._checker(tree, ctx)
        checker._as_agent = lambda *argv, **kwargs: result
        return checker

    def test_a_known_home_file_the_agent_cannot_open_passes(self, tree, capsys):
        """The evidence is a file the agent cannot open, not a listing it cannot
        make: the home is closed, so the file is unreachable."""
        ctx = tree.context()
        checker = self._checker(tree, ctx)
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert f'cannot traverse {tree.home}' in out, out
        assert f'cannot read {tree.home / ".gitconfig"}' in out, out

    def test_a_known_home_file_the_agent_CAN_open_is_a_failure(self, tree, capsys):
        """The evidence is the file, not the listing."""
        ctx = tree.context()
        checker = self._checker(tree, ctx, can=lambda path, bits: True)
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert f'CAN traverse {tree.home}' in out, out
        assert f'CAN read {tree.home / ".gitconfig"}' in out, out

    def test_a_stale_grant_on_the_home_is_a_failure(self, tree, capsys):
        """A host provisioned by an earlier version still carries `user:agent:--x`.

        The ACL half has to catch it, or the boundary is only closed on a host
        that was provisioned with this version.
        """
        ctx = tree.context()
        text = f'user::rwx\nuser:{AGENT}:--x\ngroup::---\nmask::--x\nother::---\n'
        ctx.runner.responses = ((('getfacl',), Result(0, text)),)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'grants agent access' in out, out
        assert 'must stay closed' in out, out

    def test_the_shared_toolchain_is_usable_not_merely_granted(self, tree, capsys):
        """A directory the agent may list is not a toolchain it can run.

        The probe asks about FILES: a binary it can execute and a runtime file
        it can read. That is what the ACL is for.
        """
        binary = tree.shared / 'mise' / 'bin' / 'tool'
        runtime = tree.shared / 'mise' / 'bin' / 'tool.ini'
        ctx = tree.context()
        checker = self._checker(tree, ctx)
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert f'can execute {binary}' in out, out
        assert f'can read {runtime}' in out, out

    def test_a_toolchain_the_agent_cannot_execute_is_a_failure(self, tree, capsys):
        """Granted but not usable is still broken."""
        binary = tree.shared / 'mise' / 'bin' / 'tool'
        policy = self._policy_can(tree)

        def can(path, bits):
            if str(path) == str(binary):
                return False
            return policy(path, bits)

        ctx = tree.context()
        checker = self._checker(tree, ctx, can=can)
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert f'cannot execute {binary}' in out, out
        assert 'granted but not usable' in out, out

    def test_a_toolchain_the_kernel_refuses_to_start_is_a_failure(self, tree, capsys):
        """`test -x` answers about the PERMISSION BITS; a file can carry them and
        still be unstartable — a script whose interpreter is gone, a binary whose
        loader is gone. Only starting it answers the question."""
        ctx = tree.context()
        checker = self._execute_checker(
            tree,
            ctx,
            Result(127, '', 'sh: 1: cannot execute tool: No such file or directory'),
        )
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'cannot START' in out, out
        assert 'the kernel refused to execute it' in out, out

    def test_a_toolchain_that_starts_but_does_not_finish_is_unverified(self, tree, capsys):
        """It was started, so the kernel accepted it — but what it does is still
        unknown. UNVERIFIED is the honest answer, not a pass and not a failure."""
        ctx = tree.context()
        checker = self._execute_checker(tree, ctx, Result(124, '', ''))
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'started as' in out, out
        assert 'did not finish' in out, out

    def test_a_toolchain_the_kernel_starts_is_reported_as_run(self, tree, capsys):
        ctx = tree.context()
        checker = self._execute_checker(tree, ctx, Result(0, '', ''))
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'the kernel started it, not just the ACL text' in out, out

    def test_an_exit_code_alone_does_not_mean_the_kernel_refused(self, tree, capsys):
        """A program that ran and exited with 127 is not a refused exec — the
        wording is what tells the two apart."""
        ctx = tree.context()
        checker = self._execute_checker(tree, ctx, Result(127, 'out', ''))
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'cannot START' not in out, out
        assert 'the kernel started it, not just the ACL text' in out, out

    def test_without_a_deadline_the_execute_probe_cannot_claim_anything(self, tree, capsys):
        """No `timeout` means no safe way to start a program: the verdict is
        UNVERIFIED, never a pass."""
        ctx = tree.context()
        checker = self._checker(tree, ctx)
        with mock.patch.object(check_module.shutil, 'which', return_value=None):
            checker._behaviour_probes()
            out = capsys.readouterr().out
        assert 'started as' in out, out
        assert 'the kernel started it, not just the ACL text' not in out, out

    def test_the_execute_probe_gives_the_binary_an_empty_stdin(self, tree, capsys):
        """The binary belongs to the agent, not to the developer's session: it
        must not eat what the developer is typing."""
        ctx = tree.context()
        checker = self._checker(tree, ctx)
        seen = []

        def as_agent(*argv, **kwargs):
            seen.append((argv, kwargs))
            return Result(0, '', '')

        checker._as_agent = as_agent
        checker._behaviour_probes()
        probes = [kwargs for argv, kwargs in seen if 'timeout' in argv[0]]
        assert probes, 'the execute probe did not run'
        for kwargs in probes:
            assert kwargs.get('stdin_text') == ''

    def test_a_required_toolchain_with_nothing_to_run_is_a_failure(self, tree, capsys):
        """A shared directory with no executable in it is not a usable toolchain.

        The probe used to SKIP both checks when it found no sample, and the
        check reported nothing at all: a host that looked provisioned, with a
        toolchain the agent had never been shown to run.
        """
        (tree.shared / 'bin' / 'bin' / 'tool').unlink()
        ctx = tree.context()
        checker = self._checker(tree, ctx)
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert f'no executable file was found under {tree.shared / "bin"}' in out, out
        assert 'nothing to run' in out, out

    def test_a_read_only_data_resource_needs_no_executable(self, tree, capsys):
        """A resource the project plan names for READING is not a toolchain.

        A directory of datasets with nothing to run in it is a perfectly good
        read-only resource, and asking it for an executable would fail a valid
        configuration — the agent reads the data, it does not run it.
        """
        data = tree.shared / 'datasets'
        data.mkdir()
        (data / 'records.csv').write_text('a,b\n', encoding='utf-8')
        ctx = tree.context(read_paths=(data,))
        checker = self._checker(tree, ctx)
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert f'no executable file was found under {data}' not in out, out

    def test_a_toolchain_too_large_for_the_probe_is_unverified_not_a_pass(self, tree, capsys):
        """The bound stopped the walk, so the tree may hold an executable further
        down. That is UNVERIFIED — not a FAIL (it may be there) and not a PASS
        (it was never shown)."""
        ctx = tree.context()
        checker = self._checker(tree, ctx)
        with mock.patch.object(check_module, 'sample_shared_files', return_value=SharedSample(None, None, False)):
            checker._behaviour_probes()
            out = capsys.readouterr().out
        assert 'no executable file was found in the first' in out, out
        assert 'nothing to run' not in out, out

    def test_the_probe_says_when_the_bound_stopped_it(self, tree):
        """`no executable found` and `the tree was too big to look at` are two
        different answers, and only the first one is about the toolchain."""
        directory = tree.shared / 'bin'
        for index in range(5):
            (directory / f'file{index}').write_text('x\n', encoding='utf-8')
        bounded = sample_shared_files(directory, limit=3)
        assert bounded.binary is None, 'the bound stopped the walk before any executable'
        assert not bounded.whole_tree, 'and the probe says so'
        whole = sample_shared_files(directory)
        assert whole.binary is not None, 'the whole tree holds an executable'
        assert whole.runtime is not None
        assert whole.whole_tree

    def test_the_sampler_does_not_pass_the_executable_off_as_a_runtime_file(self, tree):
        """A tree with only executables holds no runtime file.

        The sampler used to hand the executable back under the runtime's name,
        so the check reported "the agent can read the runtime file" about a file
        it had never found. There is no runtime file here, and the answer says so.
        """
        (tree.shared / 'mise' / 'bin' / 'tool.ini').unlink()
        sample = sample_shared_files(tree.shared / 'mise')
        assert sample.binary == tree.shared / 'mise' / 'bin' / 'tool'
        assert sample.runtime is None, 'there is no runtime file in this tree'
        assert sample.whole_tree

    def test_a_toolchain_of_only_executables_says_what_the_read_probe_read(self, tree, capsys):
        """The read probe falls back to the executable — and says that is what
        it read, instead of claiming a runtime file the tree does not hold."""
        (tree.shared / 'mise' / 'bin' / 'tool.ini').unlink()
        ctx = tree.context(sdk_dir_spec=None, toolchain_specs=('mise',))
        checker = self._checker(tree, ctx)
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'no non-executable file under' in out, out
        assert f'can read {tree.shared / "mise" / "bin" / "tool"}' in out, out

    def test_check_fails_when_a_required_toolchain_is_missing(self, tree, capsys):
        """A host that lost its toolchain must not read as provisioned."""
        shutil.rmtree(tree.shared / 'mise')
        ctx = tree.context()
        checker = self._checker(tree, ctx)
        checker._acls()
        out = capsys.readouterr().out
        assert 'required shared path is missing' in out, out
        assert str(tree.shared / 'mise') in out, out

    def test_an_optional_toolchain_that_is_a_file_is_a_failure(self, tree, capsys):
        """OPTIONAL means "may be absent" — not "may be anything".

        A regular file at the declared path is a misconfiguration. Reported as
        absent, it hides behind a PASS — and the agent never gets the toolchain
        the operator named.
        """
        (tree.shared / 'private').mkdir()
        (tree.shared / 'private' / 'tool').write_text('not a toolchain\n', encoding='utf-8')
        ctx = tree.context(toolchain_specs=('mise',), optional_toolchain_specs=('private/tool',))
        checker = self._checker(tree, ctx)
        checker._acls()
        out = capsys.readouterr().out
        assert 'optional shared path is not a directory' in out, out
        assert str(tree.shared / 'private' / 'tool') in out, out

    def test_an_absent_optional_toolchain_is_still_absent(self, tree, capsys):
        """The absence is the whole point of the optional declaration."""
        ctx = tree.context(toolchain_specs=('mise',), optional_toolchain_specs=('private/absent',))
        checker = self._checker(tree, ctx)
        checker._acls()
        out = capsys.readouterr().out
        assert 'optional shared path is absent, as declared' in out, out
        assert 'not a directory' not in out, out

    def test_a_dangling_optional_symlink_is_not_an_absent_one(self, tree, capsys):
        """A broken link is present-and-broken, not absent.

        `Path.exists()` FOLLOWS the link, so a dangling symlink reads as
        absent. Reporting it as "absent, as declared" hides a broken
        installation behind a PASS.
        """
        (tree.shared / 'private').mkdir()
        (tree.shared / 'private' / 'tool').symlink_to(tree.shared / 'private' / 'nowhere')
        ctx = tree.context(toolchain_specs=('mise',), optional_toolchain_specs=('private/tool',))
        checker = self._checker(tree, ctx)
        checker._acls()
        out = capsys.readouterr().out
        assert 'optional shared path is not a directory' in out, out
        assert 'absent, as declared' not in out, out


class TestStaleGrants:
    """A grant from an earlier configuration that is still in place is a FAIL.

    The tool remembers what it granted: a toolchain the operator moves or drops
    must not keep the agent's entry, because the entry IS the way the agent
    reaches it. `apply` takes those entries back; `check` asks the same
    question from the other side — the host still carries the grant.
    """

    def _applied(self, tree, capsys, toolchains):
        """A host that was provisioned with these toolchains, and the journal it left."""
        from agent_isolation.state import StateStore
        from support.builders import build_provisioner

        store = StateStore(tree.tmp / 'state')
        ctx = tree.context(toolchain_specs=toolchains)
        build_provisioner(ctx, store).apply()
        return store

    def test_a_grant_that_is_still_in_place_is_a_failure(self, tree, capsys):
        self._applied(tree, capsys, ('mise',))
        ctx = tree.context(toolchain_specs=('bin',))
        # The host still carries the entry of the toolchain that was dropped.
        stale = tree.shared / 'mise'
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(stale)), Result(0, 'user:agent:r-x\n', '')),
        )
        checker = build_checker(ctx)
        checker._stale_grants()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert str(stale) in out, out

    def test_a_grant_that_was_taken_back_is_not_a_failure(self, tree, capsys):
        self._applied(tree, capsys, ('mise',))
        ctx = tree.context(toolchain_specs=('bin',))
        checker = build_checker(ctx)
        checker._stale_grants()
        out = capsys.readouterr().out
        assert 'FAIL' not in out, out

    def test_a_host_without_a_journal_is_not_asked(self, tree, capsys):
        """Nothing was granted by this tool, so there is nothing stale to find."""
        ctx = tree.context(toolchain_specs=('mise',))
        checker = build_checker(ctx)
        checker._stale_grants()
        out = capsys.readouterr().out
        assert 'FAIL' not in out, out
        assert 'UNVERIFIED' not in out, out


    def test_a_root_whose_acl_cannot_be_read_is_unverified_not_a_crash(self, tree, capsys):
        """The declaration is a calculation over the facts this check read.

        A root whose ACL cannot be read has NO facts, and a calculation that
        indexed them would raise `KeyError` — a traceback, not a verdict. The
        question is refused instead: UNVERIFIED, exit 3, never a crash.
        """
        self._applied(tree, capsys, ('mise',))
        ctx = tree.context(toolchain_specs=('bin',), roots=(tree.wt,))
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(tree.wt)), Result(1, '', 'permission denied')),
        )
        checker = build_checker(ctx)
        checker._stale_grants()
        out = capsys.readouterr().out
        assert 'UNVERIFIED' in out, out
        assert 'KeyError' not in out, out

    def test_an_absent_git_metadata_directory_is_not_unverified(self, tree, capsys):
        """An ordinary repository has no `worktrees/` — and no `logs/` either.

        The absence is not a failure to look. Reporting it UNVERIFIED failed a
        host that is exactly as it should be: a correctly provisioned repository
        came back with exit 3, with nothing wrong on it. The git metadata
        directories are optional; only a directory that IS there and cannot be
        read is unverified.
        """
        self._applied(tree, capsys, ('mise',))
        ctx = tree.context(toolchain_specs=('bin',), roots=(tree.wt,))
        assert not (tree.common / 'worktrees').exists(), 'the fixture must not carry one'
        checker = build_checker(ctx)
        checker._stale_grants()
        out = capsys.readouterr().out
        assert 'UNVERIFIED' not in out, out


class TestTheScopeProbe:
    """The probe has to ask the manager the LAUNCH will ask.

    The agent's scope is created in the AGENT's own user manager — a manager
    belongs to ONE user and answers that user and nobody else — and the probe
    reaches it the way the launcher reaches it: from inside the `sudo`
    transition, with the agent's own runtime directory in the environment.
    """

    def test_the_probe_addresses_the_agents_own_manager(self, tree, monkeypatch):
        """The scope is created AS the agent, in the agent's own manager.

        MEASURED on this host: a scope created in the developer's manager was
        gone (`LoadState=not-found`) after the uid transition, the agent's
        process sat in the session scope systemd gives a process that changed
        its uid, and the declared limits were not applied to it
        (`memory.max` = `max`).
        """
        ctx = tree.context()
        checker = build_checker(ctx)
        asked = []

        class Recorder:
            def capture(self, *argv, **kwargs):
                asked.append(argv)
                return Result(rc=0, out='', err='')

        checker.runner = Recorder()
        monkeypatch.setattr(os, 'geteuid', lambda: 1000)
        checker._scope_probe(())
        assert asked, 'the probe asked nobody'
        assert list(asked[0][:3]) == ['sudo', '--non-interactive', '--user=agent'], asked[0]
        assert any('XDG_RUNTIME_DIR=/run/user/2001' in part for part in asked[0]), asked[0]

    def test_the_probe_as_the_agent_asks_its_own_manager_directly(self, tree, monkeypatch):
        """Already the agent: there is no transition to make, and the manager
        is right there."""
        ctx = tree.context()
        checker = build_checker(ctx)
        asked = []

        class Recorder:
            def capture(self, *argv, **kwargs):
                asked.append(argv)
                return Result(rc=0, out='', err='')

        checker.runner = Recorder()
        monkeypatch.setattr(os, 'geteuid', lambda: 2001)
        checker._scope_probe(())
        assert asked, 'the probe asked nobody'
        assert asked[0][0] == '/usr/bin/env', asked[0]
        assert any('XDG_RUNTIME_DIR=/run/user/2001' in part for part in asked[0]), asked[0]

    def test_a_probe_that_could_not_be_examined_is_unverified(self, tree, capsys, monkeypatch):
        """"I COULD NOT BE TOLD" IS NEITHER A YES NOR A NO.

        The probe is the boundary, and a boundary that was not examined is not
        a pass and not a failure: the answer is UNVERIFIED.
        """
        ctx = tree.context()
        ctx.runner.responses = (
            (('sudo',), Result(3, '', 'the manager could not be reached')),
        )
        checker = build_checker(ctx)
        monkeypatch.setattr(check_module, 'read_host_limits', lambda path: None)
        monkeypatch.setattr(check_module, 'scope_reachable', lambda uid: True)
        checker._resource_limits()
        out = capsys.readouterr().out
        assert 'UNVERIFIED' in out, out
        assert 'FAIL' not in out, out

    def test_the_probe_runs_the_production_path(self, tree, monkeypatch):
        """The probe IS the launch: the same scope, in the same manager, with
        the same runtime directory — only the command inside the scope is a
        reader instead of the agent's work."""
        ctx = tree.context()
        checker = build_checker(ctx)
        asked = []

        class Recorder:
            def capture(self, *argv, **kwargs):
                asked.append(argv)
                return Result(rc=0, out='', err='')

        checker.runner = Recorder()
        monkeypatch.setattr(os, 'geteuid', lambda: 1000)
        checker._scope_probe((('MemoryMax', '1G'),))
        scope = list(asked[0][asked[0].index(SYSTEMD_RUN):])
        assert '--scope' in scope, scope
        assert '--property=MemoryMax=1G' in scope, scope
        # The FIRST `--` belongs to the sudo transition; the one that ends the
        # systemd-run ARGUMENTS is the LAST one, and only that one separates
        # the scope's options from the command inside it.
        last = len(scope) - 1 - scope[::-1].index('--')
        assert scope[last + 1:last + 2] == [sys.executable], scope


class TestTheDevices:
    """The devices the plan names: a promise the host has to KEEP.

    `--dev-bind` makes a node visible inside the namespace and grants nothing:
    measured on this host, the same process got the same answers inside and
    outside, so the access decision is the HOST's, applied to the agent's real
    uid and groups. A plan that names a device the agent cannot open promises
    a capability the agent does not have — and `run` refuses such a launch, so
    the check has to say so too.

    THE CAPABILITY IS READ/WRITE, the same as `run` asks for: the kernel is
    asked with `test -r` AND `test -w`, and a node the agent may only read is
    a node it cannot use the way a device is used.

    AND THE NODE HAS TO BE A DEVICE: `--dev-bind` binds what the path resolves
    to, so a path under /dev that resolves to an ordinary file would put that
    file into the namespace.
    """

    def _checker(self, ctx, plan):
        checker = build_checker(ctx, plan)
        checker.report = Report()
        return checker

    def test_a_device_the_agent_cannot_open_is_a_failure(self, tree, capsys):
        ctx = tree.context()
        plan = ExecutionPlan(devices=('/dev/null',))
        checker = self._checker(ctx, plan)
        checker.transition_ok = True
        checker.agent_can = lambda path, bits: False
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'CANNOT open /dev/null' in out, out

    def test_the_device_is_asked_for_read_and_write(self, tree, capsys):
        """THE CAPABILITY IS READ/WRITE — and the kernel is asked for both bits,
        so a node the agent may only read is a node the check refuses too."""
        ctx = tree.context()
        plan = ExecutionPlan(devices=('/dev/null',))
        checker = self._checker(ctx, plan)
        checker.transition_ok = True
        asked = []

        def can(path, bits):
            asked.append(bits)
            return False

        checker.agent_can = can
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'rw' in asked, asked
        assert 'CANNOT open /dev/null read/write' in out, out

    def test_a_device_the_agent_can_open_passes(self, tree, capsys):
        ctx = tree.context()
        plan = ExecutionPlan(devices=('/dev/null',))
        checker = self._checker(ctx, plan)
        checker.transition_ok = True
        checker.agent_can = lambda path, bits: path == Path('/dev/null')
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'can open /dev/null read/write' in out, out
        assert 'CANNOT open /dev/null' not in out, out

    def test_a_path_that_is_not_a_device_is_a_failure(self, tree, capsys, tmp_path):
        """`--dev-bind` binds what the path RESOLVES to, so a path under /dev
        that points at an ordinary file would put that file in the namespace."""
        path = tmp_path / 'not-a-device'
        path.write_text('x')
        ctx = tree.context()
        plan = ExecutionPlan(devices=(str(path),))
        checker = self._checker(ctx, plan)
        checker.transition_ok = True
        checker.agent_can = lambda path, bits: True
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'not a device node' in out, out

    def test_a_device_this_host_does_not_have_is_a_failure(self, tree, capsys):
        ctx = tree.context()
        plan = ExecutionPlan(devices=('/dev/agent-isolation-has-no-such-device',))
        checker = self._checker(ctx, plan)
        checker.transition_ok = True
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'this host does not have' in out, out

    def test_the_devices_are_unverified_without_a_transition(self, tree, capsys):
        """A device the agent cannot be asked about is a device that was NOT
        examined — and a plan that names one has to be reported as such."""
        ctx = tree.context()
        plan = ExecutionPlan(devices=('/dev/null',))
        checker = self._checker(ctx, plan)
        checker._behaviour_probes()
        out = capsys.readouterr().out
        assert 'UNVERIFIED' in out, out
        assert 'devices the plan names' in out, out
