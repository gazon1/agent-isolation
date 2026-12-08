"""What `apply` declares as an ACL, and how the mask is computed."""

import errno
import os
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from agent_isolation import acl
from agent_isolation.accounts import parse_sudo_rules
from agent_isolation.acl import (
    EXEC,
    READ,
    WRITE,
    AclEntry,
    AclGrant,
    AclReader,
    ObjectFacts,
    bits_cover,
    device_problem,
    dump_paths,
    getfacl_unescape,
    mask_covers,
    mask_covers_grant,
    may_use,
    parse_getfacl,
    playbook_grants,
    recalculated_mask,
    revoked_grants,
    system_user_name,
    unrelated_would_widen,
)
from agent_isolation.check import Report
from agent_isolation.errors import AgentAccountError
from agent_isolation.runner import Result
from agent_isolation.state import State, StateStore
from support.builders import SEAM, build_checker, build_provisioner, declared_grants
from support.fakes import AGENT, FakeDeviceReader, device_facts
from support.proc import run_command


class TestAclGrant:
    """`acl_grants` is the one answer to "what does apply write"."""

    def test_the_home_carries_no_grant_at_all(self, tree):
        """Issue #9: the developer's home is CLOSED to the agent.

        Not even a traverse bit: `--x` on the home opened every world-readable
        file under it (`.gitconfig`, `.envrc`). So the home gets no grant — and
        the agent's OLD entry is explicitly removed, so a host provisioned by an
        earlier version is repaired instead of keeping the broad access.
        """
        ctx = tree.context()
        grants = [g for g in declared_grants(ctx) if g.path == str(tree.home)]
        assert grants, 'the old entry is removed explicitly'
        for grant in grants:
            assert grant.state == 'absent', 'no grant is written on the home'
            assert grant.entity == AGENT
            assert not grant.permissions, 'the home gets no permissions at all'

    def test_the_toolchain_and_sdk_carry_a_default_entry_too(self, tree):
        ctx = tree.context()
        grants = declared_grants(ctx)
        for directory in (tree.shared / 'Android/Sdk', tree.shared / 'mise', tree.shared / 'bin'):
            for grant in grants:
                if grant.path != str(directory):
                    continue
                assert grant.permissions == 'rX'
                assert grant.recursive
            defaults = [g for g in grants if g.path == str(directory) and g.default]
            assert len(defaults) == 1, f'{directory} needs a default entry for what it writes next'

    def test_a_missing_required_toolchain_is_refused_clearly(self, tree):
        """A toolchain the agent needs but cannot reach is a broken host.

        It used to be skipped silently: `apply` reported success and the agent
        could not run its toolchain. Now it is an error that names the path AND
        the place it has to live.
        """
        shutil.rmtree(tree.shared / 'mise')
        ctx = tree.context()
        with pytest.raises(AgentAccountError) as caught:
            declared_grants(ctx)
        message = str(caught.value)
        assert 'required shared path is missing' in message
        assert str(tree.shared / 'mise') in message
        assert str(tree.shared) in message, 'the message says where it has to live'

    def test_an_absent_optional_toolchain_is_skipped_not_granted(self, tree):
        """An OPTIONAL resource is declared as optional, so its absence is not an
        error — it is simply not granted."""
        shutil.rmtree(tree.shared / 'bin')
        ctx = tree.context(toolchain_specs=('mise',), optional_toolchain_specs=('bin',))
        grants = declared_grants(ctx)
        assert str(tree.shared / 'bin') not in [g.path for g in grants]
        assert str(tree.shared / 'mise') in [g.path for g in grants]

    def test_an_absent_optional_toolchain_grants_nothing_on_its_ancestors(self, tree):
        """Review finding: the ancestors of an ABSENT optional resource were granted.

        The leaf is skipped, but the directories on the way to it were still given
        `--x` — traversal of directories the operator never named, for a toolchain
        that is not there. A shared root that is a parent of a PRESENT resource is
        still granted: that one is on the way to something the agent needs.
        """
        shutil.rmtree(tree.shared / 'bin')
        # The shared root is closed to the agent, so the way to the toolchain
        # needs a traverse grant of OURS — the case this test is about.
        tree.shared.chmod(0o700)
        ctx = tree.context(toolchain_specs=('mise',), optional_toolchain_specs=('private/absent',))
        granted = {g.path for g in declared_grants(ctx) if g.permissions}
        assert str(tree.shared / 'private') not in granted, 'the way to an absent toolchain is not granted'
        assert str(tree.shared) in granted, 'the shared root is still on the way to a toolchain that IS there'

    def test_the_worktrees_and_their_common_git_dir_are_both_granted(self, tree):
        ctx = tree.context(roots=(tree.wt,))
        grants = declared_grants(ctx)
        paths = {g.path for g in grants if g.entity == SEAM}
        # A writable worktree over a read-only object store is a worktree the agent
        # cannot commit in.
        assert str(tree.wt) in paths, paths
        assert str(tree.common) in paths, paths

    def test_access_and_default_are_separate_entries(self, tree):
        """One task cannot express both: measured, `recursive` + `default` together
        writes the default entry to directories only."""
        ctx = tree.context(roots=(tree.wt,))
        grants = [g for g in declared_grants(ctx) if g.path == str(tree.wt)]
        assert [g.default for g in grants] == [False, True]
        for grant in grants:
            assert grant.recursive

    def test_a_worktree_reached_through_a_symlink_is_the_same_worktree(self, tree, tmp_path):
        """A root that is a symlink names ONE worktree through TWO paths.

        Git reports the common directory of the REAL path, so a calculation
        that compared the typed path with it would answer about a worktree that
        does not exist: the default entry on the common directory would be
        skipped, and `check` would then ask for an entry nobody wrote.

        The root is resolved once — when the configuration is validated — so
        the calculation and `check` compare the same two real paths.
        """
        link = tmp_path / 'link'
        link.symlink_to(tree.wt, target_is_directory=True)
        ctx = tree.context(roots=(link,))
        assert ctx.cfg.roots == (tree.wt,), 'the root is resolved once, at the configuration'
        grants = [
            g for g in declared_grants(ctx)
            if g.path == str(tree.common) and not g.recursive
        ]
        assert any(g.default for g in grants), 'a plain worktree needs a default entry for its index'

    def test_a_root_nobody_could_observe_is_a_refusal_not_a_crash(self, tree):
        """The calculation is over the FACTS it is given.

        A root whose ACL could not be read has no facts, and a calculation that
        indexed them would raise `KeyError` — a traceback where a refusal
        belongs. The question is refused instead, and `check` turns that into
        UNVERIFIED rather than a traceback.
        """
        ctx = tree.context(roots=(tree.wt,))
        with pytest.raises(AgentAccountError) as caught:
            acl.calculate_grants(
                ctx.cfg,
                common_dirs={tree.wt: tree.common},
                toolchain_parents=(),
                shared=[],
                facts={},
                agent_uid=2001,
                agent_groups=(SEAM,),
                missing_required=(),
            )
        assert 'could not be read' in str(caught.value), str(caught.value)

    def test_the_playbook_payload_carries_every_field_of_the_grant(self):
        """The typed grant is the policy's answer; the payload is that same
        answer in the shape the playbook reads.

        A field lost on the way is a grant written differently than it was
        decided: a dropped `preserve_mask` grows a mask over somebody else's
        entry, a dropped `default` writes the wrong kind of entry, a dropped
        `state` writes a grant that was meant to be taken back.
        """
        grant = AclGrant(
            path='/x',
            entity=SEAM,
            etype='group',
            permissions='rwX',
            recursive=True,
            default=True,
            preserve_mask=True,
            state='present',
        )
        payload = playbook_grants([grant])
        assert isinstance(payload, tuple), 'the payload is immutable, like the grant it comes from'
        (entry,) = payload
        assert entry['path'] == '/x'
        assert entry['entity'] == SEAM
        assert entry['etype'] == 'group'
        assert entry['permissions'] == 'rwX'
        assert entry['recursive'] is True
        assert entry['default'] is True
        assert entry['preserve_mask'] is True
        assert entry['recalculate_mask'] == 'no_mask'
        assert entry['state'] == 'present'
        assert entry['follow'] is False

        # A removal carries no permissions: the module refuses the two together.
        (removal,) = playbook_grants(
            [AclGrant(path='/x', entity=SEAM, etype='group', state='absent')]
        )
        assert removal['state'] == 'absent'
        assert 'permissions' not in removal


class TestAclParsing:
    def test_the_sticky_bit_exempts_a_directory_the_agent_does_not_own(self):
        """`/tmp` is world-writable on purpose: the sticky bit is what keeps it
        harmless, because an entry there may only be renamed by its owner."""
        facts = acl.PathFacts(path='/tmp', uid=0, gid=0, mode=0o041777, group_name='root', entries=())
        assert acl.write_reason(facts, AGENT, 2001, ()) is None

    def test_the_sticky_bit_does_not_exempt_a_file(self):
        """The sticky bit protects the ENTRIES of a DIRECTORY. It says nothing
        about a regular file — a sticky file is still a file to rewrite."""
        facts = acl.PathFacts(path='/x', uid=0, gid=0, mode=0o101666, group_name='root', entries=())
        assert 'world-writable' in acl.write_reason(facts, AGENT, 2001, ())

    def test_the_sticky_bit_does_not_exempt_a_directory_the_agent_owns(self):
        """The owner of a sticky directory may remove and rename every entry in
        it, so a sticky directory the agent owns is a directory the agent may
        empty — the owner check has to run for it."""
        facts = acl.PathFacts(path='/x', uid=2001, gid=2001, mode=0o041777, group_name='dev', entries=())
        assert f'is owned by {AGENT}' in acl.write_reason(facts, AGENT, 2001, ())

    def test_a_named_entry_is_parsed(self):
        entries = parse_getfacl('# file: /x\nuser::rwx\ngroup:agent-dev:r-x\nmask::r-x\nother::---\n')
        assert len(entries) == 4
        named = [e for e in entries if e.named]
        assert len(named) == 1
        assert (named[0].tag, named[0].qualifier, named[0].perms) == ('group', SEAM, 'r-x')

    def test_acl_grants_fail_closed_on_getfacl_error(self, tree):
        """An ACL that cannot be read is a REFUSAL, not an empty ACL.

        The mode bits do not say whether a named entry hands the agent write, so
        "not read" is not "clean".
        """
        ctx = tree.context(toolchain_specs=())
        ctx.runner.responses = ((('getfacl',), Result(1, '', 'permission denied')),)
        with pytest.raises(AgentAccountError) as caught:
            declared_grants(ctx)
        assert 'cannot read ACLs' in str(caught.value), str(caught.value)

    def test_acl_grants_fail_closed_on_unexpected_output(self, tree, monkeypatch):
        """The reader has no "unexpected output" to be confused by any more: the
        ACL comes out of the kernel's xattr, in a format the reader knows.

        An ACL in a format it does NOT know is the same case, and the grant
        calculation must not go on as if the ACL were empty — a guess about what
        the ACL allows would be worse than stopping.
        """
        monkeypatch.setattr(acl.os, 'getxattr', lambda *args, **kwargs: b'\x09\x00\x00\x00')
        ctx = tree.context()
        reader = AclReader()
        with pytest.raises(AgentAccountError) as caught:
            acl.calculate_grants(
                ctx.cfg,
                common_dirs={},
                toolchain_parents=tuple(ctx.cfg.toolchain_parents),
                shared=[ctx.cfg.grant_target(directory) for directory in ctx.cfg.shared_dirs],
                facts={
                    str(ctx.cfg.toolchain_parents[0]): acl.PathFacts(
                        path=str(ctx.cfg.toolchain_parents[0]),
                        uid=0,
                        gid=0,
                        mode=0o40755,
                        group_name='root',
                        entries=reader.entries(str(ctx.cfg.toolchain_parents[0])),
                    )
                },
                agent_uid=2001,
                agent_groups=('agent-dev',),
                missing_required=(),
            )
        assert 'unsupported ACL version' in str(caught.value), str(caught.value)

    def test_the_acl_reader_refuses_an_acl_it_cannot_parse(self, tmp_path, monkeypatch):
        """The ACL comes out of the kernel's xattr, so there is no "unexpected
        output" to be confused by — but there IS a format the reader does not
        know, and guessing what it allows would be worse than stopping."""
        path = tmp_path / 'file'
        path.write_text('data\n', encoding='utf-8')
        monkeypatch.setattr(acl.os, 'getxattr', lambda *args, **kwargs: b'\x09\x00\x00\x00')
        with pytest.raises(AgentAccountError) as caught:
            AclReader().entries(str(path))
        assert 'unsupported ACL version' in str(caught.value), str(caught.value)

    def test_the_acl_reader_reads_the_xattr_the_kernel_keeps(self, tmp_path):
        """The reader is the whole point of the change: the ACL comes from the
        kernel's own xattr, in the format the kernel keeps it in."""
        path = tmp_path / 'file'
        path.write_text('data\n', encoding='utf-8')
        # No extended ACL: the kernel has no xattr for it, and the ACL is the
        # three entries the mode says.
        entries = AclReader().entries(str(path))
        assert [(e.tag, e.qualifier, e.perms) for e in entries] == [
            ('user', '', 'rw-'),
            ('group', '', 'r--'),
            ('other', '', 'r--'),
        ]

    def test_a_named_entry_and_the_mask_that_caps_it_are_read(self, tmp_path):
        """A named entry is what hands the agent rights the mode does not show,
        and the mask is what takes them away again — both come out of the
        xattr."""
        path = tmp_path / 'file'
        path.write_text('data\n', encoding='utf-8')
        run_command(['setfacl', '-m', 'u:2001:rwx', '-m', 'm::r-x', str(path)], check=True)
        entries = AclReader(user_name=lambda uid: 'agent').entries(str(path))
        named = [e for e in entries if e.named]
        assert len(named) == 1
        assert (named[0].tag, named[0].qualifier, named[0].perms, named[0].effective) == (
            'user',
            'agent',
            'rwx',
            'r-x',
        )

    def test_a_default_acl_is_read_for_a_directory(self, tmp_path):
        """A default entry says what a NEW file under the directory would carry,
        so it is a different question from the access ACL."""
        path = tmp_path / 'dir'
        path.mkdir()
        run_command(['setfacl', '-d', '-m', 'u:2001:r-x', str(path)], check=True)
        entries = AclReader(user_name=lambda uid: 'agent').entries(str(path))
        defaults = [e for e in entries if e.default and e.named]
        assert len(defaults) == 1
        assert (defaults[0].tag, defaults[0].qualifier, defaults[0].perms) == ('user', 'agent', 'r-x')

    def test_a_default_entry_that_hands_the_agent_write_is_refused(self, tmp_path):
        """The files the host installs NEXT would be writable by the agent.

        `default:user:agent:rwx` on a directory of the shared tree says what
        every file created in it will carry: the toolchain the developer puts
        there afterwards is writable by the agent, while the tree reads as
        read-only until those files exist. The EFFECTIVE bits count: a default
        entry the default mask caps grants nothing.
        """
        root = tmp_path / 'shared'
        sdk = root / 'sdk'
        sdk.mkdir(parents=True)
        run_command(['setfacl', '-d', '-m', 'u:2001:rwx', str(sdk)], check=True)
        reader = AclReader(user_name=lambda uid: 'agent')
        facts = acl.path_facts(root, lambda gid: 'root', reader)
        problems = acl.writable_paths(facts, 'agent', 2001, ())
        assert [path for path, _reason in problems] == [str(sdk)]

    def test_a_default_entry_the_mask_caps_is_not_a_write_grant(self, tmp_path):
        """`default:mask::r-x` takes the write bit away again — the entry is
        there, and it grants nothing."""
        root = tmp_path / 'shared'
        sdk = root / 'sdk'
        sdk.mkdir(parents=True)
        run_command(['setfacl', '-d', '-m', 'u:2001:rwx', '-d', '-m', 'm::r-x', str(sdk)], check=True)
        reader = AclReader(user_name=lambda uid: 'agent')
        facts = acl.path_facts(root, lambda gid: 'root', reader)
        assert acl.writable_paths(facts, 'agent', 2001, ()) == []

    def test_a_sticky_directory_still_refuses_a_default_entry_that_gives_write(self, tmp_path):
        """The sticky bit protects the ENTRIES of a directory, not the CONTENTS
        of a file.

        The agent cannot remove or rename what it does not own there, so the
        directory itself is exempt — but the toolchain the host installs in it
        afterwards carries the default ACL, and the agent may write into that
        file.
        """
        root = tmp_path / 'shared'
        sdk = root / 'sdk'
        sdk.mkdir(parents=True)
        sdk.chmod(0o1777)
        run_command(['setfacl', '-d', '-m', 'u:2001:rwx', str(sdk)], check=True)
        reader = AclReader(user_name=lambda uid: 'agent')
        facts = acl.path_facts(root, lambda gid: 'root', reader)
        problems = acl.writable_paths(facts, 'agent', 2001, ())
        assert [path for path, _reason in problems] == [str(sdk)]

    def test_the_reader_weighs_a_symlink_by_its_target(self, tmp_path):
        """The reader opens ONE descriptor and reads the mode, the owner and the
        ACL through it, so a link can never describe its target with the LINK's
        own facts: the link's mode (`0777`) is never the answer, and the named
        entry that hands the agent write is the TARGET's."""
        target = tmp_path / 'target'
        target.write_text('data\n', encoding='utf-8')
        run_command(['setfacl', '-m', 'u:2001:rwx', str(target)], check=True)
        link = tmp_path / 'link'
        link.symlink_to(target)
        reader = AclReader(user_name=lambda uid: 'agent')
        fd = os.open(tmp_path, os.O_RDONLY)
        try:
            found = reader.object(fd, 'link', str(link))
        finally:
            os.close(fd)
        assert found.target == os.path.realpath(target)
        assert found.status.st_ino == target.stat().st_ino, 'the facts are the TARGET ones'
        assert [e.qualifier for e in found.entries if e.named] == ['agent']

    def test_the_tree_audit_reads_the_acl_of_the_object_it_opened(self, tmp_path):
        """The PRODUCTION reader, on a real tree: a named entry that hands the
        agent write is found even where the mode does not show it.

        The fake reader answers for the tree; this one asks the kernel, through
        the descriptor the audit opened, so the mode, the owner and the ACL are
        the ones of ONE object.
        """
        root = tmp_path / 'shared'
        (root / 'bin').mkdir(parents=True)
        tool = root / 'bin' / 'tool'
        tool.write_text('#!/bin/sh\n', encoding='utf-8')
        tool.chmod(0o755)
        run_command(['setfacl', '-m', 'u:2001:rwx', str(tool)], check=True)
        facts = acl.path_facts(root, lambda gid: 'root', AclReader(user_name=lambda uid: 'agent'))
        problems = acl.writable_paths(facts, 'agent', 2001, ())
        assert [path for path, _reason in problems] == [str(tool)]

    def test_a_tree_that_is_gone_is_not_a_refusal(self, tmp_path):
        """A directory that disappeared is not an error: there is nothing under
        it to audit.

        What must refuse is a tree that is THERE and unreadable — that one was
        not examined, and "not examined" is not "clean".
        """
        facts = acl.path_facts(tmp_path / 'nonexistent-agent-isolation-tree', lambda gid: 'root', AclReader())
        assert facts == []

    def test_a_target_whose_size_cannot_be_counted_is_refused(self, tmp_path):
        """The budget bounds the audit, so a tree the audit cannot even SIZE is
        a tree of unknown size — and a refusal, not a guess."""
        if os.geteuid() == 0:
            pytest.skip('root may list any directory; the refusal cannot be shown')
        outside = tmp_path / 'outside'
        hidden = outside / 'hidden'
        hidden.mkdir(parents=True)
        (hidden / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        hidden.chmod(0o000)
        root = tmp_path / 'shared'
        root.mkdir()
        (root / 'link').symlink_to(outside)
        try:
            with pytest.raises(AgentAccountError) as caught:
                acl.path_facts(root, lambda gid: 'root', AclReader())
            assert 'cannot count' in str(caught.value), str(caught.value)
        finally:
            hidden.chmod(0o755)

    def test_an_effective_qualifier_is_read(self):
        entries = parse_getfacl('group:agent-dev:rwx\t#effective:r-x\n')
        assert entries[0].effective_perms == 'r-x'

    def test_without_an_effective_field_the_perms_are_the_answer(self):
        entries = parse_getfacl('group:agent-dev:rwx\n')
        assert entries[0].effective_perms == 'rwx'

    def test_X_asks_the_target_and_not_just_any_bit(self):
        """`X` is chmod's "execute if a directory, read if a file" — treating it as
        "either bit" certified a directory with `rw-` as satisfying `rwX`."""
        assert bits_cover('rwx', 'rwX', is_dir=True)
        assert not (bits_cover('rw-', 'rwX', is_dir=True)), 'a directory without execute cannot be traversed'
        assert bits_cover('rw-', 'rwX', is_dir=False), 'a file needs read, not execute'
        assert not (bits_cover('r--', 'rwX', is_dir=False))

    def test_a_mask_that_denies_write_is_reported(self):
        assert not (bits_cover('r-x', 'rwx', is_dir=True))

    def test_an_unlimited_entry_is_accepted(self):
        assert bits_cover('rwx', 'rwx', is_dir=True)

    def test_dump_paths_are_unescaped(self):
        dump = '# file: /a/b\n# file: /a/newline\\012path\n'
        assert {'/a/b', '/a/newline\npath'} == dump_paths(dump)

    def test_a_backslash_is_unescaped_to_one_backslash(self):
        assert getfacl_unescape('/a/\\\\b') == '/a/\\b'

    def test_sudo_rules_are_read_from_the_heading(self):
        out = 'Matching Defaults entries:\n    env_reset\n\nUser agent may run the following commands:\n    (ALL) NOPASSWD: ALL\n'
        assert parse_sudo_rules(out) == ['(ALL) NOPASSWD: ALL']

    def test_no_heading_means_no_rules(self):
        assert parse_sudo_rules('User agent may not run sudo\n') == []

    def test_a_command_scoped_rule_is_still_a_rule(self):
        out = 'User agent may run the following commands:\n    (root) /usr/bin/env\n'
        assert parse_sudo_rules(out) == ['(root) /usr/bin/env']


class TestDefaultWriteGrants:
    """A `default:` entry says what the files created NEXT will carry.

    The named entries are not the only ones that reach the agent: for a file
    the host creates in the directory, the agent is "other" — and the owning
    group of that file may be a group the agent is in. A predicate that only
    looks at the named entries calls such a tree read-only.
    """

    def test_a_default_entry_that_hands_write_to_everybody_is_a_grant(self):
        """`default:other::rw-` — every user is "other" for the new file."""
        entries = parse_getfacl('default:user::rwx\ndefault:group::r-x\ndefault:other::rw-\n')
        assert acl.default_write_grants(entries, AGENT, ()) == ['default:other::rw-']

    def test_the_mask_still_caps_the_owning_group(self):
        """`default:group::rwx` under `default:mask::r-x` grants nothing."""
        entries = parse_getfacl(
            'default:group::rwx\t#effective:r-x\ndefault:mask::r-x\ndefault:other::r-x\n'
        )
        assert acl.default_write_grants(entries, AGENT, ('devs',), 'devs') == []

    def test_the_owning_group_reaches_the_agent_when_it_is_in_it(self):
        """`default:group::rwx` on a resource the seam group owns."""
        entries = parse_getfacl('default:group::rwx\ndefault:mask::rwx\n')
        assert acl.default_write_grants(
            entries, AGENT, ('agent-dev',), 'agent-dev', setgid=True
        ) == ['default:group::rwx']
        assert acl.default_write_grants(
            entries, AGENT, ('agent-dev',), 'root', setgid=True
        ) == []

    def test_without_setgid_the_new_file_carries_the_creator_group(self):
        """Without the setgid bit the group of a NEW file is the creator's.

        The creator is the host, and the host installs the toolchain with the
        fsgid it runs under — the seam group the agent shares with the
        developer is exactly such an fsgid. So the group of the new file is
        one the agent may be in, even when the directory's own group is not:
        the agent can rewrite the toolchain the host installs there.
        """
        entries = parse_getfacl('default:group::rwx\ndefault:mask::rwx\n')
        assert acl.default_write_grants(entries, AGENT, ('agent-dev',), 'root') == [
            'default:group::rwx'
        ]

    def test_with_setgid_the_new_file_carries_the_directory_group(self):
        """With the setgid bit the group of a new file is PINNED to the
        directory's own group — so a directory the agent is not in hands it
        nothing."""
        entries = parse_getfacl('default:group::rwx\ndefault:mask::rwx\n')
        assert acl.default_write_grants(
            entries, AGENT, ('agent-dev',), 'root', setgid=True
        ) == []

    def test_the_setgid_bit_is_read_from_the_directory_mode(self):
        """`write_reason` weighs the default entries of a DIRECTORY, and the
        setgid bit is part of that directory's mode."""
        entries = parse_getfacl('default:group::rwx\ndefault:mask::rwx\n')
        pinned = acl.PathFacts(
            path='/shared/mise', uid=0, gid=0, mode=0o42755, group_name='root', entries=entries
        )
        assert acl.write_reason(pinned, AGENT, 2001, ('agent-dev',)) is None
        unpinned = acl.PathFacts(
            path='/shared/mise', uid=0, gid=0, mode=0o40755, group_name='root', entries=entries
        )
        reason = acl.write_reason(unpinned, AGENT, 2001, ('agent-dev',))
        assert reason is not None and 'default:group::rwx' in reason, reason

    def test_the_owner_of_the_new_file_is_the_host_and_never_the_agent(self):
        """`default:user::rwx` is the creator's entry — the agent creates nothing."""
        entries = parse_getfacl('default:user::rwx\ndefault:mask::rwx\n')
        assert acl.default_write_grants(entries, AGENT, ()) == []


class TestHomeReadGrant:
    """A read grant is the EFFECTIVE permission, not the written one.

    The mask caps the group class — the owning group's entry included — so an
    entry the mask reduces to `---` grants nothing, and reporting it as a
    grant fails a boundary the kernel already holds.
    """

    def test_the_masked_owning_group_entry_is_not_a_read_grant(self):
        entries = parse_getfacl('default:group::r--\t#effective:---\ndefault:mask::---\n')
        assert acl.home_read_grant(entries, AGENT, ('devs',), 'devs') == []

    def test_the_owning_group_entry_reaches_the_agent_when_the_mask_leaves_read(self):
        entries = parse_getfacl('default:group::r--\ndefault:mask::r--\n')
        assert acl.home_read_grant(entries, AGENT, ('devs',), 'devs') == ['default:group::r--']

    def test_other_is_never_masked(self):
        """The mask does not cap `other`, so a read through it is real."""
        entries = parse_getfacl('default:other::r--\ndefault:mask::---\n')
        assert acl.home_read_grant(entries, AGENT, ()) == ['default:other::r--']


class TestUngrantedLinks:
    """A directory link that LEAVES the granted trees reaches a tree the agent
    was never granted — and cannot traverse either, because no grant of ours
    reaches the target.
    """

    def _link(self, path, target, mode=0o40755):
        return acl.PathFacts(
            path=path, uid=0, gid=0, mode=mode, group_name='root', entries=(), target=target
        )

    def test_a_link_to_a_directory_outside_the_granted_trees_is_named(self):
        facts = [self._link('/shared/mise/bin/current', '/srv/toolchains/current')]
        links = acl.ungranted_directory_links(facts, ['/shared/mise'])
        assert [(link.path, link.target) for link in links] == [
            ('/shared/mise/bin/current', '/srv/toolchains/current')
        ]

    def test_a_link_to_a_directory_inside_the_granted_trees_is_not_named(self):
        """The recursive grant reaches the target itself."""
        facts = [self._link('/shared/mise/bin/current', '/shared/mise/versions/1')]
        assert acl.ungranted_directory_links(facts, ['/shared/mise']) == []

    def test_a_link_to_a_directory_that_holds_a_granted_tree_is_named(self):
        """The target is an ANCESTOR of a granted tree, so the link hands the
        agent that directory itself — and only the toolchain below it was
        approved.

        The traverse grant we add on the way down says nothing about the
        ancestors' own contents: a world-readable `/opt` would let the agent
        read unrelated entries through the link. A path to a toolchain is not a
        grant of the tree it is spelled in.
        """
        facts = [self._link('/shared/mise/bin/current', '/shared')]
        links = acl.ungranted_directory_links(facts, ['/shared/mise'])
        assert [(link.path, link.target) for link in links] == [
            ('/shared/mise/bin/current', '/shared')
        ]

    def test_a_link_to_a_file_is_not_named(self):
        """A single file is not a tree the agent has to walk into."""
        facts = [self._link('/shared/mise/bin/tool', '/usr/bin/tool', mode=0o100755)]
        assert acl.ungranted_directory_links(facts, ['/shared/mise']) == []

    def test_a_link_outside_the_granted_trees_is_not_named(self):
        """A link inside an EXTERNAL target is not a link of the granted tree."""
        facts = [self._link('/srv/toolchains/current', '/srv/other')]
        assert acl.ungranted_directory_links(facts, ['/shared/mise']) == []


class TestMaskPreservation:
    """Finding: `setfacl --modify` recalculates the mask, which can ESCALATE entries
    nobody asked about.

    Measured on one file: an unrelated `user:nobody:rwx` capped to `#effective:r--`
    by `mask::r--` became fully effective the moment a group entry was added.
    """

    def test_the_intermediate_grants_preserve_the_mask_too(self, tree):
        """The traverse grants are ACLs like any other.

        Without `preserve_mask` the playbook's `recalculate_mask` grows the mask
        to cover our `--x`, and a mask that grows hands an unrelated named entry
        the bits it used to cap — measured on a `mask::r--` directory with
        `user:another:rwx`, the other user became effectively `rwx`. The leaf
        grants asked the same question; the intermediates did not.
        """
        ctx = tree.context()
        # The directory is closed to the world: where the host's own permissions
        # open the way, there is no traverse grant of ours to preserve.
        covering = 'user::rwx\ngroup::r-x\nmask::r-x\nother::---\n'
        ctx.runner.responses = ((('getfacl',), Result(0, covering)),)
        grants = [g for g in declared_grants(ctx) if g.permissions == '--x']
        assert grants, 'the intermediate directories are granted'
        for grant in grants:
            assert grant.preserve_mask, f"mask already covers --x: {grant}"

    def test_an_existing_mask_that_covers_the_grant_is_preserved(self, tree):
        """Access AND default: they are separate masks, and each is asked separately."""
        ctx = tree.context(roots=(tree.wt,))
        covering = (
            'user::rwx\ngroup:agent-dev:rwx\nmask::rwx\nother::---\n'
            'default:user::rwx\ndefault:group:agent-dev:rwx\ndefault:mask::rwx\ndefault:other::---\n'
        )
        ctx.runner.responses = ((('getfacl',), Result(0, covering)),)
        grants = [g for g in declared_grants(ctx) if g.path == str(tree.wt)]
        assert len(grants) == 2, 'access + default'
        for grant in grants:
            assert grant.preserve_mask, f"mask already covers rwX: {grant}"

    def test_a_default_entry_with_no_default_mask_lets_it_be_created(self, tree):
        """The access mask says nothing about the DEFAULT mask: they are separate."""
        ctx = tree.context(roots=(tree.wt,))
        access_only = 'user::rwx\ngroup:agent-dev:rwx\nmask::rwx\nother::---\n'
        ctx.runner.responses = ((('getfacl',), Result(0, access_only)),)
        grants = [g for g in declared_grants(ctx) if g.path == str(tree.wt)]
        by_default = {g.default: g for g in grants}
        assert by_default[False].preserve_mask, 'the access mask covers it'
        assert not (by_default[True].preserve_mask), 'there is no DEFAULT mask yet'

    def test_a_mask_that_does_not_cover_the_grant_lets_it_grow(self, tree):
        """`--no-mask` there would CAP our own entry — measured:
        `user:agent:rw- #effective:r--` under `mask::r--`.

        Growth is allowed when it widens nobody else: here the mask caps only our own
        entry, so there is nothing of a third party's to protect.
        """
        ctx = tree.context(roots=(tree.wt,))
        narrow = 'user::rwx\ngroup:agent-dev:rwx\nmask::r--\nother::---\n'
        ctx.runner.responses = ((('getfacl',), Result(0, narrow)),)
        grants = [g for g in declared_grants(ctx) if g.path == str(tree.wt)]
        for grant in grants:
            assert not (grant.preserve_mask), f"mask is too narrow, must grow: {grant}"

    def test_a_growth_that_would_widen_the_OWNING_GROUP_is_refused(self, tree):
        """The gap a review found: `AclEntry.named` is false for `group::`, so the
        owning group was skipped and its effective rights could widen unnoticed.

        Verified on the kernel: `group::rwx #effective:r--` under `mask::r--` became
        fully effective `rwx` when an unrelated entry was added — exactly like a named
        entry, because the mask caps the whole group class.
        """
        ctx = tree.context(roots=(tree.wt,))
        owning_group = 'user::rw-\ngroup::rwx\t#effective:r--\nmask::r--\nother::r--\n'
        ctx.runner.responses = ((('getfacl',), Result(0, owning_group)),)
        with pytest.raises(AgentAccountError) as caught:
            declared_grants(ctx)
        message = str(caught.value)
        assert 'widen permissions nobody asked about' in message, message
        assert 'group::rwx' in message, message

    def test_a_growth_that_would_widen_the_DEFAULT_OWNING_GROUP_is_refused(self, tree):
        """The access case above has a DEFAULT twin, and it was missing.

        A default ACL is inherited by every file created later, so a widened
        `default:group::` is worse than a widened `group::` — it re-opens the rights on
        everything the developer writes from then on. Verified on the kernel:
        `default:group::rwx #effective:r--` under `default:mask::r--` became
        `#effective:rw-`, and a file created afterwards inherited `group::rwx`.

        `parse_getfacl` keeps the two faces apart by `entry.default`, so the check is
        asked per face; this pins that the default face is asked at all.
        """
        ctx = tree.context(roots=(tree.wt,))
        default_owning_group = (
            'user::rwx\ngroup::r--\nmask::r--\nother::---\n'
            'default:user::rw-\ndefault:group::rwx\t#effective:r--\n'
            'default:mask::r--\ndefault:other::r--\n'
        )
        ctx.runner.responses = ((('getfacl',), Result(0, default_owning_group)),)
        with pytest.raises(AgentAccountError) as caught:
            declared_grants(ctx)
        message = str(caught.value)
        assert 'widen permissions nobody asked about' in message, message
        assert 'default:group::rwx' in message, 'the DEFAULT face must be the one named'

    def test_a_default_named_entry_that_would_widen_is_refused_too(self, tree):
        """The default face covers NAMED entries as well; one test for the owning group
        is not evidence for the named ones, and both are inherited."""
        ctx = tree.context(roots=(tree.wt,))
        default_named = (
            'user::rwx\ngroup::r--\nmask::r--\nother::---\n'
            'default:user::rw-\ndefault:user:nobody:rwx\t#effective:r--\n'
            'default:group::r--\ndefault:mask::r--\ndefault:other::r--\n'
        )
        ctx.runner.responses = ((('getfacl',), Result(0, default_named)),)
        with pytest.raises(AgentAccountError) as caught:
            declared_grants(ctx)
        assert 'default:user:nobody' in str(caught.value), str(caught.value)

    def test_the_default_face_alone_does_not_refuse_a_clean_access_face(self, tree):
        """The faces are independent: a widening default entry must not be attributed
        to the access ACL, and a clean default face must not be excused by a dirty one."""
        ctx = tree.context(roots=(tree.wt,))
        clean_both = (
            'user::rwx\ngroup::r-x\nmask::r-x\nother::---\n'
            'default:user::rwx\ndefault:group::r-x\ndefault:mask::r-x\ndefault:other::---\n'
        )
        ctx.runner.responses = ((('getfacl',), Result(0, clean_both)),)
        declared_grants(ctx)  # must not raise

    def test_the_X_bit_is_resolved_before_the_union(self):
        """`X` is not a bit: it means execute-on-a-directory, read-on-a-file. Compared
        as the letter, `'x' in "rX"` is False and the execute bit vanishes from the
        calculation — the same shape of hole as the owning-group one.

        The bit is resolved BEFORE the mask is calculated, and where it shows is
        the mask that is KEPT: a grant of `rX` on a directory needs the execute
        bit, the mask does not carry it, and the mask has to be recalculated; on a
        plain file the grant needs read alone, the mask covers it, and the mask is
        left exactly as it is.
        """
        entries = parse_getfacl('user::rwx\ngroup::r--\t#effective:r--\nmask::r--\nother::---\n')
        assert not mask_covers_grant(entries, 'rX', is_dir=True), (
            'a DIRECTORY needs the execute bit, and the mask does not carry it'
        )
        assert mask_covers_grant(entries, 'rX', is_dir=False), (
            'a FILE needs read, which the mask already carries'
        )

    def test_the_X_bit_is_execute_on_a_file_that_is_already_executable(self):
        """`X` IS EXECUTE ON A REGULAR FILE THAT IS ALREADY EXECUTABLE.

        POSIX (`acl(5)`) says so, and `setfacl` does it: on an executable
        regular file, `X` is `x` and not `r`. So the mask that `setfacl`
        really produces carries that `x`. A calculation that resolved `X` to
        `r` for every regular file would be NARROWER than the kernel's mask.

        WHERE THE BIT SHOWS IS THE MASK THAT IS KEPT: on an executable file the
        grant needs the execute bit, the mask does not carry it, and the mask
        has to be recalculated; on a file that is not executable the grant needs
        read alone, the mask covers it, and the mask is left exactly as it is.
        """
        entries = parse_getfacl(
            'user::rwx\ngroup::r--\t#effective:r--\n'
            'mask::r--\nother::---\n'
        )
        assert not mask_covers_grant(entries, 'rX', is_dir=False, mode=0o755), (
            'an EXECUTABLE file gains execute, and the mask does not carry it'
        )
        assert mask_covers_grant(entries, 'rX', is_dir=False, mode=0o644), (
            'a file that is not executable needs read, which the mask already carries'
        )

    def test_the_X_bit_is_execute_on_a_file_that_is_executable_for_the_other(self):
        """`X` IS EXECUTE WHEN THE FILE CARRIES EXECUTE FOR SOME USER.

        POSIX (`acl(5)`) asks about SOME user, and not about the owner and
        the group in particular: a file that is executable for the OTHER
        and for nobody else carries execute for some user, and `setfacl`
        answers `x` for `X` on it. Measured on the kernel: a regular file
        with mode `001` gets `user:1000:--x` from `setfacl -m u:1000:X`.

        A calculation that asked about the owner's and the group's execute
        bit alone would answer `r` for such a file -- and the mask the
        kernel really produces carries that `x`.
        """
        entries = parse_getfacl(
            'user::rwx\ngroup::r--\t#effective:r--\n'
            'mask::r--\nother::---\n'
        )
        assert not mask_covers_grant(entries, 'rX', is_dir=False, mode=0o001), (
            'a file that is executable for the OTHER gains execute'
        )
        assert not mask_covers_grant(entries, 'rX', is_dir=False, mode=0o010), (
            'a file that is executable for the GROUP gains execute'
        )
        assert not mask_covers_grant(entries, 'rX', is_dir=False, mode=0o100), (
            'a file that is executable for the OWNER gains execute'
        )
        assert mask_covers_grant(entries, 'rX', is_dir=False, mode=0o000), (
            'a file that carries no execute at all needs read, which it already has'
        )

    def test_a_grant_that_would_widen_an_executable_file_is_refused(self):
        """THE SAME QUESTION, ASKED THE WAY THE PROVISIONING ASKS IT.

        The calculation is the policy, and the policy is asked through one
        door: a grant that would grow the mask over an unrelated entry is
        a refusal that names the entry -- and on an executable regular file
        the mask does grow, because `X` is execute there.
        """
        entries = parse_getfacl(
            'user::rwx\nuser:nobody:rwx\t#effective:r--\ngroup::rwx\t#effective:r--\n'
            'mask::r--\nother::---\n'
        )
        with pytest.raises(AgentAccountError) as caught:
            mask_covers_grant(
                entries,
                'rX',
                False,
                our_entities={'user': 'agent', 'group': 'agent-dev'},
                mode=0o755,
            )
        message = str(caught.value)
        assert 'widen permissions nobody asked about' in message, message
        assert 'nobody' in message, message

    def test_the_mask_is_recalculated_from_the_group_class_and_not_from_the_old_mask(self):
        """THE MASK `setfacl` PRODUCES IS THE UNION OF THE GROUP CLASS.

        It is NOT the old mask raised to cover the grant: the kernel recalculates
        it, and the old mask's bits do not go into the union. Measured on the
        kernel, one case per line:

        * `user::rw-, user:nobody:rw-, group::r--, mask::r--` plus `u:root:--x`
          gave `mask::rwx` -- the named entry's own bits are in the union, and the
          mask grows over them;
        * `user::rw-, user:nobody:r--, group::r--, mask::rwx` plus `u:root:--x`
          gave `mask::r-x` -- the old mask's `w` is NOT in the union, and the mask
          SHRINKS;
        * `user::rw-, group::rwx, mask::r--` plus `u:root:--x` gave `mask::rwx` --
          the OWNING GROUP puts its own bits into the union;
        * `user::rwx, group::---, mask::r--` plus `u:root:--x` gave `mask::--x` --
          the OWNER does not: `user::` is outside the mask and out of the union.
        """
        assert recalculated_mask(
            parse_getfacl('user::rw-\nuser:nobody:rw-\t#effective:r--\ngroup::r--\t#effective:r--\nmask::r--\nother::---\n'),
            '--x',
        ) == 'rwx', 'the named entry\'s own bits are in the union'
        assert recalculated_mask(
            parse_getfacl('user::rw-\nuser:nobody:r--\t#effective:r--\ngroup::r--\t#effective:r--\nmask::rwx\nother::---\n'),
            '--x',
        ) == 'r-x', 'the old mask is not part of the union, and the mask shrinks'
        assert recalculated_mask(
            parse_getfacl('user::rw-\ngroup::rwx\t#effective:r--\nmask::r--\nother::---\n'),
            '--x',
        ) == 'rwx', 'the owning group puts its own bits into the union'
        assert recalculated_mask(
            parse_getfacl('user::rwx\ngroup::---\t#effective:---\nmask::r--\nother::---\n'),
            '--x',
        ) == '--x', 'the owner is outside the mask and out of the union'

    def test_a_grant_that_would_reveal_a_hidden_bit_of_an_unrelated_entry_is_refused(self):
        """THE HIDDEN BITS OF A THIRD PARTY'S ENTRY ARE THE THIRD PARTY'S OWN.

        Measured on the kernel: `user::rwx, user:nobody:rw-, group::r--, mask::r--`
        plus `u:root:--x` gave `mask::rwx`, so `nobody` -- whose own entry says
        `rw-` and whose effective bits were `r--` -- GAINED the write the mask had
        been hiding. A calculation that took the old mask for granted would say
        `r-x` here and report nothing, and the third party would gain a write in
        silence. So it is a refusal, and it names the entry.
        """
        entries = parse_getfacl(
            'user::rwx\nuser:nobody:rw-\t#effective:r--\ngroup::r--\t#effective:r--\n'
            'mask::r--\nother::---\n'
        )
        assert unrelated_would_widen(entries, {'user': 'agent'}, '--x', is_dir=True), (
            'the write that the mask was hiding would become effective'
        )
        with pytest.raises(AgentAccountError) as caught:
            mask_covers_grant(
                entries,
                '--x',
                True,
                our_entities={'user': 'agent', 'group': 'agent-dev'},
            )
        message = str(caught.value)
        assert 'widen permissions nobody asked about' in message, message
        assert 'nobody' in message, message

    def test_the_owner_and_other_are_not_reported_because_the_mask_cannot_cap_them(self, tree):
        """`user::` and `other::` sit outside the mask — verified on the kernel:
        `user::rwx` under `mask::r--` stays `rwx`, and so does `other::rwx`. Reporting
        them would refuse provisioning for an expansion that cannot happen."""
        ctx = tree.context(roots=(tree.wt,))
        outside = 'user::rwx\ngroup::r--\nmask::r--\nother::rwx\n'
        ctx.runner.responses = ((('getfacl',), Result(0, outside)),)
        # Must NOT raise: nothing here can widen.
        declared_grants(ctx)

    def test_a_growth_that_would_widen_an_unrelated_entry_is_refused(self, tree):
        """Measured: `user:nobody:rwx #effective:r--` under `mask::r--` became fully
        effective when the mask grew for our grant. Randomising somebody's ACL is not
        provisioning, so it is a refusal that names the entry."""
        ctx = tree.context(roots=(tree.wt,))
        colliding = (
            'user::rwx\nuser:nobody:rwx\t#effective:r--\ngroup:agent-dev:rwx\n'
            'mask::r--\nother::---\n'
        )
        ctx.runner.responses = ((('getfacl',), Result(0, colliding)),)
        with pytest.raises(AgentAccountError) as caught:
            declared_grants(ctx)
        message = str(caught.value)
        assert 'widen permissions nobody asked about' in message, message
        assert 'nobody' in message, message

    def test_the_widening_check_asks_one_acl_face_at_a_time(self):
        """The access and default masks are two ceilings over two namespaces.

        The widening question must be asked per face: an access entry that would
        widen under an ACCESS mask must not be weighed against a DEFAULT mask (and
        the other way round), or a clean default face would refuse on an entry that
        is nobody's business. The face is the `default` flag of the entry.
        """
        entries = parse_getfacl(
            'user::rwx\n'
            'user:nobody:rwx\t#effective:r--\n'
            'group:agent:rwx\n'
            'mask::r--\n'
            'other::---\n'
            'default:user::rw-\n'
            'default:group:agent:rw-\n'
            'default:mask::r-x\n'
            'default:other::---\n'
        )
        # The DEFAULT face is clean: nothing in it would widen, so no refusal.
        # `group:agent` is OURS -- our group is named agent -- and a group
        # entry is exempt only when it names our GROUP.
        assert unrelated_would_widen(entries, {'group': 'agent'}, 'rwX', is_dir=True, default=True) == []
        # The ACCESS face is the dirty one, and it is the face being asked about.
        assert unrelated_would_widen(entries, {'group': 'agent'}, 'rwX', is_dir=True, default=False), (
            'the widening IS real for the access face and must be reported there'
        )

    def test_a_user_entry_that_carries_the_name_of_our_group_is_not_ours(self):
        """A NAMED USER AND A NAMED GROUP ARE TWO NAMESPACES.

        Our group is named `agent-dev`, and somebody else's ACCOUNT is named
        `agent-dev` too. The entry `user:agent-dev:` is not our group -- it
        is a third party's user -- and widening the mask over it hands that
        third party a bit nobody asked for. So it is reported.
        """
        entries = parse_getfacl(
            'user::rwx\n'
            'user:agent-dev:rwx\t#effective:r--\n'
            'group::r-x\n'
            'mask::r--\n'
            'other::---\n'
        )
        widened = unrelated_would_widen(entries, {'group': 'agent-dev'}, 'rwX', is_dir=True)
        assert widened, 'the third party\'s own entry was not reported'
        assert any('agent-dev' in report for report in widened), widened

    def test_a_group_entry_that_carries_the_name_of_our_user_is_not_ours(self):
        """THE OTHER WAY ROUND IS THE SAME.

        Our user is named `agent`, and somebody else's GROUP is named
        `agent`. The entry `group:agent:` is not our user -- it is a third
        party's group -- and widening the mask over it is a widening of a
        third party's rights.
        """
        entries = parse_getfacl(
            'user::rwx\n'
            'group:agent:rwx\t#effective:r--\n'
            'group::r-x\n'
            'mask::r--\n'
            'other::---\n'
        )
        widened = unrelated_would_widen(entries, {'user': 'agent'}, 'rwX', is_dir=True)
        assert widened, 'the third party\'s own entry was not reported'
        assert any('group:agent' in report for report in widened), widened

    def test_our_own_entry_in_its_own_namespace_is_not_reported(self):
        """OUR OWN ENTRIES ARE STILL OURS.

        The exemption is type-aware, not absent: the entry that names our
        user is ours when it is a USER entry, and the entry that names our
        group is ours when it is a GROUP entry.
        """
        entries = parse_getfacl(
            'user::rwx\n'
            'user:agent:rwx\t#effective:r--\n'
            'group:agent-dev:rwx\t#effective:r--\n'
            'group::r-x\n'
            'mask::r--\n'
            'other::---\n'
        )
        widened = unrelated_would_widen(
            entries, {'user': 'agent', 'group': 'agent-dev'}, 'rwX', is_dir=True
        )
        assert not any('agent' in report for report in widened), widened

    def test_no_mask_at_all_lets_it_be_created(self, tree):
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\ngroup::r-x\nother::r-x\n')),)
        grants = [g for g in declared_grants(ctx) if g.path == str(tree.wt)]
        for grant in grants:
            assert not (grant.preserve_mask)

    def test_mask_covers_asks_the_bitwise_question(self):
        entries = parse_getfacl('mask::r-x\n')
        assert mask_covers(entries, 'rX', is_dir=True)
        assert not (mask_covers(entries, 'rwX', is_dir=True)), 'no w in the mask'
        assert not (mask_covers(parse_getfacl('user::rwx\n'), 'rX', is_dir=True)), 'no mask line'


class TestToolchainTraverse:
    """A grant on the LEAF is unreachable through an ancestor that cannot be
    traversed.

    Found on the first live run on this host: `/home/max/.local` is 0700 with no
    ACL, so `agent` could not traverse into `.local/bin` however richly that
    directory was granted. `check`'s ACL half said PASS while the kernel refused —
    which is exactly what the behavioural probes exist to catch.

    The toolchains now live under the host-managed SHARED ROOT, outside the
    developer's home, so the ancestor that has to be traversable is the shared
    root (and the directory between it and a resource), not a directory in the
    home.
    """

    def test_every_intermediate_directory_gets_a_traverse_grant(self, tree):
        """Where the host's own permissions do NOT open the way, the agent needs
        our `--x` to reach the toolchain at all.

        The shared root is on the way to every toolchain, and `Android` is on
        the way to the SDK inside it. Both are closed to the agent here — a
        shared root the operator kept private is the case this rule is about.
        """
        tree.shared.chmod(0o700)
        tree.shared.joinpath('Android').chmod(0o700)
        ctx = tree.context()
        grants = declared_grants(ctx)
        for intermediate in (tree.shared, tree.shared / 'Android'):
            entries = [g for g in grants if g.path == str(intermediate)]
            assert len(entries) == 1, f'{intermediate} needs its own entry'
            assert entries[0].permissions == '--x', 'traverse, never a listing'
            assert not (entries[0].recursive), 'one entry, not a tree'

    def test_no_traverse_grant_where_the_host_already_opens_the_way(self, tree):
        """Where the host's own permissions open the way, an entry of ours would be
        a SECOND and persistent way in.

        The `execute` bit on a directory resolves any name under it, so a
        `--x` of ours on a `/opt` that is already 0755 keeps the agent walking
        that directory long after the operator closed it again — which is the
        very thing the operator did. So the entry of ours is taken back there
        instead of written.
        """
        tree.shared.chmod(0o755)
        ctx = tree.context()
        grants = declared_grants(ctx)
        entries = [g for g in grants if g.path == str(tree.shared)]
        assert entries, 'the entry of ours is taken back'
        for grant in entries:
            assert grant.state == 'absent', f'the entry is removed, not written: {grant}'
            assert grant.permissions is None, 'a removal carries no permissions'

    def test_our_own_entry_does_not_count_as_the_host_opening_the_way(self, tree):
        """The entry this tool writes is not the host's own permission.

        An earlier version left a `--x` of ours on the shared root; the host
        has since closed the directory. Counting our own entry as the host
        opening the way would take that entry back and leave the agent unable
        to reach the toolchain — so the entry of ours is ignored when the
        question is asked.
        """
        tree.shared.chmod(0o700)
        ctx = tree.context()
        # The ONLY way in is the entry of ours: the world has nothing, the group
        # has nothing, and the agent is not the owner.
        ours = 'user::rwx\ngroup::---\nmask::r-x\nother::---\nuser:agent:--x\n'
        ctx.runner.responses = ((('getfacl',), Result(0, ours)),)
        grants = [g for g in declared_grants(ctx) if g.path == str(tree.shared)]
        assert grants, 'the way is closed for the agent, so the grant is written'
        assert grants[0].permissions == '--x', grants[0]

    def test_the_home_itself_is_not_listed_as_a_parent(self, tree):
        """The home is not on the way to anything any more: the toolchains live
        under the shared root, which is outside it."""
        ctx = tree.context()
        parents = ctx.cfg.toolchain_parents
        assert tree.home not in parents, parents
        assert tree.shared in parents, parents
        assert tree.shared / 'Android' in parents, parents
        assert tree.shared / 'Android' / 'Sdk' not in parents, 'the leaf is not its own parent'

    def test_the_home_is_never_an_intermediate(self, tree):
        """The developer's home carries no grant at all, so it cannot be on the
        way to anything — not even as a directory to traverse.

        The toolchains live under the shared root now, so nothing should ever
        put the home (or a directory that used to hold a toolchain) on the list
        of intermediates: every one of them is granted `--x`, and a `--x` on the
        home is exactly the broad access issue #9 removes.
        """
        ctx = tree.context()
        parents = ctx.cfg.toolchain_parents
        assert tree.home not in parents, parents
        assert tree.home / '.local' not in parents, parents
        assert tree.shared in parents, parents
        assert tree.shared / 'mise' not in parents, 'the leaf is not its own parent'

    def test_a_symlinked_toolchain_is_granted_on_its_target(self, tree):
        """A POSIX ACL belongs to an inode, and a symlink has none of its own.

        `setfacl --physical` on a symlink fails with ELOOP — measured — and the
        kernel opens the TARGET, so the grant has to land there. The toolchain
        the agent reaches through the link is the one that was granted.
        """
        real = tree.tmp / 'real-mise'
        (real / 'bin').mkdir(parents=True)
        link = tree.tmp / 'linked-mise'
        link.symlink_to(real)
        ctx = tree.context(sdk_dir_spec=None, toolchain_specs=(str(link),))
        grants = declared_grants(ctx)
        paths = [g.path for g in grants]
        assert str(real) in paths, 'the grant lands on the target'
        assert str(link) not in paths, 'a symlink holds no ACL of its own'
        leaf = [g for g in grants if g.path == str(real)]
        assert leaf[0].permissions == 'rX', 'the toolchain itself is granted'
        assert link not in ctx.cfg.toolchain_parents, 'a symlink is not a traversable directory'

    def test_an_intermediate_is_snapshotted_before_it_is_written(self, tree, capsys):
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\nother::---\n')),)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        saved = State.from_json(store.path.read_text())
        assert str(tree.shared / 'Android') in saved.targets, saved.targets
        assert saved.targets[str(tree.shared / 'Android')].kind == 'node'

    def test_check_asks_for_the_intermediate_traverse(self, tree, capsys):
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\nother::---\n')),)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert f"{tree.shared}/Android: no 'user:agent:--x'" in out, out


class TestTheGrantedPath:
    """The grant is applied BY PATHNAME, so what the path is matters."""

    def test_a_symlink_at_the_granted_path_is_refused_and_not_followed(self, tmp_path):
        """`setfacl --physical` refuses a symlink instead of following it, so a
        directory swapped for one after the plan was resolved gets no grant at
        all. Measured here, because the whole boundary rests on it.

        The refusal is a PROPERTY OF THE PLATFORM's `setfacl`, not of this code:
        acl 2.4 refuses the symlink, the build in the CI image follows it and
        exits 0. Where the platform follows it there is nothing to assert here,
        so the case is skipped rather than made to fail — the code that refuses
        a swapped path is `policy.py`, and the second case below measures the
        part that is portable.
        """
        if shutil.which('setfacl') is None:
            pytest.skip('setfacl is not installed')
        plain = tmp_path / 'plain'
        plain.mkdir()
        if run_command(['setfacl', '-m', f'u:{os.getuid()}:r-x', str(plain)], check=False).returncode:
            pytest.skip('this filesystem does not carry ACLs')
        target = tmp_path / 'target'
        target.mkdir()
        link = tmp_path / 'link'
        link.symlink_to(target)
        done = run_command(['setfacl', '--physical', '-m', f'u:{os.getuid()}:r-x', str(link)], check=False)
        if done.returncode == 0:
            pytest.skip('this setfacl follows a symlink even with --physical, so the refusal is not observable here')
        granted = run_command(['getfacl', '-n', '-p', str(target)], check=False).stdout
        assert f'user:{os.getuid()}' not in granted, granted

    def test_an_intermediate_symlink_is_followed_and_the_grant_lands_on_its_target(self, tmp_path):
        """`--physical` protects the LAST component only: the components above it
        are resolved by the kernel, so a symlink there is followed and the
        grant lands on the target. Measured here, because the resolver refuses
        a path whose ancestor somebody else can swap for exactly this reason.
        """
        if shutil.which('setfacl') is None:
            pytest.skip('setfacl is not installed')
        probe = tmp_path / 'probe'
        probe.mkdir()
        if run_command(['setfacl', '-m', f'u:{os.getuid()}:r-x', str(probe)], check=False).returncode:
            pytest.skip('this filesystem does not carry ACLs')
        holder = tmp_path / 'holder'
        (holder / 'sdk').mkdir(parents=True)
        named = holder / 'sdk' / 'leaf'
        named.mkdir()
        elsewhere = tmp_path / 'elsewhere'
        (elsewhere / 'leaf').mkdir(parents=True)
        # The swap: the intermediate component becomes a symlink after the plan
        # was resolved, and before the grant is written.
        (holder / 'sdk').rename(holder / 'sdk.real')
        (holder / 'sdk').symlink_to(elsewhere)
        done = run_command(
                   ['setfacl', '--physical', '-R', '-m', f'u:{os.getuid()}:r-x', str(holder / 'sdk' / 'leaf')],
                   check=False,
               )
        assert done.returncode == 0, done.stdout
        landed = run_command(['getfacl', '-n', '-p', str(elsewhere / 'leaf')], check=False).stdout
        assert f'user:{os.getuid()}' in landed, landed
        missed = run_command(['getfacl', '-n', '-p', str(holder / 'sdk.real' / 'leaf')], check=False).stdout
        assert f'user:{os.getuid()}:r-x' not in missed, missed


class TestRevokedGrants:
    """A grant the configuration no longer declares is taken back.

    The toolchain an operator drops must not keep the agent's entry: the entry
    IS the way the agent reaches the resource, so a resource nobody authorizes
    any more is still reachable — the agent keeps capabilities the
    configuration no longer declares.
    """

    def _grant(self, **overrides):
        grant = AclGrant(
            path="/opt/agent-toolchains/mise",
            entity=AGENT,
            etype="user",
            permissions="rX",
            recursive=True,
            default=False,
            state="present",
        )
        return replace(grant, **overrides)

    def test_a_grant_that_is_still_declared_is_kept(self):
        grant = self._grant()
        assert revoked_grants([grant], [grant]) == ()

    def test_a_grant_that_is_no_longer_declared_is_removed(self):
        revoked = revoked_grants([self._grant()], [])
        assert len(revoked) == 1
        assert revoked[0].state == "absent"
        assert revoked[0].path == "/opt/agent-toolchains/mise"
        assert revoked[0].entity == AGENT
        assert revoked[0].recursive is True
        # The mask must not be recalculated by a removal: that would change what
        # the entries nobody asked about effectively allow.
        assert revoked[0].preserve_mask is True

    def test_the_permissions_are_not_part_of_the_identity(self):
        """An entry whose rights changed is still the same entry: the new grant
        overwrites it, and removing it first would revoke what is declared."""
        assert revoked_grants([self._grant(permissions="rX")], [self._grant(permissions="rwX")]) == ()

    def test_a_tree_entry_and_a_node_entry_are_different_entries(self):
        """One path can carry both, and each of them is removed on its own."""
        revoked = revoked_grants([self._grant(recursive=True)], [self._grant(recursive=False)])
        assert len(revoked) == 1
        assert revoked[0].recursive is True

    def test_a_default_entry_is_a_different_entry(self):
        revoked = revoked_grants([self._grant(default=True)], [self._grant(default=False)])
        assert len(revoked) == 1
        assert revoked[0].default is True

    def test_a_repair_entry_counts_as_current(self):
        """`state: absent` says the entry must NOT be there: the removal is
        already declared, so it is not a stale grant to remove."""
        assert revoked_grants([self._grant()], [self._grant(state="absent")]) == ()


class TestTheKernelRule:
    """The kernel's own decision about a path, in ONE place.

    The admission step asks it about the tool the agent has to run, and the
    device check asks it about the node the plan promises the agent. ONE
    implementation, because two copies of the kernel's rule would drift, and a
    drift here is a boundary that holds on one side of the tool and not on the
    other.

    AND THE RULE INCLUDES THE ACL. The mode's owner/group/other bits are only
    the WHOLE of it: a path that carries a POSIX ACL is decided by the ACL's
    entries — a NAMED entry for the user, a named entry for one of the groups,
    and the MASK that caps the group class. A rule that looked at the mode bits
    alone would refuse a path the operator granted the agent with
    `setfacl -m u:agent:rw ...` — and that is one of the two ways an operator
    makes a device usable.
    """

    def test_the_owner_bits_are_the_owner_ones(self, tmp_path):
        path = tmp_path / 'tool'
        path.write_text('#!/bin/sh\n')
        path.chmod(0o500)
        assert may_use(path, os.getuid(), frozenset(), READ)
        assert may_use(path, os.getuid(), frozenset(), EXEC)
        assert not may_use(path, os.getuid(), frozenset(), WRITE), 'write is not granted by 0500'

    def test_the_group_bits_are_the_groups_ones(self, tmp_path):
        path = tmp_path / 'tool'
        path.write_text('#!/bin/sh\n')
        path.chmod(0o010)
        gid = os.getgid()
        assert may_use(path, os.getuid() + 1, frozenset({gid}), EXEC)
        assert not may_use(path, os.getuid() + 1, frozenset({gid}), READ)
        assert not may_use(path, os.getuid() + 1, frozenset(), EXEC), 'the other bits are 0'

    def test_the_other_bits_are_for_everybody_else(self, tmp_path):
        path = tmp_path / 'tool'
        path.write_text('#!/bin/sh\n')
        path.chmod(0o001)
        assert may_use(path, os.getuid() + 1, frozenset(), EXEC)
        assert not may_use(path, os.getuid() + 1, frozenset(), READ)

    def test_a_symlink_is_followed(self, tmp_path):
        """The kernel follows links when it opens a path, so the rule reads the
        target — a symlinked interpreter is the interpreter it points at."""
        target = tmp_path / 'tool'
        target.write_text('#!/bin/sh\n')
        target.chmod(0o700)
        link = tmp_path / 'link'
        link.symlink_to(target)
        assert not may_use(link, os.getuid() + 1, frozenset(), EXEC)

    def test_a_path_that_cannot_be_looked_at_is_not_usable(self, tmp_path):
        assert not may_use(tmp_path / 'nope', os.getuid(), frozenset(), READ)

    def test_a_named_acl_entry_hands_the_agent_what_the_mode_does_not(self, tmp_path):
        """THE ACL IS PART OF THE RULE. A named entry for the agent is what
        makes a device usable for an account that is deliberately kept out of
        the device groups — and a rule that read only the mode bits would
        refuse exactly the grant the operator made."""
        path = tmp_path / 'node'
        path.write_text('x')
        path.chmod(0o600)
        other = os.getuid() + 1
        assert not may_use(path, other, frozenset(), READ), 'the mode alone gives the other bits nothing'
        run_command(['setfacl', '-m', f'u:{other}:rw', str(path)], check=True)
        assert may_use(path, other, frozenset(), READ)
        assert may_use(path, other, frozenset(), WRITE)

    def test_the_mask_caps_a_named_entry(self, tmp_path):
        """The mask caps the group class, and the kernel applies the CAPPED
        permissions: an entry that says rwx under a mask that says r-x grants
        r-x."""
        path = tmp_path / 'node'
        path.write_text('x')
        path.chmod(0o600)
        other = os.getuid() + 1
        run_command(['setfacl', '-m', f'u:{other}:rwx', '-m', 'm::r-x', str(path)], check=True)
        assert may_use(path, other, frozenset(), READ)
        assert may_use(path, other, frozenset(), EXEC)
        assert not may_use(path, other, frozenset(), WRITE), 'the mask takes the write away'

    def test_the_owners_entry_is_not_capped_by_the_mask(self, tmp_path):
        """The mask caps the GROUP class — the owner's own entry is not part of
        it, so the owner keeps what the ACL says."""
        path = tmp_path / 'node'
        path.write_text('x')
        path.chmod(0o600)
        run_command(['setfacl', '-m', 'm::r-x', str(path)], check=True)
        assert may_use(path, os.getuid(), frozenset(), READ)
        assert may_use(path, os.getuid(), frozenset(), WRITE), 'the mask does not cap the owner'
        assert not may_use(path, os.getuid(), frozenset(), EXEC), "the owner's own entry says rw-"

    def test_a_named_group_entry_hands_the_group_what_the_mode_does_not(self, tmp_path):
        path = tmp_path / 'node'
        path.write_text('x')
        path.chmod(0o600)
        gid = os.getgid()
        run_command(['setfacl', '-m', f'g:{gid}:rw', str(path)], check=True)
        other = os.getuid() + 1
        assert may_use(path, other, frozenset({gid}), READ)
        assert may_use(path, other, frozenset({gid}), WRITE)
        assert not may_use(path, other, frozenset(), READ), 'without the group the other bits are 0'


#: THE OPERATOR'S WAY OUT: an ACL entry for the agent user on that one node.
#: The rule has to see it, or the launch refuses a device the kernel would let
#: the agent open.
_AN_ACL_ENTRY_FOR_THE_AGENT = (
    AclEntry("user", "", "rw-"),
    AclEntry("user", system_user_name(2001), "rw-"),
    AclEntry("group", "", "---"),
    AclEntry("mask", "", "rw-"),
    AclEntry("other", "", "---"),
)

#: A path under /dev that is an ordinary file. `--dev-bind` binds what the
#: path RESOLVES to, so such a path would put that file in the namespace.
_A_PLAIN_FILE = ObjectFacts(os.stat_result((0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0)), ())


class TestTheDeviceRule:
    """A device the plan names is a capability the agent has to HAVE.

    `--dev-bind` makes a node visible inside the namespace and grants nothing:
    measured on this host, the same process got the same answers inside and
    outside, so the access decision is the HOST's, applied to the agent's real
    uid and groups — the mode's bits AND the POSIX ACL entries. A device the
    agent may not open stays unopenable, and a plan that names one promises a
    capability the agent does not have.

    AND THE CAPABILITY MEANS READ/WRITE: a node the agent may only read is a
    node it cannot use the way a device is used — `/dev/kvm` opened read-only
    is not a hypervisor.
    """

    def _reader(self, monkeypatch, facts):
        monkeypatch.setattr(acl, 'AclReader', lambda *args, **kwargs: FakeDeviceReader(facts))

    @pytest.mark.parametrize(
        ("facts", "groups", "expected"),
        (
            pytest.param(device_facts(0o666), frozenset({2001}), (), id="the_agent_may_open_it"),
            pytest.param(
                device_facts(0o444), frozenset({2001}), ("may not open", "read/write"),
                id="it_may_only_be_read",
            ),
            pytest.param(
                device_facts(0o660), frozenset({2001}), ("may not open", "0660"),
                id="it_may_not_be_opened",
            ),
            pytest.param(
                device_facts(0o660, gid=36), frozenset({2001, 36}), (),
                id="the_group_may_open_it",
            ),
            pytest.param(
                device_facts(0o660, entries=_AN_ACL_ENTRY_FOR_THE_AGENT), frozenset({2001}), (),
                id="an_acl_entry_hands_the_agent_the_device",
            ),
            pytest.param(
                FileNotFoundError(), frozenset({2001}), ("no such device",),
                id="this_host_does_not_have_it",
            ),
            pytest.param(
                _A_PLAIN_FILE, frozenset({2001}), ("not a device node",),
                id="the_path_is_not_a_device",
            ),
            pytest.param(
                PermissionError(errno.EACCES, "Permission denied"), frozenset({2001}),
                ("cannot be looked at",), id="it_cannot_be_looked_at",
            ),
        ),
    )
    def test_the_device_rule(self, monkeypatch, facts, groups, expected):
        """One contract: the device the plan names is a capability the agent HAS.

        The group bits are the group's — and the agent is deliberately kept out
        of the privileged device groups, so the group case is the one that does
        not happen for the agent, and the reason the check asks the kernel.
        """
        self._reader(monkeypatch, facts)
        problem = device_problem(Path("/dev/kvm"), 2001, groups)
        if not expected:
            assert problem == "", problem
        else:
            for fragment in expected:
                assert fragment in problem, problem
