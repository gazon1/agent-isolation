"""What `apply` declares as an ACL, and how the mask is computed."""

import os
import shutil
import subprocess

import pytest

from agent_isolation.accounts import parse_sudo_rules
from agent_isolation.acl import (
    bits_cover,
    dump_paths,
    getfacl_unescape,
    mask_covers,
    parse_getfacl,
    unrelated_would_widen,
)
from agent_isolation.check import Report
from agent_isolation.errors import AgentAccountError
from agent_isolation.runner import Result
from agent_isolation.state import State, StateStore
from support.builders import SEAM, build_checker, build_provisioner, declared_grants, make_context


class TestAclGrant:
    """`acl_grants` is the one answer to "what does apply write"."""

    def test_the_home_is_granted_traversal_and_never_a_read(self, tree):
        ctx = tree.context()
        grants = [g for g in declared_grants(ctx) if g['path'] == str(tree.home)]
        assert len(grants) == 1, 'the home is granted exactly one entry'
        assert grants[0]['permissions'] == '--x'
        assert not (grants[0]['recursive']), 'a read-style recursive grant on the home is the whole cost'
        assert not (grants[0]['default'])

    def test_the_toolchain_and_sdk_carry_a_default_entry_too(self, tree):
        ctx = tree.context()
        grants = declared_grants(ctx)
        for directory in (tree.home / 'Android/Sdk', tree.home / '.local/share/mise', tree.home / '.local/bin'):
            for grant in grants:
                if grant['path'] != str(directory):
                    continue
                assert grant['permissions'] == 'rX'
                assert grant['recursive']
            defaults = [g for g in grants if g['path'] == str(directory) and g['default']]
            assert len(defaults) == 1, f'{directory} needs a default entry for what it writes next'

    def test_an_absent_toolchain_directory_is_skipped_not_granted(self, tree):

        shutil.rmtree(tree.home / '.local' / 'bin')
        ctx = tree.context()
        grants = declared_grants(ctx)
        assert str(tree.home / '.local/bin') not in [g['path'] for g in grants], [g['path'] for g in grants]

    def test_the_worktrees_and_their_common_git_dir_are_both_granted(self, tree):
        ctx = tree.context(roots=(tree.wt,))
        grants = declared_grants(ctx)
        paths = {g['path'] for g in grants if g['entity'] == SEAM}
        # A writable worktree over a read-only object store is a worktree the agent
        # cannot commit in.
        assert str(tree.wt) in paths, paths
        assert str(tree.common) in paths, paths

    def test_access_and_default_are_separate_entries(self, tree):
        """One task cannot express both: measured, `recursive` + `default` together
        writes the default entry to directories only."""
        ctx = tree.context(roots=(tree.wt,))
        grants = [g for g in declared_grants(ctx) if g['path'] == str(tree.wt)]
        assert [g['default'] for g in grants] == [False, True]
        for grant in grants:
            assert grant['recursive']


class TestAclParsing:
    def test_a_named_entry_is_parsed(self):
        entries = parse_getfacl('# file: /x\nuser::rwx\ngroup:agent-dev:r-x\nmask::r-x\nother::---\n')
        assert len(entries) == 4
        named = [e for e in entries if e.named]
        assert len(named) == 1
        assert (named[0].tag, named[0].qualifier, named[0].perms) == ('group', SEAM, 'r-x')

    def test_acl_grants_fail_closed_on_getfacl_error(self, tmp_path):
        tmp = tmp_path
        home = tmp / 'home'
        (home / 'Android/Sdk').mkdir(parents=True)
        ctx = make_context(dev_home=home, agent_home=str(tmp / 'agent'), sdk_dir_rel='Android/Sdk', toolchain_rels=(), roots=())
        ctx.runner.responses = ((('getfacl',), Result(1, '', 'permission denied')),)
        with pytest.raises(AgentAccountError) as caught:
            declared_grants(ctx)
        assert 'cannot read ACLs' in str(caught.value), str(caught.value)

    def test_acl_grants_fail_closed_on_unexpected_output(self, tmp_path):
        tmp = tmp_path
        home = tmp / 'home'
        (home / 'Android/Sdk').mkdir(parents=True)
        ctx = make_context(dev_home=home, agent_home=str(tmp / 'agent'), sdk_dir_rel='Android/Sdk', toolchain_rels=(), roots=())
        ctx.runner.responses = ((('getfacl',), Result(0, 'garbage', '')),)
        with pytest.raises(AgentAccountError) as caught:
            declared_grants(ctx)
        assert 'unexpected output' in str(caught.value), str(caught.value)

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


class TestMaskPreservation:
    """Finding: `setfacl --modify` recalculates the mask, which can ESCALATE entries
    nobody asked about.

    Measured on one file: an unrelated `user:nobody:rwx` capped to `#effective:r--`
    by `mask::r--` became fully effective the moment a group entry was added.
    """

    def test_an_existing_mask_that_covers_the_grant_is_preserved(self, tree):
        """Access AND default: they are separate masks, and each is asked separately."""
        ctx = tree.context(roots=(tree.wt,))
        covering = (
            'user::rwx\ngroup:agent-dev:rwx\nmask::rwx\nother::---\n'
            'default:user::rwx\ndefault:group:agent-dev:rwx\ndefault:mask::rwx\ndefault:other::---\n'
        )
        ctx.runner.responses = ((('getfacl',), Result(0, covering)),)
        grants = [g for g in declared_grants(ctx) if g['path'] == str(tree.wt)]
        assert len(grants) == 2, 'access + default'
        for grant in grants:
            assert grant.get('preserve_mask'), f"mask already covers rwX: {grant}"

    def test_a_default_entry_with_no_default_mask_lets_it_be_created(self, tree):
        """The access mask says nothing about the DEFAULT mask: they are separate."""
        ctx = tree.context(roots=(tree.wt,))
        access_only = 'user::rwx\ngroup:agent-dev:rwx\nmask::rwx\nother::---\n'
        ctx.runner.responses = ((('getfacl',), Result(0, access_only)),)
        grants = [g for g in declared_grants(ctx) if g['path'] == str(tree.wt)]
        by_default = {g['default']: g for g in grants}
        assert by_default[False].get('preserve_mask'), 'the access mask covers it'
        assert not (by_default[True].get('preserve_mask')), 'there is no DEFAULT mask yet'

    def test_a_mask_that_does_not_cover_the_grant_lets_it_grow(self, tree):
        """`--no-mask` there would CAP our own entry — measured:
        `user:agent:rw- #effective:r--` under `mask::r--`.

        Growth is allowed when it widens nobody else: here the mask caps only our own
        entry, so there is nothing of a third party's to protect.
        """
        ctx = tree.context(roots=(tree.wt,))
        narrow = 'user::rwx\ngroup:agent-dev:rwx\nmask::r--\nother::---\n'
        ctx.runner.responses = ((('getfacl',), Result(0, narrow)),)
        grants = [g for g in declared_grants(ctx) if g['path'] == str(tree.wt)]
        for grant in grants:
            assert not (grant.get('preserve_mask')), f"mask is too narrow, must grow: {grant}"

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
        calculation — the same shape of hole as the owning-group one."""
        entries = parse_getfacl('user::rwx\ngroup::rwx\t#effective:r--\nmask::r--\nother::---\n')
        assert unrelated_would_widen(entries, ('agent',), 'rX', is_dir=True), 'a DIRECTORY gains execute, so the owning group widens'
        assert unrelated_would_widen(entries, ('agent',), 'rX', is_dir=False) == [], 'a FILE needs read, which it already has'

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

    def test_no_mask_at_all_lets_it_be_created(self, tree):
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\ngroup::r-x\nother::r-x\n')),)
        grants = [g for g in declared_grants(ctx) if g['path'] == str(tree.wt)]
        for grant in grants:
            assert not (grant.get('preserve_mask'))

    def test_mask_covers_asks_the_bitwise_question(self):
        entries = parse_getfacl('mask::r-x\n')
        assert mask_covers(entries, 'rX', is_dir=True)
        assert not (mask_covers(entries, 'rwX', is_dir=True)), 'no w in the mask'
        assert not (mask_covers(parse_getfacl('user::rwx\n'), 'rX', is_dir=True)), 'no mask line'


class TestToolchainTraverse:
    """A grant on the LEAF is unreachable through a 0700 ancestor.

    Found on the first live run on this host: `/home/max/.local` is 0700 with no
    ACL, so `agent` could not traverse into `.local/bin` however richly that
    directory was granted. `check`'s ACL half said PASS while the kernel refused —
    which is exactly what the behavioural probes exist to catch.
    """

    def test_every_intermediate_directory_gets_a_traverse_grant(self, tree):
        ctx = tree.context()
        grants = declared_grants(ctx)
        # `$HOME` is granted separately; the intermediate is `.local`.
        intermediate = [g for g in grants if g['path'] == str(tree.home / '.local')]
        assert len(intermediate) == 1, 'the 0700 parent needs its own entry'
        assert intermediate[0]['permissions'] == '--x', 'traverse, never a listing'
        assert not (intermediate[0]['recursive']), 'one entry, not a tree'

    def test_the_home_itself_is_not_listed_as_a_parent(self, tree):
        ctx = tree.context()
        parents = ctx.cfg.toolchain_parents
        assert tree.home not in parents, parents
        assert tree.home / '.local' in parents, parents
        assert tree.home / '.local' / 'bin' not in parents, 'the leaf is not its own parent'

    def test_an_intermediate_is_snapshotted_before_it_is_written(self, tree, quiet):
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\nother::---\n')),)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        saved = State.from_json(store.path.read_text())
        assert str(tree.home / '.local') in saved.targets, saved.targets
        assert saved.targets[str(tree.home / '.local')].kind == 'node'

    def test_check_asks_for_the_intermediate_traverse(self, tree, quiet):
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\nother::---\n')),)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert f"{tree.home}/.local: no 'user:agent:--x'" in out, out


class TestTheGrantedPath:
    """The grant is applied BY PATHNAME, so what the path is matters."""

    def test_a_symlink_at_the_granted_path_is_refused_and_not_followed(self, tmp_path):
        """`setfacl --physical` refuses a symlink instead of following it, so a
        directory swapped for one after the plan was resolved gets no grant at
        all. Measured here, because the whole boundary rests on it."""
        if shutil.which('setfacl') is None:
            pytest.skip('setfacl is not installed')
        plain = tmp_path / 'plain'
        plain.mkdir()
        if subprocess.run(['setfacl', '-m', f'u:{os.getuid()}:r-x', str(plain)], capture_output=True).returncode:
            pytest.skip('this filesystem does not carry ACLs')
        target = tmp_path / 'target'
        target.mkdir()
        link = tmp_path / 'link'
        link.symlink_to(target)
        done = subprocess.run(
            ['setfacl', '--physical', '-m', f'u:{os.getuid()}:r-x', str(link)], capture_output=True, text=True
        )
        assert done.returncode != 0, done.stdout
        granted = subprocess.run(['getfacl', '-n', '-p', str(target)], capture_output=True, text=True).stdout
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
        if subprocess.run(['setfacl', '-m', f'u:{os.getuid()}:r-x', str(probe)], capture_output=True).returncode:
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
        done = subprocess.run(
            ['setfacl', '--physical', '-R', '-m', f'u:{os.getuid()}:r-x', str(holder / 'sdk' / 'leaf')],
            capture_output=True,
            text=True,
        )
        assert done.returncode == 0, done.stdout
        landed = subprocess.run(['getfacl', '-n', '-p', str(elsewhere / 'leaf')], capture_output=True, text=True).stdout
        assert f'user:{os.getuid()}' in landed, landed
        missed = subprocess.run(
            ['getfacl', '-n', '-p', str(holder / 'sdk.real' / 'leaf')], capture_output=True, text=True
        ).stdout
        assert f'user:{os.getuid()}:r-x' not in missed, missed
