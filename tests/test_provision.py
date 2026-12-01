"""What `apply` writes, in the order it writes it."""

import fcntl
import os
import pathlib
import shutil
import stat
import tempfile

import pytest

from agent_isolation import heavy, provision
from agent_isolation.accounts import GroupEntry, PasswdEntry, parse_sudo_rules
from agent_isolation.check import Report
from agent_isolation.errors import AgentAccountError
from agent_isolation.heavy import base_dir, budget_path, pool_dir
from agent_isolation.provision import Provisioner
from agent_isolation.runner import Result
from agent_isolation.state import State, StateStore
from support.builders import (
    AGENT,
    DEV,
    SEAM,
    build_checker,
    build_provisioner,
    build_rollback,
    declared_grants,
    the_reserved_gid,
    the_reserved_uid,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

#: The ways reading an ACL can fail: a missing binary and a permission error are
#: the same question — did we read the ACL at all. Output in an unexpected shape
#: is NOT one of them: the reader parses what it gets, and an ACL that carries
#: no named entry is a real ACL, not a failed read.
GETFACL_FAILURES = {
    'missing binary': Result(127, '', 'getfacl: command not found'),
    'permission denied': Result(1, '', 'getfacl: Permission denied'),
}

#: The SNAPSHOT is the one reader that still asks `getfacl`: its text is what
#: `setfacl --restore` reads back, so it has to stay exactly as `getfacl` prints
#: it — and an output in an unexpected shape is a refusal THERE and only there.
SNAPSHOT_FAILURES = dict(
    GETFACL_FAILURES,
    **{'unexpected output': Result(0, 'garbage, not an ACL\n', '')},
)

#: The rule lines `sudo -l` prints under "may run the following commands".
RULE_SHAPES = {
    'direct NOPASSWD': '    (ALL) NOPASSWD: ALL',
    'password required': '    (ALL) ALL',
    'command scoped': '    (root) /usr/bin/apt update',
    'runas scoped': '    (postgres) NOPASSWD: /usr/bin/psql',
    'included after another': '    (root) /bin/ls\n    (ALL) ALL',
    'group-wide': '    (ALL) NOPASSWD: ALL',
}


class TestSudoPreflight:
    """No worktree access is granted before the agent's sudo rights are answered.

    The escalation the change forbids is an `agent` that can become root. Granting
    the ACLs first and discovering the rule afterwards leaves a window where the
    agent already holds the worktree; `apply` splits the playbook so the identity
    phase lands first, the audit runs, and only then are the ACLs granted.

    Every rule SHAPE is tested, not only `NOPASSWD`: a password-required,
    command-scoped, runas-scoped or group rule is the same escalation — the account
    can still leave itself — and matching on the word NOPASSWD would read it clean.
    """

    def _listing(self, rules: str) -> Result:
        return Result(0, f'User agent may run the following commands:\n{rules}\n', '')

    def _no_sudo_probe(self) -> tuple:
        """The behavioural probe answering "the agent cannot sudo"."""
        return (
            ('sudo', '--non-interactive', '--list'), Result(1, '', 'sudo: a password is required'),
        )

    @pytest.mark.parametrize(('label', 'rules'), sorted(RULE_SHAPES.items()))
    def test_every_rule_shape_is_parsed_as_a_rule(self, label, rules):
        listing = self._listing(rules)
        parsed = parse_sudo_rules(listing.out)
        assert parsed, f'{label} read as a clean account: {listing.out!r}'

    @pytest.mark.parametrize(('label', 'rules'), sorted(RULE_SHAPES.items()))
    def test_every_rule_shape_refuses_the_preflight(self, tree, label, rules):
        ctx = tree.context()
        ctx.runner.responses = ((('sudo', '--non-interactive', '--list'), self._listing(rules)),)
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        with pytest.raises(AgentAccountError) as caught:
            provisioner.audit_sudo(preflight=True)
        assert 'sudo rule' in str(caught.value), str(caught.value)

    def test_a_password_required_rule_is_not_read_as_clean(self, tree):
        """The specific hole a NOPASSWD-matching parser has."""
        ctx = tree.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), self._listing('    (ALL) ALL')),
        )
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        with pytest.raises(AgentAccountError):
            provisioner.audit_sudo(preflight=True)

    def test_a_successful_behaviour_probe_refuses_even_without_a_listing(self, tree):
        """A rule the listing would not show is still a rule."""
        ctx = tree.context()

        def exec_(argv, input_text, capture):
            if '--list' in argv:
                return Result(1, '', 'sudo: a password is required')
            if tuple(argv[-3:]) == ('/usr/bin/sudo', '-n', 'true'):
                return Result(0, '', '')
            return Result(1, '', '')

        ctx.runner._exec = exec_
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        with pytest.raises(AgentAccountError) as caught:
            provisioner.audit_sudo(preflight=True)
        assert 'CAN run sudo' in str(caught.value), str(caught.value)

    def test_an_unverifiable_preflight_refuses(self, tree):
        """Unreadable + unprobeable is not evidence of safety."""
        ctx = tree.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), Result(1, '', 'sudo: a password is required')),
            (('sudo', '--non-interactive', '--user=agent'), Result(1, '', '')),
        )
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        with pytest.raises(AgentAccountError) as caught:
            provisioner.audit_sudo(preflight=True)
        assert 'cannot be verified' in str(caught.value), str(caught.value)

    def test_an_unverifiable_FINAL_audit_is_only_a_warning(self, tree, quiet):
        """Symmetry, deliberately broken: after provisioning there is nothing left to
        refuse, so the same unreadable answer is a note, not a failure."""
        ctx = tree.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), Result(1, '', 'sudo: a password is required')),
            (('sudo', '--non-interactive', '--user=agent'), Result(1, '', '')),
        )
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        _, _, err = quiet(provisioner.audit_sudo)
        assert 'unverified' in err, err

    def test_a_missing_account_predicted_as_present_is_still_audited(self, tree):
        """`account_expected` is the after-creation call: the account exists by then
        only if the playbook succeeded, so the answer must still be obtained.

        "unknown user" is a DEFINITIVE answer — nothing to grant — so it is the one
        unreadable case a preflight may accept instead of refusing.
        """
        ctx = tree.context(agent_exists=False)
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), Result(1, '', 'sudo: unknown user agent')),
            (('sudo', '--non-interactive', '--user=agent'), Result(1, '', '')),
        )
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        provisioner.audit_sudo(preflight=True, account_expected=True)

    def test_a_missing_account_without_account_expected_is_not_audited(self, tree):
        """A fresh host has no account yet; there is nothing to ask about, and asking
        would refuse every first install."""
        ctx = tree.context(agent_exists=False)
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        provisioner.audit_sudo(preflight=True)
        asked = [argv for argv in ctx.runner.executed if argv and argv[0] == 'sudo']
        assert asked == [], 'a fresh host was probed for sudo'

    def test_no_acl_grant_is_declared_before_the_preflight_passes(self, tree, quiet):
        """The ordering, from the plan the playbook is handed: phase 1 carries no
        ACL grants at all, and phase 2 — the only one that grants worktree access —
        is never reached when the preflight refuses."""
        ctx = tree.context(roots=(tree.wt,))
        # The adopted account is clean, so the preflight passes and both phases run.
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), Result(0, 'User agent is not allowed to run sudo\n', '')),
        )
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        assert len(ctx.ansible.calls) == 2
        assert ctx.ansible.calls[0]['variables']['agent_acl_grants'] == [], 'phase 1 must grant nothing'

    def test_a_failing_preflight_grants_nothing_at_all(self, tree, quiet):
        """The whole point: a host whose agent holds a sudo rule is left untouched —
        no phase 2, so no worktree grant was ever written."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), self._listing('    (ALL) ALL')),
        )
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            quiet(build_provisioner(ctx, store).apply)
        assert ctx.ansible.calls == [], 'no playbook ran, so no grant was written'
        writes = [
            argv for argv in ctx.runner.executed
            if argv and argv[0] in ('useradd', 'usermod', 'groupadd', 'setfacl')
        ]
        assert writes == [], 'a refused host was modified'

    def test_the_preflight_runs_before_the_sudoers_rule_is_installed(self, tree, quiet):
        """An adopted account holding a rule must be refused before the tool writes
        its own rule — a written sudoers file is a change to the host."""
        ctx = tree.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), self._listing('    (ALL) NOPASSWD: ALL')),
        )
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            quiet(build_provisioner(ctx, store).apply)
        assert not ((tree.tmp / 'sudoers').exists()), 'the sudoers rule was written before the audit'


class TestGetfaclFailure:
    """Every ACL read fails CLOSED.

    There are three readers, and each once treated "no answer" as "no entry": the
    mask computation in `acl_grants`, the snapshot that rollback restores from, and
    the `check` reader. A missing binary and a permission error are the same
    question — did we read the ACL — and the only safe answer to "no" is to stop.
    Certifying a host from output that could not be read is how a missing grant
    reads as a pass.

    The mask computation and the `check` reader ask the KERNEL for the ACL (the
    xattr it keeps), so their failures are the reader's: an unreadable path is an
    unreadable path, whatever asked for it. The SNAPSHOT still runs `getfacl`,
    because its text is what `setfacl --restore` reads back — and there an output
    in an unexpected shape is a refusal too.
    """

    def _mask_ctx(self, tree):
        return tree.context()

    @pytest.mark.parametrize(('label', 'result'), sorted(GETFACL_FAILURES.items()))
    def test_the_mask_computation_refuses_every_failure(self, tree, label, result):
        """`acl_grants` also reads the existing ACL to preserve the mask."""
        ctx = self._mask_ctx(tree)
        ctx.runner.responses = ((('getfacl',), result),)
        with pytest.raises(AgentAccountError) as caught:
            declared_grants(ctx)
        assert 'cannot read ACLs' in str(caught.value), str(caught.value)

    @pytest.mark.parametrize(('label', 'result'), sorted(SNAPSHOT_FAILURES.items()))
    def test_the_snapshot_refuses_every_failure(self, tree, quiet, label, result):
        """A snapshot that could not be read cannot be restored from, and a partial
        one would make `rollback` reintroduce a grant.

        The host has NO shared toolchain here: the tree of a shared resource is
        read earlier — that read is a refusal of its own — so a host with one
        would never reach the snapshot.
        """
        ctx = tree.context(roots=(tree.wt,), sdk_dir_spec=None, toolchain_specs=())
        # ONLY the snapshot's own `getfacl` fails: the reader asks with a
        # different argument list, and a reader that fails is a refusal of its
        # own (see the two preflight refusals above).
        ctx.runner.responses = ((('getfacl', '--absolute-names', '--physical'), result),)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'could not snapshot' in str(caught.value), str(caught.value)

    @pytest.mark.parametrize(('label', 'result'), sorted(GETFACL_FAILURES.items()))
    def test_check_reports_every_failure_as_a_failure(self, tree, quiet, label, result):
        """`check` must not print PASS on a target it could not read."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), result),)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'FAIL' in out, out
        assert 'cannot read ACLs' in out, out

    def test_a_valid_empty_answer_is_still_an_answer(self, tree, quiet):
        """The distinction the fix has to keep: output that PARSES but carries no
        named entry is a real ACL, not a failure."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(tree.wt)),
             Result(0, f'# file: {tree.wt}\nuser::rwx\ngroup::r-x\nother::---\n')),
        )
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'cannot read ACLs' not in out, out

    def test_the_snapshot_accepts_a_real_recursive_dump(self, tree, quiet):
        """`# file:` headed output is what `--recursive` prints, and it must not be
        mistaken for garbage."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('getfacl',),
             Result(0, f'# file: {tree.wt}\nuser::rwx\ngroup::r-x\nother::---\n'
                          f'\n# file: {tree.wt}/sub\nuser::rwx\ngroup::r-x\nother::---\n')),
        )
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        assert store.path.exists(), 'the apply recorded its snapshot'

    def _unreadable_only_at(self, ctx, path):
        """Make exactly ONE path's ACL unreadable; every other path answers."""
        base = ctx.runner._exec

        def exec_(argv, input_text, capture):
            argv = list(argv)
            if argv[:1] == ['getfacl'] and len(argv) > 2 and argv[2] == str(path):
                return Result(1, '', 'getfacl: cannot open directory')
            return base(argv, input_text, capture)

        ctx.runner._exec = exec_

    def test_the_home_preflight_refuses_an_unreadable_acl(self, tree, quiet):
        """An ACL that could not be read is not an ACL with nothing in it.

        The home's mode does not tell whether a named entry hands a group of
        the agent traversal, and the apply removes only the agent's OWN entry:
        a home whose ACL cannot be read may carry a grant that survives the
        apply, and the agent would walk into it. So the preflight refuses
        instead of reading "not read" as "clean".
        """
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        self._unreadable_only_at(ctx, tree.home)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'cannot read ACLs' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_the_shared_preflight_refuses_an_unreadable_acl(self, tree, quiet):
        """The same question about the shared root, and the same answer.

        The shared root is where the host installs the toolchain, so an
        unreadable ACL there is an unknown boundary: the write grant the
        preflight weighs may be there, and the preflight runs before the
        first write.
        """
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        self._unreadable_only_at(ctx, tree.shared)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'cannot read ACLs' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'


def _own_as(ctx, group, member, directory):
    """The fake group database learns the REAL gid of a directory.

    The directory belongs to the account running the tests, so its gid is the
    host's — and the fake groups have their own gids. The colliding one is
    dropped, so `group_by_gid` answers with the group named here.
    """
    gid = directory.stat().st_gid
    for name, entry in list(ctx.accounts.groups.items()):
        if entry.gid == gid:
            del ctx.accounts.groups[name]
    ctx.accounts.groups[group] = GroupEntry(group, gid, (member,))


class TestSharedRefusal:
    """The shared toolchain belongs to the HOST: the agent reads it and never writes it.

    Every refusal here happens BEFORE the first write, so a refused host is
    untouched — no account, no sudoers rule, no grant. The accounts half of the
    same story (a worktree inside the home, the home itself, a bare repository,
    a missing root, a root account) lives in `tests/test_accounts.py`, where the
    predicates it uses are owned.
    """

    def _provision(self, tree, **kwargs):
        ctx = tree.context(roots=(tree.wt,), **kwargs)
        return ctx, StateStore(tree.tmp / 'state')

    def _clean_sudo(self, ctx):
        """The adopted account holds no sudo rule, so the preflight passes."""
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'),
             Result(0, 'User agent is not allowed to run sudo\n', '')),
        )

    def test_a_world_writable_shared_root_is_refused_before_any_write(self, tree, quiet):
        """The shared root belongs to the HOST: the agent reads and runs the
        toolchain and never writes it.

        A world-writable shared root is a shared root the agent can put its own
        files in — and a toolchain it can replace, because a rename needs write
        on the DIRECTORY, not on the file it replaces. `apply` never changes the
        root's mode (that is the host's business), so it refuses and names it.
        """
        tree.shared.chmod(0o777)
        ctx, store = self._provision(tree)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert str(tree.shared) in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'
        writes = [
            argv for argv in ctx.runner.executed
            if argv and argv[0] in ('useradd', 'usermod', 'groupadd', 'setfacl')
        ]
        assert writes == [], 'a refused host was modified'

    def test_a_sticky_world_writable_directory_is_not_refused(self, tree, quiet):
        """`/tmp` is world-writable on purpose, and its sticky bit is what keeps
        it harmless: there, only the owner of an entry may rename it."""
        tree.shared.chmod(0o1777)
        ctx, store = self._provision(tree)
        self._clean_sudo(ctx)
        quiet(build_provisioner(ctx, store).apply)
        assert len(ctx.ansible.calls) == 2, 'the host was provisioned'

    def test_a_sticky_world_writable_file_inside_the_toolchain_is_refused(self, tree, quiet):
        """The sticky bit protects the ENTRIES of a DIRECTORY — it says nothing
        about a regular file.

        A toolchain file with the sticky bit set is still a file the agent may
        rewrite, and a rewritten toolchain file runs with the developer's
        credentials. The exemption is for directories, so this one is weighed
        like any other writable file.
        """
        tool = tree.shared / 'mise' / 'bin' / 'tool'
        tool.chmod(0o1666)
        ctx, store = self._provision(tree)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert str(tool) in message, message
        assert 'world-writable' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_hard_linked_file_in_the_shared_tree_is_refused(self, tree, quiet):
        """A hard link shares the INODE, and the grant on a shared resource is
        written on the inode.

        So a file in the toolchain that is also named in the developer's home —
        `~/.ssh/config`, `~/.gitconfig` — would carry the agent's entry under
        BOTH names, and the agent would read that private file through the
        toolchain. The other name is not something this tool can see: the
        inode does not say where it is. So the file is refused instead.
        """
        secret = tree.home / '.ssh-config'
        secret.write_text('Host *\n', encoding='utf-8')
        linked = tree.shared / 'mise' / 'bin' / 'config'
        os.link(secret, linked)
        ctx, store = self._provision(tree)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'hard-linked file' in message, message
        assert str(linked) in message, message
        assert 'copy the file instead of linking it' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_sticky_directory_the_agent_owns_is_refused(self, tree, quiet):
        """The sticky bit protects an entry against everyone but the DIRECTORY's
        owner — so a sticky directory the AGENT owns is a directory the agent
        may empty and refill, and the toolchain files in it are replaceable.

        The owner check has to run for such a directory, which means the sticky
        exemption cannot come first.
        """
        owned = tree.shared / 'mise' / 'bin' / 'owned'
        owned.mkdir()
        owned.chmod(0o1777)
        ctx, store = self._provision(tree)
        # The agent account's uid IS the uid that owns the directory. The
        # developer's uid moves out of the way first, or the account would be
        # refused for sharing the developer's identity — a different refusal.
        owner = owned.stat().st_uid
        ctx.accounts.users[DEV] = PasswdEntry(DEV, owner + 1, ctx.accounts.users[DEV].gid,
                                               ctx.accounts.users[DEV].home, '/bin/bash')
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, owner, 2001, str(tree.agent_home), '/bin/bash')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert str(owned) in message, message
        assert f'is owned by {AGENT}' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_group_writable_shared_root_the_agent_is_in_is_refused(self, tree, quiet):
        """A shared root of `root:developers 0775` hands the agent the directory.

        The agent keeps its non-privileged supplementary groups, so the group
        bit is a real write bit for it — and a writable toolchain is a replaced
        toolchain. `apply` cannot fix the mode (that is the host's business), so
        it refuses and names it.
        """
        tree.shared.chmod(0o775)
        ctx, store = self._provision(tree)
        _own_as(ctx, 'devs', AGENT, tree.shared)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert 'group-writable' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_group_writable_shared_root_the_agent_is_not_in_is_not_refused(self, tree, quiet):
        """The same mode, a group the agent is not in: the group bit is nobody's
        write bit, and refusing it would refuse every shared root on a host
        that has one."""
        tree.shared.chmod(0o775)
        ctx, store = self._provision(tree)
        _own_as(ctx, 'devs', DEV, tree.shared)
        self._clean_sudo(ctx)
        quiet(build_provisioner(ctx, store).apply)
        assert len(ctx.ansible.calls) == 2, 'the host was provisioned'

    def test_a_named_acl_entry_that_gives_the_agent_write_is_refused(self, tree, quiet):
        """The mode is not the whole answer: `user:agent:rw-` hands the agent
        the directory whatever the bits say, and an ACL grant cannot take a
        write bit away."""
        ctx, store = self._provision(tree)
        ctx.runner.responses = (
            (('getfacl',), Result(
                0,
                f'user::rwx\ngroup::r-x\nuser:{AGENT}:rw-\nmask::rwx\nother::r-x\n',
                '',
            )),
        )
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert f'user:{AGENT}:rw-' in message, message

    def test_a_default_acl_entry_that_gives_the_agent_write_is_refused(self, tree, quiet):
        """The toolchain the host installs NEXT would be writable by the agent.

        `default:group:agent-dev:rwx` on a shared resource says what every
        file created in it will carry: the developer installs a toolchain
        there afterwards and the agent may rewrite it, while the tree reads
        as read-only until those files exist.
        """
        ctx, store = self._provision(tree)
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
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert f'default:group:{SEAM}:rwx' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_default_acl_that_hands_write_to_everybody_is_refused(self, tree, quiet):
        """`default:other::rw-` makes every file created in the shared root
        writable by EVERY user — the agent included.

        The named entries are not the only ones that reach the agent: for a
        file the host creates there, the agent is "other". The mask never caps
        `other`, so the write is real whatever `default:mask::` says.
        """
        ctx, store = self._provision(tree)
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
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert 'default:other::rw-' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_default_acl_that_hands_write_to_the_owning_group_is_refused(self, tree, quiet):
        """`default:group::rwx` hands write to the group that owns the files
        created in the shared root — and the agent is in the seam group.

        The unnamed group entry is the one a named-entry predicate drops: it
        names no group, so it looks like nobody's entry.
        """
        ctx, store = self._provision(tree)
        root = tree.shared / 'mise'
        _own_as(ctx, SEAM, DEV, root)
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(root)), Result(
                0,
                'user::rwx\ngroup::r-x\ndefault:user::rwx\ndefault:group::rwx\n'
                'default:mask::rwx\ndefault:other::r-x\n',
                '',
            )),
            (('getfacl',), Result(0, 'user::rwx\ngroup::r-x\nmask::r-x\nother::r-x\n', '')),
        )
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert 'default:group::rwx' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_default_group_grant_without_setgid_is_refused(self, tree, quiet):
        """Without the setgid bit the group of a NEW file is the CREATOR's.

        The creator is the host, and the host installs the toolchain with the
        fsgid it runs under — the seam group the agent shares with the
        developer is exactly such an fsgid. So `default:group::rwx` on a
        directory the agent is not in hands the agent a writable toolchain the
        moment the host installs one, and the tree reads as read-only until
        then. `apply` refuses it.
        """
        ctx, store = self._provision(tree)
        root = tree.shared / 'mise'
        _own_as(ctx, 'root', DEV, root)
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(root)), Result(
                0,
                'user::rwx\ngroup::r-x\ndefault:user::rwx\ndefault:group::rwx\n'
                'default:mask::rwx\ndefault:other::r-x\n',
                '',
            )),
            (('getfacl',), Result(0, 'user::rwx\ngroup::r-x\nmask::r-x\nother::r-x\n', '')),
        )
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert 'default:group::rwx' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_default_group_grant_with_setgid_follows_the_directory_group(self, tree, quiet):
        """With the setgid bit the group of a new file is PINNED to the
        directory's own group — so a directory the agent is not in hands it
        nothing, and refusing it would refuse every shared root on a host that
        has one.
        """
        ctx, store = self._provision(tree)
        root = tree.shared / 'mise'
        root.chmod(0o2755)
        _own_as(ctx, 'root', DEV, root)
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(root)), Result(
                0,
                'user::rwx\ngroup::r-x\ndefault:user::rwx\ndefault:group::rwx\n'
                'default:mask::rwx\ndefault:other::r-x\n',
                '',
            )),
            (('getfacl',), Result(0, 'user::rwx\ngroup::r-x\nmask::r-x\nother::r-x\n', '')),
        )
        self._clean_sudo(ctx)
        quiet(build_provisioner(ctx, store).apply)
        assert len(ctx.ansible.calls) == 2, 'the host was provisioned'

    def test_a_sticky_shared_root_with_a_default_write_grant_is_refused(self, tree, quiet):
        """The sticky bit does not say anything about the CONTENTS of a file.

        A sticky directory (`/tmp`-like) protects its ENTRIES: an entry may only
        be renamed or removed by its owner, so the agent cannot replace what it
        does not own. It says nothing about a file created in it NEXT — and a
        default entry that hands the agent write says exactly that. The toolchain
        the host installs in that directory would be writable by the agent, while
        the tree reads as read-only until those files exist.

        So the default entry is weighed even in a sticky directory, and the
        sticky exemption does not swallow it.
        """
        root = tree.shared
        root.chmod(0o1777)
        ctx, store = self._provision(tree)
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(root)), Result(
                0,
                f'user::rwx\ngroup::r-x\ndefault:group:{SEAM}:rwx\ndefault:mask::rwx\n'
                'default:other::r-x\n',
                '',
            )),
            (('getfacl',), Result(0, 'user::rwx\ngroup::r-x\nmask::r-x\nother::r-x\n', '')),
        )
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert f'default:group:{SEAM}:rwx' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_world_writable_file_inside_the_toolchain_is_refused(self, tree, quiet):
        """The grant on a shared toolchain is RECURSIVE: the agent reaches
        everything under it. A grant cannot take a write bit away, so a
        world-writable file INSIDE the toolchain stays writable — and a
        writable toolchain file is a toolchain the agent can replace, however
        careful the root of that toolchain is.

        The root of the toolchain is 0755 here and passes; the file below it
        does not, and `apply` names the file rather than the directory it
        lives in.
        """
        tool = tree.shared / 'mise' / 'bin' / 'tool'
        tool.chmod(0o777)
        ctx, store = self._provision(tree)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert str(tool) in message, message
        assert 'world-writable' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_group_writable_directory_inside_the_toolchain_is_refused(self, tree, quiet):
        """The same file, writable through the group the agent is in: the agent
        keeps its supplementary groups, so the group bit is a real write bit
        for it."""
        directory = tree.shared / 'mise' / 'bin'
        directory.chmod(0o775)
        ctx, store = self._provision(tree)
        _own_as(ctx, 'devs', AGENT, directory)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert 'group-writable' in message, message

    def test_a_toolchain_whose_acl_cannot_be_read_is_refused(self, tree, quiet):
        """A tree whose ACL could not be read is NOT a tree without writable
        files: the mode bits do not say whether a named entry hands the agent
        write.

        `apply` may not answer the question it was asked with a guess, so it
        refuses — the same way the mask computation refuses to guess a mask
        change.
        """
        ctx, store = self._provision(tree)
        ctx.runner.responses = (
            (('getfacl', '--absolute-names'),
             Result(1, '', 'getfacl: cannot open directory')),
        )
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'cannot read ACLs' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_toolchain_with_a_directory_that_cannot_be_listed_is_refused(self, tree, quiet):
        """A tree the walk could not read is NOT a tree without writable files.

        The mode bits do not say whether a named entry hands the agent write,
        so a subtree the audit could not examine is an unknown subtree — and
        an unknown subtree must not pass for a clean one. `apply` refuses
        instead of skipping what it could not read.
        """
        if os.geteuid() == 0:
            pytest.skip('root may list any directory; the refusal cannot be shown')
        hidden = tree.shared / 'mise' / 'bin' / 'hidden'
        hidden.mkdir()
        (hidden / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        hidden.chmod(0o000)
        try:
            ctx, store = self._provision(tree)
            with pytest.raises(AgentAccountError) as caught:
                quiet(build_provisioner(ctx, store).apply)
            assert 'could not be read' in str(caught.value), str(caught.value)
            assert ctx.ansible.calls == [], 'a refused host was not provisioned'
        finally:
            hidden.chmod(0o755)

    def test_an_inaccessible_intermediate_directory_is_refused_not_read_as_absent(
        self, tree, quiet, monkeypatch
    ):
        """An intermediate that cannot be inspected is not an intermediate that is
        not there.

        The traverse grant is owed on the way to a shared resource, and the
        answer for that intermediate comes from the host: the mode and the named
        entries of the parent decide whether the agent may walk through it. A stat
        that cannot pass — a parent that denies traversal — is not an absence, and
        reading it as one would skip the traverse grant and leave the agent unable
        to reach the toolchain while `apply` reported success.
        """
        nested = tree.shared / 'nested'
        deep = nested / 'deep'
        (deep / 'bin').mkdir(parents=True)
        (deep / 'bin' / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        (deep / 'bin' / 'tool').chmod(0o755)
        intermediate = nested
        ctx, store = self._provision(tree, toolchain_specs=('nested/deep',))
        self._clean_sudo(ctx)
        real_stat = os.stat

        def refusing_stat(path, *args, **kwargs):
            if isinstance(path, (str, os.PathLike)) and os.fspath(path) == str(intermediate):
                raise PermissionError(13, 'Permission denied', os.fspath(path))
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'stat', refusing_stat)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'cannot be inspected' in message, message
        assert str(intermediate) in message, message
        writes = [argv for argv in ctx.runner.executed if argv and argv[0] == 'setfacl']
        assert writes == [], 'a refused host was not provisioned'

    def test_a_symlink_in_the_toolchain_to_a_writable_target_is_refused(self, tree, quiet):
        """A symlink inside the toolchain is weighed by its TARGET.

        The dump of the tree is `--physical`: it says nothing about a link,
        while `stat` follows one. Reading the mode from the target and the
        ACL entries from the link described the target with the LINK's ACL —
        and missed the grant that lets the agent write THROUGH the link
        (`user:agent:rw-` on the target).

        The target is OUTSIDE the tree, so its ACL is not read with the rest:
        it is read on its own.
        """
        outside = tree.tmp / 'outside.txt'
        outside.write_text('data\n', encoding='utf-8')
        outside.chmod(0o644)
        link = tree.shared / 'mise' / 'bin' / 'link'
        link.symlink_to(outside)
        ctx, store = self._provision(tree)
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', '--physical', '--recursive'), Result(0, '', '')),
            (('getfacl', '--absolute-names', str(outside)),
             Result(0, f'user::rw-\ngroup::r--\nuser:{AGENT}:rw-\nmask::rwx\nother::r--\n', '')),
        )
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert 'is a symlink to' in message, message
        assert f'user:{AGENT}:rw-' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_symlinked_directory_with_a_writable_file_inside_is_refused(self, tree, quiet):
        """A link to a DIRECTORY reaches everything under that directory.

        The walk does not descend into a link, so a writable file under the
        target escaped the audit while the agent reaches it through the link —
        the toolchain file the agent can replace. The tree under the target is
        audited as well.
        """
        outside = tree.tmp / 'outside'
        (outside / 'bin').mkdir(parents=True)
        compiler = outside / 'bin' / 'compiler'
        compiler.write_text('#!/bin/sh\n', encoding='utf-8')
        compiler.chmod(0o777)
        link = tree.shared / 'mise' / 'bin' / 'ext'
        link.symlink_to(outside)
        ctx, store = self._provision(tree)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert str(compiler) in message, message
        assert 'world-writable' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_symlink_in_the_toolchain_into_the_home_is_refused(self, tree, quiet):
        """The grant on a shared resource is recursive and the kernel follows a
        symlink: a link inside the toolchain that points at the home hands the
        agent the home's files THROUGH the toolchain, whatever the home says
        about the agent."""
        link = tree.shared / 'mise' / 'bin' / 'home'
        link.symlink_to(tree.home)
        ctx, store = self._provision(tree)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert "must not reach into the developer's home" in message, message
        assert str(tree.home) in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_world_traversable_home_is_refused(self, tree, quiet):
        """The old grant on the home is removed by this apply — but on a home
        that is world-traversable (0755) the agent keeps the ORDINARY traverse
        permission, and every world-readable file under it (`.gitconfig`,
        `.envrc`) is reachable anyway.

        Removing the grant is not enough, so `apply` refuses before the first
        write instead of provisioning a boundary that does not hold and
        reporting success.
        """
        tree.home.chmod(0o755)
        ctx, store = self._provision(tree)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert "must not be traversable" in message, message
        assert str(tree.home) in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_home_traversable_through_the_seam_group_is_refused(self, tree, quiet):
        """0750 is closed enough — unless the owning group is one the agent is
        IN, and `apply` puts the agent in the seam group itself. The home may
        then be walked into as soon as the apply is done, so it is refused."""
        tree.home.chmod(0o750)
        ctx, store = self._provision(tree)
        _own_as(ctx, SEAM, DEV, tree.home)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert "must not be traversable" in message, message
        assert SEAM in message, message

    def test_a_home_owned_by_the_agent_is_refused(self, tree, quiet, monkeypatch):
        """A home the AGENT owns is a home the agent walks into.

        The owner of a directory traverses it with the owner bit, whatever the
        mode says about the world and the group — and the agent may re-chmod
        its own directory. No ACL entry is involved, so the scan for one cannot
        see it: the OWNER is the question this ask is about.

        The home's owner is the one thing faked here: every directory a test
        may create belongs to the user running the tests, and giving that uid
        to the agent would make the SHARED tree agent-owned too — a refusal of
        its own, which would hide this one.
        """
        ctx, store = self._provision(tree)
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
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert "must not be traversable" in message, message
        assert f"is owned by {AGENT}" in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_directory_link_out_of_the_shared_tree_is_refused(self, tree, quiet):
        """A link to a directory OUTSIDE the granted trees reaches a tree the
        agent was never granted.

        The recursive grant covers the tree it was applied to and nothing else,
        so such a target carries no grant of ours: the agent cannot traverse
        it, and the toolchain behind the link is unusable — while `apply`
        reported success. The audit followed the link (a writable file under
        the target would otherwise escape the audit), and the grant does not:
        the two have to agree, and this is where they are made to.
        """
        outside = tree.tmp / 'outside'
        (outside / 'bin').mkdir(parents=True)
        (outside / 'bin' / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        link = tree.shared / 'mise' / 'bin' / 'current'
        link.symlink_to(outside)
        ctx, store = self._provision(tree)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not reach outside the granted trees' in message, message
        assert str(link) in message, message
        assert str(outside) in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_directory_link_to_an_ancestor_of_a_shared_tree_is_refused(
        self, tree, quiet
    ):
        """A link to a directory that merely HOLDS a granted tree hands the
        agent that directory itself.

        Only the toolchain below it was approved: the traverse grant we add on
        the way down says nothing about the ancestor's own contents, so a
        world-readable `/opt` would let the agent read unrelated entries
        through the link. A path to a toolchain is not a grant of the tree it
        is spelled in.
        """
        link = tree.shared / 'mise' / 'bin' / 'current'
        link.symlink_to(tree.shared / 'Android')
        ctx, store = self._provision(tree)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert 'must not reach outside the granted trees' in message, message
        assert str(link) in message, message
        assert str(tree.shared / 'Android') in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_directory_link_inside_the_shared_tree_is_allowed(self, tree, quiet):
        """A link to a directory the recursive grant already reaches is not a
        problem: the refusal is about links that LEAVE the granted trees.

        A `current` pointer to a version inside the shared root is exactly the
        layout the shared root is meant for, and refusing it would make the
        root unusable for its own purpose.
        """
        link = tree.shared / 'mise' / 'bin' / 'current'
        link.symlink_to(tree.shared / 'Android' / 'Sdk')
        ctx, store = self._provision(tree)
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\nother::---\n')),)
        quiet(build_provisioner(ctx, store).apply)
        assert ctx.ansible.calls, 'the host was provisioned'


class TestSudoers:
    def _install(self, provisioner):
        """The two steps `apply` takes: the CHECK first, then the install.

        The refusals belong to the check — it runs before the baseline is
        recorded, so a refused rule leaves no sticky ownership claim behind.
        """
        ownership = provisioner._check_sudoers()
        provisioner._install_sudoers(ownership)

    def _sudoers(self,tree,  text=None):
        path = tree.tmp / 'sudoers'
        if text is not None:
            path.write_text(text, encoding='utf-8')
        return path

    def test_symlink_sudoers_is_refused(self, tree):
        ctx = tree.context()
        target = tree.tmp / 'real-sudoers'
        target.write_text(ctx.cfg.sudoers_rule, encoding='utf-8')
        link = tree.tmp / 'sudoers-link'
        link.symlink_to(target)
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': link})
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        with pytest.raises(AgentAccountError) as caught:
            self._install(provisioner)
        assert 'symlink' in str(caught.value), str(caught.value)
        assert link.is_symlink()

    def test_dangling_symlink_sudoers_is_refused(self, tree):
        ctx = tree.context()
        link = tree.tmp / 'sudoers-dangling'
        link.symlink_to(tree.tmp / 'missing')
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': link})
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        with pytest.raises(AgentAccountError) as caught:
            self._install(provisioner)
        assert 'symlink' in str(caught.value), str(caught.value)
        assert link.is_symlink()

    def _provisioner(self,tree,  path):
        ctx = tree.context()
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        ctx.ansible.cfg = ctx.cfg
        store = StateStore(tree.tmp / 'state')
        return ctx, build_provisioner(ctx, store)

    def test_a_file_this_script_did_not_write_is_refused(self, tree):
        ctx = tree.context()
        path = self._sudoers(tree, 'devel ALL=(ALL) NOPASSWD: ALL\n')
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        with pytest.raises(AgentAccountError) as caught:
            self._install(provisioner)
        assert 'this script did not write' in str(caught.value), str(caught.value)
        assert 'ALL=(ALL)' in path.read_text(), 'the other rule must survive'

    def test_a_symlink_pointing_at_valid_rule_is_refused(self, tree):
        ctx = tree.context()
        target = tree.tmp / 'real'
        target.write_text(ctx.cfg.sudoers_rule, encoding='utf-8')
        link = tree.tmp / 'sudoers-link'
        link.symlink_to(target)
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': link})
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        with pytest.raises(AgentAccountError) as caught:
            self._install(provisioner)
        assert 'symlink' in str(caught.value), str(caught.value)
        assert link.is_symlink()
        assert ctx.cfg.sudoers_rule == target.read_text(encoding='utf-8').strip()

    def test_a_matching_file_is_adopted_not_owned(self, tree):
        ctx = tree.context()
        rule = ctx.cfg.sudoers_rule
        path = self._sudoers(tree, rule + '\n')
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        path.chmod(0o440)
        try:
            self._install(provisioner)
        except PermissionError:
            pytest.skip('the test runs unprivileged; the mode is asserted elsewhere')
        saved = State.from_json(store.path.read_text())
        assert saved.owned['sudoers'] == 'adopted', 'an administrator who wrote it owns it'

    def test_a_new_file_is_recorded_as_created(self, tree):
        ctx = tree.context()
        path = tree.tmp / 'sudoers-new'
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._install(provisioner)
        saved = State.from_json(store.path.read_text())
        assert saved.owned['sudoers'] == 'created'
        assert ctx.cfg.sudoers_rule == path.read_text().strip()

    def test_an_unparseable_file_never_lands(self, tree):
        ctx = tree.context()
        path = tree.tmp / 'sudoers-bad'
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        ctx.runner.responses = ((('visudo',), Result(1, '', 'syntax error')),)
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        with pytest.raises(AgentAccountError) as caught:
            self._install(provisioner)
        assert 'does not parse' in str(caught.value), str(caught.value)
        assert not (path.exists()), 'a failed validation must not install the file'

    def test_a_foreign_tmp_file_survives_installation(self, tree):
        """The fixed `<target>.tmp` came with `unlink(missing_ok=True)`, which deleted
        a file of that name whether or not this script created it."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        squatter = tree.tmp / 'sudoers.tmp'
        squatter.write_text('someone else\n', encoding='utf-8')
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        self._install(provisioner)
        assert squatter.exists(), 'the script must not delete a file it did not create'
        assert squatter.read_text(encoding='utf-8') == 'someone else\n'

    def test_the_temporary_file_is_unique_and_gone_afterwards(self, tree):
        """Two concurrent applies must not share one temporary path."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        before = set(tree.tmp.glob('sudoers.*.tmp'))
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        self._install(provisioner)
        after = set(tree.tmp.glob('sudoers.*.tmp'))
        assert before == after, 'the temporary file is renamed into place, not left behind'

    def test_a_failed_visudo_keeps_the_existing_rule_and_leaves_no_temp(self, tree):
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        ctx.runner.responses = ((('visudo',), Result(1, '', 'syntax error')),)
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        with pytest.raises(AgentAccountError):
            self._install(provisioner)
        assert ctx.cfg.sudoers_rule == path.read_text(encoding='utf-8').strip(), 'the working rule survives a failed candidate'
        assert list(tree.tmp.glob('sudoers.*.tmp')) == [], 'and no temp is left behind'

    def test_the_rule_grants_the_developer_and_never_the_agent(self, tree):
        ctx = tree.context()
        rule = ctx.cfg.sudoers_rule
        assert f'{DEV} ALL=({AGENT})' in rule, rule
        assert 'NOPASSWD: /usr/bin/env' in rule, rule
        assert 'ALL=(ALL)' not in rule, rule
        assert f'{AGENT} ALL=' not in rule, rule


class TestSnapshot:
    def test_an_acl_is_dumped_before_the_grant_is_written(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        quiet(provisioner.apply)

        saved = State.from_json(store.path.read_text())
        assert str(tree.home) in saved.targets, saved.targets
        assert str(tree.wt) in saved.targets, saved.targets
        assert saved.targets[str(tree.home)].kind == 'node'
        assert saved.targets[str(tree.wt)].kind == 'tree'

        # The dump precedes the playbook: it records what the host had.
        commands = ctx.runner.commands()
        first_getfacl = next(i for i, c in enumerate(commands) if c.startswith('getfacl'))
        assert first_getfacl < len(commands)

    def test_a_second_apply_does_not_overwrite_the_first_snapshot(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        first = State.from_json(store.path.read_text()).targets[str(tree.wt)].dump
        first_text = store.read_dump(first)

        ctx2 = tree.context(roots=(tree.wt,))
        ctx2.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx:changed\n', '')),)
        quiet(build_provisioner(ctx2, store).apply)
        second = State.from_json(store.path.read_text()).targets[str(tree.wt)].dump
        # The dump NAME is a hash of the path, so comparing names proves nothing:
        # the CONTENT is what a second apply must not rewrite.
        assert first_text.splitlines()[-1] + '\n' == 'user::rwx\n'
        assert first_text == store.read_dump(second), 'the first snapshot was overwritten'

    def test_a_node_record_is_upgraded_to_a_tree(self, tree, quiet):
        """A tree dump COVERS a node one, so a record is upgraded, never narrowed."""
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner._snapshot(tree.wt, 'node')
        _, _, err = quiet(provisioner._snapshot, tree.wt, 'tree')
        assert 'upgraded to tree' in err, err
        assert State.from_json(store.path.read_text()).targets[str(tree.wt)].kind == 'tree'

    def test_a_failed_getfacl_stops_the_run(self, tree, quiet):
        # No shared toolchain: the tree of a shared resource is read earlier, and
        # that read is a refusal of its own — the snapshot has to be reached.
        ctx = tree.context(roots=(tree.wt,), sdk_dir_spec=None, toolchain_specs=())
        ctx.runner.responses = ((('getfacl', '--absolute-names', '--physical'),
                                 Result(1, '', 'not permitted')),)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'could not snapshot' in str(caught.value), str(caught.value)

    def test_a_partial_or_unexpected_getfacl_output_stops_the_run(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,), sdk_dir_spec=None, toolchain_specs=())
        ctx.runner.responses = ((('getfacl', '--absolute-names', '--physical'),
                                 Result(0, 'garbage\n', '')),)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'could not snapshot' in str(caught.value), str(caught.value)

    # -- several authorized roots sharing one git store ---------------------

    def wt2(self, tree) -> pathlib.Path:
        """A second linked worktree of the same clone.

        `common_dir` in the fixture answers one shared store for every root, so this
        only needs its own directory and `.git` POINTER — which is exactly the shape
        `git worktree add` produces.
        """
        other = tree.tmp / 'wt2'
        other.mkdir()
        (other / '.git').write_text(f'gitdir: {tree.common}/worktrees/wt2\n', encoding='utf-8')
        return other

    def test_a_shared_common_dir_is_snapshotted_once(self, tree):
        """Two linked worktrees of one clone report the SAME common dir.

        A per-root loop would dump it twice under the same key. The second dump is
        taken after the outer grant has already written there, so it would record
        the collaboration group as the "previous" state and rollback would then
        reintroduce the very grant it was meant to remove.
        """
        ctx = tree.context(roots=(tree.wt, tree.wt))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner._snapshot_targets(str(tree.agent_home))

        dumps = [c for c in ctx.runner.commands() if c.startswith('getfacl')]
        shared = [c for c in dumps if str(tree.common) in c]
        assert len(shared) == 1, f'the shared common dir was dumped {len(shared)} times'

    def test_every_target_is_dumped_before_any_grant_is_written(self, tree, quiet):
        """THE invariant the two-pass loop exists for.

        A repository nested inside another authorized root lies within the outer
        tree's recursive dump. Snapshotting interleaved would record, for the inner
        root, the collaboration group the outer grant had already written — and
        rollback would then reintroduce the grant it was meant to remove.

        Asserted by ORDER: the last `getfacl` precedes the first write.
        """
        inner = tree.wt / 'nested'
        inner.mkdir()
        (inner / '.git').write_text(f'gitdir: {tree.common}/worktrees/nested\n', encoding='utf-8')
        ctx = tree.context(roots=(tree.wt, inner))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)

        commands = ctx.runner.commands()
        # The SNAPSHOT dumps are `--physical` (what `_snapshot_targets` runs);
        # `getfacl` without it is the mask inspection inside grant calculation,
        # which happens later and is a read, not a write.
        dumps = [i for i, c in enumerate(commands) if c.startswith('getfacl --absolute-names --physical')]
        writes = [i for i, c in enumerate(commands)
                  if c.startswith(('setfacl', 'usermod', 'useradd', 'visudo', 'printf'))]
        assert dumps, 'nothing was dumped'
        assert writes, 'nothing was written'
        assert max(dumps) < min(writes), 'a grant was written before every target had been dumped'
        # Both roots and the shared store are in that first pass.
        for target in (tree.wt, inner, tree.common):
            assert any(c.endswith(str(target)) for c in commands[: max(dumps) + 1]), f'{target} was not dumped in the snapshot pass'

    def test_a_root_nested_in_another_is_dumped_in_its_own_right(self, tree):
        """Being covered by the outer tree dump is not enough: the inner root needs a
        record of its OWN, or rollback cannot tell what was there."""
        inner = tree.wt / 'nested'
        inner.mkdir()
        (inner / '.git').write_text(f'gitdir: {tree.common}/worktrees/nested\n', encoding='utf-8')
        ctx = tree.context(roots=(tree.wt, inner))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store)._snapshot_targets(str(tree.agent_home))

        dumps = [c for c in ctx.runner.commands() if c.startswith('getfacl')]
        assert [c for c in dumps if c.endswith(str(inner))], 'the nested root was never dumped as a target of its own'

    def test_distinct_roots_are_each_snapshotted(self, tree):
        """The dedupe must not collapse roots that merely share a parent."""
        other = self.wt2(tree)
        ctx = tree.context(roots=(tree.wt, other))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store)._snapshot_targets(str(tree.agent_home))

        recorded = State.from_json(store.path.read_text()).targets
        assert str(tree.wt) in recorded, recorded
        assert str(other) in recorded, recorded

    def test_both_roots_are_granted_when_they_share_a_common_dir(self, tree):
        """Each worktree still needs its own recursive rwX; sharing the store does
        not make the second root reachable through the first."""
        other = self.wt2(tree)
        ctx = tree.context(roots=(tree.wt, other))
        declared = declared_grants(ctx)
        for root in (tree.wt, other):
            grants = [g for g in declared if g.path == str(root)]
            assert grants, f'{root} received no grant of its own'
            assert [g.permissions for g in grants] == ['rwX', 'rwX']


class TestInterruptedApply:
    """A failure at ANY phase must leave a record, or rollback has nothing to undo.

    The whole point of the journal is that a half-provisioned host is still
    repairable. `apply` writes the account, group and password records BEFORE the
    first mutating command, so an interruption after the sudoers file or after an
    ACL grant still has a record to work from.
    """

    def _apply_spying_on_writes(self,quiet,  ctx, store):
        """Run apply, returning the journal state at every write."""
        observed = []
        original = store.save

        def spy(state):
            observed.append((len(ctx.runner.executed), state.model_copy(deep=True)))
            return original(state)

        store.save = spy
        with pytest.raises(AgentAccountError):
            quiet(build_provisioner(ctx, store).apply)
        return observed

    def _failing_playbook(self, ctx, fail_on_call: int):
        """Fail the Nth playbook run, which is a specific phase of apply."""
        calls = {'n': 0}
        real = ctx.ansible.run

        def run(variables, check=False):
            calls['n'] += 1
            if calls['n'] == fail_on_call:
                raise AgentAccountError(f'playbook failed on call {calls["n"]}')
            return real(variables, check=check)

        ctx.ansible.run = run

    def test_the_record_precedes_every_mutating_command(self, tree, quiet, monkeypatch):
        """The ordering the journal depends on. A record written after the write it
        describes leaves an account nothing claims.

        The sudoers rule is VALIDATED before the record — a check that changes
        nothing — and INSTALLED after it. So the mutations are the file that
        lands, the playbook and the commands that change the host; the
        validation is not one of them.
        """
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 1)

        landed = []
        real_replace = os.replace
        def spy_replace(source, target, **kwargs):
            # The journal's own state file is written atomically too; only the
            # SUDOERS file landing is a mutation of the host.
            if str(target) == str(ctx.cfg.sudoers_path):
                landed.append(len(ctx.runner.executed))
            return real_replace(source, target, **kwargs)
        monkeypatch.setattr(os, 'replace', spy_replace)

        observed = self._apply_spying_on_writes(quiet, ctx, store)

        assert observed, 'apply recorded nothing before failing'
        commands = ctx.runner.commands()
        writes = [i for i, c in enumerate(commands)
                  if c.startswith(('setfacl', 'usermod', 'useradd'))]
        writes += landed
        assert writes, 'nothing was written, so the ordering is untested'
        first_write = min(writes)
        for index, _state in observed:
            assert index <= first_write, 'a mutation happened before the journal recorded it'
        # And the record actually names the account, not an empty state. The
        # fixture's account pre-exists, so the correct record is `adopted`.
        # The SNAPSHOTS are recorded before it — they are observations too — so
        # the account record is the first one that names the account, not the
        # first record of the apply.
        records = [state for _index, state in observed if state.owned.get('user') == 'adopted']
        assert records, [state.owned for _index, state in observed]

    def test_a_failure_in_the_identity_phase_still_leaves_the_account_recorded(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 1)
        self._apply_spying_on_writes(quiet, ctx, store)

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') == 'adopted'
        assert saved.owned.get('sudoers') == 'created'
        assert saved.targets, 'the snapshots were recorded before the write'

    def test_a_failure_in_the_acl_phase_still_leaves_the_snapshots(self, tree, quiet):
        """The second playbook run is where the worktree grants land. A rollback
        after that must be able to restore them, so the dumps have to exist."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 2)
        self._apply_spying_on_writes(quiet, ctx, store)

        saved = State.from_json(store.path.read_text())
        assert str(tree.wt) in saved.targets, saved.targets
        assert saved.targets[str(tree.wt)].dump is not None
        assert store.dump_exists(saved.targets[str(tree.wt)].dump), 'the dump file is missing, so rollback cannot restore it'

    def test_rollback_after_a_failed_apply_restores_what_was_snapshotted(self, tree, quiet, the_kernel_sees_every_process):
        """End to end: apply fails in the ACL phase, rollback runs and puts the
        recorded targets back rather than removing entries blind."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 2)
        self._apply_spying_on_writes(quiet, ctx, store)

        restore_ctx = tree.context(roots=(tree.wt,))
        restore_ctx.runner.responses = ()
        rollback = build_rollback(restore_ctx, store)
        # The account still exists (the playbook failed before removing anything).
        _, out, _ = quiet(rollback.run)
        restored = [c for c in restore_ctx.runner.commands() if c.startswith('setfacl --restore')]
        assert restored, 'rollback did not restore any snapshot'
        assert 'restored' in out, out

    def test_a_failed_apply_releases_the_lock_for_the_rollback(self, tree, quiet):
        """The lock is held by the CLI loop, not by apply. A failure inside it must
        not leave the host unable to roll back."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 1)
        with pytest.raises(AgentAccountError), store.lock():
            quiet(build_provisioner(ctx, store).apply)
        with store.lock():
            pass  # the next verb can run


class TestPasswordRollback:
    """Rollback restores the ORIGINAL state, and never unlocks what it did not lock."""

    def _rollback(self,tree, quiet,  baseline: str, current: str) -> tuple[list[dict], str]:
        """Returns (the playbook's account updates, stdout + stderr).

        Both streams: the restoration message is stdout, the `nullok` caution is
        stderr, and a test that looked at one of them would miss half the contract.
        """
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, f'agent {current} 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd=baseline))
        rollback = build_rollback(ctx, store)
        _, out, err = quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        return ctx.ansible.variables['agent_user_updates'], out + err

    def test_a_baseline_of_P_is_unlocked(self, tree, quiet):
        updates, out = self._rollback(tree, quiet, 'P', 'L')
        assert any(u.get('password_lock') is False for u in updates)
        assert 'unlocking' in out, out

    def test_a_baseline_of_NP_is_restored_to_empty_not_unlocked(self, tree, quiet):
        """Restoring NP is correct — it is what was there — but it must be loud,
        because the account returns to a state `nullok` treats as a login.

        And it is NOT `password_lock: false`: measured on Fedora 43, `usermod`
        refuses that with "unlocking the user's password would result in a
        passwordless account", because a passwordless `L` carries no hash to restore.
        """
        updates, out = self._rollback(tree, quiet, 'NP', 'L')
        assert any(u.get('password_unlock_to_empty') is True for u in updates), 'NP must be restored with an empty password'
        assert not (any(u.get('password_lock') is False for u in updates)), 'password_lock: false cannot restore NP — usermod refuses it'
        assert 'NO password before apply' in out, out
        assert 'nullok' in out, out

    def test_the_playbook_restores_empty_without_password_lock(self):
        """The task that does it must exist, and must not go through `user`."""
        playbook = (REPO_ROOT / 'src/agent_isolation/ansible/agent-account.yml').read_text(encoding='utf-8')
        assert 'Restore an account that had no password before apply' in playbook, playbook
        assert 'password_unlock_to_empty' in playbook, playbook
        # It runs a real command as root, so it must be `command` with an argv list,
        # never `shell` with a string the account name could break out of.
        assert 'ansible.builtin.command:' in playbook, playbook
        assert '- usermod' in playbook, playbook
        assert '--password ", "' not in playbook, 'the empty password must not be a shell string'

    def test_a_baseline_of_L_is_never_unlocked(self, tree, quiet):
        """The regression: an account locked BEFORE this tool must stay locked."""
        updates, out = self._rollback(tree, quiet, 'L', 'L')
        assert not (any(u.get('password_lock') is False for u in updates)), 'rollback unlocked an account that was locked before apply'
        assert 'unlocking' not in out, out

    def test_an_already_unlocked_account_is_not_unlocked_again(self, tree, quiet):
        updates, _ = self._rollback(tree, quiet, 'P', 'P')
        assert not (any(u.get('password_lock') is False for u in updates))


class TestPlaybookVariables:
    def test_apply_declares_the_private_directories_and_no_privileged_group(self, tree, quiet):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)

        variables = ctx.ansible.variables
        assert variables['agent_account_state'] == 'present'
        assert [str(tree.agent_home / '.gradle'), str(tree.agent_home / '.android'), str(tree.agent_home / '.cache')] == variables['agent_private_dirs']
        declared = str(variables)
        for group in ('wheel', 'docker', 'kvm'):
            assert group not in declared, f'{group} must not be declared anywhere in the play variables'

    def test_a_dry_run_asks_the_playbook_for_check_mode(self, tree, quiet):
        ctx = tree.context(dry_run=True)
        store = StateStore(tree.tmp / 'state', dry_run=True)
        quiet(build_provisioner(ctx, store).apply)
        assert ctx.ansible.calls[-1]['check'], '--dry-run is --check --diff'
        # Reads are how the plan is computed; only WRITES are forbidden.
        writes = [
            argv
            for argv in ctx.runner.executed
            if argv and argv[0] in ('useradd', 'usermod', 'groupadd', 'groupdel', 'setfacl', 'userdel', 'gpasswd')
        ]
        assert writes == [], 'a dry run changed the host'

    def test_a_dry_run_writes_no_state_and_no_snapshot(self, tree, quiet):
        ctx = tree.context(dry_run=True)
        store = StateStore(tree.tmp / 'state', dry_run=True)
        _, out, _ = quiet(build_provisioner(ctx, store).apply)
        assert not (store.path.exists())
        assert 'would snapshot' in out, out
        assert 'plan only' in out, out

    def test_apply_runs_identity_phase_before_acl_grants(self, tree, quiet):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        assert len(ctx.ansible.calls) == 2
        assert ctx.ansible.calls[0]['variables']['agent_acl_grants'] == []
        assert ctx.ansible.calls[1]['variables']['agent_acl_grants']


class TestTheProvisioningAdmission:
    """The shared pool must not be created under a running agent session.

    A session that was started when the pool did not exist keeps running
    against the agent's PRIVATE pool — a pool nobody else can see. The
    developer's builds then count against the shared budget that has just
    appeared, and the agent's build counts against nothing at all. That is
    exactly the oversubscription the pool exists to prevent, and it was
    invisible: both sides reported success.

    So the pool is provisioned with the agent's workloads STOPPED, and that
    precondition is enforced here.
    """

    def test_apply_refuses_while_the_agent_has_running_processes(self, tree):
        ctx = tree.context()
        ctx.accounts.running[2001] = [4321, 4322]
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'running processes' in message, message
        assert '4321' in message, 'the message names what is running'

    def test_apply_proceeds_when_the_agent_has_nothing_running(self, tree, quiet):
        """A quiet agent is the normal case: the first apply has no session to
        stop, and the ones after it have none running."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        assert ctx.ansible.calls, 'the playbook ran'

    def test_the_first_apply_has_nothing_to_stop(self, tree, quiet):
        """An account that does not exist yet cannot have processes: that is
        the first apply, and there is nothing to stop."""
        ctx = tree.context(agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        assert ctx.ansible.calls, 'the playbook ran'

    def test_a_refused_apply_leaves_the_host_untouched(self, tree):
        """The refusal belongs to the PREFLIGHT, so a refused host is a host
        that was not changed at all.

        It used to be asked later — after the journal had already recorded the
        account, the pool and the memberships, and after the snapshot and the
        sudoers rule were written. So a refused `apply` left a half-provisioned
        host behind: a journal that says the pool is ours, a sudoers rule that
        grants the agent, and a snapshot of an ACL nobody restored. The next
        `rollback` would then undo a host the operator had never finished
        provisioning.

        A refusal is not a warning: it happens before the FIRST write, so
        there is nothing to undo afterwards.
        """
        ctx = tree.context()
        ctx.accounts.running[2001] = [4321]
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
        assert not store.exists(), 'the journal must not record a host that was never provisioned'
        assert not store.acl_dir.exists(), 'no snapshot of an ACL that was never changed'
        assert not ctx.ansible.calls, 'the playbook must not run for a host that is refused'
        mutations = [
            command
            for command in ctx.runner.commands()
            if command.split(' ')[0] in {'setfacl', 'chown', 'chmod', 'useradd', 'usermod', 'groupadd', 'userdel', 'tee'}
        ]
        assert not mutations, mutations

    def test_the_sudoers_rule_is_not_written_for_a_refused_host(self, tree):
        """The sudoers rule is what lets the agent run things as the
        developer. A host that is refused must not carry one."""
        ctx = tree.context()
        ctx.accounts.running[2001] = [4321]
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
        assert not (tree.tmp / 'sudoers').exists(), 'the sudoers file must not be written'


class TestTheSharedPool:
    """What `apply` declares for the shared `heavy` pool, and what it records.

    The pool is the one thing the developer and the agent share, so its
    declaration IS the budget. Neither directory is group-writable and the
    slot files are root-owned: the FILESYSTEM — not the promise of the two
    participants — is what enforces the number of slots, because a participant
    that asks for more slots than the pool has is refused with `EACCES`
    instead of getting them.
    """

    def _apply(self, tree, quiet, **kwargs):
        ctx = tree.context(**kwargs)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        return ctx, store

    @staticmethod
    def _pool(tree):
        """The pool on the test's own disk: `<state_dir>/heavy/default`."""
        return tree.tmp / 'state' / 'heavy' / 'default'

    def test_the_two_directories_are_declared_root_owned_and_not_group_writable(self, tree, quiet):
        ctx, _ = self._apply(tree, quiet)
        directories = {entry['path']: entry for entry in ctx.ansible.variables['agent_heavy_dirs']}
        assert set(directories) == {str(base_dir(ctx.cfg)), str(pool_dir(ctx.cfg))}
        for entry in directories.values():
            assert entry['owner'] == 'root', entry
            assert entry['group'] == SEAM, entry
            assert entry['mode'] == '2750', 'group-traversable, NOT group-writable: ' + str(entry)

    def test_the_slot_files_are_declared_empty_root_owned_and_group_writable(self, tree, quiet):
        ctx, _ = self._apply(tree, quiet)
        files = ctx.ansible.variables['agent_heavy_slot_files']
        names = sorted(entry['path'].rsplit('/', 1)[-1] for entry in files)
        assert names == sorted([f'slot-{n}' for n in range(4)]), names
        for entry in files:
            assert entry['owner'] == 'root', entry
            assert entry['group'] == SEAM, entry
            assert entry['mode'] == '0660', entry

    def test_the_budget_is_declared_as_a_root_owned_readable_file(self, tree, quiet):
        ctx, _ = self._apply(tree, quiet)
        budget = ctx.ansible.variables['agent_heavy_budget']
        assert budget['path'] == str(budget_path(ctx.cfg))
        assert budget['content'] == '4', 'four slots: the number both identities count against'
        assert budget['owner'] == 'root', 'neither identity may raise the other\'s ceiling'
        assert budget['mode'] == '0644', budget

    def test_apply_never_asks_the_playbook_to_remove_the_pool(self, tree, quiet):
        ctx, _ = self._apply(tree, quiet)
        for call in ctx.ansible.calls:
            assert call['variables']['agent_heavy_remove_pool'] is False, 'apply creates the pool; only rollback removes it'
            assert call['variables']['agent_heavy_remove_base'] is False, call['variables']

    def test_a_pool_this_tool_created_is_recorded_as_created(self, tree, quiet):
        _, store = self._apply(tree, quiet)
        saved = State.from_json(store.path.read_text())
        assert saved.owned['heavy-pool'] == 'created'
        assert saved.owned['heavy-base'] == 'created'

    def test_a_pool_that_predates_apply_is_recorded_as_adopted(self, tree, quiet):
        """A pool an administrator set up belongs to the host: rollback must leave
        it exactly as it found it."""
        self._pool(tree).mkdir(parents=True)
        _, store = self._apply(tree, quiet)
        saved = State.from_json(store.path.read_text())
        assert saved.owned['heavy-pool'] == 'adopted'
        assert saved.owned['heavy-base'] == 'adopted'

    def test_a_base_that_predates_apply_is_recorded_as_adopted(self, tree, quiet):
        """The base and the pool have separate lifetimes, so they have separate
        ownership records: a base the host already had is not ours to delete,
        even when the pool inside it is."""
        self._pool(tree).parent.mkdir(parents=True)
        _, store = self._apply(tree, quiet)
        saved = State.from_json(store.path.read_text())
        assert saved.owned['heavy-base'] == 'adopted', 'the base predated apply'
        assert saved.owned['heavy-pool'] == 'created', 'the pool inside it did not'

    def test_an_operators_own_budget_survives_a_re_apply(self, tree, quiet):
        """`apply` declares what the host HAS, not what it would have chosen."""
        pool = self._pool(tree)
        pool.mkdir(parents=True)
        (pool / 'slots').write_text('2\n', encoding='utf-8')
        ctx, _ = self._apply(tree, quiet)
        assert ctx.ansible.variables['agent_heavy_budget']['content'] == '2'
        names = sorted(entry['path'].rsplit('/', 1)[-1] for entry in ctx.ansible.variables['agent_heavy_slot_files'])
        assert names == ['slot-0', 'slot-1'], names

    def test_a_broken_budget_is_refused_and_not_replaced(self, tree, quiet):
        """A budget nobody can read is a budget the two identities would disagree
        about — so `apply` refuses rather than replacing it with a number of its
        own. The two would then count against a budget neither of them chose."""
        pool = self._pool(tree)
        pool.mkdir(parents=True)
        (pool / 'slots').write_text('not a number\n', encoding='utf-8')
        with pytest.raises(AgentAccountError) as caught:
            self._apply(tree, quiet)
        assert 'does not carry a usable slot budget' in str(caught.value), str(caught.value)

    def test_a_budget_that_is_not_there_yet_gets_the_default(self, tree, quiet):
        """A pool with no budget file has simply not been given one: that is the
        default, not a broken pool."""
        self._pool(tree).mkdir(parents=True)
        ctx, _ = self._apply(tree, quiet)
        assert ctx.ansible.variables['agent_heavy_budget']['content'] == '4'

    def test_a_pool_path_that_is_a_symlink_is_refused(self, tree, quiet):
        """Ansible RESOLVES the path it is given: MEASURED with ansible-core
        2.21.5, a symlink at the pool's path is followed and the owner, the
        group and the mode are then set on whatever it points at — so the pool
        itself would never be made, and a directory the host never named would
        have its ownership changed.

        So the pool's path has to be a real directory, and a link there is
        refused before the first write."""
        elsewhere = tree.tmp / 'elsewhere'
        elsewhere.mkdir()
        elsewhere.chmod(0o755)
        pool = self._pool(tree)
        pool.parent.mkdir(parents=True)
        pool.symlink_to(elsewhere)
        with pytest.raises(AgentAccountError) as caught:
            self._apply(tree, quiet)
        message = str(caught.value)
        assert 'symlink' in message, message
        assert str(pool) in message, message
        assert stat.S_IMODE(elsewhere.stat().st_mode) == 0o755, 'the target must be as it was'
        assert pool.is_symlink(), 'the link must be as it was'

    def test_a_base_path_that_is_a_symlink_is_refused(self, tree, quiet):
        """The base holds the pool, and the playbook declares it too — so a link
        there is the same hole, one level up."""
        elsewhere = tree.tmp / 'elsewhere'
        elsewhere.mkdir()
        elsewhere.chmod(0o755)
        base = self._pool(tree).parent
        base.parent.mkdir(parents=True, exist_ok=True)
        base.symlink_to(elsewhere)
        with pytest.raises(AgentAccountError) as caught:
            self._apply(tree, quiet)
        message = str(caught.value)
        assert 'symlink' in message, message
        assert str(base) in message, message
        assert stat.S_IMODE(elsewhere.stat().st_mode) == 0o755, 'the target must be as it was'

    def test_a_pool_path_that_is_not_a_directory_is_refused(self, tree, quiet):
        """A regular file where the pool belongs is a malformed host, and the
        playbook would fail on it — so it is refused here, with a name, before
        anything is written."""
        pool = self._pool(tree)
        pool.parent.mkdir(parents=True)
        pool.write_text('not a directory', encoding='utf-8')
        with pytest.raises(AgentAccountError) as caught:
            self._apply(tree, quiet)
        message = str(caught.value)
        assert 'not a directory' in message, message
        assert str(pool) in message, message

    def test_a_refused_pool_path_leaves_the_journal_untouched(self, tree, quiet):
        """A refused host is untouched: nothing is recorded, and the playbook is
        never asked to change anything."""
        elsewhere = tree.tmp / 'elsewhere'
        elsewhere.mkdir()
        pool = self._pool(tree)
        pool.parent.mkdir(parents=True)
        pool.symlink_to(elsewhere)
        ctx, store = tree.context(), StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            quiet(build_provisioner(ctx, store).apply)
        assert not store.path.exists(), 'a refused host was recorded'
        assert ctx.ansible.calls == [], 'a refused host was provisioned'


class TestAShrinkingPool:
    """A budget that SHRINKS has to take the surplus slot files with it.

    The pool's ceiling is the NUMBER OF SLOT FILES: `heavy` creates the ones
    that are missing and the pool directory is not writable, so a pool of four
    slot files with a budget of two still hands out four slots and the number
    the operator edited is a number nobody enforces.

    So the surplus files are retired — and a slot a participant holds is a
    REFUSAL, because removing a file somebody holds does not take the lock away
    from them: their build keeps running against an inode nobody else can open,
    and the next pool with a fresh file of the same name is a second lock for
    one logical slot.
    """

    @staticmethod
    def _pool(tree):
        return tree.tmp / 'state' / 'heavy' / 'default'

    def _apply(self, tree, quiet, **kwargs):
        ctx = tree.context(**kwargs)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        return ctx, store

    def _pool_of_four_with_a_budget_of_two(self, tree):
        pool = self._pool(tree)
        pool.mkdir(parents=True)
        for number in range(4):
            (pool / f'slot-{number}').touch()
        (pool / 'slots').write_text('2\n', encoding='utf-8')
        return pool

    def test_a_pool_that_holds_something_that_is_not_a_slot_file_is_refused(
        self, tree, quiet, the_kernel_sees_every_process
    ):
        """`chmod` and `open` follow a symlink, so the maintenance that shrinks
        the pool would change the mode of, and open, whatever such an entry
        points at — as root. `heavy` would open it as well.

        So the pool is not operated on at all, and the host is untouched.
        """
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        (pool / 'slot-3').unlink()
        (pool / 'slot-3').symlink_to('/etc/passwd')
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'not slot files' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'nothing was played: the host is untouched'

    def test_a_retirement_refuses_a_link_and_leaves_its_target_alone(self, tree, quiet):
        """The refusal above is the early one; the retirement itself refuses
        such a file too, whatever the caller did."""
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        target = tree.tmp / 'target'
        target.write_text('keep me', encoding='utf-8')
        target.chmod(0o644)
        (pool / 'slot-3').unlink()
        (pool / 'slot-3').symlink_to(target)
        with pytest.raises(AgentAccountError) as caught:
            heavy.Retirement([pool / 'slot-3']).close()
        assert 'not a regular file' in str(caught.value), str(caught.value)
        assert stat.S_IMODE(target.stat().st_mode) == 0o644, 'the target must be as it was'

    def test_the_slot_files_the_budget_no_longer_covers_are_retired(self, tree, quiet, the_kernel_sees_every_process):
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        ctx, _ = self._apply(tree, quiet)
        assert ctx.ansible.variables['agent_heavy_surplus_slots'] == [
            str(pool / 'slot-2'),
            str(pool / 'slot-3'),
        ]

    def test_the_retirement_happens_before_the_budget_is_written(self, tree, quiet, the_kernel_sees_every_process):
        """A pool that cannot shrink keeps the budget it had: the operator's
        number and the pool's capacity then still agree."""
        self._pool_of_four_with_a_budget_of_two(tree)
        ctx, _ = self._apply(tree, quiet)
        assert ctx.ansible.variables['agent_heavy_budget']['content'] == '2'
        names = sorted(entry['path'].rsplit('/', 1)[-1] for entry in ctx.ansible.variables['agent_heavy_slot_files'])
        assert names == ['slot-0', 'slot-1'], names

    def test_a_pool_that_cannot_shrink_is_refused_and_nothing_is_played(self, tree, quiet, the_kernel_sees_every_process):
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        handle = open(pool / 'slot-2', 'r+')  # noqa: SIM115
        try:
            fcntl.flock(handle, fcntl.LOCK_EX)
            ctx = tree.context()
            store = StateStore(tree.tmp / 'state')
            with pytest.raises(AgentAccountError) as caught:
                quiet(build_provisioner(ctx, store).apply)
            assert 'cannot shrink' in str(caught.value), str(caught.value)
            assert ctx.ansible.calls == [], 'nothing was played: the host is untouched'
        finally:
            handle.close()

    def test_a_refused_retirement_leaves_no_journal_behind(self, tree, quiet, the_kernel_sees_every_process):
        """THE RETIREMENT IS A PREFLIGHT, and it comes before the journal is written.

        A retirement can legitimately fail: a participant holds the slot, a
        descriptor is still open, or the file cannot be inspected at all. It
        used to run after `_record_account()` and `_record_heavy_pool()` had
        already persisted the ownership records — so a refused apply left a
        journal that claimed an ownership the run never established, and "a
        refused host is untouched" was not true of it.

        The refusal is the same refusal; what changed is that the host now
        keeps nothing either.
        """
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        handle = open(pool / 'slot-2', 'r+')  # noqa: SIM115
        try:
            fcntl.flock(handle, fcntl.LOCK_EX)
            ctx = tree.context()
            store = StateStore(tree.tmp / 'state')
            with pytest.raises(AgentAccountError) as caught:
                quiet(build_provisioner(ctx, store).apply)
            assert 'cannot shrink' in str(caught.value), str(caught.value)
            assert not store.exists(), 'a refused host was left with a journal'
        finally:
            handle.close()

    def test_a_foreign_member_is_refused_before_the_journal_is_written(self, tree, quiet):
        """The seam is the developer's and the agent's: a third member would
        silently receive the same recursive write access to every authorized
        worktree. It is asked in the preflight, so the refusal leaves nothing
        behind."""
        ctx = tree.context(seam_members=(DEV, AGENT, 'somebody-else'))
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'already holds' in str(caught.value), str(caught.value)
        assert not store.exists(), 'a refused host was left with a journal'

    def test_the_surplus_slots_are_closed_to_new_participants_while_they_are_retired(
        self, tree, quiet, the_kernel_sees_every_process
    ):
        """The FILE is the admission point: a slot only its owner may open is a
        slot no participant can enter.

        A lock is not enough — a participant that opens the file and waits for
        the lock is exactly the case a lock does not stop — so the retirement
        closes the slot to everybody else and holds it that way until the
        playbook has removed it.
        """
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        seen = {}
        inner = ctx.ansible.run

        def watched(variables, check=False):
            seen['mode'] = stat.S_IMODE((pool / 'slot-2').stat().st_mode)
            inner(variables, check=check)

        ctx.ansible.run = watched
        quiet(build_provisioner(ctx, store).apply)
        assert seen.get('mode') == 0o600, seen

    def test_a_shrinking_pool_that_cannot_be_proven_free_is_refused(
        self, tree, quiet, the_kernel_cannot_see_every_process
    ):
        """A file that cannot be proven free is not a free file, and the
        retirement that cannot prove it leaves the pool as it was."""
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'cannot be proven' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'nothing was played: the host is untouched'
        assert stat.S_IMODE((pool / 'slot-2').stat().st_mode) == 0o644, 'the slot must be as it was'

    def test_a_plan_only_says_what_it_would_retire_and_holds_nothing(self, tree, quiet, the_kernel_sees_every_process):
        """A plan changes nothing, so it must not keep a participant out of the
        pool either."""
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        ctx = tree.context(dry_run=True)
        store = StateStore(tree.tmp / 'state')
        _, out, _ = quiet(build_provisioner(ctx, store).apply)
        assert f'rm {pool / "slot-2"}' in out, out


class TestSharedRoot:
    """Issue #9: the toolchain lives under a host-managed SHARED ROOT, and the
    tool does not own that root.

    The shared root is the operator's: it is created once, outside the
    developer's home, and everything the agent reaches under it is granted
    `rX` — traverse, never a write. `apply` never creates or chmods it, because
    state the journal does not record is state `rollback` cannot put back.
    """

    def test_apply_refuses_before_it_writes_anything(self, tree, quiet):
        """A missing required toolchain is a refusal, not a warning.

        The playbook must not run: a half-provisioned host that looks successful
        is exactly what this is here to prevent.
        """
        shutil.rmtree(tree.shared / 'mise')
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'required shared path is missing' in str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook never ran'

    def test_apply_refuses_an_optional_toolchain_that_is_not_a_directory(self, tree, quiet):
        """OPTIONAL means "may be absent" — not "may be anything".

        A regular file at the declared path is a misconfiguration, and skipping
        it silently would hide it behind a successful `apply`.
        """
        (tree.shared / 'private').mkdir()
        (tree.shared / 'private' / 'tool').write_text('not a toolchain\n', encoding='utf-8')
        ctx = tree.context(toolchain_specs=('mise',), optional_toolchain_specs=('private/tool',))
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'optional shared path is not a directory' in str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook never ran'

    def test_apply_refuses_a_dangling_optional_symlink(self, tree, quiet):
        """A broken link is not an absent resource.

        `Path.exists()` follows the link, so a dangling symlink reads as
        absent. Skipping it as "absent, as declared" would report a broken
        installation as a successful `apply`.
        """
        (tree.shared / 'private').mkdir()
        (tree.shared / 'private' / 'tool').symlink_to(tree.shared / 'private' / 'nowhere')
        ctx = tree.context(toolchain_specs=('mise',), optional_toolchain_specs=('private/tool',))
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'optional shared path is not a directory' in str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook never ran'

    def test_the_shared_root_is_granted_traversal_and_nothing_more(self, tree):
        """The container is the HOST's: the agent traverses it and never writes it.

        The tool does not create it either — the operator does, once — so this
        tool never changes host state the journal could not undo.
        """
        # The shared root is closed to the agent: where the host's own
        # permissions open the way, there is no traverse grant of ours.
        tree.shared.chmod(0o700)
        ctx = tree.context()
        grants = [g for g in declared_grants(ctx) if g.path == str(tree.shared)]
        assert grants, 'the shared root is on the way to the toolchain'
        for grant in grants:
            assert grant.permissions == '--x', 'traverse, never a write'
            assert not grant.recursive, 'one entry, not a tree'

    def test_the_playbook_does_not_touch_the_shared_root(self):
        """Ownership and mode of the shared root are the host's business.

        A task that created or chmod'ed it would change state the journal does
        not record, so `rollback` could not put it back.
        """
        playbook = (REPO_ROOT / 'src' / 'agent_isolation' / 'ansible' / 'agent-account.yml').read_text(
            encoding='utf-8'
        )
        assert 'agent_shared_dirs' not in playbook
        assert 'Ensure the shared toolchain root exists' not in playbook


class TestStaleGrants:
    """A toolchain the operator drops must not keep the agent's entry.

    The entry IS the way the agent reaches the resource, so a resource nobody
    authorizes any more is still reachable: the agent keeps capabilities the
    configuration no longer declares. The journal remembers what was granted,
    and the next apply takes back what is no longer declared.
    """

    def test_the_second_apply_takes_the_dropped_toolchain_back(self, tree, quiet):
        store = StateStore(tree.tmp / 'state')
        first = tree.context(toolchain_specs=('mise', 'bin'))
        quiet(build_provisioner(first, store).apply)

        second = tree.context(toolchain_specs=('mise',))
        quiet(build_provisioner(second, store).apply)
        grants = second.ansible.variables['agent_acl_grants']
        removed = [
            grant
            for grant in grants
            if grant.get('state') == 'absent' and grant['path'] == str(tree.shared / 'bin')
        ]
        assert removed, 'the dropped toolchain keeps the agent entry'
        # And the toolchain that IS still declared is granted again, not removed.
        kept = [
            grant
            for grant in grants
            if grant.get('state') != 'absent' and grant['path'] == str(tree.shared / 'mise')
        ]
        assert kept, grants

    def test_the_traverse_grant_on_a_dropped_way_is_taken_back(self, tree, quiet):
        """The intermediate directory that is no longer on the way to anything
        must not keep the `--x` the agent traversed it with."""
        nested = tree.shared / 'nested'
        deep = nested / 'deep'
        (deep / 'bin').mkdir(parents=True)
        (deep / 'bin' / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
        (deep / 'bin' / 'tool').chmod(0o755)
        # The host does NOT open the way itself, so the agent needs our `--x`.
        nested.chmod(0o700)
        store = StateStore(tree.tmp / 'state')
        first = tree.context(toolchain_specs=('nested/deep',))
        quiet(build_provisioner(first, store).apply)

        second = tree.context(toolchain_specs=('mise',))
        quiet(build_provisioner(second, store).apply)
        grants = second.ansible.variables['agent_acl_grants']
        removed = [
            grant
            for grant in grants
            if grant.get('state') == 'absent' and grant['path'] == str(nested)
        ]
        assert removed, 'the dropped way keeps the traverse grant'

    def test_the_journal_remembers_what_was_granted(self, tree, quiet):
        store = StateStore(tree.tmp / 'state')
        ctx = tree.context(toolchain_specs=('mise',))
        quiet(build_provisioner(ctx, store).apply)
        saved = State.from_json(store.path.read_text())
        paths = {record.path for record in saved.grants}
        assert str(tree.shared / 'mise') in paths, saved.grants
        assert all(record.entity and record.etype for record in saved.grants)

    def test_a_dry_run_records_no_grants(self, tree, quiet):
        """A plan changes nothing, so it must not leave a record of grants that
        were never written."""
        store = StateStore(tree.tmp / 'state')
        ctx = tree.context(toolchain_specs=('mise',), dry_run=True)
        quiet(build_provisioner(ctx, store).apply)
        saved = State.from_json(store.path.read_text())
        assert saved.grants == [], 'the plan recorded grants it never wrote'


class TestTheBaselineFollowsTheObservations:
    """The baseline is recorded when the plan is REALISED, not before it is read.

    The record says what this tool CREATED, and `rollback` believes it: a
    "created" written for an account this script never created makes a later
    rollback delete somebody else's account — the record is STICKY, so the
    mistake survives every later apply. So the plan is computed first (it is a
    reading of the host), and the record is written only once every reading has
    succeeded and the first mutation is about to happen.
    """

    def _unreadable_worktree(self, ctx, tree):
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(tree.wt)), Result(1, '', 'permission denied')),
        )

    def test_an_observation_failure_records_no_ownership(self, tree, quiet):
        """The host could not be observed, so nothing is claimed about it."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        self._unreadable_worktree(ctx, tree)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            quiet(build_provisioner(ctx, store).apply)
        saved = State.from_json(store.path.read_text()) if store.path.exists() else State()
        assert not saved.owned, saved.owned

    def test_an_account_created_after_a_failed_apply_is_not_removed_by_a_rollback(
        self, tree, quiet
    ):
        """The whole chain the early record used to break.

        The apply failed while it observed the host, so it created nothing. An
        administrator then creates the account by hand, and a later rollback
        must not delete it: the tool never created it.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        self._unreadable_worktree(ctx, tree)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            quiet(build_provisioner(ctx, store).apply)

        # The administrator creates the account by hand, and the host can be
        # observed again.
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 2001, 2001, str(tree.agent_home), '/bin/bash')
        ctx.accounts.groups[AGENT] = GroupEntry(AGENT, 2001, ())
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        quiet(build_provisioner(ctx, store).apply)

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') == 'adopted', saved.owned
        rollback = build_rollback(ctx, store)
        quiet(rollback._account_and_groups, ctx.accounts.passwd(AGENT))
        assert not ctx.ansible.variables['agent_remove_user'], 'a hand-made account would be deleted'


class TestTheReservedUid:
    """The uid the account WILL have is decided before the grants are calculated.

    A uid that is in no passwd database is not a uid nobody owns: the files of a
    deleted account keep its numbers, and the next account created takes them.
    So the number is not predicted — it is reserved, and the account is created
    WITH it. Then the calculation and the account are the same identity, and a
    directory the agent will own is caught by the preflight instead of
    discovered afterwards.
    """

    def test_the_account_is_created_with_the_reserved_uid(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        expected = the_reserved_uid(ctx.cfg, ctx.accounts)
        quiet(build_provisioner(ctx, store).apply)
        variables = ctx.ansible.calls[0]['variables']
        assert variables['agent_uid'] == expected, variables['agent_uid']

    def test_the_reserved_uid_is_free_on_the_host(self, tree, quiet):
        """A uid that is taken would hand the account somebody's files."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        reserved = ctx.ansible.calls[0]['variables']['agent_uid']
        taken = {entry.uid for entry in ctx.accounts.all_passwd()}
        assert reserved not in taken, reserved

    def test_the_reserved_uid_is_the_agent_in_the_acl_reader(self, tree):
        """A numeric ACL entry for the reserved uid is an entry for the AGENT.

        The reader resolves a uid through the name the caller gives it, and the
        caller maps the reserved uid to the agent's name — so an entry the
        kernel still holds under a number is recognised as the agent's own.
        The PRODUCTION reader is the one that resolves names, so this test
        builds the provisioner the way `bootstrap` does — without the fake.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        provisioner = Provisioner(ctx.cfg, ctx.runner, ctx.accounts, ctx.git, ctx.ansible, store)
        expected = the_reserved_uid(ctx.cfg, ctx.accounts)
        reserved = provisioner._planned_agent_uid(None)
        assert reserved == expected, reserved
        # The account does not exist yet, so the provisioner is told which
        # number it WILL have — the same way `apply` tells it.
        provisioner._planned_uid = reserved
        assert provisioner.acls.user_name(reserved) == AGENT
        # A number that is not the reserved one is nobody — even when the
        # machine the test runs on happens to have an account by that name.
        assert provisioner.acls.user_name(0) != AGENT, 'a number that is not the reserved one is nobody'

    def test_a_shared_directory_owned_by_the_reserved_uid_is_refused(self, tree, quiet, monkeypatch):
        """The agent would own a toolchain it is supposed to only read.

        The owner of a directory writes it as its owner, whatever the mode says
        — so a shared toolchain the future agent owns is a toolchain the agent
        can replace. The uid is known now, so the preflight sees it.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        reserved = the_reserved_uid(ctx.cfg, ctx.accounts)
        real_stat = os.stat

        def fake_stat(path, *args, **kwargs):
            status = real_stat(path, *args, **kwargs)
            if isinstance(path, (str, os.PathLike)) and os.fspath(path) == str(tree.shared / 'mise'):
                return os.stat_result(
                    (
                        status.st_mode,
                        status.st_ino,
                        status.st_dev,
                        status.st_nlink,
                        reserved,
                        status.st_gid,
                        status.st_size,
                        status.st_atime,
                        status.st_mtime,
                        status.st_ctime,
                    )
                )
            return status

        monkeypatch.setattr(os, 'stat', fake_stat)
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        message = str(caught.value)
        assert f'is owned by {AGENT}' in message, message
        assert ctx.ansible.calls == [], 'a refused host was provisioned anyway'

    def test_an_adopted_account_keeps_the_uid_it_has(self, tree, quiet):
        """An existing account is not renumbered: only a NEW account is created
        with the reserved uid."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        for call in ctx.ansible.calls:
            assert 'agent_uid' not in call['variables'], call['variables']


class TestThePrivateGroupIsNamed:
    """The primary group is the private one, BY NAME.

    `useradd`'s own choice is the HOST's business: with USERGROUPS_ENAB set to
    `no`, or with a configured default group, the account would get a primary
    group nobody here named — and the calculation that decides what the agent
    may write is done for a NAMED identity. So the group is declared, and the
    account is given it explicitly.
    """

    def test_the_private_group_is_declared_for_a_new_account(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        variables = ctx.ansible.calls[0]['variables']
        assert variables['agent_create_own_group'] is True, variables
        assert variables['agent_own_group_exists'] is False, variables

    def test_the_private_group_is_not_declared_when_it_is_there(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        variables = ctx.ansible.calls[0]['variables']
        assert variables['agent_own_group_exists'] is True, variables
        assert variables['agent_create_own_group'] is False, variables

    def test_the_declaration_is_calculated_for_the_private_group(self, tree, quiet):
        """The primary group of a new account is the private one, and the
        declaration is calculated for the identity that has it."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        quiet(provisioner.apply)
        assert AGENT in provisioner._declared_agent_groups(), provisioner._declared_agent_groups()

    def test_an_adopted_account_is_moved_onto_the_private_group(self, tree, quiet):
        """An account whose primary group is PRIVILEGED is moved onto the private
        one — and that group has to exist first, or `usermod` refuses."""
        ctx = tree.context(roots=(tree.wt,))
        # The primary group is the privileged `docker`, and the account has no
        # group of its own — the shape a hand-made account has.
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 2001, 969, str(tree.agent_home), '/bin/bash')
        ctx.accounts.groups.pop(AGENT, None)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        variables = ctx.ansible.calls[0]['variables']
        updates = [u for u in variables['agent_user_updates'] if 'primary_group' in u]
        assert updates, variables['agent_user_updates']
        assert updates[0]['primary_group'] == AGENT, updates
        assert variables['agent_create_own_group'] is True, variables
        assert variables['agent_own_group_exists'] is False, variables


class TestTheReservedNumbers:
    """The uid AND the gid are reserved, and the files decide what is free.

    A number that is in no database is not a number nobody owns: the files of
    a deleted account keep them. So the reservation asks the FILES — the scope
    this apply touches — which numbers still own something, and skips them.
    The gid matters as much as the uid: a group that owns a directory opens it
    for every member, and the agent is a member.
    """

    def _stale(self, tree, monkeypatch, uid=None, gid=None):
        """A leftover file in the scope, owned by numbers no database knows."""
        leftover = tree.tmp / 'leftover'
        leftover.write_text('old', encoding='utf-8')
        real_lstat = os.lstat

        def fake_lstat(path, *args, **kwargs):
            status = real_lstat(path, *args, **kwargs)
            if os.fspath(path) == str(leftover):
                return os.stat_result(
                    (
                        status.st_mode,
                        status.st_ino,
                        status.st_dev,
                        status.st_nlink,
                        status.st_uid if uid is None else uid,
                        status.st_gid if gid is None else gid,
                        status.st_size,
                        status.st_atime,
                        status.st_mtime,
                        status.st_ctime,
                    )
                )
            return status

        monkeypatch.setattr(os, 'lstat', fake_lstat)
        return leftover

    def test_a_uid_that_owns_a_leftover_file_is_not_reserved(self, tree, quiet, monkeypatch):
        """The number is free in the passwd database — and still owns a file."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        # The number that WOULD be free — on this host, not on the machine the
        # test was written on. The leftover file claims it, and the
        # reservation has to give the next one.
        candidate = the_reserved_uid(ctx.cfg, ctx.accounts)
        self._stale(tree, monkeypatch, uid=candidate)
        expected = the_reserved_uid(ctx.cfg, ctx.accounts)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        reserved = ctx.ansible.calls[0]['variables']['agent_uid']
        assert reserved != candidate, 'the agent would inherit the leftover file'
        assert reserved == expected, reserved

    def test_a_gid_that_owns_a_leftover_file_is_not_reserved(self, tree, quiet, monkeypatch):
        """The group is created with a gid, and the gid owns a leftover file."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        candidate = the_reserved_gid(ctx.cfg, ctx.accounts)
        self._stale(tree, monkeypatch, gid=candidate)
        expected = the_reserved_gid(ctx.cfg, ctx.accounts)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        reserved = ctx.ansible.calls[0]['variables']['agent_gid']
        assert reserved != candidate, 'the group would own the leftover file'
        assert reserved == expected, reserved

    def test_the_private_group_is_created_with_the_reserved_gid(self, tree, quiet):
        """The gid is OURS, not whatever `groupadd` would pick."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        expected = the_reserved_gid(ctx.cfg, ctx.accounts)
        quiet(build_provisioner(ctx, store).apply)
        variables = ctx.ansible.calls[0]['variables']
        assert variables['agent_gid'] == expected, variables
        taken = {group.gid for group in ctx.accounts.all_groups()}
        assert variables['agent_gid'] not in taken, variables['agent_gid']

    def test_the_reserved_gid_is_the_private_group_in_the_acl_reader(self, tree):
        """A numeric ACL entry for the reserved gid is an entry for the GROUP.

        The group does not exist yet, so the reader cannot ask the database
        about its gid — the caller tells it, exactly as it tells it the
        agent's uid.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        provisioner = Provisioner(ctx.cfg, ctx.runner, ctx.accounts, ctx.git, ctx.ansible, store)
        expected = the_reserved_gid(ctx.cfg, ctx.accounts)
        reserved = provisioner._planned_agent_gid()
        # `apply` reserves it BEFORE the calculation; this is the same step.
        provisioner._planned_gid = reserved
        assert reserved == expected, reserved
        assert provisioner.acls.group_name(reserved) == AGENT
        assert provisioner.acls.group_name(reserved + 1) != AGENT

    def test_the_reserved_numbers_are_not_claimed_when_they_are_owned(self, tree, quiet):
        """The reservation is a property of the host, not a constant."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        variables = ctx.ansible.calls[0]['variables']
        taken_uids = {entry.uid for entry in ctx.accounts.all_passwd()}
        assert variables['agent_uid'] not in taken_uids, variables['agent_uid']


class TestThePasswordStateIsReadOnce:
    """The password state is OBSERVED once, and the plan and the journal agree.

    Two reads of the same question can answer differently — the account may be
    locked by somebody else in between — and then the journal would describe a
    state the plan did not see.
    """

    def test_the_password_state_is_read_once(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent P 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        reads = [c for c in ctx.runner.commands() if c.startswith('passwd --status')]
        assert len(reads) == 1, reads


class TestTheSudoersIsCheckedBeforeTheRecord:
    """The rule is validated BEFORE the baseline is recorded.

    The record is sticky: `rollback` believes it. A rule this apply refuses
    — a symlink, a file somebody else wrote, a rule that does not parse —
    must not leave a "created" for an account the apply never made.
    """

    def _refused(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        target = tree.tmp / 'real-sudoers'
        target.write_text(ctx.cfg.sudoers_rule, encoding='utf-8')
        link = tree.tmp / 'sudoers-link'
        link.symlink_to(target)
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': link})
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            quiet(build_provisioner(ctx, store).apply)
        saved = State.from_json(store.path.read_text()) if store.path.exists() else State()
        return ctx, saved

    def test_a_refused_sudoers_records_no_ownership(self, tree, quiet):
        _ctx, saved = self._refused(tree, quiet)
        assert not saved.owned, saved.owned

    def test_a_refused_sudoers_stops_the_playbook(self, tree, quiet):
        ctx, _saved = self._refused(tree, quiet)
        assert ctx.ansible.calls == [], 'a refused rule was provisioned anyway'

    def test_an_unparseable_rule_records_no_ownership(self, tree, quiet):
        """The rule does not parse: the refusal happens before the record."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('visudo',), Result(1, '', 'syntax error')),)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            quiet(build_provisioner(ctx, store).apply)
        saved = State.from_json(store.path.read_text()) if store.path.exists() else State()
        assert not saved.owned, saved.owned
        assert ctx.ansible.calls == [], 'a refused rule was provisioned anyway'


class TestObservationsBeforeMutation:
    """The grant observations are taken BEFORE the host is touched.

    The declaration is a calculation over the host's own facts, and a fact that
    cannot be read is a REFUSAL, not a guess. Taken after the first mutation the
    refusal came too late: the account, the groups and the private directories
    were already in place, and the apply stopped with the host half
    provisioned. So the declaration is computed once, up front, and the same
    immutable answer is what both playbook phases are given.
    """

    def test_an_unreadable_worktree_acl_stops_the_apply_before_the_playbook(self, tree, quiet):
        """A root whose ACL cannot be read has NO facts, and a declaration cannot
        be calculated on a guess. The host must be untouched: no account, no
        group, no playbook phase."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(tree.wt)), Result(1, '', 'permission denied')),
        )
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            quiet(build_provisioner(ctx, store).apply)
        assert ctx.ansible.calls == [], 'the playbook ran on a host whose facts could not be read'

    def test_the_declaration_is_computed_before_the_first_playbook_phase(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        seen = []
        original = provisioner._grant_facts

        def spy(common_dirs):
            seen.append(len(ctx.ansible.calls))
            return original(common_dirs)

        provisioner._grant_facts = spy
        quiet(provisioner.apply)
        assert seen == [0], 'the facts were read after the playbook had already run'

    def test_the_declaration_is_computed_once_and_both_phases_share_it(self, tree, quiet):
        """One declaration, computed once: the identity phase carries none of it,
        and the ACL phase carries exactly the one that was computed."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        assert len(ctx.ansible.calls) == 2, ctx.ansible.calls
        identity, acl_phase = ctx.ansible.calls
        assert identity['variables']['agent_acl_grants'] == []
        assert acl_phase['variables']['agent_acl_grants'], 'the ACL phase carries no grants'

    def test_the_common_git_directory_is_resolved_once_per_root(self, tree, quiet):
        """Git is asked ONCE per root.

        The facts and the declaration must name the SAME store: a linked
        worktree's `.git` pointer that moves between the two questions would
        otherwise make them name two different ones — and the writable
        metadata grants would be written for a store nothing was read from.
        """
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        asked = [command for command in ctx.runner.commands() if '--git-common-dir' in command]
        assert len(asked) == 1, asked


class TestSymlinkedRoot:
    """A root named through a symlink is ONE worktree, and the tools must agree.

    Git reports the common directory of the REAL path. A tool that compared the
    typed path with it would answer about a worktree that does not exist: the
    default entry on the common directory would be skipped, `apply` would write
    no entry, and `check` would then ask for one nobody wrote. So the root is
    resolved once — when the configuration is validated — and everything
    downstream names the same real path: the grants, the journal, and the
    snapshots a rollback restores.
    """

    def test_apply_check_and_rollback_agree_on_a_symlinked_root(self, tree, tmp_path, quiet):
        link = tmp_path / 'link'
        link.symlink_to(tree.wt, target_is_directory=True)
        store = StateStore(tree.tmp / 'state')
        ctx = tree.context(roots=(link,))
        assert ctx.cfg.roots == (tree.wt,), 'the root is resolved once, at the configuration'
        quiet(build_provisioner(ctx, store).apply)

        # The journal names the REAL path: a rollback restores that path, and a
        # later apply compares that path with what it declares.
        saved = State.from_json(store.path.read_text())
        paths = {record.path for record in saved.grants}
        assert str(tree.wt) in paths, saved.grants
        assert str(link) not in paths, 'the journal must name the real path'

        # `check` compares the journal with what it declares: the same worktree,
        # so nothing is stale.
        checker = build_checker(tree.context(roots=(link,)))
        _, out, _ = quiet(checker._stale_grants)
        assert 'FAIL' not in out, out
        assert 'UNVERIFIED' not in out, out

        # And a rollback finds the snapshot it took.
        restore_ctx = tree.context(roots=(link,))
        _, out, _ = quiet(build_rollback(restore_ctx, store).run)
        restored = [c for c in restore_ctx.runner.commands() if c.startswith('setfacl --restore')]
        assert restored, 'rollback did not restore any snapshot'


class TestTheOwnershipScanFailsClosed:
    """A scan that could not finish does not produce a reservation.

    The reservation promises a number nobody owns. A scope that was only PARTLY
    read cannot promise that: an unreadable directory may hold the files of a
    deleted account, and a number that owns them is exactly the number the
    reservation must not hand out. So an incomplete scan is a REFUSAL — and a
    refusal leaves the host untouched.

    Three answers have to stay apart: the scope is NOT THERE (nothing to read,
    nothing to refuse), the scope CANNOT BE READ (a refusal), and the scan
    simply did not finish (also a refusal).
    """

    def _host(self, tree, **kwargs):
        """A host whose agent does not exist yet — so the numbers ARE reserved."""
        kwargs.setdefault('roots', (tree.wt,))
        kwargs.setdefault('agent_exists', False)
        return tree.context(**kwargs)

    def test_a_directory_that_cannot_be_listed_stops_the_apply(self, tree, quiet, monkeypatch):
        """A directory of the scope that cannot be read: `os.walk` skips it."""
        ctx = self._host(tree)
        locked = tree.shared / 'locked'
        locked.mkdir()
        (locked / 'leftover').write_text('old', encoding='utf-8')
        real_scandir = os.scandir

        def fake_scandir(path='.'):
            if os.fspath(path) == str(locked):
                raise PermissionError(13, 'Permission denied', str(locked))
            return real_scandir(path)

        monkeypatch.setattr(os, 'scandir', fake_scandir)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'ownership scope' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook ran on a host whose ownership could not be read'

    def test_a_file_that_cannot_be_read_stops_the_apply(self, tree, quiet, monkeypatch):
        """A file of the scope whose ownership cannot be read."""
        ctx = self._host(tree)
        leftover = tree.shared / 'leftover'
        leftover.write_text('old', encoding='utf-8')
        real_lstat = os.lstat

        def fake_lstat(path, *args, **kwargs):
            if os.fspath(path) == str(leftover):
                raise PermissionError(13, 'Permission denied', str(leftover))
            return real_lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'lstat', fake_lstat)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'ownership' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook ran on a host whose ownership could not be read'

    def test_a_scope_that_cannot_be_resolved_stops_the_apply(self, tree, quiet, monkeypatch):
        """The scope cannot even be NAMED: that is a refusal, not an empty scope."""
        ctx = self._host(tree)
        real_resolve = pathlib.Path.resolve
        shared = pathlib.Path(ctx.cfg.shared_root)

        def fake_resolve(self, *args, **kwargs):
            if self == shared:
                raise OSError(5, 'Input/output error', str(self))
            return real_resolve(self, *args, **kwargs)

        monkeypatch.setattr(pathlib.Path, 'resolve', fake_resolve)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'ownership scope' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook ran on a host whose ownership could not be read'

    def test_a_scope_that_is_not_a_directory_stops_the_apply(self, tree, quiet):
        """The scope is there, and it is not a directory: nothing can be read."""
        ctx = self._host(
            tree,
            shared_root=tree.tmp / 'not-a-directory',
            sdk_dir_spec=None,
            toolchain_specs=(),
        )
        (tree.tmp / 'not-a-directory').write_text('x', encoding='utf-8')
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'ownership scope' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook ran on a host whose ownership could not be read'

    def test_a_scope_that_is_not_there_is_not_a_refusal(self, tree, quiet):
        """Nothing there is nothing to read — not a failure to read."""
        ctx = self._host(
            tree,
            shared_root=tree.tmp / 'nowhere',
            sdk_dir_spec=None,
            toolchain_specs=(),
        )
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        assert ctx.ansible.calls, 'the apply did not run'

    def test_a_failed_scan_is_not_cached(self, tree, quiet, monkeypatch):
        """A half-read scope is not remembered as the answer."""
        ctx = self._host(tree)
        locked = tree.shared / 'locked'
        locked.mkdir()
        real_scandir = os.scandir
        failing = {'on': True}

        def fake_scandir(path='.'):
            if failing['on'] and os.fspath(path) == str(locked):
                raise PermissionError(13, 'Permission denied', str(locked))
            return real_scandir(path)

        monkeypatch.setattr(os, 'scandir', fake_scandir)
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        with pytest.raises(AgentAccountError):
            provisioner._stale_owner_ids()
        assert provisioner._stale_owners is None, 'the incomplete scan was cached'
        failing['on'] = False
        uids, gids = provisioner._stale_owner_ids()
        assert isinstance(uids, frozenset) and isinstance(gids, frozenset)


class TestTheReservedGid:
    """The gid is reserved against everything that already holds one.

    A gid is TAKEN when the group database names it, when it is the PRIMARY
    gid of an account — a passwd entry may name a gid no group record carries,
    and that number still owns the account's files — when it is root's group,
    or when the files of the scope say so. The private group of the agent is a
    group the agent is a MEMBER of: a number that already owns something opens
    that something for every member of the group.
    """

    def _host(self, tree, **kwargs):
        kwargs.setdefault('roots', (tree.wt,))
        kwargs.setdefault('agent_exists', False)
        return tree.context(**kwargs)

    def _reserved(self, ctx, quiet):
        store = StateStore(ctx.cfg.state_dir)
        quiet(build_provisioner(ctx, store).apply)
        return ctx.ansible.calls[0]['variables']['agent_gid']

    def test_the_primary_gid_of_an_account_is_not_reserved(self, tree, quiet):
        """The developer's primary gid, with NO group record carrying it."""
        ctx = self._host(tree)
        ctx.accounts.users[DEV] = PasswdEntry(DEV, 1000, 1001, str(tree.home), '/bin/bash')
        reserved = self._reserved(ctx, quiet)
        assert reserved != 1001, "the agent would join a group that already holds the developer's files"
        assert reserved == 1002, reserved

    def test_a_gid_of_the_group_database_is_not_reserved(self, tree, quiet):
        ctx = self._host(tree)
        ctx.accounts.groups['tools'] = GroupEntry('tools', 1001, ())
        reserved = self._reserved(ctx, quiet)
        assert reserved != 1001, reserved
        assert reserved == 1002, reserved

    def test_the_root_group_is_never_reserved(self, tree, quiet):
        """gid 0 is root's group: it is never free, and it is said so."""
        ctx = self._host(tree)
        provisioner = build_provisioner(ctx, StateStore(ctx.cfg.state_dir))
        assert 0 in provisioner._taken_gids()
        reserved = self._reserved(ctx, quiet)
        assert reserved != 0, reserved

    def test_an_existing_private_group_keeps_its_gid(self, tree, quiet):
        """The group is there: its gid is its own, and nothing is reserved."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        variables = ctx.ansible.calls[0]['variables']
        assert variables['agent_own_group_exists'] is True, variables
        assert variables['agent_create_own_group'] is False, variables
        assert 'agent_gid' not in variables, variables.get('agent_gid')
        assert ctx.accounts.group(AGENT).gid == 2001, ctx.accounts.group(AGENT)


class TestTheGidIsReservedOnlyWhenTheGroupIsCreated:
    """A gid nobody will use is a number nobody asked for.

    The reservation is a decision about an identity THIS apply creates. When
    the private group exists already — or is not needed at all — there is no
    identity to reserve: the scan would only make this apply refuse a host
    over a number that is never used, and the ACL reader would map a gid to a
    group this apply does not create.
    """

    def test_no_gid_is_reserved_when_the_private_group_exists(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        quiet(provisioner.apply)
        assert provisioner._planned_gid is None
        assert 'agent_gid' not in ctx.ansible.calls[0]['variables']

    def test_the_scope_is_not_scanned_when_the_private_group_exists(self, tree, quiet, monkeypatch):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)

        def refuse():
            raise AssertionError('the ownership scope was scanned for a group that is not created')

        monkeypatch.setattr(provisioner, '_ownership_roots', refuse)
        quiet(provisioner.apply)

    def test_the_acl_reader_maps_no_speculative_gid(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = Provisioner(ctx.cfg, ctx.runner, ctx.accounts, ctx.git, ctx.ansible, store)
        quiet(provisioner.apply)
        assert provisioner._planned_gid is None
        assert provisioner.acls.group_name(1001) != AGENT


class TestTheSudoersIsRecordedAfterItIsInstalled:
    """The ownership is a fact about a file that IS THERE.

    The record is sticky: `rollback` believes it, and a rollback that removes a
    file this apply never installed removes somebody else's rule. So the claim
    is written after the rename, and a failure before it leaves no claim.
    """

    def test_the_ownership_is_recorded_after_the_file_is_installed(self, tree, quiet, monkeypatch):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        seen = []
        original = provisioner.journal.owned

        def spy(key, how):
            seen.append((key, ctx.cfg.sudoers_path.exists()))
            original(key, how)

        monkeypatch.setattr(provisioner.journal, 'owned', spy)
        quiet(provisioner.apply)
        sudoers = [entry for entry in seen if entry[0] == 'sudoers']
        assert sudoers, 'the sudoers file was never recorded'
        assert all(installed for _key, installed in sudoers), sudoers
        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('sudoers') in ('created', 'adopted'), saved.owned

    def test_a_failed_install_records_no_ownership(self, tree, quiet, monkeypatch):
        """The rename fails: the file is not there, so nothing is owned."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        real_replace = os.replace

        def failing_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                raise OSError(5, 'Input/output error', str(destination))
            return real_replace(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'replace', failing_replace)
        with pytest.raises(OSError):
            quiet(build_provisioner(ctx, store).apply)
        saved = State.from_json(store.path.read_text()) if store.path.exists() else State()
        assert 'sudoers' not in saved.owned, saved.owned

    def test_the_rule_is_validated_once(self, tree, quiet):
        """The bytes that are installed are the bytes that were validated."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        checks = [command for command in ctx.runner.commands() if command.startswith('visudo')]
        assert len(checks) == 1, checks


class TestTheScopeRootIsReadToo:
    """The ROOT of a scope belongs to the scope.

    `os.walk` yields the root as its first entry, but the entries below it are
    what the scan read: the directory that holds the homes owns the homes, and
    a directory owned by the number of a DELETED account is as much a leftover
    as the files under it. The agent that inherited that number would own the
    directory the homes live in — and a directory it owns can be replaced.
    """

    def _host(self, tree, **kwargs):
        kwargs.setdefault('roots', (tree.wt,))
        kwargs.setdefault('agent_exists', False)
        return tree.context(**kwargs)

    def _host_with_its_own_homes(self, tree, **kwargs):
        """A host whose homes live in a directory of their own.

        The shared root is a SIBLING of that directory, not a child of it, so
        the shared root is not among the entries of the homes scope. Only the
        root of the shared scope itself can reveal who owns it.
        """
        home = tree.tmp / 'homes' / 'devel'
        home.mkdir(parents=True, mode=0o700)
        home.chmod(0o700)
        return self._host(tree, dev_home=home, **kwargs)

    def _owned_by(self, monkeypatch, path, uid=None, gid=None):
        """The path appears to be owned by numbers no database knows."""
        target = str(path.resolve())
        real_lstat = os.lstat

        def fake_lstat(candidate, *args, **kwargs):
            status = real_lstat(candidate, *args, **kwargs)
            if os.fspath(candidate) == target:
                return os.stat_result(
                    (
                        status.st_mode,
                        status.st_ino,
                        status.st_dev,
                        status.st_nlink,
                        status.st_uid if uid is None else uid,
                        status.st_gid if gid is None else gid,
                        status.st_size,
                        status.st_atime,
                        status.st_mtime,
                        status.st_ctime,
                    )
                )
            return status

        monkeypatch.setattr(os, 'lstat', fake_lstat)

    def _reserved(self, ctx, quiet):
        store = StateStore(ctx.cfg.state_dir)
        quiet(build_provisioner(ctx, store).apply)
        variables = ctx.ansible.calls[0]['variables']
        return variables['agent_uid'], variables['agent_gid']

    def test_the_owner_of_the_homes_parent_is_not_reserved(self, tree, quiet, monkeypatch):
        ctx = self._host(tree)
        self._owned_by(monkeypatch, tree.tmp, uid=1001)
        uid, _gid = self._reserved(ctx, quiet)
        assert uid != 1001, 'the agent would own the directory the homes live in'
        assert uid == 1002, uid

    def test_the_group_of_the_homes_parent_is_not_reserved(self, tree, quiet, monkeypatch):
        ctx = self._host(tree)
        self._owned_by(monkeypatch, tree.tmp, gid=1001)
        _uid, gid = self._reserved(ctx, quiet)
        assert gid != 1001, 'the agent group would own the directory the homes live in'
        assert gid == 1002, gid

    def test_the_owner_of_the_shared_root_is_not_reserved(self, tree, quiet, monkeypatch):
        ctx = self._host_with_its_own_homes(tree)
        self._owned_by(monkeypatch, tree.shared, uid=1001)
        uid, _gid = self._reserved(ctx, quiet)
        assert uid != 1001, uid
        assert uid == 1002, uid

    def test_the_group_of_the_shared_root_is_not_reserved(self, tree, quiet, monkeypatch):
        ctx = self._host_with_its_own_homes(tree)
        self._owned_by(monkeypatch, tree.shared, gid=1001)
        _uid, gid = self._reserved(ctx, quiet)
        assert gid != 1001, gid
        assert gid == 1002, gid


class TestTheSudoersIsJournaledBeforeTheDirectorySync:
    """The file and the claim are written together, or the claim is written first.

    The rename makes the file real; the fsync of the directory makes the RENAME
    durable. A failure between the two leaves the file installed — and the
    journal has to say so, or a rollback does not know the file is ours.
    """

    def test_a_failed_directory_sync_leaves_no_unjournaled_file(self, tree, quiet, monkeypatch):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        real_open = os.open
        real_fsync = os.fsync
        directory = {}

        def tracking_open(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if os.fspath(path) == str(ctx.cfg.sudoers_path.parent):
                directory['fd'] = fd
            return fd

        def failing_fsync(fd):
            if fd == directory.get('fd'):
                raise OSError(5, 'Input/output error', 'the directory')
            return real_fsync(fd)

        monkeypatch.setattr(os, 'open', tracking_open)
        monkeypatch.setattr(os, 'fsync', failing_fsync)
        with pytest.raises(OSError):
            quiet(build_provisioner(ctx, store).apply)
        assert ctx.cfg.sudoers_path.exists(), 'the file was installed and nobody owns it'
        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('sudoers') == 'created', saved.owned


class TestTheSudoersIsRecoverable:
    """The file and the claim are ONE operation.

    The claim is written after the rename, so the two can disagree for exactly
    one reason: the record could not be persisted. Then the installation is
    taken back — the file this apply created goes, and the host is what it was
    — or, for a file this apply only adopted, the file stays and the next
    apply records it as adopted. There is never an installed file the journal
    knows nothing about.
    """

    def _host(self, tree, **kwargs):
        kwargs.setdefault('roots', (tree.wt,))
        return tree.context(**kwargs)

    def _private_places(self, ctx):
        """The private directories a take-back may have left behind."""
        return list(ctx.cfg.sudoers_path.parent.glob('.agent-isolation-taken-back.*'))

    def _claim_that_cannot_be_recorded(self, provisioner, monkeypatch):
        """The claim of the sudoers file fails; the other claims still land."""
        original = provisioner.journal.owned

        def failing_owned(key, how):
            if key == 'sudoers':
                raise OSError(28, 'No space left on device', 'the journal')
            original(key, how)

        monkeypatch.setattr(provisioner.journal, 'owned', failing_owned)

    def test_the_installed_file_is_taken_back_when_the_claim_fails(self, tree, quiet, monkeypatch):
        """The claim cannot be written: the file this apply created goes back."""
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        with pytest.raises(OSError):
            quiet(provisioner.apply)
        assert not ctx.cfg.sudoers_path.exists(), 'the file was installed and nobody owns it'
        saved = State.from_json(store.path.read_text())
        assert 'sudoers' not in saved.owned, saved.owned

    def test_the_installed_file_is_taken_back_when_the_persist_fails(self, tree, quiet, monkeypatch):
        """The claim is written, and the STATE FILE cannot be persisted."""
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_save = store.save

        def failing_save(state):
            if 'sudoers' in state.owned:
                raise OSError(28, 'No space left on device', str(store.path))
            return real_save(state)

        monkeypatch.setattr(store, 'save', failing_save)
        with pytest.raises(OSError):
            quiet(provisioner.apply)
        assert not ctx.cfg.sudoers_path.exists(), 'the file was installed and nobody owns it'
        saved = State.from_json(store.path.read_text())
        assert 'sudoers' not in saved.owned, saved.owned

    def test_an_adopted_file_stays_and_the_next_apply_records_it(self, tree, quiet, monkeypatch):
        """The file was there BEFORE: it is not this script's to take back.

        The next apply finds the very same rule and records it as adopted —
        which is what `rollback` does with an adopted file anyway.
        """
        ctx = self._host(tree)
        path = ctx.cfg.sudoers_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(ctx.cfg.sudoers_rule + "\n", encoding='utf-8')
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        with pytest.raises(OSError):
            quiet(provisioner.apply)
        assert path.exists(), 'the file was there before the apply; it is not this script to remove'
        assert path.read_text(encoding='utf-8').strip() == ctx.cfg.sudoers_rule
        quiet(build_provisioner(ctx, store).apply)
        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('sudoers') == 'adopted', saved.owned

    def test_a_file_that_replaced_ours_is_put_back_and_not_deleted(self, tree, quiet, monkeypatch):
        """Somebody else replaces the file while it is being taken back.

        The file that is moved aside is the one that is inspected, so a file
        that is not this script's is put back — never deleted.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_rename = os.rename

        def replacing_rename(source, destination, *args, **kwargs):
            if os.fspath(source) == str(ctx.cfg.sudoers_path):
                # Somebody else puts their own rule there just before the
                # file of this apply is moved aside.
                ctx.cfg.sudoers_path.chmod(0o600)
                ctx.cfg.sudoers_path.write_text('somebody else\n', encoding='utf-8')
            return real_rename(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'rename', replacing_rename)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'not this script' in str(caught.value), str(caught.value)
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was deleted'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else\n'
        assert self._private_places(ctx) == [], self._private_places(ctx)

    def test_a_file_with_the_same_rule_and_another_inode_is_not_deleted(self, tree, quiet, monkeypatch):
        """Somebody else puts a DIFFERENT file there that holds the same rule.

        The bytes are not proof: a look-alike is still somebody else's file. The
        take-back decides by IDENTITY — the device and the inode of the file
        this apply installed — so a replacement is put back, not removed.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_rename = os.rename
        installed = {}

        def replacing_rename(source, destination, *args, **kwargs):
            if os.fspath(source) == str(ctx.cfg.sudoers_path) and 'status' not in installed:
                installed['status'] = os.lstat(ctx.cfg.sudoers_path)
                # Another file, with the very same rule in it.
                ctx.cfg.sudoers_path.unlink()
                ctx.cfg.sudoers_path.write_text(ctx.cfg.sudoers_rule + "\n", encoding='utf-8')
                installed['other'] = os.lstat(ctx.cfg.sudoers_path)
            return real_rename(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'rename', replacing_rename)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'not this script' in str(caught.value), str(caught.value)
        assert installed['other'].st_ino != installed['status'].st_ino, 'the test did not replace the file'
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was deleted'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8').strip() == ctx.cfg.sudoers_rule
        assert self._private_places(ctx) == [], self._private_places(ctx)

    def test_a_symlink_to_the_rule_is_not_deleted(self, tree, quiet, monkeypatch):
        """Somebody else puts a LINK there whose target holds the rule.

        A link is not the file this apply installed, and the tool never looks
        through it: the entry is inspected as itself, so the target of the
        link is never read as the rule and never removed.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_rename = os.rename
        target = tree.tmp / 'somebody-elses-rule'

        def replacing_rename(source, destination, *args, **kwargs):
            if os.fspath(source) == str(ctx.cfg.sudoers_path) and not target.exists():
                target.write_text(ctx.cfg.sudoers_rule + "\n", encoding='utf-8')
                ctx.cfg.sudoers_path.unlink()
                os.symlink(target, ctx.cfg.sudoers_path)
            return real_rename(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'rename', replacing_rename)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'not this script' in str(caught.value), str(caught.value)
        assert ctx.cfg.sudoers_path.is_symlink(), 'the link of somebody else was deleted'
        assert os.readlink(ctx.cfg.sudoers_path) == str(target)
        assert target.exists(), 'the file the link pointed at was deleted'
        assert self._private_places(ctx) == [], self._private_places(ctx)

    def test_a_replacement_before_the_move_is_not_deleted(self, tree, quiet, monkeypatch):
        """The path is taken by somebody else BEFORE the file is moved aside.

        What is moved aside is then their file, not ours: it is put back where
        it was and never removed.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_rename = os.rename
        taken = {'done': False}

        def replacing_rename(source, destination, *args, **kwargs):
            if os.fspath(source) == str(ctx.cfg.sudoers_path) and not taken['done']:
                taken['done'] = True
                ctx.cfg.sudoers_path.chmod(0o600)
                ctx.cfg.sudoers_path.unlink()
                ctx.cfg.sudoers_path.write_text('somebody else\n', encoding='utf-8')
            return real_rename(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'rename', replacing_rename)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'not this script' in str(caught.value), str(caught.value)
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was deleted'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else\n'
        assert self._private_places(ctx) == [], self._private_places(ctx)

    def test_a_file_that_appeared_after_the_move_is_not_removed(self, tree, quiet, monkeypatch):
        """The path is taken while the file of this apply is moved aside.

        The file of this apply is moved into a place of its OWN — a private
        directory — and only there it is removed. The path itself is never
        touched, so a file that appeared there is not this script's to delete.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_open = os.open
        taken = {'done': False}

        def replacing_open(path, flags, *args, **kwargs):
            name = os.path.basename(os.fspath(path))
            if not taken['done'] and name == 'entry' and 'dir_fd' in kwargs:
                taken['done'] = True
                # Somebody else takes the path while the file of this apply is
                # moved aside and read.
                ctx.cfg.sudoers_path.write_text('somebody else\n', encoding='utf-8')
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(os, 'open', replacing_open)
        with pytest.raises(OSError):
            quiet(provisioner.apply)
        assert taken['done'], 'the file of this apply was never moved aside'
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was deleted'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else\n'
        assert self._private_places(ctx) == [], self._private_places(ctx)

    def test_the_file_that_took_the_name_of_ours_is_not_installed(self, tree, quiet, monkeypatch):
        """Somebody else takes the name of the file this apply wrote.

        The file this apply installs is the file it WROTE, and it knows that
        one by its DESCRIPTOR: the device and the inode of that very object.
        A name can be taken over at any moment, so a name that no longer
        holds that object is refused — and the file that took the name over
        is not this script's to remove.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_fsync = os.fsync
        taken = {'done': False, 'path': None}

        def taking_fsync(fd):
            # The file this apply is about to install is the one it is writing
            # right now: its name is the name of the temporary file.
            if not taken['done']:
                try:
                    name = os.readlink(f'/proc/self/fd/{fd}')
                except OSError:
                    name = ''
                candidate = pathlib.Path(name) if name else None
                if candidate is not None and candidate.parent == ctx.cfg.sudoers_path.parent \
                        and candidate.name.startswith(ctx.cfg.sudoers_path.name + '.'):
                    taken['done'] = True
                    taken['path'] = candidate
                    # Somebody else takes the name of the file this apply
                    # wrote, before that file is installed.
                    candidate.unlink()
                    candidate.write_text('somebody else\n', encoding='utf-8')
            return real_fsync(fd)

        monkeypatch.setattr(os, 'fsync', taking_fsync)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'is not the file this apply wrote' in str(caught.value), str(caught.value)
        assert taken['done'], 'the name of the file was not taken over'
        assert not ctx.cfg.sudoers_path.exists(), 'the file of somebody else was installed'
        assert taken['path'].exists(), 'the file of somebody else was deleted'
        saved = State.from_json(store.path.read_text())
        assert 'sudoers' not in saved.owned, saved.owned

    def test_the_file_that_replaced_ours_in_the_private_place_is_not_deleted(
        self, tree, quiet, monkeypatch
    ):
        """The file is replaced in the private place BEFORE it is opened.

        What is opened is what is inspected: the identity is read from the
        descriptor the file was opened with, so a file that is not this
        apply's is put back — never deleted.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_rename = os.rename
        swapped = {'done': False}

        def swapping_rename(source, destination, *args, **kwargs):
            result = real_rename(source, destination, *args, **kwargs)
            directory = kwargs.get('dst_dir_fd')
            if not swapped['done'] and directory is not None and destination == 'entry':
                swapped['done'] = True
                # Somebody else replaces the file in the private place, before
                # it is opened.
                os.unlink('entry', dir_fd=directory)
                other = os.open('entry', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440, dir_fd=directory)
                try:
                    os.write(other, b'somebody else\n')
                finally:
                    os.close(other)
            return result

        monkeypatch.setattr(os, 'rename', swapping_rename)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'not this script' in str(caught.value), str(caught.value)
        assert swapped['done'], 'the file was never moved aside'
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was deleted'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else\n'
        assert self._private_places(ctx) == [], self._private_places(ctx)

    def test_the_file_that_replaced_ours_after_the_read_is_not_deleted(
        self, tree, quiet, monkeypatch
    ):
        """The file is replaced in the private place AFTER it was read.

        The name is looked at once more right before the removal, so the file
        that took the place is put back and never deleted.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_open = os.open
        real_read = os.read
        seen = {'directory': None, 'done': False}

        def remembering_open(path, flags, *args, **kwargs):
            if os.path.basename(os.fspath(path)) == 'entry' and 'dir_fd' in kwargs:
                seen['directory'] = kwargs['dir_fd']
            return real_open(path, flags, *args, **kwargs)

        def replacing_read(fd, size):
            block = real_read(fd, size)
            if not seen['done'] and seen['directory'] is not None:
                seen['done'] = True
                directory = seen['directory']
                # Somebody else replaces the file in the private place after it
                # was read, before it is removed.
                os.unlink('entry', dir_fd=directory)
                other = os.open('entry', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440, dir_fd=directory)
                try:
                    os.write(other, b'somebody else\n')
                finally:
                    os.close(other)
            return block

        monkeypatch.setattr(os, 'open', remembering_open)
        monkeypatch.setattr(os, 'read', replacing_read)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'not this script' in str(caught.value), str(caught.value)
        assert seen['done'], 'the file of this apply was never read'
        assert 'replaced while it was being checked' in str(caught.value), str(caught.value)
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was deleted'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else\n'
        assert self._private_places(ctx) == [], self._private_places(ctx)

    def test_the_take_back_happens_in_a_place_of_its_own(self, tree, quiet, monkeypatch):
        """The file is taken back into a private directory of this apply's making.

        The place is a directory of mode 0700, so nobody but its owner can put
        anything in it, and its name carries a dot, so sudo ignores it in an
        include directory. Every step after the move happens through THAT
        directory's descriptor: no name outside it is ever read or removed.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_rename = os.rename
        seen = {}

        def remembering_rename(source, destination, *args, **kwargs):
            result = real_rename(source, destination, *args, **kwargs)
            directory = kwargs.get('dst_dir_fd')
            if directory is not None and destination == 'entry':
                seen['place'] = pathlib.Path(os.readlink(f'/proc/self/fd/{directory}'))
                seen['mode'] = os.stat(seen['place']).st_mode & 0o777
            return result

        monkeypatch.setattr(os, 'rename', remembering_rename)
        with pytest.raises(OSError):
            quiet(provisioner.apply)
        assert seen.get('place') is not None, 'the file was not moved into a place of its own'
        assert seen['place'].parent == ctx.cfg.sudoers_path.parent, seen['place']
        assert seen['place'].name.startswith('.agent-isolation-taken-back.'), seen['place']
        assert seen['mode'] == 0o700, oct(seen['mode'])
        assert not ctx.cfg.sudoers_path.exists(), 'the file of this apply was not taken back'
        assert self._private_places(ctx) == [], self._private_places(ctx)

    def test_the_file_that_took_the_name_of_ours_after_the_check_is_not_installed(
        self, tree, quiet, monkeypatch
    ):
        """Somebody else takes the name of the temporary file AFTER the check.

        The name of the temporary file is checked against the descriptor it
        was written through — and the file that LANDED is checked again. A
        file that is not this apply's is never left where sudo reads it: it
        is moved into a private place, the operator is told where it went,
        and no claim is written for a file this apply did not write.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_replace = os.replace
        taken = {'done': False}

        def taking_replace(source, destination, *args, **kwargs):
            if not taken['done'] and os.fspath(destination) == str(ctx.cfg.sudoers_path):
                taken['done'] = True
                # Somebody else takes the name of the temporary file between
                # the check of that name and the rename that installs it.
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'replace', taking_replace)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'does not hold the file this apply wrote' in str(caught.value), str(caught.value)
        assert taken['done'], 'the name of the temporary file was not taken over'
        assert not ctx.cfg.sudoers_path.exists(), 'the file of somebody else was left where sudo reads it'
        places = self._private_places(ctx)
        assert len(places) == 1, places
        assert (places[0] / 'entry').read_text(encoding='utf-8') == 'somebody else\n'
        saved = State.from_json(store.path.read_text())
        assert 'sudoers' not in saved.owned, saved.owned

    def _the_place_is_taken_over(self, monkeypatch, when, mode=0o700):
        """Somebody else takes the name of the private place.

        `when` says WHEN the name is taken: `held` — while the place is
        being held, `opened` — while it is being opened, `after` — after it
        was opened.

        The production holds the place from the moment it is created, so the
        number of its inode cannot be handed to the directory that takes the
        name: the comparison of identities is decisive, and it is decisive on
        every filesystem — the number of a directory that is still alive is
        not given to another one.
        """
        real_open = os.open
        real_stat = os.stat
        state = {'opens': 0, 'done': False}

        def take_over(candidate):
            state['done'] = True
            os.rmdir(candidate)
            candidate.mkdir(mode=mode)

        def swapping_open(path, flags, *args, **kwargs):
            try:
                candidate = pathlib.Path(os.fspath(path))
            except TypeError:
                candidate = None
            if candidate is not None \
                    and candidate.name.startswith('.agent-isolation-taken-back.'):
                state['opens'] += 1
                # The first open of the place is the one that HOLDS it, the
                # second is the one that opens it for use.
                if not state['done'] and state['opens'] == (1 if when == 'held' else 2):
                    take_over(candidate)
            return real_open(path, flags, *args, **kwargs)

        def swapping_stat(path, *args, **kwargs):
            try:
                candidate = pathlib.Path(os.fspath(path))
            except TypeError:
                candidate = None
            if candidate is not None \
                    and candidate.name.startswith('.agent-isolation-taken-back.'):
                if not state['done']:
                    take_over(candidate)
            return real_stat(path, *args, **kwargs)

        if when == 'after':
            monkeypatch.setattr(os, 'stat', swapping_stat)
        else:
            monkeypatch.setattr(os, 'open', swapping_open)
        return state

    def test_the_private_place_that_was_taken_over_before_it_was_held_is_not_used(
        self, tree, quiet, monkeypatch
    ):
        """Somebody else takes the name of the private place before it is held.

        What is held then is a directory of somebody else, and the checks that
        follow say so: the place has to be a private directory of this
        script's own — mode 0700, its own owner, empty — and a directory
        that is not that is refused. Nothing is moved into it, and the file
        this apply installed is left where it was.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        swapped = self._the_place_is_taken_over(monkeypatch, 'held', mode=0o755)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'is not a private directory of this script' in str(caught.value), str(caught.value)
        assert swapped['done'], 'the private place was never held'
        assert ctx.cfg.sudoers_path.exists(), 'the file of this apply was moved into a place of somebody else'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8').strip() == ctx.cfg.sudoers_rule
        for place in self._private_places(ctx):
            assert not (place / 'entry').exists(), 'something was moved into a place of somebody else'

    def test_the_private_place_that_was_taken_over_while_it_was_opened_is_not_used(
        self, tree, quiet, monkeypatch
    ):
        """Somebody else takes the name of the private place while it is opened.

        The place is HELD, so the number of the directory this apply made
        cannot be handed to the directory that takes the name: the two have
        numbers of their own, and the comparison decides. A place that was
        taken over is NOT used, nothing is moved into it, and the file this
        apply installed is left where it was.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        swapped = self._the_place_is_taken_over(monkeypatch, 'opened')
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'was taken over while it was being opened' in str(caught.value), str(caught.value)
        assert swapped['done'], 'the private place was never opened'
        assert ctx.cfg.sudoers_path.exists(), 'the file of this apply was moved into a place of somebody else'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8').strip() == ctx.cfg.sudoers_rule
        for place in self._private_places(ctx):
            assert not (place / 'entry').exists(), 'something was moved into a place of somebody else'

    def test_the_private_place_that_was_taken_over_after_it_was_opened_is_not_used(
        self, tree, quiet, monkeypatch
    ):
        """Somebody else takes the name of the private place after it is opened.

        The place is HELD, so the number of the directory this apply made
        cannot be handed to the directory that takes the name: the two have
        numbers of their own, and the comparison decides. A place that was
        taken over is NOT used, nothing is moved into it, and the file this
        apply installed is left where it was.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        swapped = self._the_place_is_taken_over(monkeypatch, 'after')
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'was taken over after it was opened' in str(caught.value), str(caught.value)
        assert swapped['done'], 'the private place was never looked at'
        assert ctx.cfg.sudoers_path.exists(), 'the file of this apply was moved into a place of somebody else'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8').strip() == ctx.cfg.sudoers_rule
        for place in self._private_places(ctx):
            assert not (place / 'entry').exists(), 'something was moved into a place of somebody else'

    def _descriptors_on_the_private_places(self):
        """The open descriptors that point at a private place."""
        found = []
        for entry in pathlib.Path('/proc/self/fd').iterdir():
            try:
                target = os.readlink(entry)
            except OSError:
                continue
            if '.agent-isolation-taken-back.' in target:
                found.append((entry.name, target))
        return found

    def _a_failure_in_the_check_of_the_place(self, monkeypatch, when):
        """The check of the private place fails — the failure is injected.

        `when` says WHICH check fails: `checked` — the status of the place
        cannot be read, `listed` — the place cannot be listed.

        The failure is injected into the real system calls, so the production
        code meets the failure the way the kernel would deliver it.
        """
        real_open = os.open
        real_fstat = os.fstat
        real_listdir = os.listdir
        counts = {}

        def points_at_a_place(descriptor):
            try:
                target = os.readlink(f'/proc/self/fd/{descriptor}')
            except OSError:
                return False
            return '.agent-isolation-taken-back.' in target

        def tracking_open(path, flags, *args, **kwargs):
            descriptor = real_open(path, flags, *args, **kwargs)
            counts[descriptor] = 0
            return descriptor

        def failing_fstat(descriptor):
            counts[descriptor] = counts.get(descriptor, 0) + 1
            # The identity of the place is read first — through the descriptor
            # that holds it and through the one that opened it — and the STATUS
            # of the place is read after that. The failure belongs to the
            # second read, which is the check of the place itself.
            if when == 'checked' and counts[descriptor] >= 2 and points_at_a_place(descriptor):
                raise OSError(5, 'Input/output error')
            return real_fstat(descriptor)

        def failing_listdir(path):
            if when == 'listed' and isinstance(path, int) and points_at_a_place(path):
                raise OSError(5, 'Input/output error')
            return real_listdir(path)

        monkeypatch.setattr(os, 'open', tracking_open)
        monkeypatch.setattr(os, 'fstat', failing_fstat)
        monkeypatch.setattr(os, 'listdir', failing_listdir)

    def test_the_private_place_that_cannot_be_checked_is_not_used(self, tree, quiet, monkeypatch):
        """The status of the private place cannot be read — nothing is moved into it.

        A place whose mode and owner cannot be read is a place this apply
        cannot prove to be its own, so nothing is moved into it. Every
        descriptor the refusal opened is closed, and the file that is not this
        apply's is moved out of the place where sudo reads it by a name of its
        own.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        self._a_failure_in_the_check_of_the_place(monkeypatch, 'checked')
        real_replace = os.replace

        def taking_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                # Somebody else takes the name of the temporary file, so the
                # file that lands is not this apply's.
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'replace', taking_replace)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'cannot be checked' in str(caught.value), str(caught.value)
        assert self._descriptors_on_the_private_places() == [], \
            self._descriptors_on_the_private_places()
        places = self._private_places(ctx)
        assert len(places) == 1, places
        assert list(places[0].iterdir()) == [], \
            'something was moved into a place that could not be checked'
        assert not ctx.cfg.sudoers_path.exists(), \
            'the file of somebody else was left where sudo reads it'
        others = list(ctx.cfg.sudoers_path.parent.glob(f'.{ctx.cfg.sudoers_path.name}.not-ours-*'))
        assert len(others) == 1, others
        assert others[0].read_text(encoding='utf-8') == 'somebody else\n'

    def test_the_private_place_that_cannot_be_listed_is_not_used(self, tree, quiet, monkeypatch):
        """The private place cannot be listed — nothing is moved into it.

        A place that cannot be listed cannot be proven to be empty, so nothing
        is moved into it. Every descriptor the refusal opened is closed, and
        the file that is not this apply's is moved out of the place where sudo
        reads it by a name of its own.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        self._a_failure_in_the_check_of_the_place(monkeypatch, 'listed')
        real_replace = os.replace

        def taking_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'replace', taking_replace)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'cannot be listed' in str(caught.value), str(caught.value)
        assert self._descriptors_on_the_private_places() == [], \
            self._descriptors_on_the_private_places()
        places = self._private_places(ctx)
        assert len(places) == 1, places
        assert list(places[0].iterdir()) == [], \
            'something was moved into a place that could not be listed'
        assert not ctx.cfg.sudoers_path.exists(), \
            'the file of somebody else was left where sudo reads it'
        others = list(ctx.cfg.sudoers_path.parent.glob(f'.{ctx.cfg.sudoers_path.name}.not-ours-*'))
        assert len(others) == 1, others
        assert others[0].read_text(encoding='utf-8') == 'somebody else\n'

    def test_the_private_place_that_cannot_be_identified_by_its_name_is_not_used(
        self, tree, quiet, monkeypatch
    ):
        """The NAME of the private place cannot be read — it is not a takeover.

        A name that cannot be read and a name that holds something else are
        different facts, and only one of them is an intervention of somebody
        else. The refusal says what is known: the identity of the place cannot
        be established after it was opened. Nothing is moved into the place,
        every descriptor the refusal opened is closed, and the file that is not
        this apply's is moved out of the place where sudo reads it by a name of
        its own.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_stat = os.stat
        real_replace = os.replace

        def failing_stat(path, *args, **kwargs):
            if kwargs.get('follow_symlinks') is False:
                try:
                    candidate = pathlib.Path(os.fspath(path))
                except TypeError:
                    candidate = None
                if candidate is not None \
                        and candidate.name.startswith('.agent-isolation-taken-back.'):
                    raise OSError(5, 'Input/output error', str(candidate))
            return real_stat(path, *args, **kwargs)

        def taking_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'stat', failing_stat)
        monkeypatch.setattr(os, 'replace', taking_replace)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'cannot be identified after it was opened' in str(caught.value), str(caught.value)
        assert 'was taken over after it was opened' not in str(caught.value), str(caught.value)
        assert self._descriptors_on_the_private_places() == [], \
            self._descriptors_on_the_private_places()
        places = self._private_places(ctx)
        assert len(places) == 1, places
        assert list(places[0].iterdir()) == [], \
            'something was moved into a place that could not be identified'
        assert not ctx.cfg.sudoers_path.exists(), \
            'the file of somebody else was left where sudo reads it'
        others = list(ctx.cfg.sudoers_path.parent.glob(f'.{ctx.cfg.sudoers_path.name}.not-ours-*'))
        assert len(others) == 1, others
        assert others[0].read_text(encoding='utf-8') == 'somebody else\n'

    @pytest.mark.parametrize('with_content', [False, True])
    def test_the_private_place_that_is_taken_over_before_it_is_opened_is_not_removed(
        self, tree, quiet, monkeypatch, with_content
    ):
        """Somebody else takes the name of the private place, and it cannot be opened.

        The refusal does NOT remove the place by its name: the directory that
        took the name is somebody else's — and so is the file in it — and both
        SURVIVE, empty or not. The file that is not this apply's is still
        moved out of the place where sudo reads it, by a name of its own, and
        every descriptor the refusal opened is closed.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_open = os.open
        real_replace = os.replace
        state = {'opens': 0, 'done': False}
        keeper = {}

        def failing_open(path, flags, *args, **kwargs):
            try:
                candidate = pathlib.Path(os.fspath(path))
            except TypeError:
                candidate = None
            if candidate is not None \
                    and candidate.name.startswith('.agent-isolation-taken-back.'):
                state['opens'] += 1
                # The first open of the place is the one that HOLDS it, the
                # second is the one that opens it for use.
                if not state['done'] and state['opens'] == 2:
                    state['done'] = True
                    # Somebody else takes the name of the private place, and
                    # the place cannot be opened afterwards.
                    os.rmdir(candidate)
                    candidate.mkdir(mode=0o700)
                    keeper['place'] = candidate
                    if with_content:
                        keeper['file'] = candidate / 'somebody-elses-file'
                        keeper['file'].write_text('somebody else\n', encoding='utf-8')
                    raise OSError(13, 'Permission denied', str(candidate))
            return real_open(path, flags, *args, **kwargs)

        def taking_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'open', failing_open)
        monkeypatch.setattr(os, 'replace', taking_replace)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'cannot be opened' in str(caught.value), str(caught.value)
        assert state['done'], 'the private place was never opened'
        assert keeper['place'].is_dir(), 'the directory that took the name of the place was removed'
        if with_content:
            assert keeper['file'].exists(), 'the file in the directory that took the name was removed'
            assert keeper['file'].read_text(encoding='utf-8') == 'somebody else\n'
        assert self._descriptors_on_the_private_places() == [], \
            self._descriptors_on_the_private_places()
        assert not ctx.cfg.sudoers_path.exists(), \
            'the file of somebody else was left where sudo reads it'
        others = list(ctx.cfg.sudoers_path.parent.glob(f'.{ctx.cfg.sudoers_path.name}.not-ours-*'))
        assert len(others) == 1, others
        assert others[0].read_text(encoding='utf-8') == 'somebody else\n'

    def test_the_private_place_that_was_taken_over_is_not_removed(self, tree, quiet, monkeypatch):
        """Somebody else takes the name of the private place before it is removed.

        The place is removed BY NAME, and only while the name still points at
        the directory this apply opened: a name that was taken over is
        somebody else's directory, and what is in it is left alone.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_rmdir = os.rmdir
        swapped = {'done': False}
        keeper = {}

        def swapping_rmdir(name, *args, **kwargs):
            place = pathlib.Path(os.fspath(name))
            if not swapped['done'] and place.name.startswith('.agent-isolation-taken-back.'):
                swapped['done'] = True
                # Somebody else takes the name of the private place, before
                # it is removed.
                real_rmdir(place)
                place.mkdir(mode=0o700)
                keeper['file'] = place / 'somebody-elses-file'
                keeper['file'].write_text('somebody else\n', encoding='utf-8')
            return real_rmdir(name, *args, **kwargs)

        monkeypatch.setattr(os, 'rmdir', swapping_rmdir)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'private place' in str(caught.value), str(caught.value)
        assert swapped['done'], 'the private place was never removed'
        assert keeper['file'].exists(), 'the file of somebody else was removed'
        assert keeper['file'].read_text(encoding='utf-8') == 'somebody else\n'
        assert not ctx.cfg.sudoers_path.exists(), 'the file of this apply was not taken back'

    def test_the_file_that_took_the_name_of_ours_after_the_verification_is_not_claimed(
        self, tree, quiet, monkeypatch
    ):
        """Somebody else takes the place of the file BETWEEN the two checks.

        The file that landed is checked against the descriptor it was written
        through — and the claim is checked once more, immediately before it is
        written, because the claim says "the file at this path is this
        script's". A file that took the place in between is not claimed: the
        claim would be a claim about somebody else's file.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_stat = os.stat
        checks = {'count': 0}

        def substituting_stat(path, *args, **kwargs):
            try:
                name = os.fspath(path)
            except TypeError:
                name = ''
            if name == str(ctx.cfg.sudoers_path) and kwargs.get('follow_symlinks') is False:
                checks['count'] += 1
                if checks['count'] == 2:
                    # Somebody else takes the place of the file, between the
                    # check of the file that landed and the claim for it.
                    ctx.cfg.sudoers_path.unlink()
                    ctx.cfg.sudoers_path.write_text('somebody else\n', encoding='utf-8')
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(os, 'stat', substituting_stat)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'does not hold the file this apply wrote' in str(caught.value), str(caught.value)
        assert checks['count'] == 2, 'the file was not checked twice'
        assert not ctx.cfg.sudoers_path.exists(), 'the file of somebody else was left where sudo reads it'
        places = self._private_places(ctx)
        assert len(places) == 1, places
        assert (places[0] / 'entry').read_text(encoding='utf-8') == 'somebody else\n'
        saved = State.from_json(store.path.read_text())
        assert 'sudoers' not in saved.owned, saved.owned

    def test_the_claim_is_taken_back_when_the_file_is_taken_over_after_it(
        self, tree, quiet, monkeypatch
    ):
        """Somebody else takes the place of the file AFTER the claim is written.

        The claim says "the file at this path is this script's". When that is
        no longer true, the claim is taken back: a claim `rollback` believes
        is worse than no claim.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        original = provisioner.journal.owned

        def substituting_owned(key, how):
            original(key, how)
            if key == 'sudoers':
                # Somebody else takes the place of the file, after the claim
                # for it was written.
                ctx.cfg.sudoers_path.unlink()
                ctx.cfg.sudoers_path.write_text('somebody else\n', encoding='utf-8')

        monkeypatch.setattr(provisioner.journal, 'owned', substituting_owned)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'does not hold the file this apply wrote' in str(caught.value), str(caught.value)
        saved = State.from_json(store.path.read_text())
        assert 'sudoers' not in saved.owned, saved.owned
        assert not ctx.cfg.sudoers_path.exists(), 'the file of somebody else was left where sudo reads it'
        places = self._private_places(ctx)
        assert len(places) == 1, places
        assert (places[0] / 'entry').read_text(encoding='utf-8') == 'somebody else\n'

    def test_the_private_place_that_was_taken_over_with_an_empty_directory_is_not_removed(
        self, tree, quiet, monkeypatch
    ):
        """Somebody else takes the name of the private place with an EMPTY one.

        The name is checked, and then the directory this apply opened is
        checked THROUGH ITS DESCRIPTOR: a directory that still has its name
        has two links of its own, and one whose name was taken away has none.
        So a place that was taken over is not removed — not even when the
        replacement is empty and the removal would succeed.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_listdir = os.listdir
        listings = {'count': 0}
        seen = {}

        def substituting_listdir(path=None):
            result = real_listdir(path)
            if isinstance(path, int):
                listings['count'] += 1
                if listings['count'] == 2:
                    # The listing right before the removal: somebody else
                    # takes the name of the private place, with an empty
                    # directory of their own.
                    place = pathlib.Path(os.readlink(f'/proc/self/fd/{path}'))
                    seen['place'] = place
                    os.rmdir(place)
                    place.mkdir(mode=0o700)
            return result

        monkeypatch.setattr(os, 'listdir', substituting_listdir)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'was taken over' in str(caught.value), str(caught.value)
        assert seen.get('place') is not None, 'the private place was never listed'
        assert seen['place'].is_dir(), 'the directory of somebody else was removed'
        assert list(seen['place'].iterdir()) == [], 'the directory of somebody else was not empty'
        assert not ctx.cfg.sudoers_path.exists(), 'the file of this apply was not taken back'

    def test_the_foreign_file_is_given_a_name_of_its_own_when_no_private_place_can_be_made(
        self, tree, quiet, monkeypatch
    ):
        """No private place can be made — the foreign file is still moved out.

        A private directory is the better place for it, but it is not the
        only one: a NAME with a dot in it is enough, because sudo ignores
        names with a dot in an include directory. The file is not removed,
        and the place where sudo reads the rule holds no file that nobody
        validated.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_replace = os.replace

        def failing_mkdtemp(*args, **kwargs):
            raise OSError(28, 'No space left on device')

        def taking_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                # Somebody else takes the name of the temporary file, so the
                # file that lands is not this apply's.
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        monkeypatch.setattr(tempfile, 'mkdtemp', failing_mkdtemp)
        monkeypatch.setattr(os, 'replace', taking_replace)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'was moved out of the include directory' in str(caught.value), str(caught.value)
        assert not ctx.cfg.sudoers_path.exists(), 'the file of somebody else was left where sudo reads it'
        others = list(ctx.cfg.sudoers_path.parent.glob(f'.{ctx.cfg.sudoers_path.name}.not-ours-*'))
        assert len(others) == 1, others
        assert others[0].read_text(encoding='utf-8') == 'somebody else\n'

    def test_the_foreign_file_is_reported_when_it_cannot_be_moved_aside(
        self, tree, quiet, monkeypatch
    ):
        """The foreign file cannot be moved out of the place sudo reads it.

        There is no private place and no name of its own: the file stays
        where sudo reads it. That is an UNRESOLVED state, and it is reported
        as one — the operator is told to remove the file by hand — not as an
        installation that merely did not happen.

        The name of its own is a move that lands on a FREE name. When the
        kernel has no such move, the file is not moved at all: refusing is
        safe, replacing somebody else's file is not.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_replace = os.replace

        def failing_mkdtemp(*args, **kwargs):
            raise OSError(28, 'No space left on device')

        def no_move_that_refuses_to_replace():
            return None

        def taking_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        monkeypatch.setattr(tempfile, 'mkdtemp', failing_mkdtemp)
        monkeypatch.setattr(provision, '_the_move_that_never_replaces', no_move_that_refuses_to_replace)
        monkeypatch.setattr(os, 'replace', taking_replace)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'UNRESOLVED' in str(caught.value), str(caught.value)
        assert 'remove it by hand' in str(caught.value), str(caught.value)
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was removed'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else\n'
        saved = State.from_json(store.path.read_text())
        assert 'sudoers' not in saved.owned, saved.owned

    def test_the_foreign_file_is_given_a_name_of_its_own_when_the_private_place_cannot_be_used(
        self, tree, quiet, monkeypatch
    ):
        """The private place cannot be used — the foreign file is still moved out.

        The move into the private place can fail even when the place was made.
        The name of its own is then the way out, and the place where sudo
        reads the rule is left holding nothing.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_replace = os.replace
        real_rename = os.rename

        def failing_rename(source, destination, *args, **kwargs):
            if os.fspath(destination) == 'entry' and kwargs.get('dst_dir_fd') is not None:
                raise OSError(30, 'Read-only file system')
            return real_rename(source, destination, *args, **kwargs)

        def taking_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        monkeypatch.setattr(os, 'rename', failing_rename)
        monkeypatch.setattr(os, 'replace', taking_replace)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'was moved out of the include directory' in str(caught.value), str(caught.value)
        assert not ctx.cfg.sudoers_path.exists(), 'the file of somebody else was left where sudo reads it'
        others = list(ctx.cfg.sudoers_path.parent.glob(f'.{ctx.cfg.sudoers_path.name}.not-ours-*'))
        assert len(others) == 1, others
        assert others[0].read_text(encoding='utf-8') == 'somebody else\n'

    def test_the_private_place_that_was_renamed_away_is_removed_by_its_own_name(
        self, tree, quiet, monkeypatch
    ):
        """Somebody else renames the private place away and takes its name.

        The NAME is not what is removed: the place is looked up by its own
        identity, so the directory that was renamed away is the one that is
        removed, and the empty directory that took the name is left alone.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_listdir = os.listdir
        listings = {'count': 0}
        seen = {}

        def substituting_listdir(path=None):
            result = real_listdir(path)
            if isinstance(path, int):
                listings['count'] += 1
                if listings['count'] == 2:
                    # The listing right before the removal: somebody else
                    # renames the private place away and takes its name with
                    # an empty directory of their own.
                    place = pathlib.Path(os.readlink(f'/proc/self/fd/{path}'))
                    moved = place.with_name(place.name + '.moved-away')
                    os.rename(place, moved)
                    place.mkdir(mode=0o700)
                    seen['place'] = place
                    seen['moved'] = moved
            return result

        monkeypatch.setattr(os, 'listdir', substituting_listdir)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'was taken over' in str(caught.value), str(caught.value)
        assert seen.get('place') is not None, 'the private place was never listed'
        assert seen['place'].is_dir(), 'the directory of somebody else was removed'
        assert list(seen['place'].iterdir()) == [], 'the directory of somebody else was not empty'
        assert not seen['moved'].exists(), 'the private place of this apply was left behind'
        assert not ctx.cfg.sudoers_path.exists(), 'the file of this apply was not taken back'

    def test_the_file_that_took_the_name_of_ours_while_it_was_moved_is_not_removed(
        self, tree, quiet, monkeypatch
    ):
        """Somebody else takes the name of the file while it is being moved.

        The move cannot destroy anything: it moves. A file that took the name
        in the meantime goes back where it was, and the move is refused — the
        state is UNRESOLVED, and nothing of somebody else's is lost.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_replace = os.replace
        real_rename = os.rename
        factory = getattr(provision, '_the_move_that_never_replaces', None)
        real_move = factory() if factory is not None else None
        substituted = {'done': False}

        def failing_mkdtemp(*args, **kwargs):
            raise OSError(28, 'No space left on device')

        def taking_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                # Somebody else takes the name of the temporary file, so the
                # file that lands is not this apply's.
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        def take_the_source(name):
            """Somebody else replaces the file at the last moment."""
            if substituted['done']:
                return
            substituted['done'] = True
            name.unlink()
            name.write_text('somebody else again\n', encoding='utf-8')

        def taking_the_source(directory, source, other, target, flags):
            # The move that refuses to replace: the file is replaced just
            # before it is moved.
            take_the_source(pathlib.Path(os.fsdecode(source)))
            return real_move(directory, source, other, target, flags)

        def taking_the_source_by_rename(source, destination, *args, **kwargs):
            # The same moment, for a move made with os.rename.
            if kwargs.get('dst_dir_fd') is None and str(source) == str(ctx.cfg.sudoers_path):
                take_the_source(pathlib.Path(os.fspath(source)))
            return real_rename(source, destination, *args, **kwargs)

        def the_move_that_never_replaces():
            if real_move is None:
                return None
            return taking_the_source

        monkeypatch.setattr(tempfile, 'mkdtemp', failing_mkdtemp)
        monkeypatch.setattr(os, 'replace', taking_replace)
        monkeypatch.setattr(os, 'rename', taking_the_source_by_rename)
        monkeypatch.setattr(
            provision, '_the_move_that_never_replaces', the_move_that_never_replaces, raising=False
        )
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'UNRESOLVED' in str(caught.value), str(caught.value)
        assert 'remove it by hand' in str(caught.value), str(caught.value)
        assert substituted['done'], 'the name of the file was never taken over'
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was removed'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else again\n', \
            'the file that took the name was destroyed'
        others = list(ctx.cfg.sudoers_path.parent.glob(f'.{ctx.cfg.sudoers_path.name}.not-ours-*'))
        assert others == [], others
        saved = State.from_json(store.path.read_text())
        assert 'sudoers' not in saved.owned, saved.owned

    def test_the_file_whose_identity_cannot_be_read_is_not_moved(
        self, tree, quiet, monkeypatch
    ):
        """The identity of the file cannot be read — so the file is not moved.

        A file that cannot be identified is not this script's to move: moving
        it would be moving somebody else's file without knowing which file
        that is. The refusal says so, and the file stays where sudo reads
        it.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_replace = os.replace
        real_stat = os.stat

        def failing_mkdtemp(*args, **kwargs):
            raise OSError(28, 'No space left on device')

        def taking_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        def unreadable_identity(path, *args, **kwargs):
            # The identity of a NAME is read WITHOUT following a symlink;
            # only that reading fails here.
            if kwargs.get('follow_symlinks') is False \
                    and str(path) == str(ctx.cfg.sudoers_path):
                raise PermissionError(13, 'Permission denied')
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(tempfile, 'mkdtemp', failing_mkdtemp)
        monkeypatch.setattr(os, 'replace', taking_replace)
        monkeypatch.setattr(os, 'stat', unreadable_identity)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'UNRESOLVED' in str(caught.value), str(caught.value)
        assert 'cannot be identified' in str(caught.value), str(caught.value)
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was removed'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else\n', \
            'the file of somebody else was moved'
        others = list(ctx.cfg.sudoers_path.parent.glob(f'.{ctx.cfg.sudoers_path.name}.not-ours-*'))
        assert others == [], others
        saved = State.from_json(store.path.read_text())
        assert 'sudoers' not in saved.owned, saved.owned

    def _the_identities_this_process_holds(self):
        """The identities of the files this process holds open.

        A descriptor that is open keeps the inode of its file ALIVE, and the
        kernel does not hand the number of a living inode to another file.
        So the identities here are the numbers that cannot be given out
        again — and a file that is held cannot be confused with a file that
        took its place.
        """
        identities = set()
        try:
            entries = list(pathlib.Path('/proc/self/fd').iterdir())
        except OSError:
            return identities
        for entry in entries:
            try:
                status = os.stat(entry)
            except OSError:
                continue
            identities.add((status.st_dev, status.st_ino))
        return identities

    def test_the_file_that_is_moved_aside_is_held_while_it_is_moved(
        self, tree, quiet, monkeypatch
    ):
        """The file that is moved aside is HELD while it is moved.

        A held inode is alive: the kernel cannot hand its number to another
        file, so the file that takes the name in the meantime cannot be
        given the number of the file this apply is moving. The comparison of
        the two identities is then a comparison of TWO FILES and not of two
        numbers that may happen to coincide — and it decides on every
        filesystem, not only on the ones that never hand a number out twice.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_replace = os.replace
        factory = getattr(provision, '_the_move_that_never_replaces', None)
        real_move = factory() if factory is not None else None
        seen = {}

        def failing_mkdtemp(*args, **kwargs):
            raise OSError(28, 'No space left on device')

        def taking_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                # Somebody else takes the name of the file, so the file that
                # lands is not this apply's.
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        def the_move_that_never_replaces():
            def the_move(directory, source, other, target, flags):
                # The moment the file is moved aside: it has to be HELD then.
                path = pathlib.Path(os.fsdecode(source))
                status = os.stat(path)
                seen['identity'] = (status.st_dev, status.st_ino)
                seen['held'] = seen['identity'] in self._the_identities_this_process_holds()
                return real_move(directory, source, other, target, flags)

            return the_move

        monkeypatch.setattr(tempfile, 'mkdtemp', failing_mkdtemp)
        monkeypatch.setattr(os, 'replace', taking_replace)
        monkeypatch.setattr(
            provision, '_the_move_that_never_replaces', the_move_that_never_replaces, raising=False
        )
        with pytest.raises(AgentAccountError):
            quiet(provisioner.apply)
        assert seen.get('identity') is not None, 'the file was never moved aside'
        assert seen.get('held'), 'the file was not held while it was moved aside'

    def test_the_file_that_landed_cannot_be_identified_is_left_where_it_landed(
        self, tree, quiet, monkeypatch
    ):
        """The identity of the file that LANDED cannot be read.

        The file was moved — a move cannot be taken back by guessing — so it
        is left where it landed, nothing is removed, and the refusal says
        the state is unresolved.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_replace = os.replace
        real_open = os.open

        def failing_mkdtemp(*args, **kwargs):
            raise OSError(28, 'No space left on device')

        def taking_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        def unreadable_landing(path, flags, *args, **kwargs):
            # The file that landed cannot be opened, so its identity cannot
            # be read.
            try:
                candidate = pathlib.Path(os.fspath(path))
            except TypeError:
                candidate = None
            if candidate is not None and candidate.name.startswith(
                f'.{ctx.cfg.sudoers_path.name}.not-ours-'
            ):
                raise PermissionError(13, 'Permission denied')
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(tempfile, 'mkdtemp', failing_mkdtemp)
        monkeypatch.setattr(os, 'replace', taking_replace)
        monkeypatch.setattr(os, 'open', unreadable_landing)
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'UNRESOLVED' in str(caught.value), str(caught.value)
        assert 'cannot be identified' in str(caught.value), str(caught.value)
        assert not ctx.cfg.sudoers_path.exists(), 'the file was not moved aside'
        others = list(ctx.cfg.sudoers_path.parent.glob(f'.{ctx.cfg.sudoers_path.name}.not-ours-*'))
        assert len(others) == 1, others
        assert others[0].read_text(encoding='utf-8') == 'somebody else\n', \
            'the file that landed was destroyed'
        saved = State.from_json(store.path.read_text())
        assert 'sudoers' not in saved.owned, saved.owned

    def test_the_name_that_was_taken_before_the_move_is_not_replaced(
        self, tree, quiet, monkeypatch
    ):
        """Somebody else takes the name the file is to be moved to.

        The move lands on a name that is FREE: a name that is taken is left
        alone, untouched, and the next name is tried. Nothing of somebody
        else's is replaced by the move — there is no placeholder of this
        script's that could be swapped for a file of somebody else's.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_replace = os.replace
        real_rename = os.rename
        factory = getattr(provision, '_the_move_that_never_replaces', None)
        real_move = factory() if factory is not None else None
        taken = {'done': False}

        def failing_mkdtemp(*args, **kwargs):
            raise OSError(28, 'No space left on device')

        def taking_replace(source, destination, *args, **kwargs):
            if os.fspath(destination) == str(ctx.cfg.sudoers_path):
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
            return real_replace(source, destination, *args, **kwargs)

        def take_the_name(name):
            """Somebody else takes the name, at the last moment."""
            if taken['done']:
                return
            taken['done'] = True
            name.write_text('a name that was taken\n', encoding='utf-8')

        def taking_the_name(directory, source, other, target, flags):
            # The move that refuses to replace: the name is taken just
            # before the file is moved onto it.
            take_the_name(pathlib.Path(os.fsdecode(target)))
            return real_move(directory, source, other, target, flags)

        def taking_the_name_by_rename(source, destination, *args, **kwargs):
            # The same moment, for a move that REPLACES what is there.
            if kwargs.get('dst_dir_fd') is None \
                    and pathlib.Path(os.fspath(destination)).name.startswith(
                        f'.{ctx.cfg.sudoers_path.name}.not-ours-'
                    ):
                take_the_name(pathlib.Path(os.fspath(destination)))
            return real_rename(source, destination, *args, **kwargs)

        def the_move_that_never_replaces():
            if real_move is None:
                return None
            return taking_the_name

        monkeypatch.setattr(tempfile, 'mkdtemp', failing_mkdtemp)
        monkeypatch.setattr(os, 'replace', taking_replace)
        monkeypatch.setattr(os, 'rename', taking_the_name_by_rename)
        monkeypatch.setattr(
            provision, '_the_move_that_never_replaces', the_move_that_never_replaces, raising=False
        )
        with pytest.raises(AgentAccountError) as caught:
            quiet(provisioner.apply)
        assert 'was moved out of the include directory' in str(caught.value), str(caught.value)
        assert taken['done'], 'the name of the destination was never taken'
        assert not ctx.cfg.sudoers_path.exists(), 'the file of somebody else was left where sudo reads it'
        the_taken = ctx.cfg.sudoers_path.parent / f'.{ctx.cfg.sudoers_path.name}.not-ours-{os.getpid()}-0'
        assert the_taken.read_text(encoding='utf-8') == 'a name that was taken\n', \
            'the file of somebody else was replaced by the move'
        others = list(ctx.cfg.sudoers_path.parent.glob(f'.{ctx.cfg.sudoers_path.name}.not-ours-*'))
        assert len(others) == 2, others
        parked = [other for other in others if other != the_taken]
        assert parked[0].read_text(encoding='utf-8') == 'somebody else\n', \
            'the file of somebody else was not moved out of the way'


class TestTheVanishedScopeIsSkipped:
    """An entry that vanishes is not a failure to read.

    The scope is read while the host runs, and the host does not wait. A
    directory that disappears between the stat and the walk is GONE: there is
    nothing left to own anything, and the documented answer for a scope that is
    not there is "nothing to read" — not a refusal. A refusal is for a scope
    that IS there and cannot be read.
    """

    def _host_with_its_own_homes(self, tree, **kwargs):
        """The shared root is a SIBLING of the directory that holds the homes.

        So the shared root is not among the entries of the homes scope, and
        the only thing that reads its ownership is the root itself.
        """
        home = tree.tmp / 'homes' / 'devel'
        home.mkdir(parents=True, mode=0o700)
        home.chmod(0o700)
        kwargs.setdefault('roots', (tree.wt,))
        kwargs.setdefault('agent_exists', False)
        return tree.context(dev_home=home, **kwargs)

    def test_the_scope_that_vanished_is_skipped_and_not_refused(self, tree, quiet, monkeypatch):
        """The shared root cannot be listed any more: it is GONE, not broken."""
        ctx = self._host_with_its_own_homes(tree)
        real_scandir = os.scandir
        failing = {'on': True}

        def vanished_scandir(path='.'):
            if failing['on'] and os.fspath(path) == str(tree.shared):
                # Only the ownership scan meets this: the audit of the toolchain
                # that follows must still see the tree it is about to read.
                failing['on'] = False
                raise FileNotFoundError(2, 'No such file or directory', str(tree.shared))
            return real_scandir(path)

        monkeypatch.setattr(os, 'scandir', vanished_scandir)
        store = StateStore(tree.tmp / 'state')
        quiet(build_provisioner(ctx, store).apply)
        assert ctx.ansible.calls, 'the apply did not run'

    def test_the_root_that_vanishes_between_the_stat_and_the_walk_is_skipped(self, tree, quiet, monkeypatch):
        """The root is deleted after it was read: the walk finds nothing there."""
        ctx = self._host_with_its_own_homes(tree)
        shared = str(tree.shared.resolve())
        real_lstat = os.lstat
        vanished = {'done': False}

        def vanishing_lstat(candidate, *args, **kwargs):
            status = real_lstat(candidate, *args, **kwargs)
            # `Path.lstat` asks with a Path; `os.path.realpath` asks with a
            # string, and the scope is resolved before it is read.
            if isinstance(candidate, pathlib.Path) and os.fspath(candidate) == shared:
                if not vanished['done']:
                    vanished['done'] = True
                    shutil.rmtree(tree.shared)
            return status

        monkeypatch.setattr(os, 'lstat', vanishing_lstat)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        uids, gids = provisioner._stale_owner_ids()
        assert vanished['done'], 'the shared root was never read'
        assert isinstance(uids, frozenset) and isinstance(gids, frozenset)

    def test_the_scope_that_cannot_be_read_is_still_refused(self, tree, quiet, monkeypatch):
        """A scope that is THERE and cannot be read is a refusal."""
        ctx = self._host_with_its_own_homes(tree)
        real_scandir = os.scandir
        failing = {'on': True}

        def unreadable_scandir(path='.'):
            if failing['on'] and os.fspath(path) == str(tree.shared):
                failing['on'] = False
                raise PermissionError(13, 'Permission denied', str(tree.shared))
            return real_scandir(path)

        monkeypatch.setattr(os, 'scandir', unreadable_scandir)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'ownership scope' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook ran on a host whose ownership could not be read'

    def test_the_scope_that_was_already_gone_is_skipped(self, tree, quiet):
        """The root was not there when the scope was resolved: nothing to read."""
        ctx = self._host_with_its_own_homes(
            tree, shared_root=tree.tmp / 'nowhere', sdk_dir_spec=None, toolchain_specs=()
        )
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        uids, gids = provisioner._stale_owner_ids()
        assert isinstance(uids, frozenset) and isinstance(gids, frozenset)
        # And the whole apply runs: a scope that is not there is not a refusal.
        quiet(build_provisioner(ctx, store).apply)
        assert ctx.ansible.calls, 'the playbook did not run on a host without a shared root'

    def test_the_scope_that_is_already_gone_when_it_is_read_is_skipped(self, tree, quiet, monkeypatch):
        """The scope was resolved, and the root is gone before it is read."""
        ctx = self._host_with_its_own_homes(tree)
        shared = str(tree.shared.resolve())
        real_lstat = os.lstat
        vanished = {'done': False}

        def vanishing_lstat(candidate, *args, **kwargs):
            if isinstance(candidate, pathlib.Path) and os.fspath(candidate) == shared:
                if not vanished['done']:
                    vanished['done'] = True
                    shutil.rmtree(tree.shared)
                    raise FileNotFoundError(2, 'No such file or directory', os.fspath(candidate))
            return real_lstat(candidate, *args, **kwargs)

        monkeypatch.setattr(os, 'lstat', vanishing_lstat)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        uids, gids = provisioner._stale_owner_ids()
        assert vanished['done'], 'the shared root was never read'
        assert isinstance(uids, frozenset) and isinstance(gids, frozenset)

