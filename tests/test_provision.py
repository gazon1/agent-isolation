"""What `apply` writes, in the order it writes it."""

import fcntl
import os
import pathlib
import shutil
import stat

import pytest

from agent_isolation import heavy, sudoers, systemd
from agent_isolation.accounts import GroupEntry, PasswdEntry, parse_sudo_rules
from agent_isolation.check import Report
from agent_isolation.errors import AgentAccountError, CompensationReport, CompensationStatus
from agent_isolation.heavy import base_dir, budget_path, pool_dir
from agent_isolation.runner import Result
from agent_isolation.state import State, StateStore, UndoRequest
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

    def test_an_unverifiable_FINAL_audit_is_only_a_warning(self, tree, capsys):
        """Symmetry, deliberately broken: after provisioning there is nothing left to
        refuse, so the same unreadable answer is a note, not a failure."""
        ctx = tree.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), Result(1, '', 'sudo: a password is required')),
            (('sudo', '--non-interactive', '--user=agent'), Result(1, '', '')),
        )
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        provisioner.audit_sudo()
        _captured = capsys.readouterr()
        err = _captured.err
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

    def test_no_acl_grant_is_declared_before_the_preflight_passes(self, tree, capsys):
        """The ordering, from the plan the playbook is handed: phase 1 carries no
        ACL grants at all, and phase 2 — the only one that grants worktree access —
        is never reached when the preflight refuses."""
        ctx = tree.context(roots=(tree.wt,))
        # The adopted account is clean, so the preflight passes and both phases run.
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), Result(0, 'User agent is not allowed to run sudo\n', '')),
        )
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        assert len(ctx.ansible.calls) == 2
        assert ctx.ansible.calls[0]['variables']['agent_acl_grants'] == [], 'phase 1 must grant nothing'

    def test_a_failing_preflight_grants_nothing_at_all(self, tree, capsys):
        """The whole point: a host whose agent holds a sudo rule is left untouched —
        no phase 2, so no worktree grant was ever written."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), self._listing('    (ALL) ALL')),
        )
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
        assert ctx.ansible.calls == [], 'no playbook ran, so no grant was written'
        writes = [
            argv for argv in ctx.runner.executed
            if argv and argv[0] in ('useradd', 'usermod', 'groupadd', 'setfacl')
        ]
        assert writes == [], 'a refused host was modified'

    def test_the_preflight_runs_before_the_sudoers_rule_is_installed(self, tree, capsys):
        """An adopted account holding a rule must be refused before the tool writes
        its own rule — a written sudoers file is a change to the host."""
        ctx = tree.context()
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), self._listing('    (ALL) NOPASSWD: ALL')),
        )
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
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
    def test_the_snapshot_refuses_every_failure(self, tree, capsys, label, result):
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
            build_provisioner(ctx, store).apply()
        assert 'could not snapshot' in str(caught.value), str(caught.value)

    @pytest.mark.parametrize(('label', 'result'), sorted(GETFACL_FAILURES.items()))
    def test_check_reports_every_failure_as_a_failure(self, tree, capsys, label, result):
        """`check` must not print PASS on a target it could not read."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), result),)
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'FAIL' in out, out
        assert 'cannot read ACLs' in out, out

    def test_a_valid_empty_answer_is_still_an_answer(self, tree, capsys):
        """The distinction the fix has to keep: output that PARSES but carries no
        named entry is a real ACL, not a failure."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(tree.wt)),
             Result(0, f'# file: {tree.wt}\nuser::rwx\ngroup::r-x\nother::---\n')),
        )
        checker = build_checker(ctx)
        checker.report = Report()
        checker._acls()
        out = capsys.readouterr().out
        assert 'cannot read ACLs' not in out, out

    def test_the_snapshot_accepts_a_real_recursive_dump(self, tree, capsys):
        """`# file:` headed output is what `--recursive` prints, and it must not be
        mistaken for garbage."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('getfacl',),
             Result(0, f'# file: {tree.wt}\nuser::rwx\ngroup::r-x\nother::---\n'
                          f'\n# file: {tree.wt}/sub\nuser::rwx\ngroup::r-x\nother::---\n')),
        )
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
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

    def test_the_home_preflight_refuses_an_unreadable_acl(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'cannot read ACLs' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_the_shared_preflight_refuses_an_unreadable_acl(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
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

    def test_a_world_writable_shared_root_is_refused_before_any_write(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert str(tree.shared) in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'
        writes = [
            argv for argv in ctx.runner.executed
            if argv and argv[0] in ('useradd', 'usermod', 'groupadd', 'setfacl')
        ]
        assert writes == [], 'a refused host was modified'

    def test_a_sticky_world_writable_directory_is_not_refused(self, tree, capsys):
        """`/tmp` is world-writable on purpose, and its sticky bit is what keeps
        it harmless: there, only the owner of an entry may rename it."""
        tree.shared.chmod(0o1777)
        ctx, store = self._provision(tree)
        self._clean_sudo(ctx)
        build_provisioner(ctx, store).apply()
        assert len(ctx.ansible.calls) == 2, 'the host was provisioned'

    def test_a_sticky_world_writable_file_inside_the_toolchain_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert str(tool) in message, message
        assert 'world-writable' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_hard_linked_file_in_the_shared_tree_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'hard-linked file' in message, message
        assert str(linked) in message, message
        assert 'copy the file instead of linking it' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_sticky_directory_the_agent_owns_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert str(owned) in message, message
        assert f'is owned by {AGENT}' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_group_writable_shared_root_the_agent_is_in_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert 'group-writable' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_group_writable_shared_root_the_agent_is_not_in_is_not_refused(self, tree, capsys):
        """The same mode, a group the agent is not in: the group bit is nobody's
        write bit, and refusing it would refuse every shared root on a host
        that has one."""
        tree.shared.chmod(0o775)
        ctx, store = self._provision(tree)
        _own_as(ctx, 'devs', DEV, tree.shared)
        self._clean_sudo(ctx)
        build_provisioner(ctx, store).apply()
        assert len(ctx.ansible.calls) == 2, 'the host was provisioned'

    def test_a_named_acl_entry_that_gives_the_agent_write_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert f'user:{AGENT}:rw-' in message, message

    def test_a_default_acl_entry_that_gives_the_agent_write_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert f'default:group:{SEAM}:rwx' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_default_acl_that_hands_write_to_everybody_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert 'default:other::rw-' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_default_acl_that_hands_write_to_the_owning_group_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert 'default:group::rwx' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_default_group_grant_without_setgid_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert 'default:group::rwx' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_default_group_grant_with_setgid_follows_the_directory_group(self, tree, capsys):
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
        build_provisioner(ctx, store).apply()
        assert len(ctx.ansible.calls) == 2, 'the host was provisioned'

    def test_a_sticky_shared_root_with_a_default_write_grant_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert f'default:group:{SEAM}:rwx' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_world_writable_file_inside_the_toolchain_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert str(tool) in message, message
        assert 'world-writable' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_group_writable_directory_inside_the_toolchain_is_refused(self, tree, capsys):
        """The same file, writable through the group the agent is in: the agent
        keeps its supplementary groups, so the group bit is a real write bit
        for it."""
        directory = tree.shared / 'mise' / 'bin'
        directory.chmod(0o775)
        ctx, store = self._provision(tree)
        _own_as(ctx, 'devs', AGENT, directory)
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert 'group-writable' in message, message

    def test_a_toolchain_whose_acl_cannot_be_read_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'cannot read ACLs' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_toolchain_with_a_directory_that_cannot_be_listed_is_refused(self, tree, capsys):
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
                build_provisioner(ctx, store).apply()
            assert 'could not be read' in str(caught.value), str(caught.value)
            assert ctx.ansible.calls == [], 'a refused host was not provisioned'
        finally:
            hidden.chmod(0o755)

    def test_an_inaccessible_intermediate_directory_is_refused_not_read_as_absent(
        self, tree, capsys, monkeypatch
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'cannot be inspected' in message, message
        assert str(intermediate) in message, message
        writes = [argv for argv in ctx.runner.executed if argv and argv[0] == 'setfacl']
        assert writes == [], 'a refused host was not provisioned'

    def test_a_symlink_in_the_toolchain_to_a_writable_target_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert 'is a symlink to' in message, message
        assert f'user:{AGENT}:rw-' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_symlinked_directory_with_a_writable_file_inside_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not be writable by the agent' in message, message
        assert str(compiler) in message, message
        assert 'world-writable' in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_symlink_in_the_toolchain_into_the_home_is_refused(self, tree, capsys):
        """The grant on a shared resource is recursive and the kernel follows a
        symlink: a link inside the toolchain that points at the home hands the
        agent the home's files THROUGH the toolchain, whatever the home says
        about the agent."""
        link = tree.shared / 'mise' / 'bin' / 'home'
        link.symlink_to(tree.home)
        ctx, store = self._provision(tree)
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert "must not reach into the developer's home" in message, message
        assert str(tree.home) in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_world_traversable_home_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert "must not be traversable" in message, message
        assert str(tree.home) in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_home_traversable_through_the_seam_group_is_refused(self, tree, capsys):
        """0750 is closed enough — unless the owning group is one the agent is
        IN, and `apply` puts the agent in the seam group itself. The home may
        then be walked into as soon as the apply is done, so it is refused."""
        tree.home.chmod(0o750)
        ctx, store = self._provision(tree)
        _own_as(ctx, SEAM, DEV, tree.home)
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert "must not be traversable" in message, message
        assert SEAM in message, message

    def test_a_home_owned_by_the_agent_is_refused(self, tree, capsys, monkeypatch):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert "must not be traversable" in message, message
        assert f"is owned by {AGENT}" in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_directory_link_out_of_the_shared_tree_is_refused(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not reach outside the granted trees' in message, message
        assert str(link) in message, message
        assert str(outside) in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_directory_link_to_an_ancestor_of_a_shared_tree_is_refused(
        self, tree, capsys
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert 'must not reach outside the granted trees' in message, message
        assert str(link) in message, message
        assert str(tree.shared / 'Android') in message, message
        assert ctx.ansible.calls == [], 'a refused host was not provisioned'

    def test_a_directory_link_inside_the_shared_tree_is_allowed(self, tree, capsys):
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
        build_provisioner(ctx, store).apply()
        assert ctx.ansible.calls, 'the host was provisioned'




class TestSnapshot:
    def test_an_acl_is_dumped_before_the_grant_is_written(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner.apply()

        saved = State.from_json(store.path.read_text())
        assert str(tree.home) in saved.targets, saved.targets
        assert str(tree.wt) in saved.targets, saved.targets
        assert saved.targets[str(tree.home)].kind == 'node'
        assert saved.targets[str(tree.wt)].kind == 'tree'

        # The dump precedes the playbook: it records what the host had.
        commands = ctx.runner.commands()
        first_getfacl = next(i for i, c in enumerate(commands) if c.startswith('getfacl'))
        assert first_getfacl < len(commands)

    def test_a_second_apply_does_not_overwrite_the_first_snapshot(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        first = State.from_json(store.path.read_text()).targets[str(tree.wt)].dump
        first_text = store.read_dump(first)

        ctx2 = tree.context(roots=(tree.wt,))
        ctx2.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx:changed\n', '')),)
        capsys.readouterr()
        build_provisioner(ctx2, store).apply()
        capsys.readouterr()
        second = State.from_json(store.path.read_text()).targets[str(tree.wt)].dump
        # The dump NAME is a hash of the path, so comparing names proves nothing:
        # the CONTENT is what a second apply must not rewrite.
        assert first_text.splitlines()[-1] + '\n' == 'user::rwx\n'
        assert first_text == store.read_dump(second), 'the first snapshot was overwritten'

    def test_a_node_record_is_upgraded_to_a_tree(self, tree, capsys):
        """A tree dump COVERS a node one, so a record is upgraded, never narrowed."""
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner._snapshot(tree.wt, 'node')
        provisioner._snapshot(tree.wt, 'tree')
        _captured = capsys.readouterr()
        err = _captured.err
        assert 'upgraded to tree' in err, err
        assert State.from_json(store.path.read_text()).targets[str(tree.wt)].kind == 'tree'

    def test_a_failed_getfacl_stops_the_run(self, tree, capsys):
        # No shared toolchain: the tree of a shared resource is read earlier, and
        # that read is a refusal of its own — the snapshot has to be reached.
        ctx = tree.context(roots=(tree.wt,), sdk_dir_spec=None, toolchain_specs=())
        ctx.runner.responses = ((('getfacl', '--absolute-names', '--physical'),
                                 Result(1, '', 'not permitted')),)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
        assert 'could not snapshot' in str(caught.value), str(caught.value)

    def test_a_partial_or_unexpected_getfacl_output_stops_the_run(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,), sdk_dir_spec=None, toolchain_specs=())
        ctx.runner.responses = ((('getfacl', '--absolute-names', '--physical'),
                                 Result(0, 'garbage\n', '')),)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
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

    def test_every_target_is_dumped_before_any_grant_is_written(self, tree, capsys):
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
        provisioner = build_provisioner(ctx, store)
        # The PLAYBOOK is the writer: it grants the ACLs and changes the
        # membership, and the fake records the phase instead of running it. The
        # dumps are counted when it is called, so the order is the real one.
        called = []
        original = provisioner.ansible.run

        def spy(variables, check=False):
            called.append(len(ctx.runner.commands()))
            return original(variables, check)

        provisioner.ansible.run = spy
        provisioner.apply()

        commands = ctx.runner.commands()
        # The SNAPSHOT dumps are `--physical` (what `_snapshot_targets` runs);
        # `getfacl` without it is the mask inspection inside grant calculation,
        # which happens later and is a read, not a write.
        dumps = [i for i, c in enumerate(commands) if c.startswith('getfacl --absolute-names --physical')]
        assert dumps, 'nothing was dumped'
        assert called, 'the playbook never ran'
        assert max(dumps) < called[0], 'a grant was written before every target had been dumped'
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

    def _apply_spying_on_writes(self,capsys,  ctx, store):
        """Run apply, returning the journal state at every write."""
        observed = []
        original = store.save

        def spy(state):
            observed.append((len(ctx.runner.executed), state.model_copy(deep=True)))
            return original(state)

        store.save = spy
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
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

    def test_the_facts_precede_every_mutating_command(self, tree, capsys, monkeypatch):
        """The FACTS about the host are recorded BEFORE the host is changed.

        The snapshots and the baseline are what a rollback needs to put the
        host back, so they are written before the first mutation. The CLAIM
        about who owns what is a different thing: it follows the resource it
        is about, and that is the next test.

        The sudoers rule is VALIDATED before the record — a check that changes
        nothing — and INSTALLED after it. So the mutations are the file that
        lands, the playbook and the commands that change the host; the
        validation is not one of them.

        The failure is in the ACL phase, so the rule HAS landed by then: the
        ordering is measured against a mutation that really happened.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 2)

        landed = []
        real_link = sudoers.link_onto_a_free_name

        def spy_link(source, target, expected):
            # The journal's own state file is written atomically too; only the
            # SUDOERS file landing is a mutation of the host.
            if str(target) == str(ctx.cfg.sudoers_path):
                landed.append(len(ctx.runner.executed))
            return real_link(source, target, expected)

        monkeypatch.setattr(sudoers, 'link_onto_a_free_name', spy_link)

        observed = self._apply_spying_on_writes(capsys, ctx, store)

        assert observed, 'apply recorded nothing before failing'
        commands = ctx.runner.commands()
        writes = [i for i, c in enumerate(commands)
                  if c.startswith(('setfacl', 'usermod', 'useradd'))]
        writes += landed
        assert writes, 'nothing was written, so the ordering is untested'
        first_write = min(writes)
        for index, _state in observed:
            assert index <= first_write, 'a mutation happened before the journal recorded it'
        # And the record holds FACTS about the host as it was.
        facts = [state for _index, state in observed if state.targets or state.passwd is not None]
        assert facts, [state.model_dump() for _index, state in observed]
        # The claim about an account this apply CREATES is an INTENT: it is
        # written BEFORE the playbook, because a kill cannot be survived
        # otherwise — the account would be on the host and the journal would
        # know nothing about it. It is taken back when the phase that was
        # meant to carry it out FAILS, which is the next test.
        intents = [state for _index, state in observed if state.owned.get('user') == 'created']
        assert intents, 'no intent about the account was written before the playbook'
        # The failure here is in the ACL phase: the identity phase SUCCEEDED,
        # so the claim about the account is a real ownership claim and it
        # stays — the account is on the host and it is this tool's.
        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') == 'created', (
            'the claim about the account the phase created is gone'
        )

    def test_a_failure_in_the_identity_phase_leaves_no_claim_about_the_account(self, tree, capsys):
        """The playbook that creates the account failed: nothing is claimed.

        A claim on an account this script never created is a claim `rollback`
        believes — and it would delete somebody else's account. So the claim
        about a resource this apply CREATES is an INTENT, written before the
        playbook (a kill cannot be survived otherwise), and an intent the
        playbook did not carry out is taken back: the account is kept by every
        rollback, which is the safe side of a leak.
        """
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 1)
        self._apply_spying_on_writes(capsys, ctx, store)

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') is None, 'a claim was written for an account the playbook never created'
        assert saved.sudoers is None, saved.sudoers
        assert not ctx.cfg.sudoers_path.exists(), 'the rule outlived the failed phase'
        assert saved.targets, 'the snapshots were recorded before the write'

    def test_a_failure_in_the_acl_phase_still_leaves_the_snapshots(self, tree, capsys):
        """The second playbook run is where the worktree grants land. A rollback
        after that must be able to restore them, so the dumps have to exist."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 2)
        self._apply_spying_on_writes(capsys, ctx, store)

        saved = State.from_json(store.path.read_text())
        assert str(tree.wt) in saved.targets, saved.targets
        assert saved.targets[str(tree.wt)].dump is not None
        assert store.dump_exists(saved.targets[str(tree.wt)].dump), 'the dump file is missing, so rollback cannot restore it'

    def test_rollback_after_a_failed_apply_restores_what_was_snapshotted(self, tree, capsys, the_kernel_sees_every_process):
        """End to end: apply fails in the ACL phase, rollback runs and puts the
        recorded targets back rather than removing entries blind."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 2)
        self._apply_spying_on_writes(capsys, ctx, store)

        restore_ctx = tree.context(roots=(tree.wt,))
        restore_ctx.runner.responses = ()
        rollback = build_rollback(restore_ctx, store)
        # The account still exists (the playbook failed before removing anything).
        rollback.run()
        out = capsys.readouterr().out
        restored = [c for c in restore_ctx.runner.commands() if c.startswith('setfacl --restore')]
        assert restored, 'rollback did not restore any snapshot'
        assert 'restored' in out, out

    def test_a_failed_apply_releases_the_lock_for_the_rollback(self, tree, capsys):
        """The lock is held by the CLI loop, not by apply. A failure inside it must
        not leave the host unable to roll back."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 1)
        with pytest.raises(AgentAccountError), store.lock():
            build_provisioner(ctx, store).apply()
        with store.lock():
            pass  # the next verb can run

    def test_a_second_apply_after_a_failed_apply_converges(self, tree, capsys):
        """The host is half-provisioned; the next apply finishes the job.

        The failed apply left its record behind — the rule and the snapshots.
        The next apply must NOT refuse, must NOT write the rule a second
        time, and must end with the same record: the rule this tool wrote is
        still its own.
        """
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 1)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
        assert not ctx.cfg.sudoers_path.exists(), 'the failed phase left the rule behind'

        again = tree.context(roots=(tree.wt,))
        again.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        capsys.readouterr()
        build_provisioner(again, store).apply()
        capsys.readouterr()

        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is not None and saved.sudoers.ownership == 'created', saved.sudoers
        written = os.stat(again.cfg.sudoers_path).st_ino
        assert again.cfg.sudoers_path.read_text(encoding='utf-8').strip() == again.cfg.sudoers_rule

        # And the apply after that does not write the rule a second time.
        third = tree.context(roots=(tree.wt,))
        third.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        build_provisioner(third, store).apply()
        assert os.stat(third.cfg.sudoers_path).st_ino == written, 'the rule was written a second time'


class TestTheFailedPhaseIsUndone:
    """A failed phase 1 leaves no resource behind.

    Ansible applies its tasks until one of them fails: the account, the groups,
    the memberships and the pool may be there already — and none of them is
    CLAIMED, because a claim is written only after the playbook that creates
    the resource has run. A claim about a resource that does not exist yet is
    a claim `rollback` believes.

    So the apply takes the phase's own resources back itself: the failed phase
    is undone, and the host is the way it was before the phase.
    """

    def _a_phase_that_failed(self, ctx, left_behind=()):
        """A phase 1 that failed, and what it left behind.

        The fake host does not run a playbook, so the test says what the phase
        did before it failed: `left_behind` is a list of changes to the fake
        host. Only the FIRST call fails — the undo that follows it must run.

        Each change is handed the DECLARATION the phase was given: the identity
        it was told to create is in there, and a fake phase that invents its
        own uid would be a phase that created something else.
        """
        real = ctx.ansible.run
        failed = {'done': False}

        def run(variables, check=False):
            real(variables, check=check)
            if failed['done']:
                return
            failed['done'] = True
            for change in left_behind:
                change(ctx, variables)
            raise AgentAccountError('the phase failed')

        ctx.ansible.run = run

    def _the_undo(self, ctx):
        """The variables the undo handed to the playbook."""
        return ctx.ansible.calls[-1]['variables']

    def test_a_failed_phase_that_created_the_account_takes_it_back(self, tree):
        """Everything the failed phase created is gone again.

        The host had no agent account and no collaboration group, so the phase
        was about to create both — and the playbook creates them before it
        fails. Nothing is claimed about them, so the apply itself has to take
        them back: a resource the operator did not ask for must not stay
        behind with no way to get rid of it.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')

        def the_phase_created_them(host, variables):
            uid = variables['agent_uid']
            host.accounts.users[AGENT] = PasswdEntry(AGENT, uid, uid, str(tree.agent_home), '/bin/bash')
            host.accounts.groups[AGENT] = GroupEntry(AGENT, variables.get('agent_gid') or 2001, ())
            # The group is created with the gid the phase was TOLD to use: that
            # number is the proof the compensation checks the group against.
            host.accounts.groups[SEAM] = GroupEntry(SEAM, variables['agent_group_gid'], ())

        self._a_phase_that_failed(ctx, [the_phase_created_them])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        undo = self._the_undo(ctx)
        assert undo['agent_account_state'] == 'absent', undo
        assert undo['agent_remove_user'], 'the account the failed phase created is still there'
        assert undo['agent_remove_own_group'], 'the private group the failed phase created is still there'
        assert undo['agent_remove_group'], 'the collaboration group the failed phase created is still there'
        assert undo['agent_heavy_remove_pool'], 'the pool the failed phase created is still there'

    def test_the_failed_phase_leaves_no_claim_about_what_it_created(self, tree):
        """The undo is not a claim.

        The journal is what `rollback` believes. A claim about a resource the
        failed phase created would make a later rollback delete it — and the
        phase did not finish, so nobody can say the resource is ours. The undo
        takes the resource back; the journal says nothing about it.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._a_phase_that_failed(ctx)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        saved = State.from_json(store.path.read_text())
        assert not saved.owned, saved.owned
        assert saved.sudoers is None, saved.sudoers
        assert not ctx.cfg.sudoers_path.exists(), 'the rule outlived the failed phase'

    def test_an_adopted_account_is_kept_and_the_seam_it_held_stays(self, tree):
        """The account the phase FOUND is put back, not closed off.

        The rollback closes the collaboration seam for good. The undo does the
        opposite: it puts the account back the way the phase found it, so the
        seam it held before the phase stays.
        """
        ctx = tree.context(roots=(tree.wt,), seam_members=(DEV, AGENT))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._a_phase_that_failed(ctx)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        undo = self._the_undo(ctx)
        assert not undo['agent_remove_user'], 'the undo deleted an account it did not create'
        assert not [u for u in undo['agent_user_updates'] if u.get('groups') is not None], \
            'the seam the account held before the phase was taken away'

    def test_the_privileged_group_the_failed_phase_took_away_comes_back(self, tree):
        """The groups the phase took back are given back.

        The phase reconciles the agent to exactly the seam, and the privileged
        groups it held are the boundary this tool exists to remove. The undo
        puts them back: the account is as it was before the phase.
        """
        ctx = tree.context(roots=(tree.wt,), agent_groups=('docker',))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')

        def the_phase_took_the_group(host, variables):
            host.accounts.groups['docker'] = GroupEntry('docker', 969, (DEV,))

        self._a_phase_that_failed(ctx, [the_phase_took_the_group])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        undo = self._the_undo(ctx)
        updates = [u for u in undo['agent_user_updates'] if u.get('groups') is not None]
        assert any('docker' in (u.get('groups') or []) for u in updates), \
            'the privileged group did not come back'

    def test_the_password_the_failed_phase_locked_is_unlocked(self, tree):
        """The password the phase locked goes back to what it was.

        The account had a usable password before the phase and the phase
        locked it. The undo puts it back, exactly as the rollback does for an
        account this script adopted.
        """
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')

        def the_phase_locked_the_password(host, variables):
            host.runner.responses = (
                (('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),
                (('passwd', '--status'), Result(0, 'agent L 01/01/2026\n', '')),
            )

        self._a_phase_that_failed(ctx, [the_phase_locked_the_password])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        undo = self._the_undo(ctx)
        assert any(u.get('password_lock') is False for u in undo['agent_user_updates']), \
            'the password the phase locked is still locked'

    def test_a_password_locked_by_an_earlier_apply_is_not_unlocked(self, tree):
        """The undo restores THIS phase's baseline, not the first apply's.

        The journal holds the password state from before the FIRST apply: the
        account was usable then, and the first apply locked it. A later apply
        that fails must not hand that password back — the account was locked
        before the failed phase, and the undo puts the host back the way the
        failed phase found it.
        """
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),
            (('passwd', '--status'), Result(0, 'agent L 01/01/2026\n', '')),
        )
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted'}, passwd='P'))
        self._a_phase_that_failed(ctx)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        undo = self._the_undo(ctx)
        assert not any(u.get('password_lock') is False for u in undo['agent_user_updates']), \
            'the undo unlocked an account an earlier apply had locked'

    def test_the_membership_the_failed_phase_added_is_taken_back(self, tree):
        """The seam membership the phase added is taken back.

        The phase puts the developer in the collaboration group. The undo puts
        the account and the group back the way they were: the developer is
        out of the group again.
        """
        ctx = tree.context(roots=(tree.wt,), seam_members=())
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')

        def the_phase_added_the_developer(host, variables):
            host.accounts.groups[SEAM] = GroupEntry(SEAM, 2002, (DEV,))

        self._a_phase_that_failed(ctx, [the_phase_added_the_developer])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        undo = self._the_undo(ctx)
        updates = [u for u in undo['agent_user_updates'] if u.get('groups') is not None]
        assert any(u['name'] == DEV and SEAM not in (u.get('groups') or []) for u in updates), \
            'the developer is still in the collaboration group the phase added'


class TestTheCompensationIsReported:
    """The failure the operator sees is the PHASE's failure.

    The compensation is told BESIDE it, never instead of it: a compensation
    that fails must not become the error, because then the operator does not
    know WHICH phase failed — and the phase is what they have to fix.

    And a CANCELLATION is not a failure: a Ctrl+C is the operator saying STOP,
    and a rollback under them would be the tool deciding what their interrupt
    meant.
    """

    def _a_phase_that_raised(self, ctx, error):
        """A phase 1 that failed with `error` — the error the operator sees."""
        real = ctx.ansible.run
        failed = {'done': False}

        def run(variables, check=False):
            real(variables, check=check)
            if failed['done']:
                return
            failed['done'] = True
            raise error

        ctx.ansible.run = run

    def _an_undo_that(self, calls, report=None, error=None):
        """An undo collaborator that records its request and answers."""

        def undo(request):
            calls.append(request)
            if error is not None:
                raise error
            return report

        return undo

    def _the_host(self, tree):
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        return ctx

    def test_a_phase_that_failed_is_compensated_and_the_original_failure_is_raised(self, tree, capsys):
        """The phase failed, the compensation ran, and the operator still sees
        the phase's failure."""
        ctx = self._the_host(tree)
        store = StateStore(tree.tmp / 'state')
        calls = []
        undo = self._an_undo_that(
            calls,
            report=CompensationReport(CompensationStatus.COMPLETED, 'the account and the groups are gone'),
        )
        self._a_phase_that_raised(ctx, AgentAccountError('the phase failed'))

        with pytest.raises(AgentAccountError) as excinfo:
            build_provisioner(ctx, store, undo=undo).apply()

        assert str(excinfo.value) == 'the phase failed', 'the compensation replaced the failure'
        assert len(calls) == 1, 'the compensation did not run'
        assert isinstance(calls[0], UndoRequest), calls[0]
        captured = capsys.readouterr()
        assert 'the failed phase was taken back' in captured.err, captured.err

    def test_a_compensation_that_fails_does_not_replace_the_original_failure(self, tree, capsys):
        """The compensation's own failure is reported NEXT to the phase's."""
        ctx = self._the_host(tree)
        store = StateStore(tree.tmp / 'state')
        calls = []
        undo = self._an_undo_that(calls, error=RuntimeError('the compensation broke'))
        self._a_phase_that_raised(ctx, AgentAccountError('the phase failed'))

        with pytest.raises(AgentAccountError) as excinfo:
            build_provisioner(ctx, store, undo=undo).apply()

        assert str(excinfo.value) == 'the phase failed', 'the compensation replaced the failure'
        captured = capsys.readouterr()
        assert 'NOT fully taken back' in captured.err, captured.err
        assert 'the compensation broke' in captured.err, captured.err
        notes = getattr(excinfo.value, '__notes__', [])
        assert any('the compensation broke' in note for note in notes), notes

    def test_a_cancellation_is_not_compensated(self, tree, capsys):
        """A Ctrl+C is not a failed phase.

        The operator said STOP. A compensation under them would take away
        resources the operator may be using — and the tool would be deciding
        what their interrupt meant.
        """
        ctx = self._the_host(tree)
        store = StateStore(tree.tmp / 'state')
        calls = []
        undo = self._an_undo_that(calls, report=CompensationReport(CompensationStatus.COMPLETED, 'gone'))
        self._a_phase_that_raised(ctx, KeyboardInterrupt())

        with pytest.raises(KeyboardInterrupt):
            build_provisioner(ctx, store, undo=undo).apply()

        assert not calls, 'a cancellation was compensated'

    def test_a_system_exit_is_not_compensated(self, tree, capsys):
        """`SystemExit` is the same shape as a cancellation."""
        ctx = self._the_host(tree)
        store = StateStore(tree.tmp / 'state')
        calls = []
        undo = self._an_undo_that(calls, report=CompensationReport(CompensationStatus.COMPLETED, 'gone'))
        self._a_phase_that_raised(ctx, SystemExit(2))

        with pytest.raises(SystemExit):
            build_provisioner(ctx, store, undo=undo).apply()

        assert not calls, 'a cancellation was compensated'


class TestTheUndoRemovesOnlyWhatItCanProve:
    """The undo removes what the failed phase MADE — and only that.

    The phase was told what identity to create. An account that carries
    another uid by now may be somebody else's, and a name is not a proof: the
    undo keeps it and says so.
    """

    def _the_host(self, tree):
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        return ctx

    def _a_phase_that_failed(self, ctx, left_behind):
        real = ctx.ansible.run
        failed = {'done': False}

        def run(variables, check=False):
            real(variables, check=check)
            if failed['done']:
                return
            failed['done'] = True
            for change in left_behind:
                change(ctx, variables)
            raise AgentAccountError('the phase failed')

        ctx.ansible.run = run

    def test_an_account_with_another_uid_is_kept_and_named(self, tree, capsys):
        """Somebody else's account must survive the undo of a failed phase."""
        ctx = self._the_host(tree)
        store = StateStore(tree.tmp / 'state')

        def the_phase_created_an_account_with_another_uid(host, variables):
            host.accounts.users[AGENT] = PasswdEntry(AGENT, 9999, 9999, str(tree.agent_home), '/bin/bash')
            host.accounts.groups[AGENT] = GroupEntry(AGENT, variables.get('agent_gid') or 2001, ())
            # The group is created with the gid the phase was TOLD to use: that
            # number is the proof the compensation checks the group against.
            host.accounts.groups[SEAM] = GroupEntry(SEAM, variables['agent_group_gid'], ())

        self._a_phase_that_failed(ctx, [the_phase_created_an_account_with_another_uid])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        undo = ctx.ansible.calls[-1]['variables']
        assert undo['agent_remove_user'] is False, 'the undo deleted an account it could not prove was its own'
        captured = capsys.readouterr()
        assert 'kept the agent account' in captured.err, captured.err

    def test_the_private_state_directories_the_phase_created_are_the_only_ones_removed(self, tree, capsys):
        """A directory that was there before the phase belongs to the account.

        The phase creates the agent's private state; the undo removes the ones
        it CREATED. A directory that was already there — the account's own
        from an earlier run — is not this run's to take away.

        The account is ADOPTED here, and that is the hard case: the private
        state lives in the account's own home, which is somebody's home and not
        a directory this tool made.
        """
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        # `.gradle` was there before the phase; `.android` and `.cache` were not.
        (tree.agent_home / '.gradle').mkdir()

        def the_phase_created_the_private_state(host, variables):
            # The phase creates the private state directories, and it creates
            # them EMPTY: that is what makes an rmdir the right removal.
            for directory in variables['agent_private_dirs']:
                pathlib.Path(directory).mkdir(parents=True, exist_ok=True)

        self._a_phase_that_failed(ctx, [the_phase_created_the_private_state])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        undo = ctx.ansible.calls[-1]['variables']
        assert undo['agent_remove_private_dirs'] == [
            f'{tree.agent_home}/.android',
            f'{tree.agent_home}/.cache',
        ], undo['agent_remove_private_dirs']


class TestTheClaimsFollowTheResources:
    """A claim about a resource this apply CREATES is an INTENT; a claim about
    one it FOUND follows the playbook.

    `rollback` believes the journal: a claim of "created" for an account this
    script never made makes a later rollback delete somebody else's account.
    So the claims about the resources this apply creates are written BEFORE
    the playbook — a kill in the middle of it cannot be survived otherwise —
    and an intent the playbook did not carry out is taken back. The claims
    about the resources it found are written after it: a resource that was
    there BEFORE this apply cannot be ours, and a claim about it cannot be
    wrong.
    """

    def _failing_playbook(self, ctx, fail_on_call: int):
        calls = {'n': 0}
        real = ctx.ansible.run

        def run(variables, check=False):
            calls['n'] += 1
            if calls['n'] == fail_on_call:
                raise AgentAccountError(f'playbook failed on call {calls["n"]}')
            return real(variables, check=check)

        ctx.ansible.run = run

    def test_the_claim_about_an_adopted_account_is_written_after_the_playbook_ran(self, tree, capsys, monkeypatch):
        """An account that was there BEFORE this apply is not ours.

        Its claim says "adopted", and it follows the playbook that confirmed
        it: a resource that predates this apply cannot be ours, so a claim
        about it cannot be wrong — and it is written after the playbook
        because until then nothing says the account is there at all.
        """
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        seen = []
        original = provisioner.journal.owned

        def spy(key, how):
            # How many playbook runs had happened when the claim was written.
            seen.append((key, how, len(ctx.ansible.calls)))
            original(key, how)

        monkeypatch.setattr(provisioner.journal, 'owned', spy)
        provisioner.apply()
        claims = [entry for entry in seen if entry[0] == 'user']
        assert claims, 'the account was never claimed'
        assert all(calls >= 1 for _key, _how, calls in claims), claims

    def test_the_intent_about_an_account_this_apply_creates_is_written_before_the_playbook(self, tree, capsys, monkeypatch):
        """A kill cannot be survived otherwise.

        The account is created by the playbook, and the claim about it is
        written BEFORE it — an intent, taken back when the playbook does not
        carry it out. A journal that only learns about the account after the
        playbook returned says nothing about an apply that was killed in the
        middle of it, and the rollback that follows would have nothing to
        undo.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        seen = []
        original = provisioner.journal.owned

        def spy(key, how):
            seen.append((key, how, len(ctx.ansible.calls)))
            original(key, how)

        monkeypatch.setattr(provisioner.journal, 'owned', spy)
        provisioner.apply()
        claims = [entry for entry in seen if entry[0] == 'user']
        assert claims, 'the account was never claimed'
        assert all(calls == 0 for _key, _how, calls in claims), claims
        saved = State.from_json(store.path.read_text())
        assert saved.owned['user'] == 'created', saved.owned

    def test_the_claim_about_the_pool_is_written_before_the_playbook_that_creates_it(self, tree, capsys, monkeypatch):
        """The pool directories are created by the playbook, and the claim about
        them is an INTENT.

        The pool that is there after the playbook ran would look like a pool
        somebody else made — so the claim is asked about the moment BEFORE.
        And it is written BEFORE the playbook, because a kill in the middle of
        it would leave the pool on the host with nothing in the journal to
        undo it.
        """
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        seen = []
        original = provisioner.journal.owned

        def spy(key, how):
            seen.append((key, how, len(ctx.ansible.calls)))
            original(key, how)

        monkeypatch.setattr(provisioner.journal, 'owned', spy)
        provisioner.apply()
        claims = [entry for entry in seen if entry[0] == 'heavy-pool']
        assert claims, 'the pool was never claimed'
        assert all(calls == 0 for _key, _how, calls in claims), claims

    def test_an_intent_about_a_resource_that_is_not_there_is_taken_back(self, tree, capsys):
        """The intent is taken back when the playbook did not make the resource.

        A claim of "created" for a pool that is not there is a claim `rollback`
        believes — and a rollback that goes looking for a pool of ours that
        does not exist is a rollback that cannot be trusted.
        """
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 1)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('heavy-pool') is None, saved.owned
        assert saved.owned.get('heavy-base') is None, saved.owned

    def test_an_account_made_by_somebody_else_is_not_deleted_by_the_rollback(self, tree, capsys):
        """The apply failed before it created anything, so nothing is claimed.

        The account that is there afterwards is somebody else's — and the
        journal does not say it is this script's, so the rollback does not
        delete it.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 1)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
            capsys.readouterr()

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') is None, 'the failed apply claimed the account'

        # Somebody else made an account with that name in the meantime.
        rollback_ctx = tree.context(roots=(tree.wt,), agent_exists=True)
        rollback = build_rollback(rollback_ctx, store)
        plan = rollback.build_plan(store.load(), rollback.collect_facts(store.load()))
        assert plan.account.remove_user is False, 'the rollback would delete an account it never created'
        capsys.readouterr()
        rollback.run()
        capsys.readouterr()
        assert rollback_ctx.ansible.variables['agent_remove_user'] is False

    def test_the_group_made_by_somebody_else_is_not_deleted_by_the_rollback(self, tree, capsys):
        """The same for the group: no claim, no removal."""
        ctx = tree.context(roots=(tree.wt,), seam_exists=False)
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 1)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('group') is None, 'the failed apply claimed the group'

        # Somebody else made the group in the meantime.
        rollback_ctx = tree.context(roots=(tree.wt,), seam_exists=True)
        rollback = build_rollback(rollback_ctx, store)
        plan = rollback.build_plan(store.load(), rollback.collect_facts(store.load()))
        assert plan.account.remove_group is False, 'the rollback would delete a group it never created'


class TestTheLingerBaseline:
    """The lingering the account had before the apply, recorded BEFORE the
    playbook runs.

    It is a fact about the HOST and not a claim about ownership: a rollback
    turns the lingering off and stops the manager only when the account had
    no manager of its own to begin with. A baseline that was dropped when
    the apply failed would leave a later rollback guessing.
    """

    def test_the_baseline_is_recorded_before_the_playbook_runs(self, tree, capsys, monkeypatch):
        """A kill in the middle of the playbook must not take the baseline
        with it: the host would keep a lingering nothing remembers."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        seen = []
        original = provisioner.journal.linger

        def spy(value):
            # How many playbook runs had happened when the baseline was written.
            seen.append((value, len(ctx.ansible.calls)))
            original(value)

        monkeypatch.setattr(provisioner.journal, 'linger', spy)
        provisioner.apply()
        assert seen, 'the baseline was never recorded'
        assert all(calls == 0 for _value, calls in seen), seen

    def test_an_account_this_tool_creates_had_no_manager_of_its_own(self, tree, capsys):
        """The account did not exist, so it had no manager to keep alive."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        saved = State.from_json(store.path.read_text())
        assert saved.linger == 'no'

    def test_an_adopted_account_keeps_the_manager_it_had(self, tree, capsys, monkeypatch):
        """The marker systemd keeps is the answer for an account that was
        already there."""
        marker = tree.tmp / 'linger'
        marker.mkdir()
        (marker / AGENT).write_text('', encoding='utf-8')
        monkeypatch.setattr(systemd, 'LINGER_DIR', marker)
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        saved = State.from_json(store.path.read_text())
        assert saved.linger == 'yes'

    def test_an_unreadable_marker_leaves_the_baseline_unknown(self, tree, capsys, monkeypatch):
        """A marker that cannot be READ is "unknown" and never "no": a
        rollback that took it for "no" would turn off a manager it did not
        start."""
        blocker = tree.tmp / 'linger'
        blocker.write_text('', encoding='utf-8')
        monkeypatch.setattr(systemd, 'LINGER_DIR', blocker)
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        saved = State.from_json(store.path.read_text())
        assert saved.linger == 'unknown'


class TestPasswordRollback:
    """Rollback restores the ORIGINAL state, and never unlocks what it did not lock."""

    def _rollback(self,tree, capsys,  baseline: str, current: str) -> tuple[list[dict], str]:
        """Returns (the playbook's account updates, stdout + stderr).

        Both streams: the restoration message is stdout, the `nullok` caution is
        stderr, and a test that looked at one of them would miss half the contract.
        """
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, f'agent {current} 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted', 'group': 'adopted'}, passwd=baseline))
        rollback = build_rollback(ctx, store)
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        _captured = capsys.readouterr()
        out = _captured.out
        err = _captured.err
        return ctx.ansible.variables['agent_user_updates'], out + err

    def test_a_baseline_of_P_is_unlocked(self, tree, capsys):
        updates, out = self._rollback(tree, capsys, 'P', 'L')
        assert any(u.get('password_lock') is False for u in updates)
        assert 'unlocking' in out, out

    def test_a_baseline_of_NP_is_restored_to_empty_not_unlocked(self, tree, capsys):
        """Restoring NP is correct — it is what was there — but it must be loud,
        because the account returns to a state `nullok` treats as a login.

        And it is NOT `password_lock: false`: measured on Fedora 43, `usermod`
        refuses that with "unlocking the user's password would result in a
        passwordless account", because a passwordless `L` carries no hash to restore.
        """
        updates, out = self._rollback(tree, capsys, 'NP', 'L')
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

    def test_a_baseline_of_L_is_never_unlocked(self, tree, capsys):
        """The regression: an account locked BEFORE this tool must stay locked."""
        updates, out = self._rollback(tree, capsys, 'L', 'L')
        assert not (any(u.get('password_lock') is False for u in updates)), 'rollback unlocked an account that was locked before apply'
        assert 'unlocking' not in out, out

    def test_an_already_unlocked_account_is_not_unlocked_again(self, tree, capsys):
        updates, _ = self._rollback(tree, capsys, 'P', 'P')
        assert not (any(u.get('password_lock') is False for u in updates))


class TestPlaybookVariables:
    def test_apply_declares_the_private_directories_and_no_privileged_group(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()

        variables = ctx.ansible.variables
        assert variables['agent_account_state'] == 'present'
        assert [str(tree.agent_home / '.gradle'), str(tree.agent_home / '.android'), str(tree.agent_home / '.cache')] == variables['agent_private_dirs']
        declared = str(variables)
        for group in ('wheel', 'docker', 'kvm'):
            assert group not in declared, f'{group} must not be declared anywhere in the play variables'

    def test_a_dry_run_asks_the_playbook_for_check_mode(self, tree, capsys):
        ctx = tree.context(dry_run=True)
        store = StateStore(tree.tmp / 'state', dry_run=True)
        build_provisioner(ctx, store).apply()
        assert ctx.ansible.calls[-1]['check'], '--dry-run is --check --diff'
        # Reads are how the plan is computed; only WRITES are forbidden.
        writes = [
            argv
            for argv in ctx.runner.executed
            if argv and argv[0] in ('useradd', 'usermod', 'groupadd', 'groupdel', 'setfacl', 'userdel', 'gpasswd')
        ]
        assert writes == [], 'a dry run changed the host'

    def test_a_dry_run_writes_no_state_and_no_snapshot(self, tree, capsys):
        ctx = tree.context(dry_run=True)
        store = StateStore(tree.tmp / 'state', dry_run=True)
        build_provisioner(ctx, store).apply()
        out = capsys.readouterr().out
        assert not (store.path.exists())
        assert 'would snapshot' in out, out
        assert 'plan only' in out, out

    def test_apply_runs_identity_phase_before_acl_grants(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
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

    def test_apply_proceeds_when_the_agent_has_nothing_running(self, tree, capsys):
        """A quiet agent is the normal case: the first apply has no session to
        stop, and the ones after it have none running."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        assert ctx.ansible.calls, 'the playbook ran'

    def test_the_first_apply_has_nothing_to_stop(self, tree, capsys):
        """An account that does not exist yet cannot have processes: that is
        the first apply, and there is nothing to stop."""
        ctx = tree.context(agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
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

    def _apply(self, tree, capsys, **kwargs):
        ctx = tree.context(**kwargs)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        return ctx, store

    @staticmethod
    def _pool(tree):
        """The pool on the test's own disk: `<state_dir>/heavy/default`."""
        return tree.tmp / 'state' / 'heavy' / 'default'

    def test_the_two_directories_are_declared_root_owned_and_not_group_writable(self, tree, capsys):
        ctx, _ = self._apply(tree, capsys)
        directories = {entry['path']: entry for entry in ctx.ansible.variables['agent_heavy_dirs']}
        assert set(directories) == {str(base_dir(ctx.cfg)), str(pool_dir(ctx.cfg))}
        for entry in directories.values():
            assert entry['owner'] == 'root', entry
            assert entry['group'] == SEAM, entry
            assert entry['mode'] == '2750', 'group-traversable, NOT group-writable: ' + str(entry)

    def test_the_slot_files_are_declared_empty_root_owned_and_group_writable(self, tree, capsys):
        ctx, _ = self._apply(tree, capsys)
        files = ctx.ansible.variables['agent_heavy_slot_files']
        names = sorted(entry['path'].rsplit('/', 1)[-1] for entry in files)
        assert names == sorted([f'slot-{n}' for n in range(4)]), names
        for entry in files:
            assert entry['owner'] == 'root', entry
            assert entry['group'] == SEAM, entry
            assert entry['mode'] == '0660', entry

    def test_the_budget_is_declared_as_a_root_owned_readable_file(self, tree, capsys):
        ctx, _ = self._apply(tree, capsys)
        budget = ctx.ansible.variables['agent_heavy_budget']
        assert budget['path'] == str(budget_path(ctx.cfg))
        assert budget['content'] == '4', 'four slots: the number both identities count against'
        assert budget['owner'] == 'root', 'neither identity may raise the other\'s ceiling'
        assert budget['mode'] == '0644', budget

    def test_apply_never_asks_the_playbook_to_remove_the_pool(self, tree, capsys):
        ctx, _ = self._apply(tree, capsys)
        for call in ctx.ansible.calls:
            assert call['variables']['agent_heavy_remove_pool'] is False, 'apply creates the pool; only rollback removes it'
            assert call['variables']['agent_heavy_remove_base'] is False, call['variables']

    def test_a_pool_this_tool_created_is_recorded_as_created(self, tree, capsys):
        _, store = self._apply(tree, capsys)
        saved = State.from_json(store.path.read_text())
        assert saved.owned['heavy-pool'] == 'created'
        assert saved.owned['heavy-base'] == 'created'

    def test_a_pool_that_predates_apply_is_recorded_as_adopted(self, tree, capsys):
        """A pool an administrator set up belongs to the host: rollback must leave
        it exactly as it found it."""
        self._pool(tree).mkdir(parents=True)
        _, store = self._apply(tree, capsys)
        saved = State.from_json(store.path.read_text())
        assert saved.owned['heavy-pool'] == 'adopted'
        assert saved.owned['heavy-base'] == 'adopted'

    def test_a_base_that_predates_apply_is_recorded_as_adopted(self, tree, capsys):
        """The base and the pool have separate lifetimes, so they have separate
        ownership records: a base the host already had is not ours to delete,
        even when the pool inside it is."""
        self._pool(tree).parent.mkdir(parents=True)
        _, store = self._apply(tree, capsys)
        saved = State.from_json(store.path.read_text())
        assert saved.owned['heavy-base'] == 'adopted', 'the base predated apply'
        assert saved.owned['heavy-pool'] == 'created', 'the pool inside it did not'

    def test_an_operators_own_budget_survives_a_re_apply(self, tree, capsys):
        """`apply` declares what the host HAS, not what it would have chosen."""
        pool = self._pool(tree)
        pool.mkdir(parents=True)
        (pool / 'slots').write_text('2\n', encoding='utf-8')
        ctx, _ = self._apply(tree, capsys)
        assert ctx.ansible.variables['agent_heavy_budget']['content'] == '2'
        names = sorted(entry['path'].rsplit('/', 1)[-1] for entry in ctx.ansible.variables['agent_heavy_slot_files'])
        assert names == ['slot-0', 'slot-1'], names

    def test_a_broken_budget_is_refused_and_not_replaced(self, tree, capsys):
        """A budget nobody can read is a budget the two identities would disagree
        about — so `apply` refuses rather than replacing it with a number of its
        own. The two would then count against a budget neither of them chose."""
        pool = self._pool(tree)
        pool.mkdir(parents=True)
        (pool / 'slots').write_text('not a number\n', encoding='utf-8')
        with pytest.raises(AgentAccountError) as caught:
            self._apply(tree, capsys)
        assert 'does not carry a usable slot budget' in str(caught.value), str(caught.value)

    def test_a_budget_that_is_not_there_yet_gets_the_default(self, tree, capsys):
        """A pool with no budget file has simply not been given one: that is the
        default, not a broken pool."""
        self._pool(tree).mkdir(parents=True)
        ctx, _ = self._apply(tree, capsys)
        assert ctx.ansible.variables['agent_heavy_budget']['content'] == '4'

    def test_a_pool_path_that_is_a_symlink_is_refused(self, tree, capsys):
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
            self._apply(tree, capsys)
        message = str(caught.value)
        assert 'symlink' in message, message
        assert str(pool) in message, message
        assert stat.S_IMODE(elsewhere.stat().st_mode) == 0o755, 'the target must be as it was'
        assert pool.is_symlink(), 'the link must be as it was'

    def test_a_base_path_that_is_a_symlink_is_refused(self, tree, capsys):
        """The base holds the pool, and the playbook declares it too — so a link
        there is the same hole, one level up."""
        elsewhere = tree.tmp / 'elsewhere'
        elsewhere.mkdir()
        elsewhere.chmod(0o755)
        base = self._pool(tree).parent
        base.parent.mkdir(parents=True, exist_ok=True)
        base.symlink_to(elsewhere)
        with pytest.raises(AgentAccountError) as caught:
            self._apply(tree, capsys)
        message = str(caught.value)
        assert 'symlink' in message, message
        assert str(base) in message, message
        assert stat.S_IMODE(elsewhere.stat().st_mode) == 0o755, 'the target must be as it was'

    def test_a_pool_path_that_is_not_a_directory_is_refused(self, tree, capsys):
        """A regular file where the pool belongs is a malformed host, and the
        playbook would fail on it — so it is refused here, with a name, before
        anything is written."""
        pool = self._pool(tree)
        pool.parent.mkdir(parents=True)
        pool.write_text('not a directory', encoding='utf-8')
        with pytest.raises(AgentAccountError) as caught:
            self._apply(tree, capsys)
        message = str(caught.value)
        assert 'not a directory' in message, message
        assert str(pool) in message, message

    def test_a_refused_pool_path_leaves_the_journal_untouched(self, tree, capsys):
        """A refused host is untouched: nothing is recorded, and the playbook is
        never asked to change anything."""
        elsewhere = tree.tmp / 'elsewhere'
        elsewhere.mkdir()
        pool = self._pool(tree)
        pool.parent.mkdir(parents=True)
        pool.symlink_to(elsewhere)
        ctx, store = tree.context(), StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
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

    def _apply(self, tree, capsys, **kwargs):
        ctx = tree.context(**kwargs)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        return ctx, store

    def _pool_of_four_with_a_budget_of_two(self, tree):
        pool = self._pool(tree)
        pool.mkdir(parents=True)
        for number in range(4):
            (pool / f'slot-{number}').touch()
        (pool / 'slots').write_text('2\n', encoding='utf-8')
        return pool

    def test_a_pool_that_holds_something_that_is_not_a_slot_file_is_refused(
        self, tree, capsys, the_kernel_sees_every_process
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
            build_provisioner(ctx, store).apply()
        assert 'not slot files' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'nothing was played: the host is untouched'

    def test_a_retirement_refuses_a_link_and_leaves_its_target_alone(self, tree, capsys):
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

    def test_the_slot_files_the_budget_no_longer_covers_are_retired(self, tree, capsys, the_kernel_sees_every_process):
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        ctx, _ = self._apply(tree, capsys)
        assert ctx.ansible.variables['agent_heavy_surplus_slots'] == [
            str(pool / 'slot-2'),
            str(pool / 'slot-3'),
        ]

    def test_the_retirement_happens_before_the_budget_is_written(self, tree, capsys, the_kernel_sees_every_process):
        """A pool that cannot shrink keeps the budget it had: the operator's
        number and the pool's capacity then still agree."""
        self._pool_of_four_with_a_budget_of_two(tree)
        ctx, _ = self._apply(tree, capsys)
        assert ctx.ansible.variables['agent_heavy_budget']['content'] == '2'
        names = sorted(entry['path'].rsplit('/', 1)[-1] for entry in ctx.ansible.variables['agent_heavy_slot_files'])
        assert names == ['slot-0', 'slot-1'], names

    def test_a_pool_that_cannot_shrink_is_refused_and_nothing_is_played(self, tree, capsys, the_kernel_sees_every_process):
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        handle = open(pool / 'slot-2', 'r+')  # noqa: SIM115
        try:
            fcntl.flock(handle, fcntl.LOCK_EX)
            ctx = tree.context()
            store = StateStore(tree.tmp / 'state')
            with pytest.raises(AgentAccountError) as caught:
                build_provisioner(ctx, store).apply()
            assert 'cannot shrink' in str(caught.value), str(caught.value)
            assert ctx.ansible.calls == [], 'nothing was played: the host is untouched'
        finally:
            handle.close()

    def test_a_refused_retirement_leaves_no_journal_behind(self, tree, capsys, the_kernel_sees_every_process):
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
                build_provisioner(ctx, store).apply()
            assert 'cannot shrink' in str(caught.value), str(caught.value)
            assert not store.exists(), 'a refused host was left with a journal'
        finally:
            handle.close()

    def test_a_failure_after_the_retirement_leaves_the_host_as_it_was(
        self, tree, capsys, the_kernel_sees_every_process, monkeypatch
    ):
        """THE RETIREMENT IS THE FIRST WRITE, and the next step can fail.

        The retirement closes the surplus slot files before anything else, so
        the question is what a failure AFTER it leaves behind. The contract is
        the one the refusal above already has: a failed apply leaves the host
        as it was — the modes go back, the files are still there (only the
        playbook removes them), nothing was played and the journal holds
        nothing.
        """
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)

        def failing_snapshot(*args, **kwargs):
            raise AgentAccountError('the snapshot failed')

        monkeypatch.setattr(provisioner, '_snapshot_targets', failing_snapshot)
        with pytest.raises(AgentAccountError) as caught:
            provisioner.apply()
        assert 'the snapshot failed' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'nothing was played'
        assert not store.exists(), 'a failed host was left with a journal'
        for number in range(4):
            slot = pool / f'slot-{number}'
            assert slot.exists(), 'the retirement removes nothing by itself'
            assert stat.S_IMODE(slot.stat().st_mode) == 0o644, 'the slot must be as it was'

    def test_a_foreign_member_is_refused_before_the_journal_is_written(self, tree, capsys):
        """The seam is the developer's and the agent's: a third member would
        silently receive the same recursive write access to every authorized
        worktree. It is asked in the preflight, so the refusal leaves nothing
        behind."""
        ctx = tree.context(seam_members=(DEV, AGENT, 'somebody-else'))
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
        assert 'already holds' in str(caught.value), str(caught.value)
        assert not store.exists(), 'a refused host was left with a journal'

    def test_the_surplus_slots_are_closed_to_new_participants_while_they_are_retired(
        self, tree, capsys, the_kernel_sees_every_process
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
        build_provisioner(ctx, store).apply()
        assert seen.get('mode') == 0o600, seen

    def test_a_shrinking_pool_that_cannot_be_proven_free_is_refused(
        self, tree, capsys, the_kernel_cannot_see_every_process
    ):
        """A file that cannot be proven free is not a free file, and the
        retirement that cannot prove it leaves the pool as it was."""
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
        assert 'cannot be proven' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'nothing was played: the host is untouched'
        assert stat.S_IMODE((pool / 'slot-2').stat().st_mode) == 0o644, 'the slot must be as it was'

    def test_a_plan_only_says_what_it_would_retire_and_holds_nothing(self, tree, capsys, the_kernel_sees_every_process):
        """A plan changes nothing, so it must not keep a participant out of the
        pool either."""
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        ctx = tree.context(dry_run=True)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        out = capsys.readouterr().out
        assert f'rm {pool / "slot-2"}' in out, out


class TestSharedRoot:
    """Issue #9: the toolchain lives under a host-managed SHARED ROOT, and the
    tool does not own that root.

    The shared root is the operator's: it is created once, outside the
    developer's home, and everything the agent reaches under it is granted
    `rX` — traverse, never a write. `apply` never creates or chmods it, because
    state the journal does not record is state `rollback` cannot put back.
    """

    def test_apply_refuses_before_it_writes_anything(self, tree, capsys):
        """A missing required toolchain is a refusal, not a warning.

        The playbook must not run: a half-provisioned host that looks successful
        is exactly what this is here to prevent.
        """
        shutil.rmtree(tree.shared / 'mise')
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
        assert 'required shared path is missing' in str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook never ran'

    def test_apply_refuses_an_optional_toolchain_that_is_not_a_directory(self, tree, capsys):
        """OPTIONAL means "may be absent" — not "may be anything".

        A regular file at the declared path is a misconfiguration, and skipping
        it silently would hide it behind a successful `apply`.
        """
        (tree.shared / 'private').mkdir()
        (tree.shared / 'private' / 'tool').write_text('not a toolchain\n', encoding='utf-8')
        ctx = tree.context(toolchain_specs=('mise',), optional_toolchain_specs=('private/tool',))
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
        assert 'optional shared path is not a directory' in str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook never ran'

    def test_apply_refuses_a_dangling_optional_symlink(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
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

    def test_the_second_apply_takes_the_dropped_toolchain_back(self, tree, capsys):
        store = StateStore(tree.tmp / 'state')
        first = tree.context(toolchain_specs=('mise', 'bin'))
        build_provisioner(first, store).apply()
        capsys.readouterr()

        second = tree.context(toolchain_specs=('mise',))
        capsys.readouterr()
        build_provisioner(second, store).apply()
        capsys.readouterr()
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

    def test_the_traverse_grant_on_a_dropped_way_is_taken_back(self, tree, capsys):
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
        build_provisioner(first, store).apply()
        capsys.readouterr()

        second = tree.context(toolchain_specs=('mise',))
        capsys.readouterr()
        build_provisioner(second, store).apply()
        capsys.readouterr()
        grants = second.ansible.variables['agent_acl_grants']
        removed = [
            grant
            for grant in grants
            if grant.get('state') == 'absent' and grant['path'] == str(nested)
        ]
        assert removed, 'the dropped way keeps the traverse grant'

    def test_the_journal_remembers_what_was_granted(self, tree, capsys):
        store = StateStore(tree.tmp / 'state')
        ctx = tree.context(toolchain_specs=('mise',))
        build_provisioner(ctx, store).apply()
        saved = State.from_json(store.path.read_text())
        paths = {record.path for record in saved.grants}
        assert str(tree.shared / 'mise') in paths, saved.grants
        assert all(record.entity and record.etype for record in saved.grants)

    def test_a_dry_run_records_no_grants(self, tree, capsys):
        """A plan changes nothing, so it must not leave a record of grants that
        were never written."""
        store = StateStore(tree.tmp / 'state')
        ctx = tree.context(toolchain_specs=('mise',), dry_run=True)
        build_provisioner(ctx, store).apply()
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

    def test_an_observation_failure_records_no_ownership(self, tree, capsys):
        """The host could not be observed, so nothing is claimed about it."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        self._unreadable_worktree(ctx, tree)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
        saved = State.from_json(store.path.read_text()) if store.path.exists() else State()
        assert not saved.owned, saved.owned

    def test_an_account_created_after_a_failed_apply_is_not_removed_by_a_rollback(
        self, tree, capsys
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
            build_provisioner(ctx, store).apply()
            capsys.readouterr()

        # The administrator creates the account by hand, and the host can be
        # observed again.
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 2001, 2001, str(tree.agent_home), '/bin/bash')
        ctx.accounts.groups[AGENT] = GroupEntry(AGENT, 2001, ())
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        capsys.readouterr()
        build_provisioner(ctx, store).apply()
        capsys.readouterr()

        saved = State.from_json(store.path.read_text())
        assert saved.owned.get('user') == 'adopted', saved.owned
        rollback = build_rollback(ctx, store)
        capsys.readouterr()
        rollback._account_and_groups(ctx.accounts.passwd(AGENT))
        capsys.readouterr()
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

    def test_the_account_is_created_with_the_reserved_uid(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        expected = the_reserved_uid(ctx.cfg, ctx.accounts)
        build_provisioner(ctx, store).apply()
        variables = ctx.ansible.calls[0]['variables']
        assert variables['agent_uid'] == expected, variables['agent_uid']

    def test_the_reserved_uid_is_free_on_the_host(self, tree, capsys):
        """A uid that is taken would hand the account somebody's files."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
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
        provisioner = build_provisioner(ctx, store, fake_acls=False)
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

    def test_a_shared_directory_owned_by_the_reserved_uid_is_refused(self, tree, capsys, monkeypatch):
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
            build_provisioner(ctx, store).apply()
        message = str(caught.value)
        assert f'is owned by {AGENT}' in message, message
        assert ctx.ansible.calls == [], 'a refused host was provisioned anyway'

    def test_an_adopted_account_keeps_the_uid_it_has(self, tree, capsys):
        """An existing account is not renumbered: only a NEW account is created
        with the reserved uid."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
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

    def test_the_private_group_is_declared_for_a_new_account(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        variables = ctx.ansible.calls[0]['variables']
        assert variables['agent_create_own_group'] is True, variables
        assert variables['agent_own_group_exists'] is False, variables

    def test_the_private_group_is_not_declared_when_it_is_there(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        variables = ctx.ansible.calls[0]['variables']
        assert variables['agent_own_group_exists'] is True, variables
        assert variables['agent_create_own_group'] is False, variables

    def test_the_declaration_is_calculated_for_the_private_group(self, tree, capsys):
        """The primary group of a new account is the private one, and the
        declaration is calculated for the identity that has it."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner.apply()
        assert AGENT in provisioner._declared_agent_groups(), provisioner._declared_agent_groups()

    def test_an_adopted_account_is_moved_onto_the_private_group(self, tree, capsys):
        """An account whose primary group is PRIVILEGED is moved onto the private
        one — and that group has to exist first, or `usermod` refuses."""
        ctx = tree.context(roots=(tree.wt,))
        # The primary group is the privileged `docker`, and the account has no
        # group of its own — the shape a hand-made account has.
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 2001, 969, str(tree.agent_home), '/bin/bash')
        ctx.accounts.groups.pop(AGENT, None)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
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

    def test_a_uid_that_owns_a_leftover_file_is_not_reserved(self, tree, capsys, monkeypatch):
        """The number is free in the passwd database — and still owns a file."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        # The number that WOULD be free — on this host, not on the machine the
        # test was written on. The leftover file claims it, and the
        # reservation has to give the next one.
        candidate = the_reserved_uid(ctx.cfg, ctx.accounts)
        self._stale(tree, monkeypatch, uid=candidate)
        expected = the_reserved_uid(ctx.cfg, ctx.accounts)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        reserved = ctx.ansible.calls[0]['variables']['agent_uid']
        assert reserved != candidate, 'the agent would inherit the leftover file'
        assert reserved == expected, reserved

    def test_a_gid_that_owns_a_leftover_file_is_not_reserved(self, tree, capsys, monkeypatch):
        """The group is created with a gid, and the gid owns a leftover file."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        candidate = the_reserved_gid(ctx.cfg, ctx.accounts)
        self._stale(tree, monkeypatch, gid=candidate)
        expected = the_reserved_gid(ctx.cfg, ctx.accounts)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        reserved = ctx.ansible.calls[0]['variables']['agent_gid']
        assert reserved != candidate, 'the group would own the leftover file'
        assert reserved == expected, reserved

    def test_the_private_group_is_created_with_the_reserved_gid(self, tree, capsys):
        """The gid is OURS, not whatever `groupadd` would pick."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        expected = the_reserved_gid(ctx.cfg, ctx.accounts)
        build_provisioner(ctx, store).apply()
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
        provisioner = build_provisioner(ctx, store, fake_acls=False)
        expected = the_reserved_gid(ctx.cfg, ctx.accounts)
        reserved = provisioner._planned_agent_gid()
        # `apply` reserves it BEFORE the calculation; this is the same step.
        provisioner._planned_gid = reserved
        assert reserved == expected, reserved
        assert provisioner.acls.group_name(reserved) == AGENT
        assert provisioner.acls.group_name(reserved + 1) != AGENT

    def test_the_reserved_numbers_are_not_claimed_when_they_are_owned(self, tree, capsys):
        """The reservation is a property of the host, not a constant."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        variables = ctx.ansible.calls[0]['variables']
        taken_uids = {entry.uid for entry in ctx.accounts.all_passwd()}
        assert variables['agent_uid'] not in taken_uids, variables['agent_uid']


class TestThePasswordStateIsReadOnce:
    """The password state is OBSERVED once, and the plan and the journal agree.

    Two reads of the same question can answer differently — the account may be
    locked by somebody else in between — and then the journal would describe a
    state the plan did not see.
    """

    def test_the_password_state_is_read_once(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent P 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        reads = [c for c in ctx.runner.commands() if c.startswith('passwd --status')]
        assert len(reads) == 1, reads


class TestTheSudoersIsCheckedBeforeTheRecord:
    """The rule is validated BEFORE the baseline is recorded.

    The record is sticky: `rollback` believes it. A rule this apply refuses
    — a symlink, a file somebody else wrote, a rule that does not parse —
    must not leave a "created" for an account the apply never made.
    """

    def _refused(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        target = tree.tmp / 'real-sudoers'
        target.write_text(ctx.cfg.sudoers_rule, encoding='utf-8')
        link = tree.tmp / 'sudoers-link'
        link.symlink_to(target)
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': link})
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
        saved = State.from_json(store.path.read_text()) if store.path.exists() else State()
        return ctx, saved

    def test_a_refused_sudoers_records_no_ownership(self, tree, capsys):
        _ctx, saved = self._refused(tree, capsys)
        assert not saved.owned, saved.owned

    def test_a_refused_sudoers_stops_the_playbook(self, tree, capsys):
        ctx, _saved = self._refused(tree, capsys)
        assert ctx.ansible.calls == [], 'a refused rule was provisioned anyway'

    def test_an_unparseable_rule_records_no_ownership(self, tree, capsys):
        """The rule does not parse: the refusal happens before the record."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('visudo',), Result(1, '', 'syntax error')),)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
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

    def test_an_unreadable_worktree_acl_stops_the_apply_before_the_playbook(self, tree, capsys):
        """A root whose ACL cannot be read has NO facts, and a declaration cannot
        be calculated on a guess. The host must be untouched: no account, no
        group, no playbook phase."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(tree.wt)), Result(1, '', 'permission denied')),
        )
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
        assert ctx.ansible.calls == [], 'the playbook ran on a host whose facts could not be read'

    def test_the_declaration_is_computed_before_the_first_playbook_phase(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        seen = []
        original = provisioner._grant_facts

        def spy(common_dirs):
            seen.append(len(ctx.ansible.calls))
            return original(common_dirs)

        provisioner._grant_facts = spy
        provisioner.apply()
        assert seen == [0], 'the facts were read after the playbook had already run'

    def test_the_declaration_is_computed_once_and_both_phases_share_it(self, tree, capsys):
        """One declaration, computed once: the identity phase carries none of it,
        and the ACL phase carries exactly the one that was computed."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        assert len(ctx.ansible.calls) == 2, ctx.ansible.calls
        identity, acl_phase = ctx.ansible.calls
        assert identity['variables']['agent_acl_grants'] == []
        assert acl_phase['variables']['agent_acl_grants'], 'the ACL phase carries no grants'

    def test_the_common_git_directory_is_resolved_once_per_root(self, tree, capsys):
        """Git is asked ONCE per root.

        The facts and the declaration must name the SAME store: a linked
        worktree's `.git` pointer that moves between the two questions would
        otherwise make them name two different ones — and the writable
        metadata grants would be written for a store nothing was read from.
        """
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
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

    def test_apply_check_and_rollback_agree_on_a_symlinked_root(self, tree, tmp_path, capsys):
        link = tmp_path / 'link'
        link.symlink_to(tree.wt, target_is_directory=True)
        store = StateStore(tree.tmp / 'state')
        ctx = tree.context(roots=(link,))
        assert ctx.cfg.roots == (tree.wt,), 'the root is resolved once, at the configuration'
        build_provisioner(ctx, store).apply()
        capsys.readouterr()

        # The journal names the REAL path: a rollback restores that path, and a
        # later apply compares that path with what it declares.
        saved = State.from_json(store.path.read_text())
        paths = {record.path for record in saved.grants}
        assert str(tree.wt) in paths, saved.grants
        assert str(link) not in paths, 'the journal must name the real path'

        # `check` compares the journal with what it declares: the same worktree,
        # so nothing is stale.
        checker = build_checker(tree.context(roots=(link,)))
        capsys.readouterr()
        checker._stale_grants()
        out = capsys.readouterr().out
        assert 'FAIL' not in out, out
        assert 'UNVERIFIED' not in out, out

        # And a rollback finds the snapshot it took.
        restore_ctx = tree.context(roots=(link,))
        capsys.readouterr()
        build_rollback(restore_ctx, store).run()
        out = capsys.readouterr().out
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

    def test_a_directory_that_cannot_be_listed_stops_the_apply(self, tree, capsys, monkeypatch):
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
            build_provisioner(ctx, store).apply()
        assert 'ownership scope' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook ran on a host whose ownership could not be read'

    def test_a_file_that_cannot_be_read_stops_the_apply(self, tree, capsys, monkeypatch):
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
            build_provisioner(ctx, store).apply()
        assert 'ownership' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook ran on a host whose ownership could not be read'

    def test_a_scope_that_cannot_be_resolved_stops_the_apply(self, tree, capsys, monkeypatch):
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
            build_provisioner(ctx, store).apply()
        assert 'ownership scope' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook ran on a host whose ownership could not be read'

    def test_a_scope_that_is_not_a_directory_stops_the_apply(self, tree, capsys):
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
            build_provisioner(ctx, store).apply()
        assert 'ownership scope' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook ran on a host whose ownership could not be read'

    def test_a_scope_that_is_not_there_is_not_a_refusal(self, tree, capsys):
        """Nothing there is nothing to read — not a failure to read."""
        ctx = self._host(
            tree,
            shared_root=tree.tmp / 'nowhere',
            sdk_dir_spec=None,
            toolchain_specs=(),
        )
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        assert ctx.ansible.calls, 'the apply did not run'

    def test_a_failed_scan_is_not_cached(self, tree, capsys, monkeypatch):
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

    def _reserved(self, ctx, capsys):
        store = StateStore(ctx.cfg.state_dir)
        build_provisioner(ctx, store).apply()
        return ctx.ansible.calls[0]['variables']['agent_gid']

    def test_the_primary_gid_of_an_account_is_not_reserved(self, tree, capsys):
        """The developer's primary gid, with NO group record carrying it."""
        ctx = self._host(tree)
        ctx.accounts.users[DEV] = PasswdEntry(DEV, 1000, 1001, str(tree.home), '/bin/bash')
        reserved = self._reserved(ctx, capsys)
        assert reserved != 1001, "the agent would join a group that already holds the developer's files"
        assert reserved == 1002, reserved

    def test_a_gid_of_the_group_database_is_not_reserved(self, tree, capsys):
        ctx = self._host(tree)
        ctx.accounts.groups['tools'] = GroupEntry('tools', 1001, ())
        reserved = self._reserved(ctx, capsys)
        assert reserved != 1001, reserved
        assert reserved == 1002, reserved

    def test_the_root_group_is_never_reserved(self, tree, capsys):
        """gid 0 is root's group: it is never free, and it is said so."""
        ctx = self._host(tree)
        provisioner = build_provisioner(ctx, StateStore(ctx.cfg.state_dir))
        assert 0 in provisioner._taken_gids()
        reserved = self._reserved(ctx, capsys)
        assert reserved != 0, reserved

    def test_an_existing_private_group_keeps_its_gid(self, tree, capsys):
        """The group is there: its gid is its own, and nothing is reserved."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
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

    def test_no_gid_is_reserved_when_the_private_group_exists(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner.apply()
        assert provisioner._planned_gid is None
        assert 'agent_gid' not in ctx.ansible.calls[0]['variables']

    def test_the_scope_is_not_scanned_when_the_private_group_exists(self, tree, capsys, monkeypatch):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)

        def refuse():
            raise AssertionError('the ownership scope was scanned for a group that is not created')

        monkeypatch.setattr(provisioner, '_ownership_roots', refuse)
        provisioner.apply()

    def test_the_acl_reader_maps_no_speculative_gid(self, tree, capsys):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store, fake_acls=False)
        provisioner.apply()
        assert provisioner._planned_gid is None
        assert provisioner.acls.group_name(1001) != AGENT


class TestTheSudoersIsRecordedAfterItIsInstalled:
    """The ownership is a fact about a file that IS THERE.

    The record is sticky: `rollback` believes it, and a rollback that removes a
    file this apply never installed removes somebody else's rule. So the claim
    is written after the rename, and a failure before it leaves no claim.
    """

    def test_the_ownership_is_recorded_after_the_file_is_installed(self, tree, capsys, monkeypatch):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        seen = []
        original = provisioner.journal.record_sudoers

        def spy(ownership, identity):
            seen.append((ownership, ctx.cfg.sudoers_path.exists()))
            original(ownership, identity)

        monkeypatch.setattr(provisioner.journal, 'record_sudoers', spy)
        provisioner.apply()
        claims = [entry for entry in seen if entry[0] in ('created', 'adopted')]
        assert claims, 'the sudoers file was never recorded'
        assert all(installed for _how, installed in claims), claims
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is not None and saved.sudoers.ownership in ('created', 'adopted'), saved.sudoers

    def test_a_failed_install_records_no_ownership(self, tree, capsys, monkeypatch):
        """The move fails: the file is not there, so nothing is owned."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')

        def failing_link(source, target, expected):
            raise OSError(5, 'Input/output error', str(target))

        monkeypatch.setattr(sudoers, 'link_onto_a_free_name', failing_link)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
        saved = State.from_json(store.path.read_text()) if store.path.exists() else State()
        assert saved.sudoers is None, saved.sudoers
        assert saved.owned.get('user') != 'created', 'a claim was written for an account the playbook never created'
        assert not ctx.cfg.sudoers_path.exists(), 'a file that could not be installed is there'

    def test_the_rule_is_validated_once(self, tree, capsys):
        """The bytes that are installed are the bytes that were validated."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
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

    def _reserved(self, ctx, capsys):
        store = StateStore(ctx.cfg.state_dir)
        build_provisioner(ctx, store).apply()
        variables = ctx.ansible.calls[0]['variables']
        return variables['agent_uid'], variables['agent_gid']

    def test_the_owner_of_the_homes_parent_is_not_reserved(self, tree, capsys, monkeypatch):
        ctx = self._host(tree)
        self._owned_by(monkeypatch, tree.tmp, uid=1001)
        uid, _gid = self._reserved(ctx, capsys)
        assert uid != 1001, 'the agent would own the directory the homes live in'
        assert uid == 1002, uid

    def test_the_group_of_the_homes_parent_is_not_reserved(self, tree, capsys, monkeypatch):
        ctx = self._host(tree)
        self._owned_by(monkeypatch, tree.tmp, gid=1001)
        _uid, gid = self._reserved(ctx, capsys)
        assert gid != 1001, 'the agent group would own the directory the homes live in'
        assert gid == 1002, gid

    def test_the_owner_of_the_shared_root_is_not_reserved(self, tree, capsys, monkeypatch):
        ctx = self._host_with_its_own_homes(tree)
        self._owned_by(monkeypatch, tree.shared, uid=1001)
        uid, _gid = self._reserved(ctx, capsys)
        assert uid != 1001, uid
        assert uid == 1002, uid

    def test_the_group_of_the_shared_root_is_not_reserved(self, tree, capsys, monkeypatch):
        ctx = self._host_with_its_own_homes(tree)
        self._owned_by(monkeypatch, tree.shared, gid=1001)
        _uid, gid = self._reserved(ctx, capsys)
        assert gid != 1001, gid
        assert gid == 1002, gid


class TestTheSudoersIsJournaledBeforeTheDirectorySync:
    """The file and the claim are written together, or the claim is written first.

    The rename makes the file real; the fsync of the directory makes the RENAME
    durable. A failure between the two leaves the file installed — and the
    journal has to say so, or a rollback does not know the file is ours.
    """

    def test_a_failed_directory_sync_leaves_no_unjournaled_file(self, tree, capsys, monkeypatch):
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        real_fsync = os.fsync

        def failing_fsync(fd):
            # The directory the rule lives in — and nothing else: the file
            # itself is synced too, and that one has to succeed.
            try:
                name = os.readlink(f'/proc/self/fd/{fd}')
            except OSError:
                name = ''
            if name == str(ctx.cfg.sudoers_path.parent):
                raise OSError(5, 'Input/output error', 'the directory')
            return real_fsync(fd)

        monkeypatch.setattr(os, 'fsync', failing_fsync)
        with pytest.raises(OSError):
            build_provisioner(ctx, store).apply()
        assert ctx.cfg.sudoers_path.exists(), 'the file was installed and nobody owns it'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is not None and saved.sudoers.ownership == 'created', saved.sudoers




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

    def test_the_scope_that_vanished_is_skipped_and_not_refused(self, tree, capsys, monkeypatch):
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
        build_provisioner(ctx, store).apply()
        assert ctx.ansible.calls, 'the apply did not run'

    def test_the_root_that_vanishes_between_the_stat_and_the_walk_is_skipped(self, tree, capsys, monkeypatch):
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

    def test_the_scope_that_cannot_be_read_is_still_refused(self, tree, capsys, monkeypatch):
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
            build_provisioner(ctx, store).apply()
        assert 'ownership scope' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == [], 'the playbook ran on a host whose ownership could not be read'

    def test_the_scope_that_was_already_gone_is_skipped(self, tree, capsys):
        """The root was not there when the scope was resolved: nothing to read."""
        ctx = self._host_with_its_own_homes(
            tree, shared_root=tree.tmp / 'nowhere', sdk_dir_spec=None, toolchain_specs=()
        )
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        uids, gids = provisioner._stale_owner_ids()
        assert isinstance(uids, frozenset) and isinstance(gids, frozenset)
        # And the whole apply runs: a scope that is not there is not a refusal.
        build_provisioner(ctx, store).apply()
        assert ctx.ansible.calls, 'the playbook did not run on a host without a shared root'

    def test_the_scope_that_is_already_gone_when_it_is_read_is_skipped(self, tree, capsys, monkeypatch):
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



class TestTheManagerIsPartOfTheApply:
    """A successful apply MEANS the account lingers AND the manager answers.

    TWO QUESTIONS, AND BOTH ARE ASKED. The launcher refuses to run without a
    manager that can hold the agent's scope, and a manager that stops with the
    last session of the account is no manager at all — so an apply that ended
    without either would report a host that cannot work. The refusal takes
    nothing back: the account, the grants and the journal stay, so the state
    can be continued -- the manager may be starting slowly, and a later apply
    waits for it again.
    """

    def test_an_apply_whose_manager_does_not_answer_is_refused(self, tree):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store, wait_for_manager=lambda uid: False).apply()
        message = str(caught.value)
        assert 'manager' in message, message
        assert 'did not accept a scope' in message, message

    def test_the_refusal_says_what_to_run_next(self, tree):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store, wait_for_manager=lambda uid: False).apply()
        message = str(caught.value)
        assert 'apply again' in message, message
        assert 'rollback' in message, message

    def test_an_account_that_does_not_linger_is_refused(self, tree):
        """A host whose account does not linger has no manager to wait for,
        and the refusal names the reason instead of guessing at it."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store, linger_state=lambda user: 'no').apply()
        message = str(caught.value)
        assert 'linger' in message, message
        assert 'does not linger' in message, message

    def test_a_manager_that_answers_does_not_excuse_a_missing_lingering(self, tree):
        """THE TWO QUESTIONS ARE SEPARATE. A manager that is running right now
        is not a manager that STAYS, and the launcher needs the one that
        stays: the agent has no login session, so a manager that lives only
        while a session is open is never there for the agent."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store, wait_for_manager=lambda uid: True,
                              linger_state=lambda user: 'no').apply()
        assert 'does not linger' in str(caught.value), str(caught.value)

    def test_a_refused_apply_keeps_the_journal_it_can_continue_from(self, tree):
        """The lingering that was not enabled leaves nothing to roll back
        against, so the journal stays and the next apply can try again."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store, linger_state=lambda user: 'no').apply()
        assert store.path.exists(), 'the journal was taken back'

    def test_a_refused_apply_keeps_the_state_it_can_continue_from(self, tree):
        """Nothing is taken back: the journal stays, so the next apply or the
        rollback can continue from here."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store, wait_for_manager=lambda uid: False).apply()
        assert store.path.exists(), 'the journal was taken back'
        assert ctx.ansible.calls, 'the play did not run'

    def test_an_apply_whose_manager_answers_succeeds(self, tree, capsys):
        """The normal case: the manager answers, and the apply says done."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        out = capsys.readouterr().out
        assert '=== done' in out, out

def a_phase_that_failed(ctx, left_behind=()):
    """A phase 1 that failed, and what it left behind.

    The fake host does not run a playbook, so the test says what the phase
    did before it failed: `left_behind` is a list of changes to the fake host.
    Only the FIRST call fails — the compensation that follows must run.

    Each change is handed the DECLARATION the phase was given: the identity
    it was told to create is in there, and a fake phase that invents its own
    uid would be a phase that created something else.
    """
    real = ctx.ansible.run
    failed = {'done': False}

    def run(variables, check=False):
        real(variables, check=check)
        if failed['done']:
            return
        failed['done'] = True
        for change in left_behind:
            change(ctx, variables)
        raise AgentAccountError('the phase failed')

    ctx.ansible.run = run


class TestTheHomeIsNotTakenOver:
    """A home that was already there is NOT this tool's.

    `userdel --remove` takes the home with the account, and the account of a
    failed phase is one this apply created. So the compensation removes the
    home too — unless the home was there before the phase. A directory that
    was already on the disk belongs to somebody else, and nothing anywhere
    records what was in it.

    So the preflight REFUSES such a host before the first write, and the
    compensation removes the home only when this apply created it.
    """

    def test_a_home_without_its_account_is_refused_before_any_write(self, tree):
        """The refusal happens while the host is untouched.

        The directory is somebody else's: its inode, its contents and its
        permissions are all still there afterwards.
        """
        home = tree.tmp / 'somebody-elses-home'
        home.mkdir(mode=0o700)
        (home / 'their-data').write_text('not ours\n', encoding='utf-8')
        before = os.stat(home)
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False, agent_home=str(home))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')

        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()

        assert 'already there' in str(caught.value), str(caught.value)
        assert not ctx.ansible.calls, 'the host was changed before the refusal'
        after = os.stat(home)
        assert after.st_ino == before.st_ino, 'the directory was replaced'
        assert after.st_mode == before.st_mode, 'the permissions changed'
        assert (home / 'their-data').read_text(encoding='utf-8') == 'not ours\n', 'a file was deleted'

    def test_the_compensation_removes_the_home_it_created(self, tree):
        """The home the phase created goes with the account."""
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')

        def the_phase_created_the_account(host, variables):
            pathlib.Path(variables['agent_home']).mkdir(parents=True, exist_ok=True)
            host.accounts.users[AGENT] = PasswdEntry(
                AGENT, variables['agent_uid'], variables['agent_uid'], variables['agent_home'], '/bin/bash'
            )

        a_phase_that_failed(ctx, [the_phase_created_the_account])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        undo = ctx.ansible.calls[-1]['variables']
        assert undo['agent_remove_user'] is True
        assert undo['agent_remove_home'] is True, 'the home this apply created was left behind'


class TestTheRuleIsInstalledAfterTheIdentity:
    """The rule is installed AFTER the identity exists — or not at all.

    The rule names a USER, not a uid: `devel ALL=(agent) NOPASSWD: ...` works
    for whoever holds the name `agent` next. Installed before the phase, it
    outlived a phase that failed — and it gave the name away.
    """

    def test_a_failed_phase_leaves_no_rule(self, tree):
        """The phase failed, so there is no rule."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        a_phase_that_failed(ctx)

        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        assert not ctx.cfg.sudoers_path.exists(), 'the rule outlived the failed phase'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, saved.sudoers

    def test_a_rule_that_was_there_before_is_not_touched(self, tree):
        """A rule this tool wrote before is not taken away by a failed apply."""
        path = tree.tmp / 'sudoers'
        ctx = tree.context(roots=(tree.wt,), sudoers_path=str(path))
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        before = os.stat(path)
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        a_phase_that_failed(ctx)

        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        after = os.stat(path)
        assert after.st_ino == before.st_ino, 'the file was replaced'
        assert path.read_text(encoding='utf-8') == ctx.cfg.sudoers_rule + '\n', 'the file was changed'

    def test_the_rule_is_installed_after_the_identity_phase(self, tree):
        """The install comes after the phase: the account exists when the rule does."""
        ctx = tree.context(roots=(tree.wt,))
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        seen = []
        original = provisioner.sudoers.install

        def spy(ownership):
            seen.append(len(ctx.ansible.calls))
            return original(ownership)

        provisioner.sudoers.install = spy
        provisioner.apply()

        assert seen, 'the rule was never installed'
        assert all(calls >= 1 for calls in seen), seen

    def test_the_name_taken_after_a_failed_apply_is_adopted_and_not_deleted(self, tree):
        """The next apply meets somebody else's account under the same name.

        The failed apply took its own account back. An administrator creates
        an account with the same name — a different uid, a different home —
        and the next apply ADOPTS it: it is not this tool's to delete.
        """
        ctx = tree.context(roots=(tree.wt,), agent_exists=False, seam_exists=False)
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        a_phase_that_failed(ctx)
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        their_home = tree.tmp / 'their-home'
        their_home.mkdir(mode=0o700)
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 4242, 4242, str(their_home), '/bin/bash')
        ctx.accounts.groups[AGENT] = GroupEntry(AGENT, 4242, ())

        build_provisioner(ctx, store).apply()

        removals = [call for call in ctx.ansible.calls if call['variables'].get('agent_remove_user')]
        assert not removals, 'the account of somebody else was removed'
        assert ctx.accounts.passwd(AGENT).uid == 4242


class TestTheCollaborationGroupIsOursOnlyWhenWeSaidSo:
    """The gid the group is CREATED with is reserved BEFORE the phase.

    A gid read after the failure is the gid of whatever holds the name by
    then — and the undo would delete it, because it looks like the group the
    phase made. So the group is created WITH a gid this apply reserved, and
    the undo checks the group against THAT number.

    And a group that was already there is never removed at all: it belongs to
    the host, not to this apply.
    """

    def test_the_phase_is_told_which_gid_to_create_the_group_with(self, tree):
        ctx = tree.context(roots=(tree.wt,), seam_exists=False)
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()

        variables = ctx.ansible.calls[0]['variables']
        assert variables['agent_create_group'] is True
        assert variables['agent_group_gid'] is not None, 'the group was created with whatever the host picks'

    def test_a_group_that_was_there_before_is_never_removed(self, tree):
        """An adopted group is not this tool's to delete."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        a_phase_that_failed(ctx)

        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        undo = ctx.ansible.calls[-1]['variables']
        assert undo['agent_remove_group'] is False, 'a group this apply adopted was removed'

    def test_a_group_with_another_gid_is_kept_and_named(self, tree, capsys):
        """The group was created with a gid this apply did NOT reserve."""
        ctx = tree.context(roots=(tree.wt,), seam_exists=False)
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')

        def the_phase_created_the_group_with_another_gid(host, variables):
            host.accounts.groups[SEAM] = GroupEntry(SEAM, 4321, ())

        a_phase_that_failed(ctx, [the_phase_created_the_group_with_another_gid])
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()

        undo = ctx.ansible.calls[-1]['variables']
        assert undo['agent_remove_group'] is False, 'a group with another gid was removed'
        captured = capsys.readouterr()
        assert 'kept the agent-dev group' in captured.err, captured.err


class TestTheCompensationBoundary:
    """The compensation never replaces the original failure.

    Everything the compensation needs is prepared INSIDE one boundary: the
    request, and the take-back itself. A failure while the request is being
    prepared — a host read that raises — is a failure of the COMPENSATION,
    and it becomes a FAILED report; the phase's own exception is what leaves
    the apply.
    """

    def test_a_failure_while_the_request_is_prepared_is_a_failed_compensation(self, tree, capsys, monkeypatch):
        """The preparation is inside the boundary."""

        def broken(preflight):
            raise OSError('the host could not be read')

        monkeypatch.setattr('agent_isolation.provision.the_undo_request', broken)
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        a_phase_that_failed(ctx)

        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()

        assert 'the phase failed' in str(caught.value), str(caught.value)
        captured = capsys.readouterr()
        assert 'the compensation could not be completed' in captured.err, captured.err
        assert 'the host could not be read' in captured.err, captured.err

    def test_a_host_read_that_fails_inside_the_compensation_is_a_failed_compensation(self, tree, capsys):
        """A host read that raises is a failure of the compensation.

        The group database can refuse to answer in the middle of the
        take-back. That is not the phase's failure — the phase failed for its
        own reason — so the original exception is what leaves the apply, and
        the report says the compensation could not be completed.
        """
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')

        def the_group_database_stopped_answering(host, variables):
            def refusing(name):
                raise OSError('the group database is not answering')

            host.accounts.group = refusing

        a_phase_that_failed(ctx, [the_group_database_stopped_answering])

        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()

        assert 'the phase failed' in str(caught.value), str(caught.value)
        captured = capsys.readouterr()
        assert 'the compensation could not be completed' in captured.err, captured.err
        assert 'the group database is not answering' in captured.err, captured.err

    def test_a_failure_in_the_take_back_is_a_failed_compensation(self, tree, capsys):
        """The take-back itself is inside the boundary too."""

        def broken(request):
            raise RuntimeError('the take-back failed')

        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        a_phase_that_failed(ctx)

        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store, undo=broken).apply()

        assert 'the phase failed' in str(caught.value), str(caught.value)
        captured = capsys.readouterr()
        assert 'the compensation could not be completed' in captured.err, captured.err
        assert 'the take-back failed' in captured.err, captured.err
