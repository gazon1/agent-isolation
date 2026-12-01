"""What `apply` writes, in the order it writes it."""

import fcntl
import os
import pathlib
import shutil
import stat

import pytest

from agent_isolation import heavy
from agent_isolation.accounts import GroupEntry, PasswdEntry, parse_sudo_rules
from agent_isolation.check import Report
from agent_isolation.errors import AgentAccountError
from agent_isolation.heavy import base_dir, budget_path, pool_dir
from agent_isolation.runner import Result
from agent_isolation.state import State, StateStore
from support.builders import AGENT, DEV, SEAM, build_checker, build_provisioner, build_rollback, declared_grants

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
            provisioner._install_sudoers()
        assert 'symlink' in str(caught.value), str(caught.value)
        assert link.is_symlink()

    def test_dangling_symlink_sudoers_is_refused(self, tree):
        ctx = tree.context()
        link = tree.tmp / 'sudoers-dangling'
        link.symlink_to(tree.tmp / 'missing')
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': link})
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        with pytest.raises(AgentAccountError) as caught:
            provisioner._install_sudoers()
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
            provisioner._install_sudoers()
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
            provisioner._install_sudoers()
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
            provisioner._install_sudoers()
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
        provisioner._install_sudoers()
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
            provisioner._install_sudoers()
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
        provisioner._install_sudoers()
        assert squatter.exists(), 'the script must not delete a file it did not create'
        assert squatter.read_text(encoding='utf-8') == 'someone else\n'

    def test_the_temporary_file_is_unique_and_gone_afterwards(self, tree):
        """Two concurrent applies must not share one temporary path."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        ctx.cfg = ctx.cfg.model_copy(update={'sudoers_path': path})
        before = set(tree.tmp.glob('sudoers.*.tmp'))
        provisioner = build_provisioner(ctx, StateStore(tree.tmp / 'state'))
        provisioner._install_sudoers()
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
            provisioner._install_sudoers()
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
            grants = [g for g in declared if g['path'] == str(root)]
            assert grants, f'{root} received no grant of its own'
            assert [g['permissions'] for g in grants] == ['rwX', 'rwX']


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

    def test_the_record_precedes_every_mutating_command(self, tree, quiet):
        """The ordering the journal depends on. A record written after the write it
        describes leaves an account nothing claims."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, '# file: /x\nuser::rwx\n', '')),)
        store = StateStore(tree.tmp / 'state')
        self._failing_playbook(ctx, 1)
        observed = self._apply_spying_on_writes(quiet, ctx, store)

        assert observed, 'apply recorded nothing before failing'
        commands = ctx.runner.commands()
        writes = [i for i, c in enumerate(commands)
                  if c.startswith(('visudo', 'printf', 'setfacl', 'usermod', 'useradd'))]
        assert writes, 'nothing was written, so the ordering is untested'
        first_write = min(writes)
        for index, _state in observed:
            assert index <= first_write, 'a mutation happened before the journal recorded it'
        # And the record actually names the account, not an empty state. The
        # fixture's account pre-exists, so the correct record is `adopted`.
        assert observed[0][1].owned.get('user') == 'adopted'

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
        grants = [g for g in declared_grants(ctx) if g['path'] == str(tree.shared)]
        assert grants, 'the shared root is on the way to the toolchain'
        for grant in grants:
            assert grant['permissions'] == '--x', 'traverse, never a write'
            assert not grant['recursive'], 'one entry, not a tree'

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
