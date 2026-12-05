"""The agent account, the seam group and the home it may live in."""

import errno
import os

import pytest

from agent_isolation.accounts import (
    AccountUpdate,
    PasswdEntry,
    SystemAccounts,
)
from agent_isolation.errors import AgentAccountError
from agent_isolation.git import Git, validate_roots
from agent_isolation.runner import Result
from agent_isolation.state import StateStore
from support.builders import AGENT, DEV, SEAM, build_provisioner


class TestRefusal:
    def test_a_worktree_inside_the_home_is_refused(self, tree):
        """The home is not traversable by the agent, so a worktree there cannot
        be reached.

        The opt-in (`--allow-in-home`) bought a traverse grant on the home, and
        that grant is what issue #9 removes: it opened every world-readable file
        under the home. So the option went with it.
        """
        inside = tree.home / 'work' / 'wt'
        inside.mkdir(parents=True)
        (inside / '.git').mkdir()
        ctx = tree.context(roots=(inside,))
        with pytest.raises(AgentAccountError) as caught:
            validate_roots(ctx.cfg, ctx.git)
        message = str(caught.value)
        assert 'not traversable' in message, message
        assert str(inside) in message, message
        assert '--allow-in-home' not in message, 'the opt-in went with the grant it paid for'

    def test_the_home_itself_is_refused(self, tree):
        """The home is snapshotted as a NODE; a recursive grant over the same path
        could not be undone by that snapshot — and now it is refused outright."""
        ctx = tree.context(roots=(tree.home,))
        with pytest.raises(AgentAccountError) as caught:
            validate_roots(ctx.cfg, ctx.git)
        assert 'not traversable' in str(caught.value), str(caught.value)

    def test_a_bare_repository_is_not_a_worktree(self, tree):
        ctx = tree.context(roots=(tree.wt,), is_worktree=False)
        with pytest.raises(AgentAccountError) as caught:
            validate_roots(ctx.cfg, ctx.git)
        assert 'is not a git worktree' in str(caught.value), str(caught.value)

    def test_a_missing_root_is_refused_before_anything_is_written(self, tree):
        ctx = tree.context(roots=(tree.tmp / 'nope',))
        with pytest.raises(AgentAccountError) as caught:
            validate_roots(ctx.cfg, ctx.git)
        assert 'not a directory' in str(caught.value), str(caught.value)

    def test_an_account_that_is_root_is_refused(self, tree):
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 0, 0, '/home/agent', '/bin/bash')
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_unprivileged_uid()
        assert 'uid 0' in str(caught.value), str(caught.value)

    def test_an_account_sharing_the_developers_uid_is_refused(self, tree):
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 1000, 1000, '/home/agent', '/bin/bash')
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_unprivileged_uid()
        assert 'same identity' in str(caught.value), str(caught.value)

    def test_a_home_inside_the_developers_home_is_refused(self, tree):
        ctx = tree.context(agent_home=str(tree.home / 'agent'))
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_own_home(str(tree.home / 'agent'))
        assert 'inside the developer' in str(caught.value), str(caught.value)

    def test_the_root_as_a_home_is_refused(self, tree):
        ctx = tree.context()
        with pytest.raises(AgentAccountError) as caught:
            ctx.require_own_home('/')
        assert 'it is /' in str(caught.value), str(caught.value)

    def test_a_foreign_member_of_the_group_stops_apply(self, tree):
        ctx = tree.context(seam_members=(DEV, AGENT, 'mallory'))
        store = StateStore(tree.tmp / 'state', dry_run=True)
        provisioner = build_provisioner(ctx, store)
        with pytest.raises(AgentAccountError) as caught:
            provisioner._plan_memberships(ctx.accounts.passwd(AGENT), None)
        assert 'mallory' in str(caught.value), str(caught.value)

    def test_adopted_unsafe_system_home_is_refused(self, tree):
        for home in ('/etc', '/var/lib'):
            ctx = tree.context(agent_home=home)
            problem = ctx.home_problem(home)
            assert problem, home
        ctx = tree.context(agent_home='/home/another-user')
        problem = ctx.home_problem('/home/another-user')
        assert problem

    def test_adopted_symlink_home_is_refused(self, tree):
        home = tree.tmp / 'agent-home-link'
        home.symlink_to(tree.tmp / 'elsewhere')
        ctx = tree.context(agent_home=str(home))
        problem = ctx.home_problem(str(home))
        assert 'symlink' in problem, problem

    def test_adopted_world_readable_home_is_refused(self, tree):
        home = tree.tmp / 'agent-home-open'
        home.mkdir(mode=0o755)
        ctx = tree.context(agent_home=str(home))
        problem = ctx.home_problem(str(home))
        assert 'group/world accessible' in problem, problem

    def test_nested_git_metadata_is_rejected(self, tree):
        nested = tree.wt / 'sub'
        nested.mkdir()
        (nested / '.git').mkdir()
        ctx = tree.context(roots=(tree.wt,))
        with pytest.raises(AgentAccountError) as caught:
            validate_roots(ctx.cfg, ctx.git)
        assert 'nested git metadata' in str(caught.value), str(caught.value)

    def test_nested_git_file_is_rejected(self, tree):
        nested = tree.wt / 'submodule'
        nested.mkdir()
        (nested / '.git').write_text('gitdir: ../.git/modules/submodule\n', encoding='utf-8')
        ctx = tree.context(roots=(tree.wt,))
        with pytest.raises(AgentAccountError) as caught:
            validate_roots(ctx.cfg, ctx.git)
        assert 'nested git metadata' in str(caught.value), str(caught.value)

    def test_linked_worktree_git_pointer_refuses_agent_owned_pointer(self, tree):
        root = tree.tmp / 'wt-linked'
        root.mkdir()
        gitfile = root / '.git'
        gitdir = tree.tmp / 'repo' / '.git' / 'worktrees' / 'wt-linked'
        gitdir.mkdir(parents=True)
        gitfile.write_text(f'gitdir: {gitdir}\n', encoding='utf-8')
        import os as _os
        if hasattr(_os, 'chown'):
            try:
                _os.chown(gitfile, 2001, -1)
            except PermissionError:
                pytest.skip('chown not permitted')
        else:
            pytest.skip('chown not available')
        ctx = tree.context(roots=(root,))
        ctx.git = Git(ctx.runner, accounts=ctx.accounts, agent_user=AGENT)
        with pytest.raises(AgentAccountError) as caught:
            ctx.git.common_dir(root)
        assert 'agent uid' in str(caught.value), str(caught.value)

    def test_linked_worktree_git_pointer_refuses_group_writable(self, tree):
        root = tree.tmp / 'wt-linked2'
        root.mkdir()
        gitfile = root / '.git'
        gitdir = tree.tmp / 'repo2' / '.git' / 'worktrees' / 'wt-linked2'
        gitdir.mkdir(parents=True)
        gitfile.write_text(f'gitdir: {gitdir}\n', encoding='utf-8')
        gitfile.chmod(0o664)
        ctx = tree.context(roots=(root,))
        ctx.git = Git(ctx.runner, accounts=ctx.accounts, agent_user=AGENT)
        with pytest.raises(AgentAccountError) as caught:
            ctx.git.common_dir(root)
        assert 'group/world writable' in str(caught.value), str(caught.value)


class TestMembership:
    """The seam is both identities and nobody else — and the developer only gains."""

    def _updates(self,tree,  ctx):
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        account = ctx.accounts.passwd(AGENT)
        plan = provisioner._plan_account(account, *provisioner._group_facts())
        return provisioner._plan_memberships(account, plan.passwd_code)[0]

    def test_the_developer_is_appended_never_replaced(self, tree):
        """`append: false` with a computed list would drop the developer from
        `wheel`/`docker`/`kvm` the first time the read was stale."""
        ctx = tree.context(seam_members=())
        update = next(u for u in self._updates(tree, ctx) if u.name == DEV)
        assert update.append, 'the developer only ever gains the seam'
        assert update.groups == (SEAM,)

    def test_the_agent_is_reconciled_to_exactly_the_seam(self, tree):
        ctx = tree.context(agent_groups=('docker', 'wheel'))
        update = next(u for u in self._updates(tree, ctx) if u.name == AGENT)
        assert not (update.append), 'the agent is reconciled, not appended to'
        assert update.groups == (SEAM,), 'a privileged group is the boundary defeated'

    def test_an_already_correct_agent_still_declares_the_seam(self, tree):
        ctx = tree.context()
        update = next(u for u in self._updates(tree, ctx) if u.name == AGENT)
        assert update.groups == (SEAM,)

    def test_a_primary_privileged_group_moves_the_primary_group(self, tree):
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 2001, 969, str(tree.agent_home), '/bin/bash')
        updates = self._updates(tree, ctx)
        assert any(u.primary_group == AGENT for u in updates)

class TestTheAccountUpdate:
    """The typed update, and the playbook's shape of it."""

    def test_a_field_that_is_not_set_is_not_part_of_the_update(self):
        """The playbook reads a key that is THERE as a value it has to act on:
        a "primary_group: None" would be a group named "None"."""
        update = AccountUpdate(name=AGENT, groups=(SEAM,), append=True)
        assert update.as_dict() == {'name': AGENT, 'groups': [SEAM], 'append': True}

    def test_the_update_cannot_be_changed_after_it_is_made(self):
        update = AccountUpdate(name=AGENT, groups=(SEAM,))
        with pytest.raises(AttributeError):
            update.groups.append('wheel')  # type: ignore[union-attr]

    @pytest.mark.parametrize(('fields', 'expected'), [
        ({}, {'name': AGENT}),
        ({'groups': ()}, {'name': AGENT, 'groups': []}),
        ({'append': False}, {'name': AGENT, 'append': False}),
        ({'password_lock': False}, {'name': AGENT, 'password_lock': False}),
        ({'password_unlock_to_empty': True}, {'name': AGENT, 'password_unlock_to_empty': True}),
        ({'primary_group': SEAM}, {'name': AGENT, 'primary_group': SEAM}),
    ])
    def test_the_update_is_serialized_as_it_was_given(self, fields, expected):
        """A field that is False is a field that IS set: the playbook acts on
        the key being there, not on it being true."""
        assert AccountUpdate(name=AGENT, **fields).as_dict() == expected


#: Locations an agent home must never be: the path decides, not what is there yet.
UNSAFE_HOMES = {
    '/etc': 'system path /etc',
    '/etc/agent': 'system path /etc',
    '/var/lib': 'system path /var/lib',
    '/var/lib/agent-account': 'system path /var/lib',
    '/usr/local/share/agent': 'system path /usr',
    '/srv/agent': 'system path /srv',
    '/mnt/data/agent': 'system path /mnt',
    '/home/another-user': "not the agent's own home",
    '/home': "not the agent's own home",
    '/': 'would write the agent',
}


class TestAdoptedHome:
    """An adopted home is judged by WHERE it is as well as what mode it has.

    `apply` chmods this path and installs `.gradle`/`.android`/`.cache` inside it,
    so a stale passwd record pointing at `/etc`, `/var/lib` or another user's home
    makes this tool write into system state or into a stranger's files.

    A MISSING home is deliberately not a problem: a fresh account has none, and
    `useradd -m` (through the playbook) creates it. That distinction is the whole
    reason the check exists — refusing a missing path would refuse every first
    install, and accepting an existing unsafe one is the vulnerability.
    """

    @pytest.mark.parametrize(('home', 'expected'), sorted(UNSAFE_HOMES.items()))
    def test_every_unsafe_location_is_refused(self, tree, home, expected):
        ctx = tree.context()
        problem = ctx.home_problem(home)
        assert problem, f'{home} was accepted as a home'
        assert expected in problem, problem

    @pytest.mark.parametrize('home', sorted(UNSAFE_HOMES))
    def test_an_unsafe_location_is_refused_even_when_it_does_not_exist(self, tree, home):
        """The refusal is about the PATH, not about what is there yet: a missing
        `/etc/agent` is still the wrong place for useradd to create a home."""
        ctx = tree.context()
        assert ctx.home_problem(home), f'{home} was accepted as a missing home'

    def test_a_missing_home_in_a_safe_location_is_allowed(self, tree):
        """The fresh-account case the playbook relies on."""
        ctx = tree.context()
        missing = tree.tmp / 'not-created-yet'
        assert not (missing.exists())
        assert ctx.home_problem(str(missing)) == ''

    def test_a_fresh_account_with_a_missing_home_provisions(self, tree, capsys):
        """End of the chain: `apply` must not refuse the host it is meant to set up."""
        agent_home = tree.tmp / 'fresh-agent-home'
        assert not (agent_home.exists())
        ctx = tree.context(agent_exists=False, agent_home=str(agent_home))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), Result(1, '', 'sudo: unknown user agent')),
            (('sudo', '--non-interactive', '--user=agent'), Result(1, '', '')),
        )
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        assert ctx.ansible.calls, 'the playbook ran for a fresh account'

    def test_an_adopted_home_in_a_system_path_refuses_before_any_write(self, tree, capsys):
        """Not only a predicate: `apply` itself stops, with the host untouched."""
        ctx = tree.context(agent_home='/var/lib/agent-account')
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            build_provisioner(ctx, store).apply()
        assert 'system path' in str(caught.value), str(caught.value)
        assert ctx.ansible.calls == []
        assert not ((tree.tmp / 'sudoers').exists())

    def test_an_adopted_symlinked_home_is_refused(self, tree):
        real = tree.tmp / 'elsewhere'
        real.mkdir(mode=0o700)
        link = tree.tmp / 'agent-home-link'
        link.symlink_to(real)
        problem = tree.context().home_problem(str(link))
        assert 'symlink' in problem, problem

    def test_an_adopted_world_readable_home_is_refused(self, tree):
        home = tree.tmp / 'agent-home-open'
        home.mkdir()
        home.chmod(0o755)
        problem = tree.context().home_problem(str(home))
        assert 'group/world accessible' in problem, problem

    def test_an_adopted_home_owned_by_a_stranger_is_refused(self, tree, monkeypatch):
        """Ownership, not just the mode: a 0700 directory owned by another uid is
        another identity's state, and `apply` would install into it.

        `home_problem` accepts the CURRENT euid as an owner too (a root-run `apply`
        sees root-owned homes), so the stranger is simulated by moving the euid
        away from the directory's real owner rather than by chown.
        """
        home = tree.tmp / 'agent-home-foreign'
        home.mkdir(mode=0o700)
        ctx = tree.context()
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, home.stat().st_uid + 1, 2001,
                                                   str(home), '/bin/bash')
        with monkeypatch.context() as patch:
            patch.setattr(os, 'geteuid', lambda: home.stat().st_uid + 1)
            problem = ctx.home_problem(str(home))
        assert 'owned by uid' in problem, problem

    def test_a_missing_home_is_not_reported_as_unreadable(self, tree):
        """`FileNotFoundError` is the fresh case; any OTHER stat error is a real
        problem and must not be swallowed into the same empty answer."""
        ctx = tree.context()
        denied = tree.tmp / 'denied-parent' / 'home'
        (tree.tmp / 'denied-parent').mkdir()
        (tree.tmp / 'denied-parent').chmod(0o000)
        try:
            if os.access(denied, os.F_OK):
                pytest.skip('running as root: permission denied cannot be provoked')
            problem = ctx.home_problem(str(denied))
            assert 'cannot stat' in problem, problem
        finally:
            (tree.tmp / 'denied-parent').chmod(0o700)


class TestTheProcessScan:
    """"Is this identity busy right now?" — and what an unanswerable scan says.

    The precondition that keeps the shared pool from being changed under a live
    agent session reads the answer from the KERNEL. The answer has two shapes:
    a list of pids, or "I could not look".

    An empty list means "this identity is idle" — and that is the answer that
    lets `apply` and `rollback` change the pool. So a scan that FAILED must
    never be reported as an empty list: it used to be, and a `/proc` that
    could not be read (or a process that could not be inspected) then looked
    exactly like a quiet host.
    """

    class _Entry:
        """A `/proc` entry whose `stat` answers what the test says."""

        def __init__(self, name, uid=None, error=None):
            self.name = name
            self._uid = uid
            self._error = error

        def stat(self):
            if self._error is not None:
                raise self._error
            return type('Stat', (), {'st_uid': self._uid})()

    def test_the_real_scan_finds_the_processes_of_this_identity(self):
        """The real reader, on the real `/proc`: the answer is the pids of the
        processes that run as this uid — including this very one."""
        accounts = SystemAccounts()
        mine = os.getpid()
        pids = accounts.processes_of(os.getuid())
        assert mine in pids, pids

    def test_a_process_that_disappeared_is_skipped(self, monkeypatch):
        """ENOENT and ESRCH are the ordinary races of a live machine: the
        process exited while the list was being read, and a process that is
        gone cannot be holding anything."""
        accounts = SystemAccounts()
        gone = self._Entry('4242', error=OSError(errno.ENOENT, 'No such file or directory'))
        monkeypatch.setattr(os, 'scandir', lambda path: [gone])
        assert accounts.processes_of(1000) == []

    def test_a_process_that_cannot_be_inspected_is_a_refusal(self, monkeypatch):
        """EPERM is NOT a disappearance. The process may still be running, and
        the precondition that depends on the answer must not read it as
        "gone"."""
        accounts = SystemAccounts()
        denied = self._Entry('4242', error=OSError(errno.EPERM, 'Operation not permitted'))
        monkeypatch.setattr(os, 'scandir', lambda path: [denied])
        with pytest.raises(AgentAccountError) as caught:
            accounts.processes_of(1000)
        message = str(caught.value)
        assert 'cannot inspect the process 4242' in message, message
        assert 'I could not look' in message, message

    def test_a_proc_that_cannot_be_enumerated_is_a_refusal(self, monkeypatch):
        """The scan itself failed: the answer is not an empty list."""
        accounts = SystemAccounts()

        def denied(path):
            raise PermissionError(errno.EACCES, 'Permission denied')

        monkeypatch.setattr(os, 'scandir', denied)
        with pytest.raises(AgentAccountError) as caught:
            accounts.processes_of(1000)
        message = str(caught.value)
        assert 'cannot enumerate the processes' in message, message
        assert 'I could not look' in message, message

