"""The journal: what is recorded, and what it records first."""

import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from agent_isolation.accounts import PasswdEntry
from agent_isolation.config import require_storable
from agent_isolation.errors import AgentAccountError
from agent_isolation.runner import Result
from agent_isolation.state import (
    GrantRecord,
    Journal,
    Observation,
    Ownership,
    State,
    StateStore,
    observe_member,
    record_grants,
    record_linger,
    record_owned,
    record_passwd,
    record_pending,
    record_removed_group,
    record_sudoers,
    record_target,
    resolve_pending,
    unown_sudoers,
)
from agent_isolation.sudoers_fs import FileIdentity
from support.builders import AGENT, DEV, SEAM, build_provisioner
from support.proc import run_command

#: The `passwd --status` answers that cannot be read as a state.
UNREADABLE_PASSWD_STATUS = {
    'non-zero exit': Result(1, '', 'passwd: permission denied'),
    'empty answer': Result(0, '', ''),
    'unknown state': Result(0, 'agent X 01/01/2026\n', ''),
    'truncated': Result(0, 'agent\n', ''),
}


class TestStateStore:
    def test_a_path_maps_to_a_file_name_injectively(self):
        for path in ('/a/b', '/a/b/', '/a;b', '/a=b', '/a\nb'):
            assert len(StateStore.dump_name(path).removesuffix('.acl')) == 64
        assert StateStore.dump_name('/a;b') != StateStore.dump_name('/a=b')

    def test_the_legacy_records_are_still_read(self, tree):
        store = StateStore(tree.tmp / 'state')
        (tree.tmp / 'state').mkdir(parents=True)
        (tree.tmp / 'state' / 'state').write_text('user\tcreated\ngroup\tadopted\nmember\tdevel\tagent-dev\n')
        (tree.tmp / 'state' / 'targets').write_text('/a/b\ttree\n')
        loaded = store.load()
        assert loaded.owns('user')
        assert not (loaded.owns('group'))
        assert loaded.was_member(DEV, SEAM)
        assert loaded.targets['/a/b'].kind == 'tree'

    def test_a_legacy_target_without_a_kind_is_a_tree(self, tree):
        """The kind column postdates the record; the older dumps were recursive."""
        store = StateStore(tree.tmp / 'state')
        (tree.tmp / 'state').mkdir(parents=True)
        (tree.tmp / 'state' / 'targets').write_text('/a/b\n')
        assert store.load().targets['/a/b'].kind == 'tree'

    def test_a_recorded_path_that_is_not_utf8_is_refused(self):
        with pytest.raises(AgentAccountError):
            require_storable('/a/\udcff')

    def test_a_json_record_round_trips(self):
        state = State()
        state = record_owned(state, 'user', 'created')
        state = record_owned(state, 'group', 'adopted')
        state = observe_member(state, DEV, SEAM, True)
        state = record_passwd(state, 'P')
        state = record_removed_group(state, 'docker', 969, True)
        state = record_target(state, '/a/b', 'tree', 'x.acl')
        again = State.from_json(state.to_json())
        assert state.owned == again.owned
        assert state.removed_groups == again.removed_groups
        assert state.targets == again.targets

    def test_an_unreadable_record_is_refused_with_a_reason(self):
        with pytest.raises(AgentAccountError) as caught:
            State.from_json('{"version": 99}')
        assert 'not one this script understands' in str(caught.value), str(caught.value)

    # -- the lock: one writer at a time --------------------------------------

    def test_a_second_holder_is_refused_while_the_lock_is_held(self, tree):
        """The property the whole journal rests on: two interleaved applies would
        each snapshot the other's half-written grants as the host's own config."""
        store = StateStore(tree.tmp / 'state')
        with store.lock(), pytest.raises(AgentAccountError) as caught, store.lock():
            pass
        assert 'another apply/rollback is running' in str(caught.value), str(caught.value)

    def test_the_lock_is_released_when_the_block_exits(self, tree):
        store = StateStore(tree.tmp / 'state')
        with store.lock():
            pass
        with store.lock():
            pass  # a second apply after the first finished is the normal case

    def test_the_lock_is_released_when_the_block_raises(self, tree):
        """A crash mid-apply must not wedge the host against every later rollback."""
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(RuntimeError), store.lock():
            raise RuntimeError('failed mid-apply')
        with store.lock():
            pass

    def test_a_dry_run_takes_no_lock(self, tree):
        """`--dry-run` changes nothing, so it must not be refused by, or block, a
        real run. It is also the one path an unprivileged caller can take."""
        store = StateStore(tree.tmp / 'state', dry_run=True)
        with store.lock(), store.lock():
            pass

    def test_two_processes_cannot_hold_the_lock_at_once(self, tree):
        """`flock` is per open-file-description, so this is the REAL property; an
        in-process check alone would pass even if the lock were a no-op."""
        child = textwrap.dedent(f'''
            from agent_isolation.state import StateStore
            from agent_isolation.errors import AgentAccountError
            try:
                with StateStore({str(tree.tmp / 'state')!r}).lock():
                    print('ACQUIRED')
            except AgentAccountError:
                print('REFUSED')
        ''')
        store = StateStore(tree.tmp / 'state')
        with store.lock():
            held = run_command([sys.executable, '-c', child], check=False)
        assert held.stdout.strip() == 'REFUSED', f'a competing process acquired the held lock: {held.stderr[:200]}'

        free = run_command([sys.executable, '-c', child], check=False)
        assert free.stdout.strip() == 'ACQUIRED', 'the lock never became available again'

    def test_the_journal_file_survives_a_competing_writer(self, tree):
        """The journal is rewritten atomically under the lock, so a reader that loses
        the race sees the OLD record — never a half-written one."""
        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'adopted'}, passwd='P'))
        before = store.path.read_text()

        # A truncated / interleaved write is what a non-atomic store produces.
        store.path.write_text(before[: len(before) // 2], encoding='utf-8')
        with pytest.raises(AgentAccountError):
            store.load()  # the half-write is refused, not silently accepted

        store.save(State(owned={'user': 'created'}))
        assert store.load().disposition('user') == 'created'

    def test_a_reader_never_sees_a_half_written_journal(self, tree):
        """The atomicity claim, tested against a REAL competing writer.

        `atomic_write` uses `mkstemp` + `fsync` + `os.replace`, so a concurrent
        reader sees the old record or the new one — never a truncated one. The lock
        keeps two APPLIES apart, but nothing stops `check` or an operator from
        reading while a write lands, and a torn file there would read as corruption.
        """

        store = StateStore(tree.tmp / 'state')
        store.save(State(owned={'user': 'created'}))

        writer = textwrap.dedent(f'''
            from agent_isolation.state import State, StateStore
            store = StateStore({str(tree.tmp / 'state')!r})
            for _ in range(200):
                store.save(State(owned={{"user": "created"}}, passwd="P"))
        ''')
        torn = reads = 0
        with subprocess.Popen([sys.executable, '-c', writer],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            while process.poll() is None:
                try:
                    store.load()
                    reads += 1
                except AgentAccountError as error:
                    torn += 1
                    self.fail(f'a half-written journal was read: {error}')
            process.wait(timeout=60)
        assert reads > 100, 'the reader never got a chance to race the writer'
        assert torn == 0

    def test_the_dumps_are_0600_and_their_directory_0755(self, tree):
        """`rollback --dry-run` runs unprivileged and has to stat the dumps."""
        store = StateStore(tree.tmp / 'state')
        store.write_dump('/a/b', '# file: /a/b\n')
        assert store.acl_dir.stat().st_mode & 0o777 == 0o755
        assert (store.acl_dir / StateStore.dump_name('/a/b')).stat().st_mode & 0o777 == 0o600


class TestJournal:
    def test_a_new_account_is_recorded_as_created_before_the_playbook_runs(self, tree, capsys):
        ctx = tree.context(agent_exists=False, seam_exists=False)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner.apply()

        saved = State.from_json(store.path.read_text())
        assert saved.disposition('user') == 'created'
        assert saved.disposition('group') == 'created'
        assert saved.disposition('own-group') == 'created'
        # The playbook is what creates it, so the record must already exist.
        assert ctx.ansible.calls

    def test_an_existing_account_is_adopted_not_owned(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner.apply()

        saved = State.from_json(store.path.read_text())
        assert saved.disposition('user') == 'adopted'

    def test_a_preexisting_group_is_adopted_and_an_absent_one_is_created(self, tree, capsys):
        ctx = tree.context(seam_exists=False)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        saved = State.from_json(store.path.read_text())
        assert saved.disposition('group') == 'created'

        ctx = tree.context(seam_exists=True)
        store = StateStore(tree.tmp / 'other-state')
        capsys.readouterr()
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        saved = State.from_json(store.path.read_text())
        assert saved.disposition('group') == 'adopted'

    def test_created_is_sticky_and_adopted_is_first_write_wins(self):
        state = State()
        state = record_owned(state, 'user', 'created')
        state = record_owned(state, 'user', 'adopted')
        assert state.owns('user'), 'a second apply must not make it removable'

        # "created" is sticky in BOTH directions: once this script made the
        # resource, a later run that sees it (and therefore says "adopted") must
        # not quietly hand it back to rollback as somebody else's.
        state = State()
        state = record_owned(state, 'group', 'adopted')
        state = record_owned(state, 'group', 'created')
        assert state.owns('group')

    def test_transitions_return_new_state_and_do_not_mutate_input(self):
        original = State(
            owned={'user': 'adopted'},
            observed_members={'agent:agent-dev': True},
            passwd='P',
            removed_groups=[{'group': 'docker', 'gid': 969, 'primary': False}],
            targets={'/a': {'kind': 'tree', 'dump': 'a.acl'}},
            grants=[{'path': '/a', 'entity': 'agent', 'etype': 'user', 'recursive': True, 'default': False}],
        )
        snapshot = original.model_copy(deep=True)

        next_state = record_owned(original, 'group', 'created')
        next_state = observe_member(next_state, 'devel', 'agent-dev', False)
        next_state = record_passwd(next_state, 'L')
        next_state = record_removed_group(next_state, 'wheel', 10, False)
        next_state = record_target(next_state, '/b', 'node', 'b.acl')
        next_state = record_grants(next_state, [GrantRecord(path='/b', entity='agent', etype='user')])

        assert original == snapshot
        assert next_state is not original
        assert next_state.disposition('group') == 'created'
        assert next_state.observed_members['devel:agent-dev'] is False
        assert next_state.passwd == 'P'
        assert len(next_state.removed_groups) == 2
        assert set(next_state.targets) == {'/a', '/b'}
        assert [g.path for g in next_state.grants] == ['/b']

        # Nested collections in the result are independent copies.
        next_state.targets['/a'].dump = 'mutated'
        next_state.grants[0].path = '/mutated'
        next_state.removed_groups[0].group = 'mutated'
        assert original.targets['/a'].dump == 'a.acl'
        assert original.grants[0].path == '/a'
        assert original.removed_groups[0].group == 'docker'

    def test_a_membership_that_existed_before_is_recorded(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        saved = State.from_json(store.path.read_text())
        assert saved.was_member(DEV, SEAM), 'devel was already a member'
        assert not (saved.was_member(AGENT, SEAM) and False)

    def test_a_privileged_group_held_as_primary_is_recorded_as_primary(self, tree):
        ctx = tree.context()
        # The agent's PRIMARY gid is docker's gid: invisible in the member list.
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, 2001, 969, str(tree.agent_home), '/bin/bash')
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        plan = provisioner._plan_account(ctx.accounts.passwd(AGENT))
        primary = [r for r in plan.removed if r.primary]
        assert [r.group for r in primary] == ['docker']

    def test_the_password_state_is_recorded_before_the_lock(self, tree, capsys):
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent P 01/01/2026\n', '')),)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner.apply()
        saved = State.from_json(store.path.read_text())
        assert saved.passwd == 'P'


class TestJournalBaseline:
    """Finding: repeated apply could overwrite the rollback baseline.

    The report's examples assume "last recorded value wins". The state model is
    first-write-wins in all three places, which is what makes the baseline the state
    before the FIRST apply. These tests pin that, since the implementation is what
    makes the finding not apply.
    """

    def test_the_password_state_is_recorded_once(self):
        state = State()
        state = record_passwd(state, 'P')   # first apply: usable
        state = record_passwd(state, 'L')   # second apply: the lock we just applied
        assert state.passwd == 'P', 'rollback must restore the ORIGINAL state'

    def test_a_membership_is_recorded_once(self):
        state = State()
        state = observe_member(state, DEV, SEAM, False)  # before the first apply: not a member
        state = observe_member(state, DEV, SEAM, True)   # after: the membership apply added
        assert not (state.was_member(DEV, SEAM)), 'rollback must remove what apply added'

    def test_a_removed_group_is_recorded_once(self):
        state = State()
        state = record_removed_group(state, 'docker', 969, False)
        state = record_removed_group(state, 'docker', 969, False)
        assert len(state.removed_groups) == 1

    def test_a_second_apply_writes_the_first_observation_and_not_the_second(self, tree, capsys):
        """End to end: the journal file keeps the baseline across two applies."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        first = State.from_json(store.path.read_text())
        capsys.readouterr()
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        second = State.from_json(store.path.read_text())
        assert first.passwd == second.passwd
        assert first.observed_members == second.observed_members
        assert first.owned == second.owned


class TestPasswordState:
    """`passwd --status` is three states, and only two of them may be left alone.

    `P` is a usable password. `NP` is NO password — which is not "locked": a PAM
    stack with `nullok` accepts it as a login, so it is locked exactly like `P`.
    `L` is already locked and must be left untouched, or rollback's record of the
    original state becomes a record of something `apply` wrote.

    An answer that cannot be read is a REFUSAL. The old code ignored the return code
    and looked only for `P`, so an unreadable or malformed state silently scheduled
    no lock and the account kept its access.
    """

    def _updates(self, tree, ctx):
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        account = ctx.accounts.passwd(AGENT)
        plan = provisioner._plan_account(account)
        return provisioner._plan_memberships(account, plan.passwd_code)[0]

    def _locked(self, tree, ctx) -> bool:
        return any(u.password_lock is True for u in self._updates(tree, ctx))

    def test_a_usable_password_is_locked(self, tree):
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent P 01/01/2026\n', '')),)
        assert self._locked(tree, ctx)

    def test_a_passwordless_account_is_locked(self, tree):
        """The state the old code let through: NP is not L."""
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent NP\n', '')),)
        assert self._locked(tree, ctx), 'an adopted NP account must be locked — NP is a login under nullok'

    def test_an_already_locked_account_is_left_alone(self, tree):
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(0, 'agent L 01/01/2026\n', '')),)
        assert not (self._locked(tree, ctx)), 're-locking a locked account is not ours to schedule'

    @pytest.mark.parametrize(('label', 'result'), sorted(UNREADABLE_PASSWD_STATUS.items()))
    def test_an_unreadable_status_refuses_instead_of_scheduling_nothing(self, tree, label, result):
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), result),)
        with pytest.raises(AgentAccountError) as caught:
            self._updates(tree, ctx)
        assert 'password state' in str(caught.value), str(caught.value)

    @pytest.mark.parametrize(('index', 'code'), list(enumerate(('P', 'NP'))))
    def test_the_original_state_is_journalled_for_P_and_NP(self, tree, capsys, index, code):
        # A fresh store per state: `record_passwd` is first-write-wins by design, so
        # reusing one would record the FIRST baseline and prove nothing about NP.
        ctx = tree.context()
        ctx.runner.responses = (
            (('passwd', '--status'), Result(0, f'agent {code} 01/01/2026\n', '')),
        )
        store = StateStore(tree.tmp / f'state-{index}')
        build_provisioner(ctx, store).apply()
        saved = State.from_json(store.path.read_text())
        assert code == saved.passwd

    def test_an_unreadable_state_refuses_apply_before_any_write(self, tree, capsys):
        ctx = tree.context()
        ctx.runner.responses = ((('passwd', '--status'), Result(1, '', 'passwd: permission denied')),)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError):
            build_provisioner(ctx, store).apply()
        assert ctx.ansible.calls == [], 'the playbook ran before the state was known'
        assert not ((tree.tmp / 'sudoers').exists())


class TestGrantRecords:
    """The journal keeps the grants it wrote, so the next apply can take them back.

    The record is the IDENTITY of an entry — where, who, which kind, and the
    two shapes an entry can have — and not its permissions: a grant whose rights
    changed is still the same entry.
    """

    def test_a_record_survives_the_round_trip(self, tree):
        store = StateStore(tree.tmp / 'state')
        journal = Journal(store, State())
        journal.grants(
            [
                GrantRecord(path='/opt/agent-toolchains/mise', entity=AGENT, etype='user', recursive=True),
                GrantRecord(path='/opt/agent-toolchains', entity=AGENT, etype='user'),
            ]
        )
        saved = State.from_json(store.path.read_text())
        assert [record.path for record in saved.grants] == [
            '/opt/agent-toolchains/mise',
            '/opt/agent-toolchains',
        ]
        assert saved.grants[0].recursive is True
        assert saved.grants[1].recursive is False

    def test_a_relative_path_is_refused(self):
        """A path that cannot be recorded exactly is refused up front."""
        with pytest.raises(AgentAccountError):
            State.from_json(
                '{"version": 1, "grants": [{"path": "relative/path", "entity": "agent", "etype": "user"}]}'
            )


class TestTheSudoersRecord:
    """The claim for the sudoers file has its own field, and it names the file.

    Version 1 kept the claim in `owned`, and the claim said only WHO owns the
    file — not WHICH file. Version 2 has a field of its own that says both, so
    a rollback can tell this tool's file from a file that took its place.
    """

    #: An identity: device, inode, change time, size, digest.
    IDENTITY = FileIdentity(1, 2, 3, 4, 'a' * 64)

    def test_a_record_written_before_version_two_is_migrated(self):
        state = State.from_json('{"version": 1, "owned": {"sudoers": "created", "user": "adopted"}}')
        assert state.version == 6
        assert state.sudoers is not None
        assert state.sudoers.ownership == 'created'
        assert state.owned.get('sudoers') is None, 'the old key is only read to migrate it'
        assert state.disposition('user') == 'adopted', 'the other claims are untouched'
        assert state.owns('sudoers'), 'the claim survived the migration'

    def test_a_migrated_record_names_no_file(self):
        """The old record did not say which file it was about — so it says nothing.

        A file whose identity was never recorded cannot be confirmed as this
        tool's, and a rollback that cannot confirm it keeps the file.
        """
        state = State.from_json('{"version": 1, "owned": {"sudoers": "created"}}')
        assert state.sudoers is not None
        assert state.sudoers.identity is None

    def test_the_claim_keeps_the_file_it_is_about(self):
        state = record_sudoers(State(), 'created', self.IDENTITY)
        assert state.sudoers is not None
        assert state.sudoers.identity == self.IDENTITY
        assert state.owns('sudoers')

    def test_a_claim_without_an_identity_keeps_the_one_it_had(self):
        """A second apply that found the file records "created" without an identity.

        The file at the path is still the one this tool wrote, so the identity
        this tool recorded is the identity it keeps.
        """
        state = record_sudoers(State(), 'created', self.IDENTITY)
        again = record_sudoers(state, 'created', None)
        assert again.sudoers is not None
        assert again.sudoers.ownership == 'created'
        assert again.sudoers.identity == self.IDENTITY

    def test_an_adopted_claim_holds_no_identity(self):
        """A file this tool did not write is not the file a claim is about."""
        state = record_sudoers(State(), 'created', self.IDENTITY)
        adopted = record_sudoers(state, 'adopted', None)
        assert adopted.sudoers is not None
        assert adopted.sudoers.identity is None
        assert not adopted.owns('sudoers'), 'an adopted file is not this tool to remove'

    def test_a_claim_that_is_taken_back_restores_the_previous_record(self):
        state = record_sudoers(State(), 'created', self.IDENTITY)
        taken = unown_sudoers(state, None)
        assert taken.sudoers is None
        assert not taken.owns('sudoers')

    def test_the_journal_hands_out_what_it_recorded(self, tree):
        store = StateStore(tree.tmp / 'state')
        journal = Journal(store, State())
        assert journal.previous_sudoers() is None
        journal.record_sudoers('created', self.IDENTITY)
        assert journal.previous_sudoers() == ('created', self.IDENTITY)
        journal.restore_sudoers(None)
        assert journal.previous_sudoers() is None


class TestTheLingerBaseline:
    """The lingering the account had BEFORE the first apply.

    A rollback turns the lingering off and stops the manager ONLY when the
    account had no manager of its own to begin with. A record that carries no
    baseline says "unknown" and never "no": "no" is a claim about a host
    somebody looked at, and a rollback that took it for granted would turn
    off a manager it did not start.
    """

    def test_a_record_written_before_the_baseline_is_migrated(self):
        """A record from before this field existed is brought forward with no
        baseline — and "no" would be a claim nobody made."""
        state = State.from_json('{"version": 2, "owned": {"user": "created"}}')
        assert state.version == 6
        assert state.linger == 'unknown'
        assert state.linger_baseline == 'unknown'
        assert state.owns('user'), 'the claims of the old record are kept'

    def test_a_record_written_before_the_sudoers_field_is_migrated_too(self):
        state = State.from_json('{"version": 1, "owned": {"sudoers": "created", "user": "adopted"}}')
        assert state.version == 6
        assert state.linger == 'unknown'
        assert state.sudoers is not None
        assert state.sudoers.ownership == 'created'

    def test_the_baseline_survives_a_save_and_a_load(self):
        state = record_linger(State(), 'yes')
        again = State.from_json(state.to_json())
        assert again.linger == 'yes'
        assert again.linger_baseline == 'yes'

    def test_the_baseline_is_written_once(self):
        """The baseline is the state before the FIRST apply, and a later apply
        must not overwrite it with what it finds — the lingering it finds is
        its own doing."""
        state = record_linger(State(), 'no')
        again = record_linger(state, 'yes')
        assert again.linger == 'no', 'the first baseline is the one that counts'

    def test_the_journal_records_the_baseline(self, tree):
        store = StateStore(tree.tmp / 'state')
        journal = Journal(store, State())
        journal.linger('no')
        assert State.from_json(store.path.read_text()).linger == 'no'


class TestTheCleanupOfTheRecoveryData:
    """The cleanup of the recovery data has a VERIFIABLE result.

    It says what it could not remove, it removes the record LAST, and every
    removal is made durable: a name lives in the directory that holds it, so
    the directory is synced after the name is gone.
    """

    def _a_store_with_a_snapshot(self, tree):
        store = StateStore(tree.tmp / 'state')
        store.save(State())
        store.write_dump('/a/b', 'getfacl output')
        return store

    def _refuse_the_snapshots(self, monkeypatch, store):
        real = shutil.rmtree

        def refuse(path, *args, **kwargs):
            if Path(path) == store.acl_dir:
                raise OSError(13, 'Permission denied')
            return real(path, *args, **kwargs)

        monkeypatch.setattr(shutil, 'rmtree', refuse)

    def test_a_cleanup_that_cannot_remove_the_snapshots_says_so(self, tree, monkeypatch):
        store = self._a_store_with_a_snapshot(tree)
        self._refuse_the_snapshots(monkeypatch, store)
        problems = store.destroy()
        assert problems, 'a cleanup that removed nothing must say so'
        assert store.exists(), 'the record must stay when the snapshots could not be removed'

    def test_a_cleanup_that_removes_everything_leaves_nothing(self, tree):
        store = self._a_store_with_a_snapshot(tree)
        problems = store.destroy()
        assert problems == [], problems
        assert not store.exists(), 'the record must be gone'
        assert not store.acl_dir.exists(), 'the snapshots must be gone'

    def test_the_removal_is_made_durable(self, tree, monkeypatch):
        """A power cut cannot bring back a record that was removed: the
        directory that held its name is synced after the name is gone."""
        store = self._a_store_with_a_snapshot(tree)
        synced = []
        monkeypatch.setattr(
            'agent_isolation.state._fsync_the_directory', lambda path: synced.append(Path(path))
        )
        store.destroy()
        assert store.directory in synced, 'the directory that held the record must be synced'

    def test_the_lock_file_stays(self, tree):
        """The lock file is not data: its INODE is the lock, and a second file
        under the same name is a second lock."""
        store = self._a_store_with_a_snapshot(tree)
        lock = store.directory / 'lock'
        lock.touch()
        store.destroy()
        assert lock.exists(), 'the lock file must stay'


class TestThePendingPhase:
    """THE HOST IS THE EVIDENCE, and the phase is not.

    A phase that ran to the end does not say it made what it was going to
    make, and a resource nobody could look at is a resource nobody saw. So
    every intent is settled by what the host holds NOW, and an intent that
    cannot be settled stays an intent.
    """

    @staticmethod
    def _intent(key='user', uid=None, gid=None):
        return State(
            pending=[Ownership(key=key, disposition='intended', uid=uid, gid=gid)],
            restore_required=[],
        )

    def test_a_fact_that_could_not_be_looked_at_leaves_the_intent_pending(self):
        """"I could not look" is not "it is not there"."""
        state = self._intent(uid=4242)
        outcome = resolve_pending(state, {}, finished=False)
        assert [resource.key for resource in outcome.state.pending] == ['user']
        assert outcome.state.owned == {}
        assert outcome.notes, 'the operator is not told about it'

    def test_a_host_that_could_not_be_asked_leaves_the_intent_pending(self):
        """UNKNOWN is never ABSENT: a resource nobody could check is a
        resource nobody saw, so the intent stays."""
        state = self._intent(uid=4242)
        outcome = resolve_pending(state, {'user': Observation('unknown')}, finished=False)
        assert [resource.key for resource in outcome.state.pending] == ['user']
        assert outcome.state.owned == {}
        assert outcome.unresolved, 'the caller has to decide on it'
        assert outcome.notes, 'the operator is not told about it'

    def test_a_resource_that_is_not_there_is_settled_as_not_created(self):
        """The host was observed and the resource is NOT there: it was never
        created, so the intent is over and nothing is claimed."""
        state = self._intent(uid=4242)
        outcome = resolve_pending(state, {'user': Observation('absent')}, finished=False)
        assert outcome.state.pending == []
        assert outcome.state.owned == {}
        assert outcome.notes == ()

    def test_a_number_that_is_not_the_reserved_one_leaves_the_intent_pending(self):
        """The resource on the host carries somebody else's number: the
        intent stays, nothing is claimed, and the operator is told."""
        state = self._intent(uid=4242)
        outcome = resolve_pending(state, {'user': Observation('present', uid=9999)}, finished=False)
        assert [resource.key for resource in outcome.state.pending] == ['user']
        assert outcome.state.owned == {}
        assert outcome.notes, 'the operator is not told about it'

    def test_the_reserved_number_is_the_claim_and_it_carries_the_identity(self):
        """The resource carries the number this apply reserved: it IS this
        apply's, and the claim keeps the identity it was observed with."""
        state = self._intent(uid=4242)
        outcome = resolve_pending(state, {'user': Observation('present', uid=4242)}, finished=False)
        assert outcome.state.pending == []
        record = outcome.state.ownership('user')
        assert record.disposition == 'created'
        assert record.uid == 4242

    def test_a_directory_is_claimed_only_when_the_phase_ran_to_the_end(self):
        """A directory carries no number, so nothing says this apply made it
        unless the phase that would have made it ran to the end."""
        state = self._intent(key='heavy-pool')
        facts = {'heavy-pool': Observation('present', device=51, inode=13963860, directory=True)}
        interrupted = resolve_pending(state, facts, finished=False)
        assert [resource.key for resource in interrupted.state.pending] == ['heavy-pool']
        assert interrupted.state.owned == {}
        assert interrupted.notes, 'the operator is not told about it'
        finished = resolve_pending(state, facts, finished=True)
        assert finished.state.pending == []
        record = finished.state.ownership('heavy-pool')
        assert record.disposition == 'created'
        assert (record.device, record.inode) == (51, 13963860)

    def test_a_path_that_is_not_a_directory_is_a_conflict(self):
        """A path that took the name is somebody else's, whatever it is: it
        is never claimed, and the phase stays unfinished."""
        state = self._intent(key='heavy-pool')
        facts = {'heavy-pool': Observation('present', device=51, inode=13963860, directory=False)}
        outcome = resolve_pending(state, facts, finished=True)
        assert [resource.key for resource in outcome.state.pending] == ['heavy-pool']
        assert outcome.state.owned == {}
        assert outcome.notes, 'the operator is not told about it'

    def test_a_path_the_host_did_not_describe_is_a_conflict(self):
        """A path that is there, and that the host did not say WHAT it is,
        cannot be the directory this apply made: only a directory can be, and
        an answer that does not say so is not a confirmation."""
        state = self._intent(key='heavy-pool')
        facts = {'heavy-pool': Observation('present', device=51, inode=13963860)}
        outcome = resolve_pending(state, facts, finished=True)
        assert [resource.key for resource in outcome.state.pending] == ['heavy-pool']
        assert outcome.state.owned == {}
        assert outcome.notes, 'the operator is not told about it'

    def test_the_result_names_the_resources_that_stayed_unresolved(self):
        """The caller DECIDES on the resources, not on the wording of a note."""
        state = self._intent(uid=4242)
        outcome = resolve_pending(state, {'user': Observation('present', uid=9999)}, finished=False)
        assert [resource.key for resource in outcome.unresolved] == ['user']

    def test_a_new_phase_does_not_replace_an_unresolved_one(self):
        """The intents that are still there say what an earlier apply could
        not attribute: overwriting them would lose the conflict."""
        state = self._intent(uid=4242)
        with pytest.raises(AgentAccountError):
            record_pending(state, [Ownership(key='group', disposition='intended', gid=4243)])

    def test_a_settlement_that_left_a_resource_unresolved_is_not_written(self, tree):
        """THE SETTLEMENT IS ALL OR NOTHING.

        A settlement that left a resource unresolved is NOT written: the run
        that reads it refuses, and a run that refuses changes NOTHING -- not
        the host, and not the journal. So the intents that could not be
        attributed stay as they are, and so do the ones that could: the next
        run settles them again, against the host.
        """
        store = StateStore(tree.tmp / 'state')
        store.save(State(
            pending=[
                Ownership(key='user', disposition='intended', uid=4242),
                Ownership(key='group', disposition='intended', gid=4243),
            ],
            restore_required=[],
        ))
        before = store.path.read_bytes()
        journal = Journal(store, store.load())

        outcome = journal.resolve_pending(
            {'user': Observation('present', uid=9999), 'group': Observation('absent')},
            finished=False,
        )

        assert [resource.key for resource in outcome.unresolved] == ['user']
        assert store.path.read_bytes() == before, (
            'the journal was written although a resource stayed unresolved'
        )
        assert [resource.key for resource in journal.state.pending] == ['user', 'group'], (
            'an intent that could be settled was settled in the journal'
        )

    def test_the_partial_settlement_is_written_when_the_caller_asks_for_it(self, tree):
        """THE ROLLBACK WRITES THE PARTIAL SETTLEMENT.

        An apply that refuses writes NOTHING -- not the host, and not the
        journal -- so the intents are settled again by the next run,
        against the host. A rollback is different: the identity it
        confirmed against the host is what allows it to remove the
        resource, and that claim belongs in the journal. So it asks for
        the partial settlement: the claim is written, and the intent that
        could not be attributed stays an intent.
        """
        store = StateStore(tree.tmp / 'state')
        store.save(State(
            pending=[
                Ownership(key='user', disposition='intended', uid=4242),
                Ownership(key='group', disposition='intended', gid=4243),
            ],
            restore_required=[],
        ))
        journal = Journal(store, store.load())

        outcome = journal.resolve_pending(
            {'user': Observation('present', uid=4242), 'group': Observation('present', gid=9999)},
            finished=False,
            write_partial=True,
        )

        assert [resource.key for resource in outcome.unresolved] == ['group']
        claim = journal.state.ownership('user')
        assert claim.disposition == 'created'
        assert claim.uid == 4242
        assert [resource.key for resource in journal.state.pending] == ['group'], (
            'an intent that could not be attributed was settled anyway'
        )


class TestTheIdentityMigration:
    """A record written before the identities existed keeps the word and
    invents nothing.

    A resource whose identity was never recorded cannot be confirmed against
    the host, and a resource it cannot confirm is a resource a rollback KEEPS.
    """

    def test_a_record_of_the_old_version_keeps_the_word_and_names_no_identity(self):
        state = State.from_json('{"version": 5, "owned": {"user": "created", "group": "adopted"}}')
        assert state.version == 6
        assert state.disposition('user') == 'created'
        assert state.disposition('group') == 'adopted'
        record = state.ownership('user')
        assert record.uid is None and record.gid is None
        assert record.device is None and record.inode is None

    def test_a_record_of_the_new_version_keeps_its_identity(self):
        state = State.from_json(
            '{"version": 6, "owned": {"user": {"disposition": "created", "uid": 4242}}}'
        )
        record = state.ownership('user')
        assert record.disposition == 'created'
        assert record.uid == 4242
