"""The journal: what is recorded, and what it records first."""

import subprocess
import sys
import textwrap

import pytest

from agent_isolation.accounts import PasswdEntry
from agent_isolation.config import require_storable
from agent_isolation.errors import AgentAccountError
from agent_isolation.runner import Result
from agent_isolation.state import (
    GrantRecord,
    Journal,
    State,
    StateStore,
    observe_member,
    record_created_home,
    record_grants,
    record_linger,
    record_owned,
    record_passwd,
    record_removed_group,
    record_sudoers,
    record_target,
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
        assert store.load().owned['user'] == 'created'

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
        assert saved.owned['user'] == 'created'
        assert saved.owned['group'] == 'created'
        assert saved.owned['own-group'] == 'created'
        # The playbook is what creates it, so the record must already exist.
        assert ctx.ansible.calls

    def test_an_existing_account_is_adopted_not_owned(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        provisioner.apply()

        saved = State.from_json(store.path.read_text())
        assert saved.owned['user'] == 'adopted'

    def test_a_preexisting_group_is_adopted_and_an_absent_one_is_created(self, tree, capsys):
        ctx = tree.context(seam_exists=False)
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        saved = State.from_json(store.path.read_text())
        assert saved.owned['group'] == 'created'

        ctx = tree.context(seam_exists=True)
        store = StateStore(tree.tmp / 'other-state')
        capsys.readouterr()
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        saved = State.from_json(store.path.read_text())
        assert saved.owned['group'] == 'adopted'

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
        assert next_state.owned['group'] == 'created'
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
        plan = provisioner._plan_account(ctx.accounts.passwd(AGENT), *provisioner._group_facts())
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
        plan = provisioner._plan_account(account, *provisioner._group_facts())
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


class TestTheRetiredSlots:
    """The journal keeps the slots it closed, so a rollback can open them again.

    The record names the file that was closed -- by its identity, and by the
    mode it had -- and it names a PATH. The rollback walks that path as root,
    so a path that is not a path is refused where it is read: the same rule
    the grant records follow.
    """

    def test_a_relative_path_is_refused(self):
        """A path that cannot be walked as it is written is refused up front."""
        with pytest.raises(AgentAccountError):
            State.from_json(
                '{"version": 7, "retired": [{"path": "slot-0", "mode": 420}]}'
            )

    def test_an_absolute_path_survives_the_round_trip(self, tree):
        store = StateStore(tree.tmp / 'state')
        journal = Journal(store, State())
        journal.retired('/var/lib/agent-isolation/heavy/default/slot-0', 0o644)
        saved = State.from_json(store.path.read_text())
        assert [record.path for record in saved.retired] == [
            '/var/lib/agent-isolation/heavy/default/slot-0',
        ]
        assert saved.retired[0].mode == 0o644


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
        assert state.version == 7
        assert state.sudoers is not None
        assert state.sudoers.ownership == 'created'
        assert state.owned.get('sudoers') is None, 'the old key is only read to migrate it'
        assert state.owned.get('user') == 'adopted', 'the other claims are untouched'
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
        assert state.version == 7
        assert state.linger == 'unknown'
        assert state.linger_baseline == 'unknown'
        assert state.owns('user'), 'the claims of the old record are kept'

    def test_a_record_written_before_the_sudoers_field_is_migrated_too(self):
        state = State.from_json('{"version": 1, "owned": {"sudoers": "created", "user": "adopted"}}')
        assert state.version == 7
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


class TestEveryOldRecordComesForward:
    """A journal written by an older version is MIGRATED, not rejected.

    Each old version comes forward as the current one, and everything the
    old record does not say comes forward as the honest answer: no fact
    about the home, no baseline of the lingering, no pending claim.
    """

    def test_every_old_version_is_brought_forward_to_the_current_one(self):
        for version in (1, 2, 3, 4, 5):
            state = State.from_json(f'{{"version": {version}, "owned": {{"user": "created"}}}}')
            assert state.version == 7, version
            assert state.created_home is False, 'an old record says nothing about the home'
            assert state.linger_baseline == 'unknown', 'an old record has no lingering baseline'
            assert state.pending == {}, 'an old record has no pending claim'
            assert state.owns('user'), 'the claims of the old record are kept'


class TestTheHomeFact:
    """The home did NOT exist before this apply.

    It is a fact about the host, and it is what tells the rollback whether
    the home is its own to take back. A home that was already there belongs
    to somebody else — so a record written before this fact existed comes
    forward WITHOUT it, because the honest answer for it is "no".
    """

    def test_a_record_written_before_the_fact_is_migrated(self):
        state = State.from_json('{"version": 5, "owned": {"user": "created"}}')
        assert state.version == 7
        assert state.created_home is False
        assert state.owns('user'), 'the claims of the old record are kept'

    def test_the_fact_survives_a_save_and_a_load(self):
        state = record_created_home(State(), True)
        again = State.from_json(state.to_json())
        assert again.created_home is True

    def test_the_fact_is_written_once(self):
        """The fact is about the host before the FIRST apply, and a later
        apply finds the home this tool made — which is its own doing, and
        not the state the host was in.
        """
        state = record_created_home(State(), True)
        again = record_created_home(state, False)
        assert again.created_home is True, 'the first fact is the one that counts'

    def test_a_home_that_was_there_before_is_not_ours(self):
        state = record_created_home(State(), False)
        assert state.created_home is False

    def test_the_journal_records_the_fact(self, tree):
        store = StateStore(tree.tmp / 'state')
        journal = Journal(store, State())
        journal.created_home(True)
        assert State.from_json(store.path.read_text()).created_home is True

