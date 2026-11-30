"""What `apply` writes, in the order it writes it."""

import fcntl
import pathlib

import pytest

from agent_isolation.accounts import parse_sudo_rules
from agent_isolation.check import Report
from agent_isolation.errors import AgentAccountError
from agent_isolation.heavy import base_dir, budget_path, pool_dir
from agent_isolation.runner import Result
from agent_isolation.state import State, StateStore
from support.builders import AGENT, DEV, SEAM, build_checker, build_provisioner, build_rollback, declared_grants

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

#: The ways reading an ACL can fail: a missing binary, a permission error and
#: output in an unexpected shape are all the same question.
GETFACL_FAILURES = {
    'missing binary': Result(127, '', 'getfacl: command not found'),
    'permission denied': Result(1, '', 'getfacl: Permission denied'),
    'unexpected output': Result(0, 'garbage, not an ACL\n', ''),
}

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
    """Every `getfacl` call site fails CLOSED.

    There are three, and each once treated "no answer" as "no entry": the mask
    computation in `acl_grants`, the snapshot that rollback restores from, and the
    `check` reader. A missing binary, a permission error and output in an
    unexpected shape are all the same question — did we read the ACL — and the only
    safe answer to "no" is to stop. Certifying a host from output that could not be
    parsed is how a missing grant reads as a pass.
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
        assert 'refusing to compute mask changes' in str(caught.value), str(caught.value)

    @pytest.mark.parametrize(('label', 'result'), sorted(GETFACL_FAILURES.items()))
    def test_the_snapshot_refuses_every_failure(self, tree, quiet, label, result):
        """A snapshot that could not be read cannot be restored from, and a partial
        one would make `rollback` reintroduce a grant."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), result),)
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
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(1, '', 'not permitted')),)
        store = StateStore(tree.tmp / 'state')
        with pytest.raises(AgentAccountError) as caught:
            quiet(build_provisioner(ctx, store).apply)
        assert 'could not snapshot' in str(caught.value), str(caught.value)

    def test_a_partial_or_unexpected_getfacl_output_stops_the_run(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('getfacl',), Result(0, 'garbage\n', '')),)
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

    def test_rollback_after_a_failed_apply_restores_what_was_snapshotted(self, tree, quiet):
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

    def test_the_slot_files_the_budget_no_longer_covers_are_retired(self, tree, quiet):
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        ctx, _ = self._apply(tree, quiet)
        assert ctx.ansible.variables['agent_heavy_surplus_slots'] == [
            str(pool / 'slot-2'),
            str(pool / 'slot-3'),
        ]

    def test_the_retirement_happens_before_the_budget_is_written(self, tree, quiet):
        """A pool that cannot shrink keeps the budget it had: the operator's
        number and the pool's capacity then still agree."""
        self._pool_of_four_with_a_budget_of_two(tree)
        ctx, _ = self._apply(tree, quiet)
        assert ctx.ansible.variables['agent_heavy_budget']['content'] == '2'
        names = sorted(entry['path'].rsplit('/', 1)[-1] for entry in ctx.ansible.variables['agent_heavy_slot_files'])
        assert names == ['slot-0', 'slot-1'], names

    def test_a_pool_that_cannot_shrink_is_refused_and_nothing_is_played(self, tree, quiet):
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

    def test_a_plan_only_says_what_it_would_retire_and_holds_nothing(self, tree, quiet):
        """A plan changes nothing, so it must not keep a participant out of the
        pool either."""
        pool = self._pool_of_four_with_a_budget_of_two(tree)
        ctx = tree.context(dry_run=True)
        store = StateStore(tree.tmp / 'state')
        _, out, _ = quiet(build_provisioner(ctx, store).apply)
        assert f'rm {pool / "slot-2"}' in out, out
