"""The sudoers protocol on its own: what it checks, what it installs, and what
it takes back.

The end-to-end coverage stays in `test_provision.py`: this module is about the
protocol itself, so it drives the promoter directly.
"""

import errno
import os
import pathlib

import pytest

from agent_isolation import sudoers, sudoers_fs
from agent_isolation.errors import AgentAccountError
from agent_isolation.runner import Result
from agent_isolation.state import Journal, State, StateStore
from agent_isolation.sudoers import SudoersCheck, SudoersPromoter
from support.builders import AGENT, DEV, build_provisioner, build_rollback
from support.fakes import CloseThatReleasesAndFails, the_descriptor_is_gone


def _the_promoter(tree, ctx=None, path=None, dry_run=False):
    """The promoter, on a host whose sudoers file is the test's own."""
    ctx = ctx if ctx is not None else tree.context()
    store = StateStore(tree.tmp / 'state')
    promoter = SudoersPromoter(
        path if path is not None else ctx.cfg.sudoers_path,
        ctx.cfg.sudoers_rule,
        ctx.runner,
        Journal(store, store.load()),
        dry_run=dry_run,
    )
    return ctx, promoter, store


class TestSudoers:
    def _promoter(self, tree, ctx=None, path=None):
        """The promoter, on a host whose sudoers file is the test's own."""
        return _the_promoter(tree, ctx, path)

    def _install(self, promoter):
        """The two steps the protocol takes: the CHECK first, then the install.

        The refusals belong to the check — it runs before the baseline is
        recorded, so a refused rule leaves no sticky ownership claim behind.
        """
        check = promoter.check()
        promoter.install(check)

    def _sudoers(self, tree, text=None):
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
        _, promoter, _ = self._promoter(tree, ctx, link)
        with pytest.raises(AgentAccountError) as caught:
            self._install(promoter)
        assert 'symlink' in str(caught.value), str(caught.value)
        assert link.is_symlink()

    def test_dangling_symlink_sudoers_is_refused(self, tree):
        ctx = tree.context()
        link = tree.tmp / 'sudoers-dangling'
        link.symlink_to(tree.tmp / 'missing')
        _, promoter, _ = self._promoter(tree, ctx, link)
        with pytest.raises(AgentAccountError) as caught:
            self._install(promoter)
        assert 'symlink' in str(caught.value), str(caught.value)
        assert link.is_symlink()

    def test_a_file_this_script_did_not_write_is_refused(self, tree):
        ctx = tree.context()
        path = self._sudoers(tree, 'devel ALL=(ALL) NOPASSWD: ALL\n')
        _, promoter, _ = self._promoter(tree, ctx, path)
        with pytest.raises(AgentAccountError) as caught:
            self._install(promoter)
        assert 'this script did not write' in str(caught.value), str(caught.value)
        assert 'ALL=(ALL)' in path.read_text(), 'the other rule must survive'

    def test_a_symlink_pointing_at_valid_rule_is_refused(self, tree):
        ctx = tree.context()
        target = tree.tmp / 'real'
        target.write_text(ctx.cfg.sudoers_rule, encoding='utf-8')
        link = tree.tmp / 'sudoers-link'
        link.symlink_to(target)
        _, promoter, _ = self._promoter(tree, ctx, link)
        with pytest.raises(AgentAccountError) as caught:
            self._install(promoter)
        assert 'symlink' in str(caught.value), str(caught.value)
        assert link.is_symlink()
        assert ctx.cfg.sudoers_rule == target.read_text(encoding='utf-8').strip()

    def test_a_matching_file_is_adopted_not_owned(self, tree):
        ctx = tree.context()
        rule = ctx.cfg.sudoers_rule
        path = self._sudoers(tree, rule + '\n')
        _, promoter, store = self._promoter(tree, ctx, path)
        path.chmod(0o440)
        try:
            self._install(promoter)
        except PermissionError:
            pytest.skip('the test runs unprivileged; the mode is asserted elsewhere')
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is not None and saved.sudoers.ownership == 'adopted', \
            'an administrator who wrote it owns it'

    def test_a_new_file_is_recorded_as_created(self, tree):
        ctx = tree.context()
        path = tree.tmp / 'sudoers-new'
        _, promoter, store = self._promoter(tree, ctx, path)
        self._install(promoter)
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is not None and saved.sudoers.ownership == 'created'
        assert ctx.cfg.sudoers_rule == path.read_text().strip()

    def test_an_unparseable_file_never_lands(self, tree):
        ctx = tree.context()
        path = tree.tmp / 'sudoers-bad'
        ctx.runner.responses = ((('visudo',), Result(1, '', 'syntax error')),)
        _, promoter, _ = self._promoter(tree, ctx, path)
        with pytest.raises(AgentAccountError) as caught:
            self._install(promoter)
        assert 'does not parse' in str(caught.value), str(caught.value)
        assert not (path.exists()), 'a failed validation must not install the file'

    def test_a_foreign_tmp_file_survives_installation(self, tree):
        """The fixed `<target>.tmp` came with `unlink(missing_ok=True)`, which deleted
        a file of that name whether or not this script created it."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        squatter = tree.tmp / 'sudoers.tmp'
        squatter.write_text('someone else\n', encoding='utf-8')
        _, promoter, _ = self._promoter(tree, ctx, path)
        self._install(promoter)
        assert squatter.exists(), 'the script must not delete a file it did not create'
        assert squatter.read_text(encoding='utf-8') == 'someone else\n'

    def test_the_temporary_file_is_unique_and_gone_afterwards(self, tree):
        """Two concurrent applies must not share one temporary path."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        before = set(tree.tmp.glob('sudoers.*.tmp'))
        _, promoter, _ = self._promoter(tree, ctx, path)
        self._install(promoter)
        after = set(tree.tmp.glob('sudoers.*.tmp'))
        assert before == after, 'the temporary file is renamed into place, not left behind'

    def test_a_failed_visudo_keeps_the_existing_rule_and_leaves_no_temp(self, tree):
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        ctx.runner.responses = ((('visudo',), Result(1, '', 'syntax error')),)
        _, promoter, _ = self._promoter(tree, ctx, path)
        with pytest.raises(AgentAccountError):
            self._install(promoter)
        assert ctx.cfg.sudoers_rule == path.read_text(encoding='utf-8').strip(), 'the working rule survives a failed candidate'
        assert list(tree.tmp.glob('sudoers.*.tmp')) == [], 'and no temp is left behind'

    def test_the_rule_grants_the_developer_and_never_the_agent(self, tree):
        ctx = tree.context()
        rule = ctx.cfg.sudoers_rule
        assert f'{DEV} ALL=({AGENT})' in rule, rule
        assert 'NOPASSWD: /usr/bin/env' in rule, rule
        assert 'ALL=(ALL)' not in rule, rule
        assert f'{AGENT} ALL=' not in rule, rule


class TestTheCheckIsAValue:
    """The check is a VALUE, and the install takes it as its argument."""

    def test_a_real_run_refuses_a_check_that_records_nothing(self, tree):
        """Only a dry run has nothing to record. A rule that lands without a
        claim is a rule nobody owns, and `rollback` keeps it."""
        ctx = tree.context()
        _, promoter, _ = _the_promoter(tree, ctx, tree.tmp / 'sudoers')
        with pytest.raises(AgentAccountError) as caught:
            promoter.install(
                SudoersCheck(None, None, False, tree.tmp / 'sudoers', ctx.cfg.sudoers_rule, None)
            )
        assert 'nothing to record' in str(caught.value), str(caught.value)

    def test_the_check_of_one_promoter_is_enough_to_install_through_another(self, tree):
        """The check is a VALUE, not a state of the promoter: the install needs
        the value, not the object that made it."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _, checker, _ = _the_promoter(tree, ctx, path)
        _, installer, store = _the_promoter(tree, ctx, path)
        installer.install(checker.check())
        assert path.read_text(encoding='utf-8').strip() == ctx.cfg.sudoers_rule
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is not None and saved.sudoers.ownership == 'created'

    def test_a_check_of_another_path_cannot_install_this_one(self, tree):
        """The check says WHAT it was about: a check of another path cannot
        install this one — that path was never looked at."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _, checker, _ = _the_promoter(tree, ctx, tree.tmp / 'other-sudoers')
        _, installer, _ = _the_promoter(tree, ctx, path)
        with pytest.raises(AgentAccountError) as caught:
            installer.install(checker.check())
        assert 'the check is about' in str(caught.value), str(caught.value)
        assert not path.exists(), 'the rule was installed without being checked'

    def test_a_check_of_another_rule_cannot_install_this_one(self, tree):
        """The rule that lands is the rule that was validated — so a check of
        another rule cannot install this one."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        store = StateStore(tree.tmp / 'state')
        checker = SudoersPromoter(
            path,
            'other ALL=(ALL) NOPASSWD: ALL\n',
            ctx.runner,
            Journal(store, store.load()),
        )
        _, installer, _ = _the_promoter(tree, ctx, path)
        with pytest.raises(AgentAccountError) as caught:
            installer.install(checker.check())
        assert 'another rule' in str(caught.value), str(caught.value)
        assert not path.exists(), 'the rule was installed without being checked'

    def test_a_dry_run_check_cannot_install_in_a_real_run(self, tree):
        """A dry run records nothing, so a real run has nothing to install."""
        ctx = tree.context(dry_run=True)
        path = tree.tmp / 'sudoers'
        _, checker, _ = _the_promoter(tree, ctx, path, dry_run=True)
        _, installer, _ = _the_promoter(tree, ctx, path)
        with pytest.raises(AgentAccountError) as caught:
            installer.install(checker.check())
        assert 'nothing to record' in str(caught.value), str(caught.value)
        assert not path.exists(), 'the rule was installed without being checked'


class TestTheOwnershipIsRecordedWhereItWasComputed:
    """The ownership is computed from ONE claim, and may only be recorded
    into that one.

    "Created" says "this file is OURS" — and it is ours because of the claim
    that was recorded before the check. A claim of "created" written into a
    record that never had one is a claim about a file this apply did not
    make, and the rollback believes the claim: it deletes the file.
    """

    def _journal(self, tree, name):
        store = StateStore(tree.tmp / name)
        return store, Journal(store, store.load())

    def test_a_check_of_one_record_cannot_be_recorded_in_another(self, tree):
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _store_a, journal_a = self._journal(tree, 'state-a')
        checker = SudoersPromoter(path, ctx.cfg.sudoers_rule, ctx.runner, journal_a)
        checker.install(checker.check())
        check = checker.check()
        assert check.ownership == 'created', check
        _store_b, journal_b = self._journal(tree, 'state-b')
        installer = SudoersPromoter(path, ctx.cfg.sudoers_rule, ctx.runner, journal_b)
        with pytest.raises(AgentAccountError) as caught:
            installer.install(check)
        assert 'state changed' in str(caught.value), str(caught.value)
        assert journal_b.previous_sudoers() is None, 'the file was claimed in a record that had none'
        assert path.exists(), 'the file is not this apply to remove'

    def test_a_check_of_an_adopted_file_cannot_be_recorded_in_another_record(self, tree):
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        _store_a, journal_a = self._journal(tree, 'state-a')
        checker = SudoersPromoter(path, ctx.cfg.sudoers_rule, ctx.runner, journal_a)
        check = checker.check()
        assert check.ownership == 'adopted', check
        _store_b, journal_b = self._journal(tree, 'state-b')
        journal_b.record_sudoers('created', None)
        installer = SudoersPromoter(path, ctx.cfg.sudoers_rule, ctx.runner, journal_b)
        with pytest.raises(AgentAccountError) as caught:
            installer.install(check)
        assert 'state changed' in str(caught.value), str(caught.value)

    def test_a_record_that_changes_after_the_check_is_refused(self, tree):
        """The claim is read BEFORE the check and compared BEFORE anything is
        written — so a claim that moved under the check stops the install."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _store, journal = self._journal(tree, 'state')
        promoter = SudoersPromoter(path, ctx.cfg.sudoers_rule, ctx.runner, journal)
        check = promoter.check()
        journal.record_sudoers('created', None)
        with pytest.raises(AgentAccountError) as caught:
            promoter.install(check)
        assert 'state changed' in str(caught.value), str(caught.value)
        assert not path.exists(), 'the rule was installed after the refusal'

    def test_two_records_with_the_same_baseline_take_the_same_check(self, tree):
        """The guard is about the STATE, not about the object: two records that
        say the same thing may both take the check."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _store_a, journal_a = self._journal(tree, 'state-a')
        checker = SudoersPromoter(path, ctx.cfg.sudoers_rule, ctx.runner, journal_a)
        checker.install(checker.check())
        check = checker.check()
        assert check.ownership == 'created', check
        _store_b, journal_b = self._journal(tree, 'state-b')
        journal_b.record_sudoers('created', check.destination)
        installer = SudoersPromoter(path, ctx.cfg.sudoers_rule, ctx.runner, journal_b)
        installer.install(check)
        assert journal_b.previous_sudoers() == ('created', check.destination)



class TestTheSudoersIsRecoverable:
    """The file and the claim are ONE operation.

    The claim is written after the file is in place, so the two can disagree for exactly
    one reason: the record could not be persisted. Then the installation is
    taken back — the file this apply created goes, and the host is what it was
    — or, for a file this apply only adopted, the file stays and the next
    apply records it as adopted. There is never an installed file the journal
    knows nothing about.

    The take-back moves the file onto a name of its own before it removes it,
    and what it moved is looked at: a file that is not this apply's is put
    back where it was and never removed.
    """

    def _host(self, tree, **kwargs):
        kwargs.setdefault('roots', (tree.wt,))
        return tree.context(**kwargs)

    def _leftovers(self, ctx):
        """The files this apply may have left next to the rule."""
        return sorted(
            entry.name
            for entry in ctx.cfg.sudoers_path.parent.glob(f'.{ctx.cfg.sudoers_path.name}.*')
        )

    def _claim_that_cannot_be_recorded(self, provisioner, monkeypatch, before=None):
        """The claim of the sudoers file fails; the other claims still land."""

        def failing_record(ownership, identity):
            if before is not None:
                before()
            raise OSError(28, 'No space left on device', 'the journal')

        monkeypatch.setattr(provisioner.journal, 'record_sudoers', failing_record)

    def _somebody_elses_file_lands(self, monkeypatch, ctx, refuse_to_link=False):
        """Somebody else's file lands where the rule is installed.

        The link that installs the rule is the moment the file lands, so the
        substitution happens there: the name of the file this apply wrote is
        taken over, and the file that lands is not this apply's — which is
        what the refusals about a file that is not ours are about.

        `refuse_to_link` makes the link fail, the way a filesystem without
        links makes it fail.
        """
        real_link = os.link
        state = {'done': False}

        def linking(source, target, *args, **kwargs):
            if refuse_to_link:
                raise OSError(errno.EPERM, 'the filesystem does not support links here')
            if not state['done']:
                state['done'] = True
                # Somebody else takes the name of the file this apply wrote.
                name = pathlib.Path(os.fspath(source))
                name.unlink()
                name.write_text('somebody else\n', encoding='utf-8')
                state['name'] = name
            return real_link(source, target, *args, **kwargs)

        monkeypatch.setattr(os, 'link', linking)
        return state

    def test_the_installed_file_is_taken_back_when_the_claim_fails(self, tree, capsys, monkeypatch):
        """The claim cannot be written: the file this apply created goes back."""
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        with pytest.raises(OSError):
            provisioner.apply()
        assert not ctx.cfg.sudoers_path.exists(), 'the file was installed and nobody owns it'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, saved.sudoers
        assert self._leftovers(ctx) == [], self._leftovers(ctx)

    def test_the_installed_file_is_taken_back_when_the_persist_fails(self, tree, capsys, monkeypatch):
        """The claim is written, and the STATE FILE cannot be persisted."""
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_save = store.save

        def failing_save(state):
            if state.sudoers is not None:
                raise OSError(28, 'No space left on device', str(store.path))
            return real_save(state)

        monkeypatch.setattr(store, 'save', failing_save)
        with pytest.raises(OSError):
            provisioner.apply()
        assert not ctx.cfg.sudoers_path.exists(), 'the file was installed and nobody owns it'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, saved.sudoers

    def test_an_adopted_file_stays_and_the_next_apply_records_it(self, tree, capsys, monkeypatch):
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
            provisioner.apply()
            capsys.readouterr()
        assert path.exists(), 'the file was there before the apply; it is not this script to remove'
        assert path.read_text(encoding='utf-8').strip() == ctx.cfg.sudoers_rule
        capsys.readouterr()
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is not None and saved.sudoers.ownership == 'adopted', saved.sudoers

    def test_the_take_back_leaves_nothing_of_its_own_next_to_the_rule(self, tree, capsys, monkeypatch):
        """The file is taken back onto a name of its own — and that name is gone.

        The name carries a dot, so `sudo` does not read it in an include
        directory even while it is there.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        with pytest.raises(OSError):
            provisioner.apply()
        assert not ctx.cfg.sudoers_path.exists(), 'the file of this apply was not taken back'
        assert self._leftovers(ctx) == [], self._leftovers(ctx)

    def test_a_file_that_replaced_ours_is_put_back_and_not_deleted(self, tree, capsys, monkeypatch):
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
            provisioner.apply()
        assert 'not what this apply wrote' in str(caught.value), str(caught.value)
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was deleted'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else\n'
        assert self._leftovers(ctx) == [], self._leftovers(ctx)

    def test_a_file_with_the_same_rule_and_another_inode_is_not_deleted(self, tree, capsys, monkeypatch):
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
            provisioner.apply()
        assert 'not what this apply wrote' in str(caught.value), str(caught.value)
        assert installed['other'].st_ino != installed['status'].st_ino, 'the test did not replace the file'
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was deleted'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8').strip() == ctx.cfg.sudoers_rule
        assert self._leftovers(ctx) == [], self._leftovers(ctx)

    def test_a_symlink_to_the_rule_is_not_deleted(self, tree, capsys, monkeypatch):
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
            provisioner.apply()
        assert 'not what this apply wrote' in str(caught.value), str(caught.value)
        assert ctx.cfg.sudoers_path.is_symlink(), 'the link of somebody else was deleted'
        assert os.readlink(ctx.cfg.sudoers_path) == str(target)
        assert target.exists(), 'the file the link pointed at was deleted'
        assert self._leftovers(ctx) == [], self._leftovers(ctx)

    def test_a_replacement_before_the_take_back_is_not_deleted(self, tree, capsys, monkeypatch):
        """The path is taken by somebody else BEFORE the file is taken back.

        What is at the path is then their file, not ours: it is not removed,
        and the refusal says that it is not.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)

        def somebody_else():
            ctx.cfg.sudoers_path.unlink()
            ctx.cfg.sudoers_path.write_text('somebody else\n', encoding='utf-8')

        self._claim_that_cannot_be_recorded(provisioner, monkeypatch, before=somebody_else)
        with pytest.raises(AgentAccountError) as caught:
            provisioner.apply()
        assert 'not the one this apply installed' in str(caught.value), str(caught.value)
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was deleted'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else\n'
        assert self._leftovers(ctx) == [], self._leftovers(ctx)

    def test_the_file_that_appeared_after_the_move_is_not_removed(self, tree, capsys, monkeypatch):
        """The path is taken while the file of this apply is taken back.

        The file of this apply is moved onto a name of its own and removed
        there; the file that appeared at the path is not this script's to
        delete.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._claim_that_cannot_be_recorded(provisioner, monkeypatch)
        real_rename = os.rename

        def replacing_rename(source, destination, *args, **kwargs):
            result = real_rename(source, destination, *args, **kwargs)
            if os.fspath(source) == str(ctx.cfg.sudoers_path):
                # Somebody else takes the path while the file of this apply is
                # moved aside.
                ctx.cfg.sudoers_path.write_text('somebody else\n', encoding='utf-8')
            return result

        monkeypatch.setattr(os, 'rename', replacing_rename)
        with pytest.raises(OSError):
            provisioner.apply()
        assert ctx.cfg.sudoers_path.exists(), 'the file of somebody else was deleted'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else\n'
        assert self._leftovers(ctx) == [], self._leftovers(ctx)

    def test_the_file_that_took_the_name_of_ours_is_not_installed(self, tree, capsys, monkeypatch):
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
                        and candidate.name.startswith('.' + ctx.cfg.sudoers_path.name + '.'):
                    taken['done'] = True
                    taken['path'] = candidate
                    # Somebody else takes the name of the file this apply
                    # wrote, before that file is installed.
                    candidate.unlink()
                    candidate.write_text('somebody else\n', encoding='utf-8')
            return real_fsync(fd)

        monkeypatch.setattr(os, 'fsync', taking_fsync)
        with pytest.raises(AgentAccountError) as caught:
            provisioner.apply()
        assert 'is not the file this apply wrote' in str(caught.value), str(caught.value)
        assert taken['done'], 'the name of the file was not taken over'
        assert not ctx.cfg.sudoers_path.exists(), 'the file of somebody else was installed'
        assert taken['path'].exists(), 'the file of somebody else was deleted'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, saved.sudoers

    def test_the_file_that_took_the_name_of_ours_after_the_check_is_not_installed(
        self, tree, capsys, monkeypatch
    ):
        """Somebody else takes the name of the temporary file AFTER the check.

        The name of the temporary file is checked against the descriptor it
        was written through — and the file that LANDED is checked again. The
        name is given back, so the file of somebody else does not stay in the
        directory `sudo` reads: it lives on where somebody else put it, and
        the operator is told about it. No claim is written for a file this
        apply did not write.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        taken = self._somebody_elses_file_lands(monkeypatch, ctx)
        with pytest.raises(AgentAccountError) as caught:
            provisioner.apply()
        assert 'does not hold the file this apply wrote' in str(caught.value), str(caught.value)
        assert taken['done'], 'the name of the temporary file was not taken over'
        assert not ctx.cfg.sudoers_path.exists(), \
            'the file of somebody else was left in the sudoers directory'
        assert taken['name'].read_text(encoding='utf-8') == 'somebody else\n', \
            'the file of somebody else was removed'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, saved.sudoers

    def test_a_filesystem_that_cannot_link_refuses_the_rule(self, tree, capsys, monkeypatch):
        """The link fails: the rule is not installed, and nothing is touched.

        A filesystem that does not support links cannot have the rule put in
        place without replacing what is there — so the rule is not installed
        at all.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        self._somebody_elses_file_lands(monkeypatch, ctx, refuse_to_link=True)
        with pytest.raises(AgentAccountError) as caught:
            provisioner.apply()
        assert 'could not be written' in str(caught.value), str(caught.value)
        assert not ctx.cfg.sudoers_path.exists(), 'the rule was installed without a link'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, saved.sudoers

    def test_the_file_that_took_the_name_of_ours_after_the_verification_is_not_claimed(
        self, tree, capsys, monkeypatch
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
            provisioner.apply()
        assert 'does not hold the file this apply wrote' in str(caught.value), str(caught.value)
        assert checks['count'] == 2, 'the file was not checked twice'
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else\n', \
            'the file of somebody else was not left where it was'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, saved.sudoers

    def test_the_claim_is_taken_back_when_the_file_is_taken_over_after_it(
        self, tree, capsys, monkeypatch
    ):
        """Somebody else takes the place of the file AFTER the claim is written.

        The claim says "the file at this path is this script's". When that is
        no longer true, the claim is taken back: a claim `rollback` believes
        is worse than no claim.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        original = provisioner.journal.record_sudoers

        def substituting_record(ownership, identity):
            original(ownership, identity)
            # Somebody else takes the place of the file, after the claim
            # for it was written.
            ctx.cfg.sudoers_path.unlink()
            ctx.cfg.sudoers_path.write_text('somebody else\n', encoding='utf-8')

        monkeypatch.setattr(provisioner.journal, 'record_sudoers', substituting_record)
        with pytest.raises(AgentAccountError) as caught:
            provisioner.apply()
        assert 'does not hold the file this apply wrote' in str(caught.value), str(caught.value)
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, saved.sudoers
        assert ctx.cfg.sudoers_path.read_text(encoding='utf-8') == 'somebody else\n', \
            'the file of somebody else was not left where it was'


class TestWhatIsLeftBehind:
    """Three things can fail AFTER the rule is written, and each of them has to
    leave the host in a state that can be read: the copy of the rule that is
    checked, the link that installs it, and the claim for it.

    A file nobody knows about is a file nobody takes care of — and a rule
    nobody owns is a rule `rollback` keeps. So every failure ends in one of
    two clear states: the file is gone and the journal says what it said
    before, or the file is still there and the operator is told exactly where
    it is and why it could not be removed.
    """

    def _host(self, tree, **kwargs):
        kwargs.setdefault('roots', (tree.wt,))
        return tree.context(**kwargs)

    def _leftovers(self, ctx):
        """The files this apply may have left next to the rule."""
        return sorted(
            entry.name
            for entry in ctx.cfg.sudoers_path.parent.glob(f'.{ctx.cfg.sudoers_path.name}.*')
        )

    def test_the_copy_of_the_rule_that_was_taken_over_is_not_removed(self, tree, capsys, monkeypatch):
        """Somebody else takes the name of the copy BETWEEN visudo and its removal.

        The copy is removed BY ITS IDENTITY, so the file that took the name
        over is not this script's to remove: it survives, and the operator is
        told exactly where it is and why it is still there.
        """
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _, promoter, _ = _the_promoter(tree, ctx, path)
        real_exec = ctx.runner._exec
        taken = {}

        def swapping_exec(argv, input_text, capture):
            result = real_exec(argv, input_text, capture)
            if argv and argv[0] == 'visudo':
                # Somebody else takes the name of the copy of the rule, after
                # visudo has looked at it.
                copy = pathlib.Path(argv[3])
                other = tree.tmp / 'other'
                other.write_text('somebody else\n', encoding='utf-8')
                os.replace(other, copy)
                taken['path'] = copy
            return result

        monkeypatch.setattr(ctx.runner, '_exec', swapping_exec)
        _result = promoter.check()
        _captured = capsys.readouterr()
        _out = _captured.out
        err = _captured.err
        assert taken['path'], 'the name of the copy was not taken over'
        assert taken['path'].read_text(encoding='utf-8') == 'somebody else\n', \
            'the file of somebody else was removed'
        assert 'could not be removed' in err, err
        assert str(taken['path']) in err, err

    def test_the_link_that_was_made_is_given_back_when_the_check_of_it_fails(
        self, tree, capsys, monkeypatch
    ):
        """The link is made, and the check of what landed fails.

        The name must not keep a rule that nobody owns: it is given back,
        the temporary file goes with it, and the journal says nothing about
        a file that is not there.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        real_identity = sudoers_fs.identity_of_entry

        def failing_identity(path):
            if os.fspath(path) == str(ctx.cfg.sudoers_path):
                raise OSError(5, 'the disk had a moment', str(path))
            return real_identity(path)

        monkeypatch.setattr(sudoers_fs, 'identity_of_entry', failing_identity)
        with pytest.raises(AgentAccountError) as caught:
            provisioner.apply()
        assert 'could not be checked' in str(caught.value), str(caught.value)
        assert not ctx.cfg.sudoers_path.exists(), \
            'a rule that nobody owns was left in the sudoers directory'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, saved.sudoers
        assert self._leftovers(ctx) == [], self._leftovers(ctx)

    def _the_check_of_the_file_that_fails(self, monkeypatch, ctx, which):
        """The check of the file at the path fails — the first or the second one.

        The file at the path is looked at TWICE for the claim: once before the
        claim is written and once after it was written. The look that says
        "what landed" happens in the filesystem layer and is not counted here.
        """
        real = sudoers.identity_of_entry
        looks = {'count': 0}

        def failing_identity(path):
            if os.fspath(path) == str(ctx.cfg.sudoers_path):
                looks['count'] += 1
                if looks['count'] == which:
                    raise OSError(5, 'the disk had a moment', str(path))
            return real(path)

        monkeypatch.setattr(sudoers, 'identity_of_entry', failing_identity)
        return looks

    def test_the_first_check_that_fails_takes_the_installation_back(self, tree, capsys, monkeypatch):
        """The file at the path cannot be looked at BEFORE the claim is written.

        Nothing was claimed, and the file this apply installed is taken back:
        the host is what it was.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        looks = self._the_check_of_the_file_that_fails(monkeypatch, ctx, 1)
        with pytest.raises(OSError):
            provisioner.apply()
        assert looks['count'] == 1, 'the check did not fail where it was told to'
        assert not ctx.cfg.sudoers_path.exists(), 'the rule was installed and nobody owns it'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, saved.sudoers
        assert self._leftovers(ctx) == [], self._leftovers(ctx)

    def test_the_claim_that_cannot_be_written_takes_the_installation_back(
        self, tree, capsys, monkeypatch
    ):
        """The claim cannot be persisted: the file this apply installed goes with it.

        The journal never claims the file and the host never keeps it: there is
        no rule that nobody owns.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)

        def failing_record(self, ownership, identity):
            raise OSError(5, 'the disk had a moment', str(ctx.cfg.sudoers_path))

        monkeypatch.setattr(Journal, 'record_sudoers', failing_record)
        with pytest.raises(OSError):
            provisioner.apply()
        assert not ctx.cfg.sudoers_path.exists(), 'the rule was installed and nobody owns it'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, saved.sudoers
        assert self._leftovers(ctx) == [], self._leftovers(ctx)

    def test_the_second_check_that_fails_takes_the_claim_and_the_file_back(
        self, tree, capsys, monkeypatch
    ):
        """The claim was written, and the file at the path cannot be looked at.

        The claim is taken back and the file this apply installed is taken
        back with it: the journal never claims a file that is not there.
        """
        ctx = self._host(tree)
        store = StateStore(tree.tmp / 'state')
        provisioner = build_provisioner(ctx, store)
        looks = self._the_check_of_the_file_that_fails(monkeypatch, ctx, 2)
        with pytest.raises(OSError):
            provisioner.apply()
        assert looks['count'] == 2, 'the check did not fail where it was told to'
        assert not ctx.cfg.sudoers_path.exists(), 'the rule was installed and nobody owns it'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is None, saved.sudoers
        assert self._leftovers(ctx) == [], self._leftovers(ctx)


    def test_the_rule_that_was_installed_is_kept_when_the_temporary_file_cannot_be_read(
        self, tree, capsys, monkeypatch
    ):
        """The link worked, and the temporary file cannot be read afterwards.

        The name holds the rule and the journal has to say so: an error after
        a successful link is NOT a refusal that installed nothing. The
        temporary file is not removed as if the name were free — it is
        reported, and the operator is told where it is.
        """
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _, promoter, store = _the_promoter(tree, ctx, path)
        check = promoter.check()
        assert check.ownership == 'created', check
        real_read = os.read
        failed = {'done': False}

        def failing_read(descriptor, size):
            if not failed['done']:
                failed['done'] = True
                raise OSError(5, 'the disk had a moment')
            return real_read(descriptor, size)

        monkeypatch.setattr(os, 'read', failing_read)
        _result = promoter.install(check)
        _captured = capsys.readouterr()
        _out = _captured.out
        err = _captured.err
        assert failed['done'], 'the read did not fail where it was told to'
        assert path.read_text(encoding='utf-8').strip() == ctx.cfg.sudoers_rule, \
            'the rule was not installed'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is not None and saved.sudoers.ownership == 'created', saved.sudoers
        assert 'could not be removed' in err, err
        assert sorted(tree.tmp.glob('.sudoers.*.tmp')) != [], \
            'the temporary file was removed as if the name were free'

    def test_the_rule_that_was_installed_is_kept_when_the_descriptor_cannot_be_closed(
        self, tree, capsys, monkeypatch
    ):
        """The link worked, and the descriptor of the source cannot be closed.

        A descriptor that cannot be closed does not undo the link: the rule
        stays where sudo reads it, and the journal says that this apply owns
        it. A refusal here would be a lie — the name WOULD hold the rule —
        and it would leave the rule where nobody owns it.
        """
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _, promoter, store = _the_promoter(tree, ctx, path)
        check = promoter.check()
        assert check.ownership == 'created', check
        real_open = os.open
        real_link = os.link
        opened = []
        victim = {}

        def recording_open(name, flags, *args, **kwargs):
            descriptor = real_open(name, flags, *args, **kwargs)
            opened.append((descriptor, flags))
            return descriptor

        def taking_link(*args, **kwargs):
            # The source is held open while the link is made: its descriptor is
            # the last one that was opened.
            victim['fd'] = opened[-1][0]
            return real_link(*args, **kwargs)

        monkeypatch.setattr(os, 'open', recording_open)
        # The ONE close fake: it lets go of the descriptor and reports the
        # error all the same, which is what the kernel does.
        closer = CloseThatReleasesAndFails(
            target=lambda descriptor: descriptor == victim.get('fd'),
            message='the disk had a moment',
        ).install(monkeypatch)
        monkeypatch.setattr(os, 'link', taking_link)
        _result = promoter.install(check)
        _captured = capsys.readouterr()
        _out = _captured.out
        err = _captured.err
        assert victim.get('fd'), 'the link was not made where it was told to'
        assert path.read_text(encoding='utf-8').strip() == ctx.cfg.sudoers_rule, \
            'the rule was not installed'
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is not None and saved.sudoers.ownership == 'created', saved.sudoers
        assert 'could not be written' not in err, err
        assert 'was not installed' not in err, err
        assert 'could not be closed' in err, err
        assert closer.calls == 1, f'the close was tried {closer.calls} times'
        assert the_descriptor_is_gone(victim['fd']), 'the descriptor was not let go of'

    def test_the_copy_of_the_rule_leaves_nothing_behind_when_the_descriptor_cannot_be_copied(
        self, tree, monkeypatch
    ):
        """There is no descriptor left to copy: the copy of the rule is gone.

        The cleanup is established BEFORE the copy is made, so a copy that
        cannot be made still leaves the original descriptor closed and the
        temporary file removed — by its identity, never by its name.
        """
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _, promoter, _ = _the_promoter(tree, ctx, path)
        asked = {}

        def failing_dup(descriptor):
            asked['fd'] = descriptor
            raise OSError(24, 'Too many open files')

        monkeypatch.setattr(os, 'dup', failing_dup)
        with pytest.raises(OSError) as caught:
            promoter.check()
        assert caught.value.errno == 24, caught.value
        assert 'fd' in asked, 'the descriptor was not copied'
        with pytest.raises(OSError):
            os.fstat(asked['fd'])
        assert list(tree.tmp.glob('.sudoers.*.tmp')) == [], 'the copy of the rule was left behind'

    def test_the_source_that_is_a_symlink_is_not_installed(self, tree, monkeypatch):
        """Somebody else replaces the source with a symlink right before the link.

        The link does not follow a symlink, so the name holds the symlink
        itself and not the rule. The symlink of somebody else is not removed
        — not even to keep the directory tidy — and the operator is told
        exactly which path is left.
        """
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        other = tree.tmp / 'other'
        other.write_text('somebody else\n', encoding='utf-8')
        _, promoter, store = _the_promoter(tree, ctx, path)
        check = promoter.check()
        assert check.ownership == 'created', check
        real_link = os.link

        def taking_link(source_name, target_name, *args, **kwargs):
            name = os.path.basename(os.fspath(source_name))
            if name.startswith('.sudoers.') and name.endswith('.tmp'):
                # Somebody else replaces the source with a symlink.
                pathlib.Path(source_name).unlink()
                pathlib.Path(source_name).symlink_to(other)
            return real_link(source_name, target_name, *args, **kwargs)

        monkeypatch.setattr(os, 'link', taking_link)
        with pytest.raises(AgentAccountError) as caught:
            promoter.install(check)
        assert str(path) in str(caught.value), str(caught.value)
        assert path.is_symlink(), 'the name does not hold what was linked'
        assert other.exists(), 'the file of somebody else was removed'
        saved = State.from_json(store.path.read_text()) if store.exists() else None
        assert saved is None or saved.sudoers is None, saved

    def test_the_rule_leaves_nothing_behind_when_the_descriptor_cannot_be_copied(self, tree, monkeypatch):
        """There is no descriptor left to copy: the rule is not installed.

        The temporary file of the install is in the directory `sudo` reads, so
        it has to be gone — and it is removed by its identity, never by its
        name.
        """
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _, promoter, store = _the_promoter(tree, ctx, path)
        check = promoter.check()
        assert check.ownership == 'created', check
        asked = {}

        def failing_dup(descriptor):
            asked['fd'] = descriptor
            raise OSError(24, 'Too many open files')

        monkeypatch.setattr(os, 'dup', failing_dup)
        with pytest.raises(OSError) as caught:
            promoter.install(check)
        assert caught.value.errno == 24, caught.value
        with pytest.raises(OSError):
            os.fstat(asked['fd'])
        assert not path.exists(), 'the rule was installed'
        assert list(tree.tmp.glob('.sudoers.*.tmp')) == [], 'the temporary file was left behind'
        assert not store.exists() or State.from_json(store.path.read_text()).sudoers is None


class TestTheRuleIsOursAcrossApplies:
    """apply → apply → rollback.

    The second apply FINDS the rule the first one wrote. Recorded as adopted,
    the rollback would KEEP a file this tool owns — and the agent would keep a
    sudo right the operator took away.
    """

    def test_the_second_apply_still_records_the_rule_as_created(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        capsys.readouterr()
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is not None and saved.sudoers.ownership == 'created', saved.sudoers

    def test_the_second_apply_leaves_the_file_it_wrote_in_place(self, tree, capsys):
        """The rule is left exactly as it is: the second apply does not write
        another file over it."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        before = os.stat(ctx.cfg.sudoers_path).st_ino
        capsys.readouterr()
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        assert os.stat(ctx.cfg.sudoers_path).st_ino == before, 'the rule was replaced by a new file'

    def test_a_rule_this_tool_wrote_is_still_ours(self, tree):
        """The DECISION, not only the record: a file this tool wrote that still
        holds exactly this rule is OURS — not somebody else's file."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        store = StateStore(tree.tmp / 'state')
        promoter = SudoersPromoter(
            path, ctx.cfg.sudoers_rule, ctx.runner, Journal(store, store.load())
        )
        check = promoter.check()
        assert check.ownership == 'created', check
        promoter.install(check)
        again = SudoersPromoter(
            path, ctx.cfg.sudoers_rule, ctx.runner, Journal(store, store.load())
        )
        assert again.check().ownership == 'created', 'the file this tool wrote is still ours'

    def test_the_rollback_removes_the_rule_the_second_apply_found(self, tree, capsys):
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        capsys.readouterr()
        build_provisioner(ctx, store).apply()
        capsys.readouterr()
        capsys.readouterr()
        build_rollback(ctx, store).run()
        capsys.readouterr()
        assert not ctx.cfg.sudoers_path.exists(), 'the rule this tool wrote was kept'


class TestTheDestinationCannotChangeHands:
    """Between the check and the install, the path can change hands.

    The install never REPLACES what is at the path: a file that appeared where
    there was none is refused, and a file that took the place of the checked
    one is refused too — the bytes are not proof, the identity is.
    """

    def test_a_file_that_appears_after_the_check_is_not_replaced(self, tree):
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _, promoter, store = _the_promoter(tree, ctx, path)
        check = promoter.check()
        assert check.ownership == 'created', check
        path.write_text('somebody else\n', encoding='utf-8')
        with pytest.raises(AgentAccountError) as caught:
            promoter.install(check)
        assert 'was taken by somebody else' in str(caught.value), str(caught.value)
        assert path.read_text(encoding='utf-8') == 'somebody else\n', \
            'the file of somebody else was replaced'
        assert not store.exists() or State.from_json(store.path.read_text()).sudoers is None

    def test_the_file_that_took_the_path_after_the_check_is_not_kept(self, tree):
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        _, promoter, store = _the_promoter(tree, ctx, path)
        check = promoter.check()
        assert check.ownership == 'adopted', check
        path.unlink()
        path.write_text('somebody else\n', encoding='utf-8')
        with pytest.raises(AgentAccountError) as caught:
            promoter.install(check)
        assert 'is not the file that was checked' in str(caught.value), str(caught.value)
        assert path.read_text(encoding='utf-8') == 'somebody else\n', \
            'the file of somebody else was replaced'
        assert not store.exists() or State.from_json(store.path.read_text()).sudoers is None

    def test_a_look_alike_at_the_path_after_the_check_is_not_kept(self, tree):
        """The very same bytes in ANOTHER file: a look-alike is still somebody
        else's file, and the check decides by identity."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        _, promoter, store = _the_promoter(tree, ctx, path)
        check = promoter.check()
        path.unlink()
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        with pytest.raises(AgentAccountError) as caught:
            promoter.install(check)
        assert 'is not the file that was checked' in str(caught.value), str(caught.value)
        assert path.read_text(encoding='utf-8').strip() == ctx.cfg.sudoers_rule, \
            'the file of somebody else was replaced'
        assert not store.exists() or State.from_json(store.path.read_text()).sudoers is None


class TestADryRunAsksTheSameQuestions:
    """A dry run is the PLAN of the apply: the same questions, the same
    refusals. Only the writing is left out.
    """

    def test_a_dry_run_refuses_a_symlink(self, tree):
        ctx = tree.context(dry_run=True)
        target = tree.tmp / 'real'
        target.write_text(ctx.cfg.sudoers_rule, encoding='utf-8')
        link = tree.tmp / 'sudoers-link'
        link.symlink_to(target)
        _, promoter, _ = _the_promoter(tree, ctx, link, dry_run=True)
        with pytest.raises(AgentAccountError) as caught:
            promoter.check()
        assert 'symlink' in str(caught.value), str(caught.value)

    def test_a_dry_run_refuses_a_file_this_script_did_not_write(self, tree):
        ctx = tree.context(dry_run=True)
        path = tree.tmp / 'sudoers'
        path.write_text('devel ALL=(ALL) NOPASSWD: ALL\n', encoding='utf-8')
        _, promoter, _ = _the_promoter(tree, ctx, path, dry_run=True)
        with pytest.raises(AgentAccountError) as caught:
            promoter.check()
        assert 'this script did not write' in str(caught.value), str(caught.value)

    def test_a_dry_run_refuses_a_rule_that_does_not_parse(self, tree):
        ctx = tree.context(dry_run=True)
        ctx.runner.responses = ((('visudo',), Result(1, '', 'syntax error')),)
        _, promoter, _ = _the_promoter(tree, ctx, tree.tmp / 'sudoers', dry_run=True)
        with pytest.raises(AgentAccountError) as caught:
            promoter.check()
        assert 'does not parse' in str(caught.value), str(caught.value)

    def test_a_dry_run_says_what_it_did_not_verify(self, tree, capsys):
        """A dry run is not a run: the plan says what was checked and what was not.

        The rule parses — that was asked of `visudo`. The file at the path was
        NOT read, so its content and its ownership are unconfirmed, and a real
        apply needs root to say anything about it.
        """
        ctx = tree.context(dry_run=True)
        path = tree.tmp / 'sudoers-unreadable'
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        path.chmod(0o000)
        _, promoter, _ = _the_promoter(tree, ctx, path, dry_run=True)
        promoter.check()
        capsys.readouterr()
        capsys.readouterr()
        _result = promoter.install(promoter.check())
        _captured = capsys.readouterr()
        out = _captured.out
        _err = _captured.err
        assert 'parses' in out, out
        assert 'was NOT read' in out, out
        assert 'were NOT verified' in out, out
        assert 'needs root' in out, out

    def test_a_dry_run_writes_nothing_and_records_nothing(self, tree):
        ctx = tree.context(dry_run=True)
        path = tree.tmp / 'sudoers'
        _, promoter, store = _the_promoter(tree, ctx, path, dry_run=True)
        assert promoter.check().ownership is None, 'a dry run records no ownership'
        promoter.install(promoter.check())
        assert not path.exists(), 'a dry run writes nothing'
        assert not store.exists() or State.from_json(store.path.read_text()).sudoers is None


class TestTheFileIsReadThroughItsName:
    """The file at the path is read through a DESCRIPTOR, and only a regular
    file is read at all.

    A symlink is somebody else's idea of where the rule is, a FIFO would
    block the read for ever, and a file that cannot be read is a file nobody
    can say anything about — so all three are refused before anything is
    opened.
    """

    def test_a_fifo_at_the_path_is_refused(self, tree):
        """A FIFO would block the read for ever: it is refused by its kind."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers-fifo'
        os.mkfifo(path)
        _, promoter, _ = _the_promoter(tree, ctx, path)
        with pytest.raises(AgentAccountError) as caught:
            promoter.check()
        assert 'not a regular file' in str(caught.value), str(caught.value)

    def test_a_directory_at_the_path_is_refused(self, tree):
        ctx = tree.context()
        path = tree.tmp / 'sudoers-directory'
        path.mkdir()
        _, promoter, _ = _the_promoter(tree, ctx, path)
        with pytest.raises(AgentAccountError) as caught:
            promoter.check()
        assert 'not a regular file' in str(caught.value), str(caught.value)

    def test_a_file_that_cannot_be_read_is_refused(self, tree):
        """The rule this tool wrote is root's alone — so a real run says so."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers-unreadable'
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        path.chmod(0o000)
        _, promoter, _ = _the_promoter(tree, ctx, path)
        with pytest.raises(AgentAccountError) as caught:
            promoter.check()
        assert 'cannot read' in str(caught.value), str(caught.value)

    def test_a_dry_run_says_the_file_could_not_be_verified(self, tree, capsys):
        """A dry run runs without root, so it cannot read the rule.

        The status says exactly that: the file is there, and its content was
        NOT verified. It is not an adoption.
        """
        ctx = tree.context(dry_run=True)
        path = tree.tmp / 'sudoers-unreadable'
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        path.chmod(0o000)
        _, promoter, _ = _the_promoter(tree, ctx, path, dry_run=True)
        status = promoter.check()
        _captured = capsys.readouterr()
        _out = _captured.out
        err = _captured.err
        assert status.ownership == 'unverifiable', status
        assert 'was NOT verified' in err, err

    def test_a_real_run_refuses_what_a_dry_run_could_not_verify(self, tree):
        """The status is only ever a dry run's: a real run has to have read it."""
        ctx = tree.context()
        _, promoter, _ = _the_promoter(tree, ctx, tree.tmp / 'sudoers')
        with pytest.raises(AgentAccountError) as caught:
            promoter.install(
                SudoersCheck(
                    'unverifiable', None, True, tree.tmp / 'sudoers', ctx.cfg.sudoers_rule, None
                )
            )
        assert 'could not be verified' in str(caught.value), str(caught.value)

    def test_a_temporary_file_that_cannot_be_removed_is_reported(self, tree, capsys, monkeypatch):
        """A file of this tool's in the directory `sudo` reads is reported.

        The temporary name carries a dot, so `sudo` does not read it — but a
        file nobody knows about is a file nobody takes care of.
        """
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _, promoter, _ = _the_promoter(tree, ctx, path)
        real_unlink = os.unlink

        def refusing_unlink(target, *args, **kwargs):
            name = os.path.basename(os.fspath(target))
            if name.startswith('.' + path.name + '.') and name.endswith('.tmp'):
                raise OSError(13, 'Permission denied', name)
            return real_unlink(target, *args, **kwargs)

        monkeypatch.setattr(os, 'unlink', refusing_unlink)
        _result = promoter.check()
        _captured = capsys.readouterr()
        _out = _captured.out
        err = _captured.err
        capsys.readouterr()
        _result = promoter.install(
            SudoersCheck('created', None, False, tree.tmp / 'sudoers', ctx.cfg.sudoers_rule, None)
        )
        _captured = capsys.readouterr()
        _out = _captured.out
        err = _captured.err
        assert 'could not be removed' in err, err
        assert path.exists(), 'the rule was not installed'


class TestTheClaimNamesTheFile:
    """The claim for the sudoers file says WHICH file it is about.

    Two files can hold the same rule, and only one of them is the one this
    tool wrote — so the claim carries the identity of the file this apply
    created: the device and the inode name it, the change time and the size
    say it was not touched since, and the digest says the bytes are ours.
    """

    def test_the_identity_of_the_file_is_recorded_when_this_apply_creates_it(self, tree):
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        _, promoter, store = _the_promoter(tree, ctx, path)
        check = promoter.check()
        assert check.ownership == 'created', check
        promoter.install(check)
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is not None
        identity = saved.sudoers.identity
        assert identity is not None, 'the claim names no file'
        status = os.stat(path)
        assert identity.device == status.st_dev
        assert identity.inode == status.st_ino
        assert identity.size == status.st_size

    def test_the_identity_survives_a_second_apply(self, tree):
        """The second apply FINDS the file: it names the same one."""
        ctx = tree.context()
        store = StateStore(tree.tmp / 'state')
        quiet_apply = build_provisioner(ctx, store)
        quiet_apply.apply()
        first = State.from_json(store.path.read_text())
        assert first.sudoers is not None and first.sudoers.identity is not None
        build_provisioner(ctx, store).apply()
        again = State.from_json(store.path.read_text())
        assert again.sudoers is not None
        assert again.sudoers.identity == first.sudoers.identity

    def test_an_adopted_file_is_claimed_without_an_identity(self, tree):
        """A file this tool did not write is not the file a claim is about."""
        ctx = tree.context()
        path = tree.tmp / 'sudoers'
        path.write_text(ctx.cfg.sudoers_rule + '\n', encoding='utf-8')
        _, promoter, store = _the_promoter(tree, ctx, path)
        check = promoter.check()
        assert check.ownership == 'adopted', check
        promoter.install(check)
        saved = State.from_json(store.path.read_text())
        assert saved.sudoers is not None
        assert saved.sudoers.identity is None
