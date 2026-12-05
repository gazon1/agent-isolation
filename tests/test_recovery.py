"""The recovery of a partly executed apply, PROVED on a host that really changes.

The tests in `test_provision.py` break the apply at a seam and read the
JOURNAL: they say what the record claims. They cannot say what the host
looks like, because the playbook they drive changes nothing -- so a failure
there proves that the exception happened before the playbook, and nothing
about the host.

This module is the other half: a host that really changes.

* `getfacl` and `setfacl` RUN, on the real tree;
* the directories the playbook makes are REAL directories;
* the groups and the account it creates are in the fake passwd database, so
  a rollback sees the account it has to remove;
* the journal is the FILE on disk, read the way a later `rollback` reads it.

And the apply is broken at a CHOSEN point -- before the first mutation, in
the middle of the identity phase, in the middle of the ACL phase -- so the
matrix can say what the host looks like after each kind of failure, what the
rollback makes of it, and whether a second rollback and a second apply are
safe.

THE RULE THE MATRIX EXISTS FOR: a rollback puts back what THIS TOOL changed,
and nothing else. An ACL the operator changed after the apply is not the
tool's to undo -- and neither is the ACL of a path the tool never wrote.
"""

import os
import shutil
from pathlib import Path

import pytest

from agent_isolation.accounts import GroupEntry, PasswdEntry
from agent_isolation.acl import parse_getfacl
from agent_isolation.ansible import Ansible
from agent_isolation.errors import AgentAccountError
from agent_isolation.git import Git
from agent_isolation.runner import Result, Runner
from agent_isolation.state import State, StateStore
from support.builders import build_provisioner, build_rollback
from support.fakes import AGENT, FakeRunner


class HostRunner(FakeRunner):
    """The runner of a host that really changes: the ACL commands are REAL.

    Everything else stays answered, not run: `useradd`, `systemctl` and
    `sudo` would change the machine the test runs on. The ACL commands are
    the ones the recovery is ABOUT -- a snapshot that was never taken and a
    restore that never happened would make the matrix a proof of nothing.
    """

    def __init__(self, dry_run=False, common_dir=None):
        super().__init__(dry_run=dry_run)
        #: The git dir the worktrees belong to, as `git` reports it.
        self.common_dir = common_dir

    def _exec(self, argv, input_text, capture, timeout=None):
        argv = list(argv)
        if self.common_dir is not None and "--git-common-dir" in argv:
            self.executed.append(argv)
            return Result(0, f"{self.common_dir}" + chr(10), "")
        if self.common_dir is not None and "--is-inside-work-tree" in argv:
            self.executed.append(argv)
            return Result(0, "true" + chr(10), "")
        if argv and argv[0] in ("getfacl", "setfacl"):
            self.executed.append(argv)
            self.timeouts.append(timeout)
            return Runner._exec(self, argv, input_text, capture, timeout)
        return super()._exec(argv, input_text, capture, timeout)


class MutatingAnsible(Ansible):
    """The shipped playbook, played for real on the host the test built.

    `RecordingAnsible` records the calls and changes nothing, so a test that
    looks at the host after an apply proves nothing about the host. This one
    does what the playbook declares:

    * the groups and the account it creates are IN the fake passwd database;
    * the directories it makes are REAL directories, with the declared modes;
    * the ACLs it writes are REAL ACLs, on the REAL tree.

    It can be broken at a chosen point: `fail_before` names the INDEX of the
    task that fails (zero: the run fails before it does anything at all) and
    `fail_at` names the TASK that fails, `fail_after` saying how many of
    its items are done first -- so a test can stop the apply in the MIDDLE of
    the ACL phase, which is the failure the write-ahead exists for.

    The account's home is the one thing the fake moves: the playbook names
    `/home/agent`, and a test cannot write there. The fake keeps the home in
    the tree the test built, and every path under it follows.

    AND THE TREE IS THE HOST: a path outside it is the machine the test runs
    on -- `/var`, the pytest directory -- and the fake does not change
    those. The real playbook would repair the ancestors of the shared root,
    and on a test host those ancestors are the machine's own directories.
    """

    def __init__(self, cfg, runner, accounts, root, home=None):
        super().__init__(cfg, runner)
        self.accounts = accounts
        #: The tree the test built. Paths outside it are the machine's.
        self.root = Path(root)
        #: Where the account's home really is on this host.
        self.home = str(home) if home else None
        self.calls = []
        #: The tasks the run really did, in order.
        self.done = []
        #: Every path the playbook wrote on.
        self.touched = []
        #: The paths the playbook ADDED an entry to.
        self.granted = []
        #: The paths the fake did not touch, because they are the machine's.
        self.skipped = []
        #: The task that fails, and how many of its items are done first.
        self.fail_at = None
        self.fail_after = 0
        #: The INDEX of the task the run fails before. Zero: before anything.
        self.fail_before = None

    def run(self, variables, check=False):
        self.calls.append({"variables": variables, "check": check})
        if variables.get("agent_account_state") == "absent":
            self._remove_what_the_playbook_removes(variables)
            return
        counts: dict[str, int] = {}
        for index, (name, item) in enumerate(self._the_tasks(variables)):
            if self.fail_before is not None and index >= self.fail_before:
                raise AgentAccountError(f"the playbook failed before the task {name!r}")
            counts[name] = counts.get(name, 0) + 1
            if self.fail_at == name and counts[name] > self.fail_after:
                raise AgentAccountError(f"the playbook failed in the task {name!r}")
            item()
            self.done.append(name)

    def _the_tasks(self, variables):
        """Every task the playbook would do, in the order it does them."""
        tasks = []
        if variables.get("agent_create_group"):
            tasks.append(("the collaboration group", lambda: self._create_group(variables["agent_group"])))
        if variables.get("agent_create_own_group"):
            tasks.append(("the private group", lambda: self._create_group(variables["agent_user"], variables.get("agent_gid"))))
        if variables.get("agent_create_user"):
            tasks.append(("the account", lambda: self._create_account(variables)))
        tasks.append(("the home", lambda: self._make_dir(self._the_real_path(variables.get("agent_home", "")), 0o700)))
        for directory in variables.get("agent_private_dirs", []):
            tasks.append(("a private directory", lambda d=directory: self._make_dir(self._the_real_path(d), 0o700)))
        for declared in variables.get("agent_heavy_dirs", []):
            tasks.append(("a heavy directory", lambda d=declared: self._make_dir(d["path"], int(d["mode"], 8))))
        for declared in variables.get("agent_heavy_slot_files", []):
            tasks.append(("a slot file", lambda d=declared: self._make_file(d["path"], int(d["mode"], 8))))
        for surplus in variables.get("agent_heavy_surplus_slots", []):
            tasks.append(("a surplus slot", lambda p=surplus: os.path.exists(p) and os.unlink(p)))
        budget = variables.get("agent_heavy_budget") or {}
        if budget.get("path"):
            tasks.append(("the budget", lambda: self._make_file(budget["path"], int(budget["mode"], 8), budget.get("content", ""))))
        for grant in variables.get("agent_acl_grants", []):
            name = "an ACL removal" if grant.get("state", "present") == "absent" else "an ACL entry"
            tasks.append((name, lambda g=grant: self._write_the_grant(g)))
        return tasks

    def _the_real_path(self, path):
        """Where the fake host really keeps a path the playbook names."""
        declared = "/home/" + self.cfg.agent_user
        if self.home and path.startswith(declared):
            return self.home + path[len(declared):]
        return path

    def _is_the_tests_own(self, path):
        """Whether a path belongs to the tree the test built."""
        try:
            return Path(path).resolve().is_relative_to(self.root.resolve())
        except OSError:
            return False

    def _create_group(self, name, gid=None):
        if name in self.accounts.groups:
            return
        taken = {group.gid for group in self.accounts.all_groups()}
        number = int(gid) if gid else 2002
        while number in taken:
            number += 1
        self.accounts.groups[name] = GroupEntry(name, number, ())

    def _create_account(self, variables):
        name = variables["agent_user"]
        gid = int(variables.get("agent_gid") or 2001)
        uid = int(variables.get("agent_uid") or 2001)
        home = self._the_real_path(variables.get("agent_home", f"/home/{name}"))
        self.accounts.users[name] = PasswdEntry(name, uid, gid, home, "/bin/bash")
        self.accounts.groups.setdefault(name, GroupEntry(name, gid, ()))

    def _make_dir(self, path, mode):
        if not path:
            return
        os.makedirs(path, mode=mode, exist_ok=True)
        os.chmod(path, mode)

    def _make_file(self, path, mode, content=""):
        os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(path, mode)

    def _write_the_grant(self, grant):
        """The one ACL the playbook writes, on the host, for real."""
        path = grant["path"]
        if not self._is_the_tests_own(path):
            # The machine's own directory: the fake does not change it.
            self.skipped.append(path)
            return
        entity = self._the_identity(grant["entity"], grant["etype"])
        prefix = "default:" if grant.get("default") else ""
        argv = ["setfacl"]
        if grant.get("recursive"):
            argv.append("--recursive")
        if grant.get("state", "present") == "absent":
            argv += ["--remove", f"{prefix}{grant['etype']}:{entity}"]
        else:
            if grant.get("recalculate_mask") == "no_mask":
                argv.append("--no-mask")
            argv += ["--modify", f"{prefix}{grant['etype']}:{entity}:{grant.get('permissions', '')}"]
        argv.append(path)
        result = self.runner.capture(*argv)
        if result.rc != 0:
            raise AgentAccountError(f"could not write the ACL of {path}: {result.err.strip()}")
        self.touched.append(path)
        if grant.get("state", "present") != "absent":
            self.granted.append(path)

    def _the_identity(self, entity, etype):
        """The number the kernel knows the entity by.

        The fake host has no `agent` in the REAL passwd database, and
        `setfacl` resolves a NAME: so the fake writes the NUMBER the fake
        database holds. It is the identity the calculation was made for.
        """
        if etype == "user":
            entry = self.accounts.passwd(entity)
            return str(entry.uid) if entry else entity
        entry = self.accounts.group(entity)
        return str(entry.gid) if entry else entity

    def _remove_what_the_playbook_removes(self, variables):
        """What the playbook does when the account is to go."""
        if variables.get("agent_heavy_remove_pool"):
            shutil.rmtree(variables["agent_heavy_pool"], ignore_errors=True)
        if variables.get("agent_heavy_remove_base"):
            shutil.rmtree(variables["agent_heavy_base"], ignore_errors=True)
        if variables.get("agent_remove_user"):
            self.accounts.users.pop(variables["agent_user"], None)
            home = variables.get("agent_home")
            if home:
                shutil.rmtree(self._the_real_path(home), ignore_errors=True)
        if variables.get("agent_remove_own_group"):
            self.accounts.groups.pop(variables["agent_user"], None)
        if variables.get("agent_remove_group"):
            self.accounts.groups.pop(variables["agent_group"], None)


def a_host(tree, **kwargs):
    """A host whose ACLs are real and whose playbook really plays.

    The account does NOT exist at the start: the apply has to create it, so
    a rollback has an account of its own to remove.
    """
    kwargs.setdefault("common_dir", tree.common)
    kwargs.setdefault("agent_exists", False)
    ctx = tree.context(**kwargs)
    runner = HostRunner(dry_run=ctx.cfg.dry_run, common_dir=kwargs["common_dir"])
    ctx.runner = runner
    ctx.git = Git(runner, accounts=ctx.accounts, agent_user=AGENT)
    ctx.ansible = MutatingAnsible(ctx.cfg, runner, ctx.accounts, tree.tmp, home=tree.agent_home)
    return ctx


def the_journal(store):
    """The record as a later `rollback` would read it: the FILE on disk."""
    return State.from_json(store.path.read_text(encoding="utf-8"))


def the_acl_entries(host, path):
    """The ACL of a path, as the host really holds it."""
    result = host.runner.capture("getfacl", "--absolute-names", "--physical", str(path))
    assert result.rc == 0, result.err
    return parse_getfacl(result.out)


def the_acl_state(host, paths):
    """The ACL of every path, as the host holds it now."""
    return {
        str(path): tuple((entry.tag, entry.qualifier, entry.perms, entry.default) for entry in the_acl_entries(host, path))
        for path in paths
        if Path(path).exists()
    }


def the_agent_entries(host, path):
    """The ACL entries that belong to the agent, on one path."""
    account = host.accounts.passwd(AGENT)
    names = {AGENT} | ({str(account.uid)} if account is not None else set())
    return [entry for entry in the_acl_entries(host, path) if entry.tag == "user" and entry.qualifier in names]


def the_paths_the_agent_reaches(host, ansible):
    """The paths the playbook granted the agent, where the agent really has an entry."""
    return [path for path in dict.fromkeys(ansible.granted) if the_agent_entries(host, path)]


def the_watched_paths(tree):
    """The paths whose ACL the apply may change, and a rollback must put back."""
    paths = [tree.home, tree.wt, tree.common, tree.tmp]
    paths += [tree.shared / rel for rel in ("Android", "Android/Sdk", "mise", "bin")]
    return [path for path in paths if path.exists()]


class TestTheRecoveryOnAHostThatChanges:
    """Five kinds of failure, and what the host looks like after each one.

    Every case does the same four things, in the same order, so the cases can
    be read against each other:

    1. the apply is broken at a CHOSEN point;
    2. the HOST is read -- what is really there;
    3. the JOURNAL is read from the file;
    4. a REAL `rollback` runs, and the host is read again.
    """

    def _store(self, tree):
        return StateStore(tree.tmp / "state")

    def _apply(self, ctx, store):
        build_provisioner(ctx, store).apply()

    def _rollback(self, ctx, store):
        return build_rollback(ctx, store).run()

    def test_the_apply_really_provisions_the_host_and_the_rollback_really_undoes_it(
        self, tree, capsys, the_kernel_sees_every_process
    ):
        """The whole round trip, on a host that really changes.

        The journal is not the evidence here: the HOST is. The account is
        there, the rule is there, the ACLs are there -- and after the rollback
        none of them is, and every ACL is what it was before the apply.
        """
        ctx = a_host(tree)
        store = self._store(tree)
        before = the_acl_state(ctx, the_watched_paths(tree))

        self._apply(ctx, store)

        assert ctx.accounts.passwd(AGENT) is not None, "the account was not created"
        assert ctx.accounts.group(AGENT) is not None, "the private group was not created"
        assert tree.agent_home.is_dir(), "the home was not created"
        assert ctx.cfg.sudoers_path.exists(), "the rule was not installed"
        assert ctx.ansible.granted, "the playbook wrote no ACL at all"
        assert the_paths_the_agent_reaches(ctx, ctx.ansible), "the ACL the playbook wrote is not on the host"

        journal = the_journal(store)
        assert journal.owned.get("user") == "created", journal.owned
        assert journal.owned.get("own-group") == "created", journal.owned
        assert journal.grants, "the grants were not recorded"
        assert journal.restore_required, "the write-ahead named no target"

        assert self._rollback(ctx, store) is True

        assert ctx.accounts.passwd(AGENT) is None, "the account was not removed"
        assert ctx.accounts.group(AGENT) is None, "the private group was not removed"
        assert not ctx.cfg.sudoers_path.exists(), "the rule was left behind"
        assert not the_paths_the_agent_reaches(ctx, ctx.ansible), "the ACLs were left behind"
        assert the_acl_state(ctx, the_watched_paths(tree)) == before, "the ACLs were not put back"
        assert not store.exists(), "the journal was left behind"

    def test_a_failure_before_the_first_mutation_leaves_the_host_as_it_was(
        self, tree, capsys, the_kernel_sees_every_process
    ):
        """Nothing was changed, so nothing has to be put back.

        The playbook failed before its first task: no account, no directory,
        no ACL. The journal keeps the snapshots it took and claims nothing,
        and the rollback has nothing to undo.
        """
        ctx = a_host(tree)
        ctx.ansible.fail_before = 0
        store = self._store(tree)
        before = the_acl_state(ctx, the_watched_paths(tree))
        with pytest.raises(AgentAccountError):
            self._apply(ctx, store)

        assert ctx.accounts.passwd(AGENT) is None, "the account was created although the run failed"
        assert not ctx.ansible.granted, "an ACL was written although the run failed"

        journal = the_journal(store)
        assert journal.owned == {}, journal.owned
        assert journal.targets, "the snapshots were thrown away"
        assert journal.restore_required == [], journal.restore_required

        assert self._rollback(ctx, store) is True
        assert the_acl_state(ctx, the_watched_paths(tree)) == before, "the rollback rewrote an ACL it had no claim on"

    def test_a_failure_after_the_identity_leaves_a_claim_the_rollback_believes(
        self, tree, capsys, the_kernel_sees_every_process
    ):
        """The account is on the host, so the record has to say it is ours.

        The playbook created the account and the private group and THEN
        failed. The intents are settled against the host: a resource that is
        there keeps its claim, because this apply made it -- and a rollback
        that kept an account this tool created would be a leak.
        """
        ctx = a_host(tree)
        ctx.ansible.fail_at = "the home"
        store = self._store(tree)
        with pytest.raises(AgentAccountError):
            self._apply(ctx, store)

        assert ctx.accounts.passwd(AGENT) is not None, "the account was not created"
        assert ctx.accounts.group(AGENT) is not None, "the private group was not created"

        journal = the_journal(store)
        assert journal.owned.get("user") == "created", journal.owned
        assert journal.owned.get("own-group") == "created", journal.owned

        assert self._rollback(ctx, store) is True
        assert ctx.accounts.passwd(AGENT) is None, "the half-made account was left behind"
        assert ctx.accounts.group(AGENT) is None, "the half-made group was left behind"

    def test_a_failure_in_the_middle_of_the_acl_phase_leaves_the_record_that_says_what_to_restore(
        self, tree, capsys, the_kernel_sees_every_process
    ):
        """The write-ahead: the record names the targets BEFORE they are written.

        The playbook wrote one ACL and then failed. The host carries the
        entry, and the record says which snapshots have to go back -- so a
        rollback puts the ACLs back instead of leaving the agent's entry on
        the worktree.
        """
        ctx = a_host(tree)
        ctx.ansible.fail_at = "an ACL entry"
        ctx.ansible.fail_after = 1
        store = self._store(tree)
        with pytest.raises(AgentAccountError):
            self._apply(ctx, store)

        touched = the_paths_the_agent_reaches(ctx, ctx.ansible)
        assert touched, "the playbook wrote nothing at all, so nothing was tested"

        journal = the_journal(store)
        assert journal.restore_required, "the write-ahead named no target"
        assert set(journal.restore_required) <= set(journal.targets), journal.restore_required

        assert self._rollback(ctx, store) is True
        assert not the_paths_the_agent_reaches(ctx, ctx.ansible), "the ACLs the failed apply wrote were left behind"
        assert not store.exists(), "the journal was left behind"

    def test_a_failure_after_the_acl_phase_leaves_the_grants_unrecorded_and_the_acls_restorable(
        self, tree, capsys, the_kernel_sees_every_process, monkeypatch
    ):
        """The grants are recorded AFTER they are written, and the rollback does not need them.

        The ACLs are on the host and the record does not name them: the
        journal claims no grant. The write-ahead is what saves the recovery --
        it names the TARGETS, and the snapshot is what the rollback restores.
        """
        ctx = a_host(tree)
        store = self._store(tree)
        provisioner = build_provisioner(ctx, store)

        def failing_record():
            raise AgentAccountError("the grant record failed")

        monkeypatch.setattr(provisioner, "_record_grants", failing_record)
        with pytest.raises(AgentAccountError):
            provisioner.apply()

        assert ctx.ansible.granted, "the ACL phase wrote nothing"
        journal = the_journal(store)
        assert journal.grants == [], "the journal claims grants it never recorded"
        assert journal.restore_required, "the write-ahead named no target"

        assert self._rollback(ctx, store) is True
        assert not the_paths_the_agent_reaches(ctx, ctx.ansible), "the ACLs were left behind"

    def test_a_failure_in_the_final_audit_leaves_a_provisioned_host_the_rollback_undoes(
        self, tree, capsys, the_kernel_sees_every_process
    ):
        """The last question, and the whole host is already provisioned.

        The audit finds a sudo rule the agent must not hold. The host is
        fully provisioned at that point, and a rollback undoes all of it: the
        account, the rule, the pool and the ACLs.
        """
        ctx = a_host(tree)
        answers = ["", "User agent may run the following commands:" + chr(10) + "    (ALL) NOPASSWD: ALL" + chr(10)]
        real = ctx.runner.capture

        def capture(*argv, **kwargs):
            if argv and argv[0] == "sudo":
                return Result(0, answers.pop(0) if answers else "", "")
            return real(*argv, **kwargs)

        ctx.runner.capture = capture
        store = self._store(tree)
        with pytest.raises(AgentAccountError) as caught:
            self._apply(ctx, store)
        assert "holds a sudo rule" in str(caught.value), str(caught.value)

        assert ctx.accounts.passwd(AGENT) is not None, "the account was not created"
        assert ctx.cfg.sudoers_path.exists(), "the rule was not installed"
        assert the_paths_the_agent_reaches(ctx, ctx.ansible), "the ACLs were not written"

        journal = the_journal(store)
        assert journal.grants, "the grants were not recorded"

        assert self._rollback(ctx, store) is True
        assert ctx.accounts.passwd(AGENT) is None, "the account was left behind"
        assert not ctx.cfg.sudoers_path.exists(), "the rule was left behind"
        assert not the_paths_the_agent_reaches(ctx, ctx.ansible), "the ACLs were left behind"

    def test_a_second_rollback_is_safe_and_a_second_apply_converges(
        self, tree, capsys, the_kernel_sees_every_process
    ):
        """The recovery may be repeated, and the apply after it converges.

        A rollback that ran twice must not undo the second one twice, and a
        second apply must leave a host that is provisioned -- and a journal
        that says so.
        """
        ctx = a_host(tree)
        ctx.ansible.fail_at = "an ACL entry"
        ctx.ansible.fail_after = 1
        store = self._store(tree)
        with pytest.raises(AgentAccountError):
            self._apply(ctx, store)

        assert self._rollback(ctx, store) is True
        assert not the_paths_the_agent_reaches(ctx, ctx.ansible), "the ACLs were left behind"

        # THE SECOND ROLLBACK: nothing is left to roll back, and it says so
        # instead of failing.
        assert self._rollback(ctx, store) is True
        assert not the_paths_the_agent_reaches(ctx, ctx.ansible), "the second rollback changed the host"

        # THE SECOND APPLY: the host is provisioned again, and the record says
        # so.
        again = a_host(tree)
        self._apply(again, store)
        journal = the_journal(store)
        assert journal.owned.get("user") == "created", journal.owned
        assert journal.grants, "the grants were not recorded"
        assert again.accounts.passwd(AGENT) is not None, "the account was not created"

    def test_an_operators_own_change_survives_a_rollback_of_an_apply_that_wrote_no_acl(
        self, tree, capsys, the_kernel_sees_every_process
    ):
        """The write-ahead protects the operator's change, not only the tool's.

        The apply failed before the ACL phase, so it changed no ACL. The
        operator changed one afterwards -- on a path this tool snapshots, but
        never writes. A rollback that restored every snapshot would put the
        operator's change back the way it was before it was made: the change
        is the operator's, and it is not the tool's to undo.
        """
        ctx = a_host(tree)
        ctx.ansible.fail_before = 0
        store = self._store(tree)
        with pytest.raises(AgentAccountError):
            self._apply(ctx, store)

        changed = ctx.runner.capture("setfacl", "--modify", "u:60001:rwx", str(tree.shared))
        assert changed.rc == 0, changed.err
        before = the_acl_state(ctx, the_watched_paths(tree))

        assert self._rollback(ctx, store) is True
        assert the_acl_state(ctx, the_watched_paths(tree)) == before, "the rollback undid the operator's own change"

    def test_the_write_ahead_is_one_write_and_a_failure_in_it_never_starts_the_acl_phase(
        self, tree, capsys, the_kernel_sees_every_process, monkeypatch
    ):
        """The write-ahead is ONE write, and a write that fails stops the phase.

        The marks are written before the ACL phase, in one update of the
        journal. A journal that named HALF the targets would say "the ACL
        phase may have changed these" when the phase never ran, and a
        rollback would put back snapshots of a phase that did not happen.

        So the failure is injected into the write itself: the ACL phase must
        not start, the file on the disk must still be a journal, and a
        rollback must have nothing to restore.
        """
        ctx = a_host(tree)
        store = self._store(tree)
        before = the_acl_state(ctx, the_watched_paths(tree))
        real_save = store.save

        def failing_save(state):
            if state.restore_required:
                raise AgentAccountError("the write-ahead could not be written")
            real_save(state)

        monkeypatch.setattr(store, "save", failing_save)
        with pytest.raises(AgentAccountError):
            self._apply(ctx, store)

        acl_phases = [call for call in ctx.ansible.calls if call["variables"].get("agent_acl_grants")]
        assert not acl_phases, "the ACL phase ran although the write-ahead could not be written"

        # The FILE on the disk: it is still a journal, and it names no target.
        journal = the_journal(store)
        assert journal.restore_required == [], journal.restore_required
        assert journal.targets, "the journal on the disk is not the journal of this apply"

        # The rollback: there is nothing to restore, and it says so.
        assert self._rollback(ctx, store) is True
        assert the_acl_state(ctx, the_watched_paths(tree)) == before, "the rollback rewrote an ACL it had no claim on"

    def test_the_change_the_operator_made_inside_a_marked_target_is_lost_by_the_rollback(
        self, tree, capsys, the_kernel_sees_every_process
    ):
        """The chosen semantics: a MARKED target goes back to the snapshot.

        The snapshot is the state BEFORE THE FIRST APPLY, and the marks are
        sticky, so a rollback of a marked target puts back that state -- and
        an operator change inside that target is gone with it. The contract
        says so plainly instead of pretending the change is kept: keeping it
        would need a second snapshot of the state this tool wrote, and a
        comparison of the two -- a different architecture.
        """
        ctx = a_host(tree)
        ctx.ansible.fail_at = "an ACL entry"
        ctx.ansible.fail_after = 1
        store = self._store(tree)
        with pytest.raises(AgentAccountError):
            self._apply(ctx, store)

        marked = set(the_journal(store).restore_required)
        assert marked, "the write-ahead named no target, so there is nothing to prove"
        target = next(path for path in the_watched_paths(tree) if str(path) in marked)

        changed = ctx.runner.capture("setfacl", "--modify", "u:60001:rwx", str(target))
        assert changed.rc == 0, changed.err
        before = {(entry.tag, entry.qualifier) for entry in the_acl_entries(ctx, target)}
        assert ("user", "60001") in before, "the operator change is not on the host, so there is nothing to lose"

        assert self._rollback(ctx, store) is True

        entries = {(entry.tag, entry.qualifier) for entry in the_acl_entries(ctx, target)}
        assert ("user", "60001") not in entries, (
            "the operator change inside a marked target survived the rollback: a marked "
            "target goes back to the snapshot, and the snapshot is the state before "
            "the first apply"
        )

    def test_the_change_the_operator_made_outside_the_marked_targets_survives_the_rollback(
        self, tree, capsys, the_kernel_sees_every_process
    ):
        """The write-ahead protects the targets this apply never wrote.

        The ACL phase failed after it had written some of the grants, so the
        journal marks the targets it may have touched. A target it did NOT
        touch is not marked, and the operator change on it survives the
        rollback: it is the operator own, and this tool never wrote it.
        """
        ctx = a_host(tree)
        ctx.ansible.fail_at = "an ACL entry"
        ctx.ansible.fail_after = 1
        store = self._store(tree)
        with pytest.raises(AgentAccountError):
            self._apply(ctx, store)

        marked = set(the_journal(store).restore_required)
        assert marked, "the write-ahead named no target, so there is nothing to prove"
        unmarked = [path for path in the_watched_paths(tree) if str(path) not in marked]
        assert unmarked, "every watched target was marked, so there is no unmarked one to prove anything with"
        target = unmarked[0]

        changed = ctx.runner.capture("setfacl", "--modify", "u:60001:rwx", str(target))
        assert changed.rc == 0, changed.err
        before = {(entry.tag, entry.qualifier) for entry in the_acl_entries(ctx, target)}
        assert ("user", "60001") in before, "the operator change is not on the host, so there is nothing to keep"

        assert self._rollback(ctx, store) is True

        entries = {(entry.tag, entry.qualifier) for entry in the_acl_entries(ctx, target)}
        assert ("user", "60001") in entries, "the rollback undid a change on a target this apply never wrote"

    def test_the_snapshot_of_a_target_is_not_overwritten_by_a_second_apply(
        self, tree, capsys, the_kernel_sees_every_process
    ):
        """The snapshot is the state BEFORE the FIRST apply, and it stays that.

        A second apply would otherwise record the state the first apply
        wrote, and the rollback would put that back -- restoring the very
        ACLs it was supposed to undo.
        """
        ctx = a_host(tree)
        ctx.ansible.fail_before = 0
        store = self._store(tree)
        with pytest.raises(AgentAccountError):
            self._apply(ctx, store)

        key = str(tree.shared)
        first = the_journal(store).targets[key].dump
        assert first is not None, "the target was not snapshotted"

        ctx.ansible.fail_before = None
        self._apply(ctx, store)

        journal = the_journal(store)
        assert journal.targets[key].dump == first, "the second apply overwrote the snapshot"
        assert store.read_dump(first) == store.read_dump(journal.targets[key].dump)
