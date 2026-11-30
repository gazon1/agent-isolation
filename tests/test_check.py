"""What `check` may certify, and what it must refuse to certify."""

import shutil
import subprocess
from pathlib import Path

import pytest

from agent_isolation.accounts import GroupEntry, PasswdEntry, agent_uid
from agent_isolation.acl import owner_group_of
from agent_isolation.check import Report
from agent_isolation.errors import AgentAccountError
from agent_isolation.git import Git, validate_roots
from agent_isolation.runner import Result, Runner
from support.builders import AGENT, DEV, SEAM, build_checker, declared_grants, module_source
from support.fakes import FakeRunner


class TestCheck:
    def _checker(self, ctx):
        return build_checker(ctx)

    def test_a_failed_sudo_probe_does_not_certify_absence_without_the_rules(self, tree, quiet):
        """P1 in `check`: `sudo -n true` answers "can it run THIS", not "does it hold
        ANY rule". Against a command-scoped grant the probe fails while the agent can
        still become root, so a failed probe without an inspected policy is UNVERIFIED
        — never a PASS.
        """
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.transition_ok = True
        # The rules could not be read, and the probe says "cannot sudo".
        ctx.runner.responses = ((('sudo',), Result(1, '', 'sudo: a password is required')),)
        checker.sudo_rules_verified = False
        _, out, _ = quiet(checker._behaviour_probes)
        assert 'UNVERIFIED' in out, out
        assert 'cannot run sudo' not in out, 'a failed probe certified the boundary without the policy'

    def test_a_failed_sudo_probe_is_a_pass_when_the_rules_were_read(self, tree, quiet):
        """With the policy inspected and empty, the probe corroborates it."""
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.transition_ok = True
        ctx.runner.responses = ((('sudo',), Result(1, '', 'sudo: a password is required')),)
        checker.sudo_rules_verified = True
        _, out, _ = quiet(checker._behaviour_probes)
        assert 'cannot run sudo' in out, out

    @pytest.mark.parametrize(
        'out', ('', 'unexpected', 'User agent may run the following commands:')
    )
    def test_a_malformed_successful_listing_is_unverified_not_a_pass(self, tree, quiet, out):
        """Final-review finding in `check`: `rc=0` with unparseable text reported PASS.

        An empty or unrecognised successful listing is a boundary this run did not
        examine, which is exit 3 — never the certification of a clean account.
        """
        ctx = tree.context()
        ctx.runner.responses = ((('sudo', '--non-interactive', '--list'),
                                 Result(0, out, '')),)
        checker = self._checker(ctx)
        _, stdout, _ = quiet(checker._sudo_rules)
        assert 'UNVERIFIED' in stdout, stdout
        assert 'holds no sudo rule' not in stdout, stdout
        assert not (checker.sudo_rules_verified)

    def test_a_recognised_no_rules_listing_is_a_pass(self, tree, quiet):
        ctx = tree.context()
        ctx.runner.responses = ((('sudo', '--non-interactive', '--list'),
                                 Result(0, 'User agent is not allowed to run sudo on host.\n', '')),)
        checker = self._checker(ctx)
        _, stdout, _ = quiet(checker._sudo_rules)
        assert 'holds no sudo rule' in stdout, stdout
        assert checker.sudo_rules_verified

    def test_the_rules_being_unreadable_marks_the_verdict_unverified(self, tree, quiet):
        """`_sudo_rules` is what sets the flag the probe relies on."""
        ctx = tree.context()
        ctx.runner.responses = ((('sudo', '--non-interactive', '--list'),
                                 Result(1, '', 'a password is required')),)
        checker = self._checker(ctx)
        _, out, _ = quiet(checker._sudo_rules)
        assert 'UNVERIFIED' in out, out
        assert not (checker.sudo_rules_verified)

    def test_an_unprovisioned_host_fails(self, tree, quiet):
        ctx = tree.context(agent_exists=False)
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._account)
        assert 'FAIL' in out, out
        assert 'no agent account' in out, out

    def test_a_distinct_unprivileged_uid_passes(self, tree, quiet):
        ctx = tree.context()
        compiler = self._checker(ctx)
        compiler.report = Report()
        _, out, _ = quiet(compiler._account)
        assert 'PASS agent is a distinct unprivileged uid' in out, out

    def test_a_privileged_group_is_a_failure(self, tree, quiet):
        ctx = tree.context(agent_groups=('docker',))
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._privileged_groups)
        assert 'FAIL agent is in docker' in out, out

    def test_a_default_read_grant_on_the_home_is_reported(self, tree, quiet):
        """`default:user:agent:r--` grants read on every file created there later,
        so checking only the access entry would miss it entirely."""
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\ndefault:user:agent:r--\n')),)
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'lets agent read files created in it' in out, out

    def test_a_default_other_read_grant_on_the_home_is_reported(self, tree, quiet):
        """Review finding: the named-entry scan passed `default:other::r--`.

        Measured consequence, and why it is not academic: the default entry OVERRIDES
        the creator's umask.

            setfacl -d -m o::r .   ; (umask 077; touch f)  ->  f is 644
                                       (umask 077; touch g)  ->  g is 600 elsewhere

        Every file created under the home is then file-readable, and the traverse
        grant makes it reachable by `agent`.
        """
        ctx = tree.context()
        ctx.runner.responses = (
            (('getfacl',), Result(0, 'user::rwx\nuser:agent:--x\ngroup::---\nother::---\ndefault:other::r--\n')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'lets agent read files created in it' in out, out
        assert 'default:other::r--' in out, out

    def test_an_owning_group_read_grant_reaches_the_agent_only_as_a_member(self, tree, quiet):
        """`group::r--` is the OWNING group: it is a read grant exactly when `agent`
        is in that group, and silence otherwise."""
        text = 'user::rwx\nuser:agent:--x\ngroup::r--\nother::---\n'
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, text)),)
        # The group that actually owns the fixture home decides the answer: it is
        # whatever `stat` says, so the test asks instead of assuming.
        owning = owner_group_of(tree.home)
        assert owning is not None
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'carries no read grant' in out, 'the agent is not in the owning group'

        # Same ACL, but now the owning group IS one the agent belongs to.
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, text)),)
        ctx.accounts.groups[owning] = GroupEntry(owning, tree.home.stat().st_gid, ('devel', 'agent'))
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'lets agent read files created in it' in out, 'now the owning group reaches it'

    def test_the_world_bits_are_read_even_though_an_acl_mask_is_set(self, tree, quiet):
        """A mask caps NAMED entries only; `other` is never masked (measured:
        `o::r--` with umask 077 yields 0600 while `mask::r--` alone leaves 0644)."""
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\nuser:agent:--x\nmask::r--\nother::r--\n')),)
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'lets agent read files created in it' in out, out

    def test_the_traverse_grant_alone_is_not_a_read_grant(self, tree, quiet):
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, 'user::rwx\nuser:agent:--x\n')),)
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'carries no read grant' in out, out

    def test_a_mask_that_limits_the_entry_is_reported(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('getfacl',), Result(0, 'group:agent-dev:rwx\t#effective:r-x\ndefault:group:agent-dev:rwx\n')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'the ACL mask limits it to' in out, out

    def test_an_unverifiable_sudo_answer_is_UNVERIFIED_not_a_pass(self, tree, quiet):
        """`check` without root cannot read another user's rules.

        It used to report NOTE, and `run()` returned 0 on it — so an unprivileged
        `check` on a host where `agent` had acquired `ALL=(ALL) NOPASSWD: ALL`
        printed "every invariant holds" and exited 0. Automation reads that as a
        verified boundary, which is the opposite of what was established.
        """
        ctx = tree.context()
        ctx.runner.responses = ((('sudo',), Result(1, '', 'a password is required')),)
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._sudo_rules)
        assert 'UNVERIFIED' in out, out
        assert 'PASS' not in out, out
        assert 'FAIL' not in out, 'unverifiable is not the same as broken'
        assert len(checker.report.unverified_checks) == 1

    def test_the_verdict_is_3_when_sudo_is_the_only_unverifiable_check(self, tree, quiet):
        """The acceptance criterion, end to end through `Checker.run()`.

        Every other invariant is made to pass, and the sudo listing is the one
        answer that cannot be obtained. That must not be an unconditional success.
        """
        ctx = self._provisioned_context(tree, roots=(tree.wt,))
        # Everything readable; the sudo listing is the single unreadable answer.
        # Appended, not assigned: the ACL answers are installed by the fixture.
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), Result(1, '', 'a password is required')),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        # The probe half needs a working transition; the run has to reach the summary,
        # which is where the wrong exit code was produced.
        self._stub_agent_probes(checker)
        rc, out = self._run_full(checker, quiet)
        assert rc == 3, out
        assert 'every invariant holds' not in out, out
        assert 'could NOT be verified' in out, out
        assert 'not certified' in out, out
        assert 're-run as root' in out, out

    def test_the_verdict_is_0_when_sudo_was_verifiable(self, tree, quiet):
        """The other half: a host whose rules COULD be read still certifies cleanly,
        so 3 is not simply "always" for an unprivileged run."""
        ctx = self._provisioned_context(tree, roots=(tree.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'),
             Result(0, 'User agent is not allowed to run sudo on host.\n', '')),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        self._stub_agent_probes(checker)
        rc, out = self._run_full(checker, quiet)
        assert rc == 0, out
        assert 'every invariant holds' in out, out

    def test_a_failure_outranks_an_unverified_boundary(self, tree, quiet):
        """1 beats 3: when something is known broken, the broken thing is the answer."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'), Result(1, '', 'a password is required')),
        )
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.agent_can = lambda path, bits: True
        checker.report = Report()
        checker.report.unverified('a boundary')
        checker.report.fail('an invariant')
        rc, out = self._run_verdict(checker, quiet, preloaded=True)
        assert rc == 1, out
        assert 'DO NOT hold' in out, out

    def test_the_summary_counts_what_it_actually_examined(self, tree, quiet):
        """The summary has to distinguish verified from unverified, not total them."""
        checker = self._checker(tree.context())
        checker.report = Report()
        checker.report.ok('one')
        checker.report.ok('two')
        checker.report.unverified('three')
        rc, out = self._run_verdict(checker, quiet, preloaded=True)
        assert rc == 3, out
        assert '2 passed' in out, 'the PASS count is reported separately'
        assert '1 check(s) could NOT be verified' in out, out

    def _provisioned_context(self,tree,  **kwargs):
        """A context whose host answers `check` the way a provisioned one does.

        The ACL half asks REAL `getfacl` questions, so a host that was never
        `apply`-ed fails them for reasons unrelated to the verdict under test.
        `RecordingAnsible` writes no ACLs, so the answers are supplied — and they
        depend on the PATH, because one answer cannot both be the traverse-only
        grant on `$HOME`, the read grant on a toolchain directory, and the absence
        of any grant on `.git/config`. Those three are what `check` asserts.
        """
        ctx = tree.context(**kwargs)
        base = ctx.runner._exec
        home = str(tree.home)

        def body_for(path: str) -> str:
            if path.endswith(('/config', '/hooks')):
                # Denied outright: no entry for the seam at all.
                return 'user::rw-\ngroup::r--\nmask::r--\nother::r--\n'
            if path == home:
                # The home is TRAVERSE only, never a read. A read here is the
                # boundary failure the `home_read_grant` predicate exists to catch.
                return (
                    f'user::rwx\nuser:{AGENT}:--x\ngroup::---\nmask::--x\nother::---\n'
                )
            if path in (str(tree.home / 'Android/Sdk'),
                        str(tree.home / '.local/share/mise'),
                        str(tree.home / '.local/bin')):
                return (
                    f'user::rwx\nuser:{AGENT}:r-x\ndefault:user:{AGENT}:r-x\n'
                    'group::r-x\nmask::r-x\nother::---\n'
                )
            # Everything else in the tree: the recursive worktree/store grant.
            return (
                f'user::rwx\nuser:{AGENT}:--x\n'
                f'group:{SEAM}:rwx\ndefault:group:{SEAM}:rwx\n'
                'group::r-x\nmask::rwx\nother::---\n'
            )

        def exec_(argv, input_text, capture):
            if argv and argv[0] == 'getfacl':
                return Result(0, body_for(str(argv[-1])), '')
            return base(argv, input_text, capture)

        ctx.runner._exec = exec_
        return ctx

    def _stub_agent_probes(self, checker):
        """Only the TRANSITION works; every negative probe says "no access".

        Without this the run picks up the test host's own docker socket and
        /dev/kvm and reports real FAILs, which would make the exit code 1 for
        reasons that have nothing to do with the unverified sudo listing.
        """
        def as_agent(*argv):
            if tuple(argv) == ('id', '-u'):
                return Result(0, f'{agent_uid(checker.cfg, checker.accounts)}\n', '')
            return Result(1, '', '')
        checker._as_agent = as_agent
        checker.agent_can = lambda path, bits: True

    def _run_full(self, checker, quiet):
        """The whole `check`, so the case exercises the real summary and exit code."""
        rc, out, err = quiet(checker.run)
        return rc, out + err

    def _run_verdict(self, checker, quiet, *, preloaded: bool = False):
        """Run only the verdict, so the case is about the exit code and nothing else."""
        rc, out, err = quiet(checker._verdict)
        return rc, out + err

    def test_the_developer_missing_from_the_seam_is_a_FAILURE_not_a_note(self, tree, quiet):
        """The agent alone in the group is a half-formed seam, not a transition.

        `groups_of` reads NSS, so this is a fact about the host rather than a
        stale login session. The old NOTE said otherwise and `_verdict` ignored
        NOTE, so `check` printed "every invariant holds" and exited 0 for a host
        where the collaboration group held nobody to collaborate with.
        """
        ctx = tree.context(seam_members=(AGENT,))  # the developer is NOT in it
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._seam)
        assert 'FAIL' in out, out
        assert DEV in out, out
        assert 'collaboration seam' in out, out
        assert 'NOTE' not in out, 'a missing seam is not a note'

    def test_check_cannot_exit_0_when_the_developer_is_missing_from_the_seam(self, tree, quiet):
        """The acceptance criterion, through the real `run()` and its summary."""
        ctx = self._provisioned_context(tree, seam_members=(AGENT,), roots=(tree.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'),
             Result(0, 'User agent is not allowed to run sudo on host.\n', '')),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        self._stub_agent_probes(checker)
        rc, out = self._run_full(checker, quiet)
        assert rc == 1, out
        assert 'every invariant holds' not in out, out
        assert 'does not hold ' + DEV in out, out

    def test_a_complete_seam_still_passes(self, tree, quiet):
        """The other half: the failure is specific, not "always"."""
        ctx = self._provisioned_context(tree, roots=(tree.wt,))
        ctx.runner.responses = (
            (('sudo', '--non-interactive', '--list'),
             Result(0, 'User agent is not allowed to run sudo on host.\n', '')),
        ) + tuple(ctx.runner.responses)
        checker = self._checker(ctx)
        self._stub_agent_probes(checker)
        rc, out = self._run_full(checker, quiet)
        assert rc == 0, out
        assert f'both identities are in {SEAM}' in out, out

    def test_a_sudo_rule_for_the_agent_is_a_failure(self, tree, quiet):
        ctx = tree.context()
        ctx.runner.responses = (
            (('sudo',), Result(0, 'User agent may run the following commands:\n    (ALL) NOPASSWD: ALL\n', '')),
        )
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._sudo_rules)
        assert 'FAIL' in out, out

    def test_no_transition_means_the_negatives_are_not_certified(self, tree, quiet):
        """An agent that can run nothing also cannot run `sudo`; reporting that as a
        PASS would certify a wall as a door."""
        ctx = tree.context()
        checker = self._checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._behaviour_probes)
        assert 'NOTE' in out, out
        assert 'unverified' in out, out

    def test_the_probes_ask_for_execute_as_well_as_read(self, tree, quiet):
        """`test -r` alone passes on a directory that cannot be entered at all."""
        ctx = tree.context(roots=(tree.wt,))
        ctx.runner.responses = ((('sudo',), Result(0, '', '')),)
        checker = self._checker(ctx)
        asked = []
        checker.agent_can = lambda path, bits: (asked.append(bits), True)[1]
        checker.transition_ok = True
        checker.report = Report()
        quiet(checker._behaviour_probes)
        assert 'rx' in asked, 'the toolchain is read and traversed'
        assert 'wx' in asked, 'a worktree is written and traversed'

    def test_a_secret_directory_is_probed_for_listing_and_traversal_separately(self, tree, quiet):
        """A mode-0711 `.ssh` answers `test -r` with 0 while a 0644 key inside is
        readable; listing and traversal are different questions."""
        ctx = tree.context()
        secret = tree.home / '.ssh'
        secret.mkdir()
        (secret / 'id_rsa').write_text('secret', encoding='utf-8')
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.report = Report()
        checker.agent_can = lambda path, bits: False
        _, out, _ = quiet(checker._behaviour_probes)
        assert 'cannot list' in out, out
        assert 'cannot traverse' in out, out

    def test_the_0711_directory_with_a_readable_key_inside_fails(self, tree, quiet):
        """Review finding: the probe tested LISTING, not access to the files.

        Reproduced against the real kernel, not a stub: `.ssh` at 0711 and `id_rsa`
        at 0644. `other` gets traverse on the directory and read on the file, so the
        agent can open the key by name while it cannot list the directory. A probe
        that only asked `test -r` on the directory reported PASS here.
        """
        import shutil as sh

        if sh.which('sudo') is None:
            pytest.skip('no sudo to reach another uid')
        secret = tree.home / '.ssh'
        secret.mkdir()
        key = secret / 'id_rsa'
        key.write_text('secret', encoding='utf-8')
        secret.chmod(0o711)
        key.chmod(0o644)

        ctx = tree.context()
        checker = self._checker(ctx)
        checker.transition_ok = True
        checker.report = Report()
        # Answer the two questions the way the MODE actually makes them answer for a
        # stranger: `other` has r on the file and x (no r) on the directory.
        mode = secret.stat().st_mode & 0o777
        key_mode = key.stat().st_mode & 0o777
        assert mode == 0o711, 'traverse without listing'
        assert key_mode & 0o004, 'the key is world-readable'

        checker.agent_can = lambda path, bits: (path == secret and bits == 'r' and False) or (
            path == secret and bits == 'x' and True
        ) or (path == key and bits == 'r' and True) or False
        _, out, _ = quiet(checker._behaviour_probes)
        assert 'CAN traverse' in out, 'traversal is the finding'
        assert f'CAN read {key}' in out, 'and the key inside is what it reaches'
        # And the listing answer is separate and stays a PASS: the directory's
        # `other` bits are --x, so `test -r` on it is false. A probe that stopped
        # there reported exactly that PASS while the key was readable.
        assert f'cannot list {secret}' in out, out


class TestLinkedWorktreeCheck:
    """`check` must verify the same `.git` pointer invariants `apply` enforces.

    A linked worktree's `.git` is a small FILE inside the authorized root, so the
    root's recursive rwX grant covers it. Whoever writes that file chooses where
    git will look for `config` and `hooks` — which are programs git runs as the
    DEVELOPER. `apply` refuses a pointer it does not trust and denies ACL entries
    on it; a `check` that never looked would certify that escalation as clean.

    The fixtures are real linked worktrees (`git worktree add`), because the
    pointer's shape is what the invariant is about: `gitdir:` naming
    `<common>/worktrees/<name>`, and git reporting that same common dir.
    """

    def _linked(self,tree,  name='linked'):
        """A real linked worktree: `root/.git` is a file naming the admin dir."""
        main = tree.tmp / f'repo-{name}'
        subprocess.run(['git', 'init', '-q', str(main)], check=True, capture_output=True)
        for key, value in (('user.email', 'a@b'), ('user.name', 'a')):
            subprocess.run(['git', '-C', str(main), 'config', key, value], check=True)
        (main / 'f').write_text('x', encoding='utf-8')
        subprocess.run(['git', '-C', str(main), 'add', 'f'], check=True, capture_output=True)
        subprocess.run(['git', '-C', str(main), 'commit', '-qm', 'one'], check=True, capture_output=True)
        root = tree.tmp / name
        subprocess.run(['git', '-C', str(main), 'worktree', 'add', '-q', str(root), '-b', f'wt-{name}'],
                       check=True, capture_output=True)
        return root, main / '.git'

    def _context(self,tree,  root):
        ctx = tree.context(roots=(root,))
        # `git` must answer for real — the pointer's shape is what is under test —
        # while `getfacl` stays a recorded response like everywhere else in this
        # suite. A real `Runner` would silently ignore `responses`.
        runner = FakeRunner()

        def exec_with_real_git(argv, input_text, capture):
            if argv and argv[0] == 'git':
                return Runner._exec(runner, argv, input_text, capture)
            return FakeRunner._exec(runner, argv, input_text, capture)

        runner._exec = exec_with_real_git
        ctx.runner = runner
        ctx.git = Git(runner, accounts=ctx.accounts, agent_user=AGENT)
        return ctx

    def test_a_clean_linked_worktree_is_accepted(self, tree):
        """The baseline: a real `git worktree add` output must not be refused."""
        root, common = self._linked(tree)
        ctx = self._context(tree, root)
        assert common == (Git(ctx.runner, accounts=ctx.accounts,
                                       agent_user=AGENT).common_dir(root))

    def test_check_fails_a_pointer_owned_by_the_agent(self, tree, quiet):
        """Ownership is the test, and it is the real check's own comparison: the
        file's owner equals the configured agent's uid."""
        root, _ = self._linked(tree)
        ctx = self._context(tree, root)
        pointer = root / '.git'
        owner = pointer.stat().st_uid
        ctx.accounts.users[AGENT] = PasswdEntry(AGENT, owner, 2001, str(tree.agent_home), '/bin/bash')
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'FAIL' in out, out
        assert 'owned by agent' in out, out

    def test_check_fails_a_group_writable_pointer(self, tree, quiet):
        root, _ = self._linked(tree)
        ctx = self._context(tree, root)
        pointer = root / '.git'
        pointer.chmod(0o664)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'FAIL' in out, out
        assert 'group/world writable' in out, out

    def test_check_fails_when_the_pointer_carries_a_write_grant(self, tree, quiet):
        """The recursive root grant covers `.git`; `apply` denies it, `check` must
        see the denial. A group entry with `w` is the redirected-repo path."""
        root, _ = self._linked(tree)
        ctx = self._context(tree, root)
        pointer = root / '.git'
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(pointer)), Result(
                0, f'# file: {pointer}\n# owner: devel\ngroup::rwx\ngroup:agent-dev:rwx\nother::---\n')),
        )
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'FAIL' in out, out
        assert 'can WRITE it' in out, out

    def test_check_passes_a_pointer_with_no_write_grant(self, tree, quiet):
        root, _ = self._linked(tree)
        ctx = self._context(tree, root)
        pointer = root / '.git'
        ctx.runner.responses = (
            (('getfacl', '--absolute-names', str(pointer)), Result(
                0, f'# file: {pointer}\n# owner: devel\ngroup::r--\nmask::r--\nother::r--\n')),
        )
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'no write grant' in out, out
        assert 'not group/world writable' in out, out

    def test_a_redirected_pointer_is_refused_by_both_apply_and_check(self, tree, quiet):
        """The regression this exists for: the pointer is modified to name a
        repository the operator did not authorize. `apply` must refuse (it would
        grant ACLs on the redirected store), and `check` must not grant it."""
        root, _ = self._linked(tree)
        hostile = tree.tmp / 'hostile-store'
        (hostile / 'worktrees' / 'linked').mkdir(parents=True)
        (root / '.git').write_text(f'gitdir: {hostile}/worktrees/linked\n', encoding='utf-8')

        ctx = self._context(tree, root)
        with pytest.raises(AgentAccountError):
            validate_roots(ctx.cfg, ctx.git)

        ctx = self._context(tree, root)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'FAIL' in out, 'check certified a redirected git store'
        for grant in ('objects', 'refs'):
            assert f'PASS {tree.tmp}/hostile-store/{grant}' not in out, 'no ACL is reported as granted on the redirected store'

    def test_a_pointer_naming_a_foreign_admin_dir_is_refused(self, tree):
        """A gitdir that resolves but is outside `<common>/worktrees` — the shape a
        redirect takes when the target still looks like a worktree admin dir."""
        root, _common = self._linked(tree)
        other = tree.tmp / 'other-store' / 'worktrees' / 'linked'
        other.mkdir(parents=True)
        # Make git accept it as this worktree's admin dir, then point elsewhere.
        (root / '.git').write_text(f'gitdir: {other}\n', encoding='utf-8')
        with pytest.raises(AgentAccountError):
            self._context(tree, root).git.common_dir(root)

    def test_a_symlinked_dot_git_is_refused(self, tree):
        """A symlink `.git` is the substitution: the path `apply` checked is not the
        directory git will read."""
        root, common = self._linked(tree)
        (root / '.git').unlink()
        (root / '.git').symlink_to(common)
        with pytest.raises(AgentAccountError) as caught:
            self._context(tree, root).git.common_dir(root)
        assert 'symlink' in str(caught.value), str(caught.value)


class TestToolchainDefault:
    """Finding: `check` verified the toolchain's ACCESS entry and not its DEFAULT one.

    The consequence is a host that looks healthy while it stops working as it
    evolves: the binaries mise installed yesterday stay reachable through the access
    entry, and the next version it installs lands unreachable because nothing
    inherits the grant. `apply` writes both entries, so a check that inspects one
    certifies about half of what it provisioned.
    """

    def _acl(self, *, default: bool) -> str:
        text = 'user::rwx\nuser:agent:r-x\ngroup::r-x\nmask::r-x\nother::r-x\n'
        if default:
            text += 'default:user:agent:r-x\ndefault:group::r-x\ndefault:other::r-x\n'
        return text

    def test_a_missing_toolchain_default_entry_fails_the_check(self, tree, quiet):
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, self._acl(default=False))),)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert "no 'default:user:agent:r-x'" in out, out
        assert 'a file read-only tool writes lands unreachable' in out, out

    def test_each_toolchain_directory_is_asked_independently(self, tree, quiet):
        """Removing the default from ONE of them must fail for that one."""
        for missing in ('.local/share/mise', '.local/bin'):
            ctx = tree.context()
            found = {'text': ''}

            def getfacl(argv, input_text, capture, missing=missing, found=found):
                # Answer per path: the one under test has no default entry.
                if any(str(missing) in a for a in argv):
                    found['text'] = self._acl(default=False)
                else:
                    found['text'] = self._acl(default=True)
                return Result(0, found['text'], '')

            ctx.runner._exec = getfacl
            checker = build_checker(ctx)
            checker.report = Report()
            _, out, _ = quiet(checker._acls)
            assert 'FAIL' in out, missing
            assert 'lands unreachable' in out, missing

    def test_both_entries_present_passes(self, tree, quiet):
        ctx = tree.context()
        ctx.runner.responses = ((('getfacl',), Result(0, self._acl(default=True))),)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert "PASS" in out, out
        assert "no 'default:user:agent:r-x'" not in out, out

    def test_every_read_only_directory_is_checked_the_same_way(self):
        """The SDK and the toolchain are ONE list, so they cannot drift apart.

        They were two branches once, and the toolchain checking only its access
        entry was the bug. `read_dirs` is the single answer both verbs use.
        """
        source = module_source('check')
        loops = [line for line in source.splitlines() if 'for directory in cfg.read_dirs' in line]
        assert loops, 'one loop over the read-only directories'
        assert 'check_grant(cfg.sdk_dir' not in source, 'the SDK is not a special case any more'
        assert 'read.as_default()' in source, 'the default entry is asked for too'


class TestSharedGitStore:
    """Finding: a writable shared `.git` hands the agent a path to run code AS the
    developer — `config` picks `core.hooksPath`, `hooks/` holds programs git runs.

    Measured on this host: with `.git/config` at 0444 and `.git/hooks` at 0555,
    commit, branch and checkout all still work, so the denial costs nothing.
    """

    def _grants(self, ctx):
        return declared_grants(ctx)

    def test_the_common_git_dir_itself_is_never_writable(self, tree):
        """THE fix for the lock-file + rename escalation.

        `git config --local` writes `config.lock` in `.git/` and renames it over
        `config`. POSIX rename needs write on the DIRECTORY, so removing the ACL entry
        from `config` protected only the old inode — measured: the file was replaced
        and came back owned by the other uid, with an inherited `rwx` entry, and the
        `core.hooksPath` it named then ran as the developer. `.git/` is `r-x` now.
        """
        ctx = tree.context(roots=(tree.wt,))
        grants = [g for g in self._grants(ctx) if g['path'] == str(tree.common)]
        assert grants, 'the common dir must be declared'
        for grant in grants:
            assert grant['permissions'] == 'r-x', 'write on .git/ means rename-over-config'
            assert not (grant['recursive']), 'a recursive grant would cover config again'

    def test_check_asks_for_what_apply_writes_on_the_common_dir(self):
        """`apply` writes `.git` as `r-x`; `check` asked for `rwx` and failed every
        correctly provisioned host — measured on the first live apply.

        The DEFAULT entry is the second half of the same rule, and it is conditional:
        a plain worktree keeps its index at `.git/index` and needs one, a linked one
        under `worktrees/` does not. Measured live: `apply` exited 0 on a linked
        worktree and `check` then failed "no 'default:group:agent-dev:r-x'".
        """
        source = module_source('check')
        # The check asks for read-only on the common dir...
        assert 'read = AclSpec("group", group, "r-x")' in source, source
        # ...and no longer asks for write there.
        assert 'self.check_grant(common, write, write.as_default(), "git")' not in source, source
        # The default entry is asked for from the SAME predicate `apply` uses.
        assert 'self_contained_index = common == Path(os.path.realpath(root)) / ".git"' in source, source
        # The writable subdirectories are still checked as writable.
        assert 'for writable in ("objects", "refs", "logs", "worktrees")' in source, source

    def test_a_plain_worktree_gets_a_default_entry_on_the_common_dir(self, tree):
        """Its index is `.git/index`, which the developer creates after the grant —
        without a default entry the agent could not write its own index."""
        ctx = tree.context(roots=(tree.wt,))
        grants = [
            g for g in self._grants(ctx)
            if g['path'] == str(tree.common) and not g['recursive']
        ]
        assert any(g['default'] for g in grants), 'a plain worktree needs a default entry for its index'

    def test_a_linked_worktree_gets_no_default_entry_on_the_common_dir(self, tree):
        """Its index is under `worktrees/`, which is granted recursively. A default
        entry here is what made `apply` and `check` disagree."""
        ctx = tree.context(roots=(tree.wt,))
        # A real linked worktree: `.git` is a file naming the admin dir.
        gitfile = tree.wt / '.git'
        shutil.rmtree(gitfile, ignore_errors=True)
        admin = tree.tmp / 'repo' / '.git'
        (admin / 'worktrees' / 'wt').mkdir(parents=True)
        gitfile.write_text(f'gitdir: {admin}/worktrees/wt\n', encoding='utf-8')
        ctx.runner = FakeRunner()

        def exec_with_real_git(argv, input_text, capture):
            if argv and argv[0] == 'git':
                if '--git-common-dir' in argv:
                    return Result(0, f'{admin}\n', '')
                return Result(0, 'true\n', '')
            return FakeRunner._exec(ctx.runner, argv, input_text, capture)

        ctx.runner._exec = exec_with_real_git
        ctx.git = Git(ctx.runner, accounts=ctx.accounts, agent_user=AGENT)
        grants = [
            g for g in declared_grants(ctx)
            if g['path'] == str(admin) and not g['recursive'] and g.get('permissions') == 'r-x'
        ]
        assert len(grants) == 1
        assert not (grants[0]['default']), 'a linked worktree needs no default entry'

    def test_only_the_directories_git_writes_are_granted_recursively(self, tree):
        """objects, refs, logs, worktrees — and nothing else. Measured: with exactly
        these writable, status/diff/add/commit/branch/checkout all still work."""
        ctx = tree.context(roots=(tree.wt,))
        recursive = {
            g['path']
            for g in self._grants(ctx)
            if g['path'].startswith(str(tree.common)) and g['recursive'] and g.get('permissions') == 'rwX'
        }
        expected = {f'{tree.common}/{name}' for name in ('objects', 'refs', 'logs', 'worktrees')
                    if (tree.common / name).is_dir()}
        assert expected == recursive

    def test_config_and_hooks_are_still_denied_outright(self, tree):
        """Belt and braces: a host that already carries them writable is repaired."""
        ctx = tree.context(roots=(tree.wt,))
        for denied in ('config', 'hooks'):
            for default in (False, True):
                found = [
                    g
                    for g in self._grants(ctx)
                    if g['path'] == f'{tree.common}/{denied}' and g['default'] is default
                ]
                assert len(found) == 1, f'{denied} default={default}'
                assert found[0]['state'] == 'absent'

    def test_an_absent_config_or_hooks_is_skipped(self, tree):
        import shutil as sh

        sh.rmtree(tree.common / 'hooks', ignore_errors=True)
        ctx = tree.context(roots=(tree.wt,))
        assert f'{tree.common}/hooks' not in [g['path'] for g in self._grants(ctx)], [g['path'] for g in self._grants(ctx)]

    def test_check_reports_a_writable_config(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        text = 'user::rw-\ngroup:agent-dev:rwx\nmask::rwx\nother::r--\n'
        ctx.runner.responses = ((('getfacl',), Result(0, text)),)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'can WRITE it' in out, out
        assert 'run code as the developer' in out, out

    def test_check_passes_when_config_carries_no_write_grant(self, tree, quiet):
        ctx = tree.context(roots=(tree.wt,))
        text = 'user::rw-\ngroup::r--\nmask::r--\nother::r--\n'
        ctx.runner.responses = ((('getfacl',), Result(0, text)),)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._acls)
        assert 'no write grant' in out, out


class TestTheSharedPool:
    """The verdicts about the pool the developer and the agent share.

    The pool's files are ROOT's, so a test that runs as the developer cannot
    make a compliant pool — the ownership verdict is therefore asserted in the
    container suite (as root), and everything else is asserted here.
    """

    def _pool(self, ctx, slots=4):
        """A pool tree with the declared modes."""
        from agent_isolation import heavy

        pool = heavy.pool_dir(ctx.cfg)
        pool.mkdir(parents=True)
        pool.chmod(heavy.POOL_MODE)
        for name in heavy.slot_names(slots):
            (pool / name).touch()
            (pool / name).chmod(heavy.SLOT_MODE)
        heavy.budget_path(ctx.cfg).write_text(str(slots), encoding='utf-8')
        heavy.budget_path(ctx.cfg).chmod(heavy.BUDGET_MODE)
        return pool

    def test_a_host_without_a_pool_is_a_note_not_a_failure(self, tree, quiet):
        """The launcher falls back to the agent's own private pool and says so,
        so nothing is silently shared and nothing is silently broken."""
        ctx = tree.context()
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._shared_pool)
        assert 'NOTE' in out, out
        assert 'FAIL' not in out, out
        assert 'do NOT share a budget' in out, out

    def test_a_pool_that_is_not_root_owned_is_a_failure(self, tree, quiet):
        """A pool either identity can REPLACE is a pool the budget is not
        written in: a replaced slot file is a second inode, and two inodes are
        two locks."""
        ctx = tree.context()
        self._pool(ctx)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._shared_pool)
        assert 'not by root' in out, out

    def test_a_world_writable_pool_is_a_failure(self, tree, quiet):
        """The one thing this pool may never become."""
        ctx = tree.context()
        pool = self._pool(ctx)
        pool.chmod(0o2777)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._shared_pool)
        assert 'world writable' in out, out

    def test_a_group_writable_pool_directory_is_a_failure(self, tree, quiet):
        """A participant that may write the directory can put a slot file of its
        own into it — and the budget is the number of slot files."""
        ctx = tree.context()
        pool = self._pool(ctx)
        pool.chmod(0o2770)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._shared_pool)
        assert 'is group writable' in out, out

    def test_a_slot_file_neither_identity_may_write_is_a_failure(self, tree, quiet):
        """Both identities open the slot file and take the `flock`."""
        ctx = tree.context()
        pool = self._pool(ctx)
        (pool / 'slot-0').chmod(0o440)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._shared_pool)
        assert 'not group writable' in out, out

    def test_a_budget_file_the_group_may_write_is_a_failure(self, tree, quiet):
        """Both identities READ the budget, so neither may raise the other's
        ceiling."""
        ctx = tree.context()
        pool = self._pool(ctx)
        (pool / 'slots').chmod(0o664)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._shared_pool)
        assert 'is group writable' in out, out

    def test_a_budget_that_disagrees_with_the_slot_files_is_a_failure(self, tree, quiet):
        """`heavy` creates the slot files that are missing, and it cannot create
        them here — so a participant would wait for a slot that never arrives."""
        ctx = tree.context()
        pool = self._pool(ctx, slots=4)
        (pool / 'slot-3').unlink()
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._shared_pool)
        assert 'the slot files must be slot-0' in out, out

    def test_a_budget_that_cannot_be_read_is_a_failure(self, tree, quiet):
        """Two identities that cannot read the budget would disagree about the
        size of the pool."""
        ctx = tree.context()
        pool = self._pool(ctx)
        (pool / 'slots').write_text('lots', encoding='utf-8')
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._shared_pool)
        assert 'usable slot budget' in out, out

    def test_the_kernel_is_asked_whether_the_agent_may_open_a_slot(self, tree, quiet):
        """The modes say so; the kernel decides. A pool that is right on paper
        and closed in the kernel is still a closed pool."""
        ctx = tree.context()
        self._pool(ctx)
        checker = build_checker(ctx)
        checker.report = Report()
        checker.transition_ok = True
        asked = []

        def agent_can(path, bits):
            asked.append((str(path), bits))
            return True

        checker.agent_can = agent_can
        _, out, _ = quiet(checker._shared_pool)
        assert ('slot-0', 'rw') in [(Path(p).name, b) for p, b in asked], asked
        assert 'kernel, not modes' in out, out

    def test_every_slot_is_probed_against_the_kernel(self, tree, quiet):
        """Not just the first one: a slot the modes call group read/write can
        still be unreachable while its neighbours are not."""
        ctx = tree.context()
        self._pool(ctx, slots=3)
        checker = build_checker(ctx)
        checker.report = Report()
        checker.transition_ok = True
        asked = []

        def agent_can(path, bits):
            asked.append(Path(path).name)
            return True

        checker.agent_can = agent_can
        _, out, _ = quiet(checker._shared_pool)
        assert asked == ['slot-0', 'slot-1', 'slot-2'], asked
        assert 'every one of the 3 slot(s)' in out, out

    def test_a_slot_the_kernel_refuses_is_a_failure_named_by_its_path(self, tree, quiet):
        """The kernel is the fact; a slot it will not open is a closed slot."""
        ctx = tree.context()
        pool = self._pool(ctx, slots=2)
        checker = build_checker(ctx)
        checker.report = Report()
        checker.transition_ok = True

        def agent_can(path, bits):
            return Path(path).name != 'slot-1'

        checker.agent_can = agent_can
        _, out, _ = quiet(checker._shared_pool)
        assert 'FAIL' in out, out
        assert str(pool / 'slot-1') in out, out

    def test_a_slot_the_group_may_write_but_not_read_is_a_failure(self, tree, quiet):
        """MEASURED: `heavy` opens a slot file read/write, so a slot the group
        may write but not read is a slot `heavy` cannot open at all."""
        ctx = tree.context()
        pool = self._pool(ctx)
        (pool / 'slot-0').chmod(0o620)
        checker = build_checker(ctx)
        checker.report = Report()
        _, out, _ = quiet(checker._shared_pool)
        assert 'not group readable' in out, out
