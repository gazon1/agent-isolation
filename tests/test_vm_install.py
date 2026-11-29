#!/usr/bin/env python3
"""End-to-end `install.sh` on a real, booted VM — the test that replaces by hand.

`InstallScriptIntegrationTest` covers the shell logic inside a user namespace with
`stat`, `chown`, `chmod`, `runuser` and `su` replaced by shims. That is the right
unit test, and it has already caught real bugs, but by construction it cannot answer
the questions an operator actually asks before `sudo ./install.sh`:

* does the wheel build and install with the LOCK, over a real network?
* does `chown -R root:root` really leave a root-owned tree?
* does `runuser -u <builder>` really drop privileges, so no build hook runs as root?
* does `ansible-galaxy` write `ansible.posix` where `resolve_ansible` looks?
* does the installed console script work, and does the installed code re-execute
  itself through `sudo` — the whole point of installing outside the checkout?
* does an UPGRADE keep a working tree, and does a failure restore it?

So this boots Fedora Cloud under KVM and runs the shipped script as root, with
nothing shimmed inside the guest.

Opt-in by design — it needs KVM, ~600 MB of image, and a few minutes:

    AGENT_ISOLATION_VM_TEST=1 python3 -m unittest tests.test_vm_install -v

Without that variable every case skips, so `python3 -m unittest discover -s tests`
stays fast and offline.
"""

import os
import pathlib
import shlex
import subprocess
import sys
import time
import unittest

TESTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
sys.path.insert(0, str(REPO_ROOT / 'src'))
sys.path.insert(0, str(TESTS_DIR))

import vm_harness  # noqa: E402
OPT_IN = 'AGENT_ISOLATION_VM_TEST'
BUILDER = 'fedora'
GUEST_SOURCE = f'/home/{BUILDER}/agent-isolation'
LIB = '/usr/local/lib/agent-isolation'
BIN = '/usr/local/bin/agent-account'


def _opt_in() -> str:
    """Why this suite should skip, or "" when it was asked for and can run."""
    if os.environ.get(OPT_IN) not in ('1', 'true', 'yes'):
        return f'set {OPT_IN}=1 to run the VM install suite (needs KVM, ~600 MB image, several minutes)'
    return vm_harness.probe_host()


class VMInstallTest(unittest.TestCase):
    """One booted VM, shared by the cases, torn down whatever happens."""

    vm: vm_harness.VM

    @classmethod
    def setUpClass(cls):
        reason = _opt_in()
        if reason:
            raise unittest.SkipTest(reason)
        cls.vm = vm_harness.VM().start()
        try:
            cls._prepare_guest(cls.vm)
        except BaseException:
            cls.vm.stop()
            raise

    @classmethod
    def tearDownClass(cls):
        vm = getattr(cls, 'vm', None)
        if vm is not None:
            vm.stop()

    @classmethod
    def _prepare_guest(cls, vm: vm_harness.VM) -> None:
        """Prerequisites, then the checkout, exactly as an operator would have them.

        `uv` comes from the distribution so `install.sh`'s `command -v uv` resolves
        through the safe PATH it sets, which is what the trust check then validates.
        """
        vm.ssh('sudo', 'dnf', '-y', 'install', 'uv', 'git', 'acl', 'tar', 'gzip',
               'shadow-utils', 'sudo', timeout=1800)
        vm.upload(REPO_ROOT, GUEST_SOURCE, exclude=(
            '.git/*', 'build/*', '.venv/*', '__pycache__/*', '*.pyc',
        ))
        # Owned by the build user: `install.sh` builds from this tree as $SUDO_USER,
        # and that user must be able to `cd` into it after sudo drops privileges.
        # The cloud image's own account is used deliberately — it is a normal
        # wheel-sudo user, which is the shape this installer documents.
        vm.ssh('sudo', 'chown', '-R', f'{BUILDER}:{BUILDER}', GUEST_SOURCE)

        # A real host has /dev/kvm at 0660 root:kvm; the guest device node is created
        # 0666, and `check` then correctly fails "agent CAN write /dev/kvm". Fix the
        # DEVICE, not the check: the probe is asserting the right thing about an
        # unrealistic fixture.
        if vm.ssh('test', '-e', '/dev/kvm', check=False).returncode == 0:
            vm.ssh('sudo', 'chgrp', 'kvm', '/dev/kvm', check=False)
            vm.ssh('sudo', 'chmod', '0660', '/dev/kvm', check=False)

        # Fedora Cloud ships `/` at 0775 even though its own `filesystem` package
        # records 0555, so `install.sh` refuses — correctly — and no install is
        # possible on a stock image. Restore what the package says rather than
        # weakening the check: `rpm -V filesystem` must go clean, which PROVES the
        # guest now matches a standard Fedora instead of hiding the finding.
        if vm.ssh('stat', '-c', '%a', '/').stdout.strip() != '555':
            vm.ssh('sudo', 'chmod', '0555', '/')
        verification = vm.ssh('rpm', '-V', 'filesystem', check=False).stdout.strip()
        assert '/ ' not in verification, (
            'the guest still deviates from its own filesystem package:\n' + verification
        )

    # -- helpers ----------------------------------------------------------

    def install(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        """`sudo ./install.sh …` as the build user — the shipped script, unstubbed.

        Wrapped in `sh -c` deliberately: `ssh` joins the arguments into one command,
        so the `cd` has to be part of the same shell invocation as the script it
        makes relative.
        """
        quoted = ' '.join(shlex.quote(a) for a in args)
        return self.vm.ssh(
            'sh', '-c', f'cd {shlex.quote(GUEST_SOURCE)} && sudo ./install.sh {quoted}'.strip(),
            check=check,
        )

    def guest_text(self, *argv: str, check: bool = True) -> str:
        return self.vm.ssh(*argv, check=check).stdout

    # -- the install ------------------------------------------------------

    def test_01_fresh_install_creates_a_root_owned_tree(self):
        result = self.install()
        self.assertIn('Installed:', result.stdout)

        self.assertEqual(0, self.vm.ssh('test', '-d', LIB, check=False).returncode,
                         f'{LIB} was not created')
        # Root-owned and not group/world writable: the invariant the whole install
        # exists to establish, checked with the guest's real `stat`.
        owners = self.guest_text('sudo', 'stat', '-c', '%u:%g', LIB).strip()
        self.assertEqual('0:0', owners, f'{LIB} is not root-owned')
        # Symlinks are excluded on purpose: `lstat` reports 0777 for every one of
        # them regardless of target, and the kernel ignores a symlink's mode. Without
        # the type filter this flagged uv's `bin/python` and `lib64` links as
        # "group/world writable" — a false positive, measured on the VM.
        writable = self.guest_text(
            'sudo', 'find', LIB, '-type', 'f,d', '-perm', '/022', '-print')
        self.assertEqual('', writable.strip(), 'the installed tree is group/world writable')
        # And no file in it is owned by anyone but root.
        strangers = self.guest_text('sudo', 'find', LIB, '!', '-user', 'root', '-print')
        self.assertEqual('', strangers.strip(), f'non-root-owned files in {LIB}: {strangers}')

    def test_02_installed_code_is_the_installed_copy_not_the_checkout(self):
        """`install.sh` promises that editing the checkout afterwards changes
        nothing about what runs as root."""
        installed = self.guest_text(
            'sudo', f'{LIB}/agent-isolation/bin/python', '-I', '-c',
            'import agent_isolation, os; print(os.path.dirname(agent_isolation.__file__))',
        ).strip()
        self.assertTrue(installed.startswith(LIB), installed)
        self.assertNotIn(GUEST_SOURCE, installed)

        # Now change the checkout and prove the installed copy is unaffected.
        init = f'{GUEST_SOURCE}/src/agent_isolation/__init__.py'
        saved = self.guest_text('sudo', 'cat', init)
        try:
            self.vm.ssh('sudo', 'sh', '-c', f'printf "raise SystemExit(99)\\n" > {init}')
            still = self.guest_text(
                'sudo', f'{LIB}/agent-isolation/bin/python', '-I', '-c',
                'import agent_isolation, os; print(os.path.dirname(agent_isolation.__file__))',
            ).strip()
            self.assertTrue(still.startswith(LIB), still)
            # And the installed CLI still answers.
            self.assertIn('agent-account', self.guest_text(BIN, '--help'))
        finally:
            # The checkout was uploaded WITHOUT .git, so restore the bytes rather
            # than asking git for them.
            self.vm.ssh('sudo', 'sh', '-c',
                        f'cat > {init} <<"__AA_EOF__"\n{saved}\n__AA_EOF__')

    def test_03_the_collections_are_where_resolve_ansible_looks(self):
        self.assertEqual(
            0,
            self.vm.ssh('test', '-d', f'{LIB}/collections/ansible_collections/ansible/posix',
                        check=False).returncode,
            'the collections are not where resolve_ansible looks',
        )

    def test_04_the_console_script_works_for_an_unprivileged_caller(self):
        """`$BIN` is a symlink into the venv; a non-root login must be able to run it,
        and its shebang must point at the installed interpreter."""
        target = self.guest_text('readlink', '-f', BIN).strip()
        self.assertTrue(target.startswith(LIB), target)
        help_text = self.guest_text(BIN, '--help')
        self.assertIn('agent-account', help_text)

    def test_05_the_build_ran_as_the_builder_not_as_root(self):
        """The escalation the installer exists to prevent: a build hook running as
        root. The wheel must be owned by the builder, and no root-owned artifact may
        be left in the builder's home."""
        home = f'/home/{BUILDER}'
        owned_by_root = self.guest_text(
            'sudo', 'find', home, '-user', 'root', '-print', check=False,
        ).strip()
        # `~/.cache/uv` may legitimately be root-owned if uv was ever run as root,
        # but nothing the BUILD produced may be.
        offending = [
            line for line in owned_by_root.splitlines()
            if '/uv/' not in line and line.strip()
        ]
        self.assertEqual([], offending, f'root-owned files in the builder home: {offending}')

    def test_06_apply_and_check_work_through_the_installed_tool(self):
        """The install is only useful if the thing it installed provisions a host."""
        wt = '/srv/agent-work/wt'
        for argv in (
            ('rm', '-rf', '/srv/agent-work'),
            # Outside the developer's home on purpose: the home is closed to the
            # agent (issue #9), so a worktree there could not be reached at all.
            ('sudo', 'install', '-d', '-m', '0755', '-o', BUILDER, '-g', BUILDER, '/srv/agent-work'),
            ('git', 'init', '-q', wt),
            ('chown', '-R', f'{BUILDER}:{BUILDER}', wt),
            ('git', '-C', wt, 'config', 'user.email', 'a@b'),
            ('git', '-C', wt, 'config', 'user.name', 'a'),
            ('sh', '-c', f'echo x > {wt}/f && git -C {wt} add f && git -C {wt} commit -qm one'),
        ):
            self.vm.ssh(*argv)

        applied = self.vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False)
        self.assertEqual(0, applied.returncode, applied.stdout + applied.stderr)
        checked = self.vm.ssh(BIN, 'check', '--dev', BUILDER, wt, check=False)
        self.assertEqual(0, checked.returncode,
                         f'{checked.stdout}\n{checked.stderr}')
        self.assertIn('every invariant holds', checked.stdout)

    def test_06b_run_works_for_the_documented_narrow_rule_developer(self):
        """`run` must work for the caller the CLI documents — not for a sudoer.

        The cloud image's account has `ALL=(ALL) NOPASSWD:ALL`, and that is exactly
        the wrong fixture for this question: it can inspect anybody's policy, so a
        `sudo -l -U agent` check passes for it and would look correct. The
        DOCUMENTED developer holds one rule and nothing else —

            dev ALL=(agent) NOPASSWD: /usr/bin/env

        — which `sudoers(5)` does not let them use to list another account's
        privileges. Measured on such a host: `sudo -n -l -U agent` answers
        "Sorry, user dev is not allowed to execute 'list' as agent", so a launch
        that depends on it is unusable for its intended caller. The agent's policy
        has to be read from INSIDE the transition instead.

        Three directions, because either alone is a half-truth:
          1. the narrow-rule developer CAN launch the agent;
          2. a command-scoped NOPASSWD rule is DETECTED and refused;
          3. the refused launch is not permanent — removing the rule restores it.
        """
        wt = '/srv/agent-work/wt'
        dev = 'devuser'

        # Self-contained: selecting this case alone skips the install and apply.
        if self.vm.ssh('test', '-x', BIN, check=False).returncode != 0:
            installed = self.install()
            self.assertIn('Installed:', installed.stdout)

        # The developer exists before apply (so apply can name it), but holds NO
        # sudo rule yet: `apply` writes /etc/sudoers.d/50-agent-account itself and
        # refuses a file it did not author, which is its own contract.
        self.vm.ssh('sudo', 'sh', '-c',
                    f'id {dev} >/dev/null 2>&1 || useradd -m -s /bin/bash {dev}')

        if self.vm.ssh('getent', 'passwd', 'agent', check=False).returncode != 0:
            for argv in (
                ('sudo', 'rm', '-rf', '/srv/agent-work'),
                ('sudo', 'install', '-d', '-m', '0755', '-o', BUILDER, '-g', BUILDER, '/srv/agent-work'),
                ('git', 'init', '-q', wt),
                ('chown', '-R', f'{BUILDER}:{BUILDER}', wt),
                ('git', '-C', wt, 'config', 'user.email', 'a@b'),
                ('git', '-C', wt, 'config', 'user.name', 'a'),
                ('sh', '-c', f'echo x > {wt}/f && git -C {wt} add f && git -C {wt} commit -qm one'),
            ):
                self.vm.ssh(*argv)
            applied = self.vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
            self.assertEqual(0, applied.returncode, applied.stdout + applied.stderr)

        # NOW the documented world: the developer holds exactly the rule this tool
        # writes for it, and nothing else.
        self.vm.ssh('sudo', 'sh', '-c', (
            f'printf "{dev} ALL=(agent) NOPASSWD: /usr/bin/env\\n" > /etc/sudoers.d/50-agent-account; '
            'chmod 0440 /etc/sudoers.d/50-agent-account; '
            'visudo -c -f /etc/sudoers.d/50-agent-account'
        ))

        # The premise: this developer genuinely cannot inspect the agent's policy.
        cannot_list = self.vm.ssh('sudo', '-u', dev, 'sudo', '-n', '-l', '-U', 'agent', check=False)
        self.assertNotEqual(0, cannot_list.returncode,
                            'the fixture developer can list the agent policy, so this case '
                            'does not test the documented caller at all')
        self.assertIn('not allowed to execute', cannot_list.stderr)

        def run_as_the_developer(*command):
            # The documented invocation: the developer, ~no sudo beyond its one rule.
            return self.vm.ssh('sudo', '-u', dev, BIN, 'run', '--dev', dev, '--', *command,
                               check=False)

        # 1. The documented path launches.
        launched = run_as_the_developer('id', '-u')
        self.assertEqual(0, launched.returncode,
                         'the documented narrow-rule developer could not launch the agent:\n'
                         + launched.stdout + launched.stderr)
        agent_uid = self.guest_text('getent', 'passwd', 'agent').split(':')[2].strip()
        self.assertEqual(agent_uid, launched.stdout.strip(),
                         f'run produced the wrong identity: {launched.stdout!r}')

        # 2. A command-scoped grant is detected — INVISIBLE to `sudo -n true`.
        planted = '/etc/sudoers.d/99-agent-scoped'
        try:
            self.vm.ssh('sudo', 'sh', '-c',
                        f'printf "agent ALL=(root) NOPASSWD: /usr/bin/bash\\n" > {planted} '
                        f'&& chmod 0440 {planted} && visudo -c -f {planted}')
            refused = run_as_the_developer('id', '-u')
            self.assertNotEqual(0, refused.returncode,
                                'run launched an agent holding a command-scoped root rule')
            self.assertIn('/usr/bin/bash', refused.stderr,
                          f'the refusal did not name the rule: {refused.stderr}')
        finally:
            self.vm.ssh('sudo', 'rm', '-f', planted, check=False)

        # 3. And the refusal was about the rule, not a broken host.
        again = run_as_the_developer('id', '-u')
        self.assertEqual(0, again.returncode,
                         'the refusal outlived the rule it was about:\n'
                         + again.stdout + again.stderr)

        self.vm.ssh('sudo', 'rm', '-f', '/etc/sudoers.d/50-agent-account', check=False)

    def test_06c_a_shared_toolchain_is_usable_and_the_home_stays_closed(self):
        """The shared toolchain, provisioned and USED — the case issue #9 introduced.

        `test_06` provisions a worktree; it says nothing about a toolchain, because
        before this change a toolchain lived in the developer's home. Now it lives
        under the host-managed shared root, granted `rX`, and the agent has to be
        able to RUN a binary in it and READ a file in it — a question only the
        kernel can answer. So this case provisions with `--toolchain`, checks, and
        then runs the toolchain AS THE AGENT, and looks at the developer's home
        from there.
        """
        wt = '/srv/agent-work/wt'
        shared = '/opt/agent-toolchains/demo'
        if self.vm.ssh('test', '-x', BIN, check=False).returncode != 0:
            installed = self.install()
            self.assertIn('Installed:', installed.stdout)

        # The shared root belongs to the HOST: the operator creates it, the tool
        # only grants the agent access to what is inside.
        for argv in (
            ('sudo', 'install', '-d', '-m', '0755', '-o', 'root', '-g', 'root', '/opt/agent-toolchains'),
            ('sudo', 'install', '-d', '-m', '0755', '-o', 'root', '-g', 'root', f'{shared}/bin'),
            ('sudo', 'sh', '-c', f"printf '#!/bin/sh\\necho toolchain-ok\\n' > {shared}/bin/tool"),
            ('sudo', 'chmod', '0755', f'{shared}/bin/tool'),
            ('sudo', 'sh', '-c', f"printf 'runtime=1\\n' > {shared}/bin/tool.ini"),
            ('sudo', 'chmod', '0644', f'{shared}/bin/tool.ini'),
        ):
            self.vm.ssh(*argv)

        # The worktree, if an earlier case has not made it.
        if self.vm.ssh('test', '-d', wt, check=False).returncode != 0:
            for argv in (
                ('sudo', 'rm', '-rf', '/srv/agent-work'),
                ('sudo', 'install', '-d', '-m', '0755', '-o', BUILDER, '-g', BUILDER, '/srv/agent-work'),
                ('git', 'init', '-q', wt),
                ('chown', '-R', f'{BUILDER}:{BUILDER}', wt),
                ('git', '-C', wt, 'config', 'user.email', 'a@b'),
                ('git', '-C', wt, 'config', 'user.name', 'a'),
                ('sh', '-c', f'echo x > {wt}/f && git -C {wt} add f && git -C {wt} commit -qm one'),
            ):
                self.vm.ssh(*argv)

        applied = self.vm.ssh(BIN, 'apply', '--dev', BUILDER, '--toolchain', 'demo', wt, check=False)
        self.assertEqual(0, applied.returncode, applied.stdout + applied.stderr)
        checked = self.vm.ssh(BIN, 'check', '--dev', BUILDER, '--toolchain', 'demo', wt, check=False)
        self.assertEqual(0, checked.returncode, f'{checked.stdout}\n{checked.stderr}')
        self.assertIn('every invariant holds', checked.stdout)

        # The kernel, not the ACL text: the agent RUNS the binary and READS the
        # runtime file. `check` already asked the kernel; this is the same answer
        # seen from the agent's own session.
        ran = self.vm.ssh('sudo', '-u', 'agent', f'{shared}/bin/tool', check=False)
        self.assertEqual(0, ran.returncode, ran.stdout + ran.stderr)
        self.assertIn('toolchain-ok', ran.stdout)
        read = self.vm.ssh('sudo', '-u', 'agent', 'cat', f'{shared}/bin/tool.ini', check=False)
        self.assertEqual(0, read.returncode, read.stdout + read.stderr)
        self.assertIn('runtime=1', read.stdout)

        # And the developer's home is still closed, seen from the agent's side.
        opened = self.vm.ssh('sudo', '-u', 'agent', 'cat', f'/home/{BUILDER}/.bashrc', check=False)
        self.assertNotEqual(0, opened.returncode,
                            'the agent can read a known file in the developer home')

    def test_07_an_upgrade_replaces_the_tree_and_keeps_it_working(self):
        before = self.guest_text('sudo', 'cat', f'{LIB}/agent-isolation/pyvenv.cfg', check=False)
        result = self.install()
        self.assertIn('Installed:', result.stdout)
        self.assertEqual(0, self.vm.ssh('test', '-d', f'{LIB}/agent-isolation', check=False).returncode)
        self.assertIn('agent-account', self.guest_text(BIN, '--help'))
        # No staging root left behind: the cleanup trap must have run.
        leftovers = self.guest_text('sudo', 'find', '/var/lib/agent-isolation',
                                    '-maxdepth', '1', '-name', 'install-tmp.*', '-print',
                                    check=False).strip()
        self.assertEqual('', leftovers, f'staging roots left behind: {leftovers}')

    def test_08_a_failed_install_leaves_the_previous_tree_in_place(self):
        """A build failure must not leave the host without a working install."""
        marker = f'{LIB}/agent-isolation/MARKER'
        self.vm.ssh('sudo', 'sh', '-c', f'printf "previous\\n" > {marker}')

        # Break the build the way a real one breaks: an unusable lock. It is copied
        # INSIDE the guest for the restore — uv.lock is 132 KB and cannot travel
        # through an ssh argv (`Argument list too long`, measured).
        lock = f'{GUEST_SOURCE}/uv.lock'
        self.vm.ssh('sudo', 'cp', '-a', lock, '/tmp/uv.lock.saved')
        try:
            self.vm.ssh('sudo', 'sh', '-c', f'printf "not a lock\\n" > {lock}')
            result = self.install(check=False)
            self.assertNotEqual(0, result.returncode, 'install.sh accepted a broken lock')
        finally:
            self.vm.ssh('sudo', 'cp', '-a', '/tmp/uv.lock.saved', lock)

        self.assertEqual(0, self.vm.ssh('test', '-f', marker, check=False).returncode,
                         'the previous install was destroyed by a failed upgrade')
        self.assertIn('previous', self.guest_text('sudo', 'cat', marker))
        self.assertIn('agent-account', self.guest_text(BIN, '--help'))

    def test_09_a_sigkill_during_apply_leaves_a_journal_rollback_can_use(self):
        """`kill -9` mid-provisioning: the one interruption no `finally` can see.

        The in-process tests can fail the playbook at a seam, and the process then
        unwinds normally — buffers flush, temp files come back, the lock is closed
        by code. A SIGKILL does none of that, and it is the failure an operator
        actually causes (Ctrl-C twice, a dropped ssh, an OOM kill, a crash).

        What must survive is the ONLY thing rollback restores from: the journal. So
        this asserts that after a hard kill the state file still parses through the
        application's own loader, still names what was created, and that `rollback`
        can act on it and undo a half-made account.

        The kill is aimed DEEP: the poll waits for the journal AND for the playbook
        to have created the account, so the interruption lands after real system
        change. Killing on the first journal write would only prove the first few
        lines run.

        The run is started in its own transient unit and killed through the CGROUP.
        Killing a pid is not enough and was measured to be unreliable here:
        `sudo` interposes its own process, so the pid the shell backgrounds is not
        the one running the tool, and the real work is spread across the python
        process and `ansible-playbook`. A `pkill -f` on the command line is worse
        still — it matched the shell that issued it and SIGKILLed the test itself.
        `systemctl kill` on the unit's cgroup takes the whole tree, deterministically.
        """
        wt = '/srv/agent-work/wt'
        state = '/var/lib/agent-account/state.json'
        unit = 'aa-kill-apply'

        # Self-contained: in a full run `test_01` installed and `test_06` provisioned,
        # but this case must also pass when selected alone (`-k test_09`), and the
        # kill is meaningless without something to kill.
        if self.vm.ssh('test', '-x', BIN, check=False).returncode != 0:
            installed = self.install()
            self.assertIn('Installed:', installed.stdout)
        for argv in (
            # Root-owned since `test_06` made it with `sudo install -d`.
            ('sudo', 'rm', '-rf', '/srv/agent-work'),
            ('sudo', 'install', '-d', '-m', '0755', '-o', BUILDER, '-g', BUILDER, '/srv/agent-work'),
            ('git', 'init', '-q', wt),
            ('chown', '-R', f'{BUILDER}:{BUILDER}', wt),
            ('git', '-C', wt, 'config', 'user.email', 'a@b'),
            ('git', '-C', wt, 'config', 'user.name', 'a'),
            ('sh', '-c', f'echo x > {wt}/f && git -C {wt} add f && git -C {wt} commit -qm one'),
        ):
            self.vm.ssh(*argv)

        # Start from an empty journal: in a full run `test_06` provisioned this host,
        # and its records would make "recovered from the journal" mean nothing — the
        # journal would be the earlier, successful one.
        cleared = self.vm.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        self.assertEqual(0, cleared.returncode, cleared.stdout + cleared.stderr)
        self.assertNotEqual(0, self.vm.ssh('test', '-e', state, check=False).returncode,
                            'rollback left a journal behind, so the kill would be tested '
                            'against stale records')
        self.assertNotEqual(0, self.vm.ssh('getent', 'passwd', 'agent', check=False).returncode,
                            'rollback left the account behind, so the kill would land on '
                            'a host that was already provisioned')

        def restore_the_host():
            """Leave the host provisioned, whatever happened here.

            `test_10` observes that `--uninstall` keeps the account, which is only
            meaningful if the account exists when it runs.
            """
            self.vm.ssh('sudo', 'systemctl', 'kill', '--signal=KILL', unit, check=False)
            self.vm.ssh('sudo', 'systemctl', 'reset-failed', unit, check=False)
            if self.vm.ssh('getent', 'passwd', 'agent', check=False).returncode != 0:
                self.vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)

        self.addCleanup(restore_the_host)

        # A transient unit of its own, so the kill takes the whole tree: the CLI, the
        # re-executed root half, and the `ansible-playbook` it is driving.
        self.vm.ssh('sudo', 'systemctl', 'reset-failed', unit, check=False)
        self.vm.ssh('sudo', 'systemd-run', '--unit', unit, '--collect', '--quiet',
                    BIN, 'apply', '--dev', BUILDER, wt)

        # Wait for real system change, not for the first line: a journal AND the
        # account. Both, or the interruption is not mid-provisioning.
        #
        # The verdict is the EXIT CODE, not a printed word: `NEVER-REACHED` contains
        # `REACHED`, and a substring assertion on it passed while the poll had in fact
        # timed out — measured, and it let a run with no journal at all reach the kill
        # and fail later with the misleading "unit not loaded".
        script = f'''
i=0
while [ "$i" -lt 2400 ]; do
    if [ -s {state} ] && getent passwd agent >/dev/null 2>&1; then
        exit 0
    fi
    sleep 0.05
    i=$((i+1))
done
exit 3
'''
        waited = self.vm.ssh('sh', '-c', script, check=False, timeout=900)
        self.assertEqual(
            0, waited.returncode,
            'apply never reached the account-creation phase, so the kill tested '
            'nothing (journal present: '
            f'{self.vm.ssh("test", "-s", state, check=False).returncode == 0}, '
            'account present: '
            f'{self.vm.ssh("getent", "passwd", "agent", check=False).returncode == 0}):\n'
            + waited.stdout + waited.stderr)

        killed = self.vm.ssh('sudo', 'systemctl', 'kill', '--signal=KILL', unit, check=False)
        self.assertEqual(0, killed.returncode, f'could not kill the unit: {killed.stderr}')

        # Let the kernel finish reaping, then confirm the run really stopped.
        deadline = 60
        while deadline:
            if self.vm.ssh('systemctl', 'is-active', '--quiet', unit, check=False).returncode != 0:
                break
            time.sleep(1)
            deadline -= 1
        self.assertNotEqual(0, self.vm.ssh('systemctl', 'is-active', '--quiet', unit, check=False).returncode,
                            'the killed unit is still running, so nothing was interrupted')

        # Sanity: `apply` did not reach its final line. The journal existing and the
        # account existing only says it got past the identity phase.
        finished = self.vm.ssh('sudo', 'journalctl', '-u', unit, '--no-pager', check=False)
        self.assertNotIn('=== done;', finished.stdout)

        # THE ASSERTION THIS TEST EXISTS FOR: the journal survived a SIGKILL and is
        # still loadable by the code that will read it.
        probe = (
            'from agent_isolation.state import StateStore; '
            's = StateStore("/var/lib/agent-account").load(); '
            'print("user=" + str(s.owned.get("user"))); '
            'print("sudoers=" + str(s.owns("sudoers"))); '
            'print("targets=" + str(len(s.targets)))'
        )
        journal = self.guest_text('sudo', f'{LIB}/agent-isolation/bin/python', '-I', '-c', probe)
        self.assertIn('user=created', journal,
                      'the journal lost the account record across the kill: ' + journal)
        self.assertIn('sudoers=True', journal,
                      'the journal lost the sudoers record across the kill: ' + journal)
        self.assertNotIn('targets=0', journal,
                         'the journal lost its snapshots across the kill: ' + journal)

        # RECOVERY: rollback acts on that journal and undoes the half-made account.
        rolled = self.vm.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        self.assertEqual(0, rolled.returncode,
                         'rollback could not recover from the killed apply:\n'
                         + rolled.stdout + rolled.stderr)
        self.assertIn('rolled back', rolled.stdout)
        self.assertNotEqual(
            0, self.vm.ssh('getent', 'passwd', 'agent', check=False).returncode,
            'rollback left the half-created account behind')
        self.assertNotEqual(
            0, self.vm.ssh('test', '-e', state, check=False).returncode,
            'rollback left the journal behind')

        # And the host is not wedged: a clean apply still works afterwards.
        final = self.vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        self.assertEqual(0, final.returncode, final.stdout + final.stderr)
        self.assertEqual(
            0, self.vm.ssh('getent', 'passwd', 'agent', check=False).returncode,
            'the host could not be re-provisioned after the kill')

    def test_10_uninstall_removes_code_and_leaves_the_account(self):
        """The account, its ACLs and its journal belong to `agent-account`, not to
        the installer: `--uninstall` removes code only."""
        result = self.install('--uninstall')
        self.assertIn('Removed', result.stdout)
        self.assertNotEqual(0, self.vm.ssh('test', '-e', LIB, check=False).returncode,
                            'the install tree survived --uninstall')
        self.assertNotEqual(0, self.vm.ssh('test', '-e', BIN, check=False).returncode,
                            'the console script survived --uninstall')
        account = self.vm.ssh('getent', 'passwd', 'agent', check=False)
        self.assertEqual(0, account.returncode,
                         'no agent account exists at all — the apply in test_06 did not run; '
                         'this case cannot judge whether uninstall removed it')


if __name__ == '__main__':
    unittest.main()
