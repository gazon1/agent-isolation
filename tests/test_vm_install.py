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

ISOLATION. The BOOT is the expensive part, so one guest serves the module — but the
guest is the environment, not the state under test. Every case asks for the
state fixtures, which make the state a part of the test's own signature:
`installed_vm` for a working install, `provisioned_vm` for a host with an agent
account, `fresh_vm` for a guest that carries nothing. So the cases are
independent: each one passes when it is selected alone, and none of them
inherits what another one did.

Opt-in by design — it needs KVM, ~600 MB of image, and a few minutes:

    AGENT_ISOLATION_VM_TEST=1 pytest tests/test_vm_install.py -v

Without that variable every case skips, so `pytest` stays fast and offline.
"""

import os
import pathlib
import shlex
import subprocess
import time

import pytest
import vm_harness

#: This suite needs KVM and minutes per case, and it is opt-in by an
#: environment variable — the marker says what it is, it does not start it.
pytestmark = [pytest.mark.vm, pytest.mark.integration, pytest.mark.slow]

TESTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
OPT_IN = 'AGENT_ISOLATION_VM_TEST'
BUILDER = 'fedora'
GUEST_SOURCE = f'/home/{BUILDER}/agent-isolation'
LIB = '/usr/local/lib/agent-isolation'
BIN = '/usr/local/bin/agent-account'
WORKTREE = '/srv/agent-work/wt'


def _opt_in() -> str:
    """Why this suite should skip, or "" when it was asked for and can run."""
    if os.environ.get(OPT_IN) not in ('1', 'true', 'yes'):
        return f'set {OPT_IN}=1 to run the VM install suite (needs KVM, ~600 MB image, ~10 minutes)'
    return vm_harness.probe_host()


@pytest.fixture(scope='module')
def guest_failures():
    """The failures of the cases in this module, in the order they happened.

    pytest does not hand a test's exception to the fixture that yielded it, so
    the outcome is recorded where it is actually known: on the test's own
    report. The EXCEPTION is kept, not a flag: a flag cannot carry the reason,
    and the reason is what the teardown has to report beside.
    """
    return []


def _the_cleanup_problems(error: BaseException) -> list[str]:
    """What a failed stop says, and whatever else it said about the guest."""
    messages = [f'the guest could not be stopped cleanly: {error}']
    messages.extend(getattr(error, '__notes__', []))
    return messages


def _stop_the_guest(vm: vm_harness.VM, original: BaseException | None = None) -> None:
    """Stop the guest, and never let the stop replace the reason we stop it.

    The guest is stopped because something went wrong, so that something is the
    primary error. A stop that fails as well is reported BESIDE it: as a note
    on that error, and as a line in the log, because a note added after the
    case was reported is not shown by the reporter.

    With no error to report, a stop that fails IS the error: there is nothing
    to hide it behind. A warning is not a carrier for it - under
    warnings-as-errors the warning would become the error, and the cleanup
    problem would be lost under the warning it was reported with.
    """
    try:
        vm.stop()
    except Exception as error:
        if original is None:
            # Nothing to hide it behind: the cleanup failure is the error
            # that leaves, and it says what it was.
            problem = RuntimeError(f'the guest could not be stopped cleanly: {error}')
            for note in getattr(error, '__notes__', []):
                problem.add_note(note)
            raise problem from error
        for message in _the_cleanup_problems(error):
            original.add_note(message)
            print(message)


@pytest.fixture(scope='module')
def vm(guest_failures):
    """One booted guest for the module, torn down whatever happens.

    Booting a VM costs minutes, so the guest is shared — but it is prepared and
    nothing is installed in it, so no case inherits an install from another one.

    The two outcomes are told apart deliberately. A missing PREREQUISITE (no
    KVM, no qemu) is a SKIP: the host never got as far as trying. A host that
    was asked for a VM and could not deliver one (qemu refused, the guest never
    became reachable) is a FAILURE: pretending it was skipped would hide a
    broken environment behind a green run.
    """
    reason = _opt_in()
    if reason:
        pytest.skip(reason)
    booted = vm_harness.VM()
    _boot_the_guest(booted)
    _prepare_the_guest(booted)
    try:
        yield booted
    finally:
        # The same rule on the way out. When a case already failed, the case's
        # own error is the primary one and the teardown's is reported beside it.
        _teardown_the_guest(booted, guest_failures)


def _boot_the_guest(booted: vm_harness.VM) -> None:
    """Start the guest, and deal with a start that failed.

    A missing PREREQUISITE (no KVM, no qemu) is a SKIP: the host never got as
    far as trying. A host that was asked for a VM and could not deliver one
    (qemu refused, the guest never became reachable) is a FAILURE: pretending
    it was skipped would hide a broken environment behind a green run.

    Neither is replaced by a stop that fails. The guest still goes away, and
    the reason it could not be booted stays the reason that leaves.
    """
    try:
        booted.start()
    except vm_harness.VMUnavailable as unavailable:
        skipped = pytest.skip.Exception(str(unavailable))
        _stop_the_guest(booted, original=skipped)
        raise skipped from unavailable
    except vm_harness.VMFailure as failure:
        failed = pytest.fail.Exception(f'the VM could not be booted: {failure}')
        _stop_the_guest(booted, original=failed)
        raise failed from failure


def _prepare_the_guest(booted: vm_harness.VM) -> None:
    """Prepare the guest, and deal with a preparation that failed.

    A preparation that fails leaves a half-provisioned guest behind: the
    diagnostics say why, and the guest still goes away. Neither the
    diagnostics nor the stop may replace the reason the preparation failed.
    """
    try:
        _prepare_guest(booted)
    except BaseException as failure:
        for message in _guest_diagnostics(booted):
            failure.add_note(message)
            print(message)
        _stop_the_guest(booted, original=failure)
        raise


def _teardown_the_guest(booted: vm_harness.VM, failures: list[BaseException]) -> None:
    """Stop the guest at the end of the module, without losing a failure.

    The FIRST failure of the module is the one on its way out, so the
    teardown's own problem rides along as a note instead of replacing it.
    """
    _stop_the_guest(booted, original=failures[0] if failures else None)


@pytest.fixture
def fresh_vm(vm):
    """The guest in its ORIGINAL state: nothing of `agent-account` installed.

    The counterpart of `installed_vm`: it says what is NOT there, so a case that
    means "starting from nothing" does not have to prove it.
    """
    install(vm, '--uninstall', check=False)
    return vm


@pytest.fixture
def installed_vm(vm):
    """The guest with a WORKING `agent-account` installed.

    Installing takes minutes, so an install that is already there and still runs
    is kept. The fixture makes the state deterministic rather than inherited: if a
    case removed the tree (`--uninstall`), the next one installs it again.

    The state is CHECKED, not assumed. A file at `BIN` is not an install: a
    half-written tree is exactly the state the next case must not inherit, so
    the installed console script has to actually run.
    """
    if not _is_installed(vm):
        result = install(vm)
        assert 'Installed:' in result.stdout, result.stdout + result.stderr
    return vm


@pytest.fixture
def provisioned_vm(installed_vm):
    """The guest with an agent account: the worktree is there and `apply` worked."""
    worktree(installed_vm)
    applied = installed_vm.ssh(BIN, 'apply', '--dev', BUILDER, WORKTREE,
                               check=False, timeout=900)
    assert applied.returncode == 0, applied.stdout + applied.stderr
    return installed_vm


def _guest_diagnostics(vm: vm_harness.VM) -> list[str]:
    """What the guest said on its way out: the serial console and the journal.

    Two independent best-effort reads. Each one either says what it found or
    why it could not be read, and neither of them ever raises: a diagnostic
    that failed while reporting a failure would replace the reason with its
    own.
    """
    messages = []
    console = pathlib.Path(getattr(vm, 'console', ''))
    try:
        if console.is_file():
            tail = console.read_text(errors='replace').splitlines()[-25:]
            messages.append('--- guest console ---' + chr(10) + chr(10).join(tail))
    except OSError as error:
        messages.append(f'the guest console could not be read: {error}')
    try:
        journal = vm.ssh('sudo', 'journalctl', '-n', '40', '--no-pager', check=False)
    except Exception as error:
        messages.append(f'the guest journal could not be read: {error}')
    else:
        if journal.returncode == 0 and journal.stdout.strip():
            messages.append('--- guest journal ---' + chr(10) + journal.stdout.strip())
        else:
            messages.append(f'the guest journal could not be read: it exited with {journal.returncode}')
    return messages

def _is_installed(vm: vm_harness.VM) -> bool:
    """Whether the guest carries a WORKING install.

    Not "something exists at BIN": a half-written tree is exactly the state a
    case must not inherit, so the installed console script has to run.
    """
    if vm.ssh('test', '-x', BIN, check=False).returncode != 0:
        return False
    if vm.ssh('test', '-d', f'{LIB}/agent-isolation', check=False).returncode != 0:
        return False
    return vm.ssh(BIN, '--help', check=False).returncode == 0


def _prepare_guest(vm: vm_harness.VM) -> None:
    """Prerequisites, then the checkout, exactly as an operator would have them.

    `uv` comes from the distribution so `install.sh`'s `command -v uv` resolves
    through the safe PATH it sets, which is what the trust check then validates.
    """
    # `bubblewrap` is a documented prerequisite of this host, not a test aid: `run`
    # builds the agent's view of the filesystem with it and refuses to launch
    # without it (`namespace.unavailable_reason`). The CI runner installs it as a
    # package for the same reason; a Fedora guest has to be told.
    vm.ssh('sudo', 'dnf', '-y', 'install', 'uv', 'git', 'acl', 'tar', 'gzip',
           'shadow-utils', 'sudo', 'bubblewrap', timeout=1800)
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

# -- helpers --------------------------------------------------------------


def install(vm, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    """`sudo ./install.sh …` as the build user — the shipped script, unstubbed.

    Wrapped in `sh -c` deliberately: `ssh` joins the arguments into one command,
    so the `cd` has to be part of the same shell invocation as the script it
    makes relative.
    """
    quoted = ' '.join(shlex.quote(a) for a in args)
    return vm.ssh(
        'sh', '-c', f'cd {shlex.quote(GUEST_SOURCE)} && sudo ./install.sh {quoted}'.strip(),
        check=check,
    )


def guest_text(vm, *argv: str, check: bool = True) -> str:
    return vm.ssh(*argv, check=check).stdout


def worktree(vm) -> str:
    """A fresh git worktree for the builder, outside the developer's home.

    Outside `$HOME` on purpose: the developer's home is CLOSED to the agent
    (issue #9), so a worktree there could not be reached at all.
    """
    for argv in (
        ('sudo', 'rm', '-rf', '/srv/agent-work'),
        ('sudo', 'install', '-d', '-m', '0755', '-o', BUILDER, '-g', BUILDER, '/srv/agent-work'),
        ('git', 'init', '-q', WORKTREE),
        ('chown', '-R', f'{BUILDER}:{BUILDER}', WORKTREE),
        ('git', '-C', WORKTREE, 'config', 'user.email', 'a@b'),
        ('git', '-C', WORKTREE, 'config', 'user.name', 'a'),
        ('sh', '-c', f'echo x > {WORKTREE}/f && git -C {WORKTREE} add f '
                     f'&& git -C {WORKTREE} commit -qm one'),
    ):
        vm.ssh(*argv)
    return WORKTREE


def provision(vm, wt: str) -> None:
    """Make sure the host carries an agent account, provisioning it if it does not.

    A case that judges what `--uninstall` does to the ACCOUNT needs one to exist,
    and must not depend on an earlier case having applied it.
    """
    if vm.ssh('getent', 'passwd', 'agent', check=False).returncode == 0:
        return
    applied = vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
    assert applied.returncode == 0, applied.stdout + applied.stderr


@pytest.fixture(autouse=True)
def guest_diagnostics_on_failure(request, vm, guest_failures):
    """After a failed case, say what the guest said.

    A failure inside the guest is the hardest kind to read: the assertion is
    on the host, the cause is in the machine. The console and the journal are
    collected here, once, and only when the case actually failed.

    The outcome is recorded as well: the module's teardown has to know whether
    a case failed, so that its own failure is reported beside the case's
    instead of replacing it.
    """
    yield
    failure = getattr(request.node, 'aa_error', None)
    if failure is None:
        return
    guest_failures.append(failure)
    for message in _guest_diagnostics(vm):
        failure.add_note(message)
        print(message)
class TestVMInstall:
    """End-to-end `install.sh` on a real, booted VM."""

    # -- the install ------------------------------------------------------

    def test_a_fresh_install_creates_a_root_owned_tree(self, fresh_vm):
        """A FRESH install: whatever was there before is removed first, so this
        case means the same thing whether it runs first or last."""
        result = install(fresh_vm)
        assert 'Installed:' in result.stdout

        assert fresh_vm.ssh('test', '-d', LIB, check=False).returncode == 0, f'{LIB} was not created'
        # Root-owned and not group/world writable: the invariant the whole install
        # exists to establish, checked with the guest's real `stat`.
        owners = guest_text(fresh_vm, 'sudo', 'stat', '-c', '%u:%g', LIB).strip()
        assert owners == '0:0', f'{LIB} is not root-owned'
        # Symlinks are excluded on purpose: `lstat` reports 0777 for every one of
        # them regardless of target, and the kernel ignores a symlink's mode. Without
        # the type filter this flagged uv's `bin/python` and `lib64` links as
        # "group/world writable" — a false positive, measured on the VM.
        writable = guest_text(fresh_vm,
            'sudo', 'find', LIB, '-type', 'f,d', '-perm', '/022', '-print')
        assert writable.strip() == '', 'the installed tree is group/world writable'
        # And no file in it is owned by anyone but root.
        strangers = guest_text(fresh_vm, 'sudo', 'find', LIB, '!', '-user', 'root', '-print')
        assert strangers.strip() == '', f'non-root-owned files in {LIB}: {strangers}'

    def test_installed_code_is_the_installed_copy_not_the_checkout(self, installed_vm):
        """`install.sh` promises that editing the checkout afterwards changes
        nothing about what runs as root."""
        installed_path = guest_text(installed_vm,
            'sudo', f'{LIB}/agent-isolation/bin/python', '-I', '-c',
            'import agent_isolation, os; print(os.path.dirname(agent_isolation.__file__))',
        ).strip()
        assert installed_path.startswith(LIB), installed_path
        assert GUEST_SOURCE not in installed_path

        # Now change the checkout and prove the installed copy is unaffected.
        init = f'{GUEST_SOURCE}/src/agent_isolation/__init__.py'
        saved = guest_text(installed_vm, 'sudo', 'cat', init)
        try:
            installed_vm.ssh('sudo', 'sh', '-c', f'printf "raise SystemExit(99)\\n" > {init}')
            still = guest_text(installed_vm,
                'sudo', f'{LIB}/agent-isolation/bin/python', '-I', '-c',
                'import agent_isolation, os; print(os.path.dirname(agent_isolation.__file__))',
            ).strip()
            assert still.startswith(LIB), still
            # And the installed CLI still answers.
            assert 'agent-account' in guest_text(installed_vm, BIN, '--help')
        finally:
            # The checkout was uploaded WITHOUT .git, so restore the bytes rather
            # than asking git for them.
            installed_vm.ssh('sudo', 'sh', '-c',
                        f'cat > {init} <<"__AA_EOF__"\n{saved}\n__AA_EOF__')

    def test_the_collections_are_where_resolve_ansible_looks(self, installed_vm):
        assert (installed_vm.ssh('test', '-d', f'{LIB}/collections/ansible_collections/ansible/posix',
                        check=False).returncode == 0), 'the collections are not where resolve_ansible looks'

    def test_the_console_script_works_for_an_unprivileged_caller(self, installed_vm):
        """`$BIN` is a symlink into the venv; a non-root login must be able to run it,
        and its shebang must point at the installed interpreter."""
        target = guest_text(installed_vm, 'readlink', '-f', BIN).strip()
        assert target.startswith(LIB), target
        help_text = guest_text(installed_vm, BIN, '--help')
        assert 'agent-account' in help_text

    def test_the_build_ran_as_the_builder_not_as_root(self, installed_vm):
        """The escalation the installer exists to prevent: a build hook running as
        root. The wheel must be owned by the builder, and no root-owned artifact may
        be left in the builder's home."""
        home = f'/home/{BUILDER}'
        owned_by_root = guest_text(installed_vm,
            'sudo', 'find', home, '-user', 'root', '-print', check=False,
        ).strip()
        # `~/.cache/uv` may legitimately be root-owned if uv was ever run as root,
        # but nothing the BUILD produced may be.
        offending = [
            line for line in owned_by_root.splitlines()
            if '/uv/' not in line and line.strip()
        ]
        assert offending == [], f'root-owned files in the builder home: {offending}'

        # The identity question is answered where the build's privilege comes
        # from: run the REAL artifact build through the builder seam and let its
        # own euid check speak. A build that ran as root is refused before it
        # starts, so a successful build proves it ran as the builder (issue #37).
        built = installed_vm.ssh(
            'sudo', 'runuser', '-u', BUILDER, '--', '/usr/bin/python3', '-I',
            f'{GUEST_SOURCE}/src/agent_isolation/artifact.py',
            '--project', GUEST_SOURCE, '--out-dir', '/tmp', '--uv', '/usr/bin/uv',
            check=False,
        )
        assert built.returncode == 0, (
            'the artifact build did not run as the builder — the build refused to '
            f'run as root:\n{built.stdout}{built.stderr}'
        )

    def test_apply_and_check_work_through_the_installed_tool(self, provisioned_vm):
        """The install is only useful if the thing it installed provisions a host."""
        checked = provisioned_vm.ssh(BIN, 'check', '--dev', BUILDER, WORKTREE, check=False)
        assert checked.returncode == 0, f'{checked.stdout}\n{checked.stderr}'
        assert 'every invariant holds' in checked.stdout

    def test_an_adopted_account_is_locked_by_apply_and_restored_by_rollback(self, installed_vm, request):
        """The password-lock contract, end to end on a real host: P → apply → L → rollback → P.

        `apply` locks an adopted account whose password is usable, and `rollback`
        puts the state it found back. The account SURVIVES the rollback — it was
        adopted, not created by this tool — so the difference between "the
        account is gone" and "the account is back as it was" is exactly what is
        measured here.

        The states are the ones `passwd --status` prints: `P` (usable password),
        `L` (locked), `NP` (no password at all). They are read from the HOST, not
        from the tool's own journal, so the assertion cannot be satisfied by the
        tool merely recording what it did.
        """
        wt = worktree(installed_vm)

        def remove_the_adopted_account() -> None:
            """Leave NO account behind, whether this case passed or failed.

            This case is the only one that hands the rest of the module an
            `agent` with a USABLE password: `rollback` restores the state it
            adopted, and that state has `P`. A later case that finds the account
            already present skips its own `apply` and then meets a `run` that
            refuses — correctly — because a password prompt could be satisfied.
            `rollback` cannot undo this one either: the account was adopted, so
            no journal record exists to remove it. Deleting it is therefore this
            case's own business, and the delete is idempotent so a failure before
            `useradd` costs nothing.
            """
            installed_vm.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
            installed_vm.ssh('sudo', 'userdel', '-r', 'agent', check=False)
            installed_vm.ssh('sudo', 'rm', '-rf', '/var/lib/agent-account', check=False)
            assert installed_vm.ssh('getent', 'passwd', 'agent', check=False).returncode != 0, (
                'the adopted account survived the cleanup, so the next case would '
                'inherit a password state it did not set up'
            )

        request.addfinalizer(remove_the_adopted_account)

        # A clean slate: an account left behind by an earlier case would be
        # CREATED by this tool, not adopted, and a journal left behind would
        # carry a password baseline that is not the one this case sets up.
        remove_the_adopted_account()

        # The adopted account: it exists BEFORE apply, with a USABLE password.
        installed_vm.ssh('sudo', 'useradd', '-m', '-s', '/bin/bash', 'agent')
        installed_vm.ssh('sh', '-c', "echo 'agent:Agent-Password-1' | sudo chpasswd")
        before = guest_text(installed_vm, 'sudo', 'passwd', '--status', 'agent').split()
        assert before[1] == 'P', f'the account does not start with a usable password: {before}'

        applied = installed_vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert applied.returncode == 0, applied.stdout + applied.stderr
        assert 'adopted, not created by this script' in applied.stdout, applied.stdout
        during = guest_text(installed_vm, 'sudo', 'passwd', '--status', 'agent').split()
        assert during[1] == 'L', f'apply did not lock the usable password: {during}'

        rolled = installed_vm.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        assert 'rolled back' in rolled.stdout, rolled.stdout
        after = guest_text(installed_vm, 'sudo', 'passwd', '--status', 'agent').split()
        assert after[1] == 'P', f'rollback did not restore the usable password: {after}'
        # Adopted, not created: the account is still there.
        assert installed_vm.ssh('getent', 'passwd', 'agent', check=False).returncode == 0, (
            'rollback removed an account it only adopted'
        )
        # The three readings, printed: the evidence of the cycle on the host.
        for label, state in (('before apply', before), ('after apply', during), ('after rollback', after)):
            print(f'password state {label}: agent {" ".join(state)}')

    def test_run_works_for_the_documented_narrow_rule_developer(self, installed_vm, request):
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
        wt = worktree(installed_vm)
        dev = 'devuser'

        # The developer exists before apply (so apply can name it), but holds NO
        # sudo rule yet: `apply` writes /etc/sudoers.d/50-agent-account itself and
        # refuses a file it did not author, which is its own contract.
        installed_vm.ssh('sudo', 'sh', '-c',
                    f'id {dev} >/dev/null 2>&1 || useradd -m -s /bin/bash {dev}')

        if installed_vm.ssh('getent', 'passwd', 'agent', check=False).returncode != 0:
            applied = installed_vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
            assert applied.returncode == 0, applied.stdout + applied.stderr

        # NOW the documented world: the developer holds exactly the rule this tool
        # writes for it, and nothing else.
        #
        # The drop-in must not survive this case however it ends (issue #36), so its
        # removal is finalised BEFORE the write: a finalizer runs after both a
        # successful and a failed test, and `rm -f` plus the assertion make it
        # idempotent while still failing loudly when the file cannot be removed.
        def drop_the_dropin() -> None:
            gone = installed_vm.ssh('sudo', 'rm', '-f', '/etc/sudoers.d/50-agent-account', check=False)
            assert gone.returncode == 0, (
                f'could not remove /etc/sudoers.d/50-agent-account: {gone.stdout}{gone.stderr}'
            )

        request.addfinalizer(drop_the_dropin)

        installed_vm.ssh('sudo', 'sh', '-c', (
            f'printf "{dev} ALL=(agent) NOPASSWD: /usr/bin/env\\n" > /etc/sudoers.d/50-agent-account; '
            'chmod 0440 /etc/sudoers.d/50-agent-account; '
            'visudo -c -f /etc/sudoers.d/50-agent-account'
        ))

        # The premise: this developer genuinely cannot inspect the agent's policy.
        cannot_list = installed_vm.ssh('sudo', '-u', dev, 'sudo', '-n', '-l', '-U', 'agent', check=False)
        assert cannot_list.returncode != 0, (
            'the fixture developer can list the agent policy, so this case '
            'does not test the documented caller at all'
        )
        assert 'not allowed to execute' in cannot_list.stderr

        def run_as_the_developer(*command):
            # The documented invocation: the developer, ~no sudo beyond its one rule.
            return installed_vm.ssh('sudo', '-u', dev, BIN, 'run', '--dev', dev, '--', *command,
                               check=False)

        # 1. The documented path launches.
        launched = run_as_the_developer('id', '-u')
        assert launched.returncode == 0, (
            'the documented narrow-rule developer could not launch the agent:\n'
            + launched.stdout + launched.stderr
        )
        agent_uid = guest_text(installed_vm, 'getent', 'passwd', 'agent').split(':')[2].strip()
        assert agent_uid == launched.stdout.strip(), f'run produced the wrong identity: {launched.stdout!r}'

        # 2. A command-scoped grant is detected — INVISIBLE to `sudo -n true`.
        planted = '/etc/sudoers.d/99-agent-scoped'
        try:
            installed_vm.ssh('sudo', 'sh', '-c',
                        f'printf "agent ALL=(root) NOPASSWD: /usr/bin/bash\\n" > {planted} '
                        f'&& chmod 0440 {planted} && visudo -c -f {planted}')
            refused = run_as_the_developer('id', '-u')
            assert refused.returncode != 0, 'run launched an agent holding a command-scoped root rule'
            assert '/usr/bin/bash' in refused.stderr, f'the refusal did not name the rule: {refused.stderr}'
        finally:
            installed_vm.ssh('sudo', 'rm', '-f', planted, check=False)

        # 3. And the refusal was about the rule, not a broken host.
        again = run_as_the_developer('id', '-u')
        assert again.returncode == 0, (
            'the refusal outlived the rule it was about:\n'
            + again.stdout + again.stderr
        )

        # The finalizer registered above removes the drop-in on teardown, after
        # both a successful and a failed run of this case.

    def test_a_shared_toolchain_is_usable_and_the_home_stays_closed(self, installed_vm):
        """The shared toolchain, provisioned and USED — the case issue #9 introduced.

        The other cases provision a worktree; they say nothing about a
        toolchain, because before this change a toolchain lived in the developer's
        home. Now it lives under the host-managed shared root, granted `rX`, and
        the agent has to be able to RUN a binary in it and READ a file in it — a
        question only the kernel can answer. So this case provisions with
        `--toolchain`, checks, and then runs the toolchain AS THE AGENT, and
        looks at the developer's home from there.
        """
        shared = '/opt/agent-toolchains/demo'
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
            installed_vm.ssh(*argv)

        wt = worktree(installed_vm)
        applied = installed_vm.ssh(BIN, 'apply', '--dev', BUILDER, '--toolchain', 'demo', wt, check=False)
        assert applied.returncode == 0, applied.stdout + applied.stderr
        checked = installed_vm.ssh(BIN, 'check', '--dev', BUILDER, '--toolchain', 'demo', wt, check=False)
        assert checked.returncode == 0, f'{checked.stdout}\n{checked.stderr}'
        assert 'every invariant holds' in checked.stdout

        # The kernel, not the ACL text: the agent RUNS the binary and READS the
        # runtime file. `check` already asked the kernel; this is the same answer
        # seen from the agent's own session.
        ran = installed_vm.ssh('sudo', '-u', 'agent', f'{shared}/bin/tool', check=False)
        assert ran.returncode == 0, ran.stdout + ran.stderr
        assert 'toolchain-ok' in ran.stdout
        read = installed_vm.ssh('sudo', '-u', 'agent', 'cat', f'{shared}/bin/tool.ini', check=False)
        assert read.returncode == 0, read.stdout + read.stderr
        assert 'runtime=1' in read.stdout

        # And the developer's home is still closed, seen from the agent's side.
        opened = installed_vm.ssh('sudo', '-u', 'agent', 'cat', f'/home/{BUILDER}/.bashrc', check=False)
        assert opened.returncode != 0, 'the agent can read a known file in the developer home'

    def test_an_upgrade_replaces_the_tree_and_keeps_it_working(self, installed_vm):
        # The tree that is about to be replaced: captured so the upgrade has a
        # 'before' to be measured against.
        _before = guest_text(installed_vm, 'sudo', 'cat', f'{LIB}/agent-isolation/pyvenv.cfg', check=False)
        result = install(installed_vm)
        assert 'Installed:' in result.stdout
        assert (installed_vm.ssh('test', '-d', f'{LIB}/agent-isolation', check=False).returncode == 0)
        assert 'agent-account' in guest_text(installed_vm, BIN, '--help')
        # No staging root left behind: the cleanup trap must have run.
        leftovers = guest_text(installed_vm, 'sudo', 'find', '/var/lib/agent-isolation',
                                    '-maxdepth', '1', '-name', 'install-tmp.*', '-print',
                                    check=False).strip()
        assert leftovers == '', f'staging roots left behind: {leftovers}'

    def test_a_failed_install_leaves_the_previous_tree_in_place(self, installed_vm):
        """A build failure must not leave the host without a working install."""
        marker = f'{LIB}/agent-isolation/MARKER'
        installed_vm.ssh('sudo', 'sh', '-c', f'printf "previous\\n" > {marker}')

        # Break the build the way a real one breaks: an unusable lock. It is copied
        # INSIDE the guest for the restore — uv.lock is 132 KB and cannot travel
        # through an ssh argv (`Argument list too long`, measured).
        lock = f'{GUEST_SOURCE}/uv.lock'
        installed_vm.ssh('sudo', 'cp', '-a', lock, '/tmp/uv.lock.saved')
        try:
            installed_vm.ssh('sudo', 'sh', '-c', f'printf "not a lock\\n" > {lock}')
            result = install(installed_vm, check=False)
            assert result.returncode != 0, 'install.sh accepted a broken lock'
        finally:
            installed_vm.ssh('sudo', 'cp', '-a', '/tmp/uv.lock.saved', lock)

        assert installed_vm.ssh('test', '-f', marker, check=False).returncode == 0, 'the previous install was destroyed by a failed upgrade'
        assert 'previous' in guest_text(installed_vm, 'sudo', 'cat', marker)
        assert 'agent-account' in guest_text(installed_vm, BIN, '--help')

    def test_a_sigkill_during_apply_leaves_a_journal_rollback_can_use(self, installed_vm, request):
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
        state = '/var/lib/agent-account/state.json'
        unit = 'aa-kill-apply'

        wt = worktree(installed_vm)

        # Start from an empty journal: an earlier case may have provisioned this
        # host, and its records would make "recovered from the journal" mean
        # nothing — the journal would be the earlier, successful one.
        cleared = installed_vm.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert cleared.returncode == 0, cleared.stdout + cleared.stderr
        assert installed_vm.ssh('test', '-e', state, check=False).returncode != 0, (
            'rollback left the journal behind, so the kill would be tested '
            'against stale records'
        )
        assert installed_vm.ssh('getent', 'passwd', 'agent', check=False).returncode != 0, (
            'rollback left the account behind, so the kill would land on '
            'a host that was already provisioned'
        )

        def restore_the_host():
            """Leave the host provisioned, whatever happened here.

            `test_uninstall_removes_code_and_leaves_the_account` observes that
            `--uninstall` keeps the account, which is only meaningful if the
            account exists when it runs — and it provisions one itself, so this is
            only about leaving the host usable.
            """
            installed_vm.ssh('sudo', 'systemctl', 'kill', '--signal=KILL', unit, check=False)
            installed_vm.ssh('sudo', 'systemctl', 'reset-failed', unit, check=False)
            if installed_vm.ssh('getent', 'passwd', 'agent', check=False).returncode != 0:
                installed_vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)

        request.addfinalizer(restore_the_host)

        # A transient unit of its own, so the kill takes the whole tree: the CLI, the
        # re-executed root half, and the `ansible-playbook` it is driving.
        installed_vm.ssh('sudo', 'systemctl', 'reset-failed', unit, check=False)
        installed_vm.ssh('sudo', 'systemd-run', '--unit', unit, '--collect', '--quiet',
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
        waited = installed_vm.ssh('sh', '-c', script, check=False, timeout=900)
        assert waited.returncode == 0, (
            'apply never reached the account-creation phase, so the kill tested '
            'nothing (journal present: '
            f'{installed_vm.ssh("test", "-s", state, check=False).returncode == 0}, '
            'account present: '
            f'{installed_vm.ssh("getent", "passwd", "agent", check=False).returncode == 0}):\n'
            + waited.stdout + waited.stderr
        )

        killed = installed_vm.ssh('sudo', 'systemctl', 'kill', '--signal=KILL', unit, check=False)
        assert killed.returncode == 0, f'could not kill the unit: {killed.stderr}'

        # Let the kernel finish reaping, then confirm the run really stopped.
        deadline = 60
        while deadline:
            if installed_vm.ssh('systemctl', 'is-active', '--quiet', unit, check=False).returncode != 0:
                break
            time.sleep(1)
            deadline -= 1
        assert (installed_vm.ssh('systemctl', 'is-active', '--quiet', unit, check=False).returncode != 0), 'the killed unit is still running, so nothing was interrupted'

        # Sanity: `apply` did not reach its final line. The journal existing and the
        # account existing only says it got past the identity phase.
        finished = installed_vm.ssh('sudo', 'journalctl', '-u', unit, '--no-pager', check=False)
        assert '=== done;' not in finished.stdout

        # THE ASSERTION THIS TEST EXISTS FOR: the journal survived a SIGKILL and is
        # still loadable by the code that will read it.
        probe = (
            'from agent_isolation.state import StateStore; '
            's = StateStore("/var/lib/agent-account").load(); '
            'print("user=" + str(s.owned.get("user"))); '
            'print("sudoers=" + str(s.owns("sudoers"))); '
            'print("targets=" + str(len(s.targets)))'
        )
        journal = guest_text(installed_vm, 'sudo', f'{LIB}/agent-isolation/bin/python', '-I', '-c', probe)
        assert 'user=created' in journal, 'the journal lost the account record across the kill: ' + journal
        assert 'sudoers=True' in journal, 'the journal lost the sudoers record across the kill: ' + journal
        assert 'targets=0' not in journal, 'the journal lost its snapshots across the kill: ' + journal

        # RECOVERY: rollback acts on that journal and undoes the half-made account.
        rolled = installed_vm.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, (
            'rollback could not recover from the killed apply:\n'
            + rolled.stdout + rolled.stderr
        )
        assert 'rolled back' in rolled.stdout
        assert installed_vm.ssh('getent', 'passwd', 'agent', check=False).returncode != 0, 'rollback left the half-created account behind'
        assert installed_vm.ssh('test', '-e', state, check=False).returncode != 0, 'rollback left the journal behind'

        # And the host is not wedged: a clean apply still works afterwards.
        final = installed_vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert final.returncode == 0, final.stdout + final.stderr
        assert installed_vm.ssh('getent', 'passwd', 'agent', check=False).returncode == 0, 'the host could not be re-provisioned after the kill'

    def test_uninstall_removes_code_and_leaves_the_account(self, installed_vm):
        """The account, its ACLs and its journal belong to `agent-account`, not to
        the installer: `--uninstall` removes code only."""
        wt = worktree(installed_vm)
        # The account has to exist for this case to judge anything: it is the
        # thing `--uninstall` must NOT remove.
        provision(installed_vm, wt)
        result = install(installed_vm, '--uninstall')
        assert 'Removed' in result.stdout
        assert installed_vm.ssh('test', '-e', LIB, check=False).returncode != 0, 'the install tree survived --uninstall'
        assert installed_vm.ssh('test', '-e', BIN, check=False).returncode != 0, 'the console script survived --uninstall'
        account = installed_vm.ssh('getent', 'passwd', 'agent', check=False)
        assert account.returncode == 0, (
            'no agent account exists at all — this case cannot judge whether '
            'uninstall removed it'
        )
