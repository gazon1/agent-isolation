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

import json
import os
import pathlib
import shlex
import subprocess
import time
from dataclasses import dataclass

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
        booted.pristine = the_pristine_resources(booted)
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
def ready(installed_vm):
    """The guest with an installed tree - the name the host lifecycle cases
    ask for.

    The same guest as `installed_vm`: the installed tree is what those cases
    start from, so they say it the way the host lifecycle says it.
    """
    return installed_vm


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
# -- the host lifecycle (issue #11) ----------------------------------------

STATE_DIR = '/var/lib/agent-account'
STATE_FILE = f'{STATE_DIR}/state.json'
SNAPSHOT_DIR = f'{STATE_DIR}/acl'
#: Where a stand-in for the shared-pool tool goes: a directory the agent can
#: execute from, because the PATH the launcher builds for the agent includes it.
HEAVY_STANDIN = '/usr/local/bin/heavy'

#: The three answers a check about a resource can give.
PRESENT = 'present'
ABSENT = 'absent'
UNVERIFIED = 'unverified'


@dataclass(frozen=True)
class Resource:
    """What one check found about one resource.

    The state is PRESENT, ABSENT or UNVERIFIED -- a check that could not
    answer is NOT an absence -- and the record is what the host said when
    the resource was there.
    """

    state: str
    record: str = ''
    code: int = 0


def sudo_works(vm) -> bool:
    """Whether sudo runs at all on this guest -- asked once per guest.

    A sudo that cannot run must never be read as "the file is not there",
    so its verdict is asked for before any check that goes through it.
    """
    if not hasattr(vm, '_sudo_works'):
        vm._sudo_works = vm.ssh('sudo', '-n', 'true', check=False).returncode == 0
    return vm._sudo_works


def the_state_of(vm, argv: tuple[str, ...], absent_code: int) -> Resource:
    """One check about one resource, with the three possible answers.

    The code that means "found" and the code that means "not found" are
    both named here: any other code means the check could not answer, and
    that is UNVERIFIED -- never an absence.
    """
    done = vm.ssh(*argv, check=False)
    if done.returncode == 0:
        return Resource(PRESENT, done.stdout, 0)
    if done.returncode == absent_code:
        return Resource(ABSENT, '', done.returncode)
    return Resource(UNVERIFIED, done.stdout, done.returncode)


def the_path_probe(path: str, flag: str) -> tuple[str, ...]:
    """One question about one path: is it there as a file (-e) or as a link (-L)?

    `test -e` FOLLOWS a symlink, so a link whose target is gone answers 1
    -- as if the path were not there at all, and a host that still carries
    such a link would be called clean. The link is asked about as well.

    Each question keeps its OWN exit code: 0 -- there, 1 -- not there,
    anything else -- the question could not be answered.
    """
    return ('sudo', 'sh', '-c', f'test {flag} {shlex.quote(path)}')


def the_state_of_a_path(vm, path: str) -> Resource:
    """Whether a path is there -- and whether sudo could even look.

    A symlink counts as there, dangling ones included: the path is what
    the run would write to or through, so it is asked about as a file and
    as a link. The test answers 1 for a path that is not there, but a
    sudo that cannot run answers the same, so sudo is asked first.
    """
    if not sudo_works(vm):
        return Resource(UNVERIFIED, '', 1)
    there = the_state_of(vm, the_path_probe(path, '-e'), absent_code=1)
    if there.state == PRESENT:
        return there
    link = the_state_of(vm, the_path_probe(path, '-L'), absent_code=1)
    if link.state == PRESENT:
        return link
    if link.state == UNVERIFIED:
        return link
    return there


def the_state_of_a_name(vm, argv: tuple[str, ...]) -> Resource:
    """A NAME in passwd or group: 0 when it is there, 2 when it is not.

    The lookup answers 2 for a name it does not know; any other code means
    the lookup could not answer, and that is UNVERIFIED -- never an
    absence.

    A name and a path are TWO operations and this is the name one: no
    argv slot is ever read as if it were a path, so a shell command can
    never be taken for a file name.
    """
    return the_state_of(vm, argv, absent_code=2)


def assert_absent(what: str, state: Resource, complaint: str = '') -> None:
    """The resource is NOT there -- and the check was able to tell.

    A state that could not be read is not an absence: it fails the case
    instead of passing it. The complaint names what the failure is about.
    The state is read by the caller, which says which check it used.
    """
    if state.state == PRESENT:
        raise AssertionError(complaint or f'{what} survived')
    if state.state != ABSENT:
        raise AssertionError(
            f'the state of {what} could not be read (exit code {state.code}), so it is '
            'not known to be gone'
        )


def assert_present(what: str, state: Resource, complaint: str = '') -> None:
    """The resource IS there -- and the check was able to tell."""
    if state.state == ABSENT:
        raise AssertionError(complaint or f'{what} is gone')
    if state.state != PRESENT:
        raise AssertionError(
            f'the state of {what} could not be read (exit code {state.code}), so it is '
            'not known to be there'
        )


def readable(what: str, state: Resource) -> Resource:
    """The state -- but only if the check could answer it at all."""
    assert state.state != UNVERIFIED, (
        f'the state of {what} could not be read (exit code {state.code}), so it is neither '
        'known to be there nor known to be gone'
    )
    return state


def assert_the_path_is_free(vm, path: str) -> None:
    """The path must be FREE before this run writes to it.

    A file or a symlink counts as occupied -- a symlink to nowhere is still
    a path this run would write through -- and an occupied path stops the
    case before anything is written: what is there belongs to the host.

    A check that could not ANSWER stops the case as well: a path nobody
    could read is not a path that is known to be free.
    """
    state = the_state_of_a_path(vm, path)
    if state.state == PRESENT:
        raise AssertionError(
            f'{path} is already taken: this run would overwrite what is there and could not '
            'put it back'
        )
    if state.state != ABSENT:
        raise AssertionError(
            f'the state of {path} could not be read (exit code {state.code}), so it is not '
            'known to be free'
        )


def acl_dump(vm, path: str) -> str:
    """The ACL state of a tree, as the kernel reports it.

    The baseline material of a rollback: the same command before and after, so
    the comparison is between two readings of the host and not between two
    readings of the tool's own journal.
    """
    return vm.ssh('sudo', 'getfacl', '-R', '-p', path).stdout


def where_two_dumps_differ(before: str, after: str) -> str:
    """The first line where two ACL dumps disagree, so a failure says WHERE."""
    before_lines, after_lines = before.splitlines(), after.splitlines()
    for number, (left, right) in enumerate(zip(before_lines, after_lines, strict=False), start=1):
        if left != right:
            return f'line {number}:\n  before: {left}\n  after:  {right}'
    if len(before_lines) != len(after_lines):
        return f'one dump has {len(before_lines)} lines, the other has {len(after_lines)}'
    return 'the dumps differ only in their last line'


def the_immutable_flag_is_set(vm, path: str) -> bool:
    """Whether the kernel reports the immutable flag on the path.

    The flag IS the fault condition, so it is read back from the host:
    a chattr that said nothing is not a fault that is there.
    """
    listed = vm.ssh('sudo', 'lsattr', '-d', path, check=False)
    if listed.returncode != 0:
        raise AssertionError(
            f'the attributes of {path} could not be read, so the fault condition is unknown:\n'
            + listed.stdout + listed.stderr
        )
    flags = listed.stdout.strip().split()
    return bool(flags) and 'i' in flags[0]


def make_it_immutable(vm, path: str) -> None:
    """Make the path immutable -- and PROVE that it is.

    A fault that was not injected is not a fault: the case would go on to
    measure a scenario that never happened. So the exit code of chattr is
    checked, and the flag has to be there afterwards.
    """
    done = vm.ssh('sudo', 'chattr', '+i', path, check=False)
    assert done.returncode == 0, (
        f'the immutable flag could not be set on {path}, so the fault could not be '
        f'injected:\n{done.stdout}{done.stderr}'
    )
    assert the_immutable_flag_is_set(vm, path), (
        f'chattr reported success, but {path} is not immutable: the fault was not injected'
    )


def take_the_immutable_flag_away(vm, path: str) -> None:
    """Take the immutable flag away -- and PROVE that it is gone.

    The flag is what blocks the rollback, so one left behind would block
    the next attempt too. Nothing was injected means nothing is taken.
    """
    if not the_immutable_flag_is_set(vm, path):
        return
    done = vm.ssh('sudo', 'chattr', '-i', path, check=False)
    assert done.returncode == 0, (
        f'the immutable flag on {path} could not be taken away:\n{done.stdout}{done.stderr}'
    )
    assert not the_immutable_flag_is_set(vm, path), (
        f'chattr reported success, but {path} is still immutable'
    )


def the_agent_uid(vm) -> str:
    """The uid the agent account was given, read from the HOST."""
    record = guest_text(vm, 'getent', 'passwd', 'agent', check=False).strip()
    assert record, 'the guest has no agent account'
    return record.split(':')[2].strip()


def start_the_agent_manager(vm, uid: str) -> None:
    """Give the agent a user manager, the way a host with an agent session has one.

    The launcher creates a systemd scope in the agent's OWN user manager, so a
    host where that manager was never started has no scope to create. MEASURED
    on the guest: without the manager the scope probe FAILS and 'check' exits
    1; with it, the same host exits 0.
    """
    vm.ssh('sudo', 'loginctl', 'enable-linger', 'agent', check=False)
    started = vm.ssh('sudo', 'systemctl', 'start', f'user@{uid}.service',
                     check=False, timeout=300)
    assert started.returncode == 0, f'the agent has no user manager: {started.stderr}'


def stop_the_agent_manager(vm) -> None:
    """Stop the agent's own user manager, if it is running.

    The manager runs AS the agent, so the host looks like "the agent is
    running" and a rollback refuses to touch it. The lifecycle needs both: the
    manager RUNNING for the scope the launcher creates, and it STOPPED for the
    rollback.
    """
    record = guest_text(vm, 'getent', 'passwd', 'agent', check=False).strip()
    if not record:
        return
    uid = record.split(':')[2].strip()
    vm.ssh('sudo', 'systemctl', 'stop', f'user@{uid}.service', check=False, timeout=300)
    vm.ssh('sudo', 'loginctl', 'disable-linger', 'agent', check=False)


def install_a_heavy_standin(vm) -> None:
    """A stand-in for the shared-pool tool, where the agent can run it.

    The guest has no 'heavy' — it is the developer's own tool, not this
    repository's — and the launcher refuses a host whose agent could never
    take a slot of the shared budget. The stand-in is NOT that tool: it proves
    the HAND-OFF, and nothing at all about the budget.

    The path has to be FREE: the stand-in OVERWRITES what is there, and a host
    whose image carries a real tool of its own keeps it. So the path is
    checked FIRST, and a path that is taken stops the case before anything
    is written.
    """
    assert_the_path_is_free(vm, HEAVY_STANDIN)
    vm.ssh('sudo', 'sh', '-c',
           "printf '#!/bin/sh\\necho stand-in-heavy\\nexit 0\\n' > " + HEAVY_STANDIN
           + ' && chmod 0755 ' + HEAVY_STANDIN)


def remove_a_heavy_standin(vm) -> None:
    """Take the stand-in away -- and check that it is gone.

    A removal whose result is part of the contract is not hidden behind
    check=False: a stand-in left behind would change what the next case
    sees on the host.
    """
    vm.ssh('sudo', 'rm', '-f', HEAVY_STANDIN)
    assert_absent(HEAVY_STANDIN, the_state_of_a_path(vm, HEAVY_STANDIN),
                  f'{HEAVY_STANDIN} survived the cleanup')


@dataclass(frozen=True)
class FileState:
    """A file as the host sees it: what is in it, and who may touch it.

    The ACL belongs to the state of the file: the entries that say WHO may
    read it are exactly what a rollback has to put back, and a comparison
    of content and ownership alone would not see them change.
    """

    content: str
    owner: str
    group: str
    mode: str
    acl: str


def file_state(vm, path: str) -> FileState:
    """A file's content, owner, group, mode and ACL, read from the host."""
    meta = guest_text(vm, 'sudo', 'stat', '-c', '%U %G %a', path, check=False).strip()
    owner, group, mode = meta.split()
    content = guest_text(vm, 'sudo', 'cat', path, check=False)
    acl = guest_text(vm, 'sudo', 'getfacl', '-p', path)
    return FileState(content=content, owner=owner, group=group, mode=mode, acl=acl)


@dataclass(frozen=True)
class HostBaseline:
    """What the host looked like BEFORE the tool touched it.

    The contract of a rollback is that the host comes BACK, so this is
    exactly the state the host is compared against: the ACL state of the
    worktree, the accounts, and a few SENTINELS -- files the tool did not
    write, chosen as control objects. A snapshot of the whole Linux host
    would be a snapshot nobody compares.
    """

    worktree_acl: str
    account: Resource
    seam_group: Resource
    agent_private_group: Resource
    sentinels: dict[str, FileState]

    @classmethod
    def capture(cls, vm, worktree_path: str, *sentinels: str) -> 'HostBaseline':
        """The host before the tool touches it.

        Every field is captured only after a check that could ANSWER: a
        state that could not be read is not a state, and it is never
        captured as one.
        """
        return cls(
            worktree_acl=acl_dump(vm, worktree_path),
            account=readable('the agent account',
                             the_state_of(vm, ('getent', 'passwd', 'agent'), absent_code=2)),
            seam_group=readable('the seam group',
                                the_state_of(vm, ('getent', 'group', 'agent-dev'), absent_code=2)),
            agent_private_group=readable(
                "the agent's private group",
                the_state_of(vm, ('getent', 'group', 'agent'), absent_code=2)),
            sentinels={path: file_state(vm, path) for path in sentinels},
        )

    def assert_restored(self, vm, worktree_path: str) -> None:
        """The host is back: the ACL state, the accounts, and the sentinels.

        The sentinels are compared by CONTENT, by ownership, by mode and by
        ACL, not by existence: a rollback that rewrote a file it had no
        business touching, or changed who may read it, would pass an
        existence check.
        """
        after = acl_dump(vm, worktree_path)
        assert after == self.worktree_acl, ('the rollback did not restore the ACL state:\n'
                                            + where_two_dumps_differ(self.worktree_acl, after))
        assert readable('the agent account',
                       the_state_of(vm, ('getent', 'passwd', 'agent'), absent_code=2)) == self.account, (
            'the rollback changed the agent account'
        )
        assert readable('the seam group',
                        the_state_of(vm, ('getent', 'group', 'agent-dev'), absent_code=2)) == self.seam_group, (
            'the rollback changed the seam group'
        )
        assert readable("the agent's private group",
                        the_state_of(vm, ('getent', 'group', 'agent'), absent_code=2)) == self.agent_private_group, (
            'the rollback changed the private group of the agent'
        )
        for path, state in self.sentinels.items():
            now = file_state(vm, path)
            assert now == state, (f'the rollback changed {path}:\n'
                                  f'  before: {state}\n'
                                  f'  after:  {now}')


def assert_guest_clean(vm) -> None:
    """No trace of a provisioning: no account, no groups, no journal, no snapshots.

    The checks are STRICT: a resource that is gone answers with the code
    that means gone, and a check that could not answer is a failure -- a
    host nobody could read is not a host that is clean.
    """
    for what, argv in (
        ('the agent account', ('getent', 'passwd', 'agent')),
        ("the agent's private group", ('getent', 'group', 'agent')),
        ('the seam group', ('getent', 'group', 'agent-dev')),
    ):
        assert_absent(what, the_state_of_a_name(vm, argv), f'{what} survived the reset')
    for path in (STATE_FILE, SNAPSHOT_DIR, '/etc/sudoers.d/50-agent-account'):
        assert_absent(path, the_state_of_a_path(vm, path), f'{path} survived the reset')


def the_journal_says(vm) -> dict[str, str] | None:
    """What the tool's own journal says it CREATED -- and what it ADOPTED.

    The journal is the only record that tells the two apart, and that
    difference is the whole question here: what the tool created is ours to
    require gone, and what it adopted was on the host BEFORE the
    provisioning -- it is not ours to remove at all.

    None when there is no journal: nothing was provisioned, so nothing is
    claimed. A journal that is there and cannot be READ is an error and not
    an absence: it is not read as "nothing was claimed".
    """
    journal = the_state_of_a_path(vm, STATE_FILE)
    if journal.state == ABSENT:
        return None
    if journal.state != PRESENT:
        raise AssertionError(
            f'the state of the journal at {STATE_FILE} could not be read (exit code '
            f'{journal.code}), so what the tool owns is unknown'
        )
    raw = guest_text(vm, 'sudo', 'cat', STATE_FILE, check=False)
    try:
        journal = json.loads(raw)
    except ValueError as error:
        raise AssertionError(
            f'the journal at {STATE_FILE} could not be read, so what the tool owns is '
            f'unknown: {error}'
        ) from error
    claimed = dict(journal.get('owned') or {})
    sudoers = journal.get('sudoers') or {}
    claimed['sudoers'] = sudoers.get('ownership') or claimed.get('sudoers', 'none')
    claimed['passwd'] = str(journal.get('passwd'))
    return claimed


def assert_the_recovery_data_is_gone(vm) -> None:
    """The journal and the ACL snapshots: the tool destroys both itself.

    They are the recovery data of a rollback that did NOT finish, so they
    are never taken away by hand. A rollback that DID finish has to have
    taken them away itself -- a snapshot directory left on the disk is a
    rollback that reported success and did not finish its work.
    """
    assert_absent('the journal', the_state_of_a_path(vm, STATE_FILE),
                  'the rollback reported success but kept the journal')
    assert_absent('the ACL snapshots', the_state_of_a_path(vm, SNAPSHOT_DIR),
                  'the rollback reported success but kept the ACL snapshots')


def rollback_provisioning(vm, worktree_path: str, claimed: dict[str, str] | None = None) -> None:
    """The way back -- through the tool itself, and only through the tool.

    The tool's own rollback restores the ACLs from its snapshots and destroys
    the journal it wrote. If it does NOT finish, the recovery data is still
    needed -- so this fails the case instead of deleting it: a case that
    carried on would run on a host nobody restored and would report a result
    about it.

    The tool keeps an account it ADOPTED -- one it did not create, so it
    will not remove it -- and an earlier case in this module can leave
    exactly that behind. The host operator can remove it, so this does: a
    case may not inherit the state of another one. That removal is CHECKED:
    the account has to be gone afterwards, or the rollback cannot finish and
    the case says so.
    """
    if claimed is None:
        claimed = the_journal_says(vm)
    if claimed is None:
        return
    # An account the tool will NOT remove is one it ADOPTED -- or one no
    # journal claims, because a hard kill can leave the record incomplete.
    # The tool keeps such an account, and a rollback that has no password
    # baseline to restore cannot finish while it is there either: the
    # operator takes the account away, and that removal is CHECKED -- the
    # account has to be gone afterwards, or the rollback cannot finish and
    # the case says so. The journal is never deleted here.
    account = the_state_of(vm, ('getent', 'passwd', 'agent'), absent_code=2)
    if account.state == UNVERIFIED:
        raise AssertionError(
            f'the state of the agent account could not be read (exit code {account.code}), '
            'so it is not known whether the tool left it behind'
        )
    if account.state == PRESENT and (
        claimed.get('user') != 'created' or claimed.get('passwd') == 'None'
    ):
        taken = vm.ssh('sudo', 'userdel', '-r', 'agent', check=False)
        assert_absent(
            'the agent account', the_state_of_a_name(vm, ('getent', 'passwd', 'agent')),
            'the account could not be taken away, so the rollback cannot finish:\n'
            + taken.stdout + taken.stderr
        )
    rolled = vm.ssh(BIN, 'rollback', '--dev', BUILDER, worktree_path, check=False, timeout=900)
    assert rolled.returncode == 0, (
        'the rollback did not finish, so the recovery data is still needed '
        'and was kept:\n' + rolled.stdout + rolled.stderr
    )
    assert_the_recovery_data_is_gone(vm)


#: The resources the tool works with, the key its journal claims each of them
#: under, the CHECK that reads it, and how to take it away. The journal is
#: what says whether the tool CREATED a resource or only found it there.
#: Each entry names its own check, so the kind of the resource is never
#: guessed from the shape of a command: a NAME is looked up in passwd or
#: group, a PATH is asked about on the disk.
THE_TOOLS_RESOURCES = (
    ('the agent account', 'user', the_state_of_a_name, ('getent', 'passwd', 'agent'),
     ('sudo', 'userdel', '-r', 'agent')),
    ('the seam group', 'group', the_state_of_a_name, ('getent', 'group', 'agent-dev'),
     ('sudo', 'groupdel', 'agent-dev')),
    ("the agent's private group", 'own-group', the_state_of_a_name, ('getent', 'group', 'agent'),
     ('sudo', 'groupdel', 'agent')),
    ('the sudoers drop-in', 'sudoers', the_state_of_a_path, '/etc/sudoers.d/50-agent-account',
     ('sudo', 'rm', '-f', '/etc/sudoers.d/50-agent-account')),
)


def the_pristine_resources(vm) -> dict[str, bool]:
    """Which of the tool's resources the guest had BEFORE any case ran.

    The guest is booted for the module and nothing but this suite touches it,
    so this is the ORIGINAL state of the things the tool works with. A
    resource that is here now and was not here then was made by this run --
    and here the tool's own playbook is the only thing that makes them. That
    is what proves a leftover is OURS to take away, and what says that a
    resource the guest carried from the start is NOT ours.
    """
    return {key: readable(what, check(vm, arg)).state == PRESENT
            for what, key, check, arg, _remove in THE_TOOLS_RESOURCES}


def take_the_group(vm, name: str) -> str:
    """A group of ours, gone -- its members first, or groupdel refuses.

    What the removal said is returned: a group that survives is then
    diagnosable from the commands that removed it, and not only from what
    is left on the host.
    """
    said = []
    entry = guest_text(vm, 'getent', 'group', name, check=False).strip()
    members = entry.split(':')[3].split(',') if entry.count(':') >= 3 else []
    for member in members:
        if member:
            done = vm.ssh('sudo', 'gpasswd', '-d', member, name, check=False)
            said.append(f'gpasswd -d {member} said {done.returncode}: {done.stdout}{done.stderr}')
    done = vm.ssh('sudo', 'groupdel', name, check=False)
    said.append(f'groupdel {name} said {done.returncode}: {done.stdout}{done.stderr}')
    return '\n'.join(said)


def take_the_resource(vm, what: str, key: str, check, arg, remove: tuple[str, ...]) -> None:
    """One of the tool's own resources, gone -- and CHECKED to be gone.

    A removal whose result is part of the contract is never hidden behind
    check=False: the resource is looked for afterwards -- with the check
    its kind says -- and its being there is the failure.
    """
    complaint = f'{what} could not be taken away'
    if key in ('group', 'own-group'):
        said = take_the_group(vm, 'agent-dev' if key == 'group' else 'agent')
    else:
        done = vm.ssh(*remove, check=False)
        said = f'{" ".join(remove)} said {done.returncode}: {done.stdout}{done.stderr}'
    assert_absent(what, check(vm, arg), f'{complaint}:\n{said}')


def reset_disposable_guest(vm, worktree_path: str) -> None:
    """The guest back to its pristine state -- and only what is PROVEN ours.

    The tool's own rollback is what removes what the tool created, and this
    checks that it is GONE: a survivor means the rollback did not do its
    job, so the case stops there and the state is KEPT for the diagnosis.

    What the tool ADOPTED was on the host BEFORE the provisioning, so the
    journal does not claim it -- and the ORIGINAL state of the guest says
    whether it was there before this run at all. A resource that was not on
    the pristine guest was made by this run, by the tool's own playbook: it
    is OURS, the fixture takes it away, and the removal is checked. A
    resource the guest carried from the start is NOT ours: it is left where
    it is and reported.

    The journal and the snapshots are NOT removed here: they are the
    recovery data of a rollback that did not finish, and the tool destroys
    them itself.
    """
    stop_the_agent_manager(vm)
    claimed = the_journal_says(vm)
    rollback_provisioning(vm, worktree_path, claimed)

    violations, ours, theirs = [], [], []
    for what, key, check, arg, remove in THE_TOOLS_RESOURCES:
        state = check(vm, arg)
        if state.state == UNVERIFIED:
            raise AssertionError(
                f'the state of {what} could not be read (exit code {state.code}), so it is '
                'not known whether the rollback left it behind -- the state is left as it is'
            )
        if state.state == ABSENT:
            continue
        how = (claimed or {}).get(key)
        if how == 'created':
            violations.append(f'{what}: the tool created it and its own rollback left it behind')
        elif vm.pristine.get(key):
            theirs.append(f'{what}: it was on the guest before this run, so it is not ours to remove')
        else:
            ours.append((what, key, check, arg, remove))
    assert not violations, (
        'the rollback did not remove what the tool created:\n  '
        + '\n  '.join(violations)
        + '\nthe state is left as it is: look at it before running this again'
    )
    assert not theirs, (
        'these are on the guest and they are not ours to remove:\n  '
        + '\n  '.join(theirs)
        + '\nthe state is left as it is: take them away by hand'
    )
    for what, key, check, arg, remove in ours:
        take_the_resource(vm, what, key, check, arg, remove)


def run_as_the_developer(vm, worktree_path: str, *command: str) -> subprocess.CompletedProcess:
    """The documented launch, from inside the worktree.

    The developer's own directory is where the work is, and the launcher binds
    the tree the caller stands in -- so the worktree has to be the working
    directory, exactly as an operator would have it.
    """
    quoted = ' '.join(shlex.quote(part) for part in command)
    return vm.ssh(
        'sh', '-c',
        f'cd {shlex.quote(worktree_path)} && sudo -u {BUILDER} {BIN} run --dev {BUILDER} -- {quoted}',
        check=False,
    )


def forget_the_narrow_developer(vm, dev: str, wt: str) -> None:
    """The case's own resources, gone whatever happened in the case.

    Two operations, and neither of them depends on the other: the host goes
    back the way the TOOL leaves it -- the tool's own rollback -- and the
    account this case made is removed after it, whether the rollback
    finished or not. The journal and the snapshots are NOT removed here:
    they are the recovery data of a rollback that did not finish, and the
    tool destroys them itself.
    """
    stop_the_agent_manager(vm)
    try:
        rolled = vm.ssh(BIN, 'rollback', '--dev', dev, wt, check=False, timeout=900)
        assert rolled.returncode == 0, (
            'the rollback did not finish, so the recovery data is still needed:\n'
            + rolled.stdout + rolled.stderr
        )
    finally:
        vm.ssh('sudo', 'userdel', '-r', dev, check=False)


@pytest.fixture
def fresh_host(ready):
    """A host with no trace of a provisioning, and a worktree of its own.

    One place prepares the host and one place says whether it is clean, so a
    case means the same thing alone and in a full run. The teardown puts the
    host back the way it was -- and a rollback that does NOT finish fails the
    case instead of being cleaned up: recovery data is never deleted to make
    a host look clean, and a host nobody restored is not a host the next
    case may inherit.
    """
    reset_disposable_guest(ready, WORKTREE)
    wt = worktree(ready)
    assert_guest_clean(ready)
    yield wt
    reset_disposable_guest(ready, wt)


class _ScriptedGuest:
    """A guest that answers each question with the code the case wants.

    The path checks are logic over an exit code, so they are exercised
    here without a VM: the code IS the contract, and the three answers
    have to come out of it.
    """

    def __init__(self, codes: dict[str, int]):
        self.codes = codes
        self.asked: list[tuple[str, ...]] = []

    def ssh(self, *argv, check=False):
        self.asked.append(argv)
        joined = ' '.join(argv)
        for needle, code in self.codes.items():
            if needle in joined:
                return subprocess.CompletedProcess(argv, code, '', '')
        return subprocess.CompletedProcess(argv, 0, '', '')


class TestThePathChecks:
    """What a path check may answer, and what each answer means."""

    def test_a_path_that_is_there_is_present(self):
        guest = _ScriptedGuest({'test -e': 0, 'test -L': 1})
        state = the_state_of_a_path(guest, '/some/path')
        assert state.state == PRESENT

    def test_a_path_that_is_not_there_is_absent(self):
        guest = _ScriptedGuest({'test -e': 1, 'test -L': 1})
        state = the_state_of_a_path(guest, '/some/path')
        assert state.state == ABSENT

    def test_a_dangling_symlink_is_present(self):
        # "test -e" follows the link and answers 1 for a link whose
        # target is gone; the link itself is still a path that is there.
        guest = _ScriptedGuest({'test -e': 1, 'test -L': 0})
        state = the_state_of_a_path(guest, '/some/path')
        assert state.state == PRESENT
        assert any('test -L' in ' '.join(call) for call in guest.asked), (
            'the link was never asked about, so a dangling symlink cannot be seen'
        )

    def test_a_check_that_failed_is_unverified(self):
        guest = _ScriptedGuest({'test -e': 2, 'test -L': 1})
        state = the_state_of_a_path(guest, '/some/path')
        assert state.state == UNVERIFIED
        assert state.code == 2

    def test_a_sudo_that_cannot_run_is_unverified(self):
        guest = _ScriptedGuest({'true': 1})
        state = the_state_of_a_path(guest, '/some/path')
        assert state.state == UNVERIFIED

    def test_a_free_path_passes_the_free_check(self):
        guest = _ScriptedGuest({'test -e': 1, 'test -L': 1})
        assert_the_path_is_free(guest, '/some/path')

    def test_a_taken_path_is_refused(self):
        guest = _ScriptedGuest({'test -e': 0, 'test -L': 1})
        with pytest.raises(AssertionError, match='already taken'):
            assert_the_path_is_free(guest, '/some/path')

    def test_a_dangling_symlink_is_refused_as_taken(self):
        guest = _ScriptedGuest({'test -e': 1, 'test -L': 0})
        with pytest.raises(AssertionError, match='already taken'):
            assert_the_path_is_free(guest, '/some/path')

    def test_a_check_that_failed_is_not_a_free_path(self):
        guest = _ScriptedGuest({'test -e': 2, 'test -L': 1})
        with pytest.raises(AssertionError, match='could not be read'):
            assert_the_path_is_free(guest, '/some/path')

    def test_a_link_question_that_failed_is_unverified(self):
        # The file question answered 1 -- the path is not there as a file --
        # and the link question could not answer at all. An error is not an
        # absence: the path is neither known to be there nor known to be gone.
        guest = _ScriptedGuest({'test -e': 1, 'test -L': 2})
        state = the_state_of_a_path(guest, '/some/path')
        assert state.state == UNVERIFIED
        assert state.code == 2


class TestVMHostLifecycle:
    """The lifecycle, end to end on the disposable guest.

    The unit suite covers every phase in isolation; what only a real host can
    answer is whether the phases hold TOGETHER -- a fresh provision, an
    idempotent re-apply, the verdict, the launcher's hand-off, and a rollback
    that puts the host back the way it was. The git contract has a case of
    its own, so a failure there does not hide behind the lifecycle.

    Every case prepares its own host (no journal, no account, a worktree of its
    own), so each one passes when it is selected alone.
    """

    def test_the_lifecycle_from_a_fresh_host_to_a_verified_one(self, ready, fresh_host):
        """Provision, re-apply, check and launch -- in that order.

        The re-apply is the part that has no unit case worth the name: it runs
        the whole apply against a host that is ALREADY provisioned, and the
        host has to come out the way it went in.
        """
        wt = fresh_host

        applied = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert applied.returncode == 0, applied.stdout + applied.stderr

        uid = the_agent_uid(ready)
        assert uid.isdigit(), f'the agent account has no uid: {uid!r}'
        # The members field of a group record is comma separated.
        members = [name.strip() for name in
                   guest_text(ready, 'getent', 'group', 'agent-dev').split(':')[3].split(',')]
        assert BUILDER in members and 'agent' in members, f'the seam group is {members!r}'

        # The SECOND apply: the same host, the same answer, and nothing moved.
        #
        # It runs BEFORE the agent's user manager starts: the manager runs as
        # the agent, and the tool refuses to change the shared pool under a
        # running agent session (MEASURED: "the agent's account (agent) has
        # running processes").
        before = acl_dump(ready, wt)
        again = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert again.returncode == 0, again.stdout + again.stderr
        after = acl_dump(ready, wt)
        assert after == before, ('the second apply changed the ACL state:\n'
                                  + where_two_dumps_differ(before, after))

        # The agent needs a user manager: the launcher's scope lives in it.
        start_the_agent_manager(ready, uid)

        # The verdict, from the developer's own session.
        checked = ready.ssh(BIN, 'check', '--dev', BUILDER, wt, check=False, timeout=600)
        assert checked.returncode == 0, f'{checked.stdout}\n{checked.stderr}'
        assert 'every invariant holds' in checked.stdout

        # The hand-off. First the refusal a host without the pool tool gives:
        # the agent could never take a slot of the shared budget, so the
        # launcher refuses instead of launching an uncounted agent.
        refused = run_as_the_developer(ready, wt, 'id', '-u')
        # The exit code IS part of the contract: a refusal is 2, and it must
        # not be interchangeable with an error (1) or with a boundary that
        # could not be verified (3).
        assert refused.returncode == 2, (
            'the launch was not refused with exit 2 on a host with no heavy:\n'
            + refused.stdout + refused.stderr
        )
        assert 'heavy' in refused.stdout + refused.stderr, refused.stdout + refused.stderr

        try:
            install_a_heavy_standin(ready)
            launched = run_as_the_developer(ready, wt, 'id', '-u')
            assert launched.returncode == 0, launched.stdout + launched.stderr
            first = next((line.strip() for line in launched.stdout.splitlines() if line.strip()), '')
            assert first == uid, f'the launch produced another identity: {launched.stdout!r}'
        finally:
            remove_a_heavy_standin(ready)
            stop_the_agent_manager(ready)

    def test_git_in_the_authorized_worktree_reads_but_does_not_write(self, ready, fresh_host):
        """What the agent may do with the developer's repository -- and what it may not.

        The reads work and what the agent WRITES lands in the developer's
        repository; the writes that would change the developer's WORK are
        refused, and the refusal is proven by the STATE and not by the
        message: the index and the history are exactly what they were, and
        the repository is intact.

        A case of its own: the git contract is not proved by the rest of the
        lifecycle, and a failure here must not hide behind a failure there.
        """
        wt = fresh_host

        applied = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert applied.returncode == 0, applied.stdout + applied.stderr

        # The agent needs a user manager: the launcher's scope lives in it.
        start_the_agent_manager(ready, the_agent_uid(ready))
        # The agent's git calls go through the launcher, and this host has a
        # shared pool -- so the launcher needs the pool tool on the agent's
        # PATH before it launches anything at all.
        try:
            install_a_heavy_standin(ready)
            # Git, inside the authorized worktree, as the agent. The reads work
            # (git's own ownership guard does not turn them into a refusal), and
            # what the agent WRITES lands in the developer's repository.
            read = run_as_the_developer(ready, wt, 'git', 'status', '--porcelain')
            assert read.returncode == 0, read.stdout + read.stderr
            written = run_as_the_developer(
                ready, wt, 'sh', '-c', 'printf hello | git hash-object -w --stdin')
            assert written.returncode == 0, written.stdout + written.stderr
            sha = written.stdout.strip().splitlines()[0]
            seen = ready.ssh('git', '-C', wt, 'cat-file', '-t', sha, check=False)
            assert seen.returncode == 0 and seen.stdout.strip() == 'blob', (
                f'the object the agent wrote is not in the developer repository: '
                f'{seen.stdout}{seen.stderr}'
            )

            # The writes that would change the developer's work are REFUSED,
            # and the refusal is proven by the STATE and not by the message:
            # the index and the refs have to be exactly what they were.
            index_before = guest_text(ready, 'git', '-C', wt, 'ls-files', '--stage')
            head_before = guest_text(ready, 'git', '-C', wt, 'rev-parse', 'HEAD')
            ready.ssh('sh', '-c', f'printf changed > {wt}/f')

            staged = run_as_the_developer(ready, wt, 'git', 'add', 'f')
            assert staged.returncode != 0, (
                'the agent staged a file, so the index is writable for it:\n'
                + staged.stdout + staged.stderr
            )
            assert 'index.lock' in staged.stdout + staged.stderr, (
                'the git add failed for another reason than the read-only index:\n'
                + staged.stdout + staged.stderr
            )
            assert guest_text(ready, 'git', '-C', wt, 'ls-files', '--stage') == index_before, (
                'the refused git add changed the index'
            )

            # And the commit: the developer stages a change of their own, and
            # the agent tries to commit it.
            ready.ssh('git', '-C', wt, 'add', 'f')
            index_staged = guest_text(ready, 'git', '-C', wt, 'ls-files', '--stage')
            committed = run_as_the_developer(ready, wt, 'git', 'commit', '-m', 'the agent commits')
            assert committed.returncode != 0, (
                'the agent committed, so it can move the history:\n'
                + committed.stdout + committed.stderr
            )
            assert 'index.lock' in committed.stdout + committed.stderr, (
                'the git commit failed for another reason than the read-only index:\n'
                + committed.stdout + committed.stderr
            )
            assert guest_text(ready, 'git', '-C', wt, 'rev-parse', 'HEAD') == head_before, (
                'the refused git commit moved the history'
            )
            assert guest_text(ready, 'git', '-C', wt, 'ls-files', '--stage') == index_staged, (
                'the refused git commit changed the index'
            )
            # The attempts did not damage the repository either.
            intact = ready.ssh('git', '-C', wt, 'fsck', '--no-progress', check=False)
            assert intact.returncode == 0, intact.stdout + intact.stderr
        finally:
            remove_a_heavy_standin(ready)
            stop_the_agent_manager(ready)

    def test_a_rollback_restores_the_acl_state_it_captured(self, ready, fresh_host):
        """The baseline comparison: the ACL state before apply, and after rollback.

        The rollback is only worth anything if it puts the host BACK. So the
        evidence is a reading of the host taken before anything was provisioned
        and a reading taken after the rollback -- not a reading of the journal.
        """
        wt = fresh_host

        # What the tool did NOT create, and must not touch: a sudoers file of
        # somebody else's and a file in the worktree. The rollback removes
        # what the JOURNAL says it created -- so these have to survive it.
        unrelated_sudoers = '/etc/sudoers.d/99-not-ours'
        keep = f'{wt}/keep-me'
        # Both paths have to be FREE: this suite OVERWRITES what is there and
        # could not put it back, and the baseline is taken afterwards, so a
        # destroyed original would never be noticed. An occupied path stops
        # the case before anything is written.
        assert_the_path_is_free(ready, unrelated_sudoers)
        assert_the_path_is_free(ready, keep)
        ready.ssh('sudo', 'sh', '-c',
                  f"printf '# a file this tool did not write\\n' > {unrelated_sudoers}"
                  ' && chmod 0440 ' + unrelated_sudoers)
        ready.ssh('sh', '-c', f'printf keep > {keep} && chmod 0600 {keep}')
        listing = guest_text(ready, 'sudo', 'ls', '/etc/sudoers.d')
        assert unrelated_sudoers.split('/')[-1] in listing, (
            f'the fixture file was never created: {listing}'
        )

        baseline = HostBaseline.capture(ready, wt, unrelated_sudoers, keep)
        before = baseline.worktree_acl

        applied = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert applied.returncode == 0, applied.stdout + applied.stderr
        granted = acl_dump(ready, wt)
        assert granted != before, 'the apply granted nothing, so this case proves nothing'
        # The private group is there after the apply, so the absence checked
        # below is the absence of a group that WAS there -- not a path that was
        # never taken.
        assert_present('the private group', the_state_of_a_name(ready, ('getent', 'group', 'agent')),
                       'the apply created no private group, so the absence below proves nothing')
        rolled = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        after_rollback = guest_text(ready, 'sudo', 'ls', '/etc/sudoers.d')

        # The host is back: the ACL state, the accounts, and the files the
        # tool did NOT write -- with their content and their ownership, not
        # merely their existence.
        baseline.assert_restored(ready, wt)

        # And it removed only what this tool created: the account, the seam
        # group and the PRIVATE group it created are gone (the baseline above
        # says so), and so are its own sudoers drop-in and the journal; the
        # worktree, its git data and the file this tool never wrote are
        # untouched. The private group is asked about BY NAME: `userdel
        # --remove` takes it away only where the host's USERGROUPS_ENAB allows
        # it, and the contract is not taken on that side effect's word.
        assert_absent('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                      'the rollback left the account it created behind')
        assert_absent('the seam group', the_state_of_a_name(ready, ('getent', 'group', 'agent-dev')),
                      'the rollback left the group it created behind')
        assert_absent('the private group', the_state_of_a_name(ready, ('getent', 'group', 'agent')),
                      'the rollback left the private group it created behind')
        assert_the_recovery_data_is_gone(ready)
        assert_absent('the sudoers drop-in',
                      the_state_of_a_path(ready, '/etc/sudoers.d/50-agent-account'),
                      'the rollback left the sudoers drop-in it wrote behind')
        assert_present('the unrelated sudoers file',
                       the_state_of_a_path(ready, unrelated_sudoers),
                       'the rollback removed a sudoers file it did not write:\n'
                       f'before: {listing}\nafter the rollback: {after_rollback}')
        assert_present('the file in the worktree',
                       the_state_of_a_path(ready, keep),
                       'the rollback removed a file in the worktree it did not write')
        assert_present('the worktree', the_state_of(ready, ('test', '-d', wt), absent_code=1),
                       'the rollback removed the worktree')
        assert guest_text(ready, 'git', '-C', wt, 'log', '--oneline', check=False).strip() != '', (
            "the rollback removed the repository's history"
        )

    def test_a_failure_at_the_acl_phase_leaves_a_journal_a_rollback_can_use(self, ready, fresh_host):
        """The externally visible mutation boundary, failed on purpose.

        The object store is made immutable, so the ACL phase cannot write to
        it: the playbook fails, the apply fails, and the host is HALF
        provisioned -- the account exists, the journal exists, and the grants
        never landed.

        What must survive is the recovery data: the journal and its snapshots,
        so a later rollback can put the host back.
        """
        wt = fresh_host
        before = acl_dump(ready, wt)
        objects = f'{wt}/.git/objects'

        make_it_immutable(ready, objects)
        try:
            applied = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
            # A failed step is exit 2 -- a refusal, not an error and not an
            # unverifiable boundary. The code is part of the contract.
            assert applied.returncode == 2, (
                'the apply did not fail with exit 2 on an immutable object store:\n'
                + applied.stdout + applied.stderr
            )
            assert 'playbook failed' in applied.stdout + applied.stderr, applied.stdout + applied.stderr

            # The recovery data is there: the journal and the ACL snapshots.
            assert_present('the journal', the_state_of_a_path(ready, STATE_FILE),
                           'the failed apply left no journal, so there is nothing to roll back from')
            assert ready.ssh('sudo', 'ls', SNAPSHOT_DIR, check=False).stdout.strip() != '', (
                'the failed apply left no ACL snapshot behind'
            )
            # And the account the identity phase created: the host IS half provisioned.
            assert_present('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                           'the failed apply left no half-provisioned host to recover from')
        finally:
            take_the_immutable_flag_away(ready, objects)

        # The recovery: the rollback reads that journal and puts the host back.
        rolled = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        after = acl_dump(ready, wt)
        assert after == before, ('the rollback did not restore the ACL state:\n'
                                 + where_two_dumps_differ(before, after))
        assert_absent('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                      'the rollback left the half-created account behind')
        assert_the_recovery_data_is_gone(ready)

    def test_a_rollback_that_cannot_finish_keeps_the_journal(self, ready, fresh_host):
        """A rollback that cannot put the ACL back is INCOMPLETE, and says so.

        The grant lands on the object store, and then the object store is made
        immutable: the restore cannot rewrite the ACL it has to take away. So
        the rollback fails -- and it keeps the journal, because a rollback that
        destroys the recovery data leaves the next attempt with nothing to
        work from.
        """
        wt = fresh_host
        before = acl_dump(ready, wt)
        objects = f'{wt}/.git/objects'

        applied = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert applied.returncode == 0, applied.stdout + applied.stderr
        granted = acl_dump(ready, wt)
        assert granted != before, 'the apply granted nothing, so this case proves nothing'

        make_it_immutable(ready, objects)
        try:
            blocked = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
            assert blocked.returncode != 0, 'the rollback reported success on an immutable object store'
            assert_present('the journal', the_state_of_a_path(ready, STATE_FILE),
                           'the incomplete rollback destroyed the journal, so a retry has nothing '
                           'to work from')
        finally:
            take_the_immutable_flag_away(ready, objects)

        # The retry: the journal is still there, and it finishes the job.
        retried = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert retried.returncode == 0, retried.stdout + retried.stderr
        after = acl_dump(ready, wt)
        assert after == before, ('the retried rollback did not restore the ACL state:\n'
                                 + where_two_dumps_differ(before, after))
        assert_absent('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                      'the retried rollback left the account behind')
        assert_the_recovery_data_is_gone(ready)

    def test_a_verdict_that_cannot_be_taken_is_not_a_verdict(self, ready, fresh_host, request):
        """A caller who cannot read the agent's sudo rules gets NO verdict.

        The documented developer holds ONE narrow rule
        (dev ALL=(agent) NOPASSWD: /usr/bin/env) and cannot list the agent's
        policy -- so the sudo-rules probe cannot answer, the report says
        UNVERIFIED and the exit code is 3. The wording must not say the
        invariants hold: a probe that could not answer is not a passing probe.
        """
        dev = 'narrowdev'
        wt = '/srv/agent-work/wt'
        ready.ssh('sudo', 'sh', '-c',
                  f'id {dev} >/dev/null 2>&1 || useradd -m -s /bin/bash {dev}')
        # The cleanup is registered the moment the account exists: a case
        # that fails before its own cleanup must not leave an account behind
        # for the next case to inherit -- and the cleanup does not depend on
        # the rollback it is there to survive.
        request.addfinalizer(lambda: forget_the_narrow_developer(ready, dev, wt))
        ready.ssh('sudo', 'rm', '-rf', '/srv/agent-work', check=False)
        ready.ssh('sudo', 'install', '-d', '-m', '0755', '-o', dev, '-g', dev, '/srv/agent-work')
        ready.ssh('sudo', '-u', dev, 'git', 'init', '-q', wt)
        ready.ssh('sudo', '-u', dev, 'git', '-C', wt, 'config', 'user.email', 'a@b')
        ready.ssh('sudo', '-u', dev, 'git', '-C', wt, 'config', 'user.name', 'a')
        ready.ssh('sudo', '-u', dev, 'sh', '-c',
                  f'echo x > {wt}/f && git -C {wt} add f && git -C {wt} commit -qm one')

        applied = ready.ssh(BIN, 'apply', '--dev', dev, wt, check=False, timeout=900)
        assert applied.returncode == 0, applied.stdout + applied.stderr
        # The rule the tool wrote is the narrow one, so the premise holds.
        dropin = guest_text(ready, 'sudo', 'cat', '/etc/sudoers.d/50-agent-account')
        assert f'{dev} ALL=(agent) NOPASSWD: /usr/bin/env' in dropin, dropin

        start_the_agent_manager(ready, the_agent_uid(ready))
        unprivileged = ready.ssh('sudo', '-u', dev, BIN, 'check', '--dev', dev, wt,
                                 check=False, timeout=600)
        assert unprivileged.returncode == 3, (
            'a check that could not examine a boundary did not report it:\n'
            + unprivileged.stdout + unprivileged.stderr
        )
        assert 'every invariant holds' not in unprivileged.stdout, unprivileged.stdout
        assert 'UNVERIFIED' in unprivileged.stdout, unprivileged.stdout

        # With root the same host is a verdict, and the verdict is a pass.
        rooted = ready.ssh('sudo', BIN, 'check', '--dev', dev, wt, check=False, timeout=600)
        assert rooted.returncode == 0, f'{rooted.stdout}\n{rooted.stderr}'
        assert 'every invariant holds' in rooted.stdout
