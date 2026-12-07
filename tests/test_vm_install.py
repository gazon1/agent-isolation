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

import base64
import json
import os
import pathlib
import re
import shlex
import subprocess
import time
import uuid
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
#: The `heavy` the guest runs, pinned: the shared pool's semantics are the ones
#: of THIS release, and the tests measure them.
HEAVY_RELEASE = ('https://github.com/mokevnin/heavy/releases/download/v0.1.2/'
                 'heavy-x86_64-unknown-linux-gnu.tar.xz')

#: The SHA-256 of that asset, MEASURED on this host from two downloads of it.
#:
#: The version alone pins nothing about the BYTES: a release asset can be
#: replaced, and the old URL keeps serving the new file. So the digest is
#: pinned too, and it is checked against a ROOT-OWNED COPY of the download,
#: before anything is extracted — the bytes that are verified are the bytes
#: that are unpacked, and a file the builder can rewrite between the two steps
#: cannot get in between them.
HEAVY_SHA256 = '93929e20003a47b77a9c3bdd29a57cbeff85a90af536db8fbd8a1ae63e5cc0ca'

#: The SHA-256 of the `heavy` BINARY inside that archive -- the file the guest
#: runs. The archive is pinned, so its member is pinned too, and an installed
#: `heavy` is trusted only when it hashes to this: a file that is merely THERE
#: -- left by an earlier run, or put there by something else -- is not the
#: release the shared pool's semantics are measured against.
HEAVY_BINARY_SHA256 = '333f726f7c8156383b02f289f32f528ddae11cb0df9aefa2c8482ba2dd132baa'

#: Where the verified archive lives: root-owned, and outside the builder's
#: reach.
HEAVY_ARCHIVE = '/usr/local/src/heavy.tar.xz'


#: The suite runs on a booted guest, so it is marked as such and opted into.
pytestmark = pytest.mark.vm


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


def install_heavy(vm) -> None:
    """A `heavy` the agent can run, in the guest.

    The guest has no shared pool tooling of its own, and a host that counts
    heavy builds without one counts nothing — so the launcher refuses every
    launch on such a host. The release is pinned, because the pool's semantics
    are the ones of THIS version.

    AND THE BYTES ARE PINNED TOO. The download happens as the builder, into
    a file of the builder's own; the copy that is unpacked is root-owned;
    and the digest is checked against THAT copy — so the bytes that are
    verified are the bytes that are installed, and a file the builder can
    rewrite in between cannot slip a different archive through.
    """
    vm.ssh('curl', '-sSL', '--fail', '-o', '/tmp/heavy.tar.xz', HEAVY_RELEASE, timeout=900)
    vm.ssh('sudo', 'install', '-D', '-o', 'root', '-g', 'root', '-m', '0644',
           '/tmp/heavy.tar.xz', HEAVY_ARCHIVE, timeout=900)
    digest = vm.ssh('sudo', 'sha256sum', HEAVY_ARCHIVE).stdout.split()[0]
    assert digest == HEAVY_SHA256, (
        f'the heavy asset does not hash to the pinned digest: {digest} != {HEAVY_SHA256}'
    )
    vm.ssh('sudo', 'tar', '-xJ', '-f', HEAVY_ARCHIVE, '-C', '/usr/local/bin',
           '--strip-components=1', 'heavy-x86_64-unknown-linux-gnu/heavy', timeout=900)
    vm.ssh('sudo', 'chown', 'root:root', '/usr/local/bin/heavy')
    vm.ssh('sudo', 'chmod', '0755', '/usr/local/bin/heavy')
    installed = vm.ssh('sudo', 'sha256sum', '/usr/local/bin/heavy').stdout.split()
    assert installed and installed[0] == HEAVY_BINARY_SHA256, (
        f'the installed heavy is not the pinned binary: {installed} != {HEAVY_BINARY_SHA256}'
    )
    # The INSTALLED file is what the launcher will run, so it is checked as
    # an installed file: it is there, it is executable, and it answers.
    assert vm.ssh('sudo', 'test', '-x', '/usr/local/bin/heavy', check=False).returncode == 0, (
        'the heavy binary was not installed as an executable'
    )
    version = vm.ssh('/usr/local/bin/heavy', '--version', check=False)
    assert version.returncode == 0, version.stdout + version.stderr


@pytest.fixture(scope='module')
def heavy(vm):
    """The guest with a `heavy` the agent can run — once for the whole module.

    EVERY case that launches needs one: the shared pool is created by `apply`,
    and a host that counts heavy builds without a `heavy` to count them
    refuses every launch. The download is the slow part, so it happens once.
    """
    if not _the_installed_heavy_is_the_pinned_one(vm):
        install_heavy(vm)
    return vm


def _the_installed_heavy_is_the_pinned_one(vm) -> bool:
    """The installed `heavy` is the pinned release -- its own bytes say so.

    A `heavy` that is merely THERE is not trusted: it may be another version,
    or a file that something else left in the guest. The suite measures the
    shared pool's semantics, and those are the semantics of THIS release.
    """
    if vm.ssh('sudo', 'test', '-x', '/usr/local/bin/heavy', check=False).returncode != 0:
        return False
    digest = vm.ssh('sudo', 'sha256sum', '/usr/local/bin/heavy', check=False).stdout.split()
    return bool(digest) and digest[0] == HEAVY_BINARY_SHA256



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

    def test_run_works_for_the_documented_narrow_rule_developer(self, installed_vm, heavy, request):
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

        # The developer has to be in the SEAM — the collaboration group the
        # shared pool belongs to. The pool is root-owned and group-traversable
        # (2750), so a developer outside the group cannot even LOOK at it, and
        # `run` refuses a pool it cannot inspect: the refusal is correct, and
        # the host it refuses is a host where the pool is somebody else's.
        #
        # It is put in AFTER the apply, because the apply is what creates the
        # group: a membership in a group that is not there yet is a membership
        # nowhere. And it is taken back the way it was afterwards — the group
        # is documented to hold the developer and the agent and nobody else,
        # and a later `apply` for another developer refuses a host that
        # carries a stranger in it.
        seam = 'agent-dev'
        installed_vm.ssh('sudo', 'usermod', '-aG', seam, dev)

        def take_the_developer_out_of_the_seam() -> None:
            gone = installed_vm.ssh('sudo', 'gpasswd', '-d', dev, seam, check=False)
            assert gone.returncode == 0, (
                f'could not take {dev} out of {seam}: {gone.stdout}{gone.stderr}'
            )

        request.addfinalizer(take_the_developer_out_of_the_seam)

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
        # The KILL HAPPENS HERE, in the guest, in the same loop that waits for
        # it. A kill issued over a second ssh would land hundreds of
        # milliseconds later -- and a kill that lands after the playbook has
        # returned is a kill of a different thing: the ownership record is
        # written right after the playbook, so the journal would name the
        # account as a FACT rather than as the CLAIM the apply made before
        # the playbook. The kill is aimed DEEP: inside the playbook, where
        # the account is already on the host and nothing has been settled.
        script = f'''
i=0
while [ "$i" -lt 2400 ]; do
    if [ -s {state} ] && getent passwd agent >/dev/null 2>&1; then
        sudo systemctl kill --signal=KILL {unit} || exit 4
        exit 0
    fi
    sleep 0.05
    i=$((i+1))
done
exit 3
'''
        waited = installed_vm.ssh('sh', '-c', script, check=False, timeout=900)
        assert waited.returncode == 0, (
            'the kill tested nothing -- '
            + ('the kill could not be issued'
               if waited.returncode == 4 else
               'apply never reached the account-creation phase')
            + ' (journal present: '
            + str(installed_vm.ssh('test', '-s', state, check=False).returncode == 0)
            + ', account present: '
            + str(installed_vm.ssh('getent', 'passwd', 'agent', check=False).returncode == 0)
            + '):\n'
            + waited.stdout + waited.stderr
        )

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
        # WHAT THE JOURNAL KNOWS AFTER THE KILL. The apply was killed in the
        # MIDDLE of the playbook, so it never came to write the ownership
        # down: that record is written AFTER the playbook, and the kill was
        # before it. The journal's word about the account is therefore the
        # CLAIM the apply made BEFORE the playbook -- the intent, carrying the
        # number it reserved. That is what a rollback acts on, and it is the
        # record that survives a kill the ownership record cannot: an
        # ownership record that was never written is a rollback with nothing
        # to undo, and the account would stay on the host.
        probe = (
            'from agent_isolation.state import StateStore; '
            's = StateStore("/var/lib/agent-account").load(); '
            'print("owned_user=" + str(s.owned.get("user"))); '
            'print("pending_user=" + str(s.pending["user"].fact if "user" in s.pending else None)); '
            'print("sudoers=" + str(s.owns("sudoers"))); '
            'print("targets=" + str(len(s.targets)))'
        )
        journal = guest_text(installed_vm, 'sudo', f'{LIB}/agent-isolation/bin/python', '-I', '-c', probe)
        # The ownership record is written AFTER the playbook, and the kill was
        # before it: the account is named by the CLAIM the apply made BEFORE
        # the playbook, and by nothing else. A journal that carried the
        # ownership record here would say the apply had finished -- and it
        # did not.
        assert 'owned_user=None' in journal, (
            'the journal claims the account was finished before the kill: ' + journal
        )
        assert re.search(r'pending_user=\d+', journal), (
            'the journal lost the account claim across the kill: ' + journal
        )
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


def _script(vm: vm_harness.VM, script: str, timeout: int = 300) -> subprocess.CompletedProcess:
    """A shell script in the guest, as the builder.

    The harness joins and QUOTES the arguments, so the script arrives as ONE
    argument of `sh -c` and the shell that runs it is the guest's own.
    """
    return vm.ssh('sh', '-c', script, check=False, timeout=timeout)


def _start(vm: vm_harness.VM, wt: str, *command: str) -> tuple[str, str]:
    """A session started in the BACKGROUND, the id that names it, and its pid.

    The launcher MINTS the id and prints it — the client does not name the
    session, so the id is read back from the launch's own report. The pid of
    the launcher comes back too, because a case needs to kill it: the command
    is a SIMPLE one, since a compound one would fork a subshell and hand back
    the subshell's pid, which names no scope at all.
    """
    argv = ' '.join(shlex.quote(part) for part in command)
    report = f'/tmp/agent-session-report-{uuid.uuid4().hex}'
    script = (
        f'cd {shlex.quote(wt)}\n'
        f'nohup {BIN} run --project {shlex.quote(wt)} -- {argv} >/dev/null 2>{report} &\n'
        'echo $!\n'
    )
    result = _script(vm, script)
    pid = result.stdout.strip().splitlines()[-1].strip()
    assert pid.isdigit(), f'the background launch did not report a pid: {result.stdout}{result.stderr}'
    try:
        session = _session_id(vm, report)
    except AssertionError as error:
        # A launch whose id never came is a launch NOBODY CAN NAME — and
        # nobody can stop. So the launcher is stopped here, and the report
        # is read out: the guest keeps neither a running session nor a
        # silent one.
        _script(vm, f'kill {pid} 2>/dev/null || true')
        raise AssertionError(
            f'{error}\nthe launcher {pid} was stopped, so the guest keeps no unnamed session'
        ) from error
    return session, pid


def _session_id(vm: vm_harness.VM, report: str, tries: int = 30) -> str:
    """The id the launch printed, asked for until it is there.

    The launch prints the id on a line of its own, and it prints it a moment
    after the launch starts — so the report is read again rather than given
    up on.
    """
    found = None
    for _ in range(tries):
        # The id is on a line of its own, and the scope is named after it —
        # so a report that lost the first line still carries the id.
        found = _script(
            vm,
            f"grep -Eo 'agent-account: session: [0-9a-f]{{32}}|agent-session-[0-9a-f]{{32}}\\.scope' "
            f"{report} | head -1",
        )
        line = found.stdout.strip()
        session = re.search(r'[0-9a-f]{32}', line).group(0) if line else ''
        if session:
            return session
        time.sleep(0.5)
    report_text = _script(vm, f'cat {report} 2>&1').stdout
    raise AssertionError(
        f'the launch printed no session id: {found.stdout}{found.stderr}\n'
        f'--- the launch report ---\n{report_text}'
    )


def _state(vm: vm_harness.VM, session: str) -> str:
    """The state of one session, as the verb reports it."""
    return _script(vm, f'{BIN} session {session}').stdout.strip()


def _wait_state(vm: vm_harness.VM, session: str, wanted: str, tries: int = 30) -> str:
    """The state of the session, asked again until it is `wanted`.

    The scope is created DURING the launch, so the first moments answer
    `unknown` — and a client that reads that as "stopped" would report a
    cleanup that never happened. The client asks again, and that is the whole
    of the contract's timing rule.
    """
    state = ''
    for _ in range(tries):
        state = _state(vm, session)
        if state == wanted:
            return state
        time.sleep(0.5)
    return state


def _alive(vm: vm_harness.VM, pid: str) -> bool:
    """Whether the pid is there, asked of /proc and not of `kill`.

    `kill -0` answers "no such process" and "not yours" with the same exit
    code, and the session runs as the AGENT — so the caller cannot signal it
    and `kill -0` would report "gone" for a process that is very much there.
    """
    result = _script(vm, f'test -e /proc/{pid} && echo alive || echo gone')
    return result.stdout.strip() == 'alive'


def _wait_gone(vm: vm_harness.VM, pid: str, tries: int = 30) -> bool:
    """Whether the pid goes away — a stop is asynchronous, so it is waited for."""
    for _ in range(tries):
        if not _alive(vm, pid):
            return True
        time.sleep(0.5)
    return False


def _assert_gone(vm: vm_harness.VM, pid: str, what: str) -> None:
    """Say it as a FAILURE: the thing outlived the scope it was in.

    A finalizer that returned quietly would leave the leftover in the guest
    and say nothing — and the guest is shared.
    """
    assert _wait_gone(vm, pid), f'{what} {pid} outlived the scope it was in'


def _stop_and_confirm(vm: vm_harness.VM, session: str) -> str:
    """Stop the session and CONFIRM it: what went wrong, or "".

    The stop is confirmed by the SCOPE's own state, not by the stop's word:
    the verb says "stopped" and the scope still answers "running" when the
    stop did not take, and a client that believes the word keeps a workload
    running in a guest it shares with everybody after it. The exit code
    counts too — a stop that failed is not a stop that stopped.
    """
    stopped = _script(vm, f'{BIN} session {session} --stop')
    if stopped.returncode != 0:
        return f'the stop of {session} exited {stopped.returncode}: {stopped.stderr.strip()}'
    if stopped.stdout.strip() != 'stopped':
        return f'the stop of {session} said {stopped.stdout.strip()!r}'
    state = _wait_state(vm, session, 'stopped', tries=10)
    if state != 'stopped':
        return f'the stop of {session} said stopped, but the scope is {state!r}'
    return ''


def _cleanup(vm: vm_harness.VM, session: str, pid: str, tries: int = 10) -> str:
    """Stop the session, and say what could not be confirmed.

    `unknown` IS NOT A CLEANUP. The scope is created DURING the launch, so a
    session that has not reached it yet answers `unknown` — and a client that
    reads that as "stopped" reports a cleanup that never happened. So the
    answer is asked again, and a state that stays `unknown` is not the end
    of the story either: the STOP is asked for anyway (the stop names the
    scope, and a scope that is there answers it even when the state query
    could not read it).

    THE SCOPE IS THE AUTHORITY, AND IT IS STOPPED FIRST. The workload is the
    scope's — the descendants included, a descendant that made a POSIX session
    of its own included — so the launcher is never killed in the scope's
    place: that would end the client's wait and leave the workload running.

    THE LAUNCHER IS THE CLIENT'S OWN PROCESS, and it is killed by name only
    when it outlives the scope that should have ended it. A launch that
    reports a cleanup it did not confirm is the failure this is here for, so
    the launcher is waited for after the stop, and killed when the wait runs
    out.

    A cleanup is successful when BOTH hold: the scope says `stopped` — asked
    again, through systemd, after everything else — and the launcher is
    gone. What is left — a scope that is still running, a scope nobody can
    read, a launcher that survived the kill — is a cleanup that could not be
    CONFIRMED, and it is reported as one. The guest is shared: a workload
    left behind is a workload the next case inherits, and a case that cannot
    tell whether its own session is gone cannot judge the next one either.
    """
    problems: list[str] = []
    state = _state(vm, session)
    for _ in range(tries):
        if state != 'unknown':
            break
        time.sleep(0.5)
        state = _state(vm, session)
    if state != 'stopped':
        problem = _stop_and_confirm(vm, session)
        if problem:
            problems.append(problem)
    # The launcher waits for the scope's command, so it ends with the scope —
    # but it may not, and then it is the client's process and nobody else's.
    if not _wait_gone(vm, pid, tries=tries):
        _script(vm, f'kill {pid} 2>/dev/null || true')
        if not _wait_gone(vm, pid, tries=tries):
            _script(vm, f'kill -9 {pid} 2>/dev/null || true')
            if not _wait_gone(vm, pid, tries=tries):
                problems.append(f'the launcher {pid} outlived the scope it was in')
    # The scope is asked about once more, through systemd: a stop that took
    # after the launcher was killed still leaves the guest clean.
    state = _state(vm, session)
    if state != 'stopped':
        problems.append(f'session {session} is {state!r} after the cleanup')
    return '; '.join(problems)


def _wait_for(vm: vm_harness.VM, pattern: str, tries: int = 30) -> str:
    """The pid of the process whose command line matches, or "".

    A descendant takes a moment to appear, so the client looks again rather
    than concluding that it is not there.
    """
    for _ in range(tries):
        found = _script(vm, f"pgrep -f '{pattern}'").stdout.strip().splitlines()
        if found:
            return found[0].strip()
        time.sleep(0.5)
    return ""


@pytest.fixture(scope='module')
def host(vm, heavy):
    """A guest with the installed tool, a provisioned account and a worktree.

    Module-scoped, because an `apply` takes a minute and the cases below
    all ask the same host the same questions. The GUEST is shared anyway,
    and so is its state — the cases do not write to the worktree.
    """
    if vm.ssh('test', '-x', BIN, check=False).returncode != 0:
        installed = install(vm)
        assert 'Installed:' in installed.stdout, installed.stdout + installed.stderr
    wt = worktree(vm)
    applied = vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
    assert applied.returncode == 0, applied.stdout + applied.stderr
    # The scope lives in the AGENT's own user manager, and a system account
    # has none of its own until the lingering is enabled — the launcher
    # refuses a launch it cannot track as a unit, and says so.
    #
    # So the lingering the apply enabled is ASSERTED here, and NOT enabled
    # again: a fixture that fixed the host behind the tool's back would
    # hide the very failure the cases below are here to see, and a host
    # whose agent has no manager would answer every launch with a refusal.
    assert vm.ssh('sudo', 'test', '-e', '/var/lib/systemd/linger/agent', check=False).returncode == 0, (
        'the apply did not leave the agent lingering, so the agent has no user manager of its own'
    )
    return vm, wt


@pytest.fixture
def session(host):
    """The session one case starts, and the cleanup that ends it.

    ONE test — ONE session — ONE teardown. The case asks this fixture to
    start its session and gets the id and the launcher's pid back; the
    teardown stops what the case started and says plainly what it could not
    confirm.

    A case that starts a session and fails halfway through would leave that
    session running in the guest, and the next case would inherit it: the
    guest is shared, so a leftover scope is a leftover workload for everybody
    after it.

    NOTHING IS HIDDEN FROM THE REPORT. A cleanup that failed is a teardown
    ERROR: pytest shows it next to the failure of the case, and it does not
    replace it. The old registry suppressed it whenever the case had already
    failed, and a workload left running in the shared guest was invisible.
    """
    vm, wt = host
    started: list[tuple[str, str]] = []

    def start(*command: str) -> tuple[str, str]:
        """Start a session in the guest, and remember it for the teardown."""
        session_id, pid = _start(vm, wt, *command)
        started.append((session_id, pid))
        return session_id, pid

    yield start
    problems: list[str] = []
    for session_id, pid in started:
        problem = _cleanup(vm, session_id, pid)
        if problem:
            problems.append(problem)
    if problems:
        raise AssertionError('; '.join(problems))


class TestTheProcessRunnerContract:
    """The contract an external client relies on, against the INSTALLED launcher.

    Issue #66 asks for the contract to be VERIFIED, not only written down: a
    client has to be able to launch an argv vector in one authorized project,
    see the command's own exit status and its stdio, cancel the session, and
    KNOW that the cleanup is confirmed. These cases run the installed console
    script in a guest with a provisioned host and ask exactly those questions.

    They live next to the install suite because the GUEST is shared (booting
    one costs minutes) and the launcher under test is the INSTALLED one, not
    the checkout.
    """

    def test_the_exit_status_is_the_commands_own(self, host):
        """The launcher does not translate it: the client sees what the
        command returned."""
        vm, wt = host
        result = _script(vm, f'cd {shlex.quote(wt)} && {BIN} run --project {shlex.quote(wt)} '
                              f'-- /bin/sh -c {shlex.quote("exit 7")}')
        assert result.returncode == 7, f'{result.stdout}{result.stderr}'

    @pytest.mark.parametrize(
        'alias',
        (
            '/proc/self/fd/3',
            '/proc/thread-self/fd/3',
            '/dev/fd/3',
            '/dev/stdin',
            '/dev/stdout',
            '/dev/stderr',
        ),
    )
    def test_a_refusal_before_the_hand_over_is_the_launchers_own(self, host, alias):
        """A startup failure is exit 2 with a named cause, and nothing is left
        running — the refusal happens before the scope and the sandbox exist.

        EVERY alias counts, not the obvious one: the thread's own descriptor
        table, the `/dev/fd` link, and the three standard streams — which are
        descriptors under another name.
        """
        vm, wt = host
        result = _script(vm, f'cd {shlex.quote(wt)} && {BIN} run --project {shlex.quote(wt)} '
                              f'-- {alias}')
        assert result.returncode == 2, f'{result.stdout}{result.stderr}'
        assert 'is a descriptor' in result.stderr, result.stderr

    def test_a_symlink_to_a_descriptor_is_refused(self, host):
        """The name is what is examined, and a symlink's OWN target is part of
        the name: a link to a descriptor is a descriptor, whatever the link
        itself is called.

        `Path.resolve()` would not catch it: the kernel's magic links resolve
        to the FILE the descriptor holds, so resolving one turns
        `/proc/self/fd/3` into an innocent-looking path.
        """
        vm, wt = host
        alias = '/tmp/heavy-alias'
        vm.ssh('ln', '-sf', '/proc/self/fd/3', alias)
        result = _script(vm, f'cd {shlex.quote(wt)} && {BIN} run --project {shlex.quote(wt)} '
                              f'-- {alias}')
        assert result.returncode == 2, f'{result.stdout}{result.stderr}'
        assert 'is a descriptor' in result.stderr, result.stderr

    def test_a_relative_name_is_checked_where_the_command_will_run(self, host):
        """The name is walked where the COMMAND will walk it.

        The agent does not start in the developer's own directory: it starts
        in the worktree the project names. So a name that is harmless in the
        directory the developer happens to be in can be a DESCRIPTOR in the
        directory the command runs in — and the check has to be made against
        the directory the command will really run in, not against the one the
        launcher happens to sit in.
        """
        vm, wt = host
        vm.ssh('ln', '-sfn', '/proc/self', f'{wt}/alias')
        result = _script(vm, f'cd /tmp && {BIN} run --project {shlex.quote(wt)} -- ./alias/fd/1')
        assert result.returncode == 2, f'{result.stdout}{result.stderr}'
        assert 'descriptor' in result.stderr or 'cannot safely verify' in result.stderr, result.stderr

    def test_the_check_is_made_against_the_host_and_says_so(self, host):
        """The check is made on the HOST, and the namespace is not the host.

        The namespace has a private /tmp, so a name that resolves on the host
        resolves to NOTHING inside — and the check cannot see that, because
        the namespace does not exist yet when it runs. So the promise is the
        narrow one: the HOST's resolution of the name crosses no magic link.

        The launcher therefore does NOT refuse such a name, and the command
        runs against a different file than the host's. A check that claimed
        more would be claiming something it cannot see.
        """
        vm, wt = host
        marker = '/tmp/agent-host-marker'
        vm.ssh('sh', '-c', f'echo host-only > {marker}')
        vm.ssh('ln', '-sfn', marker, f'{wt}/alias')
        assert _script(vm, f'test -e {wt}/alias && echo present').stdout.strip() == 'present', (
            'the name does not resolve on the host, so the case proves nothing'
        )
        result = _script(
            vm,
            f'cd {shlex.quote(wt)} && {BIN} run --project {shlex.quote(wt)} -- '
            f'/bin/sh -c {shlex.quote("test -e alias && echo present || echo absent")}',
        )
        assert result.returncode == 0, f'{result.stdout}{result.stderr}'
        assert 'absent' in result.stdout, f'the namespace resolved the name the way the host does: {result.stdout}'

    def test_an_ordinary_relative_command_still_runs(self, host):
        """The refusal is about the DESCRIPTOR, not about relative names: the
        command a developer writes is the command that runs."""
        vm, wt = host
        vm.ssh('sh', '-c', f"printf '#!/bin/sh\\necho ran\\n' > {wt}/hello && chmod 0755 {wt}/hello")
        result = _script(vm, f'cd {shlex.quote(wt)} && {BIN} run --project {shlex.quote(wt)} -- ./hello')
        assert result.returncode == 0, f'{result.stdout}{result.stderr}'
        assert 'ran' in result.stdout, result.stdout

    def test_the_launch_reports_the_session_it_owns(self, host):
        """The launch SAYS which session it is: the id on a line of its own,
        and the scope named after it — so a client that has to cancel the
        session later does not have to parse the report around it.

        The id is the LAUNCHER's: the client does not name the session, so
        the id it learns here is the only handle there is.
        """
        vm, wt = host
        result = _script(vm, f'cd {shlex.quote(wt)} && {BIN} run --project {shlex.quote(wt)} '
                              f'-- /usr/bin/sleep 1')
        assert 'agent-account: session: ' in result.stderr, result.stderr
        named = result.stderr.split('agent-account: session: ')[1].split()[0]
        assert len(named) == 32 and all(c in '0123456789abcdef' for c in named), named
        assert f'agent-session-{named}.scope' in result.stderr, result.stderr

    def test_a_name_that_is_not_a_session_id_is_refused(self, host):
        """The name is checked before anything is asked of the manager: a
        handle that could never be a scope is refused, not guessed at."""
        vm, _ = host
        result = _script(vm, f'{BIN} session 4242')
        assert result.returncode == 2, f'{result.stdout}{result.stderr}'
        assert 'is not a session id' in result.stderr, result.stderr

    def test_the_stdio_is_transparent(self, host):
        """The command's own stdin reaches it and its own stdout and stderr
        come back — and the launcher's own lines are on stderr, so a client
        that reads stdout reads the command's stdout and nothing else."""
        vm, wt = host
        script = (
            f'cd {shlex.quote(wt)} && printf "from-stdin\\n" | '
            f'{BIN} run --project {shlex.quote(wt)} -- /bin/sh -c '
            f'{shlex.quote("/bin/cat; echo to-stderr >&2")}'
        )
        result = _script(vm, script)
        assert result.stdout.strip() == 'from-stdin', f'{result.stdout}{result.stderr}'
        assert 'to-stderr' in result.stderr, result.stderr

    def test_a_cancelled_session_is_confirmed_stopped(self, host, session):
        """The cancellation ends the tree as a unit, and the verb says so
        only when the state AFTER the stop agrees."""
        vm, _ = host
        session_id, pid = session('/usr/bin/sleep', '300')
        assert _wait_state(vm, session_id, 'running') == 'running', 'the session never reached its scope'
        stopped = _script(vm, f'{BIN} session {session_id} --stop')
        assert stopped.stdout.strip() == 'stopped', f'{stopped.stdout}{stopped.stderr}'
        assert stopped.returncode == 0, stopped.stderr
        assert _wait_gone(vm, pid), 'the launcher process is still there after the stop'

    def test_a_child_that_changed_its_process_group_dies_with_the_scope(self, host, session, request):
        """The scope holds the CGROUP, so a descendant that made a POSIX
        session of its own is still in it — and dies with it."""
        vm, _ = host
        session_id, _ = session('/bin/sh', '-c',
                                 'setsid /usr/bin/sleep 311 >/dev/null 2>&1 & sleep 300')
        child = _wait_for(vm, '^/usr/bin/sleep 311')
        assert child, 'the descendant that changed its session is not there'
        # The descendant is the CASE's own business: it keeps the pid it
        # noticed, and its own finalizer says whether the descendant outlived
        # the scope — even when the case failed before it could ask.
        request.addfinalizer(lambda: _assert_gone(vm, child, 'the descendant'))
        # It really did make a session of its own: its session id is its pid.
        sid = _script(vm, f'ps -o sid= -p {child}').stdout.strip()
        assert sid == child, f'the descendant is not a session leader (sid {sid})'
        stopped = _script(vm, f'{BIN} session {session_id} --stop')
        assert stopped.stdout.strip() == 'stopped', f'{stopped.stdout}{stopped.stderr}'
        assert _wait_gone(vm, child), 'the descendant outlived the scope it was in'

    def test_a_descendant_that_outlives_the_launcher_is_still_reported_running(self, host, session, request):
        """A client must not treat a surviving descendant as a completed run.

        The launcher is killed outright — the way a supervisor that gives up
        would — and the descendant that made its own POSIX session stays
        alive. The scope is the authority on the session, and it says the
        session is STILL RUNNING.
        """
        vm, _ = host
        session_id, pid = session('/bin/sh', '-c',
                                  'setsid /usr/bin/sleep 312 >/dev/null 2>&1 & sleep 300')
        child = _wait_for(vm, '^/usr/bin/sleep 312')
        assert child, 'the descendant that changed its session is not there'
        request.addfinalizer(lambda: _assert_gone(vm, child, 'the descendant'))
        _script(vm, f'kill -9 {pid}')
        assert _wait_gone(vm, pid), 'the launcher survived the kill'
        assert _alive(vm, child), 'the descendant did not outlive the launcher'
        state = _script(vm, f'{BIN} session {session_id}')
        assert state.stdout.strip() == 'running', f'{state.stdout}{state.stderr}'
        # And the stop ends it, the surviving descendant included.
        stopped = _script(vm, f'{BIN} session {session_id} --stop')
        assert stopped.stdout.strip() == 'stopped', f'{stopped.stdout}{stopped.stderr}'
        assert _wait_gone(vm, child), 'the descendant outlived the scope it was in'

def _linger_marker(vm: vm_harness.VM) -> bool:
    """Is the marker that keeps the manager alive there?

    systemd keeps that marker in a directory of its own, and it is there
    exactly when the account lingers.
    """
    return vm.ssh('sudo', 'test', '-e', '/var/lib/systemd/linger/agent', check=False).returncode == 0


def _recorded_baseline(vm: vm_harness.VM) -> str | None:
    """The lingering the journal recorded BEFORE the first apply."""
    raw = vm.ssh('sudo', 'cat', '/var/lib/agent-account/state.json', check=False)
    assert raw.returncode == 0, f'the journal is not readable: {raw.stderr}'
    return json.loads(raw.stdout).get('linger')


def _uid_of_the_agent(vm: vm_harness.VM) -> str:
    """The uid of the agent account — the manager's unit is named after it."""
    entry = vm.ssh('getent', 'passwd', 'agent')
    assert entry.returncode == 0, 'there is no agent account to ask about'
    return entry.stdout.split(':')[2]


def _manager_active(vm: vm_harness.VM, uid: str) -> bool:
    """Is the account's own user manager running?"""
    return vm.ssh('sudo', 'systemctl', 'is-active', f'user@{uid}.service', check=False).returncode == 0


def _wait_manager(vm: vm_harness.VM, uid: str, tries: int = 30) -> bool:
    """The manager starts asynchronously, so it is asked about, not assumed."""
    for _ in range(tries):
        if _manager_active(vm, uid):
            return True
        time.sleep(1)
    return False


class TestTheLingeringBaseline:
    """What the rollback does with a lingering it did not enable.

    The lingering is a state of the HOST, not of this tool: a user whose
    manager was already kept alive before the apply may be serving other
    processes, and turning that off destroys state this tool never created.

    So the apply RECORDS the lingering it found, and the rollback restores
    THAT — not what it would like the host to look like. These cases ask
    the question on a real host, in all three shapes: an account this tool
    created, an account that was already lingering, and an account that was
    not.
    """

    @pytest.fixture
    def clean(self, ready):
        """A guest this tool has never touched: no account, no journal.

        The shared guest is NOT a known starting point — the other cases in
        this module provisioned it. So the leftovers are removed here,
        explicitly and by hand, and the apply below starts from a host this
        tool has never seen.
        """
        vm = ready
        if vm.ssh('getent', 'passwd', 'agent', check=False).returncode == 0:
            uid = vm.ssh('getent', 'passwd', 'agent').stdout.split(':')[2]
            vm.ssh('sudo', 'loginctl', 'disable-linger', 'agent', check=False)
            vm.ssh('sudo', 'systemctl', 'stop', f'user@{uid}.service', check=False)
            vm.ssh('sudo', 'userdel', '--remove', 'agent', check=False)
        # The journal is this tool's own memory: without it the next apply
        # believes it owns nothing, which is exactly the state a fresh host
        # is in. The sudoers rule goes with it — a rule this tool cannot
        # account for is a rule it refuses to take over.
        vm.ssh('sudo', 'rm', '-f', '/etc/sudoers.d/50-agent-account', check=False)
        vm.ssh('sudo', 'rm', '-rf', '/var/lib/agent-account', check=False)
        return vm

    def test_a_created_account_leaves_no_lingering_behind(self, clean):
        """The account is this tool's own, so the lingering it enabled is
        this tool's own too — and the rollback takes it back."""
        vm = clean
        wt = worktree(vm)
        applied = vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert applied.returncode == 0, applied.stdout + applied.stderr
        assert _recorded_baseline(vm) == 'no', (
            'the apply did not record the lingering it found before it changed anything'
        )
        assert _linger_marker(vm), 'the apply did not enable the lingering of the account it created'
        uid = _uid_of_the_agent(vm)
        rolled = vm.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        assert not _linger_marker(vm), (
            'the rollback left the lingering of an account it created enabled: systemd keeps '
            'trying to start a manager for an account that is gone'
        )
        assert not _manager_active(vm, uid), 'the rollback left the manager of an account it created running'
        assert vm.ssh('getent', 'passwd', 'agent', check=False).returncode != 0, (
            'the rollback left the account it created behind'
        )

    def test_an_account_that_was_already_lingering_keeps_it(self, clean):
        """The lingering was there BEFORE the apply, so the rollback has no
        business turning it off — and no business stopping the manager that
        was already serving that account."""
        vm = clean
        wt = worktree(vm)
        vm.ssh('sudo', 'useradd', '--create-home', '--shell', '/bin/bash', 'agent')
        vm.ssh('sudo', 'loginctl', 'enable-linger', 'agent')
        assert _linger_marker(vm), 'the guest did not keep the lingering of the account it was given'
        uid = _uid_of_the_agent(vm)
        applied = vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert applied.returncode == 0, applied.stdout + applied.stderr
        assert _recorded_baseline(vm) == 'yes', (
            'the apply did not record the lingering the account already had'
        )
        assert _wait_manager(vm, uid), 'the manager of the account never came up'
        rolled = vm.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        assert _linger_marker(vm), (
            'the rollback turned off a lingering it did not enable: the account was already '
            'lingering before the apply, and its manager may be serving other processes'
        )
        assert _manager_active(vm, uid), 'the rollback stopped a manager it did not start'
        assert vm.ssh('getent', 'passwd', 'agent', check=False).returncode == 0, (
            'the rollback removed an account it did not create'
        )

    def test_an_account_that_was_not_lingering_loses_it_again(self, clean):
        """The apply enabled the lingering of an account that did not have
        it, so the rollback turns it off again — the state before the apply
        is the state the host is left in."""
        vm = clean
        wt = worktree(vm)
        vm.ssh('sudo', 'useradd', '--create-home', '--shell', '/bin/bash', 'agent')
        assert not _linger_marker(vm), 'the account was lingering before the apply, which is not the case here'
        applied = vm.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert applied.returncode == 0, applied.stdout + applied.stderr
        assert _recorded_baseline(vm) == 'no', (
            'the apply did not record the lingering it found before it changed anything'
        )
        assert _linger_marker(vm), 'the apply did not enable the lingering it was going to have to undo'
        uid = _uid_of_the_agent(vm)
        rolled = vm.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        assert not _linger_marker(vm), 'the rollback left the lingering it enabled enabled'
        assert not _manager_active(vm, uid), 'the rollback left the manager it enabled running'
        assert vm.ssh('getent', 'passwd', 'agent', check=False).returncode == 0, (
            'the rollback removed an account it did not create'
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


def remove_any_heavy(vm) -> None:
    """Whatever is at the stand-in path is gone -- the PINNED heavy of the
    contract suite included.

    The guest is shared by the whole module, and the contract suite installs
    the pinned heavy at exactly the path a lifecycle case needs FREE: a case
    that means "the agent has no heavy" cannot be asked on a host that has
    one, and the stand-in would overwrite a tool that is not this
    repository's. So the path is emptied before every lifecycle case, and the
    removal is CHECKED: a heavy left behind would change what the next case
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
    # A fault left on the guest by a case that died would hang the rollback
    # below for an hour, so the tool's own code is given back first: the
    # playbook that is really the tool's, and the kill that is really the
    # tool's.
    undo_the_kill(vm)
    remove_the_fault_injector(vm)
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
    remove_any_heavy(ready)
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


# -- the recovery matrix, on a host that really changes ----------------------

#: The playbook of the INSTALLED tool. It is the one place where a failure can
#: be put exactly at the boundary a case is about: the tool runs it twice --
#: once for the identity, once for the ACLs -- and the injector counts the
#: runs.
PLAYBOOK_BIN = f'{LIB}/agent-isolation/bin/ansible-playbook'

#: Where the fault injector keeps its count and its plan. It is under /var/lib
#: and not under /var/tmp: the wrapper runs in the domain of the unit that holds
#: the apply, and that domain may write a var_lib_t file but not a user_tmp_t
#: one -- measured on the guest, where the files an unprivileged ssh session
#: creates under /var/tmp are denied to it.
FAULT_DIR = '/var/lib/aa-fault'

#: The rule the injected fault gives the agent. It is what the audit exists to
#: catch, and the case that injected it takes it away again.
ESCALATION_FILE = '/etc/sudoers.d/99-injected-escalation'
ESCALATION_RULE = 'agent ALL=(ALL) NOPASSWD: ALL'

#: How long the fault may sit unused on the guest before the reaper takes it
#: away, and how long it may live at all. Both are bounds, not a plan.
FAULT_IDLE_SECONDS = 300
FAULT_MAX_AGE_SECONDS = 3600

#: The number a FOREIGN account carries: it is not the number this apply
#: reserved, so the rollback has to leave it alone.
FOREIGN_NUMBER = 61001

#: The reaper: the fault's artifacts go away even when the test process dies.
#: It runs ON THE GUEST and it is detached, so it does not depend on the test
#: process at all. Its arguments say what it cleans up.
THE_REAPER = """#!/usr/bin/python3
# The reaper. It waits for the tool process that used the fault to be gone --
# or for the fault to go unused -- and then it puts the tool back the way it
# was. It is on the guest, so a test process that dies changes nothing here.
import os
import shutil
import sys
import time


def _read(state, name):
    try:
        with open(os.path.join(state, name)) as handle:
            return handle.read().strip()
    except OSError:
        return ""


def _alive(pid):
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    # A zombie is dead: its process is over, only the entry in the table is
    # left, and waiting for it would keep the fault on the guest for good.
    try:
        with open("/proc/%d/stat" % pid) as handle:
            return handle.read().rsplit(")", 1)[-1].split()[0] != "Z"
    except OSError:
        return True


def _restore_the_module(state):
    path = _read(state, "module")
    backup = os.path.join(state, "module.backup")
    if path and os.path.exists(backup):
        shutil.copyfile(backup, path + ".aa-restore")
        os.replace(path + ".aa-restore", path)
        os.remove(backup)


def main():
    mine, state, playbook, escalation, idle, max_age = sys.argv[1:7]
    idle = int(idle)
    max_age = int(max_age)
    started = time.time()
    while True:
        if _read(state, "token") != mine:
            return
        pid = _read(state, "pid")
        if pid:
            if not _alive(int(pid)):
                break
            # The pid is alive, but a heartbeat that stopped says the fault
            # is not in use: a stale pid (or one the kernel gave to another
            # process) must not keep the fault on the guest forever.
            try:
                beat = os.path.getmtime(os.path.join(state, "hb"))
            except OSError:
                beat = started
            if time.time() - beat > idle:
                break
        else:
            try:
                beat = os.path.getmtime(os.path.join(state, "hb"))
            except OSError:
                beat = started
            if time.time() - beat > idle:
                break
        if time.time() - started > max_age:
            break
        time.sleep(1)
    if _read(state, "token") != mine:
        return
    if os.path.exists(playbook + ".real"):
        os.replace(playbook + ".real", playbook)
    _restore_the_module(state)
    if os.path.exists(escalation):
        os.remove(escalation)
    shutil.rmtree(state, ignore_errors=True)


main()
"""

#: The wrapper that takes the playbook's place. It counts the runs and lets
#: the plan break the one the case names; the real playbook is right there,
#: under its own name.
THE_FAULT_INJECTOR = """#!/bin/sh
# The FAULT INJECTOR. It counts the runs of the playbook and lets the plan
# break the one the case names. The real playbook is right here, under its
# own name, and everything else about the host stays the real thing.
REAL=$(dirname "$0")/ansible-playbook.real
STATE=/var/lib/aa-fault
mkdir -p "$STATE"
n=$(( $(cat "$STATE/count" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$STATE/count"
# The reaper waits for THIS process to be gone before it cleans up, and the
# heartbeat tells it that the fault is still in use.
printf %s "$PPID" > "$STATE/pid"
touch "$STATE/hb"
AA_N=$n
AA_REAL=$REAL
export AA_N AA_REAL
if [ -f "$STATE/plan" ]; then . "$STATE/plan"; fi
exec "$REAL" "$@"
"""

#: The identity playbook is broken AFTER some of its tasks ran: the private
#: directories of the agent are made after the account and its home, so a
#: private directory that cannot be made fails the task with the account,
#: the groups and the home already there.
PLAN_BREAK_THE_IDENTITY = """if [ "$AA_N" = 1 ]; then
    for arg in "$@"; do
        case "$arg" in @*) vars="${arg#@}";; esac
    done
    /usr/bin/python3 /var/lib/aa-fault/break_the_identity.py "$vars"
fi
"""

#: The private directory that cannot be made: it is under a file.
BREAK_THE_IDENTITY = '''"""Put a private directory on the list that cannot be made.

The identity playbook makes the private directories of the agent AFTER the
account and its home, so the tasks before this one have already run when the
task on this path fails.
"""
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    variables = json.load(handle)
directories = list(variables.get("agent_private_dirs") or [])
directories.append("/etc/hostname/aa-no-such-dir")
variables["agent_private_dirs"] = directories
with open(path, "w", encoding="utf-8") as handle:
    json.dump(variables, handle)
'''

#: The ACL phase is not allowed to run at all: the failure lands before it.
PLAN_FAIL_THE_ACL_PHASE = """if [ "$AA_N" = 2 ]; then
    echo "the injected fault: the ACL phase was not allowed to run" >&2
    exit 7
fi
"""

#: The ACL phase runs, and one of its grants cannot land: the grants before
#: it stay where they landed.
PLAN_BREAK_THE_GRANTS = """if [ "$AA_N" = 2 ]; then
    for arg in "$@"; do
        case "$arg" in @*) vars="${arg#@}";; esac
    done
    /usr/bin/python3 /var/lib/aa-fault/break_the_grants.py "$vars"
fi
"""

#: The journal cannot be written once the ACL phase is through: the grants
#: are on the host and the record of them is not.
PLAN_FREEZE_THE_JOURNAL = f"""if [ "$AA_N" = 2 ]; then
    "$AA_REAL" "$@"
    rc=$?
    chattr +i {STATE_FILE}
    exit $rc
fi
"""

#: The agent is given a sudo rule right after the identity phase. The audit
#: that runs before the ACL phase catches it, and the apply stops with the
#: identity there and no grant written.
PLAN_ESCALATE_AFTER_THE_IDENTITY = f"""if [ "$AA_N" = 1 ]; then
    "$AA_REAL" "$@"
    rc=$?
    printf '{ESCALATION_RULE}\\n' > {ESCALATION_FILE}
    chmod 0440 {ESCALATION_FILE}
    exit $rc
fi
"""

#: The same rule, right after the ACL phase: the final audit catches it.
PLAN_ESCALATE_AFTER_THE_ACL_PHASE = f"""if [ "$AA_N" = 2 ]; then
    "$AA_REAL" "$@"
    rc=$?
    printf '{ESCALATION_RULE}\\n' > {ESCALATION_FILE}
    chmod 0440 {ESCALATION_FILE}
    exit $rc
fi
"""

#: The two points of the identity phase a SIGKILL may land on: BEFORE the
#: playbook creates anything, and AFTER it created the account and the
#: groups.
#:
#: The fault injector is the tool for both: the wrapper takes the playbook's
#: place and holds the apply where the case says, so the interruption lands
#: in the phase and nowhere else. The journal, the account and the groups
#: are the real ones.
#:
#: The FIRST plan leaves a MARKER when the wrapper has really reached that
#: point: the journal is written before the claims about the resources are
#: recorded, so a case that waits for the journal alone may kill the apply
#: between the two -- and then it interrupts an apply that had not recorded
#: its intents yet. A case waits for the PHASE and not for a proxy of it.
PLAN_STALL_BEFORE_THE_IDENTITY = """if [ "$AA_N" = 1 ]; then
    touch "$STATE/stalled-before-the-identity"
    sleep 3600
    exit 0
fi
"""

#: The same, one step later: the playbook REALLY runs -- the account and the
#: groups are made -- and the wrapper holds the apply right after it, so the
#: phase is not settled and the journal still says what the apply INTENDED.
#: The plan leaves a MARKER when the identity playbook has really finished, so
#: a case waits for the PHASE and not for a proxy of it: the account is there
#: long before the shared pool is, and a kill that lands between the two
#: interrupts a phase that had not run yet.
PLAN_STALL_AFTER_THE_IDENTITY = """if [ "$AA_N" = 1 ]; then
    "$AA_REAL" "$@"
    rc=$?
    touch "$STATE/phase1-done"
    sleep 3600
    exit $rc
fi
"""


#: The grant that cannot land: a path that is not there.
BREAK_THE_GRANTS = '''"""Put a grant on the ACL list that cannot land.

The playbook applies the grants in the order they are given, so the ones
before this one are on the host when the ACL task fails on it. That is the
state a failure in the middle of the ACL phase leaves behind.
"""
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    variables = json.load(handle)
grants = list(variables.get("agent_acl_grants") or [])
grants.append({
    "path": "/proc/aa-no-such-path",
    "entity": "agent",
    "etype": "user",
    "permissions": "r-x",
})
variables["agent_acl_grants"] = grants
with open(path, "w", encoding="utf-8") as handle:
    json.dump(variables, handle)
'''


def write_a_file_on_the_guest(vm, path: str, text: str, mode: int = 0o644) -> None:
    """Write a file on the guest, as root, without a quoting puzzle."""
    payload = base64.b64encode(text.encode('utf-8')).decode('ascii')
    quoted = shlex.quote(path)
    vm.ssh('sudo', 'sh', '-c',
           f'mkdir -p "$(dirname {quoted})" && printf %s {payload} | base64 -d > {quoted} '
           f'&& chmod {mode:o} {quoted}')


def install_the_fault_injector(vm, plan: str) -> None:
    """Put a fault between the tool and its playbook.

    The real playbook is moved aside under its own name and the wrapper takes
    its place. The wrapper counts the runs, so the plan can break exactly the
    one the case is about.
    """
    vm.ssh('sudo', 'mv', PLAYBOOK_BIN, f'{PLAYBOOK_BIN}.real')
    write_a_file_on_the_guest(vm, f'{FAULT_DIR}/plan', plan)
    write_a_file_on_the_guest(vm, PLAYBOOK_BIN, THE_FAULT_INJECTOR, mode=0o755)
    vm.ssh('sudo', 'rm', '-f', f'{FAULT_DIR}/count', f'{FAULT_DIR}/pid', f'{FAULT_DIR}/hb',
           f'{FAULT_DIR}/phase1-done', f'{FAULT_DIR}/stalled-before-the-identity')
    # The wrapper runs unprivileged, so the directory has to be writable by
    # it: its count, its pid and its heartbeat are written there.
    vm.ssh('sudo', 'chmod', '0777', FAULT_DIR)
    # The wrapper runs in the domain of the unit that holds the apply, and
    # that domain may WRITE a file that is already there but may not CREATE
    # one: so the count and the pid are made HERE, and the wrapper only
    # writes into them.
    vm.ssh('sudo', 'sh', '-c',
           f'printf 0 > {FAULT_DIR}/count; : > {FAULT_DIR}/pid; '
           f'chmod 0666 {FAULT_DIR}/count {FAULT_DIR}/pid')
    start_the_reaper(vm)


def start_the_reaper(vm) -> None:
    """Start the reaper that takes the fault away when the test process dies.

    It runs on the GUEST and it is detached, so it does not depend on the
    test process: a test that is killed leaves the guest clean anyway.
    """
    write_a_file_on_the_guest(vm, f'{FAULT_DIR}/reaper.py', THE_REAPER, mode=0o755)
    token = guest_text(vm, 'sudo', '/usr/bin/python3', '-c',
                       'import uuid; print(uuid.uuid4())').strip()
    vm.ssh('sudo', 'sh', '-c',
           f'printf %s {token} > {FAULT_DIR}/token; touch {FAULT_DIR}/hb')
    # The wrapper touches the heartbeat as an unprivileged user: the file
    # has to be writable by it, or the reaper never sees the fault in use.
    vm.ssh('sudo', 'chmod', '0666', f'{FAULT_DIR}/hb')
    vm.ssh('sudo', 'sh', '-c',
           f'nohup setsid /usr/bin/python3 {FAULT_DIR}/reaper.py {token} {FAULT_DIR} '
           f'{PLAYBOOK_BIN} {ESCALATION_FILE} {FAULT_IDLE_SECONDS} {FAULT_MAX_AGE_SECONDS} '
           '>/dev/null 2>&1 &')


def remove_the_fault_injector(vm) -> None:
    """Give the tool its own playbook back."""
    vm.ssh('sudo', 'sh', '-c',
           f'if [ -f {PLAYBOOK_BIN}.real ]; then mv {PLAYBOOK_BIN}.real {PLAYBOOK_BIN}; fi; '
           f'rm -rf {FAULT_DIR}')


def remove_the_escalation(vm) -> None:
    """Take the injected sudo rule away: the agent must not keep it."""
    vm.ssh('sudo', 'rm', '-f', ESCALATION_FILE, check=False)


def the_fault_is_gone(vm) -> bool:
    """Whether the guest is free of the fault's artifacts.

    Read from the GUEST, not from what the test thinks it did: the fault
    directory, the injected sudo rule and the kill in the installed code.
    """
    if the_state_of_a_path(vm, FAULT_DIR).state != ABSENT:
        return False
    if the_state_of_a_path(vm, ESCALATION_FILE).state != ABSENT:
        return False
    patched = vm.ssh('sudo', 'grep', '-c', '_os._exit(9)',
                     the_installed_provision_module(vm), check=False)
    return patched.stdout.strip() in ('', '0')


def wait_until_the_fault_is_gone(vm, seconds: int = 120) -> None:
    """Wait for the GUEST to take the fault away.

    The test does not do it: the point is that the guest does it, whatever
    happens to the test process. A test that is killed does not run its
    finally, and the guest must be clean anyway.
    """
    deadline = time.time() + seconds
    while time.time() < deadline:
        if the_fault_is_gone(vm):
            return
        time.sleep(1)
    raise AssertionError(
        f'the fault was still on the guest after {seconds} seconds: '
        'the cleanup depends on the test process')


def kill_the_apply_when(vm, unit: str, plan: str, condition: str, worktree_path: str) -> None:
    """Run an apply until the host says what the case waits for, and kill it.

    The run is a transient unit of its own, so the kill takes the whole tree:
    the CLI, the re-executed root half, and the ansible-playbook it drives.
    Killing a pid is not enough -- sudo interposes its own process, so the
    pid the shell backgrounds is not the one running the tool -- and a
    pkill -f is worse still: it matched the shell that issued it and
    SIGKILLed the test itself. systemctl kill on the unit's cgroup takes the
    whole tree, deterministically.

    The apply is HELD where the case says by the fault injector: the wrapper
    takes the playbook's place and stops there, so the host is in the state
    the case is about when the kill lands.

    The fault is taken away by the GUEST and not by this process: a test that
    dies does not run its finally, and the host has to be clean anyway.
    """
    install_the_fault_injector(vm, plan)
    vm.ssh('sudo', 'systemctl', 'reset-failed', unit, check=False)
    vm.ssh('sudo', 'systemd-run', '--unit', unit, '--collect', '--quiet',
           BIN, 'apply', '--dev', BUILDER, worktree_path)
    script = (
        'i=0\n'
        'while [ "$i" -lt 18000 ]; do\n'
        '    if ' + condition + '; then\n'
        '        exit 0\n'
        '    fi\n'
        '    sleep 0.05\n'
        '    i=$((i+1))\n'
        'done\n'
        'exit 3\n'
    )
    waited = vm.ssh('sh', '-c', script, check=False, timeout=900)
    assert waited.returncode == 0, (
        'the apply never reached the point the case waits for, so the kill tested nothing:\n'
        + waited.stdout + waited.stderr
    )
    killed = vm.ssh('sudo', 'systemctl', 'kill', '--signal=KILL', unit, check=False)
    assert killed.returncode == 0, f'could not kill the unit: {killed.stderr}'
    deadline = 60
    while deadline:
        if vm.ssh('systemctl', 'is-active', '--quiet', unit, check=False).returncode != 0:
            break
        time.sleep(1)
        deadline -= 1
    assert vm.ssh('systemctl', 'is-active', '--quiet', unit, check=False).returncode != 0, (
        'the killed unit is still running, so nothing was interrupted')
    wait_until_the_fault_is_gone(vm)


def the_record_on_disk(vm) -> dict | None:
    """The journal AS IT IS ON THE DISK -- read, not reported.

    None when there is no journal. A journal that is there and cannot be read
    is an error and not an absence: it is not read as "nothing was claimed".
    """
    state = the_state_of_a_path(vm, STATE_FILE)
    if state.state == ABSENT:
        return None
    if state.state != PRESENT:
        raise AssertionError(
            f'the journal at {STATE_FILE} could not be read (exit code {state.code}), '
            'so what it says is unknown'
        )
    raw = guest_text(vm, 'sudo', 'cat', STATE_FILE)
    try:
        return json.loads(raw)
    except ValueError as error:
        raise AssertionError(f'the journal at {STATE_FILE} could not be read: {error}') from error


def the_ownership_in(record: dict) -> dict:
    """The ownership claims of a journal, as they are ON THE DISK.

    A claim says WHAT this tool made -- "created" or "adopted" -- and it is
    about a resource nobody looked at yet. The PROOF that says WHICH one is
    in the proofs, and the number the apply reserved is in there.
    """
    return dict(record.get('owned') or {})


def the_proofs_in(record: dict) -> dict:
    """The PROOFS of a journal: the number each claim carries.

    A claim without a proof is a claim about a NAME, and a name can be taken
    by somebody else: it is not a permission to remove anything.
    """
    return dict(record.get('proofs') or {})


def the_pending_claims_in(record: dict) -> dict:
    """The INTENTS of a journal: what this apply was ABOUT to create.

    An intent is not a claim: the rollback confirms it against the host
    before it acts on it, and that is what tells this apply's account from
    somebody else's.
    """
    return dict(record.get('pending') or {})


def the_targets_to_restore(record: dict) -> list[str]:
    """The targets whose ACLs this apply MAY have written.

    The OBLIGATION is a thing of its own: a snapshot exists even for an apply
    that never reached the phase that writes the ACLs, and a rollback that
    restored it would take an administrator's change away.
    """
    return sorted(
        path for path, target in (record.get('targets') or {}).items()
        if target.get('restore_required')
    )


def the_retired_slots_in(record: dict) -> list[dict]:
    """The slot files this apply CLOSED, and the mode each one had before."""
    return list(record.get('retired') or [])


#: The shared pool on the guest: the slot files, and the budget that says how
#: many of them the pool has.
POOL_DIR = f'{STATE_DIR}/heavy/default'


def the_slot_file(number: int) -> str:
    """One of the pool's slots: the file a participant locks."""
    return f'{POOL_DIR}/slot-{number}'


def the_budget_file() -> str:
    """The file that says how many slots the pool has."""
    return f'{POOL_DIR}/slots'


def the_mode_of_a_path(vm, path: str) -> str:
    """The mode of a file on the guest, as the octal digits stat prints."""
    return guest_text(vm, 'sudo', 'stat', '-c', '%a', path).strip()


def the_developer_can_open(vm, path: str) -> bool:
    """Whether the DEVELOPER may open a slot file for writing.

    A pool is usable when a participant may open a slot -- that is what the
    slot files are for, and closing them takes exactly that away. The check
    runs as the developer and not as root: a pool only root may use is not a
    pool.
    """
    opened = vm.ssh('sudo', '-u', BUILDER, '/usr/bin/python3', '-c',
                    f"open({path!r}, 'r+').close()", check=False)
    return opened.returncode == 0


def write_the_budget(vm, slots: str) -> None:
    """The operator's own budget file: the number of slots the pool has."""
    vm.ssh('sudo', 'sh', '-c', f'printf %s {slots} > {the_budget_file()}')


def the_installed_provision_module(vm) -> str:
    """Where the INSTALLED tool's provision module lives on the guest."""
    found = guest_text(vm, 'sudo', 'sh', '-c',
                       f'ls -1 {LIB}/agent-isolation/lib/python3.*/site-packages/'
                       'agent_isolation/provision.py')
    return found.strip().splitlines()[0]


def _the_kill_in_the_retirement(path: str) -> str:
    """The sed that puts the kill into the installed code.

    The pattern is ANCHORED and the replacement keeps the line it replaces:
    the kill goes right after the close, and nowhere else.

    The kill puts the tool's own code back BEFORE it dies: the guest must
    not keep the test's code in the installed tool, not even for a moment,
    and the killed process is the one that can do it.
    """
    slash = chr(92)
    lines = [
        'import os as _os, shutil as _sh',
        'with open(' + repr(f'{FAULT_DIR}/pid') + ', ' + repr('w') + ') as _f: '
        '_f.write(str(_os.getpid()))',
        'open(' + repr(f'{FAULT_DIR}/hb') + ', ' + repr('w') + ').close()',
        '_sh.copyfile(' + repr(f'{FAULT_DIR}/module.backup') + ', '
        + repr(path + '.aa-restore') + ')',
        '_os.replace(' + repr(path + '.aa-restore') + ', ' + repr(path) + ')',
        '_os.remove(' + repr(f'{FAULT_DIR}/module.backup') + ')',
        '_os._exit(9)',
    ]
    # The indentation of the line the kill replaces is CAPTURED and put back
    # on every line of the block: the block is a block of the code it is put
    # into, and a block that is indented differently is not Python.
    indent = slash + '1'
    body = (slash + 'n').join(indent + line for line in lines)
    return ('s|^' + slash + '( *' + slash + ')self' + slash + '._retirement' + slash + '.close()$|'
            + indent + 'self._retirement.close()' + slash + 'n'
            + body + '|')


def kill_the_run_after_the_retirement(vm) -> None:
    """Make the tool DIE right after the retirement closed the slot files.

    The kill is IN the installed code, at the one line that closes the slots:
    the process dies there, so nothing after it runs -- no cleanup, no journal
    rewrite, no finally. What is left on the host is what a real kill leaves:
    closed slot files, and the record of what they were.
    """
    path = the_installed_provision_module(vm)
    vm.ssh('sudo', 'mkdir', '-p', FAULT_DIR)
    vm.ssh('sudo', 'cp', path, f'{FAULT_DIR}/module.backup')
    vm.ssh('sudo', 'sh', '-c', f'printf %s {path} > {FAULT_DIR}/module')
    vm.ssh('sudo', 'sed', '-i', _the_kill_in_the_retirement(path), path)
    patched = vm.ssh('sudo', 'grep', '-c', '_os._exit(9)', path, check=False)
    assert patched.returncode == 0 and patched.stdout.strip() == '1', (
        'the kill was not installed in the guest:\n' + patched.stdout + patched.stderr)
    start_the_reaper(vm)


def undo_the_kill(vm) -> None:
    """Give the installed tool its own code back."""
    path = the_installed_provision_module(vm)
    vm.ssh('sudo', 'sh', '-c',
           f'if [ -f {FAULT_DIR}/module.backup ]; then '
           f'cp {FAULT_DIR}/module.backup {path}.aa-restore '
           f'&& mv {path}.aa-restore {path} && rm -f {FAULT_DIR}/module.backup; fi')


class TestTheRecoveryMatrixOnARealHost:
    """The recovery of a partly executed apply, on a host that really changes.

    The unit suite (tests/test_recovery.py) proves the RECOVERY LOGIC against a
    host that is simulated: it changes the files, it answers the journal, and
    it fails where the case says. This class is the other half -- the real
    playbook, the real kernel ACLs, the real journal on the real disk -- and it
    walks the apply's stages in order, failing at each of them in turn.

    THE FAILURE IS INJECTED AT ONE PLACE: the playbook run. The tool runs it
    twice -- once for the identity, once for the ACLs -- so a wrapper that
    counts the runs can break exactly the boundary a case is about. A case
    that needs a KILL instead of a failure stalls the installed tool itself,
    in the middle of the identity phase, so the interruption lands where the
    case says it does. Nothing else about the host is faked: the account, the
    groups, the ACLs and the journal are the real ones, and they are read
    back from the host.

    Every case walks the same road: the host is read, the journal is read FROM
    THE DISK, the rollback runs, the host is read again, and the rollback runs
    a second time. The last step matters as much as the first: a recovery that
    cannot be repeated is not a recovery.

    THE JOURNAL IS READ AS THE ACCEPTED ARCHITECTURE WRITES IT: the ownership
    says WHAT this tool made, the proofs say WHICH one -- by the number the
    apply reserved -- and the pending claims say what the apply was ABOUT to
    create. A claim nobody looked at is not a claim, and a rollback that
    believes it would delete somebody else's account.
    """

    def _the_rollback_again(self, ready, wt, baseline):
        """A second rollback: it succeeds, and it changes nothing."""
        again = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert again.returncode == 0, again.stdout + again.stderr
        after = acl_dump(ready, wt)
        assert after == baseline, ('the second rollback changed the ACL state:\n'
                                  + where_two_dumps_differ(baseline, after))

    def test_a_failure_before_the_first_mutation_leaves_the_host_alone(self, ready, fresh_host):
        """Nothing of the apply is on the host, and the rollback has nothing to do.

        The toolchain the host is asked for is not there, and the preflight
        refuses BEFORE the first write: no journal, no account, no ACL.
        """
        wt = fresh_host
        baseline = acl_dump(ready, wt)

        applied = ready.ssh(BIN, 'apply', '--dev', BUILDER, '--toolchain',
                            '/srv/agent-work/no-such-toolchain', wt, check=False, timeout=900)
        assert applied.returncode == 2, ('the apply did not refuse a toolchain that is not there:\n'
                                         + applied.stdout + applied.stderr)
        assert 'toolchain' in applied.stdout + applied.stderr, applied.stdout + applied.stderr

        # The host: nothing of the apply is on it.
        assert acl_dump(ready, wt) == baseline, 'the refused apply changed an ACL'
        assert_absent('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                      'the refused apply created the account')
        assert the_record_on_disk(ready) is None, 'the refused apply left a journal behind'

        # The rollback: there is nothing to undo, and it says so.
        rolled = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        assert 'nothing to roll back' in rolled.stdout, rolled.stdout
        assert acl_dump(ready, wt) == baseline, 'the rollback of a refused apply changed an ACL'

        self._the_rollback_again(ready, wt, baseline)

    def test_a_failure_after_the_identity_restores_no_acl(self, ready, fresh_host):
        """The identity is there, the ACL phase never ran, and no ACL is restored.

        The agent is given a sudo rule right after the identity phase, and the
        audit that runs before the ACL phase catches it: the apply stops with
        the account created and no grant written. The journal names no target
        to restore -- this apply changed no ACL -- so the rollback takes the
        account away and leaves every ACL alone.
        """
        wt = fresh_host
        baseline = acl_dump(ready, wt)
        install_the_fault_injector(ready, PLAN_ESCALATE_AFTER_THE_IDENTITY)
        try:
            applied = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
            assert applied.returncode == 2, ('the apply did not stop at the audit:\n'
                                             + applied.stdout + applied.stderr)
            assert 'sudo rule' in applied.stdout + applied.stderr, applied.stdout + applied.stderr
            # The GUEST takes the fault away: the test process is not
            # what cleans the host up, because a test that dies does
            # not run its finally.
            wait_until_the_fault_is_gone(ready)
        finally:
            remove_the_fault_injector(ready)
            remove_the_escalation(ready)

        # The host: the identity is there, and the ACLs are untouched.
        assert_present('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                       'the failed apply left no identity to recover from')
        assert acl_dump(ready, wt) == baseline, 'the ACL phase that never ran changed an ACL'

        # The journal, read from the disk: the identity is claimed, and the
        # claim carries the number the account on the host carries.
        record = the_record_on_disk(ready)
        assert record is not None, 'the failed apply left no journal, so there is nothing to roll back from'
        owned = the_ownership_in(record)
        assert owned.get('user') == 'created', owned
        assert owned.get('own-group') == 'created', owned
        host_uid = the_state_of_a_name(ready, ('getent', 'passwd', 'agent')).record.split(':')[2]
        assert the_proofs_in(record).get('user') == host_uid, (
            f'the claim does not carry the number the account on the host carries: {record}')
        # The intents are settled: they are facts now, and nothing is left pending.
        assert the_pending_claims_in(record) == {}, record.get('pending')
        # And no ACL was written, so no ACL is ours to put back.
        assert the_targets_to_restore(record) == [], (
            f'the journal names targets to restore although this apply wrote no ACL: {record.get("targets")}')

        # The rollback: the account goes, and no ACL is rewritten.
        rolled = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        after = acl_dump(ready, wt)
        assert after == baseline, ('the rollback rewrote an ACL although this apply wrote none:\n'
                                   + where_two_dumps_differ(baseline, after))
        assert_absent('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                      'the rollback left the account behind')
        assert_the_recovery_data_is_gone(ready)

        self._the_rollback_again(ready, wt, baseline)

    def test_a_failure_in_the_middle_of_the_identity_is_rolled_back(self, ready, fresh_host):
        """The identity playbook fails with part of its work already done.

        The collaboration group, the private group, the account and the home
        are made before the task that fails, so the host is half provisioned
        and the journal says what is really there. The rollback takes it
        back, the ACLs are not touched -- the ACL phase never ran -- and the
        retry converges.
        """
        wt = fresh_host
        baseline = acl_dump(ready, wt)
        install_the_fault_injector(ready, PLAN_BREAK_THE_IDENTITY)
        write_a_file_on_the_guest(ready, f'{FAULT_DIR}/break_the_identity.py', BREAK_THE_IDENTITY)
        try:
            applied = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
            assert applied.returncode != 0, ('the apply reported success although the identity playbook failed:\n'
                                             + applied.stdout + applied.stderr)
            assert 'playbook failed' in applied.stdout + applied.stderr, applied.stdout + applied.stderr
        finally:
            remove_the_fault_injector(ready)

        # The host: the tasks before the failing one really ran.
        assert_present('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                       'the failed apply left no identity to recover from')
        assert_present("the agent's private group", the_state_of_a_name(ready, ('getent', 'group', 'agent')),
                       'the failed apply left no private group to recover from')

        # The journal, read from the disk: the claim about the account is
        # still PENDING, because nobody wrote it down as a fact -- and it
        # carries the number this apply reserved, so the rollback can tell
        # this account from somebody else's.
        record = the_record_on_disk(ready)
        assert record is not None, 'the failed apply left no journal, so there is nothing to roll back from'
        pending = the_pending_claims_in(record)
        assert 'user' in pending, pending
        host_uid = the_state_of_a_name(ready, ('getent', 'passwd', 'agent')).record.split(':')[2]
        assert pending['user'].get('fact') == host_uid, (
            f'the claim does not carry the number the account on the host carries: {pending}')
        assert 'user' not in the_ownership_in(record), (
            f'the journal claims the account although nobody confirmed it: {record.get("owned")}')
        assert the_targets_to_restore(record) == [], (
            'the journal names targets to restore although this apply wrote no ACL: '
            f'{record.get("targets")}')

        # The rollback: it looks at the host, and the account and the private
        # group carry the numbers this apply reserved -- so they are this
        # apply's, and they go. The ACLs are not touched: the ACL phase never
        # ran.
        rolled = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        after = acl_dump(ready, wt)
        assert after == baseline, ('the rollback rewrote an ACL although the ACL phase never ran:\n'
                                   + where_two_dumps_differ(baseline, after))
        assert_absent('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                      'the rollback left the account behind')
        assert_absent("the agent's private group", the_state_of_a_name(ready, ('getent', 'group', 'agent')),
                      'the rollback left the private group behind')
        assert_the_recovery_data_is_gone(ready)

        self._the_rollback_again(ready, wt, baseline)

        # And the apply again: the host is clean, so it converges.
        again = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert again.returncode == 0, again.stdout + applied.stderr

    def test_a_sigkill_before_the_identity_claims_nothing(self, ready, fresh_host):
        """The apply is killed before the identity phase: nothing is claimed.

        The journal names what the apply was GOING to create. The host was
        never changed, so the next process has to read the intents, find
        nothing on the host, and settle them as "not created" -- without
        touching the host and without a claim anybody could act on.
        """
        wt = fresh_host
        kill_the_apply_when(
            ready, 'aa-kill-before', PLAN_STALL_BEFORE_THE_IDENTITY,
            f'test -f {FAULT_DIR}/stalled-before-the-identity',
            wt,
        )

        # The host: the identity phase never ran, so nothing of it is there.
        assert_absent('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                      'the killed apply created the account although the identity phase never ran')

        # The journal: an INTENT, not a claim. Nobody looked at the host yet.
        record = the_record_on_disk(ready)
        assert record is not None, 'the killed apply left no journal, so there is nothing to recover from'
        pending = the_pending_claims_in(record)
        assert 'user' in pending, pending
        assert 'user' not in the_ownership_in(record), (
            'the killed apply claimed the account although nobody looked at the host: '
            f'{record.get("owned")}'
        )

        # The rollback: the intents are settled against a host that holds
        # nothing, so they are settled as "not created" and the journal goes.
        rolled = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        assert_absent('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                      'the rollback created the account it was meant to undo')
        assert_the_recovery_data_is_gone(ready)

    def test_a_sigkill_after_the_identity_says_which_account_it_is(self, ready, fresh_host):
        """The apply is killed AFTER the identity phase really finished.

        The account and the private group are there; the intents are in the
        journal and the host holds what they name: the account and the private
        group carry the numbers this apply reserved for them. The next process
        reads the host, says WHICH account it is -- by the number -- and takes
        it back.

        The shared pool goes with it: the pool's directories were published
        with their identity written down BEFORE they were visible under their
        own names, so the host can prove that this apply made them.
        """
        wt = fresh_host
        kill_the_apply_when(
            ready, 'aa-kill-after-the-identity', PLAN_STALL_AFTER_THE_IDENTITY,
            f'[ -s {STATE_FILE} ] && test -f {FAULT_DIR}/phase1-done',
            wt,
        )

        # The host: the identity phase really ran before the kill.
        account = the_state_of_a_name(ready, ('getent', 'passwd', 'agent'))
        assert_present('the agent account', account,
                       'the killed apply left no identity on the host')
        assert_present("the agent's private group", the_state_of_a_name(ready, ('getent', 'group', 'agent')),
                       'the killed apply left no private group on the host')
        host_uid = account.record.split(':')[2]

        # The journal: the intents are there, and nobody has looked at the
        # host yet -- so nothing is claimed.
        record = the_record_on_disk(ready)
        assert record is not None, 'the killed apply left no journal, so there is nothing to recover from'
        pending = the_pending_claims_in(record)
        assert pending.get('user', {}).get('fact') == host_uid, pending
        assert 'user' not in the_ownership_in(record), (
            f'the killed apply claimed the account although nobody looked at the host: {record.get("owned")}')

        # The rollback: it looks at the host. The account and the group carry
        # the numbers this apply reserved, so they are this apply's, and the
        # journal says WHICH ones -- by the number.
        rolled = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        assert_absent('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                      'the rollback left an account that carries the number this apply reserved')
        assert_absent("the agent's private group", the_state_of_a_name(ready, ('getent', 'group', 'agent')),
                      'the rollback left a group that carries the number this apply reserved')
        assert_absent('the shared pool', the_state_of_a_path(ready, f'{STATE_DIR}/heavy'),
                      'the rollback left a pool this apply published')
        assert_the_recovery_data_is_gone(ready)

    def test_a_sigkill_leaves_a_foreign_account_alone(self, ready, fresh_host):
        """The account on the host carries ANOTHER number: it is not ours.

        The apply is killed after the identity phase, so the journal names the
        account it was going to create and the number it reserved for it.
        Then somebody else's account takes the name -- with a number this
        apply did not reserve. The rollback must not remove it: a mismatch is
        a CONFLICT, not a permission to delete, and the intent stays in the
        journal until an operator decides.
        """
        wt = fresh_host
        kill_the_apply_when(
            ready, 'aa-kill-after', PLAN_STALL_AFTER_THE_IDENTITY,
            f'[ -s {STATE_FILE} ] && test -f {FAULT_DIR}/phase1-done',
            wt,
        )
        reserved = the_pending_claims_in(ready if False else (the_record_on_disk(ready) or {})).get(
            'user', {}).get('fact')
        assert reserved is not None, 'the journal does not name the number the account was given'

        # Somebody else's account takes the name, with another number. The
        # agent's user manager is still running and the account lingers, so
        # the manager is stopped first: an account with a running session
        # cannot be deleted, and the group that is its primary one goes
        # with it.
        ready.ssh('sudo', 'loginctl', 'disable-linger', 'agent', check=False)
        ready.ssh('sudo', 'systemctl', 'stop', f'user@{reserved}.service', check=False)
        ready.ssh('sudo', 'userdel', '-r', 'agent', check=False)
        ready.ssh('sudo', 'groupdel', 'agent', check=False)
        ready.ssh('sudo', 'groupadd', '-g', str(FOREIGN_NUMBER), 'agent')
        ready.ssh('sudo', 'useradd', '-u', str(FOREIGN_NUMBER), '-g', 'agent', '-M', 'agent')

        rolled = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode != 0, (
            'the rollback reported success although the account on the host is not this apply\'s:\n'
            + rolled.stdout + rolled.stderr)
        assert 'not the one this apply created' in rolled.stderr, rolled.stderr

        # The foreign account is still there: a conflict is not a permission.
        assert_present('the foreign account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                       'the rollback removed an account that is not this apply\'s')
        # And it is still the FOREIGN account: the number this apply
        # reserved is not the number on the host.
        foreign = ready.ssh('getent', 'passwd', 'agent')
        assert f':{FOREIGN_NUMBER}:' in foreign.stdout, foreign.stdout
        assert f':{reserved}:' not in foreign.stdout, foreign.stdout
        # And the intent is still in the journal: the operator has to decide.
        pending = the_pending_claims_in(the_record_on_disk(ready) or {})
        assert pending.get('user', {}).get('fact') == reserved, pending

        # THE MANUAL DECISION: the operator takes the foreign account and
        # the pool away, and then the rollback can finish.
        ready.ssh('sudo', 'userdel', '-r', 'agent', check=False)
        ready.ssh('sudo', 'groupdel', 'agent', check=False)
        ready.ssh('sudo', 'rm', '-rf', f'{STATE_DIR}/heavy')
        again = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert again.returncode == 0, again.stdout + again.stderr
        assert_the_recovery_data_is_gone(ready)

    def test_a_failure_in_the_middle_of_the_acl_phase_is_rolled_back(self, ready, fresh_host):
        """The ACL phase fails with its grants half written, and the rollback
        puts the ACL state back.

        One grant of the phase cannot land, so the grants before it stay where
        they landed and the task fails on it. The write-ahead says which
        targets the phase may have written, and that record is what lets the
        rollback undo them.
        """
        wt = fresh_host
        baseline = acl_dump(ready, wt)
        install_the_fault_injector(ready, PLAN_BREAK_THE_GRANTS)
        write_a_file_on_the_guest(ready, f'{FAULT_DIR}/break_the_grants.py', BREAK_THE_GRANTS)
        try:
            applied = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
            assert applied.returncode != 0, ('the apply reported success although the ACL task failed:\n'
                                             + applied.stdout + applied.stderr)
            assert 'playbook failed' in applied.stdout + applied.stderr, applied.stdout + applied.stderr
        finally:
            remove_the_fault_injector(ready)

        # The host: the grants landed, and that is the premise of the case.
        granted = acl_dump(ready, wt)
        assert granted != baseline, 'the ACL phase that failed wrote nothing, so this case proves nothing'

        # The journal: it names the targets a rollback has to put back.
        record = the_record_on_disk(ready)
        assert record is not None, 'the failed apply left no journal, so there is nothing to roll back from'
        assert the_targets_to_restore(record), (
            'the journal names no target to restore, so a rollback would change nothing')

        # The rollback: the ACL state comes back.
        rolled = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        after = acl_dump(ready, wt)
        assert after == baseline, ('the rollback did not restore the ACL state:\n'
                                   + where_two_dumps_differ(baseline, after))
        assert_absent('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                      'the rollback left the account behind')
        assert_the_recovery_data_is_gone(ready)

        self._the_rollback_again(ready, wt, baseline)

        # And the apply again: the host is clean, so it converges.
        again = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert again.returncode == 0, again.stdout + applied.stderr
        assert acl_dump(ready, wt) != baseline, 'the second apply granted nothing, so it proves nothing'

    def test_a_failure_after_the_acl_phase_and_before_the_record(self, ready, fresh_host):
        """The ACLs are written and the record of them is not.

        The journal cannot be written once the ACL phase is through, so the
        grants are on the host and the record of them is not. The rollback
        still puts the ACL state back: the write-ahead named the targets the
        phase may have written, and that record is on the disk.
        """
        wt = fresh_host
        baseline = acl_dump(ready, wt)
        install_the_fault_injector(ready, PLAN_FREEZE_THE_JOURNAL)
        try:
            applied = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
            assert applied.returncode != 0, ('the apply reported success although the journal '
                                             'could not be written:\n'
                                             + applied.stdout + applied.stderr)
            assert STATE_FILE in applied.stderr, applied.stdout + applied.stderr
        finally:
            remove_the_fault_injector(ready)
            take_the_immutable_flag_away(ready, STATE_FILE)

        # The host: the grants landed.
        granted = acl_dump(ready, wt)
        assert granted != baseline, 'the ACL phase wrote nothing, so this case proves nothing'

        # The journal: the grants are NOT in it -- the write failed before they
        # were recorded -- and the targets to restore ARE.
        record = the_record_on_disk(ready)
        assert record is not None, 'the failed apply left no journal, so there is nothing to roll back from'
        assert record.get('grants') == [], (
            f'the grants were recorded although the write failed: {record.get("grants")}'
        )
        assert the_targets_to_restore(record), (
            'the journal names no target to restore, so a rollback would change nothing')

        # The rollback: the ACL state comes back, even though the record of
        # the grants was never made.
        rolled = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        after = acl_dump(ready, wt)
        assert after == baseline, ('the rollback did not restore the ACL state:\n'
                                   + where_two_dumps_differ(baseline, after))
        assert_absent('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                      'the rollback left the account behind')
        assert_the_recovery_data_is_gone(ready)

        self._the_rollback_again(ready, wt, baseline)

    def test_a_failure_in_the_final_audit_is_rolled_back(self, ready, fresh_host):
        """The apply is through with the ACLs and stops at the last audit.

        The agent is given a sudo rule right after the ACL phase, and the
        final audit catches it: the apply fails with the grants written and
        recorded. The rollback puts the ACL state back and takes the account
        away.
        """
        wt = fresh_host
        baseline = acl_dump(ready, wt)
        install_the_fault_injector(ready, PLAN_ESCALATE_AFTER_THE_ACL_PHASE)
        try:
            applied = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
            assert applied.returncode == 2, ('the apply did not stop at the final audit:\n'
                                             + applied.stdout + applied.stderr)
            assert 'sudo rule' in applied.stdout + applied.stderr, applied.stdout + applied.stderr
            # The GUEST takes the fault away: the test process is not
            # what cleans the host up, because a test that dies does
            # not run its finally.
            wait_until_the_fault_is_gone(ready)
        finally:
            remove_the_fault_injector(ready)
            remove_the_escalation(ready)

        # The host: the grants landed and were recorded.
        granted = acl_dump(ready, wt)
        assert granted != baseline, 'the ACL phase wrote nothing, so this case proves nothing'
        record = the_record_on_disk(ready)
        assert record is not None, 'the failed apply left no journal, so there is nothing to roll back from'
        assert record.get('grants'), 'the grants were not recorded, so the audit stopped earlier than it claims'
        assert the_targets_to_restore(record), (
            'the journal names no target to restore, so a rollback would change nothing')

        # The rollback: the ACL state comes back.
        rolled = ready.ssh(BIN, 'rollback', '--dev', BUILDER, wt, check=False, timeout=900)
        assert rolled.returncode == 0, rolled.stdout + rolled.stderr
        after = acl_dump(ready, wt)
        assert after == baseline, ('the rollback did not restore the ACL state:\n'
                                   + where_two_dumps_differ(baseline, after))
        assert_absent('the agent account', the_state_of_a_name(ready, ('getent', 'passwd', 'agent')),
                      'the rollback left the account behind')
        assert_the_recovery_data_is_gone(ready)

        self._the_rollback_again(ready, wt, baseline)

    def test_a_kill_right_after_the_slot_files_were_closed_is_recovered(self, ready, fresh_host):
        """The pool is left with closed slots, and the next run puts them back.

        The retirement closes the slot files the budget no longer covers, and
        the modes it took off them live nowhere but in the process that closed
        them -- and in the journal, which names the files and the modes they
        had BEFORE they were closed. So the process is KILLED right there: the
        slots are closed, and the record of what they were is on the disk.

        The recovery is a NEW process, and it finds the unfinished retirement
        before it changes anything: it puts the modes back, and the pool is
        usable again.
        """
        wt = fresh_host
        applied = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert applied.returncode == 0, applied.stdout + applied.stderr

        # The pool: four slots, and a participant may open one.
        mode = the_mode_of_a_path(ready, the_slot_file(0))
        assert mode == '660', f'the slot file does not have the mode the pool gives its slots: {mode}'
        assert the_developer_can_open(ready, the_slot_file(0)), (
            'the developer cannot open a slot of the pool this apply created')

        # The operator shrinks the budget: two of the four slots are surplus.
        write_the_budget(ready, '2')

        # The kill: the process dies right after the retirement closed them.
        kill_the_run_after_the_retirement(ready)
        try:
            killed = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
            assert killed.returncode == 9, (
                'the apply did not die where the kill was put:\n'
                + killed.stdout + killed.stderr)
            # The GUEST takes the fault away: the test process is not
            # what cleans the host up, because a test that dies does
            # not run its finally.
            wait_until_the_fault_is_gone(ready)
        finally:
            undo_the_kill(ready)

        # The host: the slots are closed, and nobody may open them any more.
        mode = the_mode_of_a_path(ready, the_slot_file(2))
        assert mode == '600', f'the kill did not leave the slot file closed: {mode}'
        assert not the_developer_can_open(ready, the_slot_file(2)), (
            'the developer may still open a slot file the retirement closed')

        # The journal: it names the files and the modes that have to be put back.
        record = the_record_on_disk(ready)
        assert record is not None, 'the killed apply left no journal, so there is nothing to recover from'
        retired = the_retired_slots_in(record)
        assert retired, f'the journal names no retired slot, so there is nothing to put back: {record}'
        assert {slot['path'] for slot in retired} == {
            the_slot_file(2), the_slot_file(3)}, retired
        assert {slot['mode'] for slot in retired} == {0o660}, retired

        # The operator puts the budget back, so the next run has nothing of its own to retire.
        write_the_budget(ready, '4')

        # The next run: a NEW process, and it recovers before it changes anything.
        again = ready.ssh(BIN, 'apply', '--dev', BUILDER, wt, check=False, timeout=900)
        assert again.returncode == 0, again.stdout + again.stderr

        # The host: the modes are back, and the pool is usable again.
        mode = the_mode_of_a_path(ready, the_slot_file(2))
        assert mode == '660', f'the recovery did not put the mode back: {mode}'
        assert the_developer_can_open(ready, the_slot_file(2)), (
            'the developer cannot open the slot file the recovery put back')
