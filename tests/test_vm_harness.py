"""The contracts of the VM harness, checked without a VM.

The harness that boots a guest cannot be tested without a guest, but its
CONTRACTS can: qemu is a child process, and a child process is cheap. These
tests use a harmless command where qemu would be, so the lifecycle promises
are checked on every ordinary CI run instead of only when KVM is there.
"""

import hashlib
import subprocess
import warnings

import pytest
import vm_harness


def _sleep(seconds: int = 30) -> list[str]:
    return ['sh', '-c', f'trap "" TERM; sleep {seconds}']


def test_a_vm_that_never_started_has_nothing_to_stop(tmp_path):
    vm = vm_harness.VM(workdir=tmp_path)

    vm.stop_qemu()

    assert vm._process is None


def test_stop_qemu_returns_only_when_the_process_is_dead(tmp_path):
    vm = vm_harness.VM(workdir=tmp_path)
    vm._launch(['sleep', '30'])
    process = vm._process

    vm.stop_qemu()

    assert process.poll() is not None, 'stop_qemu returned while qemu was still running'
    assert vm._process is None


def test_stop_qemu_kills_a_process_that_ignores_terminate(tmp_path):
    vm = vm_harness.VM(workdir=tmp_path)
    vm._launch(_sleep())
    process = vm._process

    vm.stop_qemu()

    assert process.poll() is not None
    assert process.returncode is not None


def test_the_cleanup_does_not_signal_a_process_it_does_not_own(tmp_path):
    """A pid read from a file is not a handle to a process.

    The harness used to take the pid qemu wrote into a pidfile and signal
    it without asking who owned it. A pid that has been reused belongs to
    somebody else now, so the cleanup must never take a pid from a file: it
    signals only the child it started itself.
    """
    stranger = subprocess.Popen(['sleep', '30'])
    try:
        vm = vm_harness.VM(workdir=tmp_path)
        (tmp_path / 'qemu.pid').write_text(str(stranger.pid), encoding='utf-8')

        vm.stop_qemu()

        assert stranger.poll() is None, 'the cleanup signalled a process it does not own'
    finally:
        stranger.kill()
        stranger.wait()


def test_the_workdir_survives_a_running_guest(tmp_path):
    vm = vm_harness.VM(workdir=tmp_path)
    vm._launch(['sleep', '30'])
    try:
        with pytest.raises(RuntimeError, match='still running'):
            vm.remove_workdir()
        assert tmp_path.exists()
    finally:
        vm.stop_qemu()


def test_the_workdir_is_removed_after_the_guest_is_stopped():
    vm = vm_harness.VM()
    workdir = vm.workdir
    vm._launch(['sleep', '30'])

    vm.stop_qemu()
    vm.remove_workdir()

    assert not workdir.exists()


def test_a_warning_does_not_skip_the_cleanup():
    """Under warnings-as-errors a warning is an exception.

    The cleanup steps that guarantee the guest is gone and the workdir is
    removed must run BEFORE anything is warned about, or a warning raised
    on the way would leave a qemu running.
    """
    vm = vm_harness.VM()
    workdir = vm.workdir
    vm._launch(['sleep', '30'])
    process = vm._process

    def a_guest_that_does_not_power_off():
        raise RuntimeError('the guest did not power off')

    vm._power_off = a_guest_that_does_not_power_off
    with warnings.catch_warnings():
        warnings.simplefilter('error')
        with pytest.raises(UserWarning):
            vm.stop()

    assert process.poll() is not None, 'the warning skipped the cleanup'
    assert not workdir.exists(), 'the warning skipped the workdir removal'


def test_a_cleanup_failure_is_not_hidden_behind_a_warning(tmp_path):
    """The more serious problem is the one that leaves.

    Under warnings-as-errors the poweroff warning would become an exception
    and the error about the guest that would not die would be lost behind it.
    So the cleanup problem is raised, and the poweroff reason rides along as
    a note.
    """
    vm = vm_harness.VM(workdir=tmp_path)

    def a_guest_that_does_not_power_off():
        raise RuntimeError('the guest did not power off')

    def a_qemu_that_does_not_stop():
        raise RuntimeError('qemu did not die')

    vm._power_off = a_guest_that_does_not_power_off
    vm.stop_qemu = a_qemu_that_does_not_stop
    with warnings.catch_warnings():
        warnings.simplefilter('error')
        with pytest.raises(RuntimeError, match='not cleaned up completely') as caught:
            vm.stop()

    assert any('did not power off cleanly' in note for note in caught.value.__notes__)

def test_a_missing_curl_is_a_missing_prerequisite_only_when_a_download_is_needed(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(vm_harness.shutil, 'which', lambda name: None)
    monkeypatch.setattr(vm_harness, 'CACHE_DIR', tmp_path / 'cache')
    monkeypatch.setenv('AGENT_ISOLATION_VM_IMAGE_URL', 'https://example.invalid/guest.qcow2')
    monkeypatch.delenv('AGENT_ISOLATION_VM_IMAGE', raising=False)

    with pytest.raises(vm_harness.VMUnavailable, match='curl'):
        vm_harness._image_path()


def test_a_cached_image_needs_no_curl(tmp_path, monkeypatch):
    cache = tmp_path / 'cache'
    cache.mkdir()
    image = cache / 'guest.qcow2'
    image.write_bytes(b'not really a qcow2')
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    monkeypatch.setattr(vm_harness.shutil, 'which', lambda name: None)
    monkeypatch.setattr(vm_harness, 'CACHE_DIR', cache)
    monkeypatch.setenv('AGENT_ISOLATION_VM_IMAGE_URL', 'https://example.invalid/guest.qcow2')
    monkeypatch.setenv('AGENT_ISOLATION_VM_IMAGE_SHA256', digest)
    monkeypatch.delenv('AGENT_ISOLATION_VM_IMAGE', raising=False)

    assert vm_harness._image_path() == image


def test_a_local_image_needs_no_curl(tmp_path, monkeypatch):
    image = tmp_path / 'local.qcow2'
    image.write_bytes(b'not really a qcow2')
    monkeypatch.setattr(vm_harness.shutil, 'which', lambda name: None)
    monkeypatch.setenv('AGENT_ISOLATION_VM_IMAGE', str(image))

    assert vm_harness._image_path() == image
