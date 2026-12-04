"""The VM fixture's own contract: what happens to a failure.

The VM suite needs KVM and minutes per case, so the parts that decide what a
reader sees when a case fails are checked here instead, against a guest that
answers what the test asks it to answer. No guest is booted, so these cases
run in the ordinary CI.

Three things are decided here:

* the diagnostics - the guest console and the guest journal - are two
  independent best-effort reads, and neither of them ever raises;
* a cleanup failure is reported BESIDE the failure that caused the cleanup,
  never in its place;
* a warning is not a carrier for a cleanup failure: under
  warnings-as-errors it would become the error, and the failure it was
  reported with would be lost.
"""

import pathlib
import subprocess
import warnings

import pytest
import test_vm_install
import vm_harness

from support.proc import CommandTimeout


class _AGuest:
    """A guest that answers what a test asks it to answer.

    Nothing here talks to a machine: the questions are what the guest does
    when it is started, when it is stopped, and when the journal is read.
    """

    def __init__(self, *, start=None, stop=None, journal=None, console='', warn_on_stop=False):
        self.start_error = start
        self.stop_error = stop
        self.journal = subprocess.CompletedProcess([], 0, stdout='', stderr='') if journal is None else journal
        self.console = console
        self.warn_on_stop = warn_on_stop
        self.stopped = False

    def start(self):
        if self.start_error is not None:
            raise self.start_error

    def stop(self):
        self.stopped = True
        if self.warn_on_stop:
            warnings.warn('the guest did not power off cleanly', stacklevel=2)
        if self.stop_error is not None:
            raise self.stop_error

    def ssh(self, *argv, check=True):
        if isinstance(self.journal, BaseException):
            raise self.journal
        return self.journal


class TestTheDiagnostics:
    """What the guest said on its way out."""

    def test_the_console_and_the_journal_are_both_reported(self, tmp_path):
        console = tmp_path / 'console.log'
        console.write_text('the guest said this on the console\n', encoding='utf-8')
        journal = subprocess.CompletedProcess([], 0, stdout='the guest said this in the journal\n', stderr='')
        guest = _AGuest(journal=journal, console=str(console))

        messages = test_vm_install._guest_diagnostics(guest)

        assert any('the guest said this on the console' in message for message in messages)
        assert any('the guest said this in the journal' in message for message in messages)

    def test_a_console_that_cannot_be_read_is_said_so(self, tmp_path, monkeypatch):
        """A source that fails is reported as ITS OWN message, not as a
        failure of the whole diagnostic."""
        console = tmp_path / 'console.log'
        console.write_text('the guest said this on the console\n', encoding='utf-8')

        def refusing(self, *args, **kwargs):
            raise OSError('the console is gone')

        monkeypatch.setattr(pathlib.Path, 'read_text', refusing)
        guest = _AGuest(console=str(console))

        messages = test_vm_install._guest_diagnostics(guest)

        assert any('the guest console could not be read' in message for message in messages)

    def test_a_journal_that_times_out_is_said_so(self):
        guest = _AGuest(journal=CommandTimeout(['ssh', 'journalctl'], 30))

        messages = test_vm_install._guest_diagnostics(guest)

        assert any('the guest journal could not be read' in message for message in messages)

    def test_a_journal_that_fails_is_said_so(self):
        guest = _AGuest(journal=subprocess.CompletedProcess([], 1, stdout='', stderr='no journal here'))

        messages = test_vm_install._guest_diagnostics(guest)

        assert any('the guest journal could not be read' in message for message in messages)

    def test_a_diagnostic_never_raises(self):
        """A diagnostic that raised would replace the failure it was
        collected for."""
        guest = _AGuest(journal=RuntimeError('the ssh died'))

        messages = test_vm_install._guest_diagnostics(guest)

        assert any('the guest journal could not be read' in message for message in messages)


class TestTheCleanup:
    """What a cleanup failure does to the failure that caused it."""

    def test_a_failed_start_keeps_its_reason_when_the_stop_fails(self):
        guest = _AGuest(start=vm_harness.VMUnavailable('there is no kvm here'), stop=RuntimeError('qemu would not die'))

        with pytest.raises(pytest.skip.Exception) as caught:
            test_vm_install._boot_the_guest(guest)

        assert 'there is no kvm here' in str(caught.value)
        assert guest.stopped
        assert any('could not be stopped cleanly' in note for note in caught.value.__notes__)

    def test_a_failed_start_is_not_replaced_by_the_warning_of_a_failed_stop(self):
        """Under warnings-as-errors the warning would BE the error, and the
        reason the guest could not be booted would be lost under it."""
        guest = _AGuest(start=vm_harness.VMUnavailable('there is no kvm here'), warn_on_stop=True)

        with warnings.catch_warnings():
            warnings.simplefilter('error')
            with pytest.raises(pytest.skip.Exception) as caught:
                test_vm_install._boot_the_guest(guest)

        assert 'there is no kvm here' in str(caught.value)

    def test_a_failed_preparation_keeps_its_reason_when_the_stop_fails(self, monkeypatch):
        def refusing(booted):
            raise RuntimeError('the guest could not be prepared')

        monkeypatch.setattr(test_vm_install, '_prepare_guest', refusing)
        guest = _AGuest(stop=RuntimeError('qemu would not die'))

        with pytest.raises(RuntimeError) as caught:
            test_vm_install._prepare_the_guest(guest)

        assert 'the guest could not be prepared' in str(caught.value)
        assert guest.stopped
        assert any('could not be stopped cleanly' in note for note in caught.value.__notes__)

    def test_a_failed_preparation_carries_the_diagnostics_on_its_own_error(self, monkeypatch, tmp_path):
        console = tmp_path / 'console.log'
        console.write_text('the guest said this on the console\n', encoding='utf-8')
        journal = subprocess.CompletedProcess([], 0, stdout='the guest said this in the journal\n', stderr='')

        def refusing(booted):
            raise RuntimeError('the guest could not be prepared')

        monkeypatch.setattr(test_vm_install, '_prepare_guest', refusing)
        guest = _AGuest(journal=journal, console=str(console))

        with pytest.raises(RuntimeError) as caught:
            test_vm_install._prepare_the_guest(guest)

        notes = caught.value.__notes__
        assert any('the guest said this on the console' in note for note in notes)
        assert any('the guest said this in the journal' in note for note in notes)

    def test_a_teardown_that_fails_becomes_the_error_when_no_case_failed(self):
        """With nothing to report, the cleanup failure IS the report."""
        guest = _AGuest(stop=RuntimeError('qemu would not die'))

        with pytest.raises(RuntimeError) as caught:
            test_vm_install._teardown_the_guest(guest, [])

        assert 'could not be stopped cleanly' in str(caught.value)

    def test_a_teardown_that_fails_is_reported_beside_the_case_failure(self, capsys):
        """Both causes are visible, and the first one is not lost."""
        guest = _AGuest(stop=RuntimeError('qemu would not die'))
        failure = AssertionError('the case failed on its own')

        test_vm_install._teardown_the_guest(guest, [failure])

        assert guest.stopped
        assert any('could not be stopped cleanly' in note for note in failure.__notes__)
        assert 'could not be stopped cleanly' in capsys.readouterr().out

    def test_the_first_failure_is_the_one_the_cleanup_rides_along_with(self):
        guest = _AGuest(stop=RuntimeError('qemu would not die'))
        first = AssertionError('the first failure')
        second = AssertionError('the second failure')

        test_vm_install._teardown_the_guest(guest, [first, second])

        assert first.__notes__
        assert not getattr(second, '__notes__', [])
