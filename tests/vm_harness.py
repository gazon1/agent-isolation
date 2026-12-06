"""A real, booted VM for tests that need root and a package manager.

`InstallScriptIntegrationTest` runs `install.sh` inside a user namespace with root
operations shimmed, because a test process may not write `/usr/local`. That covers
the shell logic, but it cannot cover what the real installer depends on being true:
a genuine `chown` reaching root ownership, `runuser` actually dropping privileges,
`uv` resolving the lock over the network, `ansible-galaxy` writing collections, and
the installed console script re-executing itself through `sudo`.

This module boots a Fedora Cloud image under KVM and gives a test an SSH handle to
it. Nothing is shimmed inside the guest: `sudo ./install.sh` runs the shipped
script as root exactly as an operator would.

Everything here is opt-in and cached:

* the image is downloaded once into `~/.cache/isolation-vm/`;
* each run gets a fresh qcow2 OVERLAY, so the cached base is never mutated;
* the VM is destroyed on teardown, including on failure.

The guest is reached over user-mode networking with a forwarded SSH port, so no
bridge, no libvirt, and no host network configuration is involved.
"""

import contextlib
import hashlib
import os
import pathlib
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import warnings

from support.proc import CommandTimeout, run_command

#: Where a Cloud image is cached between runs.
CACHE_DIR = pathlib.Path(os.environ.get('AGENT_ISOLATION_VM_CACHE', '~/.cache/isolation-vm')).expanduser()

#: The default image: Fedora Cloud, which ships cloud-init, systemd and the
#: `fedora` user with NOPASSWD sudo — the three things a real install needs.
DEFAULT_IMAGE_URL = (
    'https://download.fedoraproject.org/pub/fedora/linux/releases/43/Cloud/x86_64/images/'
    'Fedora-Cloud-Base-Generic-43-1.6.x86_64.qcow2'
)

#: Expected digest of DEFAULT_IMAGE_URL, from the matching CHECKSUM file.
#:
#: Checked, not assumed. Measured while building this: an interrupted transfer
#: followed by a resume produced a file of exactly the right SIZE whose digest was
#: wrong, and `qemu-img check` then reported corrupt L2 entries. A download that is
#: only length-checked fails later, as a boot timeout, which reads as "the image is
#: fine and the test is flaky".
DEFAULT_IMAGE_SHA256 = '846574c8a97cd2d8dc1f231062d73107cc85cbbbda56335e264a46e3a6c8ab2f'
DEFAULT_IMAGE_SIZE = 583335936


class VMUnavailable(RuntimeError):
    """The host cannot provide a VM at all — a PREREQUISITE is missing.

    Reported as a SKIP: no KVM, no qemu. The suite was asked for, but the
    host never got as far as trying.
    """


class VMFailure(RuntimeError):
    """The host was asked for a VM and could not deliver it — a FAILURE.

    The prerequisites were there and the run still did not happen: the image
    could not be fetched, qemu refused to start, the guest never became
    reachable. That is a broken environment, not a missing one, and it must
    not read as "this suite was skipped".
    """



def _run(argv, **kwargs):
    return run_command(argv, check=False, **kwargs)


def probe_host() -> str:
    """Return "" when a VM can be booted here, else the reason it cannot."""
    if not os.path.exists('/dev/kvm'):
        return 'no /dev/kvm — a booted VM needs hardware virtualisation'
    if not os.access('/dev/kvm', os.R_OK | os.W_OK):
        return '/dev/kvm is not readable and writable by this user'
    for tool in ('qemu-system-x86_64', 'qemu-img', 'genisoimage', 'ssh', 'ssh-keygen'):
        if shutil.which(tool) is None:
            return f'{tool} is not installed'
    return ''


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def _digest(path: pathlib.Path) -> str:
    hasher = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            hasher.update(chunk)
    return hasher.hexdigest()


def _image_path() -> pathlib.Path:
    """The cached base image, downloaded once if it is not there.

    An explicit path in `AGENT_ISOLATION_VM_IMAGE` wins and is never downloaded or
    digested: a caller pointing at a local qcow2 should not be surprised by network
    traffic, and they can opt into verification with
    `AGENT_ISOLATION_VM_IMAGE_SHA256`.
    """
    override = os.environ.get('AGENT_ISOLATION_VM_IMAGE')
    if override:
        path = pathlib.Path(override).expanduser()
        if not path.is_file():
            raise VMFailure(f'AGENT_ISOLATION_VM_IMAGE is not a file: {path}')
        expected = os.environ.get('AGENT_ISOLATION_VM_IMAGE_SHA256')
        if expected and _digest(path) != expected.lower():
            raise VMFailure(f'{path} does not match AGENT_ISOLATION_VM_IMAGE_SHA256')
        return path

    url = os.environ.get('AGENT_ISOLATION_VM_IMAGE_URL', DEFAULT_IMAGE_URL)
    expected = os.environ.get('AGENT_ISOLATION_VM_IMAGE_SHA256', DEFAULT_IMAGE_SHA256)
    if url != DEFAULT_IMAGE_URL:
        # A different image has a different digest; the caller must supply it.
        expected = os.environ.get('AGENT_ISOLATION_VM_IMAGE_SHA256', '')
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    path = CACHE_DIR / pathlib.Path(url).name

    if path.is_file() and (not expected or _digest(path) == expected.lower()):
        return path
    if path.is_file():
        # Present but wrong: an interrupted download must not be reused.
        path.unlink()

    # Download beside the target and rename, so an interrupted transfer never looks
    # like a usable image on the next run.
    if shutil.which('curl') is None:
        # curl is needed ONLY to download: a local image or a valid cache
        # does not depend on it. Here the download is unavoidable, so a
        # missing curl is a missing prerequisite and not a crash.
        raise VMUnavailable('curl is not installed, and the VM image has to be downloaded')
    partial = path.with_suffix(path.suffix + '.part')
    result = _run([
        'curl', '-sSL', '--retry', '8', '--retry-all-errors', '--retry-delay', '5',
        '-o', str(partial), url,
    ], timeout=3600)
    if result.returncode != 0 or not partial.is_file():
        partial.unlink(missing_ok=True)
        raise VMFailure(f'cannot download the VM image from {url}: {result.stderr.strip()}')
    if expected:
        actual = _digest(partial)
        if actual != expected.lower():
            partial.unlink(missing_ok=True)
            raise VMFailure(
                f'the downloaded image from {url} is corrupt: sha256 {actual}, expected {expected}'
            )
    partial.rename(path)
    return path




def _says_the_guest_is_configured(status: str) -> bool:
    """Whether cloud-init says the guest is configured, warnings and all.

    The long status prints one field per line: the status, the errors and
    the recoverable errors. A guest that is DONE and has NO errors is
    configured, whatever a module left in the warnings. A RECOVERABLE error
    is not an error: cloud-init could not make it fatal, and the guest
    finished the modules it ran.
    """
    lines = [line.strip() for line in status.splitlines()]
    return 'status: done' in lines and 'errors: []' in lines


class VM:
    """One booted guest. Use `start()`, then `ssh()`; `stop()` on teardown."""

    def __init__(self, *, cpus: int = 2, memory_mb: int = 3072, boot_timeout: int = 300,
                 workdir: pathlib.Path | None = None):
        self.cpus = cpus
        self.memory_mb = memory_mb
        self.boot_timeout = boot_timeout
        self._owned_tmp = workdir is None
        self.workdir = pathlib.Path(workdir or tempfile.mkdtemp(prefix='aa-vm-'))
        self._process: subprocess.Popen | None = None
        self.console = self.workdir / 'console.log'
        self.port = _free_port()
        self.user = 'fedora'

    # -- lifecycle --------------------------------------------------------

    def __enter__(self) -> 'VM':
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop(original=exc)

    def start(self) -> 'VM':
        """Boot the guest, and leave nothing behind when the boot fails.

        The context manager cannot clean up after a start that raised: its
        exit runs only when the body completed. A start that fails after qemu
        was launched therefore has to clean up after itself, or a qemu keeps
        running and a workdir stays on disk long after the test that made
        them is gone.
        """
        try:
            return self._start()
        except BaseException as failure:
            self._cleanup_after_failed_start(failure)
            raise

    def _start(self) -> 'VM':
        reason = probe_host()
        if reason:
            # No KVM, no qemu: a missing prerequisite, and the caller skips.
            raise VMUnavailable(reason)
        base = _image_path()
        overlay = self.workdir / 'disk.qcow2'
        created = _run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2',
                        '-b', str(base), str(overlay)])
        if created.returncode != 0:
            raise VMFailure(f'cannot create the disk overlay: {created.stderr.strip()}')

        seed = self._seed_iso()
        argv = [
            'qemu-system-x86_64',
            '-machine', 'accel=kvm', '-cpu', 'host',
            '-smp', str(self.cpus), '-m', str(self.memory_mb),
            '-drive', f'file={overlay},if=virtio,format=qcow2,cache=unsafe',
            '-drive', f'file={seed},if=virtio,format=raw,readonly=on',
            '-netdev', f'user,id=n0,hostfwd=tcp:127.0.0.1:{self.port}-:22',
            '-device', 'virtio-net-pci,netdev=n0',
            '-display', 'none',
            '-serial', f'file:{self.console}',
        ]
        self._launch(argv)
        self._wait_for_ssh()
        return self

    def _launch(self, argv: list[str]) -> None:
        """Start qemu as a child of this process, in a session of its own.

        qemu is NOT daemonised. A daemonised qemu is no longer a child, so
        the only handle to it is a pidfile, and a pidfile can name a process
        that has already died and had its pid reused: the cleanup would then
        signal a stranger. A child is owned until it is reaped, and its pid
        cannot be reused while it is alive, so the handle is the process
        itself.

        The session of its own keeps the test runner's process group out of
        it: the cleanup signals qemu's group and never ours.
        """
        log = self.workdir / 'qemu.log'
        with log.open('wb') as handle:
            self._process = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        # qemu that refuses to start says so and exits at once.
        deadline = time.time() + 1
        while time.time() < deadline:
            if self._process.poll() is not None:
                raise VMFailure(f'qemu refused to start: {self._qemu_output()}')
            time.sleep(0.05)

    def _qemu_output(self) -> str:
        """What qemu said, when it said anything."""
        log = self.workdir / 'qemu.log'
        if not log.is_file():
            return 'no output'
        return log.read_text(errors='replace').strip()[-2000:] or 'no output'

    def _cleanup_after_failed_start(self, failure: BaseException) -> None:
        """Undo a start that failed, without hiding why it failed.

        The caller has to see the original exception: a qemu that could not
        be killed is worth knowing about, but it is not the reason the boot
        failed. So a cleanup problem is attached to the original exception as
        a note instead of replacing it.
        """
        for what, action in (('stop qemu', self.stop_qemu), ('remove the workdir', self.remove_workdir)):
            try:
                action()
            except Exception as error:
                failure.add_note(f'the failed start could not {what}: {error!r}')

    def stop(self, *, original: BaseException | None = None) -> None:
        """Shut the guest down and clean up, whatever goes wrong on the way.

        The three steps are independent of each other: an SSH that hangs must
        not keep qemu running, and a qemu that will not die must not be taken
        for a stopped one - its workdir stays, because the workdir belongs to
        a running guest. A cleanup problem is raised when there is no other
        error to report, and attached to the error that is already on its way
        when there is one, so that neither of the two is lost.
        """
        # The cleanup comes FIRST. A warning raised before it would, under
        # warnings-as-errors, become an exception and skip the steps that
        # guarantee the guest is gone and the workdir is removed.
        power_off_problem = None
        try:
            self._power_off()
        except Exception as error:
            # A guest that does not power off cleanly is not a cleanup
            # failure: the kill below is what guarantees it is gone. The
            # reason is still reported, because it says something about the
            # guest.
            power_off_problem = error
        problems = []
        for what, action in (('stop qemu', self.stop_qemu), ('remove the workdir', self.remove_workdir)):
            try:
                action()
            except Exception as error:
                problems.append(f'could not {what}: {error}')
        power_off_note = None
        if power_off_problem is not None:
            power_off_note = f'the guest did not power off cleanly: {power_off_problem}'
        if not problems:
            # The cleanup worked, so the poweroff problem is a warning.
            if power_off_note is None:
                return
            if original is not None:
                # The error that is already on its way stays the primary
                # one, and the reason rides along as a note.
                original.add_note(power_off_note)
                return
            warnings.warn(power_off_note, stacklevel=2)
            return
        summary = 'the VM was not cleaned up completely: ' + '; '.join(problems)
        if original is not None:
            # The error that is already on its way stays the primary one; the
            # cleanup problem rides along as a note.
            original.add_note(summary)
            if power_off_note is not None:
                original.add_note(power_off_note)
            return
        # A failed cleanup is the more serious problem, so it is the error
        # that leaves; the poweroff reason rides along as a note. The
        # warning comes last, and only when there is nothing to raise.
        cleanup_error = RuntimeError(summary)
        if power_off_note is not None:
            cleanup_error.add_note(power_off_note)
        in_flight = sys.exc_info()[1]
        if in_flight is None:
            raise cleanup_error
        raise cleanup_error from in_flight

    def _power_off(self) -> None:
        """Ask the guest to power off, and give it time to do so.

        A refused or unreachable SSH is not an error here: the kill that
        follows is what guarantees the guest is gone. An SSH that hangs is
        reported, because it says something about the guest.
        """
        if not self._is_alive():
            return
        # A clean poweroff first: an abrupt kill can leave the overlay with a
        # dirty journal, which makes a failure look like an image problem.
        _run(self._ssh_argv() + ['sudo', 'poweroff'], timeout=30)
        deadline = time.time() + 30
        while time.time() < deadline:
            if not self._is_alive():
                return
            time.sleep(1)

    def stop_qemu(self) -> None:
        """Return only when this VM's QEMU process is confirmed dead.

        The process is a child of this test process, so there is no pid to
        look up and no pid that can have been reused by somebody else. It is
        asked to stop, then killed, and the death is confirmed by waiting for
        it before this returns. A qemu that is still running is an error,
        not a return: the caller has to know that the guest is still there.
        """
        process = self._process
        if process is None:
            return
        if process.poll() is None:
            self._signal(process, signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._signal(process, signal.SIGKILL)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired as error:
                    raise RuntimeError(f'qemu did not die: pid {process.pid}') from error
        else:
            # Already gone: reap it, so it leaves no corpse in the table.
            process.wait()
        self._process = None

    def _signal(self, process: subprocess.Popen, sig: signal.Signals) -> None:
        """Signal qemu's own process group, never the test runner's.

        qemu runs in a session of its own, so its group is its own too.
        """
        try:
            os.killpg(os.getpgid(process.pid), sig)
        except ProcessLookupError:
            return
        except OSError:
            # The group is gone, or it may not be signalled: fall back to the
            # process itself.
            with contextlib.suppress(ProcessLookupError, OSError):
                process.send_signal(sig)

    def remove_workdir(self) -> None:
        """Remove only after the VM is confirmed stopped.

        The workdir holds the overlay and the seed of the guest, so removing
        it under a running qemu would leave a guest without its disk. A VM
        that does not own its workdir never removes it either.
        """
        if self._is_alive():
            raise RuntimeError(f'the VM is still running: {self.workdir} was not removed')
        if not self._owned_tmp:
            return
        try:
            shutil.rmtree(self.workdir)
        except FileNotFoundError:
            # Already gone: a failed start removes it, and stopping twice is
            # allowed.
            return

    def _is_alive(self) -> bool:
        """Whether qemu is still running for this VM.

        The answer comes from the child itself: poll() reaps it when it has
        died, so a dead qemu is a known dead qemu and never a pid that may
        have been reused by somebody else.
        """
        if self._process is None:
            return False
        return self._process.poll() is None

    # -- access -----------------------------------------------------------

    def _seed_iso(self) -> pathlib.Path:
        """cloud-init NoCloud seed: the test's key, and passwordless sudo."""
        key = self.workdir / 'id_ed25519'
        generated = _run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)])
        if generated.returncode != 0:
            raise VMFailure(f'cannot generate an SSH key: {generated.stderr.strip()}')
        public = key.with_suffix('.pub').read_text(encoding='utf-8').strip()
        seed_dir = self.workdir / 'seed'
        seed_dir.mkdir()
        (seed_dir / 'meta-data').write_text(
            'instance-id: agent-isolation-test\nlocal-hostname: agent-isolation-vm\n',
            encoding='utf-8',
        )
        (seed_dir / 'user-data').write_text(
            '#cloud-config\n'
            'users:\n'
            f'  - name: {self.user}\n'
            '    groups: wheel\n'
            '    lock_passwd: true\n'
            '    sudo: "ALL=(ALL) NOPASSWD:ALL"\n'
            '    shell: /bin/bash\n'
            '    ssh_authorized_keys:\n'
            f'      - {public}\n'
            'ssh_pwauth: false\n'
            'disable_root: true\n'
            # The hostname of the guest is not what the suite is about, and
            # cloud-init setting it races the system bus at boot: cloud-init
            # then calls the guest degraded and the harness reads that as a
            # broken guest. So the guest keeps the hostname of the image: the
            # name in the seed is not applied, and no test reads it.
            'preserve_hostname: true\n'
            + ('' if os.environ.get('AA_VM_NO_RESIZE') else
               'growpart:\n'
               '  mode: auto\n'
               '  devices: ["/"]\n'
               'resize_rootfs: true\n'),
            encoding='utf-8',
        )
        iso = self.workdir / 'seed.iso'
        built = _run(['genisoimage', '-quiet', '-output', str(iso), '-volid', 'cidata',
                      '-joliet', '-rock', str(seed_dir / 'user-data'), str(seed_dir / 'meta-data')])
        if built.returncode != 0:
            raise VMFailure(f'cannot build the cloud-init seed: {built.stderr.strip()}')
        return iso

    def _ssh_argv(self) -> list[str]:
        return [
            'ssh', '-p', str(self.port),
            '-i', str(self.workdir / 'id_ed25519'),
            '-o', 'StrictHostKeyChecking=no',
            '-o', 'UserKnownHostsFile=/dev/null',
            '-o', 'LogLevel=ERROR',
            '-o', 'IdentitiesOnly=yes',
            '-o', 'ConnectTimeout=10',
            f'{self.user}@127.0.0.1',
        ]

    def _wait_for_ssh(self) -> None:
        deadline = time.time() + self.boot_timeout
        while time.time() < deadline:
            try:
                probe = _run(self._ssh_argv() + ['true'], timeout=15)
            except CommandTimeout:
                # A probe that hangs is a guest that is not ready yet, not a
                # boot that is over.
                probe = None
            if probe is not None and probe.returncode == 0:
                # cloud-init may still be finishing; `--wait` makes the first
                # command deterministic rather than racing the seed.
                self._wait_for_cloud_init()
                return
            if not self._is_alive():
                break
            time.sleep(3)
        tail = ''
        if self.console.is_file():
            tail = '\n'.join(self.console.read_text(errors='replace').splitlines()[-25:])
        raise VMFailure(
            f'the VM did not become reachable in {self.boot_timeout}s\n'
            f'--- qemu ---\n{self._qemu_output()}\n--- console ---\n{tail}'
        )

    def _wait_for_cloud_init(self) -> None:
        """Let cloud-init finish, and insist that it did.

        A guest that answers SSH but did not finish configuring itself is not
        a usable VM, and calling it ready only moves the failure to a later
        and more confusing command. The host was asked for a working guest
        and did not deliver one, so this is a FAILURE and not a missing
        prerequisite.
        """
        argv = self._ssh_argv() + ['sudo', 'cloud-init', 'status', '--wait']
        try:
            configured = _run(argv, timeout=300)
        except CommandTimeout as timeout:
            raise VMFailure(f'cloud-init did not finish within {timeout.timeout}s in the guest') from timeout
        if configured.returncode == 0:
            return
        # A guest that finished and left a recoverable warning behind is not
        # a broken guest: cloud-init calls that degraded and exits 2. What
        # matters is whether the guest is CONFIGURED, and the long status
        # says so: done, with no errors.
        detail = _run(self._ssh_argv() + ['sudo', 'cloud-init', 'status', '--long'], timeout=120)
        if _says_the_guest_is_configured(detail.stdout):
            return
        raise VMFailure(
            f'cloud-init failed in the guest (exit code {configured.returncode})\n'
            f'--- stdout ---\n{configured.stdout}\n--- stderr ---\n{configured.stderr}'
        )

    def ssh(self, *argv: str, timeout: int = 1800, check: bool = True) -> subprocess.CompletedProcess:
        """Run a command in the guest. `check` raises with the guest's own output.

        The arguments are joined and shell-QUOTED into one remote command. Passing
        them as separate ssh arguments would let ssh concatenate them unquoted, so
        `sh -c 'touch /tmp/x'` arrives as `sh -c touch /tmp/x` and the script half
        silently disappears — measured while building this suite.
        """
        remote = ' '.join(shlex.quote(a) for a in argv)
        result = _run(self._ssh_argv() + [remote], timeout=timeout)
        if check and result.returncode != 0:
            raise AssertionError(
                f'command failed in the VM ({result.returncode}): {remote}\n'
                f'--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}'
            )
        return result

    def upload(self, source: pathlib.Path, destination: str, *, exclude=()) -> None:
        """Copy a tree into the guest, skipping what a build does not need."""
        self.ssh('mkdir', '-p', destination)
        tar_argv = ['tar', '-C', str(source), '-cf', '-']
        tar_argv += [f'--exclude={pattern}' for pattern in exclude]
        tar_argv.append('.')
        scp_argv = [
            'ssh', '-p', str(self.port),
            '-i', str(self.workdir / 'id_ed25519'),
            '-o', 'StrictHostKeyChecking=no',
            '-o', 'UserKnownHostsFile=/dev/null',
            '-o', 'LogLevel=ERROR',
            '-o', 'IdentitiesOnly=yes',
            f'{self.user}@127.0.0.1',
            f'tar -C {destination} -xf -',
        ]
        producer = subprocess.Popen(tar_argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        consumer = None
        consumer_error: Exception | None = None
        try:
            consumer = run_command(scp_argv, stdin=producer.stdout, check=False)
        except Exception as error:
            consumer_error = error
        finally:
            # The producer writes into a pipe the consumer reads. If the
            # consumer dies, the producer blocks on a full pipe for ever, so
            # it is stopped and reaped on every path, not only the happy one.
            if producer.stdout is not None:
                producer.stdout.close()
            producer_err = self._reap_producer(producer)
        if consumer_error is not None:
            raise AssertionError(
                f'cannot copy {source} into the VM: '
                f'{producer_err} {consumer_error}'
            ) from consumer_error
        if producer.returncode != 0 or consumer.returncode != 0:
            raise AssertionError(
                f'cannot copy {source} into the VM: '
                f'{producer_err} {consumer.stderr}'
            )

    def _reap_producer(self, producer: subprocess.Popen) -> str:
        """Stop the tar producer and collect what it said.

        A tar that keeps writing into a pipe nobody reads blocks for ever,
        so it is terminated, killed if it does not go, and always waited for:
        a child that is not reaped stays in the process table. Nothing here
        raises, because the caller's own error is the one that matters; the
        text is added to it instead.
        """
        problems = []
        if producer.poll() is None:
            try:
                producer.terminate()
                producer.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    producer.kill()
                    producer.wait(timeout=10)
                except (OSError, subprocess.TimeoutExpired) as error:
                    problems.append(f'the tar producer could not be killed: {error}')
            except OSError as error:
                problems.append(f'the tar producer could not be stopped: {error}')
        stderr = b''
        if producer.stderr is not None:
            if producer.poll() is None:
                problems.append('the tar producer is still running and its output was not collected')
            else:
                stderr = producer.stderr.read()
            producer.stderr.close()
        text = stderr.decode(errors='replace')
        if problems:
            text = f'{text} {"; ".join(problems)}'.strip()
        return text
