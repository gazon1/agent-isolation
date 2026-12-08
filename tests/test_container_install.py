#!/usr/bin/env python3
"""`install.sh` end to end in a CONTAINER — an opt-in container integration/E2E suite.

The VM suite (`test_vm_install.py`) is the authoritative host-environment evidence:
real modes, real package metadata, a real boot. It also costs minutes and a KVM
device. This suite is a container integration suite: a Fedora container with real
root, real `chown`, real `runuser` and a real network.

Both are needed because a container cannot answer everything, and one specific
example is on record: the Fedora Cloud image ships `/` at 0775 while the container
image has it at 0755, so the "install is impossible on a stock image" bug was
invisible here and only the VM caught it. This suite therefore asserts layout,
ownership, the console script, the upgrade path and uninstall — and explicitly
NOT the host's own directory modes.

Running it before the VM suite is a convenience — it fails faster — not a gate: a
PASS here is not a substitute for the VM result, and the two are recorded
separately for a release candidate (see `docs/release-checklist.md`).

ISOLATION. Every case gets its own container and its own install. The installed
tree is the only mutable thing this suite touches, and sharing it between cases
is what makes a suite order-dependent: an upgrade case needs a tree an earlier
case installed, and an uninstall case destroys one. Paying one install per case
— the install builds a wheel over the network, so it costs a few minutes — buys
cases that pass alone, in any order, with nothing left over for the next one.
The packages and the checkout are the same for every case, so they are prepared
once and committed to a throwaway image (`prepared_image`).

What a container needs before `install.sh` can run is part of the fixture, and it
is recorded because it was measured:

* `util-linux` for `runuser`/`su` — the base image omits both, and the installer
  answers "the unprivileged build failed; refusing to build as root", which points
  at the wrong cause;
* `uv` on the safe PATH, or the installer's `command -v uv` finds nothing;
* a Python inside the supported range — a Fedora that ships a newer one installs a
  dead Ansible, which is why `install.sh` now checks the version up front.

Opt-in, like the VM suite:

    AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -v
"""

import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import time
import uuid
import warnings
from collections.abc import Callable, Sequence

import pytest

from support.proc import describe, run_command

TESTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent

OPT_IN = 'AGENT_ISOLATION_CONTAINER_TEST'
#: The image the sibling VM suite already standardises on: Fedora with sudo,
#: acl, git and ansible-core, so the prerequisites are the realistic ones.
DEFAULT_IMAGE = 'agent-account-vm:latest'
LIB = '/usr/local/lib/agent-isolation'
BIN = '/usr/local/bin/agent-account'
BUILDER = 'devel'
GUEST_SOURCE = f'/home/{BUILDER}/agent-isolation'

#: Where the LOCAL collection artifact is built in the guest. The guest has
#: no route to Galaxy, and a suite that fails because of that says nothing
#: about the installer — so the collection comes from an artifact built here,
#: with the same identity the shipped requirements pin and a fixed digest.
GUEST_COLLECTION = f'/home/{BUILDER}/collections'


#: The suite runs inside a container, so it is marked as such and opted into.
pytestmark = pytest.mark.container


def _skip_reason() -> str:
    """Why this suite should skip, or "" when it was asked for and can run.

    Only a missing prerequisite is a SKIP: the suite was not asked for, or
    docker is not installed at all. A docker that IS installed but whose
    daemon does not answer is a FAILURE — the suite was asked for and the host
    did not do it — so that case is not a reason to skip.
    """
    if os.environ.get(OPT_IN) not in ('1', 'true', 'yes'):
        return f'set {OPT_IN}=1 to run the container install suite (needs docker, ~17 minutes)'
    if shutil.which('docker') is None:
        return 'docker is not installed'
    return ''


def _require_a_reachable_daemon() -> None:
    """The daemon has to answer, and the suite fails when it does not.

    Skipping here would turn a broken host into a green run: the record would
    say the suite did not run, when in fact the suite was asked for and the
    host refused to run it.
    """
    probe = run_command(['docker', 'info', '--format', '{{.ServerVersion}}'], check=False)
    if probe.returncode != 0:
        pytest.fail(f'the docker daemon is not reachable: {probe.stderr.strip()[:200]}')


class Container:
    """One throwaway container: it knows its name and runs commands in it.

    The lifecycle belongs to the fixtures, not to this object. Starting and
    removing a container is a decision about the case, and a case that cannot
    start is a failure, not a skip.
    """

    def __init__(self, name: str):
        self.name = name

    def exec(self, *argv: str, check: bool = True, timeout: int = 900) -> subprocess.CompletedProcess:
        """Run argv inside the container, without a shell."""
        command = ['docker', 'exec', self.name, *argv]
        result = run_command(command, check=False, timeout=timeout)
        if check and result.returncode != 0:
            raise AssertionError(f'the command failed in the container:\n{describe(argv, result.returncode, result.stdout, result.stderr)}')
        return result

    def sh(self, script: str, *, check: bool = True, timeout: int = 900) -> subprocess.CompletedProcess:
        """Run a shell script inside the container.

        The shell is here because the cases really do use it — pipelines,
        redirections, `find`. A script is never built from unquoted input:
        `install()` quotes every argument it passes on.
        """
        return self.exec('sh', '-c', script, check=check, timeout=timeout)


def start_container(image: str) -> Container:
    """Start a container from `image` and return it.

    A container that does not start is a FAILURE: docker is there, the suite
    was asked for, and the host refused. It is not a skip.
    """
    # The name carries a random suffix: every case gets its own container, so
    # two of them must never collide — not even when one was left behind.
    name = f'aa-ct-{os.getpid()}-{uuid.uuid4().hex[:8]}'
    # The checkout is mounted READ-ONLY and copied in: `install.sh` builds from
    # a tree the build user owns, and a bind mount of the host tree would carry
    # the host's ownership, which root in the container cannot reconcile.
    result = run_command(
                 [
        'docker', 'run', '-d', '--name', name,
        '-v', f'{REPO_ROOT}:/src:ro',
        image, 'sleep', 'infinity',
    ],
                 check=False,
             )
    if result.returncode != 0:
        raise RuntimeError(f'cannot start a container from {image}:\n{describe(["docker", "run"], result.returncode, result.stdout, result.stderr)}')
    return Container(name)


def remove_container(container: Container) -> None:
    """Remove the container.

    A container left behind changes what the next run sees, so a failure here
    is a failure — unless the case has already failed, and then the case's own
    failure stays the primary one.
    """
    result = run_command(['docker', 'rm', '-f', container.name], check=False)
    if result.returncode != 0:
        raise RuntimeError(f'cannot remove the container {container.name}:\n{describe(["docker", "rm"], result.returncode, result.stdout, result.stderr)}')


def commit_container(container: Container, tag: str) -> None:
    """Commit the prepared container to `tag`."""
    result = run_command(['docker', 'commit', container.name, tag], check=False)
    if result.returncode != 0:
        raise RuntimeError(f'cannot commit the image {tag}:\n{describe(["docker", "commit"], result.returncode, result.stdout, result.stderr)}')


def remove_image(tag: str) -> None:
    """Remove the prepared image."""
    result = run_command(['docker', 'rmi', '-f', tag], check=False)
    if result.returncode != 0:
        raise RuntimeError(f'cannot remove the image {tag}:\n{describe(["docker", "rmi"], result.returncode, result.stdout, result.stderr)}')


def prepare_builder(builder: Container) -> None:
    """Prerequisites and a checkout owned by the build user."""
    # The container runs as the unprivileged build user, so package installation
    # needs sudo — the same shape a real operator has.
    builder.sh('sudo dnf -y install util-linux uv git acl tar gzip >/dev/null 2>&1')
    builder.sh(f'mkdir -p {GUEST_SOURCE} && cp -a /src/. {GUEST_SOURCE}/ && '
               f'rm -rf {GUEST_SOURCE}/.git {GUEST_SOURCE}/build {GUEST_SOURCE}/tests/__pycache__')
    builder.sh(f'chown -R {BUILDER}:{BUILDER} {GUEST_SOURCE}')
    _prepare_the_local_collection(builder)


def _prepare_the_local_collection(builder: Container) -> None:
    """Build the collection the guest installs, and point the requirements at it.

    The guest cannot reach Galaxy, and the install of the collection is not
    what these cases are about: the layout, the ownership, the rollback of a
    failed install and the uninstall are. So the collection is built INSIDE
    the guest by the same helper the unit suite uses — the same namespace,
    the same name, the same version, and a fixed digest — and the shipped
    requirements are replaced by ones that name it.

    The installer is not changed: it still reads the requirements out of the
    artifact it validated, still checks their digest, and still runs
    `ansible-galaxy collection install` on them. Only the SOURCE of the
    collection differs.
    """
    script = (
        'import sys, pathlib; '
        f"sys.path.insert(0, {GUEST_SOURCE!r} + '/tests'); "
        'from support.collection import build_artifact, requirements_for; '
        f'artifact = build_artifact(pathlib.Path({GUEST_COLLECTION!r})); '
        f"pathlib.Path({GUEST_SOURCE!r} + '/src/agent_isolation/ansible/requirements.yml')"
        f'.write_text(requirements_for(artifact))'
    )
    builder.sh(f'python3 -c {shlex.quote(script)}')
    builder.sh(f'chown -R {BUILDER}:{BUILDER} {GUEST_COLLECTION} '
               f'{GUEST_SOURCE}/src/agent_isolation/ansible/requirements.yml')


def install(container: Container, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    """`sudo ./install.sh` as the build user — the documented production shape.

    Every argument is quoted: the arguments are the suite's own, but a shell
    that receives an unquoted argument is a shell that can be surprised.
    """
    quoted = ' '.join(shlex.quote(arg) for arg in args)
    return container.sh(f'cd {GUEST_SOURCE} && sudo ./install.sh {quoted}'.strip(),
                        check=check, timeout=1200)


def _cleanup(actions: Sequence[tuple[str, Callable[[], None]]], original: BaseException | None = None) -> None:
    """Run every cleanup action, then report what went wrong.

    The actions are independent of each other: a container that refuses to be
    removed must not keep the image from being removed too. So every action is
    attempted and the problems are collected, instead of the first failure
    ending the cleanup.

    When an error is already on its way (`original`), that error stays the one
    that propagates and the cleanup problems ride along as notes on it. A
    warning would not do: under `-W error` a warning IS an exception, and it
    would replace the reason the test failed with the reason the cleanup
    failed. When there is no other error, a cleanup problem fails the suite —
    the suite was asked for and the host refused.
    """
    problems = []
    for what, action in actions:
        try:
            action()
        except Exception as error:
            problems.append(f'could not {what}: {error}')
    if not problems:
        return
    summary = 'the container suite was not cleaned up completely: ' + '; '.join(problems)
    if original is None:
        # An exception being handled right now is the reason the run is about.
        original = sys.exc_info()[1]
    if original is not None:
        # The error that is already on its way stays the primary one; the
        # cleanup problems ride along as notes.
        original.add_note(summary)
        return
    raise RuntimeError(summary)


@pytest.fixture(scope='module')
def prepared_image():
    """An image with the prerequisites and the checkout, built once for the suite.

    `dnf` in a fresh container costs minutes and pulls metadata from the mirrors
    every time. The packages and the checkout do not change between cases, so
    they are installed ONCE and the result is committed to a throwaway image.
    Every case then starts from that image — a fresh container with the same
    prerequisites — without paying for the packages again.

    The preparation is TRANSACTIONAL: the builder container is removed whether
    the preparation succeeded or not, and the image is removed when the suite
    is done. The tag carries a random suffix, so two runs never share it.

    The cleanup is a PART of the suite, not a courtesy: a builder or an image
    left behind changes what the next run sees. So when the suite itself
    passed, a cleanup that fails fails the suite. When the suite has already
    failed, the cleanup problem is attached to that failure as a note — the
    reason the suite failed stays the reason.
    """
    reason = _skip_reason()
    if reason:
        pytest.skip(reason)
    _require_a_reachable_daemon()
    tag = f'aa-prepared-{os.getpid()}-{uuid.uuid4().hex[:8]}'
    builder = None
    try:
        builder = start_container(DEFAULT_IMAGE)
        prepare_builder(builder)
        commit_container(builder, tag)
    except BaseException as failure:
        # The builder must not survive a failed preparation — but the reason
        # the preparation failed is the reason this run is about, so a cleanup
        # problem rides along as a note instead of replacing it.
        actions = []
        if builder is not None:
            actions.append((f'remove the builder container {builder.name}', lambda: remove_container(builder)))
        _cleanup(actions, original=failure)
        raise
    # The preparation succeeded, so the builder container has to go now.
    try:
        remove_container(builder)
    except Exception as failure:
        # The image must go as well — a preparation that could not clean up
        # after itself leaves nothing worth keeping — and the refusal to
        # remove the builder stays the reason the run is about.
        _cleanup([(f'remove the prepared image {tag}', lambda: remove_image(tag))], original=failure)
        raise
    try:
        yield tag
    except BaseException as failure:
        # The suite has already failed. The image must still go, and a cleanup
        # problem rides along as a note instead of replacing the reason the
        # suite failed.
        _cleanup([(f'remove the prepared image {tag}', lambda: remove_image(tag))], original=failure)
        raise
    # The suite passed, so the cleanup must succeed too.
    _cleanup([(f'remove the prepared image {tag}', lambda: remove_image(tag))])


@pytest.fixture
def container(prepared_image):
    """A fresh container per case: the prepared image, with nothing installed.

    Function scope on purpose. The install tree is mutable state, and a suite that
    shares it is a suite whose cases depend on each other; a container is cheap
    enough to hand every case its own.
    """
    running = start_container(prepared_image)
    try:
        yield running
    except BaseException as failure:
        # The case has already failed. The container must still go, and a
        # cleanup problem rides along as a note instead of replacing the
        # reason the case failed.
        _cleanup([(f'remove the container {running.name}', lambda: remove_container(running))], original=failure)
        raise
    # The case passed, so the cleanup must succeed too.
    _cleanup([(f'remove the container {running.name}', lambda: remove_container(running))])


def text(container: Container, script: str, *, check: bool = True) -> str:
    """Run `script` in the container and return its trimmed stdout.

    Only for the cases that need the output and nothing else. A case that needs
    the exit code calls `container.sh(..., check=False)` and reads the result
    itself, so that nothing hides the code, the stdout and the stderr at once.
    """
    return container.sh(script, check=check).stdout.strip()


#: The Docker cases need docker and minutes per case, and they are opt-in by
#: an environment variable — the marker says what they are, it does not start
#: them. The markers sit on the cases themselves, so the ordinary unit tests
#: of the cleanup handling stay unmarked and run everywhere.
@pytest.mark.container
@pytest.mark.integration
@pytest.mark.slow
class TestContainerInstall:
    """`install.sh` end to end in a container.

    Every case installs for itself, so the cases are independent: each one can be
    run alone, in any order, and each starts from a container with no install in it.
    """

    # -- the install ------------------------------------------------------

    def test_a_fresh_install_succeeds_and_is_root_owned(self, container):
        """The single hardest thing for the shimmed suite to guarantee: that the
        shipped script completes at all, as root, over a real network."""
        result = install(container)
        assert 'Installed:' in result.stdout
        assert text(container, f'stat -c "%u:%g" {LIB}') == '0:0', f'{LIB} is not root-owned'

    def test_the_dependencies_came_from_the_lock(self, container):
        """`--require-hashes` with `--no-deps`/`--no-build` is only meaningful if the
        lock actually produced the versions that are present."""
        install(container)
        exported = text(container, 'cd /src && uv export --format requirements-txt '
                             '--frozen --no-emit-project 2>/dev/null | grep -E "^(click|pydantic)==" | head -2')
        assert exported, 'the lock exported no pinned click/pydantic'
        installed = text(container, f'{LIB}/agent-isolation/bin/python -c '
                              '"import click, pydantic; print(click.__version__, pydantic.VERSION)"')
        for pin in exported.splitlines():
            version = pin.split('==', 1)[1].split()[0]
            assert version in installed, f'{pin} is not what got installed'

    def test_the_ansible_entry_points_actually_run(self, container):
        """The bug that motivated the version work: a Python too new for the pinned
        Ansible installs cleanly and leaves `ansible-galaxy` dead."""
        install(container)
        assert (container.sh(
            f'{LIB}/agent-isolation/bin/ansible-galaxy --version', check=False).returncode == 0), 'ansible-galaxy does not run — the Ansible/Python pair is broken'
        assert (container.sh(
            f'{LIB}/agent-isolation/bin/ansible-playbook --version', check=False).returncode == 0), 'ansible-playbook does not run'
        assert ('ansible' in text(container, f'{LIB}/agent-isolation/bin/ansible-galaxy --version'))

    def test_the_collections_are_where_resolve_ansible_looks(self, container):
        install(container)
        assert (container.sh(
            f'test -d {LIB}/collections/ansible_collections/ansible/posix', check=False).returncode == 0), 'the collections are not where resolve_ansible looks'

    def test_the_console_script_runs_for_an_unprivileged_user(self, container):
        install(container)
        # A symlink into the venv or a regular file both count, so the check is
        # "the path resolves", not "the path is a symlink".
        assert container.sh(f'test -e {BIN}', check=False).returncode == 0, f'{BIN} is missing'
        assert 'agent-account' in text(container, f'{BIN} --help')

    def test_the_installed_code_is_not_the_checkout(self, container):
        """The promise that makes the install meaningful: editing the checkout
        afterwards changes nothing about what runs as root."""
        install(container)
        installed = text(container,
            f'{LIB}/agent-isolation/bin/python -I -c '
            f'"import agent_isolation, os; print(os.path.dirname(agent_isolation.__file__))"')
        assert installed.startswith(LIB), installed
        assert GUEST_SOURCE not in installed

    def test_an_upgrade_keeps_working_and_leaves_no_staging_dir(self, container):
        # The first install creates the tree, the second one is the upgrade.
        install(container)
        upgraded = install(container)
        assert 'Installed:' in upgraded.stdout
        assert 'agent-account' in text(container, f'{BIN} --help')
        leftovers = text(container, 'find /var/lib/agent-isolation -maxdepth 1 '
                              '-name "install-tmp.*" -print 2>/dev/null', check=False)
        assert leftovers == '', f'staging roots left behind: {leftovers}'

    def test_a_broken_lock_fails_the_install_and_keeps_the_old_tree(self, container):
        """A failed upgrade must leave a working install, not a half-upgraded one."""
        install(container)
        marker = f'{LIB}/agent-isolation/MARKER'
        # LIB is root-owned — that is the invariant — so the marker is written as root.
        container.sh(f'sudo tee {marker} >/dev/null <<"EOF"\nprevious\nEOF')
        lock = f'{GUEST_SOURCE}/uv.lock'
        container.sh(f'cp -a {lock} /tmp/uv.lock.saved')  # the checkout is the builder's
        try:
            container.sh(f'printf "not a lock\\n" > {lock}')
            broken = install(container, check=False)
            assert broken.returncode != 0, 'install.sh accepted a broken lock'
        finally:
            container.sh(f'cp -a /tmp/uv.lock.saved {lock}')
        assert container.sh(f'test -f {marker}', check=False).returncode == 0, 'the previous install was destroyed by a failed upgrade'
        assert 'agent-account' in text(container, f'{BIN} --help')

    def test_uninstall_removes_code_and_leaves_no_staging_dirs(self, container):
        install(container)
        result = install(container, '--uninstall')
        assert 'Removed' in result.stdout
        assert container.sh(f'test -e {LIB}', check=False).returncode != 0, 'the install tree survived --uninstall'
        assert container.sh(f'test -e {BIN}', check=False).returncode != 0, 'the console script survived --uninstall'

    # -- what this suite must NOT be trusted for --------------------------

    def test_the_host_directory_modes_are_out_of_scope_here(self, container):
        """Recorded explicitly, so nobody reads a green run as more than it is.

        A container's `/` is 0755 while Fedora Cloud ships 0775 — the difference that
        hid a real "install is impossible" bug. Suite-level, not product-level: this
        case documents the boundary of the container suite.
        """
        root_mode = text(container, 'stat -c %a /')
        # The VM suite asserts the image's real modes; here the container's root is
        # only recorded, never the thing under test.
        assert root_mode in ('755', '775'), f'unexpected container root mode {root_mode}'


#: The stand-in for `heavy`'s locking calls. `heavy` is a third-party binary and
#: this suite does not fetch it; what is under test is the boundary it depends
#: on — the kernel's `flock` on a root-owned slot file that two different uids
#: both open, and the modes that keep the pool from growing. So the stand-in
#: performs EXACTLY heavy's calls, as MEASURED on `heavy` v0.1.2: open the slot
#: file read/write, take an exclusive `flock` on it, and write the holder
#: record INTO that same file.
TAKE_A_SLOT = '''
import fcntl, os, sys
slot, hold = sys.argv[1], float(sys.argv[2])
marker = sys.argv[3] if len(sys.argv) > 3 else None
fd = os.open(slot, os.O_RDWR)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except OSError:
    print("busy")
    raise SystemExit(0)
os.ftruncate(fd, 0)
os.write(fd, str(os.getpid()).encode() + b"\\n")
if marker:
    # The lock is HELD. Say so, so the case can wait for the lock instead
    # of hoping that a fixed delay was long enough.
    with open(marker, "w") as handle:
        handle.write(str(os.getpid()))
print("taken")
if hold:
    import time
    time.sleep(hold)
'''


@pytest.mark.container
@pytest.mark.integration
@pytest.mark.slow
class TestTheSharedPoolAcrossUsers:
    """The shared pool, with the two identities being two REAL uids.

    Everything else in this repository can be tested with fakes, because
    everything else is about the tool's own logic. This is about the kernel:
    whether a slot file that root owns can really be opened and locked by two
    different users, and whether the modes keep the pool the size the budget
    says it is. A fake would answer the question the tool asks itself, which
    is not the question.
    """

    POOL = '/var/lib/agent-account/heavy/default'

    def _provision(self, container, slots=2):
        """The pool, as `apply` creates it: root-owned, group-owned, no group
        write on the directories, group write on the slot files."""
        container.sh(
            'sudo groupadd -f agent-dev && '
            'sudo useradd -M -s /bin/bash -G agent-dev agent 2>/dev/null || true; '
            f'sudo usermod -aG agent-dev {BUILDER}; '
            f'sudo install -d -o root -g agent-dev -m 2750 /var/lib/agent-account/heavy && '
            f'sudo install -d -o root -g agent-dev -m 2750 {self.POOL} && '
            f'sudo install -o root -g agent-dev -m 0660 /dev/null {self.POOL}/slot-0 && '
            f'sudo install -o root -g agent-dev -m 0660 /dev/null {self.POOL}/slot-1 && '
            f'sudo sh -c "echo {slots} > {self.POOL}/slots" && '
            f'sudo chown root:agent-dev {self.POOL}/slots && '
            f'sudo chmod 0644 {self.POOL}/slots'
        )
        container.sh("cat > /tmp/take.py <<'EOF'\n" + TAKE_A_SLOT + "EOF")

    def _wait_for_the_holder(self, container, marker: str, timeout: float = 60.0) -> None:
        """Wait until the holder says it holds the slot.

        The holder writes its PID into the marker once it has the lock. The
        case waits for THAT: a fixed sleep is a hope, and on a loaded host
        the hope is wrong.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            answer = container.sh(f'cat {marker}', check=False)
            if answer.returncode == 0 and answer.stdout.strip():
                return
            time.sleep(0.2)
        pytest.fail('the developer never took the slot')

    def _wait_for_the_release(self, container, timeout: float = 60.0) -> None:
        """Wait until the slot is free again.

        The holder holds the lock, and a case that ends while it still runs
        leaves a busy slot behind. The slot is free when a participant can
        take it again.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            answer = container.sh(
                f'sudo runuser -u {BUILDER} -- python3 /tmp/take.py {self.POOL}/slot-0 0',
                check=False,
            )
            if answer.stdout.strip() == 'taken':
                return
            time.sleep(0.2)
        pytest.fail('the holder of the slot never released it')

    def test_the_two_identities_count_against_the_same_budget(self, container):
        """The whole point of the shared pool: a slot taken by the developer is
        a slot the agent cannot take.

        Two uids, one root-owned file, one `flock`. The kernel does not know
        about identities: the second participant is refused because the FIRST
        one holds the lock, not because it is a different user.
        """
        self._provision(container)
        marker = '/tmp/slot-held'
        # The developer takes the slot and holds it. It SAYS so - the marker
        # is written once the lock is held - so the case waits for the lock
        # instead of hoping that a second was enough. The holder is detached
        # and quiet, so it outlives the shell that started it.
        container.sh(
            f'sudo runuser -u {BUILDER} -- setsid python3 /tmp/take.py {self.POOL}/slot-0 5 {marker} '
            '>/tmp/holder.log 2>&1 &'
        )
        try:
            self._wait_for_the_holder(container, marker)
            answer = text(
                container,
                f'sudo runuser -u agent -- python3 /tmp/take.py {self.POOL}/slot-0 0',
            )
            assert answer == 'busy', answer
        finally:
            self._wait_for_the_release(container)

    def test_both_identities_may_open_a_slot_and_write_into_it(self, container):
        """The slot files are group read/write, so both identities can open them,
        take the `flock` and write their holder record into them — that is what
        makes the pool shared rather than two pools that happen to sit next to
        each other."""
        self._provision(container)
        for user in (BUILDER, 'agent'):
            answer = text(
                container,
                f'sudo runuser -u {user} -- python3 /tmp/take.py {self.POOL}/slot-1 0',
            )
            assert answer == 'taken', f'{user}: {answer}'

    def test_neither_identity_may_extend_the_pool(self, container):
        """The pool directory is NOT group writable, so a participant cannot add
        a slot file of its own: the number of slot files IS the budget, and a
        participant that may add one raises the ceiling for both."""
        self._provision(container)
        for user in (BUILDER, 'agent'):
            result = container.sh(
                f'sudo runuser -u {user} -- sh -c "touch {self.POOL}/slot-9" 2>&1; echo $?',
                check=False,
            )
            assert result.stdout.strip().endswith('1'), f'{user} created a slot file: {result.stdout}'

    def test_neither_identity_may_replace_a_slot_file(self, container):
        """A replaced slot file is a second inode, and two inodes are two locks
        — which is exactly how a pool oversubscribes."""
        self._provision(container)
        before = text(container, f'sudo stat -c %i {self.POOL}/slot-0')
        for user in (BUILDER, 'agent'):
            container.sh(
                f'sudo runuser -u {user} -- sh -c "rm -f {self.POOL}/slot-0" 2>&1; true',
                check=False,
            )
        after = text(container, f'sudo stat -c %i {self.POOL}/slot-0')
        assert before == after, 'the slot file was replaced'

    def test_neither_identity_may_raise_the_ceiling(self, container):
        """The budget file is root-owned and read-only for everybody else, so
        the two identities cannot disagree about how many slots there are."""
        self._provision(container)
        for user in (BUILDER, 'agent'):
            result = container.sh(
                f'sudo runuser -u {user} -- sh -c "echo 99 > {self.POOL}/slots" 2>&1; echo $?',
                check=False,
            )
            assert result.stdout.strip().endswith('1'), f'{user} raised the ceiling: {result.stdout}'
        assert text(container, f'sudo cat {self.POOL}/slots') == '2'

    def test_the_pool_directory_is_never_world_writable(self, container):
        """The one thing this pool may never become."""
        self._provision(container)
        modes = text(container, f'sudo stat -c "%n %a" {self.POOL} {self.POOL}/slot-0 {self.POOL}/slots')
        for line in modes.splitlines():
            mode = line.split()[-1]
            assert not mode.endswith('7'), line
        assert '2750' in modes, modes
        assert '660' in modes, modes
        assert '644' in modes, modes


class TestTheCleanupHandling:
    """How the cleanup reports itself — without a docker daemon.

    The Docker cases above are opt-in and slow, so the decision that matters
    most — what is reported when a cleanup fails, and what still propagates —
    lives in `_cleanup`, and these cases exercise it directly. No daemon, no
    image, no container: they are ordinary unit tests and they run everywhere.
    """

    @pytest.mark.parametrize('warnings_are_errors', [False, True])
    def test_a_cleanup_problem_never_replaces_the_failure_that_is_already_on_its_way(self, warnings_are_errors):
        """The reason the test failed is the reason the run is about.

        The cleanup still happens, in full, and its problems ride along as
        notes on the original error. A warning would not do: with warnings
        turned into errors it would become an exception of its own and take
        the place of the original one.
        """
        original = AssertionError('the install did not complete')
        attempted = []

        def remove_the_container():
            attempted.append('container')
            raise RuntimeError('the container is in use')

        def remove_the_image():
            attempted.append('image')

        with warnings.catch_warnings():
            if warnings_are_errors:
                warnings.simplefilter('error')
            with pytest.raises(AssertionError) as caught:
                try:
                    raise original
                except BaseException as failure:
                    _cleanup([
                        ('remove the container', remove_the_container),
                        ('remove the prepared image', remove_the_image),
                    ], original=failure)
                    raise

        assert caught.value is original
        assert attempted == ['container', 'image'], 'the cleanup did not run to completion'
        notes = '\n'.join(getattr(original, '__notes__', []))
        assert 'the container is in use' in notes, notes

    def test_an_exception_in_flight_keeps_the_cleanup_problem_as_a_note(self):
        """The exception being handled IS the reason the run is about."""
        original = AssertionError('the install did not complete')

        def remove_the_container():
            raise RuntimeError('the container is in use')

        with pytest.raises(AssertionError) as caught:
            try:
                raise original
            except BaseException:
                _cleanup([('remove the container', remove_the_container)])
                raise

        assert caught.value is original
        notes = '\n'.join(getattr(original, '__notes__', []))
        assert 'the container is in use' in notes, notes

    def test_a_cleanup_failure_fails_the_suite_when_nothing_else_failed(self):
        """The suite was asked for and the host refused: that is a failure."""

        def remove_the_container():
            raise RuntimeError('the container is in use')

        with pytest.raises(RuntimeError) as caught:
            _cleanup([('remove the container', remove_the_container)])

        assert 'the container is in use' in str(caught.value)
        assert 'remove the container' in str(caught.value)

    def test_a_failing_cleanup_action_does_not_stop_the_others(self):
        """Every cleanup action is attempted, and all the problems are reported."""
        attempted = []

        def remove_the_container():
            attempted.append('container')
            raise RuntimeError('the container is in use')

        def remove_the_image():
            attempted.append('image')

        with pytest.raises(RuntimeError) as caught:
            _cleanup([
                ('remove the container', remove_the_container),
                ('remove the prepared image', remove_the_image),
            ])

        assert attempted == ['container', 'image'], 'a failed action stopped the cleanup'
        assert 'the container is in use' in str(caught.value)

    def test_a_cleanup_that_succeeds_reports_nothing(self):
        """No problems, no noise: the common case stays silent."""
        _cleanup([('remove the prepared image', lambda: None)])
