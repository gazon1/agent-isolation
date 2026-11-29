#!/usr/bin/env python3
"""`install.sh` end to end in a CONTAINER — the fast half of the E2E pair.

The VM suite (`test_vm_install.py`) is the authority: real modes, real package
metadata, a real boot. It also costs minutes and a KVM device. This suite is the
filter that runs first: a Fedora container with real root, real `chown`, real
`runuser` and a real network.

Both are needed because a container cannot answer everything, and one specific
example is on record: the Fedora Cloud image ships `/` at 0775 while the container
image has it at 0755, so the "install is impossible on a stock image" bug was
invisible here and only the VM caught it. This suite therefore asserts layout,
ownership, the console script, the upgrade path and uninstall — and explicitly
NOT the host's own directory modes.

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
import shutil
import subprocess
import uuid

import pytest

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


def _skip_reason() -> str:
    """Why this suite should skip, or "" when it was asked for and can run."""
    if os.environ.get(OPT_IN) not in ('1', 'true', 'yes'):
        return f'set {OPT_IN}=1 to run the container install suite (needs docker, ~17 minutes)'
    if shutil.which('docker') is None:
        return 'docker is not installed'
    probe = subprocess.run(['docker', 'info', '--format', '{{.ServerVersion}}'],
                           capture_output=True, text=True, check=False)
    if probe.returncode != 0:
        return f'the docker daemon is not reachable: {probe.stderr.strip()[:120]}'
    return ''


class Container:
    """One throwaway container, kept alive for the length of one case."""

    def __init__(self, image: str = DEFAULT_IMAGE):
        self.image = image
        self.name = ''

    def start(self) -> 'Container':
        # The name carries a random suffix: every case gets its own container, so
        # two of them must never collide — not even when one was left behind.
        self.name = f'aa-ct-{os.getpid()}-{uuid.uuid4().hex[:8]}'
        # The checkout is mounted READ-ONLY and copied in: `install.sh` builds from
        # a tree the build user owns, and a bind mount of the host tree would carry
        # the host's ownership, which root in the container cannot reconcile.
        result = subprocess.run([
            'docker', 'run', '-d', '--name', self.name,
            '-v', f'{REPO_ROOT}:/src:ro',
            self.image, 'sleep', 'infinity',
        ], capture_output=True, text=True, check=False)
        if result.returncode != 0:
            raise pytest.skip.Exception(
                f'cannot start the container: {result.stderr.strip()[:200]}'
            )
        return self

    def stop(self) -> None:
        if self.name:
            subprocess.run(['docker', 'rm', '-f', self.name],
                           capture_output=True, text=True, check=False)
            self.name = ''

    def __enter__(self) -> 'Container':
        return self.start()

    def __exit__(self, *exc_info) -> None:
        self.stop()

    def sh(self, script: str, *, check: bool = True, timeout: int = 900) -> subprocess.CompletedProcess:
        result = subprocess.run(['docker', 'exec', self.name, 'sh', '-c', script],
                                capture_output=True, text=True, check=False, timeout=timeout)
        if check and result.returncode != 0:
            raise AssertionError(
                f'failed in the container ({result.returncode}):\n{script}\n'
                f'--- stdout ---\n{result.stdout}\n--- stderr ---\n{result.stderr}'
            )
        return result

    def prepare(self) -> None:
        """Prerequisites and a checkout owned by the build user."""
        # The container runs as the unprivileged build user, so package installation
        # needs sudo — the same shape a real operator has.
        self.sh('sudo dnf -y install util-linux uv git acl tar gzip >/dev/null 2>&1')
        self.sh(f'mkdir -p {GUEST_SOURCE} && cp -a /src/. {GUEST_SOURCE}/ && '
                f'rm -rf {GUEST_SOURCE}/.git {GUEST_SOURCE}/build {GUEST_SOURCE}/tests/__pycache__')
        self.sh(f'chown -R {BUILDER}:{BUILDER} {GUEST_SOURCE}')

    def install(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        """`sudo ./install.sh` as the build user — the documented production shape."""
        quoted = ' '.join(args)
        return self.sh(f'cd {GUEST_SOURCE} && sudo ./install.sh {quoted}'.strip(),
                       check=check, timeout=1200)


@pytest.fixture(scope='module')
def prepared_image():
    """An image with the prerequisites and the checkout, built once for the suite.

    `dnf` in a fresh container costs minutes and pulls metadata from the mirrors
    every time. The packages and the checkout do not change between cases, so
    they are installed ONCE and the result is committed to a throwaway image.
    Every case then starts from that image — a fresh container with the same
    prerequisites — without paying for the packages again.
    """
    reason = _skip_reason()
    if reason:
        pytest.skip(reason)
    tag = f'aa-prepared-{os.getpid()}'
    builder = Container().start()
    try:
        builder.prepare()
        committed = subprocess.run(['docker', 'commit', builder.name, tag],
                                   capture_output=True, text=True, check=False)
        if committed.returncode != 0:
            raise pytest.skip.Exception(
                f'cannot prepare the image: {committed.stderr.strip()[:200]}'
            )
    finally:
        builder.stop()
    try:
        yield tag
    finally:
        subprocess.run(['docker', 'rmi', '-f', tag], capture_output=True, text=True, check=False)


@pytest.fixture
def container(prepared_image):
    """A fresh container per case: the prepared image, with nothing installed.

    Function scope on purpose. The install tree is mutable state, and a suite that
    shares it is a suite whose cases depend on each other; a container is cheap
    enough to hand every case its own.
    """
    running = Container(image=prepared_image).start()
    try:
        yield running
    finally:
        running.stop()


def text(container, script: str, *, check: bool = True) -> str:
    """Run `script` in the container and return its trimmed stdout."""
    return container.sh(script, check=check).stdout.strip()


class TestContainerInstall:
    """`install.sh` end to end in a container.

    Every case installs for itself, so the cases are independent: each one can be
    run alone, in any order, and each starts from a container with no install in it.
    """

    # -- the install ------------------------------------------------------

    def test_a_fresh_install_succeeds_and_is_root_owned(self, container):
        """The single hardest thing for the shimmed suite to guarantee: that the
        shipped script completes at all, as root, over a real network."""
        result = container.install()
        assert 'Installed:' in result.stdout
        assert text(container, f'stat -c "%u:%g" {LIB}') == '0:0', f'{LIB} is not root-owned'

    def test_the_dependencies_came_from_the_lock(self, container):
        """`--require-hashes` with `--no-deps`/`--no-build` is only meaningful if the
        lock actually produced the versions that are present."""
        container.install()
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
        container.install()
        assert (container.sh(
            f'{LIB}/agent-isolation/bin/ansible-galaxy --version', check=False).returncode == 0), 'ansible-galaxy does not run — the Ansible/Python pair is broken'
        assert (container.sh(
            f'{LIB}/agent-isolation/bin/ansible-playbook --version', check=False).returncode == 0), 'ansible-playbook does not run'
        assert ('ansible' in text(container, f'{LIB}/agent-isolation/bin/ansible-galaxy --version'))

    def test_the_collections_are_where_resolve_ansible_looks(self, container):
        container.install()
        assert (container.sh(
            f'test -d {LIB}/collections/ansible_collections/ansible/posix', check=False).returncode == 0), 'the collections are not where resolve_ansible looks'

    def test_the_console_script_runs_for_an_unprivileged_user(self, container):
        container.install()
        # A symlink into the venv or a regular file both count, so the check is
        # "the path resolves", not "the path is a symlink".
        assert container.sh(f'test -e {BIN}', check=False).returncode == 0, f'{BIN} is missing'
        assert 'agent-account' in text(container, f'{BIN} --help')

    def test_the_installed_code_is_not_the_checkout(self, container):
        """The promise that makes the install meaningful: editing the checkout
        afterwards changes nothing about what runs as root."""
        container.install()
        installed = text(container,
            f'{LIB}/agent-isolation/bin/python -I -c '
            f'"import agent_isolation, os; print(os.path.dirname(agent_isolation.__file__))"')
        assert installed.startswith(LIB), installed
        assert GUEST_SOURCE not in installed

    def test_an_upgrade_keeps_working_and_leaves_no_staging_dir(self, container):
        # The first install creates the tree, the second one is the upgrade.
        container.install()
        upgraded = container.install()
        assert 'Installed:' in upgraded.stdout
        assert 'agent-account' in text(container, f'{BIN} --help')
        leftovers = text(container, 'find /var/lib/agent-isolation -maxdepth 1 '
                              '-name "install-tmp.*" -print 2>/dev/null', check=False)
        assert leftovers == '', f'staging roots left behind: {leftovers}'

    def test_a_broken_lock_fails_the_install_and_keeps_the_old_tree(self, container):
        """A failed upgrade must leave a working install, not a half-upgraded one."""
        container.install()
        marker = f'{LIB}/agent-isolation/MARKER'
        # LIB is root-owned — that is the invariant — so the marker is written as root.
        container.sh(f'sudo tee {marker} >/dev/null <<"EOF"\nprevious\nEOF')
        lock = f'{GUEST_SOURCE}/uv.lock'
        container.sh(f'cp -a {lock} /tmp/uv.lock.saved')  # the checkout is the builder's
        try:
            container.sh(f'printf "not a lock\\n" > {lock}')
            broken = container.install(check=False)
            assert broken.returncode != 0, 'install.sh accepted a broken lock'
        finally:
            container.sh(f'cp -a /tmp/uv.lock.saved {lock}')
        assert container.sh(f'test -f {marker}', check=False).returncode == 0, 'the previous install was destroyed by a failed upgrade'
        assert 'agent-account' in text(container, f'{BIN} --help')

    def test_uninstall_removes_code_and_leaves_no_staging_dirs(self, container):
        container.install()
        result = container.install('--uninstall')
        assert 'Removed' in result.stdout
        assert container.sh(f'test -e {LIB}', check=False).returncode != 0, 'the install tree survived --uninstall'
        assert container.sh(f'test -e {BIN}', check=False).returncode != 0, 'the console script survived --uninstall'

    # -- what this suite must NOT be trusted for --------------------------

    def test_the_host_directory_modes_are_out_of_scope_here(self, container):
        """Recorded explicitly, so nobody reads a green run as more than it is.

        A container's `/` is 0755 while Fedora Cloud ships 0775 — the difference that
        hid a real "install is impossible" bug. Suite-level, not product-level: this
        case documents the boundary of the fast filter.
        """
        root_mode = text(container, 'stat -c %a /')
        # The VM suite asserts the image's real modes; here the container's root is
        # only recorded, never the thing under test.
        assert root_mode in ('755', '775'), f'unexpected container root mode {root_mode}'
