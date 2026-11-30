#!/usr/bin/env python3
"""Tests for `agent_isolation.artifact` — the wheel preparation the installer runs.

`install.sh` used to build the wheel in shell. These tests cover the Python
component that replaced it: which wheel is selected, what is refused, and what
is left behind when the preparation fails.

The build itself is stubbed by a fake `uv` that writes a wheel into the output
directory, so the tests need no network and no build backend — the selection
and validation logic is what is under test, not the packaging toolchain.
"""

import hashlib
import os
import pathlib
import subprocess
import sys
import threading
import zipfile
from unittest import mock

import pytest

from agent_isolation import artifact

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

#: A `uv` that stands in for the real one: it writes a wheel into `--out-dir`.
#:
#: It also REFUSES a command that is not `build --wheel ... <project>` and
#: records every invocation, so a regression that builds an sdist, drops the
#: wheel flag or builds another project cannot pass the tests unnoticed.
FAKE_UV = """#!{python}
import os
import sys
import zipfile

args = sys.argv[1:]
out = None
for index, arg in enumerate(args):
    if arg == "--out-dir":
        out = args[index + 1]
with open(os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "uv.log"), "a") as handle:
    handle.write(" ".join(args) + "\\n")
if not args or args[0] != "build" or "--wheel" not in args:
    sys.stderr.write("unexpected build command: " + " ".join(args) + "\\n")
    sys.exit(2)
if os.environ.get("FAKE_UV_FAIL"):
    sys.stderr.write("forced failure: build\\n")
    sys.exit(1)
name = os.environ.get("FAKE_WHEEL_NAME", "agent_isolation-0.1.0-py3-none-any.whl")
metadata = os.environ.get(
    "FAKE_METADATA",
    "Metadata-Version: 2.3\\nName: agent-isolation\\nVersion: 0.1.0\\n",
)
member = os.environ.get("FAKE_MEMBER", "agent_isolation/ansible/requirements.yml")
target = os.path.join(out, name)
if os.environ.get("FAKE_UV_SYMLINK"):
    os.symlink("/etc/hostname", target)
    sys.exit(0)
if os.environ.get("FAKE_UV_EMPTY"):
    sys.exit(0)
if os.environ.get("FAKE_UV_CORRUPT"):
    with open(target, "wb") as handle:
        handle.write(b"this is not a zip file")
    sys.exit(0)
with zipfile.ZipFile(target, "w") as archive:
    archive.writestr("agent_isolation-0.1.0.dist-info/METADATA", metadata)
    if member:
        archive.writestr(member, "collections:\\n  - name: ansible.posix\\n")
if os.environ.get("FAKE_UV_CORRUPT_DEFLATE"):
    # A ZIP whose structure is intact but whose compressed data is garbage:
    # the ZIP reader accepts it and the DECOMPRESSOR is the one who fails.
    with open(target, "rb") as handle:
        data = bytearray(handle.read())
    with zipfile.ZipFile(target) as archive:
        info = archive.getinfo("agent_isolation-0.1.0.dist-info/METADATA")
    offset = info.header_offset
    name_length = int.from_bytes(data[offset + 26:offset + 28], "little")
    extra_length = int.from_bytes(data[offset + 28:offset + 30], "little")
    start = offset + 30 + name_length + extra_length
    data[start:start + info.compress_size] = b"\\xff" * info.compress_size
    with open(target, "wb") as handle:
        handle.write(bytes(data))
    sys.exit(0)
if os.environ.get("FAKE_UV_ENCRYPTED") or os.environ.get("FAKE_UV_COMPRESSION"):
    # A ZIP whose members are marked ENCRYPTED, or that uses a compression
    # method this Python does not implement: `zipfile` refuses both with an
    # exception of its own (a RuntimeError and a NotImplementedError), and the
    # component has to turn those into its own diagnostic as well.
    with open(target, "rb") as handle:
        data = bytearray(handle.read())
    encrypt = bool(os.environ.get("FAKE_UV_ENCRYPTED"))
    method = 99 if os.environ.get("FAKE_UV_COMPRESSION") else None
    for signature, flag_offset, method_offset in ((b"PK\\x03\\x04", 6, 8), (b"PK\\x01\\x02", 8, 10)):
        index = data.find(signature)
        while index >= 0:
            if encrypt:
                flags = int.from_bytes(data[index + flag_offset:index + flag_offset + 2], "little")
                data[index + flag_offset:index + flag_offset + 2] = (flags | 1).to_bytes(2, "little")
            if method is not None:
                data[index + method_offset:index + method_offset + 2] = method.to_bytes(2, "little")
            index = data.find(signature, index + 4)
    with open(target, "wb") as handle:
        handle.write(bytes(data))
    sys.exit(0)
for extra in filter(None, os.environ.get("FAKE_EXTRA_WHEELS", "").split()):
    with zipfile.ZipFile(os.path.join(out, extra), "w") as archive:
        archive.writestr("agent_isolation-0.1.0.dist-info/METADATA", metadata)
"""

PYPROJECT = """\
[project]
name = "agent-isolation"
version = "0.1.0"
"""


@pytest.fixture
def project(tmp_path):
    """A checkout the component can read the project metadata from."""
    root = tmp_path / 'project'
    root.mkdir()
    (root / 'pyproject.toml').write_text(PYPROJECT, encoding='utf-8')
    return root


@pytest.fixture
def out(tmp_path):
    """The directory the prepared wheel is written to."""
    work = tmp_path / 'work'
    work.mkdir()
    return work


@pytest.fixture
def uv(tmp_path):
    """The fake build tool."""
    path = tmp_path / 'uv'
    path.write_text(FAKE_UV.replace('{python}', sys.executable), encoding='utf-8')
    path.chmod(0o755)
    return path


@pytest.fixture
def prepare(project, out, uv):
    """Run the preparation with the fake build tool, under a patched env."""
    def _prepare(**env):
        with mock.patch.dict(os.environ, env):
            return artifact.prepare(project, out, str(uv)).path
    return _prepare


@pytest.fixture
def run_cli(project, out, uv):
    """Run the component as the shell runs it and capture what it says."""
    def _run(**env):
        return subprocess.run(
            [sys.executable, '-m', 'agent_isolation.artifact',
             '--project', str(project), '--out-dir', str(out), '--uv', str(uv)],
            capture_output=True, text=True, check=False,
            env=dict(os.environ, PYTHONPATH=str(REPO_ROOT / 'src'), **env),
        )
    return _run


class TestArtifactPreparation:
    """Which artifact is selected, and what is refused."""

    def test_a_valid_build_yields_the_wheel(self, prepare):
        wheel = prepare()
        assert wheel.is_file()
        assert wheel.name == 'agent_isolation-0.1.0-py3-none-any.whl'

    def test_the_build_command_is_the_one_the_component_documents(self, project, out, uv):
        """The component builds a WHEEL of the project it was given. The fake
        build tool refuses any other command, so a regression that builds an
        sdist, drops the wheel flag or builds another project fails here."""
        artifact.prepare(project, out, str(uv))
        recorded = (pathlib.Path(str(uv)).parent / 'uv.log').read_text(encoding='utf-8').strip()
        assert recorded.split()[0] == 'build'
        assert '--wheel' in recorded
        assert str(project) in recorded

    def test_the_digest_describes_the_validated_bytes(self, project, out, uv):
        """The installer copies the artifact and compares the copy with this
        digest, so it has to be the digest of the very bytes that were checked."""
        prepared = artifact.prepare(project, out, str(uv))
        assert hashlib.sha256(prepared.path.read_bytes()).hexdigest() == prepared.sha256

    def test_the_requirements_are_taken_out_of_the_artifact(self, prepare):
        """The Ansible requirements come from the wheel, not from the checkout."""
        wheel = prepare()
        requirements = wheel.parent / 'requirements.yml'
        assert requirements.is_file()
        assert 'ansible.posix' in requirements.read_text(encoding='utf-8')

    def test_the_requirements_digest_describes_the_extracted_sidecar(self, project, out, uv):
        """The installer checks the sidecar it copies against this digest, so it
        has to be the digest of the requirements the wheel carries."""
        prepared = artifact.prepare(project, out, str(uv))
        assert (
            hashlib.sha256(prepared.requirements_path.read_bytes()).hexdigest()
            == prepared.requirements_sha256
        )
        assert prepared.requirements_path.read_bytes() == b'collections:\n  - name: ansible.posix\n'

    def test_the_artifact_gets_a_directory_of_its_own(self, out, prepare):
        """A stale wheel from an earlier run can never be selected."""
        stale = out / 'agent_isolation-0.1.0-py3-none-any.whl'
        stale.write_text('stale', encoding='utf-8')
        wheel = prepare()
        assert wheel != stale
        assert stale.read_text(encoding='utf-8') == 'stale'

    def test_a_failed_build_is_refused_with_the_reason(self, prepare):
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_UV_FAIL='1')
        assert 'the build failed' in str(caught.value)
        assert 'forced failure' in str(caught.value)

    def test_a_build_without_a_wheel_is_refused(self, prepare):
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_UV_EMPTY='1')
        assert 'exactly one wheel' in str(caught.value)

    def test_two_wheels_are_refused(self, prepare):
        """More than one candidate is ambiguous: the installer must not guess."""
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_EXTRA_WHEELS='agent_isolation-0.1.0-py3-none-any-2.whl')
        assert 'exactly one wheel' in str(caught.value)

    def test_a_wheel_with_another_name_is_refused(self, prepare):
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_WHEEL_NAME='other-9.9.9-py3-none-any.whl')
        assert 'not the agent-isolation 0.1.0 wheel' in str(caught.value)

    def test_a_wheel_with_another_version_is_refused(self, prepare):
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_METADATA='Metadata-Version: 2.3\nName: agent-isolation\nVersion: 9.9.9\n')
        assert 'the project declares agent-isolation 0.1.0' in str(caught.value)

    def test_a_wheel_with_another_distribution_is_refused(self, prepare):
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_METADATA='Metadata-Version: 2.3\nName: something-else\nVersion: 0.1.0\n')
        assert 'the project declares agent-isolation 0.1.0' in str(caught.value)

    def test_a_wheel_without_metadata_is_refused(self, prepare):
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_METADATA='Metadata-Version: 2.3\n')
        assert 'the project declares agent-isolation 0.1.0' in str(caught.value)

    def test_a_symlinked_artifact_is_refused(self, prepare):
        """A symlink is not a regular file: the installer installs what it is given."""
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_UV_SYMLINK='1')
        assert 'is a symlink' in str(caught.value)

    def test_a_wheel_without_the_ansible_requirements_is_refused(self, prepare):
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_MEMBER='')
        assert 'does not contain' in str(caught.value)

    def test_an_oversized_artifact_is_refused(self, prepare, monkeypatch):
        """The builder owns the wheel it produced, so its size is not under our
        control: the component must not read an unbounded amount of it into
        memory."""
        monkeypatch.setattr(artifact, 'MAX_ARTIFACT_BYTES', 16)
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare()
        assert 'larger than' in str(caught.value)

    def test_a_corrupt_wheel_is_refused_with_an_actionable_message(self, prepare):
        """A truncated wheel must produce the component's diagnostic, not a
        traceback: the installer can act on the first and not on the second."""
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_UV_CORRUPT='1')
        assert 'not a readable wheel' in str(caught.value)

    def test_a_wheel_with_corrupt_compressed_data_is_refused(self, prepare):
        """A wheel whose ZIP structure is intact but whose compressed data is
        broken fails in the decompressor, not in the ZIP reader: the component
        must turn that into its own diagnostic too."""
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_UV_CORRUPT_DEFLATE='1')
        assert 'not a readable wheel' in str(caught.value)

    def test_an_encrypted_wheel_is_refused_with_an_actionable_message(self, prepare):
        """The ZIP format can mark a member as encrypted. `zipfile` then refuses
        to read it with a RuntimeError of its own — the component has to turn
        that into its own diagnostic, not a traceback."""
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_UV_ENCRYPTED='1')
        assert 'not a readable wheel' in str(caught.value)

    def test_a_wheel_with_an_unsupported_compression_is_refused(self, prepare):
        """A compression method this Python does not implement raises a
        NotImplementedError out of `zipfile` — the same diagnostic, not a
        traceback."""
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare(FAKE_UV_COMPRESSION='1')
        assert 'not a readable wheel' in str(caught.value)

    def test_a_failed_preparation_leaves_nothing_behind(self, out, prepare):
        """The shell cleans up its own directory; the component cleans up its own."""
        with pytest.raises(artifact.ArtifactError):
            prepare(FAKE_UV_FAIL='1')
        assert list(out.iterdir()) == [], 'the failed build left files behind'

    def test_a_refused_artifact_leaves_nothing_behind(self, out, prepare):
        """The cleanup covers the whole preparation, not only the build: a
        wheel that is refused after it was built must not stay on disk."""
        with pytest.raises(artifact.ArtifactError):
            prepare(FAKE_UV_CORRUPT='1')
        assert list(out.iterdir()) == [], 'the refused wheel left files behind'

    def test_a_missing_requirements_leaves_nothing_behind(self, out, prepare):
        """The extraction happens after the build, so its failure must be
        cleaned up too — otherwise a half-prepared directory stays behind."""
        with pytest.raises(artifact.ArtifactError):
            prepare(FAKE_MEMBER='')
        assert list(out.iterdir()) == [], 'the failed extraction left files behind'

    def test_a_project_without_metadata_is_refused(self, project, prepare):
        (project / 'pyproject.toml').write_text(
            '[project]\nname = "agent-isolation"\n', encoding='utf-8')
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare()
        assert 'declares no project name and version' in str(caught.value)

    def test_project_metadata_of_the_wrong_type_is_refused(self, project, prepare):
        """TOML allows a number or a list where the name and the version go;
        the project metadata does not. A non-string must become the component's
        diagnostic, not a TypeError from a later string operation."""
        (project / 'pyproject.toml').write_text(
            '[project]\nname = 123\nversion = "0.1.0"\n', encoding='utf-8')
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare()
        assert 'not a string' in str(caught.value)

    def test_a_project_that_is_not_a_table_is_refused(self, project, prepare):
        (project / 'pyproject.toml').write_text('project = 5\n', encoding='utf-8')
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare()
        assert 'not a table' in str(caught.value)

    def test_a_project_that_is_not_utf8_is_refused(self, project, prepare):
        """A pyproject.toml that is not UTF-8 cannot be parsed as TOML, and
        the installer must get the component's diagnostic, not a traceback."""
        (project / 'pyproject.toml').write_bytes(b'[project]\nname = "\xff\xfe"\n')
        with pytest.raises(artifact.ArtifactError) as caught:
            prepare()
        assert 'not valid UTF-8' in str(caught.value)

    def test_a_fifo_in_place_of_the_wheel_does_not_hang_the_preparation(self, prepare):
        """The builder owns the directory the wheel was built in: it can turn
        the wheel into a FIFO between the check and the read. A blocking read
        would hang the installer forever — the read must not block.

        The swap happens at the OPEN, not at the check: the wheel still passes
        the regular-file check, and only the read meets the FIFO. A swap
        earlier would be caught by the check itself and would never reach the
        read at all."""
        real_open = os.open
        swapped = []

        def racing_open(path, flags, *args, **kwargs):
            if str(path).endswith('.whl') and not swapped:
                # The wheel was a regular file a moment ago; now it is a FIFO.
                target = pathlib.Path(path)
                target.unlink()
                os.mkfifo(target)
                swapped.append(True)
            return real_open(path, flags, *args, **kwargs)

        outcome = {}

        def run():
            try:
                outcome['wheel'] = prepare()
            except BaseException as error:
                outcome['error'] = error

        with mock.patch.object(os, 'open', racing_open):
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            worker.join(30)
        assert swapped, 'the wheel was never replaced by a FIFO'
        assert not worker.is_alive(), 'the preparation blocked on the FIFO'
        assert 'error' in outcome, 'the preparation did not refuse the FIFO'
        assert isinstance(outcome['error'], artifact.ArtifactError)

    def test_the_artifact_is_read_without_following_a_symlink(self, tmp_path):
        """The bytes come from a descriptor opened with O_NOFOLLOW: a symlink
        is refused, not read."""
        target = tmp_path / 'elsewhere'
        target.write_bytes(b'not a wheel')
        link = tmp_path / 'agent_isolation-0.1.0-py3-none-any.whl'
        link.symlink_to(target)
        with pytest.raises(artifact.ArtifactError) as caught:
            artifact._read_artifact(link)
        assert 'cannot open' in str(caught.value)

    def test_a_member_that_expands_too_far_is_refused(self, tmp_path, monkeypatch):
        """The wheel is bounded, but a member of it can expand far beyond its
        compressed size. The uncompressed size is in the ZIP header, so it is
        checked before the member is decompressed."""
        wheel = tmp_path / 'agent_isolation-0.1.0-py3-none-any.whl'
        with zipfile.ZipFile(wheel, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(
                'agent_isolation-0.1.0.dist-info/METADATA',
                'Metadata-Version: 2.3\nName: agent-isolation\nVersion: 0.1.0\n',
            )
            archive.writestr('agent_isolation/ansible/requirements.yml', 'x' * 100000)
        data = wheel.read_bytes()
        monkeypatch.setattr(artifact, 'MAX_MEMBER_BYTES', 1024)
        with pytest.raises(artifact.ArtifactError) as caught:
            artifact._extract_requirements(data, wheel, tmp_path)
        assert 'expands to' in str(caught.value)

    def test_a_project_root_that_does_not_exist_is_refused(self, tmp_path, out, uv):
        with pytest.raises(artifact.ArtifactError) as caught:
            artifact.prepare(tmp_path / 'nowhere', out, str(uv))
        assert 'is not a directory' in str(caught.value)


class TestPrivilege:
    """The preparation must never run as root."""

    #: The map of our own namespace.
    OWN = pathlib.Path('/proc/self/uid_map')

    #: The map of the host's own namespace, read through pid 1 — as the kernel
    #: prints it for a reader in another namespace: the outer field is the id
    #: in the READER's namespace that stands for the host's uid 0, and
    #: 4294967295 means the host's uid 0 has no id there.
    ANCHOR = pathlib.Path('/proc/1/uid_map')

    @staticmethod
    def _maps(own: str | None = None, anchor: str | None = None):
        """Serve the two maps the check reads, and nothing else.

        A path that is not one of them is unreadable, so a check that reads
        some other map — the parent namespace's, say — fails the test
        instead of passing it with the wrong data.
        """
        contents = {}
        if own is not None:
            contents[TestPrivilege.OWN] = own
        if anchor is not None:
            contents[TestPrivilege.ANCHOR] = anchor

        def read_text(self, *args, **kwargs):
            if self in contents:
                return contents[self]
            raise OSError(f'permission denied: {self}')

        return mock.patch.object(artifact.Path, 'read_text', read_text)

    def test_a_real_root_is_refused(self):
        """Real root: the uid 0 the kernel maps to a host uid 0."""
        with mock.patch.object(artifact.os, 'geteuid', return_value=0), \
                self._maps(own='0 0 4294967295\n'), \
                pytest.raises(artifact.ArtifactError) as caught:
            artifact.prepare(pathlib.Path('.'), pathlib.Path('.'), 'uv')
        assert 'not as root' in str(caught.value)

    def test_our_own_map_is_enough_and_pid_1_is_not_consulted(self):
        """Our own map answers the question when it is the host's own.

        The host's uid 0 is our uid 0 then, and no other process has to be
        asked — in particular not pid 1, which need not share our user
        namespace at all.
        """
        with mock.patch.object(artifact.os, 'geteuid', return_value=0), \
                self._maps(own='0 0 4294967295\n'):
            assert artifact._is_real_root()

    def test_a_namespace_root_that_is_not_the_host_root_is_allowed(self):
        """A namespace root whose namespace has no id for the host's uid 0.

        This is `unshare --user --map-root-user`: the host's uid 0 has no id
        in the new namespace, so uid 0 there is somebody else.
        """
        with mock.patch.object(artifact.os, 'geteuid', return_value=0), \
                self._maps(own='0 1000 1\n', anchor='0 4294967295 4294967295\n'):
            assert not artifact._is_real_root()

    def test_a_namespace_root_that_stands_for_the_host_root_is_refused(self):
        """A namespace root that the chain of parent namespaces makes host root.

        The chain does not matter: the kernel prints the id of the host's
        uid 0 in OUR namespace, and it is 0 — our uid 0 stands for the
        host's uid 0 all the way up.
        """
        with mock.patch.object(artifact.os, 'geteuid', return_value=0), \
                self._maps(own='0 0 1\n', anchor='0 0 4294967295\n'):
            assert artifact._is_real_root()

    def test_a_host_root_id_that_is_not_our_uid_is_allowed(self):
        """The host's uid 0 has an id here, but it is not our effective uid.

        We are then a namespace root over somebody else, not the host's
        root.
        """
        with mock.patch.object(artifact.os, 'geteuid', return_value=0), \
                self._maps(own='0 1000 1\n5 0 1\n', anchor='0 5 4294967295\n'):
            assert not artifact._is_real_root()

    def test_a_process_that_runs_under_the_host_root_id_is_refused(self):
        """Our effective uid is not 0, but the chain makes it the host's root.

        The namespace maps our uid 5 onto the host's uid 0, so we carry the
        host's root privileges even though we are nobody named root. Deciding
        from the effective uid alone would let exactly this process build.
        """
        with mock.patch.object(artifact.os, 'geteuid', return_value=5), \
                self._maps(own='0 1000 1\n5 0 1\n', anchor='0 5 4294967295\n'):
            assert artifact._is_real_root()

    def test_a_process_under_another_id_than_the_host_root_id_is_allowed(self):
        """The host's uid 0 has an id here, and we run under a different one.

        We are then an ordinary user of a namespace that happens to contain
        the host's root, not the host's root ourselves.
        """
        with mock.patch.object(artifact.os, 'geteuid', return_value=7), \
                self._maps(own='0 1000 1\n5 0 1\n', anchor='0 5 4294967295\n'):
            assert not artifact._is_real_root()

    def test_a_map_that_is_not_the_host_map_fails_closed(self):
        """A map of some other namespace proves nothing about the host."""
        with mock.patch.object(artifact.os, 'geteuid', return_value=0), \
                self._maps(own='0 1000 1\n', anchor='0 0 1\n'):
            assert artifact._is_real_root()

    def test_a_map_with_several_lines_fails_closed(self):
        """The host's own map is a single line; more is not it."""
        with mock.patch.object(artifact.os, 'geteuid', return_value=0), \
                self._maps(own='0 1000 1\n', anchor='0 0 4294967295\n0 0 4294967295\n'):
            assert artifact._is_real_root()

    def test_a_malformed_uid_map_fails_closed(self):
        """A map nobody can parse cannot prove that uid 0 is somebody else."""
        with mock.patch.object(artifact.os, 'geteuid', return_value=0), \
                self._maps(own='0 0 x\n', anchor='0 0 4294967295\n'):
            assert artifact._is_real_root()

    def test_a_map_with_a_trailing_token_fails_closed(self):
        """A map is a sequence of lines of three numbers.

        A file whose number of tokens is not a multiple of three is not a
        map, and must not be read as one: the trailing token would silently
        disappear, and the rest of the file would be taken for the truth.
        """
        with mock.patch.object(artifact.os, 'geteuid', return_value=0), \
                self._maps(own='0 1000 1\n', anchor='0 0 4294967295 unexpected\n'):
            assert artifact._is_real_root()

    def test_an_unreadable_uid_map_fails_closed(self):
        """Without the mapping the component cannot tell a namespace root from
        a real root, so an unreadable /proc must be read as real root."""
        with mock.patch.object(artifact.os, 'geteuid', return_value=0), \
                self._maps():
            assert artifact._is_real_root()

    def test_an_unreadable_uid_map_fails_closed_for_any_uid(self):
        """An unreadable map is unknown for every uid, not only for uid 0.

        Our id may be the host's uid 0 without being named root, so a map
        that cannot be read cannot promise that we are not.
        """
        with mock.patch.object(artifact.os, 'geteuid', return_value=1000), \
                self._maps():
            assert artifact._is_real_root()

    def test_the_two_maps_must_agree_about_our_ids(self):
        """A host map that names an id we do not have is not to be believed.

        The anchor says the host's uid 0 is our uid 5, but our own map has
        no uid 5 at all: the two maps do not describe the same namespace, so
        neither of them may be used to decide anything.
        """
        with mock.patch.object(artifact.os, 'geteuid', return_value=5), \
                self._maps(own='0 1000 1\n', anchor='0 5 4294967295\n'):
            assert artifact._is_real_root()

    def test_an_unprivileged_process_is_not_root(self):
        """A process that is not uid 0 is not the host's root.

        The map is read anyway: it is the map that says whether the host's
        uid 0 has an id here, and that id may be ours.
        """
        with mock.patch.object(artifact.os, 'geteuid', return_value=1000), \
                self._maps(own='0 0 4294967295\n'):
            assert not artifact._is_real_root()

    def test_a_user_namespace_of_our_own_is_not_the_host_root(self):
        """The check against the real kernel, not against a mock.

        `unshare --user --map-root-user` makes the caller uid 0 of a new
        namespace over the uid it already had: the host's uid 0 has no id in
        that namespace, so the build is not the host's root — even though the
        uid 0 of the namespace maps onto the uid 0 of its parent namespace,
        which is what a chain of namespaces looks like from the inside.
        """
        script = (
            f'import sys; sys.path.insert(0, {str(REPO_ROOT / "src")!r});'
            'from agent_isolation import artifact;'
            'print(artifact._is_real_root())'
        )
        result = subprocess.run(
            ['unshare', '--user', '--map-root-user', sys.executable, '-c', script],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            pytest.skip(f'cannot create a user namespace here: {result.stderr.strip()}')
        assert result.stdout.strip() == 'False', result.stdout

    def test_an_ordinary_process_of_our_own_is_not_the_host_root(self):
        """The check against the real kernel, for a plain user.

        Outside a user namespace our own map is the host's own map, so the
        host's uid 0 is our uid 0 — and a plain user is somebody else.
        """
        if os.geteuid() == 0:
            pytest.skip('running as root: the host root is what this refuses')
        assert not artifact._is_real_root()


class TestCommandLine:
    """The contract with the shell: the digest and the path on stdout, nothing else."""

    def test_the_command_prints_the_digest_and_the_artifact_path(self, run_cli):
        result = run_cli()
        assert result.returncode == 0, result.stderr
        lines = result.stdout.strip().splitlines()
        assert len(lines) == 4, result.stdout
        digest, path, requirements_digest, requirements_path = lines
        assert digest.startswith('sha256='), digest
        assert len(digest.split('=', 1)[1]) == 64
        assert path.startswith('path='), path
        printed = pathlib.Path(path.split('=', 1)[1])
        assert printed.is_file(), printed
        assert hashlib.sha256(printed.read_bytes()).hexdigest() == digest.split('=', 1)[1]
        # The requirements are reported with their own digest, so the shell can
        # bind the sidecar it copies to the artifact the wheel carries.
        assert requirements_digest.startswith('requirements_sha256='), requirements_digest
        assert len(requirements_digest.split('=', 1)[1]) == 64
        assert requirements_path.startswith('requirements_path='), requirements_path
        sidecar = pathlib.Path(requirements_path.split('=', 1)[1])
        assert sidecar.is_file(), sidecar
        assert (
            hashlib.sha256(sidecar.read_bytes()).hexdigest()
            == requirements_digest.split('=', 1)[1]
        )

    def test_the_command_exits_zero_and_keeps_stderr_empty(self, run_cli):
        """The shell reads stdout as data and stderr as a reason.

        A successful preparation therefore says nothing on stderr at all —
        any line there would be noise the installer has to filter out.
        """
        result = run_cli()
        assert result.returncode == 0, result.stderr
        assert result.stderr == ''

    def test_a_failure_exits_non_zero_and_says_why(self, run_cli):
        result = run_cli(FAKE_UV_FAIL='1')
        assert result.returncode != 0
        assert 'artifact:' in result.stderr
        assert 'the build failed' in result.stderr
        assert result.stdout.strip() == ''

    def test_a_corrupt_wheel_fails_without_a_traceback(self, run_cli):
        """The installer reads stderr: a traceback would be noise, not a reason."""
        result = run_cli(FAKE_UV_CORRUPT='1')
        assert result.returncode != 0
        assert 'Traceback' not in result.stderr
        assert 'artifact:' in result.stderr
        assert 'not a readable wheel' in result.stderr

    def test_an_encrypted_wheel_fails_without_a_traceback(self, run_cli):
        """`zipfile` raises a RuntimeError of its own for an encrypted member;
        the component turns it into its diagnostic, like every other unreadable
        wheel."""
        result = run_cli(FAKE_UV_ENCRYPTED='1')
        assert result.returncode != 0
        assert 'Traceback' not in result.stderr
        assert 'not a readable wheel' in result.stderr

    def test_an_unsupported_compression_fails_without_a_traceback(self, run_cli):
        """A compression method this Python does not implement raises a
        NotImplementedError out of `zipfile` — the same way."""
        result = run_cli(FAKE_UV_COMPRESSION='1')
        assert result.returncode != 0
        assert 'Traceback' not in result.stderr
        assert 'not a readable wheel' in result.stderr

    def test_a_project_that_is_not_utf8_fails_without_a_traceback(self, run_cli, project):
        """A pyproject.toml that is not UTF-8 must reach the installer as the
        component's diagnostic, not as a traceback."""
        (project / 'pyproject.toml').write_bytes(b'[project]\nname = "\xff\xfe"\n')
        result = run_cli()
        assert result.returncode != 0
        assert 'Traceback' not in result.stderr
        assert 'artifact:' in result.stderr
        assert 'not valid UTF-8' in result.stderr

    def test_a_build_tool_that_cannot_be_started_fails_without_a_traceback(self, tmp_path, project, out):
        """A missing or unrunnable build tool is an operational failure: the
        installer must get a diagnostic, not an OSError traceback."""
        result = subprocess.run(
            [sys.executable, '-m', 'agent_isolation.artifact',
             '--project', str(project), '--out-dir', str(out),
             '--uv', str(tmp_path / 'no-such-uv')],
            capture_output=True, text=True, check=False,
            env=dict(os.environ, PYTHONPATH=str(REPO_ROOT / 'src')),
        )
        assert result.returncode != 0
        assert 'Traceback' not in result.stderr
        assert 'artifact:' in result.stderr
        assert 'cannot run the build tool' in result.stderr
