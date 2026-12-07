"""A local Ansible collection artifact, so the installer needs no network.

`install.sh` installs `ansible.posix` from Galaxy. That is right for a real
install — the collection has to come from somewhere the operator trusts — and
wrong for a test: the test then fails when Galaxy is slow, and a green run
proves less than a green run with a fixed input.

So the integration harness installs a LOCAL artifact instead: the same
collection, same namespace and version, built here with a FIXED digest. The
bytes are the same on every run and on every machine, so the install either
works or fails for a reason that is in the installer, not in the weather.

The real collection is still checked: the pinned version is asserted against
the shipped requirements, and the network install is exercised by the
opt-in test that asks for it by name.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import pathlib
import tarfile

#: The namespace and name the shipped requirements pin. The stub carries the
#: same identity, so the installer cannot tell the two apart by name.
COLLECTION_NAMESPACE = 'ansible'
COLLECTION_NAME = 'posix'

#: The version the shipped requirements pin (`ansible.posix` 2.2.2).
COLLECTION_VERSION = '2.2.2'

#: The artifact file name Galaxy itself gives the collection.
ARTIFACT_NAME = f'{COLLECTION_NAMESPACE}-{COLLECTION_NAME}-{COLLECTION_VERSION}.tar.gz'


def _files_manifest(files: dict[str, bytes]) -> bytes:
    """The `FILES.json` of the artifact: every member with its own digest.

    Galaxy writes the directories as entries of their own, and the reader
    (`ansible-galaxy`) refuses an artifact whose manifest does not describe
    every member, so the stub describes them all.
    """
    entries = [{'chksum_sha256': None, 'chksum_type': None, 'format': 1, 'ftype': 'dir', 'name': '.'}]
    for name in sorted(files):
        entries.append({
            'chksum_sha256': hashlib.sha256(files[name]).hexdigest(),
            'chksum_type': 'sha256',
            'format': 1,
            'ftype': 'file',
            'name': name,
        })
    return json.dumps({'files': entries, 'format': 1}, indent=2, sort_keys=True).encode('utf-8')


def _collection_manifest(files_manifest: bytes) -> bytes:
    """The `MANIFEST.json` of the artifact: who it is and what describes it."""
    manifest = {
        'collection_info': {
            'namespace': COLLECTION_NAMESPACE,
            'name': COLLECTION_NAME,
            'version': COLLECTION_VERSION,
            'authors': ['agent-isolation tests'],
            'readme': 'README.md',
            'tags': [],
            'description': 'A local stand-in for the collection the installer needs.',
            'license': ['MIT'],
            'license_file': None,
            'dependencies': {},
            'repository': 'https://example.invalid/agent-isolation',
            'documentation': 'https://example.invalid/agent-isolation',
            'homepage': 'https://example.invalid/agent-isolation',
            'issues': 'https://example.invalid/agent-isolation',
        },
        'file_manifest_file': {
            'name': 'FILES.json',
            'ftype': 'file',
            'chksum_type': 'sha256',
            'chksum_sha256': hashlib.sha256(files_manifest).hexdigest(),
            'format': 1,
        },
        'format': 1,
    }
    return json.dumps(manifest, indent=2, sort_keys=True).encode('utf-8')


def build_artifact(directory: pathlib.Path) -> pathlib.Path:
    """Write the local collection artifact into `directory` and return its path.

    The bytes are FIXED: every member has a zero timestamp, the gzip header
    carries no name and no time, and the order is sorted. Two runs on two
    machines produce the same digest, so a test that pins the digest pins the
    input and not the moment it was produced.
    """
    directory.mkdir(parents=True, exist_ok=True)
    members: dict[str, bytes] = {
        'LICENSE': b'MIT\n',
        'README.md': b'# ansible.posix (local test artifact)\n',
        'meta/runtime.yml': b"requires_ansible: '>=2.15'\n",
        'plugins/modules/acl.py': b"# The stub. The install only needs the collection to EXIST.\n",
    }
    files_manifest = _files_manifest(members)
    blob = {'FILES.json': files_manifest, 'MANIFEST.json': _collection_manifest(files_manifest), **members}
    target = directory / ARTIFACT_NAME
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w') as archive:
        for name in sorted(blob):
            data = blob[name]
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ''
            info.gname = ''
            archive.addfile(info, io.BytesIO(data))
    with open(target, 'wb') as handle, gzip.GzipFile(filename='', mode='wb', fileobj=handle, mtime=0) as compressor:
        compressor.write(raw.getvalue())
    return target


def digest_of(path: pathlib.Path) -> str:
    """The SHA-256 of the artifact, the way the installer names a digest."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def requirements_for(artifact: pathlib.Path) -> str:
    """The requirements manifest that installs the LOCAL artifact.

    `ansible-galaxy` takes a local artifact where it takes a Galaxy one: the
    `name` of the requirement is the path of the built collection. The
    installer installs exactly what this file says, so the manifest is the
    only thing that decides where the collection comes from.
    """
    return (
        '---\n'
        '# The local artifact the test harness built: the same collection, the\n'
        '# same version, and the same installer path — without the network.\n'
        'collections:\n'
        f'  - name: {artifact}\n'
    )
