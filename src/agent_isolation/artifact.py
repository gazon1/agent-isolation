"""Prepare the wheel artifact `install.sh` installs — as the unprivileged caller.

`install.sh` builds the wheel BEFORE the privileged phase, so that no build
backend, no `setup.py` and no hatch hook from the checkout is ever executed
with root privileges. This module is that step, plus the checks that make the
artifact safe to hand to a privileged install:

* the artifact goes into a directory this module creates itself, so a stale
  wheel from an earlier run can never be selected;
* exactly one wheel must appear, it must be a regular file (a symlink is not
  one), and its name and version must be the ones the project declares;
* exactly four `key=value` lines are printed on stdout and nothing else — in this
  order: `sha256=`, `path=`, `requirements_sha256=`, `requirements_path=` — so
  the shell takes them as DATA: it copies the artifact into a root-owned
  directory and compares the copy against that digest, which is what makes the
  handoff safe — the builder still owns the directory the wheel was built in
  and can replace it at any moment;
* the Ansible requirements are taken OUT OF THE WHEEL and reported with their
  own digest, so the sidecar the shell installs cannot drift away from the
  artifact it belongs to;
* the artifact and every member of it are bounded in size, so a huge build
  output — or a member that expands far beyond its compressed size — cannot
  exhaust the memory or the disk of the preparation.

Only the standard library is used: this runs under the SYSTEM python, from the
checkout, before any of the project is installed. Keep it that way — the
import-linter layers put this module in the bottom row, and it may not import
the package at all (`errors` would drag in pydantic).

The installer starts this file as a FILE, in isolated mode
(`python3 -I src/agent_isolation/artifact.py`), not as a module: `-I` ignores
PYTHONPATH, PYTHONHOME, the user site directory and the current directory, so
a package named `agent_isolation` in the current directory cannot replace this
component. The directory of the script is therefore NOT on sys.path either —
another reason to import nothing but the standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import zipfile
import zlib
from pathlib import Path
from typing import NamedTuple

#: The Ansible requirements the install needs, read out of the built wheel.
REQUIREMENTS_MEMBER = "agent_isolation/ansible/requirements.yml"

#: The id the kernel prints for an id that has no counterpart in the reader's
#: namespace.
#:
#: A `uid_map` is printed in the terms of the process that reads it, and an id
#: the reader's namespace does not have is printed as 4294967295.
_NO_UID = 0xFFFFFFFF

#: The number of ids a map that covers every id has.
#:
#: The initial namespace maps every id onto itself, so its map is a single line
#: that covers all of them — that is what tells the host's own map apart from
#: the map of any other namespace.
_EVERY_UID = 0xFFFFFFFF

#: How many bytes of the artifact this component reads into memory at most.
#:
#: The builder owns the wheel it produced, so its size is not under our
#: control: without a bound, an accidentally huge or malicious build output
#: would be read into memory in full and could exhaust it. 256 MiB is far
#: above any real wheel and far below what hurts.
MAX_ARTIFACT_BYTES = 256 * 1024 * 1024

#: How many bytes a single member of the wheel may expand to.
#:
#: The wheel itself is bounded, but a member can expand far beyond its
#: compressed size. The ZIP header carries the uncompressed size, so it is
#: checked BEFORE the member is decompressed: a wheel holding a member that
#: expands to more than this is refused instead of being unpacked into memory
#: or onto disk. 16 MiB is far above any METADATA file or Ansible requirements
#: manifest.
MAX_MEMBER_BYTES = 16 * 1024 * 1024

#: The failures `zipfile` reports for an archive it cannot read.
#:
#: A broken archive is a `BadZipFile`; broken compressed data inside a
#: well-formed archive is a `zlib.error`; a member the ZIP format marks as
#: ENCRYPTED raises a `RuntimeError`; a compression method this Python does not
#: implement raises a `NotImplementedError`. All of them mean the same thing
#: here — the artifact is not readable — and all of them have to become the
#: component's own diagnostic: the installer reads stderr, and a traceback is
#: noise, not a reason.
UNREADABLE_ZIP = (zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError)


class ArtifactError(Exception):
    """The artifact could not be prepared; the installer must refuse."""


class PreparedArtifact(NamedTuple):
    """A validated wheel and the digest of the bytes that were validated.

    The digest is what closes the gap between this module and the privileged
    install: the caller owns the directory the wheel was built in and can
    replace the file, so the installer copies the artifact into a root-owned
    directory and refuses a copy whose digest differs from this one.

    The requirements are reported the same way: they are read OUT OF the
    validated wheel, and their digest binds the sidecar to that wheel, so the
    manifest the installer hands to ansible-galaxy is the one the artifact
    carries — not a file the builder can swap in afterwards.
    """

    path: Path
    sha256: str
    requirements_path: Path
    requirements_sha256: str


def _uid_map(path: Path) -> tuple[tuple[int, int, int], ...] | None:
    """The `inner outer count` triples of a `uid_map` file, or None.

    None means the map could not be read or does not make sense — the caller
    must then treat the process as privileged, because a map it cannot read
    cannot tell it apart from one that says root.

    A map is a sequence of lines of three numbers; a file whose number of
    tokens is not a multiple of three is not a map at all and is refused
    rather than read as one.
    """
    try:
        values = path.read_text(encoding="utf-8").split()
    except OSError:
        return None
    if len(values) % 3 != 0:
        return None
    triples = []
    for index in range(0, len(values), 3):
        try:
            inner, outer, count = (int(value) for value in values[index:index + 3])
        except ValueError:
            return None
        triples.append((inner, outer, count))
    return tuple(triples)


def _covers_every_id(triples: tuple[tuple[int, int, int], ...]) -> bool:
    """True when the map is the one that maps every id onto the host's own.

    The extents of a map are in host terms, so a single line that starts at
    id 0 and covers every id maps our id X onto the host's id X: the whole
    chain of namespaces above us is the identity. A map of any other
    namespace covers only the ids that namespace was given.
    """
    if len(triples) != 1:
        return False
    inner, _, count = triples[0]
    return inner == 0 and count == _EVERY_UID


def _covers_id(triples: tuple[tuple[int, int, int], ...], uid: int) -> bool:
    """True when the map gives `uid` an id of its own."""
    return any(
        inner <= uid < inner + count
        for inner, _, count in triples
    )


def _is_real_root() -> bool:
    """True when this process may act as root, not a user-namespace root.

    What has to be decided is whether the effective uid of this process is
    the HOST's uid 0: a user namespace maps its own ids onto the ids of its
    parent namespace, so the uid 0 of a namespace is the host's uid 0 only
    when the chain of namespaces is the identity. Looking at the parent
    namespace — as an earlier version of this check did — therefore proves
    nothing. A parent namespace may map its own uid 1000 onto host uid 0,
    and a child namespace that maps its uid 0 onto that uid 1000 gives a
    process with host uid 0.

    The kernel prints a `uid_map` in the terms of the process that READS it
    (`uid_m_show()` in `kernel/user_namespace.c`): the outer field of a line
    is the id in the READER's namespace that stands for a host id, and
    4294967295 means the reader's namespace has no id for it. The extents
    themselves are in host terms. Two maps therefore answer the question:

    * our own map, `/proc/self/uid_map`, says whether our namespace IS the
      host's own: a single line that covers every id maps our ids onto the
      host's ids one to one, and then the host's uid 0 is our uid 0. No
      other process has to be asked, and pid 1 is not involved at all;
    * when we are inside a user namespace, our ids are the host's ids only
      through the map of the host's own namespace, and that map is read
      through pid 1. It is believed only when it is a single line covering
      every id — such a map is the host's own map, whoever reads it — and
      then its outer field is the id in OUR namespace that stands for the
      host's uid 0.

    So the answer is one number:

    * the host's uid 0 has no id in our namespace (4294967295) -> no process
      in it can be host root, whatever the chain looks like;
    * the host's uid 0 has an id in our namespace -> that id, and only that
      id, is host root, so the build is host root exactly when our effective
      uid is it.

    A map that cannot be read, cannot be parsed or does not look like the
    host's own map fails closed: a map nobody can read cannot tell a
    namespace root from a real root, nor whether the id we run under is the
    host's uid 0. The same goes for a map that disagrees with the other one
    about the ids we have.

    A namespace may only map ids its PARENT has mapped, so a map that covers
    every id means the whole chain of parents is the identity: such a map
    speaks about the host just like the host's own map does.

    The map is written by the kernel from the namespace itself, so no process
    can write a map that says something else.

    The map is consulted for EVERY effective uid, not only for uid 0: a
    namespace may map an id of ours — an id that is not 0 — onto the host's
    uid 0, and that id carries the host's root privileges just the same.
    Deciding from the effective uid alone would let exactly that id through.
    """
    own = _uid_map(Path("/proc/self/uid_map"))
    if own is None:
        return True
    if _covers_every_id(own):
        # Our namespace maps every id onto the host's own ids, so the host's
        # uid 0 is our uid 0 and nothing else has to be looked up.
        return os.geteuid() == 0
    anchor = _uid_map(Path("/proc/1/uid_map"))
    if anchor is None or not _covers_every_id(anchor):
        return True
    _, outer, _ = anchor[0]
    if outer == _NO_UID:
        return False
    if not _covers_id(own, outer):
        # The two maps do not agree about the ids we have: refuse.
        return True
    return outer == os.geteuid()


def _normalized(name: str) -> str:
    """The name as a distribution identifier: `agent-isolation` is `agent_isolation`."""
    return re.sub(r"[-_.]+", "_", name).lower()


def project_metadata(project_root: Path) -> tuple[str, str]:
    """The name and version the project itself declares."""
    pyproject = project_root / "pyproject.toml"
    try:
        raw = pyproject.read_text(encoding="utf-8")
    except OSError as error:
        raise ArtifactError(f"cannot read {pyproject}: {error}") from error
    except UnicodeDecodeError as error:
        # A pyproject.toml that is not UTF-8 is not a TOML file the component
        # can parse, and the installer must get a diagnostic it can act on,
        # not a traceback.
        raise ArtifactError(f"{pyproject} is not valid UTF-8: {error}") from error
    try:
        project = tomllib.loads(raw).get("project", {})
    except tomllib.TOMLDecodeError as error:
        raise ArtifactError(f"{pyproject} is not valid TOML: {error}") from error
    if not isinstance(project, dict):
        raise ArtifactError(f"{pyproject} declares a project that is not a table")
    name, version = project.get("name"), project.get("version")
    if name is None or version is None:
        raise ArtifactError(f"{pyproject} declares no project name and version")
    if not isinstance(name, str) or not isinstance(version, str):
        # TOML allows a number or a list here; the project metadata does not.
        # A non-string must not reach the string operations below as a
        # TypeError the installer cannot act on.
        raise ArtifactError(f"{pyproject} declares a name or a version that is not a string")
    if not name or not version:
        raise ArtifactError(f"{pyproject} declares no project name and version")
    return name, version


def _read_member(archive: zipfile.ZipFile, name: str, label: str) -> bytes:
    """Read a member of the wheel, refusing one that expands too far.

    The ZIP format stores the uncompressed size in the member's header, so the
    size can be checked BEFORE the data is decompressed: a member that would
    expand past the limit is refused, not unpacked.
    """
    info = archive.getinfo(name)
    if info.file_size > MAX_MEMBER_BYTES:
        raise ArtifactError(
            f"{label} expands to {info.file_size} bytes, "
            f"more than the {MAX_MEMBER_BYTES} allowed",
        )
    return archive.read(name)


def _wheel_metadata(data: bytes) -> tuple[str, str]:
    """The name and version the WHEEL itself declares."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = [name for name in archive.namelist() if name.endswith(".dist-info/METADATA")]
            if len(members) != 1:
                raise ArtifactError(f"the wheel holds {len(members)} METADATA files, expected one")
            text = _read_member(archive, members[0], "the wheel's METADATA").decode("utf-8", "replace")
    except UNREADABLE_ZIP as error:
        # A truncated or corrupt wheel must produce the component's own
        # diagnostic, not a traceback the installer cannot act on. A wheel with
        # a valid ZIP structure but corrupted compressed data fails in the
        # decompressor, not in the ZIP reader; an encrypted member or an
        # unsupported compression method fails in `zipfile` itself.
        raise ArtifactError(f"the artifact is not a readable wheel: {error}") from error
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            break  # the headers end here; the rest is the description
        key, separator, value = line.partition(":")
        if separator:
            fields.setdefault(key.strip().lower(), value.strip())
    return fields.get("name", ""), fields.get("version", "")


def _build(uv: str, project_root: Path, work: Path) -> Path:
    """Build the wheel with the project's own toolchain and pick THE wheel."""
    try:
        result = subprocess.run(
            [uv, "build", "--wheel", "--out-dir", str(work), str(project_root)],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        # A build tool that cannot be started is an operational failure, not a
        # bug: the installer needs a diagnostic it can act on, not a traceback.
        raise ArtifactError(f"cannot run the build tool {uv}: {error}") from error
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise ArtifactError(f"the build failed:\n{detail}")
    wheels = sorted(work.glob("*.whl"))
    if len(wheels) != 1:
        raise ArtifactError(f"expected exactly one wheel in {work}, found {len(wheels)}")
    return wheels[0]


def _read_artifact(wheel: Path) -> bytes:
    """The bytes of the artifact, opened ONCE and without ever waiting.

    The path is checked and then read, and the builder owns the directory the
    wheel was built in: between the two, the wheel can be replaced. Reading it
    through a descriptor opened with O_NOFOLLOW (a symlink is REFUSED, not
    followed) and O_NONBLOCK (a FIFO is read, never waited on) closes that
    window — and a read that cannot block cannot hang the installer.

    The read is BOUNDED: at most MAX_ARTIFACT_BYTES are read, so a wheel the
    builder made huge cannot exhaust the memory of the preparation.
    """
    try:
        descriptor = os.open(wheel, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise ArtifactError(f"cannot open {wheel.name}: {error}") from error
    try:
        with os.fdopen(descriptor, "rb") as handle:
            # One byte more than the limit: a file that is bigger than the
            # limit is then REFUSED instead of being read to its end.
            data = handle.read(MAX_ARTIFACT_BYTES + 1)
    except OSError as error:
        raise ArtifactError(f"cannot read {wheel.name}: {error}") from error
    if len(data) > MAX_ARTIFACT_BYTES:
        raise ArtifactError(
            f"{wheel.name} is larger than the {MAX_ARTIFACT_BYTES} bytes allowed for an artifact",
        )
    return data


def _check(wheel: Path, name: str, version: str) -> tuple[bytes, str]:
    """Fail closed unless the artifact is exactly the expected wheel.

    Returns the bytes that were checked and their digest. The bytes are read
    ONCE and everything else is derived from that same buffer, so the digest
    always describes the very artifact that was validated.
    """
    if wheel.is_symlink():
        raise ArtifactError(f"{wheel.name} is a symlink")
    if not stat.S_ISREG(wheel.lstat().st_mode):
        raise ArtifactError(f"{wheel.name} is not a regular file")
    if not wheel.name.startswith(f"{_normalized(name)}-{version}-"):
        raise ArtifactError(f"{wheel.name} is not the {name} {version} wheel")
    data = _read_artifact(wheel)
    digest = hashlib.sha256(data).hexdigest()
    wheel_name, wheel_version = _wheel_metadata(data)
    if _normalized(wheel_name) != _normalized(name) or wheel_version != version:
        raise ArtifactError(
            f"{wheel.name} declares {wheel_name} {wheel_version}, "
            f"the project declares {name} {version}",
        )
    return data, digest


def _extract_requirements(data: bytes, wheel: Path, work: Path) -> tuple[Path, str]:
    """The Ansible requirements the install needs, taken out of the artifact.

    They are read from the SAME bytes that were validated, so they belong to
    the wheel and cannot be a different manifest. The digest lets the
    installer check the sidecar it copies against the one this module
    extracted — a builder that replaces the sidecar afterwards is caught.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            requirements = _read_member(
                archive, REQUIREMENTS_MEMBER, "the wheel's ansible requirements",
            )
    except KeyError as error:
        raise ArtifactError(f"{wheel.name} does not contain {REQUIREMENTS_MEMBER}") from error
    except UNREADABLE_ZIP as error:
        raise ArtifactError(f"the artifact is not a readable wheel: {error}") from error
    target = work / "requirements.yml"
    target.write_bytes(requirements)
    return target, hashlib.sha256(requirements).hexdigest()


def prepare(project_root: Path, out_dir: Path, uv: str = "uv") -> PreparedArtifact:
    """Build the wheel and return the validated artifact with its digest.

    `out_dir` is where the build may write; the artifact goes into a directory
    created here, so nothing stale can be selected.
    """
    if _is_real_root():
        raise ArtifactError("the artifact must be prepared as the invoking user, not as root")
    project_root = project_root.resolve()
    if not project_root.is_dir():
        raise ArtifactError(f"the project root {project_root} is not a directory")
    name, version = project_metadata(project_root)
    if not out_dir.is_dir():
        raise ArtifactError(f"the output directory {out_dir} is not a directory")
    try:
        work = Path(tempfile.mkdtemp(prefix="artifact-", dir=out_dir))
    except OSError as error:
        raise ArtifactError(f"cannot create a build directory in {out_dir}: {error}") from error
    try:
        wheel = _build(uv, project_root, work)
        data, digest = _check(wheel, name, version)
        requirements, requirements_digest = _extract_requirements(data, wheel, work)
    except BaseException:
        # A failed preparation must leave nothing behind: the shell's cleanup
        # only knows about the directory it created.
        shutil.rmtree(work, ignore_errors=True)
        raise
    return PreparedArtifact(wheel, digest, requirements, requirements_digest)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent_isolation.artifact",
        description="Build and validate the wheel artifact for install.sh.",
    )
    parser.add_argument("--project", required=True, type=Path, help="the project root to build")
    parser.add_argument("--out-dir", required=True, type=Path, help="a directory the build may write into")
    parser.add_argument("--uv", default="uv", help="the uv binary that builds the wheel")
    args = parser.parse_args(argv)
    try:
        artifact = prepare(args.project, args.out_dir, args.uv)
    except ArtifactError as error:
        print(f"artifact: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        # An operational failure (a file that cannot be read or written) must
        # reach the installer as a diagnostic, not as a traceback.
        print(f"artifact: the preparation failed: {error}", file=sys.stderr)
        return 1
    # The digest FIRST: the shell copies the artifact into a root-owned
    # directory and refuses a copy that does not match this digest, which is
    # what makes the handoff safe against a wheel replaced after this point.
    print(f"sha256={artifact.sha256}")
    print(f"path={artifact.path}")
    # The requirements are bound to the wheel the same way: they were read out
    # of the validated bytes, and the shell checks the copy it makes against
    # this digest before anything installs a collection from it.
    print(f"requirements_sha256={artifact.requirements_sha256}")
    print(f"requirements_path={artifact.requirements_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
