"""What a verb runs with: the configuration and the validated path/name types.

Validation happens ONCE, at the boundary where the values enter, so nothing below
this module has to ask whether a root is absolute or a name is a system name.
"""

from __future__ import annotations

import os
import stat
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Annotated

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    StringConstraints,
    field_validator,
    model_validator,
)

from .errors import AgentAccountError

#: The one command the sudoers rule names: the developer may re-execute it AS the
#: agent. `run` builds the same transition, so the two cannot drift.
SUDO_COMMAND = "/usr/bin/env"
DEFAULT_STATE_DIR = Path("/var/lib/agent-account")
DEFAULT_SUDOERS_PATH = Path("/etc/sudoers.d/50-agent-account")
#: Where the shared toolchains live. The developer's home is NOT traversable by the
#: agent any more (issue #9), so a toolchain the agent needs has to be reachable by
#: another path: a directory the host owns, outside the home, holding the toolchain
#: itself or a read-only view of it.
DEFAULT_SHARED_ROOT = Path("/opt/agent-toolchains")
#: The root-owned host policy. The trust anchor for what a name in a project
#: manifest means, so it lives outside every checkout and is not an option.
DEFAULT_HOST_POLICY_PATH = Path("/etc/agent-isolation/policy.yaml")
#: The private state directories the agent's home holds: the caches the agent
#: needs and nobody else may read. They are named HERE, so the apply that
#: creates them and the rollback that takes them back name the SAME ones.
PRIVATE_DIR_NAMES = (".gradle", ".android", ".cache")


def _is_dir(path: Path) -> bool:
    """Is this a directory, with an unreadable path still a refusal."""
    try:
        return stat.S_ISDIR(os.stat(path).st_mode)
    except FileNotFoundError:
        return False
    except OSError as error:
        raise AgentAccountError(f"{path} cannot be inspected: {error}") from error


def _is_symlink(path: Path) -> bool:
    """Is this a symlink, without turning an unreadable entry into absence."""
    try:
        return stat.S_ISLNK(os.lstat(path).st_mode)
    except FileNotFoundError:
        return False
    except OSError as error:
        raise AgentAccountError(f"{path} cannot be inspected: {error}") from error


def _require_utf8(text: str) -> str:
    # The state is JSON, and pydantic cannot carry a lone surrogate (an undecodable
    # byte in a path): it fails on a value and silently garbles a dictionary key.
    # A path that cannot be stored exactly is refused, not recorded wrongly.
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"not valid UTF-8, so it cannot be recorded exactly: {text!r}") from None
    return text


def _absolute_utf8(path: Path) -> Path:
    if not path.is_absolute():
        raise ValueError(f"not an absolute path: {path}")
    _require_utf8(str(path))
    return path


def _resolved(path: Path) -> Path:
    """The real location of a path, with every symlink resolved.

    `os.path.realpath` does not raise for a path that is not there: it resolves as
    far as it can and returns the rest lexically, so an OPTIONAL resource that is
    missing still yields a usable ancestor list.
    """
    try:
        return Path(os.path.realpath(path))
    except OSError:
        return path


def is_absent(path: Path) -> bool:
    """True when the path is not there AT ALL.

    `Path.exists()` FOLLOWS symlinks, so a DANGLING symlink — the link is
    there, its target is not — reads as absent even though the filesystem
    entry exists. An optional resource may be ABSENT; it may not be a broken
    link, and reporting a broken installation as "absent, as declared" hides
    it behind a successful run.
    """
    return not path.exists() and not path.is_symlink()


def _shared_path(spec: str) -> str:
    """A shared resource: an absolute path, or one relative to the shared root.

    `..` is refused in BOTH forms. A relative path is resolved against the shared
    root, and an absolute one names a host directory the operator has already
    chosen; neither may be allowed to walk out of what was named.
    """
    if not spec or spec.strip() != spec:
        raise ValueError(f"not a path: {spec!r}")
    if ".." in Path(spec).parts:
        raise ValueError(f"must not walk out of the shared root: {spec}")
    return spec


def require_storable(path: str) -> None:
    """A path that cannot be recorded exactly is refused up front."""
    try:
        _require_utf8(path)
    except ValueError as error:
        raise AgentAccountError(str(error)) from None


#: systemd's size suffixes, and what each one multiplies. They are BINARY:
#: `1G` is 1024**3, not 1000**3 — measured, not assumed: a scope with
#: `MemoryMax=1G` reads `memory.max` = 1073741824.
#:
#: The keys are UPPERCASE, because systemd's suffixes are: MEASURED on this
#: host (systemd 259), `MemoryMax=192.192T` parses, and `MemoryMax=192.192t`
#: is "Failed to parse MemoryMax= value '192.192t': Invalid argument". A
#: lowercase suffix is not a smaller spelling of the same size — it is not a
#: size at all, and a table that accepted both would hide that.
SYSTEMD_UNITS = {"K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}


def systemd_size_bytes(value: str) -> int:
    """A systemd size in bytes.

    ONE implementation, in the module every layer below the workflows shares:
    `policy.py` compares two sizes with each other and `systemd.py` compares a
    size with what the kernel wrote, and the two may not disagree about what
    `1G` means.

    THE SIZE IS CONVERTED IN DECIMAL, NOT IN BINARY FLOATING POINT — for the
    same reason the CPU quota is (see `systemd.py`): a binary float cannot
    hold every decimal fraction exactly, so the product rounds and the
    truncation to an integer lands one byte off.

    MEASURED on this host (systemd 259), eighteen sizes declared to systemd
    and read back from the scope it created: systemd parses a memory size in
    EXACT DECIMAL and truncates the fraction — `1.234G` is 1324997410, which
    is `int(Decimal('1.234') * 1024**3)`. In all eighteen the decimal value
    is the value systemd holds, and the float value is a different one in
    three: `192.192T` is 211317338765524 in decimal and ...525 in a float;
    `9007199254740993` is exact in decimal and ...992 in a float; and
    `10000000000000001` is exact in decimal and ...000 in a float. A check
    that compares the declaration with the cgroup would then report a
    mismatch that does not exist — and would miss a real one.

    (systemd takes UPPERCASE suffixes: `192.192T` parses, and `192.192t` is
    "Failed to parse MemoryMax= value '192.192t': Invalid argument". The size
    compared here is the one systemd was given, so it is written the way
    systemd writes it — and a lowercase suffix is REFUSED here rather than
    quietly read as the uppercase one it looks like.)

    WHAT THIS ANSWERS IS WHAT THE DECLARATION MEANT — it is exact, and it is
    what the policy compares two limits with. The value the kernel can
    actually hold is a further step, floored to a whole page, and that step
    belongs where the kernel's own answer is compared (see
    `systemd.expected_value`).
    """
    text = value.strip()
    if not text:
        raise AgentAccountError(f"{value!r} is not a size: systemd wants bytes, or a number with K, M, G or T")
    suffix = text[-1:]
    if suffix in SYSTEMD_UNITS:
        return int(Decimal(text[:-1]) * SYSTEMD_UNITS[suffix])
    if suffix != suffix.upper() and suffix.upper() in SYSTEMD_UNITS:
        raise AgentAccountError(
            f"{value!r} is not a systemd size: systemd takes UPPERCASE suffixes, and "
            f"{text[:-1]}{suffix.upper()} is the same size systemd will accept. The lowercase "
            "spelling is refused here rather than read as the uppercase one, because systemd "
            "refuses it at the launch and a policy that accepted it would promise a limit that "
            "is never applied."
        )
    try:
        return int(Decimal(text))
    except InvalidOperation:
        raise AgentAccountError(
            f"{value!r} is not a size: systemd wants bytes, or a number with K, M, G or T"
        ) from None


#: systemd's default CPU quota period, in microseconds. A quota is a share of
#: ONE period, and `cpu.max` holds both numbers — MEASURED on this host
#: (systemd 259): a scope with `CPUQuota=50%` reads `cpu.max` = "50000 100000".
QUOTA_PERIOD_US = 100_000

#: The swap cap that makes a `MemoryMax` a real ceiling.
#:
#: Declared beside every `memory_max`, never as a limit of its own. MEASURED on
#: this host (systemd 259): a scope given `MemoryMax=100M` alone reports
#: `memory.swap.max` = `max`, so a session over its memory limit swaps instead
#: of being stopped — the cap is declared and not enforced. It lives here, and
#: not in `systemd.py` or `policy.py`, because those two are siblings: the
#: policy builds the properties and `systemd.py` reads the kernel's answer, and
#: neither may import the other.
NO_SWAP_PROPERTY = ("MemorySwapMax", "0")

#: The smallest CPU quota that survives systemd's own arithmetic, in percent.
#:
#: MEASURED on this host: the kernel's smallest quota is 1ms, and systemd
#: enforces it over a 100ms period — so 1% is the smallest share of one cpu
#: that is expressed as declared. Below that, systemd RESCALES the period
#: instead of the quota: `CPUQuota=0.1%` reads `cpu.max` = "1000 1000000"
#: (the period grew to a second), and `CPUQuota=0.05%` reads the same. The
#: limit that is then enforced is NOT the one that was declared, so a quota
#: below this floor is refused at the policy rather than quietly applied as
#: something else.
MINIMUM_CPU_QUOTA_PERCENT = 1.0


SystemName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")]
AbsolutePath = Annotated[Path, AfterValidator(_absolute_utf8)]
SharedPath = Annotated[str, AfterValidator(_shared_path)]


class Config(BaseModel):
    """Everything a verb needs to know, validated ONCE, where it enters."""

    model_config = ConfigDict(frozen=True)

    agent_user: SystemName = "agent"
    agent_group: SystemName = "agent-dev"
    # Nothing host-specific is assumed. A consumer that has a vendored SDK or
    # toolchain names it (`--sdk-dir Android/Sdk --toolchain mise`); an unset one is
    # skipped, not guessed.
    #
    # The paths are NOT relative to the developer's home any more: the home carries
    # no grant for the agent at all (issue #9), so a resource under it would be
    # unreachable. A relative path is resolved against the SHARED ROOT — the
    # host-managed directory the toolchain was moved into, or bind-mounted into.
    shared_root: AbsolutePath = DEFAULT_SHARED_ROOT
    sdk_dir_spec: SharedPath | None = None
    toolchain_specs: tuple[SharedPath, ...] = ()
    #: Shared resources whose absence is not an error. Everything else is REQUIRED:
    #: a missing required toolchain used to be skipped silently, which left a host
    #: that looked provisioned and an agent that could not run its toolchain.
    optional_toolchain_specs: tuple[SharedPath, ...] = ()
    state_dir: AbsolutePath = DEFAULT_STATE_DIR
    sudoers_path: AbsolutePath = DEFAULT_SUDOERS_PATH
    dev_name: SystemName
    dev_home: AbsolutePath
    #: The authorized worktree roots, in their REAL form — see the validator.
    roots: tuple[AbsolutePath, ...] = ()
    dry_run: bool = False
    ansible_playbook: AbsolutePath = Path("/usr/bin/ansible-playbook")
    ansible_collections_path: str = ""
    #: The project whose manifest is read, when there is one. It is the
    #: project's own file, so it is untrusted input — see `policy.py`.
    project: AbsolutePath | None = None
    #: The root-owned host policy. It is the trust anchor: the sole authority
    #: for what a name in a manifest means. Not a command-line option — a
    #: caller that could name its own policy would own the authority.
    host_policy_path: AbsolutePath = DEFAULT_HOST_POLICY_PATH
    #: Host paths the resolved plan grants read-only, granted like an SDK or a
    #: toolchain: `rX` on the tree, and the kernel probe in `check` asks
    #: whether the agent can really read it.
    read_paths: tuple[AbsolutePath, ...] = ()

    @field_validator("roots", mode="before")
    @classmethod
    def _roots_are_resolved(cls, roots: object) -> object:
        """The REAL path of every authorized root, resolved ONCE, here.

        A root that is a symlink names ONE worktree through TWO paths: the one
        the operator typed and the one the kernel opens. Git reports the common
        directory of the REAL path, the ACL belongs to the real inode, and a
        layer that compared the typed path with the real one would answer about
        a worktree that does not exist — `apply` would skip the default entry
        on the common directory of a plain worktree reached through a link, and
        `check` would then ask for an entry nobody wrote.

        Resolved at the boundary, so every layer below names the same path — the
        rule `grant_target` already follows for a shared resource.
        """
        if isinstance(roots, (str, Path)):
            roots = (roots,)
        return tuple(_resolved(Path(root)) for root in roots)

    @model_validator(mode="after")
    def _the_agent_is_somebody_else(self) -> Config:
        if self.dev_name == "root":
            raise ValueError("name the developer: --dev <user>")
        if self.agent_user == "root":
            raise ValueError("the agent cannot be root")
        if self.agent_user == self.dev_name:
            raise ValueError(f"the agent cannot be the developer ({self.dev_name}) — it is the same identity")
        return self

    @model_validator(mode="after")
    def _shared_resources_are_outside_the_home(self) -> Config:
        """A shared resource under the developer's home is unreachable.

        The home carries no grant for the agent, so a path inside it cannot be
        read — the tool would be granting an ACL on a directory the agent can
        never reach. Refused here rather than discovered by a failing check.

        BOTH forms of the path are refused: the one AS WRITTEN and the one the
        symlinks RESOLVE to. The resolved form alone was not enough — a symlink
        inside the home that points outside it passes that test, while the ACL
        grants are derived from the path as written and would put a traverse
        grant on the home itself. Measured: `/home/dev/shared-tools` ->
        `/opt/shared-tools` was accepted, and the home was then granted `--x`.

        The OTHER direction is refused too: a resource that CONTAINS the home.
        The grant on a shared resource is recursive, so `--toolchain /` handed
        the agent `rX` over the whole filesystem, the home included — and the
        home-removal grants, which run first, could not take it back.
        """
        for directory in self.shared_dirs:
            if is_inside_home(directory, self.dev_home):
                raise ValueError(
                    f"{directory} is inside the developer's home; the home is not traversable by the agent, "
                    f"so a resource there is unreachable — move it under {self.shared_root} or bind-mount it there"
                )
            if contains_home(directory, self.dev_home):
                raise ValueError(
                    f"{directory} contains the developer's home ({self.dev_home}); the grant on a shared "
                    f"resource is RECURSIVE, so it would hand the agent every file under the home — "
                    f"name the toolchain itself, not a directory that holds it"
                )
        return self

    @property
    def sudoers_rule(self) -> str:
        return f"{self.dev_name} ALL=({self.agent_user}) NOPASSWD: {SUDO_COMMAND}"

    def _shared(self, spec: str) -> Path:
        path = Path(spec)
        return path if path.is_absolute() else self.shared_root / path

    @property
    def sdk_dir(self) -> Path | None:
        return self._shared(self.sdk_dir_spec) if self.sdk_dir_spec else None

    @property
    def toolchain_dirs(self) -> tuple[Path, ...]:
        return tuple(self._shared(spec) for spec in self.toolchain_specs)

    @property
    def optional_toolchain_dirs(self) -> tuple[Path, ...]:
        return tuple(self._shared(spec) for spec in self.optional_toolchain_specs)

    @property
    def read_dirs(self) -> tuple[Path, ...]:
        """Everything the agent reads but never writes: the SDK, the toolchain,
        and the host paths the resolved plan named.

        One list, so apply, snapshot and check cannot disagree about the set.
        """
        configured = (self.sdk_dir,) if self.sdk_dir else ()
        return (*configured, *self.toolchain_dirs, *self.read_paths)

    @property
    def executable_dirs(self) -> tuple[Path, ...]:
        """The shared resources that hold WHAT THE AGENT RUNS.

        The SDK and the toolchains are toolchains: their usability is what
        "the toolchain works" means, and a toolchain with nothing to run in it
        is broken. A read-only DATA resource — the paths a project plan names
        for reading — is not one of them: a directory of datasets with no
        executable in it is a perfectly good read-only resource, and asking it
        for a binary would fail a valid configuration.
        """
        configured = (self.sdk_dir,) if self.sdk_dir else ()
        return (*configured, *self.toolchain_dirs)

    @property
    def shared_dirs(self) -> tuple[Path, ...]:
        """Every shared resource, required and optional."""
        return (*self.read_dirs, *self.optional_toolchain_dirs)

    @property
    def missing_required(self) -> tuple[Path, ...]:
        """The REQUIRED shared resources that are not there.

        A missing one is an error, not a skipped line: the host asked for a
        toolchain the agent needs, and a silent skip left the agent without it
        while `apply` reported success.
        """
        return tuple(directory for directory in self.read_dirs if not directory.is_dir())

    @property
    def toolchain_parents(self) -> tuple[Path, ...]:
        """The intermediate directories between a shared resource and the root.

        A grant on the leaf is not enough when an ancestor cannot be traversed:
        measured on this host, `.local` was 0700 with no ACL, so `agent` could not
        reach `.local/bin` however richly that directory itself was granted. The
        kernel half of `check` is what caught it, which is the whole reason
        `check` asks the kernel as well.

        These are the EXPLICITLY APPROVED intermediates: each one is on the way
        to a resource the operator named, and each gets `--x` only — the path is
        opened, never listed. The filesystem root is excluded: it is everybody's
        ancestor and granting on it would be the broad grant this design exists
        to remove.

        BOTH forms of the path contribute. The kernel resolves a symlink on the
        way, so a resource reached through one is opened through BOTH chains: the
        one as written (`/opt/agent-toolchains` -> `/mnt/tools`) and the real one
        (`/mnt/tools`). Granting only the first leaves the real ancestors
        untraversable; granting only the second leaves the written ones so.

        A SYMLINK is not an intermediate here. It holds no ACL of its own —
        `setfacl --physical` on one fails with ELOOP, and the kernel checks the
        TARGET's permissions, not the link's. The target is on the real chain,
        so it is granted there; the link itself is left alone.
        """
        parents: list[Path] = []
        optional = self.optional_toolchain_dirs
        for directory in self.shared_dirs:
            if directory in optional and not _is_dir(directory):
                # An OPTIONAL resource that is NOT THERE grants nothing — not the
                # leaf and not the way to it. Its ancestors are directories the
                # operator never named, and a `--x` on them is traversal the
                # agent was never given: `--optional-toolchain /opt/private/absent`
                # used to hand out `/opt` and `/opt/private` for nothing.
                # A REQUIRED resource that is missing is refused elsewhere
                # (`missing_required`), so nothing is skipped silently here.
                continue
            for candidate in (directory, _resolved(directory)):
                for parent in candidate.parents:
                    if parent == parent.parent:
                        # The filesystem root itself.
                        continue
                    if _is_symlink(parent):
                        # The link is not a directory the agent traverses: the
                        # kernel resolves it and checks the target, which is on
                        # the real chain above.
                        continue
                    if parent not in parents:
                        parents.append(parent)
        return tuple(parents)

    def grant_target(self, directory: Path) -> Path:
        """Where the ACL of a shared resource must land: the REAL directory.

        A POSIX ACL belongs to an INODE, and a symlink has none of its own to
        hold one: `setfacl --physical` on a symlink fails with ELOOP, and
        without `--physical` the entry lands on the target anyway. The kernel
        opens the TARGET, so the grant belongs there.

        Resolved ONCE, here, so apply, the snapshot and `check` cannot name
        different paths for the same resource — the drift that made `check`
        read the target's ACL while `apply` fell over on the link.
        """
        return _resolved(directory)

    @property
    def shared_paths(self) -> tuple[Path, ...]:
        """Every directory the agent is given access to: the way to a shared
        resource, and the resource itself.

        ONE list, so `apply` and `check` cannot disagree about which directories
        the agent reaches. The intermediate directories come first: a grant on
        the leaf is unreachable through an ancestor that cannot be traversed, so
        an ancestor is part of what the agent is given.
        """
        paths: list[Path] = [parent for parent in self.toolchain_parents if _is_dir(parent)]
        for directory in self.shared_dirs:
            if not _is_dir(directory):
                continue
            target = self.grant_target(directory)
            if target not in paths:
                paths.append(target)
        return tuple(paths)


def is_within(path: str, base: str) -> bool:
    base = base.rstrip("/")
    return path == base or path.startswith(base + "/")


def is_inside_home(path: str | Path, home: Path) -> bool:
    """Whether a path lies inside a home directory — as written OR resolved.

    Both forms count, and the direction matters: a path inside the home is
    unreachable for the agent whether or not a symlink in it points outside,
    because the agent cannot traverse the home to reach the link. So the
    as-written form inside the home is enough to answer "yes".

    Used for the shared resources (which are refused inside the home) and for
    the symlinks that point into it.
    """
    homes = (Path(os.path.normpath(str(home))), _resolved(home))
    forms = (Path(os.path.normpath(str(path))), _resolved(Path(path)))
    return any(is_within(str(form), str(base)) for form in forms for base in homes)


def contains_home(directory: str | Path, home: Path) -> bool:
    """Whether a path CONTAINS the home — as written OR resolved.

    The other direction of `is_inside_home`, and the more dangerous one. A
    resource INSIDE the home is merely unreachable; a resource that HOLDS the
    home is reachable — and the grant on a shared resource is RECURSIVE, so
    `--toolchain /` hands the agent `rX` over the whole filesystem, the
    developer's home and its readable dotfiles included. The home-removal
    grants do not help: they run first, and the recursive grant puts the
    access back.

    So the containment is refused in the configuration, before the first write.
    """
    homes = (Path(os.path.normpath(str(home))), _resolved(home))
    forms = (Path(os.path.normpath(str(directory))), _resolved(Path(directory)))
    return any(is_within(str(base), str(form)) for form in forms for base in homes)
