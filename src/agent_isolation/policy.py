"""Project manifests, the root-owned host policy, and the plan they resolve to.

Two documents, and they are not equal:

- the **project manifest** (`.agent-isolation.yaml`) lives IN the project, so
  anybody who can write the project can write it. It is untrusted input.
- the **host policy** (`/etc/agent-isolation/policy.yaml`) is root-owned, outside
  every checkout, and is the ONLY thing that says what a name means. It is the
  trust anchor.

So a manifest may only NAME things. It cannot carry a path, a mode, a user, a
group, a device, a systemd property, a Bubblewrap argument or a limit: the
schema forbids every key it does not define, and a name it does not define is a
refusal, not a default. A project checked into a repository is still untrusted
input — being in git is not a grant.

The resolver turns the pair into an `ExecutionPlan`: a frozen, sorted,
deterministic description of what the agent may run and read. `apply` turns its
filesystem half into ACL grants and `run` turns its command half into the
environment the agent starts with, so the two cannot disagree about what was
allowed.

Nothing here touches the host: it is a pure function of the two documents and
the project directory, which is what makes it testable without root.
"""

from __future__ import annotations

import collections.abc
import json
import os
import re
import stat
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal, NamedTuple

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from .config import DEFAULT_HOST_POLICY_PATH, MINIMUM_CPU_QUOTA_PERCENT, NO_SWAP_PROPERTY, systemd_size_bytes
from .errors import AgentAccountError, describe_validation_error

#: The manifest's name inside a project. It is the project's own file, so it is
#: read as untrusted input even when it is committed.
MANIFEST_NAME = ".agent-isolation.yaml"

#: Re-exported so a caller has one place to import the trust anchor from.
__all__ = [
    "DEFAULT_HOST_POLICY_PATH",
    "MANIFEST_NAME",
    "AccessMode",
    "ExecutionPlan",
    "HostCapability",
    "HostLimits",
    "HostPolicy",
    "HostResource",
    "HostResourcePath",
    "ProjectManifest",
    "assert_trusted_host_policy",
    "read_host_limits",
    "read_host_policy",
    "read_manifest",
    "resolve",
    "resolve_project",
]

#: A name in either document. Lower case, so a name cannot be spelled two ways
#: that differ only in case.
PolicyName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]


class AccessMode(StrEnum):
    """How much of a filesystem resource the agent gets.

    Two modes, and no third: `read-only` and `read-write`. The point of naming
    them is that the meaning is documented rather than implied by a flag.
    """

    READ_ONLY = "read-only"
    READ_WRITE = "read-write"


def _path_text(value: str) -> str:
    """A path that can be recorded and compared exactly."""
    if not value or value.strip() != value:
        raise ValueError(f"not a usable path: {value!r}")
    if any(char in value for char in ("\n", "\r", "\x00")):
        raise ValueError(f"a path cannot carry a control character: {value!r}")
    if ".." in PurePosixPath(value).parts:
        raise ValueError(f"must not walk out of its own directory: {value!r}")
    return value


def _absolute(value: str) -> str:
    _path_text(value)
    if not value.startswith("/"):
        raise ValueError(f"must be an absolute path: {value!r}")
    return value


def _device(value: str) -> str:
    _absolute(value)
    if not value.startswith("/dev/"):
        raise ValueError(f"must be a device node under /dev: {value!r}")
    return value


def _setting_name(value: str) -> str:
    if not value or value.strip() != value or any(c in value for c in ("\n", "\r", "\x00", "=")):
        raise ValueError(f"not a usable environment variable name: {value!r}")
    if not value.replace("_", "").isalnum() or not value[0].isalpha():
        raise ValueError(f"not a usable environment variable name: {value!r}")
    return value.upper()


def _setting_value(value: str) -> str:
    if "\n" in value or "\r" in value or "\x00" in value:
        raise ValueError("an environment value cannot carry a newline or a NUL")
    if len(value) > 512:
        raise ValueError("an environment value is bounded to 512 characters")
    return value


class HostCapability(BaseModel):
    """What one named capability means on this host.

    The commands are PATHS, not command lines: there is no shell, so there is
    nothing to quote and nothing to inject. The settings are bounded values the
    host fixes for the agent — a name and a literal, never an expansion.

    The pool's own variables (`HEAVY_DIR`, `HEAVY_POOL`, `HEAVY_SLOTS`,
    `HEAVY_HELD`) are NOT the host's to set here: they say which pool the
    agent counts against, and the policy's settings are appended to the
    agent's environment last — so a setting here would win and move the
    agent off the shared budget. `PATH` is not the host's either: the
    executable check is made against the PATH the launcher builds, and a
    policy that set a PATH of its own would make that check answer about a
    file the command never reaches. The launcher refuses such a policy (see
    `launcher.RESERVED_SETTINGS`); the refusal happens at the launch, not
    at the parse, because the plan is also read by the developer-side verbs.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    executables: tuple[str, ...] = ()
    devices: tuple[str, ...] = ()
    settings: dict[str, str] = {}

    @field_validator("settings", mode="before")
    @classmethod
    def _the_setting_names_are_normalized(cls, value: object) -> object:
        """One spelling per name, so `Path` and `PATH` cannot be two settings."""
        if not isinstance(value, dict):
            return value
        normalized: dict[str, object] = {}
        for name, item in value.items():
            if not isinstance(name, str):
                # YAML keys are not always strings, and `_setting_name` assumes
                # one: a numeric key would be an AttributeError, not a refusal.
                raise ValueError(f"a setting name must be a string, not {name!r}")
            key = _setting_name(name)
            if key in normalized:
                raise ValueError(f"the setting {key} is declared twice")
            normalized[key] = item
        return normalized

    @model_validator(mode="after")
    def _the_paths_are_paths(self) -> HostCapability:
        for executable in self.executables:
            _absolute(executable)
        for device in self.devices:
            _device(device)
        for name, value in self.settings.items():
            _setting_name(name)
            _setting_value(value)
        return self


class HostResourcePath(BaseModel):
    """One path of a resource profile, and the access it carries."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str
    mode: AccessMode

    @model_validator(mode="after")
    def _the_path_is_usable(self) -> HostResourcePath:
        _path_text(self.path)
        if self.path.startswith("/"):
            _absolute(self.path)
        return self


class HostResource(BaseModel):
    """What one named resource profile means on this host.

    `git_common_dir` is the SPECIAL CASE, and it is spelled out rather than
    pretended away: the shared Git directory is not an ordinary writable
    directory. `apply` grants exactly `objects`, `refs`, `logs` and `worktrees`
    inside it, leaves `.git` itself read-only, and denies `config` and `hooks`,
    because write on a directory is what lets a fresh `config.lock` be renamed
    over `config`. A profile that covers the project tree declares that
    boundary; a profile that does not touch the tree may not claim it.

    The field is a DECLARATION and not a control: the ACL layer grants the
    shared Git directory for every authorized root, because that grant belongs
    to the tree it serves. Changing it changes what the plan says, not what
    the host grants.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    paths: tuple[HostResourcePath, ...] = ()
    git_common_dir: AccessMode | None = None

    @model_validator(mode="after")
    def _the_boundary_is_a_write_boundary(self) -> HostResource:
        if self.git_common_dir is not None and self.git_common_dir is not AccessMode.READ_WRITE:
            raise ValueError(
                "the Git common-dir boundary is a write boundary; read-only is not a mode it has"
            )
        return self


class HostLimits(BaseModel):
    """The resource limits an agent session runs under.

    These live in the ROOT-OWNED host policy and nowhere else. A project
    manifest may not carry them (`extra="forbid"`), because a limit the project
    chooses is a limit the project raises: `limits` in a checked-in file is a
    request, and a request from an untrusted document is not a policy.

    The four are the cgroup controls systemd actually enforces, and they are
    not all the same kind of limit — three are hard caps and one is a
    threshold:

    * `cpu_quota` — a share of ONE cpu, written as systemd's `CPUQuota`
      (`50%` is half a cpu, `200%` is two). A weight (`CPUWeight`) would be a
      relative share and would be a different thing; it is not accepted here,
      because a relative share must not be mistaken for a cap.
    * `memory_high` — the SOFT threshold: above it the cgroup is throttled and
      reclaimed. Not a cap, and a policy that declares only this one does not
      declare a ceiling.
    * `memory_max` — the hard cap: above it the kernel kills a process.
    * `tasks_max` — how many TASKS the session may have: processes AND threads,
      because that is what the kernel's pids controller counts. This is what
      stops a fork bomb from being one agent.

    The values are systemd's own syntax, because they are handed to systemd
    unchanged; each one is checked here so that a typo is a refusal at the
    policy rather than a limit that silently does not apply.

    ONE MORE FIELD, and it is not a cgroup control: `heavy_accounting` says
    WHAT the shared budget counts — every heavy build the agent runs, or the
    agent's command. It belongs here because it is a decision about the
    MACHINE (how many heavy builds this host runs at once), and the machine's
    policy is the root-owned one.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    cpu_quota: str | None = None
    memory_high: str | None = None
    memory_max: str | None = None
    tasks_max: int | None = None
    #: What the shared `heavy` budget counts. Two units, and the difference is
    #: the whole question of whether one agent session may run several heavy
    #: builds at once:
    #:
    #: * `build` (the default) — every heavy BUILD the agent runs is a workload
    #:   of its own, and each takes a slot of the shared pool. The session
    #:   itself takes none, so two builds the agent runs at the same time count
    #:   as two — and nothing may exempt them, so a session may not be launched
    #:   under a slot an ancestor holds.
    #: * `command` — the agent's COMMAND is one heavy workload: it holds a slot
    #:   of the shared pool for as long as it runs, and a `heavy` inside it is
    #:   the same workload, so it takes no second slot. This is the right unit
    #:   for `run -- ./gradlew build`: one build, one slot.
    #:
    #: THE DEFAULT IS `build`, AND THE DEFAULT IS THE RIGHT ONE: it is the unit
    #: that counts what the budget is ABOUT. Issue #14 asks that "concurrent
    #: developer and agent builds cannot exceed the configured cooperative slot
    #: budget", and under the unit `command` a session that runs four builds at
    #: once holds ONE slot — so those four builds run on top of the developer's
    #: while every participant believes it is counted. That is the budget
    #: exceeded from the inside, by the tool that was supposed to keep it.
    #:
    #: THE COST OF `build` IS THAT PARTICIPATION IS THE AGENT'S. The pool is a
    #: cooperative semaphore, so a build counts only when it is run THROUGH
    #: `heavy` — for the agent exactly as for the developer, who also has to say
    #: `heavy` (through `agent-account heavy -- CMD`) for a build to count. A
    #: host that would rather have the launcher hold one slot for the whole
    #: session — counting every build the session runs as ONE workload — declares
    #: `command`, and accepts that four builds in one session count as one.
    heavy_accounting: Literal["command", "build"] = "build"

    @field_validator("cpu_quota")
    @classmethod
    def _the_quota_is_a_share_of_one_cpu(cls, value: str | None) -> str | None:
        """`50%`, `200%` — a percentage of one cpu, and nothing else.

        AND NOT SMALLER THAN THE KERNEL CAN EXPRESS. MEASURED on this host
        (systemd 259): the kernel's smallest quota is 1ms, and systemd enforces
        it over its 100ms period, so 1% is the smallest share of one cpu that
        is applied as declared. Below that systemd lengthens the PERIOD
        instead of the quota — `CPUQuota=0.1%` reads `cpu.max` = "1000
        1000000", not "100 100000" — and the limit that is then enforced is
        not the one that was declared. A policy that asks for a quota the
        kernel cannot express is a refusal, not a limit that silently means
        something else.

        AND NO MORE PRECISE THAN SYSTEMD CAN PARSE. MEASURED on this host
        (systemd 259): systemd parses a percentage with at most TWO decimals —
        `CPUQuota=1.01%` is accepted and reads `cpu.max` = "1010 100000", but
        `CPUQuota=1.234%` is refused outright ("Failed to parse CPUQuota=
        value '1.234%': Invalid argument"). A policy that declared three
        decimals would pass here and then fail at the launch, so the
        precision systemd cannot parse is refused with the policy.
        """
        if value is None:
            return None
        if not re.fullmatch(r"\d+(\.\d{1,2})?%", value):
            raise ValueError(
                f"a CPU quota is a percentage of one cpu, like '50%' or '200%', with at most two "
                f"decimals — systemd parses no more — not {value!r}"
            )
        percent = float(value.removesuffix("%"))
        if percent <= 0:
            raise ValueError("a CPU quota of zero would stop the session dead")
        if percent < MINIMUM_CPU_QUOTA_PERCENT:
            raise ValueError(
                f"a CPU quota of {value} is smaller than the {MINIMUM_CPU_QUOTA_PERCENT:g}% the kernel "
                "can express: the smallest quota is 1ms, and systemd would lengthen its period instead "
                "of the quota, so the limit that is enforced would not be the one declared here"
            )
        return value

    @field_validator("memory_high", "memory_max")
    @classmethod
    def _the_memory_is_a_size(cls, value: str | None) -> str | None:
        """A size in systemd's syntax: bytes, or a number with K/M/G/T.

        UPPERCASE suffixes only, because systemd's are: MEASURED on this host
        (systemd 259), `MemoryMax=192.192T` parses, and `MemoryMax=192.192t`
        is "Failed to parse MemoryMax= value '192.192t': Invalid argument". A
        lowercase suffix used to pass this validator and was then normalised to
        the uppercase one — which CONCEALED the invalid input: the policy said
        yes, and the launch failed at systemd's parser instead. It is refused
        here, where the answer can still be a clear one.
        """
        if value is None:
            return None
        if not re.fullmatch(r"\d+(\.\d+)?[KMGT]?", value):
            raise ValueError(
                f"a memory limit is a size like '512M' or '1G', with an UPPERCASE suffix — systemd "
                f"takes no lowercase ones — not {value!r}"
            )
        return value

    @field_validator("tasks_max")
    @classmethod
    def _the_task_limit_is_positive(cls, value: int | None) -> int | None:
        if value is None:
            return None
        if value <= 0:
            raise ValueError("a task limit of zero would stop the session dead")
        return value

    @model_validator(mode="after")
    def _the_soft_limit_is_below_the_hard_one(self) -> HostLimits:
        """`memory_high` above `memory_max` is a contradiction, not a policy."""
        if self.memory_high is None or self.memory_max is None:
            return self
        if systemd_size_bytes(self.memory_high) > systemd_size_bytes(self.memory_max):
            raise ValueError(
                f"memory_high ({self.memory_high}) is above memory_max ({self.memory_max})"
            )
        return self

    def systemd_properties(self) -> tuple[tuple[str, str], ...]:
        """The systemd properties this declares, in a stable order.

        The names are systemd's, and the mapping is one-to-one: a cgroup
        control the kernel enforces has a systemd property that sets it. A
        property that is not here would be a limit nobody can check —
        `systemd.CONTROL_FILES` is that mapping, and it is the ONE place the
        pairing lives.

        `MemorySwapMax=0` comes WITH `MemoryMax`, not as a limit of its own:
        MEASURED on this host (systemd 259), a scope given `MemoryMax=100M`
        alone still reports `memory.swap.max` = `max`, so the session that
        exceeds its memory limit swaps instead of being stopped — the cap it
        declares is a cap it does not enforce. A `memory_max` with no ceiling
        on swap is the whole finding, so the two travel together.
        """
        pairs = [
            ("CPUQuota", self.cpu_quota),
            ("MemoryHigh", self.memory_high),
            ("MemoryMax", self.memory_max),
            # The swap cap travels WITH the memory cap, right after it, and is
            # never a limit of its own — see the docstring.
            *((NO_SWAP_PROPERTY,) if self.memory_max is not None else ()),
            ("TasksMax", None if self.tasks_max is None else str(self.tasks_max)),
        ]
        return tuple((name, value) for name, value in pairs if value is not None)


class HostPolicy(BaseModel):
    """The root-owned document. The sole authority for what a name means."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal[1]
    capabilities: dict[PolicyName, HostCapability] = {}
    resources: dict[PolicyName, HostResource] = {}
    #: The resource limits every agent session on this host runs under. There
    #: are no per-project limits: the limit belongs to the MACHINE, and the
    #: machine's policy is the root-owned one.
    limits: HostLimits | None = None


class ProjectManifest(BaseModel):
    """The project's own document: names, and nothing else.

    `extra="forbid"` is the security property, not a style choice. A manifest
    that carried `paths`, `user`, `devices`, `bwrap_args` or `limits` would be
    asking for authority the host policy never granted, and a schema that
    quietly ignored those keys would let a project believe it had them.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal[1]
    capabilities: tuple[PolicyName, ...] = ()
    resources: tuple[PolicyName, ...] = ()

    @model_validator(mode="after")
    def _no_name_is_declared_twice(self) -> ProjectManifest:
        for field in ("capabilities", "resources"):
            names = getattr(self, field)
            if len(set(names)) != len(names):
                repeated = sorted({name for name in names if names.count(name) > 1})
                raise ValueError(f"the same name is requested twice in {field}: {', '.join(repeated)}")
        return self


class Setting(NamedTuple):
    """One environment variable the host policy fixes for the agent.

    `name` is the variable's name, `value` what it is set to. Both come from
    the root-owned host policy, never from the project manifest.
    """

    name: str
    value: str


@dataclass(frozen=True)
class ExecutionPlan:
    """What the pair resolves to: a frozen, sorted, explicit description.

    Sorted, so two runs over the same documents produce the same plan, and a
    plan that reaches `apply` and `run` is the same plan they both saw.
    """

    capabilities: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    executables: tuple[str, ...] = ()
    devices: tuple[str, ...] = ()
    settings: tuple[Setting, ...] = ()
    read_only_paths: tuple[Path, ...] = ()
    read_write_paths: tuple[Path, ...] = ()
    git_common_dir: AccessMode | None = None

    def __post_init__(self) -> None:
        # A caller may hand in plain `(name, value)` pairs; the plan keeps the
        # named form, so every reader can say which half of the pair it means.
        object.__setattr__(
            self,
            "settings",
            tuple(
                setting if isinstance(setting, Setting) else Setting(*setting)
                for setting in self.settings
            ),
        )

    def as_dict(self) -> dict[str, object]:
        """The plan as plain data, for `agent-account plan` and for a test."""
        return {
            "capabilities": list(self.capabilities),
            "resources": list(self.resources),
            "executables": list(self.executables),
            "devices": list(self.devices),
            "settings": dict(self.settings),
            "read_only_paths": [str(path) for path in self.read_only_paths],
            "read_write_paths": [str(path) for path in self.read_write_paths],
            "git_common_dir": self.git_common_dir.value if self.git_common_dir else None,
        }

    def as_json(self) -> str:
        """The plan as JSON, with sorted keys so two runs print the same bytes."""
        return json.dumps(self.as_dict(), indent=2, sort_keys=True)


class _StrictLoader(yaml.SafeLoader):
    """`safe_load`, and a duplicate key is a refusal instead of a choice.

    PyYAML keeps the LAST value of a duplicated mapping key and says nothing.
    A policy that declares `git` twice — once narrow, once wide — would then be
    read as the wide one, and the document that is the trust anchor would have
    two meanings.
    """

    def construct_mapping(self, node, deep: bool = False) -> dict:  # type: ignore[override]
        seen: set[object] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, collections.abc.Hashable):
                # YAML allows a sequence as a key and Python does not. PyYAML
                # refuses it later, but by then every sequence key has already
                # become the same empty list here, and the refusal would say
                # "duplicate key" about two keys that are not duplicates.
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "found an unhashable key",
                    key_node.start_mark,
                )
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"duplicate key {key!r}",
                    key_node.start_mark,
                )
            seen.add(key)
        return super().construct_mapping(node, deep)


def _load(path: Path) -> object:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise AgentAccountError(f"cannot read {path}: {error}") from None
    try:
        # `_StrictLoader` IS a SafeLoader; the only thing added to it is the
        # duplicate-key refusal below.
        return yaml.load(text, Loader=_StrictLoader)
    except yaml.YAMLError as error:
        raise AgentAccountError(f"{path} is not valid YAML: {error}") from None
    except TypeError as error:
        # A malformed document is a refusal, never a traceback: PyYAML can
        # raise a plain TypeError out of a construction it does not expect.
        raise AgentAccountError(f"{path} is not valid YAML: {error}") from None


def _validate(model: type[BaseModel], data: object, path: Path):
    if not isinstance(data, dict):
        raise AgentAccountError(f"{path} must be a mapping")
    try:
        return model.model_validate(data)
    except ValidationError as error:
        raise AgentAccountError(f"{path}: {describe_validation_error(error)}") from error


def read_manifest(path: Path) -> ProjectManifest:
    """The project's manifest. Untrusted input, and read as such."""
    return _validate(ProjectManifest, _load(path), path)


def read_host_policy(path: Path) -> HostPolicy:
    """The root-owned policy. The only authority for what a name means."""
    return _validate(HostPolicy, _load(path), path)


def read_host_limits(path: Path, owner_uid: int = 0) -> HostLimits | None:
    """The limits the host policy declares, or None when it declares none.

    A host with no policy file has no limits: the tool then behaves exactly as
    it did before limits existed. A policy that IS there is checked for trust
    BEFORE anything in it is read, because a limit is a promise about what the
    host may consume — a policy an unprivileged user can rewrite is a promise
    the user can raise, and the launcher has to refuse that rather than obey
    it.

    The trust is demanded of the FILE, not of its contents: a policy that
    declares NO limits is refused just as a policy that declares them is,
    because "this file is not the operator's" is not the same thing as "the
    operator declared no ceiling". A file that is not a regular file — a
    symlink, a directory — is not an absent policy either; only a policy that
    is genuinely NOT THERE produces the no-limits default.

    And a policy this reader cannot INSPECT is not an absent policy: the
    question is asked with `lstat`, and every error but "it is not there" is
    a refusal. A policy nobody may read is a limit that cannot be applied,
    and an agent that runs without one is an agent that runs uncapped.
    """
    try:
        os.lstat(path)
    except FileNotFoundError:
        # NOT THERE: a host with no policy has no limits, and that is the
        # tool's behaviour from before limits existed.
        return None
    except OSError as error:
        # "I COULD NOT LOOK" is not "it is not there". `os.path.lexists`
        # answers False for every error but ENOENT, so an unreadable path —
        # a policy under a directory the developer may not traverse — used to
        # look like a host that declares no limits, and the agent ran
        # uncapped. A cap that cannot be read is a cap that cannot be
        # applied, and the agent is not launched without one.
        raise AgentAccountError(
            f"cannot inspect the host policy {path}: {error.strerror or error}. A policy that cannot "
            "be read is a policy that cannot be obeyed — fix its permissions, or move it aside."
        ) from None
    assert_trusted_host_policy(path, owner_uid)
    policy = read_host_policy(path)
    if policy.limits is None:
        return None
    return policy.limits


def _canonical(path: Path) -> Path:
    """The canonical form of a path, or a refusal.

    `Path.resolve()` cannot be trusted with what the manifest can provoke: a
    symlink loop raises `RuntimeError` on Python 3.12 and is silently left
    unresolved on 3.13+, and a path that cannot be read raises `OSError`.
    `os.path.realpath(strict=True)` refuses both on every supported version.
    The manifest is untrusted input, so a malformed path is a refusal like any
    other: exit code 2, never a traceback.
    """
    try:
        os.lstat(path)
    except FileNotFoundError:
        return Path(os.path.realpath(path))
    except OSError as error:
        # "I could not look" is not "it is not there": `os.path.lexists`
        # swallows every error but ENOENT, and a path this reader may not
        # inspect used to be resolved as if it did not exist.
        raise AgentAccountError(f"cannot inspect the path {path}: {error.strerror or error}") from None
    try:
        return Path(os.path.realpath(path, strict=True))
    except (OSError, RuntimeError) as error:
        raise AgentAccountError(f"cannot resolve the path {path}: {error}") from None


def _resolve_path(raw: str, project_root: Path) -> Path:
    """A path of a resource profile, resolved against the project.

    A relative path is relative to the PROJECT, never to the current directory
    and never to `$HOME`: the same manifest must mean the same thing whatever
    directory the tool runs in. `_path_text` has already refused `..`, and the
    RESOLVED path must still be inside the project: the project owns its own
    tree, so it can put a symlink where a directory is expected, and a symlink
    out of the tree would turn a read grant on `vendor/sdk` into a read grant
    on `/etc`.
    """
    if raw.startswith("/"):
        # The canonical form of an absolute path too: a symlink in the host
        # policy would otherwise hide an overlap with an authorized root, and
        # the ACL would follow it to a place nobody checked.
        return _canonical(Path(raw))
    resolved = _canonical(project_root / raw)
    if resolved != project_root and not resolved.is_relative_to(project_root):
        raise AgentAccountError(
            f"the path {raw!r} resolves to {resolved}, which is outside the project {project_root}"
        )
    return resolved


def _allowed(names: Iterable[str]) -> str:
    known = sorted(names)
    return f" (the host policy allows: {', '.join(known)})" if known else " (the host policy allows nothing)"


def _assert_stable_path(
    path: Path,
    owners: frozenset[int],
    project_root: Path | None = None,
    project_owners: frozenset[int] | None = None,
) -> None:
    """The grant has to land on the directory the plan named.

    The ACL layer applies a grant BY PATHNAME, and root writes it, so every
    directory of the path has to be one that only the host can change: an
    ancestor somebody else may rename is a way to point the grant at another
    directory between the resolution and the write. `setfacl --physical`
    protects the LAST component of the path only — measured, not assumed: an
    intermediate symlink is followed, and the ACL lands on its target.

    So every directory of the path must be owned by one of `owners` and must
    not be writable by group or other.

    A sticky directory is the one exception, whatever its mode: in it, only
    the owner of an entry may replace that entry. But the owner of the entry
    may replace it, so the entry BELOW a sticky directory must be one the host
    owns — otherwise the owner of that entry may rename it and the grant
    lands somewhere else. `/tmp` is such a directory, and a path through it is
    accepted only when the entry in it belongs to the host.

    Inside the project tree (`project_root`) the ownership rule is the
    operator's: the owner of the project tree counts as well
    (`project_owners`). Above the project tree the host rule applies — that
    part is not the operator's tree, and the owner of the project tree is not
    trusted there: the project owner may rename an entry of it, and the grant
    is written by root, so a rename between the resolution and the write
    would point the grant at a directory of the host the operator cannot read.

    A group-writable directory is refused everywhere, inside the project tree
    as well: the agent is in the group of the developer, so a directory the
    team shares is a directory the agent may write, and an entry it may
    rename is a path it may point elsewhere.
    """
    entry_uid: int | None = None
    entry_directory: Path | None = None
    for directory in (path, *path.parents):
        try:
            info = os.lstat(directory)
        except OSError as error:
            raise AgentAccountError(f"cannot stat the resource path {directory}: {error}") from None
        if stat.S_ISLNK(info.st_mode):
            raise AgentAccountError(f"the directory {directory} of the resource path {path} is a symlink")
        if not stat.S_ISDIR(info.st_mode):
            raise AgentAccountError(f"the directory {directory} of the resource path {path} is not a directory")
        shared = project_root is not None and directory.is_relative_to(project_root)
        allowed_owners = (project_owners or owners) if shared else owners
        if info.st_uid not in allowed_owners:
            allowed = " or ".join(f"uid {uid}" for uid in sorted(allowed_owners))
            raise AgentAccountError(
                f"the directory {directory} of the resource path {path} is owned by uid {info.st_uid}, "
                f"not by {allowed}; somebody else could point the grant at another directory"
            )
        writable_by_group = info.st_mode & stat.S_IWGRP
        writable_by_other = info.st_mode & stat.S_IWOTH
        sticky = info.st_mode & stat.S_ISVTX
        if sticky:
            if entry_uid is not None and entry_uid not in owners:
                raise AgentAccountError(
                    f"the entry {entry_directory} in the sticky directory {directory} is owned by uid {entry_uid}; "
                    "its owner may rename it, and the grant would land on another directory"
                )
        elif writable_by_other or writable_by_group:
            raise AgentAccountError(
                f"the directory {directory} of the resource path {path} is writable by group or other; "
                "somebody else could point the grant at another directory"
            )
        entry_uid = info.st_uid
        entry_directory = directory


def resolve(
    manifest: ProjectManifest,
    policy: HostPolicy,
    project_root: Path,
    authorized_roots: Sequence[Path] | None = None,
    trusted_uid: int = 0,
) -> ExecutionPlan:
    """The plan. Deterministic, and every refusal names what was allowed.

    `authorized_roots` is the set of worktree roots the caller has authorized.
    `None` means "not checked here" — the launcher does not grant anything, so
    it has no business asking; `apply` and `check` pass the roots they were
    given, and a project that asks for a writable tree it was not authorized
    gets a refusal instead of a grant that silently is not there.

    `trusted_uid` is the uid that owns the host policy: the host that says
    what a name means owns the paths it grants, so a resource path outside the
    project must be a path that uid (or root) can change and nobody else. A
    path inside the project is the operator's tree, so its owner counts as
    well — inside the tree only. Above the tree the host rule applies: the
    operator may rename an entry there, and the grant is written by root, so
    it would land on a directory of the host that the operator cannot read.
    """
    # The canonical project root: the comparison of paths is about the tree the
    # project really has, not about the spelling the caller used for it.
    root = _canonical(project_root)
    # The owner of the project tree: the operator's tree, and the operator is
    # trusted, so the directories of it count as the host's for the ownership
    # rule. The chain ABOVE the project tree is the host's, and the operator is
    # not trusted there — they may rename an entry of it, and the grant is
    # written by root.
    try:
        project_owner = os.lstat(root).st_uid
    except OSError as error:
        raise AgentAccountError(f"cannot stat the project tree {root}: {error}") from None
    executables: list[str] = []
    devices: list[str] = []
    settings: dict[str, str] = {}
    for name in manifest.capabilities:
        capability = policy.capabilities.get(name)
        if capability is None:
            raise AgentAccountError(
                f"the manifest asks for the capability '{name}', which the host policy does not define"
                + _allowed(policy.capabilities)
            )
        executables.extend(capability.executables)
        devices.extend(capability.devices)
        for key, value in capability.settings.items():
            if key in settings and settings[key] != value:
                # Two capabilities that say different things about one setting
                # have two meanings, and the order the manifest happens to list
                # them in is not a precedence rule anybody wrote down.
                raise AgentAccountError(
                    f"the capabilities disagree about the setting {key}: "
                    f"{settings[key]!r} and {value!r}"
                )
            settings[key] = value

    read_only: list[Path] = []
    read_write: list[Path] = []
    git_common_dir: AccessMode | None = None
    for name in manifest.resources:
        resource = policy.resources.get(name)
        if resource is None:
            raise AgentAccountError(
                f"the manifest asks for the resource '{name}', which the host policy does not define"
                + _allowed(policy.resources)
            )
        paths = [_resolve_path(entry.path, root) for entry in resource.paths]
        if resource.git_common_dir is not None and root not in paths:
            raise AgentAccountError(
                f"the resource '{name}' declares the Git common-dir boundary but does not cover the project tree; "
                "that boundary belongs to the tree itself"
            )
        for entry, resolved in zip(resource.paths, paths, strict=True):
            if not resolved.exists():
                # The plan promises a grant, and the ACL layer grants the
                # directories that are there: a path that is not there would be
                # listed in the plan as authorized and never granted, which is
                # a plan that lies about what the agent may read.
                raise AgentAccountError(
                    f"the resource '{name}' names {resolved}, which does not exist; "
                    "a resource path must be a directory that is there to be granted"
                )
            if not resolved.is_dir():
                # The ACL layer grants directories; a file would be listed in
                # the plan as authorized and never granted, which is a plan
                # that lies about what the agent may read.
                raise AgentAccountError(
                    f"the resource '{name}' names {resolved}, which is not a directory; "
                    "the ACL layer grants directories only"
                )
            if resolved.is_relative_to(root):
                # A path INSIDE the project: the operator owns that tree, so the
                # ownership rule is the operator's — but the chain is checked
                # all the same. The grant is written by root and applied by
                # pathname, so an ancestor somebody else may rename is a way to
                # point the grant at another directory, and the project tree
                # may sit under such an ancestor. Inside the tree a
                # group-writable directory is the operator's team at work;
                # above it the host rule applies, and there the owner of the
                # project tree is not trusted either — the operator may rename
                # an entry there and the grant would land on a directory of the
                # host. A world-writable one is never allowed — anybody may
                # replace an entry in it, and the agent is anybody.
                _assert_stable_path(
                    resolved,
                    frozenset({0, trusted_uid}),
                    project_root=root,
                    project_owners=frozenset({0, trusted_uid, project_owner}),
                )
            else:
                # A path of the host, and the host policy is the authority for
                # it: the grant is written by root and applied by pathname, so
                # the path must be one that only the host can change.
                _assert_stable_path(resolved, frozenset({0, trusted_uid}))
            if entry.mode is AccessMode.READ_ONLY:
                read_only.append(resolved)
                continue
            # A WRITE grant is the dangerous direction, so it is narrow: the
            # project tree and nothing else. A policy that named a writable host
            # path would be asking for a grant this tool has no mechanism for,
            # and saying so is better than granting half of it.
            if resolved != root:
                raise AgentAccountError(
                    f"the resource '{name}' asks for write access to {resolved}; "
                    "only the project tree may be written"
                )
            read_write.append(resolved)
        if resource.git_common_dir is not None:
            git_common_dir = resource.git_common_dir

    if read_write and authorized_roots is not None:
        allowed = {_canonical(authorized) for authorized in authorized_roots}
        if root not in allowed:
            raise AgentAccountError(
                f"the project tree {root} is not an authorized root; pass it to apply as a root"
            )
        # The agent may write inside an authorized root, so an ancestor of the
        # project tree that is one of them is a way to RENAME the project tree
        # and point the grant at another directory: the ACL is applied by
        # pathname and root writes it.
        for ancestor in root.parents:
            for granted_root in allowed:
                if ancestor == granted_root or ancestor.is_relative_to(granted_root):
                    raise AgentAccountError(
                        f"the ancestor {ancestor} of the project tree {root} is an authorized root; "
                        "the agent could rename the project tree and point the grant at another directory"
                    )

    if authorized_roots is not None:
        # A read grant and a write grant over the same tree are two answers to
        # one question, and the ACL would answer it silently: the named-user
        # entry (`user:agent:rX`) wins over the group entry
        # (`group:agent-dev:rwX`), so the agent would lose the write the
        # operator authorized. The plan may not narrow a grant either, so the
        # overlap is a refusal that names both sides.
        #
        # The refusal also closes a race. The ACL is applied BY PATHNAME, so a
        # directory the agent may write could be swapped for a symlink between
        # the resolution and the write. A read-only path inside the project is
        # granted only while the project is NOT an authorized root — which is
        # what this refusal says — and then nothing inside the project is
        # writable by the agent, so there is nobody who could swap it. The last
        # component cannot be swapped either: the ACL is applied physically, so
        # a symlink there is refused, not followed. The chain ABOVE the
        # project tree is a different matter and is checked separately: the
        # project tree may sit under a directory the agent may rename.
        granted = {_canonical(authorized) for authorized in authorized_roots}
        for path in read_only:
            for other in granted:
                if path == other or path.is_relative_to(other) or other.is_relative_to(path):
                    raise AgentAccountError(
                        f"the read-only path {path} overlaps the authorized root {other}; "
                        "a read grant would take the write grant away"
                    )

    return ExecutionPlan(
        capabilities=tuple(sorted(set(manifest.capabilities))),
        resources=tuple(sorted(set(manifest.resources))),
        executables=tuple(sorted(set(executables))),
        devices=tuple(sorted(set(devices))),
        settings=tuple(sorted(Setting(name, value) for name, value in settings.items())),
        read_only_paths=tuple(sorted(set(read_only))),
        read_write_paths=tuple(sorted(set(read_write))),
        git_common_dir=git_common_dir,
    )


def assert_trusted_host_policy(path: Path, owner_uid: int = 0) -> None:
    """The trust anchor must be a real file that only root can change.

    The policy says what a name means, so a policy that an unprivileged user can
    rewrite says whatever that user wants. The privileged half checks this
    before it writes a single grant: a policy that is a symlink, that is
    group- or world-writable, that belongs to somebody else, or that sits
    anywhere under a directory somebody else can write is refused instead of
    being obeyed.
    """
    try:
        info = os.lstat(path)
    except OSError as error:
        raise AgentAccountError(f"cannot stat the host policy {path}: {error}") from None
    if stat.S_ISLNK(info.st_mode):
        raise AgentAccountError(f"the host policy {path} is a symlink; the trust anchor must be a real file")
    if not stat.S_ISREG(info.st_mode):
        raise AgentAccountError(f"the host policy {path} is not a regular file")
    if info.st_uid != owner_uid:
        raise AgentAccountError(
            f"the host policy {path} is owned by uid {info.st_uid}, not by uid {owner_uid}"
        )
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise AgentAccountError(f"the host policy {path} is writable by group or other")
    # Every directory on the way to the trust anchor, not just the one next to
    # it: an ancestor somebody else may write lets that somebody RENAME the
    # directory and put another policy there. A sticky directory is the one
    # exception — in it, only the owner of an entry may replace that entry.
    for directory in (path.parent, *path.parent.parents):
        try:
            info = os.lstat(directory)
        except OSError as error:
            raise AgentAccountError(f"cannot stat {directory}: {error}") from None
        if stat.S_ISLNK(info.st_mode):
            raise AgentAccountError(f"the directory {directory} of the host policy is a symlink")
        if info.st_uid not in (0, owner_uid):
            raise AgentAccountError(
                f"the directory {directory} of the host policy is owned by uid {info.st_uid}, "
                f"not by uid 0 or uid {owner_uid}"
            )
        writable_by_group = info.st_mode & stat.S_IWGRP
        writable_by_other = info.st_mode & stat.S_IWOTH
        sticky = info.st_mode & stat.S_ISVTX
        # A sticky directory is the one exception: there, only the owner of an
        # entry may replace that entry, so a world-writable `/tmp` is still no
        # way to swap somebody else's file.
        if not sticky and (writable_by_group or writable_by_other):
            raise AgentAccountError(f"the directory {directory} of the host policy is writable by group or other")


def _policy_owner(path: Path) -> int:
    """The uid that owns the host policy: the host that says what a name means.

    It is also the host that owns the paths it grants: the grant is written by
    root and applied by pathname, so a resource path must be a path that this
    uid (or root) can change and nobody else. Root owns the policy in
    production, and then only root may change a granted path. A path inside
    the project is the operator's tree, so the owner of the project counts as
    well — but the chain above it does not belong to the project.
    """
    try:
        return path.stat().st_uid
    except OSError as error:
        raise AgentAccountError(f"cannot stat the host policy {path}: {error}") from None


def resolve_project(
    project_root: Path,
    host_policy_path: Path = DEFAULT_HOST_POLICY_PATH,
    authorized_roots: Sequence[Path] | None = None,
    require_trusted_policy: bool = False,
) -> ExecutionPlan:
    """The plan for a project directory, read from the two documents.

    A project with no manifest resolves to an empty plan: the tool then behaves
    exactly as it did before manifests existed. A host with no policy file
    allows nothing, so a manifest that asks for anything is refused — the
    policy is the authority, and its absence is not permission.

    `require_trusted_policy` is what the privileged half sets: there the
    policy is the trust anchor the grants are written from, so its ownership
    and permissions are checked before it is read. The unprivileged half only
    shapes the agent's own environment, so it does not demand it.
    """
    manifest_path = project_root / MANIFEST_NAME
    if manifest_path.is_file():
        manifest = read_manifest(manifest_path)
    elif manifest_path.exists() or manifest_path.is_symlink():
        # Something that is not a file sits where the manifest belongs: a
        # directory, a FIFO, a dangling symlink. That is not a project without
        # a manifest — it is a project whose manifest cannot be read, and an
        # empty plan would say "nothing was asked for" instead of the truth.
        raise AgentAccountError(
            f"the manifest {manifest_path} is not a regular file; a manifest that cannot be read is a refusal"
        )
    else:
        manifest = ProjectManifest(version=1)
    if host_policy_path.is_file():
        # The trust anchor is checked BEFORE it is read: a policy that fails the
        # check must never reach the parser, let alone the grants.
        if require_trusted_policy:
            assert_trusted_host_policy(host_policy_path)
        policy = read_host_policy(host_policy_path)
        trusted_uid = _policy_owner(host_policy_path)
    else:
        policy = HostPolicy(version=1)
        trusted_uid = 0
    return resolve(manifest, policy, project_root, authorized_roots, trusted_uid)
