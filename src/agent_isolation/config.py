"""What a verb runs with: the configuration and the validated path/name types.

Validation happens ONCE, at the boundary where the values enter, so nothing below
this module has to ask whether a root is absolute or a name is a system name.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    StringConstraints,
    model_validator,
)

from .errors import AgentAccountError

#: The one command the sudoers rule names: the developer may re-execute it AS the
#: agent. `run` builds the same transition, so the two cannot drift.
SUDO_COMMAND = "/usr/bin/env"
DEFAULT_STATE_DIR = Path("/var/lib/agent-account")
DEFAULT_SUDOERS_PATH = Path("/etc/sudoers.d/50-agent-account")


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


def _relative(rel: str) -> str:
    if rel.startswith("/") or ".." in Path(rel).parts:
        raise ValueError(f"must be relative to the developer's home and stay inside it: {rel}")
    return rel


def require_storable(path: str) -> None:
    """A path that cannot be recorded exactly is refused up front."""
    try:
        _require_utf8(path)
    except ValueError as error:
        raise AgentAccountError(str(error)) from None


SystemName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")]
AbsolutePath = Annotated[Path, AfterValidator(_absolute_utf8)]
RelativePath = Annotated[str, AfterValidator(_relative)]


class Config(BaseModel):
    """Everything a verb needs to know, validated ONCE, where it enters."""

    model_config = ConfigDict(frozen=True)

    agent_user: SystemName = "agent"
    agent_group: SystemName = "agent-dev"
    # Nothing host-specific is assumed. A consumer that has a vendored SDK or
    # toolchain names it (`--sdk-dir Android/Sdk --toolchain .local/share/mise`);
    # an unset one is skipped, not guessed.
    sdk_dir_rel: RelativePath | None = None
    toolchain_rels: tuple[RelativePath, ...] = ()
    state_dir: AbsolutePath = DEFAULT_STATE_DIR
    sudoers_path: AbsolutePath = DEFAULT_SUDOERS_PATH
    dev_name: SystemName
    dev_home: AbsolutePath
    roots: tuple[AbsolutePath, ...] = ()
    dry_run: bool = False
    allow_in_home: bool = False
    ansible_playbook: AbsolutePath = Path("/usr/bin/ansible-playbook")
    ansible_collections_path: str = ""

    @model_validator(mode="after")
    def _the_agent_is_somebody_else(self) -> Config:
        if self.dev_name == "root":
            raise ValueError("name the developer: --dev <user>")
        if self.agent_user == "root":
            raise ValueError("the agent cannot be root")
        if self.agent_user == self.dev_name:
            raise ValueError(f"the agent cannot be the developer ({self.dev_name}) — it is the same identity")
        return self

    @property
    def sudoers_rule(self) -> str:
        return f"{self.dev_name} ALL=({self.agent_user}) NOPASSWD: {SUDO_COMMAND}"

    @property
    def sdk_dir(self) -> Path | None:
        return self.dev_home / self.sdk_dir_rel if self.sdk_dir_rel else None

    @property
    def toolchain_dirs(self) -> tuple[Path, ...]:
        return tuple(self.dev_home / rel for rel in self.toolchain_rels)

    @property
    def read_dirs(self) -> tuple[Path, ...]:
        """Everything the agent reads but never writes: the SDK and the toolchain.

        One list, so apply, snapshot and check cannot disagree about the set.
        """
        configured = (self.sdk_dir,) if self.sdk_dir else ()
        return (*configured, *self.toolchain_dirs)

    @property
    def toolchain_parents(self) -> tuple[Path, ...]:
        """The intermediate directories between `$HOME` and a toolchain path.

        A grant on the leaf is not enough when an ancestor is 0700: measured on this
        host, `.local` is 0700 with no ACL, so `agent` could not traverse into
        `.local/bin` however richly that directory itself was granted —
        `test -x /home/max/.local` answered 1 and the toolchain was unreachable while
        `check`'s ACL half said PASS. The kernel half is what caught it, which is the
        whole reason `check` asks the kernel as well.

        `$HOME` itself is excluded: it is granted `--x` deliberately and is nobody's
        parent here.
        """
        parents: list[Path] = []
        for directory in self.toolchain_dirs:
            for parent in directory.parents:
                if parent == self.dev_home or len(parent.parts) <= len(self.dev_home.parts):
                    break
                if parent not in parents:
                    parents.append(parent)
        return tuple(parents)


def is_within(path: str, base: str) -> bool:
    base = base.rstrip("/")
    return path == base or path.startswith(base + "/")
