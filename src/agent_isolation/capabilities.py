"""The launcher's advertised capabilities.

This is the versioned surface a host uses to decide which protocol it may
rely on. It is data, not prose: a client must not parse help text to learn
whether a handshake exists.

The version is monotonic. A new capability adds a field; it does not change
the meaning of an existing one. A client that does not understand a version
or a field keeps its fail-closed behavior.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from . import __version__

#: Schema version of the capabilities document.
CAPABILITIES_VERSION = 1


@dataclass(frozen=True)
class Capabilities:
    """What this launcher can do, as a host can read it."""

    version: int = CAPABILITIES_VERSION
    launcher_version: str = __version__
    invocation_registry: bool = True
    session_id_before_command: bool = True

    def as_dict(self) -> dict[str, object]:
        return {
            "version": self.version,
            "launcher_version": self.launcher_version,
            "capabilities": {
                # The launcher records invocation_id -> session_id durably before
                # it hands the command over, and `agent-account invocation <id>`
                # reads it back. A restarted host can recover the scope id.
                "invocation_registry": self.invocation_registry,
                # The session id is published by the admission step from inside
                # the scope, before the agent's command starts.
                "session_id_before_command": self.session_id_before_command,
            },
        }


def current() -> Capabilities:
    return Capabilities()


def as_json() -> str:
    return json.dumps(current().as_dict(), ensure_ascii=False, sort_keys=True)
