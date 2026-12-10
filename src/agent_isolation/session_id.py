"""Session id: the name of one launched session.

Kept in a small leaf module so both systemd (lifecycle) and invocations
(durable mapping) can validate the same format without importing each other.
"""

from __future__ import annotations

#: The length of a session id, in hexadecimal characters: what `uuid4().hex` is.
SESSION_ID_LENGTH = 32


def is_session_id(value: str) -> bool:
    """Whether this string is a session id: 32 lowercase hexadecimal characters."""
    return len(value) == SESSION_ID_LENGTH and all(character in "0123456789abcdef" for character in value)
