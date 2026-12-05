"""`renameat2`: publish a name WITHOUT replacing what is there.

The adapter makes ONE call and reports what the kernel answered: 0 when the
name was published, the errno when it was not. What an errno MEANS is policy,
and policy lives in `heavy`.

`RENAME_NOREPLACE` is the whole point of this adapter: the kernel REFUSES to
replace an existing name, so a path somebody else took in the meantime stays
theirs. `os.rename` cannot do that - it replaces, and the object that was
there is gone - and a directory that is replaced is a directory whose
identity the journal never recorded.

The call is the C LIBRARY's `renameat2`, and not the raw syscall: the number
of the syscall is per ABI (and a wrong number is a DIFFERENT syscall), while
the C library knows the number of the architecture it runs on. A C library
without the symbol cannot publish safely, and says so with `ENOSYS`.

`RENAME_NOREPLACE` is Linux 3.15. An older kernel answers `EINVAL` - and a
kernel that cannot publish without replacing cannot publish at all.
"""

from __future__ import annotations

import ctypes
import errno
import os
from pathlib import Path

#: The kernel's "the directory I am in": the same rule `chdir` and `exec`
#: follow.
AT_FDCWD = -100

#: The flag that makes the publish a publish and not a replacement.
RENAME_NOREPLACE = 1

#: The C library, for the one call Python does not wrap.
_LIBC = ctypes.CDLL(None, use_errno=True)

try:
    _RENAMEAT2 = _LIBC.renameat2
except AttributeError:
    # A C library without the symbol cannot publish without replacing.
    _RENAMEAT2 = None
else:
    _RENAMEAT2.restype = ctypes.c_int
    _RENAMEAT2.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    )


def answer(source: Path, target: Path) -> int:
    """Publish `source` as `target` without replacing it: 0, or the errno.

    The names are handed to the kernel AS BYTES: a Linux filename need not
    be valid UTF-8, and Python carries such a name with surrogate escapes.

    `EEXIST` is the answer that matters: the target is there, and it is
    somebody else's - the publish did not happen and must not happen.
    """
    if _RENAMEAT2 is None:
        return errno.ENOSYS
    ctypes.set_errno(0)
    result = _RENAMEAT2(
        AT_FDCWD,
        os.fsencode(source),
        AT_FDCWD,
        os.fsencode(target),
        RENAME_NOREPLACE,
    )
    if result == 0:
        return 0
    return ctypes.get_errno()
