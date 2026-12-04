"""`openat2`: the kernel's own path resolution, and nothing else.

The adapter makes ONE syscall and reports what the kernel answered: 0 when
the name resolved, the errno when it did not. What an errno MEANS is
policy, and policy lives in `executable`.

`openat2` is Linux 5.6. An older kernel answers `ENOSYS` — and a kernel
that cannot answer is a kernel that cannot be checked.
"""

from __future__ import annotations

import ctypes
import errno
import os
from pathlib import Path

#: The syscall number, on every Linux ABI Python runs on.
SYS_OPENAT2 = 437

#: The kernel's "the directory I am in" — the same rule `chdir` and `exec`
#: follow: a relative name is resolved against it, an absolute one ignores it.
AT_FDCWD = -100

#: `O_PATH`: open the name without asking to read it. A path only has to be
#: OPENED, not read, to answer the question.
O_PATH = 0o10000000
O_CLOEXEC = 0o2000000

#: The question the adapter asks: can this name be resolved WITHOUT
#: traversing a magic link?
RESOLVE_NO_MAGICLINKS = 0x02


class _OpenHow(ctypes.Structure):
    """The kernel's `struct open_how`: what to open, and how to resolve it."""

    _fields_ = (
        ("flags", ctypes.c_uint64),
        ("mode", ctypes.c_uint64),
        ("resolve", ctypes.c_uint64),
    )


#: The C library, for the one syscall Python does not wrap.
_LIBC = ctypes.CDLL(None, use_errno=True)
_LIBC.syscall.restype = ctypes.c_long
_LIBC.syscall.argtypes = (
    ctypes.c_long,
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.POINTER(_OpenHow),
    ctypes.c_size_t,
)


def answer(path: str, dirfd: int = AT_FDCWD, resolve: int = RESOLVE_NO_MAGICLINKS) -> int:
    """What the kernel says about the path: 0 when it resolved it, else errno.

    `dirfd` is the directory a RELATIVE name is resolved against, and the
    kernel ignores it for an absolute one.

    `resolve` is the kernel's own `open_how` flags: `RESOLVE_NO_MAGICLINKS`
    is the question ("can this be resolved without traversing a magic
    link?"), and zero asks for the plain resolution.

    The name is handed to the kernel AS BYTES: a Linux filename need not be
    valid UTF-8, and Python carries such a name with surrogate escapes, so
    `os.fsencode` is what turns it back into the bytes the kernel wants
    (`str.encode` raises `UnicodeEncodeError` on it).
    """
    how = _OpenHow(O_PATH | O_CLOEXEC, 0, resolve)
    ctypes.set_errno(0)
    fd = _LIBC.syscall(SYS_OPENAT2, dirfd, os.fsencode(path), ctypes.byref(how), ctypes.sizeof(how))
    if fd >= 0:
        os.close(fd)
        return 0
    return ctypes.get_errno()


def directory(path: Path) -> tuple[int, int]:
    """A directory descriptor for `path`, or (-1, the errno that stopped it).

    `O_PATH` and not `O_RDONLY`: the directory only has to be OPENED, not
    read, and a directory the developer may walk but not read still has to
    answer the question. `O_PATH` leaves the LAST component unresolved —
    and the base is a resolved path, so there is no symlink left there.
    """
    try:
        return os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC), 0
    except OSError as failure:
        return -1, failure.errno or errno.ENOENT
