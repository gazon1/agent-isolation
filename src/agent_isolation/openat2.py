"""`openat2`: the kernel's own path resolution, and nothing else.

The adapter makes ONE syscall and reports what the kernel answered: 0 when
the name resolved, the errno when it did not. What an errno MEANS is
policy, and policy lives in `executable`.

`openat2` is Linux 5.6. An older kernel answers `ENOSYS` — and a kernel
that cannot answer is a kernel that cannot be checked.

THE SYSCALL NUMBER IS PER ABI, and not a constant. 437 is the ASM-GENERIC
number, and the architectures that take their table from there use it; the
ones with a table of their own do not — MIPS counts from `__NR_Linux` (4000
for o32, 5000 for n64, 6000 for n32) and Alpha has a table of its own. So
the number is LOOKED UP for the architecture the tool runs on, and an
architecture whose number this adapter does not know is REFUSED: a wrong
number is not a failed syscall, it is another syscall entirely.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import sysconfig
from pathlib import Path

#: The number `openat2` has, per Linux ABI.
#:
#: 437 is the ASM-GENERIC number (`include/uapi/asm-generic/unistd.h`), and
#: the architectures that take their syscall table from there use it — as
#: does x86, which has a table of its own that agrees with it.
#:
#: The rest do not, and a number that is wrong is not an error: it is a
#: DIFFERENT SYSCALL, with another ABI's arguments. So an architecture that
#: is not in this table is refused, not guessed at.
SYSCALL_NUMBERS = {
    "x86_64": 437,
    "i386": 437,
    "i486": 437,
    "i586": 437,
    "i686": 437,
    "aarch64": 437,
    "arm": 437,
    "riscv32": 437,
    "riscv64": 437,
    "loongarch64": 437,
    "m68k": 437,
    "xtensa": 437,
    # Alpha has a table of its own, and `openat2` is the 547th entry in it.
    "alpha": 547,
    # MIPS n64 counts from 5000 (see the 32-bit table below).
    "mips64": 5437,
}

#: The 32-bit MIPS tables count from `__NR_Linux`, so the number depends on
#: the ABI and not on the machine name: `uname` says "mips" for o32 and for
#: n32 alike, and the two tables count from different places.
MIPS_NUMBERS = {
    "o32": 4000 + 437,
    "n32": 6000 + 437,
}


class UnsupportedArchitecture(Exception):
    """The number of `openat2` on this ABI is not one this adapter knows.

    A wrong number is not a failed syscall — it is another syscall, with
    another ABI's arguments. So an ABI this adapter has no number for is
    REFUSED, and the refusal says which architecture it was.
    """

    def __init__(self, machine: str) -> None:
        super().__init__(
            f"the openat2 syscall number on the {machine} ABI is not one this tool knows"
        )
        self.machine = machine


def _running_abi() -> str:
    """The ABI flag this interpreter was built for, or "" when it has none.

    Only MIPS needs it: the 32-bit MIPS tables differ, and the machine name
    does not say which one the running code was built for.
    """
    return sysconfig.get_config_var("ABIFLAGS") or ""


def syscall_number(machine: str | None = None, abi: str | None = None) -> int:
    """The number `openat2` has on this ABI — or refuse.

    `machine` is the architecture name (`uname -m`) and `abi` the MIPS ABI
    flag. Both default to what this process runs on, and both are arguments
    so that the choice can be ASKED about rather than assumed.
    """
    name = platform.machine() if machine is None else machine
    flavour = _running_abi() if abi is None else abi
    if name == "mips":
        try:
            return MIPS_NUMBERS[flavour]
        except KeyError:
            raise UnsupportedArchitecture(name) from None
    try:
        return SYSCALL_NUMBERS[name]
    except KeyError:
        raise UnsupportedArchitecture(name) from None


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

    The descriptor is CLOSED again before the answer is returned: the check is
    about the name, and nothing keeps the object it named (see
    `executable`).
    """
    how = _OpenHow(O_PATH | O_CLOEXEC, 0, resolve)
    ctypes.set_errno(0)
    fd = _LIBC.syscall(
        syscall_number(), dirfd, os.fsencode(path), ctypes.byref(how), ctypes.sizeof(how)
    )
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
