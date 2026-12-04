"""The executable a command will run: the policy, not the syscall.

`openat2` asks the kernel; this module says what the answer MEANS. A name
is a path, a name is a DESCRIPTOR (it crosses a magic link), or the kernel
could not tell — and "not known" is not "known not to be", so the third
answer refuses the launch as well.

THE CHECK IS MADE AGAINST THE HOST'S VIEW. The command runs inside a
mount namespace, and the namespace is NOT the host: it has a private
`/tmp`, a fresh `/proc`, an empty home where the developer's home was,
and the approved trees bound at their own paths. A name that resolves on
the host may therefore resolve to a DIFFERENT file inside — and this check
cannot see that, because the namespace does not exist yet when it runs.
What it does promise is narrower and true: the HOST's resolution of the
name crosses no magic link.

AND THE CHECK IS PRELIMINARY, not a security boundary. It says what the
NAME resolves to AT THE MOMENT it is asked: the kernel opens the name
with `O_PATH`, the adapter reads the answer, and the descriptor is closed
again. Nothing keeps it, so the file that RUNS is resolved a second time —
by `execvp`, inside the namespace, after sudo and the admission step — and
a name in a directory the agent may write can be swapped in between. So
the promise is about the NAME and about the moment of the check, and it is
NOT a promise that the inode the check saw is the inode that runs: keeping
that promise would mean carrying the descriptor through sudo, the admission
step and the namespace, and this tool does not do that.

What the check is FOR is narrower, and is the thing this tool exists to
prevent: it refuses a DESCRIPTOR as the input executable. It is a check of
the INPUT, made against the host's filesystem — where the name is visible
at all — and not a promise about the file that will run.
"""

from __future__ import annotations

import errno
import os
from pathlib import Path
from typing import NamedTuple

from .openat2 import answer, directory

#: The paths that name a DESCRIPTOR rather than a file.
#:
#: EVERY alias the kernel offers, not the two that are obvious: the THREAD's
#: own descriptor table (`/proc/thread-self/fd/`) is a different table from
#: the process's, `/dev/fd/` is the compatibility link, and the three
#: standard streams are descriptors under another name.
DESCRIPTOR_PREFIXES = (
    "/proc/self/fd/",
    "/proc/thread-self/fd/",
    "/dev/fd/",
)

#: The standard streams: descriptors under another name.
DESCRIPTOR_NAMES = ("/dev/stdin", "/dev/stdout", "/dev/stderr")

#: The three verdicts the executable check can end in.
#:
#: `SAFE` — the kernel resolved the name, or there is no such name: it is a
#: path, and the launch goes on. `DESCRIPTOR` — the name crossed a magic
#: link: it names a descriptor, and the launch is refused.
#: `UNVERIFIABLE` — the kernel could not ANSWER: "not known" is not "known
#: not to be", and the launch is refused as well, because a launch that
#: cannot say what it runs cannot keep the promise it makes.
SAFE = "safe"
DESCRIPTOR = "descriptor"
UNVERIFIABLE = "unverifiable"


class Answer(NamedTuple):
    """The verdict, the errno behind it, and the NAME it is about."""

    verdict: str
    errno: int
    name: str


def _is_another_process_descriptor(path: str) -> bool:
    """Whether the path names a descriptor of ANOTHER process.

    `/proc/<pid>/fd/<n>` is the same magic link as `/proc/self/fd/<n>`, for
    somebody else — and it is refused for the same reason.
    """
    parts = path.split("/")
    return len(parts) == 5 and parts[1] == "proc" and parts[3] == "fd" and parts[2].isdigit()


def _names_a_descriptor(path: str) -> bool:
    """Whether the TEXT of a path names a descriptor — as it was written.

    The text is not normalized: a lexical normalization cannot follow the
    kernel's own order (a symlink first, the `..` after it), so it would
    answer about a path the kernel never resolves. The kernel does that
    part (see `verdict`); these are the names the kernel's magic links are
    named by, and they are refused as they are written.
    """
    if any(path.startswith(prefix) for prefix in DESCRIPTOR_PREFIXES):
        return True
    if path in DESCRIPTOR_NAMES:
        return True
    return _is_another_process_descriptor(path)


def verdict(name: str, base: Path) -> tuple[str, int]:
    """What the KERNEL says about ONE name, resolved against `base`.

    THE KERNEL IS THE RESOLVER. A name is a descriptor when the kernel
    cannot resolve it without traversing a magic link, and `openat2` with
    `RESOLVE_NO_MAGICLINKS` asks exactly that. The kernel resolves a path
    the way the kernel does — a symlink FIRST, and the `..` after it — and
    a LEXICAL normalization does not: with `link -> /proc/self/fd` the name
    `link/../fd/66` resolves to `/proc/self/fd/66`, while the text says
    `fd/66` — and the text is not what the kernel resolves.

    THE BASE IS THE DIRECTORY THE COMMAND WILL START IN. The check and the
    execution have to resolve the name the SAME way, or the check answers
    about a path the command never takes: a developer who launches from
    `/tmp` while the worktree holds `alias -> /proc/self` would have
    `./alias/fd/1` resolved against `/tmp` (ENOENT — "safe") while the
    command, starting in the worktree, walks the magic link.

    THREE VERDICTS, BECAUSE "NOT A DESCRIPTOR" IS NOT ONE ANSWER. The
    kernel answers `0` for a name it resolved — a path. It answers
    `ENOENT` and `ENOTDIR` for a name that is not there — also not a
    descriptor. It answers `ELOOP` for a name it cannot resolve without
    traversing a magic link — a descriptor. And it answers anything ELSE
    (`EPERM`, `EACCES`, `ENOSYS`, `EINVAL`, ...) when it could not
    TELL — and "not known" is not "known not to be": a permission is the
    DEVELOPER's, while the command runs as the agent, whose credentials
    differ, and a seccomp filter may be refusing `openat2` itself. So
    every other answer is UNVERIFIABLE, and the launch is refused.

    `ELOOP` IS NOT ALWAYS A MAGIC LINK: it is also what a symlink loop
    answers. So the kernel is asked again, without
    `RESOLVE_NO_MAGICLINKS`: a name that resolves then crossed a magic
    link (and names the descriptor it crossed), while a name that loops
    AGAIN is a loop — a path the kernel could not resolve safely, which is
    not the same thing and is not called a descriptor here.

    Returns the verdict, and the errno the kernel answered (0 when the name
    was refused by its TEXT alone, and the kernel was not asked).
    """
    if _names_a_descriptor(name):
        return DESCRIPTOR, 0
    dirfd, failure = directory(base)
    if dirfd < 0:
        # The base could not be opened, so the question could not be asked.
        return UNVERIFIABLE, failure
    try:
        code = answer(name, dirfd)
        if code in (0, errno.ENOENT, errno.ENOTDIR):
            return SAFE, code
        if code == errno.ELOOP:
            again = answer(name, dirfd, 0)
            if again == errno.ELOOP:
                return UNVERIFIABLE, code
            return DESCRIPTOR, code
        return UNVERIFIABLE, code
    finally:
        os.close(dirfd)


def candidates(program: str, path_value: str) -> list[str]:
    """The names `execvp` would try for PROGRAM, in PATH order.

    A name WITH a slash is a path and is used as it is. A BARE name is
    looked up in the PATH, and `execvp` tries every element in order: an
    empty element is the CURRENT directory, and a relative element is
    relative to the directory the command starts in.
    """
    if "/" in program:
        return [program]
    elements = path_value.split(":") if path_value else os.defpath.split(":")
    return [f"{element}/{program}" if element else program for element in elements]


def check(program: str, path_value: str, base: Path) -> Answer:
    """The verdict about the PROGRAM the command will run.

    A BARE name is not a path at all: the kernel is asked about every
    candidate the PATH holds, in PATH order, and a candidate that is a
    descriptor — or that the kernel could not answer about — refuses the
    launch. A candidate that is not there is skipped, exactly as `execvp`
    skips it, and a candidate that is refused is NOT: an unverifiable
    candidate is not a safe one, and a name the PATH may still reach is a
    name the launch cannot vouch for.

    So the name ITSELF is never asked about: `ENOENT` for a bare name says
    nothing, because the name is not what will be executed — the CANDIDATE
    is.
    """
    first_safe: Answer | None = None
    for name in candidates(program, path_value):
        code, error = verdict(name, base)
        if code != SAFE:
            return Answer(code, error, name)
        if first_safe is None:
            first_safe = Answer(SAFE, error, name)
    if first_safe is not None:
        return first_safe
    # Nothing on the PATH carries the name: the command will not start, and
    # that is the command's business, not a refusal of the launcher's.
    return Answer(SAFE, errno.ENOENT, program)
