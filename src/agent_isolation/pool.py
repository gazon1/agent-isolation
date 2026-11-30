"""`heavy`: the developer's own turn in the pool the agent also counts against.

`heavy` is a COOPERATIVE counting semaphore: a command holds an exclusive
`flock` on a slot file while it runs, and the kernel gives the slot back when
the holder dies. The agent's side of the shared pool is in `launcher.py` (it
rides along with the transition to the agent); this is the same pool seen from
the other identity — the DEVELOPER takes a slot before a heavy build, so the
two take turns on one machine instead of doubling the load.

The pool's layout, its budget and the reasoning behind every mode are in
`heavy.py`. This module is the workflow: it resolves the pool, it refuses the
cases in which the command would NOT count, and it hands the command to
`heavy`.

WHAT THIS REFUSES, AND WHY EACH ONE IS A REFUSAL

The verb exists so that a command COUNTS against the shared budget. Every
refusal below is a case in which it would not, and a command that silently
does not count is worse than a command that never started: the whole point of
a shared pool is that the two identities can trust the number.

  - No pool on this host. There is nothing to share, and the developer's own
    private pool would be a pool the agent cannot see.
  - The developer's SESSION does not carry the collaboration group. The pool's
    slot files are group-owned by it, so a session without the membership
    cannot open one — and the membership a session has is not the membership
    NSS records: a group added after the last login is not in the running
    session until the next one (measured on this host: the developer was in
    `agent-dev` in NSS and not in the session).
  - `CI` is set to a non-empty value. MEASURED on `heavy` v0.1.2: it takes NO
    slot then, which is right for an unattended build that must not block and
    wrong here. An EMPTY `CI=` still takes a slot, so an empty value is not
    refused — refusing a command that WOULD have counted would be as wrong as
    running one that would not.
  - `HEAVY_HELD` names the shared pool and nothing of ours really holds a slot
    of it. MEASURED on `heavy` v0.1.2: it takes no second slot then, which is
    how a nested command never deadlocks. The marker is a claim in the
    environment, so it is only believed when the kernel says one of our
    ancestors holds the `flock` on a slot of that pool.
  - No `heavy` on the PATH. There is nothing to hand the command to.

WHAT IT DOES NOT DO

It does not add a scheduler, and it does not make the pool a resource
boundary: a participant that is killed while its child keeps working gives the
slot back while the work still runs. The enforceable caps are cgroups' job,
and they live in the root-owned host policy.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Mapping, Sequence
from pathlib import Path

from .accounts import SystemAccounts
from .config import Config
from .errors import SELF_NAME, AgentAccountError
from .heavy import existing_slots, pool_dir, shared_environment


def _parent_pid(pid: int) -> int:
    """The parent of `pid`, read from the kernel.

    `/proc/<pid>/stat` puts the command name in brackets, and that name may
    contain spaces and parentheses of its own, so the fields that count start
    after the LAST bracket.
    """
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return 1
    fields = stat.rsplit(")", 1)[-1].split()
    if len(fields) < 2:
        return 1
    try:
        return int(fields[1])
    except ValueError:
        return 1


def _ancestor_pids() -> set[int]:
    """The pids this process descends from, itself included."""
    pids: set[int] = set()
    pid = os.getpid()
    for _ in range(64):
        if pid <= 1 or pid in pids:
            break
        pids.add(pid)
        pid = _parent_pid(pid)
    return pids


def _flock_holders() -> list[tuple[int, int]]:
    """Every exclusive `flock` the kernel knows about: (pid, inode).

    `/proc/locks` is the kernel's own answer to "who holds this file", so it is
    the proof a claim in the environment cannot give.

    The inode is the one the kernel has for the file itself (`st_ino`), which
    is what makes it comparable with `stat`. The device in that line is the
    SUPERBLOCK's, not the file's — `st_dev` of a file on tmpfs or overlayfs
    is a different number entirely — so it is not compared here.
    """
    holders: list[tuple[int, int]] = []
    try:
        lines = Path("/proc/locks").read_text(encoding="utf-8").splitlines()
    except OSError:
        return holders
    for line in lines:
        # "137: FLOCK  ADVISORY  WRITE 2286544 00:24:148986341 0 EOF"
        fields = line.split()
        if len(fields) < 6 or fields[1] != "FLOCK":
            continue
        try:
            pid = int(fields[4])
            inode = int(fields[5].split(":")[-1])
        except ValueError:
            continue
        holders.append((pid, inode))
    return holders


def _holds_open(pid: int, path: Path) -> bool:
    """Does `pid` hold an open descriptor on `path`?

    The inode alone is not enough to identify a file — inode numbers repeat
    across filesystems — so the holder of a lock is only believed when it
    also holds the file open, and the kernel's own path for that descriptor
    is the path of the slot.
    """
    try:
        entries = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return False
    for entry in entries:
        try:
            target = os.readlink(f"/proc/{pid}/fd/{entry}")
        except OSError:
            continue
        if target == str(path):
            return True
    return False



class Pool:
    """The shared pool, from the developer's side.

    The collaborators are the ones this workflow uses: the configuration (which
    pool, which group), the accounts (the group's gid), the caller's
    environment (the PATH `heavy` is looked up in) and the exec seam a test
    replaces.
    """

    def __init__(
        self,
        cfg: Config,
        accounts: SystemAccounts,
        environ: Mapping[str, str],
        execvp=os.execvp,
    ):
        self.cfg = cfg
        self.accounts = accounts
        self.environ = environ
        self.execvp = execvp

    def _binary(self) -> str:
        """The `heavy` this command runs under.

        The developer's own PATH, because this is the developer's own tool: the
        agent's PATH is built by the launcher, from the toolchain the operator
        named, and that is a different question.
        """
        found = shutil.which("heavy", path=self.environ.get("PATH") or os.defpath)
        if not found:
            raise AgentAccountError(
                "`heavy` is not on this PATH — install it (github:mokevnin/heavy) and try again"
            )
        return found

    def _seat(self) -> None:
        """The session must carry the collaboration group.

        The pool's slot files are owned by root and by that group, and are
        group-writable: both identities open them and take the `flock`. A
        session that does not carry the group cannot open one, and the group
        that NSS records is not the group the running session has — membership
        applies at the NEXT login.
        """
        group = self.cfg.agent_group
        entry = self.accounts.group(group)
        if entry is None:
            raise AgentAccountError(
                f"there is no {group} group on this host — run '{SELF_NAME} apply' to create it"
            )
        # The primary group counts too: the kernel weighs it against the file's
        # group even when it is not in the supplementary list.
        carried = set(os.getgroups()) | {os.getgid()}
        if entry.gid not in carried:
            raise AgentAccountError(
                f"this session does not carry {group} — the shared pool's slot files belong to that "
                "group. Log out and in again so the session picks the membership up (or run the "
                f"command under `sg {group}`)."
            )

    def _counted(self) -> None:
        """The command must actually take a slot.

        MEASURED on `heavy` v0.1.2: it takes NO slot when `CI` is present in
        the environment and NOT EMPTY. `CI=1`, `CI=true`, `CI=0` and `CI=false`
        all make it run the command unaccounted; an EMPTY `CI=` still takes a
        slot. So the rule here is "present and non-empty" — refusing a command
        that WOULD have counted would be as wrong as running one that would
        not, and the measurement is what decides which of the two it is.
        """
        if self.environ.get("CI", ""):
            raise AgentAccountError(
                "CI is set in this environment, and `heavy` runs a command WITHOUT taking a slot "
                "when CI is set to a non-empty value — so this would not count against the shared "
                "pool. Unset CI for this command, or run `heavy` yourself with --no-skip-ci."
            )

    def _reserved(self) -> bool:
        """Does one of our ancestors really hold a slot of this pool?

        `heavy` names the pool it holds in `HEAVY_HELD`, and a command that
        sees its OWN pool named there runs at once WITHOUT taking a second
        slot: that is how a nested command never deadlocks.

        So `HEAVY_HELD` is a CLAIM, not a proof — it is an environment
        variable, and a developer can set it by hand. The proof is in the
        kernel: the holder of a slot holds an exclusive `flock` on the slot
        file, and `/proc/locks` names that holder. When the holder is one of
        OUR ancestors, the reservation is real and the command is covered by
        it; when it is not, the marker is a bare claim and the command would
        run unaccounted.
        """
        ancestors = _ancestor_pids()
        if not ancestors:
            return False
        locks = set(_flock_holders())
        if not locks:
            return False
        for number in existing_slots(self.cfg):
            slot = pool_dir(self.cfg) / f"slot-{number}"
            try:
                inode = os.lstat(slot).st_ino
            except OSError:
                continue
            for pid in ancestors:
                if (pid, inode) not in locks:
                    continue
                if _holds_open(pid, slot):
                    return True
        return False

    def _not_skipped(self, shared: Mapping[str, str]) -> None:
        """The command must not be one `heavy` will run WITHOUT a slot.

        MEASURED on `heavy` v0.1.2: it takes no slot when `HEAVY_HELD` names
        the pool it is about to use. That is how nesting never deadlocks — and
        it is also how a developer who exports `HEAVY_HELD` by hand gets a
        command that runs unaccounted, silently, against a pool the agent also
        counts against.

        So the marker is checked, and it is only believed when the kernel says
        one of our ancestors really holds a slot of that pool.
        """
        if self.environ.get("HEAVY_HELD") != shared["HEAVY_POOL"]:
            return
        if self._reserved():
            return
        raise AgentAccountError(
            f"HEAVY_HELD names the shared pool ({shared['HEAVY_POOL']}) but no ancestor of this "
            "process holds a slot of it — `heavy` would run the command WITHOUT taking one, so it "
            "would not count against the shared pool. Unset HEAVY_HELD, or run the command inside "
            "the `heavy` run that holds the slot."
        )

    def command(self, argv: Sequence[str]) -> list[str]:
        """The command that runs the developer's command under `heavy`.

        The pool is named by FLAGS rather than by environment variables: the
        developer keeps their own environment, and a flag cannot be lost in
        it. (`heavy` reads both, and a flag wins over the environment.)
        """
        if not argv:
            raise AgentAccountError(f"heavy needs a command: {SELF_NAME} heavy -- <cmd> [args...]")
        shared = shared_environment(self.cfg)
        if shared is None:
            raise AgentAccountError(
                f"this host has no shared heavy pool ({pool_dir(self.cfg)}) — "
                f"run '{SELF_NAME} apply' to create one"
            )
        binary = self._binary()
        self._seat()
        self._counted()
        self._not_skipped(shared)
        return [
            binary,
            "--dir", shared["HEAVY_DIR"],
            "--pool", shared["HEAVY_POOL"],
            "--slots", shared["HEAVY_SLOTS"],
            "--",
            *argv,
        ]

    def run(self, argv: Sequence[str]) -> None:
        """Hand the command to `heavy`, and let it be the one that runs it.

        `exec`, not a subprocess: `heavy` holds the slot while the command
        runs, and it is `heavy` that must be the process the command's exit
        code comes from.
        """
        command = self.command(argv)
        try:
            self.execvp(command[0], command)
        except OSError as error:
            # Same convention as the launcher's hand-over: `execvp` only returns
            # by RAISING, so an OSError here is the whole surface of "the
            # command never started" — 127 not on PATH, 126 not executable,
            # EPERM, ENOEXEC.
            raise AgentAccountError(
                f"cannot start heavy ({error.strerror or error}): {' '.join(command)}"
            ) from None
