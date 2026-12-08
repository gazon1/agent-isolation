"""The shared `heavy` pool: one directory both identities may lock in, and one
budget both of them count against.

`heavy` is a COOPERATIVE counting semaphore: it takes a slot by holding an
exclusive `flock` on a file, and the kernel gives the slot back when the
holder dies. It is not a resource boundary, and nothing here pretends it is:

* a participant that is killed while its child keeps running gives the slot
  back while the work still runs — the wrapper's death is not the work's
  death;
* `heavy` takes NO slot when `CI` is present in the environment and NOT EMPTY
  (MEASURED on v0.1.2: `CI=1`, `CI=true`, `CI=0` and `CI=false` all skip the
  slot; an empty `CI=` still takes one), and it takes no second slot when
  `HEAVY_HELD` NAMES the pool it is about to use — that is how a nested
  command never deadlocks. `HEAVY_HELD` is therefore a claim, not a proof,
  and the pool's own tooling checks the kernel before believing it;
* `--on-timeout run` runs the command without a slot.

So the pool is a way for the developer and the agent to take turns on a busy
machine. It is not a way to cap the machine: the enforceable limits are
cgroups' job, and they are declared in the root-owned host policy.

THE LAYOUT, and why every mode is what it is:

    <state_dir>/heavy/                     root:agent-dev  2750   the BASE
    <state_dir>/heavy/default/             root:agent-dev  2750   the POOL
    <state_dir>/heavy/default/slot-0       root:agent-dev  0660
    <state_dir>/heavy/default/slots        root:agent-dev  0644   the BUDGET

`heavy` puts the pool at `$HEAVY_DIR/$HEAVY_POOL`, so the base directory is
`HEAVY_DIR` and the pool is the `default` subdirectory of it.

There is no separate holder file. MEASURED on `heavy` v0.1.2: it opens the
slot file itself read/write, takes an exclusive `flock` on it, and writes
the holder record — the pid, the timestamp and the command — INTO that same
file, which it truncates when it releases the slot. A slot file therefore
has to be writable by the participant, and the record lives in the lock.

Neither directory is writable by the group, and that is the whole design:

* the base directory is not group-writable, so neither identity can put a
  pool of its own beside the shared one. `HEAVY_POOL=something-else` cannot
  even be created, and heavy fails instead of counting against a pool nobody
  else can see;
* the pool directory is not group-writable either, so the slot files cannot be
  added or removed by a participant. The number of slot files IS the budget:
  `heavy` opens `slot-0 … slot-N-1` and CREATES any that are missing, so a
  participant that asks for MORE slots than the pool has is refused by the
  filesystem with `EACCES` instead of getting extra slots, and one that asks
  for fewer simply uses fewer;
* the slot files are group read/write, so both identities can open them,
  take the `flock`, and write their holder record into them. Their owner is
  root, so neither identity can replace one: a replaced slot file is a
  second inode, and two inodes are two locks, which is precisely how a pool
  oversubscribes;
* the budget file is root-owned and read-only for everybody else, so neither
  identity can raise the other's ceiling. Both sides read it, so the two
  identities cannot disagree about how many slots the pool has.
"""

from __future__ import annotations

import errno
import fcntl
import os
import secrets
import shutil
import stat
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import IO, NoReturn

from . import claims, renameat2
from .config import Config
from .durability import make_a_durable_directory, sync_the_directory
from .errors import AgentAccountError, eprint

# THE INTERRUPT POLICY OF THIS MODULE, IN ONE PLACE.
#
# `InterruptedError` IS an `OSError`, and `KeyboardInterrupt` is not one at
# all -- so every `except OSError` in this module would read the operator's
# Ctrl-C as an ordinary failure: a refusal, a look that could not be
# answered, or a close that failed. There are THREE SCOPES, and one rule
# each:
#
# * an OBSERVATION -- a look that answers a question -- that was interrupted
#   is NOT an answer: the interrupt goes on its way at once, and the question
#   is not answered with a guess;
# * a CLEANUP that has to finish -- a close, a mode that goes back, a
#   release -- KEEPS the interrupt and raises it when the cleanup is done: an
#   interrupt is not a reason to leave a descriptor open or a pool locked;
# * a FAILURE that is already on its way KEEPS ITS PLACE, and the interrupt
#   that lands in its cleanup is NOT a note of it: it is raised as the
#   failure's cause, so that it stays an exception and does not become a
#   piece of text.
#
# The three scopes are the same rule seen from three places: an interrupt is
# never swallowed, and never read as an answer or as a failure.


def _the_kernel_is_asked_again[T](
    look: Callable[[], T], remember: Callable[[BaseException], None]
) -> tuple[T | None, BaseException | None]:
    """Ask the kernel ONCE more about a look that a signal interrupted.

    A LOOK HAS NO SIDE EFFECT, so it is safe to ask again -- and it is asked
    ONCE, and not for ever: an operator's interrupt has to go on its way,
    and a look that keeps being interrupted is an answer that could not be
    given. The interrupt is KEPT (it goes on its way when the cleanup is
    done), and the answer is taken from the kernel if the kernel gives it.

    It returns the answer and the error that stopped the ask: the answer is
    `None` when there is none, and the error is the `InterruptedError` of the
    second look, or the ordinary error of a look that failed.
    """
    try:
        return look(), None
    except InterruptedError as interrupt:
        remember(interrupt)
        return None, interrupt
    except OSError as error:
        return None, error


#: The pool's name. `heavy` keeps one directory per pool under `HEAVY_DIR`, so
#: the pool directory is `<base>/default`.
DEFAULT_POOL = "default"

#: How many slots the shared pool has. A slot is a concurrent heavy build, so
#: this is the machine-wide number of heavy builds the developer and the agent
#: may run BETWEEN them — not one number each.
DEFAULT_SLOTS = 4

#: The base directory and the pool directory: root-owned, group-traversable,
#: and NOT group-writable. Setgid, so a file created here belongs to the
#: collaboration group whatever the creator's primary group is.
BASE_MODE = 0o2750
POOL_MODE = 0o2750

#: A slot file: group read/write, so both identities can open it read/write,
#: take the `flock` and write their holder record into it, and root-owned, so
#: neither can replace it.
SLOT_MODE = 0o660

#: The budget file: readable by everybody, writable by root only.
BUDGET_NAME = "slots"

#: The name every slot file carries: `slot-0`, `slot-1`, ... The pool is
#: the directory that holds these files and the budget that counts them.
SLOT_PREFIX = "slot-"
BUDGET_MODE = 0o644

#: THE THREE ANSWERS to "does one of OUR ancestors really hold a slot of the
#: shared pool?".
#:
#: `HELD` is a PROOF: the kernel names one of our ancestors as the holder of an
#: exclusive `flock` on one of the pool's slot files, and that ancestor holds
#: the file open. `ABSENT` is a proof too: the kernel was asked, and it named
#: nobody of ours. `UNKNOWN` is NEITHER: the kernel could not be asked, the
#: ancestor chain could not be walked, or the holder could not be confirmed.
#:
#: "I could not ask" is not "no" — and a caller that treats it as one launches
#: into a budget it cannot vouch for, and calls a pool free that may be busy.
RESERVATION_HELD = "held"
RESERVATION_ABSENT = "absent"
RESERVATION_UNKNOWN = "unknown"


def base_dir(cfg: Config) -> Path:
    """`HEAVY_DIR`: the directory that holds every pool."""
    return cfg.state_dir / "heavy"


def pool_dir(cfg: Config) -> Path:
    """The shared pool itself: `<base>/default`."""
    return base_dir(cfg) / DEFAULT_POOL


def budget_path(cfg: Config) -> Path:
    """The file that carries the slot budget both identities count against."""
    return pool_dir(cfg) / BUDGET_NAME


def slot_names(slots: int) -> list[str]:
    """The files a pool of `slots` slots consists of.

    MEASURED on `heavy` v0.1.2: the pool holds exactly one file per slot,
    `slot-0`, `slot-1`, … — there is no second file next to it. `heavy` opens
    the slot file itself read/write, flocks it, and writes the holder record
    into that same file.

    All of them have to exist before a participant may open the pool:
    `heavy` creates the ones that are missing, and the pool directory is not
    writable by anybody but root.
    """
    return [f"{SLOT_PREFIX}{slot}" for slot in range(slots)]


def slot_number_of(name: str) -> int | None:
    """The slot number a name stands for, or None when it is not a slot.

    THE POOL'S OWN RULE, in ONE place: a slot file is named `slot-` and a
    number. `slot-backup` is not a slot -- it is an ordinary file that
    happens to share the prefix -- and a directory that holds only such a
    file is not the pool.

    THE NUMBER IS AN ASCII ONE, AND IT IS THE NUMBER AS IT IS WRITTEN.
    `str.isdigit()` says yes to digits of other alphabets -- `slot-²`
    passes it -- and `int()` does not take them, so the answer would be an
    exception instead of an answer. And the pool never had a name with a
    leading zero: it writes `slot-0`, `slot-1`, ... -- so `slot-00` is not
    a name of its slots either. A name that is not one of the pool's own is
    answered with None, and never with an error.
    """
    if not name.startswith(SLOT_PREFIX):
        return None
    number = name[len(SLOT_PREFIX) :]
    if not number or not number.isascii() or not number.isdigit():
        return None
    if number != str(int(number)):
        return None
    return int(number)


#: WHERE A RECORDED SLOT IS: it is there, it is gone, it is out of reach,
#: or the pool that held it cannot be proved.
#:
#: The answers are about the FILE, not about the path: a path that does not
#: resolve says nothing about a file that may be there under another name.
SLOT_THERE = "there"
SLOT_GONE = "gone"
SLOT_UNREACHABLE = "unreachable"
#: The file is not there, and the POOL THAT HELD IT CANNOT BE PROVED. An
#: older journal wrote the record without the identity of the pool, and
#: there is nothing to compare: the directory that is found now may be the
#: pool, and it may be a directory that took the pool's place. So the file
#: is not proved gone -- the record is kept, and the operator is told.
SLOT_UNKNOWN = "unknown"


def where_the_slot_is(path: Path, pool_identity: tuple[int, int] | None = None) -> str:
    """Where the recorded slot is: it is there, it is gone, or out of reach.

    ONE ANSWER, IN ONE PLACE, FOR EVERYBODY WHO ASKS. The apply asks it
    before it takes a record of a slot back, and the rollback asks it before
    it does anything with the file the record names. Two answers would be two
    policies -- and the one that is too sure is the one that throws a
    recovery record away. The rule belongs to the POOL, because the pool's
    own files are what says which directory is the pool.

    "THE PATH DOES NOT RESOLVE" IS NOT "THE FILE IS GONE". The directory
    that held the slot may have been renamed, and the file may well be there
    under another name -- so the file is gone only when the way to it is open
    all the way: every part of the path before the last one is a directory
    that is really there, and then the only thing missing is the file itself.

    A path that cannot be REACHED keeps the record: there is no proof that
    the file is gone, only a proof that the path does not lead to it now.

    AND THE FILE IS GONE ONLY WHEN THE DIRECTORY THAT HELD IT IS STILL THE
    POOL. The pool is the directory the slot was closed in, and a directory
    that TOOK THE PLACE of the pool is not the pool: a slot file that is
    missing under it says nothing about the file the record named -- the file
    may be there, under another name, in the directory the pool was moved to.

    THE POOL IS PROVED BY ITS IDENTITY, WHEN THE RECORD NAMES IT. The record
    of a slot carries the identity of the directory it was closed in, and the
    directory that is found now carries its own: they are the same directory
    when the two identities agree, and they are not when they do not. A
    directory that took the pool's place has an identity of its own, and the
    record is kept.

    AND A RECORD THAT NAMES NO POOL CANNOT BE PROVED AT ALL. An older journal
    wrote the retired slots without the identity of the pool, and there is
    nothing to compare: the directory that is found now may be the pool, and
    it may be a directory that took the pool's place. What such a directory
    HOLDS says nothing about it -- a directory that took the pool's place may
    hold files with the pool's own names -- so the file the record named is
    not proved gone, and the record is kept. A record that the tool cannot settle
    is settled by hand; a record that is thrown away is not.
    """
    try:
        os.lstat(path)
    except InterruptedError:
        # AN INTERRUPTED LOOK IS NOT AN ANSWER, AND NOT A REFUSAL EITHER.
        # `InterruptedError` is an `OSError`, so without this branch the
        # operator's Ctrl-C would be read as an ordinary failure of the
        # look -- and the question would be answered with an ordinary
        # answer ("the slot is there"), which is a guess about a file
        # nobody proved. The look has no side effect, so the kernel COULD
        # be asked once more -- but there is no cleanup here that must not
        # be skipped, and the interrupt is the operator's: it goes on its
        # way, and the record is kept, which is the safe side.
        raise
    except (FileNotFoundError, NotADirectoryError):
        if not _the_way_there_is_open(path):
            return SLOT_UNREACHABLE
        if pool_identity is None:
            # A RECORD THAT NAMES NO POOL CANNOT BE PROVED. An older journal
            # wrote the record without the identity of the pool, and there
            # is nothing to compare: the directory that is found now may be
            # the pool, and it may be a directory that TOOK THE POOL'S PLACE
            # -- and a directory that took the pool's place may hold files
            # with the pool's own names. So what the directory holds says
            # nothing about the file the record named: the file may be
            # there, under another name, in the directory the pool was moved
            # to. The file is NOT proved gone, and the record is kept.
            return SLOT_UNKNOWN
        if not the_directory_is_the_pool(path.parent, pool_identity):
            return SLOT_UNREACHABLE
        return SLOT_GONE
    except OSError:
        # The question was not answered -- the path is there, or we were not
        # allowed to look. Either way the record is kept.
        return SLOT_THERE
    return SLOT_THERE


def _the_way_there_is_open(path: Path) -> bool:
    """Whether every part of the path before the last one is a directory.

    The parts before the last one are followed by the kernel, so a link among
    them is followed too: a link that points to a directory is a directory,
    and a link that points nowhere is not one at all -- and neither is a part
    that is not there. So the question is asked of every part, and the file
    the record named is gone only when the way to it is open all the way.
    """
    parts = path.parts
    for index in range(1, len(parts)):
        ancestor = Path(*parts[:index])
        try:
            info = os.stat(ancestor)
        except InterruptedError:
            # AN INTERRUPTED LOOK IS NOT AN ANSWER. The way to the file is
            # not known to be open, and a way that is not known to be open
            # is not a way that is closed: the file may be there all the
            # same. So the interrupt goes on its way, and the record is
            # kept -- an interrupt is never a proof that the file is gone.
            raise
        except OSError:
            # The part could not be looked at, or it is not there: the way to
            # the file is not open, and the file may be behind it all the same.
            return False
        if not stat.S_ISDIR(info.st_mode):
            return False
    return True


def the_directory_is_the_pool(directory: Path, pool_identity: tuple[int, int]) -> bool:
    """Whether the directory that held the slot is still the pool.

    THE PROOF IS AN IDENTITY, AND NOTHING ELSE. The record names the identity
    of the pool, and the directory that is found now is compared with it: the
    same directory carries the same identity, and a directory that took the
    pool's place carries one of its own. So the answer is a fact about the
    directory, and not a guess about what the directory happens to hold -- an
    unrelated directory that holds a file with a slot's name is not the pool
    either.

    A record that names no pool at all cannot be proved this way: an older
    journal did not record the identity of the pool, and what such a
    directory HOLDS says nothing about it -- a directory that took the
    pool's place may hold files with the pool's own names. So the caller
    keeps the record of such a slot, and the operator settles it by hand.
    """
    try:
        current = identity_of(os.stat(directory))
    except InterruptedError:
        # AN INTERRUPTED LOOK IS NOT AN ANSWER. The directory could not be
        # told apart from the pool, and the interrupt is the operator's: it
        # goes on its way, and the record is kept. A look that failed would
        # have said "this is not the pool" -- which is an ordinary answer
        # about a pool nobody proved.
        raise
    except OSError:
        # The directory could not be looked at: it is not known to be
        # the pool, and the record is kept.
        return False
    return current == pool_identity


def read_budget(cfg: Config) -> int | None:
    """The slot budget, or None when there is none to read.

    A budget that is missing, unreadable or not a positive number is None
    rather than a default: a default would be a number nobody agreed on, and
    two identities that disagree about the size of the pool are worse than two
    identities that know they do not have one.
    """
    try:
        text = budget_path(cfg).read_text(encoding="utf-8").strip()
    except InterruptedError:
        # AN INTERRUPT IS NOT AN ANSWER. The budget could not be read because
        # the operator's signal landed, and "the budget is not there" is not
        # what that says. The interrupt goes on its way.
        raise
    except (OSError, UnicodeDecodeError):
        return None
    try:
        slots = int(text)
    except ValueError:
        return None
    return slots if slots > 0 else None


def budget_entry(cfg: Config) -> os.stat_result | None:
    """The budget's own ENTRY, or None when it is genuinely not there.

    The question is asked about the entry, with `lstat`, never about the
    target: `Path.exists()` follows links, and a link to nothing is a link
    that exists — so a DANGLING link at the budget's path used to read as "no
    budget", and the operator's broken declaration was answered with four
    slots of somebody else's choosing.

    A link is not a budget either, for the same reason a link is not a slot:
    the number has to live in the file itself, where both identities read it.
    """
    try:
        entry = os.lstat(budget_path(cfg))
    except FileNotFoundError:
        return None
    except InterruptedError:
        # The look was interrupted: it is not an answer, and it is not a
        # refusal either. The interrupt goes on its way.
        raise
    except OSError as error:
        raise AgentAccountError(
            f"cannot inspect the slot budget {budget_path(cfg)}: {error.strerror or error}. A budget "
            "this reader cannot inspect is a budget the two identities would disagree about."
        ) from None
    if not stat.S_ISREG(entry.st_mode):
        raise AgentAccountError(
            f"the slot budget {budget_path(cfg)} is not a plain file — a link, a directory or a device "
            "is not a budget, and the number has to live in the file both identities read. Remove it "
            "and re-run apply, or put the slot count back into a plain file."
        )
    return entry


def pool_entry_at(path: Path) -> os.stat_result | None:
    """The pool directory's own ENTRY at PATH, or None when there is none.

    The question is asked about the ENTRY, with `lstat`: `Path.is_dir()`
    follows links AND answers False for every error it meets — so a pool
    replaced by a regular file, a dangling link, or a directory this reader
    may not look at all looked exactly like a host with no shared pool. The
    launcher then fell back to the agent's private pool and the agent's build
    ran with no slot, next to a developer's build that held one: the two ran
    concurrently against a budget neither of them was counting.

    So the three answers are told apart:

    * the entry is NOT THERE — there is no shared pool, and the caller falls
      back to a private one and says so;
    * the entry IS there and is not a real directory — a REFUSAL, because a
      pool's path that is a file or a link is a broken pool, and a broken pool
      must not read as an absent one;
    * the entry CANNOT BE INSPECTED — also a REFUSAL: "I could not look" is
      not "it is not there".

    The PATH is an argument and not the configuration, because the agent's
    side of this question is asked from inside the transition, where the
    configuration is not there: the path arrives as an argument, and the
    answer is the same answer.
    """
    try:
        entry = os.lstat(path)
    except FileNotFoundError:
        return None
    except InterruptedError:
        # The look was interrupted: it is not an answer, and it is not a
        # refusal either. The interrupt goes on its way.
        raise
    except OSError as error:
        raise AgentAccountError(
            f"cannot inspect the shared heavy pool {path}: {error.strerror or error}. A pool "
            "this reader cannot inspect is not an absent pool, and an agent that counts against a "
            "private pool while the developer counts against the shared one runs unaccounted."
        ) from None
    if not stat.S_ISDIR(entry.st_mode):
        raise AgentAccountError(
            f"the shared heavy pool {path} is not a real directory — a file, a link or a "
            "device there is a broken pool, and a broken pool must not read as an absent one. Remove "
            "it and re-run apply, or restore the directory."
        )
    return entry


def pool_entry(cfg: Config) -> os.stat_result | None:
    """The shared pool's own ENTRY, or None when there is genuinely no pool.

    The question, asked at the pool's own path — see `pool_entry_at` for why
    it is asked about the ENTRY and what the three answers are.
    """
    return pool_entry_at(pool_dir(cfg))


def shared_environment(cfg: Config) -> dict[str, str] | None:
    """The `heavy` environment both identities use, or None when there is no
    shared pool to use.

    None means "this host has no shared pool": the caller then falls back to a
    private one and says so. It never means "a pool with an unknown size" —
    that is a broken pool, and this refuses it: a budget nobody can read is a
    budget the two identities would disagree about, and two identities that
    disagree about the size of the pool oversubscribe it.
    """
    if pool_entry(cfg) is None:
        return None
    if budget_entry(cfg) is None:
        raise AgentAccountError(
            f"{budget_path(cfg)} does not carry a usable slot budget — the shared pool is broken. "
            "Remove the pool and re-run apply, or put the slot count back into the file."
        )
    slots = read_budget(cfg)
    if slots is None:
        raise AgentAccountError(
            f"{budget_path(cfg)} does not carry a usable slot budget — the shared pool is broken. "
            "Remove the pool and re-run apply, or put the slot count back into the file."
        )
    return {
        "HEAVY_DIR": str(base_dir(cfg)),
        "HEAVY_POOL": DEFAULT_POOL,
        "HEAVY_SLOTS": str(slots),
    }


def effective_slots(cfg: Config) -> int:
    """The budget this host HAS, or the default when it has none.

    An operator who edits the root-owned budget file keeps their number: `apply`
    declares what is there, not what it would have chosen.

    A file that is NOT THERE is the default: the pool simply has not been given
    a budget yet, and `apply` is what gives it one.

    A file that IS there and does not carry a usable number is a REFUSAL, not
    a default. The two identities would disagree about the size of the pool —
    the run-time side already refuses such a pool rather than counting against
    an unknown budget — and silently REPLACING an operator's file with a number
    nobody agreed on is worse than a command that never started. The way out is
    the one `check` names: put the slot count back into the file, or remove it
    and re-run `apply`.

    The question is asked about the ENTRY, with `lstat`: only a file that is
    genuinely NOT THERE is the default. A DANGLING LINK at the budget's path
    used to look absent — `Path.exists()` follows links, and a link to
    nothing is a link that exists — and the operator's broken declaration was
    answered with four slots of somebody else's choosing. A link is not a
    budget either, for the same reason a link is not a slot: the number has to
    live in the file itself, where both identities read it.
    """
    if budget_entry(cfg) is None:
        return DEFAULT_SLOTS
    slots = read_budget(cfg)
    if slots is None:
        raise AgentAccountError(
            f"{budget_path(cfg)} does not carry a usable slot budget — `apply` will not replace it "
            "with a number of its own, because the developer and the agent would then count against "
            "a budget neither of them chose. Put the slot count back into the file, or remove it and "
            "re-run apply."
        )
    return slots


def declared_dirs(cfg: Config) -> list[dict[str, str]]:
    """The two directories, as the playbook declares them."""
    return [
        {
            "path": str(base_dir(cfg)),
            "mode": f"{BASE_MODE:04o}",
            "owner": "root",
            "group": cfg.agent_group,
        },
        {
            "path": str(pool_dir(cfg)),
            "mode": f"{POOL_MODE:04o}",
            "owner": "root",
            "group": cfg.agent_group,
        },
    ]


def declared_slot_files(cfg: Config, slots: int = DEFAULT_SLOTS) -> list[dict[str, str]]:
    """The slot files, as the playbook declares them.

    They are EMPTY and root-owned, and that is measured rather than assumed:
    `heavy` opens the slot file read/write, flocks it, and writes the holder
    record into it — so it must be writable by the participant, and it must be
    root-owned, because a participant must not be able to REPLACE the file. A
    replaced slot file is a second inode, and two inodes are two locks, which
    is exactly how a pool oversubscribes.
    """
    return [
        {
            "path": str(pool_dir(cfg) / name),
            "mode": f"{SLOT_MODE:04o}",
            "owner": "root",
            "group": cfg.agent_group,
        }
        for name in slot_names(slots)
    ]


def declared_budget(cfg: Config, slots: int = DEFAULT_SLOTS) -> dict[str, str]:
    """The budget file, as the playbook declares it.

    Readable by everybody, writable by root only: both identities READ it, so
    neither can raise the other's ceiling, and neither can disagree about how
    many slots the pool has.
    """
    return {
        "path": str(budget_path(cfg)),
        "content": str(slots),
        "mode": f"{BUDGET_MODE:04o}",
        "owner": "root",
        "group": cfg.agent_group,
    }


#: Where the agent's slot files live when this host has NO shared pool. It is the
#: agent's own private directory, under its own home: a pool nobody else can
#: reach, which is the honest fallback for a host that has not been provisioned
#: for sharing. It is NOT the same thing as the shared pool, and the launcher
#: says so when it falls back to it.
PRIVATE_SUBDIR = ".cache/heavy-slots"


def private_dir(agent_home: Path) -> Path:
    """The agent's private pool directory, for a host with no shared pool."""
    return agent_home / PRIVATE_SUBDIR


def slot_entries(cfg: Config) -> list[Path]:
    """Every entry in the pool whose NAME says it is a slot.

    The name is only a name: `slot-3` is a slot file when it is a PLAIN file,
    and something else entirely when it is a link, a directory or a device.
    Which one it is, is asked of the entry itself and not of its name.
    """
    entries: list[Path] = []
    for entry in pool_dir(cfg).glob("slot-*"):
        if slot_number_of(entry.name) is not None:
            entries.append(entry)
    return entries


def _is_a_plain_file(path: Path) -> bool:
    """Is this entry a regular file, asked of the entry ITSELF?

    `lstat`, not `stat`: a symlink is not a regular file, and that is the
    whole answer here. `stat` follows the link and would call the TARGET a
    plain file — which is the one thing a pool entry must not be, because
    every operation on it (`chmod`, `open`) follows the link too.
    """
    try:
        info = os.lstat(path)
    except InterruptedError:
        # AN INTERRUPTED LOOK IS NOT AN ANSWER. "This is not a regular
        # file" would be a refusal about a file nobody looked at, and the
        # operator's Ctrl-C would be turned into one. So the interrupt goes
        # on its way, and the file is not judged at all.
        raise
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode)


class NotAPlainFile(AgentAccountError):
    """The file that answered the open is not a plain file.

    A separate kind of failure, because the callers say different things
    about it: a retirement refuses to close a slot it cannot change, and a
    rollback keeps the record of a slot it may not touch.
    """


class CouldNotBeLookedAt(AgentAccountError):
    """The file that answered the open could not be looked at.

    "I could not look" is not "there is nothing there" — the two callers
    say so differently, and neither of them may treat it as a file that is
    not there.
    """


def open_a_plain_file(path: Path) -> tuple[int, os.stat_result]:
    """Open a plain file the way this tool opens every file it touches.

    NO SYMLINK IS FOLLOWED (`O_NOFOLLOW`) and NO PIPE IS WAITED FOR
    (`O_NONBLOCK`). A slot file that became a link has to be refused, and
    `chmod` and `open` follow links — as root. A slot file that became a
    FIFO has to be refused too, and an open of a FIFO BLOCKS for as long
    as nobody writes to it: a tool that hangs where it has to refuse never
    says anything at all.

    The file that answers the open is looked at THROUGH the descriptor, so
    the check and the change are the same file: there is no path left to
    re-resolve, and no window between the check and the change.

    It raises `FileNotFoundError` when there is nothing there,
    `NotAPlainFile` when the file that answered is not a regular file,
    `CouldNotBeLookedAt` when the file could not be looked at, and
    `OSError` when it could not be opened at all.

    It returns the descriptor AND what the file looks like: the check and
    the change are the same file, and the caller does not have to look it
    up a second time.
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except InterruptedError:
        # AN INTERRUPTED OPEN IS NOT A REFUSAL. `InterruptedError` is an
        # `OSError`, so a caller that catches the ordinary error would turn
        # the operator's Ctrl-C into "this file cannot be closed to new
        # participants". There is no descriptor yet, so there is nothing to
        # let go of: the interrupt goes on its way.
        raise
    try:
        info = os.fstat(descriptor)
    except InterruptedError as interrupt:
        # AN INTERRUPTED LOOK IS NOT A LOOK THAT FAILED. The descriptor is
        # ours and it is closed here, so that no descriptor is left open
        # with nobody left to close it -- and the interrupt goes on its
        # way, instead of being read as "the file could not be looked at".
        #
        # THE CLOSE ITSELF MAY BE INTERRUPTED TOO, AND THAT IS NOT A CLOSE
        # THAT HAPPENED: the number MAY still be open, and nobody but the
        # kernel knows it. So the second interrupt is not swallowed either:
        # it goes on its way with the first one, and the operator is told
        # that the descriptor may still be open. A close that failed in any
        # other way is the kernel's own business: it lets go of the number
        # all the same, and there is nothing left to let go of.
        interrupts: list[BaseException] = []
        leftover = close_without_failing(descriptor, interrupts.append)
        if interrupts:
            # BOTH INTERRUPTS GO ON THEIR WAY. The one that landed in the
            # close is the one that is raised, and the one that landed in
            # the look is its cause: neither of them is a piece of text.
            again = interrupts[0]
            if leftover is not None:
                again.add_note(leftover)
            raise again from interrupt
        if leftover is not None:
            interrupt.add_note(leftover)
        raise
    except OSError as error:
        os.close(descriptor)
        raise CouldNotBeLookedAt(str(error)) from error
    if not stat.S_ISREG(info.st_mode):
        os.close(descriptor)
        raise NotAPlainFile(f"{path} is not a plain file")
    return descriptor, info


def identity_of(info: os.stat_result) -> tuple[int, int]:
    """The identity of the file this stat describes: its device and its inode.

    A path says WHERE, not WHICH. Two files can have the same name, and
    only the device and the inode tell them apart.
    """
    return (info.st_dev, info.st_ino)


def mode_of(info: os.stat_result) -> int:
    """The mode of the file this stat describes, without the file-type bits."""
    return stat.S_IMODE(info.st_mode)


def close_without_failing(
    descriptor: int, remember: Callable[[BaseException], None] | None = None
) -> str | None:
    """Close a descriptor, and never raise.

    THE CLEANUP IS NOT LEFT TO THE LAST THING THAT HAPPENS. A close that
    reports an error let go of the descriptor all the same on Linux, so the
    error is not a reason to keep the number -- and it is not a reason to
    raise either: the failure that is on its way keeps its place.

    An INTERRUPT inside the close says that the number MAY still be open,
    and that is said rather than raised: the interrupt of the cleanup must
    not take the place of the failure that is on its way, and the operator
    is told that the descriptor may still be open. But it is NOT SWALLOWED:
    the owner of the descriptor is told about it, so that the interrupt goes
    on its way when the cleanup is done -- a cleanup that swallowed the
    operator's Ctrl-C would look exactly like a cleanup that succeeded.

    A CLOSE THAT WAS INTERRUPTED BY A SIGNAL IS NOT A CLOSE THAT HAPPENED
    EITHER. `InterruptedError` is an `OSError`, and an ordinary close error
    means the kernel let go of the number all the same -- but a close that
    was interrupted is a close whose outcome nobody knows: so the number is
    not given up on, and the owner of it is told that it may still be open.
    The kernel is the only one that knows, and it is asked later.
    """
    try:
        os.close(descriptor)
    except InterruptedError as interrupt:
        # The close was interrupted: the number may be open and may not be,
        # and the only one that knows is the kernel. The interrupt is KEPT:
        # it is not a cleanup failure, and it is not a reason to swallow the
        # operator's Ctrl-C either.
        if remember is not None:
            remember(interrupt)
        return (
            f"the descriptor {descriptor} could not be closed (the close was interrupted), so it "
            "may still be open"
        )
    except OSError:
        # The kernel let go of the number all the same: there is nothing
        # left to close, and the error is not a proof that it is open.
        return None
    except KeyboardInterrupt as interrupt:
        # THE OPERATOR'S Ctrl-C IS NOT A CLEANUP FAILURE. It is not
        # swallowed either: it is kept, so that it goes on its way when the
        # cleanup is done, and the descriptor may still be open is said.
        if remember is not None:
            remember(interrupt)
        return (
            f"the descriptor {descriptor} could not be closed (the close was interrupted), so it "
            "may still be open"
        )
    except BaseException as error:
        return (
            f"the descriptor {descriptor} could not be closed ({error}), so it may still be open"
        )
    return None


def existing_slots(cfg: Config) -> list[int]:
    """The slot numbers whose slot file is actually there.

    Only `slot-N` is a slot, and only when it is a PLAIN FILE. The count of
    those files IS the budget the filesystem enforces — `heavy` creates the
    ones it is missing, so a pool with fewer files than its budget would
    quietly grow to it.

    A `slot-N` that is a LINK or a directory is NOT a slot, and it is not
    counted as one: `heavy` opens `slot-N`, and an entry that is a link would
    have it open whatever the link points at — as the participant who is
    allowed to open it, which is a hole in the pool, not a slot in it.
    """
    numbers: list[int] = []
    for entry in slot_entries(cfg):
        if not _is_a_plain_file(entry):
            continue
        numbers.append(slot_number_of(entry.name))
    return sorted(numbers)


def entries_that_are_not_slots(cfg: Config) -> list[Path]:
    """The entries that are NAMED like a slot and are not slot files.

    A symlink, a directory, a fifo — whatever answers to `slot-N` without
    being a plain file. Such an entry cannot be a slot, and it cannot be
    TOUCHED either: `chmod` and `open` both follow a symlink, so retiring
    one would change the mode of, and open, whatever it points at — as root.

    So the pool that holds one is named, and the operations that would touch
    it refuse.
    """
    return [entry for entry in slot_entries(cfg) if not _is_a_plain_file(entry)]


def surplus_slots(cfg: Config, slots: int) -> list[int]:
    """The slot files a budget of `slots` no longer covers.

    The pool's ceiling is the NUMBER OF SLOT FILES, so a budget that shrinks
    has to take the surplus files with it: a pool of four slot files with a
    budget of two can still hand out four slots, and the file the operator
    edited would be a number nobody enforces.

    So the surplus is not "the files that happen to be there" — it is exactly
    the files the new budget no longer covers.
    """
    return [number for number in existing_slots(cfg) if number >= slots]


#: Every exclusive `flock` the kernel knows about, as (pid, inode).
def flock_holders() -> list[tuple[int, int]] | None:
    """Every exclusive `flock` the kernel knows about: (pid, inode).

    `/proc/locks` is the kernel's own answer to "who holds this file", so it is
    the proof a claim in the environment cannot give.

    None means the kernel COULD NOT BE ASKED — and that is not the same as
    "there are none". A reader that cannot open `/proc/locks` (a hardened
    kernel, a container without it, a namespace that hides it) knows nothing
    about the locks, and a caller that treats "I could not ask" as "there are
    none" concludes that a busy pool is free. The difference is the whole
    point: an unanswerable question is a refusal, never a green light.

    The inode is the one the kernel has for the file itself (`st_ino`), which
    is what makes it comparable with `stat`. The device in that line is the
    SUPERBLOCK's, not the file's — `st_dev` of a file on tmpfs or overlayfs is
    a different number entirely — so it is not compared here.

    The WAITERS are not in this list: a process that is blocked for a lock is
    not holding one, and `flock_claims` is where they are.
    """
    claims = flock_claims()
    if claims is None:
        return None
    return [(pid, inode) for pid, inode, waiting in claims if not waiting]


def flock_is_held(path: Path) -> bool:
    """Is PATH locked by the kernel RIGHT NOW?

    The kernel's own answer, and the only one a reader may have when it may
    not OPEN the file: a lock file that belongs to root is not readable by
    the developer, and the developer is the one who has to ask.

    The lock is an exclusive `flock`, and `/proc/locks` names every exclusive
    flock with the inode it is on — the file's own inode, so the two can be
    compared. MEASURED on this host: a file at `/var/tmp` with `st_ino`
    27811269 shows up in `/proc/locks` as `00:24:27811269`, and `/proc/locks`
    is world-readable (`0444`), so it answers for a reader of any uid.

    A FILE THAT IS NOT THERE is not locked: nobody holds a lock on a path
    that does not exist, and the lock file is created by the run that takes
    it.

    THE INODE ALONE IS NOT AN IDENTITY: inode numbers repeat across
    filesystems, so a match may name a DIFFERENT file with the same number on
    another filesystem. The consequence is a REFUSAL — the caller refuses to
    go on — and a refusal the operator can retry is far better than going on
    with a question that was answered wrongly.

    A KERNEL THAT WILL NOT ANSWER is not an answer either: `/proc/locks` may
    be hidden by a hardened kernel or a container, and "I could not ask" is
    not "nobody holds it".
    """
    try:
        inode = os.lstat(path).st_ino
    except FileNotFoundError:
        return False
    except OSError as error:
        raise AgentAccountError(
            f"cannot look at {path}: {error.strerror or error}. Whether the host is being changed "
            "right now must be answered before a launch may go on, and a question that cannot be "
            "asked is not an answer that says yes."
        ) from None
    holders = flock_holders()
    if holders is None:
        raise AgentAccountError(
            f"the kernel would not say who holds the locks on this host (/proc/locks is not "
            f"readable), so whether {path} is held cannot be answered — and a host that cannot be "
            "examined is not a host that may be changed."
        )
    return any(held == inode for _, held in holders)


def flock_claims() -> list[tuple[int, int, bool]] | None:
    """Every exclusive `flock` the kernel knows about: (pid, inode, waiting).

    The WAITING flag is the `->` the kernel puts in front of a lock that is
    blocked:

        "137: FLOCK  ADVISORY  WRITE 2286544 00:24:148986341 0 EOF"
        "137: -> FLOCK  ADVISORY  WRITE 2286551 00:24:148986341 0 EOF"

    MEASURED on this host with `heavy` v0.1.2: a process that waits for a busy
    pool does NOT block on the lock — it prints "all N slots are busy, waiting
    for one" and polls — so it appears in neither list. A process that DOES
    block on the lock appears here, waiting, and it holds the file open while
    it waits.

    None means the same thing it means everywhere else in this module: the
    kernel could not be asked, so nothing is proven.
    """
    claims: list[tuple[int, int, bool]] = []
    try:
        lines = Path("/proc/locks").read_text(encoding="utf-8").splitlines()
    except InterruptedError:
        # The kernel was asked and the ask was interrupted: the answer is not
        # "there are none". The interrupt goes on its way.
        raise
    except OSError:
        return None
    for line in lines:
        fields = line.split()
        # The `->` marks a lock that is blocked for another one. It is a
        # SEPARATE token in front of the type, so it is removed as a token:
        # shifting the whole line would move the type out of the field this
        # parser reads, and every waiter would be dropped as a line that is
        # not a FLOCK at all — which is exactly the line this function exists
        # to name.
        waiting = len(fields) > 1 and fields[1] == "->"
        if waiting:
            del fields[1]
        if len(fields) < 6 or fields[1] != "FLOCK":
            continue
        try:
            pid = int(fields[4])
            inode = int(fields[5].split(":")[-1])
        except ValueError:
            continue
        claims.append((pid, inode, waiting))
    return claims


def _descriptor_identities(pid: int) -> set[tuple[int, int]] | None:
    """The (device, inode) of every file `pid` has open, or None when the
    kernel will not say.

    None means "cannot be told": the process belongs to another user and the
    reader may not look. A caller that has to be sure treats that as "it may
    hold it".

    A process that is GONE is not that: it holds nothing now, so the ordinary
    races of a live machine (the process exited between the listing and the
    read) are an empty set and not a refusal.

    The IDENTITY is the (device, inode) pair, and not the PATH: a participant
    that opened the slot through a symlinked parent, or through a hard link,
    holds the very same file — and a comparison of path strings would call
    that file free and let a second build into a slot that is taken. The inode
    alone is not an identity either (inode numbers repeat across
    filesystems), so the device comes with it. MEASURED on this host: the
    retirement path has compared the pair for a while (see `open_holders`), and
    the reservation path compared path strings — the same file, two answers.
    """
    try:
        entries = os.listdir(f"/proc/{pid}/fd")
    except InterruptedError:
        # The look was interrupted: it is not an answer, and it is not the
        # "cannot be told" of an unreadable directory either. The interrupt
        # goes on its way.
        raise
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ESRCH):
            # Gone: it cannot be holding anything.
            return set()
        return None
    identities: set[tuple[int, int]] = set()
    for entry in entries:
        try:
            info = os.stat(f"/proc/{pid}/fd/{entry}")
        except InterruptedError:
            raise
        except OSError as error:
            if error.errno in (errno.ENOENT, errno.ESRCH):
                # The descriptor was closed while the list was read: it holds
                # nothing now.
                continue
            # It could not be read: the answer is incomplete, and an
            # incomplete answer is not an answer.
            return None
        identities.add((info.st_dev, info.st_ino))
    return identities


def holds_open(pid: int, path: Path) -> bool | None:
    """Does `pid` hold an open descriptor on `path`?

    The inode alone is not enough to identify a file — inode numbers repeat
    across filesystems — so the holder of a lock is only believed when it also
    holds the file open, and the file is identified by the (device, inode)
    pair the kernel reports for the descriptor.

    None when the answer CANNOT BE TOLD: the descriptors of that process could
    not be read. A process whose descriptors cannot be read is NOT believed:
    this answers "does it hold it", and only a proof counts as a yes — and the
    absence of a proof is not a proof of absence.
    """
    identities = _descriptor_identities(pid)
    if identities is None:
        return None
    try:
        info = os.stat(path)
    except InterruptedError:
        # The look was interrupted: it is not an answer, and it is not the
        # "cannot be told" of a file this reader may not look at either. The
        # interrupt goes on its way.
        raise
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ESRCH):
            # The file is not there: nobody has it open.
            return False
        # This reader may not look at the file, so it cannot be proven that
        # nobody has it open.
        return None
    return (info.st_dev, info.st_ino) in identities


def _starttime(pid: int) -> str | None:
    """The start time the kernel records for `pid`, or None.

    `/proc/<pid>/stat` field 22 is the process's start time, in clock ticks
    since the boot. It is the part of a process's identity that the kernel
    does NOT hand out twice: a pid may be given to another process once the
    first one is gone, but the start time of a process that is gone is never
    given to another one. So two reads of it — one before a question is asked
    and one after — tell whether the pid still names the SAME process.

    None when the entry cannot be read, or when it is too short to hold the
    field: the pid then names nothing that can be proved.
    """
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except InterruptedError:
        # AN INTERRUPT IS NOT AN IDENTITY. The start time could not be read
        # because the operator's signal landed, and an unknown identity is
        # not a changed one. The interrupt goes on its way.
        raise
    except OSError:
        return None
    fields = text.rsplit(")", 1)[-1].split()
    # The fields that follow the command name: the first of them is the
    # process's state (field 3 of the line), so the start time (field 22) is
    # the twentieth of them.
    if len(fields) < 20:
        return None
    return fields[19]


def ancestor_pids() -> set[int] | None:
    """The pids this process descends from, itself included — or None.

    None when the chain could not be walked: a parent whose `/proc` entry
    cannot be read leaves a GAP in the chain, and a gap hides the very
    ancestor the question is about. The chain is then not known, and "not
    known" is not "nobody".

    `/proc/<pid>/stat` puts the command name in brackets, and that name may
    contain spaces and parentheses of its own, so the fields that count start
    after the LAST bracket.
    """
    pids: set[int] = set()
    pid = os.getpid()
    for _ in range(64):
        if pid <= 1 or pid in pids:
            # The chain ended at the top: it is COMPLETE.
            return pids
        pids.add(pid)
        parent = _parent_pid(pid)
        if parent is None:
            # The chain has a gap in it: it is not known.
            return None
        pid = parent
    # A chain this long is not one this walk can vouch for.
    return None


def _parent_pid(pid: int) -> int | None:
    """The parent of `pid`, read from the kernel — or None.

    None when the entry cannot be read: the process may be gone, and then the
    chain has a gap in it that this walk cannot see past.
    """
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except InterruptedError:
        raise
    except OSError:
        return None
    fields = text.rsplit(")", 1)[-1].split()
    if len(fields) < 2:
        return None
    try:
        return int(fields[1])
    except ValueError:
        return None


def reservation_outcome(cfg: Config) -> str:
    """Does one of OUR ancestors really hold a slot of the shared pool?

    `heavy` names the pool it holds in `HEAVY_HELD`, and a command that sees
    its OWN pool named there runs at once WITHOUT taking a second slot: that
    is how a nested command never deadlocks.

    So `HEAVY_HELD` is a CLAIM, not a proof — an environment variable, and a
    developer can set it by hand. The proof is in the kernel: the holder of a
    slot holds an exclusive `flock` on the slot file, and `/proc/locks` names
    that holder. When the holder is one of OUR ancestors, the reservation is
    real and the command is covered by it; when it is not, the marker is a
    bare claim and the command would run unaccounted.

    THE ANSWER HAS THREE OUTCOMES, and the third is not the second:

    * `RESERVATION_HELD` — the kernel named one of our ancestors as the
      holder of the lock on one of the pool's slot files, and that ancestor
      holds the file open;
    * `RESERVATION_ABSENT` — the kernel was asked and named nobody of ours;
    * `RESERVATION_UNKNOWN` — the kernel could not be asked (`/proc/locks` is
      not readable), the ancestor chain could not be walked, or the holder
      could not be confirmed because its descriptors are not readable -- and
      also when the IDENTITY of the holder could not be proved: its start time
      could not be read on one side of the question, or a slot file could not
      be looked at. An identity that could not be read is not an identity that
      changed, and a slot that could not be looked at is not a slot that is
      free.

    `UNKNOWN` is not `ABSENT`. A caller that treats "I could not ask" as
    "there is none" concludes that a busy pool is free — and a session that
    is really covered by a slot would then take a second one, or deadlock
    against the ancestor that holds the first.

    AND A PID IS NOT A PROCESS. The kernel names a holder by its pid, and a
    pid is given to another process once the first one is gone: the ancestor
    this chain walked may be gone by the time the kernel's answer is read,
    and the pid may since belong to somebody else who holds a lock of their
    own. The start time — the part of the identity the kernel does not reuse
    — is read on both sides of the question, and a claim that changed hands
    is not a claim of ours.
    """
    ancestors = ancestor_pids()
    if ancestors is None:
        # The chain has a gap in it: the holder, if there is one, may be above
        # the gap.
        return RESERVATION_UNKNOWN
    # The identity of every ancestor, read BEFORE the kernel is asked about
    # the locks. A pid is reused: the process that held a slot may be gone by
    # the time the kernel's answer is read, and the pid may since belong to
    # somebody else — who holds a lock of their own. The start time is the
    # part of the identity the kernel does not reuse, so it is read on both
    # sides of the question.
    started = {pid: _starttime(pid) for pid in ancestors}
    locks = flock_holders()
    if locks is None:
        # The kernel could not be asked, so nothing is proven: the marker
        # stays a bare claim, and a command that runs unaccounted is
        # refused rather than allowed.
        return RESERVATION_UNKNOWN
    locks = set(locks)
    if not locks:
        return RESERVATION_ABSENT
    unknown = False
    for number in existing_slots(cfg):
        slot = pool_dir(cfg) / f"slot-{number}"
        try:
            # `stat`, and not `lstat`: the kernel names the inode of the file
            # that is LOCKED, and a lock follows the link to its target.
            inode = os.stat(slot).st_ino
        except FileNotFoundError:
            # The slot file is not there: there is nothing to hold a lock on.
            continue
        except InterruptedError:
            # The look was interrupted: it is not an answer, and a slot that
            # could not be looked at may be a slot an ancestor holds. The
            # interrupt goes on its way.
            raise
        except OSError:
            # The slot file could not be looked at, and it is not known to be
            # gone: an ancestor may hold a lock on it, and the kernel named
            # that ancestor. So nothing is proven, and the answer is UNKNOWN.
            unknown = True
            continue
        for pid in ancestors:
            if (pid, inode) not in locks:
                continue
            now = _starttime(pid)
            if started[pid] is None or now is None:
                # THE IDENTITY OF THE PROCESS COULD NOT BE PROVED. The start
                # time is the part of the identity the kernel does not reuse,
                # and one of the two reads of it could not be made -- the
                # process may be gone, or it may be a process this reader is
                # not allowed to look at. An identity that could not be read
                # is NOT an identity that changed: the lock the kernel names
                # may be our ancestor's, and nothing is proven either way.
                unknown = True
                continue
            if now != started[pid]:
                # The pid names a DIFFERENT process than the one this chain
                # walked: ours is gone and the pid has been given to somebody
                # else, so the lock the kernel names is not ours. Our ancestor
                # is gone, and a process that is gone holds nothing.
                continue
            opened = holds_open(pid, slot)
            if opened is True:
                return RESERVATION_HELD
            if opened is None:
                # The kernel says this pid holds a lock on this inode, but the
                # inode is not an identity and the descriptor could not be
                # read: the holder can be neither confirmed nor dismissed.
                unknown = True
    return RESERVATION_UNKNOWN if unknown else RESERVATION_ABSENT


def slot_files(cfg: Config) -> list[Path]:
    """The slot files of this pool — the files that carry the admission lock.

    ONLY the slot files: the budget file next to them is read by both
    identities and carries no lock, and a file that is merely being read is
    not a participant. Taking the budget file away would refuse a rollback
    because somebody read a number.

    A pool that is not on the disk has no slot files, and that is not a
    reason to refuse anything: the journal says this tool made the pool, and
    the directory it made is gone.

    The list comes from `existing_slots`, so it holds PLAIN FILES only: an
    entry that is named like a slot and is not one is not a file anybody may
    open, and it is named by `entries_that_are_not_slots` instead.
    """
    directory = pool_dir(cfg)
    return [directory / f"slot-{number}" for number in existing_slots(cfg)]


#: The errnos that mean "the thing I asked about is GONE" rather than "the
#: kernel would not let me look".
#:
#: `ENOENT` is a process that exited between the listing and the `stat`, or a
#: descriptor that was closed in that window. `ESRCH` is the same fact said by
#: a different syscall. Both are the ordinary races of a live machine, and
#: both mean the descriptor holds nothing NOW.
#:
#: Everything else — `EACCES`, `EPERM`, anything a hardened kernel or an LSM
#: may throw at a reader — is not a race at all: it means this reader is not
#: allowed to know what the descriptor points at. And the descriptor it hides
#: may be exactly the one that holds the pool's slot.
GONE_ERRNOS = frozenset({errno.ENOENT, errno.ESRCH})


def _is_gone(error: OSError) -> bool:
    """Is this error the DISAPPEARANCE of the thing we asked about?

    The one question this answer is allowed to answer is "is it gone?" — and
    only for the errnos that say exactly that. An error that says "you may not
    look" is a different fact, and it must not be read as "it is not there".
    """
    return error.errno in GONE_ERRNOS


def _holds_one_of(pid: int, targets: set[tuple[int, int]]) -> bool | None:
    """Whether the process holds one of these files open — or None when the
    kernel will not say.

    The files are compared by DEVICE and INODE together: an inode number
    repeats across filesystems, so the inode alone does not identify a file.

    A DESCRIPTOR THAT CANNOT BE INSPECTED IS NOT A DESCRIPTOR THAT IS GONE.
    `stat` on another user's descriptor may fail with `EPERM` on a hardened
    host — and the descriptor it hides may be the very one that holds our
    slot. So an inspection failure answers None ("cannot be told"), and the
    caller BELIEVES the claim; only a descriptor that is provably gone is
    skipped.
    """
    try:
        entries = list(os.scandir(f"/proc/{pid}/fd"))
    except InterruptedError:
        raise
    except OSError as error:
        if _is_gone(error):
            # The process is gone: it holds nothing, and the claim in the
            # kernel's table is stale.
            return False
        return None
    for entry in entries:
        try:
            info = os.stat(entry.path)
        except OSError as error:
            if _is_gone(error):
                # The descriptor was closed, or the process exited: it holds
                # nothing now.
                continue
            # The kernel would not let this reader look at THIS descriptor,
            # so the claim cannot be dismissed: it stays believed, and a
            # believed claim is a refusal.
            return None
        if (info.st_dev, info.st_ino) in targets:
            return True
    return False


def prove_the_kernel_has_no_claim(paths: Sequence[Path], action: str) -> None:
    """The kernel's lock table names no holder and no waiter for our files.

    `/proc/locks` is world-readable, so this half of the proof works for
    every user on the host — a participant of another uid is named by it
    exactly like one of ours.

    A WAITER is refused as firmly as a holder: it holds the file open and
    takes the lock the moment it is released, so a pool that is taken away
    under a waiter is a pool with a participant nobody counted.

    THE INODE IS A FILTER, NOT AN IDENTIFICATION. The kernel's line names the
    inode of the locked file and the SUPERBLOCK's device, not the file's own
    `st_dev` — so the inode is matched first, and the match is then CONFIRMED
    by the claimant's own open descriptor: a claim is believed only when the
    process holds one of OUR files (device and inode) open. A claim on another
    filesystem's file that happens to have the same inode number is not our
    participant, and a claimant whose descriptors cannot be inspected is
    believed — "I could not look" is not "it is somebody else's file".
    """
    claims = flock_claims()
    if claims is None:
        raise AgentAccountError(
            "the kernel will not say which locks are held, so it cannot be proven that no "
            "participant holds or waits for a slot of this pool. Run this on a host whose "
            "/proc/locks can be read, and try again."
        )
    own = os.getpid()
    inodes: set[int] = set()
    targets: set[tuple[int, int]] = set()
    for path in paths:
        try:
            info = os.stat(path)
        except InterruptedError:
            raise
        except OSError as error:
            if _is_gone(error):
                # The file is not there: nobody can hold it.
                continue
            # A file this reader may not inspect cannot be proven free of a
            # claim, and a claim that cannot be dismissed is a claim.
            raise AgentAccountError(
                f"the shared pool cannot {action} now: {path} cannot be inspected "
                f"({error.strerror or error}), so it cannot be proven that no participant holds or "
                "waits for it. Run this on a host whose pool files can be read, and try again."
            ) from error
        inodes.add(info.st_ino)
        targets.add((info.st_dev, info.st_ino))
    for pid, inode, waiting in claims:
        if pid == own or inode not in inodes:
            continue
        if _holds_one_of(pid, targets) is False:
            # Another filesystem's file that happens to share the inode
            # number: it is not a participant of this pool.
            continue
        state = "waits for" if waiting else "holds"
        raise AgentAccountError(
            f"the shared pool cannot {action} now: pid {pid} {state} a lock on one of its "
            "files. A participant that is waiting for the lock holds the file open and takes it "
            "the moment it is released. Stop the builds that use the pool and try again."
        )


def prove_the_pool_is_free(paths: Sequence[Path], action: str = "be removed") -> None:
    """Nobody holds one of these files, nobody waits for one, and nobody has
    one of them open.

    THE ONE OCCUPANCY PREDICATE of this module, and it is asked with TWO
    INSTRUMENTS, because one instrument cannot see the whole picture:

    * the kernel's lock table (`/proc/locks`) — it names every holder of an
      exclusive `flock` and every process BLOCKED for one, for every user on
      the host, and it is world-readable. A waiter is the case a lock does
      not stop: it holds the file open and it takes the lock the moment it is
      released;
    * the open descriptors (`/proc/<pid>/fd`) — the holder of a `flock` holds
      the file open, and so does a process that has opened it and is about to
      take the lock. This is the only proof that covers that window, and it
      is the reason the operations that take a slot away run as root: a
      reader that may not look into another user's process cannot say that the
      file is free.

    A question that cannot be answered is a REFUSAL, never a green light:
    "I could not look" and "nobody is in there" are different facts, and only
    the second one may take a pool away.

    This is the READ-ONLY half of a retirement: it asks the same two
    questions a retirement asks, and it changes nothing. A dry run cannot
    close the pool to new participants, so it asks this instead — with the
    SAME predicate, so the preflight and the removal cannot disagree.
    """
    prove_the_kernel_has_no_claim(paths, action)
    holders = open_holders(paths)
    if holders is None:
        raise AgentAccountError(
            "the kernel will not say which processes have the pool's files open, so it cannot be "
            "proven that no participant is inside them. Run this as root, or stop the agent "
            "sessions and the developer builds that use the pool, and try again."
        )
    if holders:
        listed = ", ".join(str(pid) for pid in sorted(set(holders)))
        raise AgentAccountError(
            f"the shared pool cannot {action} now: pid {listed} still has a pool file open, so "
            "it may take the lock the moment it is released. Stop the builds that use the pool and "
            "try again."
        )


#: The mode a slot file is put into while it is being retired: the owner may
#: read and write it, nobody else may open it at all.
#:
#: The FILE is the admission point, not a lock on it: a participant opens the
#: slot file to take the `flock`, so a slot file that only its owner may open
#: is a slot no participant can enter. A lock is not enough — a participant
#: that opens the file and waits for the lock is exactly the case a lock does
#: not stop.
RETIRED_MODE = 0o600


def open_holders(paths: Sequence[Path]) -> list[int] | None:
    """Every process that has one of these files OPEN, or None when the kernel
    will not say.

    A `flock` lives on an OPEN descriptor: a process that holds the lock
    holds the file open, and a process that is WAITING for the lock is waiting
    with the file open too. So the open descriptors are the whole story, and
    they are what tells a retirement that no participant is inside the file
    it is about to take away.

    The inode is compared, not the path: a participant that opened the file
    through another path still holds the same inode, and a path comparison
    would call that file free.

    None means the question could not be answered — a process whose
    descriptors this reader may not look at (another user's, without root)
    makes the file unprovable. An unprovable file is not a free file.

    And a descriptor that CANNOT BE INSPECTED is not a descriptor that is
    gone: `stat` on another user's descriptor may fail with `EPERM` on a
    hardened host, and the descriptor it hides may be the one holding our
    slot. Only a descriptor that is provably gone — `ENOENT`, `ESRCH`, the
    ordinary races of a live machine — is skipped. Every other error makes
    the whole answer None, and an unanswerable question is a refusal.
    """
    targets: set[tuple[int, int]] = set()
    for path in paths:
        try:
            info = os.stat(path)
        except OSError as error:
            if _is_gone(error):
                # The file is not there: nobody has it open.
                continue
            # This reader may not look at the file, so it cannot be proven
            # that nobody has it open.
            return None
        targets.add((info.st_dev, info.st_ino))
    if not targets:
        return []
    try:
        entries = list(os.scandir("/proc"))
    except OSError:
        return None
    holders: list[int] = []
    own = os.getpid()
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == own:
            continue
        try:
            descriptors = list(os.scandir(f"/proc/{pid}/fd"))
        except OSError as error:
            if _is_gone(error):
                # The process is gone: it holds nothing.
                continue
            # This reader may not look into that process, so the file cannot
            # be proven free.
            return None
        for descriptor in descriptors:
            try:
                info = os.stat(descriptor.path)
            except OSError as error:
                if _is_gone(error):
                    # A descriptor that was closed, or a process that exited:
                    # it is not our file.
                    continue
                # The kernel would not let this reader look at this
                # descriptor, and it may be the one that holds our slot.
                return None
            if (info.st_dev, info.st_ino) in targets:
                holders.append(pid)
                break
    return holders


#: The prefix of the name a directory is PREPARED under, before it is
#: published under the name the host knows it by.
PUBLISH_PREFIX = ".publish-"


def publish_directory(
    staging_parent: Path,
    target: Path,
    mode: int,
    on_prepared: Callable[[Path, tuple[int, int]], None] | None = None,
    marker: str | None = None,
) -> tuple[int, int]:
    """Create `target` and PROVE that this process created it.

    THE PROTOCOL, and the order is the whole of it:

    * PREPARE — the directory is created under a name nobody else can
      guess, inside the tool's own state directory. It is a real
      directory with this process's own inode, so this process KNOWS it
      created it — and the name is the ownership marker: a `.publish-`
      entry in the tool's own root-owned state directory is this tool's,
      and the next run sweeps it;
    * MARK — the directory carries a MARKER: a random token in a file
      inside it, root's alone. The (device, inode) of a directory says
      which directory is there now, and not which one was made — a
      filesystem hands an inode number out again — so the marker is what
      tells this directory from one that took its place. It is written
      BEFORE the publish, so a directory that is visible under its own
      name always carries it;
    * RECORD — `on_prepared` is called with the identity of the prepared
      directory, BEFORE it is published. The journal therefore knows the
      inode the pool will carry before the pool is visible under its own
      name: a claim written after the publish is a claim a `kill -9` can
      take with it;
    * PUBLISH — the prepared directory is renamed onto its own name with
      `RENAME_NOREPLACE`, so the publish never replaces a name somebody
      else took in the meantime. A directory that appeared while the
      apply was running stays THEIRS: it is not chmodded, not claimed
      and not removed.

    The mode is set THROUGH the descriptor, and the descriptor is opened
    with `O_NOFOLLOW`: there is no path left to re-resolve between the
    check and the change, and a symlink at the prepared name cannot make
    the kernel change something else.

    The answer is the (device, inode) of the published directory — the
    same inode before and after the rename, because a rename does not
    change what the object IS.
    """
    # The staging parent is the tool's own state directory, and it may not be
    # there yet: a directory that was created without its name being synced is
    # a directory the machine may forget — with the journal inside it.
    make_a_durable_directory(staging_parent)
    staging = staging_parent / f"{PUBLISH_PREFIX}{secrets.token_hex(8)}"
    try:
        os.mkdir(staging, 0o700)
    except OSError as error:
        raise AgentAccountError(
            f"cannot prepare the shared pool's directory {target} ({error.strerror or error})"
        ) from error
    descriptor: int | None = None
    published = False
    try:
        # The prepared directory is an ENTRY in the staging parent, and an
        # entry that was not synced does not survive a power loss: the
        # directory this tool prepared could be gone while the tool was
        # still preparing it. A sync that fails takes the prepared
        # directory away again — it was never published, so it is debris.
        sync_the_directory(staging_parent)
        descriptor = os.open(staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        os.fchmod(descriptor, mode)
        if marker is not None:
            # THE MARKER GOES IN BEFORE THE PUBLISH, and it goes in through
            # the directory itself: a directory that is visible under its
            # own name has to carry its marker from the moment it is
            # visible, and a marker written after the publish would leave a
            # window in which the pool is there and cannot be told apart
            # from a stranger's.
            claims.write_marker(staging, marker)
            # The marker's ENTRY lives in the prepared directory, so the
            # prepared directory has to know about it. The descriptor of
            # the prepared directory is already open, and syncing THAT is
            # the same sync through another door -- and it keeps the path
            # out of the picture after the descriptor was taken.
            os.fsync(descriptor)
        info = os.fstat(descriptor)
        identity = (info.st_dev, info.st_ino)
        if on_prepared is not None:
            on_prepared(staging, identity)
        code = renameat2.answer(staging, target)
        if code != 0:
            raise AgentAccountError(_why_the_publish_failed(target, code))
        published = True
        _the_publish_is_durable(staging_parent, target)
        return identity
    except BaseException:
        # The prepared directory goes away again; the PUBLISHED one does
        # not, and there is none: the publish is the last thing that
        # happens here.
        shutil.rmtree(staging, ignore_errors=True)
        raise
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError as error:
                # The descriptor is LOCAL, and a local cleanup that fails
                # does not undo the publish: the directory IS published, and
                # the claim about it stays. Undoing it here would leave a
                # directory on the host that no record names.
                if published:
                    eprint(
                        f"note: the descriptor of the published directory {target} could not be closed "
                        f"({error.strerror or error}); the directory is published and the journal keeps "
                        "its claim"
                    )


def _the_publish_is_durable(staging_parent: Path, target: Path) -> None:
    """Make the published NAME durable — and say so when it cannot be.

    The rename changed a directory, and a directory that was not synced does
    not know about it: after a power loss the pool could be gone while the
    journal says it is there. So both directories are synced — the one the
    directory came from, and the one it went to.

    A sync that fails does NOT undo the publish: the directory IS published,
    and the claim about it stays in the journal. The failure is REPORTED, so
    the operator knows the host may lose the pool if the power goes.
    """
    for directory in dict.fromkeys((staging_parent, target.parent)):
        try:
            sync_the_directory(directory)
        except OSError as error:
            eprint(
                f"note: the directory {directory} could not be synced ({error.strerror or error}); "
                f"the published directory {target} is there, but the host may lose it if the power goes"
            )


def _why_the_publish_failed(target: Path, code: int) -> str:
    """What the kernel said about the publish, in words about the host."""
    if code == errno.EEXIST:
        return (
            f"the shared pool's directory {target} is there, and this apply did not create it — "
            "it appeared while the apply was running, and it is not this tool's to change or to "
            "claim"
        )
    if code in (errno.ENOSYS, errno.EINVAL):
        return (
            f"the shared pool's directory {target} cannot be published safely: this kernel cannot "
            "rename a name without replacing it, and a replaced directory is a directory whose "
            "identity nobody recorded"
        )
    if code == errno.EXDEV:
        return (
            f"the shared pool's directory {target} is on another filesystem than the tool's state "
            "directory, and the directory cannot be published from there"
        )
    return (
        f"cannot publish the shared pool's directory {target} "
        f"({os.strerror(code) if code else 'unknown error'})"
    )


def sweep_unpublished(directory: Path) -> list[str]:
    """Remove the directories a KILLED publish left behind.

    A prepared directory is this tool's: the name carries a random token
    and it lives in the tool's own root-owned state directory, and only
    this tool (as root) writes there. So a leftover is ours to remove —
    and it is removed before the next publish, or the state directory
    keeps the debris of every killed run.

    The store's lock is held for the whole run, so no other run can be in
    the middle of a publish while this sweeps.
    """
    removed: list[str] = []
    try:
        entries = list(directory.iterdir())
    except FileNotFoundError:
        # There is no state directory: there is nothing in it, and nothing
        # was left in it.
        return removed
    except OSError as error:
        # "I could not look" is NOT "there is none": a run that cannot rule
        # the debris out may not continue as if there were none.
        raise AgentAccountError(
            f"cannot inspect the tool's state directory {directory} ({error.strerror or error}): the "
            "debris of a killed publish cannot be ruled out, and a run that cannot look is not a run "
            "that may go on as if there were none"
        ) from error
    for entry in entries:
        if not entry.name.startswith(PUBLISH_PREFIX):
            continue
        if entry.is_symlink() or not entry.is_dir():
            continue
        try:
            shutil.rmtree(entry)
        except OSError as error:
            # The debris is still there. It is named, and the next sweep
            # tries again — but it is not gone, and nobody is told it is.
            eprint(f"note: {entry} could not be removed ({error.strerror or error}) — remove it by hand")
            continue
        removed.append(str(entry))
    return removed


#: Whose number a descriptor is. Four answers, because the questions are
#: different: the number may be the pool's own, a number that is not a
#: descriptor any more, a number that belongs to another file, or a number
#: that could not be looked at -- and a LOOK THAT FAILED IS NOT AN ANSWER.
NUMBER_OURS = "ours"
NUMBER_GONE = "gone"
NUMBER_ANOTHER = "another"
NUMBER_UNKNOWN = "unknown"


def descriptor_is_already_gone(error: BaseException) -> bool:
    """Whether the error says the NUMBER is not a descriptor any more.

    `EBADF` says the number is not a descriptor. That is not a cleanup
    problem: there is nothing left to let go of, and a report that says
    "could not be closed" would send the operator after a descriptor that
    is not open.

    The kernel lets go of a descriptor even when the close reports an
    error, so a close that failed is NOT a proof that a file is still held
    open -- but `EBADF` is the one error that says the opposite: the
    descriptor was never open, or is not open any more.
    """
    return getattr(error, 'errno', None) == errno.EBADF


def the_file_object_is_closed_already(error: BaseException) -> bool:
    """Whether the error says the FILE OBJECT is closed already.

    A file object that was closed already says so with `ValueError`, and
    that is the same situation as a number that is not a descriptor: there
    is nothing left to let go of.

    It is a different thing from a `ValueError` raised by `os.close()`,
    which is not the file object at all: there the number is a number, and
    a close that failed in any other way is a close that failed.
    """
    return isinstance(error, ValueError)


class Retirement:
    """The admission lock the pool's own maintenance takes before it takes a
    slot away.

    THREE FACTS, and all three are needed:

    * a `flock` proves that nobody holds the file NOW — and nothing more. A
      participant that opens the file afterwards and waits for the lock is
      not stopped by it, and when the lock is released it takes a lock on an
      inode that is about to be unlinked. The next pool with a fresh file of
      the same name is then a second lock for one logical slot, which is
      exactly how a pool oversubscribes;
    * closing the file to new participants stops that: the slot file becomes
      owner-only, and a participant that has not opened it yet cannot;
    * PROVING that nobody has it open any more closes the other half — the
      participant that opened it before the file was closed, and is about to
      flock it. The open descriptors are the proof, and a proof that cannot be
      obtained is a refusal.

    So the order is: close, lock, prove. And every refusal puts the modes
    back, because a refusal must leave the host exactly as it found it.

    AND ONLY ONE RETIREMENT AT A TIME. The pool directory is locked for as
    long as the retirement lasts, so two of them cannot close each other's
    files: the second one would find the mode the first one has already
    closed, and would put back a mode that is not the file's own.

    And the file is a PLAIN FILE, or nothing happens at all: `chmod` and
    `open` follow a symlink, so a slot file that is a link would have its
    TARGET changed and opened — as root. The file is therefore opened
    through the protocol that opens a file for this tool — no symlink, no
    pipe, and the file that answers the open is the file that is changed.

    AND THE INTENT IS RECORDED BEFORE THE FILE IS CLOSED. The journal has
    to name a slot that is closed — a file nobody may open is a pool that
    lost a slot, and a journal that does not name it cannot explain that. So
    the mode is changed only after the record is written, and the record is
    taken back only when the change provably did not happen.
    """

    def __init__(
        self,
        paths: Sequence[Path],
        action: str = "shrink",
        on_intent: Callable[
            [Path, int, tuple[int, int], tuple[int, int] | None, str | None], None
        ]
        | None = None,
        on_cancelled: Callable[[Path], None] | None = None,
        pins: Path | None = None,
    ):
        self.paths = list(paths)
        #: What is told about a file BEFORE it is closed: the path, the mode
        #: it has, the identity it carries, and the identity of the POOL it
        #: is closed in. It is called while the file is still open, so the
        #: journal names the file that is about to be closed and not whatever
        #: the path may point at later -- and it names the pool it was closed
        #: in, so that a rollback can PROVE that the directory it finds
        #: later is the same pool, and not a directory that took the pool's
        #: place. The MARKER is the last of them: the name of the pin that
        #: holds the closed file's inode, and the proof that the file at the
        #: path is the one that was closed.
        self._on_intent = on_intent
        #: What is told when the change DID NOT happen, so the record of the
        #: intent goes back — and only then: a record of a change that
        #: happened is the record of a closed slot.
        self._on_cancelled = on_cancelled
        #: WHERE THE PINS ARE MADE, when the caller wants them. A pin is a
        #: hard link to the closed file, in a directory only root may write
        #: in: it holds the inode alive, so the filesystem cannot hand that
        #: inode number out to a stranger, and a rollback can tell the file
        #: this tool closed from one that took its place.
        #:
        #: A caller that asks for no pins gets none, and the records it
        #: writes name no marker -- which a rollback reads as "this cannot
        #: be proven", and keeps. That is the safe direction: a record
        #: without a proof is kept, and a file nobody may prove is not
        #: touched.
        self._pins = pins
        #: What the maintenance is doing, in the words of the refusal: the pool
        #: cannot "shrink", and it cannot "be removed". The same three facts,
        #: said about the two operations that need them.
        self.action = action
        #: The files this retirement holds open, each with the mode it had
        #: before it was closed. The mode is kept next to the DESCRIPTOR it
        #: belongs to, so it goes back onto the file that was closed and never
        #: onto whatever a path may point at by then.
        # The files this retirement holds open, each with the mode it had
        # before it was closed and the IDENTITY it had when it was opened.
        # The identity is what tells a later release whether the number
        # behind the handle is still this file's: the number may have been
        # let go of by somebody else and handed out again.
        self._files: list[tuple[IO[bytes], int, Path, tuple[int, int] | None]] = []
        #: Every file whose mode this retirement could NOT put back, and why.
        #: The list GROWS: a release that is called twice — once when the
        #: retirement gives up, once when the run ends — must not lose what
        #: the first one could not restore.
        self.failures: list[tuple[Path, str]] = []
        #: The descriptor of the POOL directory, locked for as long as this
        #: retirement lasts. One retirement at a time per pool: two of them at
        #: once would close each other's files and put the modes back in the
        #: wrong order.
        self._pool: int | None = None
        #: The directory the pool's lock was taken on. It is kept WITH the
        #: descriptor, because the release has to name the directory the
        #: lock was taken on -- and the paths of the retirement may have
        #: changed since, so the directory cannot be guessed from them.
        self._pool_directory: Path | None = None
        #: The identity of the DIRECTORY the pool's lock was taken on, read
        #: from the descriptor itself. It is checked again before the
        #: descriptor is closed: a number that has been let go of may be the
        #: number of another file by then, and closing that number again
        #: would close a file that has nothing to do with this retirement.
        self._pool_identity: tuple[int, int] | None = None
        #: The interrupts that landed while this retirement was letting go
        #: of things. An interrupt is NOT a cleanup failure: it is not
        #: swallowed, and it goes on its way -- but it goes on its way AFTER
        #: the cleanup is done, because an interrupt is not a reason to leave
        #: the pool's lock held.
        self._interrupts: list[BaseException] = []

    def _remember_the_interrupt(self, interrupt: BaseException) -> None:
        """Keep an interrupt that landed in the middle of a cleanup.

        The interrupt is kept HERE, and not raised on the spot: the cleanup
        that was interrupted still has to finish -- a descriptor that is left
        open holds the pool's lock for good -- and the interrupt goes on its
        way when the cleanup is done.
        """
        self._interrupts.append(interrupt)

    def _take_the_interrupt(self) -> BaseException | None:
        """The interrupt that has to go on its way, if there is one.

        It is taken, so that the same interrupt is not raised over and over
        by every release that follows.

        AND EVERY INTERRUPT STAYS AN EXCEPTION. When more than one landed,
        the others are CHAINED to the one that is raised and are NOT written
        into it as notes: a note is prose, and the operator's second Ctrl-C
        has to stay an exception -- one the traceback shows, and one a caller
        can catch by its type.
        """
        if not self._interrupts:
            return None
        interrupts = list(self._interrupts)
        self._interrupts.clear()
        interrupt = interrupts[0]
        for other in interrupts[1:]:
            # The chain is exceptions all the way down: the one that is
            # raised carries the one before it as its cause, so the traceback
            # shows every interrupt of this cleanup. The cause is used and not
            # the context, because the context is what Python fills in for
            # itself when an exception is raised inside a handler.
            other.__cause__ = interrupt
            interrupt = other
        return interrupt

    def _raise_the_failure(self, failure: BaseException, cause: BaseException | None = None) -> NoReturn:
        """Raise the failure that is on its way, and take the interrupt with it.

        THE FAILURE KEEPS ITS PLACE. It is the failure the operator has to
        see, and the cleanup is not allowed to replace it.

        AND AN INTERRUPT THAT LANDED IN THE CLEANUP IS NOT A NOTE OF IT. A
        note is text, and the operator's Ctrl-C has to stay an exception: so
        the interrupt is raised as the failure's CAUSE, and both of them are
        in the chain the operator is shown.
        """
        interrupt = self._take_the_interrupt()
        if interrupt is not None:
            raise failure from interrupt
        if cause is not None:
            raise failure from cause
        raise failure

    def close(self) -> None:
        """Close every slot to new participants, and prove nobody is inside."""
        self._lock_the_pool()
        try:
            self._close_the_files()
            self._lock_the_files()
            self._prove_it_is_empty()
        except BaseException as failure:
            # THE CLEANUP DOES NOT REPLACE THE FAILURE. The failure that is
            # on its way is the one the operator has to see, and a cleanup
            # that failed is said as a NOTE of it -- not as a new failure
            # that takes its place.
            try:
                self.release()
            except (InterruptedError, KeyboardInterrupt) as interrupt:
                # AN INTERRUPT LANDED IN THE CLEANUP. It is not a cleanup
                # failure, and it is not a NOTE either: a note is text, and
                # the operator's Ctrl-C must stay an exception. The failure
                # that is on its way KEEPS ITS PLACE, and the interrupt is
                # raised as its cause -- so that both are exceptions, and
                # neither of them is swallowed.
                raise failure from interrupt
            except BaseException as cleanup:
                failure.add_note(
                    f"the retirement could not let go of everything it held: {cleanup}"
                )
            raise

    @property
    def still_owns_something(self) -> bool:
        """Whether a descriptor of ours is still open.

        A release that could not answer whether a number is still ours keeps
        the ownership, so that a later release can try again. A caller that
        throws the retirement away would throw that chance away with it, so
        the caller asks this question first.
        """
        return bool(self._files) or self._pool is not None

    @property
    def pool_directory(self) -> Path | None:
        """The directory the pool's lock was taken on, while it is held.

        It is named by the retirement and not guessed: the paths of the
        slots may have changed since the lock was taken, and a name that is
        guessed may be a different directory now.
        """
        return self._pool_directory

    def _lock_the_pool(self) -> None:
        """Take the pool's own lock, so only ONE retirement runs at a time.

        The pool directory is the thing every retirement of this pool has to
        agree about, and it is the one thing they can all open: the lock is
        taken on the DIRECTORY itself, not on a file inside it, so the pool
        holds no lock file of its own and the directory keeps holding nothing
        but the slots and the budget.

        WHY IT MATTERS: two retirements at once would each record the mode
        they found — the second one finds the mode the FIRST one has already
        closed — and each would put back a mode that is not the file's own.
        The pool would be left with a slot that no participant may open, or
        with one that may be opened while a retirement is still proving that
        nobody is inside it. Neither is a state a pool may be left in.

        The lock is NOT waited for: one retirement at a time is what the
        store's own lock already arranges for `apply` and `rollback`, so a
        pool that is already being retired is a REFUSAL here as well — the
        same way the store refuses a second apply.
        """
        if not self.paths:
            return
        directory = self.paths[0].parent
        try:
            descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        except InterruptedError:
            # AN INTERRUPT LANDED IN THE OPEN. `InterruptedError` is an
            # `OSError`, so without this branch it would be read as an
            # ordinary refusal -- and the operator's Ctrl-C would be turned
            # into "the pool directory cannot be locked". There is no
            # descriptor yet, so there is nothing to let go of: the
            # interrupt goes on its way, and the pool is not locked.
            raise
        except OSError as error:
            raise AgentAccountError(
                f"cannot lock the pool directory {directory} ({error.strerror or error}): one "
                "retirement at a time is what keeps the slot files' modes true, so a pool that "
                "cannot be locked cannot be retired"
            ) from error
        # THE DESCRIPTOR IS OURS FROM HERE ON, AND THE RETIREMENT OWNS IT.
        # A cleanup that could not close it must not leave it open with
        # nobody left to close it -- and a pool that is left locked is a pool
        # that nobody may use. So the descriptor is given to the retirement
        # BEFORE anything that may fail, and every way out of here lets go
        # of it through the retirement, which asks the kernel whose number
        # it is before it closes it.
        self._pool = descriptor
        self._pool_directory = directory
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except InterruptedError as interrupt:
            # AN INTERRUPT LANDED IN THE LOCK. `InterruptedError` is an
            # `OSError`, so without this branch it would be read as an
            # ordinary refusal -- and the operator's Ctrl-C would be turned
            # into a pool-lock refusal. The descriptor is let go of HERE, so
            # that the pool is not left locked by a retirement that never
            # went on -- and the interrupt goes on its way.
            leftover = self._let_go_of_the_pool()
            if leftover is not None:
                interrupt.add_note(leftover)
            self._raise_the_failure(interrupt)
        except OSError as error:
            leftover = self._let_go_of_the_pool()
            refusal = None
            if error.errno in (errno.EACCES, errno.EAGAIN):
                refusal = AgentAccountError(
                    f"the shared pool is already being retired — the pool directory {directory} is "
                    "locked by another retirement, and two retirements at once would put the slot "
                    "files' modes back in the wrong order. Wait for the other one to finish and try "
                    "again."
                )
            else:
                refusal = AgentAccountError(
                    f"cannot lock the pool directory {directory} ({error.strerror or error}): one "
                    "retirement at a time is what keeps the slot files' modes true, so a pool that "
                    "cannot be locked cannot be retired"
                )
            if leftover is not None:
                refusal.add_note(leftover)
            self._raise_the_failure(refusal, error)
        except BaseException as failure:
            # AN INTERRUPT LANDED IN THE LOCK. The descriptor is closed here,
            # so that the pool is not left locked by a retirement that never
            # went on -- and the interrupt goes on its way. A close that was
            # INTERRUPTED may not have closed anything, and that is said
            # rather than raised: the interrupt keeps its place, and the
            # operator is told that the lock may still be held.
            leftover = self._let_go_of_the_pool()
            if leftover is not None:
                failure.add_note(leftover)
            self._raise_the_failure(failure)
        try:
            identity = identity_of(os.fstat(descriptor))
        except InterruptedError as interrupt:
            # AN INTERRUPT LANDED IN THE IDENTITY READ. `InterruptedError`
            # is an `OSError`, so without this branch it would be read as
            # an ordinary refusal -- and the operator's Ctrl-C would be
            # turned into a refusal to tell the pool apart. The lock is
            # already taken, and the descriptor is let go of here, so that
            # the pool is not left locked by a retirement that never went on
            # -- and the interrupt goes on its way. The identity is not
            # known, so the retirement does not go on either: it has not
            # proved which directory it locked, and it will not put modes
            # back on a pool it may not own.
            leftover = self._let_go_of_the_pool()
            if leftover is not None:
                interrupt.add_note(leftover)
            self._raise_the_failure(interrupt)
        except OSError as error:
            # THE IDENTITY OF THE POOL'S DIRECTORY COULD NOT BE READ. The
            # retirement cannot prove which directory it locked, so it does
            # not go on: the descriptor is let go of HERE, and the lock goes
            # with it -- a descriptor left open would hold the lock for
            # good, and a retirement that cannot prove the pool it locked
            # would put modes back on a pool it may not own.
            # The descriptor could not be let go of either: the retirement
            # keeps it, a later release tries again, and the operator is
            # told by the note below.
            leftover = self._let_go_of_the_pool()
            refusal = AgentAccountError(
                f"cannot tell the pool directory {directory} apart ({error.strerror or error}): the "
                "retirement cannot prove which directory it locked, and it will not put modes back "
                "on a pool it may not own"
            )
            if leftover is not None:
                refusal.add_note(leftover)
            self._raise_the_failure(refusal, error)
        except BaseException as failure:
            # AN INTERRUPT LANDED IN THE IDENTITY READ. The lock is already
            # taken, and the descriptor is let go of here, so that the pool
            # is not left locked by a retirement that never went on -- and the
            # interrupt goes on its way. The identity is not known, so the
            # retirement does not go on either: it has not proved which
            # directory it locked, and it will not put modes back on a pool
            # it may not own. A close that was INTERRUPTED may not have
            # closed anything, and that is said rather than raised.
            leftover = self._let_go_of_the_pool()
            if leftover is not None:
                failure.add_note(leftover)
            self._raise_the_failure(failure)
        self._pool_identity = identity

    def _let_go_of_the_pool(self) -> str | None:
        """Let go of the pool's lock, and say what could not be done.

        THE DESCRIPTOR IS LET GO OF THROUGH THE RETIREMENT. The lock is
        taken on the pool's own directory, and a descriptor left open would
        hold that lock for good -- so every way out of the lock lets go of
        it here, and the retirement keeps the ownership while it is not
        sure: a release that could not answer whose number it is keeps
        the descriptor, so that a later release can try again, and a
        release that knows the number is another file's does not close it.

        THE FAILURE THAT IS ON ITS WAY KEEPS ITS PLACE. The cleanup is not
        allowed to replace the failure -- and a cleanup that could not be
        done is said as a note of it, so that the operator is told that the
        lock may still be held.
        """
        try:
            failures = self.release()
        except (InterruptedError, KeyboardInterrupt) as interrupt:
            # AN INTERRUPT LANDED IN THE RELEASE. It is not a cleanup
            # failure, and it is not swallowed: it is KEPT on the
            # retirement, and the caller raises the failure that is on its
            # way WITH it: the interrupt stays an exception, and it does
            # not become a note of the failure -- and the failure keeps its
            # place, because the release is not allowed to replace it.
            #
            # The pool's directory was let go of by the release: the
            # release lets go of it whatever happened, and a problem that
            # is found there is in the retirement's own report -- unless
            # the release was interrupted before it could let go of the
            # directory, and the ownership is kept: then the lock may
            # still be held, and that is said.
            self._remember_the_interrupt(interrupt)
            if self._pool is not None:
                return (
                    "the pool's directory could not be let go of, so its lock may still be held"
                )
            return None
        except BaseException as error:
            return (
                f"the pool's directory could not be let go of ({error}), so its lock may still be "
                "held"
            )
        if not failures:
            return None
        return "; ".join(f"{path}: {problem}" for path, problem in failures)

    def _close_the_files(self) -> None:
        """Make the files owner-only, so no participant can open them.

        Every file is opened ONCE, through the protocol that opens a file for
        this tool — no symlink is followed, no pipe is waited for, and the
        file that answers the open is the file that is changed:

        * `chmod` and `open` both FOLLOW a symlink, so a slot file that is a
          link would have its TARGET changed and opened — as root. The link
          is refused instead, and the kernel refuses it too, even when it
          appears between the check and the open;
        * a FIFO would BLOCK the open for as long as nobody writes to it, so
          the retirement would hang where it has to refuse. The file that
          answers the open has to be a plain file, and it is looked at
          through the descriptor: the check and the change are the same
          file;
        * the mode is read from the descriptor and written back to it, so
          there is no path left to re-resolve and no window between the
          check and the change.

        THE INTENT IS RECORDED BEFORE THE MODE IS CHANGED. The journal has
        to name a slot that is closed — a file nobody may open is a slot the
        pool lost, and a journal that does not name it cannot explain that.
        So the record is written first, and it is taken back only when the
        change provably did not happen: the file is still the one the record
        named, and it still carries the mode it had. In any doubt the record
        stays, and the run ends with an error.

        The descriptor is opened for READING, which is all the retirement
        needs: `flock` is an advisory lock and does not care how the file was
        opened, and the mode is changed through the descriptor. So a slot
        file that is not writable — a mode an operator tightened — is still
        retired, exactly as before.

        AND A FAILURE ON THE SECOND FILE IS A FAILURE LIKE ANY OTHER. The
        mode of every file is put back when the retirement is given up, so
        the files that were closed before the failure are opened again — and
        the file whose `fdopen` failed has its mode put back through the
        descriptor it was closed on, BEFORE that descriptor goes away. A
        retirement that gave up on the second file and left the first one
        closed to new participants would take a slot out of the pool without
        taking the pool apart.
        """
        for path in self.paths:
            if not _is_a_plain_file(path):
                self.release()
                raise AgentAccountError(
                    f"{path} is not a regular file — a slot file has to be a plain file, and this one "
                    "cannot be retired: `chmod` and `open` follow a symlink, so the retirement would "
                    "change the mode of, and open, whatever it points at"
                )
            try:
                descriptor, info = open_a_plain_file(path)
            except InterruptedError as interrupt:
                # AN INTERRUPT LANDED IN THE OPEN. `InterruptedError` is an
                # `OSError`, so without this branch the operator's Ctrl-C
                # would be read as "cannot close this file to new
                # participants". The descriptor is not ours -- the open
                # did not answer -- so there is nothing to let go of: the
                # pool is let go of, and the interrupt goes on its way.
                try:
                    self.release()
                except (InterruptedError, KeyboardInterrupt) as cleanup:
                    # AN INTERRUPT LANDED IN THE CLEANUP. It is not a note:
                    # the interrupt that is on its way KEEPS ITS PLACE, and
                    # the one that landed in the cleanup is raised as its
                    # cause -- so that both are exceptions.
                    raise interrupt from cleanup
                except BaseException as cleanup:
                    interrupt.add_note(
                        f"the retirement could not let go of everything it held: {cleanup}"
                    )
                raise
            except NotAPlainFile as error:
                self.release()
                raise AgentAccountError(
                    f"{path} is not a regular file — a slot file has to be a plain file, and this "
                    "one cannot be retired: the retirement changes the mode of, and opens, whatever "
                    "it answers with"
                ) from error
            except CouldNotBeLookedAt as error:
                self.release()
                raise AgentAccountError(
                    f"cannot look at {path} ({error}): the file has to be read before it can be "
                    "closed to new participants"
                ) from error
            except OSError as error:
                self.release()
                raise AgentAccountError(
                    f"cannot close {path} to new participants ({error.strerror or error}): the file "
                    "has to be closed before it can be taken away, or a participant may open it in the "
                    "gap and wait for a lock nobody will ever give it"
                ) from error
            # FROM HERE THE DESCRIPTOR IS OURS, AND SO IS THE POOL. Whatever
            # happens below -- a refusal, an error, or an interrupt -- the
            # descriptor is closed and the pool is let go of before the
            # failure goes on its way. A cleanup that could FAIL would leave
            # a descriptor open with nobody left to close it, and a pool
            # locked by a retirement that gave up: so the cleanup is not left
            # to the last thing that happens, and a failure of the cleanup
            # does not replace the failure that is on its way.
            try:
                self._close_the_slot(path, descriptor, info)
            except BaseException as failure:
                # THE DESCRIPTOR AND THE POOL ARE TWO OBLIGATIONS, AND
                # NEITHER IS LEFT TO THE LAST THING THAT HAPPENS. A close
                # that was INTERRUPTED is not a close that happened, so the
                # number may still be open -- but that may not take the
                # place of the failure that is on its way, and it may not
                # skip the release of the pool either.
                leftover = close_without_failing(descriptor, self._remember_the_interrupt)
                if leftover is not None:
                    failure.add_note(leftover)
                    # THE DESCRIPTOR IS GIVEN TO THE RETIREMENT. The list
                    # is the only thing that remembers an open descriptor,
                    # and this one may still be open: so the retirement
                    # takes it over, and the release -- which asks the
                    # kernel whose number it is -- is what lets go of it.
                    self._keep_the_descriptor(path, descriptor, info)
                try:
                    self.release()
                except (InterruptedError, KeyboardInterrupt) as cleanup:
                    # AN INTERRUPT LANDED IN THE CLEANUP. It is not a note:
                    # the failure that is on its way KEEPS ITS PLACE, and
                    # the interrupt is raised as its cause -- so that both
                    # are exceptions, and neither of them is swallowed.
                    raise failure from cleanup
                except BaseException as cleanup:
                    failure.add_note(
                        f"the retirement could not let go of everything it held: {cleanup}"
                    )
                raise

    def _keep_the_descriptor(
        self, path: Path, descriptor: int, info: os.stat_result
    ) -> None:
        """Give the retirement a descriptor that may still be open.

        THE LIST IS THE ONLY THING THAT REMEMBERS AN OPEN DESCRIPTOR. A
        descriptor that is closed here and forgotten may still be open when
        the close was interrupted -- and then nobody is left to close it.
        So the number is given to the retirement as a handle, and the
        release is what lets go of it: the kernel is asked whose number it
        is, and a number that is not this file's any more is not closed
        again.
        """
        try:
            handle = os.fdopen(descriptor, "rb")
        except OSError:
            # THE NUMBER IS NOT A DESCRIPTOR ANY MORE. The close did go
            # through after all, and there is nothing left to close.
            return
        except BaseException:
            # THE HANDLE COULD NOT BE MADE, AND THE NUMBER IS NOT GIVEN TO
            # ANYBODY. It is closed once more -- carefully -- and the fact
            # that it may still be open is said by the caller.
            close_without_failing(descriptor, self._remember_the_interrupt)
            return
        self._files.append((handle, mode_of(info), path, identity_of(info)))

    def _close_the_slot(self, path: Path, descriptor: int, info: os.stat_result) -> None:
        """Close ONE slot file to new participants, and hold it open for us.

        The descriptor is ours, and the caller closes it and lets go of the
        pool whatever happens here: so every step of this method may fail,
        and every failure is a failure of the retirement.

        THE INTENT IS RECORDED BEFORE THE MODE IS CHANGED. A slot that is
        closed and not recorded is a slot nobody can explain, so the record
        is written first — and nothing is changed when it is written, so
        there is nothing to put back if the writing fails.

        THE CHANGE MAY FAIL, AND MAY BE INTERRUPTED. A change that failed is
        a change that provably did not happen, and the record goes back. A
        change that was interrupted may have happened and may not have
        happened, and the question is asked of the file itself, through the
        descriptor that is still open.

        THE HANDLE TAKES THE DESCRIPTOR OVER at the end. It is not a context
        manager: the file has to stay open (and locked) until the playbook
        has removed it.
        """
        original = mode_of(info)
        identity = identity_of(info)
        # THE PIN IS MADE BEFORE THE CHANGE, and it is made through the
        # descriptor that is open: the pin holds the inode of the file that
        # was opened, so the inode cannot be handed out to another file
        # while the journal names ours. A retirement that cannot pin the
        # file does not close it: a closed slot nobody may prove is a slot
        # a rollback cannot explain.
        marker = self._pin_the_file(path, descriptor)
        if self._on_intent is not None:
            # The intent is recorded BEFORE the change: a slot that is closed
            # and not recorded is a slot nobody can explain.
            try:
                self._on_intent(path, original, identity, self._pool_identity, marker)
            except BaseException:
                # The record was not written, so the pin names nothing: it
                # is debris, and debris is swept by the next run.
                claims.drop_pin(self._pins, marker)
                raise
        try:
            os.fchmod(descriptor, RETIRED_MODE)
        except InterruptedError:
            # AN INTERRUPT LANDED IN THE CHANGE. `InterruptedError` is an
            # `OSError`, so without this branch it would be read as an
            # ordinary failure of the change -- and the change would be
            # treated as one that PROVABLY DID NOT HAPPEN, which is a guess:
            # a change that was interrupted may have happened all the same.
            # The descriptor is still open, so the question is ASKED of the
            # file, and the interrupt goes on its way.
            self._the_change_is_unknown(path, descriptor, original, identity)
            raise
        except OSError as error:
            self._the_change_did_not_happen(path, descriptor, original, identity)
            raise AgentAccountError(
                f"cannot close {path} to new participants ({error.strerror or error}): the file "
                "has to be closed before it can be taken away, or a participant may open it in the "
                "gap and wait for a lock nobody will ever give it"
            ) from error
        except BaseException:
            # AN INTERRUPT LANDED IN THE CHANGE. Whether the change happened
            # or not is not known -- but the descriptor is still open, so the
            # question can be ASKED: the file is looked at through the
            # descriptor. If the change happened, the mode is put back
            # through that same descriptor, so that the pool is left whole,
            # and the record goes back with it. If the change did not happen,
            # the record goes back. In any doubt the record STAYS: a file
            # that might be closed is a file a rollback has to be able to
            # open again.
            self._the_change_is_unknown(path, descriptor, original, identity)
            raise
        try:
            # Not a context manager: the file has to stay open (and locked)
            # until the playbook has removed it.
            handle = os.fdopen(descriptor, "rb")
        except InterruptedError:
            # AN INTERRUPT LANDED IN THE OPEN OF THE HANDLE. The mode is
            # ALREADY changed on this descriptor, so it is put back through
            # the descriptor, before the descriptor goes away -- and the
            # interrupt goes on its way, instead of being read as "cannot
            # read this file for the retirement".
            self._the_mode_goes_back(path, descriptor, original)
            raise
        except OSError as error:
            # The mode is ALREADY changed on this descriptor: put it back
            # through the descriptor, before the descriptor goes away — or
            # the file stays closed to new participants for good, and the
            # pool has lost a slot it never took.
            self._the_mode_goes_back(path, descriptor, original)
            raise AgentAccountError(
                f"cannot read {path} for the retirement ({error.strerror or error}): the file has "
                "to be held open until it is taken away, or a participant may open it in the gap "
                "and wait for a lock nobody will ever give it"
            ) from error
        except BaseException:
            self._the_mode_goes_back(path, descriptor, original)
            raise
        try:
            self._files.append((handle, original, path, identity))
        except BaseException:
            # The handle is CLOSED before it is given up on: the list is the
            # only thing that remembers an open handle, and a handle that is
            # not in it is closed by nobody.
            handle.close()
            raise

    def _pin_the_file(self, path: Path, descriptor: int) -> str | None:
        """Pin the file this descriptor names, and return the marker's name.

        THE PIN IS A HARD LINK to the file, in a directory only root may
        write in. It is what makes the closed file PROVABLE later: the link
        holds the inode alive, so the filesystem cannot hand that inode
        number out to another file — and a file that took the slot's place
        is a different inode, and the rollback can say so.

        A RETIREMENT THAT WAS NOT ASKED FOR PINS MAKES NONE, and says so
        with None: the record it writes then names no proof, and a rollback
        reads that as "this cannot be proven" and keeps the file.

        A PIN THAT CANNOT BE MADE IS A REFUSAL, and not a note: the file is
        left exactly as it was found — open to participants, with its mode
        — because a closed slot nobody may prove is a slot nobody may
        explain.
        """
        if self._pins is None:
            return None
        try:
            return claims.pin_a_descriptor(self._pins, descriptor)
        except OSError as error:
            raise AgentAccountError(
                f"cannot pin {path} for the retirement ({error.strerror or error}): the file has "
                "to be provable afterwards, or a rollback cannot tell it from a file that took "
                "its place"
            ) from error

    def _the_change_did_not_happen(
        self, path: Path, descriptor: int, original: int, identity: tuple[int, int]
    ) -> None:
        """The mode could not be changed — so the record of the intent goes back.

        IT GOES BACK ONLY WHEN THE CHANGE PROVABLY DID NOT HAPPEN: the file
        is still the one the record named, and it still carries the mode it
        had. In any doubt the record STAYS: a file that might be closed is a
        file a rollback has to be able to open again, and a record that was
        taken back on a guess cannot explain it.
        """
        try:
            info = os.fstat(descriptor)
        except InterruptedError as interrupt:
            # AN INTERRUPTED LOOK IS NOT A LOOK THAT FAILED. The question
            # -- did the change happen? -- is not answered, so the record
            # is KEPT, and the interrupt is kept on the retirement: it goes
            # on its way when the cleanup is done.
            self._remember_the_interrupt(interrupt)
            self.failures.append(
                (path, f"could not be closed, and the look was interrupted ({interrupt}) — the record is kept")
            )
            return
        except OSError as error:
            self.failures.append(
                (path, f"could not be closed, and could not be looked at ({error}) — the record is kept")
            )
            return
        if (info.st_dev, info.st_ino) != identity:
            self.failures.append(
                (path, "could not be closed, and the file is not the one the record named — the record is kept")
            )
            return
        if (info.st_mode & 0o7777) != original:
            # THE FILE IS THE ONE THE RECORD NAMED, AND IT CARRIES A MODE
            # THAT IS NOT THE MODE IT HAD. Somebody else changed it, and
            # the mode that is there now is not this retirement's to put
            # back -- so the record is KEPT, and the operator is told what
            # the file carries.
            self.failures.append(
                (
                    path,
                    f"could not be closed, and the file carries mode {info.st_mode & 0o7777:04o}, "
                    "which is not the mode it had — the record is kept",
                )
            )
            return
        if self._on_cancelled is not None:
            self._the_record_goes_back(path)

    def _the_change_is_unknown(
        self, path: Path, descriptor: int, original: int, identity: tuple[int, int]
    ) -> None:
        """An interrupt landed in the change -- so it is asked whether it happened.

        The descriptor is still open, so the question can be ASKED of the
        file itself and not guessed at: the file that answers is the file
        the record named, and it carries either the mode it had or the
        retired mode. If it carries the mode it had, the change did not
        happen and the record goes back. If it carries the retired mode,
        the change DID happen, and the mode is put back through this very
        descriptor -- so that the pool is left whole -- and the record goes
        back with it. In any doubt the record STAYS: a file that might be
        closed is a file a rollback has to be able to open again.
        """
        try:
            info = os.fstat(descriptor)
        except InterruptedError as interrupt:
            # AN INTERRUPTED LOOK IS NOT A LOOK THAT FAILED. Whether the
            # change happened is not known, so the record is KEPT, and the
            # interrupt is kept on the retirement: it goes on its way when
            # the cleanup is done.
            self._remember_the_interrupt(interrupt)
            self.failures.append(
                (
                    path,
                    f"the closing of the file was interrupted, and the look was interrupted "
                    f"too ({interrupt}) — the record is kept",
                )
            )
            return
        except OSError as error:
            self.failures.append(
                (
                    path,
                    f"the closing of the file was interrupted, and the file could not be looked at "
                    f"({error}) — the record is kept",
                )
            )
            return
        if (info.st_dev, info.st_ino) != identity:
            self.failures.append(
                (path, "the closing of the file was interrupted, and the file is not the one the record named — the record is kept")
            )
            return
        mode = info.st_mode & 0o7777
        if mode == original:
            # THE CHANGE DID NOT HAPPEN: the file carries the mode it had.
            self._the_record_goes_back(path)
            return
        if mode == RETIRED_MODE:
            # THE CHANGE DID HAPPEN: the mode goes back through the very
            # descriptor the change was made on, so the pool is left whole.
            self._the_mode_goes_back(path, descriptor, original)
            return
        self.failures.append(
            (
                path,
                "the closing of the file was interrupted, and the file carries a mode that is "
                "neither the one it had nor the retired one — the record is kept",
            )
        )

    def _the_mode_goes_back(self, path: Path, descriptor: int, original: int) -> None:
        """The file was closed, and it is opened again — so the record goes back.

        A mode that could NOT be put back is a slot that is still closed to
        new participants: the record stays, and the operator is told.
        """
        try:
            os.fchmod(descriptor, original)
        except InterruptedError as interrupt:
            # AN INTERRUPT LANDED IN THE CHANGE THAT PUTS THE MODE BACK.
            # `InterruptedError` is an `OSError`, so without this branch it
            # would be read as an ordinary failure of the change -- and the
            # operator's Ctrl-C would be swallowed by the report. The mode
            # may or may not be back: so the record is KEPT, the operator is
            # told, and the interrupt goes on its way when the cleanup is
            # done.
            self._remember_the_interrupt(interrupt)
            self.failures.append(
                (path, f"could not be put back ({interrupt}) — the change was interrupted")
            )
            return
        except OSError as error:
            self.failures.append((path, f"could not be put back ({error})"))
            return
        self._the_record_goes_back(path)

    def _the_record_goes_back(self, path: Path) -> None:
        """The record of the intent goes back — and a journal that refuses is TOLD.

        The journal is the tool's own memory of what it did, and a write that
        failed means the record is still there: the file is whole, but the
        journal does not know it, and a rollback would find a record of a
        slot that was never closed. So the problem is KEPT and the operator
        is told — and it is NOT allowed to replace the failure that is
        already on its way: the mode of the file and the lock of the pool do
        not depend on the journal, and they are cleaned up either way.
        """
        if self._on_cancelled is None:
            return
        try:
            self._on_cancelled(path)
        except (InterruptedError, KeyboardInterrupt) as interrupt:
            # AN INTERRUPT LANDED IN THE JOURNAL. It is not a failure of
            # the cleanup and it is not swallowed: the RECORD IS KEPT --
            # the journal does not know that the file was not closed after
            # all, and a record that is thrown away is a record about
            # something that is not there -- and the interrupt is KEPT on
            # the retirement, so that it goes on its way when the cleanup
            # that has to finish is done.
            self._remember_the_interrupt(interrupt)
            self.failures.append(
                (
                    path,
                    "the record of the intent could not be taken back — the run was interrupted, "
                    "so the record is kept",
                )
            )
        except BaseException as error:
            self.failures.append(
                (
                    path,
                    f"the record of the intent could not be taken back ({error}) — the record is kept",
                )
            )

    def _lock_the_files(self) -> None:
        """Take the exclusive lock on every file: a held file is a refusal."""
        for path, (handle, _, _, _) in zip(self.paths, self._files, strict=True):
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except InterruptedError:
                # AN INTERRUPT LANDED IN THE LOCK. `InterruptedError` is an
                # `OSError`, so without this branch it would be read as an
                # ordinary refusal -- "the pool cannot be retired while a
                # participant holds it" -- and the operator's Ctrl-C would
                # be turned into a refusal. The retirement does not go on,
                # and the interrupt goes on its way: the caller lets go of
                # the pool before it does.
                raise
            except OSError as error:
                raise AgentAccountError(
                    f"the shared pool cannot {self.action} while {path.name} is in use — a participant "
                    "holds it, and taking the file away now would leave that build counting against a "
                    "slot nobody can see. Stop the builds that use the pool and try again."
                ) from error

    def _prove_it_is_empty(self) -> None:
        """Nobody has any of the files open, and nobody is waiting for one.

        The SAME predicate the read-only preflight asks — `prove_the_pool_is_free`
        — so the question a rollback asks before it changes anything and the
        question the removal asks are literally the same question.
        """
        prove_the_pool_is_free(self.paths, self.action)

    def release(self) -> list[tuple[Path, str]]:
        """Let go of the files, and put their modes back.

        The modes go back because a retirement that did not happen must not
        leave a slot closed: the file is still there, and a closed file is a
        slot no participant may take.

        They go back BEFORE the lock is let go, so the file is openable
        again while nobody can take it yet: a participant that was waiting
        for the lock gets it the moment the lock is released, and not before
        the file is the file it was.

        AND A MODE IS PUT BACK ONLY WHILE THE FILE STILL CARRIES THE RETIRED
        MODE. The retirement changed the mode, so the mode it finds at this
        point is the one it set — and a file that carries any other mode was
        changed by somebody else (or by another retirement, which the pool's
        own lock keeps out), and overwriting that would put a mode on the
        file that nobody asked for. The retired mode is the only one this
        retirement may put back.

        AND A MODE IS PUT BACK ONLY ON THE FILE THIS RETIREMENT NAMED. The
        number the handle holds may be the number of another file by the time
        the release comes -- the close before it let go of the number, and the
        kernel handed it out again -- and a mode put back through it would
        change a file that has nothing to do with this retirement. So the
        file behind the number is looked at, and the answer is compared with
        the identity the retirement recorded when it opened the file: a
        number that is another file's is NOT touched, and the operator is
        told.

        AND A CLOSE THAT FAILED IS REPORTED, AND IT IS NOT TRIED AGAIN. The
        kernel lets go of a descriptor even when the close reports an error,
        and the number it had may be the number of another file by the time
        the next release comes: closing that number again would close a file
        that has nothing to do with this retirement. So the close is tried
        ONCE, the problem is kept, and every release that follows reports
        it — the operator has to know that a close failed, and the process
        goes on to its end. The error is NOT a proof that the file is still
        held open: the descriptor is let go of even then, and what the error
        may mean is a writeback that failed.

        AND THE POOL'S LOCK IS NOT REPORTED AS HELD AFTER THE DIRECTORY WAS
        CLOSED. The lock is let go of by the closing of the directory, and
        the kernel lets go of the descriptor even when the close reports an
        error: the unlock failed, and the pool is not locked. The operator
        is not sent to a lock that is not there -- but the unlock that
        failed is still REPORTED, because a release that swallowed it would
        look exactly like a release that succeeded.

        AND A DESCRIPTOR THAT IS NOT OPEN ANY MORE IS NOT A PROBLEM. `EBADF`
        says the number is not a descriptor, and a file object that was
        closed already says the same: there is nothing left to let go of,
        and a report would send the operator after a descriptor that is not
        open.

        AND THE POOL'S DIRECTORY IS ALWAYS CLOSED. The unlock is tried
        first, and the close of the directory happens whatever the unlock
        did: a release that gave up on the directory would leave it open,
        and the lock it holds would never be let go of.

        AND THE KERNEL DECIDES WHETHER A DESCRIPTOR IS STILL OURS. The handle
        of a slot file stays in the list until the kernel says the number is
        not a descriptor any more, and the number of the pool's directory
        stays where it is until the directory is closed: an interrupt
        between taking a descriptor out of the list and closing it would
        leave a descriptor open with nobody left to close it, and a pool
        whose number was forgotten before the close would hold its lock for
        good. So the ownership of a descriptor is given up only after the
        close that lets go of it -- and a close that was INTERRUPTED is not
        a close that happened: the handle stays in the list, and the next
        release asks the kernel again, because the kernel is the only one
        that knows.

        AND THE POOL'S NUMBER IS CHECKED BEFORE IT IS CLOSED. The number may
        be the number of another file by the time the release comes, so the
        directory behind the number is looked at first, and the number is
        closed only when it is still the directory the lock was taken on.

        AND A CLOSE THAT WAS INTERRUPTED IS ASKED ABOUT AGAIN, NOT TRIED
        AGAIN. An interrupt inside a close says nothing about whether the
        descriptor went away, so the kernel is asked: a number that is not a
        descriptor any more is not closed again -- it may be the number of
        another file by the time the next release comes -- and a number that
        is still this file's IS closed, because the file is still open and
        still ours.
        """
        failures: list[tuple[Path, str]] = []
        try:
            try:
                # THE LIST KEEPS THE HANDLE UNTIL THE CLOSE IS DONE. Every
                # handle is walked ONCE: a handle that could not be closed
                # stays in the list for a later release, and the walk goes
                # on to the next one -- the others must be let go of too.
                for handle, mode, path, identity in reversed(list(self._files)):
                    try:
                        self._put_the_mode_back(handle, mode, path, identity, failures)
                    except BaseException:
                        # THE MODE-BACK DID NOT FINISH. An interrupt landed
                        # in the middle of it, so the mode may still be the
                        # retired one -- and the slot is closed to new
                        # participants until the rollback puts it back. It
                        # is said, and the interrupt goes on its way.
                        failures.append((path, "could not be put back — the run was interrupted"))
                        raise
                    finally:
                        # THE HANDLE IS CLOSED WHATEVER HAPPENED ABOVE. An
                        # interrupt BEFORE the close would leave the
                        # descriptor open -- and the handle is still in the
                        # list, so a later release can close it.
                        self._close_the_handle(handle, path, identity, failures)
            finally:
                # THE POOL IS LET GO OF WHATEVER HAPPENED ABOVE. An interrupt
                # in the loop must not leave the pool's lock held: the
                # directory is closed, and the lock goes with it.
                self._release_the_pool(failures)
        finally:
            # The report is kept even when the release was INTERRUPTED: the
            # problems that were found are the operator's, and an interrupt is
            # not a reason to lose them.
            self.failures.extend(failures)
        return self.failures

    def _put_the_mode_back(
        self,
        handle: IO[bytes],
        mode: int,
        path: Path,
        identity: tuple[int, int] | None,
        failures: list[tuple[Path, str]],
    ) -> None:
        """Put the mode of one slot file back, and say what could not be done.

        THE DESCRIPTOR IS PROVED BEFORE THE MODE IS PUT BACK. The number the
        handle holds may be the number of another file by the time the
        release comes -- the close before it let go of the number, and the
        kernel handed it out again -- and a mode put back through it would
        change a file that has nothing to do with this retirement. So the
        file behind the number is looked at, and the answer is compared with
        the identity the retirement recorded when it opened the file: a
        number that is another file's is NOT touched.
        """
        if getattr(handle, "closed", False):
            # THE FILE OBJECT IS CLOSED ALREADY. The mode goes back BEFORE
            # the close, so a file object that is closed has had its mode put
            # back already -- and there is no descriptor left to put a mode
            # back through. Nothing is said about it: there is nothing wrong
            # with it.
            return
        try:
            descriptor = handle.fileno()
        except ValueError:
            # The file object is closed already: there is no descriptor,
            # and no mode to put back through it.
            failures.append((path, "could not be looked at — the descriptor is not open any more, "
                            "so the mode was not put back"))
            return
        try:
            info = os.fstat(descriptor)
        except InterruptedError as interrupt:
            # A LOOK THAT WAS INTERRUPTED IS NOT A LOOK THAT FAILED. The
            # interrupt is kept on the retirement and goes on its way when
            # the cleanup is done -- and the mode is not put back, because
            # the file could not be looked at.
            self._remember_the_interrupt(interrupt)
            failures.append((path, f"could not be looked at ({interrupt}) — the look was interrupted"))
            return
        except (OSError, ValueError) as error:
            failures.append((path, f"could not be looked at ({error})"))
            return
        if identity is not None and (info.st_dev, info.st_ino) != identity:
            failures.append(
                (path, "the descriptor is another file's now — the mode was not put back")
            )
            return
        current = stat.S_IMODE(info.st_mode)
        if current == mode:
            # It already carries the mode it had: there is nothing to put
            # back, and nothing that could have gone wrong.
            return
        if current == RETIRED_MODE:
            try:
                os.fchmod(descriptor, mode)
            except InterruptedError as interrupt:
                # AN INTERRUPT LANDED IN THE CHANGE THAT PUTS THE MODE
                # BACK. `InterruptedError` is an `OSError`, so without this
                # branch it would be read as an ordinary failure of the
                # change -- and the operator's Ctrl-C would be swallowed by
                # the report. The mode may or may not be back: so it is
                # said, and the interrupt is kept on the retirement: it goes
                # on its way when the cleanup is done.
                self._remember_the_interrupt(interrupt)
                failures.append(
                    (path, f"could not be put back ({interrupt}) — the change was interrupted")
                )
                return
            except (OSError, ValueError) as error:
                failures.append((path, f"could not be put back ({error})"))
            return
        failures.append(
            (path, f"carries mode {current:04o}, which this retirement did not set")
        )

    def _close_the_handle(
        self,
        handle: IO[bytes],
        path: Path,
        identity: tuple[int, int] | None,
        failures: list[tuple[Path, str]],
    ) -> bool:
        """Close one slot file, and say what could not be done.

        THE KERNEL DECIDES WHETHER THE DESCRIPTOR IS STILL OURS. The handle
        stays in the list until the kernel says the number is not a
        descriptor any more: a handle given up on BEFORE the close is a
        descriptor nobody is left to close, and a handle given up on after a
        close that DID NOT HAPPEN is a descriptor that stays open for good.
        So the number is looked at first, the close is tried, and the number
        is looked at again: gone means the handle is let go of, still ours
        means the handle STAYS in the list and a later release tries again.

        A CLOSE THAT FAILED IS NOT TRIED AGAIN WHEN THE KERNEL LET GO OF THE
        DESCRIPTOR: the number it had may be the number of another file by
        the time the next release comes, and closing that number again would
        close a file that has nothing to do with this retirement. When the
        descriptor is STILL OPEN after a close that failed, the close IS
        tried again -- the file is still ours and still open.

        AND A CLOSE THAT FAILED AND A QUESTION THAT COULD NOT BE ANSWERED
        KEEPS THE OWNERSHIP TOO. The kernel would not say whose number it
        is, so it is not closed again -- the number may be another file's --
        and the handle stays in the list, so that a later release asks the
        kernel again. A handle given up on here would be a descriptor that
        nobody is left to close.

        AN INTERRUPT IS NOT A CLOSE THAT HAPPENED. The handle stays in the
        list, and the kernel is asked again by the next release: it is the
        only one that knows whether the descriptor went away.

        The answer is whether the handle was let go of: True when it is out
        of the list, False when it is still ours and still open.
        """
        verdict = self._whose_handle_is_this(handle, identity, path, failures)
        if verdict == NUMBER_GONE:
            # THE NUMBER IS NOT A DESCRIPTOR ANY MORE. There is nothing left
            # to close, and closing the number would close somebody else's
            # file.
            self._forget_the_slot(handle)
            return True
        if verdict == NUMBER_ANOTHER:
            # THE NUMBER IS ANOTHER FILE'S. It is not closed: the file this
            # retirement opened is gone, and closing the number would close
            # somebody else's file.
            self._forget_the_slot(handle)
            failures.append(
                (path, "could not be closed, and the file is not the one the record named — the record is kept")
            )
            return True
        if verdict == NUMBER_UNKNOWN:
            # THE QUESTION WAS NOT ANSWERED. The descriptor is not closed --
            # it may be another file's -- and the ownership is KEPT, so that
            # a later release can try again. The operator is told.
            failures.append(
                (path, "the file could not be looked at, so it was not closed and may still be open")
            )
            return False
        try:
            handle.close()
        except (InterruptedError, KeyboardInterrupt) as interrupt:
            # AN INTERRUPT LANDED IN THE CLOSE. `InterruptedError` IS an
            # `OSError`, so without this branch it would be read as an
            # ordinary close failure -- and the operator's Ctrl-C would be
            # lost. A CLOSE THAT WAS INTERRUPTED IS NOT A CLOSE THAT
            # HAPPENED: the kernel may not have let go of the number, and
            # nobody but the kernel knows -- so the kernel is asked again,
            # and the handle stays in the list unless the kernel says the
            # number is gone. The interrupt is KEPT: it goes on its way
            # when the cleanup is done.
            self._remember_the_interrupt(interrupt)
            verdict = self._whose_handle_is_this(handle, identity, path, failures)
            if verdict == NUMBER_OURS:
                failures.append(
                    (
                        path,
                        "could not be closed — the close was interrupted, and the descriptor is "
                        "still open",
                    )
                )
                return False
            if verdict == NUMBER_UNKNOWN:
                failures.append(
                    (
                        path,
                        "could not be closed — the close was interrupted, and the file could not "
                        "be looked at, so it may still be open",
                    )
                )
                return False
            failures.append(
                (
                    path,
                    "could not be closed — the close was interrupted, and the descriptor was "
                    "let go of all the same",
                )
            )
            self._forget_the_slot(handle)
            return True
        except (OSError, ValueError) as error:
            # A CLOSE THAT FAILED IS REPORTED ONCE. A descriptor that is NOT
            # open any more is not a problem: there is nothing left to let
            # go of. What the kernel says afterwards is part of the SAME
            # report -- one close, one problem -- and not a second one.
            said = not (descriptor_is_already_gone(error) or the_file_object_is_closed_already(error))
            verdict = self._whose_handle_is_this(handle, identity, path, failures)
            if verdict == NUMBER_OURS:
                # THE CLOSE REPORTED AN ERROR AND THE DESCRIPTOR IS STILL
                # OPEN. The handle stays in the list, and a later release
                # tries again: the file is still ours and still open.
                if said:
                    failures.append((path, f"could not be closed ({error}), and the descriptor is still open"))
                else:
                    failures.append((path, "could not be closed, and the descriptor is still open"))
                return False
            if verdict == NUMBER_UNKNOWN:
                # THE CLOSE REPORTED AN ERROR AND THE QUESTION COULD NOT BE
                # ANSWERED. The number is not known to be anybody else's,
                # and it is not known to be ours either -- so it is NOT
                # closed again, and the ownership is KEPT: the handle stays
                # in the list, and a later release asks the kernel again.
                # Forgetting it here would leave a descriptor that nobody
                # is left to close.
                if said:
                    failures.append(
                        (path, f"could not be closed ({error}), and the file could not be looked at, "
                              "so it may still be open")
                    )
                else:
                    failures.append(
                        (path, "could not be closed, and the file could not be looked at, "
                              "so it may still be open")
                    )
                return False
            if said:
                # THE CLOSE REPORTED AN ERROR, AND THE DESCRIPTOR WAS LET
                # GO OF ALL THE SAME. The kernel closes the number even when
                # the close says so, so the operator is told what the error
                # may mean -- a writeback that failed -- and not that a
                # descriptor is held open.
                failures.append(
                    (
                        path,
                        f"could not be closed ({error}) — the descriptor was let go of all the "
                        "same, and the error may mean a writeback that failed",
                    )
                )
            self._forget_the_slot(handle)
            return True
        except BaseException:
            # AN INTERRUPT. The close may or may not have happened, so the
            # handle stays in the list and the kernel is asked again.
            raise
        self._forget_the_slot(handle)
        return True

    def _whose_handle_is_this(
        self,
        handle: IO[bytes],
        identity: tuple[int, int] | None,
        path: Path,
        failures: list[tuple[Path, str]],
    ) -> str:
        """Whose number this is: the file's, nobody's, another file's, or an
        answer that could not be given.

        The number may be the number of another file by the time the release
        comes -- the handle's own number was let go of by somebody else and
        the kernel handed it out again -- and closing that number would close
        a file that has nothing to do with this retirement. So the file
        behind the number is looked at, and the answer is compared with the
        identity the retirement recorded when it opened the file.

        A LOOK THAT FAILED IS NOT AN ANSWER: the number is neither the file's
        nor another file's, and the ownership is kept so that a later release
        can try again.
        """
        if getattr(handle, "closed", False):
            # THE FILE OBJECT LET GO OF THE DESCRIPTOR, and it says so
            # itself: a file object that was closed does not own a
            # descriptor any more, and its number may belong to another file
            # by now. So there is nothing to close, and closing the number
            # would close somebody else's file.
            return NUMBER_GONE
        try:
            descriptor = handle.fileno()
        except ValueError:
            # The file object is closed already: the descriptor is gone.
            return NUMBER_GONE
        try:
            current = identity_of(os.fstat(descriptor))
        except InterruptedError as interrupt:
            # A LOOK THAT WAS INTERRUPTED IS ASKED AGAIN. `InterruptedError`
            # is an `OSError`, so without this branch the interrupt would be
            # read as a look that failed -- and the operator's Ctrl-C would
            # be lost, and the ownership of the descriptor would be given up
            # on. The look has no side effect, so the kernel is asked once
            # more: the interrupt is kept on the retirement and goes on its
            # way when the cleanup is done, and the answer is taken from the
            # kernel if the kernel gives it.
            self._remember_the_interrupt(interrupt)
            failures.append(
                (path, f"the file could not be looked at ({interrupt}) — the look was interrupted")
            )
            current, error = _the_kernel_is_asked_again(
                lambda: identity_of(os.fstat(descriptor)), self._remember_the_interrupt
            )
            if current is None:
                if isinstance(error, OSError) and error.errno == errno.EBADF:
                    return NUMBER_GONE
                return NUMBER_UNKNOWN
        except OSError as error:
            if error.errno == errno.EBADF:
                # The number is not a descriptor any more.
                return NUMBER_GONE
            # The question could not be answered: the number is not known to
            # be anybody else's.
            return NUMBER_UNKNOWN
        if identity is not None and current != identity:
            return NUMBER_ANOTHER
        return NUMBER_OURS

    def _forget_the_slot(self, handle: IO[bytes]) -> None:
        """Take the handle out of the list, once it has been closed.

        The handle is taken out by the HANDLE and not by the position: the
        release that closes it is the release that forgets it, and no other
        release may close it a second time.
        """
        for index, (held, _, _, _) in enumerate(self._files):
            if held is handle:
                del self._files[index]
                return

    def _release_the_pool(self, failures: list[tuple[Path, str]]) -> None:
        """Let go of the pool's lock, and of the directory that holds it."""
        try:
            self._release_the_pool_now(failures)
        finally:
            # AN INTERRUPT THAT LANDED IN THE CLEANUP GOES ON ITS WAY --
            # NOW, AND NOT BEFORE. The cleanup is done: the directory was
            # closed, and the lock went with it. The interrupt is not a
            # cleanup failure, and it is not swallowed either.
            interrupt = self._take_the_interrupt()
            if interrupt is not None:
                raise interrupt

    def _release_the_pool_now(self, failures: list[tuple[Path, str]]) -> None:
        """Let go of the pool's lock, and of the directory that holds it."""
        if self._pool is None:
            return
        descriptor = self._pool
        # The directory the lock was taken on is kept WITH the descriptor: the
        # paths of the retirement may have changed since, and the release has
        # to name the right directory. It is the NAME the lock was taken on,
        # and not a proof of what the name points at now: a directory that was
        # replaced since is named by the name the lock was taken on.
        directory = self._pool_directory
        if directory is None:
            directory = self.paths[0].parent if self.paths else Path('.')
        verdict = self._whose_number_is_this(descriptor, directory, failures)
        if verdict == NUMBER_GONE:
            # THE NUMBER IS NOT A DESCRIPTOR ANY MORE. There is nothing left
            # to let go of, and the lock went away with the descriptor it was
            # taken on.
            self._forget_the_pool()
            return
        if verdict == NUMBER_ANOTHER:
            # THE NUMBER IS ANOTHER FILE'S. It is not unlocked and not
            # closed: the lock went away with the descriptor this retirement
            # had, and closing the number would close somebody else's file.
            self._forget_the_pool()
            return
        if verdict == NUMBER_UNKNOWN:
            # THE QUESTION WAS NOT ANSWERED. The number is not closed -- it
            # may be another file's -- and the ownership is KEPT, so that a
            # later release can try again: a release that gave the
            # descriptor up would hold the lock for good. The operator is
            # told that the lock may still be held.
            failures.append(
                (
                    directory,
                    "the pool's directory could not be looked at, so it was not closed and "
                    "the lock may still be held",
                )
            )
            return
        unlock_error: Exception | None = None
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            except InterruptedError as interrupt:
                # AN INTERRUPT LANDED IN THE UNLOCK. `InterruptedError` is
                # an `OSError`, so it would be swallowed by the branch below
                # -- and the operator's Ctrl-C would be lost. It is kept on
                # the retirement and goes on its way when the cleanup is
                # done: the directory is closed all the same, because the
                # close is what lets go of the lock.
                self._remember_the_interrupt(interrupt)
                unlock_error = interrupt
            except Exception as error:
                # The unlock may fail in more ways than one, and none of them
                # may keep the directory from being closed: a release that
                # gave up on the directory would leave it open, and the lock
                # it holds would never be let go of. An INTERRUPT is not one of
                # them: it is not swallowed, it goes on its way -- but the
                # report of what was found is kept all the same.
                unlock_error = error
        finally:
            try:
                verdict = self._close_the_pool(descriptor, directory, failures)
            except InterruptedError as error:
                # A CLOSE THAT WAS INTERRUPTED IS NOT A CLOSE THAT HAPPENED.
                # The kernel may not have let go of the number, and nobody
                # but the kernel knows: so the number is ASKED about again,
                # and the ownership is kept unless the kernel says the
                # number is gone or is another file's. A release that gave
                # the number up here would hold the lock for good.
                failures.append(
                    (
                        directory,
                        f"the pool's directory could not be closed ({error}) — the close was "
                        "interrupted, so the descriptor may still be open",
                    )
                )
                verdict = self._whose_number_is_this(descriptor, directory, failures)
                if verdict == NUMBER_OURS:
                    # The number is still the pool's and still open: the
                    # ownership is KEPT, so that a later release asks the
                    # kernel again.
                    verdict = NUMBER_UNKNOWN
            except (OSError, ValueError) as error:
                # The same reason as for a slot file: the number of the
                # descriptor may belong to somebody else by now, and it is
                # not closed again.
                verdict = NUMBER_OURS
                if not descriptor_is_already_gone(error):
                    failures.append(
                        (
                            directory,
                            f"the pool's directory could not be closed ({error}) — the descriptor "
                            "was let go of all the same, and the error may mean a writeback that failed",
                        )
                    )
            if verdict != NUMBER_UNKNOWN:
                # THE DESCRIPTOR IS FORGOTTEN ONLY AFTER THE CLOSE WAS
                # DONE. The number is kept while the close is protected: an
                # interrupt before the close would let go of a lock that a
                # later release has to close, and a release that forgot the
                # number would leave the lock held for good.
                self._forget_the_pool()
        if unlock_error is not None:
            # THE LOCK IS NOT HELD AFTERWARDS. Closing the directory lets go
            # of the lock, and the kernel lets go of the descriptor even when
            # the close reports an error: the unlock failed, and that is said
            # -- but the pool is not locked, and the operator is not sent to a
            # lock that is not there.
            failures.append(
                (
                    directory,
                    f"the pool's lock could not be released explicitly ({unlock_error}), but "
                    "the closing of the directory lets go of it",
                )
            )

    def _close_the_pool(
        self, descriptor: int, directory: Path, failures: list[tuple[Path, str]]
    ) -> str:
        """Close the pool's directory, if it is still the one that was locked.

        THE NUMBER IS CHECKED AGAINST THE IDENTITY FIRST. The descriptor was
        let go of when the unlock failed, and the number may be the number of
        another file by now: closing that number again would close a file
        that has nothing to do with this retirement. So the directory that is
        behind the number is looked at, and the number is closed only when it
        is still the directory the lock was taken on.
        """
        verdict = self._whose_number_is_this(descriptor, directory, failures)
        if verdict != NUMBER_OURS:
            return verdict
        os.close(descriptor)
        return NUMBER_OURS

    def _whose_number_is_this(
        self, descriptor: int, directory: Path, failures: list[tuple[Path, str]]
    ) -> str:
        """Whose number this is: the pool's, nobody's, another file's, or
        an answer that could not be given.

        The number may be the number of another file by the time the release
        comes, and closing that number would close a file that has nothing to
        do with this retirement. So the directory behind the number is looked
        at, and the answer is compared with the identity the lock was taken
        on. A LOOK THAT FAILED IS NOT AN ANSWER: the number is neither the
        pool's nor another file's, and the ownership is kept so that a later
        release can try again.
        """
        identity = self._pool_identity
        if identity is None:
            return NUMBER_OURS
        try:
            current = identity_of(os.fstat(descriptor))
        except InterruptedError as interrupt:
            # A LOOK THAT WAS INTERRUPTED IS ASKED AGAIN. `InterruptedError`
            # is an `OSError`, so without this branch the interrupt would be
            # read as a look that failed -- and the operator's Ctrl-C would
            # be lost. The look has no side effect, so the kernel is asked
            # once more: the interrupt is kept on the retirement and goes on
            # its way when the cleanup is done, and the answer is taken from
            # the kernel if the kernel gives it.
            self._remember_the_interrupt(interrupt)
            failures.append(
                (
                    directory,
                    f"the pool's directory could not be looked at ({interrupt}) — the look was "
                    "interrupted",
                )
            )
            current, error = _the_kernel_is_asked_again(
                lambda: identity_of(os.fstat(descriptor)), self._remember_the_interrupt
            )
            if current is None:
                if isinstance(error, OSError):
                    return self._the_number_could_not_be_looked_at(error, directory, failures)
                return NUMBER_UNKNOWN
        except OSError as error:
            return self._the_number_could_not_be_looked_at(error, directory, failures)
        if current != identity:
            failures.append(
                (
                    directory,
                    "the pool's directory was not closed: the number of the descriptor is "
                    "another file's now, and it was not closed again",
                )
            )
            return NUMBER_ANOTHER
        return NUMBER_OURS

    def _the_number_could_not_be_looked_at(
        self, error: OSError, directory: Path, failures: list[tuple[Path, str]]
    ) -> str:
        """What a look that failed says about the number.

        `EBADF` says the number is not a descriptor any more: there is
        nothing to close, and closing the number would close somebody else's
        file. Any other failure says nothing at all about the number: it is
        not known to be anybody else's, so it is not closed again, the
        ownership is kept, and the operator is told.
        """
        if error.errno == errno.EBADF:
            return NUMBER_GONE
        failures.append((directory, f"the pool's directory could not be looked at ({error})"))
        return NUMBER_UNKNOWN

    def _forget_the_pool(self) -> None:
        """Give up the descriptor of the pool's directory, and its name.

        The name goes WITH the descriptor: a release that forgot the
        descriptor would hold the lock for good, and a release that forgot
        the name would name a directory it does not know.
        """
        self._pool = None
        self._pool_identity = None
        self._pool_directory = None
