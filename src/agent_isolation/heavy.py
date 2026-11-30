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

from pathlib import Path

from .config import Config
from .errors import AgentAccountError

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
BUDGET_MODE = 0o644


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
    return [f"slot-{slot}" for slot in range(slots)]


def read_budget(cfg: Config) -> int | None:
    """The slot budget, or None when there is none to read.

    A budget that is missing, unreadable or not a positive number is None
    rather than a default: a default would be a number nobody agreed on, and
    two identities that disagree about the size of the pool are worse than two
    identities that know they do not have one.
    """
    try:
        text = budget_path(cfg).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    try:
        slots = int(text)
    except ValueError:
        return None
    return slots if slots > 0 else None


def shared_environment(cfg: Config) -> dict[str, str] | None:
    """The `heavy` environment both identities use, or None when there is no
    shared pool to use.

    None means "this host has no shared pool": the caller then falls back to a
    private one and says so. It never means "a pool with an unknown size" —
    that is a broken pool, and this refuses it: a budget nobody can read is a
    budget the two identities would disagree about, and two identities that
    disagree about the size of the pool oversubscribe it.
    """
    if not pool_dir(cfg).is_dir():
        return None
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
    """
    if not budget_path(cfg).exists():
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


def existing_slots(cfg: Config) -> list[int]:
    """The slot numbers whose slot file is actually there.

    Only `slot-N` is a slot. The count of those files IS the budget the
    filesystem enforces — `heavy` creates the ones it is missing, so a pool
    with fewer files than its budget would quietly grow to it.
    """
    numbers: list[int] = []
    for entry in pool_dir(cfg).glob("slot-*"):
        suffix = entry.name.removeprefix("slot-")
        if suffix.isdigit():
            numbers.append(int(suffix))
    return sorted(numbers)
