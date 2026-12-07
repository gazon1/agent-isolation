"""An apply that is KILLED at a chosen point, and the host it leaves behind.

A `SIGKILL` cannot be caught, so the tool cannot prepare for one, and no
test that injects an EXCEPTION says anything about it. The only way to know
what a kill leaves behind is to kill a real process and look at the host
afterwards.

So the checkpoints are injected from OUTSIDE the tool: the child process
patches one function of the tool, and that patch kills the process where the
checkpoint is. The tool itself carries no crash-point instrumentation — a
tool that knows where it may be killed is a tool that behaves differently
when it is.

Every checkpoint is a DURABLE BOUNDARY: something was written, or something
was deliberately not. The child runs the whole apply from the start and dies
at ITS checkpoint, so the states the checkpoints leave are comparable.

THE HOST IS A FILE, so a kill does not take it away. The fake account
database lives in memory, and a child that was killed would take the account
it created with it — and the recovery would not see the thing it has to
undo. So the accounts and the ACLs live in a file: the child writes it, the
parent reads it, and the host the recovery sees is the host the killed run
left behind.

ONE CHECKPOINT IS IN THE RECOVERY, NOT IN THE APPLY: the mode of a closed
slot is put back and the record of it is not deleted yet. That boundary
belongs to the rollback, so the child that dies there runs the ROLLBACK —
after an apply that was killed at the checkpoint before it.
"""

from __future__ import annotations

import json
import os
import signal
from pathlib import Path

from agent_isolation import renameat2
from agent_isolation.accounts import GroupEntry, PasswdEntry
from agent_isolation.heavy import PUBLISH_PREFIX, RETIRED_MODE
from agent_isolation.runner import Result
from agent_isolation.state import Journal
from support.builders import make_context

#: The checkpoints a kill can happen at.
CHECKPOINTS = (
    'the staging directory is created',
    'the pending claim is written',
    'the rename is done',
    'between the base and the pool publish',
    'the retirement intent is written',
    'the mode is changed',
    'the snapshots are taken',
    'the sudoers rule is installed',
    'the account is created and the claim is not settled',
    'the ACLs are written and the grants are not recorded',
    'the mode is back and the record is not deleted',
)

#: The checkpoints that happen while the pool directories are published.
THE_PUBLISH_CHECKPOINTS = CHECKPOINTS[:4]

#: The checkpoints that happen while the retirement closes the slot files.
THE_RETIREMENT_CHECKPOINTS = ('the retirement intent is written', 'the mode is changed')

#: The checkpoint that belongs to the RECOVERY: the mode is back and the
#: record of the closed slot is still in the journal.
THE_RECOVERY_CHECKPOINT = "the mode is back and the record is not deleted"

#: The file the fake host's state lives in.
THE_STATE_FILE = "host.json"

#: The ACL entries a path carries when nothing was written to it.
THE_BASE_ENTRIES = ("user::rwx", "group::r-x", "other::r-x")


def kill_here() -> None:
    """Kill this process where it stands: no handler, no cleanup, no finally."""
    os.kill(os.getpid(), signal.SIGKILL)


class TheHostState:
    """The fake host's state that SURVIVES a kill.

    The accounts and the ACLs are here, not in the fake host's memory: a
    child that was killed would take its memory with it, and the recovery
    would meet a host that does not have the account the killed run made.

    The ACLs are TEXT, the way `getfacl` prints them, so the playbook's
    phase 2 can write one and the rollback's restore can put the old one
    back — and both can be looked at.
    """

    def __init__(self, path: Path):
        self.path = path
        self.users: dict[str, list] = {}
        self.groups: dict[str, list] = {}
        self.acls: dict[str, list[str]] = {}
        if path.exists():
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.users = {name: list(entry) for name, entry in saved.get("users", {}).items()}
            self.groups = {name: list(entry) for name, entry in saved.get("groups", {}).items()}
            self.acls = {name: list(entries) for name, entries in saved.get("acls", {}).items()}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps({"users": self.users, "groups": self.groups, "acls": self.acls}),
            encoding="utf-8",
        )

    def add_user(self, name: str, uid: int, gid: int, home: str) -> None:
        self.users[name] = [name, uid, gid, home, "/bin/bash"]
        self.save()

    def add_group(self, name: str, gid: int, members: tuple[str, ...] = ()) -> None:
        self.groups[name] = [name, gid, list(members)]
        self.save()

    def entries_of(self, path: str) -> list[str]:
        """The ACL of a path, as `getfacl` would print it."""
        return list(self.acls.get(path, THE_BASE_ENTRIES))

    def add(self, path: str, entry: str) -> None:
        """Write one ACL entry, the way a `setfacl --modify` would."""
        entries = self.entries_of(path)
        if entry not in entries:
            entries.append(entry)
        self.acls[path] = entries
        self.save()

    def remove(self, path: str, entries: list[str]) -> None:
        """Take entries away, the way a `setfacl -x` would.

        The entries are named by their beginning: `user:agent` takes away
        `user:agent:rwx` too, and the permissions are not part of the name.
        """
        self.acls[path] = [
            entry for entry in self.entries_of(path) if not any(entry.startswith(one) for one in entries)
        ]
        self.save()

    def restore(self, dump: str) -> None:
        """Put a snapshot back: the dump IS the state of the paths it names."""
        for path, entries in _the_sections_of(dump).items():
            self.acls[path] = list(entries)
        self.save()

    def has_an_entry_of(self, name: str) -> bool:
        """Whether any path carries an ACL entry for this identity."""
        return any(f":{name}:" in entry for entries in self.acls.values() for entry in entries)


def _the_sections_of(dump: str) -> dict[str, list[str]]:
    """The paths a `getfacl` dump names, and the entries of each."""
    sections: dict[str, list[str]] = {}
    path = None
    for line in dump.split("\n"):
        if line.startswith("# file: "):
            path = line[len("# file: ") :]
            sections[path] = []
        elif path is not None and line.strip():
            sections[path].append(line.strip())
    return sections


def _the_paths_of(path: str, recursive: bool) -> list[str]:
    """The paths a dump covers: the path itself, and — for a tree — what is under it."""
    if not recursive:
        return [path]
    paths = [path]
    for directory, subdirectories, files in os.walk(path, followlinks=False):
        for name in sorted(subdirectories) + sorted(files):
            paths.append(os.path.join(directory, name))
    return paths


def _the_dump_of(state: TheHostState, path: str, recursive: bool) -> str:
    """The `getfacl` answer for a path, the way the fake host prints it."""
    blocks = []
    for one in _the_paths_of(path, recursive):
        blocks.append(f"# file: {one}\n" + "\n".join(state.entries_of(one)) + "\n")
    return "\n".join(blocks)


def _the_entry_of(grant: dict) -> str:
    """The `getfacl` line one grant writes."""
    prefix = "default:" if grant.get("default") else ""
    tag = {"user": "user", "group": "group"}.get(grant.get("etype", ""), grant.get("etype", ""))
    entity = grant.get("entity", "")
    if grant.get("state") == "absent":
        return f"{prefix}{tag}:{entity}"
    perms = "".join({"r": "r", "w": "w", "X": "x"}.get(bit, "-") for bit in grant.get("permissions", ""))
    return f"{prefix}{tag}:{entity}:{perms}"


def _the_entry_of_a_removal(flag: str) -> str:
    """The `getfacl` line one `-x` takes away."""
    default = flag.startswith("d:")
    if default:
        flag = flag[2:]
    kind, _, name = flag.partition(":")
    tag = {"u": "user", "g": "group"}.get(kind, kind)
    return ("default:" if default else "") + f"{tag}:{name}"


def the_host(root: Path, **kwargs):
    """The fake host a crash run works on, built from the tree's root.

    The parent builds the SAME host for the recovery run, so the two runs
    agree about the machine they are talking about. The state the file holds
    — the accounts and the ACLs — is loaded into it, so the recovery meets
    the host the killed run left behind and not an empty one.
    """
    kwargs.setdefault("dev_home", root / "home")
    kwargs.setdefault("shared_root", root / "shared")
    kwargs.setdefault("agent_home", str(root / "agent"))
    kwargs.setdefault("agent_exists", False)
    kwargs.setdefault("roots", (root / "wt",))
    kwargs.setdefault("common_dir", root / "wt" / ".git")
    kwargs.setdefault("state_dir", str(root / "state"))
    kwargs.setdefault("sudoers_path", str(root / "sudoers"))
    ctx = make_context(**kwargs)
    state = TheHostState(root / THE_STATE_FILE)
    ctx.host_state = state
    for name, entry in state.users.items():
        ctx.accounts.users[name] = PasswdEntry(*entry)
    for name, entry in state.groups.items():
        ctx.accounts.groups[name] = GroupEntry(entry[0], entry[1], tuple(entry[2]))
    _the_host_answers_the_acl(state, ctx)
    return ctx


def _the_host_answers_the_acl(state: TheHostState, ctx) -> None:
    """The fake host answers `getfacl` and `setfacl` from the state file.

    The ACLs of the fake host are TEXT, and they live in the file: so the
    playbook's phase 2 changes them, a kill leaves the change behind, and
    the rollback's restore can be checked against what was there before.
    """
    base = ctx.runner._exec

    def _exec(argv, input_text, capture, timeout=None):
        argv = list(argv)
        if argv[:1] == ["getfacl"]:
            return _the_getfacl_answer(state, argv)
        if argv[:2] == ["setfacl", "--restore=-"]:
            state.restore(input_text or "")
            return Result(0, "", "")
        if argv[:1] == ["setfacl"]:
            state.remove(argv[-1], [_the_entry_of_a_removal(flag) for flag in argv if flag.startswith(("u:", "g:", "d:"))])
            return Result(0, "", "")
        return base(argv, input_text, capture)

    ctx.runner._exec = _exec


def _the_getfacl_answer(state: TheHostState, argv) -> Result:
    """What `getfacl` says about a path on this host."""
    path = argv[-1]
    if not os.path.exists(path):
        return Result(1, "", f"getfacl: {path}: No such file or directory")
    return Result(0, _the_dump_of(state, path, "--recursive" in argv), "")


def patch_the_checkpoint(checkpoint: str, stage: str = "apply") -> None:
    """Make the tool die at this checkpoint.

    The STAGE says which run dies: the apply, or the recovery that follows
    it. The boundary is the same either way — something was written, or
    something was deliberately not.
    """
    if stage == "recovery":
        if checkpoint != THE_RECOVERY_CHECKPOINT:
            raise ValueError(f"unknown recovery checkpoint: {checkpoint}")
        _the_record_is_not_deleted()
        return
    if checkpoint == "the staging directory is created":
        _the_staging_directory_is_created()
    elif checkpoint == "the pending claim is written":
        _the_pending_claim_is_written()
    elif checkpoint == "the rename is done":
        _the_rename_is_done()
    elif checkpoint == "between the base and the pool publish":
        _between_the_publishes()
    elif checkpoint == "the retirement intent is written":
        _the_mode_change(before=True)
    elif checkpoint == "the mode is changed":
        _the_mode_change(before=False)
    elif checkpoint == "the snapshots are taken":
        _the_snapshots_are_taken()
    elif checkpoint == "the sudoers rule is installed":
        _the_sudoers_rule_is_installed()
    elif checkpoint == "the account is created and the claim is not settled":
        _the_account_is_created()
    elif checkpoint == "the ACLs are written and the grants are not recorded":
        _the_acls_are_written()
    elif checkpoint == THE_RECOVERY_CHECKPOINT:
        raise ValueError(f"the checkpoint {checkpoint} belongs to the recovery, not to the apply")
    else:
        raise ValueError(f"unknown checkpoint: {checkpoint}")


def _the_staging_directory_is_created() -> None:
    """The prepared directory is on the disk, and nobody has heard of it."""
    real = os.mkdir

    def mkdir(path, *args, **kwargs):
        real(path, *args, **kwargs)
        if Path(path).name.startswith(PUBLISH_PREFIX):
            kill_here()

    os.mkdir = mkdir


def _the_pending_claim_is_written() -> None:
    """The claim about the directory is in the journal, and it is not published."""
    real = Journal.pending

    def pending(self, key, fact=""):
        real(self, key, fact)
        if key == "heavy-base":
            kill_here()

    Journal.pending = pending


def _the_rename_is_done() -> None:
    """The directory is published, and the journal names it."""
    real = renameat2.answer

    def answer(source, target):
        code = real(source, target)
        if code == 0:
            kill_here()
        return code

    renameat2.answer = answer


def _between_the_publishes() -> None:
    """The base is published, and the pool is not."""
    from agent_isolation.provision import Provisioner

    real = Provisioner._publish_the_directory

    def publish(self, key, path, mode, marker=None):
        identity = real(self, key, path, mode, marker)
        kill_here()
        return identity

    Provisioner._publish_the_directory = publish


def _the_mode_change(before: bool) -> None:
    """The slot file: the intent is written, and the mode is or is not changed."""
    real = os.fchmod

    def fchmod(descriptor, mode):
        if mode == RETIRED_MODE:
            if not before:
                real(descriptor, mode)
            kill_here()
        return real(descriptor, mode)

    os.fchmod = fchmod


def _the_snapshots_are_taken() -> None:
    """The dumps are on the disk, and the baseline is not recorded yet."""
    from agent_isolation.provision import Provisioner

    def persist_plan(self, *args, **kwargs):
        kill_here()

    Provisioner._persist_plan = persist_plan


def _the_sudoers_rule_is_installed() -> None:
    """The rule is in the file, and the journal names the file."""
    from agent_isolation.sudoers import SudoersPromoter

    real = SudoersPromoter.install

    def install(self, check):
        real(self, check)
        kill_here()

    SudoersPromoter.install = install


def _the_account_is_created() -> None:
    """The playbook made the account, and the claim is not settled yet."""
    from agent_isolation.provision import Provisioner

    def record_ownership(self, plan):
        kill_here()

    Provisioner._record_ownership = record_ownership


def _the_acls_are_written() -> None:
    """Phase 2 wrote the ACLs, and the grants are not recorded yet."""
    from agent_isolation.provision import Provisioner

    def record_grants(self):
        kill_here()

    Provisioner._record_grants = record_grants


def _the_record_is_not_deleted() -> None:
    """The mode is back, and the journal still says the slot is closed.

    The rollback takes the record back through the module-level function it
    imported, so THAT is what is patched — the journal's own method is not
    the one the recovery calls.
    """
    from agent_isolation import rollback

    def unretired(state, path):
        kill_here()

    rollback.unretired = unretired
