"""The boundary answered by the KERNEL, not by the ACL text.

Every other test in this suite asks the tool what it DECLARED. This one asks the
kernel what it ALLOWED. It computes the grants with the production
`calculate_grants`, writes them with the real `setfacl`, and then asks the kernel
— as a DIFFERENT uid — whether the agent may traverse the developer's home, read
a file in it, list the shared root, execute a toolchain binary and read a
toolchain runtime file.

The environment that makes this possible without root is a user namespace: inside
it the test is uid 0, so it may set an ACL for another uid, and `setpriv` may drop
to that uid and let the kernel decide. No stub, no policy lambda: the answers
come from `access(2)` and `execve(2)`.

The scenario starts from the state an OLDER version of this tool left behind — a
traverse grant on the developer's home — because otherwise "the agent cannot
read the file" would be a fact about the file's mode and not about the grant
this issue removes.

It then ROLLS BACK: the ACLs `apply` snapshots before it writes are put back by
the production rollback, and the kernel is asked whether the host is left as it
was — the old grant back on the home, the toolchain out of reach again, an
unrelated ACL entry with the same effective permissions, and nothing of the
agent's left on a file created after the snapshot.

If the host forbids user namespaces, or the subuid range is missing, the test
SKIPS with the reason. It never pretends the boundary was verified.
"""

import grp
import json
import os
import pathlib
import pwd
import shutil
import subprocess
import sys
import unittest

import agent_isolation.acl as acl_module

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

#: The tree the scenario lives in, INSIDE the namespace. `/tmp` is a tmpfs there,
#: so every directory in it belongs to the uid that mounted it — which is what
#: lets a non-root test set an ACL on it.
TREE = pathlib.Path("/tmp/agent-isolation-kernel")
HOME = TREE / "home"
SHARED = TREE / "shared"
TOOLCHAIN = SHARED / "tc"
TOOL = TOOLCHAIN / "bin" / "tool"
RUNTIME_FILE = TOOLCHAIN / "bin" / "tool.ini"
#: A toolchain the operator reaches THROUGH A SYMLINK — `mise` on a host where
#: `/opt/agent-toolchains/mise` -> `/mnt/shared/mise`. The ACL cannot live on the
#: link (a POSIX ACL belongs to an inode, and a symlink has none of its own:
#: `setfacl --physical` on one fails with ELOOP), so the grant has to land on
#: the TARGET — and the agent still reaches the toolchain through the link,
#: because the kernel resolves it.
LINKED_REAL = SHARED / "real-linked"
LINKED = SHARED / "linked"
LINKED_TOOL = LINKED / "bin" / "tool2"
LINKED_RUNTIME = LINKED / "bin" / "tool2.ini"
#: The ANDROID SDK — a shared resource of its own, configured through its own
#: option (`--sdk-dir`), so it has its own grant calculation and its own path
#: to the agent. The toolchains above do not cover it: a regression in the
#: SDK's grants, its intermediates or its resolution would leave `apply` and
#: `check` reporting success while an Android build could not reach its SDK.
SDK = SHARED / "Android" / "Sdk"
SDK_TOOL = SDK / "bin" / "sdktool"
SDK_RUNTIME = SDK / "bin" / "sdktool.ini"

#: The uid the agent gets inside the namespace. `setfacl` names it NUMERICALLY
#: because the namespace has no `agent` account: the name is the tool's business,
#: the kernel only ever sees the uid. It is NOT a low uid on purpose — the host's
#: own passwd file has an entry for every small one, and the rollback resolves
#: `u:agent` BY NAME, so the name has to belong to this uid alone.
AGENT_UID = 60001
AGENT_GID = 60001
#: An identity that is NOT the agent and NOT this tool: it holds an ACL entry of
#: its own on the toolchain, and that entry must survive apply and rollback with
#: the same effective permissions.
OTHER_UID = 60002

DRIVER_FLAG = "--driver"


class Unsupported(Exception):
    """The host cannot run the kernel scenario at all — a skip, not a failure."""


# -- the driver: the scenario, executed inside the namespace --------------------


def _mount_tmpfs() -> None:
    """A private `/tmp`, so the whole chain of ancestors belongs to us.

    `calculate_grants` grants `--x` on every intermediate directory between the
    shared root and `/` that the host's own permissions do NOT open. On a real
    host `apply` runs as root and can do that anywhere; here the test owns only
    what it created, so the tree is placed on a tmpfs mounted over `/tmp` — the
    whole chain is then ours.
    """
    result = subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/tmp"], capture_output=True, text=True)
    if result.returncode != 0:
        raise Unsupported(f"a tmpfs cannot be mounted inside the namespace: {result.stderr.strip()}")


def _build_tree() -> None:
    """The host as it looks before `apply`, and after an older version of it.

    `HOME` is 0700 and holds world-readable dotfiles: the files the agent must
    NOT be able to open. `SHARED` is 0700 on purpose — the shared root is
    deliberately restrictive, so the intermediate `--x` grant is load-bearing
    rather than redundant: without it the toolchain is unreachable even though
    the toolchain directory itself is granted `rX`.

    The toolchain `linked` is a SYMLINK to `real-linked`, and nothing else
    grants that directory: if the grant landed on the link instead of on its
    target, the agent would have no access to it at all — which is exactly what
    the kernel is asked about below.

    `TOOLCHAIN` also carries an ACL entry that is NOT ours: another identity may
    READ it and not execute it. The grants this tool writes must not widen it,
    and the rollback must put it back exactly as it was. That identity gets a
    private `--x` on the shared root, so the kernel can answer about it at all:
    a closed shared root is closed for everybody, and the question "did the mask
    widen somebody else's entry" has to be answered by the kernel, not by reading
    the ACL text.
    """
    for directory, mode in (
        (TREE, 0o755),
        (HOME, 0o700),
        (SHARED, 0o700),
        (TOOLCHAIN, 0o755),
        (TOOLCHAIN / "bin", 0o755),
        (LINKED_REAL, 0o755),
        (LINKED_REAL / "bin", 0o755),
        (SDK, 0o755),
        (SDK / "bin", 0o755),
        (SDK.parent, 0o700),
    ):
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(mode)
    LINKED.symlink_to(LINKED_REAL)
    from agent_isolation.check import HOME_PROBE_FILES

    for name in HOME_PROBE_FILES:
        probe = HOME / name
        probe.write_text(f"[{name}]\n", encoding="utf-8")
        probe.chmod(0o644)
    tool = TOOL
    tool.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    tool.chmod(0o755)
    runtime = RUNTIME_FILE
    runtime.write_text("a=1\n", encoding="utf-8")
    runtime.chmod(0o644)
    linked_tool = LINKED_REAL / "bin" / "tool2"
    linked_tool.write_text("#!/bin/sh\necho hi-linked\n", encoding="utf-8")
    linked_tool.chmod(0o755)
    linked_runtime = LINKED_REAL / "bin" / "tool2.ini"
    linked_runtime.write_text("b=2\n", encoding="utf-8")
    linked_runtime.chmod(0o644)
    sdk_tool = SDK_TOOL
    sdk_tool.write_text("#!/bin/sh\necho sdk\n", encoding="utf-8")
    sdk_tool.chmod(0o755)
    sdk_runtime = SDK_RUNTIME
    sdk_runtime.write_text("c=3\n", encoding="utf-8")
    sdk_runtime.chmod(0o644)
    # The broad grant this issue removes: the agent could traverse the home, and
    # every world-readable file under it was then reachable.
    subprocess.run(["setfacl", "-m", f"u:{AGENT_UID}:--x", str(HOME)], check=True)
    # Somebody else's entry, with the mask capping it. Apply must not widen it,
    # and the rollback must give it back with the same effective permissions.
    subprocess.run(["setfacl", "-m", f"u:{OTHER_UID}:r--", str(TOOLCHAIN)], check=True)
    # That identity has to REACH the toolchain for the kernel to answer about it:
    # the shared root is closed, so a private `--x` entry opens the way for this
    # one identity alone — nobody else, and not the world, gains anything.
    subprocess.run(["setfacl", "-m", f"u:{OTHER_UID}:--x", str(SHARED)], check=True)


def _install_accounts() -> None:
    """Give the namespace an `agent` account and an `agent-dev` group.

    The production rollback removes entries BY NAME (`setfacl -x u:agent`), and a
    name that resolves to something else makes the whole command fail: the scrub
    would then remove nothing and the rollback would look complete while the
    agent's grants stayed on every file created after the snapshot.

    The HOST already has an `agent` (uid 1001) and an `agent-dev` (gid 963), so
    merely ADDING our lines would lose: the first match wins, and the first match
    in the file is the host's. The namespace's account database therefore
    REPLACES those two names with ours — inside the namespace `agent` has to MEAN
    the agent, or the rollback restores and scrubs the wrong uid's grants. Every
    other name still resolves, because the rest of the host's file is kept.
    """
    for target, name, ours in (
        ("/etc/passwd", "agent", f"agent:x:{AGENT_UID}:{AGENT_GID}:{HOME / 'agent'}:/bin/sh"),
        ("/etc/group", "agent-dev", f"agent-dev:x:{AGENT_GID}:"),
    ):
        source = pathlib.Path(target)
        try:
            content = source.read_text(encoding="utf-8")
        except OSError as error:
            raise Unsupported(f"{target} cannot be read: {error}") from None
        kept = [line for line in content.splitlines() if line.split(":")[0] != name]
        copy = TREE / source.name
        copy.write_text("\n".join([ours, *kept]) + "\n", encoding="utf-8")
        result = subprocess.run(["mount", "--bind", str(copy), target], capture_output=True, text=True)
        if result.returncode != 0:
            raise Unsupported(f"the namespace cannot provide an account: {result.stderr.strip()}")


def _config():
    """The configuration `apply` and `rollback` run with."""
    from agent_isolation.config import Config

    # The runner keeps its privileged temporary files under a trusted 0700
    # parent. Inside the namespace the test is uid 0, so the default
    # `/var/lib/agent-isolation` is not ours to create — point it at the tree.
    scratch = TREE / "tmp"
    scratch.mkdir(mode=0o700, exist_ok=True)
    os.environ["AGENT_ISOLATION_TRUSTED_TMP"] = str(scratch)
    return Config(
        dev_name="devel",
        dev_home=HOME,
        agent_user="agent",
        agent_group="agent-dev",
        shared_root=SHARED,
        sdk_dir_spec="Android/Sdk",
        toolchain_specs=("tc", "linked"),
    )


def _grants(cfg) -> list[acl_module.AclGrant]:
    """The grants `apply` writes, computed by the production code."""
    from agent_isolation.acl import (
        AclReader,
        PathFacts,
        calculate_grants,
    )

    acls = AclReader()

    def facts_of(path) -> PathFacts:
        """The facts of ONE path, as the real filesystem holds them."""
        status = path.stat()
        return PathFacts(
            path=str(path),
            uid=status.st_uid,
            gid=status.st_gid,
            mode=status.st_mode,
            group_name=grp.getgrgid(status.st_gid).gr_name,
            entries=tuple(acls.entries(str(path))),
        )

    facts: dict[str, PathFacts] = {}
    for parent in cfg.toolchain_parents:
        facts[str(parent)] = facts_of(parent)
    shared: list = []
    optional = set(cfg.optional_toolchain_dirs)
    for directory in cfg.shared_dirs:
        if directory in optional and not directory.is_dir():
            continue
        if not directory.is_dir():
            continue
        target = cfg.grant_target(directory)
        shared.append(target)
        facts[str(target)] = facts_of(target)
    return calculate_grants(
        cfg,
        common_dirs={},
        toolchain_parents=tuple(cfg.toolchain_parents),
        shared=shared,
        facts=facts,
        agent_uid=AGENT_UID,
        agent_groups=(),
        missing_required=cfg.missing_required,
    )


def _entity(etype: str, entity: str) -> str:
    """The uid/gid the named entity has inside the namespace."""
    if etype == "group":
        return str(AGENT_GID)
    if entity == "agent":
        return str(AGENT_UID)
    raise AssertionError(f"the scenario has no such entity: {etype}:{entity}")


def _setfacl(grant: acl_module.AclGrant) -> list[str]:
    """One declared grant, as the `setfacl` call that writes it.

    The typed grant carries the words an ACL entry is made of: `recursive` and
    `default` are separate entries, `state: absent` removes the entry, `--no-mask`
    is passed only when the caller said the mask already covers the grant, and
    `follow: false` is `--physical` — the ACL is written on the path AS NAMED,
    and a symlink in the way is an ERROR, not a target to write through.
    """
    path = grant.path
    etype = grant.etype
    spec = f"{etype}:{_entity(etype, grant.entity)}"
    argv = ["setfacl"]
    if grant.default:
        argv.append("-d")
    if grant.state == "absent":
        argv += ["-x", spec]
    else:
        argv += ["-m", f"{spec}:{grant.permissions}"]
        if grant.recursive:
            argv.append("--recursive")
        if grant.preserve_mask:
            argv.append("--no-mask")
    argv += ["--physical", path]
    return argv


def _apply(grants: list[acl_module.AclGrant]) -> list[str]:
    applied = []
    for grant in grants:
        argv = _setfacl(grant)
        result = subprocess.run(argv, capture_output=True, text=True)
        if result.returncode != 0:
            detail = result.stderr.strip()
            if "not supported" in detail or "not implemented" in detail:
                raise Unsupported(f"this filesystem carries no POSIX ACLs: {detail}")
            raise AssertionError(f"{' '.join(argv)} failed: {detail}")
        applied.append(" ".join(argv))
    return applied


def _as_agent(*argv: str) -> subprocess.CompletedProcess:
    """A command run as the agent, by the kernel, as somebody else."""
    return subprocess.run(
        [
            "setpriv",
            f"--reuid={AGENT_UID}",
            f"--regid={AGENT_GID}",
            "--clear-groups",
            *argv,
        ],
        capture_output=True,
        text=True,
        cwd="/",
    )


def _as_other(*argv: str) -> subprocess.CompletedProcess:
    """A command run as the identity that holds an ACL entry of its own."""
    return subprocess.run(
        [
            "setpriv",
            f"--reuid={OTHER_UID}",
            f"--regid={OTHER_UID}",
            "--clear-groups",
            *argv,
        ],
        capture_output=True,
        text=True,
        cwd="/",
    )


def _can(bit: str, path: pathlib.Path) -> bool:
    """May the agent have this bit on this path? The kernel decides."""
    return _as_agent("test", f"-{bit}", str(path)).returncode == 0


def _can_open(path: pathlib.Path) -> bool:
    """May the agent OPEN this file? The kernel decides.

    The read of a home file is OPENED, not probed with `test -r`: the question
    the boundary has to answer is whether the file can be read, and a
    permission bit is not a read.
    """
    return _as_agent("cat", str(path)).returncode == 0


def _other_effective() -> dict[str, bool]:
    """The effective permissions of the unrelated entry, as the kernel gives them."""
    return {
        "read": _as_other("test", "-r", str(TOOLCHAIN)).returncode == 0,
        "execute": _as_other("test", "-x", str(TOOLCHAIN)).returncode == 0,
    }


def _snapshot_targets(cfg) -> list[tuple[pathlib.Path, str]]:
    """The targets `apply` snapshots — the same list production builds.

    The home and the intermediate directories are snapshotted as a NODE (the
    path alone); every shared resource is snapshotted as a TREE (the path and
    everything under it), because that is where the recursive grant lands.
    """
    targets: list[tuple[pathlib.Path, str]] = [(cfg.dev_home, "node")]
    for parent in cfg.toolchain_parents:
        if parent.is_dir():
            targets.append((parent, "node"))
    for directory in cfg.shared_dirs:
        if directory.is_dir():
            targets.append((cfg.grant_target(directory), "tree"))
    return targets


def _dump(path: pathlib.Path, kind: str) -> str:
    """`getfacl`'s own output — the snapshot `apply` takes before it writes."""
    flags = ["--absolute-names", "--physical"] + (["--recursive"] if kind == "tree" else [])
    result = subprocess.run(["getfacl", *flags, str(path)], capture_output=True, text=True)
    if result.returncode != 0:
        raise AssertionError(f"getfacl failed on {path}: {result.stderr.strip()}")
    return result.stdout


def _blocks(dump: str) -> dict[str, str]:
    """A dump as one block of text per path it names."""
    blocks: dict[str, list[str]] = {}
    current: str | None = None
    for line in dump.split("\n"):
        if line.startswith("# file: "):
            current = line[len("# file: ") :]
            blocks[current] = []
        elif current is not None:
            blocks[current].append(line)
    return {path: "\n".join(lines) for path, lines in blocks.items()}


def _agent_entries(acl: str) -> list[str]:
    """The ACL entries that belong to the agent."""
    return [
        line
        for line in acl.split("\n")
        if line.startswith(("user:agent:", "group:agent-dev:", "default:user:agent:", "default:group:agent-dev:"))
    ]


def _rollback(cfg, targets, dumps):
    """The production rollback: every snapshot restored, the rest scrubbed."""
    from agent_isolation.rollback import Rollback
    from agent_isolation.runner import Runner
    from agent_isolation.state import State, StateStore, TargetRecord

    store = StateStore(TREE / "state")
    state = State()
    for path, kind in targets:
        name = store.write_dump(str(path), dumps[path])
        state.targets[str(path)] = TargetRecord(kind=kind, dump=name)
    store.save(state)
    rollback = Rollback(cfg, Runner(), None, None, store)
    for key, record in state.targets.items():
        rollback._restore(key, record)
        rollback._scrub(key, record)
    return rollback


def _sample(directory: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    """The files `check` probes — the production sampler, not our own choice.

    `check` picks one executable and one runtime file out of the shared tree and
    asks the kernel about THEM. If the sampler picked a file the agent cannot
    use, `check` would fail on a correctly provisioned host; if it picked a file
    the agent CAN use but this scenario did not probe, the kernel answer here
    would be about a different file. So the sampler decides, here too.
    """
    from agent_isolation.check import sample_shared_files

    sample = sample_shared_files(directory)
    if sample.binary is None or sample.runtime is None:
        raise AssertionError(f"the production sampler found nothing to probe in {directory}")
    return sample.binary, sample.runtime


def _probes(
    binary: pathlib.Path,
    runtime: pathlib.Path,
    linked_binary: pathlib.Path,
    linked_runtime: pathlib.Path,
    sdk_binary: pathlib.Path,
    sdk_runtime: pathlib.Path,
) -> dict[str, object]:
    from agent_isolation.check import HOME_PROBE_FILES

    return {
        "traverse_home": _can("x", HOME),
        # EVERY representative file in the home, not one of them: a grant that
        # closes one dotfile and leaves the others open is not a closed home.
        "read_home_files": {name: _can_open(HOME / name) for name in HOME_PROBE_FILES},
        "list_shared_root": _can("r", SHARED),
        "execute_tool": _can("x", binary),
        "read_runtime_file": _can("r", runtime),
        # The toolchain reached THROUGH THE SYMLINK: the kernel resolves the
        # link, so the agent uses the toolchain the way the operator declared it.
        "execute_linked_tool": _can("x", linked_binary),
        "read_linked_runtime_file": _can("r", linked_runtime),
        # The SDK: a shared resource with its own configuration, its own
        # intermediate directories and its own grants. Its parent is 0700 on
        # purpose, so reaching the SDK needs the `--x` grant on the way to it —
        # the question the ordinary toolchains above do not ask.
        "execute_sdk_tool": _can("x", sdk_binary),
        "read_sdk_runtime_file": _can("r", sdk_runtime),
    }


def _run_tool(binary: pathlib.Path) -> str:
    result = _as_agent(str(binary))
    if result.returncode != 0:
        raise AssertionError(f"the toolchain binary did not run: {result.stderr.strip()}")
    return result.stdout.strip()


def _driver() -> int:
    """The scenario, start to finish, inside the namespace."""
    try:
        _mount_tmpfs()
        _build_tree()
        _install_accounts()
        cfg = _config()
        binary, runtime = _sample(TOOLCHAIN)
        linked_binary, linked_runtime = _sample(LINKED)
        sdk_binary, sdk_runtime = _sample(SDK)
        before = _probes(binary, runtime, linked_binary, linked_runtime, sdk_binary, sdk_runtime)
        # The snapshots `apply` takes BEFORE it writes, and the ACL state they
        # record: this is what a rollback has to put back.
        targets = _snapshot_targets(cfg)
        dumps = {path: _dump(path, kind) for path, kind in targets}
        other_before = _other_effective()
        applied = _apply(_grants(cfg))
        other_applied = _other_effective()
        after = _probes(binary, runtime, linked_binary, linked_runtime, sdk_binary, sdk_runtime)
        tool_output = _run_tool(binary)
        linked_tool_output = _run_tool(linked_binary)
        sdk_tool_output = _run_tool(sdk_binary)
        # A file created AFTER the snapshot: the default entries this tool wrote
        # grant the agent access to it, and the rollback has to take that back —
        # a snapshot that does not mention a path says nothing about it.
        late = TOOLCHAIN / "bin" / "late-tool"
        late.write_text("#!/bin/sh\necho late\n", encoding="utf-8")
        # 0750, not 0755: `other` has to be denied, or the probe could not tell
        # the agent's INHERITED entry from the mode every stranger gets.
        late.chmod(0o750)
        # What the default entries actually buy the agent: the kernel is asked
        # about the file that was created after the grants, not about the ACL
        # text of the directory it was created in.
        late_agent = {"read": _can("r", late), "execute": _can("x", late)}
        # The same file for an identity that holds NO entry of its own: it may
        # not read it, so the access above is the agent's and not the world's.
        late_other = {"read": _as_other("test", "-r", str(late)).returncode == 0}
        _rollback(cfg, targets, dumps)
        rolled_back = {path: _dump(path, kind) for path, kind in targets}
        other_after = _other_effective()
        late_acl = _dump(late, "node")
        # And after the rollback the access is gone: the file is not in any
        # snapshot, so the SCRUB is what takes the agent's entry back.
        late_after = {"read": _can("r", late), "execute": _can("x", late)}
    except Unsupported as reason:
        # The host cannot run the scenario at all. That is a SKIP, not a failure —
        # but it is reported, so a run cannot look like a verified boundary.
        print(json.dumps({"unsupported": str(reason)}))
        return 0
    mismatched = []
    for path, dump in dumps.items():
        before_blocks = _blocks(dump)
        after_blocks = _blocks(rolled_back[path])
        for name, text in before_blocks.items():
            if after_blocks.get(name) != text:
                mismatched.append(name)
    print(
        json.dumps(
            {
                "before": before,
                "after": after,
                "tool_output": tool_output,
                "linked_tool_output": linked_tool_output,
                "sdk_tool_output": sdk_tool_output,
                "binary": str(binary),
                "runtime": str(runtime),
                "linked_binary": str(linked_binary),
                "sdk_binary": str(sdk_binary),
                "grants": applied,
                "rollback": {
                    "mismatched": mismatched,
                    "other_before": other_before,
                    "other_applied": other_applied,
                    "other_after": other_after,
                    "agent_entries_left_on_the_late_file": _agent_entries(late_acl),
                    "traverse_home": _can("x", HOME),
                    "execute_tool": _can("x", binary),
                },
                "late_file": {
                    "agent": late_agent,
                    "other": late_other,
                    "agent_after_rollback": late_after,
                },
            }
        )
    )
    return 0


# -- the test: the namespace, driven from outside -------------------------------


def _subid_range(path: pathlib.Path, user: str) -> tuple[int, int] | None:
    """The subordinate id range the host grants this user."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        parts = line.split(":")
        if len(parts) == 3 and parts[0] == user:
            return int(parts[1]), int(parts[2])
    return None


def _id_map() -> tuple[tuple[int, int], tuple[int, int]] | str:
    """The `(uid, gid)` ranges the agent may use, or why there are none.

    Root maps any id it likes. An unprivileged user needs a subordinate range,
    which the host grants in `/etc/subuid`; without one there is no second uid
    to be the agent.
    """
    if os.getuid() == 0:
        return (1, 65536), (1, 65536)
    name = pwd.getpwuid(os.getuid()).pw_name
    subuid = _subid_range(pathlib.Path("/etc/subuid"), name)
    subgid = _subid_range(pathlib.Path("/etc/subgid"), name)
    if subuid is None or subgid is None:
        return f"{name} has no subordinate id range in /etc/subuid; the agent cannot be a second uid"
    return subuid, subgid


class KernelAclTest(unittest.TestCase):
    """What the kernel says after the grants `apply` writes."""

    def test_the_agent_cannot_reach_the_home_and_the_shared_toolchain_works(self):
        for tool in ("unshare", "setfacl", "getfacl", "setpriv", "mount"):
            if shutil.which(tool) is None:
                self.skipTest(f"{tool} is missing; the kernel boundary cannot be exercised")
        id_map = _id_map()
        if isinstance(id_map, str):
            self.skipTest(id_map)
        subuid, subgid = id_map
        namespace = [
            "unshare",
            "--user",
            "--mount",
            "--propagation",
            "private",
            f"--map-users=0:{os.getuid()}:1",
            f"--map-users=1:{subuid[0]}:{subuid[1]}",
            f"--map-groups=0:{os.getgid()}:1",
            f"--map-groups=1:{subgid[0]}:{subgid[1]}",
        ]
        probe = subprocess.run([*namespace, "true"], capture_output=True, text=True)
        if probe.returncode != 0:
            self.skipTest(
                "unprivileged user namespaces with a subordinate id range are unavailable: "
                + (probe.stderr.strip() or f"exit {probe.returncode}")
            )
        result = subprocess.run(
            [*namespace, sys.executable, str(pathlib.Path(__file__).resolve()), DRIVER_FLAG],
            capture_output=True,
            text=True,
            timeout=300,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        report = json.loads(result.stdout.strip().splitlines()[-1])
        if "unsupported" in report:
            self.skipTest(report["unsupported"])

        before = report["before"]
        # The scenario has to start from a host that really WAS open, or the
        # closing below would be a fact about a mode and not about the grant.
        self.assertTrue(before["traverse_home"], "the pre-apply state should let the agent traverse the home")
        for name, readable in before["read_home_files"].items():
            self.assertTrue(readable, f"the pre-apply state should let the agent read {name}")
        self.assertFalse(before["execute_tool"], "the shared root is not traversable yet")
        self.assertFalse(before["execute_linked_tool"], "the shared root is not traversable yet")
        self.assertFalse(before["execute_sdk_tool"], "the shared root is not traversable yet")

        after = report["after"]
        self.assertFalse(after["traverse_home"], "the agent can still traverse the developer's home")
        for name, readable in after["read_home_files"].items():
            self.assertFalse(readable, f"the agent can still read {name} in the home")
        # The shared root is opened, never listed: `--x` on the intermediates.
        self.assertFalse(after["list_shared_root"], "the agent can list the shared root")
        self.assertTrue(after["execute_tool"], "the agent cannot execute the toolchain binary")
        self.assertTrue(after["read_runtime_file"], "the agent cannot read the toolchain runtime file")
        self.assertEqual("hi", report["tool_output"], "the toolchain binary did not run as the agent")
        # The toolchain behind the SYMLINK: the ACL cannot live on the link, so
        # the grant lands on the target — and the agent still reaches the
        # toolchain through the link the operator declared.
        self.assertTrue(
            after["execute_linked_tool"], "the agent cannot execute the toolchain behind the symlink"
        )
        self.assertTrue(
            after["read_linked_runtime_file"],
            "the agent cannot read the runtime file behind the symlink",
        )
        self.assertEqual(
            "hi-linked", report["linked_tool_output"], "the symlinked toolchain binary did not run as the agent"
        )
        # The SDK: its own configuration, its own path and its own intermediates.
        # The acceptance criterion is that the SDK stays usable under the agent
        # UID, and only the kernel can say that.
        self.assertTrue(after["execute_sdk_tool"], "the agent cannot execute the SDK binary")
        self.assertTrue(after["read_sdk_runtime_file"], "the agent cannot read the SDK runtime file")
        self.assertEqual("sdk", report["sdk_tool_output"], "the SDK binary did not run as the agent")
        # The grant was written on the REAL directory: a symlink holds no ACL,
        # and `setfacl --physical` on one fails with ELOOP.
        granted = "\n".join(report["grants"])
        self.assertIn(str(LINKED_REAL), granted, "the grant should land on the target of the symlink")
        self.assertNotIn(f"--physical {LINKED}", granted, "the grant should not name the symlink itself")

        # The rollback, by the kernel: every snapshot `apply` took is put back,
        # so the host is left as it was before the grants.
        rollback = report["rollback"]
        self.assertEqual(
            [], rollback["mismatched"], "the rollback did not restore the ACL state it snapshotted"
        )
        # The home carries its OLD grant again — the state an earlier version of
        # this tool left behind — which is what "restores the previous ACL state"
        # means.
        self.assertTrue(rollback["traverse_home"], "the home's old grant was not put back")
        # And the shared toolchain is out of reach again: the intermediate
        # grants are gone, exactly as they were before apply.
        self.assertFalse(rollback["execute_tool"], "the toolchain is still reachable after the rollback")
        # An ACL entry that is NOT ours keeps its effective permissions in BOTH
        # states: `other_applied` is the host WHILE the grants are in place,
        # `other_after` is the host after the rollback. Comparing only the
        # latter with the former would let a grant that widened somebody else's
        # entry for as long as the agent worked pass this test.
        self.assertEqual(
            rollback["other_before"],
            rollback["other_applied"],
            "the grants widened an unrelated ACL entry while they were in place",
        )
        self.assertEqual(
            rollback["other_before"],
            rollback["other_after"],
            "an unrelated ACL entry changed its effective permissions",
        )
        self.assertTrue(rollback["other_before"]["read"], "the unrelated entry should still read the toolchain")
        self.assertFalse(
            rollback["other_before"]["execute"],
            "the unrelated entry was not supposed to be able to execute in the toolchain",
        )
        # A file created AFTER the snapshot is not in it, so the restore cannot
        # say anything about it — the scrub is what takes the agent's grants
        # back, and it has to name the agent to do it.
        self.assertEqual(
            [],
            rollback["agent_entries_left_on_the_late_file"],
            "the rollback left the agent's grants on a file created after the snapshot",
        )

        # The DEFAULT entries this tool wrote are inherited by a file created
        # AFTER them: the toolchain the agent installs next is reachable, and
        # the kernel is the one that says so. The file is 0750, so `other` has
        # nothing — the access is the agent's inherited entry, not the mode.
        late = report["late_file"]
        self.assertTrue(late["agent"]["read"], "the agent cannot read a file created in the toolchain")
        self.assertTrue(late["agent"]["execute"], "the agent cannot execute a file created in the toolchain")
        self.assertFalse(
            late["other"]["read"],
            "the file must be closed to everybody else, or the probe proves nothing",
        )
        # And the rollback takes that access back with the entry.
        self.assertFalse(
            late["agent_after_rollback"]["read"],
            "the agent still reads a file created after the snapshot, after the rollback",
        )


if __name__ == "__main__":
    if DRIVER_FLAG in sys.argv:
        raise SystemExit(_driver())
    raise SystemExit(unittest.main())
