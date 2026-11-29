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

If the host forbids user namespaces, or the subuid range is missing, the test
SKIPS with the reason. It never pretends the boundary was verified.
"""

import json
import os
import pathlib
import pwd
import shutil
import subprocess
import sys
import unittest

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

#: The uid the agent gets inside the namespace. `setfacl` names it NUMERICALLY
#: because the namespace has no `agent` account: the name is the tool's business,
#: the kernel only ever sees the uid.
AGENT_UID = 1
AGENT_GID = 1

DRIVER_FLAG = "--driver"


class Unsupported(Exception):
    """The host cannot run the kernel scenario at all — a skip, not a failure."""


# -- the driver: the scenario, executed inside the namespace --------------------


def _mount_tmpfs() -> None:
    """A private `/tmp`, so the whole chain of ancestors belongs to us.

    `calculate_grants` grants `--x` on EVERY intermediate directory between the
    shared root and `/`. On a real host `apply` runs as root and can do that
    anywhere; here the test owns only what it created, so the tree is placed on
    a tmpfs mounted over `/tmp` — the whole chain is then ours.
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
    """
    for directory, mode in (
        (TREE, 0o755),
        (HOME, 0o700),
        (SHARED, 0o700),
        (TOOLCHAIN, 0o755),
        (TOOLCHAIN / "bin", 0o755),
        (LINKED_REAL, 0o755),
        (LINKED_REAL / "bin", 0o755),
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
    # The broad grant this issue removes: the agent could traverse the home, and
    # every world-readable file under it was then reachable.
    subprocess.run(["setfacl", "-m", f"u:{AGENT_UID}:--x", str(HOME)], check=True)


def _grants() -> list[dict[str, object]]:
    """The grants `apply` writes, computed by the production code."""
    from agent_isolation.acl import calculate_grants, mask_covers_grant
    from agent_isolation.config import Config
    from agent_isolation.runner import Runner

    # The runner keeps its privileged temporary files under a trusted 0700
    # parent. Inside the namespace the test is uid 0, so the default
    # `/var/lib/agent-isolation` is not ours to create — point it at the tree.
    scratch = TREE / "tmp"
    scratch.mkdir(mode=0o700, exist_ok=True)
    os.environ["AGENT_ISOLATION_TRUSTED_TMP"] = str(scratch)
    cfg = Config(
        dev_name="devel",
        dev_home=HOME,
        agent_user="agent",
        agent_group="agent-dev",
        shared_root=SHARED,
        toolchain_specs=("tc", "linked"),
    )
    runner = Runner()
    return calculate_grants(
        cfg,
        common_dirs={},
        covered=lambda path, needed, default: mask_covers_grant(runner, cfg, path, needed, default),
    )


def _entity(etype: str, entity: str) -> str:
    """The uid/gid the named entity has inside the namespace."""
    if etype == "group":
        return str(AGENT_GID)
    if entity == "agent":
        return str(AGENT_UID)
    raise AssertionError(f"the scenario has no such entity: {etype}:{entity}")


def _setfacl(grant: dict[str, object]) -> list[str]:
    """One declared grant, as the `setfacl` call that writes it.

    The mapping is the one `ansible.posix.acl` uses: `recursive` and `default`
    are separate entries, `state: absent` removes the entry, `--no-mask` is
    passed only when the caller said the mask already covers the grant, and
    `follow: false` is `--physical` — the ACL is written on the path AS NAMED,
    and a symlink in the way is an ERROR, not a target to write through.
    """
    path = str(grant["path"])
    etype = str(grant["etype"])
    spec = f"{etype}:{_entity(etype, str(grant['entity']))}"
    argv = ["setfacl"]
    if grant.get("default", False):
        argv.append("-d")
    if grant.get("state", "present") == "absent":
        argv += ["-x", spec]
    else:
        permissions = str(grant["permissions"])
        argv += ["-m", f"{spec}:{permissions}"]
        if grant.get("recursive", False):
            argv.append("--recursive")
        if grant.get("preserve_mask", False):
            argv.append("--no-mask")
    argv += ["--physical", path]
    return argv


def _apply(grants: list[dict[str, object]]) -> list[str]:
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


def _can(bit: str, path: pathlib.Path) -> bool:
    """May the agent have this bit on this path? The kernel decides."""
    return _as_agent("test", f"-{bit}", str(path)).returncode == 0


def _sample(directory: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    """The files `check` probes — the production sampler, not our own choice.

    `check` picks one executable and one runtime file out of the shared tree and
    asks the kernel about THEM. If the sampler picked a file the agent cannot
    use, `check` would fail on a correctly provisioned host; if it picked a file
    the agent CAN use but this scenario did not probe, the kernel answer here
    would be about a different file. So the sampler decides, here too.
    """
    from agent_isolation.check import sample_shared_files

    binary, runtime, _whole_tree = sample_shared_files(directory)
    if binary is None or runtime is None:
        raise AssertionError(f"the production sampler found nothing to probe in {directory}")
    return binary, runtime


def _probes(
    binary: pathlib.Path,
    runtime: pathlib.Path,
    linked_binary: pathlib.Path,
    linked_runtime: pathlib.Path,
) -> dict[str, object]:
    from agent_isolation.check import HOME_PROBE_FILES

    return {
        "traverse_home": _can("x", HOME),
        # EVERY representative file in the home, not one of them: a grant that
        # closes one dotfile and leaves the others open is not a closed home.
        "read_home_files": {name: _can("r", HOME / name) for name in HOME_PROBE_FILES},
        "list_shared_root": _can("r", SHARED),
        "execute_tool": _can("x", binary),
        "read_runtime_file": _can("r", runtime),
        # The toolchain reached THROUGH THE SYMLINK: the kernel resolves the
        # link, so the agent uses the toolchain the way the operator declared it.
        "execute_linked_tool": _can("x", linked_binary),
        "read_linked_runtime_file": _can("r", linked_runtime),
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
        binary, runtime = _sample(TOOLCHAIN)
        linked_binary, linked_runtime = _sample(LINKED)
        before = _probes(binary, runtime, linked_binary, linked_runtime)
        applied = _apply(_grants())
        after = _probes(binary, runtime, linked_binary, linked_runtime)
        tool_output = _run_tool(binary)
        linked_tool_output = _run_tool(linked_binary)
    except Unsupported as reason:
        # The host cannot run the scenario at all. That is a SKIP, not a failure —
        # but it is reported, so a run cannot look like a verified boundary.
        print(json.dumps({"unsupported": str(reason)}))
        return 0
    print(
        json.dumps(
            {
                "before": before,
                "after": after,
                "tool_output": tool_output,
                "linked_tool_output": linked_tool_output,
                "binary": str(binary),
                "runtime": str(runtime),
                "linked_binary": str(linked_binary),
                "grants": applied,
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
        # The grant was written on the REAL directory: a symlink holds no ACL,
        # and `setfacl --physical` on one fails with ELOOP.
        granted = "\n".join(report["grants"])
        self.assertIn(str(LINKED_REAL), granted, "the grant should land on the target of the symlink")
        self.assertNotIn(f"--physical {LINKED}", granted, "the grant should not name the symlink itself")


if __name__ == "__main__":
    if DRIVER_FLAG in sys.argv:
        raise SystemExit(_driver())
    raise SystemExit(unittest.main())
