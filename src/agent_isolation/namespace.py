"""What the agent may SEE: one mount namespace, built from the resolved plan.

The ACL layer decides what the agent may ACCESS. This decides what it may SEE,
and the difference is not academic: the developer's home is granted `--x` (path
access, never a listing), so a mode-0644 dotfile in it is OPENABLE by the
agent today. A filesystem view closes that — the developer's home is an empty
directory inside the namespace, and only the approved resources are bound back
into it.

THE MECHANISM, AND WHY IT IS THIS ONE

Bubblewrap, run by the agent itself inside the `sudo` transition the launcher
already performs. It needs no root and no setuid: it builds a user namespace
and a mount namespace of its own, which is exactly the "no privileged surface
added" property this tool is built on. The alternatives were measured against
the same contract (see README, "Filesystem visibility"):

* systemd's `ProtectHome=`, `InaccessiblePaths=`, `BindReadOnlyPaths=` and
  `ReadWritePaths=` express the contract well, but they are UNIT properties:
  reaching them means a transient unit in the system manager, which means root,
  which means a NEW root-owned helper and a NEW sudo rule for the developer.
  The agent has no login session, so there is no user manager to ask either.
* Anthropic's `sandbox-runtime` is a policy owner of its own (allow/deny
  lists, an HTTP proxy for the network) built on a Node runtime; the host would
  have to pin and install it, and it would duplicate the plan this module
  already consumes.

So: one mechanism, chosen once, and a launch that cannot be established is a
REFUSAL. There is no flag that turns the isolation off, and no path that
launches the agent without it: a launch that silently skipped enforcement would
report a success it did not deliver.

WHAT THE NAMESPACE CONTAINS

* the whole host filesystem, READ-ONLY — so the system directories, the
  toolchain and everything else the host owns stays usable;
* a private `/tmp`;
* the developer's home as an empty tmpfs, with the approved read-only
  resources bound back into it at their own paths;
* the approved project trees, read-write;
* the agent's own home, read-write;
* the Git metadata boundary of every project tree: the common directory is
  read-only — the same `r-x` the ACL layer grants it — its four writable
  subdirectories (`objects`, `refs`, `logs`, `worktrees`) are read-write, and
  `config` and `hooks` are read-only, so the two layers cannot disagree about
  where git may write;
* `/dev`, and the devices the plan names.

Everything here comes from the RESOLVED plan and the operator's own
configuration. A project manifest cannot reach this module: it may only name
things (see `policy.py`), and every path below is either the plan's or the
operator's.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

from .config import Config
from .policy import ExecutionPlan

#: The binary that builds the namespace. Absolute on purpose: it is the HOST's
#: bubblewrap, never whatever the agent's PATH would resolve to.
BWRAP = "/usr/bin/bwrap"

#: What the launcher reports while it launches.
MECHANISM = "bubblewrap"

#: The Git directories git genuinely writes to. The ACL layer grants exactly
#: these four, and the namespace mirrors the grant.
GIT_WRITABLE = ("objects", "refs", "logs", "worktrees")

#: The two Git paths that carry no grant at all: writing `config` picks
#: `core.hooksPath`, and writing `hooks/` provides a program git runs as the
#: developer.
GIT_PROTECTED = ("config", "hooks")


def unavailable_reason() -> str:
    """Why the namespace cannot be built on this host, or "" when it can.

    Two prerequisites, and both are refusals rather than warnings: a launch
    without the isolation is a launch that reports a success it did not
    deliver.
    """
    if not os.access(BWRAP, os.X_OK):
        return f"{BWRAP} is missing or not executable — install the bubblewrap package"
    try:
        limit = Path("/proc/sys/user/max_user_namespaces").read_text(encoding="utf-8").strip()
    except OSError:
        # A kernel without the knob is not a host without user namespaces.
        return ""
    if limit == "0":
        return (
            "unprivileged user namespaces are disabled on this host "
            "(/proc/sys/user/max_user_namespaces is 0) — the namespace cannot be built"
        )
    return ""


def read_only_paths(cfg: Config, plan: ExecutionPlan | None) -> list[Path]:
    """The approved read-only resources: the SDK, the toolchain and the plan's.

    The ACL layer grants these with `rX`; the namespace binds them read-only.
    A path that is not there is skipped, exactly as the ACL layer skips it: a
    launch must not fail over a directory the operator configured and then
    removed.
    """
    paths = {Path(directory) for directory in cfg.read_dirs}
    if plan:
        paths.update(Path(path) for path in plan.read_only_paths)
    return sorted(paths)


def read_write_paths(plan: ExecutionPlan | None) -> list[Path]:
    """The project trees the agent may write. Only ever the plan's."""
    if not plan:
        return []
    return [Path(path) for path in plan.read_write_paths]


def start_directory(plan: ExecutionPlan | None, cwd: Path | None) -> Path:
    """Where the agent starts.

    The caller's own directory when it is inside an approved project tree —
    that is where the developer was working, and an agent that starts in `/`
    cannot find the project. Otherwise the first approved tree, and `/` when
    there is none.
    """
    writable = read_write_paths(plan)
    for candidate in (cwd, *writable):
        if candidate is None:
            continue
        if any(candidate == tree or candidate.is_relative_to(tree) for tree in writable):
            return candidate
    return Path("/")


def namespace_argv(
    cfg: Config,
    plan: ExecutionPlan | None,
    agent_home: Path,
    common_dirs: Mapping[Path, Path],
    cwd: Path | None = None,
) -> list[str]:
    """The bubblewrap arguments that build the agent's view of the filesystem.

    The ORDER is the design, and it was measured rather than guessed. Two
    rules, both from bubblewrap 0.12 on this host:

    * a mount made LATER covers one made EARLIER — so the private `/tmp` and
      the empty developer's home go in BEFORE the binds that live under them,
      or they would erase them;
    * the SOURCE of a bind is resolved in the ORIGINAL root — so an approved
      resource under the developer's home is still found after the tmpfs went
      over it. Measured: `--tmpfs /tmp` followed by `--bind /tmp/x /tmp/x`
      binds the real directory, and the same holds for a source under the
      developer's home.
    """
    dev_home = Path(cfg.dev_home)
    writable = read_write_paths(plan)
    approved = read_only_paths(cfg, plan)
    argv = [
        # The namespace is the agent's own: no root, no setuid binary.
        "--unshare-user",
        # The agent dies with the launcher that started it.
        "--die-with-parent",
        # The host filesystem, read-only. This is the "nothing outside the
        # approved set is writable" half of the contract.
        "--ro-bind",
        "/",
        "/",
        # A private /tmp: the host's temporary files are nobody else's
        # business, and the agent's are not the developer's.
        "--tmpfs",
        "/tmp",
        # The developer's home: present, empty, and not the home it was.
        "--tmpfs",
        str(dev_home),
    ]
    for path in approved:
        if path.is_relative_to(dev_home) and path.is_dir():
            # The tmpfs hid it; only the approved resource comes back, and it
            # comes back read-only.
            argv += ["--ro-bind", str(path), str(path)]
    for path in writable:
        argv += ["--bind", str(path), str(path)]
    for path in approved:
        if any(path == tree or path.is_relative_to(tree) for tree in writable):
            # A read-only resource INSIDE a writable tree: the tree's bind
            # made it writable, and the ACL layer grants it `rX` — so it is
            # carved back out.
            argv += ["--ro-bind", str(path), str(path)]
    for common in sorted(set(common_dirs.values())):
        # The Git common directory: read-only, exactly like the `r-x` the ACL
        # layer grants it. A write there is what lets a fresh `config.lock`
        # be renamed over `config`, and POSIX rename needs write on the
        # DIRECTORY, not on the target.
        argv += ["--ro-bind", str(common), str(common)]
        for name in GIT_WRITABLE:
            directory = common / name
            if directory.is_dir():
                argv += ["--bind", str(directory), str(directory)]
        for name in GIT_PROTECTED:
            protected = common / name
            if protected.exists():
                argv += ["--ro-bind", str(protected), str(protected)]
    # The agent's own home: writable, and nothing else of the developer's.
    argv += ["--bind", str(agent_home), str(agent_home)]
    # A private /dev, with the devices the plan names.
    argv += ["--dev", "/dev"]
    for device in plan.devices if plan else ():
        argv += ["--dev-bind", device, device]
    argv += ["--chdir", str(start_directory(plan, cwd))]
    return argv
