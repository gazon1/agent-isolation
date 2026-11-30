"""What the agent may SEE: one mount namespace, built from the resolved plan.

The ACL layer decides what the agent may ACCESS. This decides what it may SEE,
and the difference is not academic: the developer's home carries NO grant for the
agent (issue #9) — not even a traverse bit — so the home is an empty directory
inside the namespace, and only the approved resources are visible. A filesystem
view makes that the case even where the ACL alone would leave a hole.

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

* the SYSTEM the agent runs on, and nothing more: the executables, the
  libraries they are linked against, and the handful of host files a program
  needs before it can start at all;
* a private `/tmp`;
* the developer's home as an empty tmpfs — nothing of it comes back, because
  the ACL layer grants nothing inside it (issue #9);
* the approved read-only resources (the SDK, the toolchain, the plan's own
  read-only paths), bound at their own paths — they live under the shared
  root, OUTSIDE the home, and they are read-only;
* the approved project trees, read-write — the plan's trees, or, when the plan
  names none, the tree the launch is for: the project when one was named, and
  the tree the launch starts in when none was;
* the agent's own home, read-write;
* the shared `heavy` pool's BASE directory, read-write, when this host has one —
  `heavy` looks for the pool at `$HEAVY_DIR/$HEAVY_POOL`, so the directory that
  HOLDS the pool is the one that has to be there; a participant has to open a
  slot file and write its holder record into it, and the pool directory's own
  mode keeps the budget the filesystem enforces;
* the Git metadata boundary of every project tree: the common directory is
  read-only — the same `r-x` the ACL layer grants it — its four writable
  subdirectories (`objects`, `refs`, `logs`, `worktrees`) are read-write, and
  `config` and `hooks` are read-only, so the two layers cannot disagree about
  where git may write;
* `/dev`, and the devices the plan names.

Everything else of the host is NOT there. The whole filesystem is not bound
read-only: a read-only binding of `/` would still SHOW the agent every file
the developer keeps, and the issue asks for a view that exposes only the
declared paths — so the runtime baseline is named, path by path, and a path
nobody declared is simply not in the namespace.

Everything here comes from the RESOLVED plan and the operator's own
configuration. A project manifest cannot reach this module: it may only name
things (see `policy.py`), and every path below is either the plan's or the
operator's.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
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

#: The knobs a Linux kernel uses to refuse unprivileged user namespaces.
#: `max_user_namespaces` is the general limit; `unprivileged_userns_clone` is
#: the switch the Debian family sets to turn them off for everybody who is
#: not root. A kernel without a knob is not a host without namespaces.
NAMESPACE_KNOBS = (
    "/proc/sys/user/max_user_namespaces",
    "/proc/sys/kernel/unprivileged_userns_clone",
)

#: The SYSTEM a launch needs, whatever the plan declares: the executables and
#: the libraries they are linked against.
#:
#: This is the RUNTIME BASELINE, and it is a list of paths rather than a
#: binding of `/`. A read-only `/` would keep every file the developer keeps
#: VISIBLE, and visibility is what the boundary is about: the agent may read
#: what it was given, and nothing else. `/usr` carries the toolchain, the
#: shared libraries and the locale data; the other four are the conventional
#: names for it, and on a modern host they are symlinks into it.
RUNTIME_DIRECTORIES = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64")

#: The host files a program needs before it can start at all. Each one is a
#: NARROWLY DEFINED RUNTIME EXCEPTION, and each one is named:
#:
#: * the loader's cache and its configuration — without them the dynamic
#:   linker searches the default directories for every library;
#: * the name service's configuration and the two databases it reads — the
#:   agent is somebody, and a program that cannot look up a uid is a program
#:   that cannot report who it is;
#: * the resolver's and the hosts' configuration — a network tool needs them;
#: * the time zone and the machine's identity;
#: * the certificate store — an HTTPS client without it trusts nothing;
#: * the service and protocol names.
#:
#: `/etc/shadow` is NOT among them: it holds the password hashes, and no
#: program the agent runs needs them.
RUNTIME_FILES = (
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/hosts",
    "/etc/hostname",
    "/etc/resolv.conf",
    "/etc/localtime",
    "/etc/timezone",
    "/etc/machine-id",
    "/etc/services",
    "/etc/protocols",
    "/etc/ssl",
    "/etc/pki",
)


def _knob(path: str) -> str | None:
    """What a kernel knob says, or None when this kernel has no such knob."""
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _source_of(path: Path) -> Path | None:
    """The file or directory to bind for PATH, or None when there is none.

    A SYMLINK is bound by its TARGET: `/etc/localtime` is a link into the
    zoneinfo database and `/etc/resolv.conf` is often a link into the
    resolver's run directory — and a link whose target is not in the namespace
    is a dangling link inside it. The target is read from the host, so the
    namespace gets the FILE, not the link.

    None when the path is not there: a host without `/etc/machine-id` is a
    host whose namespace does not carry one.
    """
    try:
        resolved = Path(os.path.realpath(path))
    except OSError:
        return None
    return resolved if resolved.exists() else None


def runtime_baseline() -> list[str]:
    """The bubblewrap arguments that make the SYSTEM usable — and nothing else.

    The runtime baseline is what the agent needs to RUN: the executables, the
    libraries they are linked against, and the handful of host files a
    program reads before it does anything. Every one of them is named, and a
    path that is not named is not in the namespace.

    A host that keeps its libraries somewhere else gets them from its own
    layout: each path is bound where it lives, resolved through its symlinks.
    """
    argv: list[str] = []
    for directory in RUNTIME_DIRECTORIES:
        source = _source_of(Path(directory))
        if source is None:
            continue
        argv += ["--ro-bind", str(source), str(directory)]
    for name in RUNTIME_FILES:
        source = _source_of(Path(name))
        if source is None:
            continue
        argv += ["--ro-bind", str(source), str(name)]
    return argv


def unavailable_reason() -> str:
    """Why the namespace cannot be built on this host, or "" when it can.

    Two prerequisites, and both are refusals rather than warnings: a launch
    without the isolation is a launch that reports a success it did not
    deliver.
    """
    if not os.access(BWRAP, os.X_OK):
        return f"{BWRAP} is missing or not executable — install the bubblewrap package"
    for knob in NAMESPACE_KNOBS:
        if _knob(knob) == "0":
            return (
                "unprivileged user namespaces are disabled on this host "
                f"({knob} is 0) — the namespace cannot be built"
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


def launch_tree(cfg: Config, candidate: Path | None) -> Path | None:
    """A tree the launch may write, when the ACL layer would authorize it.

    Two conditions, and both of them come from the ACL layer, because the
    namespace mirrors it and must not take a write away that the ACL granted:

    * a root must be a git worktree — `validate_roots` refuses anything else;
    * a root inside the developer's home is refused outright — the ACL layer
      refuses it, because the traverse grant it needs opens the home's
      world-readable files, and issue #9 removed the opt-in that used to
      bring it back: the home is closed to the agent, with no consent to
      reopen it. The namespace mirrors the layer, so it refuses the same
      tree.

    The developer's home itself is never a tree, whatever the plan says: it is
    the tmpfs the namespace hides behind, and a bind would put the home back —
    the very view this tool exists to take away. Neither is a tree that
    CONTAINS the home: the bind is mounted over the tmpfs, and the home comes
    back with it — visible, and writable.
    """
    if candidate is None:
        return None
    tree = Path(os.path.realpath(candidate))
    if not (tree / ".git").exists():
        return None
    home = Path(os.path.realpath(cfg.dev_home))
    if tree == home or tree.is_relative_to(home):
        return None
    if home.is_relative_to(tree):
        # The home is INSIDE this tree: binding the tree mounts over the tmpfs
        # that hides the home, and the home is back.
        return None
    return tree


def worktree_root(candidate: Path | None) -> Path | None:
    """The Git worktree a directory belongs to, or None.

    A directory INSIDE a worktree is not the worktree: git writes into the
    worktree's ROOT, and that root is what the ACL layer was applied to. The
    launch used to look for `.git` in the directory itself, so a launch from a
    subdirectory found no tree at all — and the developer's home, hidden
    behind the namespace's tmpfs, then hid the worktree the agent was sent to
    work in.

    Measured on the disposable Fedora 45 container, as the real agent uid:
    from `wt1/src` the launch mounted nothing writable, the agent started in
    `/`, and `wt1` was not there to be seen. With this rule it binds `wt1`,
    the agent starts in `wt1/src`, and the write lands in the developer's own
    tree — while the developer's secret stays invisible.
    """
    if candidate is None:
        return None
    directory = Path(os.path.realpath(candidate))
    for parent in (directory, *directory.parents):
        if (parent / ".git").exists():
            return parent
    return None


def asked_trees(cfg: Config, plan: ExecutionPlan | None, cwd: Path | None) -> list[Path]:
    """Every tree this launch ASKS to write.

    The plan's trees when the plan names any: the plan is the resolved policy,
    and a launch may not widen it by adding a tree the project did not ask for.

    A plan that names NO writable tree still has one tree: the project the
    launch is FOR. The ACL layer grants the agent write there — `apply` was run
    with that root — and a namespace that made the host read-only would take
    that write away. The plan's silence about the project tree is not a
    refusal to write it: the manifest may only NAME resources, and the tree the
    agent works in is not one of them.

    The directory the developer happens to sit in is NOT that tree, and it is
    never a fallback for a launch that names one: `run --project tree` from
    another worktree must not hand the agent a write in the worktree it is
    sitting in. Without a project there is no resolved policy at all, and the
    tree the developer launched from is the tree the ACL layer was applied to —
    the WORKTREE it is in, because a subdirectory of a worktree is not a root
    the ACL layer ever granted.
    """
    asked = read_write_paths(plan)
    if asked:
        return asked
    if plan is not None:
        candidate = Path(cfg.project) if cfg.project is not None else None
    else:
        # Without a plan the launch's own tree is the tree, and a directory
        # inside a worktree belongs to that worktree. A directory that is in
        # no worktree is reported as it is: the ACL layer's rules refuse it.
        candidate = worktree_root(cwd) or cwd
    return [candidate] if candidate is not None else []


def unauthorized_trees(cfg: Config, plan: ExecutionPlan | None, cwd: Path | None) -> list[Path]:
    """The trees this launch asked to write and the ACL layer would NOT authorize.

    The ACL layer is the authority on what the agent may change, so a tree it
    would not authorize is not mounted writable. The launch says which ones:
    a report that hid the drop would be a report the agent cannot trust.
    """
    return [path for path in asked_trees(cfg, plan, cwd) if launch_tree(cfg, path) is None]


def writable_paths(cfg: Config, plan: ExecutionPlan | None, cwd: Path | None) -> list[Path]:
    """The trees THIS launch may write.

    The trees it asked for, each one filtered through `launch_tree` — the ACL
    layer's own rules: a root must be a git worktree, and it must never be
    inside the developer's home — the home carries no grant for the agent, and
    the opt-in that used to reopen it is gone (issue #9). A tree the ACL layer
    would not authorize is not mounted writable
    at all: the ACL is the authority on what the agent may change, and it never
    granted that tree. A plan that names a tree the ACL layer refuses gets
    NOTHING writable, not the launch's own tree: substituting another one
    would hand the agent a write the resolved policy never named.

    `asked_trees` says which trees are candidates; `unauthorized_trees` says
    which of them the ACL layer refused.
    """
    return [tree for tree in (launch_tree(cfg, path) for path in asked_trees(cfg, plan, cwd)) if tree is not None]


def start_directory(writable: Sequence[Path], cwd: Path | None) -> Path:
    """Where the agent starts.

    The caller's own directory when it is inside a writable tree — that is
    where the developer was working, and an agent that starts in `/` cannot
    find the project. Otherwise the first writable tree, and `/` when there is
    none.
    """
    for candidate in (cwd, *writable):
        if candidate is None:
            continue
        resolved = Path(os.path.realpath(candidate))
        if any(resolved == tree or resolved.is_relative_to(tree) for tree in writable):
            return resolved
    return Path("/")


def namespace_argv(
    cfg: Config,
    plan: ExecutionPlan | None,
    agent_home: Path,
    common_dirs: Mapping[Path, Path],
    cwd: Path | None = None,
    shared_base: Path | None = None,
) -> list[str]:
    """The bubblewrap arguments that build the agent's view of the filesystem.

    The ORDER is the design, and it was measured rather than guessed. Two
    rules, both from bubblewrap 0.12 on this host:

    * a mount made LATER covers one made EARLIER — so the private `/tmp` and
      the empty developer's home go in BEFORE the binds that live under them,
      or they would erase them;
    * the SOURCE of a bind is resolved in the ORIGINAL root — so an approved
      resource is still found after the tmpfs went over the developer's home.
      Measured: `--tmpfs /tmp` followed by `--bind /tmp/x /tmp/x`
      binds the real directory.
    """
    dev_home = Path(cfg.dev_home)
    writable = writable_paths(cfg, plan, cwd)
    approved = read_only_paths(cfg, plan)
    argv = [
        # The namespace is the agent's own: no root, no setuid binary.
        "--unshare-user",
        # The agent dies with the launcher that started it.
        "--die-with-parent",
        # The SYSTEM, and only the system: the runtime baseline is a list of
        # paths, so a file the operator never declared is not in the
        # namespace at all — the host root is NOT bound read-only, because a
        # read-only `/` would still SHOW the agent everything the developer
        # keeps.
        *runtime_baseline(),
        # A FRESH procfs MOUNT — not a PID namespace. Without the host root
        # there is no `/proc` to inherit, and a program that cannot read
        # `/proc` cannot find its own pid, its limits or its cgroup — which is
        # what the systemd scope is read back through.
        #
        # MEASURED on this host: the mount is the sandbox's own, but the
        # PROCESS LIST is the host's — without `--unshare-pid` every process on
        # the host stays visible, and `/proc/sys` is not separately mounted.
        # The PID namespace is deliberately NOT unshared: the `heavy` slot
        # holder record names a pid, and a pid that only means something inside
        # the namespace is a pid the operator cannot use.
        "--proc",
        "/proc",
        # A private /tmp: the host's temporary files are nobody else's
        # business, and the agent's are not the developer's.
        "--tmpfs",
        "/tmp",
        # The developer's home: present, empty, and not the home it was.
        "--tmpfs",
        str(dev_home),
    ]
    for path in approved:
        if path.is_relative_to(dev_home):
            # The home is CLOSED: the ACL layer grants nothing inside it, so
            # binding an approved resource back would widen the view past the
            # layer. The approved resources live under the shared root, outside
            # the home, and they are named here so the argv says what the agent
            # may read.
            continue
        if path.exists():
            # A FILE is an approved resource too: it is bound read-only, at its
            # own path.
            argv += ["--ro-bind", str(path), str(path)]
    for path in writable:
        argv += ["--bind", str(path), str(path)]
    if shared_base is not None and shared_base.is_dir():
        # The shared `heavy` pool's BASE directory, read-write, because a
        # participant has to OPEN the slot file and WRITE its holder record
        # into it — and a read-only bind would answer `EROFS` on the slot
        # instead of taking it.
        #
        # The BASE, and not the pool directory: `heavy` looks for the pool at
        # `$HEAVY_DIR/$HEAVY_POOL`, so the directory that HOLDS the pool has
        # to be the one inside the namespace — a pool bound on its own would
        # leave `heavy` unable to find the slot files under it.
        #
        # The mount is writable; the PERMISSIONS are not. The pool directory is
        # not writable by the group, so the agent can open the slot files it
        # was given and cannot create one of its own: the budget the
        # filesystem enforces is the same one the pool directory's mode
        # enforces. Measured on this host: the agent opened a root-owned
        # 0660 slot file inside the namespace through the group, and could not
        # create a file in the pool directory at all.
        argv += ["--bind", str(shared_base), str(shared_base)]
    for path in approved:
        if any(path == tree or path.is_relative_to(tree) for tree in writable):
            # A read-only resource INSIDE a writable tree: the tree's bind
            # made it writable, and the ACL layer grants it `rX` — so it is
            # carved back out.
            argv += ["--ro-bind", str(path), str(path)]
    for path in writable:
        pointer = path / ".git"
        if pointer.is_file() and not pointer.is_symlink():
            # A LINKED worktree's `.git` is a file naming the common dir, and
            # the ACL layer denies the group on it: a recursive grant on the
            # root would make it writable, and a rewritten pointer would point
            # the worktree at another git metadata directory.
            argv += ["--ro-bind", str(pointer), str(pointer)]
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
    argv += ["--chdir", str(start_directory(writable, cwd))]
    return argv
