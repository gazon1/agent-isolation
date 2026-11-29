"""Git operations, and the worktree validation provisioning depends on.

A worktree's `.git` is the trust boundary: a recursive grant on the authorized
root reaches it, and POSIX rename needs write on the DIRECTORY, so the metadata a
recursive grant leaves writable is a code-execution path back to the developer.
Everything here is the refusal side of that.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from .accounts import SystemAccounts
from .config import Config, is_within
from .errors import AgentAccountError, eprint
from .runner import Runner


class Git:
    def __init__(self, runner: Runner, accounts: SystemAccounts | None = None, agent_user: str = "agent"):
        self.runner = runner
        self.accounts = accounts or SystemAccounts()
        self.agent_user = agent_user

    @staticmethod
    def _trust(root: Path) -> list[str]:
        """`-c safe.directory=<root>`: git's ownership guard must not hide the repo.

        `apply` runs `validate_roots` TWICE — as the developer before `elevate`, then
        again in the root half after the sudo re-exec. As root, git ≥2.35 refuses a
        worktree owned by another uid ("dubious ownership") unless the path is in
        `safe.directory`, and the sanitized environment deliberately gives root
        `HOME=/root`, whose gitconfig has no such entry. Measured on Fedora 45 /
        git 2.56: invoking as the developer passed, the root half answered
        "/path is not a git worktree" for a correctly provisioned root — so `apply`
        could never complete on a host where the developer owns the worktree.

        This does not weaken git's guard: the path is the one the operator named on
        the command line, and the ownership question that matters here (is the
        `.git` pointer agent-writable?) is answered by `_safe_common_dir` from
        `lstat`, not by git. One entry covers both `rev-parse` calls and both
        layouts — measured for a plain and a linked worktree.
        """
        return ["-c", f"safe.directory={root}"]

    def is_worktree(self, path: Path | str) -> bool:
        # `--git-common-dir` cannot answer this: on a bare repository it prints
        # "." and exits 0, while `--is-inside-work-tree` says false.
        root = Path(os.path.realpath(path))
        res = self.runner.capture(
            "git", *self._trust(root), "-C", str(path), "rev-parse", "--is-inside-work-tree"
        )
        return res.rc == 0 and res.out.strip() == "true"

    def _resolve_common_dir(self, root: Path, common: str) -> Path:
        resolved = Path(common)
        if not resolved.is_absolute():
            resolved = root / resolved
        return Path(os.path.realpath(resolved))

    def _safe_common_dir(self, root: Path) -> Path:
        """Resolve a worktree's common dir without trusting an agent-writable pointer.

        A linked worktree's `.git` file contains `gitdir: ...` and is inside the
        authorized root, so a recursive rwX grant makes it writable. We only trust
        git's resolution when the `.git` entry itself is not a symlink and, for a
        linked worktree, not group/world writable.
        """
        root = Path(os.path.realpath(root))
        dot_git = root / ".git"
        try:
            st = os.lstat(dot_git)
        except OSError as error:
            raise AgentAccountError(f"{root} is not a git worktree: cannot stat .git: {error}") from error
        if stat.S_ISLNK(st.st_mode):
            raise AgentAccountError(f"{root}: .git is a symlink; refusing to trust it")
        res = self.runner.capture(
            "git", *self._trust(root), "-C", str(root), "rev-parse", "--git-common-dir"
        )
        common = res.out.strip()
        if res.rc != 0 or not common:
            raise AgentAccountError(f"{root} is not a git worktree")
        resolved = self._resolve_common_dir(root, common)
        if stat.S_ISREG(st.st_mode):
            agent_uid = None
            agent_entry = self.accounts.passwd(self.agent_user)
            if agent_entry is not None:
                agent_uid = agent_entry.uid
            if agent_uid is not None and st.st_uid == agent_uid:
                raise AgentAccountError(
                    f"{root}: linked worktree .git pointer is owned by agent uid {st.st_uid}; refusing to trust redirected git metadata"
                )
            if st.st_mode & 0o022:
                raise AgentAccountError(
                    f"{root}: linked worktree .git pointer is group/world writable; refusing to trust redirected git metadata"
                )
            content = dot_git.read_text(encoding="utf-8", errors="replace").strip()
            if not content.startswith("gitdir:"):
                raise AgentAccountError(f"{root}: .git file does not contain a gitdir pointer")
            raw = content.split(":", 1)[1].strip()
            pointer_target = Path(raw)
            if not pointer_target.is_absolute():
                pointer_target = (root / pointer_target).resolve()
            else:
                pointer_target = pointer_target.resolve()
            # A worktree's pointer names its ADMIN dir — `<common>/worktrees/<name>`,
            # NOT the common dir. Comparing the two (measured: every real
            # `git worktree add` was refused) rejected the supported layout. The
            # invariant is the containment, and it is what catches redirection: a
            # pointer naming an unrelated store lands outside `resolved/worktrees`.
            expected_worktrees = resolved / "worktrees"
            if Path(os.path.realpath(pointer_target.parent)) != Path(os.path.realpath(expected_worktrees)):
                raise AgentAccountError(
                    f"{root}: .git pointer targets {pointer_target}, which is not a worktree admin dir under "
                    f"{expected_worktrees} (git reports common dir {resolved})"
                )
        return resolved

    def common_dir(self, path: Path | str) -> Path:
        """The object store a worktree writes to.

        One clone with many worktrees shares exactly one of these, and it is NOT
        under the worktree: a linked worktree only carries a `.git` file.
        """
        root = Path(os.path.realpath(path))
        if not self.is_worktree(root):
            raise AgentAccountError(f"{path} is not a git worktree")
        return self._safe_common_dir(root)

    def dot_git_path(self, path: Path | str) -> Path:
        root = Path(os.path.realpath(path))
        dot_git = root / ".git"
        if not dot_git.exists() and not dot_git.is_symlink():
            raise AgentAccountError(f"{root} is not a git worktree")
        return dot_git

    def nested_git_entries(self, root: Path | str) -> list[Path]:
        """Find nested repositories/submodules/worktrees inside an authorized root.

        A recursive rwX grant on the root covers every nested `.git` metadata path
        unless we explicitly protect or refuse it.
        """
        root = Path(os.path.realpath(root))
        found: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            current = Path(dirpath)
            # Skip the root worktree's own .git; it is handled separately.
            if current == root:
                dirnames[:] = [d for d in dirnames if d != ".git"]
                if ".git" in filenames:
                    filenames.remove(".git")
                continue
            for name in list(dirnames):
                if name == ".git":
                    found.append((current / name).resolve())
                    dirnames.remove(name)
            if ".git" in filenames:
                found.append((current / ".git").resolve())
        # Deduplicate while preserving order.
        seen: set[Path] = set()
        result: list[Path] = []
        for item in found:
            if item not in seen:
                seen.add(item)
                result.append(item)
        return result




def in_home_guard(cfg: Config, root: Path) -> None:
    """A worktree inside the developer's home needs the traverse grant, which is the
    one cost this design avoids — so it has to be asked for, not discovered later."""
    resolved, home = os.path.realpath(root), os.path.realpath(cfg.dev_home)
    if not is_within(resolved, home):
        return
    # `$HOME` ITSELF is refused even WITH the opt-in. `apply` snapshots `$HOME` as a
    # single NODE (the `--x` grant is not recursive); a recursive grant over the same
    # path could not be undone by that snapshot. A directory cannot be both the
    # non-recursive seam and a recursive root.
    if resolved == home:
        raise AgentAccountError(
            f"{resolved} is the developer's home; authorizing it as a worktree root would also grant it "
            "recursively, which the traverse-only snapshot cannot undo — pass a worktree inside it instead"
        )
    if cfg.allow_in_home:
        eprint(f"warning: authorized worktree inside the developer home: {resolved}")
        eprint(f"         it relies on the traverse grant, which opens {home}'s world-readable files")
        return
    raise AgentAccountError(f"{resolved} is inside {home}; pass --allow-in-home to accept the traverse grant")


def validate_roots(cfg: Config, git: Git) -> None:
    """Everything that can refuse, refuses before the first write — a root that is
    not a git worktree must not leave an account created and a host half-provisioned."""
    for root in cfg.roots:
        if not root.is_dir():
            raise AgentAccountError(f"not a directory: {root}")
        in_home_guard(cfg, root)
        if not git.is_worktree(root):
            raise AgentAccountError(f"{root} is not a git worktree")
        # Resolve common dir through the safe path so agent-writable .git pointers
        # cannot redirect provisioning to an arbitrary git metadata directory.
        git.common_dir(root)
        _require_no_nested_git_metadata(root)


def _require_no_nested_git_metadata(root: Path) -> None:
    """Refuse nested repositories/submodules inside an authorized root.

    A recursive rwX grant covers nested `.git/config` and `.git/hooks`, which can
    be used for code execution when the developer operates that nested repo. Until
    per-nested-repo protection is implemented, refuse them explicitly.
    """
    root = Path(os.path.realpath(root))
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        if current == root:
            # The root worktree's own .git is handled by the top-level checks.
            dirnames[:] = [d for d in dirnames if d != ".git"]
            continue
        if ".git" in dirnames or ".git" in filenames:
            nested = current / ".git"
            raise AgentAccountError(
                f"{root}: nested git metadata at {nested} is not supported; "
                "authorize a root without nested repositories/submodules, or remove them"
            )
