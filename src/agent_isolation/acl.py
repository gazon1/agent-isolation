"""ACL entries as data: parsing, policy, and the grants `apply` writes.

`getfacl` output is parsed here rather than grepped. Grant CALCULATION is a pure
function of the configuration; the one question it cannot answer alone — "does this
path's mask already cover the grant" — is asked by `mask_covers_grant` and handed in
as a callable, so the policy is testable without a host and `apply` and `check` read
the same answer.
"""

from __future__ import annotations

import grp
import os
import re
import stat
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .errors import AgentAccountError
from .runner import Runner

_ENTRY_RE = re.compile(
    r"^(?P<default>default:)?(?P<tag>user|group|mask|other):(?P<qual>[^:]*):"
    r"(?P<perms>[r-][w-][x-])(?:\s+#effective:(?P<eff>[r-][w-][x-]))?\s*$"
)

#: How many paths a directory may hold before the audit gives up on it.
#:
#: The audit reads the ACL of every file under a symlink's target, and a link
#: to `/` would turn `apply` into a scan of the whole filesystem. Past the
#: budget the answer is a REFUSAL — the tree was not examined, and "not
#: examined" is not "clean".
SCAN_BUDGET = 20_000


@dataclass(frozen=True)
class AclEntry:
    tag: str  # user | group | mask | other
    qualifier: str  # "" for the owner, owning group, mask and other
    perms: str  # "r-x"
    effective: str | None = None  # None: the mask does not limit the entry
    default: bool = False

    @property
    def named(self) -> bool:
        return self.tag in ("user", "group") and self.qualifier != ""

    @property
    def effective_perms(self) -> str:
        return self.effective or self.perms

    def __str__(self) -> str:
        return f"{'default:' if self.default else ''}{self.tag}:{self.qualifier}:{self.perms}"


def home_read_grant(
    entries: Sequence[AclEntry],
    agent: str,
    agent_groups: Sequence[str] = (),
    owner_group: str | None = None,
) -> list[str]:
    """Every entry by which `agent` would READ a file newly created in the home.

    The home is deliberately traversable (`user:agent:--x`), so the question is not
    "is there a named entry with an `r`" — that predicate was measured to pass a home
    carrying `default:other::r--`, and that entry is a real read grant:

        $ setfacl -d -m o::r .        # then, with umask 077, a new file
        mode=644                       # instead of 600

    In other words the default entry OVERRIDES the creator's umask, and everything
    under the home is then reachable through the traverse grant. The same holds for
    an unnamed entry reached by ownership or group (`user::r--`, `group::r--`,
    `default:group::r--` when `agent` is in the owning group).

    So the answer is computed the way the kernel computes it for a new file: which
    entries apply to `agent`, and do they carry an `r`.

    `owner_group` is the name of the group that OWNS the path. It is not optional in
    spirit: `group::r--` applies to whichever group owns the directory, so passing
    the agent's own group list here would report a grant the agent does not have.

    The MASK is deliberately not applied. An ACL mask caps NAMED entries only;
    `other` is never masked (measured: `o::r--` with `umask 077` yields a 0600 file
    while `mask::r--` leaves a 0644 — the mask is not the mechanism), so a read
    grant through `other` is real whatever the mask says.
    """
    grants: list[str] = []
    for entry in entries:
        if entry.tag == "other":
            reaches = True
        elif entry.tag == "group" and entry.qualifier == "":
            # The OWNING group: it reaches the agent only if the agent is IN it.
            reaches = owner_group is not None and owner_group in set(agent_groups)
        elif entry.tag == "user" and entry.qualifier == "":
            # The unnamed user entry is the file OWNER — the developer, never the
            # agent, which owns nothing in this home.
            reaches = False
        elif entry.tag == "group":
            # A NAMED group entry (`group:agent-dev:`) reaches the agent as a member.
            reaches = entry.qualifier in set(agent_groups)
        elif entry.tag == "user":
            reaches = entry.qualifier == agent
        else:
            reaches = False
        if reaches and "r" in entry.perms:
            grants.append(str(entry))
    return grants


def unrelated_would_widen(
    entries: Sequence[AclEntry],
    our_entities: Sequence[str],
    needed: str,
    is_dir: bool,
    default: bool = False,
) -> list[str]:
    """Which EXISTING entries would gain effective permissions if the mask grew.

    Growing the mask is what `setfacl --modify` does when our grant does not fit, and
    the mask caps the group class — so growing it for us can hand somebody else rights
    nobody intended. Measured: `user:nobody:rwx #effective:r--` under `mask::r--`
    became fully effective `rwx` the moment an unrelated entry was added.

    Covered by the mask, and therefore checked here:
      - NAMED user and group entries (`user:alice:`, `group:devs:`);
      - the OWNING GROUP (`group::`) — a review caught it being skipped, because
        `AclEntry.named` is false for it. Verified on the kernel: `group::rwx
        #effective:r--` under `mask::r--` became fully effective `rwx` when an
        unrelated entry was added, exactly like a named one.

    NOT covered, and deliberately not reported: `user::` (the OWNER) and `other::`.
    Both sit outside the mask — measured: `user::rwx` under `mask::r--` stays `rwx`,
    and `other::rwx` under `mask::r--` stays `rwx`. Reporting them would refuse
    provisioning for an expansion that cannot happen.

    The comparison is against the mask this grant WOULD produce, not against `needed`:
    `setfacl --modify` raises the mask to cover the union of the existing mask and the
    bits it adds. Using `needed` alone would report a widening for bits the new mask
    never grants.
    """
    mask = find_entry(entries, AclSpec("mask", "", "rwx", default=default))
    if mask is None:
        # No mask: every entry's own bits are already effective, so a mask appearing
        # later cannot widen anything — it can only cap.
        return []
    old_ceiling = mask.perms
    # `X` is not a bit: it means "execute on a directory, read on a regular file", so
    # it has to be resolved to `x`/`-` BEFORE the union. Left as the letter, `'x' in
    # "rX"` is False and the execute bit silently vanished from the calculation —
    # measured, and a hole of the same shape as the one this function was written for.
    wanted = "".join(
        bit if (bit in needed or (bit == "x" and "X" in needed and is_dir) or (bit == "r" and "X" in needed and not is_dir))
        else "-"
        for bit in "rwx"
    )
    # What `setfacl --modify` will raise the mask to: the union of what it covers now
    # and the bits our grant needs.
    new_ceiling = "".join(bit if (bit in old_ceiling or bit in wanted) else "-" for bit in "rwx")
    widened: list[str] = []
    entities = set(our_entities)
    for entry in entries:
        if entry.tag == "mask":
            continue
        # Our own two identities are the point of the grant, not third parties.
        if entry.qualifier and entry.qualifier in entities:
            continue
        # `user::` (owner) and `other::` are outside the mask.
        if entry.tag in ("user", "other") and entry.qualifier == "":
            continue
        before = entry.effective_perms
        after = "".join(bit if (bit in entry.perms and bit in new_ceiling) else "-" for bit in "rwx")
        if after != before:
            widened.append(f"{entry} ({before} -> {after})")
    return widened


def mask_covers(entries: Sequence[AclEntry], needed: str, is_dir: bool, default: bool = False) -> bool:
    """Is our grant already inside the path's ACL mask?

    When it is, `setfacl --no-mask` adds the entry and leaves the mask alone, so no
    unrelated named entry changes effective permissions. When it is not (or there is
    no mask at all), the mask has to grow and `--no-mask` would instead cap our own
    entry to the group bits — measured: `user:agent:rw- #effective:r--`.

    An entry with no mask is reported by `getfacl` with no `mask::` line; the owning
    group's bits are then the effective ceiling for the group class.
    """
    found = find_entry(entries, AclSpec("mask", "", "rwx", default=default))
    ceiling = found.perms if found is not None else None
    if ceiling is None:
        return False
    return bits_cover(ceiling, needed, is_dir)


def owner_group_of(path: Path) -> str | None:
    """The owning group's name, so `group::` entries can be weighed at all."""
    try:
        return grp.getgrgid(path.stat().st_gid).gr_name
    except (OSError, KeyError):
        return None


def write_grants(entries: Sequence[AclEntry], agent: str, agent_groups: Sequence[str]) -> list[str]:
    """The entries by which `agent` could WRITE into the directory.

    A named entry hands the agent the directory whatever the mode bits say, so
    the mode is not the whole answer: `user:agent:rw-` on a `root:root 0755`
    directory is a directory the agent can write in.

    Only the ACCESS entries count — a `default:` entry says what a NEW file
    would carry, not what the agent may write into the directory itself. And
    the EFFECTIVE permissions are the ones that count: a named entry capped by
    `mask::r--` grants nothing, and `getfacl` prints the cap as `#effective:`.

    The names come in as plain values, so this stays a policy question and not
    a host question: it never looks up an account of its own.
    """
    grants: list[str] = []
    for entry in entries:
        if entry.default:
            continue
        if not (
            (entry.tag == "user" and entry.qualifier == agent)
            or (entry.tag == "group" and entry.qualifier in agent_groups)
        ):
            continue
        if "w" in entry.effective_perms:
            grants.append(str(entry))
    return grants


@dataclass(frozen=True)
class AclSpec:
    """A grant the check looks for, written the way `getfacl` prints it."""

    tag: str
    qualifier: str
    perms: str
    default: bool = False

    def as_default(self) -> AclSpec:
        return AclSpec(self.tag, self.qualifier, self.perms, True)

    def __str__(self) -> str:
        return f"{'default:' if self.default else ''}{self.tag}:{self.qualifier}:{self.perms}"


def parse_getfacl(text: str) -> list[AclEntry]:
    entries = []
    for line in text.split("\n"):
        match = _ENTRY_RE.match(line.strip("\r"))
        if match:
            entries.append(
                AclEntry(
                    tag=match["tag"],
                    qualifier=match["qual"],
                    perms=match["perms"],
                    effective=match["eff"],
                    default=bool(match["default"]),
                )
            )
    return entries


@dataclass(frozen=True)
class AclPath:
    """One path of a `getfacl --recursive` dump: its owner, its group, its entries."""

    path: str
    owner: str
    group: str
    entries: tuple[AclEntry, ...]


def parse_getfacl_tree(text: str) -> list[AclPath]:
    """Every path of a `getfacl --recursive` dump.

    ONE dump instead of one `getfacl` per file: a shared toolchain holds
    thousands of files, and a subprocess each would take minutes.

    The owner and the owning group are read from the dump's own header lines,
    because the entries alone do not say who owns the path — and the answer to
    "may the agent write here" depends on exactly that.
    """
    paths: list[AclPath] = []
    path: str | None = None
    owner = ""
    group = ""
    entries: list[AclEntry] = []

    def flush() -> None:
        if path is not None:
            paths.append(AclPath(path=path, owner=owner, group=group, entries=tuple(entries)))

    for line in text.split("\n"):
        stripped = line.strip()
        if stripped.startswith("# file:"):
            flush()
            path = stripped[len("# file:") :].strip()
            owner = ""
            group = ""
            entries = []
            continue
        if stripped.startswith("# owner:"):
            owner = stripped[len("# owner:") :].strip()
            continue
        if stripped.startswith("# group:"):
            group = stripped[len("# group:") :].strip()
            continue
        match = _ENTRY_RE.match(stripped)
        if match:
            entries.append(
                AclEntry(
                    tag=match["tag"],
                    qualifier=match["qual"],
                    perms=match["perms"],
                    effective=match["eff"],
                    default=bool(match["default"]),
                )
            )
    flush()
    return paths


@dataclass(frozen=True)
class PathFacts:
    """What the host says about ONE path, for the write question.

    The mode and the ownership come from `stat`: they are the truth about the
    world bits and the group bits. The named ACL entries come from `getfacl`:
    a named entry hands the agent rights the mode does not show at all.

    `target` is set when the path is a SYMLINK: it names what the link points
    at, and then the mode, the owner and the entries above are the TARGET's —
    a link is written through its target, never through itself.
    """

    path: str
    uid: int
    gid: int
    mode: int
    group_name: str
    entries: tuple[AclEntry, ...]
    target: str | None = None


def write_reason(
    facts: PathFacts,
    agent: str,
    agent_uid: int | None,
    agent_groups: Sequence[str],
) -> str | None:
    """Why the agent may WRITE this path — or None, when it may not.

    Four ways to hold a write permission, and they are not the same thing:

    * the path is WORLD-writable (`other::rw-`) — every user, the agent included;
    * the path is GROUP-writable and the agent is in the owning group — the
      agent keeps its supplementary groups;
    * the path is OWNED by the agent, which writes it as its owner;
    * a NAMED entry hands write to the agent or to one of its groups.

    The MASK decides the last one: a named entry capped by `mask::r--` grants
    nothing, and `getfacl` prints the cap as `#effective:`.

    A sticky DIRECTORY the agent does NOT own is exempt: there an entry may
    only be removed or renamed by its owner, so the agent cannot replace the
    host's toolchain whatever the write bits say. The exemption is narrow on
    purpose, because the sticky bit is narrower than it looks:

      - it protects the ENTRIES of a DIRECTORY, so it says NOTHING about a
        regular file — a sticky file is still a file the agent can rewrite;
      - it protects an entry against everyone but the DIRECTORY's owner, so a
        sticky directory the AGENT owns is a directory the agent may empty and
        refill — there the owner check below is the one that must run.

    A SYMLINK is weighed by its TARGET (the facts carry it in `target`): the
    agent writes THROUGH the link, so the target's mode, owner and ACL are
    what decide — the link's own `0777` says nothing.
    """
    subject = f"it is a symlink to {facts.target}, which " if facts.target else "it "
    owned_by_agent = agent_uid is not None and facts.uid == agent_uid
    if not owned_by_agent and facts.mode & 0o1000 and stat.S_ISDIR(facts.mode):
        return None
    if owned_by_agent:
        return f"{subject}is owned by {agent}"
    if facts.mode & 0o002:
        return f"{subject}is world-writable"
    if facts.mode & 0o020 and facts.group_name in agent_groups:
        return f"{subject}is group-writable by {facts.group_name}"
    groups = set(agent_groups)
    for entry in facts.entries:
        if entry.default:
            # A `default:` entry says what a NEW file would carry, not what the
            # agent may write into this path.
            continue
        if entry.tag == "user" and entry.qualifier == agent:
            if "w" in entry.effective_perms:
                return f"{subject}has an ACL entry that lets {agent} write: {entry}"
        elif entry.tag == "group" and entry.qualifier and entry.qualifier in groups:
            if "w" in entry.effective_perms:
                return f"{subject}has an ACL entry that lets {entry.qualifier} write: {entry}"
    return None


def path_facts(
    root: Path,
    dump: str,
    group_name: Callable[[int], str],
    acl_of: Callable[[str], Sequence[AclEntry]] | None = None,
    dump_of: Callable[[str], str] | None = None,
) -> list[PathFacts]:
    """Every path UNDER `root`, with the facts the write question needs.

    The mode and the ownership come from `stat` — one call per path, no
    process. The named ACL entries come from ONE `getfacl --recursive` dump: a
    subprocess per file would take minutes on a real toolchain tree, and the
    dump is the same answer `apply` already takes for its snapshot.

    A SYMLINK is weighed by its TARGET, and the two sources have to agree on
    that or the answer is a mixture of two different paths. The dump is
    `--physical`: it says NOTHING about a link (measured — `getfacl` prints no
    block for one), while `stat` follows a link to its target. Reading the mode
    from the target and the entries from the link described the target with
    the LINK's ACL, which missed the very grant that lets the agent write
    through the link (`user:agent:rw-` on the target).

    So a link is resolved: the target's mode, owner and ACL entries are the
    facts, and the target is named in `PathFacts.target`. The link's own mode
    (`0777`) is never used — on Linux a link is written THROUGH its target.
    A target outside the dumped tree is read with `acl_of`; without it, a
    target whose ACL cannot be read is a REFUSAL, not a clean path.

    A link to a DIRECTORY reaches everything under that directory, so the tree
    under it is audited too: the walk does not descend into a link, and a
    writable file under the target would otherwise escape the audit while the
    agent reaches it through the link. A target INSIDE the tree needs no extra
    work — the walk already visited it under its real path. A target OUTSIDE is
    walked and dumped on its own (`dump_of`), within a budget: a link to `/`
    would otherwise turn `apply` into a scan of the whole filesystem, and past
    the budget the answer is a REFUSAL, not a guess.
    """
    root_real = os.path.realpath(root)
    facts: list[PathFacts] = []
    scanned: set[str] = {root_real}

    def scan(directory: str, entries_by_path: Mapping[str, Sequence[AclEntry]]) -> None:
        for path, dirfd, name in walk_below(directory):
            try:
                # Through the descriptor of the directory the walk listed, not
                # through its path: a directory swapped for another one between
                # the listing and the examination then no longer decides what
                # the audit saw.
                status = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
            except OSError:
                continue
            target: str | None = None
            entries = entries_by_path.get(str(path), ())
            if stat.S_ISLNK(status.st_mode):
                target = os.path.realpath(path)
                try:
                    status = os.stat(target)
                except OSError:
                    # A DANGLING link: there is nothing to write through.
                    continue
                if target in entries_by_path:
                    entries = entries_by_path[target]
                elif acl_of is not None:
                    entries = tuple(acl_of(target))
                else:
                    raise AgentAccountError(
                        f"{path}: cannot read the ACLs of its target {target}; refusing to guess whether "
                        "the agent can write through it"
                    )
            facts.append(
                PathFacts(
                    path=str(path),
                    uid=status.st_uid,
                    gid=status.st_gid,
                    mode=status.st_mode,
                    group_name=group_name(status.st_gid),
                    entries=tuple(entries),
                    target=target,
                )
            )
            if target is None or not os.path.isdir(target):
                continue
            if _inside(target, root_real) or target in scanned:
                # Inside the tree the walk has already been there; a target
                # already scanned is a link back into one — a cycle.
                continue
            scanned.add(target)
            if tree_size(target) > SCAN_BUDGET:
                raise AgentAccountError(
                    f"{path}: the directory it points at ({target}) holds more than {SCAN_BUDGET} paths; "
                    "refusing to audit a shared toolchain that reaches that far"
                )
            if dump_of is None:
                raise AgentAccountError(
                    f"{path}: the ACLs of {target} cannot be read; refusing to guess whether the agent "
                    "can write inside it"
                )
            sub = {entry.path: entry.entries for entry in parse_getfacl_tree(dump_of(target))}
            scan(target, sub)

    scan(str(root), {entry.path: entry.entries for entry in parse_getfacl_tree(dump)})
    return facts


def _inside(path: str, base: str) -> bool:
    """Whether a resolved path lies under a resolved base."""
    return path == base or path.startswith(base.rstrip("/") + "/")


def tree_size(root: str) -> int:
    """How many paths live under a directory.

    Counted with `scandir`, not with a walk: the point is to know whether the
    tree is small enough to audit BEFORE the audit reads every file's ACL, so
    the count has to stop the moment the answer is known. A walk builds a list
    of names for every directory it visits; `scandir` hands them out one at a
    time, and the budget ends the count right there.

    A SYMLINK to a directory is not descended into, exactly as the audit's own
    walk does not: the tree under such a link is audited on its own, against
    the same budget.
    """
    count = 0
    pending = [root]
    while pending:
        current = pending.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    count += 1
                    if count > SCAN_BUDGET:
                        return count
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(entry.path)
        except OSError:
            continue
    return count


def writable_paths(
    facts: Sequence[PathFacts],
    agent: str,
    agent_uid: int | None,
    agent_groups: Sequence[str],
) -> list[tuple[str, str]]:
    """Every path the agent could WRITE, with the reason.

    The grant on a shared resource is RECURSIVE: the agent reaches everything
    under it. A grant cannot TAKE AWAY a write bit that was already there, so
    a world-writable file inside the toolchain stays writable — and a writable
    toolchain file is a toolchain the agent can replace.
    """
    problems: list[tuple[str, str]] = []
    for fact in facts:
        reason = write_reason(fact, agent, agent_uid, agent_groups)
        if reason is not None:
            problems.append((fact.path, reason))
    return problems


def symlink_targets(facts: Sequence[PathFacts]) -> list[tuple[str, str]]:
    """Every symlink among the facts, with the path it points at.

    Plain values, so the caller decides what a link may not point at — the
    home is the host's business, not this module's.
    """
    return [(fact.path, fact.target) for fact in facts if fact.target is not None]


def find_entry(entries: Sequence[AclEntry], spec: AclSpec) -> AclEntry | None:
    for entry in entries:
        if (entry.tag, entry.qualifier, entry.default) == (spec.tag, spec.qualifier, spec.default):
            return entry
    return None


def bits_cover(granted: str, needed: str, is_dir: bool) -> bool:
    """Does `granted` (the EFFECTIVE bits) survive `needed`?

    `X` is NOT "read or execute". It is chmod's "execute if a DIRECTORY, read if
    a regular file", and which one it means has to be asked of the target:
    treating it as "either bit" told a directory with effective `rw-` that it
    satisfied `rwX`, and a directory without execute cannot be traversed at all.
    """
    for bit in needed:
        if bit in "rwx":
            if bit not in granted:
                return False
        elif bit == "X":
            if ("x" if is_dir else "r") not in granted:
                return False
    return True


def getfacl_unescape(text: str) -> str:
    """The inverse of getfacl's path quoting: `\\012` is a newline, `\\\\` a backslash."""
    raw = text.encode("utf-8", "surrogateescape")
    out = bytearray()
    i = 0
    while i < len(raw):
        if raw[i] == 0x5C:
            if raw[i + 1 : i + 2] == b"\\":
                out.append(0x5C)
                i += 2
                continue
            octal = re.match(rb"[0-7]{3}", raw[i + 1 : i + 4])
            if octal and int(octal.group(), 8) < 256:
                out.append(int(octal.group(), 8))
                i += 4
                continue
        out.append(raw[i])
        i += 1
    return os.fsdecode(bytes(out))


def dump_paths(dump: str) -> set[str]:
    """Every path a `getfacl --recursive` dump names, as the real path."""
    return {getfacl_unescape(line[len("# file: ") :]) for line in dump.split("\n") if line.startswith("# file: ")}


def walk_below(root: str) -> Iterator[tuple[str, int, str]]:
    """Every path under `root`, with the descriptor of the directory it was found in.

    `os.fwalk` rather than `os.walk`: it hands out the descriptor of the
    directory it is listing, so an entry can be examined THROUGH that
    descriptor. A directory swapped for another one between the listing and the
    examination then no longer decides what the audit saw — the audit reads
    the directory it actually listed.

    The descriptor is only open while the walk is in that directory, so the
    consumer has to use it before asking for the next entry.
    """
    for dirpath, dirnames, filenames, dirfd in os.fwalk(root, follow_symlinks=False):
        for name in dirnames + filenames:
            yield os.path.join(dirpath, name), dirfd, name


def mask_covers_grant(runner: Runner, cfg: Config, path: Path, needed: str, default: bool) -> bool:
    """Can our grant be added WITHOUT growing the mask over someone else's bits?

    Two answers, and the second one can be a refusal rather than a boolean:
    `--no-mask` is safe only when the mask already covers us. When it does not,
    growing it is the only way to make our own grant effective — but if that
    growth would widen an UNRELATED entry's effective permissions, provisioning
    stops with that entry named. Silently rewriting somebody's ACL is not a
    provisioning detail; the snapshot would restore it, but only at rollback, and
    the expansion lasts for the whole time the agent works.
    """
    facl = runner.capture("getfacl", "--absolute-names", str(path))
    if facl.rc != 0:
        detail = (facl.err or facl.out).strip() or f"exit {facl.rc}"
        raise AgentAccountError(
            f"{path}: cannot read ACLs with getfacl ({detail}); refusing to compute mask changes"
        )
    parsed = parse_getfacl(facl.out)
    if facl.out.strip() and not parsed and "# file:" not in facl.out:
        raise AgentAccountError(f"{path}: getfacl returned unexpected output; refusing to compute mask changes")
    entries = [e for e in parsed if e.default == default]
    if mask_covers(entries, needed, path.is_dir(), default=default):
        return True
    # BOTH of this tool's identities are exempt in ONE call: a path grants the
    # agent user or the seam group, and capping "the other one" protects nobody.
    widened = unrelated_would_widen(
        entries, (cfg.agent_user, cfg.agent_group), needed, path.is_dir(), default=default
    )
    if widened:
        raise AgentAccountError(
            f"{path}: granting {needed} needs a wider ACL mask"
            f"{' (default)' if default else ''}, and that would widen permissions nobody asked about: "
            + "; ".join(widened)
            + ". Narrow those entries by hand, or drop this path from the authorization"
        )
    return False


def calculate_grants(
    cfg: Config,
    *,
    common_dirs: Mapping[Path, Path],
    covered: Callable[[Path, str, bool], bool],
    state: str = "present",
) -> list[dict[str, object]]:
    """Every ACL this tool writes, as declared entries.

    The developer's home carries NO grant for the agent — not even a traverse bit.
    A traverse grant there opened every world-readable file under it (`.gitconfig`,
    `.envrc`, the mode-0644 dotfiles) to an agent that had no business reading them,
    and it was the ONE broad grant this design used to have. So the home is not
    granted; it is explicitly UN-granted, so a host provisioned by an older version
    is repaired rather than left with the old entry. The home is snapshotted before
    that removal, so `rollback` restores the ACL the host had.

    A shared toolchain is reached through the host-managed shared root, never
    through the developer's home: the leaf gets `rX` and each explicitly approved
    intermediate directory gets `--x` — the path is opened, never listed.

    The leaf's ACL lands on the REAL directory, not on a symlink that names it:
    a POSIX ACL belongs to an inode, and a symlink has none of its own to hold
    one (`setfacl --physical` on a symlink fails with ELOOP). The kernel opens
    the target, so the target is what gets the grant — see `Config.grant_target`.

    The SDK, the toolchain and the worktrees are TWO entries each — the access
    entry and the default entry — because `recursive` and `default` cannot be one
    declaration (see the playbook's note). Measured: the pair produces exactly what
    `setfacl --recursive --modify … --modify default:…` produces.

    `preserve_mask` is asked per target, because `setfacl --modify` RECALCULATES the
    mask and that escalates entries nobody asked about — measured on one file: an
    unrelated `user:nobody:rwx` capped to `#effective:r--` by `mask::r--` became
    fully effective the moment a group entry was added. Where a mask already covers
    our grant, it is left alone.
    """
    missing = cfg.missing_required
    if missing:
        raise AgentAccountError(
            "required shared path is missing: "
            + ", ".join(str(directory) for directory in missing)
            + f" — a toolchain the agent needs has to live under {cfg.shared_root} "
            "(move it there, or bind-mount it there), not in the developer's home"
        )
    grants: list[dict[str, object]] = []
    # The developer's home: no grant at all, and the agent's OLD entry removed.
    # `state: absent` is a repair, not a grant: a host provisioned by an earlier
    # version carries `user:agent:--x` there, and leaving it would keep the broad
    # access this change removes.
    for default in (False, True):
        grants.append(
            {
                "path": str(cfg.dev_home),
                "entity": cfg.agent_user,
                "etype": "user",
                "recursive": False,
                "default": default,
                "state": "absent",
            }
        )
    # Traverse the intermediate directories on the way to a shared resource — a
    # leaf grant is unreachable through an ancestor that cannot be traversed.
    # `--x` only: it opens the path without a listing.
    #
    # `preserve_mask` here too: without it `setfacl --modify` RECALCULATES the
    # mask, and a mask that grows to cover our `--x` hands an unrelated named
    # entry the bits the mask used to cap — measured on a `mask::r--` directory
    # with `user:another:rwx`, the other user became effectively `rwx`. The leaf
    # grants ask the same question, and the answer is the same refusal.
    for parent in cfg.toolchain_parents:
        if not parent.is_dir():
            continue
        grants.append(
            {
                "path": str(parent),
                "entity": cfg.agent_user,
                "etype": "user",
                "permissions": "--x",
                "recursive": False,
                "default": False,
                "preserve_mask": covered(parent, "--x", False),
                "state": state,
            }
        )
    for directory in cfg.shared_dirs:
        if not directory.is_dir():
            # An OPTIONAL resource that is not there. A required one was already
            # refused above, so this is never a silent skip of something needed.
            continue
        # The ACL lands on the REAL directory. A symlink holds no ACL of its own:
        # `setfacl --physical` on one fails with ELOOP, and the kernel opens the
        # target — so the target is what gets the grant.
        target = cfg.grant_target(directory)
        for default in (False, True):
            grants.append(
                {
                    "path": str(target),
                    "entity": cfg.agent_user,
                    "etype": "user",
                    "permissions": "rX",
                    "recursive": True,
                    "default": default,
                    "preserve_mask": covered(target, "rX", default),
                    "state": state,
                }
            )
    for root in cfg.roots:
        # Where git keeps this worktree's index decides whether `.git/` needs a
        # default entry: `.git/index` for a plain worktree, `.git/worktrees/<name>/`
        # (already granted recursively) for a linked one. ONE predicate, read by
        # `apply` and `check` alike.
        common = common_dirs[root]
        self_contained_index = common == Path(os.path.realpath(root)) / ".git"
        # The WORKTREE only. The common git dir is NOT granted here — it is handled
        # below, per subdirectory, because a recursive grant on `.git` itself lets
        # the agent rename a fresh `.git/config.lock` over `config` (POSIX rename
        # needs write on the DIRECTORY, not on the target).
        for default in (False, True):
            grants.append(
                {
                    "path": str(root),
                    "entity": cfg.agent_group,
                    "etype": "group",
                    "permissions": "rwX",
                    "recursive": True,
                    "default": default,
                    "preserve_mask": covered(root, "rwX", default),
                    "state": state,
                }
            )
        # The shared git store: the agent gets EXACTLY the subdirectories git writes
        # to, and NOT the `.git` directory itself.
        #
        # The earlier model — grant `rwX` recursively and then remove the entry from
        # `config` and `hooks` — does not hold, and a live probe broke it in one
        # command. `git config --local` writes `config.lock` IN `.git/` and RENAMES
        # it over `config`; POSIX rename needs write on the DIRECTORY, not on the
        # target, so the removed entry protected only the old inode. Measured: after
        # `git config --local core.hooksPath /tmp/evil` as another uid, `.git/config`
        # was owned by that uid, carried the inherited `user:<uid>:rwx` entry, and the
        # hook directory it named then ran as the developer. There is no post-hoc
        # `setfacl` that closes this: the write and the rename happen inside one git
        # command, before anything of ours runs again.
        #
        # So `.git/` itself is `r-x` for the seam (no write => no create, no rename),
        # and the four directories git genuinely writes are granted recursively:
        # `objects` (blobs, trees, commits), `refs` (branch tips), `logs` (reflogs)
        # and `worktrees` (the per-worktree HEAD/index/refs a linked worktree needs).
        # Measured on a linked worktree as a different uid: `git status`, `git diff`,
        # `git add`, `git commit`, `git branch` and `git checkout -b` ALL still work,
        # while `git config --local` answers "could not lock config file … Permission
        # denied". `git` reports `Unable to create '.git/packed-refs.lock'` and
        # carries on — the packed form is git's own optimisation, and refs are
        # written per-branch under `refs/`.
        #
        # The denial of `config` and `hooks` stays as well: belt and braces, so a
        # host that already carries them writable is repaired.
        for writable in ("objects", "refs", "logs", "worktrees"):
            directory = common / writable
            if not directory.is_dir():
                continue
            for default in (False, True):
                grants.append(
                    {
                        "path": str(directory),
                        "entity": cfg.agent_group,
                        "etype": "group",
                        "permissions": "rwX",
                        "recursive": True,
                        "default": default,
                        "preserve_mask": covered(directory, "rwX", default),
                        "state": state,
                    }
                )
        # `.git/` itself: traverse and read, never write. This is what makes the
        # rename-over-config impossible, and it must come AFTER the recursive grants
        # above so it is not undone by them.
        #
        # `default` is the ROOT's shape, not a constant: for a plain worktree the
        # index lives at `.git/index`, so a default entry is what lets the agent
        # write an index the developer creates. For a LINKED worktree the index is
        # at `.git/worktrees/<name>/index` — inside the directory granted
        # recursively above — so a default entry here is unnecessary and was the
        # reason `apply` and `check` disagreed (measured: `apply` exited 0, `check`
        # then failed "no 'default:group:agent-dev:r-x'"). `check` derives the same
        # answer from the same predicate, so the two cannot drift.
        grants.append(
            {
                "path": str(common),
                "entity": cfg.agent_group,
                "etype": "group",
                "permissions": "r-x",
                "recursive": False,
                "default": self_contained_index,
                "state": state,
            }
        )
        # Linked worktree .git pointer file lives in the authorized root and would be
        # writable via the root recursive rwX grant. Deny group ACL entries on it and
        # force the pointer to be root-owned and not group/world writable.
        dot_git = Path(os.path.realpath(root)) / ".git"
        if dot_git.is_file() and not dot_git.is_symlink():
            for default in (False, True):
                grants.append(
                    {
                        "path": str(dot_git),
                        "entity": cfg.agent_group,
                        "etype": "group",
                        "default": default,
                        "recursive": False,
                        "state": "absent",
                    }
                )
            grants.append(
                {
                    "path": str(dot_git),
                    "entity": cfg.agent_user,
                    "etype": "user",
                    "default": False,
                    "recursive": False,
                    "state": "absent",
                }
            )
        # And the two paths that must carry no grant at all, access or default: a host
        # that already has them writable is repaired here, and `check` fails on them.
        for denied in (common / "config", common / "hooks"):
            if not denied.exists():
                continue
            for default in (False, True):
                grants.append(
                    {
                        "path": str(denied),
                        "entity": cfg.agent_group,
                        "etype": "group",
                        "default": default,
                        "recursive": True,
                        "state": "absent",
                    }
                )
    return grants
