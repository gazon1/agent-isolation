"""ACL entries as data: reading them, the policy, and the grants `apply` writes.

The ACL of a path is read from the kernel's own `system.posix_acl_access`
xattr: one syscall per path, no subprocess, and nothing to parse of somebody
else's formatting.

Grant CALCULATION is a pure function of the configuration and of the FACTS the
host was asked about: the observations are collected at the infrastructure
boundary and handed in as data, and the answer comes back as typed grants. The
one question it cannot answer alone — "does this path's mask already cover the
grant" — is decided by the pure `mask_covers_grant` over the entries it is
given, so the policy is testable without a host and `apply` and `check` read the
same answer.

`getfacl` is still run for one thing only: the SNAPSHOT of the ACLs before
`apply` writes. That text is what `setfacl --restore` reads back, so it has to
stay exactly as `getfacl` prints it.
"""

from __future__ import annotations

import errno
import grp
import os
import pwd
import re
import stat
import struct
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

from .config import Config
from .errors import AgentAccountError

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


class RawEntry(NamedTuple):
    """One entry of an ACL xattr, as the kernel stores it.

    `tag` is the entry kind (`user`, `group`, `mask`, `other`), `qualifier` the
    name it carries (empty for the owner, the owning group, the mask and other)
    and `perms` the permission bits.
    """

    tag: str
    qualifier: str
    perms: str


#: Where the kernel keeps a POSIX ACL.
ACL_ACCESS_XATTR = "system.posix_acl_access"
ACL_DEFAULT_XATTR = "system.posix_acl_default"

_ACL_XATTR_VERSION = 2
_ACL_USER_OBJ = 0x01
_ACL_USER = 0x02
_ACL_GROUP_OBJ = 0x04
_ACL_GROUP = 0x08
_ACL_MASK = 0x10
_ACL_OTHER = 0x20
_ACL_UNDEFINED_ID = 0xFFFFFFFF


def system_user_name(uid: int) -> str:
    """The name of a uid, or the number itself when no account carries it.

    The same answer `getfacl` gives: an id that is in no passwd database is
    printed as the number, and a policy that compares it with a name then says
    no — which is the honest answer.
    """
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def system_group_name(gid: int) -> str:
    """The name of a gid, or the number itself when no group carries it."""
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def _perms(bits: int) -> str:
    """The three permission bits, the way `getfacl` prints them."""
    return "".join(bit if bits & mask else "-" for bit, mask in (("r", 0o4), ("w", 0o2), ("x", 0o1)))


def _base_entries(mode: int) -> list[AclEntry]:
    """The ACL of a path with NO extended ACL: the three entries the mode says.

    Such a path has no `system.posix_acl_access` xattr at all — the kernel
    reports ENODATA — and `getfacl` prints exactly these three lines for it.
    """
    return [
        AclEntry("user", "", _perms((mode >> 6) & 0o7)),
        AclEntry("group", "", _perms((mode >> 3) & 0o7)),
        AclEntry("other", "", _perms(mode & 0o7)),
    ]


@dataclass(frozen=True)
class ObjectFacts:
    """What the host says about ONE object, read through ONE descriptor.

    The mode, the owner and the ACL all come from the same open file, so they
    cannot describe two different objects: a path that is replaced while the
    audit looks at it is either the object that was audited or a REFUSAL,
    never a mixture of two.

    `target` is set when the object was reached through a SYMLINK: it names
    what the link points at, and then the status and the entries are the
    TARGET's — a link is written through its target, never through itself.
    """

    status: os.stat_result
    entries: tuple[AclEntry, ...]
    target: str | None = None


def _open_or_refuse(name: str, flags: int, dir_fd: int | None = None, label: str | None = None) -> int:
    """Open a path, or refuse: a path that cannot be opened is not a clean path.

    `O_PATH` asks the kernel for a descriptor without touching the file's
    contents, which is what the ACL read needs: the descriptor alone pins the
    object, so the mode and the ACL that are read through it belong together.
    """
    try:
        if dir_fd is None:
            return os.open(name, flags)
        return os.open(name, flags, dir_fd=dir_fd)
    except OSError as error:
        raise AgentAccountError(
            f"{label or name}: cannot read ACLs ({error.strerror}); refusing to guess whether the agent "
            "can write it"
        ) from error


def _fd_path(fd: int, label: str) -> str:
    """The path the KERNEL gives for an open file.

    `os.path.realpath` resolves the NAME again, and the name may lead
    somewhere else by then: the directory that held the link may have been
    renamed or replaced. The descriptor pins the object, and the kernel's own
    answer for that descriptor names the object that was audited — which is
    what the scan below and the home check have to walk.
    """
    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError as error:
        raise AgentAccountError(
            f"{label}: cannot name the object that was audited ({error.strerror}); refusing to guess"
        ) from error


class AclReader:
    """The ACLs of paths, read from the host.

    The source is the kernel's own xattr — one syscall per path. `getfacl` is
    not needed to answer the question, and a `getfacl --recursive` dump is not
    needed to answer it for a whole tree either: reading the xattr of each path
    is both quicker and simpler than parsing a dump of somebody else's
    formatting, and it cannot be fooled by a path the dump escaped.

    A directory may also carry a DEFAULT ACL, which says what a NEW file under
    it would carry — read from `system.posix_acl_default`, and only for
    directories.

    The names are resolved by the caller: the agent's own uid is mapped to the
    agent's name even when the account is not in the passwd database yet, so a
    grant to it is recognised as a grant to it.
    """

    def __init__(
        self,
        user_name: Callable[[int], str] = system_user_name,
        group_name: Callable[[int], str] = system_group_name,
    ):
        self.user_name = user_name
        self.group_name = group_name

    def entries(self, path: str) -> tuple[AclEntry, ...]:
        """The ACCESS and DEFAULT entries of one path.

        A path whose ACL cannot be read is a REFUSAL, not an empty ACL: the
        mode bits do not say whether a named entry hands the agent write, and
        "not read" is not "clean".
        """
        fd = _open_or_refuse(path, os.O_PATH)
        try:
            return self._entries_of(fd, path)
        finally:
            os.close(fd)

    def object(self, dirfd: int, name: str, path: str) -> ObjectFacts:
        """The facts of ONE entry of a directory, read through ONE descriptor.

        The entry is opened INSIDE the directory the walk listed, so a
        directory swapped for another one between the listing and the
        examination does not decide what the audit saw. The mode, the owner
        and the ACL then come from that same descriptor: they cannot describe
        two different objects, which a `stat` by one name and an ACL read by
        another could.

        A SYMLINK holds no ACL of its own — what the agent writes through it
        is the TARGET's. The kernel resolves the link in the one call that
        opens the target, so the target cannot change under the audit either;
        and the link is checked afterwards, so a link that was changed while
        it was audited is a REFUSAL rather than a fact about another object.
        The target is named by the KERNEL, through that descriptor, so the
        scan that follows it walks the object that was audited.
        """
        fd = _open_or_refuse(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=dirfd, label=path)
        try:
            status = os.fstat(fd)
            target: str | None = None
            if stat.S_ISLNK(status.st_mode):
                target_fd = _open_or_refuse(name, os.O_PATH, dir_fd=dirfd, label=path)
                os.close(fd)
                fd = target_fd
                status = os.fstat(fd)
                current = os.stat(name, dir_fd=dirfd)
                if (current.st_dev, current.st_ino) != (status.st_dev, status.st_ino):
                    raise AgentAccountError(
                        f"{path}: the link changed while it was audited; refusing to guess what it points at"
                    )
                target = _fd_path(fd, path)
            return ObjectFacts(status, self._entries_of(fd, path), target)
        finally:
            os.close(fd)

    def _entries_of(self, fd: int, path: str) -> tuple[AclEntry, ...]:
        """The entries of an OPEN file: its own ACL, and the default one of a directory."""
        status = os.fstat(fd)
        access = self._xattr(fd, ACL_ACCESS_XATTR, path)
        entries = list(_base_entries(status.st_mode)) if access is None else self._entries(access, False)
        if stat.S_ISDIR(status.st_mode):
            default = self._xattr(fd, ACL_DEFAULT_XATTR, path)
            if default is not None:
                entries.extend(self._entries(default, True))
        return tuple(entries)

    def _xattr(self, fd: int, name: str, path: str) -> bytes | None:
        """The raw xattr of an OPEN file, or None when it has no extended ACL.

        The xattr is read THROUGH the descriptor, not through the path: the
        descriptor names the object that was audited, and a path may name
        another one by the time it is read.
        """
        try:
            return os.getxattr(f"/proc/self/fd/{fd}", name)
        except OSError as error:
            if error.errno in (errno.ENODATA, errno.EOPNOTSUPP):
                return None
            raise AgentAccountError(
                f"{path}: cannot read ACLs ({error.strerror}); refusing to guess whether the agent "
                "can write it"
            ) from error

    def _entries(self, data: bytes, default: bool) -> list[AclEntry]:
        """The entries of one xattr, in the order `getfacl` prints them.

        The xattr holds the version, then one eight-byte record per entry: the
        tag, the permission bits and the id the tag names. The id is the uid
        for a named user, the gid for a named group, and undefined for the
        owner, the owning group, the mask and other.

        The MASK caps the group class: a named entry and the owning group's
        entry are what it limits, and the effective permissions are the ones
        that count. `getfacl` prints the capped ones as `#effective:`.
        """
        version = int.from_bytes(data[:4], "little")
        if version != _ACL_XATTR_VERSION:
            raise AgentAccountError(
                f"unsupported ACL version {version}; refusing to guess what the ACL of this path allows"
            )
        raw: list[RawEntry] = []
        mask: str | None = None
        for offset in range(4, len(data) - 7, 8):
            tag, bits, ident = struct.unpack_from("<HHI", data, offset)
            perms = _perms(bits)
            if tag == _ACL_USER_OBJ:
                raw.append(RawEntry("user", "", perms))
            elif tag == _ACL_USER:
                raw.append(RawEntry("user", self.user_name(ident), perms))
            elif tag == _ACL_GROUP_OBJ:
                raw.append(RawEntry("group", "", perms))
            elif tag == _ACL_GROUP:
                raw.append(RawEntry("group", self.group_name(ident), perms))
            elif tag == _ACL_MASK:
                mask = perms
                raw.append(RawEntry("mask", "", perms))
            elif tag == _ACL_OTHER:
                raw.append(RawEntry("other", "", perms))
        entries: list[AclEntry] = []
        for tag, qualifier, perms in raw:
            effective = None
            if mask is not None and (tag == "group" or (tag == "user" and qualifier)):
                capped = "".join(bit if bit in perms and bit in mask else "-" for bit in "rwx")
                if capped != perms:
                    effective = capped
            entries.append(
                AclEntry(tag=tag, qualifier=qualifier, perms=perms, effective=effective, default=default)
            )
        return entries

    def facts(self, path: str) -> ObjectFacts:
        """The status and the ACLs of ONE path, read through ONE descriptor.

        The mode, the owner and the ACL come from the same open file, so they
        cannot describe two different objects: a path that is replaced while it
        is read is either the object that was read or a REFUSAL, never a
        mixture of two.

        A symlink is resolved by the kernel in the one call that opens it, so
        the facts are the TARGET's — what the kernel would decide about when it
        opens the same path.
        """
        fd = _open_or_refuse(path, os.O_PATH)
        try:
            return ObjectFacts(os.fstat(fd), self._entries_of(fd, path))
        finally:
            os.close(fd)


#: The permission bits the kernel's own rule is asked about: write is 2,
#: read is 4, execute is 1.
WRITE = 2
READ = 4
EXEC = 1

#: The three permission characters the kernel's rule speaks in.
_PERM_BITS = {"r": READ, "w": WRITE, "x": EXEC}


def _bits(perms: str) -> int:
    """The permission bits a permission string carries."""
    bits = 0
    for character, bit in _PERM_BITS.items():
        if character in perms:
            bits |= bit
    return bits


def _union(perms: Sequence[str]) -> str:
    """The union of permission strings — the way the kernel unions a group class."""
    return "".join(character for character in "rwx" if any(character in entry for entry in perms))


def _entry(entries: Sequence[AclEntry], tag: str, qualifier: str) -> AclEntry | None:
    """The one entry with this tag and qualifier, or None."""
    for entry in entries:
        if entry.tag == tag and entry.qualifier == qualifier:
            return entry
    return None


def permissions_of(facts: ObjectFacts, uid: int, gids: frozenset[int]) -> str:
    """The permission bits the KERNEL grants UID (with GIDS) on this object.

    THE KERNEL'S OWN RULE, WITH THE ACL INCLUDED. The mode's owner, group and
    other bits are only the WHOLE of it: a path that carries a POSIX ACL is
    decided by the ACL's entries — a NAMED entry for the user, a named entry for
    one of the groups, and the MASK that caps the group class — and the mode's
    group bits are the MASK's projection, not the group entry's.

    So the rule the kernel applies is: the OWNER's entry when the identity is
    the owner (the mask does NOT cap it), the NAMED USER entry when there is
    one (the mask caps it), the GROUP CLASS when one of the identity's groups
    is in it (the union of the matching entries, capped by the mask), and OTHER
    for everybody else.

    WHY THIS LIVES HERE AND NOT IN `accounts`: the rule needs the kernel's ACL
    entries, and the entries are read here — `accounts` sits BELOW this layer
    and may not import it, so a rule that reads ACLs cannot live below the
    reader. And it is the WHOLE of the rule: a rule that looked at the mode
    bits alone would refuse a path the operator granted the agent with an ACL
    entry (`setfacl -m u:agent:rw /dev/kvm`), which is one of the two ways
    the operator can make a device usable.
    """
    status = facts.status
    entries = [entry for entry in facts.entries if not entry.default]
    user = system_user_name(uid)
    if system_user_name(status.st_uid) == user:
        own = _entry(entries, "user", "")
        return own.perms if own is not None else ""
    named = _entry(entries, "user", user)
    if named is not None:
        return named.effective_perms
    groups = {system_group_name(gid) for gid in gids}
    matched: list[AclEntry] = []
    owning = _entry(entries, "group", "")
    if owning is not None and status.st_gid in gids:
        matched.append(owning)
    matched.extend(
        entry for entry in entries if entry.tag == "group" and entry.named and entry.qualifier in groups
    )
    if matched:
        return _union([entry.effective_perms for entry in matched])
    other = _entry(entries, "other", "")
    return other.perms if other is not None else ""


def permissions_for(path: Path, uid: int, gids: frozenset[int]) -> str:
    """The permission bits the kernel grants UID (with GIDS) on PATH.

    The path is read through ONE descriptor, so the mode, the owner and the ACL
    that decide the answer belong to the same object.
    """
    return permissions_of(AclReader().facts(str(path)), uid, gids)


def may_use(path: Path, uid: int, gids: frozenset[int], want: int) -> bool:
    """May the identity (UID, GIDS) use PATH the way WANT says?

    ONE implementation, because the answers have to agree: the admission step
    asks it about the tool the agent has to run, and the device check asks it
    about the node the plan promises the agent. Two copies of the kernel's rule
    would drift, and a drift here is a boundary that holds on one side of the
    tool and not on the other.

    A path whose ACL cannot be read is a REFUSAL, not an empty ACL: the mode
    bits do not say whether a named entry hands the agent write, and "not
    read" is not "clean".
    """
    try:
        perms = permissions_for(path, uid, gids)
    except (OSError, AgentAccountError):
        return False
    return bool(_bits(perms) & want)


def device_problem(device: Path, uid: int, gids: frozenset[int]) -> str:
    """Why the identity CANNOT open DEVICE read/write on this host, or "" when it can.

    THE NAMESPACE GRANTS NO ACCESS THE HOST DOES NOT. MEASURED on this host
    with bubblewrap 0.12.0: the same process, outside the namespace and
    inside it, got the SAME answers — `/dev/kvm` (root:kvm 0660) opened
    read-write because the caller is in the `kvm` group, `/dev/loop0`
    (root:disk 0660) was refused with EACCES because it was not, and
    `/etc/shadow` (root, 0000) was refused inside the namespace as well. A
    node bound with `--dev-bind` appears inside as `nobody:nobody` with the
    host's mode bits, and the access decision is still the HOST's: the
    kernel's own rule — the mode's bits AND the POSIX ACL entries — applied to
    the identity's real uid and groups.

    So a device the agent may not open on the host stays unopenable inside,
    and a plan that names one promises a capability the agent does not have.

    A DEVICE CAPABILITY MEANS THE NODE CAN BE OPENED READ/WRITE. A node the
    agent may only read is a node it cannot use the way a device is used —
    `/dev/kvm` opened read-only is not a hypervisor — and a plan that promises
    it promises half a capability.

    The node also has to BE a device: `--dev-bind` binds what the path
    resolves to, so a path under /dev that resolves to an ordinary file
    would put that file into the namespace.
    """
    try:
        facts = AclReader().facts(str(device))
    except FileNotFoundError:
        return "this host has no such device"
    except AgentAccountError as error:
        # The reader refuses a path it cannot open, and it keeps the error it
        # refused on as the cause: "there is no such node" and "I could not
        # look" are different answers, and the caller is told which one it is.
        cause = error.__cause__
        if isinstance(cause, FileNotFoundError):
            return "this host has no such device"
        return f"it cannot be looked at ({cause.strerror if cause is not None else error})"
    except OSError as error:
        return f"it cannot be looked at ({error.strerror or error})"
    status = facts.status
    if not stat.S_ISCHR(status.st_mode) and not stat.S_ISBLK(status.st_mode):
        return "it is not a device node"
    granted = permissions_of(facts, uid, gids)
    bits = _bits(granted)
    if bits & READ and bits & WRITE:
        return ""
    owner = system_user_name(status.st_uid)
    group = system_group_name(status.st_gid)
    what = "read only" if bits & READ else ("write only" if bits & WRITE else "nothing")
    return (
        f"the agent may not open it read/write: it is {owner}:{group} "
        f"{status.st_mode & 0o7777:04o}, and the agent's own uid and groups get {what} of it — "
        "neither the mode bits nor a POSIX ACL entry gives the agent that"
    )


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

    The MASK caps the group class: the OWNING group's entry and the NAMED entries
    are what it limits, and the capped permissions are the ones the kernel grants.
    `other` and the owner are never masked (measured: `o::r--` with `umask 077`
    yields a 0600 file while `mask::r--` leaves a 0644 — the mask is not the
    mechanism), so a read grant through `other` is real whatever the mask says,
    and a read grant through a CAPPED group entry is not.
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
        if reaches and "r" in entry.effective_perms:
            grants.append(str(entry))
    return grants


def _mode_class(mode: int, shift: int) -> str:
    """One class of the mode bits as the permission string the ACL uses."""
    bits = (mode >> shift) & 7
    return ("r" if bits & 4 else "-") + ("w" if bits & 2 else "-") + ("x" if bits & 1 else "-")


def traverses_without_ours(
    facts: PathFacts,
    agent_uid: int | None,
    agent_groups: Sequence[str],
) -> bool:
    """Whether the agent already walks through this directory on the HOST's own.

    The host's own permissions are the owner's bit, the owning group's bit, the
    world's bit and a named entry for a group the agent is in. A NAMED USER
    entry is NOT one of them: a named user reaches only that user, and the one
    this tool writes (`user:<agent>`) is exactly what has to stop counting —
    a persistent entry of ours keeps a directory open long after the host
    closed it again, so the ancestor would still be traversable for the agent
    when the operator tightens it, which is the very thing the operator did.

    So the answer is asked about the host's permissions only, and it decides
    whether a traverse grant of ours is written there at all.

    The MODE decides when the ACL carries no base entries: a directory without
    an extended ACL has none, and its mode IS its permissions.
    """
    groups = set(agent_groups)
    owner = group = other = None
    for entry in facts.entries:
        if entry.default:
            # A `default:` entry says what a NEW file would carry, not what the
            # agent may walk through this directory now.
            continue
        if entry.tag == "user" and entry.qualifier == "":
            owner = entry.effective_perms
        elif entry.tag == "group" and entry.qualifier == "":
            group = entry.effective_perms
        elif entry.tag == "other":
            other = entry.effective_perms
        elif entry.tag == "group" and entry.qualifier in groups:
            # A NAMED GROUP the agent is in: the host's own entry, and the only
            # one beyond the three classes that reaches the agent.
            if "x" in entry.effective_perms:
                return True
    if owner is None:
        owner = _mode_class(facts.mode, 6)
    if group is None:
        group = _mode_class(facts.mode, 3)
    if other is None:
        other = _mode_class(facts.mode, 0)
    # The owner: the agent walks as the owner when it owns the directory.
    if agent_uid is not None and facts.uid == agent_uid and "x" in owner:
        return True
    # The OWNING group, which reaches the agent only when the agent is in it.
    if facts.group_name in groups and "x" in group:
        return True
    return "x" in other


def hard_linked_paths(facts: Sequence[PathFacts]) -> list[str]:
    """The regular files in the tree that carry ANOTHER name somewhere else.

    A hard link shares the INODE, and the grant on a shared resource is
    written on the inode: a file that is also named in the developer's home
    would hand the agent that file THROUGH the toolchain, and the home's own
    name for it would carry the agent's entry too. The other name is not
    something this tool can see — the inode does not say where it is — so a
    hard-linked file is refused instead of granted.

    A DIRECTORY always has more than one name (its own and `.` and `..`), so
    only regular files are weighed.
    """
    return [
        fact.path
        for fact in facts
        if fact.nlink > 1 and stat.S_ISREG(fact.mode) and fact.target is None
    ]


def recalculated_mask(
    entries: Sequence[AclEntry],
    wanted: str,
    default: bool = False,
) -> str:
    """The mask `setfacl --modify` really produces for `wanted`.

    The kernel RECALCULATES the mask: it does not raise the old one, and it does
    not take the old one for granted. The new mask is the UNION of the GROUP
    CLASS -- the owning group `group::`, every named user and every named group
    entry -- together with the entry being added. The OWNER `user::` and the
    `other::` entry are OUTSIDE the mask and do not go into it.

    Measured on the kernel, because this is exactly the kind of rule that is
    remembered wrongly:

    * `user::rw-, user:nobody:rw-, group::r--, mask::r--` plus `u:root:--x`
      gave `mask::rwx` -- so `nobody`, whose own entry says `rw-`, GAINED the
      write the mask had been hiding;
    * `user::rw-, user:nobody:r--, group::r--, mask::rwx` plus `u:root:--x`
      gave `mask::r-x` -- so the mask SHRANK, and the old `rwx` did not go into
      the union at all;
    * `user::rw-, group::rwx, mask::r--` plus `u:root:--x` gave `mask::rwx` --
      the OWNING GROUP puts its own bits into the union;
    * `user::rwx, group::---, mask::r--` plus `u:root:--x` gave `mask::--x` --
      the OWNER does not: `user::rwx` stays `rwx` under any mask, so it is not
      in the union either.

    The union is what makes an UNRELATED entry gain bits: the mask grows to the
    union, and every named entry under it becomes effective up to its own bits.
    A calculation that took the old mask for granted would miss that growth
    (`old | wanted` stays `r--` where the kernel produces `rwx`), and a
    calculation that used `wanted` alone would report a widening for bits the
    new mask never grants.
    """
    union: set[str] = set()
    for entry in entries:
        if entry.default != default:
            continue
        if entry.tag == "mask":
            continue
        if entry.tag == "other":
            # `other::` is outside the mask, and contributes nothing to it.
            continue
        if entry.tag == "user" and entry.qualifier == "":
            # `user::` is the OWNER: outside the mask, and not in the union.
            continue
        union.update(bit for bit in entry.perms if bit in "rwx")
    union.update(bit for bit in wanted if bit in "rwx")
    return "".join(bit if bit in union else "-" for bit in "rwx")


def unrelated_would_widen(
    entries: Sequence[AclEntry],
    our_entities: Mapping[str, str],
    needed: str,
    is_dir: bool,
    default: bool = False,
    mode: int | None = None,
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

    The comparison is against the mask this grant WOULD produce, and that mask is
    the one `recalculated_mask` computes: the union of the group class and the bits
    the grant adds. It is NOT the old mask raised to cover the grant -- the kernel
    recalculates it, and the old mask's bits do not go into the union. Using the old
    mask would miss a widening: `user::rw-, user:nobody:rw-, group::r--, mask::r--`
    plus `u:root:--x` gives `mask::rwx` on the kernel, and `nobody` GAINS the write
    that `mask::r--` had been hiding -- while `old | wanted` says `r-x` and reports
    nothing. Using `needed` alone would report a widening for bits the new mask
    never grants.

    AND NO UNRELATED ENTRY CAN LOSE ANYTHING. The new mask is the union of the
    group class, so it covers every named entry's own bits: an entry that was capped
    before is capped by a mask that is at least as wide as its own bits. So a change
    in effective permissions is always a widening, and "would widen" is the whole
    of it.

    Both sides of the comparison are the KERNEL's own bits -- the entry's bits
    capped by the mask that is there now -- and not the bits a report CLAIMS are
    effective: a stale or hand-edited snapshot can claim bits the mask does not
    imply, and measuring against such a claim can call a narrowing a widening,
    or let a third party gain a bit in silence.
    """
    mask = find_entry(entries, AclSpec("mask", "", "rwx", default=default))
    if mask is None:
        # No mask: every entry's own bits are already effective, so a mask appearing
        # later cannot widen anything — it can only cap.
        return []
    old_ceiling = mask.perms
    # `X` is not a bit: it has to be resolved to `x`/`-` BEFORE the union. Left as
    # the letter, `'x' in "rX"` is False and the execute bit silently vanished
    # from the calculation — measured, and a hole of the same shape as the one
    # this function was written for.
    #
    # AND IT IS EXECUTE ON A REGULAR FILE THAT IS ALREADY EXECUTABLE. POSIX
    # (`acl(5)`) says so: `X` is execute on a directory, and on a regular file it
    # is execute only when the file ALREADY carries execute permission. A file
    # that is not executable gets `r` and not `x` — but a file that IS gets `x`,
    # and the mask that `setfacl` really produces carries that `x`. A calculation
    # that resolved `X` to `r` for every regular file would therefore be NARROWER
    # than the mask the kernel makes — and an unrelated named entry under that
    # mask would gain execute in silence.
    x_is_execute = x_means_execute(is_dir, mode)
    wanted = "".join(
        bit if (bit in needed or (bit == "x" and "X" in needed and x_is_execute) or (bit == "r" and "X" in needed and not x_is_execute))
        else "-"
        for bit in "rwx"
    )
    # What `setfacl --modify` will REALLY produce: the mask is RECALCULATED, and
    # the union it is calculated from is the group class -- the owning group and
    # every named entry -- together with the bits our grant adds. The OLD mask is
    # not part of that union, and a calculation that took it for granted would miss
    # a widening the kernel really performs.
    new_ceiling = recalculated_mask(entries, wanted, default=default)
    widened: list[str] = []
    for entry in entries:
        if entry.default != default:
            # One widening question is asked per ACL FACE: the access mask and the
            # default mask are two ceilings over two namespaces, and weighing an
            # access entry against a default mask (and the other way round) mixes
            # what the kernel keeps apart. The mask itself is found namespace-aware,
            # so only the entries under test have to be filtered here.
            continue
        if entry.tag == "mask":
            continue
        # OUR OWN IDENTITIES ARE THE POINT OF THE GRANT, NOT THIRD PARTIES.
        # And the exemption is TYPE-AWARE: a named USER and a named GROUP
        # are two namespaces, and a user entry that happens to carry the
        # name of our group is not ours -- it is somebody else's entry, and
        # widening the mask over it hands that somebody a bit nobody asked
        # for.
        if entry.qualifier and our_entities.get(entry.tag) == entry.qualifier:
            continue
        # `user::` (owner) and `other::` are outside the mask.
        if entry.tag in ("user", "other") and entry.qualifier == "":
            continue
        # The bits the KERNEL grants now: the entry's own bits capped by the
        # mask that is there NOW. The REPORTED effective bits are not the
        # yardstick -- a stale or hand-edited snapshot can claim bits the
        # mask does not imply, and measuring the new bits against such a
        # claim can call a narrowing a widening, or let a third party gain a
        # bit in silence. Both sides are computed the same way, so "after"
        # can only ADD bits to "before".
        before = "".join(bit if (bit in entry.perms and bit in old_ceiling) else "-" for bit in "rwx")
        after = "".join(bit if (bit in entry.perms and bit in new_ceiling) else "-" for bit in "rwx")
        if after != before:
            widened.append(f"{entry} ({before} -> {after})")
    return widened


def x_means_execute(is_dir: bool, mode: int | None = None) -> bool:
    """Whether the capital `X` of a grant means EXECUTE on this target.

    POSIX (`acl(5)`) says: `X` is execute on a DIRECTORY, and on a regular file
    it is execute only when the file ALREADY carries execute permission for
    SOME user. A regular file that is not executable gets `r` and not `x`.

    So the answer is asked of the MODE, and not of the entries: the mode is
    what the kernel keeps for the file itself, and the entries are what the
    mask caps. A calculation that resolved `X` to `r` for every regular file
    would be narrower than the mask `setfacl` really produces — and an
    unrelated named entry under that mask would gain execute in silence.

    And it is the execute bit of ANY class: a file that carries execute for
    the owner, or for the group, or for the other -- carries execute for
    SOME user, and that is what POSIX asks about. Measured on the kernel:
    a regular file with mode `001` -- execute for the other and for nobody
    else -- gets `X` as `--x` from `setfacl -m u:1000:X`, and so does a file
    with mode `100` or `010`. A calculation that looked at the owner's and
    the group's execute bit alone would answer `r` for a file the kernel
    answers `x` for -- and the mask that `setfacl` really produces carries
    that `x`, so an unrelated named entry under it gains execute in silence.
    """
    if is_dir:
        return True
    if mode is None:
        return False
    return bool(mode & 0o111)


def mask_covers(
    entries: Sequence[AclEntry],
    needed: str,
    is_dir: bool,
    default: bool = False,
    mode: int | None = None,
) -> bool:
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
    return bits_cover(ceiling, needed, is_dir, mode)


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


def default_write_grants(
    entries: Sequence[AclEntry],
    agent: str,
    agent_groups: Sequence[str],
    owner_group: str | None = None,
    setgid: bool = False,
) -> list[str]:
    """The DEFAULT entries by which the agent could WRITE a file created here.

    A `default:` entry says what a NEW file in this directory would carry, so
    it does not say what the agent may write into the directory ITSELF — but
    it says what the agent may write into the files the host installs in it
    NEXT. `default:group:agent-dev:rwx` on the shared root makes every
    toolchain file the host puts there writable by the agent, while the
    preflight and the recursive audit read the same tree as read-only: the
    grant is invisible until the file exists.

    The EFFECTIVE permissions count here too: a default entry capped by
    `default:mask::r-x` grants nothing.

    The UNNAMED entries count as well, and they are the ones a named-only
    predicate drops on the floor — the same way `home_read_grant()` weighs
    them for the read question:

    * `default:other::rw-` — every user is "other" for a file the host
      creates, the agent included, so the files created in this directory
      come out writable by everybody. The mask never caps `other`, so the
      write is real whatever `default:mask::` says.
    * `default:group::rwx` — the owning group of the NEW file. It reaches
      the agent only if the agent is IN that group — but WHICH group the new
      file carries depends on the directory's setgid bit: with it, the
      directory's own group is pinned onto every file created in it
      (`owner_group` is that group); WITHOUT it the new file carries the
      CREATOR's fsgid, and the creator is the host, whose fsgid this tool
      cannot know — the seam group the agent shares with the developer is
      exactly such an fsgid. So an unpinned group is treated as one the
      agent may be in.
    * `default:user::rwx` — the owner of the new file is whoever creates it:
      the host, never the agent, which creates nothing here. It grants
      nothing, and saying so keeps the answer explicit.
    """
    groups = set(agent_groups)
    grants: list[str] = []
    for entry in entries:
        if not entry.default:
            continue
        if entry.tag == "user" and entry.qualifier == "":
            reaches = False
        elif entry.tag == "other":
            reaches = True
        elif entry.tag == "group" and entry.qualifier == "":
            # The group of the NEW file — and only the setgid bit says which
            # group that is.
            if setgid:
                reaches = owner_group is None or owner_group in groups
            else:
                reaches = True
        elif entry.tag == "group":
            reaches = entry.qualifier in groups
        elif entry.tag == "user":
            reaches = entry.qualifier == agent
        else:
            reaches = False
        if reaches and "w" in entry.effective_perms:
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
class PathFacts:
    """What the host says about ONE path, for the write question.

    The mode and the ownership come from `stat`: they are the truth about the
    world bits and the group bits. The named ACL entries come from `getfacl`:
    a named entry hands the agent rights the mode does not show at all.

    `target` is set when the path is a SYMLINK: it names what the link points
    at, and then the mode, the owner and the entries above are the TARGET's —
    a link is written through its target, never through itself.

    `nlink` is the number of NAMES the inode has: a file with more than one
    is hard-linked, and the grant this tool writes lands on the inode — so it
    would land on the other name as well.
    """

    path: str
    uid: int
    gid: int
    mode: int
    group_name: str
    entries: tuple[AclEntry, ...]
    target: str | None = None
    nlink: int = 1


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

    and one way that is about the files that come NEXT:

    * a DEFAULT entry hands write to the agent or to one of its groups — the
      files created in this directory afterwards carry it, so the tree is
      writable for whatever the host installs in it, however read-only it
      reads at this moment.

    The MASK decides the last one: a named entry capped by `mask::r--` grants
    nothing, and `getfacl` prints the cap as `#effective:`.

    A sticky DIRECTORY the agent does NOT own is exempt: there an entry may
    only be removed or renamed by its owner, so the agent cannot replace the
    host's toolchain whatever the write bits say. The DEFAULT entry is still
    weighed there — the sticky bit says nothing about the CONTENTS of a file,
    and a file the host installs in that directory is writable by the agent
    when the default ACL says so. The exemption is narrow on purpose, because
    the sticky bit is narrower than it looks:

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
    # A DEFAULT entry that hands the agent write says what the files created in
    # this directory will carry: the toolchain the host installs in this tree
    # NEXT is writable by the agent, however read-only the tree reads now.
    default_reason = next(
        (
            f"{subject}has a default ACL entry that lets the agent write the files created in it: {grant}"
            for grant in default_write_grants(
                facts.entries,
                agent,
                agent_groups,
                facts.group_name,
                setgid=bool(facts.mode & 0o2000),
            )
        ),
        None,
    )
    if not owned_by_agent and facts.mode & 0o1000 and stat.S_ISDIR(facts.mode):
        # A sticky DIRECTORY the agent does not own: an entry there may only be
        # removed or renamed by its owner, so the agent cannot REPLACE what it
        # does not own. It may still WRITE INTO the files created there — the
        # sticky bit says nothing about the contents of a file — so the default
        # entry is weighed even here.
        return default_reason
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
            # agent may write into this path — it is weighed above, where the
            # files that come next are weighed.
            continue
        if entry.tag == "user" and entry.qualifier == agent:
            if "w" in entry.effective_perms:
                return f"{subject}has an ACL entry that lets {agent} write: {entry}"
        elif entry.tag == "group" and entry.qualifier and entry.qualifier in groups:
            if "w" in entry.effective_perms:
                return f"{subject}has an ACL entry that lets {entry.qualifier} write: {entry}"
    return default_reason


def path_facts(
    root: Path,
    group_name: Callable[[int], str],
    reader: AclReader,
) -> list[PathFacts]:
    """Every path UNDER `root`, with the facts the write question needs.

    The mode, the ownership and the named ACL entries come from ONE open
    descriptor per path: a subprocess per file would take minutes on a real
    toolchain tree, and a `getfacl --recursive` dump would have to be parsed to
    say the same thing. The descriptor is also what keeps the answer honest —
    a `stat` by one name and an ACL read by another could describe two
    different objects, and a path replaced under the audit would then be
    weighed with somebody else's ACL.

    A SYMLINK is weighed by its TARGET, and the two have to agree on that or
    the answer is a mixture of two different paths. The mode follows the link
    (`stat` follows one), so the entries have to follow it too: the link's own
    mode (`0777`) is never used — on Linux a link is written THROUGH its
    target — and neither are the link's own entries. The target's mode, owner
    and entries are the facts, and the target is named in `PathFacts.target`.

    A link to a DIRECTORY reaches everything under that directory, so the tree
    under it is audited too: the walk does not descend into a link, and a
    writable file under the target would otherwise escape the audit while the
    agent reaches it through the link. A target INSIDE the tree needs no extra
    work — the walk already visited it under its real path. A target OUTSIDE is
    walked on its own, within a budget: a link to `/` would otherwise turn
    `apply` into a scan of the whole filesystem, and past the budget the
    answer is a REFUSAL, not a guess.

    What cannot be read is NOT skipped: a path that is gone is gone, but a
    path that is there and unreadable — or a directory the walk could not
    list — means the tree was NOT examined, and "not examined" is not "clean".
    """
    root_real = os.path.realpath(root)
    facts: list[PathFacts] = []
    scanned: set[str] = {root_real}

    def scan(directory: str) -> None:
        for entry in walk_below(directory, onerror=_refuse_unreadable):
            path = entry.path
            try:
                found = reader.object(entry.dir_fd, entry.name, path)
            except AgentAccountError:
                # A path that is GONE is not a path the agent can write: there is
                # nothing left to weigh. A link that points at nothing cannot be
                # written through either. A path that is still there and cannot
                # be read is a REFUSAL — the reader decides that, not this loop.
                if not os.path.lexists(path) or (os.path.islink(path) and not os.path.exists(path)):
                    continue
                raise
            status = found.status
            target = found.target
            facts.append(
                PathFacts(
                    path=path,
                    uid=status.st_uid,
                    gid=status.st_gid,
                    mode=status.st_mode,
                    group_name=group_name(status.st_gid),
                    entries=found.entries,
                    target=target,
                    nlink=status.st_nlink,
                )
            )
            if target is None or not stat.S_ISDIR(status.st_mode):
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
            scan(target)

    scan(str(root))
    return facts


def _refuse_unreadable(error: OSError) -> None:
    """The walk could not list a directory: the tree was NOT examined.

    A directory that is GONE is not a problem — there is nothing under it to
    audit. Anything else (a directory the walk may not read) means the audit
    is incomplete, and an incomplete audit must not pass for a clean one.
    """
    if error.errno == errno.ENOENT:
        return
    raise AgentAccountError(
        f"cannot list a directory of the tree ({error.strerror}); refusing to audit a tree that "
        "could not be read"
    ) from error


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
        except OSError as error:
            # A tree that cannot be COUNTED is not a tree within the budget:
            # the budget bounds the audit, and an uncountable tree has an
            # unknown size. Counting it as small would let the audit read
            # paths it never saw.
            raise AgentAccountError(
                f"{root}: cannot count the paths of this directory ({error.strerror}); refusing to "
                "audit a tree of unknown size"
            ) from error
    return count


class WritablePath(NamedTuple):
    """A path the agent could WRITE, and why.

    `path` is the path the write bit was found on. `reason` names the grant
    that gave it — the world bit, the owning group, the mask, the default
    entry — so a refusal can name it.
    """

    path: str
    reason: str


class SymlinkTarget(NamedTuple):
    """A symlink among the audited facts, and what it points at.

    `path` is the link itself. `target` is what it points at — the path the
    kernel follows when the agent writes through it.
    """

    path: str
    target: str


class WalkEntry(NamedTuple):
    """One path found by `walk_below`, and the directory it was found in.

    `dir_fd` is the descriptor of the directory the walk was listing, so the
    entry can be examined THROUGH it rather than by name.
    """

    path: str
    dir_fd: int
    name: str


def writable_paths(
    facts: Sequence[PathFacts],
    agent: str,
    agent_uid: int | None,
    agent_groups: Sequence[str],
) -> list[WritablePath]:
    """Every path the agent could WRITE, with the reason.

    The grant on a shared resource is RECURSIVE: the agent reaches everything
    under it. A grant cannot TAKE AWAY a write bit that was already there, so
    a world-writable file inside the toolchain stays writable — and a writable
    toolchain file is a toolchain the agent can replace.
    """
    problems: list[WritablePath] = []
    for fact in facts:
        reason = write_reason(fact, agent, agent_uid, agent_groups)
        if reason is not None:
            problems.append(WritablePath(fact.path, reason))
    return problems


def symlink_targets(facts: Sequence[PathFacts]) -> list[SymlinkTarget]:
    """Every symlink among the facts, with the path it points at.

    Plain values, so the caller decides what a link may not point at — the
    home is the host's business, not this module's.
    """
    return [SymlinkTarget(fact.path, fact.target) for fact in facts if fact.target is not None]


class UngrantedLink(NamedTuple):
    """A directory symlink inside a granted tree whose target is not in one.

    `path` is the link itself, `target` the directory the kernel follows it to.
    """

    path: str
    target: str


def ungranted_directory_links(
    facts: Sequence[PathFacts],
    granted: Sequence[str],
) -> list[UngrantedLink]:
    """The directory symlinks inside a granted tree that reach outside it.

    The recursive grant on a shared resource covers the tree it was applied to
    and NOTHING else: a symlink inside that tree which points at a directory
    OUTSIDE it hands the agent a tree it was never granted — and the agent
    cannot even traverse it, because the target and its ancestors carry no
    grant of ours. So `apply` reported success for a toolchain the agent
    cannot use through the link.

    The audit follows those links (it walks the target's tree, or a writable
    file under it would escape the audit), and the grant does not: the two
    have to agree, and this is where they are made to.

    A link to a FILE is not this question: a single file is not a tree the
    agent has to walk into, and the usability probe asks the kernel about the
    file itself. A link whose target lies inside a granted tree is covered by
    the recursive grant.

    A link whose target HOLDS a granted tree — an ANCESTOR of it, such as
    `/opt` above `/opt/agent-toolchains/mise` — is refused too. The link hands
    the agent that directory ITSELF, and only the toolchain below it was
    approved: the traverse grant we add on the way down says nothing about the
    ancestors' own contents, so a world-readable `/opt` would let the agent
    read unrelated entries through the link. A path to a toolchain is not a
    grant of the tree it is spelled in.
    """
    links: list[UngrantedLink] = []
    for fact in facts:
        if fact.target is None or not stat.S_ISDIR(fact.mode):
            continue
        if not any(_inside(fact.path, root) for root in granted):
            # A link inside an EXTERNAL target, not inside the granted tree.
            continue
        if any(_inside(fact.target, root) for root in granted):
            # The recursive grant reaches it.
            continue
        links.append(UngrantedLink(fact.path, fact.target))
    return links


def find_entry(entries: Sequence[AclEntry], spec: AclSpec) -> AclEntry | None:
    for entry in entries:
        if (entry.tag, entry.qualifier, entry.default) == (spec.tag, spec.qualifier, spec.default):
            return entry
    return None


def bits_cover(granted: str, needed: str, is_dir: bool, mode: int | None = None) -> bool:
    """Does `granted` (the EFFECTIVE bits) survive `needed`?

    `X` is NOT "read or execute". It is chmod's "execute if a DIRECTORY, read if
    a regular file that is not executable", and which one it means has to be
    asked of the target: treating it as "either bit" told a directory with
    effective `rw-` that it satisfied `rwX`, and a directory without execute
    cannot be traversed at all. A regular file that IS executable gets `x` —
    POSIX (`acl(5)`) says so, and `setfacl` does it.
    """
    x_is_execute = x_means_execute(is_dir, mode)
    for bit in needed:
        if bit in "rwx":
            if bit not in granted:
                return False
        elif bit == "X":
            if ("x" if x_is_execute else "r") not in granted:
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


def walk_below(root: str, onerror: Callable[[OSError], None] | None = None) -> Iterator[WalkEntry]:
    """Every path under `root`, with the descriptor of the directory it was found in.

    `os.fwalk` rather than `os.walk`: it hands out the descriptor of the
    directory it is listing, so an entry can be examined THROUGH that
    descriptor. A directory swapped for another one between the listing and the
    examination then no longer decides what the audit saw — the audit reads
    the directory it actually listed.

    The descriptor is only open while the walk is in that directory, so the
    consumer has to use it before asking for the next entry.

    `onerror` decides what a directory that cannot be listed means. Without one
    the error is ignored, and a tree that was not examined looks like a tree
    that was; the audit passes one that refuses.

    The ROOT is the walk's own case: `os.fwalk` raises there instead of
    calling `onerror`. A root that is GONE is not an error — there is nothing
    under it to audit — and any other failure to open it is the audit's
    refusal, handed to `onerror` like any other directory it could not list.
    """
    try:
        for dirpath, dirnames, filenames, dirfd in os.fwalk(root, follow_symlinks=False, onerror=onerror):
            for name in dirnames + filenames:
                yield WalkEntry(os.path.join(dirpath, name), dirfd, name)
    except FileNotFoundError:
        return
    except OSError as error:
        if onerror is None:
            raise
        onerror(error)


@dataclass(frozen=True)
class AclGrant:
    """One declared ACL entry: what the agent is granted, or must not have.

    The typed form of the declaration `apply` writes and Ansible applies. The
    fields are the words an ACL entry is made of, plus the DESIRED STATE, so a
    removal is a grant like any other and nothing about it is guessed:

    * `path` — the REAL directory the ACL lands on (a symlink is written
      through, never to), and the path a stale grant is taken back from;
    * `entity`/`etype` — the subject: the agent user, or the seam group;
    * `permissions` — the bits the grant asks for (`--x`, `rX`, `rwX`), or None
      for a removal, which carries no bits;
    * `recursive` — the tree grant: everything under the path is covered;
    * `default` — the DEFAULT entry: what a file created there inherits;
    * `preserve_mask` — the mask must not be recalculated (`--no-mask`), because
      growing it for our grant would widen an unrelated entry;
    * `state` — `present` (write the entry) or `absent` (take it back).
    """

    path: str
    entity: str
    etype: str
    permissions: str | None = None
    recursive: bool = False
    default: bool = False
    preserve_mask: bool = False
    state: str = "present"


def mask_covers_grant(
    entries: Sequence[AclEntry],
    needed: str,
    is_dir: bool,
    default: bool = False,
    our_entities: Mapping[str, str] = {},
    mode: int | None = None,
) -> bool:
    """Can our grant be added WITHOUT growing the mask over someone else's bits?

    Two answers, and the second one can be a refusal rather than a boolean:
    `--no-mask` is safe only when the mask already covers us. When it does not,
    growing it is the only way to make our own grant effective — but if that
    growth would widen an UNRELATED entry's effective permissions, provisioning
    stops with that entry named. Silently rewriting somebody's ACL is not a
    provisioning detail; the snapshot would restore it, but only at rollback, and
    the expansion lasts for the whole time the agent works.

    The decision is over the EXPLICIT inputs — the entries of one path, the bits
    the grant would need, and the identities that belong to this tool — so it is
    a pure policy question, asked by the boundary that read the entries.
    """
    if mask_covers(entries, needed, is_dir, default=default, mode=mode):
        return True
    # BOTH of this tool's identities are exempt in ONE call: a path grants the
    # agent user or the seam group, and capping "the other one" protects nobody.
    # Each of them is exempt in its OWN namespace: a named user entry is ours
    # when it names our user, and a named group entry is ours when it names
    # our group -- never the other way round.
    widened = unrelated_would_widen(
        entries, our_entities, needed, is_dir, default=default, mode=mode
    )
    if widened:
        raise AgentAccountError(
            f"granting {needed} needs a wider ACL mask"
            f"{' (default)' if default else ''}, and that would widen permissions nobody asked about: "
            + "; ".join(widened)
            + ". Narrow those entries by hand, or drop this grant from the authorization"
        )
    return False


def grant_identity(grant: AclGrant) -> tuple[str, str, str, bool, bool]:
    """What makes one ACL entry THE SAME entry as another.

    The path, the entity, the kind, and the two shapes an entry can have: a
    TREE entry (recursive) covers everything under the path, and a DEFAULT
    entry is the one new files inherit. One path can carry a node entry, a tree
    entry and two default entries at once, and each of them is removed on its
    own — so all four words are part of the identity.

    The PERMISSIONS are not: an entry whose rights changed is still the same
    entry, and the new one overwrites it. Removing it first would be a
    revocation of something the host still declares.
    """
    return (
        grant.path,
        grant.entity,
        grant.etype,
        grant.recursive,
        grant.default,
    )


def revoked_grants(
    previous: Sequence[AclGrant],
    current: Sequence[AclGrant],
) -> tuple[AclGrant, ...]:
    """The entries this tool wrote before and does not write now.

    A toolchain the operator drops from the configuration leaves its ACL
    behind: the entry IS what the agent reaches the resource by, so a resource
    nobody authorizes any more is still reachable — the agent keeps capabilities
    the configuration no longer declares. The journal remembers what was
    written, and this is the difference between what was written and what is
    written now.

    `previous` is what the last apply WROTE; `current` is what this one
    declares. A repair entry (`state: absent`) counts as CURRENT: it says the
    entry must NOT be there, so it is not a stale grant to remove — the removal
    is already declared, and removing it twice is pointless noise.

    The removals come BEFORE the grants of this apply: a tree removal takes
    the entry off the tree's root as well, and a grant written afterwards puts
    back what the configuration still declares.
    """
    declared = {grant_identity(grant) for grant in current}
    revoked: list[AclGrant] = []
    for grant in previous:
        if grant_identity(grant) in declared:
            continue
        revoked.append(
            AclGrant(
                path=grant.path,
                entity=grant.entity,
                etype=grant.etype,
                recursive=grant.recursive,
                default=grant.default,
                # `--no-mask`: taking an entry away must not recalculate the
                # mask, because that would change what the entries nobody
                # asked about effectively allow.
                preserve_mask=True,
                state="absent",
            )
        )
    return tuple(revoked)


def self_contained_index(common: Path, root: Path) -> bool:
    """Does this worktree keep its own git index under its own `.git`?

    ONE predicate, read by `apply` and `check` alike: a plain worktree keeps
    the index at `.git/index` and needs a default entry there, a linked one
    keeps it under `worktrees/` (already granted recursively) and needs none.

    The two paths compared here are the REAL ones: the root is resolved when
    the configuration is validated, and the common directory is what git
    reports for that real path. A worktree reached through a symlink is
    therefore the same worktree on both sides — the drift that made `apply`
    write no default entry and `check` then fail "no 'default:group:agent-dev:r-x'".
    """
    return common == root / ".git"


def calculate_grants(
    cfg: Config,
    *,
    common_dirs: Mapping[Path, Path],
    toolchain_parents: Sequence[Path],
    shared: Sequence[Path],
    facts: Mapping[str, PathFacts],
    agent_uid: int | None,
    agent_groups: Sequence[str],
    missing_required: Sequence[Path] = (),
    state: str = "present",
) -> tuple[AclGrant, ...]:
    """Every ACL this tool writes, as declared entries.

    The developer's home carries NO grant for the agent — not even a traverse bit.
    A traverse grant there opened every world-readable file under it (`.gitconfig`,
    `.envrc`, the mode-0644 dotfiles) to an agent that had no business reading them,
    and it was the ONE broad grant this design used to have. So the home is not
    granted; it is explicitly UN-granted, so a host provisioned by an older version
    is repaired rather than left with the old entry. The home is snapshotted before
    that removal, so `rollback` restores the ACL the host had.

    A shared toolchain is reached through the host-managed shared root, never
    through the developer's home: the leaf gets `rX` and each intermediate
    directory gets `--x` — the path is opened, never listed — but only where
    the host's own permissions do not open it already (see `traverses_without_ours`).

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

    The host's answers arrive as FACTS — the entries of a path under the mask
    question, the paths whose host permissions already open the way — collected by
    the caller before the first mutation and handed in as data, and the whole answer
    is computed from them alone. Nothing here reads the host, runs a command or
    prints, and a path nobody could answer about is surfaced as a refusal rather
    than treated as an absence.

    The answer is an IMMUTABLE collection: the entries are frozen, and so is the
    list of them. A caller cannot extend or re-order the declaration it was
    given — the cached answer in `apply` stays the answer it computed.
    """
    if missing_required:
        raise AgentAccountError(
            "required shared path is missing: "
            + ", ".join(str(directory) for directory in missing_required)
            + f" — a toolchain the agent needs has to live under {cfg.shared_root} "
            "(move it there, or bind-mount it there), not in the developer's home"
        )
    grants: list[AclGrant] = []
    # The developer's home: no grant at all, and the agent's OLD entry removed.
    # `state: absent` is a repair, not a grant: a host provisioned by an earlier
    # version carries `user:agent:--x` there, and leaving it would keep the broad
    # access this change removes.
    for default in (False, True):
        grants.append(
            AclGrant(
                path=str(cfg.dev_home),
                entity=cfg.agent_user,
                etype="user",
                recursive=False,
                default=default,
                state="absent",
            )
        )
    # Traverse the intermediate directories on the way to a shared resource — a
    # leaf grant is unreachable through an ancestor that cannot be traversed.
    # `--x` only: it opens the path without a listing.
    #
    # The grant is written ONLY where the host's own permissions do not open the
    # way. A `/opt` that is already 0755 opens it for everybody, and an entry of
    # ours there would be a second, persistent way in: it would keep the agent
    # walking a directory the operator closed afterwards. So where the host
    # already opens the way, the entry of ours is REMOVED rather than written —
    # a host provisioned by an earlier version is repaired instead of being left
    # holding the path open.
    #
    # `preserve_mask` here too: without it `setfacl --modify` RECALCULATES the
    # mask, and a mask that grows to cover our `--x` hands an unrelated named
    # entry the bits the mask used to cap — measured on a `mask::r--` directory
    # with `user:another:rwx`, the other user became effectively `rwx`. The leaf
    # grants ask the same question, and the answer is the same refusal.
    for parent in toolchain_parents:
        fact = facts.get(str(parent))
        if fact is None:
            # No observation for this intermediate: it is not on the way to a
            # resource that was asked about, so there is nothing to grant.
            continue
        if traverses_without_ours(fact, agent_uid, agent_groups):
            grants.append(
                AclGrant(
                    path=str(parent),
                    entity=cfg.agent_user,
                    etype="user",
                    recursive=False,
                    default=False,
                    preserve_mask=True,
                    state="absent",
                )
            )
            continue
        grants.append(
            AclGrant(
                path=str(parent),
                entity=cfg.agent_user,
                etype="user",
                permissions="--x",
                recursive=False,
                default=False,
                preserve_mask=mask_covers_grant(
                    fact.entries,
                    "--x",
                    True,
                    default=False,
                    our_entities={"user": cfg.agent_user, "group": cfg.agent_group},
                    mode=fact.mode,
                ),
                state=state,
            )
        )
    for target in shared:
        fact = facts.get(str(target))
        if fact is None:
            # An OPTIONAL resource that is not there. A required one was refused
            # above, so this is never a silent skip of something needed.
            continue
        # The ACL lands on the REAL directory. A symlink holds no ACL of its own:
        # `setfacl --physical` on one fails with ELOOP, and the kernel opens the
        # target — so the target is what gets the grant.
        for default in (False, True):
            grants.append(
                AclGrant(
                    path=str(target),
                    entity=cfg.agent_user,
                    etype="user",
                    permissions="rX",
                    recursive=True,
                    default=default,
                    preserve_mask=mask_covers_grant(
                        fact.entries,
                        "rX",
                        True,
                        default=default,
                        our_entities={"user": cfg.agent_user, "group": cfg.agent_group},
                        mode=fact.mode,
                    ),
                    state=state,
                )
            )
    for root in cfg.roots:
        # Where git keeps this worktree's index decides whether `.git/` needs a
        # default entry: `.git/index` for a plain worktree, `.git/worktrees/<name>/`
        # (already granted recursively) for a linked one. ONE predicate, read by
        # `apply` and `check` alike.
        common = common_dirs.get(root)
        if common is None:
            raise AgentAccountError(
                f"{root}: the common git directory was not resolved, so the grants for it can not be declared"
            )
        own_index = self_contained_index(common, root)
        # The root's own entries are asked about — the mask question needs them —
        # and a root nobody could observe has NO answer to give. That is a
        # refusal, not an absence: the calculation says so instead of indexing
        # a fact that is not there.
        root_facts = facts.get(str(root))
        if root_facts is None:
            raise AgentAccountError(
                f"{root}: the ACL of the worktree root could not be read, so the grants for it can not be declared"
            )
        # The WORKTREE only. The common git dir is NOT granted here — it is handled
        # below, per subdirectory, because a recursive grant on `.git` itself lets
        # the agent rename a fresh `.git/config.lock` over `config` (POSIX rename
        # needs write on the DIRECTORY, not on the target).
        for default in (False, True):
            grants.append(
                AclGrant(
                    path=str(root),
                    entity=cfg.agent_group,
                    etype="group",
                    permissions="rwX",
                    recursive=True,
                    default=default,
                    preserve_mask=mask_covers_grant(
                        root_facts.entries,
                        "rwX",
                        True,
                        default=default,
                        our_entities={"user": cfg.agent_user, "group": cfg.agent_group},
                        mode=root_facts.mode,
                    ),
                    state=state,
                )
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
            directory_facts = facts.get(str(directory))
            if directory_facts is None:
                continue
            for default in (False, True):
                grants.append(
                    AclGrant(
                        path=str(directory),
                        entity=cfg.agent_group,
                        etype="group",
                        permissions="rwX",
                        recursive=True,
                        default=default,
                        preserve_mask=mask_covers_grant(
                            directory_facts.entries,
                            "rwX",
                            True,
                            default=default,
                            our_entities={"user": cfg.agent_user, "group": cfg.agent_group},
                            mode=directory_facts.mode,
                        ),
                        state=state,
                    )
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
            AclGrant(
                path=str(common),
                entity=cfg.agent_group,
                etype="group",
                permissions="r-x",
                recursive=False,
                default=own_index,
                state=state,
            )
        )
        # Linked worktree .git pointer file lives in the authorized root and would be
        # writable via the root recursive rwX grant. Deny group ACL entries on it and
        # force the pointer to be root-owned and not group/world writable.
        dot_git = root / ".git"
        dot_git_facts = facts.get(str(dot_git))
        if dot_git_facts is not None and dot_git_facts.target is None and stat.S_ISREG(dot_git_facts.mode):
            for default in (False, True):
                grants.append(
                    AclGrant(
                        path=str(dot_git),
                        entity=cfg.agent_group,
                        etype="group",
                        default=default,
                        recursive=False,
                        state="absent",
                    )
                )
            grants.append(
                AclGrant(
                    path=str(dot_git),
                    entity=cfg.agent_user,
                    etype="user",
                    default=False,
                    recursive=False,
                    state="absent",
                )
            )
        # And the two paths that must carry no grant at all, access or default: a host
        # that already has them writable is repaired here, and `check` fails on them.
        for denied in (common / "config", common / "hooks"):
            denied_facts = facts.get(str(denied))
            if denied_facts is None:
                continue
            for default in (False, True):
                grants.append(
                    AclGrant(
                        path=str(denied),
                        entity=cfg.agent_group,
                        etype="group",
                        default=default,
                        recursive=True,
                        state="absent",
                    )
                )
    return tuple(grants)


def playbook_grants(grants: Iterable[AclGrant]) -> tuple[dict[str, object], ...]:
    """The Ansible/playbook input shape, from the typed grants.

    One boundary: below here a grant is an `AclGrant`, the playbook task speaks
    this shape, and nothing else re-maps between the two. A removal (`state:
    absent`) carries no permissions — the module refuses them together — and it
    takes the mask with it (`--no-mask` is meaningless when there is nothing to
    cap).

    The collection is immutable too, like the grants it comes from: the answer
    is not re-ordered or extended on the way to the playbook.
    """
    declared: list[dict[str, object]] = []
    for grant in grants:
        entry: dict[str, object] = {
            "path": grant.path,
            "entity": grant.entity,
            "etype": grant.etype,
            "default": grant.default,
            "recursive": grant.recursive,
            "follow": False,
            "preserve_mask": grant.preserve_mask,
            "recalculate_mask": "no_mask" if grant.preserve_mask else "default",
            "state": grant.state,
        }
        if grant.state != "absent" and grant.permissions:
            entry["permissions"] = grant.permissions
        declared.append(entry)
    return tuple(declared)
