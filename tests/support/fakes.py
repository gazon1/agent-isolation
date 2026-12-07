"""The host, as the tool sees it: the seams the production code calls.

Each fake replaces ONE seam, so a test says what it pretends about and nothing
else. They are deliberately dumb: the behaviour under test lives in the
production modules, not here.
"""

import contextlib
import errno
import os
import pathlib
import shutil
import stat

from agent_isolation.acl import AclEntry, ObjectFacts, parse_getfacl
from agent_isolation.ansible import Ansible
from agent_isolation.errors import AgentAccountError
from agent_isolation.runner import Result, Runner

DEV = 'devel'
AGENT = 'agent'
SEAM = 'agent-dev'


class CloseThatReleasesAndFails:
    """The Linux close-error semantics, as ONE helper.

    The kernel lets go of a descriptor EVEN WHEN the close reports an error,
    and the number it had may be the number of another file by the time the
    next release comes. So a fake that only raised would be a lie: it would
    leave the descriptor open, and the production code -- which treats a
    failed close as a descriptor that is gone -- would then be wrong to
    believe that the number is still ours.

    So this fake RELEASES the descriptor for real and raises all the same,
    and it is used for EVERY close that has to fail: the one of a slot file,
    the one of the pool's directory, the one of the file a rollback opens
    again to put a mode back, and the one of a handle whose number was taken
    by another file.

    The descriptor may be named by its number, or by the PATH it stands for:
    a path is the honest way to say "the file of this test", because the
    number is not known before the code opens it. It may also be named by a
    PREDICATE, for the case where the descriptor is only known while the
    code runs -- the test says "this one", and the helper says which.

    AND THE FILE OBJECT THAT OWNED THE DESCRIPTOR IS CLOSED BY THE TEST.
    The fake lets go of the number for real, and the file object still holds
    it: a file object that goes away LATER would close that number AGAIN --
    and the number may be another file's by then. So every test that hands a
    descriptor over to this fake closes the file object it took the
    descriptor from, and says so where the reader can see it.
    """

    def __init__(
        self,
        descriptor=None,
        path=None,
        message='the file could not be closed',
        target=None,
        error=None,
        releases=True,
        times=None,
    ):
        self.descriptor = descriptor
        self.path = path
        self.message = message
        #: A predicate that says whether a descriptor is THE one. It is
        #: asked while the code runs, so it may look at a number the test
        #: only learns while the code is running.
        self.target = target
        #: The error to report instead of the usual `OSError`. A close that
        #: fails in another way is still a close that failed, and the code
        #: has to report it the same way.
        self.error = error
        #: Whether the descriptor is REALLY let go of before the error is
        #: raised. Linux does let go of it, and a fake that does not would
        #: be a lie about the kernel. But an INTERRUPT is a different thing:
        #: a close that was interrupted may have happened and may not have
        #: happened, and the code has to ask the kernel which it was.
        self.releases = releases
        #: How many times the close fails. `None` means it fails every time.
        self.times = times
        #: How many times a close of THIS descriptor was tried.
        self.calls = 0
        #: Whether the descriptor was REALLY let go of.
        self.released = False
        #: Every descriptor this fake was asked to close, in order.
        self.seen: list[int] = []
        self._real_close = os.close

    def _is_ours(self, descriptor):
        if self.target is not None:
            return bool(self.target(descriptor))
        if self.descriptor is not None:
            return descriptor == self.descriptor
        if self.path is not None:
            try:
                return os.readlink(f'/proc/self/fd/{descriptor}') == str(self.path)
            except OSError:
                return False
        return True

    def release_and_fail(self, descriptor):
        """Let go of the descriptor, and report the error all the same."""
        self.calls += 1
        self.seen.append(descriptor)
        if self.releases:
            self._real_close(descriptor)
            self.released = True
        if self.times is not None and self.calls > self.times:
            # THE CLOSE BEHAVES NORMALLY FROM NOW ON: the descriptor is let
            # go of, and nothing is reported.
            if not self.releases:
                self._real_close(descriptor)
                self.released = True
            return
        if self.error is not None:
            raise self.error
        raise OSError(errno.EIO, self.message)

    def install(self, monkeypatch):
        """Make `os.close` fail for THIS descriptor, and for nothing else."""
        real = self._real_close

        def close(descriptor, *args, **kwargs):
            if self._is_ours(descriptor):
                self.release_and_fail(descriptor)
            return real(descriptor, *args, **kwargs)

        monkeypatch.setattr(os, 'close', close)
        return self

    def handle(self, knows_it_is_gone=True):
        """A file handle whose `close()` has these semantics.

        A file object closes itself through the C library, and that call
        cannot be patched from here -- so the handle is a small stand-in that
        says the same thing: the descriptor is let go of, and the error is
        reported all the same.

        `knows_it_is_gone=False` is for the file object that does NOT know
        that its number is gone: only the kernel knows, and the file object
        says so by holding the number still. A close that lets go of a
        number and reports an error is exactly the case where the number
        may be another file's by the time the file object goes away.
        """
        return _AHandleWhoseCloseReleasesAndFails(self, knows_it_is_gone=knows_it_is_gone)


class _AHandleWhoseCloseReleasesAndFails:
    """The handle of one descriptor, closed the way Linux closes it."""

    def __init__(self, closer, knows_it_is_gone=True):
        self._closer = closer
        self._knows_it_is_gone = knows_it_is_gone
        #: How many times the close was tried.
        self.calls = 0

    def fileno(self):
        return self._closer.descriptor

    @property
    def closed(self):
        """Whether the descriptor was really let go of.

        A real file object says so itself, and the production code believes
        it: a file object that was closed does not own a descriptor any more.
        """
        if not self._knows_it_is_gone:
            # THE FILE OBJECT DOES NOT KNOW: the number was let go of behind
            # its back, and it says so by holding the number still.
            return False
        return self._closer.released

    def close(self):
        self.calls += 1
        self._closer.release_and_fail(self._closer.descriptor)


def the_descriptor_is_gone(descriptor):
    """The kernel let go of the descriptor: the number is not a file any more."""
    try:
        os.fstat(descriptor)
    except OSError as error:
        return error.errno == errno.EBADF
    return False


class FakeAccounts:
    """The passwd/group databases: dicts, with the NSS quirks that matter.

    `groups_of` returns the PRIMARY group first, like `id -Gn`. That is the whole
    point of the method: a primary `docker` is invisible in the group's member
    list and exactly as root-equivalent.
    """

    def __init__(self, users=None, groups=None):
        self.users = users or {}
        self.groups = groups or {}
        #: The pids that run as each uid, as the kernel would answer. A test
        #: that wants a busy host says so here: `accounts.running[uid] = [pid]`.
        #: Empty by default — a fake host with nothing running on it.
        self.running: dict[int, list[int]] = {}

    def passwd(self, name):
        return self.users.get(name)

    def group(self, name):
        return self.groups.get(name)

    def group_by_gid(self, gid):
        for group in self.groups.values():
            if group.gid == gid:
                return group
        return None

    def all_passwd(self):
        return list(self.users.values())

    def all_groups(self):
        return list(self.groups.values())

    def primary_group(self, name):
        entry = self.users.get(name)
        group = self.group_by_gid(entry.gid) if entry else None
        return group.name if group else None

    def groups_of(self, name):
        entry = self.users.get(name)
        if entry is None:
            return []
        names = [self.primary_group(name)]
        for group in self.groups.values():
            if name in group.members and group.name not in names:
                names.append(group.name)
        return [n for n in names if n]

    def supplementary_groups(self, name):
        primary = self.primary_group(name)
        return [g for g in self.groups_of(name) if g != primary]

    def current_user(self):
        return DEV

    def processes_of(self, uid):
        """The pids that run as `uid` — the fake host's answer to "is this
        identity busy right now?".

        The production reader asks the kernel, one `stat` per process in
        `/proc`; the fake answers with what the test declared.
        """
        return list(self.running.get(uid, ()))


class FakeRunner(Runner):
    """A `Runner` that records the commands instead of running them.

    One override (`_exec`), because that is the script's single seam: `run`,
    `capture` and the dry-run branch all go through it.
    """

    #: argv prefixes and the Result they answer with
    responses = ()

    #: A `passwd --status` answer for every host that does not override it.
    #:
    #: The default `Result(0, '', '')` is a lie for this one command: real `passwd`
    #: always prints `<name> <state> <date>`, and the tool now REFUSES an empty
    #: answer instead of silently scheduling no lock. A test about snapshots or
    #: ACLs should not have to know that, so the realistic default lives here.
    PASSWD_DEFAULT = 'agent P 01/01/2026\n'

    def __init__(self, dry_run=False):
        super().__init__(dry_run=dry_run, environ={'PATH': '/usr/bin:/bin'})
        self.executed = []
        #: the deadline each call was given, in the order they came
        self.timeouts = []

    def _exec(self, argv, input_text, capture, timeout=None):
        argv = list(argv)
        self.executed.append(argv)
        self.timeouts.append(timeout)
        for prefix, result in self.responses:
            if argv[: len(prefix)] == list(prefix):
                return result
        if argv[:2] == ['passwd', '--status']:
            return Result(0, self.PASSWD_DEFAULT, '')
        return Result(0, '', '')

    def commands(self):
        return [' '.join(a) for a in self.executed]


class RecordingAnsible(Ansible):
    """The declarative half, recorded instead of played.

    ONE THING IS PLAYED, BECAUSE THE TEST WOULD BE A LIE WITHOUT IT: the
    removal of what the rollback moved aside. The playbook removes the
    objects that were moved into the quarantine, and a fake that recorded the
    request and left the objects where they were would make every test that
    rolls a pool back leave debris behind -- and would hide the fact that the
    quarantine is emptied.
    """

    def __init__(self, cfg, runner):
        super().__init__(cfg, runner)
        self.calls = []

    def run(self, variables, check=False):
        self.calls.append({'variables': variables, 'check': check})
        if check:
            return
        for key in ('agent_heavy_quarantine_pool', 'agent_heavy_quarantine_base'):
            path = variables.get(key)
            if not path:
                continue
            _remove_what_the_playbook_would_remove(path)

    @property
    def variables(self):
        return self.calls[-1]['variables']


def _remove_what_the_playbook_would_remove(path: str) -> None:
    """What `file: state=absent` does to a path: the path is gone."""
    target = pathlib.Path(path)
    try:
        info = os.lstat(target)
    except OSError:
        return
    if stat.S_ISDIR(info.st_mode):
        shutil.rmtree(target, ignore_errors=True)
    else:
        with contextlib.suppress(OSError):
            os.unlink(target)


class FakeStat:
    """`os.stat` that answers with one crafted entry.

    The rules that are about the MODE BITS — the kernel's owner/group/other
    decision, and the device check that follows it — need a node the test
    cannot build: a device node needs root, and the host's own /dev is not
    the host under test. So the stat answer is crafted, and everything else
    about the identity stays real.
    """

    def __init__(self, entry=None, error=None):
        self.entry = entry
        self.error = error
        self.paths = []

    def stat(self, path, *args, **kwargs):
        self.paths.append(path)
        if self.error is not None:
            raise self.error
        return self.entry

    def __getattr__(self, name):
        return getattr(os, name)


def device_entry(mode=0o660, uid=0, gid=0):
    """A `stat` answer for a character device, with the mode the test needs."""
    return os.stat_result((stat.S_IFCHR | mode, 0, 0, 1, uid, gid, 0, 0, 0, 0))


def _perms(bits):
    """The three permission bits, the way `getfacl` prints them."""
    return ''.join(bit if bits & mask else '-' for bit, mask in (('r', 0o4), ('w', 0o2), ('x', 0o1)))


def device_facts(mode=0o660, uid=0, gid=0, entries=None):
    """The facts of a device node, as the ACL reader would report them.

    A device node needs root to make, and the host's own /dev is not the host
    under test — so the facts are crafted: the mode, the owner and the ACL
    entries the kernel would have reported for it.
    """
    if entries is None:
        entries = (
            AclEntry('user', '', _perms((mode >> 6) & 0o7)),
            AclEntry('group', '', _perms((mode >> 3) & 0o7)),
            AclEntry('other', '', _perms(mode & 0o7)),
        )
    return ObjectFacts(device_entry(mode, uid, gid), tuple(entries))


class FakeDeviceReader:
    """An ACL reader that answers with the facts it was given.

    The device rule asks the reader for the facts of ONE path; a test that
    wants a device node this host does not have hands the reader the facts it
    wants instead.
    """

    def __init__(self, facts):
        self._facts = facts

    def facts(self, path):
        if isinstance(self._facts, Exception):
            raise self._facts
        return self._facts


class FakeDeps:
    def __init__(self):
        self.accounts = None
        self.runner = None
        self.ansible = None
        self.execvp_calls = []


class FakeAclReader:
    """The ACLs of a path, as the fake host answers them.

    The production reader asks the KERNEL for the ACL, in the xattr the kernel
    keeps it in, and reads it through the descriptor it opened the path with.
    A test cannot make the kernel hold an ACL for a fake agent, so the fake
    asks the same `getfacl` the runner would have answered, and parses the
    answer the way the reader parses the xattr.
    """

    def __init__(self, runner):
        self.runner = runner

    def entries(self, path):
        result = self.runner.capture('getfacl', '--absolute-names', path)
        if result.rc != 0:
            detail = (result.err or result.out).strip() or f'exit {result.rc}'
            raise AgentAccountError(f'{path}: cannot read ACLs ({detail})')
        return tuple(parse_getfacl(result.out))

    def object(self, dirfd, name, path):
        """The facts of ONE entry, the way the production reader reads them.

        The production reader opens the entry inside the directory the walk
        listed and reads the ACL through that descriptor; the fake answers for
        the path the entry stands for — and for a SYMLINK, for its TARGET, the
        object the agent would really write through.
        """
        status = os.stat(path, follow_symlinks=False)
        target = None
        if stat.S_ISLNK(status.st_mode):
            target = os.path.realpath(path)
            try:
                status = os.stat(target)
            except OSError as error:
                raise AgentAccountError(f'{path}: cannot read ACLs ({error.strerror})') from error
        return ObjectFacts(status, self.entries(target or path), target)
