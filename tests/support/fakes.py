"""The host, as the tool sees it: the seams the production code calls.

Each fake replaces ONE seam, so a test says what it pretends about and nothing
else. They are deliberately dumb: the behaviour under test lives in the
production modules, not here.
"""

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


def _the_home_is_taken_away(home: str) -> None:
    """The home goes — but only what is there, and only when it is empty.

    The removal of a home that this apply created is an rmdir, and the
    account's own removal takes the whole directory with it. Both are done
    here so that a test can ask the fake host what is left.
    """
    path = pathlib.Path(home)
    if not path.is_dir():
        return
    try:
        path.rmdir()
    except OSError:
        for child in path.iterdir():
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)
        path.rmdir()


class RecordingAnsible(Ansible):
    """The declarative half, recorded instead of played.

    And the removals it DECLARES happen on the fake host: the account is gone
    after the playbook removed it. A decision that reads the host AFTER a step
    — the private group: does an account still depend on it? — then sees what
    a real host would show, instead of a host that never changes.
    """

    def __init__(self, cfg, runner, accounts=None):
        super().__init__(cfg, runner)
        self.calls = []
        self.accounts = accounts
        #: The step that FAILS, and the message it fails with. A step that
        #: failed changed NOTHING on the host — that is what a failure means.
        self.fails_on: dict[str, str] = {}

    def run(self, variables, check=False):
        self.calls.append({'variables': variables, 'check': check})
        step = variables.get('agent_step')
        if step in self.fails_on:
            raise AgentAccountError(self.fails_on[step])
        self._the_host_changes(variables)

    def _the_host_changes(self, variables):
        """What the playbook took away, as the fake host sees it."""
        if self.accounts is None:
            return
        step = variables.get('agent_step')
        agent = variables.get('agent_user')
        if step in ('all', 'account') and variables.get('agent_remove_user'):
            entry = self.accounts.users.pop(agent, None)
            # `userdel --remove` takes the home with the account: the home
            # this apply created goes when the account goes, and a home that
            # was already there stays.
            if entry is not None and variables.get('agent_remove_home'):
                _the_home_is_taken_away(entry.home)
        if step in ('all', 'private-group') and variables.get('agent_remove_own_group'):
            self.accounts.groups.pop(agent, None)
        if step == 'home' and variables.get('agent_remove_home_dir'):
            # The home as a resource of its own: an rmdir, and only while it
            # is empty.
            home = variables.get('agent_home')
            if home:
                _the_home_is_taken_away(home)

    @property
    def variables(self):
        return self.calls[-1]['variables']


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
