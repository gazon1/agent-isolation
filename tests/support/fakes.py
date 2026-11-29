"""The host, as the tool sees it: the seams the production code calls.

Each fake replaces ONE seam, so a test says what it pretends about and nothing
else. They are deliberately dumb: the behaviour under test lives in the
production modules, not here.
"""

from agent_isolation.ansible import Ansible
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

    def _exec(self, argv, input_text, capture):
        argv = list(argv)
        self.executed.append(argv)
        for prefix, result in self.responses:
            if argv[: len(prefix)] == list(prefix):
                return result
        if argv[:2] == ['passwd', '--status']:
            return Result(0, self.PASSWD_DEFAULT, '')
        return Result(0, '', '')

    def commands(self):
        return [' '.join(a) for a in self.executed]


class RecordingAnsible(Ansible):
    """The declarative half, recorded instead of played."""

    def __init__(self, cfg, runner):
        super().__init__(cfg, runner)
        self.calls = []

    def run(self, variables, check=False):
        self.calls.append({'variables': variables, 'check': check})

    @property
    def variables(self):
        return self.calls[-1]['variables']


class FakeDeps:
    def __init__(self):
        self.accounts = None
        self.runner = None
        self.ansible = None
        self.execvp_calls = []
