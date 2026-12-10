#!/usr/bin/env python3
"""The production launcher's hand-off, on a REAL host — the opt-in half.

`tests/test_runner.py` pins the SHAPE of the argv `Launcher.command()` builds, and
its real-sudo case runs a hand-written `sudo --user=agent env -i sh -c ...`. Neither
proves the thing the launch actually promises: that the argv the launcher really
builds lands a descendant on the agent account, with the environment the launcher
built and none of the caller's, and that the admission step, the scope and the
sandbox accept that argv. A shape assertion cannot answer that — the argv can be
well-shaped and still be REFUSED all the way down (which is exactly what happened:
see the `--` separator in `Launcher.command`).

So this suite builds the command with the production builder and executes THAT
argv, unmodified:

    AGENT_ISOLATION_LAUNCHER_TEST=1 pytest tests/test_launcher_live.py -v

WHAT IT PROVES

* the exact argv `Launcher.command()` returns reaches a descendant — nothing in it
  is a shape this test re-created;
* the descendant's real uid and effective uid are the agent account's, and its
  supplementary groups are the agent's groups (not the caller's);
* a sentinel secret in the INVOKING environment is absent from the descendant,
  while the launcher-built `HOME`, `USER`, `LOGNAME`, `PATH` and `TMPDIR` are there;
* the root-owned policy's settings win: a setting the policy declares overrides the
  value the launcher would have chosen, because the policy is appended last;
* the sandbox hides the developer's home from the descendant.

WHAT IT DOES NOT PROVE

Anything about a host it cannot reach. It needs `sudo` with a non-interactive rule
for the agent, the agent account, bubblewrap, and the agent's own systemd user
manager. A host that lacks one SKIPS with the reason — unless the runner declared
this suite is meant to run here (`AGENT_ISOLATION_LAUNCHER_TEST=1` on a runner
also named in `AGENT_ISOLATION_LAUNCHER_REQUIRED=1`), in which case a missing
prerequisite is a FAILURE with an actionable diagnostic. A suite that skipped on
the one host it was configured for would report a green run for a claim nobody
checked.
"""

import os
import pwd
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from agent_isolation.accounts import SystemAccounts
from agent_isolation.config import Config
from agent_isolation.git import Git
from agent_isolation.launcher import Launcher
from agent_isolation.namespace import BWRAP, unavailable_reason
from agent_isolation.policy import ExecutionPlan
from agent_isolation.runner import Runner
from agent_isolation.systemd import SYSTEMD_RUN, agent_runtime_dir
from support.proc import run_command

#: This suite needs a real host (sudo, the agent account, bubblewrap), and it
#: is opt-in by an environment variable.
pytestmark = [pytest.mark.integration, pytest.mark.slow]

#: Opt in to the suite at all.
OPT_IN = 'AGENT_ISOLATION_LAUNCHER_TEST'
#: Opt in to "this host must be able to run it": a missing prerequisite becomes a
#: FAILURE instead of a skip.
REQUIRED = 'AGENT_ISOLATION_LAUNCHER_REQUIRED'
#: The account the agent runs as, when the host's is not the default one.
AGENT_USER = os.environ.get('AGENT_ISOLATION_LAUNCHER_AGENT', 'agent')
#: The collaboration group. Unset means "ask the account's own groups".
AGENT_GROUP = os.environ.get('AGENT_ISOLATION_LAUNCHER_GROUP', 'agent-dev')

#: The variable the caller sets and the descendant must not see.
SECRET_NAME = 'AGENT_LAUNCHER_SENTINEL'
SECRET_VALUE = 'do-not-leak-this-into-the-agent'


def _account():
    try:
        return pwd.getpwnam(AGENT_USER)
    except KeyError:
        return None


def _collaboration_gid(account):
    """The gid of the group the CONFIGURATION names as the collaboration one.

    It is `AGENT_GROUP` — the group the launch passes as `agent_group` and the
    ACL layer grants — and not "whichever supplementary group the agent happens
    to have": those are not the same question, and the test exists to pin the
    one the tool is configured with.

    There is NO fallback to the agent's primary group: a file owned by the
    developer with the agent's own primary group would be readable through a
    group the collaboration story never mentions, and the test would pass while
    proving nothing.

    A host without the configured group SKIPS on an ordinary machine — and
    FAILS on a runner that declared itself, because the group is a prerequisite
    of the boundary this suite exists to prove: `_skipped_or_failed` is asked,
    not `pytest.skip` directly, so `AGENT_ISOLATION_LAUNCHER_REQUIRED=1` cannot
    report a green run for an unexercised collaboration group.
    """
    entry = SystemAccounts().group(AGENT_GROUP)
    if entry is None:
        _skipped_or_failed([
            f'this host has no {AGENT_GROUP} group, so the collaboration-group boundary cannot be '
            'exercised (set AGENT_ISOLATION_LAUNCHER_GROUP to the group `apply` used)'
        ])
    elif entry.gid not in _agent_gids(account):
        _skipped_or_failed([
            f'the {AGENT_USER} account is not in {AGENT_GROUP}, so a 0640 file in that group would '
            'be denied for a reason this test is not about'
        ])
    return entry.gid


def _agent_gids(account):
    """The agent's own gids: its primary group and every supplementary one."""
    groups = SystemAccounts().groups_of(AGENT_USER)
    gids = {account.pw_gid}
    for name in groups:
        entry = SystemAccounts().group(name)
        if entry is not None:
            gids.add(entry.gid)
    return gids


def _developer_file(path, content, gid, mode):
    """A file the DEVELOPER owns, in GID, with MODE.

    It has to be the developer's: a file the agent creates is its own, and
    reading it back exercises owner permissions rather than the group.

    The group is set by creating the file THROUGH `sg`, because the caller is
    only a DECLARED member of the collaboration group — `/etc/group` lists it,
    the current session was not started with it, so a plain `chgrp` is refused
    with EPERM. `sg` starts a shell that has the group, which is the same
    mechanism an operator would use.
    """
    path.unlink(missing_ok=True)
    created = run_command(
                  ['sg', _group_name(gid), '-c', f'umask 077; printf "%s\\n" "{content}" > {path}'],
                  check=False,
              )
    if created.returncode != 0:
        _skipped_or_failed([
            f'a developer-owned file in group {_group_name(gid)} could not be created '
            f'(`sg` failed: {created.stderr.strip()}) — the caller is not a member of it'
        ])
    path.chmod(mode)
    status = path.stat()
    assert status.st_gid == gid, f'{path} is group {status.st_gid}, not the collaboration group {gid}'
    assert status.st_mode & 0o777 == mode, f'{path} is {oct(status.st_mode & 0o777)}, not {oct(mode)}'


def _group_name(gid):
    entry = SystemAccounts().group_by_gid(gid)
    return entry.name if entry is not None else str(gid)


def _sudo_reaches_the_agent(account):
    """Whether the non-interactive transition the launcher uses is authorized.

    Asked by DOING it, with the COMMAND THE LAUNCHER RUNS: the rule the tool
    writes is `(<agent>) NOPASSWD: /usr/bin/env`, so a probe that tried
    `/usr/bin/id` would be refused by a host that is configured correctly.
    """
    result = run_command(
                 ['sudo', '--non-interactive', f'--user={AGENT_USER}', '--', '/usr/bin/env', '-i', '/usr/bin/id', '-u'],
                 check=False,
                 timeout=120,
             )
    return result.returncode == 0 and result.stdout.strip() == str(account.pw_uid)


def _skip_reasons():
    """Every prerequisite this host is missing, named one by one.

    All of them, not the first: a host missing three things that answers one
    message at a time makes the operator re-run the suite three times.
    """
    reasons = []
    if shutil.which('sudo') is None or not Path('/usr/bin/sudo').is_file():
        reasons.append('sudo is not installed (the launch transitions into the agent with it)')
    account = _account()
    if account is None:
        reasons.append(
            f'the {AGENT_USER} account is not on this host (run `apply`, or set '
            f'AGENT_ISOLATION_LAUNCHER_AGENT to the account it provisioned)'
        )
    elif shutil.which('sudo') is not None and not _sudo_reaches_the_agent(account):
        reasons.append(
            f'sudo has no non-interactive rule for "(--user={AGENT_USER}) /usr/bin/env" '
            f'(the launch needs `sudo --non-interactive --user={AGENT_USER} -- /usr/bin/env`; '
            're-run `apply`, or add the rule it writes to the sudoers file)'
        )
    if not os.access(BWRAP, os.X_OK):
        reasons.append(f'{BWRAP} is missing or not executable (install the bubblewrap package)')
    reason = unavailable_reason()
    if reason and BWRAP not in reason:
        reasons.append(reason)
    if not Path(SYSTEMD_RUN).is_file():
        reasons.append(f'{SYSTEMD_RUN} is missing (the launch puts the agent in a scope)')
    if account is not None and Path(SYSTEMD_RUN).is_file():
        if not agent_runtime_dir(account.pw_uid).parent.is_dir():
            reasons.append(
                f'the agent runtime area /run/user is missing, so {AGENT_USER} has no user '
                'manager to hold the scope'
            )
    return reasons


def _skipped_or_failed(reasons):
    """Skip, or fail — which one depends on what the runner DECLARED.

    An ordinary developer host SKIPS: the suite is opt-in and most hosts cannot
    run it. A runner that declared itself for this suite FAILS: a skip there is
    a green run for a claim nobody checked. Called from a fixture, so pytest's
    own `skip`/`fail` are both allowed here.
    """
    if not reasons:
        return
    message = 'the live launcher suite cannot run here:\n  - ' + '\n  - '.join(reasons)
    if os.environ.get(REQUIRED) in ('1', 'true', 'yes'):
        pytest.fail(f'{message}\n\n{REQUIRED} is set, so this runner is expected to be able to run it.')
    pytest.skip(message)


#: The suite runs against the LIVE host — the real sudo, the real account,
#: the real user manager — so it is marked as such and opted into.
pytestmark = pytest.mark.integration

if os.environ.get(OPT_IN) not in ('1', 'true', 'yes'):
    pytest.skip(
        f'set {OPT_IN}=1 to run the live launcher suite '
        '(needs sudo, the agent account, bubblewrap and the agent user manager)',
        allow_module_level=True,
    )

@pytest.fixture(autouse=True)
def the_host_can_run_this():
    """Skip — or, on a runner that declared itself, FAIL — before anything runs.

    Asked per test rather than at import: the probe RUNS `sudo`, and a module
    that shells out while the suite is being COLLECTED would do it even for a
    run that selects one unrelated test.
    """
    _skipped_or_failed(_skip_reasons())


# --------------------------------------------------------------------------
# The tree and the argv: the production builder, not a restatement of it
# --------------------------------------------------------------------------


@pytest.fixture
def launched(tmp_path, monkeypatch):
    """The agent's tree, the plan, and the argv the PRODUCTION launcher built.

    THE TREE HAS TO BE ONE THE AGENT CAN REALLY USE, and three things are needed
    for that — each measured on this host, each a way this fixture first failed:

    * it is a REAL git worktree, because that is what the launch binds
      writable and what the ACL layer authorizes;
    * it is world-TRAVERSABLE and outside `/tmp`, because the sandbox mounts a
      fresh tmpfs over `/tmp` and keeps only the paths it was told about — a
      tree under `/tmp` is invisible inside, `pytest`'s own 0700 `tmp_path`
      doubly so;
    * it carries the ACL grant `apply` writes, because the sandbox binding is
      only the VIEW: the write itself is the host's POSIX decision, and a tree
      the agent has no ACL entry on is bound and still `EACCES`.

    The base directory is this fixture's own, cleaned up afterwards.
    """
    base = Path(tempfile.mkdtemp(prefix='launcher-live-', dir='/var/tmp'))
    base.chmod(0o755)
    tree = base / 'wt'
    tree.mkdir(mode=0o755)
    _git_init(tree)
    _grant(tree)
    (base / 'cap' / 'bin').mkdir(parents=True)
    (base / 'cap' / 'bin' / 'tool').write_text('#!/bin/sh\n', encoding='utf-8')
    (base / 'cap' / 'bin' / 'tool').chmod(0o755)
    try:
        yield _build(base, tree, monkeypatch)
    finally:
        shutil.rmtree(base, ignore_errors=True)


def _git_init(tree):
    """A real repository: `Git.common_dir` refuses anything else."""
    def git(*arguments):
        return run_command(
                   ['git', '-C', str(tree), *arguments],
                   check=True,
                   env=dict(os.environ, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@t',
                     GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@t'),
               )

    git('init', '-q', '.')
    (tree / 'README').write_text('probe\n', encoding='utf-8')
    git('add', 'README')
    git('commit', '-qm', 'init')


def _grant(tree):
    """The agent's write grant, the way `apply` writes it.

    A POSIX ACL entry, not a mode change: the mode bits belong to the owner,
    and a group-writable tree would be refused by the ACL layer anyway.
    """
    if shutil.which('setfacl') is None:
        _skipped_or_failed(['setfacl is not installed, so the tree cannot be granted to the agent'])
    result = run_command(['setfacl', '-m', f'u:{AGENT_USER}:rwx', str(tree)], check=False)
    if result.returncode != 0:
        _skipped_or_failed([
            f'the tree could not be granted to {AGENT_USER} '
            f'(`setfacl -m u:{AGENT_USER}:rwx` failed: {result.stderr.strip()}) — the '
            'filesystem may not carry POSIX ACLs'
        ])


def _build(base, tree, monkeypatch):
    """The launcher and the argv, built by the production builder.

    Built FROM THE TREE, because that is where a `run` happens: without a
    project the launch's writable tree is the worktree the developer is
    standing in, and an argv built from the checkout would bind the checkout.
    """
    monkeypatch.chdir(tree)
    account = _account()
    assert account is not None
    accounts = SystemAccounts()
    cfg = Config(
        dev_name=os.environ.get('USER') or pwd.getpwuid(os.getuid()).pw_name,
        dev_home=Path.home(),
        agent_user=AGENT_USER,
        agent_group=AGENT_GROUP,
        # The REAL state dir and sudoers, because the launch reads the state
        # lock and the shared pool from there and the sudo rule is the host's.
        roots=(tree,),
        # The PROJECT the plan is for. A plan with no project names no writable
        # tree at all (`asked_trees` refuses the fallback), so the agent would
        # start in `/` with nothing of the developer's mounted — measured.
        project=tree,
    )
    # The policy's own settings, so precedence is observed and not assumed. The
    # pool's variables are reserved and would be REFUSED; these two are not.
    plan = ExecutionPlan(
        executables=(str(base / 'cap' / 'bin' / 'tool'),),
        settings=(('AGENT_POLICY_SETTING', 'from-the-policy'), ('SHELL', '/policy/shell')),
    )
    launcher = Launcher(
        cfg,
        accounts,
        {'TERM': 'xterm-launcher'},
        plan=plan,
        git=Git(Runner(False), accounts=accounts, agent_user=AGENT_USER),
    )
    # The probe reports what the KERNEL says about the descendant, from inside
    # the namespace: identity, groups, and the environment it was handed. ONE
    # script string, because `sh -c` takes a single script argument.
    marker = Path.home() / '.gitconfig'
    probe = [
        '/bin/sh',
        '-c',
        'printf "real=%s\n" "$(/usr/bin/id -ru)"\n'
        'printf "effective=%s\n" "$(/usr/bin/id -u)"\n'
        'printf "groups=%s\n" "$(/usr/bin/id -G)"\n'
        'for name in HOME USER LOGNAME PATH TMPDIR TERM AGENT_POLICY_SETTING SHELL; do\n'
        '  eval "value=\\${$name-}"\n'
        '  printf "env:%s=%s\n" "$name" "$value"\n'
        'done\n'
        f'printf "secret=%s\n" "${{{SECRET_NAME}-absent}}"\n'
        f'if /usr/bin/test -e {marker}; then echo devhome=visible; else echo devhome=hidden; fi\n',
    ]
    return {
        'cfg': cfg,
        'account': account,
        'cap': base / 'cap' / 'bin',
        'argv': launcher.command(probe),
        'launcher': launcher,
        'tree': tree,
    }


def _observe(launched):
    """Run the launcher's argv as the caller does, and parse the probe."""
    result = run_command(
                 launched['argv'],
                 check=False,
                 timeout=300,
                 env=dict(os.environ, **{SECRET_NAME: SECRET_VALUE}),
             )
    assert result.returncode == 0, (
        f'the production launcher argv failed ({result.returncode}):\n'
        f'argv: {launched["argv"]}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}'
    )
    seen = {}
    for line in result.stdout.splitlines():
        name, _, value = line.partition('=')
        seen[name] = value
    return seen, result


class TestTheProductionHandOff:
    """The argv the launcher builds, executed as the caller runs it."""

    def test_the_descendant_is_the_agent_account(self, launched):
        seen, _ = _observe(launched)
        account = launched['account']
        assert seen['real'] == str(account.pw_uid), seen
        assert seen['effective'] == str(account.pw_uid), seen
        # The supplementary groups are the agent's, and they are what the
        # KERNEL decides the ACL question with. MEASURED on this host: `id -G`
        # inside the sandbox prints the agent's PRIMARY group and an UNMAPPED
        # gid where the host prints `agent-dev` — bubblewrap's user namespace
        # carries no gid map for the agent's supplementary group, so the number
        # is reported through the overflow uid. The ACCESS is unchanged: a
        # developer-owned 0640 `agent-dev` file in a bound tree is readable
        # inside the sandbox (`test_the_agents_supplementary_group_reaches_its_
        # files_in_the_sandbox`), and a 0600 one in the same group is not. So
        # the uid is pinned here with the primary group, and the group question
        # is answered where it has an answer — by opening a file.
        assert str(account.pw_gid) in seen['groups'].split(), seen

    def test_the_agents_supplementary_group_reaches_its_files_in_the_sandbox(self, launched):
        """The agent's SUPPLEMENTARY group is what decides a group-owned file.

        This is the half `id -G` cannot answer inside the namespace: the kernel
        compares the file's group against the process's real credentials, and
        an unmapped gid displayed through the overflow uid says nothing about
        that comparison. So the question is asked by OPENING a file.

        The file is the DEVELOPER's, not the agent's: a file the agent creates
        is its own, and reading it back only exercises owner permissions. This
        one is owned by the developer with the collaboration group and `0640`,
        which leaves the GROUP as the only way in for anybody else.

        A negative control rides along: the same developer, the same group,
        but `0600` — where the group must NOT help. Together the two say the
        access is the group's and not something wider.
        """
        tree = launched['tree']
        os.chdir(tree)
        launcher = launched['launcher']
        gid = _collaboration_gid(launched['account'])

        by_group = tree / 'group-owned'
        owner_only = tree / 'owner-only'
        _developer_file(by_group, 'group-visible', gid, 0o640)
        _developer_file(owner_only, 'owner-only', gid, 0o600)

        probe = [
            '/bin/sh',
            '-c',
            f'/usr/bin/cat {by_group} 2>&1; echo "---"; /usr/bin/cat {owner_only} 2>&1',
        ]
        result = run_command(launcher.command(probe), check=False, timeout=300, env=dict(os.environ))
        readable, _, denied = result.stdout.partition('---')

        assert 'group-visible' in readable, (
            'the agent could not read a 0640 file owned by the collaboration group, '
            f'so its supplementary group did not survive the sandbox: {result.stdout!r} {result.stderr!r}'
        )
        # The CONTENT, not the path: the denial message names the file, so a
        # substring test on the name would pass for the wrong reason.
        assert 'owner-only\n' not in denied, (
            'the agent read a 0600 file it has no business reading, so the sandbox '
            f'widened access rather than preserving it: {result.stdout!r}'
        )
        assert 'Permission denied' in denied, denied

    def test_the_caller_secret_does_not_reach_the_agent(self, launched):
        seen, result = _observe(launched)
        assert seen['secret'] == 'absent', seen
        assert SECRET_VALUE not in result.stdout, result.stdout
        assert SECRET_VALUE not in result.stderr, result.stderr

    def test_the_launcher_built_environment_is_what_the_agent_gets(self, launched):
        seen, _ = _observe(launched)
        plan_dirs = str(launched['cap'])
        assert seen['env:USER'] == AGENT_USER, seen
        assert seen['env:LOGNAME'] == AGENT_USER, seen
        assert seen['env:TMPDIR'] == '/tmp', seen
        # The plan's executables are DIRECTORIES on the PATH, and the system
        # directories are gone — the narrowing the plan really makes.
        assert plan_dirs in seen['env:PATH'].split(':'), seen
        assert '/usr/bin' not in seen['env:PATH'].split(':'), seen

    def test_the_policy_settings_win_over_the_launchers_own(self, launched):
        """The root-owned policy is appended LAST, so what it fixes wins."""
        seen, _ = _observe(launched)
        assert seen['env:AGENT_POLICY_SETTING'] == 'from-the-policy', seen
        # `TERM` was given to the launcher by the caller; the launcher's own
        # value is built from it, and the plan did not override this one.
        assert seen['env:TERM'] == 'xterm-launcher', seen

    def test_the_developers_home_is_hidden_from_the_agent(self, launched):
        """The sandbox is what makes the launch an isolation and not a `sudo`."""
        seen, _ = _observe(launched)
        assert seen['devhome'] == 'hidden', seen


class TestTheArgvIsTheOneThatRuns:
    """The failures this suite exists to catch are argv that LOOKS right."""

    def test_the_admission_step_accepts_the_argv_the_launcher_built(self, launched):
        """The step parses its arguments by hand and refuses an unknown one.

        MEASURED on this host: without the `--` separator `Launcher.command`
        forgot, the step answered "unexpected argument '/usr/bin/bwrap'" and
        every launch died before the agent ran. The shape tests could not see
        it, because they searched the argv for the options it DID carry.
        """
        argv = launched['argv']
        module = 'agent_isolation.session'
        start = next(i for i, item in enumerate(argv) if item == module)
        step = argv[start + 1:]
        # The step is what the kernel will run, so it must parse — and the
        # command it hands over must be the sandbox.
        from agent_isolation import session

        handed = session._parse(step).command
        assert handed[0] == BWRAP, handed

    def test_the_agents_own_argv_is_not_rewritten_on_the_way(self, launched):
        """The command reaches the agent as the caller wrote it.

        MEASURED on this host (systemd 259): `systemd-run --scope` expands
        `${VARIABLE}` in the command it is given, so `run -- sh -c 'echo
        "${TMPDIR}"'` had its script rewritten to the LAUNCHER's value before
        the shell ever ran. A single-quoted `${...}` is the probe: the shell
        must hand back the literal text, and a rewrite is visible.
        """
        tree = launched['tree']
        os.chdir(tree)
        literal = 'printf "<%s>\\n" \'${TMPDIR}\''
        probe = ['/bin/sh', '-c', literal]
        result = run_command(launched['launcher'].command(probe), check=False, timeout=300, env=dict(os.environ))
        assert result.returncode == 0, result.stderr
        assert '${TMPDIR}' in result.stdout, (
            'the agent\'s own command was rewritten before it ran: '
            f'{result.stdout!r} (expected the literal ${{TMPDIR}})'
        )



class TestInvocationRecoveryLive:
    """Issue #87: the durable invocation record lets a new coordinator recover
    and stop the real scope after the original coordinator lost the session id.

    The registry is only invocation_id -> session_id. The systemd scope remains
    the authority for lifecycle; unknown is uncertainty, never stopped.
    """

    def _run_cli(self, *args, env=None):
        return subprocess.run(
            [sys.executable, '-m', 'agent_isolation.cli', *args],
            check=False,
            capture_output=True,
            text=True,
            env=env or dict(os.environ),
            timeout=120,
        )

    def test_real_scope_recovered_after_coordinator_loss(self, launched, tmp_path):
        import json
        import signal
        import time

        invocation_id = f"live-{os.getpid()}-{int(time.time())}"
        invocation_dir = tmp_path / "inv"
        invocation_dir.mkdir(mode=0o700)
        marker = launched['tree'] / "workload.started"
        sleeper = launched['cap'] / 'sleeper'
        sleeper.write_text(
            f"#!/bin/sh\nprintf started > {marker}\nexec sleep 60\n",
            encoding='utf-8',
        )
        sleeper.chmod(0o755)

        env = dict(os.environ)
        src = str(Path(__file__).resolve().parents[1] / 'src')
        env['PYTHONPATH'] = src + os.pathsep + env.get('PYTHONPATH', '')

        # Real Launcher.run() path in a separate coordinator process. This is the
        # code path that records invocation_id -> session_id before transition.
        script = tmp_path / "run_launcher.py"
        script.write_text(
            "import json,os,sys\n"
            "from pathlib import Path\n"
            "from agent_isolation.accounts import SystemAccounts\n"
            "from agent_isolation.config import Config\n"
            "from agent_isolation.git import Git\n"
            "from agent_isolation.launcher import Launcher\n"
            "from agent_isolation.policy import ExecutionPlan\n"
            "from agent_isolation.runner import Runner\n"
            "d=json.loads(sys.argv[1])\n"
            "os.chdir(d['tree'])\n"
            "cfg=Config(dev_name=d['dev_name'],dev_home=d['dev_home'],agent_user=d['agent_user'],agent_group=d['agent_group'],roots=(Path(d['tree']),),project=Path(d['tree']))\n"
            "plan=ExecutionPlan(executables=tuple(d['executables']),settings=(('AGENT_POLICY_SETTING','from-the-policy'),('SHELL','/policy/shell')))\n"
            "l=Launcher(cfg,SystemAccounts(),{'TERM':'xterm-launcher'},plan=plan,git=Git(Runner(False),accounts=SystemAccounts(),agent_user=d['agent_user']),invocation_id=d['invocation_id'],invocation_dir=Path(d['invocation_dir']))\n"
            "l.run([d['cmd']])\n",
            encoding='utf-8',
        )
        payload = {
            'tree': str(launched['tree']),
            'dev_name': launched['cfg'].dev_name,
            'dev_home': str(launched['cfg'].dev_home),
            'agent_user': AGENT_USER,
            'agent_group': AGENT_GROUP,
            'executables': [str(launched['cap'] / 'tool'), str(sleeper)],
            'invocation_id': invocation_id,
            'invocation_dir': str(invocation_dir),
            'cmd': str(sleeper),
        }
        proc = subprocess.Popen([sys.executable, str(script), json.dumps(payload)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        recovered_session = None
        try:
            deadline = time.time() + 90
            while time.time() < deadline and not marker.exists():
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=5)
                    raise AssertionError(f'launcher exited early: {proc.returncode}\nstdout:\n{out}\nstderr:\n{err}')
                time.sleep(0.2)
            assert marker.exists(), 'workload never started'

            # Simulate coordinator crash/loss: kill the launcher/coordinator process.
            proc.send_signal(signal.SIGKILL)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)

            # New coordinator process: recover session id ONLY via invocation record.
            recovered = self._run_cli('invocation', invocation_id, '--dir', str(invocation_dir), env=env)
            assert recovered.returncode == 0, recovered.stdout + recovered.stderr
            payload_out = json.loads(recovered.stdout.strip())
            assert payload_out['invocation_id'] == invocation_id
            assert payload_out['session_id']
            assert payload_out['agent_user'] == AGENT_USER
            recovered_session = payload_out['session_id']

            # Use recovered session id + recovered agent_user against real systemd scope.
            stopped = self._run_cli('session', recovered_session, '--stop', '--agent-user', payload_out['agent_user'], env=env)
            assert stopped.returncode == 0, stopped.stdout + stopped.stderr
            assert stopped.stdout.strip() == 'stopped', stopped.stdout + stopped.stderr

            state = self._run_cli('session', recovered_session, '--agent-user', payload_out['agent_user'], env=env)
            assert state.stdout.strip() == 'stopped', state.stdout + state.stderr
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            if recovered_session is not None:
                self._run_cli('session', recovered_session, '--kill', '--agent-user', AGENT_USER, env=env)

    def test_mapping_without_scope_is_unknown_not_stopped(self, launched, tmp_path):
        """A record can exist before the scope exists / if launch died before scope creation.
        Unknown is uncertainty, never stopped / never permission to rerun."""
        import json
        import time

        invocation_id = f"noscope-{os.getpid()}-{int(time.time())}"
        invocation_dir = tmp_path / "inv"
        session_id = "0123456789abcdef0123456789abcdef"  # valid-shaped, never created
        # Direct record creation models "mapping durably recorded before transition,
        # but scope was never created" (or not visible yet). This is NOT the recovery
        # of a running scope.
        from agent_isolation import invocations
        invocations.record_invocation(invocation_dir, invocation_id=invocation_id, session_id=session_id, agent_user=AGENT_USER)

        env = dict(os.environ)
        src = str(Path(__file__).resolve().parents[1] / 'src')
        env['PYTHONPATH'] = src + os.pathsep + env.get('PYTHONPATH', '')
        recovered = self._run_cli('invocation', invocation_id, '--dir', str(invocation_dir), env=env)
        assert recovered.returncode == 0, recovered.stdout + recovered.stderr
        payload = json.loads(recovered.stdout.strip())
        assert payload['session_id'] == session_id
        assert payload['agent_user'] == AGENT_USER

        # Real manager/journal say this scope never existed -> unknown.
        state = self._run_cli('session', session_id, '--agent-user', payload['agent_user'], env=env)
        assert state.stdout.strip() == 'unknown', state.stdout + state.stderr
        assert state.returncode == 3, state.stdout + state.stderr

    def test_host_coordinator_crash_then_new_coordinator_recovers_scope(self, launched, tmp_path):
        """Issue #87 host-side crash: coordinator loses session id before persisting its ledger.

        Coordinator A starts the real launcher, sees the workload running, but crashes before
        writing the session id to its own ledger. Coordinator B starts fresh and recovers the
        session only via invocation registry, then stops the real scope.
        """
        import json
        import signal
        import time

        invocation_id = f"coord-{os.getpid()}-{int(time.time())}"
        invocation_dir = tmp_path / "inv"
        invocation_dir.mkdir(mode=0o700)
        marker = launched['tree'] / "coord.started"
        ledger = tmp_path / "coordinator-ledger.json"
        sleeper = launched['cap'] / 'coord-sleeper'
        sleeper.write_text(
            f"#!/bin/sh\nprintf started > {marker}\nexec sleep 60\n",
            encoding='utf-8',
        )
        sleeper.chmod(0o755)

        env = dict(os.environ)
        src = str(Path(__file__).resolve().parents[1] / 'src')
        env['PYTHONPATH'] = src + os.pathsep + env.get('PYTHONPATH', '')
        env['AGENT_ISOLATION_INVOCATIONS_DIR'] = str(invocation_dir)

        coordinator = tmp_path / "coordinator.py"
        coordinator.write_text(
            "import json,os,signal,subprocess,sys,time\n"
            "from pathlib import Path\n"
            "d=json.loads(sys.argv[1])\n"
            "marker=Path(d['marker'])\n"
            "ledger=Path(d['ledger'])\n"
            "launcher_log=open(d['launcher_log'],'ab')\n"
            "env=dict(os.environ)\n"
            "env['PYTHONPATH']=d['src']+os.pathsep+env.get('PYTHONPATH','')\n"
            "env['AGENT_ISOLATION_INVOCATIONS_DIR']=d['invocation_dir']\n"
            "argv=[sys.executable,'-m','agent_isolation.cli','run','--agent-user',d['agent_user'],'--agent-group',d['agent_group'],'--project',d['tree'],'--invocation-id',d['invocation_id'],'--','/bin/sh','-c',d['cmd']]\n"
            "# Launcher must not inherit coordinator pipes: coordinator SIGKILL would leave\n"
            "# inherited write ends open and make the test driver wait for workload exit.\n"
            "proc=subprocess.Popen(argv,stdout=launcher_log,stderr=subprocess.STDOUT,text=False,env=env,cwd=d['tree'])\n"
            "# Wait until workload is actually running (scope exists).\n"
            "deadline=time.time()+90\n"
            "while time.time()<deadline and not marker.exists():\n"
            "    if proc.poll() is not None:\n"
            "        print(json.dumps({'status':'launcher_exited','rc':proc.returncode}))\n"
            "        sys.exit(2)\n"
            "    time.sleep(0.2)\n"
            "if not marker.exists():\n"
            "    proc.kill(); proc.wait(timeout=10)\n"
            "    print(json.dumps({'status':'no_marker'})); sys.exit(3)\n"
            "# Simulate host-coordinator crash before persisting session id to its own ledger.\n"
            "os.kill(os.getpid(), signal.SIGKILL)\n",
            encoding='utf-8',
        )
        payload = {
            'src': src,
            'tree': str(launched['tree']),
            'agent_user': AGENT_USER,
            'agent_group': AGENT_GROUP,
            'invocation_id': invocation_id,
            'invocation_dir': str(invocation_dir),
            'marker': str(marker),
            'ledger': str(ledger),
            'launcher_log': str(tmp_path / 'launcher.log'),
            'cmd': f"printf started > {marker}; exec sleep 60",
        }
        coord_out = tmp_path / 'coord.out'
        coord_err = tmp_path / 'coord.err'
        recovered_session = None
        with coord_out.open('wb') as out_f, coord_err.open('wb') as err_f:
            proc = subprocess.Popen([sys.executable, str(coordinator), json.dumps(payload)], stdout=out_f, stderr=err_f, env=env)
            try:
                proc.wait(timeout=120)
            except subprocess.TimeoutExpired as e:
                proc.kill()
                proc.wait(timeout=10)
                raise AssertionError('coordinator did not exit') from e

        assert proc.returncode == -signal.SIGKILL, (
            f"coordinator should crash: rc={proc.returncode} "
            f"out={coord_out.read_text(errors='replace')!r} err={coord_err.read_text(errors='replace')!r}"
        )
        assert not ledger.exists(), 'coordinator must not have persisted its ledger'

        # New coordinator process recovers by invocation id only.
        try:
            recovered = self._run_cli('invocation', invocation_id, '--dir', str(invocation_dir), env=env)
            assert recovered.returncode == 0, recovered.stdout + recovered.stderr
            payload_out = json.loads(recovered.stdout.strip())
            assert payload_out['invocation_id'] == invocation_id
            assert payload_out['agent_user'] == AGENT_USER
            recovered_session = payload_out['session_id']
            assert recovered_session

            # The workload is still running: recovery must stop a live scope, not a finished one.
            status = None
            deadline = time.time() + 30
            while time.time() < deadline:
                status = self._run_cli('session', recovered_session, '--agent-user', payload_out['agent_user'], env=env)
                if status.stdout.strip() == 'running':
                    break
                if status.stdout.strip() not in ('unknown', ''):
                    break
                time.sleep(0.2)
            assert status is not None
            assert status.returncode == 0, status.stdout + status.stderr
            assert status.stdout.strip() == 'running', status.stdout + status.stderr

            stopped = self._run_cli('session', recovered_session, '--stop', '--agent-user', payload_out['agent_user'], env=env)
            assert stopped.returncode == 0, stopped.stdout + stopped.stderr
            assert stopped.stdout.strip() == 'stopped', stopped.stdout + stopped.stderr

            state = self._run_cli('session', recovered_session, '--agent-user', payload_out['agent_user'], env=env)
            assert state.stdout.strip() == 'stopped', state.stdout + state.stderr
        finally:
            sid = recovered_session
            if sid is None:
                rec = self._run_cli('invocation', invocation_id, '--dir', str(invocation_dir), env=env)
                if rec.returncode == 0:
                    try:
                        sid = json.loads(rec.stdout.strip()).get('session_id')
                    except Exception:
                        sid = None
            if sid:
                self._run_cli('session', sid, '--kill', '--agent-user', AGENT_USER, env=env)
