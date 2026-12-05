#!/usr/bin/env python3
"""The undo of a failed phase, against the REAL playbook, in a container.

The unit suite proves that the decisions are RIGHT. It cannot prove that
the boundaries are where the decisions think they are: the unit suite
hands the playbook a plan, and a plan that is wrong about a task boundary
looks exactly like a plan that is right.

So this suite runs the real thing on a real host — a Fedora container with
root, real `useradd`/`usermod`/`groupadd` and the real `ansible-playbook` —
and it breaks the HOST's own binaries to make the phase fail at a task
boundary. A broken `usermod` is not a mock: the playbook discovers it,
asks it for `--help`, gets an answer, and then the call that matters
refuses. That is the boundary the undo has to survive.

THE FACTS COME FROM THE HOST, NOT FROM THE TOOL. Every assertion is about
the host's own answers — `getent passwd`, `getent group`, `id -Gn`,
`passwd --status`, what is on disk — read by a driver that runs INSIDE the
container, in a process that knows nothing about the tool's opinion. The
tool's opinion is the thing under test.

WHAT THE EXPECTATIONS ARE. Each scenario states what the host looked like
before the apply, and the table says what the host must look like after
the compensation:

* a newly created account, private group and collaboration group are GONE;
* a membership the phase ADDED is taken back;
* a privileged membership the phase TOOK BACK is given back;
* the password state is the one the host had before the apply;
* a pool that was there before the apply is still there;
* an ADOPTED account is still there, with the seam membership it had;
* and the rollback that follows the failed apply behaves, with the journal
  the failed apply left behind.

WHAT THE SUITE DOES NOT CLAIM. One row of the table is NOT reachable
through a real phase-1 failure, and the suite says so instead of faking
it:

* "a shared pool the phase CREATED is removed". The pool is made at the
  END of phase 1 — after the account, the groups, the memberships and the
  password — so no task boundary can fail AFTER the pool exists. The unit
  suite covers that row; here the pool is only ever the one that was there
  before.

THE HOME IS THE OPERATOR'S BUSINESS. A home that is on the disk without its
account is REFUSED before the first write, and a home this run did not
create is never taken away with the account. The suite shows both, on a
real host.

Opt-in, like the other end-to-end suites:

    AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_undo.py -v
"""

import json
import os
import pathlib
import shutil
import subprocess

import pytest

TESTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent

OPT_IN = 'AGENT_ISOLATION_CONTAINER_TEST'
#: The same image the install suite uses: Fedora with sudo, acl, git and
#: ansible-core. Nothing else is needed — the tool runs from the checkout.
DEFAULT_IMAGE = 'agent-account-vm:latest'
#: The driver runs in the container, as root, with the checkout mounted
#: READ-ONLY: the container changes the HOST it simulates, and the host
#: it simulates is the container itself.
DRIVER = '/src/tests/support/container_undo_driver.py'
RESULT_PREFIX = 'RESULT:'


def _skip_reason() -> str:
    """Why this suite should skip, or "" when it was asked for and can run."""
    if os.environ.get(OPT_IN) not in ('1', 'true', 'yes'):
        return f'set {OPT_IN}=1 to run the container undo suite (needs docker)'
    if shutil.which('docker') is None:
        return 'docker is not installed'
    probe = subprocess.run(['docker', 'info', '--format', '{{.ServerVersion}}'],
                           capture_output=True, text=True, check=False)
    if probe.returncode != 0:
        return f'the docker daemon is not reachable: {probe.stderr.strip()[:120]}'
    return ''


def _run(scenario: str) -> dict:
    """Run one scenario in a fresh container and return what the host said.

    One container per scenario: the scenarios share a host — the same
    account names, the same paths — and a host that carried over from the
    previous scenario would make the assertions order-dependent.
    """
    result = subprocess.run([
        'docker', 'run', '--rm', '-u', 'root',
        '-v', f'{REPO_ROOT}:/src:ro',
        '-e', 'PYTHONPATH=/src/src',
        DEFAULT_IMAGE, 'python3', DRIVER, scenario,
    ], capture_output=True, text=True, check=False, timeout=1800)
    if result.returncode != 0:
        raise AssertionError(
            f'the scenario "{scenario}" did not finish ({result.returncode}):\n'
            f'{result.stdout[-4000:]}\n--- stderr ---\n{result.stderr[-4000:]}'
        )
    for line in result.stdout.splitlines():
        if line.startswith(RESULT_PREFIX):
            return json.loads(line[len(RESULT_PREFIX):])
    raise AssertionError(
        f'the scenario "{scenario}" reported no result:\n{result.stdout[-4000:]}'
    )


@pytest.fixture(scope='module')
def scenarios():
    """Every scenario, run once, in one container each.

    The result is KEPT: a scenario that two cases ask about is one host and
    one run, and a container per case would pay for the same failure twice.
    """
    reason = _skip_reason()
    if reason:
        pytest.skip(reason)

    done: dict[str, dict] = {}

    def run(name: str) -> dict:
        if name not in done:
            done[name] = _run(name)
        return done[name]

    yield run


class TestTheFailedPhaseIsTakenBack:
    """What the host looks like after the compensation, per scenario."""

    def test_the_account_could_not_be_created(self, scenarios):
        """The account task fails: the two groups are gone, the rest was never there."""
        host = scenarios('the account could not be created')
        after = host['after']
        assert after['account'] is None, 'the account the phase created is still there'
        assert after['groups']['agent-dev'] is None, 'the collaboration group the phase created is still there'
        assert after['groups']['agent'] is None, 'the private group the phase created is still there'
        assert after['home'] == 'absent', after['home']
        assert all(kind == 'absent' for kind in after['private_dirs'].values()), after['private_dirs']
        assert after['dev_groups'] == host['before']['dev_groups'], after['dev_groups']
        assert after['pool']['pool'] is False, after['pool']

    def test_the_private_state_could_not_be_made(self, scenarios):
        """The private state task fails: the account is somebody else's, and it stays."""
        host = scenarios('the private state could not be made')
        after = host['after']
        assert after['account'] is not None, 'the adopted account was removed'
        assert after['groups']['agent-dev'] is not None, 'the collaboration group was removed'
        assert after['groups']['agent'] is not None, 'the private group was removed'
        assert after['home'] == 'dir', after['home']
        assert after['private_dirs']['.gradle'] == 'file', after['private_dirs']
        assert after['dev_groups'] == host['before']['dev_groups'], after['dev_groups']

    def test_the_memberships_could_not_be_applied(self, scenarios):
        """The membership task fails: everything the phase made is taken back."""
        host = scenarios('the memberships could not be applied')
        after = host['after']
        assert after['account'] is None, 'the account the phase created is still there'
        assert after['groups']['agent-dev'] is None, 'the collaboration group the phase created is still there'
        assert after['groups']['agent'] is None, 'the private group the phase created is still there'
        assert after['home'] == 'absent', after['home']
        assert all(kind == 'absent' for kind in after['private_dirs'].values()), after['private_dirs']
        assert after['dev_groups'] == host['before']['dev_groups'], after['dev_groups']

    def test_the_account_was_adopted(self, scenarios):
        """The account is somebody else's: it stays, with the seam it had."""
        host = scenarios('the account was adopted')
        before, after = host['before'], host['after']
        assert after['account'] is not None, 'the adopted account was removed'
        assert after['account']['uid'] == before['account']['uid'], after['account']
        assert 'agent-dev' in after['agent_groups'], after['agent_groups']
        assert after['agent_groups'] == before['agent_groups'], after['agent_groups']
        seam = after['groups']['agent-dev'] or {}
        assert 'devel' not in seam.get('members', []), 'the membership the phase added is still there'
        assert after['password'] == before['password'], after['password']

    def test_the_adopted_account_had_no_password(self, scenarios):
        """The adopted account had NO password: it has NO password again."""
        host = scenarios('the adopted account had no password')
        before, after = host['before'], host['after']
        assert before['password'] == 'NP', before['password']
        assert after['password'] == 'NP', after['password']
        assert after['account'] is not None, 'the adopted account was removed'
        assert 'agent-dev' in after['agent_groups'], after['agent_groups']

    def test_the_privileged_group_was_taken_back(self, scenarios):
        """The phase took a privileged membership away: it is given back."""
        host = scenarios('the privileged group was taken back')
        before, after = host['before'], host['after']
        assert 'docker' in before['agent_groups'], before['agent_groups']
        assert 'docker' in after['agent_groups'], 'the privileged membership was not given back'
        assert after['agent_groups'] == before['agent_groups'], after['agent_groups']
        assert after['account'] is not None, 'the adopted account was removed'

    def test_the_pool_was_there_before(self, scenarios):
        """The pool belongs to somebody else: the undo does not touch it."""
        host = scenarios('the pool was there before')
        before, after = host['before'], host['after']
        assert after['pool'] == before['pool'], after['pool']
        assert after['account'] is None, 'the account the phase created is still there'


class TestTheFailureIsTheOneThatIsReported:
    """The compensation never replaces the failure it was called for."""

    def test_the_original_failure_is_what_came_out(self, scenarios):
        """Every scenario failed with the playbook's own error, not with the undo's."""
        host = scenarios('the account could not be created')
        failure = host['apply']['error']
        assert failure is not None, 'the apply did not fail at all'
        assert failure['type'] == 'AgentAccountError', failure
        assert 'playbook failed' in failure['message'], failure['message']

    def test_the_compensation_reported_itself(self, scenarios):
        """The outcome of the compensation is a report, and it says what it did."""
        host = scenarios('the account could not be created')
        reports = host['apply']['compensation']
        assert len(reports) == 1, reports
        assert reports[0]['status'] == 'completed', reports
        assert 'the failed phase was taken back' in host['apply']['stderr'], host['apply']['stderr']


class TestTheRollbackAfterTheFailedApply:
    """The journal the failed apply left behind is a journal a rollback can use."""

    def test_the_journal_is_there_and_the_rollback_works(self, scenarios):
        """The journal survives the failed apply, and the rollback reads it."""
        host = scenarios('the account was adopted')
        assert host['after']['journal']['exists'], 'the failed apply left no journal'
        assert host['rollback']['complete'], host['rollback']
        assert host['rollback']['error'] is None, host['rollback']
        assert not host['after_rollback']['journal']['exists'], 'the rollback left the journal behind'
        assert host['after_rollback']['sudoers'] is None, 'the rollback left the sudoers rule behind'

    def test_the_rollback_closes_the_seam_it_left_open(self, scenarios):
        """The rollback takes the collaboration access away — for good."""
        host = scenarios('the account was adopted')
        after = host['after_rollback']
        assert 'agent-dev' not in after['agent_groups'], after['agent_groups']
        assert after['account'] is not None, 'the rollback removed an account it did not create'


class TestTheRuleAndTheHomeAfterAFailedApply:
    """The two resources a failed phase must not leave behind."""

    def test_a_failed_phase_leaves_no_sudoers_rule(self, scenarios):
        """The rule is installed AFTER the phase, so a failed phase leaves none.

        The rule names a USER rather than a uid: a rule that outlives the
        account it was written for starts to work for whoever takes that
        name next. The phase that failed never reached the installation.
        """
        host = scenarios('the account could not be created')
        assert host['after']['sudoers'] is None, 'the sudoers rule was installed anyway'
        assert host['after_rollback']['sudoers'] is None, 'the rollback left the sudoers rule behind'

    def test_the_home_of_an_account_the_phase_created_goes_with_it(self, scenarios):
        """The home of an account the phase created is removed with it.

        `userdel --remove` takes the home, and this run is the one that
        created both: the home was not there before the phase.
        """
        host = scenarios('the memberships could not be applied')
        assert host['before']['home'] == 'absent', host['before']['home']
        assert host['after']['home'] == 'absent', host['after']['home']


class TestTheHostThatIsRefused:
    """A host the preflight refuses: nothing is written, and nothing is taken."""

    def test_the_home_that_was_there_before_the_apply_is_refused(self, scenarios):
        """The home is on the disk and the account is not: the apply says no.

        The home is somebody else's, and `userdel --remove` would take the
        files in it with the account the phase creates. The refusal happens
        BEFORE the first write, so the host is untouched — and the file in
        the home is still there.
        """
        host = scenarios('the home was there before the apply')
        failure = host['apply']['error']
        assert failure is not None, 'the apply did not refuse at all'
        assert failure['type'] == 'AgentAccountError', failure
        assert 'is already there' in failure['message'], failure['message']
        assert host['apply']['compensation'] == [], host['apply']['compensation']
        after = host['after']
        assert after['account'] is None, 'the account was created anyway'
        assert after['groups']['agent-dev'] is None, 'the collaboration group was created anyway'
        assert after['groups']['agent'] is None, 'the private group was created anyway'
        assert after['home'] == 'dir', after['home']
        assert after['private_dirs']['.gradle'] == 'file', after['private_dirs']
        assert after['sudoers'] is None, after['sudoers']
        assert not after['journal']['exists'], 'the refused apply left a journal behind'
