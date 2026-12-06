"""The lifecycle of a launched session: is it still running, and may it stop.

The scope is the authority on the session's process tree, so the two questions
asked about a session are asked of the scope. Four things make the answer
honest, and each of them is a rule rather than a feature:

* the handle is a SESSION ID, never a pid — a pid is a name the kernel hands
  out again, and a handle that can come to mean another session is a handle
  that can stop another session;
* `unknown` is never `stopped` — a manager that could not be asked has not
  confirmed anything;
* the STOP's own exit code is not the answer, and the state BEFORE it is not
  the answer either — only the state AFTER the stop is evidence, because what
  matters is whether the tree is gone;
* a scope that does not exist is answered by whether it EVER existed — the
  journal is the only thing that remembers.
"""

import pytest
from click.testing import CliRunner

from agent_isolation import systemd
from agent_isolation.bootstrap import Deps
from agent_isolation.cli import cli
from agent_isolation.errors import AgentAccountError
from agent_isolation.runner import Result
from support.builders import build_launcher
from support.fakes import FakeRunner

#: Two session ids. They are names, not processes: nothing about them is a pid.
ID = '0123456789abcdef0123456789abcdef'
OTHER = 'fedcba9876543210fedcba9876543210'

#: The uid the fake host gives the agent.
AGENT_UID = 2001


def _unit(session_id: str) -> str:
    return systemd.unit_name(systemd.SessionId(session_id))


def plain(argv) -> list[str]:
    """The argv of a question WITHOUT the bound the manager gives it.

    The bound is a deadline taken from the clock, so it is different every
    time — the tests key on the QUESTION, not on the number.
    """
    argv = list(argv)
    span = _bound_span(argv)
    if span is not None:
        start, end = span
        return argv[:start] + argv[end:]
    return argv


def bounded(argv) -> bool:
    """Whether the question was asked with the bound around it."""
    return _bound_span(argv) is not None


def bound_of(argv) -> int:
    """The bound a question was given, as the absolute deadline it carries."""
    span = _bound_span(argv)
    assert span is not None, argv
    return int(argv[span[0] + 3])


def _bound_span(argv) -> tuple[int, int] | None:
    """Where the bound sits in ARGV, as (start, end), or None.

    The bound is ONE THING — the python, the script flag, the script and
    the deadline it carries — and it is found by the script itself, not by
    a position: the layout of the transition is not the contract, and a
    test that pins a position breaks when the wrapper moves without the
    behaviour changing.
    """
    argv = list(argv)
    for index, item in enumerate(argv):
        if item == systemd.BOUND_SCRIPT:
            return index - 2, index + 2
    return None


def show(session_id: str) -> list[str]:
    """The argv that asks the agent's manager about one session's scope."""
    return systemd.manager_argv(AGENT_UID, 'agent', systemd.scope_show_argv(_unit(session_id)))


def stop(session_id: str) -> list[str]:
    """The argv that stops one session's scope."""
    return systemd.manager_argv(AGENT_UID, 'agent', systemd.scope_stop_argv(_unit(session_id)))

def kill(session_id: str) -> list[str]:
    """The argv that kills one session's scope, outright."""
    return systemd.manager_argv(AGENT_UID, 'agent', systemd.scope_kill_argv(_unit(session_id)))


def journal(session_id: str) -> list[str]:
    """The argv that asks the agent's journal whether a scope ever existed."""
    return systemd.manager_argv(AGENT_UID, 'agent', systemd.scope_journal_argv(_unit(session_id)))


def loaded(tasks: int = 2, active: str = 'active') -> str:
    """A scope that is there, in the shape `systemctl` prints it."""
    return (
        'LoadState=loaded\n'
        f'ActiveState={active}\n'
        f'ControlGroup=/user.slice/user-2001.slice/agent-session-{ID}.scope\n'
        f'TasksCurrent={tasks}\n'
    )


GONE = 'LoadState=not-found\nActiveState=inactive\nControlGroup=\n'
REMEMBERED = 'Started agent-session-0123456789abcdef0123456789abcdef.scope - [systemd-run] /usr/bin/sleep 1.\n'


class Answers(FakeRunner):
    """A runner that answers the SAME argv differently on different calls.

    The lifecycle asks the same question twice — before the stop and after it
    — and the two answers are different. A list of (prefix, result) pairs
    cannot say that, because the first match wins. So this one keeps a QUEUE
    per argv, and answers from the front of it.
    """

    def __init__(self, answers=None, sticky=False):
        super().__init__()
        #: The argv AS IT WAS ASKED — with the bound the manager gave it.
        self.asked = []
        self.answers = {tuple(argv): list(results) for argv, results in (answers or {}).items()}
        #: A STICKY answer is the LAST one given for that argv, repeated for
        #: every later call: a tree that is still there answers the same way
        #: every time it is asked.
        self.sticky = sticky
        self.last = {}

    def _exec(self, argv, input_text, capture, timeout=None):
        self.asked.append(list(argv))
        self.executed.append(plain(argv))
        self.timeouts.append(timeout)
        key = tuple(plain(argv))
        queue = self.answers.get(key)
        if queue:
            result = queue.pop(0)
        elif self.sticky and key in self.last:
            result = self.last[key]
        else:
            result = Result(0, '', '')
        self.last[key] = result
        return result


class FakeClock:
    """A clock the test moves by hand.

    The kill asks the manager questions under a deadline, and the wait for
    the tree to go is bounded. A real clock would make the test slow and
    flaky; this one lets the test say "the budget is spent" exactly.
    """

    def __init__(self, now: float = 1000.0):
        self.now = now

    def monotonic(self) -> float:
        return self.now

    def monotonic_ns(self) -> int:
        """The monotonic clock the bound is written in — the same clock, here."""
        return int(self.now * 1e9)

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class TickingAnswers(Answers):
    """A runner whose clock moves on every question.

    It is what makes a SHARED budget visible: the question asked before the
    kill and the kill itself are given what is LEFT of one budget, so the
    second question is given less than the first.
    """

    def __init__(self, clock, answers=None, sticky=False):
        super().__init__(answers, sticky=sticky)
        self.clock = clock

    def _exec(self, argv, input_text, capture, timeout=None):
        result = super()._exec(argv, input_text, capture, timeout)
        self.clock.now += 0.25
        return result


class TestTheName:
    """The name of a session: practically unique, and never a process id."""

    def test_a_minted_id_is_a_session_id(self):
        assert systemd.is_session_id(systemd.SessionId.mint().value)

    def test_two_sessions_do_not_share_a_name(self):
        """A pid is a name the kernel hands out again; an id is not — it is
        PRACTICALLY unique, which is what a sample can show: a collision is
        extremely unlikely, and this test says no more than that."""
        minted = {systemd.SessionId.mint() for _ in range(100)}
        assert len(minted) == 100

    def test_the_scope_is_named_after_the_id(self):
        """The id IS the name of the scope, so a client that names a session
        names a scope — and a scope that exists is the scope that was asked
        for."""
        session = systemd.SessionId(ID)
        assert systemd.unit_name(session) == f'agent-session-{ID}'
        assert systemd.scope_name(systemd.unit_name(session)) == f'agent-session-{ID}.scope'

    @pytest.mark.parametrize(
        'value',
        (
            '4242',
            '0123456789abcdef0123456789abcde',   # one character short
            '0123456789abcdef0123456789abcdefa',  # one character long
            '0123456789ABCDEF0123456789ABCDEF',  # not lowercase
            '0123456789abcdefg123456789abcdef',  # not hexadecimal
            '',
            'agent-session-0123456789abcdef0123456789abcdef',
        ),
    )
    def test_a_name_that_is_not_an_id_names_no_session(self, value):
        """The name reaches systemd, so it is checked BEFORE anything is asked
        of the manager: a name that is not an id never becomes a unit."""
        with pytest.raises(AgentAccountError, match='is not a session id'):
            systemd.SessionId(value)

    def test_a_pid_is_not_a_session_id(self):
        """The pid of the launch was the handle before — and it is not one
        now: the kernel reuses process ids."""
        assert not systemd.is_session_id('4242')


class TestTheClientCannotNameTheSession:
    """The name is the LAUNCHER's, not the client's.

    A client that could name the session could hand the same name to two
    launches, and a name that names two sessions stops the wrong one. So the
    id is minted by the launcher, and the client only reads it back.
    """

    def test_the_run_verb_offers_no_session_option(self):
        """The interface says so: there is nothing for the client to name."""
        result = CliRunner().invoke(cli, ['run', '--help'])
        assert '--session' not in result.output, result.output

    def test_the_launcher_mints_the_name(self, tree):
        """The name the launcher mints is a name a client can use — and two
        launches never get the same one."""
        first = build_launcher(tree.context())
        second = build_launcher(tree.context())
        assert systemd.is_session_id(first.session.value)
        assert first.session != second.session


class TestTheState:
    """What the manager's answer means — the whole matrix, one case each."""

    @pytest.mark.parametrize(
        'answer,expected',
        (
            # A scope that holds processes is RUNNING, whatever systemd calls it.
            (loaded(tasks=2, active='active'), systemd.STATE_RUNNING),
            (loaded(tasks=1, active='deactivating'), systemd.STATE_RUNNING),
            (loaded(tasks=3, active='activating'), systemd.STATE_RUNNING),
            # A scope that holds none and is done is STOPPED.
            (loaded(tasks=0, active='inactive'), systemd.STATE_STOPPED),
            (loaded(tasks=0, active='failed'), systemd.STATE_STOPPED),
            # A scope that holds none and claims to be active is a CONTRADICTION.
            (loaded(tasks=0, active='active'), systemd.STATE_UNKNOWN),
            # A scope that is GONE is stopped only when the journal remembers it.
            (GONE, systemd.STATE_UNKNOWN),
            # An answer that could not be read establishes nothing.
            ('', systemd.STATE_UNKNOWN),
            ('Failed to connect to bus\n', systemd.STATE_UNKNOWN),
        ),
    )
    def test_the_answer_is_read_as_it_is_printed(self, answer, expected):
        assert systemd.parse_state(0, answer) == expected

    @pytest.mark.parametrize(
        'answer',
        (
            # A scope that FAILED to load is broken, not finished: the
            # journal remembers that it was started, and that is not a
            # proof that it is gone.
            'LoadState=error\nActiveState=inactive\nControlGroup=\n',
            'LoadState=bad-setting\nActiveState=inactive\nControlGroup=\n',
            'LoadState=masked\nActiveState=inactive\nControlGroup=\n',
            # An answer with no LoadState at all is an answer that could
            # not be read.
            'ActiveState=inactive\nControlGroup=\n',
            '',
        ),
    )
    def test_a_scope_that_did_not_load_is_unknown(self, answer):
        """ONLY `not-found` is the journal's business. Every other load
        state says the unit is BROKEN, and a broken unit that the journal
        remembers is not a session that was cleanly stopped — so it is
        `unknown`, never `stopped`."""
        assert systemd.parse_state(0, answer, existed=True) == systemd.STATE_UNKNOWN

    @pytest.mark.parametrize('active', ('inactive', 'failed'))
    def test_an_answer_without_the_tasks_is_unknown(self, active):
        """NO TASKS, NO PROOF. `TasksCurrent` is the property that decides, so
        an answer without it is an answer that COULD NOT BE READ — and a
        missing required property is UNKNOWN, never `stopped`."""
        answer = f'LoadState=loaded\nActiveState={active}\nControlGroup=\n'
        assert systemd.parse_state(0, answer) == systemd.STATE_UNKNOWN
        assert systemd.parse_state(0, answer, existed=True) == systemd.STATE_UNKNOWN

    def test_a_scope_the_journal_remembers_is_stopped(self):
        """The scope is created DURING the launch, so a scope that is not
        there may be one that has not been created YET. The journal is what
        tells the two apart."""
        assert systemd.parse_state(0, GONE, existed=True) == systemd.STATE_STOPPED

    def test_a_scope_the_journal_forgets_is_unknown(self):
        """No memory of the scope and no scope: it was never created, so
        nothing about it is confirmed."""
        assert systemd.parse_state(0, GONE, existed=False) == systemd.STATE_UNKNOWN

    def test_a_manager_that_could_not_be_asked_is_unknown(self):
        """"Could not be told" is not "stopped": a failed query has confirmed
        nothing, and a caller that read it as a stop would report a cleanup
        that never happened."""
        assert systemd.parse_state(1, loaded()) == systemd.STATE_UNKNOWN


class TestTheSessionLifecycle:
    """The two questions, asked of the AGENT's own manager."""

    def _scopes(self, tree, answers=None, agent_exists=True):
        ctx = tree.context(agent_exists=agent_exists)
        runner = Answers(answers)
        return systemd.Scopes('agent', ctx.accounts, runner), runner

    def test_the_state_is_asked_of_the_agents_own_manager(self, tree):
        """A manager answers ONE user, so the question has to be asked inside
        the transition into that user — with a clean environment, because the
        caller's environment is not the agent's."""
        scopes, runner = self._scopes(tree, {tuple(show(ID)): [Result(0, loaded(), '')]})
        assert scopes.state(systemd.SessionId(ID)) == systemd.STATE_RUNNING
        assert runner.executed == [show(ID)], runner.executed

    def test_a_host_without_the_agent_account_is_refused(self, tree):
        """There is no manager to ask, so there is no answer — and a refusal
        rather than a silent "stopped"."""
        scopes, _ = self._scopes(tree, agent_exists=False)
        with pytest.raises(AgentAccountError) as caught:
            scopes.state(systemd.SessionId(ID))
        assert 'apply' in str(caught.value), str(caught.value)

    def test_a_session_that_has_not_reached_its_scope_yet_is_unknown(self, tree):
        """The launch is running and its scope is not there yet: the answer is
        unknown, so a client that reads it as "stopped" does not report a
        cleanup that never happened."""
        scopes, _ = self._scopes(tree, {tuple(show(ID)): [Result(0, GONE, '')]})
        assert scopes.state(systemd.SessionId(ID)) == systemd.STATE_UNKNOWN

    def test_a_session_the_journal_remembers_is_stopped(self, tree):
        """The scope was there and is gone: the journal proves it, and the
        proof is what turns "not there" into "stopped"."""
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, GONE, '')],
            tuple(journal(ID)): [Result(0, REMEMBERED, '')],
        })
        assert scopes.state(systemd.SessionId(ID)) == systemd.STATE_STOPPED
        assert runner.executed == [show(ID), journal(ID)], runner.executed

    def test_a_stop_is_followed_by_the_state_that_matters(self, tree):
        """The stop's OWN exit code is not the answer, and the state BEFORE it
        is not the answer either: what matters is the tree AFTER it, so the
        scope is asked once — after the stop."""
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, GONE, '')],
            tuple(stop(ID)): [Result(0, '', '')],
            tuple(journal(ID)): [Result(0, REMEMBERED, '')],
        })
        assert scopes.stop(systemd.SessionId(ID)) == systemd.STATE_STOPPED
        assert runner.executed == [stop(ID), show(ID), journal(ID)], runner.executed

    def test_a_stop_that_did_not_stop_reports_the_tree_still_there(self, tree):
        """A stop that failed leaves the scope running, and the report says so
        rather than claiming a cleanup."""
        scopes, _ = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(), '')],
            tuple(stop(ID)): [Result(1, '', 'Failed to stop')],
        })
        assert scopes.stop(systemd.SessionId(ID)) == systemd.STATE_RUNNING

    def test_a_stop_that_failed_and_a_manager_that_cannot_be_asked_is_unknown(self, tree):
        """NEITHER the state before the stop nor the stop's own failure is a
        proof: only the state after the stop is, and that could not be
        asked."""
        scopes, _ = self._scopes(tree, {
            tuple(show(ID)): [Result(1, '', 'Failed to connect to bus')],
            tuple(stop(ID)): [Result(1, '', 'Failed to stop')],
        })
        assert scopes.stop(systemd.SessionId(ID)) == systemd.STATE_UNKNOWN

    def test_a_stop_that_worked_and_a_manager_that_cannot_be_asked_is_unknown(self, tree):
        """A stop that worked is not a confirmation: the state after it is,
        and a manager that could not be asked has confirmed nothing."""
        scopes, _ = self._scopes(tree, {
            tuple(show(ID)): [Result(1, '', 'Failed to connect to bus')],
            tuple(stop(ID)): [Result(0, '', '')],
        })
        assert scopes.stop(systemd.SessionId(ID)) == systemd.STATE_UNKNOWN

    def test_a_scope_that_holds_no_process_after_the_stop_is_stopped(self, tree):
        """The proof is the tree that is GONE: a scope that is there and holds
        nothing is a confirmed cleanup."""
        scopes, _ = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(tasks=0, active='inactive'), '')],
            tuple(stop(ID)): [Result(0, '', '')],
        })
        assert scopes.stop(systemd.SessionId(ID)) == systemd.STATE_STOPPED

    def test_a_scope_that_still_holds_processes_after_the_stop_is_running(self, tree):
        """A stop that did not take is not a cleanup, and the report says so."""
        scopes, _ = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(tasks=2), '')],
            tuple(stop(ID)): [Result(0, '', '')],
        })
        assert scopes.stop(systemd.SessionId(ID)) == systemd.STATE_RUNNING

    @pytest.mark.parametrize(
        'stop_rc,after,expected',
        (
            (0, 'stopped', systemd.STATE_STOPPED),
            (0, 'running', systemd.STATE_RUNNING),
            (0, 'unknown', systemd.STATE_UNKNOWN),
            (1, 'unknown', systemd.STATE_UNKNOWN),
        ),
    )
    def test_only_the_state_after_the_stop_decides_the_answer(self, tree, stop_rc, after, expected):
        """THE MATRIX of the stop, in one test.

        Whatever the scope said BEFORE the stop, only the state AFTER it
        decides the answer: a row that said `running` before and a row that
        said `stopped` before behave the same, because a memory is not a
        proof. So the six rows of the table collapse into four here, and a
        stop that could not be confirmed is `unknown` -- never `stopped`.
        """
        after_answer = {
            'stopped': Result(0, loaded(tasks=0, active='inactive'), ''),
            'running': Result(0, loaded(tasks=2), ''),
            'unknown': Result(1, '', 'Failed to connect to bus'),
        }[after]
        scopes, _ = self._scopes(tree, {
            tuple(show(ID)): [after_answer],
            tuple(stop(ID)): [Result(stop_rc, '', '')],
        })
        assert scopes.stop(systemd.SessionId(ID)) == expected

    def test_stopping_one_session_leaves_another_alone(self, tree):
        """A handle names ONE session: the stop names the scope of that
        session and no other, so a second session keeps running."""
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, GONE, '')],
            tuple(stop(ID)): [Result(0, '', '')],
            tuple(show(OTHER)): [Result(0, loaded(), '')],
        })
        scopes.stop(systemd.SessionId(ID))
        touched = [argv for argv in runner.executed if 'stop' in argv]
        assert touched == [stop(ID)], runner.executed
        assert all(OTHER not in ' '.join(argv) for argv in touched), runner.executed


class TestTheHardStop:
    """THE HARD STOP: SIGKILL to every process in the scope, at once.

    The graceful stop asks the unit to end and waits for the tree to go, so
    a process that ignores SIGTERM holds it. The hard stop does not wait:
    it signals every process the unit holds — the descendant that made a
    POSIX session of its own included — and the RULE is the same one the
    stop keeps: only the state AFTER the operation is the evidence.
    """

    def _scopes(self, tree, answers=None, sticky=False):
        ctx = tree.context()
        runner = Answers(answers, sticky=sticky)
        return systemd.Scopes('agent', ctx.accounts, runner), runner

    @staticmethod
    def _answer(kind: str) -> Result:
        """The manager's answer about a scope in one of these conditions."""
        return {
            'running': Result(0, loaded(tasks=2), ''),
            'stopped': Result(0, loaded(tasks=0, active='inactive'), ''),
            'failed': Result(0, loaded(tasks=0, active='failed'), ''),
            'contradiction': Result(0, loaded(tasks=0, active='active'), ''),
            'gone': Result(0, GONE, ''),
            'unreadable': Result(1, '', 'Failed to connect to bus'),
            'timeout': Result(124, '', 'timed out after 5.0s'),
        }[kind]

    def test_the_kill_signals_every_process_in_the_scope(self, tree):
        """SCOPE-WIDE, and a KILL: SIGKILL to every process the unit holds
        and not only its main one — so a descendant that made a POSIX
        session of its own and ignores SIGTERM dies with it. The scope is
        named, so a kill can only ever reach the session that was asked for.
        """
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [
                Result(0, loaded(), ''),
                Result(0, loaded(tasks=0, active='inactive'), ''),
            ],
        })
        scopes.kill(systemd.SessionId(ID))
        assert runner.executed == [show(ID), kill(ID), show(ID)], runner.executed
        assert kill(ID)[-6:] == [
            systemd.SYSTEMCTL, '--user', 'kill',
            '--signal=SIGKILL', '--kill-whom=all',
            f'agent-session-{ID}.scope',
        ], kill(ID)

    def test_a_scope_that_holds_no_processes_is_not_signalled(self, tree):
        """NOTHING TO KILL, NOTHING TO FAIL. A scope that holds no processes
        is already stopped, and a signal to it is a signal to nothing — a
        signal that could only fail. So the scope is asked first, and an
        already stopped scope is reported as it is, WITHOUT a kill.
        """
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(tasks=0, active='inactive'), '')],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_STOPPED
        assert runner.executed == [show(ID)], runner.executed

    @pytest.mark.parametrize(
        'active,expected,signalled',
        (
            ('inactive', systemd.STATE_STOPPED, False),
            ('failed', systemd.STATE_STOPPED, False),
            # A unit that claims to be ACTIVE while its cgroup holds
            # nothing is a contradiction: unknown, never stopped. It is
            # killed anyway — an answer that cannot be believed is no
            # reason to leave a tree running.
            ('active', systemd.STATE_UNKNOWN, True),
        ),
    )
    def test_a_scope_that_is_loaded_but_holds_nothing_is_already_stopped(
        self, tree, monkeypatch, active, expected, signalled,
    ):
        """A LOADED SCOPE THAT HOLDS NOTHING IS STOPPED. `loaded` says the
        unit is known to the manager, and the cgroup is the witness: no
        processes means no tree, so there is nothing to kill. A scope whose
        own answer contradicts itself is `unknown` — and is killed anyway,
        because a belief that cannot be believed is no reason to leave a
        tree running.
        """
        monkeypatch.setattr(systemd, 'time', FakeClock())
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(tasks=0, active=active), '')],
            tuple(kill(ID)): [Result(0, '', '')],
        }, sticky=True)
        assert scopes.kill(systemd.SessionId(ID)) == expected
        assert [argv for argv in runner.executed if argv == kill(ID)] == (
            [kill(ID)] if signalled else []
        ), runner.executed

    @pytest.mark.parametrize(
        'before,kill_rc,after,remembered,expected,signalled',
        (
            # A tree that WAS there: the kill is asked, and the state
            # AFTER it decides what the operation was.
            ('running', 0, 'stopped', True, systemd.STATE_STOPPED, True),
            ('running', 0, 'running', True, systemd.STATE_RUNNING, True),
            ('running', 0, 'unreadable', True, systemd.STATE_UNKNOWN, True),
            # A state that ran out of time was NOT ANSWERED, so a kill
            # that worked is still not a confirmed cleanup.
            ('running', 0, 'timeout', True, systemd.STATE_UNKNOWN, True),
            # A kill that WORKED, and the scope the manager has already
            # let go of: the journal still remembers it, so it is stopped.
            ('running', 0, 'gone', True, systemd.STATE_STOPPED, True),
            # The same, and the journal does NOT remember it — it does not
            # have to: the scope was SEEN holding a tree before the kill,
            # and a scope that was seen is a scope that existed.
            ('running', 0, 'gone', False, systemd.STATE_STOPPED, True),
            # A kill that FAILED is a failed operation, however the scope
            # looks afterwards — not even a scope that left by itself.
            ('running', 1, 'stopped', True, systemd.STATE_UNKNOWN, True),
            ('running', 1, 'gone', True, systemd.STATE_UNKNOWN, True),
            # NOTHING TO KILL: no signal is sent, and the scope is
            # reported as it is.
            ('stopped', 0, 'stopped', True, systemd.STATE_STOPPED, False),
            ('stopped', 1, 'stopped', True, systemd.STATE_STOPPED, False),
            # A scope that is GONE and REMEMBERED is stopped: the journal
            # is the only thing that remembers.
            ('gone', 1, 'gone', True, systemd.STATE_STOPPED, False),
            # A scope that is gone and NOT remembered never existed: the
            # kill is asked anyway, it fails, and the answer is unknown.
            ('gone', 1, 'gone', False, systemd.STATE_UNKNOWN, True),
            # A scope that could not be asked is killed conservatively,
            # and only the state AFTER the kill can make it a cleanup.
            ('unreadable', 0, 'stopped', True, systemd.STATE_STOPPED, True),
            ('unreadable', 1, 'stopped', True, systemd.STATE_UNKNOWN, True),
        ),
    )
    def test_the_state_before_the_kill_decides_what_the_kill_means(
        self, tree, monkeypatch, before, kill_rc, after, remembered, expected, signalled,
    ):
        """THE MATRIX, in one test. The scope is asked BEFORE the kill, and
        the answer is read with the ONE rule the plain report uses: a scope
        that holds no processes is stopped, a scope that holds a tree is
        running, and an answer that cannot be read is unknown.

        So a scope that holds nothing is NOT signalled at all — a signal to
        nothing could only fail, and a failed signal is a failed
        operation. A scope that holds a tree IS signalled, and only the
        state AFTER the kill decides what the operation was.
        """
        monkeypatch.setattr(systemd, 'time', FakeClock())
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [self._answer(before), self._answer(after)],
            tuple(journal(ID)): [Result(0, REMEMBERED if remembered else '', '')],
            tuple(kill(ID)): [Result(kill_rc, '', '')],
        }, sticky=True)
        assert scopes.kill(systemd.SessionId(ID)) == expected
        assert [argv for argv in runner.executed if argv == kill(ID)] == (
            [kill(ID)] if signalled else []
        ), runner.executed

    @pytest.mark.parametrize(
        'journal_answer',
        (
            # The journal says nothing about this scope.
            Result(0, '', ''),
            # The journal cannot be read at all.
            Result(1, '', 'Failed to connect to bus'),
            # The journal ran out of time.
            Result(124, '', 'timed out after 5.0s'),
        ),
    )
    def test_a_scope_that_was_seen_is_stopped_without_asking_the_journal(
        self, tree, journal_answer,
    ):
        """THE PROOF IS CARRIED OVER, NOT ASKED FOR AGAIN. The scope was
        SEEN holding a tree before the kill: that is the manager's own
        answer that the unit was there. So when the manager has let go of
        it afterwards, the scope is GONE — and the journal, which answers
        for a scope nobody SAW, is not asked at all: a second source that
        may not answer must not decide an answer that is already proved.
        """
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [
                Result(0, loaded(tasks=2), ''),
                Result(0, GONE, ''),
            ],
            tuple(journal(ID)): [journal_answer],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_STOPPED
        assert journal(ID) not in runner.executed, runner.executed

    def test_a_kill_that_failed_is_unknown_even_when_the_scope_is_gone(self, tree):
        """A FAILED SIGNAL PROVES NOTHING. The scope was seen, and it is
        gone afterwards — but the kill itself failed, so the operation is a
        failed one: `unknown`, and never a cleanup. The proof of existence
        does not turn a failed kill into a successful one.
        """
        scopes, _ = self._scopes(tree, {
            tuple(show(ID)): [
                Result(0, loaded(tasks=2), ''),
                Result(0, GONE, ''),
            ],
            tuple(journal(ID)): [Result(0, REMEMBERED, '')],
            tuple(kill(ID)): [Result(1, '', f'Unit agent-session-{ID}.scope not loaded.')],
        })
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_UNKNOWN

    def test_a_scope_that_was_never_seen_still_asks_the_journal(self, tree):
        """UNKNOWN IS NOT A PROOF. A scope whose state could not be read
        before the kill is not a scope anybody SAW, so the journal is still
        asked about it afterwards: a scope the journal does not remember
        never existed, and that is `unknown`, not `stopped`.
        """
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [
                Result(1, '', 'Failed to connect to bus'),
                Result(0, GONE, ''),
            ],
            tuple(journal(ID)): [Result(0, '', '')],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_UNKNOWN
        assert journal(ID) in runner.executed, runner.executed

    def test_the_tree_may_still_be_there_when_the_kill_returns(self, tree):
        """`systemctl kill` sends the signal and RETURNS: it does not wait
        for the signalled processes to die, so the state asked right after it
        can still see a tree that is on its way out. The kill is confirmed by
        the state, so the state is asked until it says the tree is gone.
        """
        scopes, _ = self._scopes(tree, {
            tuple(show(ID)): [
                Result(0, loaded(tasks=2), ''),
                Result(0, loaded(tasks=2), ''),
                Result(0, loaded(tasks=0, active='inactive'), ''),
            ],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_STOPPED

    def test_a_tree_that_is_still_there_when_the_wait_is_spent_is_running(self, tree, monkeypatch):
        """THE WAIT IS BOUNDED. SIGKILL ends a process at once, unless it is
        stuck in an uninterruptible sleep — and then it can outlive any
        wait. A tree that is still there when the bound is spent is
        `running`: a failure, and never a cleanup.
        """
        monkeypatch.setattr(systemd, 'time', FakeClock())
        scopes, _ = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(tasks=2), '')],
            tuple(kill(ID)): [Result(0, '', '')],
        }, sticky=True)
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_RUNNING

    def test_a_kill_of_a_scope_that_is_already_gone_is_stopped(self, tree):
        """A SCOPE THAT IS GONE IS NOT SIGNALLED. The journal remembers it,
        so the scope is stopped — and a signal to a scope that holds
        nothing could only fail, so the kill is not asked at all.
        """
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, GONE, '')],
            tuple(journal(ID)): [Result(0, REMEMBERED, '')],
            tuple(kill(ID)): [Result(1, '', f'Unit agent-session-{ID}.scope not loaded.')],
        })
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_STOPPED
        assert [argv for argv in runner.executed if argv == kill(ID)] == [], runner.executed

    def test_two_kills_of_a_session_that_is_already_gone_are_safe(self, tree):
        """REPEATING IT IS SAFE, twice over: the scope is gone, the journal
        remembers it, so the scope is stopped — and it is stopped WITHOUT a
        signal both times.
        """
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, GONE, '')],
            tuple(journal(ID)): [Result(0, REMEMBERED, '')],
            tuple(kill(ID)): [Result(1, '', f'Unit agent-session-{ID}.scope not loaded.')],
        }, sticky=True)
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_STOPPED
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_STOPPED
        assert [argv for argv in runner.executed if argv == kill(ID)] == [], runner.executed

    def test_the_second_kill_of_a_session_that_was_stopped_is_safe(self, tree):
        """REPEATING IT IS SAFE. The first kill stops the scope; the second
        finds it already stopped — and says so WITHOUT a second signal,
        because a signal to a scope that holds nothing could only fail.
        """
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [
                Result(0, loaded(tasks=2), ''),
                Result(0, loaded(tasks=0, active='inactive'), ''),
                Result(0, loaded(tasks=0, active='inactive'), ''),
            ],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_STOPPED
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_STOPPED
        assert [argv for argv in runner.executed if argv == kill(ID)] == [kill(ID)], runner.executed

    def test_a_kill_names_only_its_own_scope(self, tree):
        """A handle names ONE session: the kill names the scope of that
        session and no other, so a second session keeps running."""
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [
                Result(0, loaded(tasks=2), ''),
                Result(0, loaded(tasks=0, active='inactive'), ''),
            ],
            tuple(kill(ID)): [Result(0, '', '')],
            tuple(show(OTHER)): [Result(0, loaded(), '')],
        })
        scopes.kill(systemd.SessionId(ID))
        touched = [argv for argv in runner.executed if 'kill' in argv]
        assert touched == [kill(ID)], runner.executed
        assert all(OTHER not in ' '.join(argv) for argv in touched), runner.executed

    def test_every_question_of_the_kill_has_a_caller_deadline(self, tree, monkeypatch):
        """THE OPERATION IS BOUNDED ON THE CALLER SIDE. A question of the
        manager that never comes back must not hold the verb FOREVER, so every
        question the kill asks is given what is left of the budget it was
        given — the kill itself, and the state after it. The bound the COMMAND
        carries is a different thing, and it is asked about where it is given:
        on the destructive question only.
        """
        monkeypatch.setattr(systemd, 'time', FakeClock())
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [
                Result(0, loaded(tasks=2), ''),
                Result(0, loaded(tasks=0, active='inactive'), ''),
            ],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        scopes.kill(systemd.SessionId(ID))
        assert runner.timeouts, 'no question was given a deadline'
        assert all(t is not None for t in runner.timeouts), runner.timeouts
        assert max(runner.timeouts) <= systemd.KILL_COMMAND_SECONDS, runner.timeouts

    def test_a_question_that_ran_out_of_time_is_not_a_cleanup(self, tree, monkeypatch):
        """A question that ran out of time was NOT ANSWERED, and an
        unanswered question is 'unknown' — never 'stopped', and never a
        cleanup that nobody proved.
        """
        monkeypatch.setattr(systemd, 'time', FakeClock())
        scopes, _ = self._scopes(tree, {
            tuple(show(ID)): [Result(124, '', 'timed out')],
            tuple(kill(ID)): [Result(0, '', '')],
        }, sticky=True)
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_UNKNOWN

    def test_a_kill_command_that_ran_out_of_time_is_a_failed_operation(self, tree):
        """THE KILL QUESTION RAN OUT OF TIME. It was NOT answered, so the
        operation is a failed one — and a failed operation is never a
        cleanup, however the scope looks afterwards.
        """
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(tasks=2), '')],
            tuple(kill(ID)): [Result(124, '', 'timed out after 5.0s')],
        }, sticky=True)
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_UNKNOWN
        assert all(t is not None for t in runner.timeouts), runner.timeouts

    def test_the_question_is_bounded_inside_the_transition(self, tree, monkeypatch):
        """THE COMMAND IS BOUNDED FROM THE INSIDE. The question is asked
        inside the transition into the agent, and the process that answers
        it runs as the AGENT: the developer cannot signal it, so a timeout
        that stopped only the `sudo` in front of it would leave the agent's
        own `systemctl` running — and the tool would report "timed out"
        about a command that is still going.

        So the command is given a bound of its OWN, and that bound is the
        caller's own DEADLINE — the same moment, not a duration that starts
        when the transition is done.
        """
        clock = FakeClock()
        monkeypatch.setattr(systemd, 'can_bound', lambda budget: True)
        monkeypatch.setattr(systemd, 'time', clock)
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [
                Result(0, loaded(tasks=2), ''),
                Result(0, loaded(tasks=0, active='inactive'), ''),
            ],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        scopes.kill(systemd.SessionId(ID))
        # The KILL is the question that must be bounded: it changes
        # something, and the question that merely looks is asked as it
        # always was.
        index = [i for i, argv in enumerate(runner.asked) if plain(argv) == kill(ID)]
        assert index, runner.asked
        asked = runner.asked[index[0]]
        # The bound is INSIDE the transition: the sudo that changes the
        # user, the clean environment, and only then the bound, and the
        # manager's own command is what it bounds.
        assert asked[:2] == ['sudo', '--non-interactive'], asked
        assert '--user=agent' in asked, asked
        assert '/usr/bin/env' in asked and '-i' in asked, asked
        assert bounded(asked), asked
        # AND THE MANAGER'S OWN COMMAND IS WHAT IT BOUNDS: the kill is the
        # last thing in the argv, and the bound is in front of it.
        kill_argv = systemd.scope_kill_argv(systemd.unit_name(systemd.SessionId(ID)))
        assert asked[-len(kill_argv):] == kill_argv, asked
        # THE BOUND IS THE CALLER'S DEADLINE, less the margin that lets the
        # command be told to stop and to die before it. It is not a
        # duration, and it is not a guess about the transition: it is the
        # same moment the caller is waiting for.
        deadline_ns = (clock.now + runner.timeouts[index[0]]) * 1e9
        assert deadline_ns - bound_of(asked) == pytest.approx(
            systemd.MANAGER_BOUND_MARGIN * 1e9, abs=1e6
        ), (asked, runner.timeouts)

    def test_the_bound_does_not_depend_on_what_the_transition_cost(self, tree, monkeypatch):
        """THE TRANSITION IS NOT PAID OUT OF THE DEADLINE. The bound used
        to leave the transition's cost out of the deadline — a GUESS about
        a cost nobody can bound from here, and a guess that is wrong
        outlives the deadline it was written for. The bound is the
        deadline now, less the margin: the transition is spent INSIDE the
        deadline, and not before it.

        So the command is given nearly the WHOLE of what is left, and not
        what is left minus a reservation for a cost that may be anything.
        """
        def deadline_after_a_previous_answer_that_cost(cost):
            clock = FakeClock()
            monkeypatch.setattr(systemd, 'can_bound', lambda budget: True)
            monkeypatch.setattr(systemd, 'time', clock)

            class Slow(Answers):
                """A manager whose answer took a while."""

                def _exec(self, argv, input_text, capture, timeout=None):
                    self.seen.append((clock.now, timeout))
                    result = super()._exec(argv, input_text, capture, timeout)
                    clock.now += cost
                    return result

            runner = Slow({
                tuple(show(ID)): [Result(0, loaded(tasks=2), '')],
                tuple(kill(ID)): [Result(0, '', '')],
            }, sticky=True)
            runner.seen = []
            scopes = systemd.Scopes('agent', tree.context().accounts, runner)
            scopes.kill(systemd.SessionId(ID))
            index = [i for i, argv in enumerate(runner.asked) if plain(argv) == kill(ID)]
            assert index, runner.asked
            now, timeout = runner.seen[index[0]]
            deadline = (now + timeout) * 1e9
            return deadline, bound_of(runner.asked[index[0]])

        warm = deadline_after_a_previous_answer_that_cost(0.04)
        cold = deadline_after_a_previous_answer_that_cost(0.30)
        for deadline, bound in (warm, cold):
            # The bound IS the deadline, less the margin that lets the
            # command be told to stop and to die: the command is given
            # what is left of the budget, and NOT what is left minus a
            # reservation for a transition nobody can bound from here.
            assert deadline - bound == pytest.approx(
                systemd.MANAGER_BOUND_MARGIN * 1e9, abs=1e6
            ), (deadline, bound)
        # And the DEADLINE is the same moment in both: it was set when the
        # verb started, so what the question before the kill happened to
        # cost does not move it — and neither does the bound.
        assert warm == cold

    def test_a_host_that_cannot_bound_the_kill_does_not_kill(self, tree, monkeypatch):
        """A HOST THAT CANNOT BOUND THE KILL DOES NOT KILL. The kill is a
        destructive question: it runs as the agent, and nobody on this
        side can stop it. A host without `timeout` cannot give that
        command a bound — so the kill is NOT asked at all, and the
        operation is `unknown`: a signal nobody confirmed is worse than
        no signal.
        """
        monkeypatch.setattr(systemd, 'can_bound', lambda budget: False)
        monkeypatch.setattr(systemd, 'time', FakeClock())
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(tasks=2), '')],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_UNKNOWN
        assert [argv for argv in runner.executed if argv == kill(ID)] == [], runner.executed
        # And NOTHING that has a deadline is asked on this host: a question
        # that cannot be bounded is a question nobody on this side can
        # stop, so it is not asked at all.
        assert runner.asked == [], runner.asked

    def test_a_question_that_cannot_be_bounded_is_not_asked(self, tree, monkeypatch):
        """A QUESTION THAT CANNOT BE BOUNDED IS NOT ASKED. The question
        that merely LOOKS changes nothing — but the command that answers it
        runs as the AGENT, and nobody on this side can signal it: so the
        caller's own timeout would only end the WAITING for it, not the
        command. A host that cannot bound a question is not asked it, and
        the answer is `unknown` — never `stopped`.
        """
        monkeypatch.setattr(systemd, 'can_bound', lambda budget: False)
        monkeypatch.setattr(systemd, 'time', FakeClock())
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(tasks=2), '')],
        })
        deadline = systemd.time.monotonic() + systemd.KILL_COMMAND_SECONDS
        assert scopes.state(systemd.SessionId(ID), deadline) == systemd.STATE_UNKNOWN
        assert runner.asked == [], runner.asked

    def test_a_deadline_with_no_room_for_a_bound_asks_nothing(self, tree, monkeypatch):
        """THERE IS NO ROOM FOR A BOUND, SO THERE IS NO KILL. The budget
        left is smaller than the bound needs, so the destructive question
        cannot be given a bound that dies before the deadline — so it is
        NOT asked, and the operation is `unknown`.
        """
        clock = FakeClock()
        monkeypatch.setattr(systemd, 'time', clock)

        class Greedy(Answers):
            """A manager whose first answer takes all but a sliver."""

            def _exec(self, argv, input_text, capture, timeout=None):
                result = super()._exec(argv, input_text, capture, timeout)
                clock.now += systemd.KILL_COMMAND_SECONDS - 0.1
                return result

        runner = Greedy({
            tuple(show(ID)): [Result(0, loaded(tasks=2), '')],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        scopes = systemd.Scopes('agent', tree.context().accounts, runner)
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_UNKNOWN
        assert [argv for argv in runner.executed if argv == kill(ID)] == [], runner.executed

    def test_a_probe_that_takes_the_budget_leaves_nothing_to_send(self, tree, monkeypatch):
        """THE PROBE IS INSIDE THE DEADLINE. Asking the host whether it
        can bound runs two commands, and they may not take more than the
        question they were asked for: so a probe that eats the budget
        leaves no room for a bound — and the kill is NOT sent.

        The host is asked ONCE, and the answer is kept — but the budget is
        the caller's, and what is left of it after the probe is what the
        bound is written in.
        """
        clock = FakeClock()
        monkeypatch.setattr(systemd, 'time', clock)
        budgets = []

        def slow(budget):
            budgets.append(budget)
            clock.now += budget
            return True

        monkeypatch.setattr(systemd, '_can_bound', slow)
        monkeypatch.setattr(systemd, '_CAPABILITY', None)
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(tasks=2), '')],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_UNKNOWN
        assert budgets, 'the host was never asked'
        assert budgets[0] <= systemd.KILL_COMMAND_SECONDS, budgets
        # AND NOTHING WAS SENT: a probe that spent the budget leaves no
        # room for a bound, and a destructive command without a bound is
        # not sent.
        assert runner.asked == [], runner.asked

    def test_a_destructive_question_without_a_deadline_is_not_asked(self, tree):
        """FAIL CLOSED. A destructive question with no deadline is a
        command nobody here can hold to anything — so it is not asked at
        all. The kill always carries one; this is the guard for the path
        that does not.
        """
        scopes, runner = self._scopes(tree, {})
        result = scopes._ask(systemd.scope_kill_argv(_unit(ID)), None, destructive=True)
        assert result.rc == 124, result
        assert runner.asked == [], runner.asked

    def test_a_bound_that_cannot_be_given_is_refused(self, tree, monkeypatch):
        """FAIL CLOSED. A function that promises a bounded command must not
        answer with an unbounded one: so a host that cannot bound refuses,
        and the question that needed the bound is not asked.
        """
        monkeypatch.setattr(systemd, 'can_bound', lambda budget: False)
        with pytest.raises(systemd.BoundRefused):
            systemd.bounded_argv(['/usr/bin/systemctl'], 1)
        monkeypatch.setattr(systemd, 'can_bound', lambda budget: True)
        argv = systemd.bounded_argv(['/usr/bin/systemctl'], 1)
        assert argv[:2] == [systemd.BOUND_PYTHON, '-c'], argv
        assert argv[4:] == ['/usr/bin/systemctl'], argv

    def test_a_bound_is_the_deadline_it_was_given(self, tree, monkeypatch):
        """A BOUND IS AN ABSOLUTE DEADLINE. It is the moment the command
        must be dead by — and it is the caller's own moment, less the
        margin that lets the command be told to stop and to die. It is
        never a duration that starts when the transition is done: that is
        what let a slow transition push a command past its deadline.
        """
        clock = FakeClock()
        monkeypatch.setattr(systemd, 'can_bound', lambda budget: True)
        monkeypatch.setattr(systemd, 'time', clock)
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [
                Result(0, loaded(tasks=2), ''),
                Result(0, loaded(tasks=0, active='inactive'), ''),
            ],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        scopes.kill(systemd.SessionId(ID))
        index = [i for i, argv in enumerate(runner.asked) if plain(argv) == kill(ID)]
        assert index, runner.asked
        asked = runner.asked[index[0]]
        bound = bound_of(asked)
        # The bound is the deadline, in the clock the command reads there —
        # and it is BEFORE it, by the margin and the grace that follow.
        assert bound < (clock.now + runner.timeouts[index[0]]) * 1e9, (asked, runner.timeouts)
        assert (clock.now + runner.timeouts[index[0]]) * 1e9 - bound == pytest.approx(
            systemd.MANAGER_BOUND_MARGIN * 1e9, abs=1e6
        ), (asked, runner.timeouts)

    def test_the_bound_dies_before_the_deadline_even_when_it_is_short(self, tree, monkeypatch):
        """THE BOUND IS DEAD BEFORE THE DEADLINE, WHATEVER IT IS. The
        question before the kill was slow, so the budget is short and the
        bound with it; the command still gets a bound that ends BEFORE the
        deadline, never one that outlives it.
        """
        clock = FakeClock()
        monkeypatch.setattr(systemd, 'can_bound', lambda budget: True)
        monkeypatch.setattr(systemd, 'time', clock)

        class Greedy(Answers):
            """A manager whose first answer takes all but a sliver."""

            def _exec(self, argv, input_text, capture, timeout=None):
                result = super()._exec(argv, input_text, capture, timeout)
                clock.now += 2.0
                return result

        runner = Greedy({
            tuple(show(ID)): [Result(0, loaded(tasks=2), '')],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        scopes = systemd.Scopes('agent', tree.context().accounts, runner)
        scopes.kill(systemd.SessionId(ID))
        index = [i for i, argv in enumerate(runner.asked) if plain(argv) == kill(ID)]
        assert index, runner.asked
        asked = runner.asked[index[0]]
        bound = bound_of(asked)
        assert bound < (clock.now + runner.timeouts[index[0]]) * 1e9, (asked, runner.timeouts)

    def test_a_deadline_that_is_spent_before_the_kill_asks_nothing(self, tree, monkeypatch):
        """THE DEADLINE WENT BEFORE THE COMMAND. The question before the
        kill spent the whole budget, so the kill is NOT asked at all — an
        unasked question is answered by nobody, and the operation is
        `unknown`: never a cleanup that nobody proved.
        """
        clock = FakeClock()
        monkeypatch.setattr(systemd, 'time', clock)

        class Greedy(Answers):
            """A manager whose first answer takes the whole budget."""

            def _exec(self, argv, input_text, capture, timeout=None):
                result = super()._exec(argv, input_text, capture, timeout)
                clock.now += systemd.KILL_COMMAND_SECONDS + 1.0
                return result

        runner = Greedy({
            tuple(show(ID)): [Result(0, loaded(tasks=2), '')],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        scopes = systemd.Scopes('agent', tree.context().accounts, runner)
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_UNKNOWN
        # …and the kill was NOT asked: a command that is not asked cannot
        # answer, and an operation that was never started is not a cleanup.
        assert [argv for argv in runner.executed if argv == kill(ID)] == [], runner.executed

    def test_the_journal_is_asked_with_a_deadline_too(self, tree):
        """EVERY QUESTION IS BOUNDED, the journal included: it is a question
        of the manager like any other. A journal that cannot be asked
        remembers nothing, so the scope is not remembered — and the answer
        is `unknown`, never `stopped`.
        """
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [
                Result(0, GONE, ''),
                Result(0, GONE, ''),
            ],
            tuple(journal(ID)): [Result(124, '', 'timed out')],
            tuple(kill(ID)): [Result(1, '', f'Unit agent-session-{ID}.scope not loaded.')],
        })
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_UNKNOWN
        assert all(t is not None for t in runner.timeouts), runner.timeouts
        # The journal is a question that merely LOOKS: it changes nothing,
        # so it is bounded like every other question, and the KILL is
        # bounded like every other one — and the destructive one is the
        # one that is REFUSED when it cannot be bounded at all.
        journal_question = [argv for argv in runner.asked if plain(argv) == journal(ID)]
        assert journal_question, runner.asked
        assert all(bounded(argv) for argv in journal_question), runner.asked
        kill_question = [argv for argv in runner.asked if plain(argv) == kill(ID)]
        assert kill_question, runner.asked
        assert all(bounded(argv) for argv in kill_question), runner.asked

    def test_the_question_before_the_kill_shares_the_kill_s_budget(self, tree, monkeypatch):
        """ONE BUDGET, NOT TWO. The question asked before the kill and the
        kill itself are given what is LEFT of the same five seconds, so the
        second one is given less than the first — and the settling wait
        after them has a budget of its own.
        """
        clock = FakeClock()
        monkeypatch.setattr(systemd, 'time', clock)
        runner = TickingAnswers(clock, {
            tuple(show(ID)): [
                Result(0, loaded(tasks=2), ''),
                Result(0, loaded(tasks=0, active='inactive'), ''),
            ],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        scopes = systemd.Scopes('agent', tree.context().accounts, runner)
        scopes.kill(systemd.SessionId(ID))
        asked = [t for t in runner.timeouts if t is not None]
        assert asked[0] == pytest.approx(systemd.KILL_COMMAND_SECONDS), asked
        assert asked[1] == pytest.approx(systemd.KILL_COMMAND_SECONDS - 0.25), asked
        assert asked[2] <= systemd.KILL_SETTLE_SECONDS, asked

    def test_a_wait_with_no_time_left_asks_nothing(self, tree, monkeypatch):
        """THE BUDGET IS SPENT, so the state is not asked at all: a question
        that is not asked cannot answer anything, and nothing was proved.
        """
        monkeypatch.setattr(systemd, 'time', FakeClock())
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(tasks=2), '')],
            tuple(kill(ID)): [Result(0, '', '')],
        }, sticky=True)
        assert scopes.kill(systemd.SessionId(ID), timeout=0.0) == systemd.STATE_UNKNOWN
        assert runner.executed == [show(ID), kill(ID)], runner.executed

    def test_the_wait_is_bounded_and_the_last_thing_seen_stands(self, tree, monkeypatch):
        """THE WAIT IS BOUNDED, and the tree is asked until the budget is
        spent. A tree that is still there when it is spent is 'running' —
        a failure, and never a cleanup.
        """
        monkeypatch.setattr(systemd, 'time', FakeClock())
        scopes, _ = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(tasks=2), '')],
            tuple(kill(ID)): [Result(0, '', '')],
        }, sticky=True)
        assert scopes.kill(systemd.SessionId(ID)) == systemd.STATE_RUNNING

    def test_the_stop_is_asked_as_it_always_was(self, tree):
        """THE STOP IS UNCHANGED. It was never a bounded operation, so it
        is asked without a deadline — the same way it was asked before.
        """
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(tasks=0, active='inactive'), '')],
            tuple(stop(ID)): [Result(0, '', '')],
        })
        scopes.stop(systemd.SessionId(ID))
        assert runner.timeouts == [None, None], runner.timeouts

    def test_the_plain_report_is_asked_without_a_deadline(self, tree):
        """The report is not an operation with a budget: it asks the manager
        the way it always has.
        """
        scopes, runner = self._scopes(tree, {
            tuple(show(ID)): [Result(0, loaded(), '')],
        })
        scopes.state(systemd.SessionId(ID))
        assert runner.timeouts == [None], runner.timeouts

class TestTheSessionVerb:
    """The command a consumer runs: one word, and an exit code that means it."""

    def _invoke(self, tree, answers=None, *argv, sticky=False):
        ctx = tree.context()
        runner = Answers(answers, sticky=sticky)
        deps = Deps(accounts=ctx.accounts, runner_factory=lambda dry_run: runner)
        return CliRunner().invoke(cli, ['session', *argv], obj=deps)

    def test_a_running_session_is_reported_and_exits_zero(self, tree):
        result = self._invoke(tree, {tuple(show(ID)): [Result(0, loaded(), '')]}, ID)
        assert result.exit_code == 0, result.output
        assert result.output.strip() == 'running', result.output

    def test_a_session_that_is_gone_is_reported(self, tree):
        result = self._invoke(tree, {
            tuple(show(ID)): [Result(0, GONE, '')],
            tuple(journal(ID)): [Result(0, REMEMBERED, '')],
        }, ID)
        assert result.exit_code == 0, result.output
        assert result.output.strip() == 'stopped', result.output

    def test_a_manager_that_could_not_be_asked_exits_three(self, tree):
        """The exit code for an unestablished fact, and never a success."""
        result = self._invoke(tree, {tuple(show(ID)): [Result(1, '', '')]}, ID)
        assert result.exit_code == 3, result.output
        assert result.output.strip() == 'unknown', result.output

    def test_a_session_that_has_not_reached_its_scope_yet_exits_three(self, tree):
        """The scope is created DURING the launch, so until it exists the
        answer is unknown — never "stopped", which would report a cleanup that
        never happened."""
        result = self._invoke(tree, {tuple(show(ID)): [Result(0, GONE, '')]}, ID)
        assert result.exit_code == 3, result.output
        assert result.output.strip() == 'unknown', result.output

    def test_a_stop_that_did_not_stop_exits_three(self, tree):
        """Cleanup is confirmed only when the tree is gone afterwards."""
        result = self._invoke(tree, {
            tuple(show(ID)): [Result(0, loaded(), '')],
            tuple(stop(ID)): [Result(0, '', '')],
        }, ID, '--stop')
        assert result.exit_code == 3, result.output
        assert result.output.strip() == 'running', result.output

    def test_a_stop_that_cannot_be_confirmed_exits_three(self, tree):
        """A cleanup that could not be confirmed is not a cleanup: the word is
        `unknown` and the exit code says so."""
        result = self._invoke(tree, {
            tuple(show(ID)): [Result(1, '', '')],
            tuple(stop(ID)): [Result(0, '', '')],
        }, ID, '--stop')
        assert result.exit_code == 3, result.output
        assert result.output.strip() == 'unknown', result.output

    def test_a_confirmed_stop_exits_zero(self, tree):
        result = self._invoke(tree, {
            tuple(show(ID)): [Result(0, GONE, '')],
            tuple(stop(ID)): [Result(0, '', '')],
            tuple(journal(ID)): [Result(0, REMEMBERED, '')],
        }, ID, '--stop')
        assert result.exit_code == 0, result.output
        assert result.output.strip() == 'stopped', result.output

    def test_a_confirmed_kill_exits_zero(self, tree):
        """The hard stop, confirmed: the tree is gone afterwards, so the
        cleanup happened and the exit code says so."""
        result = self._invoke(tree, {
            tuple(show(ID)): [
                Result(0, loaded(tasks=2), ''),
                Result(0, loaded(tasks=0, active='inactive'), ''),
            ],
            tuple(kill(ID)): [Result(0, '', '')],
        }, ID, '--kill')
        assert result.exit_code == 0, result.output
        assert result.output.strip() == 'stopped', result.output

    def test_a_kill_of_a_session_that_holds_nothing_exits_zero(self, tree):
        """NOTHING TO KILL, NOTHING TO FAIL. A scope that holds no processes
        is already stopped, so the verb says so — and no signal is sent,
        because a signal to nothing could only fail, and a failed signal is
        a failed operation."""
        ctx = tree.context()
        runner = Answers({
            tuple(show(ID)): [Result(0, loaded(tasks=0, active='inactive'), '')],
            tuple(kill(ID)): [Result(0, '', '')],
        })
        deps = Deps(accounts=ctx.accounts, runner_factory=lambda dry_run: runner)
        result = CliRunner().invoke(cli, ['session', ID, '--kill'], obj=deps)
        assert result.exit_code == 0, result.output
        assert result.output.strip() == 'stopped', result.output
        assert [argv for argv in runner.executed if argv == kill(ID)] == [], runner.executed

    def test_a_kill_that_did_not_kill_exits_three(self, tree):
        """A kill that left the tree there is not a cleanup, and the report
        says so."""
        result = self._invoke(tree, {
            tuple(show(ID)): [Result(0, loaded(), '')],
            tuple(kill(ID)): [Result(0, '', '')],
        }, ID, '--kill', sticky=True)
        assert result.exit_code == 3, result.output
        assert result.output.strip() == 'running', result.output

    def test_a_kill_that_failed_exits_three(self, tree):
        """A kill that FAILED is a failed operation: it is never turned into
        a successful cleanup, not even when the scope is still there."""
        result = self._invoke(tree, {
            tuple(show(ID)): [Result(0, loaded(), '')],
            tuple(kill(ID)): [Result(1, '', 'Failed to kill unit: Operation not permitted')],
        }, ID, '--kill', sticky=True)
        assert result.exit_code == 3, result.output
        assert result.output.strip() == 'unknown', result.output

    def test_a_kill_whose_state_after_it_ran_out_of_time_exits_three(self, tree):
        """THE STATE AFTER THE KILL RAN OUT OF TIME. It was NOT answered,
        so the kill is not a confirmed cleanup: the word is `unknown` and
        the exit code says so, even though the kill itself worked.
        """
        result = self._invoke(tree, {
            tuple(show(ID)): [
                Result(0, loaded(tasks=2), ''),
                Result(124, '', 'timed out after 5.0s'),
            ],
            tuple(kill(ID)): [Result(0, '', '')],
        }, ID, '--kill', sticky=True)
        assert result.exit_code == 3, result.output
        assert result.output.strip() == 'unknown', result.output

    def test_a_kill_that_cannot_be_confirmed_exits_three(self, tree):
        """A cleanup that could not be confirmed is not a cleanup: the word
        is `unknown` and the exit code says so."""
        result = self._invoke(tree, {
            tuple(show(ID)): [Result(1, '', '')],
            tuple(kill(ID)): [Result(0, '', '')],
        }, ID, '--kill')
        assert result.exit_code == 3, result.output
        assert result.output.strip() == 'unknown', result.output

    def test_the_two_stops_are_two_verbs(self, tree):
        """`--stop` waits for the tree to end and `--kill` does not wait, so
        the client names ONE of them — a verb that did both would promise
        two different things at once."""
        result = self._invoke(tree, {}, ID, '--stop', '--kill')
        assert result.exit_code == 2, result.output
        assert 'two different stops' in result.output, result.output

    def test_a_name_that_is_not_a_session_id_is_a_refusal(self, tree):
        """The name is checked BEFORE the manager is asked: nothing is asked
        of systemd about a name that could never be a scope."""
        result = self._invoke(tree, {}, '4242')
        assert result.exit_code == 2, result.output
        assert 'is not a session id' in result.output, result.output

    def test_a_name_that_is_not_a_session_id_never_reaches_the_manager(self, tree):
        ctx = tree.context()
        runner = Answers()
        deps = Deps(accounts=ctx.accounts, runner_factory=lambda dry_run: runner)
        result = CliRunner().invoke(cli, ['session', 'not-a-session'], obj=deps)
        assert result.exit_code == 2, result.output
        assert runner.executed == [], runner.executed
