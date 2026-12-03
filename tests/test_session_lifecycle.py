"""The lifecycle of a launched session: is it still running, and may it stop.

The scope is the authority on the session's process tree, so the two questions
asked about a session are asked of the scope. Three things make the answer
honest, and each of them is a rule rather than a feature:

* `unknown` is never `stopped` — a manager that could not be asked has not
  confirmed anything;
* the STOP's own exit code is not the answer — the state is asked again
  afterwards, because what matters is whether the tree is gone;
* the handle is the pid of the launch, and a pid that names no process names no
  session.
"""

import os

import pytest
from click.testing import CliRunner

from agent_isolation import systemd
from agent_isolation.bootstrap import BuiltConfig, Deps
from agent_isolation.cli import cli
from agent_isolation.errors import AgentAccountError
from agent_isolation.runner import Result

UNIT = 'agent-session-4242.scope'


def show(pid: int) -> list[str]:
    """The argv that asks the agent's manager about one session's scope."""
    return [
        'sudo', '--non-interactive', '--user=agent', '--', '/usr/bin/env', '-i',
        'XDG_RUNTIME_DIR=/run/user/2001',
        '/usr/bin/systemctl', '--user', 'show', f'agent-session-{pid}.scope',
        '--property=LoadState', '--property=ActiveState', '--property=ControlGroup',
    ]


def stop(pid: int) -> list[str]:
    """The argv that stops one session's scope."""
    return [
        'sudo', '--non-interactive', '--user=agent', '--', '/usr/bin/env', '-i',
        'XDG_RUNTIME_DIR=/run/user/2001',
        '/usr/bin/systemctl', '--user', 'stop', f'agent-session-{pid}.scope',
    ]


def a_manager_that_answers(state, rc=0):
    """The manager's answer about a scope, in the shape `systemctl` prints it."""
    return Result(rc, state, '')


LOADED = 'LoadState=loaded\nActiveState=active\nControlGroup=/user.slice/agent-session-4242.scope\n'
GONE = 'LoadState=not-found\nActiveState=inactive\nControlGroup=\n'
FAILED = 'LoadState=loaded\nActiveState=failed\nControlGroup=\n'


class TestTheState:
    """What the manager's answer means."""

    @pytest.mark.parametrize(
        'answer,expected',
        (
            (LOADED, systemd.STATE_RUNNING),
            (GONE, systemd.STATE_STOPPED),
            (FAILED, systemd.STATE_STOPPED),
            # A unit that is on its way out still holds a tree.
            ('LoadState=loaded\nActiveState=deactivating\n', systemd.STATE_RUNNING),
            ('LoadState=loaded\nActiveState=activating\n', systemd.STATE_RUNNING),
        ),
    )
    def test_the_answer_is_read_as_it_is_printed(self, answer, expected):
        assert systemd.parse_state(0, answer) == expected

    def test_a_manager_that_could_not_be_asked_is_unknown(self):
        """"Could not be told" is not "stopped": a failed query has confirmed
        nothing, and a caller that read it as a stop would report a cleanup
        that never happened."""
        assert systemd.parse_state(1, '') == systemd.STATE_UNKNOWN

    def test_an_answer_that_cannot_be_read_is_unknown(self):
        """A manager that answers something else has not answered."""
        assert systemd.parse_state(0, 'Failed to connect to bus\n') == systemd.STATE_UNKNOWN

    def test_a_scope_that_is_not_there_yet_is_not_a_session_that_is_gone(self):
        """The scope is created DURING the launch, so there is a moment when
        the launch runs and its scope does not exist yet. "Not yet" is not
        "gone": the answer is unknown while the handle is alive."""
        assert systemd.parse_state(0, GONE, alive=True) == systemd.STATE_UNKNOWN
        assert systemd.parse_state(0, GONE, alive=False) == systemd.STATE_STOPPED


class TestTheSessionLifecycle:
    """The two questions, asked of the AGENT's own manager."""

    def _scopes(self, tree, responses=()):
        ctx = tree.context()
        ctx.runner.responses = responses
        return systemd.Scopes(ctx.cfg, ctx.accounts, ctx.runner), ctx

    def test_the_scope_is_named_after_the_launch(self, tree):
        """The scope carries the launch's pid, so two launches never collide,
        and the name an operator is given is the full scope name."""
        scopes, _ = self._scopes(tree)
        assert scopes.unit(4242) == 'agent-session-4242'
        assert systemd.scope_name(scopes.unit(4242)) == UNIT

    def test_a_pid_that_names_no_process_names_no_session(self, tree):
        """0 is not a process id, and a scope named after it would be a scope
        nobody could ever hold."""
        scopes, _ = self._scopes(tree)
        with pytest.raises(AgentAccountError) as caught:
            scopes.unit(0)
        assert 'process id' in str(caught.value), str(caught.value)

    def test_the_state_is_asked_of_the_agents_own_manager(self, tree):
        """A manager answers ONE user, so the question has to be asked inside
        the transition into that user — with a clean environment, because the
        caller's environment is not the agent's."""
        scopes, ctx = self._scopes(tree, ((tuple(show(4242)), a_manager_that_answers(LOADED)),))
        assert scopes.state(4242) == systemd.STATE_RUNNING
        assert ctx.runner.executed == [show(4242)], ctx.runner.executed

    def test_a_host_without_the_agent_account_is_refused(self, tree):
        """There is no manager to ask, so there is no answer — and a refusal
        rather than a silent "stopped"."""
        ctx = tree.context(agent_exists=False)
        scopes = systemd.Scopes(ctx.cfg, ctx.accounts, ctx.runner)
        with pytest.raises(AgentAccountError) as caught:
            scopes.state(4242)
        assert 'apply' in str(caught.value), str(caught.value)

    def test_a_session_that_has_not_reached_its_scope_yet_is_unknown(self, tree):
        """The launch is running and its scope is not there yet: the answer is
        unknown, so a client that reads it as "stopped" does not report a
        cleanup that never happened."""
        pid = os.getpid()
        scopes, _ = self._scopes(tree, ((tuple(show(pid)), a_manager_that_answers(GONE)),))
        assert scopes.state(pid) == systemd.STATE_UNKNOWN

    def test_a_stop_is_followed_by_the_state_that_matters(self, tree):
        """The stop's OWN exit code is not the answer: what matters is whether
        the tree is gone afterwards, so the state is asked again."""
        scopes, ctx = self._scopes(tree, (
            (tuple(stop(4242)), Result(0, '', '')),
            (tuple(show(4242)), a_manager_that_answers(GONE)),
        ))
        assert scopes.stop(4242) == systemd.STATE_STOPPED
        assert ctx.runner.executed == [stop(4242), show(4242)], ctx.runner.executed

    def test_a_stop_that_did_not_stop_reports_the_tree_still_there(self, tree):
        """A stop that failed leaves the scope running, and the report says so
        rather than claiming a cleanup."""
        scopes, _ = self._scopes(tree, (
            (tuple(stop(4242)), Result(1, '', 'Failed to stop')),
            (tuple(show(4242)), a_manager_that_answers(LOADED)),
        ))
        assert scopes.stop(4242) == systemd.STATE_RUNNING


class TestTheSessionVerb:
    """The command a consumer runs: one word, and an exit code that means it."""

    def _invoke(self, tree, monkeypatch, responses, *argv):
        ctx = tree.context()
        ctx.runner.responses = responses
        monkeypatch.setattr(
            'agent_isolation.bootstrap.build_config',
            lambda *a, **k: BuiltConfig(ctx.cfg, ctx.runner),
        )
        return CliRunner().invoke(cli, ['session', *argv], obj=Deps(accounts=ctx.accounts))

    def test_a_running_session_is_reported_and_exits_zero(self, tree, monkeypatch):
        result = self._invoke(tree, monkeypatch, ((tuple(show(4242)), a_manager_that_answers(LOADED)),), '4242')
        assert result.exit_code == 0, result.output
        assert result.output.strip() == 'running', result.output

    def test_a_session_that_is_gone_is_reported(self, tree, monkeypatch):
        result = self._invoke(tree, monkeypatch, ((tuple(show(4242)), a_manager_that_answers(GONE)),), '4242')
        assert result.exit_code == 0, result.output
        assert result.output.strip() == 'stopped', result.output

    def test_a_manager_that_could_not_be_asked_exits_three(self, tree, monkeypatch):
        """The exit code for an unestablished fact, and never a success."""
        result = self._invoke(tree, monkeypatch, ((tuple(show(4242)), a_manager_that_answers('', rc=1)),), '4242')
        assert result.exit_code == 3, result.output
        assert result.output.strip() == 'unknown', result.output

    def test_a_session_that_has_not_reached_its_scope_yet_exits_three(self, tree, monkeypatch):
        """The scope is created DURING the launch, so until it exists the
        answer is unknown — never "stopped", which would report a cleanup that
        never happened."""
        pid = os.getpid()
        result = self._invoke(tree, monkeypatch, ((tuple(show(pid)), a_manager_that_answers(GONE)),), str(pid))
        assert result.exit_code == 3, result.output
        assert result.output.strip() == 'unknown', result.output

    def test_a_stop_that_did_not_stop_exits_three(self, tree, monkeypatch):
        """Cleanup is confirmed only when the tree is gone afterwards."""
        result = self._invoke(tree, monkeypatch, (
            (tuple(stop(4242)), Result(0, '', '')),
            (tuple(show(4242)), a_manager_that_answers(LOADED)),
        ), '4242', '--stop')
        assert result.exit_code == 3, result.output
        assert result.output.strip() == 'running', result.output

    def test_a_confirmed_stop_exits_zero(self, tree, monkeypatch):
        result = self._invoke(tree, monkeypatch, (
            (tuple(stop(4242)), Result(0, '', '')),
            (tuple(show(4242)), a_manager_that_answers(GONE)),
        ), '4242', '--stop')
        assert result.exit_code == 0, result.output
        assert result.output.strip() == 'stopped', result.output

    def test_a_pid_that_names_no_process_is_a_refusal(self, tree, monkeypatch):
        result = self._invoke(tree, monkeypatch, (), '0')
        assert result.exit_code == 2, result.output
        assert 'process id' in result.output, result.output

    def test_a_pid_that_is_not_a_number_is_a_usage_error(self, tree, monkeypatch):
        result = self._invoke(tree, monkeypatch, (), 'not-a-pid')
        assert result.exit_code == 2, result.output
