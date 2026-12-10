"""What the operator reads when the tool refuses.

A refusal is not always the whole story: an interrupt that landed while a
cleanup was running is raised as the refusal's CAUSE, and the operator has to
see it -- the refusal says what could not be done, and the cause says that the
operator's own Ctrl-C is why.
"""

import json

import click
from click.testing import CliRunner

from agent_isolation import invocations
from agent_isolation.cli import AgentGroup, cli, with_the_cause
from agent_isolation.errors import AgentAccountError


def test_a_refusal_without_a_cause_is_the_message_alone():
    """Nothing is added to a refusal that has no cause."""
    error = AgentAccountError('the shared pool is busy')
    assert with_the_cause(str(error), error) == 'the shared pool is busy'


def test_a_refusal_with_a_cause_names_it():
    """THE CAUSE IS NAMED, WITH ITS TYPE.

    The type is part of the answer: an interrupt is not the same thing as a
    refusal, and the operator has to be able to tell them apart by the line
    they read.
    """
    error = AgentAccountError('the shared pool could not be locked')
    error.__cause__ = InterruptedError('the operator interrupted the run')
    message = with_the_cause(str(error), error)
    assert 'the shared pool could not be locked' in message, message
    assert 'InterruptedError' in message, message
    assert 'the operator interrupted the run' in message, message


def _a_group_that_refuses():
    """A command whose refusal is caused by an interrupt."""

    @click.group(cls=AgentGroup)
    def group():
        pass

    @group.command()
    def boom():
        try:
            raise InterruptedError('the operator interrupted the run')
        except InterruptedError as interrupt:
            raise AgentAccountError('the shared pool could not be locked') from interrupt

    return group


def test_the_cli_shows_the_cause_of_a_refusal():
    """THE OPERATOR SEES THE CAUSE, AND NOT ONLY IN A TRACEBACK.

    The refusal is converted into a `ClickException`, so there is no traceback
    on the way out: what the operator reads is the one line the CLI prints.
    So the cause has to be IN that line.
    """
    result = CliRunner().invoke(_a_group_that_refuses(), ['boom'])
    assert result.exit_code == 2, result.output
    assert 'the shared pool could not be locked' in result.output, result.output
    assert 'the operator interrupted the run' in result.output, result.output


def test_the_cli_shows_a_refusal_that_has_no_cause():
    """AND A REFUSAL THAT HAS NO CAUSE IS SHOWN AS IT IS."""

    @click.group(cls=AgentGroup)
    def group():
        pass

    @group.command()
    def boom():
        raise AgentAccountError('the shared pool is busy')

    result = CliRunner().invoke(group, ['boom'])
    assert result.exit_code == 2, result.output
    assert 'the shared pool is busy' in result.output, result.output
    assert 'caused by' not in result.output, result.output

def test_invocation_reports_custom_agent_user(tmp_path):
    """Recovery must carry agent_user so the host can query the right manager."""
    directory = tmp_path / "inv"
    invocations.record_invocation(
        directory,
        invocation_id="other-user",
        session_id="d" * 32,
        agent_user="custom-agent",
    )
    runner = CliRunner()
    result = runner.invoke(cli, ["invocation", "other-user", "--dir", str(directory)])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["session_id"] == "d" * 32
    assert payload["agent_user"] == "custom-agent"
