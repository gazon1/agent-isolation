#!/usr/bin/env python3
"""The take-back of the HOME and the private group, on a REAL Linux host.

The review asks for the one thing a unit test cannot give: proof that the
account, the HOME and the private group are really taken back on a Linux
host, and that nothing that is not this tool's goes with them.

So this suite runs the REAL apply and the REAL rollback inside a container,
with the real playbook and the real binaries of the host: the account is
made and removed by userdel, the groups by groupdel, the HOME by rmdir.
Nothing about the tool is faked. The only thing the driver decides is the
SCENARIO: what the host looks like before the apply, which of the host's
own binaries is busy during it, and what the host does between the apply
and the rollback.

The facts the cases assert on are the HOST's answers about itself (getent
passwd, getent group, the entries on disk), read from inside the container:
the tool's own opinion of the host is what is under test, so it is not the
witness.

WHERE EACH CHECK LIVES. The review asks for the invariants to be pinned
down at the level that can carry them:

* I1, I2, I8, I9, I11 — the unit suite (tests/test_rollback_resources.py,
  tests/test_rollback.py): the plan is a value, and the plan is what
  decides what is ours;
* I3, I4, I5, I6, I7, I10 — HERE, on a real host: the home, the private
  group and the identities are what the kernel and the account database
  answer, and a fake cannot answer them;
* the case where the gid is changed AFTER the plan was built is a unit
  case: the container cannot pause between the plan and the removal, and
  the plan is the thing that is under test there.

Running it:

    AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_takeback.py -v

It takes minutes: every scenario runs a real apply and two real rollbacks,
because a rollback that did not finish has to be safe to run again.
"""

import json
import os
import pathlib
import shutil
import subprocess

import pytest

TESTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent

OPT_IN = "AGENT_ISOLATION_CONTAINER_TEST"
DEFAULT_IMAGE = "agent-account-vm:latest"
RESULT_PREFIX = "RESULT:"
DRIVER = "/src/tests/support/container_takeback_driver.py"

#: The suite runs inside a container, so it is marked as such and opted into.
pytestmark = pytest.mark.container


def _skip_reason() -> str:
    """Why this suite should skip, or "" when it was asked for and can run.

    Only a missing prerequisite is a SKIP: the suite was not asked for, or
    docker is not installed at all. A docker that IS installed but whose
    daemon does not answer is a FAILURE — the suite was asked for and the
    host did not do it.
    """
    if os.environ.get(OPT_IN) not in ("1", "true", "yes"):
        return f"set {OPT_IN}=1 to run the container take-back suite (needs docker, ~3 minutes)"
    if shutil.which("docker") is None:
        return "docker is not installed"
    return ""


def _require_a_reachable_daemon() -> None:
    """The daemon has to answer, and the suite fails when it does not."""
    probe = subprocess.run(
        ["docker", "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if probe.returncode != 0:
        pytest.fail(f"the docker daemon is not reachable: {probe.stderr.strip()[:200]}")


def _the_results() -> dict[str, dict]:
    """Run the driver in a container and read what every scenario found."""
    reason = _skip_reason()
    if reason:
        pytest.skip(reason)
    _require_a_reachable_daemon()
    image = os.environ.get("AGENT_ISOLATION_CONTAINER_IMAGE", DEFAULT_IMAGE)
    argv = [
        "docker",
        "run",
        "--rm",
        "--user",
        "root",
        "-v",
        f"{REPO_ROOT}:/src:ro",
        "-e",
        "PYTHONPATH=/src/src",
        image,
        "python3",
        DRIVER,
    ]
    finished = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=3600)
    # The driver that died is not a driver that reported nothing: the
    # scenarios that ran before it died ARE results, and the ones that
    # did not run are a FAILURE of the suite, not a quiet absence.
    if finished.returncode != 0:
        pytest.fail(
            f"the driver in the container failed with {finished.returncode}:\n"
            f"{finished.stdout[-2000:]}\n{finished.stderr[-2000:]}"
        )
    results: dict[str, dict] = {}
    for line in finished.stdout.splitlines():
        if line.startswith(RESULT_PREFIX):
            result = json.loads(line[len(RESULT_PREFIX) :])
            results[result["scenario"]] = result
    if not results:
        pytest.fail(
            "the driver reported no scenario at all:\n"
            f"{finished.stdout[-2000:]}\n{finished.stderr[-2000:]}"
        )
    return results


@pytest.fixture(scope="module")
def results() -> dict[str, dict]:
    """Every scenario, run once, on one container."""
    return _the_results()


def _scenario(results: dict[str, dict], name: str) -> dict:
    """The result of one scenario, and a FAILURE when it did not run."""
    if name not in results:
        pytest.fail(f"the driver did not run the scenario: {name}")
    return results[name]


def _the_second_rollback_changed_nothing(result: dict) -> None:
    """A rollback that did not finish may be run again, and it must not take
    anything the first one kept.

    This is the repeated rollback: it must not delete a resource somebody
    else made, it must not call an absent resource an error, and it must
    not lose what the first one could not finish — so the journal of an
    unfinished rollback is still there after the second one.
    """
    assert result["facts_again"] == result["facts"], (
        "the second rollback changed the host: "
        f"{result['facts']} -> {result['facts_again']}"
    )
    again = result["again"]
    if result["rollback"]["complete"]:
        assert again["complete"] is True, again
    else:
        assert again["complete"] is False, again
        assert result["facts"]["journal_exists"] is True, "the journal of an unfinished rollback was destroyed"


def _the_second_rollback_finished_what_the_first_could_not(result: dict) -> None:
    """The repeated rollback of a rollback that stopped at a dependency.

    The first run kept the private group: at the moment it looked, the
    account that stays still used it as its primary group. The run returned
    the account's primary group to the one it had before the apply, so by
    the time the second run looks, the group is not used any more — and the
    second run takes it back and destroys the journal. The journal of an
    unfinished rollback is what made the second run possible.
    """
    facts = result["facts"]
    assert facts["private_group_exists"] is True, "the first run took the group the account still used"
    assert facts["journal_exists"] is True, "the journal of an unfinished rollback was destroyed"
    again = result["again"]
    assert again["complete"] is True, again
    facts_again = result["facts_again"]
    assert facts_again["private_group_exists"] is False, facts_again
    assert facts_again["journal_exists"] is False, facts_again


class TestTheToolTakesBackWhatItCreated:
    """SCENARIO A: the tool made the account and the HOME, and it takes them back."""

    def test_the_account_the_home_and_the_groups_are_gone(self, results):
        result = _scenario(results, "the account and the home were created")
        assert result["apply"]["failed"] is True, "the apply was supposed to fail"
        assert result["rollback"]["complete"] is True, result["rollback"]
        facts = result["facts"]
        assert facts["account_exists"] is False, facts
        assert facts["home_exists"] is False, facts
        assert facts["private_group_exists"] is False, facts
        assert facts["collaboration_group_exists"] is False, facts
        assert facts["sudoers_exists"] is False, facts
        assert facts["journal_exists"] is False, "the journal was kept although nothing was left"

    def test_the_second_rollback_takes_nothing_else(self, results):
        _the_second_rollback_changed_nothing(_scenario(results, "the account and the home were created"))


class TestTheHomeIsAResourceOfItsOwn:
    """SCENARIO B: the account was there, the tool made the HOME."""

    def test_the_account_stays_and_the_home_goes(self, results):
        result = _scenario(results, "the account was there and the home was not")
        assert result["rollback"]["complete"] is True, result["rollback"]
        facts = result["facts"]
        assert facts["account_exists"] is True, "the account the tool adopted was removed"
        assert facts["home_exists"] is False, "the home the tool made stayed"
        # The group the account owns is not the tool's to remove: it was
        # there before the apply, and the account that stays still uses it.
        assert facts["private_group_exists"] is True, "the group of the adopted account was removed"
        assert facts["collaboration_group_exists"] is False, facts
        assert facts["sudoers_exists"] is False, facts
        assert facts["journal_exists"] is False, "the journal was kept although nothing was left"

    def test_the_second_rollback_takes_nothing_else(self, results):
        _the_second_rollback_changed_nothing(_scenario(results, "the account was there and the home was not"))


class TestTheHomeOfAnAdoptedAccountKeepsItsData:
    """SCENARIO C: the HOME was there before, and it holds data."""

    def test_the_account_the_home_and_the_data_stay(self, results):
        result = _scenario(results, "the adopted account had a home with data")
        assert result["rollback"]["complete"] is True, result["rollback"]
        facts = result["facts"]
        assert facts["account_exists"] is True, facts
        assert facts["home_exists"] is True, "the home of an adopted account was removed"
        assert "notes.txt" in facts["home_entries"], facts
        assert facts["sudoers_exists"] is False, facts
        assert facts["journal_exists"] is False, "the journal was kept although nothing was left"

    def test_the_second_rollback_takes_nothing_else(self, results):
        _the_second_rollback_changed_nothing(_scenario(results, "the adopted account had a home with data"))


class TestThePrivateGroupStaysWhileTheAccountUsesIt:
    """SCENARIO D: the account stays, and it still uses the private group."""

    def test_the_group_stays_and_the_rollback_is_not_finished(self, results):
        result = _scenario(results, "the account stays and the private group is needed")
        assert result["rollback"]["complete"] is False, result["rollback"]
        facts = result["facts"]
        assert facts["account_exists"] is True, facts
        assert facts["private_group_exists"] is True, "the group the account still uses was removed"
        assert facts["journal_exists"] is True, "the journal of an unfinished rollback was destroyed"
        assert "still uses it as its primary group" in result["rollback"]["stderr"], result["rollback"]

    def test_the_second_rollback_finishes_what_the_first_could_not(self, results):
        _the_second_rollback_finished_what_the_first_could_not(
            _scenario(results, "the account stays and the private group is needed")
        )


class TestTheChangedSudoersRuleIsKept:
    """A sudoers rule this tool cannot confirm is not removed."""

    def test_the_rule_stays_and_the_journal_stays(self, results):
        result = _scenario(results, "the sudoers rule was changed")
        assert result["rollback"]["complete"] is False, result["rollback"]
        facts = result["facts"]
        assert facts["sudoers_exists"] is True, "a sudoers rule that was changed was removed"
        assert facts["journal_exists"] is True, "the journal of an unfinished rollback was destroyed"
        assert facts["account_exists"] is False, "the account this tool made stayed"
        assert "not what this script wrote" in result["rollback"]["stderr"], result["rollback"]

    def test_the_second_rollback_takes_nothing_else(self, results):
        _the_second_rollback_changed_nothing(_scenario(results, "the sudoers rule was changed"))


class TestTheReplacedPrivateGroupIsKept:
    """A private group that carries another gid is not this tool's group."""

    def test_the_group_stays_and_the_journal_stays(self, results):
        result = _scenario(results, "the private group was replaced")
        assert result["rollback"]["complete"] is False, result["rollback"]
        facts = result["facts"]
        assert facts["private_group_exists"] is True, "a group that carries another gid was removed"
        assert facts["private_group_gid"] == 64999, facts
        assert facts["journal_exists"] is True, "the journal of an unfinished rollback was destroyed"

    def test_the_second_rollback_takes_nothing_else(self, results):
        _the_second_rollback_changed_nothing(_scenario(results, "the private group was replaced"))


class TestTheAbsentResourceIsNotAFailure:
    """A resource that is not on the host is nothing to take back."""

    def test_the_rollback_is_finished(self, results):
        result = _scenario(results, "the home was removed by hand")
        assert result["rollback"]["complete"] is True, result["rollback"]
        facts = result["facts"]
        assert facts["home_exists"] is False, facts
        assert facts["account_exists"] is True, "the account the tool adopted was removed"
        assert facts["journal_exists"] is False, "the journal was kept although nothing was left"

    def test_the_second_rollback_takes_nothing_else(self, results):
        _the_second_rollback_changed_nothing(_scenario(results, "the home was removed by hand"))


class TestTheHomeThatHoldsDataIsKept:
    """A HOME this tool made that holds data is not this tool's to delete."""

    def test_the_home_stays_and_the_journal_stays(self, results):
        result = _scenario(results, "the home holds data")
        assert result["rollback"]["complete"] is False, result["rollback"]
        facts = result["facts"]
        assert facts["home_exists"] is True, "a home that holds data was removed"
        assert facts["home_entries"] == ["a-file.txt"], facts
        assert facts["journal_exists"] is True, "the journal of an unfinished rollback was destroyed"

    def test_the_second_rollback_takes_nothing_else(self, results):
        _the_second_rollback_changed_nothing(_scenario(results, "the home holds data"))


class TestTheHomeThatCannotBeRemovedStays:
    """A removal that failed is not a removal."""

    def test_the_home_stays_and_the_journal_stays(self, results):
        result = _scenario(results, "the home cannot be removed")
        # The host refused the rmdir, so the playbook failed: the run ended
        # in a refusal, and a refusal is not a removal.
        assert result["rollback"]["failed"] is True, result["rollback"]
        assert result["rollback"]["complete"] is False, result["rollback"]
        facts = result["facts"]
        assert facts["home_exists"] is True, "a home the host refused to remove was removed"
        assert facts["journal_exists"] is True, "the journal of an unfinished rollback was destroyed"
        # The sudoers rule was taken back before the failure, and the
        # collaboration group was not: the journal says what is left.
        assert facts["sudoers_exists"] is False, facts
        assert facts["collaboration_group_exists"] is True, facts

    def test_the_second_rollback_takes_nothing_else(self, results):
        _the_second_rollback_changed_nothing(_scenario(results, "the home cannot be removed"))


class TestTheCriterionOfCompletionIsNotTheAccount:
    """The account may be gone while this script's own writes are not."""

    def test_the_sudoers_and_the_groups_are_taken_back(self, results):
        result = _scenario(results, "the account was removed by hand")
        assert result["rollback"]["complete"] is True, result["rollback"]
        facts = result["facts"]
        assert facts["account_exists"] is False, facts
        assert facts["sudoers_exists"] is False, "the sudoers rule this tool wrote stayed"
        assert facts["collaboration_group_exists"] is False, "the group this tool made stayed"
        assert facts["private_group_exists"] is False, "the group this tool made stayed"
        assert facts["home_exists"] is False, facts
        assert facts["journal_exists"] is False, "the journal was kept although nothing was left"

    def test_the_second_rollback_takes_nothing_else(self, results):
        _the_second_rollback_changed_nothing(_scenario(results, "the account was removed by hand"))


class TestTheHomeOfAnAccountThisToolCreatedKeepsItsData:
    """SCENARIO E: the tool made the account AND the home, and the home holds data."""

    def test_the_account_goes_and_the_home_stays(self, results):
        result = _scenario(results, "the account was created and the home holds data")
        assert result["apply"]["failed"] is True, "the apply was supposed to fail"
        # The home holds data this tool never wrote, so it is kept — and a
        # kept home is unfinished work: the journal stays.
        assert result["rollback"]["complete"] is False, result["rollback"]
        facts = result["facts"]
        assert facts["account_exists"] is False, "the account this tool made stayed"
        assert facts["home_exists"] is True, "a home that holds data was removed"
        assert facts["home_entries"] == ["a-file.txt"], facts
        assert facts["journal_exists"] is True, "the journal of an unfinished rollback was destroyed"
        assert "not this tool's to delete" in result["rollback"]["stderr"], result["rollback"]

    def test_the_second_rollback_takes_nothing_else(self, results):
        _the_second_rollback_changed_nothing(_scenario(results, "the account was created and the home holds data"))


class TestTheAdoptedPrivateGroupSurvivesTheAccount:
    """SCENARIO F: `userdel` must not take a group this tool did not create."""

    def test_the_group_survives_the_account(self, results):
        result = _scenario(results, "the private group was there before the apply")
        assert result["apply"]["failed"] is True, "the apply was supposed to fail"
        assert result["rollback"]["complete"] is True, result["rollback"]
        facts = result["facts"]
        assert facts["account_exists"] is False, "the account this tool made stayed"
        assert facts["private_group_exists"] is True, "a group this tool did not create was removed"
        assert facts["private_group_gid"] == 64999, facts
        assert facts["journal_exists"] is False, "the journal was kept although nothing was left"

    def test_the_second_rollback_takes_nothing_else(self, results):
        _the_second_rollback_changed_nothing(_scenario(results, "the private group was there before the apply"))


class TestTheAdoptedPrivateGroupSurvivesOnAHostThatKeepsItsGroups:
    """SCENARIO F2: the same on a host whose `userdel` keeps the group itself."""

    def test_the_group_survives_the_account(self, results):
        result = _scenario(results, "the private group was there before the apply on a host that keeps groups")
        assert result["rollback"]["complete"] is True, result["rollback"]
        facts = result["facts"]
        assert facts["account_exists"] is False, "the account this tool made stayed"
        assert facts["private_group_exists"] is True, "a group this tool did not create was removed"
        assert facts["journal_exists"] is False, "the journal was kept although nothing was left"

    def test_the_second_rollback_takes_nothing_else(self, results):
        _the_second_rollback_changed_nothing(
            _scenario(results, "the private group was there before the apply on a host that keeps groups")
        )
