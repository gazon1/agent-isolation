"""The documented policy and the enforced one are the same list."""

import pathlib

import pytest

from agent_isolation.accounts import PRIVILEGED_GROUPS

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
README = (REPO_ROOT / 'README.md').read_text(encoding='utf-8')


def _section(heading: str, until: str) -> str:
    """The part of the README under `heading`, up to the next heading."""
    section = README[README.index(heading):]
    return section[:section.index(until)]


class TestPolicyDocumentation:
    """The documented policy and the enforced one are the same list.

    A README naming fewer groups than `PRIVILEGED_GROUPS` reads as a complete policy
    while the code refuses more; naming more reads as a refusal that never happens.
    """

    @pytest.mark.parametrize('group', PRIVILEGED_GROUPS)
    def test_every_enforced_privileged_group_is_documented(self, group):
        section = _section('### Privileged groups', '\n## ')
        assert f'`{group}`' in section, f'{group} is enforced but not documented'

    @pytest.mark.parametrize(
        'phrase',
        ('nested repository', 'submodule', 'linked worktree nested'),
    )
    def test_the_nested_git_refusal_is_documented(self, phrase):
        section = _section('### What a worktree root may contain', '\n### ')
        assert phrase in section, section

    @pytest.mark.parametrize(
        'phrase',
        ('symlink', 'owned by the agent', 'group/world writable', '<common>/worktrees'),
    )
    def test_the_linked_worktree_invariants_are_documented(self, phrase):
        section = _section('### What a worktree root may contain', '\n### ')
        assert phrase in section, section

    def test_the_check_half_of_the_invariant_is_documented(self):
        section = _section('### What a worktree root may contain', '\n### ')
        assert 'check' in section, 'the check half of the invariant is documented'

    @pytest.mark.parametrize(
        'phrase',
        ('/opt/agent-toolchains', 'root:root', '0755', 'rX',
         '--toolchain-root', '--optional-toolchain'),
    )
    def test_the_shared_toolchain_root_is_documented(self, phrase):
        """An intentionally shared resource is documented with its ownership and
        its permissions — a reader has to be able to tell what is shared and
        what the agent may do with it."""
        section = _section('### The shared toolchain root', '\n### ')
        assert phrase in section, section

    @pytest.mark.parametrize(
        'phrase',
        ('not a traverse bit, not a read bit', 'entry for the agent'),
    )
    def test_the_closed_home_is_documented(self, phrase):
        """The home is closed, and the README must say so: the grant that was
        taken away is the whole point of the shared root."""
        section = _section('### The shared toolchain root', '\n### ')
        assert phrase in section, section

    def test_the_seam_is_documented_as_both_identities(self):
        """A README that describes the group as optional for the developer would
        contradict a `check` that fails on it."""
        row = next(
            line for line in README.splitlines()
            if line.startswith('| group `agent-dev`')
        )
        assert 'developer' in row, row
        assert 'both' in row.lower(), row.lower()
        assert 'fails' in row, row

    def test_the_password_policy_is_documented(self):
        """`NP` is the case the old code missed, so the README must name it."""
        assert 'adopted' in README, README
        assert 'NP' in README, README
        assert 'nullok' in README, README
        assert 'locked' in README, README
        # And the claim it replaces must be gone: "no password" is not "no login".
        assert 'no password (no login)' not in README, README
