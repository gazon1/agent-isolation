"""The configuration the tool refuses to be run with."""

import pathlib
import shutil

import pytest

from agent_isolation.config import Config, systemd_size_bytes
from agent_isolation.errors import AgentAccountError
from support.builders import AGENT, DEV, declared_grants


class TestTheMemorySpelling:
    """systemd's suffixes are UPPERCASE, and a lowercase one is not a size.

    MEASURED on this host (Fedora 44, systemd 259): `MemoryMax=192.192T`
    parses, and `MemoryMax=192.192t` is "Failed to parse MemoryMax= value
    '192.192t': Invalid argument". A lowercase suffix used to be accepted
    here and quietly read as the uppercase one it looks like — which
    CONCEALED the invalid input: the policy said yes, and the launch failed
    at systemd's parser instead.
    """

    def test_an_uppercase_suffix_is_the_size_systemd_computes(self):
        assert systemd_size_bytes('512M') == 512 * 1024**2
        assert systemd_size_bytes('1G') == 1024**3

    def test_a_plain_number_is_a_size(self):
        assert systemd_size_bytes('1048576') == 1048576

    def test_a_lowercase_suffix_is_refused_and_not_normalised(self):
        with pytest.raises(AgentAccountError) as caught:
            systemd_size_bytes('512m')
        message = str(caught.value)
        assert 'UPPERCASE' in message, message
        assert '512M' in message, 'the message says how it is spelled'

    def test_an_empty_size_is_refused(self):
        with pytest.raises(AgentAccountError):
            systemd_size_bytes('')


class TestConfig:
    def test_the_agent_cannot_be_the_developer(self):
        with pytest.raises(ValueError) as caught:
            Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'), agent_user=DEV)
        assert 'cannot be the developer' in str(caught.value), str(caught.value)

    def test_the_agent_cannot_be_root(self):
        with pytest.raises(ValueError) as caught:
            Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'), agent_user='root')
        assert 'cannot be root' in str(caught.value), str(caught.value)

    def test_the_developer_cannot_be_root(self):
        with pytest.raises(ValueError) as caught:
            Config(dev_name='root', dev_home=pathlib.Path('/home/x'))
        assert 'name the developer' in str(caught.value), str(caught.value)

    def test_the_sdk_path_cannot_leave_the_shared_root(self):
        """A relative path is resolved against the shared root — and `..` is
        refused, so it cannot name something outside what was authorized."""
        with pytest.raises(ValueError) as caught:
            Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'), sdk_dir_spec='../etc')
        assert 'must not walk out of the shared root' in str(caught.value), str(caught.value)

    def test_a_relative_shared_path_resolves_against_the_shared_root(self, tree):
        """The paths are NOT relative to the developer's home any more: the home
        carries no grant for the agent, so a resource under it would be
        unreachable. A relative path is resolved against the SHARED ROOT."""
        cfg = Config(dev_name=DEV, dev_home=tree.home, shared_root=tree.shared,
                     sdk_dir_spec='Android/Sdk', toolchain_specs=('mise', 'bin'))
        assert cfg.sdk_dir == tree.shared / 'Android/Sdk'
        assert cfg.toolchain_dirs == (tree.shared / 'mise', tree.shared / 'bin')

    def test_a_shared_path_inside_the_developer_home_is_refused(self):
        """The home carries no grant for the agent, so a resource under it would be
        unreachable. Refused at the configuration, not discovered by a failing
        check."""
        with pytest.raises(ValueError) as caught:
            Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'),
                   sdk_dir_spec='/home/x/.local/share/mise')
        assert "inside the developer's home" in str(caught.value), str(caught.value)

    def test_a_shared_path_that_CONTAINS_the_developer_home_is_refused(self):
        """The other direction, and the dangerous one: the resource HOLDS the home.

        The grant on a shared resource is RECURSIVE, so `--toolchain /` handed
        the agent `rX` over the whole filesystem — the developer's home and its
        readable dotfiles included. The removal of the old home grant could not
        take it back: it runs first, and the recursive grant puts the access
        back. So a resource that contains the home is refused in the
        configuration, before the first write.
        """
        with pytest.raises(ValueError) as caught:
            Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'),
                   toolchain_specs=('/',))
        assert "contains the developer's home" in str(caught.value), str(caught.value)

    def test_a_shared_path_that_contains_the_home_through_a_symlink_is_refused(self, tmp_path):
        """The RESOLVED form counts too: a link outside the home that points at
        a directory HOLDING it is the same recursive grant."""
        home = tmp_path / 'home'
        home.mkdir()
        outside = tmp_path / 'outside'
        outside.mkdir()
        (outside / 'link').symlink_to(tmp_path)
        with pytest.raises(ValueError) as caught:
            Config(dev_name=DEV, dev_home=home,
                   shared_root=tmp_path / 'shared',
                   toolchain_specs=(str(outside / 'link'),))
        assert "contains the developer's home" in str(caught.value), str(caught.value)

    def test_a_symlink_inside_the_home_is_refused(self, tmp_path):
        """The bypass a review found: a symlink INSIDE the home pointing outside it.

        The RESOLVED path is outside the home, so the resolved form alone
        accepted it — while the ACL grants are derived from the path AS
        WRITTEN, whose intermediate directories include the home itself. The
        traverse grant on the home is exactly the access issue #9 removes.
        """
        home = tmp_path / 'home'
        home.mkdir()
        outside = tmp_path / 'outside'
        outside.mkdir()
        (home / 'shared-tools').symlink_to(outside)
        with pytest.raises(ValueError) as caught:
            Config(dev_name=DEV, dev_home=home,
                   shared_root=tmp_path / 'shared',
                   toolchain_specs=(str(home / 'shared-tools'),))
        assert "inside the developer's home" in str(caught.value), str(caught.value)

    def test_a_shared_path_that_resolves_into_the_home_is_refused(self, tmp_path):
        """The other direction: the path is written outside the home and points
        INTO it. The resolved form is what the agent would really open."""
        home = tmp_path / 'home'
        (home / 'tools').mkdir(parents=True)
        outside = tmp_path / 'outside'
        outside.mkdir()
        (outside / 'link').symlink_to(home / 'tools')
        with pytest.raises(ValueError) as caught:
            Config(dev_name=DEV, dev_home=home,
                   shared_root=tmp_path / 'shared',
                   toolchain_specs=(str(outside / 'link'),))
        assert "inside the developer's home" in str(caught.value), str(caught.value)

    def test_a_missing_required_toolchain_is_refused_clearly(self, tree):
        """A toolchain the agent needs but cannot reach is a broken host.

        It used to be skipped silently: `apply` reported success and the agent
        could not run its toolchain. Now it is an error that names the path AND
        the place it has to live.
        """
        shutil.rmtree(tree.shared / 'mise')
        ctx = tree.context()
        assert tree.shared / 'mise' in ctx.cfg.missing_required
        with pytest.raises(AgentAccountError) as caught:
            declared_grants(ctx)
        message = str(caught.value)
        assert 'required shared path is missing' in message, message
        assert str(tree.shared / 'mise') in message, message
        assert str(tree.shared) in message, 'the message says where it has to live'

    def test_an_absent_optional_toolchain_is_skipped_not_granted(self, tree):
        """An OPTIONAL resource is declared as optional, so its absence is not an
        error — it is simply not granted."""
        shutil.rmtree(tree.shared / 'bin')
        ctx = tree.context(toolchain_specs=('mise',), optional_toolchain_specs=('bin',))
        assert ctx.cfg.missing_required == (), 'an absent OPTIONAL resource is not a missing one'
        granted = [g.path for g in declared_grants(ctx)]
        assert str(tree.shared / 'bin') not in granted
        assert str(tree.shared / 'mise') in granted

    def test_a_symlinked_shared_root_contributes_both_chains_of_intermediates(self, tmp_path):
        """The kernel resolves the symlink, so the REAL ancestors have to be
        traversable — and the LINK itself is not one of them.

        Granting only the chain as written leaves the real ancestors
        untraversable; granting only the real chain leaves the written ones so.
        A symlink is not granted at all: it holds no ACL of its own
        (`setfacl --physical` on one fails with ELOOP), and the kernel checks
        the TARGET's permissions, not the link's.
        """
        root = tmp_path
        home = root / 'home'
        home.mkdir()
        real = root / 'real' / 'tools'
        real.mkdir(parents=True)
        link = root / 'link'
        link.symlink_to(real)
        cfg = Config(dev_name=DEV, dev_home=home,
                     shared_root=link,
                     toolchain_specs=('mise',))
        parents = cfg.toolchain_parents
        assert root / 'real' in parents, 'the chain the kernel resolves'
        assert root / 'real' / 'tools' in parents, 'the toolchain itself'
        assert root in parents, 'the directory both chains start from'
        assert link not in parents, 'a symlink holds no ACL of its own'
        assert home not in parents, 'the home is never on the way'

    def test_the_authorized_roots_are_resolved_once(self, tmp_path):
        """A root that is a symlink names ONE worktree through TWO paths.

        Git reports the common directory of the REAL path, the ACL belongs to
        the real inode, and a layer that compared the typed path with the real
        one would answer about a worktree that does not exist. The root is
        therefore resolved at the boundary — once — so `apply`, `check` and the
        grant calculation all name the same worktree.
        """
        home = tmp_path / 'home'
        home.mkdir()
        real = tmp_path / 'real'
        real.mkdir()
        link = tmp_path / 'link'
        link.symlink_to(real)
        cfg = Config(dev_name=DEV, dev_home=home, agent_user=AGENT, roots=(link,))
        assert cfg.roots == (real,), cfg.roots

    def test_the_sudoers_rule_names_the_developer_and_the_agent(self):
        cfg = Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'))
        assert f'{DEV} ALL=({AGENT}) NOPASSWD: /usr/bin/env' == cfg.sudoers_rule
