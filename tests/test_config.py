"""The configuration the tool refuses to be run with."""

import pathlib

import pytest

from agent_isolation.config import Config
from support.builders import AGENT, DEV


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

    def test_the_sdk_path_cannot_leave_the_developer_home(self):
        with pytest.raises(ValueError):
            Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'), sdk_dir_rel='../etc')

    def test_the_sudoers_rule_names_the_developer_and_the_agent(self):
        cfg = Config(dev_name=DEV, dev_home=pathlib.Path('/home/x'))
        assert f'{DEV} ALL=({AGENT}) NOPASSWD: /usr/bin/env' == cfg.sudoers_rule
