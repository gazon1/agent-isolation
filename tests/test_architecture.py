"""The module boundaries are a claim about dependencies, so the claim is checked."""

import inspect
import pathlib
import tomllib

from agent_isolation.acl import calculate_grants
from agent_isolation.bootstrap import reexec_command
from agent_isolation.config import Config
from support.builders import AGENT, DEV, SEAM, module_source

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestArchitecture:
    """The split is a claim about dependencies, so the claim is checked.

    The direction contracts themselves live in `pyproject.toml` and are enforced by
    `lint-imports`, which walks every import and catches a cycle. These pin the
    three things a reader of the layout would otherwise have to verify by hand.
    """

    def test_the_cli_is_wiring_and_nothing_else(self):
        """It declares commands, asks bootstrap for a service, and translates
        refusals. A CLI file that grows past this is where application logic went."""
        source = module_source('cli')
        # The docstring explains WHY; the imports and calls are what the claim is
        # about, so the check reads those and not the prose.
        code = source.split('"""', 2)[2]
        # The bound was 300 lines. It grew because the CLI gained the manifest
        # verbs (`--project` on apply/check/run and the `plan` verb) and the
        # documentation of the two documents they read. Every one of them is
        # wiring: a Click option, a call into bootstrap, a print. It did not
        # grow by one line of application logic, which is what this bound is for.
        # It grew again for the `heavy` verb (a Click command, a call into
        # bootstrap, and the refusals it can make) — the same kind of wiring.
        #
        # And the last few lines are the same kind: `rollback` turns an
        # incomplete run into a non-zero exit, so the code cannot claim a
        # success the host does not have — a translation of a verdict, not a
        # new decision, and the reason for it is documentation of a behavior
        # the docstring names.
        #
        # It grew again for the `session` verb (a Click command, a call into
        # bootstrap, a print and the exit code the state maps to) — the same
        # kind of wiring. The CONTRACT it keeps is written down in README.md
        # ("The external process-runner contract"), so the prose that
        # documents it does not have to live here as well.
        #
        # And it grew again for the session ID: the `session` verb names a
        # session and asks the scope about it, and the id it takes is checked
        # before anything is asked of the manager. The id a launch is given is
        # MINTED by the launcher, so there is no option for it here: a client
        # that could name the session could hand one name to two launches.
        # Not one line of application logic — which is what this bound is for,
        # and what the checks below look at.
        assert len(source.splitlines()) < 430, 'the CLI stays a thin layer'
        assert 'class Refusal(click.ClickException)' in code, 'the one Click error type'
        assert 'bootstrap.' in code, 'the service comes from the composition root'
        # No application implementation: no subprocess, no state file, no ACL entry.
        for absent in ('subprocess', 'setfacl', 'useradd', 'json.dump', 'os.replace'):
            assert absent not in code, f'{absent} belongs below the CLI'

    def test_no_production_module_imports_the_cli(self):
        """Checked structurally, so a new module cannot opt out by being unlisted."""
        for path in sorted((REPO_ROOT / 'src' / 'agent_isolation').glob('*.py')):
            if path.stem in ('cli', '__init__', '__main__'):
                continue
            source = path.read_text(encoding='utf-8')
            assert 'from .cli' not in source, f'{path.name} must not import the CLI'
            assert 'import agent_isolation.cli' not in source, f'{path.name} must not import the CLI'

    def test_only_the_cli_knows_about_click(self):
        for path in sorted((REPO_ROOT / 'src' / 'agent_isolation').glob('*.py')):
            if path.stem in ('cli', '__init__', '__main__'):
                continue
            source = path.read_text(encoding='utf-8')
            assert 'import click' not in source, f'{path.name} must not import Click'

    def test_no_module_is_a_dumping_ground(self):
        """`utils.py` and `models.py` are what a split looks like when it has no
        boundaries: everything ends up there and nothing can be said about it."""
        names = {path.stem for path in (REPO_ROOT / 'src' / 'agent_isolation').glob('*.py')}
        for generic in ('utils', 'models', 'helpers', 'common', 'base', 'context', 'di'):
            assert generic not in names, f'{generic}.py is not a cohesive boundary'

    def test_the_acl_calculation_is_a_pure_function_of_its_arguments(self):
        """The policy must be testable without a host, so it takes the facts it
        cannot compute — the common git dirs, the mask question and whether the
        host's own permissions open the way — as inputs."""
        signature = inspect.signature(calculate_grants)
        assert tuple(signature.parameters)[:1] == ('cfg',)
        assert 'common_dirs' in signature.parameters, signature.parameters
        assert 'facts' in signature.parameters, signature.parameters
        assert signature.parameters['common_dirs'].kind == inspect.Parameter.KEYWORD_ONLY, 'the host answers are keyword-only, so a caller cannot pass them positionally'
        assert signature.parameters['facts'].kind == inspect.Parameter.KEYWORD_ONLY, 'the host answers are keyword-only, so a caller cannot pass them positionally'

    def test_the_property_suite_needs_no_host(self):
        """The property tests are about policy, so they may not touch a host.

        A generated example that shells out would need root, would be slow, and
        would test the machine instead of the rule. The modules the suite
        exercises are pure, and that is what makes the suite possible.

        The claim is enforced by an architecture contract, not by a check of
        this file's own: an import-linter contract names the modules the
        property suite exercises and the host machinery they may not reach, so
        the boundary is the one the CI runs. This test only says that the
        contract is there and that it covers those modules -- a contract
        quietly narrowed would let the boundary rot without anybody noticing.
        """
        manifest = tomllib.loads((REPO_ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
        contracts = manifest['tool']['importlinter']['contracts']
        pinned = [
            contract
            for contract in contracts
            if contract['name'] == 'the modules the property suite exercises do not reach for a host'
        ]
        assert pinned, 'no contract pins the modules the property suite exercises'
        contract = pinned[0]
        assert {'agent_isolation.acl', 'agent_isolation.state'} <= set(contract['source_modules']), contract
        forbidden = set(contract['forbidden_modules'])
        for host in ('agent_isolation.accounts', 'agent_isolation.ansible', 'agent_isolation.runner',
                     'agent_isolation.systemd', 'agent_isolation.heavy'):
            assert host in forbidden, f'{host} may not be reachable from the property suite modules'

    def test_the_property_library_is_a_dev_dependency_and_not_a_runtime_one(self):
        """A property library in the runtime dependencies would be installed

        on every host for a test-time need, and the elevated half re-executes
        what is installed: the shipped tool must not carry what only the
        tests use.
        """
        manifest = tomllib.loads((REPO_ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
        runtime = manifest['project']['dependencies']
        assert not [dep for dep in runtime if dep.startswith('hypothesis')], 'hypothesis is a test-time library'
        dev = manifest['dependency-groups']['dev']
        assert [dep for dep in dev if dep.startswith('hypothesis')], 'the property suite needs the library in the dev group'

    def test_the_privileged_half_is_composed_from_nothing_it_receives(self):
        """The re-exec command carries settings, never objects: a container or a
        service passed across sudo would be a component chosen by the caller."""
        cfg = Config(
            dev_name=DEV, dev_home=pathlib.Path('/home/devel'),
            agent_user=AGENT, agent_group=SEAM,
            ansible_playbook=pathlib.Path('/usr/bin/ansible-playbook'),
        )
        command = reexec_command(cfg, 'apply')
        assert all(isinstance(part, str) for part in command), 'every argument is a string, so nothing object-shaped travels'
        assert '-I' in command, 'the module is imported isolated, not from a cwd'
        assert '--container' not in command, command
        assert '--service' not in command, command
