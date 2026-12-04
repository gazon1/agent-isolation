"""The release evidence is a claim, so the claim is checked.

`docs/release-checklist.md` is the process that produces a record. This module
is the gate that keeps it honest. The record is YAML (`docs/releases/*.yaml`):
a file a machine has to check is a data structure, and Markdown is a
presentation for a human. Nothing here parses prose.

Three levels, each with its own error, so a failure names the broken contract:

* schema — the shape of the record (pydantic.ValidationError);
* evidence — the claims that point at the filesystem and at git (EvidenceError);
* policy — whether the decision may follow from the results (ReleasePolicyError).

`validate_release_record` is the ONE entry point: it checks a whole record and
returns it. The individual checks stay public, because a unit test wants to
break one thing at a time.

Every record is its own test case, so one bad record does not hide the others.
"""

import pathlib
import re
import subprocess
import tempfile

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from support import release_evidence
from support.proc import run_command
from support.release_evidence import (
    LOGS_DIRNAME,
    REQUIRED_SUITES,
    SCHEMA_VERSION,
    EvidenceError,
    ReleasePolicyError,
    ReleaseRecord,
    check_baseline_identity,
    check_baseline_provenance,
    check_candidate_identity,
    check_evidence,
    check_logs_directory,
    check_matching_failures,
    check_records_directory,
    check_release_policy,
    check_run_provenance,
    check_suite_evidence,
    check_verification_identity,
    describe_candidate_identity,
    describe_the_run,
    load_release_record,
    read_the_baseline_run,
    read_the_run,
    resolve_log,
    validate_release_record,
    validate_release_records,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
RECORDS_DIR = REPO_ROOT / 'docs' / 'releases'
CHECKLIST = REPO_ROOT / 'docs' / 'release-checklist.md'


def _stem(path: pathlib.Path) -> str:
    """The record's name, so a failing test says which candidate failed."""
    return path.stem


#: Every release record in the repository. The list is read once, so every
#: test case below is one candidate.
RECORD_PATHS = sorted(RECORDS_DIR.glob('*.yaml'))


@pytest.fixture(scope='session')
def records():
    """Every record, loaded and checked against the schema."""
    return [(path, load_release_record(path)) for path in RECORD_PATHS]


def _write_the_logs(records_dir: pathlib.Path, commit: str) -> pathlib.Path:
    """The logs a record points at, as a verbose pytest run leaves them.

    Every test with its id and its result: that is what the gate reads when
    it checks the failures a baseline claims to match. And the line that says
    which checkout produced the run: that is what the gate reads when it
    checks that the log belongs to the harness the record names.
    """
    logs = records_dir / LOGS_DIRNAME
    logs.mkdir()
    provenance = f'release evidence: verification_commit={commit} tree=clean\n'
    (logs / 'container.txt').write_text(
        provenance
        + 'tests/test_container_install.py::TestContainer::test_the_container_runs PASSED\n'
    )
    (logs / 'vm.txt').write_text(
        provenance
        + 'tests/test_vm_install.py::TestVMInstall::test_apply_and_check_work FAILED\n'
        + 'tests/test_vm_install.py::TestVMInstall::test_only_in_the_candidate FAILED\n'
        + 'tests/test_vm_install.py::TestVMInstall::test_the_guest_installs PASSED\n'
    )
    (logs / 'process-runner.txt').write_text(
        provenance
        + 'tests/test_process_runner.py::TestProcessRunner::test_the_runner_runs PASSED\n'
    )
    (logs / 'baseline-vm.txt').write_text(
        provenance
        + 'tests/test_vm_install.py::TestVMInstall::test_apply_and_check_work FAILED\n'
        + 'tests/test_vm_install.py::TestVMInstall::test_only_in_the_baseline FAILED\n'
        + 'tests/test_vm_install.py::TestVMInstall::test_the_guest_installs PASSED\n'
    )
    (logs / 'empty.txt').write_text('')
    outside = records_dir / 'outside.txt'
    outside.write_text('a log kept outside the logs directory\n')
    (logs / 'link.txt').symlink_to(outside)
    return records_dir


@pytest.fixture
def records_dir(tmp_path):
    """A records directory holding the logs a record points at."""
    return _write_the_logs(tmp_path, 'a' * 40)


@pytest.fixture
def checkout_logs(checkout, tmp_path):
    """The logs of a checkout, saying which checkout produced them.

    A log says which checkout produced it, so the logs of a checkout carry
    that checkout's commit.
    """
    _repo, commit = checkout
    records = tmp_path / 'checkout-records'
    records.mkdir()
    return _write_the_logs(records, commit)


@pytest.fixture
def records_checkout(tmp_path):
    """A checkout whose own docs/releases/ holds the logs.

    A record belongs to the docs/releases/ of the checkout that reads it, so
    the entry point is checked where the record actually lives.
    """
    repo = tmp_path / 'checkout'
    repo.mkdir()
    run_command(['git', 'init', '-q', '-b', 'main', str(repo)])
    run_command(
        [
            'git', '-C', str(repo),
            '-c', 'user.name=Release Evidence',
            '-c', 'user.email=evidence@example.com',
            'commit', '-q', '--allow-empty', '-m', 'the candidate commit',
        ]
    )
    commit = run_command(['git', '-C', str(repo), 'rev-parse', 'HEAD']).stdout.strip()
    run_command(['git', '-C', str(repo), 'tag', 'candidate/test'])
    records = repo / 'docs' / 'releases'
    records.mkdir(parents=True)
    _write_the_logs(records, commit)
    return repo, commit, records


@pytest.fixture
def checkout(tmp_path):
    """A git checkout with one commit and the tag that names it.

    The identity of a candidate is a claim about git, so a test that wants to
    break it needs a checkout to break it in.
    """
    repo = tmp_path / 'checkout'
    repo.mkdir()
    run_command(['git', 'init', '-q', '-b', 'main', str(repo)])
    run_command(
        [
            'git', '-C', str(repo),
            '-c', 'user.name=Release Evidence',
            '-c', 'user.email=evidence@example.com',
            'commit', '-q', '--allow-empty', '-m', 'the candidate commit',
        ]
    )
    commit = run_command(['git', '-C', str(repo), 'rev-parse', 'HEAD']).stdout.strip()
    run_command(['git', '-C', str(repo), 'tag', 'candidate/test'])
    return repo, commit


def _valid_data(commit: str = 'a' * 40, tag: str = 'candidate/aaaaaaaa'):
    """A record that passes every level, to break one thing at a time."""
    return {
        'schema_version': SCHEMA_VERSION,
        'candidate': {
            'commit': commit,
            'tag': tag,
            'date': '2026-12-03',
        },
        # The checkout the suites ran FROM: the harness that produced the
        # evidence, which is not the product the suites ran against.
        'verification_commit': commit,
        'environment': {
            'host_os': 'Fedora Linux 44',
            'kernel': '7.2.10-200.fc44.x86_64',
            'docker_version': '29.9.0',
            'qemu_version': '10.2.2',
        },
        'suites': {
            'container': {
                'result': 'PASS',
                'command': 'AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -v',
                'environment': {
                    'image': 'agent-account-vm:latest',
                    'distribution': 'Fedora 45',
                    'versions': 'Python 3.15.2, ansible-core 2.22.0',
                },
                'date': '2026-12-03',
                'duration_seconds': 577,
                'log': 'logs/container.txt',
            },
            'vm': {
                'result': 'PASS',
                'command': 'AGENT_ISOLATION_VM_TEST=1 pytest tests/test_vm_install.py -v',
                'environment': {
                    'image': 'fedora43-cloud.qcow2',
                    'distribution': 'Fedora 43',
                    'versions': 'kernel 6.17.1-300.fc43.x86_64',
                },
                'date': '2026-12-03',
                'duration_seconds': 294,
                'log': 'logs/vm.txt',
            },
            'process_runner': {
                'result': 'PASS',
                'command': 'pytest tests/test_process_runner.py -v',
                'environment': {
                    'image': 'the host',
                    'distribution': 'Fedora 44',
                    'versions': 'Python 3.14.8',
                },
                'date': '2026-12-03',
                'duration_seconds': 60,
                'log': 'logs/process-runner.txt',
            },
        },
        'release': {'decision': 'RELEASED'},
    }


def _a_not_run_suite(**overrides) -> dict:
    """A suite that never ran, with the fields such a suite carries."""
    suite = {
        'result': 'NOT_RUN',
        'date': '2026-12-03',
        'reason': 'the suite does not exist yet',
        'accepted_risk': 'the risk is accepted',
    }
    suite.update(overrides)
    return suite


def _the_vm_suite_did_not_run(data) -> dict:
    """The vm suite as a suite that never ran, with a baseline about it."""
    data['suites']['vm'] = {
        'result': 'NOT_RUN',
        'date': '2026-12-03',
        'reason': 'the suite was not run',
        'accepted_risk': 'the risk is accepted',
    }
    data['baseline'] = _baseline_data()
    return data


def _baseline_data(commit: str = 'b' * 40, suite: str = 'vm') -> dict:
    """A baseline: another commit, another run, of a named suite."""
    return {
        'commit': commit,
        'suite': suite,
        'result': 'FAIL',
        'log': 'logs/baseline-vm.txt',
        'matching_failures': ['tests/test_vm_install.py::TestVMInstall::test_apply_and_check_work'],
    }


def _write_record(records_dir: pathlib.Path, data, name: str = 'record.yaml') -> pathlib.Path:
    """A record on disk, so the entry point has a file to read."""
    path = records_dir / name
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding='utf-8')
    return path


def _suite_evidence(data, records_dir):
    """The filesystem claims alone, without the claims about git."""
    record = ReleaseRecord.model_validate(data)
    for name in REQUIRED_SUITES:
        check_suite_evidence(name, getattr(record.suites, name), records_dir)
    if record.baseline is not None:
        resolve_log(records_dir, record.baseline.log)
    return record


# The records in the repository.


def test_there_is_a_record_to_check():
    """An empty directory would make every other test here pass by default."""
    assert RECORD_PATHS, f'no release record in {RECORDS_DIR}'


def test_the_records_directory_holds_yaml_only():
    """The records directory holds the records and their logs, and nothing else.

    A record is a real YAML file and the logs live in a real directory: a
    symlink would be a second source of truth that nothing checks, and a
    file of another kind is a file nobody knows what to do with.
    """
    leftovers = []
    for path in sorted(RECORDS_DIR.iterdir()):
        if path.name == LOGS_DIRNAME:
            if path.is_symlink() or not path.is_dir():
                leftovers.append(f'{path.name} is not a real directory')
            continue
        if path.suffix != '.yaml':
            leftovers.append(f'{path.name} is not a YAML record')
        elif path.is_symlink() or not path.is_file():
            leftovers.append(f'{path.name} is not a real file')
    assert not leftovers, f'the records directory holds only YAML records and {LOGS_DIRNAME}/: {leftovers}'


@pytest.mark.parametrize('path', RECORD_PATHS, ids=_stem)
def test_record_loads_and_matches_the_schema(path):
    record = load_release_record(path)
    assert record.schema_version == SCHEMA_VERSION


@pytest.mark.parametrize('path', RECORD_PATHS, ids=_stem)
def test_record_names_its_candidate(path):
    record = load_release_record(path)
    assert record.candidate.commit and record.candidate.tag
    assert record.candidate.date


@pytest.mark.parametrize('path', RECORD_PATHS, ids=_stem)
def test_record_carries_the_three_independent_suites(path):
    """Container, VM and process-runner are three results, not one. A record
    without the third is incomplete, not passing."""
    record = load_release_record(path)
    assert set(type(record.suites).model_fields) == set(REQUIRED_SUITES)


@pytest.mark.parametrize('path', RECORD_PATHS, ids=_stem)
def test_record_evidence_is_real(path):
    """Every claim that points at a file points at a file that exists."""
    record = load_release_record(path)
    for name in REQUIRED_SUITES:
        check_suite_evidence(name, getattr(record.suites, name), RECORDS_DIR)
    if record.baseline is not None:
        resolve_log(RECORDS_DIR, record.baseline.log)


@pytest.mark.parametrize('path', RECORD_PATHS, ids=_stem)
def test_record_decision_follows_the_policy(path):
    """RELEASED only when every suite passed; HELD otherwise."""
    record = load_release_record(path)
    check_release_policy(record)


@pytest.mark.parametrize('path', RECORD_PATHS, ids=_stem)
def test_the_record_validates_as_a_whole(path):
    """The one entry point, on the record the repository actually ships.

    The CI checkout fetches the tags and the whole history for exactly this
    check: a checkout that cannot answer the identity of the candidate has
    nothing to say about it, so the claim is a failure here rather than a
    skip.
    """
    record = validate_release_record(path, REPO_ROOT)
    assert record.candidate.commit


@pytest.mark.parametrize('path', RECORD_PATHS, ids=_stem)
def test_the_candidate_identity_can_be_described(path):
    """The local diagnosis: a checkout that cannot answer says why.

    This is the one place a skip belongs. The gate above refuses; a
    contributor without the tag in their clone gets a sentence, not a red
    build that means nothing.
    """
    record = load_release_record(path)
    problem = describe_candidate_identity(record, REPO_ROOT)
    if problem is not None:
        pytest.skip(problem)


# The schema refuses a record that does not have the shape.


SCHEMA_CASES = [
    pytest.param(lambda d: d.__setitem__('unexpected', 1), id='unknown-field'),
    pytest.param(lambda d: d.pop('candidate'), id='missing-candidate'),
    pytest.param(lambda d: d['candidate'].__setitem__('commit', 'abc1234'), id='short-sha'),
    pytest.param(lambda d: d['candidate'].__setitem__('date', '2026-13-40'), id='impossible-date'),
    pytest.param(lambda d: d['candidate'].pop('tag'), id='missing-tag'),
    pytest.param(lambda d: d['suites'].pop('vm'), id='missing-vm-suite'),
    pytest.param(lambda d: d['suites'].pop('process_runner'), id='missing-process-runner-suite'),
    pytest.param(lambda d: d['suites'].__setitem__('perf', {}), id='unknown-suite'),
    pytest.param(lambda d: d['suites']['container'].__setitem__('result', 'OK'), id='unknown-result'),
    pytest.param(lambda d: d['suites']['container'].pop('result'), id='missing-result'),
    pytest.param(lambda d: d['suites']['container'].__setitem__('duration_seconds', -1), id='negative-duration'),
    # The schema version is the version this module understands, and only it.
    pytest.param(lambda d: d.__setitem__('schema_version', 0), id='schema-version-zero'),
    pytest.param(lambda d: d.__setitem__('schema_version', 2), id='schema-version-two'),
    pytest.param(lambda d: d.__setitem__('schema_version', '1'), id='schema-version-as-a-string'),
    pytest.param(lambda d: d.__setitem__('schema_version', True), id='schema-version-as-a-boolean'),
    pytest.param(lambda d: d.__setitem__('schema_version', None), id='schema-version-null'),
    # A run that happened carries what it ran.
    pytest.param(lambda d: d['suites']['container'].pop('command'), id='pass-without-a-command'),
    pytest.param(lambda d: d['suites']['container'].pop('environment'), id='pass-without-an-environment'),
    pytest.param(lambda d: d['suites']['container'].pop('duration_seconds'), id='pass-without-a-duration'),
    pytest.param(lambda d: d['suites']['container'].pop('log'), id='pass-without-a-log'),
    pytest.param(lambda d: d['suites']['vm'].pop('log'), id='fail-without-a-log'),
    # A run that did not happen carries why.
    pytest.param(
        lambda d: d['suites'].__setitem__('process_runner', _a_not_run_suite(reason=None)),
        id='not-run-without-a-reason',
    ),
    pytest.param(
        lambda d: d['suites'].__setitem__('process_runner', _a_not_run_suite(accepted_risk=None)),
        id='not-run-without-an-accepted-risk',
    ),
    # A run that did not happen carries no trace of a run.
    pytest.param(
        lambda d: d['suites'].__setitem__(
            'process_runner', _a_not_run_suite(command='pytest tests/test_process_runner.py -v')
        ),
        id='not-run-with-a-command',
    ),
    pytest.param(
        lambda d: d['suites'].__setitem__(
            'process_runner', _a_not_run_suite(log='logs/process-runner.txt')
        ),
        id='not-run-with-a-log',
    ),
    pytest.param(
        lambda d: d['suites'].__setitem__(
            'process_runner', _a_not_run_suite(environment={'image': 'x', 'distribution': 'y', 'versions': 'z'})
        ),
        id='not-run-with-an-environment',
    ),
    pytest.param(
        lambda d: d['suites'].__setitem__(
            'process_runner', _a_not_run_suite(duration_seconds=60)
        ),
        id='not-run-with-a-duration',
    ),
    # A run that happened is not a risk somebody accepted.
    pytest.param(
        lambda d: d['suites']['container'].update({'reason': 'the guest was slow'}),
        id='pass-with-a-reason',
    ),
    pytest.param(
        lambda d: d['suites']['container'].update({'accepted_risk': 'we accepted it'}),
        id='pass-with-an-accepted-risk',
    ),
    # The evidence names the harness the suites ran from.
    pytest.param(lambda d: d.pop('verification_commit'), id='missing-verification-commit'),
    pytest.param(lambda d: d.__setitem__('verification_commit', 'abc1234'), id='short-verification-sha'),
    # A string that carries nothing is not a value.
    pytest.param(lambda d: d['candidate'].__setitem__('tag', '   '), id='blank-candidate-tag'),
    pytest.param(lambda d: d['suites']['container'].__setitem__('command', '  '), id='blank-command'),
    pytest.param(lambda d: d['suites']['container']['environment'].__setitem__('image', ' '), id='blank-environment'),
    pytest.param(lambda d: d['suites']['container'].__setitem__('log', ' '), id='blank-log'),
    pytest.param(
        lambda d: d['suites']['process_runner'].update({'result': 'NOT_RUN', 'reason': '  '}),
        id='blank-reason',
    ),
    pytest.param(
        lambda d: d['suites']['process_runner'].update({'result': 'NOT_RUN', 'accepted_risk': '  '}),
        id='blank-accepted-risk',
    ),
    pytest.param(lambda d: d['release'].__setitem__('reason', '  '), id='blank-release-reason'),
    pytest.param(lambda d: d.__setitem__('notes', '  '), id='blank-notes'),
    # A baseline is evidence about a failure: a named suite, a failure, and
    # the failures that matched.
    pytest.param(lambda d: d.__setitem__('baseline', _baseline_data(suite='perf')), id='baseline-unknown-suite'),
    pytest.param(
        lambda d: d.__setitem__('baseline', {**_baseline_data(), 'result': 'PASS'}), id='baseline-not-a-failure'
    ),
    pytest.param(
        lambda d: d.__setitem__('baseline', {**_baseline_data(), 'matching_failures': []}),
        id='baseline-without-matching-failures',
    ),
    pytest.param(
        lambda d: d.__setitem__('baseline', {**_baseline_data(), 'matching_failures': ['  ']}),
        id='baseline-with-a-blank-matching-failure',
    ),
    pytest.param(
        lambda d: d.__setitem__('baseline', _baseline_data(commit='a' * 40)), id='baseline-on-the-candidate-commit'
    ),
    pytest.param(
        lambda d: d.__setitem__('baseline', {**_baseline_data(), 'log': 'logs/vm.txt'}),
        id='baseline-with-the-candidate-log',
    ),
    # A baseline is about a failure the candidate HAS.
    pytest.param(
        lambda d: d.__setitem__('baseline', _baseline_data()),
        id='baseline-about-a-passing-candidate',
    ),
    pytest.param(_the_vm_suite_did_not_run, id='baseline-about-a-candidate-that-did-not-run'),
]


@pytest.mark.parametrize('mutate', SCHEMA_CASES)
def test_the_schema_refuses_a_broken_record(mutate):
    data = _valid_data()
    mutate(data)
    with pytest.raises(ValidationError):
        ReleaseRecord.model_validate(data)


def _the_template() -> dict:
    """The YAML template of the checklist, as data.

    The checklist is the process that produces a record, so its template has
    to speak the same language as the gate. A template that drifted away from
    the model is a record nobody can write.
    """
    text = CHECKLIST.read_text(encoding='utf-8')
    blocks = re.findall(r'```yaml\n(.*?)```', text, re.DOTALL)
    assert blocks, f'{CHECKLIST} has no YAML template'
    return yaml.safe_load(blocks[0])


def test_the_checklist_template_is_valid_yaml():
    """A template that is not YAML is not a template."""
    assert isinstance(_the_template(), dict)


def test_the_checklist_template_speaks_the_conditional_suite_model():
    """The template shows the fields each result carries, and only those."""
    template = _the_template()
    for name in REQUIRED_SUITES:
        suite = template['suites'][name]
        assert suite['result'] in ('PASS', 'FAIL', 'NOT_RUN'), f'{name}: {suite["result"]!r}'
        if suite['result'] == 'NOT_RUN':
            assert suite.get('reason'), f'{name}: a NOT_RUN needs a reason'
            assert suite.get('accepted_risk'), f'{name}: a NOT_RUN needs an accepted risk'
            continue
        assert suite.get('command'), f'{name}: a run needs its command'
        assert suite.get('environment'), f'{name}: a run needs its environment'
        assert 'duration_seconds' in suite, f'{name}: a run needs its duration'
        assert suite.get('log'), f'{name}: a run needs its log'


def test_a_not_run_suite_may_carry_no_run_details():
    """A suite that never ran has no command and no log to point at."""
    data = _valid_data()
    data['suites']['process_runner'] = {
        'result': 'NOT_RUN',
        'date': '2026-12-03',
        'reason': 'the contract suite does not exist yet',
        'accepted_risk': 'the contract is not covered by this candidate',
    }
    record = ReleaseRecord.model_validate(data)
    assert record.suites.process_runner.result.value == 'NOT_RUN'


def test_a_file_that_is_not_yaml_is_refused(tmp_path):
    broken = tmp_path / 'broken.yaml'
    broken.write_text('candidate: [unclosed\n')
    with pytest.raises(yaml.YAMLError):
        load_release_record(broken)


def test_a_key_written_twice_is_refused(tmp_path):
    """PyYAML keeps the last value of a repeated key and says nothing, so a
    record with a duplicated field would read as if it were not there."""
    repeated = tmp_path / 'repeated.yaml'
    repeated.write_text('schema_version: 1\nschema_version: 2\n', encoding='utf-8')
    with pytest.raises(yaml.YAMLError):
        load_release_record(repeated)


def test_a_key_written_twice_inside_a_section_is_refused(tmp_path):
    """The refusal is about the file, not about one level of it."""
    nested = tmp_path / 'nested.yaml'
    nested.write_text('candidate:\n  tag: candidate/a\n  tag: candidate/b\n', encoding='utf-8')
    with pytest.raises(yaml.YAMLError):
        load_release_record(nested)


# A merge key is legal YAML, and the loader has to survive it.


MERGE_RECORD = """\
schema_version: 1
candidate:
  commit: {commit}
  tag: candidate/test
  date: "2026-12-03"
verification_commit: {commit}
environment:
  host_os: "Fedora Linux 44"
  kernel: "7.2.10-200.fc44.x86_64"
  docker_version: "29.9.0"
  qemu_version: "10.2.2"
suites:
  container:
    <<: &passed
      result: PASS
      command: "pytest tests/test_container_install.py -v"
      environment:
        image: "agent-account-vm:latest"
        distribution: "Fedora 45"
        versions: "Python 3.15.2"
      date: "2026-12-03"
      duration_seconds: 577
      log: "logs/container.txt"
  vm:
    <<: *passed
    log: "logs/vm.txt"
  process_runner:
    <<: *passed
    log: "logs/process-runner.txt"
release:
  decision: RELEASED
"""


def test_a_merge_key_is_read_as_a_merge(tmp_path):
    """A merge key brings in the keys of another mapping. PyYAML needs the
    expansion before it constructs a key, and a loader that does its own
    checking must not stand in the way of that."""
    path = tmp_path / 'merged.yaml'
    path.write_text(MERGE_RECORD.format(commit='a' * 40), encoding='utf-8')
    record = load_release_record(path)
    assert record.suites.container.log == 'logs/container.txt'
    assert record.suites.vm.log == 'logs/vm.txt'
    assert record.suites.vm.result.value == 'PASS'
    assert record.suites.vm.duration_seconds == 577


def test_a_duplicate_key_next_to_a_merge_is_refused(tmp_path):
    """The merge is not a key, but the keys written beside it are. A key
    written twice is still a key written twice."""
    path = tmp_path / 'merged-twice.yaml'
    text = MERGE_RECORD.format(commit='a' * 40).replace(
        '    <<: *passed\n    log: "logs/vm.txt"\n',
        '    <<: *passed\n    log: "logs/vm.txt"\n    log: "logs/container.txt"\n',
    )
    path.write_text(text, encoding='utf-8')
    with pytest.raises(yaml.YAMLError):
        load_release_record(path)


# The evidence layer refuses a claim that does not hold against the disk.


EVIDENCE_CASES = [
    pytest.param(lambda d: d['suites']['container'].__setitem__('log', 'logs/missing.txt'), id='log-does-not-exist'),
    pytest.param(lambda d: d['suites']['container'].__setitem__('log', 'logs/empty.txt'), id='empty-log'),
    pytest.param(lambda d: d['suites']['container'].__setitem__('log', 'logs'), id='log-is-a-directory'),
    pytest.param(lambda d: d['suites']['container'].__setitem__('log', '../outside.txt'), id='path-traversal'),
    pytest.param(lambda d: d['suites']['container'].__setitem__('log', '/etc/passwd'), id='absolute-path'),
    pytest.param(lambda d: d['suites']['container'].__setitem__('log', 'logs/link.txt'), id='symlink-outside'),
]


@pytest.mark.parametrize('mutate', EVIDENCE_CASES)
def test_the_evidence_layer_refuses_an_unbacked_claim(mutate, records_dir):
    data = _valid_data()
    mutate(data)
    with pytest.raises(EvidenceError):
        _suite_evidence(data, records_dir)


def test_a_logs_directory_that_is_a_symlink_is_refused(tmp_path):
    """A symlinked logs directory would move the boundary with it, and every
    log inside it would look like it stays inside the records."""
    records = tmp_path / 'records'
    records.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'container.txt').write_text('a log kept outside the records\n')
    (records / LOGS_DIRNAME).symlink_to(outside)
    with pytest.raises(EvidenceError):
        resolve_log(records, f'{LOGS_DIRNAME}/container.txt')


def test_a_baseline_log_that_is_not_there_is_refused(records_dir):
    """The baseline is evidence about a failure, so it points at a log too."""
    data = _a_baseline_about(_valid_data())
    data['baseline'] = {**_baseline_data(), 'log': 'logs/missing.txt'}
    with pytest.raises(EvidenceError):
        _suite_evidence(data, records_dir)


# The matching failures of a baseline are claims about TWO logs.


def _a_baseline_about(data, *names):
    """A record whose vm suite failed, with a baseline about that failure."""
    data['suites']['vm']['result'] = 'FAIL'
    data['baseline'] = {**_baseline_data(), 'matching_failures': list(names)}
    return data


def test_a_matching_failure_the_candidate_log_does_not_show_is_refused(records_dir):
    """A baseline says two runs agreed on this failure. A name that is in
    one log only is not a matching failure: it is an invented one."""
    data = _a_baseline_about(_valid_data(), 'tests/test_vm_install.py::TestVMInstall::test_only_in_the_baseline')
    record = ReleaseRecord.model_validate(data)
    with pytest.raises(EvidenceError, match='not in the candidate log'):
        check_matching_failures(record, records_dir)


def test_a_matching_failure_the_baseline_log_does_not_show_is_refused(records_dir):
    data = _a_baseline_about(_valid_data(), 'tests/test_vm_install.py::TestVMInstall::test_only_in_the_candidate')
    record = ReleaseRecord.model_validate(data)
    with pytest.raises(EvidenceError, match='not in the baseline log'):
        check_matching_failures(record, records_dir)


def test_a_matching_failure_neither_log_shows_is_refused(records_dir):
    data = _a_baseline_about(_valid_data(), 'tests/test_vm_install.py::TestVMInstall::test_that_never_ran')
    record = ReleaseRecord.model_validate(data)
    with pytest.raises(EvidenceError, match='not in the candidate log'):
        check_matching_failures(record, records_dir)


def test_a_matching_failure_that_passed_is_refused(records_dir):
    """A test that passed is not a failure that matched."""
    data = _a_baseline_about(_valid_data(), 'tests/test_vm_install.py::TestVMInstall::test_the_guest_installs')
    record = ReleaseRecord.model_validate(data)
    with pytest.raises(EvidenceError, match='not a failure'):
        check_matching_failures(record, records_dir)


def test_a_matching_failure_the_logs_do_not_show_is_refused_by_the_gate(checkout, checkout_logs):
    """The entry point refuses it too, not only the single check."""
    repo, commit = checkout
    data = _a_baseline_about(
        _valid_data(commit, 'candidate/test'),
        'tests/test_vm_install.py::TestVMInstall::test_only_in_the_baseline',
    )
    record = ReleaseRecord.model_validate(data)
    with pytest.raises(EvidenceError):
        check_evidence(record, checkout_logs, repo)


def test_a_verification_commit_that_is_not_in_the_checkout_is_refused(checkout):
    """The evidence is about a checkout as much as about a candidate."""
    repo, commit = checkout
    data = _valid_data(commit, 'candidate/test')
    data['verification_commit'] = 'e' * 40
    record = ReleaseRecord.model_validate(data)
    with pytest.raises(EvidenceError):
        check_verification_identity(record, repo)


def test_a_logs_directory_is_checked_even_when_no_log_is_pointed_at(tmp_path):
    """A record whose suites all say NOT_RUN points at no log at all, and
    the boundary may not be a symlink there either."""
    records = tmp_path / 'records'
    records.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    (records / LOGS_DIRNAME).symlink_to(outside)
    with pytest.raises(EvidenceError):
        check_logs_directory(records)


# The policy layer refuses a decision the results do not support.


POLICY_CASES = [
    pytest.param(lambda d: d['suites']['vm'].__setitem__('result', 'FAIL'), id='fail-with-released'),
    pytest.param(
        lambda d: d['suites'].__setitem__('vm', _a_not_run_suite()),
        id='not-run-with-released',
    ),
    pytest.param(lambda d: d.__setitem__('release', {'decision': 'HELD'}), id='held-without-a-reason'),
]


@pytest.mark.parametrize('mutate', POLICY_CASES)
def test_the_policy_layer_refuses_an_unsupported_decision(mutate, records_dir):
    data = _valid_data()
    mutate(data)
    record = ReleaseRecord.model_validate(data)
    with pytest.raises(ReleasePolicyError):
        check_release_policy(record)


def test_a_passing_candidate_may_be_released():
    record = ReleaseRecord.model_validate(_valid_data())
    check_release_policy(record)
    assert record.release.decision.value == 'RELEASED'


def test_a_failing_candidate_may_be_held_with_a_reason():
    data = _valid_data()
    data['suites']['vm']['result'] = 'FAIL'
    data['release'] = {'decision': 'HELD', 'reason': 'the VM suite failed'}
    record = ReleaseRecord.model_validate(data)
    check_release_policy(record)
    assert record.release.decision.value == 'HELD'


def test_a_not_run_candidate_may_be_held_with_a_reason_and_a_risk():
    data = _valid_data()
    data['suites']['process_runner'] = _a_not_run_suite()
    data['release'] = {'decision': 'HELD', 'reason': 'the process-runner suite has not run'}
    record = ReleaseRecord.model_validate(data)
    check_release_policy(record)
    assert record.release.decision.value == 'HELD'


def test_check_evidence_accepts_a_record_whose_claims_hold(checkout, checkout_logs):
    """The level between the schema and the policy: the claims about the
    filesystem and about the checkout, in one call."""
    repo, commit = checkout
    record = ReleaseRecord.model_validate(_valid_data(commit, 'candidate/test'))
    check_evidence(record, checkout_logs, repo)


def test_check_evidence_refuses_a_claim_that_does_not_hold(checkout, checkout_logs):
    repo, commit = checkout
    data = _valid_data(commit, 'candidate/test')
    data['suites']['container']['log'] = 'logs/missing.txt'
    record = ReleaseRecord.model_validate(data)
    with pytest.raises(EvidenceError):
        check_evidence(record, checkout_logs, repo)


# The identity of the candidate is checked against git.


def test_the_tag_and_the_commit_are_one_object(checkout):
    """The tag and the commit are one object. A tag that points somewhere else
    is not the candidate."""
    repo, commit = checkout
    record = ReleaseRecord.model_validate(_valid_data(commit, 'candidate/test'))
    check_candidate_identity(record, repo)


def test_a_tag_that_names_another_commit_is_refused(checkout):
    repo, _commit = checkout
    other = 'c' * 40
    run_command(
        [
            'git', '-C', str(repo),
            '-c', 'user.name=Release Evidence',
            '-c', 'user.email=evidence@example.com',
            'commit', '-q', '--allow-empty', '-m', 'another commit',
        ]
    )
    run_command(['git', '-C', str(repo), 'tag', 'candidate/other'])
    record = ReleaseRecord.model_validate(_valid_data(other, 'candidate/other'))
    with pytest.raises(EvidenceError):
        check_candidate_identity(record, repo)


def test_a_tag_that_is_not_in_the_checkout_is_refused(checkout):
    repo, commit = checkout
    record = ReleaseRecord.model_validate(_valid_data(commit, 'candidate/absent'))
    with pytest.raises(EvidenceError):
        check_candidate_identity(record, repo)


def test_a_commit_that_is_not_in_the_checkout_is_refused(checkout):
    repo, _commit = checkout
    record = ReleaseRecord.model_validate(_valid_data('d' * 40, 'candidate/test'))
    with pytest.raises(EvidenceError):
        check_candidate_identity(record, repo)


def test_a_checkout_without_git_metadata_is_refused(tmp_path):
    plain = tmp_path / 'plain'
    plain.mkdir()
    record = ReleaseRecord.model_validate(_valid_data())
    with pytest.raises(EvidenceError):
        check_candidate_identity(record, plain)


def test_a_baseline_commit_that_is_not_in_the_checkout_is_refused(checkout):
    repo, commit = checkout
    data = _a_baseline_about(
        _valid_data(commit, 'candidate/test'),
        'tests/test_vm_install.py::TestVMInstall::test_apply_and_check_work',
    )
    data['baseline']['commit'] = 'e' * 40
    record = ReleaseRecord.model_validate(data)
    with pytest.raises(EvidenceError):
        check_baseline_identity(record, repo)


@pytest.fixture
def history(tmp_path):
    """A checkout with a history: an ancestor, the candidate, and a branch.

    A baseline is a claim about the history, so a test that wants to break
    it needs a history to break it in.
    """
    repo = tmp_path / 'history'
    repo.mkdir()
    run_command(['git', 'init', '-q', '-b', 'main', str(repo)])

    def commit(message: str) -> str:
        run_command(
            [
                'git', '-C', str(repo),
                '-c', 'user.name=Release Evidence',
                '-c', 'user.email=evidence@example.com',
                'commit', '-q', '--allow-empty', '-m', message,
            ]
        )
        return run_command(['git', '-C', str(repo), 'rev-parse', 'HEAD']).stdout.strip()

    ancestor = commit('the commit before the candidate')
    candidate = commit('the candidate commit')
    run_command(['git', '-C', str(repo), 'tag', 'candidate/test'])
    descendant = commit('a commit after the candidate')
    run_command(['git', '-C', str(repo), 'checkout', '-q', '-b', 'other', ancestor])
    unrelated = commit('a commit on another branch')
    run_command(['git', '-C', str(repo), 'checkout', '-q', 'main'])
    return repo, ancestor, candidate, descendant, unrelated


def _a_record_with_a_baseline(commit: str, baseline: str) -> ReleaseRecord:
    """A record whose vm suite failed, with a baseline about that failure."""
    data = _a_baseline_about(
        _valid_data(commit, 'candidate/test'),
        'tests/test_vm_install.py::TestVMInstall::test_apply_and_check_work',
    )
    data['baseline']['commit'] = baseline
    return ReleaseRecord.model_validate(data)


def test_a_baseline_that_is_an_ancestor_of_the_candidate_is_accepted(history):
    """A baseline says the failure was there BEFORE the candidate, so the
    commit it names has to be an ancestor of the candidate commit."""
    repo, ancestor, candidate, _descendant, _unrelated = history
    record = _a_record_with_a_baseline(candidate, ancestor)
    check_baseline_identity(record, repo)


def test_a_baseline_that_is_a_descendant_of_the_candidate_is_refused(history):
    """A commit that comes AFTER the candidate says nothing about what the
    candidate changed, however convincing the record looks."""
    repo, _ancestor, candidate, descendant, _unrelated = history
    record = _a_record_with_a_baseline(candidate, descendant)
    with pytest.raises(EvidenceError, match='not an ancestor'):
        check_baseline_identity(record, repo)


def test_a_baseline_from_an_unrelated_branch_is_refused(history):
    """A commit from another branch is not evidence of a pre-existing
    failure: the two versions it compares are not related at all."""
    repo, _ancestor, candidate, _descendant, unrelated = history
    record = _a_record_with_a_baseline(candidate, unrelated)
    with pytest.raises(EvidenceError, match='not an ancestor'):
        check_baseline_identity(record, repo)

# The entry point: one call, one verdict.


def test_the_entry_point_returns_the_checked_record(records_checkout):
    repo, commit, records = records_checkout
    path = _write_record(records, _valid_data(commit, 'candidate/test'))
    record = validate_release_record(path, repo)
    assert record.candidate.commit == commit


def test_the_entry_point_refuses_a_record_it_cannot_vouch_for(records_checkout):
    """The gate does not skip what it cannot check: an unverifiable claim is a
    failure, because a record nobody can vouch for is not evidence."""
    repo, _commit, records = records_checkout
    path = _write_record(records, _valid_data('f' * 40, 'candidate/absent'))
    with pytest.raises(EvidenceError):
        validate_release_record(path, repo)


def test_the_entry_point_refuses_a_symlinked_record(records_checkout):
    """A record is a real file: a symlink would point at a second source
    of truth that nothing checks."""
    repo, commit, records = records_checkout
    real = _write_record(records, _valid_data(commit, 'candidate/test'))
    link = records / 'linked.yaml'
    link.symlink_to(real)
    with pytest.raises(EvidenceError):
        validate_release_record(link, repo)


def test_the_records_directory_of_the_checkout_is_accepted(records_checkout):
    """The records directory of the checkout is the one the gate expects."""
    repo, _commit, records = records_checkout
    check_records_directory(records, repo)

def test_the_entry_point_refuses_a_record_kept_outside_the_releases_directory(records_checkout):
    """A record belongs to the docs/releases/ of the checkout that reads it.

    A record kept somewhere else is not this checkout's record at all, and
    reading it as if it were would let a second source of truth in.
    """
    repo, commit, _records = records_checkout
    elsewhere = repo / 'docs' / 'elsewhere'
    elsewhere.mkdir()
    path = _write_record(elsewhere, _valid_data(commit, 'candidate/test'))
    with pytest.raises(EvidenceError, match='docs/releases'):
        validate_release_record(path, repo)


def test_the_entry_point_refuses_a_symlinked_releases_directory(records_checkout):
    """A symlinked docs/releases/ would move the whole boundary with it.

    Every log inside it would look like it stayed inside the records, so the
    directory itself is checked before anything inside it is read.
    """
    repo, commit, records = records_checkout
    outside = repo / 'outside'
    outside.mkdir()
    for child in sorted(records.iterdir()):
        child.replace(outside / child.name)
    records.rmdir()
    records.symlink_to(outside, target_is_directory=True)
    path = records / 'record.yaml'
    path.write_text(yaml.safe_dump(_valid_data(commit, 'candidate/test'), sort_keys=False), encoding='utf-8')
    with pytest.raises(EvidenceError, match='symlink'):
        validate_release_record(path, repo)


def test_the_entry_point_refuses_a_symlinked_parent_directory(records_checkout):
    """The records directory is checked by its place, not only by its type.

    A symlinked docs/ puts the records somewhere else, and a directory that
    is a real directory in the wrong place is still the wrong place.
    """
    repo, _commit, _records = records_checkout
    outside = repo / 'outside-docs'
    outside.mkdir()
    (repo / 'docs').rename(outside / 'docs')
    (repo / 'docs').symlink_to(outside / 'docs')
    with pytest.raises(EvidenceError, match='docs'):
        validate_release_record(outside / 'docs' / 'releases' / 'record.yaml', repo)


def test_the_diagnosis_never_raises_when_git_cannot_be_run(checkout, monkeypatch):
    """The diagnosis is a sentence, not a crash.

    A checkout where git cannot be started at all is a thing a contributor
    can run into, and the sentence about it is what they read.
    """
    repo, commit = checkout

    def a_git_that_cannot_run(*args, **kwargs):
        raise OSError('git is not installed')

    monkeypatch.setattr(release_evidence, '_git', a_git_that_cannot_run)
    record = ReleaseRecord.model_validate(_valid_data(commit, 'candidate/test'))
    problem = describe_candidate_identity(record, repo)
    assert problem is not None
    assert 'git' in problem
    with pytest.raises(EvidenceError):
        check_candidate_identity(record, repo)


def test_the_entry_point_refuses_a_duplicate_key(records_checkout):
    repo, commit, records = records_checkout
    path = records / 'record.yaml'
    path.write_text(
        yaml.safe_dump(_valid_data(commit, 'candidate/test'), sort_keys=False) + 'notes: one\nnotes: two\n',
        encoding='utf-8',
    )
    with pytest.raises(yaml.YAMLError):
        validate_release_record(path, repo)


def test_the_entry_point_refuses_an_unsupported_decision(records_checkout):
    repo, commit, records = records_checkout
    data = _valid_data(commit, 'candidate/test')
    data['suites']['vm']['result'] = 'FAIL'
    path = _write_record(records, data)
    with pytest.raises(ReleasePolicyError):
        validate_release_record(path, repo)


# Properties that hold for every record, whatever it says.


@given(st.permutations(tuple(_valid_data())))
def test_a_record_does_not_depend_on_the_order_of_its_keys(order):
    data = _valid_data()
    reordered = {key: data[key] for key in order}
    assert ReleaseRecord.model_validate(reordered) == ReleaseRecord.model_validate(data)


def test_a_record_survives_a_round_trip():
    record = ReleaseRecord.model_validate(_valid_data())
    assert ReleaseRecord.model_validate(record.model_dump(mode='json')) == record


@given(path=st.sampled_from(['../outside.txt', 'logs/../../outside.txt', '/etc/passwd', 'logs/./../../x.txt']))
def test_a_log_path_that_climbs_out_is_refused(path):
    """A record may not point at a log kept outside the logs directory."""
    with tempfile.TemporaryDirectory() as tmp:
        records_dir = pathlib.Path(tmp)
        (records_dir / LOGS_DIRNAME).mkdir()
        with pytest.raises(EvidenceError):
            resolve_log(records_dir, path)


# The provenance of a run: the log says which checkout produced it.


def _the_provenance(commit: str, tree: str = 'clean') -> str:
    """The line a run's log carries."""
    return f'release evidence: verification_commit={commit} tree={tree}\n'


def test_a_log_that_says_which_checkout_produced_it_is_accepted(records_dir):
    record = ReleaseRecord.model_validate(_valid_data())
    log = records_dir / LOGS_DIRNAME / 'container.txt'
    check_run_provenance(record, 'container', log)


def test_the_provenance_line_is_read_back_from_the_log(records_dir):
    log = records_dir / LOGS_DIRNAME / 'container.txt'
    assert read_the_run(log) == ('a' * 40, 'clean')


def test_a_log_that_does_not_say_which_checkout_produced_it_is_refused(records_dir):
    """A log that does not say where it came from cannot be tied to a
    harness."""
    log = records_dir / LOGS_DIRNAME / 'container.txt'
    log.write_text('tests/test_container_install.py::TestContainer::test_the_container_runs PASSED\n')
    record = ReleaseRecord.model_validate(_valid_data())
    with pytest.raises(EvidenceError, match='does not say which checkout'):
        check_run_provenance(record, 'container', log)


def test_a_log_that_names_another_checkout_is_refused(records_dir):
    """The record names a harness; the log says which checkout really
    produced the run. The two have to be the same."""
    log = records_dir / LOGS_DIRNAME / 'container.txt'
    log.write_text(_the_provenance('c' * 40))
    record = ReleaseRecord.model_validate(_valid_data())
    with pytest.raises(EvidenceError, match='not at the harness commit'):
        check_run_provenance(record, 'container', log)


def test_a_log_made_in_a_dirty_tree_is_refused(records_dir):
    """A run from a dirty tree is not a run of any commit: the files on the
    disk are not the files of the commit."""
    log = records_dir / LOGS_DIRNAME / 'container.txt'
    log.write_text(_the_provenance('a' * 40, tree='dirty'))
    record = ReleaseRecord.model_validate(_valid_data())
    with pytest.raises(EvidenceError, match='dirty tree'):
        check_run_provenance(record, 'container', log)


def test_a_log_that_names_two_checkouts_is_refused(records_dir):
    log = records_dir / LOGS_DIRNAME / 'container.txt'
    log.write_text(_the_provenance('a' * 40) + _the_provenance('c' * 40))
    record = ReleaseRecord.model_validate(_valid_data())
    with pytest.raises(EvidenceError, match='more than one checkout'):
        check_run_provenance(record, 'container', log)


def test_the_gate_refuses_a_record_whose_log_names_another_checkout(records_dir):
    """The entry point refuses it too, not only the single check."""
    log = records_dir / LOGS_DIRNAME / 'container.txt'
    log.write_text(_the_provenance('c' * 40))
    record = ReleaseRecord.model_validate(_valid_data())
    with pytest.raises(EvidenceError):
        check_evidence(record, records_dir, REPO_ROOT)


def test_the_provenance_line_names_the_checkout_the_run_is_from(checkout):
    """The line is asked of git BEFORE the run, so it describes the run and
    not the state the run left behind."""
    repo, commit = checkout
    assert describe_the_run(repo) == f'release evidence: verification_commit={commit} tree=clean'


def test_a_dirty_checkout_says_so(tmp_path):
    repo = tmp_path / 'dirty'
    repo.mkdir()
    run_command(['git', 'init', '-q', '-b', 'main', str(repo)])
    run_command(
        [
            'git', '-C', str(repo),
            '-c', 'user.name=Release Evidence',
            '-c', 'user.email=evidence@example.com',
            'commit', '-q', '--allow-empty', '-m', 'a commit',
        ]
    )
    (repo / 'a-file.txt').write_text('not committed\n', encoding='utf-8')
    assert 'tree=dirty' in describe_the_run(repo)


# The harness commit: a later state of the same history that changed
# nothing but the evidence.


def _commit(repo: pathlib.Path, message: str, files: dict[str, str]) -> str:
    """A commit holding the given files, and its SHA."""
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
    run_command(['git', '-C', str(repo), 'add', '-A'])
    run_command(
        [
            'git', '-C', str(repo),
            '-c', 'user.name=Release Evidence',
            '-c', 'user.email=evidence@example.com',
            'commit', '-q', '-m', message,
        ]
    )
    return run_command(['git', '-C', str(repo), 'rev-parse', 'HEAD']).stdout.strip()


@pytest.fixture
def harness_history(tmp_path):
    """A candidate, and a checkout to run the suites from.

    The harness is a later state of the same history. What it changed is
    the question the gate asks: the evidence may change, the product may
    not.
    """
    repo = tmp_path / 'harness'
    repo.mkdir()
    run_command(['git', 'init', '-q', '-b', 'main', str(repo)])
    candidate = _commit(repo, 'the candidate commit', {'src/agent_isolation/cli.py': 'the product\n'})
    run_command(['git', '-C', str(repo), 'tag', 'candidate/test'])
    return repo, candidate


def _a_record_with_a_harness(candidate: str, harness: str) -> ReleaseRecord:
    """A record whose evidence was produced by the named harness."""
    data = _valid_data(candidate, 'candidate/test')
    data['verification_commit'] = harness
    return ReleaseRecord.model_validate(data)


HARNESS_CHANGES = [
    pytest.param({'tests/test_proc.py': '# a test\n'}, True, id='the-tests'),
    pytest.param({'docs/release-checklist.md': '# the checklist\n'}, True, id='the-docs'),
    pytest.param({'src/agent_isolation/cli.py': '# the product\n'}, False, id='the-product'),
    pytest.param({'install.sh': '# the installer\n'}, False, id='the-installer'),
    pytest.param({'ansible/playbooks/provision.yml': '# a playbook\n'}, False, id='a-playbook'),
]


@pytest.mark.parametrize('files,allowed', HARNESS_CHANGES)
def test_a_harness_may_change_the_evidence_and_nothing_else(files, allowed, harness_history):
    """A harness that changed the product judged a product the candidate
    does not name."""
    repo, candidate = harness_history
    harness = _commit(repo, 'the harness commit', files)
    record = _a_record_with_a_harness(candidate, harness)
    if allowed:
        check_verification_identity(record, repo)
        return
    with pytest.raises(EvidenceError, match='the product changed'):
        check_verification_identity(record, repo)


def test_a_harness_that_does_not_come_after_the_candidate_is_refused(history):
    """The harness that judged the candidate is a later state of the same
    history, not a commit from another branch."""
    repo, _ancestor, candidate, _descendant, unrelated = history
    record = _a_record_with_a_harness(candidate, unrelated)
    with pytest.raises(EvidenceError, match='does not come after'):
        check_verification_identity(record, repo)


# The fifth round: a renamed product, a baseline tied to the commits it
# reproduces, a set of records that may not be empty, and the CI that walks it.


def test_a_product_renamed_into_the_tests_is_still_a_product_change(harness_history):
    """A rename is a change of the product, wherever the file went.

    With renames detected, git reports only the NEW name, so a file moved
    from src/ into tests/ looks like a change of the evidence. It is a
    change of the product, and the suites judged the other one.
    """
    repo, candidate = harness_history
    (repo / 'tests').mkdir()
    run_command(['git', '-C', str(repo), 'mv', 'src/agent_isolation/cli.py', 'tests/cli.py'])
    harness = _commit(repo, 'the harness commit', {})
    record = _a_record_with_a_harness(candidate, harness)
    with pytest.raises(EvidenceError, match='the product changed'):
        check_verification_identity(record, repo)


@pytest.fixture
def baseline_history(tmp_path):
    """A baseline product, a checkout that runs it, and the harness.

    The baseline is a claim about a RUN: of the baseline product, by the
    harness the record names. The chain here is that claim, made true.
    """
    repo = tmp_path / 'baseline'
    repo.mkdir()
    run_command(['git', 'init', '-q', '-b', 'main', str(repo)])
    baseline = _commit(repo, 'the baseline product', {'src/agent_isolation/cli.py': 'the product\n'})
    candidate = _commit(repo, 'the candidate commit', {'docs/candidate.md': 'the candidate\n'})
    run_command(['git', '-C', str(repo), 'tag', 'candidate/test'])
    checkout = _commit(repo, 'the baseline checkout', {'tests/test_vm_install.py': 'the test\n'})
    harness = _commit(repo, 'the harness commit', {'docs/notes.md': 'the notes\n'})
    return repo, baseline, candidate, checkout, harness


def _the_baseline_log(records_dir: pathlib.Path, baseline: str, checkout: str, tree: str = 'clean') -> pathlib.Path:
    """A baseline log: which baseline it reproduces, and where it ran."""
    logs = records_dir / LOGS_DIRNAME
    logs.mkdir(exist_ok=True)
    log = logs / 'baseline-vm.txt'
    log.write_text(
        f'release evidence: baseline_commit={baseline} verification_commit={checkout} tree={tree}\n'
        'tests/test_vm_install.py::TestVMInstall::test_apply_and_check_work FAILED\n',
        encoding='utf-8',
    )
    return log


def _a_record_with_a_baseline_run(candidate: str, harness: str, baseline: str) -> ReleaseRecord:
    """A record whose vm suite failed, with a baseline and a harness."""
    data = _a_baseline_about(
        _valid_data(candidate, 'candidate/test'),
        'tests/test_vm_install.py::TestVMInstall::test_apply_and_check_work',
    )
    data['verification_commit'] = harness
    data['baseline']['commit'] = baseline
    return ReleaseRecord.model_validate(data)


def test_a_baseline_run_that_names_its_commits_is_accepted(baseline_history, tmp_path):
    """The baseline log names the baseline it reproduces and the checkout it
    ran in, and git says the checkout holds that product and that harness."""
    repo, baseline, candidate, checkout, harness = baseline_history
    log = _the_baseline_log(tmp_path, baseline, checkout)
    record = _a_record_with_a_baseline_run(candidate, harness, baseline)
    check_baseline_provenance(record, repo, log)


def test_a_baseline_log_without_a_provenance_is_refused(baseline_history, tmp_path):
    """A log that does not say which baseline it reproduces proves nothing:
    any log with the same test names would do."""
    repo, baseline, candidate, _checkout, harness = baseline_history
    log = tmp_path / LOGS_DIRNAME / 'baseline-vm.txt'
    log.parent.mkdir()
    log.write_text(
        'tests/test_vm_install.py::TestVMInstall::test_apply_and_check_work FAILED\n',
        encoding='utf-8',
    )
    record = _a_record_with_a_baseline_run(candidate, harness, baseline)
    with pytest.raises(EvidenceError, match='does not say which baseline'):
        check_baseline_provenance(record, repo, log)


def test_a_baseline_log_that_names_another_baseline_is_refused(baseline_history, tmp_path):
    """The log reproduces one baseline; the record names another. The two
    have to be the same."""
    repo, baseline, candidate, checkout, harness = baseline_history
    other = _commit(repo, 'another baseline', {'docs/other.md': 'another\n'})
    log = _the_baseline_log(tmp_path, other, checkout)
    record = _a_record_with_a_baseline_run(candidate, harness, baseline)
    with pytest.raises(EvidenceError, match='reproduces'):
        check_baseline_provenance(record, repo, log)


def test_a_baseline_run_of_another_product_is_refused(baseline_history, tmp_path):
    """The checkout the baseline ran in must hold the baseline product, or
    the baseline is a run of something else."""
    repo, baseline, candidate, _checkout, harness = baseline_history
    other_product = _commit(repo, 'another product', {'src/agent_isolation/cli.py': 'another product\n'})
    log = _the_baseline_log(tmp_path, baseline, other_product)
    record = _a_record_with_a_baseline_run(candidate, harness, baseline)
    with pytest.raises(EvidenceError, match='did not test the baseline product'):
        check_baseline_provenance(record, repo, log)


def test_a_baseline_run_with_another_harness_is_refused(baseline_history, tmp_path):
    """The baseline must have been judged by the harness the record names:
    the failure it matches is a failure that harness saw."""
    repo, baseline, candidate, checkout, harness = baseline_history
    other_harness = _commit(repo, 'another harness', {'tests/test_vm_install.py': 'another test\n'})
    log = _the_baseline_log(tmp_path, baseline, checkout)
    record = _a_record_with_a_baseline_run(candidate, harness, baseline)
    record.verification_commit = other_harness
    with pytest.raises(EvidenceError, match='ran with a different harness'):
        check_baseline_provenance(record, repo, log)


def test_a_baseline_run_in_another_checkout_is_refused(baseline_history, tmp_path):
    """A checkout this one does not have cannot be checked, so the baseline
    cannot be vouched for here."""
    repo, baseline, candidate, _checkout, harness = baseline_history
    log = _the_baseline_log(tmp_path, baseline, 'f' * 40)
    record = _a_record_with_a_baseline_run(candidate, harness, baseline)
    with pytest.raises(EvidenceError, match='not in this checkout'):
        check_baseline_provenance(record, repo, log)


def test_a_baseline_run_in_a_dirty_tree_is_refused(baseline_history, tmp_path):
    """A run from a dirty tree is not a run of any commit."""
    repo, baseline, candidate, checkout, harness = baseline_history
    log = _the_baseline_log(tmp_path, baseline, checkout, tree='dirty')
    record = _a_record_with_a_baseline_run(candidate, harness, baseline)
    with pytest.raises(EvidenceError, match='dirty tree'):
        check_baseline_provenance(record, repo, log)


def test_the_baseline_provenance_is_read_back_from_the_log(tmp_path):
    log = _the_baseline_log(tmp_path, 'a' * 40, 'b' * 40)
    assert read_the_baseline_run(log) == ('a' * 40, 'b' * 40, 'clean')


def test_a_baseline_log_is_not_the_log_of_a_suite_run(tmp_path):
    """The two lines are told apart: a baseline run names a baseline, and a
    suite run does not."""
    log = tmp_path / 'baseline-vm.txt'
    log.write_text(
        f'release evidence: baseline_commit={"a" * 40} verification_commit={"b" * 40} tree=clean\n',
        encoding='utf-8',
    )
    with pytest.raises(EvidenceError, match='names a baseline'):
        read_the_run(log)


def test_a_log_that_carries_both_lines_is_refused(tmp_path):
    """A log that says both is not a log of one thing."""
    log = tmp_path / 'both.txt'
    log.write_text(
        f'release evidence: baseline_commit={"a" * 40} verification_commit={"b" * 40} tree=clean\n'
        + f'release evidence: verification_commit={"b" * 40} tree=clean\n',
        encoding='utf-8',
    )
    with pytest.raises(EvidenceError, match='names a baseline'):
        read_the_run(log)


def test_a_checkout_without_a_record_is_refused(tmp_path):
    """A gate that finds no record has checked nothing, and says so."""
    repo = tmp_path / 'no-record'
    repo.mkdir()
    with pytest.raises(EvidenceError, match='checked nothing'):
        validate_release_records(repo)


def test_a_checkout_with_an_empty_records_directory_is_refused(tmp_path):
    """An empty directory is the same case: the walk found nothing."""
    repo = tmp_path / 'empty-records'
    (repo / 'docs' / 'releases').mkdir(parents=True)
    with pytest.raises(EvidenceError, match='checked nothing'):
        validate_release_records(repo)


def test_the_records_of_the_repository_are_checked_as_a_whole(records):
    """The set the CI walks is checked, not walked past."""
    checked = validate_release_records(REPO_ROOT)
    assert {record.candidate.tag for record in checked} == {record.candidate.tag for _path, record in records}


def test_the_ci_checks_every_record_it_finds():
    """The CI has to call the gate that refuses an empty set.

    A loop over whatever the directory happens to hold is a loop that holds
    nothing, and it looks exactly like a clean run.
    """
    workflow = (REPO_ROOT / '.github' / 'workflows' / 'tests.yml').read_text(encoding='utf-8')
    assert 'validate_release_records' in workflow
    assert 'glob(' not in workflow

# The history behind a baseline: a chain, and the histories that are not one.


@pytest.fixture
def chain_history(tmp_path):
    """A history with a real chain, a side branch, and room for an orphan.

    Every branch holds the same product and the same harness, so a diff
    cannot tell them apart: only the history can.
    """
    repo = tmp_path / 'chain'
    repo.mkdir()
    run_command(['git', 'init', '-q', '-b', 'main', str(repo)])
    _commit(
        repo,
        'the shared base',
        {
            'src/agent_isolation/cli.py': 'the product\n',
            'tests/test_vm_install.py': 'the test\n',
            'pyproject.toml': '# the project\n',
        },
    )
    run_command(['git', '-C', str(repo), 'checkout', '-q', '-b', 'side'])
    side = _commit(repo, 'the side checkout', {'docs/side.md': 'the side\n'})
    run_command(['git', '-C', str(repo), 'checkout', '-q', 'main'])
    baseline = _commit(repo, 'the baseline product', {'docs/baseline.md': 'the baseline\n'})
    candidate = _commit(repo, 'the candidate commit', {'docs/candidate.md': 'the candidate\n'})
    run_command(['git', '-C', str(repo), 'tag', 'candidate/test'])
    checkout = _commit(repo, 'the checkout the baseline ran in', {'docs/checkout.md': 'the checkout\n'})
    verification = _commit(repo, 'the harness commit', {'docs/harness.md': 'the harness\n'})
    return repo, baseline, candidate, verification, checkout, side


def test_a_chain_of_commits_is_accepted(chain_history, tmp_path):
    """The baseline comes before the checkout, and the checkout comes before
    the harness: that is the chain the record claims."""
    repo, baseline, candidate, verification, checkout, _side = chain_history
    log = _the_baseline_log(tmp_path, baseline, checkout)
    record = _a_record_with_a_baseline_run(candidate, verification, baseline)
    check_baseline_provenance(record, repo, log)


def test_a_baseline_on_a_side_branch_is_refused(chain_history, tmp_path):
    """A checkout on a branch of its own holds the same product and the same
    harness, so a diff would pass it. The history says it is not the chain:
    the baseline is not an ancestor of the checkout."""
    repo, baseline, candidate, verification, _checkout, side = chain_history
    log = _the_baseline_log(tmp_path, baseline, side)
    record = _a_record_with_a_baseline_run(candidate, verification, baseline)
    with pytest.raises(EvidenceError) as failure:
        check_baseline_provenance(record, repo, log)
    assert baseline in str(failure.value)
    assert side in str(failure.value)


def test_a_checkout_after_the_harness_is_refused(chain_history, tmp_path):
    """The checkout that produced the baseline came after the harness, so
    the harness is not in its history: the baseline cannot have been judged
    by that harness."""
    repo, baseline, candidate, verification, _checkout, _side = chain_history
    later = _commit(repo, 'a checkout after the harness', {'docs/later.md': 'the later\n'})
    log = _the_baseline_log(tmp_path, baseline, later)
    record = _a_record_with_a_baseline_run(candidate, verification, baseline)
    with pytest.raises(EvidenceError) as failure:
        check_baseline_provenance(record, repo, log)
    assert later in str(failure.value)
    assert verification in str(failure.value)


def test_a_baseline_from_another_history_is_refused(chain_history, tmp_path):
    """A commit that belongs to no history of this checkout cannot be the
    baseline of a run in it."""
    repo, _baseline, candidate, verification, checkout, _side = chain_history
    run_command(['git', '-C', str(repo), 'checkout', '-q', '--orphan', 'orphan'])
    orphan = _commit(repo, 'a commit from another history', {'docs/orphan.md': 'the orphan\n'})
    run_command(['git', '-C', str(repo), 'checkout', '-q', 'main'])
    log = _the_baseline_log(tmp_path, orphan, checkout)
    record = _a_record_with_a_baseline_run(candidate, verification, orphan)
    with pytest.raises(EvidenceError) as failure:
        check_baseline_provenance(record, repo, log)
    assert orphan in str(failure.value)
    assert checkout in str(failure.value)


def test_git_that_cannot_answer_about_the_history_is_refused(chain_history, tmp_path, monkeypatch):
    """Git that cannot tell whether one commit came before another has not
    confirmed the chain. The refusal says what git said."""
    repo, baseline, candidate, verification, checkout, _side = chain_history
    log = _the_baseline_log(tmp_path, baseline, checkout)
    record = _a_record_with_a_baseline_run(candidate, verification, baseline)
    the_real_git = release_evidence._git

    def a_git_that_cannot_answer(repo_root, *args):
        if args[:1] == ('merge-base',):
            return subprocess.CompletedProcess(
                args=['git', *args], returncode=128, stdout='', stderr='fatal: the history is not here\n'
            )
        return the_real_git(repo_root, *args)

    monkeypatch.setattr(release_evidence, '_git', a_git_that_cannot_answer)
    with pytest.raises(EvidenceError) as failure:
        check_baseline_provenance(record, repo, log)
    assert 'the history is not here' in str(failure.value)
    assert baseline in str(failure.value)


# The inputs of the product: the lock, and the tables of pyproject.toml.

#: A pyproject.toml with a product half and a test half.
PYPROJECT_BEFORE = """[project]
name = "agent-isolation"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["click>=8.1,<9"]

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[dependency-groups]
dev = ["pytest>=8.0"]

[tool.pytest.ini_options]
addopts = "-ra"
"""

PYPROJECT_AFTER_THE_DEPENDENCIES = PYPROJECT_BEFORE.replace(
    'dependencies = ["click>=8.1,<9"]',
    'dependencies = ["click>=8.1,<9", "pyyaml>=6,<7"]',
)

PYPROJECT_AFTER_THE_BACKEND = PYPROJECT_BEFORE.replace(
    'build-backend = "hatchling.build"',
    'build-backend = "setuptools.build_meta"',
)

PYPROJECT_AFTER_THE_PYTEST_SETTINGS = PYPROJECT_BEFORE.replace(
    'addopts = "-ra"',
    'addopts = "-ra --strict-markers"',
)


def _a_history_with_a_checkout(tmp_path, checkout_files):
    """A baseline, a candidate, a checkout and a harness, in one history.

    The checkout is the commit the baseline run happened in, so what it
    holds is what that run really tested.
    """
    repo = tmp_path / 'inputs'
    repo.mkdir()
    run_command(['git', 'init', '-q', '-b', 'main', str(repo)])
    _commit(
        repo,
        'the shared base',
        {
            'src/agent_isolation/cli.py': 'the product\n',
            'tests/test_vm_install.py': 'the test\n',
            'uv.lock': 'version = 1\n',
            'pyproject.toml': PYPROJECT_BEFORE,
        },
    )
    baseline = _commit(repo, 'the baseline product', {'docs/baseline.md': 'the baseline\n'})
    candidate = _commit(repo, 'the candidate commit', {'docs/candidate.md': 'the candidate\n'})
    run_command(['git', '-C', str(repo), 'tag', 'candidate/test'])
    checkout = _commit(repo, 'the checkout the baseline ran in', checkout_files)
    verification = _commit(repo, 'the harness commit', {'docs/harness.md': 'the harness\n'})
    return repo, baseline, candidate, verification, checkout


def test_a_baseline_run_with_another_lock_file_is_refused(tmp_path):
    """The lock is what the install resolves against, so a baseline run
    that changed it did not test the same product."""
    repo, baseline, candidate, verification, checkout = _a_history_with_a_checkout(
        tmp_path,
        {'docs/checkout.md': 'the checkout\n', 'uv.lock': 'version = 2\n'},
    )
    log = _the_baseline_log(tmp_path, baseline, checkout)
    record = _a_record_with_a_baseline_run(candidate, verification, baseline)
    with pytest.raises(EvidenceError, match='did not test the baseline product') as failure:
        check_baseline_provenance(record, repo, log)
    assert 'uv.lock' in str(failure.value)


@pytest.mark.parametrize(
    'the_changed_pyproject',
    [
        pytest.param(PYPROJECT_AFTER_THE_DEPENDENCIES, id='the-runtime-dependencies'),
        pytest.param(PYPROJECT_AFTER_THE_BACKEND, id='the-build-backend'),
    ],
)
def test_a_baseline_run_with_another_product_configuration_is_refused(tmp_path, the_changed_pyproject):
    """The runtime dependencies and the build backend say what the product
    IS, so a baseline run that changed them did not test the same product -
    even though the file itself is the same file the pytest settings live
    in."""
    repo, baseline, candidate, verification, checkout = _a_history_with_a_checkout(
        tmp_path,
        {'docs/checkout.md': 'the checkout\n', 'pyproject.toml': the_changed_pyproject},
    )
    log = _the_baseline_log(tmp_path, baseline, checkout)
    record = _a_record_with_a_baseline_run(candidate, verification, baseline)
    with pytest.raises(EvidenceError, match='did not test the baseline product') as failure:
        check_baseline_provenance(record, repo, log)
    assert 'pyproject.toml' in str(failure.value)


def test_a_baseline_run_with_another_pytest_configuration_is_accepted(tmp_path):
    """The pytest settings say how the tests are RUN, not what they test:
    a baseline run that changed them tested the same product, and the
    harness is compared with the harness, not with the baseline."""
    repo, baseline, candidate, verification, checkout = _a_history_with_a_checkout(
        tmp_path,
        {'docs/checkout.md': 'the checkout\n', 'pyproject.toml': PYPROJECT_AFTER_THE_PYTEST_SETTINGS},
    )
    log = _the_baseline_log(tmp_path, baseline, checkout)
    record = _a_record_with_a_baseline_run(candidate, verification, baseline)
    check_baseline_provenance(record, repo, log)


