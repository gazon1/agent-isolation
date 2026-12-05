"""The release evidence: what a release candidate claims, and what is checked.

A release record is a CLAIM: "this commit passed this suite, here is the log".
The record lives in YAML (`docs/releases/*.yaml`), because a record a machine
has to check is a data structure, and Markdown is a presentation for a human.
`docs/release-checklist.md` is the process that produces a record; nothing
here parses it.

Three levels, deliberately apart, so a failure names the contract that broke:

* SCHEMA — the shape of the record: field names, types, enumerations, the
  full length of a commit SHA, and the fields a given result needs.
  `pydantic.ValidationError`.
* EVIDENCE — the claims that point at the world: a log that exists, is a
  regular file, is not empty, stays inside the logs directory and says which
  checkout produced it; a tag that points at the commit the suites ran
  against; a harness commit that comes after the candidate and changed
  nothing but the evidence. `EvidenceError`.
* POLICY — whether the recorded decision may follow from the results.
  `ReleasePolicyError`.

The three suites are independent: a container PASS is not a VM PASS, and a VM
PASS is not a process-runner PASS. That is why they are three fields and not
one.

There is one entry point: `validate_release_record(path, repo_root)` runs the
whole check, in the order a reader meets the record, and returns the record it
checked. The individual checks stay public, because a unit test wants to break
one thing at a time.
"""

import datetime
import json
import pathlib
import re
import subprocess
import tomllib
from enum import StrEnum
from typing import Annotated, Literal

import yaml
from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field, field_validator, model_validator

from support.proc import CommandTimeout, run_command

#: The schema this module understands. A record with another number is refused
#: rather than guessed at.
SCHEMA_VERSION = 1

#: The suites every record must carry, each with its own result.
REQUIRED_SUITES = ('container', 'vm', 'process_runner')

#: A commit is named in full. A short prefix is an abbreviation, and an
#: abbreviation is not an identity.
FULL_SHA = re.compile(r'\A[0-9a-f]{40}\Z')

#: The directory the logs live in, relative to the records directory.
LOGS_DIRNAME = 'logs'

#: The tag PyYAML gives a merge key.
MERGE_TAG = 'tag:yaml.org,2002:merge'

#: A result line in a verbose pytest log: the test id, and what came of it.
PYTEST_RESULT = re.compile(r'^(?P<id>\S+::\S+)\s+(?P<status>PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)\b')

#: The paths that may change between the candidate and the harness commit:
#: the tests and the release tooling, the documentation, the logs, and the CI
#: workflow that checks them - the gate is part of the evidence, not of the
#: product. The product is everything else, and a product that changed after
#: the candidate is not the product the suites judged.
ALLOWED_DIFF_PATHS = ('tests/', 'docs/', '.github/workflows/')

#: The paths that hold the PRODUCT: the thing the suites judge. A change to
#: one of them is a change to the product, wherever the file was moved to.
#: The lock belongs here: the suite installs what the lock pins, so a
#: different lock is a different product to install.
PRODUCT_PATHS = ('src/', 'install.sh', 'ansible/', 'uv.lock')

#: The paths that hold the TEST HARNESS: the tests. Two checkouts that agree
#: on these agree on the harness that judged them. The pytest configuration
#: is harness too, but it lives in pyproject.toml, which is not one path of
#: one meaning - see the tables below.
HARNESS_PATHS = ('tests/',)

#: The file that holds the settings of both the product and the tests.
PYPROJECT = 'pyproject.toml'

#: The tables of pyproject.toml that say what the product IS: the runtime
#: dependencies, the build backend and the build settings. A baseline run
#: that changed one of them did not test the same product.
PRODUCT_TOML = (('project',), ('build-system',), ('tool', 'hatch'))

#: The tables of pyproject.toml that say how the TESTS are run: the pytest
#: settings and the dependency groups the tests are installed with. Changing
#: them changes the harness, not the product.
HARNESS_TOML = (('tool', 'pytest'), ('dependency-groups',))

#: The line a run's log carries, so the log says which checkout produced it.
PROVENANCE_LINE = re.compile(
    r'^release evidence: verification_commit=(?P<commit>[0-9a-f]{40}) tree=(?P<tree>clean|dirty)$',
    re.MULTILINE,
)

#: The line a BASELINE run's log carries: the baseline it reproduces and the
#: checkout it ran in. A baseline is a claim about two commits, so its log
#: names both.
BASELINE_PROVENANCE_LINE = re.compile(
    r'^release evidence: baseline_commit=(?P<baseline>[0-9a-f]{40}) '
    r'verification_commit=(?P<commit>[0-9a-f]{40}) tree=(?P<tree>clean|dirty)$',
    re.MULTILINE,
)


def _not_blank(value: str) -> str:
    """A string that carries something: "   " is not a value."""
    if not value.strip():
        raise ValueError('must not be blank')
    return value


#: A string field that must carry text, not just length.
Text = Annotated[str, AfterValidator(_not_blank)]


def _the_schema_version(value: object) -> object:
    """The schema version, as an int and only that.

    A version of "1" or True is not the version 1, and a record that means
    something else by that field is a record this module cannot read.
    """
    if isinstance(value, bool) or not isinstance(value, int) or value != SCHEMA_VERSION:
        raise ValueError(f'schema_version must be the integer {SCHEMA_VERSION}, got {value!r}')
    return value


#: The schema version, exactly: the one this module understands, and nothing
#: that merely looks like it.
SchemaVersion = Annotated[Literal[SCHEMA_VERSION], BeforeValidator(_the_schema_version)]


class _StrictLoader(yaml.SafeLoader):
    """A safe loader that refuses a key written twice.

    PyYAML keeps the LAST value of a repeated key and says nothing, so a
    record with a duplicated field would read as if the duplicate were not
    there. A record is a claim; a claim written twice is a mistake worth
    naming.
    """


def _construct_mapping(loader: yaml.Loader, node: yaml.MappingNode, deep: bool = False) -> dict:
    """Build a mapping, and refuse a key that appears more than once.

    A merge key is not a key: it is a way of bringing in the keys of another
    mapping, and PyYAML expands it. So the duplicates are looked for in the
    keys the file actually spells out, and a merge that overrides a key is
    legal YAML and is not a duplicated key.

    The expansion happens AFTER the check, because expanding first would put
    the merged keys into the mapping and make a merged key that an explicit
    key overrides look like a duplicate.
    """
    seen: set = set()
    for key_node, _value_node in node.value:
        if key_node.tag == MERGE_TAG:
            continue
        key = loader.construct_object(key_node, deep=deep)
        try:
            already = key in seen
        except TypeError:
            continue
        if already:
            raise yaml.constructor.ConstructorError(
                'while constructing a mapping',
                node.start_mark,
                f'found duplicate key {key!r}',
                key_node.start_mark,
            )
        seen.add(key)
    loader.flatten_mapping(node)
    return loader.construct_mapping(node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


class SuiteResult(StrEnum):
    """What a suite did. NOT_RUN is a result, not a pass."""

    PASS = 'PASS'
    FAIL = 'FAIL'
    NOT_RUN = 'NOT_RUN'


class Decision(StrEnum):
    """What was decided about the candidate."""

    RELEASED = 'RELEASED'
    HELD = 'HELD'


class EvidenceError(Exception):
    """A claim that does not hold against the filesystem or against git."""


class ReleasePolicyError(Exception):
    """A decision that may not follow from the recorded results."""


class Candidate(BaseModel):
    """The commit the suites ran against, and the tag that names it."""

    model_config = ConfigDict(extra='forbid')

    commit: str
    tag: Text = Field(min_length=1)
    date: datetime.date

    @field_validator('commit')
    @classmethod
    def _full_sha(cls, value: str) -> str:
        if not FULL_SHA.match(value):
            raise ValueError(f'commit must be a full 40 character SHA, got {value!r}')
        return value


class HostEnvironment(BaseModel):
    """The host the suites ran on. The versions are what a reader needs to
    decide whether the run says anything about their own machine."""

    model_config = ConfigDict(extra='forbid')

    host_os: Text = Field(min_length=1)
    kernel: Text = Field(min_length=1)
    docker_version: Text = Field(min_length=1)
    qemu_version: Text = Field(min_length=1)


class SuiteEnvironment(BaseModel):
    """What the suite ran against: the image, its distro, and the toolchain."""

    model_config = ConfigDict(extra='forbid')

    image: Text = Field(min_length=1)
    distribution: Text = Field(min_length=1)
    versions: Text = Field(min_length=1)


class Suite(BaseModel):
    """One suite's result. What it needs depends on the result.

    A PASS and a FAIL are statements about a run that happened, so they carry
    the command, the environment, the date, the duration and the log. A NOT
    RUN never ran, so it carries a reason and an accepted risk instead. The
    fields are optional here and required THERE, because which one applies
    depends on the result.
    """

    model_config = ConfigDict(extra='forbid')

    result: SuiteResult
    command: Text | None = None
    environment: SuiteEnvironment | None = None
    date: datetime.date
    duration_seconds: int | None = Field(default=None, ge=0)
    log: Text | None = None
    reason: Text | None = None
    accepted_risk: Text | None = None

    @model_validator(mode='after')
    def _the_result_decides_the_fields(self) -> 'Suite':
        """A run that happened carries what it ran; a run that did not carries why.

        Both ways round. A PASS or a FAIL carries the command, the
        environment, the duration and the log, and carries NO reason: a run
        that happened was not a risk somebody accepted. A NOT RUN carries a
        reason and an accepted risk, and carries NO command, environment,
        duration or log: a suite that never ran has no command to report
        and no log to point at.
        """
        if self.result in (SuiteResult.PASS, SuiteResult.FAIL):
            missing = [
                name
                for name in ('command', 'environment', 'duration_seconds', 'log')
                if getattr(self, name) is None
            ]
            if missing:
                raise ValueError(f'{self.result.value} needs ' + ', '.join(missing))
            forbidden = [
                name
                for name in ('reason', 'accepted_risk')
                if getattr(self, name) is not None
            ]
            if forbidden:
                raise ValueError(f'{self.result.value} must not carry ' + ', '.join(forbidden))
            return self
        forbidden = [
            name
            for name in ('command', 'environment', 'duration_seconds', 'log')
            if getattr(self, name) is not None
        ]
        if forbidden:
            raise ValueError('NOT_RUN must not carry ' + ', '.join(forbidden))
        missing = [name for name in ('reason', 'accepted_risk') if getattr(self, name) is None]
        if missing:
            raise ValueError('NOT_RUN needs ' + ', '.join(missing))
        return self


class Suites(BaseModel):
    """The three independent suites. Extra is forbidden: a suite that is not
    named here is not part of the gate."""

    model_config = ConfigDict(extra='forbid')

    container: Suite
    vm: Suite
    process_runner: Suite


class Baseline(BaseModel):
    """A run of the same suite on an earlier commit, kept to show that a
    failure is not new. It is evidence about the failure, never a substitute
    for a passing candidate.

    A baseline is about a FAILURE: it says which suite failed, and the
    failures that matched. A baseline that does not say so proves nothing,
    so the result is a FAIL and the matching failures are not empty.
    """

    model_config = ConfigDict(extra='forbid')

    commit: str
    suite: Literal['container', 'vm', 'process_runner']
    result: SuiteResult
    log: Text = Field(min_length=1)
    matching_failures: list[Text] = Field(min_length=1)
    note: Text | None = None

    @field_validator('commit')
    @classmethod
    def _full_sha(cls, value: str) -> str:
        if not FULL_SHA.match(value):
            raise ValueError(f'baseline commit must be a full 40 character SHA, got {value!r}')
        return value

    @field_validator('result')
    @classmethod
    def _a_baseline_is_a_failure(cls, value: SuiteResult) -> SuiteResult:
        if value is not SuiteResult.FAIL:
            raise ValueError('a baseline is evidence that a failure is not new, so its result must be FAIL')
        return value


class Release(BaseModel):
    """The decision, and why."""

    model_config = ConfigDict(extra='forbid')

    decision: Decision
    reason: Text | None = None


class ReleaseRecord(BaseModel):
    """A whole release record: one candidate, three suites, one decision.

    The record names TWO commits, because the evidence is about two things.
    `candidate.commit` is the product the suites ran against.
    `verification_commit` is the checkout the suites ran FROM: the
    harness, the fixtures and the subprocess helper that produced the
    evidence. A harness is not a constant: it changes, and a PASS means
    something else once it has changed, so the record says which version
    of it said PASS.
    """

    model_config = ConfigDict(extra='forbid')

    schema_version: SchemaVersion
    candidate: Candidate
    verification_commit: str
    environment: HostEnvironment
    suites: Suites
    baseline: Baseline | None = None
    release: Release
    notes: Text | None = None

    @field_validator('verification_commit')
    @classmethod
    def _full_sha(cls, value: str) -> str:
        if not FULL_SHA.match(value):
            raise ValueError(f'verification_commit must be a full 40 character SHA, got {value!r}')
        return value

    @model_validator(mode='after')
    def _the_baseline_is_about_this_candidate(self) -> 'ReleaseRecord':
        """The baseline is another run, of another commit, of a named suite.

        The suite it names is one of the three the record carries, so the
        baseline and the candidate are talking about the same contract. The
        baseline is a DIFFERENT run: another commit, and another log.

        And it is about a failure the candidate HAS: a baseline that says
        the vm suite failed before too, while the candidate's vm suite
        passed, proves nothing, and the record may not say it.
        """
        baseline = self.baseline
        if baseline is None:
            return self
        if baseline.commit == self.candidate.commit:
            raise ValueError('the baseline commit must be another commit than the candidate')
        candidate = getattr(self.suites, baseline.suite)
        if candidate.result is not SuiteResult.FAIL:
            raise ValueError(
                f'the baseline claims a {baseline.suite} failure, but the candidate '
                f'{baseline.suite} suite is {candidate.result.value}'
            )
        candidate_log = candidate.log
        if candidate_log is not None and candidate_log == baseline.log:
            raise ValueError('the baseline log is the candidate log: a baseline is another run')
        return self


def _load_yaml(path: pathlib.Path) -> object:
    """The file as data, with a key written twice refused.

    A file that is not YAML raises `yaml.YAMLError`, and so does a file with
    a duplicate key.
    """
    return yaml.load(path.read_text(encoding='utf-8'), Loader=_StrictLoader)


def load_release_record(path: pathlib.Path) -> ReleaseRecord:
    """Read one record and check its shape.

    A file that is not YAML raises `yaml.YAMLError`; a file that is YAML but
    not a record raises `pydantic.ValidationError`.
    """
    return ReleaseRecord.model_validate(_load_yaml(path))


def check_logs_directory(records_dir: pathlib.Path) -> None:
    """The records directory and the logs directory must be real directories.

    A symlinked logs/ would move the boundary with it, so every log inside
    it would look like it stays inside the records. The directory is
    therefore checked on its own, not only when a log is looked up: a
    record whose suites all say NOT_RUN points at no log at all, and the
    boundary may not be a symlink there either.

    The boundary is counted FROM the records directory, so that directory is
    checked too: a symlinked records/ would move the whole boundary with
    it, and every log inside it would look like it stayed inside.
    """
    if records_dir.is_symlink():
        raise EvidenceError(f'{records_dir.name}/ must be a real directory, not a symlink')
    if not records_dir.is_dir():
        raise EvidenceError(f'{records_dir.name}/ is not a directory')
    logs_root = records_dir / LOGS_DIRNAME
    if logs_root.is_symlink():
        raise EvidenceError(f'{LOGS_DIRNAME}/ must be a real directory, not a symlink')
    if not logs_root.is_dir():
        raise EvidenceError(f'{LOGS_DIRNAME}/ is not a directory')


def check_records_directory(records_dir: pathlib.Path, repo_root: pathlib.Path) -> None:
    """The records directory must be the one this checkout has.

    A record is read from docs/releases/ of the checkout that reads it. A
    symlinked docs/ or a symlinked docs/releases/ would move the whole
    boundary with it, so a record could be read from a directory that only
    looks like the one - and a record kept somewhere else is not this
    checkout's record at all. The directory is therefore checked by its
    type and by its place, before anything inside it is read.
    """
    if records_dir.is_symlink():
        raise EvidenceError(f'{records_dir.name}/ must be a real directory, not a symlink')
    if not records_dir.is_dir():
        raise EvidenceError(f'{records_dir.name}/ is not a directory')
    docs = repo_root / 'docs'
    if docs.is_symlink():
        raise EvidenceError('docs/ must be a real directory, not a symlink')
    expected = docs / 'releases'
    if records_dir.resolve() != expected.resolve():
        raise EvidenceError(
            f'a record lives in docs/releases/ of this checkout, not in {records_dir}'
        )


def resolve_log(records_dir: pathlib.Path, value: str) -> pathlib.Path:
    """The log a record points at, proven to be inside the logs directory.

    The logs directory itself is checked BEFORE it is resolved: a symlinked
    logs directory would otherwise become the boundary, and every log inside
    it would look like it stays inside the records. A log inside it may not
    be a symlink out of it either.

    The path is resolved before it is compared, so a symlink inside the
    directory that points out of it is refused too. A record may not point at
    a file it kept somewhere else, and it may not point at nothing.
    """
    check_logs_directory(records_dir)
    logs_dir = (records_dir / LOGS_DIRNAME).resolve()
    pure = pathlib.PurePosixPath(value)
    if pure.is_absolute():
        raise EvidenceError(f'log path must be relative to the records directory, got {value!r}')
    if '..' in pure.parts:
        raise EvidenceError(f'log path must not climb out of the logs directory, got {value!r}')
    target = (records_dir / pure).resolve()
    if not target.is_relative_to(logs_dir):
        raise EvidenceError(f'log path must stay inside {LOGS_DIRNAME}/, got {value!r}')
    if not target.exists():
        raise EvidenceError(f'log {value!r} does not exist')
    if not target.is_file():
        raise EvidenceError(f'log {value!r} is not a regular file')
    if target.stat().st_size == 0:
        raise EvidenceError(f'log {value!r} is empty')
    return target


def check_suite_evidence(name: str, suite: Suite, records_dir: pathlib.Path) -> pathlib.Path | None:
    """What one suite's result must be able to point at.

    PASS and FAIL are both statements about a run that happened, so both need
    a log that exists and is not empty. NOT RUN never ran, so it points at
    no log; what it carries instead is part of the record's shape, and the
    schema has already said it is there.

    The log it points at is returned, so the caller does not have to look it
    up a second time.
    """
    if suite.result in (SuiteResult.PASS, SuiteResult.FAIL):
        if suite.log is None:
            raise EvidenceError(f'{name}: {suite.result.value} needs a retained log')
        return resolve_log(records_dir, suite.log)
    return None


def _head_commit(repo_root: pathlib.Path) -> str:
    """The commit the checkout is at, named in full.

    An abbreviation is not an identity, so the full SHA is what a run
    carries.
    """
    result = _git(repo_root, 'rev-parse', 'HEAD')
    if result.returncode != 0:
        raise EvidenceError(f'the checkout has no commit to name: {result.stderr.strip()}')
    return result.stdout.strip()


def _uncommitted(repo_root: pathlib.Path) -> bool:
    """Whether the checkout holds changes that are not committed.

    A run from a dirty tree is not a run of any commit: the files on the
    disk are not the files of the commit.
    """
    result = _git(repo_root, 'status', '--porcelain')
    return bool(result.stdout.strip())


def describe_the_run(repo_root: pathlib.Path, baseline_commit: str | None = None) -> str:
    """The line a run's log carries: which checkout produced it.

    The commit is the one the checkout is at, and the tree says whether
    anything in it was uncommitted. The caller asks git BEFORE the run, so
    the line describes the run and not the state the run left behind.

    A BASELINE run names two commits: the baseline it reproduces and the
    checkout it ran in. The gate asks git about both.
    """
    commit = _head_commit(repo_root)
    tree = 'dirty' if _uncommitted(repo_root) else 'clean'
    if baseline_commit is None:
        return f'release evidence: verification_commit={commit} tree={tree}'
    return f'release evidence: baseline_commit={baseline_commit} verification_commit={commit} tree={tree}'


def read_the_run(log: pathlib.Path) -> tuple[str, str]:
    """What a log says about the checkout that produced it.

    The commit and the tree. A log that says nothing is refused here: a
    log that does not say where it came from cannot be tied to a harness.
    """
    text = log.read_text(encoding='utf-8', errors='replace')
    if BASELINE_PROVENANCE_LINE.search(text):
        raise EvidenceError(f'the log {log.name} names a baseline, so it is not the log of a suite run')
    found = PROVENANCE_LINE.findall(text)
    if not found:
        raise EvidenceError(f'the log {log.name} does not say which checkout produced it')
    commits = {commit for commit, _tree in found}
    trees = {tree for _commit, tree in found}
    if len(commits) > 1 or len(trees) > 1:
        raise EvidenceError(f'the log {log.name} says more than one checkout produced it')
    return found[0]


def read_the_baseline_run(log: pathlib.Path) -> tuple[str, str, str]:
    """What a baseline log says: the baseline, the checkout, the tree.

    A baseline log that does not say which baseline it reproduces cannot be
    tied to one, and a log that says two different baselines is not a run
    of anything in particular.
    """
    text = log.read_text(encoding='utf-8', errors='replace')
    found = BASELINE_PROVENANCE_LINE.findall(text)
    if not found:
        raise EvidenceError(f'the baseline log {log.name} does not say which baseline it reproduces')
    if len({(baseline, commit, tree) for baseline, commit, tree in found}) > 1:
        raise EvidenceError(f'the baseline log {log.name} says more than one baseline produced it')
    return found[0]


def check_run_provenance(record: ReleaseRecord, name: str, log: pathlib.Path) -> None:
    """The log must say which checkout produced it, and it must be the one
    the record names.

    A record that names a harness commit is a DECLARATION; the log is the
    FACT. The two are compared here, so a record cannot claim a harness
    that did not produce the evidence.
    """
    commit, tree = read_the_run(log)
    if tree != 'clean':
        raise EvidenceError(f'{name}: the run was made in a dirty tree, so it is not a run of a commit')
    if commit != record.verification_commit:
        raise EvidenceError(
            f'{name}: the log says the run was made at {commit}, '
            f'not at the harness commit {record.verification_commit} the record names'
        )

def check_filesystem_evidence(record: ReleaseRecord, records_dir: pathlib.Path) -> None:
    """Every claim in the record that points at a file.

    The logs are claims about the filesystem: that they are there, that they
    stay inside the records directory, that each of them says which checkout
    produced it, and that the failures a baseline claims to match really
    failed in both logs.
    """
    check_logs_directory(records_dir)
    for name in REQUIRED_SUITES:
        log = check_suite_evidence(name, getattr(record.suites, name), records_dir)
        if log is not None:
            check_run_provenance(record, name, log)
    if record.baseline is not None:
        check_matching_failures(record, records_dir)


def check_git_evidence(record: ReleaseRecord, repo_root: pathlib.Path) -> None:
    """Every claim in the record that points at the history.

    The candidate, the harness commit and the baseline commit are claims
    about the checkout: that the tag names the candidate, that the harness
    comes after it and changed nothing but the evidence, and that the
    baseline comes before it.
    """
    check_candidate_identity(record, repo_root)
    check_verification_identity(record, repo_root)
    if record.baseline is not None:
        check_baseline_identity(record, repo_root)


def check_evidence(record: ReleaseRecord, records_dir: pathlib.Path, repo_root: pathlib.Path) -> None:
    """Every claim in the record that points at the world.

    The logs are claims about the filesystem, the commits are claims about
    the checkout. A claim the checkout cannot answer is a failure here: the
    gate refuses a record it cannot vouch for.
    """
    check_filesystem_evidence(record, records_dir)
    check_git_evidence(record, repo_root)
    if record.baseline is not None:
        check_baseline_provenance(record, repo_root, resolve_log(records_dir, record.baseline.log))


def check_matching_failures(record: ReleaseRecord, records_dir: pathlib.Path) -> None:
    """Each matching failure must fail in BOTH logs.

    A baseline says: this failure was there before. That is a claim about
    TWO logs, so it is checked against two logs - the candidate's suite log
    and the baseline log. A name that is in one log only, or in neither, is
    not a matching failure: it is an invented one, and a record that carries
    it proves nothing.
    """
    baseline = record.baseline
    if baseline is None:
        return
    candidate_suite = getattr(record.suites, baseline.suite)
    if candidate_suite.log is None:
        raise EvidenceError(f'the candidate {baseline.suite} suite has no log to compare with the baseline')
    candidate_log = resolve_log(records_dir, candidate_suite.log)
    baseline_log = resolve_log(records_dir, baseline.log)
    candidate = _pytest_outcomes(candidate_log.read_text(encoding='utf-8', errors='replace'))
    before = _pytest_outcomes(baseline_log.read_text(encoding='utf-8', errors='replace'))
    for name in baseline.matching_failures:
        for label, outcomes in (('candidate', candidate), ('baseline', before)):
            status = outcomes.get(name)
            if status is None:
                raise EvidenceError(f'the matching failure {name!r} is not in the {label} log')
            if status not in ('FAILED', 'ERROR'):
                raise EvidenceError(
                    f'the matching failure {name!r} is {status} in the {label} log, not a failure'
                )


def _pytest_outcomes(text: str) -> dict[str, str]:
    """What each test in a pytest log ended up as.

    A verbose pytest log carries the id and the result of every test, so
    the log itself says which tests failed: a name that is not in the log
    did not fail in it.
    """
    outcomes = {}
    for line in text.splitlines():
        match = PYTEST_RESULT.match(line.strip())
        if match is not None:
            outcomes[match.group('id')] = match.group('status')
    return outcomes


def check_release_policy(record: ReleaseRecord) -> None:
    """The decision must follow from the results.

    RELEASED means every suite passed. A FAIL is a failure, and a NOT RUN is
    an uncovered risk: neither may be released. HELD is always allowed, but it
    is a decision somebody made, so it carries a reason.
    """
    results = {name: getattr(record.suites, name).result for name in REQUIRED_SUITES}
    if record.release.decision is Decision.RELEASED:
        not_passed = sorted(name for name, result in results.items() if result is not SuiteResult.PASS)
        if not_passed:
            raise ReleasePolicyError(f'RELEASED while {", ".join(not_passed)} did not pass')
        return
    if not record.release.reason:
        raise ReleasePolicyError('HELD needs a reason')


def _git(repo_root: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return run_command(['git', '-C', str(repo_root), *args], timeout=30, check=False)


def _changed_paths(repo_root: pathlib.Path, before: str, after: str) -> list[str]:
    """The paths that differ between two commits.

    Renames are NOT detected: with --no-renames git reports the file that
    went away and the file that appeared, so a product file that was MOVED
    into the tests directory is still a change of the product.
    """
    result = _git(repo_root, 'diff', '--no-renames', '--name-only', before, after)
    if result.returncode != 0:
        raise EvidenceError(
            f'git could not be asked what changed between {before} and {after}: {result.stderr.strip()}'
        )
    return [changed for changed in result.stdout.splitlines() if changed.strip()]


def _pyproject_sections(
    repo_root: pathlib.Path, commit: str, sections: tuple[tuple[str, ...], ...]
) -> str:
    """The named tables of pyproject.toml, as git holds them at a commit.

    A file that is not there is an empty set of tables, and a file that is
    not TOML is compared as it is. Either way a difference is a difference,
    and only the tables that were asked for are looked at: the product
    tables and the test tables live in one file, and one file is not one
    meaning.
    """
    result = _git(repo_root, 'show', f'{commit}:{PYPROJECT}')
    if result.returncode != 0:
        return '{}'
    try:
        data = tomllib.loads(result.stdout)
    except tomllib.TOMLDecodeError:
        return result.stdout
    picked = {}
    for section in sections:
        node = data
        for key in section:
            node = node.get(key) if isinstance(node, dict) else None
            if node is None:
                break
        picked['.'.join(section)] = node
    return json.dumps(picked, sort_keys=True)


def describe_candidate_identity(record: ReleaseRecord, repo_root: pathlib.Path) -> str | None:
    """Why the checkout cannot vouch for the candidate, or None when it can.

    This is the diagnosis, not the gate: it reports instead of refusing, so a
    contributor without the tag can still see what is missing. It never
    raises — a checkout that answers is answered here, and the answer is
    part of the sentence.
    """
    if not (repo_root / '.git').exists():
        return f'{repo_root} is not a git checkout, so the tag cannot be resolved here'
    commit = record.candidate.commit
    try:
        present = _git(repo_root, 'cat-file', '-e', f'{commit}^{{commit}}')
        if present.returncode != 0:
            return f'commit {commit} is not in this checkout, so the candidate identity cannot be checked here'
        tag = record.candidate.tag
        resolved = _git(repo_root, 'rev-parse', '--verify', '--quiet', f'refs/tags/{tag}^{{commit}}')
    except (OSError, CommandTimeout) as error:
        # Git itself could not be run: that is a diagnosis, not a crash.
        return f'git could not be asked about the candidate identity: {error}'
    if resolved.returncode != 0 or not resolved.stdout.strip():
        return f'tag {tag!r} is not in this checkout, so the candidate identity cannot be checked here'
    tagged = resolved.stdout.strip()
    if tagged != commit:
        return f'tag {tag!r} points at {tagged}, not at {commit}'
    return None


def check_candidate_identity(record: ReleaseRecord, repo_root: pathlib.Path) -> None:
    """The tag must name the commit the suites ran against.

    A claim that could not be checked is a failure, not a pass: the gate
    refuses a record whose identity this checkout cannot answer.
    """
    problem = describe_candidate_identity(record, repo_root)
    if problem is not None:
        raise EvidenceError(problem)


def check_verification_identity(record: ReleaseRecord, repo_root: pathlib.Path) -> None:
    """The harness commit must be in the checkout, come after the candidate,
    and have changed nothing but the evidence.

    Three claims, three answers.

    The commit is HERE: without it the evidence cannot be read at all.

    The candidate is an ANCESTOR of it: the harness that judged the
    candidate has to be a later state of the same history, not a commit
    from another branch.

    And nothing but the tests, the release tooling, the documentation and
    the logs changed between the two. A product that changed after the
    candidate is not the product the suites judged, so a harness that
    touched it cannot have judged it.
    """
    if not (repo_root / '.git').exists():
        raise EvidenceError(f'{repo_root} is not a git checkout, so the verification commit cannot be resolved here')
    try:
        present = _git(repo_root, 'cat-file', '-e', f'{record.verification_commit}^{{commit}}')
    except (OSError, CommandTimeout) as error:
        raise EvidenceError(f'git could not be asked about the verification commit: {error}') from error
    if present.returncode != 0:
        raise EvidenceError(
            f'verification commit {record.verification_commit} is not in this checkout, '
            'so the evidence cannot be read here'
        )
    candidate = record.candidate.commit
    try:
        ancestry = _git(repo_root, 'merge-base', '--is-ancestor', candidate, record.verification_commit)
    except (OSError, CommandTimeout) as error:
        raise EvidenceError(
            f'git could not be asked whether the verification commit follows the candidate: {error}'
        ) from error
    if ancestry.returncode == 1:
        raise EvidenceError(
            f'verification commit {record.verification_commit} does not come after the candidate commit '
            f'{candidate}, so it is not the harness that judged that candidate'
        )
    if ancestry.returncode != 0:
        raise EvidenceError(
            f'candidate commit {candidate} and verification commit {record.verification_commit} '
            'could not be compared, so the harness cannot be checked here'
        )
    try:
        changed = _changed_paths(repo_root, candidate, record.verification_commit)
    except (OSError, CommandTimeout) as error:
        raise EvidenceError(
            f'git could not be asked what changed between the candidate and the harness: {error}'
        ) from error
    forbidden = sorted(path for path in changed if not path.startswith(ALLOWED_DIFF_PATHS))
    if forbidden:
        raise EvidenceError(
            f'between the candidate {candidate} and the harness {record.verification_commit} '
            'the product changed: ' + ', '.join(forbidden)
        )


def check_baseline_identity(record: ReleaseRecord, repo_root: pathlib.Path) -> None:
    """The baseline commit must be in the checkout, and must come BEFORE the
    candidate.

    A baseline that compares a failure against a commit this checkout does
    not have proves nothing, so the gate asks for the commit to be there.

    And a baseline says "this failure was there before", which is a claim
    about the history: the commit it names has to be an ANCESTOR of the
    commit the suites ran against. A commit from another branch, or a
    commit that comes after the candidate, says nothing about what the
    candidate changed - and a record that reads like evidence of a
    pre-existing failure while comparing unrelated versions is worse than
    no baseline at all.
    """
    baseline = record.baseline
    if baseline is None:
        return
    if not (repo_root / '.git').exists():
        raise EvidenceError(f'{repo_root} is not a git checkout, so the baseline commit cannot be resolved here')
    try:
        present = _git(repo_root, 'cat-file', '-e', f'{baseline.commit}^{{commit}}')
    except (OSError, CommandTimeout) as error:
        raise EvidenceError(f'git could not be asked about the baseline commit: {error}') from error
    if present.returncode != 0:
        raise EvidenceError(f'baseline commit {baseline.commit} is not in this checkout, so it cannot be checked here')
    try:
        ancestry = _git(repo_root, 'merge-base', '--is-ancestor', baseline.commit, record.candidate.commit)
    except (OSError, CommandTimeout) as error:
        raise EvidenceError(f'git could not be asked whether the baseline commit is an ancestor: {error}') from error
    if ancestry.returncode == 0:
        return
    if ancestry.returncode == 1:
        raise EvidenceError(
            f'baseline commit {baseline.commit} is not an ancestor of the candidate commit '
            f'{record.candidate.commit}, so the comparison says nothing about what the candidate changed'
        )
    raise EvidenceError(
        f'baseline commit {baseline.commit} and candidate commit {record.candidate.commit} '
        'could not be compared, so the baseline cannot be checked here'
    )


def check_baseline_provenance(record: ReleaseRecord, repo_root: pathlib.Path, log: pathlib.Path) -> None:
    """The baseline log must name the baseline it reproduces and the checkout
    that produced it, and that checkout must hold the baseline's product and
    the same harness.

    A baseline says two things at once: the failure was there BEFORE the
    candidate, and the harness that saw it there is the harness that judged
    the candidate. The record names the baseline commit, the log says which
    baseline it reproduced and which checkout produced it, and git is asked
    whether that checkout really holds that product and that harness.

    Git is asked about the HISTORY too: the baseline has to be an ancestor
    of the checkout, and the checkout an ancestor of the harness. A diff
    says what the two commits hold; the ancestry says that one really came
    before the other. A diff on its own would let a branch that merely
    looks like the baseline pass, and a history on its own would let a
    checkout that changed the product pass.

    The PRODUCT of the checkout is what the baseline run really tested:
    the source, the installer, the playbooks, the lock the install resolves
    against and the tables of pyproject.toml that say what the product is.
    The HARNESS of the checkout is what judged it: the tests, and the
    tables of pyproject.toml that say how they are run. One file holds
    both, so it is read table by table rather than path by path.

    Without this, any log that happens to carry the same test names would
    do: the baseline would prove nothing about the commit it names.
    """
    baseline = record.baseline
    if baseline is None:
        return
    baseline_commit, checkout_commit, tree = read_the_baseline_run(log)
    if tree != 'clean':
        raise EvidenceError('the baseline run was made in a dirty tree, so it is not a run of a commit')
    if baseline_commit != baseline.commit:
        raise EvidenceError(
            f'the baseline log reproduces {baseline_commit}, not the baseline {baseline.commit} the record names'
        )
    if not (repo_root / '.git').exists():
        raise EvidenceError(f'{repo_root} is not a git checkout, so the baseline run cannot be checked here')
    try:
        present = _git(repo_root, 'cat-file', '-e', f'{checkout_commit}^{{commit}}')
    except (OSError, CommandTimeout) as error:
        raise EvidenceError(f'git could not be asked about the checkout the baseline log names: {error}') from error
    if present.returncode != 0:
        raise EvidenceError(
            f'the checkout {checkout_commit} the baseline log names is not in this checkout, '
            'so the baseline run cannot be checked here'
        )
    try:
        to_the_checkout = _changed_paths(repo_root, baseline.commit, checkout_commit)
        to_the_harness = _changed_paths(repo_root, checkout_commit, record.verification_commit)
        product = [path for path in to_the_checkout if path.startswith(PRODUCT_PATHS)]
        harness = [path for path in to_the_harness if path.startswith(HARNESS_PATHS)]
        if PYPROJECT in to_the_checkout and _pyproject_sections(
            repo_root, baseline.commit, PRODUCT_TOML
        ) != _pyproject_sections(repo_root, checkout_commit, PRODUCT_TOML):
            product.append(f'{PYPROJECT} (the product configuration)')
        if PYPROJECT in to_the_harness and _pyproject_sections(
            repo_root, checkout_commit, HARNESS_TOML
        ) != _pyproject_sections(repo_root, record.verification_commit, HARNESS_TOML):
            harness.append(f'{PYPROJECT} (the test configuration)')
    except (OSError, CommandTimeout) as error:
        raise EvidenceError(f'git could not be asked about the baseline run: {error}') from error
    if product:
        raise EvidenceError(
            'the baseline run did not test the baseline product: ' + ', '.join(sorted(product))
            + f' changed between the baseline {baseline.commit} and the checkout {checkout_commit}'
        )
    if harness:
        raise EvidenceError(
            'the baseline ran with a different harness: ' + ', '.join(sorted(harness))
            + f' changed between the checkout {checkout_commit} and the harness {record.verification_commit}'
        )
    chain = (
        (baseline.commit, checkout_commit, 'the baseline is not in the history of the checkout'),
        (checkout_commit, record.verification_commit, 'the checkout is not in the history of the harness'),
    )
    for earlier, later, reason in chain:
        try:
            ancestry = _git(repo_root, 'merge-base', '--is-ancestor', earlier, later)
        except (OSError, CommandTimeout) as error:
            raise EvidenceError(f'git could not be asked whether {earlier} comes before {later}: {error}') from error
        if ancestry.returncode == 0:
            continue
        if ancestry.returncode == 1:
            raise EvidenceError(f'{reason}: {earlier} does not come before {later}')
        raise EvidenceError(
            f'{earlier} and {later} could not be compared: '
            f'{ancestry.stderr.strip() or f"git exited with {ancestry.returncode}"}'
        )


def validate_release_record(path: pathlib.Path, repo_root: pathlib.Path) -> ReleaseRecord:
    """The one entry point: check a whole record and return it.

    The order is the order a reader meets the record:

    1. the file is a real file, and is YAML, and a key written twice is
       refused;
    2. the shape of the record is the shape it claims to have;
    3. every suite points at a log that is there, and every such log says
       which checkout produced it;
    4. the tag names the commit the suites ran against;
    5. the harness commit the suites ran from is in this checkout, comes
       after the candidate, and changed nothing but the evidence;
    6. the baseline commit, if the record carries one, is in this checkout
       and comes before the candidate, and every failure it claims to match
       fails in both logs;
    7. the decision follows from the results.

    The record is returned, so a caller that got one back holds a checked
    record rather than a promise about one.
    """
    if path.is_symlink():
        raise EvidenceError(f'{path.name} is a symlink: a record is a real file')
    check_records_directory(path.parent, repo_root)
    record = load_release_record(path)
    check_evidence(record, path.parent, repo_root)
    check_release_policy(record)
    return record


def validate_release_records(repo_root: pathlib.Path) -> list[ReleaseRecord]:
    """Every record in this checkout - and there must be one.

    A gate that walks the records it finds checks NOTHING when there are
    none: an empty directory, a directory that is not there, or a record
    that was deleted by accident all look like a clean run. So the set is
    checked before it is walked: a checkout without a record has not been
    checked, and says so.

    This repository carries a record, so an empty set is a mistake here and
    not a state to be tolerated.
    """
    records_dir = repo_root / 'docs' / 'releases'
    paths = sorted(records_dir.glob('*.yaml'))
    if not paths:
        raise EvidenceError(f'no release record in {records_dir}: the gate checked nothing')
    return [validate_release_record(path, repo_root) for path in paths]
