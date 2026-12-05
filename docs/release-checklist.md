# Release verification checklist

The Docker and VM installer suites do not run in ordinary CI — CI has neither
docker nor KVM — so a green CI run says nothing about the privileged paths they
cover. This file is the process that turns those suites into a **reviewable
record** for a release candidate.

The records themselves ARE checked in CI: the workflow validates every record
of the checkout before it runs the tests, and it refuses a checkout that
carries no record at all. A record that is not in the tree is not checked, so
the record and its logs are part of the change and belong in the review.

The record itself is YAML: [`docs/releases/<candidate>.yaml`](releases). A file
a machine has to check is a data structure, and Markdown is a presentation for a
human — so this document is the instruction, and
[`tests/test_release_evidence.py`](../tests/test_release_evidence.py) is the
gate that keeps the instruction honest. Nothing parses this document.

## The run modes

The suites are marked, so the mode is a command rather than a guess. A marker
never STARTS anything: the environment variable is what opts in, so an ordinary
run stays offline and fast.

```console
# every ordinary test — no docker, no KVM
$ uv run pytest -m "not container and not vm"

# the container E2E suite
$ AGENT_ISOLATION_CONTAINER_TEST=1 uv run pytest -m container -v

# the VM E2E suite
$ AGENT_ISOLATION_VM_TEST=1 uv run pytest -m vm -v

# everything, including the heavy suites (where the infrastructure is there)
$ AGENT_ISOLATION_CONTAINER_TEST=1 AGENT_ISOLATION_VM_TEST=1 uv run pytest -v
```

The heavy suites run one after another, never in parallel: they share the host,
and a VM, a docker daemon and the system directories do not parallelise.

For a diagnosis, pytest itself answers — no extra plugin is needed:

```console
$ uv run pytest --collect-only -q      # what would run
$ uv run pytest --durations=20         # what took the time
$ uv run pytest --setup-show           # what each fixture built
$ uv run pytest --lf                   # the failures of the last run
$ uv run pytest --ff                   # the failures of the last run, first
```

## The three rules the record obeys

1. **The three suites are recorded separately.** The container suite, the VM
   suite and the external process-runner contract suite each answer a question
   the others cannot. A container PASS is not a VM PASS, and a VM PASS is not a
   process-runner PASS. A record without one of them is incomplete.
2. **`NOT_RUN` is a result, not a pass.** It carries a reason and an explicit
   acceptance of the remaining risk. A missing runner is reported as
   `NOT_RUN`, never silently as success.
3. **A result needs a log.** `PASS` and `FAIL` are both statements about a run
   that happened, so both point at a log that exists, is not empty and stays
   inside `docs/releases/logs/`. A baseline failure is evidence about a
   failure, never a pass.
4. **The log says which checkout produced it.** Every run writes one line into
   its log — `release evidence: verification_commit=<sha> tree=clean` — and
   the gate compares it with the `verification_commit` the record names. A
   record that names a harness is a declaration; the line in the log is the
   fact, and the two have to be the same.
5. **A baseline log names the baseline it reproduces.** A baseline run writes
   one line into its log — `release evidence: baseline_commit=<sha>
   verification_commit=<sha> tree=clean` — and the gate asks git about both
   commits: the checkout it names has to hold the baseline product and the
   same harness the record names. Without that line, any log that happens to
   carry the same test names would do, and the baseline would prove nothing.
   The product the checkout has to hold includes its INPUTS: the lock and the
   runtime and build tables of `pyproject.toml`. A different lock installs a
   different product, and a different runtime dependency or build backend
   builds a different one.
6. **The baseline sits in a chain.** The commits a baseline names have to
   be in ONE history: the baseline commit an ancestor of the checkout the
   baseline log names, and that checkout an ancestor of the harness commit.
   The gate asks git with `merge-base --is-ancestor`, and git that cannot
   answer is a failure, not a pass. A checkout on a side branch holds the
   same files and passes the diffs alone; only the history says that the
   baseline really came before.
7. **A checkout without a record has not been checked.** CI walks the records
   of the checkout and refuses an empty set: a gate that finds nothing to
   check says so, instead of passing.

## The steps

1. **Choose the candidate.** The commit the suites will run against. Name it in
   full: `git rev-parse <candidate>` gives the 40 character SHA. A short
   prefix is an abbreviation, and an abbreviation is not an identity.
2. **Tag it**, so the record names an object a reviewer can resolve:
   `git tag candidate/<short-sha> <sha>`. The tag and the commit must be the
   same object; the gate checks it.
3. **Run the container suite** and keep its output:

   ```console
   $ AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -v
   ```

   It needs a reachable docker daemon and takes about ten minutes. Keep the
   output of the whole run: the line that says which checkout produced it is
   part of it.
4. **Run the VM suite** and keep its output:

   ```console
   $ AGENT_ISOLATION_VM_TEST=1 pytest tests/test_vm_install.py -v
   ```

   It needs `/dev/kvm`, `qemu-system-x86_64`, `genisoimage` and `ssh`, and
   downloads the guest image once into `~/.cache/isolation-vm/` (about 600 MB,
   digest-verified). It takes about five minutes.
5. **Run the process-runner contract suite** (issue #66) and keep its output.
   While that suite does not exist, record it as `NOT_RUN` with a reason and
   the accepted risk.
6. **Keep the logs and the diagnostics.** The log is part of the result: a
   `PASS` with no retained log is a claim, not evidence. This repository
   ignores `*.log`, so a log kept IN the tree is stored in
   `docs/releases/logs/` with a `.txt` name — a `.log` file would be dropped
   by git and the record would point at nothing.
7. **Write the record** as `docs/releases/<short-sha>.yaml`, using the template
   below. Take the dates, the durations, the commands and the versions from the
   logs you kept, not from memory. The record names TWO commits: the candidate
   the suites ran against, and the checkout they ran FROM — the harness, the
   fixtures and the subprocess helper that produced the evidence. The harness
   changes, and a PASS means something else once it has changed, so the record
   says which version of it said PASS. The harness has to come AFTER the
   candidate in the history, and nothing but the tests, the release tooling,
   the documentation and the logs may have changed between the two: a
   product that changed after the candidate is not the product the suites
   judged.
8. **Check the record locally**: `pytest tests/test_release_evidence.py -v`.
   The gate refuses a record that drops a suite, points at a log that is not
   there, or claims a decision the results do not support.

   The gate itself is one function, `validate_release_record(path, repo_root)`
   in `tests/support/release_evidence.py`. It is the only entry point: it
   checks the whole record and returns it, in this order —

   1. the YAML, with a key written twice refused;
   2. the schema (the shape of the record);
   3. the records directory itself — it must BE the `docs/releases/` of this
      checkout, and neither it nor `docs/` may be a symlink;
   4. the logs each suite points at, and the line in each of them that says
      which checkout produced it;
   5. the tag and the commit, which must be the same object;
   6. the harness commit the suites ran from: it must be in this checkout, it
      must come after the candidate, and nothing but the tests, the release
      tooling, the documentation and the logs may have changed between the
      two;
   7. the baseline commit, when the record carries one: it must be in this
      checkout AND an ancestor of the candidate commit, every failure it
      claims to match must fail in both logs, and the baseline log must name
      the baseline it reproduces and the checkout it ran in — a checkout that
      holds the baseline product and the same harness the record names, and
      that is in the history of that harness: the baseline commit has to be
      an ancestor of the checkout, and the checkout an ancestor of the
      harness; the product that checkout has to hold includes `uv.lock`
      and the runtime and build tables of `pyproject.toml` - the pytest
      settings of the same file are harness;
   8. the decision, against the results it follows from.

   A claim the checkout cannot answer is a failure, not a skip: CI fetches the
   tags and the whole history for exactly this check. The individual checks stay
   public, so a unit test can break one thing at a time.
9. **Decide**: `RELEASED` only when all three suites are `PASS`. Any `FAIL`
   and any `NOT_RUN` mean `HELD`, and a `HELD` carries a reason.
10. **Commit the record with the release.** The record and the logs are added
    after the run, so they cannot change what the tested commit did. The
    tested commit stays reachable under its tag. They are part of the change
    the reviewer reads: a record in another branch is not evidence for this
    one.

If a suite fails on a candidate and the same failure reproduces on an earlier
commit, record that run as a `baseline`: it shows the failure is not new. It
does not make the candidate pass. The earlier commit has to be an ANCESTOR of
the candidate — the gate asks git — so the comparison says something about
what the candidate changed.

The baseline run needs a checkout of its own, and that checkout has to hold
the BASELINE product and the SAME harness the candidate was judged by:
otherwise the comparison is between two different things. And it has to be a
checkout in the HISTORY of the harness, so the three commits form a chain:
the baseline commit, then the checkout the baseline ran in, then the harness.

In practice: keep the harness in two commits — the code and the tests in one,
the documentation of the run in the next — and run the candidate suite from
the second one. The first one holds the same tests and the same product, so
it is the checkout the baseline run uses: check it out beside the repository
and run the suite there with `AGENT_ISOLATION_BASELINE_COMMIT=<baseline sha>`.
The run writes both commits into its log, and the gate checks them against
git.

When the branch merges main before the release, the candidate is the commit
the suites ran on - the merge commit, with the tree both sides agreed on.
The baseline checkout is then a commit that holds the SAME tests as the
harness, because the baseline is reproduced by the same cases, and the same
product as the baseline commit.

## The record

```yaml
schema_version: 1              # the only version this gate understands

candidate:
  # the commit the suites ran against, named in full
  commit: "<40 character SHA>"
  # the tag that names it; the two must be the same object
  tag: "candidate/<short-sha>"
  date: "<YYYY-MM-DD>"

# the commit the suites ran FROM: the checkout with the harness, the fixtures
# and the subprocess helper that produced the evidence. It is another commit
# than the candidate — the candidate is the product, this is the version of
# the tests that judged it — and it must be in the checkout that reads the
# record.
verification_commit: "<40 character SHA>"

environment:
  host_os: "<the host's OS and version>"
  kernel: "<the host's kernel>"
  docker_version: "<the docker the container suite used>"
  qemu_version: "<the qemu the VM suite used>"

suites:
  # A PASS and a FAIL are statements about a run that happened, so they carry
  # the command, the environment, the date, the duration and the log. A NOT_RUN
  # never ran, so it carries the date, a reason and an accepted risk — and no
  # command, no environment, no duration and no log.
  container:
    result: PASS                 # PASS, FAIL or NOT_RUN
    command: "<the command you ran>"
    environment:
      image: "<the container image>"
      distribution: "<its distro and version>"
      versions: "<python, ansible-core, the toolchain>"
    date: "<YYYY-MM-DD>"
    duration_seconds: 0           # the seconds the run took; never negative
    log: "logs/<candidate>-container.txt"
    # a NOT_RUN carries these two instead of the five fields above:
    # reason: "<why it did not run>"
    # accepted_risk: "<who accepted which risk is left uncovered>"

  vm:
    result: PASS                 # PASS, FAIL or NOT_RUN
    command: "<the command you ran>"
    environment:
      image: "<the qcow2 image and its digest>"
      distribution: "<its distro and version>"
      versions: "<python, ansible-core, the toolchain>"
    date: "<YYYY-MM-DD>"
    duration_seconds: 0           # the seconds the run took; never negative
    log: "logs/<candidate>-vm.txt"
    # a NOT_RUN carries these two instead of the five fields above:
    # reason: "<why it did not run>"
    # accepted_risk: "<who accepted which risk is left uncovered>"

  process_runner:
    result: NOT_RUN              # PASS, FAIL or NOT_RUN
    date: "<YYYY-MM-DD>"
    reason: "<why it did not run>"
    accepted_risk: "<who accepted which risk is left uncovered>"
    # a PASS or a FAIL carries these five instead of the three above:
    # command: "<the command you ran>"
    # environment:
    #   image: "<what it ran against>"
    #   distribution: "<its distro and version>"
    #   versions: "<python, ansible-core, the toolchain>"
    # duration_seconds: 0
    # log: "logs/<candidate>-process-runner.txt"

# optional: the same suite on an earlier commit, kept to show a failure is not new.
# A baseline is evidence about a FAILURE: it names one of the three suites, its
# result is FAIL, and it names the failures that matched.
baseline:
  commit: "<40 character SHA>"
  suite: "vm"                   # container, vm or process_runner
  result: FAIL
  log: "logs/<candidate>-vm-baseline-<sha>.txt"
  matching_failures:
    - "<the test id that failed>"
  note: "<what the comparison shows>"

release:
  decision: HELD                # RELEASED only when all three suites are PASS
  reason: "<why, when the decision is HELD>"

notes: "<anything a reader would otherwise have to guess>"
```

## The rules the gate enforces

The gate checks the record in three levels, each with its own error, so a
failure names the contract that broke:

* **schema** — the shape of the record: the field names, the types, the
  enumerations, the full length of a SHA. An unknown field is refused. The
  schema version is the version this gate understands — `1`, as the integer
  `1` and not as `"1"` or `true`. The fields a suite carries depend on its
  result: a `PASS` or a `FAIL` carries the command, the environment, the
  date, the duration and the log; a `NOT_RUN` carries the date, a reason and
  an accepted risk. A string that carries nothing but spaces is not a value.
  A baseline is evidence about a failure, so it names one of the three
  suites, its result is `FAIL`, it names the failures that matched, and it
  is another commit and another log than the candidate.
* **evidence** — the claims that point at the world: a log that exists, is a
  regular file, is not empty, stays inside `docs/releases/logs/` and cannot
  climb out of it; the `logs/` directory itself is a real directory and not
  a symlink; the records directory is a real directory and not a symlink,
  and it is the `docs/releases/` of the checkout that reads the record; a
  `NOT_RUN` with a reason and an accepted risk; a tag that points at the
  candidate commit; the line in every suite log that says which checkout
  produced it, which must name the `verification_commit` the record does and
  must not say the tree was dirty; the harness commit the suites ran from,
  which must be in this checkout, must come after the candidate, and must
  have changed nothing but the tests, the release tooling, the documentation
  and the logs; a file moved out of the product is a change of the
  product: the changed paths are asked for WITHOUT rename detection, so a
  file moved from `src/` into `tests/` is still the product changing; the
  baseline commit, which must be in this checkout AND an
  ancestor of the candidate commit — a commit from another branch or from
  after the candidate says nothing about what the candidate changed; every
  baseline matching failure, which must fail in the candidate log AND in the
  baseline log; the baseline log itself, which must name the baseline it
  reproduces and the checkout it ran in, and that checkout must hold the
  baseline product and the same harness the record names - the product
  includes `uv.lock` and the runtime and build tables of `pyproject.toml`,
  and the pytest settings of that same file are read as harness, because one
  file is not one meaning; the chain of those
  commits, which git has to confirm — the baseline commit an ancestor of the
  checkout, the checkout an ancestor of the harness, and a git that cannot
  answer is a failure rather than a pass; and the set of
  records: a checkout without a record has not been checked.
* **policy** — whether the decision may follow from the results:
  `RELEASED` only when all three suites are `PASS`; `HELD` otherwise, with
  a reason.

Every record is its own test case, so one bad record does not hide the others.
