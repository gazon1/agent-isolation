# Verification record — 2026-12-07, review round 42 (the bound ends the tree)

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one commit.

## 1. The environment

| What | Value |
|---|---|
| Base commit | `be286f9` (`origin/main`) — the branch stands on it |
| Commit under test | `fd78a38cb1ad9d8a5b37329b02e64a9cf4056e81` — the tree was **clean** while the suites ran |
| Tag | `review42-verified` points at that commit |
| Image | `agent-account-vm:latest` — id `sha256:f75de611052330db3bd62a252dd4fbe5fee4b5f42a25c39259d4545037d89cfc` |
| Distro | Fedora Linux 45 (Container Image) |
| Host | Fedora Linux 44 (Workstation Edition), kernel `7.2.10-200.fc44.x86_64` |
| Python (image / unprivileged suite) | `3.15.2` / `3.14.8` |
| Ansible | `ansible-playbook [core 2.22.0]` |
| Test date | `2026-12-07` |

**The commit under test is a commit, not a tree.** Every log of this run
carries the line:

    release evidence: verification_commit=fd78a38cb1ad9d8a5b37329b02e64a9cf4056e81 tree=clean

`tree=clean` says that nothing was uncommitted in the checkout the suites ran
from, and the SHA says WHICH commit that was. This record is added AFTER the
run, in commits of its own, and it changes nothing of the product:
`git diff fd78a38cb1ad9d8a5b37329b02e64a9cf4056e81..4207af3 --name-only` names
this file and nothing else.

A LATER PRODUCT COMMIT IS NOT COVERED BY THIS RECORD. The diff above names
the commit that adds this record — and not the head of the branch, which
moves. A product commit that came after it is not judged by the runs of this
record; the record of the round that follows names that one.

The commit under test carries the proof of the round before this one (the
MARKER of a directory and the PIN of a closed slot file) and the change of
this round (the BOUND). The proof is not touched by this round; the record of
it is `docs/verification-records/2026-12-07-review-round-41.md`.

## 2. What this round was

The round before this one replaced the identity of a heavy resource with a
proof a replacement cannot carry. That is settled and it is in the tree. This
round is ONE thing, and the CI named it: the BOUND.

The run of the merge result of the round before (47811957137) was red on ONE
case, and the case was RIGHT:

    tests/test_systemd.py::TestTheBound::test_the_bound_kills_the_whole_tree
    AssertionError: (137, 1.1, [(4184, 'gone'), (4185, 'S')],
                      'timeout (uutils coreutils) 0.10.0; sh=dash')

The leader was gone, and the DESCENDANT — the one that ignores the stop — was
still SLEEPING when the bound was spent. The host's `timeout` on that runner
was uutils coreutils 0.10.0, and the escalation of that family reaches the
COMMAND alone. GNU coreutils' `timeout` signals the process group it made, so
the whole tree dies with the command — and that is why the promise of the
bound held on the maintainer's host and NOT on the runner's. The promise was
resting on the host's family of `timeout`.

| # | What | What it does |
|---|---|---|
| 1 | **the command runs in a group of its own** | the script of the bound forks, the child makes itself the leader of a new group and execs the host's `timeout` in it, and the parent waits OUTSIDE that group. So the parent survives the stop it has to report, and the group can be ended as a whole |
| 2 | **the hard stop ends the group** | when the bound had to KILL the command — the death is a SIGKILL death and the bound had fired — the group is killed with it, on every host and whatever family the `timeout` is. A command that STOPPED on the stop signal is not a kill death: the escalation never came for it, and the tree it leaves behind is the SCOPE's business (`systemctl kill --kill-whom=all`), exactly as before |
| 3 | **the death is reported as it was** | the parent re-raises the signal the host's `timeout` died of, or exits with the code it gave: 124, -9 and 137 are still the three ways a host reports the same death, and the helper still names all three |
| 4 | **the check is NOT weakened** | the whole TREE is still checked — the leader and the descendant that ignores the stop — the case is not skipped, not marked expected-failure, and the budget of the test is still the generous one. A NEW case pins the promise against a host of our own making: a `timeout` of another family, that stops and kills the command alone — the family of the runner — and the tree is gone there too |
| 5 | **the deadline is NOT changed** | the bound is still an absolute deadline in the caller's own clock, the escalation is still coreutils' (SIGTERM, and then SIGKILL after the grace), a command with less than half a second left is still refused, and a host that cannot bound still fails closed |
| 6 | **the merge gate does not wait for Galaxy** | the syntax check of the shipped playbook installed the collection from Galaxy, so the gate depended on the weather of Galaxy -- MEASURED: a run of the merge result was red on that step alone, with `HTTP Error 502: Bad Gateway`. The gate installs the SAME LOCAL ARTIFACT the suite installs now, and the check against the REAL collection moved to the `network` job, which reports it without gating the merge |

THE MERGE GATE DOES NOT WAIT FOR GALAXY. One run of the merge result was red
on the syntax check of the shipped playbook and on nothing else: `HTTP Error
502: Bad Gateway` from Galaxy. The step fetched the collection from Galaxy,
so the gate depended on the weather of Galaxy -- and a red gate has to mean
something about this repository. So the gate installs the SAME LOCAL ARTIFACT
the suite installs (the collection with a fixed digest, built by the harness),
and the check against the REAL collection moved to the `network` job, which
reports it without gating the merge.

THE CONTRACT OF THE BOUND IS WRITTEN DOWN, with its evidence: the rules the
bound makes and the cases that prove them are section 11 of
`docs/verification.md`, and the section says what the bound is NOT as well --
it is not a containment, and the stop and the kill are still the host's
`timeout`.

The architecture of #74 and #76 is NOT touched by this round: `claims.py` is
still the one place that says what a resource is, `publish_directory()` still
publishes a shared directory with `RENAME_NOREPLACE`, there is no
`ResourcePlan` and no `resolve_pending` in the tree, and `heavy.py` is NOT
refactored. The `OwnedDescriptor` / cleanup-result split is still deferred, on
purpose, and §4 says so.

## 3. The invariants, and where each one is proven

| # | Invariant | Unit |
|---|---|---|
| I1 | the whole TREE is gone when the bound had to kill the command | `tests/test_systemd.py::TestTheBound::test_the_bound_kills_the_whole_tree` |
| I2 | the tree is gone even when the host's `timeout` reaches the command alone | `tests/test_systemd.py::TestTheBound::test_the_bound_ends_the_tree_even_when_the_host_s_timeout_does_not` |
| I3 | the death of the command is read in every way a host reports it — 124, -9, 137 | `tests/test_systemd.py::TestTheBound::test_the_bound_kills_the_whole_tree` (the helper `_the_bound_killed_it`) |
| I4 | a command that STOPPED on the stop signal is not a tree killer: the tree it leaves behind is the scope's | `tests/test_systemd.py::TestTheBound::test_the_bound_ends_the_command_and_not_a_descendant_that_ignores_the_stop` |
| I5 | the contract of the bound is WRITTEN DOWN, with its evidence | `docs/verification.md` section 11 — "The bound of a command, and what it ends" |

## 4. What the run did NOT prove

Named here rather than found out later:

- **THE BOUND ENDS THE TREE ONLY WHEN IT HAD TO KILL THE COMMAND.** A command
  that stops on the stop signal is gone, and the escalation never comes for
  it — so a descendant that ignores the stop outlives the bound, and that
  descendant is the SCOPE's business (`systemctl kill --kill-whom=all`). The
  bound is not a containment and it was not one before this round either.
- **A PROCESS THAT LEAVES THE GROUP IS NOT REACHED BY THE GROUP KILL.** The
  group is a POSIX process group: a descendant that made a session of its own
  (`setsid`) is not in it. The cgroup of the scope is what holds such a
  process, and the scope is what kills it.
- **THE HOST'S `timeout` STILL DOES THE STOPPING.** The escalation — SIGTERM,
  and then SIGKILL after the grace — is coreutils', and the bound only ends
  the group AFTER it. A host whose `timeout` is of another family is still
  asked about it, and a host that cannot bound still refuses the command.
- **THE GROUP KILL REACHES NOTHING OF OURS.** The group is the group of the
  bounded command: the state directory, the pins, the pool and the journal
  are not in it, and the kill of the group cannot reach them.
- **THE SYNTAX CHECK OF THE MERGE GATE IS MADE AGAINST THE LOCAL
  ARTIFACT, NOT AGAINST THE COLLECTION GALAXY PUBLISHES.** The real module is
  still parsed against the real playbook -- in the opt-in `network` job, which
  reports it and does not gate the merge. The gate itself is hermetic, and
  that is what makes a red gate mean something.
- **THE PROOF OF THE ROUND BEFORE THIS ONE IS NOT CHANGED BY IT.** The MARKER
  of a directory and the PIN of a closed slot file are as they were, and
  what they do and do not prove is written in the record of that round.

## 5. The runs

| Run | Result |
|---|---|
| `pytest -q --cov=agent_isolation --ignore=tests/test_vm_install.py` (the unprivileged suite) | **2089 passed, 62 skipped** in 203.92s (0:03:23) — coverage **90 %** (90.25 %), the floor of 85 % reached |
| `pytest tests/test_install_sh.py` (the installer, without the network) | **104 passed, 2 skipped** in 122.86s (0:02:02) — with NO network |
| `AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -v` | **22 passed** in 272.40s (0:04:32) |
| `AGENT_ISOLATION_VM_TEST=1 pytest tests/test_vm_install.py -k 'TestTheRecoveryMatrixOnARealHost or sigkill' -v` (real Fedora guest) | **11 passed, 48 deselected** in 493.00s (0:08:13) |
| `ruff check .` | All checks passed |
| `lint-imports` | 8 contracts kept, 0 broken |

THE MATRIX WAS RUN MORE THAN ONCE, AND THE FIRST RUNS DID NOT PASS. They are
named here rather than left out:

- The FIRST run of the matrix failed IN THE GUEST: the install of the Ansible
  collection is a fetch from Galaxy, and the guest's fetch failed. The case
  that failed was run alone afterwards, and it PASSED.
- The runs after it failed to BOOT the guest: cloud-init in the guest answered
  `status: done` with an exit code of 2, and the harness insists on the exit code.
  That happened while this host was carrying three other guests and a second
  suite; with the host quiet, four boots in a row came up and then the matrix
  itself came up.

Nothing of the product is in those failures: the guest's network and the guest's
boot are the environment, and the row above is the run that is the evidence.

Every run of this table was made in the checkout of
`fd78a38cb1ad9d8a5b37329b02e64a9cf4056e81` with nothing uncommitted in it,
and each log carries the provenance line of §1.

## 6. The CI run of the MERGE RESULT, and what it says

The CI of this branch was red FOUR times, THREE of them on the SAME case.
Every red was in the HARNESS of the case, or in the HOST it ran on, or in the
NETWORK it fetched from — and the last one was in the PRODUCT, and it is what
this round fixed.

1. **47804211475** — the assertion about the EXIT STATUS: `assert 137 in
   (124, -9)`. A GNU `timeout` of a newer coreutils raises the signal on
   itself when it kills the command, so the death of the process is `-9`; a
   `timeout` of an older one exits with 128 + the signal, and the same death
   is `137`. The runner is Ubuntu and gave 137; this host is Fedora and gives
   -9. The helper names all THREE now.
2. **47809264426** — the assertion about the TREE: the descendant that
   ignores the stop was still running. The runner's host did not have a GNU
   `timeout`.
3. **47811945215** — a red on the SYNTAX CHECK of the Ansible playbook, and
   the cause was a `502` from Galaxy: the network of the runner, not the
   code. The gate fetched the collection from Galaxy, and it does not any
   more: the gate installs the local artifact, and the check against the real
   collection is the opt-in job.
4. **47811957137** — the assertion about the TREE again, with the diagnostic
   that named the host: `timeout (uutils coreutils) 0.10.0`. The leader was
   gone and the descendant was SLEEPING.

So the promise of the bound — the WHOLE TREE is gone — held on the hosts
whose `timeout` signals the group, and did NOT hold on the host whose
`timeout` signals the command alone. That is the weakness this round fixed:
the tree is the bound's own business now, and it is the bound's own business
on EVERY host.

The check of the case is NOT weakened: the whole tree is still checked, the
case is not skipped and not marked expected-failure, and the budget of the
test is still the generous one. The new case pins the promise against a host
of our own making — a `timeout` of another family — and it fails without the
fix.

AND THE RUN OF THE MERGE RESULT OF THIS BRANCH IS GREEN. The workflow of
the repository ran on `4207af3` -- the commit that carried this record -- and
on the merge result of this branch:

| Run | Event | Result |
|---|---|---|
| **47826143938** | push (`4207af3`) | **success** — the job `pytest` and the job `network` |
| **47826156294** | pull request (the merge result) | **success** — the job `pytest` and the job `network` |

The four reds above are the runs BEFORE this round. The bound case that
they were red on is in the tree of these two runs, and it is green in both:
the whole TREE is checked, and the tree is gone.
