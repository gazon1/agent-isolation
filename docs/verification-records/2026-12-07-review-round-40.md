# Verification record — 2026-12-07, review round 40 (the pool is ours only when the host says so)

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one commit.

## 1. The environment

| What | Value |
|---|---|
| Base commit | `be286f9` (`origin/main`) — merged into the branch, cleanly |
| Commit under test | `0e167593a7617897912ec80f371ad622a8a8637d` — the tree was **clean** while the suites ran |
| Tag | `review40-verified` points at that commit |
| Image | `agent-account-vm:latest` — id `sha256:f75de611052330db3bd62a252dd4fbe5fee4b5f42a25c39259d4545037d89cfc` |
| Distro | Fedora Linux 45 (Container Image) |
| Host | Fedora Linux 44 (Workstation Edition), kernel `7.2.10-200.fc44.x86_64` |
| Python (image / unprivileged suite) | `3.15.2` / `3.14.8` |
| Ansible | `ansible-playbook [core 2.22.0]` |
| Test date | `2026-12-07` |

**The commit under test is a commit, not a tree.** Every log of this run
carries the line:

    release evidence: verification_commit=0e167593a7617897912ec80f371ad622a8a8637d tree=clean

`tree=clean` says that nothing was uncommitted in the checkout the suites ran
from, and the SHA says WHICH commit that was. This record is a commit of its
own, added AFTER the run, and it changes nothing of the product:
`git diff 0e167593a7617897912ec80f371ad622a8a8637d..HEAD --name-only` names this file and nothing else.

## 2. What this round was

The review asked for two things and named one more.

| # | What | What it does |
|---|---|---|
| 1 | **the pool is taken away only when the host confirms it** | the rollback asked the journal whether the pool was its own, and the host separately; when the two disagreed the JOURNAL won, so the retirement went through and changed the modes of the slot files of a pool that was somebody else's. Now ONE policy and ONE verdict: `take_pool` follows the same confirmed ownership as the removal of the account, and the identity is asked AGAIN right before the retirement starts and right before the removal |
| 2 | **a directory is MOVED before it is removed** | a removal works on a PATH, and a path is free to mean something else by the time the removal happens: so the pool and the base are moved into the tool's own root-owned quarantine (mode 0700) under a name of their own, and the object AT THE NEW NAME is the one that is looked at and removed. The playbook is given the name inside the quarantine and never the name somebody else may have taken over. An object that does not match after the move goes BACK under a link that cannot replace anything; if even that cannot be done, it stays in the quarantine and the operator is told where it is |
| 3 | **the installer is checked against a collection with a fixed digest** | the suite reached the Galaxy index and went red whenever the network of the machine was slow — twice in the unit suite and three times in the container suite, always with `install.sh: the collections failed`. The suite now installs the SAME collection from a LOCAL artifact with a fixed digest, and the install that really fetches it from Galaxy is a separate, opt-in CI job whose result is reported and never counted as part of the green run |

The architecture of #74 and #76 is NOT touched by this round: `claims.py` is
still the one place that says what a resource is, `publish_directory()` still
publishes a shared directory with `RENAME_NOREPLACE`, and there is no
`ResourcePlan` and no `resolve_pending` in the tree. The merge of `main`
(`be286f9`) brought in `main`'s own work on `cli.py`, `runner.py` and
`systemd.py`; the files the review named — `heavy.py`, `rollback.py`,
`provision.py`, `state.py`, `claims.py` and the Ansible playbook — are
byte-identical to the branch's own version of them, and the diff between the
two commits over those paths prints nothing.

The simplification the review named — an `OwnedDescriptor` of its own, and a
cleanup result that says what was restored, what was closed and what stayed
undecided — is NOT in this round. A mass refactor of `heavy.py` and a
correctness fix in one commit is how a fix gets lost. It is named here as the
next step.

## 3. The invariants, and where each one is proven

| # | Invariant | Unit | Container / VM |
|---|---|---|---|
| I1 | the POOL is taken away on the SAME verdict as the account's removal | `TestThePoolThatIsNotOurs::test_the_slots_of_a_pool_that_was_made_again_keep_their_modes` | — |
| I2 | the identity of the POOL is asked again right before the retirement | `test_a_pool_that_is_replaced_after_the_plan_is_not_taken_away` | — |
| I3 | the identity of the BASE is asked again right before the removal | `test_a_base_that_is_replaced_after_the_plan_is_not_removed` | — |
| I4 | a LINK at the pool's path is not a pool | `test_a_pool_that_is_a_link_is_not_taken_away` | — |
| I5 | a FILE at the pool's path is not a pool either | `test_a_pool_that_is_a_file_is_not_taken_away` | — |
| I6 | a pool NOBODY MAY READ is not an empty one | `test_a_pool_that_cannot_be_read_is_kept` | — |
| I7 | an identity that cannot be read is not an answer | `test_a_pool_whose_identity_cannot_be_read_is_kept` | — |
| I8 | the pool and the base are MOVED before they are removed | `TestTheSharedPool::test_the_pool_is_moved_aside_before_it_is_removed`, `test_the_base_is_moved_aside_before_it_is_removed`, `tests/test_quarantine.py` | — |
| I9 | the object that MOVED is the one that is looked at | `TestTheObjectThatIsNotMoved::test_an_object_that_is_not_the_one_after_the_move_goes_back` | — |
| I10 | the quarantine is PRIVATE, and it is emptied | `TestTheObjectThatIsMoved::test_the_quarantine_is_private`, `TestTheRemovalOfTheQuarantined::test_a_quarantined_object_is_removed` | — |
| I11 | the installer is covered on EVERY run, without the network | `tests/test_install_sh.py` (104 passed, 2 skipped) | the container install suite (22 cases) installs the collection from the same local artifact |

## 4. What the run did NOT prove

Named here rather than found out later:

- **The TOCTOU window is not closed by a check.** The identity is read at one
  moment. The quarantine closes the window between the CHECK and the REMOVAL
  — the object is moved and the object at its new name is the one that is
  removed — but it does not make a check into a proof of ownership: no
  protection is promised against a concurrent administrator who does not take
  the tool's own lock.
- **The pool's proof is bounded by the inode.** The identity of the pool is
  the pair (device, inode) the journal carries. A filesystem that REUSES an
  inode can make a different directory answer to the same pair. The window is
  bounded by the reuse of that inode, and not closed by this round.
- **The QUARANTINE is not a trash can.** The object that was moved aside is
  removed by the playbook; what the quarantine buys is that the object that
  is removed is the one that was moved, and not whatever carries the name by
  then.
- **The pool that cannot be read is KEPT, and that makes the rollback
  unfinished on purpose.** The journal stays, and the operator is told why. A
  rollback that reported success here would have changed the modes of files
  that may belong to somebody else.
- **The container guest installs the collection from a LOCAL artifact.** The
  container has no route to Galaxy, and the three failures of the earlier run
  were exactly that. The install that fetches the collection from Galaxy is
  the opt-in job, and it is reported on its own: it is never counted as part
  of the green run, and a red network job is not called a green suite.
- **The VM guest installs the collection from Galaxy**, because the guest has
  the route and the case is about the real thing. That makes the VM matrix
  depend on the network of the machine — it did, and it passed, but the
  record says so instead of hiding it.
- **The unit suite still installs the Python dependencies from PyPI.** The
  local artifact replaced the Galaxy call, not the dependency install; the
  suite is hermetic with respect to the COLLECTION, not with respect to the
  internet.
- **The old `close()` semantics are unchanged.** A `close()` that fails on
  Linux has already released the descriptor, and the tests model that: the
  fake closes the descriptor for real and only then reports the failure. A
  descriptor that failed to close is NOT closed again — the number may belong
  to another file by then.

## 5. The runs

| Run | Result |
|---|---|
| `pytest -q --cov=agent_isolation --ignore=tests/test_vm_install.py` (the unprivileged suite) | 2072 passed, 62 skipped in 230.75s (0:03:50) — coverage **91 %**, the floor of 85 % reached |
| `pytest tests/test_install_sh.py` (the installer, without the network) | 104 passed, 2 skipped, 1 warning in 137.82s (0:02:17) — with NO network |
| `AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -v` | 22 passed, 1 warning in 221.07s (0:03:41) |
| `AGENT_ISOLATION_VM_TEST=1 pytest tests/test_vm_install.py -k 'TestTheRecoveryMatrixOnARealHost or sigkill' -v` (real Fedora guest) | 11 passed, 48 deselected, 1 warning in 384.79s (0:06:24) |
| `ruff check src/ tests/` | All checks passed |
| `lint-imports` | 8 contracts kept, 0 broken |

Every run of this table was made in the checkout of `0e167593a7617897912ec80f371ad622a8a8637d` with nothing
uncommitted in it, and each log carries the provenance line of §1.

## 6. The CI run of the MERGE RESULT, and what it says

The runs of §5 are local. The workflow of the repository ran as well, on the
merge of this branch with `main` (the pull request's own merge commit):

| Run | Result |
|---|---|
| `tests` (the `pull_request` run of this branch) | **2 failed, 2027 passed, 164 skipped** — the same two cases `main` fails |

The two failures are the two that `main` fails in ITS OWN last run (the merge
of #78, run 47711728775):

1. `tests/test_recovery.py::TestTheClosedSlotIsRestored::test_a_slot_that_was_replaced_is_not_changed` —
   **the replacement file landed on the inode the freed one had.** The
   identity of a file here is the device and the inode, and a filesystem that
   REUSES an inode gives a different file the same identity: so the rollback
   believed the replacement was the file this apply closed, and said it was
   finished. The test passes on this machine and fails on the runner — the
   difference is the filesystem, not the code. It is NOT a regression of this
   round: `main` fails it in the same way, and this branch passes it locally
   in every run of §5.
2. `tests/test_systemd.py::TestTheBound::test_the_bound_kills_the_whole_tree` —
   the ten-second bound of the case did not hold on a loaded runner
   (`CommandTimeout`). It passes here, and it fails on `main` in the same
   way.

The first of the two is a real weakness of the identity the ownership proof
is built on, and this round does NOT close it: the proof of a heavy directory
is the pair (device, inode), and a reused inode makes a different directory
answer to it. The quarantine narrows the window between the CHECK and the
REMOVAL; it does not make the identity stronger.

Closing it means a proof that a REPLACEMENT cannot carry — a token written
inside the pool when it is published, or the identity of the budget file
inside it — checked by the same one policy in `claims`, with the records that
carry no such proof kept rather than acted on. That changes the journal and
the accepted architecture of #74, so it is named here as the next step and
not smuggled into a round that fixes something else.
