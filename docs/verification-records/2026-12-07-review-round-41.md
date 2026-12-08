# Verification record — 2026-12-07, review round 41 (the marker is the proof)

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one commit.

## 1. The environment

| What | Value |
|---|---|
| Base commit | `be286f9` (`origin/main`) — the branch stands on it |
| Commit under test | `06fc00b4e5007b31c223f577eb2ac567741b7fcd` — the tree was **clean** while the suites ran |
| Tag | `review41-verified` points at that commit |
| Image | `agent-account-vm:latest` — id `sha256:f75de611052330db3bd62a252dd4fbe5fee4b5f42a25c39259d4545037d89cfc` |
| Distro | Fedora Linux 45 (Container Image) |
| Host | Fedora Linux 44 (Workstation Edition), kernel `7.2.10-200.fc44.x86_64` |
| Python (image / unprivileged suite) | `3.15.2` / `3.14.8` |
| Ansible | `ansible-playbook [core 2.22.0]` |
| Test date | `2026-12-07` |

**The commit under test is a commit, not a tree.** Every log of this run
carries the line:

    release evidence: verification_commit=06fc00b4e5007b31c223f577eb2ac567741b7fcd tree=clean

`tree=clean` says that nothing was uncommitted in the checkout the suites ran
from, and the SHA says WHICH commit that was. This record is added AFTER the
run, in commits of its own, and it changes nothing of the product:
`git diff 06fc00b4e5007b31c223f577eb2ac567741b7fcd..a16b188 --name-only` names
this file and nothing else.

A LATER PRODUCT COMMIT IS NOT COVERED BY THIS RECORD. The diff above names
the commit that adds this record — and not the head of the branch, which
moves. A product commit that came after it is not judged by the runs of this
record; the record of the round that follows names that one.

## 2. What this round was

The last review named a real weakness of the ownership proof, and the CI
confirmed it: the proof of a heavy directory and of a closed slot file was
the pair (device, inode), and a filesystem hands an inode number out again
once the file that had it is gone. So a file that was deleted, and another
file the filesystem gave the same number to, carried the same identity — and
the rollback put the mode back onto the stranger's file.

| # | What | What it does |
|---|---|---|
| 1 | **the proof of a DIRECTORY is a MARKER** | a random token, written into the directory when it is published, in a file only root may write, and kept in the journal. It is written BEFORE the publish, so a directory that is visible under its own name always carries it, and a directory that took the pool's place carries no marker at all |
| 2 | **the proof of a SLOT FILE is a PIN** | a hard link to the closed file, in the tool's own root-owned state directory (mode 0700), made through the descriptor and not through the path. The link holds the inode alive, so the filesystem cannot hand that number to a stranger while the journal names ours |
| 3 | **a record without a proof is KEPT** | a journal written before this round names a path and a number, and that is not a proof. The resource is kept, the journal is kept, and the operator is told. The same goes for a marker that cannot be read, a pin that cannot be read, and a pin that is gone |
| 4 | **the verdict is asked again before every destructive step** | the retirement of the pool, and the move-aside of the pool and of the base, ask the host what the object is NOW. A directory that was replaced between the plan and the removal keeps its slot files' modes and stays in the journal |
| 5 | **the exit status of the bound is read in EVERY way a host reports it** | a GNU \`timeout\` of a newer coreutils raises the signal on itself when it kills the command, so the death of the process is \`-9\`; a \`timeout\` of an older one exits with 128 + the signal, and the same death is \`137\`. The test named one of the two, so it failed on the runner and passed here. The helper names all THREE — 124, -9 and 137 — and the check that stays is the one that matters: the whole TREE is gone |
| 6 | **the harness of the bound test is fixed** | the ten-second budget of `test_the_bound_kills_the_whole_tree` did not hold on a loaded runner. The budget of the TEST is now sixty seconds, the descendant gives up stdout and stderr so a surviving descendant is an assertion and not a hang, and the promise of the bound — a second and a bit, and BOTH processes — is still checked. The bound of the PRODUCT is not changed |

The architecture of #74 and #76 is NOT touched by this round: `claims.py` is
still the one place that says what a resource is, `publish_directory()` still
publishes a shared directory with `RENAME_NOREPLACE`, there is no
`ResourcePlan` and no `resolve_pending` in the tree, and `heavy.py` is NOT
refactored. The `OwnedDescriptor` / cleanup-result split is still deferred,
on purpose, and §4 says so.

## 3. The invariants, and where each one is proven

| # | Invariant | Unit |
|---|---|---|
| I1 | the PIN holds the inode of the closed file, so the inode cannot be handed out | `tests/test_recovery.py::TestTheMarkerIsTheProof::test_the_pin_holds_the_inode_of_the_closed_file` |
| I2 | a file that took the closed file's place is NOT changed | `test_a_file_that_took_the_closed_files_place_is_not_changed` |
| I3 | a pool that was made again is NOT removed | `test_a_pool_that_was_made_again_is_not_removed` |
| I4 | a marker that cannot be read is UNKNOWN, and the pool is KEPT | `test_a_pool_whose_marker_cannot_be_read_is_not_removed` |
| I5 | a journal without markers keeps the pool | `test_a_journal_without_markers_keeps_the_pool` |
| I6 | the marker is root's alone, and the pool is not the group's to write | `test_the_marker_is_root_s_alone` |
| I7 | a record without a marker is not a proof; another marker is FOREIGN; an unreadable one is UNKNOWN | `tests/test_claims.py::TestTheMarkerOfAProof` |
| I8 | the quarantine does not move an object without our marker | `tests/test_quarantine.py` — `test_an_object_with_a_marker_of_another_one_is_not_moved`, `test_an_object_without_a_marker_of_ours_is_not_moved`, `test_an_object_whose_marker_cannot_be_read_is_not_moved` |

## 4. What the run did NOT prove

Named here rather than found out later:

- **The MARKER is a proof against the AGENT, not against root.** The pool is
  created with mode 02750 and the marker file with mode 0600, and the pins
  live in a directory of mode 0700: the agent can neither write the marker
  nor put a file of its own where the marker is, and it cannot reach the
  pins. A ROOT or an administrator can do all of it — the marker can be
  removed, and a directory that is replaced can be given our marker. The
  guarantee this round makes is against the unprivileged agent, and it says
  so.
- **A PIN HOLDS AN INODE ALIVE.** The closed file cannot be forgotten while
  the journal names it, so the disk space of a closed slot is held until the
  record goes. A pin whose record is gone is swept at the start of the next
  apply.
- **A LEGACY JOURNAL PROVES NOTHING.** A record written before this round
  names a path and a number; the rollback keeps the resource, keeps the
  journal, and tells the operator. There is no migration that turns an old
  record into a confirmed one — that would hand a stranger's directory to a
  rollback.
- **The WINDOW BETWEEN THE MARKER AND THE PUBLISH IS EMPTY, AND THE WINDOW
  BETWEEN THE PIN AND THE RECORD IS NOT.** The marker is written into the
  prepared directory before it is published, so a visible directory always
  carries it. The pin is made before the intent is recorded, so a crash
  between the two leaves a pin that names nothing: it is debris, and the
  next run sweeps it. Neither window leaves an object that is visible and
  unproven.
- **The CHECK AND THE REMOVAL ARE NOT ONE STEP.** The quarantine narrows the
  window between the check and the removal: the object is moved, and the
  object at its new name is the one that is looked at again. It does not
  make a check into a proof against a concurrent administrator.
- **The TOCTOU window is not closed by a check.** The marker and the identity
  are read at one moment, and the identity of the directory is still the pair
  (device, inode) — the marker is what says WHICH directory was made, and the
  identity says that the object at the path is the one the marker was written
  into.
- **The container guest installs the collection from a LOCAL artifact.** The
  container has no route to Galaxy. The install that fetches the collection
  from Galaxy is the opt-in job, and it is reported on its own: it is never
  counted as part of the green run.
- **The VM guest installs the collection from Galaxy**, because the guest has
  the route and the case is about the real thing. That makes the VM matrix
  depend on the network of the machine.
- **The unit suite still installs the Python dependencies from PyPI.** The
  local artifact replaced the Galaxy call, not the dependency install.
- **The old `close()` semantics are unchanged.** A `close()` that fails on
  Linux has already released the descriptor, and the tests model that: the
  fake closes the descriptor for real and only then reports the failure.

## 5. The runs

| Run | Result |
|---|---|
| `pytest -q --cov=agent_isolation --ignore=tests/test_vm_install.py` (the unprivileged suite) | **2088 passed, 62 skipped** in 195.67s (0:03:15) — coverage **90 %** (90.25 %), the floor of 85 % reached |
| `pytest tests/test_install_sh.py` (the installer, without the network) | **104 passed, 2 skipped** in 143.41s (0:02:23) — with NO network |
| `AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -v` | **22 passed** in 270.64s (0:04:30) |
| `AGENT_ISOLATION_VM_TEST=1 pytest tests/test_vm_install.py -k 'TestTheRecoveryMatrixOnARealHost or sigkill' -v` (real Fedora guest) | **11 passed, 48 deselected** in 447.46s (0:07:27) |
| `ruff check .` | All checks passed |
| `lint-imports` | 8 contracts kept, 0 broken |

Every run of this table was made in the checkout of
`06fc00b4e5007b31c223f577eb2ac567741b7fcd` with nothing uncommitted in it,
and each log carries the provenance line of §1.

## 6. The CI run of the MERGE RESULT, and what it says

The CI of this round was red ONCE, and the red was in the HARNESS of a case,
not in the product.

The run of the merge result on the commit that carried the first version of
this record (`76fefea`) reported **1 failed, 2044 passed, 164 skipped**. The
one failure was
`tests/test_systemd.py::TestTheBound::test_the_bound_kills_the_whole_tree`,
and the assertion that failed was about the EXIT STATUS of the bound:

    assert result.returncode in (124, -signal.SIGKILL)   ->   assert 137 in (124, -9)

A GNU `timeout` of a newer coreutils raises the signal on itself when it kills
the command, so the death of the process is reported as `-9`; a `timeout` of an
older one exits with 128 + the signal, and the same death is reported as
`137`. The runner is Ubuntu and gave 137; this host is Fedora and gives -9.
The test named ONE of the two ways a host reports a death, so it passed here
and failed there — and it failed on the ASSERTION about the death, not on the
bound.

The helper `_the_bound_killed_it()` now names all THREE — 124 for the command
that ran out of time, -9 for the signal, and 137 for the exit status — and
the check that STAYS is the one that matters: the whole TREE is gone, both the
leader and the descendant that ignores the stop. The bound of the PRODUCT is
not changed, the case is not skipped, and it is not marked expected-failure.

The run of the merge result of this branch -- the `tests` workflow on the
commit that carries this record -- is reported on the pull request itself,
and the body of the pull request carries its result next to this record.

The CI of the PREVIOUS round was red on two cases, and both of them are
answered by this round:

1. `tests/test_recovery.py::TestTheClosedSlotIsRestored::test_a_slot_that_was_replaced_is_not_changed`
   — **the replacement file landed on the inode the freed one had.** The
   identity of a file was the device and the inode, and a filesystem that
   REUSES an inode gives a different file the same identity: the rollback
   believed the replacement was the file this apply closed, and put the mode
   back onto it. The proof of a closed slot file is now a PIN — a hard link to
   the closed file, which holds the inode alive — so the replacement is a
   different inode and the rollback says so.
2. `tests/test_systemd.py::TestTheBound::test_the_bound_kills_the_whole_tree` --
   the ten-second bound of the CASE did not hold on a loaded runner
   (`CommandTimeout`). The budget of the case is now sixty seconds, the
   descendant gives up stdout and stderr so that a surviving descendant is an
   assertion and not a hang, and the promise of the bound — a second and a
   bit, and BOTH processes — is checked all the same. The bound of the
   PRODUCT is not changed.

The FIRST run of the VM matrix of this round was red on one case, and the
reason is named here rather than hidden: the GUEST could not fetch the Ansible
collection from Galaxy (`install.sh: the collections failed`), so the install
rolled back and the fixture of the case had nothing to work with. The host
could reach Galaxy at the same moment, and the second run of the same matrix
passed all eleven cases. The VM guest installs the collection from Galaxy,
because the guest has the route and the case is about the real thing — so the
VM matrix depends on the network of the machine, and this record says so.
