# Verification record — 2026-12-07, review round 44 (the record names the commit it covers)

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one commit.

## 1. The environment

| What | Value |
|---|---|
| Base commit | `be286f9` (`origin/main`) — the branch stands on it |
| Commit under test | `7fc243485ba20c279bf57d696811b972d6f115d5` — the tree was **clean** while the suites ran |
| Tag | `review44-verified` points at that commit |
| Image | `agent-account-vm:latest` — id `sha256:f75de611052330db3bd62a252dd4fbe5fee4b5f42a25c39259d4545037d89cfc` |
| Distro | Fedora Linux 45 (Container Image) |
| Host | Fedora Linux 44 (Workstation Edition), kernel `7.2.10-200.fc44.x86_64` |
| Python (image / unprivileged suite) | `3.15.2` / `3.14.8` |
| Ansible | `ansible-playbook [core 2.22.0]` |
| Test date | `2026-12-07` |

**The commit under test is a commit, not a tree.** Every log of this run
carries the line:

    release evidence: verification_commit=7fc243485ba20c279bf57d696811b972d6f115d5 tree=clean

`tree=clean` says that nothing was uncommitted in the checkout the suites ran
from, and the SHA says WHICH commit that was. This record is added AFTER the
run, in a commit of its own, and it changes nothing of the product:
the commit that adds this record is the one right after the commit under test,
and the diff between the two names this file, the records of the rounds before
it, and the procedure — and nothing of the product.

A LATER PRODUCT COMMIT IS NOT COVERED BY THIS RECORD. The diff above names
the commit that adds this record — and not the head of the branch, which
moves. A product commit that came after it is not judged by the runs of this
record; the record of the round that follows names that one.

## 2. What this round was

The review of this round named four findings. THREE OF THEM ARE IN THE TREE,
and this round PROVED them instead of writing them again: they were settled by
the rounds before, and the record of the round that settled one names the
commit and the case that proves it. The FOURTH was open, and it is closed
here.

| # | The finding | Where it is | What it says |
|---|---|---|---|
| F1 | the proof of a heavy directory and of a closed slot file was the pair (device, inode), and a filesystem hands an inode number out again | the round of round 41 (`ba51672`) | the proof of a DIRECTORY is a MARKER — a random token in a file only root may write, inside the directory, written BEFORE the publish. The proof of a SLOT FILE is a PIN — a hard link to the closed file, made through the descriptor, in a directory only root may write in; the link holds the inode alive, so the number cannot be handed to a stranger while the journal names ours. The identity is still checked: the marker says the object was MADE, and the identity says the object at the path IS the one the marker was written into |
| F1 | the review proposed a root-owned extended attribute (`user.*`) | the round of round 41 | NOT USED, and the reason is in the code: a slot file is 0660 — the agent may write it — and an attribute on a file the agent may write is only as trustworthy as the file it is pinned to, and the file is the thing in question. The directory's marker is a FILE inside a directory root owns, and the slot's proof is a LINK in a directory only root may write in. Neither asks the filesystem for an attribute it may not support |
| F1 | a record without a proof must never become a confirmed one | the round of round 41 | a journal written before this tool kept markers names a path and a number, and that is not a proof: the resource is KEPT, the journal is KEPT, and the operator is told. There is no migration that turns an old record into a confirmed one |
| F2 | `test_a_slot_that_was_replaced_is_not_changed` was red | the round of round 41 | green: the file at the path is a stranger's file, its inode is not the one the PIN holds, so its mode is not changed, the journal is kept, and the rollback says it could not finish |
| F2 | `test_the_bound_kills_the_whole_tree` was red — the ten-second budget of the TEST did not hold on a loaded runner | the round of round 41 | the budget of the TEST is sixty seconds, and the bound of the PRODUCT is untouched: a second and a bit. Both processes are still checked — the leader AND the descendant that ignores the stop — and the processes are cleaned up in a `finally`, so a test that fails leaves nothing behind |
| F3 | the recovery contract promised more than the implementation proved | the round of round 41 | `docs/recovery.md` says what the implementation says: the MARKER is the proof, the identity is the check, the table of resources names both, and the limits of the guarantee name the agent and not root |
| F4 | the verification record and the CI did not prove the same thing | **this round** | the newest record named `5631d30`, and the product changed after it — `7fc2434` changed the witness of the escalation. The record's own sentence ("the diff to `HEAD` names this file and nothing else") had become false, and a reader would have taken the runs of `5631d30` for the runs of `7fc2434`. This record names `7fc2434` and the runs of §5 are its runs; and the sentence in the records of the rounds before now names the commit that adds the record instead of the head of the branch, and says that a later product commit is not covered by it |

## 3. The invariants, and where each one is proven

| # | Invariant | Unit |
|---|---|---|
| I1 | the PIN holds the inode of the closed file, so the number cannot be handed out | `tests/test_recovery.py::TestTheMarkerIsTheProof::test_the_pin_holds_the_inode_of_the_closed_file` |
| I2 | a file that took the closed file's place is NOT changed | `test_a_file_that_took_the_closed_files_place_is_not_changed` |
| I3 | a slot that was replaced is NOT changed, and the journal is kept | `tests/test_recovery.py::TestTheClosedSlotIsRestored::test_a_slot_that_was_replaced_is_not_changed` |
| I4 | a pool that was made again is NOT removed | `test_a_pool_that_was_made_again_is_not_removed` |
| I5 | a marker that cannot be read is UNKNOWN, and the pool is KEPT | `test_a_pool_whose_marker_cannot_be_read_is_not_removed` |
| I6 | a journal without markers keeps the pool | `test_a_journal_without_markers_keeps_the_pool` |
| I7 | the marker is root's alone, and the pool is not the group's to write | `test_the_marker_is_root_s_alone` |
| I8 | a record without a marker is not a proof; another marker is FOREIGN; an unreadable one is UNKNOWN; the marker and the identity must agree | `tests/test_claims.py::TestTheMarkerOfAProof` |
| I9 | the quarantine does not move an object without our marker | `tests/test_quarantine.py` — `test_an_object_with_a_marker_of_another_one_is_not_moved`, `test_an_object_without_a_marker_of_ours_is_not_moved`, `test_an_object_whose_marker_cannot_be_read_is_not_moved` |
| I10 | the bound ends the WHOLE tree, with a budget that holds on a loaded runner | `tests/test_systemd.py::TestTheBound::test_the_bound_kills_the_whole_tree` |
| I11 | the recovery of a closed slot works on a REAL host, on the guest's own filesystem, with the PIN in place | `tests/test_vm_install.py::TestTheRecoveryMatrixOnARealHost::test_a_kill_right_after_the_slot_files_were_closed_is_recovered` (the pins are made in the guest's own state directory, so the link is a link: a pin on another filesystem is not a pin, and a slot that carries no proof is not restored) |
| I12 | the record names the commit it covers | this file, §1 — and the same sentence in the records of the rounds before |

## 4. What the run did NOT prove

Named here rather than found out later:

- **THE PROOF IS AGAINST THE AGENT, NOT AGAINST ROOT.** The pool is created
  with mode 02750 and the marker file with mode 0600, and the pins live in a
  directory of mode 0700: the agent can neither write the marker nor put a
  file of its own where the marker is, and it cannot reach the pins. A ROOT
  or an administrator can do all of it — the marker can be removed, and a
  directory that took the pool's place can be given our marker. That is the
  threat model, and it is written down in `docs/recovery.md` and in
  `docs/verification.md` rather than left to be discovered.
- **THE MARKER IS A PROOF, NOT A SECRET.** The token is random and nobody can
  guess it, but it is written where the agent cannot reach it — not
  hidden. A host on which the token leaks is a host on which the guarantee
  against a root is gone, and it was never there.
- **A PIN HOLDS AN INODE ALIVE.** The closed file cannot be forgotten while
  the journal names it, so the space of a closed slot is held until the
  record goes. A pin whose record is gone is swept at the start of the next
  apply.
- **A LEGACY JOURNAL PROVES NOTHING.** A record written before the markers
  names a path and a number; the rollback keeps the resource, keeps the
  journal, and tells the operator.
- **THE PIN LIVES ON THE FILESYSTEM OF THE POOL.** The pins are inside the
  tool's own state directory, and the pool is below it, so a link is a link.
  A host that puts the two on different filesystems cannot make the pin, and
  the retirement REFUSES rather than closing a file it cannot pin.
- **THE WINDOW BETWEEN THE MARKER AND THE PUBLISH IS EMPTY, AND THE WINDOW
  BETWEEN THE PIN AND THE RECORD IS NOT.** The marker is written into the
  prepared directory before it is published, so a visible directory always
  carries it. The pin is made before the intent is recorded, so a crash
  between the two leaves a pin that names nothing: it is debris, and the
  next run sweeps it. Neither window leaves an object that is visible and
  unproven.
- **THE CHECK AND THE REMOVAL ARE NOT ONE STEP.** The quarantine narrows the
  window between the check and the removal: the object is moved, and the
  object at its new name is the one that is looked at again. It does not make
  a check into a proof against a concurrent administrator.
- **THE BOUND IS NOT A CONTAINMENT.** A descendant that made a session of its
  own is not in the group, and the kill of the group does not reach it —
  the cgroup of the scope is what holds such a process. And the bound ends
  the tree only when it had to KILL the command; a command that merely
  stopped leaves its tree to the scope.
- **THE CONTAINER GUEST INSTALLS THE COLLECTION FROM A LOCAL ARTIFACT.** The
  container has no route to Galaxy. The install that fetches the collection
  from Galaxy is the opt-in job, and it is reported on its own: it is never
  counted as part of the green run.
- **THE UNIT SUITE STILL INSTALLS THE PYTHON DEPENDENCIES FROM PyPI.** The
  local artifact replaced the Galaxy call, not the dependency install.

## 5. The runs

| Run | Result |
|---|---|
| `pytest -q --cov=agent_isolation --ignore=tests/test_vm_install.py` (the unprivileged suite) | **2092 passed, 62 skipped** in 304.50s (0:05:04) — coverage **90 %** (90.25 %), the floor of 85 % reached |
| `pytest tests/test_install_sh.py` (the installer, without the network) | **104 passed, 2 skipped** in 164.50s (0:02:44) — with NO network |
| `AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -v` | **22 passed** in 325.62s (0:05:25) |
| `AGENT_ISOLATION_VM_TEST=1 pytest tests/test_vm_install.py -k 'TestTheRecoveryMatrixOnARealHost or sigkill' -v` (real Fedora guest) | **11 passed, 48 deselected** in 559.39s (0:09:19) |
| `ruff check .` | All checks passed |
| `lint-imports` | 8 contracts kept, 0 broken |

Every run of this table was made in the checkout of
`7fc243485ba20c279bf57d696811b972d6f115d5` with nothing uncommitted in it,
and each log carries the provenance line of §1.

## 6. The CI of this branch

The workflow of the repository ran on the push of the commit under test and on
the merge result of this branch:

| Run | Event | Result |
|---|---|---|
| **47863069182** | push (`7fc2434`) | **success** — the job `pytest` and the job `network` |
| **47863093219** | pull request (the merge result) | **success** — the job `pytest` and the job `network` |

The two cases the review of the round before named are in the tree of these
runs, and they are green in both: the slot that was replaced is not changed,
and the bound kills the whole tree.

THE NETWORK JOB IS NOT THE GATE. It runs the install that fetches the
Ansible collection from Galaxy, and it is reported on its own: a red network
job is a red network job, and never a passed suite.

