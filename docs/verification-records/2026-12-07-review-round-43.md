# Verification record - 2026-12-07, review round 43 (the escalation is not read out of the status alone)

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one commit.

## 1. The environment

| What | Value |
|---|---|
| Base commit | `be286f9` (`origin/main`) - the branch stands on it |
| Commit under test | `5631d308c52c8fb98d042395683246ce64dbd077` - the tree was **clean** while the suites ran |
| Tag | `review43-verified` points at that commit |
| Image | `agent-account-vm:latest` |
| Distro | Fedora Linux 45 (Container Image) |
| Host | Fedora Linux 44 (Workstation Edition) |
| Test date | `2026-12-07` |

**The commit under test is a commit, not a tree.** Every log of this run
carries the line:

    release evidence: verification_commit=5631d308c52c8fb98d042395683246ce64dbd077 tree=clean

`tree=clean` says that nothing was uncommitted in the checkout the suites ran
from, and the SHA says WHICH commit that was. This record is added AFTER the
run, in a commit of its own, and it changes nothing of the product:
`git diff 5631d308c52c8fb98d042395683246ce64dbd077..b4957af --name-only` names
this file and nothing else.

A LATER PRODUCT COMMIT IS NOT COVERED BY THIS RECORD. The diff above names
the commit that adds this record — and not the head of the branch, which
moves. A product commit that came after it is not judged by the runs of this
record; the record of the round that follows names that one.

The commit under test carries the proof of the round before this one (the
MARKER of a directory and the PIN of a closed slot file) and the change of
this round (the BOUND and the reading of the ESCALATION). The proof is not
touched by this round; the record of it is
`docs/verification-records/2026-12-07-review-round-41.md`.

## 2. What this round was

The round before this one gave the bound a group of its own and made the hard
stop end that group. That is settled and it is in the tree. This round is ONE
thing, and a review of the round before named it: the ESCALATION was read out
of the STATUS alone.

A status says the command ran out of time. It does NOT say whether the
command was KILLED or merely STOPPED - and a family of `timeout` reports the
escalation as 124 and the stop as 124 as well. The two leave different trees
behind: a command that STOPPED leaves its tree to the SCOPE, and a command
that was KILLED does not. So on such a host the bound would have skipped the
kill of the group, and a descendant that ignores the stop would have outlived
the bound. The CI could not find it: the two families of `timeout` of this
repository report the escalation as 137.

| # | What | What it does |
|---|---|---|
| 1 | **the escalation is read out of the STATUS AND THE CLOCK** | a status of 124 counts as an escalation only when the clock says the grace is over: the kill can only have come after the grace the bound asked for, and the deadline is absolute, so the moment is the caller's deadline plus the grace. A 124 BEFORE the grace is over is still a stop, and its tree is still the SCOPE's |
| 2 | **the handlers are installed BEFORE the fork** | a signal that arrived between the fork and the installation found the DEFAULT disposition, and the default disposition of SIGTERM killed the parent without the signal ever reaching the command. The child never forwards a signal to a group that is not its own: `killpg(0, ...)` would signal every process of the CALLER's group |
| 3 | **the duration is worked out at the LAST MOMENT** | the deadline is absolute, so what the host's `timeout` is given is what is LEFT of it - and what is left is worked out in the child, at the last moment, so the deadline the host arms is the caller's deadline and not that deadline less the cost of the fork |
| 4 | **the NEW case proves the rule** | a `timeout` of another family that escalates to SIGKILL and reports 124: the whole tree is gone there too, and the case FAILS without the change |
| 5 | **the LIMITATION is named** | a host whose `timeout` kills straight away, without waiting the grace out, and reports the death as 124, is NOT seen as an escalation: the rule asks the clock, and the clock says the grace was not over. That is written down in section 11 of `docs/verification.md` and above `BOUND_SCRIPT` |
| 6 | **the bound of the PRODUCT is not changed** | the same deadline, the same grace, the same escalation, and the same statuses: 124, -9 and 137 are still the three ways a host reports the same death |

THE ARCHITECTURE OF #74 AND #76 IS NOT TOUCHED BY THIS ROUND: `claims.py` is
still the one place that says what a resource is, `publish_directory()` still
publishes a shared directory with `RENAME_NOREPLACE`, there is no
`ResourcePlan` and no `resolve_pending` in the tree, and `heavy.py` is NOT
refactored. The `OwnedDescriptor` / cleanup-result split is still deferred, on
purpose.

## 3. The invariants, and where each one is proven

| # | Invariant | Unit |
|---|---|---|
| I1 | the whole TREE is gone when the bound had to kill the command | `tests/test_systemd.py::TestTheBound::test_the_bound_kills_the_whole_tree` |
| I2 | the tree is gone even when the host's `timeout` reaches the command alone | `tests/test_systemd.py::TestTheBound::test_the_bound_ends_the_tree_even_when_the_host_s_timeout_does_not` |
| I3 | the tree is gone even when the host's `timeout` reports the escalation as 124 | `tests/test_systemd.py::TestTheBound::test_the_bound_ends_the_tree_even_when_the_host_s_timeout_reports_the_escalation_as_124` |
| I4 | the death of the command is read in every way a host reports it - 124, -9, 137 | `tests/test_systemd.py::TestTheBound::test_the_bound_kills_the_whole_tree` (the helper `_the_bound_killed_it`) |
| I5 | a command that STOPPED on the stop signal is not a tree killer: the tree it leaves behind is the scope's | `tests/test_systemd.py::TestTheBound::test_the_bound_ends_the_command_and_not_a_descendant_that_ignores_the_stop` |
| I6 | the contract of the bound is WRITTEN DOWN, with its evidence | `docs/verification.md` section 11 - "The bound of a command, and what it ends" |

## 4. What the run did NOT prove

Named here rather than found out later:

- **A HOST THAT KILLS WITHOUT THE GRACE IS NOT SEEN AS AN ESCALATION.** The
  rule reads the clock, and the clock says the kill can only have come after
  the grace. A host whose `timeout` sends the SIGKILL straight away and
  reports the death as 124 leaves the bound with the tree of a command that
  was KILLED and not STOPPED - and that tree is the SCOPE's. The two families
  of `timeout` of this repository wait the grace.
- **THE BOUND ENDS THE TREE ONLY WHEN IT HAD TO KILL THE COMMAND.** A command
  that stops on the stop signal is gone, and the escalation never comes for
  it - so a descendant that ignores the stop outlives the bound, and that
  descendant is the SCOPE's business (`systemctl kill --kill-whom=all`). The
  bound is not a containment.
- **A PROCESS THAT LEAVES THE GROUP IS NOT REACHED BY THE GROUP KILL.** The
  group is a POSIX process group: a descendant that made a session of its own
  (`setsid`) is not in it. The cgroup of the scope is what holds such a
  process.
- **THE HOST'S `timeout` STILL DOES THE STOPPING.** The escalation - SIGTERM,
  and then SIGKILL after the grace - is coreutils', and the bound only ends
  the group AFTER it. A host that cannot bound still refuses the command.
- **THE GROUP KILL REACHES NOTHING OF OURS.** The group is the group of the
  bounded command: the state directory, the pins, the pool and the journal are
  not in it.
- **THE PROOF OF THE ROUNDS BEFORE THIS ONE IS NOT CHANGED BY IT.** The MARKER
  of a directory and the PIN of a closed slot file are as they were, and what
  they do and do not prove is written in the record of that round.

## 5. The runs

| Run | Result |
|---|---|
| `pytest -q --cov=agent_isolation --ignore=tests/test_vm_install.py` (the unprivileged suite) | **2090 passed, 62 skipped** in 223.33s (0:03:43) - coverage **90 %** (90.25 %), the floor of 85 % reached |
| `pytest tests/test_install_sh.py` (the installer, without the network) | **104 passed, 2 skipped** in 152.33s (0:02:32) - with NO network |
| `AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -v` | **22 passed** in 320.05s (0:05:20) |
| `AGENT_ISOLATION_VM_TEST=1 pytest tests/test_vm_install.py -k 'TestTheRecoveryMatrixOnARealHost or sigkill' -v` (real Fedora guest) | **11 passed, 48 deselected** in 470.35s (0:07:50) |
| `ruff check .` | All checks passed |
| `lint-imports` | 8 contracts kept, 0 broken |

Every run of this table was made in the checkout of
`5631d308c52c8fb98d042395683246ce64dbd077` with nothing uncommitted in it,
and each log carries the provenance line of section 1.

THE INSTALLER AND THE CONTAINER WERE RUN TWICE, AND THE SECOND RUN IS THE
ONE IN THE TABLE. The first runs of the two were made while THIS RECORD was
an uncommitted file in the checkout - and a run from a dirty tree is not a
run of a commit, and their logs say `tree=dirty`. The record was moved out
of the checkout, the two suites were run again on a tree that held nothing
uncommitted, and the numbers above are of those runs: their logs say
`tree=clean`. The unit suite and the matrix on the real guest were run on a
clean tree the first time.

## 6. The CI of this branch

The workflow of the repository ran on the push of the commit under test and on
the merge result of this branch:

| Run | Event | Result |
|---|---|---|
| **47832070066** | push (`5631d30`) | **success** - the job `pytest` and the job `network` |
| **47832080502** | pull request (the merge result) | **success** - the job `pytest` and the job `network` |

The case that was red in the rounds before this one - the whole TREE, not the
leader alone - is in the tree of these runs, and it is green in both.
