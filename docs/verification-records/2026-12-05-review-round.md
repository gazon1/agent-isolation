# Verification record — 2026-12-05, the review round: the resources of the take-back

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one tree. This run is the **unit** layer and the **container** layer of
§1 — the unit suite and the real identity playbook against a real host in a
throwaway container — and it is NOT a host run: §1 says so, and §4 of this
record says what that means here.

It records the review round that changed the take-back of a failed phase 1:
the **lingering** it restores, the **home** it takes back, the **private
group** it keeps, and the honest contract about the identity check.

## 1. The environment

| What | Value |
|---|---|
| Commit | the branch's single commit, on top of `045ce070f7676bb542cfebc59f98909eddb15e10` (`origin/main`). The runs below were made on the tree that commit carries — this record excepted, since it was written after the run and committed with it |
| Image | `agent-account-vm:latest` (sha256 `f75de611052330db3bd62a252dd4fbe5fee4b5f42a25c39259d4545037d89cfc`) — the image the install suite uses, and the one `tests/test_vm_install.py` checks against |
| Distro | `Fedora release 45 (Container Image)` |
| Kernel | `7.2.10-200.fc44.x86_64` — the HOST's kernel: a container shares it, and that is the one thing about the host this run really uses |
| systemd | none in the container: there is no systemd, no `systemctl` and no `loginctl` — the harness answers the one question the playbook cannot do without, and §3 says how |
| Python (system / installed tree) | `Python 3.15.2` (the image's own) |
| Ansible | `ansible-playbook [core 2.22.0]` — at `/usr/sbin/ansible-playbook`, not the `/usr/bin` the tool defaults to |
| git / bubblewrap / acl | `git version 2.56.1` / no bubblewrap / `getfacl 2.4.0` |
| Test date | `2026-12-05` |

## 2. What the round changed

Four findings, and four refactors — no new architecture:

| The finding | What the code does now | The rule it follows |
|---|---|---|
| **1.1 The lingering** | `UndoRequest` carries the lingering the phase FOUND ("yes", "no", or "unknown"). An account the phase CREATED had no manager before it, so its baseline is "no" whatever was recorded; an account the phase only FOUND keeps what was read; a state nobody could READ is not a state to guess at — the take-back changes nothing and says so | a baseline that was never observed is not a baseline |
| **1.2 The home** | The home is a resource of its own when the account stays: it goes with an `rmdir`, only when this apply created it and only while it holds nothing but what the compensation itself removes. A home that holds data is KEPT and NAMED; a home that was there before the apply is never touched | what is in it may not be this tool's to delete |
| **1.3 The private group** | Before the group goes, the host is asked: does the account still exist, does it still point at the group, is it still a member — and a state that cannot be READ keeps the group | the absence of an exception is not the proof that the account is gone |
| **1.4 The identity check** | The uid is read again immediately before the removal, and a mismatch KEEPS the resource and names it. The tool's own operations are serialised by the journal's lock | an identity check AT THE MOMENT it is observed is not a proof of ownership |
| **2.A No state on the object** | `Rollback` holds no `state` and no `request`: `collect_facts(state, undo=None)` and `build_plan(state, facts, undo=None)` take the state as an ARGUMENT | one object, two operations, and it cannot answer for the other |
| **2.B The resources are named** | `UNDO_RESOURCES` names every resource of the undo scope and the condition under which it goes | a resource that is not named is not taken back |
| **2.C One order** | `UNDO_STEP_ORDER` names the steps and the dependencies between them; the playbook is the executor of the concrete operations | Python says when, the playbook says what |
| **2.D No framework** | No `TransactionManager`, no `RecoveryManager`, no `CompensationEngine`, no strategies: the operations are `Rollback.run()` and `Rollback.compensate(request)` | a framework around two operations is a second architecture |

## 3. The recorded evidence

### The unit layer — the resources, one at a time

`tests/test_compensation_resources.py`, 19 tests. Each row is a finding, and
each row names the tests that carry it.

| # | The claim | The tests | The verdict observed |
|---|---|---|---|
| 1 | an account that was ALREADY lingering keeps lingering | `test_a_lingering_that_existed_before_the_phase_stays_enabled` | the `linger` step did not run at all, and the run said why: "it was already lingering before this phase, and a manager this script did not start is not this script's to stop" |
| 2 | an account that was NOT lingering is off again | `test_a_lingering_that_was_off_before_the_phase_is_off_again` | the `linger` step ran, and it carried `agent_linger_baseline == "no"` |
| 3 | an account the phase CREATED has no manager to leave behind | `test_a_created_account_leaves_no_lingering_behind` | the `account` step carried `agent_linger_baseline == "no"` — the baseline of a created account, whatever was recorded |
| 4 | a state nobody could READ is not guessed at | `test_an_unreadable_state_is_not_guessed_at` | the `linger` step did not run, the report names the reason ("could not be read"), and the report is PARTIAL |
| 5 | the home this apply created goes on its own | `test_an_empty_home_the_phase_created_is_taken_back` | the `home` step ran with `agent_remove_home_dir == True` and `agent_remove_user == False` — the home went without the account |
| 6 | a home that holds data is kept and named | `test_a_home_that_holds_data_is_kept_and_named` | the `home` step did not run, the file in the home was still there afterwards, and the report is PARTIAL and says "kept the home" |
| 7 | a home that was there before the apply is never removed | `test_a_home_that_existed_before_the_apply_is_never_removed` | the `home` step did not run |
| 8 | a home that holds only what the compensation removes goes | `test_a_home_that_holds_only_what_the_compensation_removes_goes` | the `private-state` step ran BEFORE the `home` step, and the home went |
| 9 | the home of a CREATED account goes with the account | `test_the_home_of_a_created_account_goes_with_the_account` | the `account` step carried `agent_remove_home == True`, and the home was not taken twice |
| 10 | an account that may not be removed keeps its group | `test_an_account_that_may_not_be_removed_keeps_its_group` | the `account` step did not run (the uid is not the one this apply created), the `private-group` step did not run, and the report says "the private group was kept" |
| 11 | a primary group that could not be put back keeps the group | `test_a_primary_group_that_could_not_be_put_back_keeps_the_group` | the memberships failed, the account still points at the private group, and the group was kept and named |
| 12 | an account that could not be removed keeps its group | `test_an_account_that_could_not_be_removed_keeps_its_group` | the `account` step FAILED (and changed nothing on the host), and the group was kept and named |
| 13 | a group nobody depends on goes | `test_a_group_nobody_depends_on_goes` | the account went first, and then the `private-group` step ran |
| 14 | an account that got its primary group back frees the group | `test_an_account_that_got_its_primary_group_back_frees_the_group` | the `private-group` step ran: nothing depends on the private group any more |
| 15 | a state that cannot be READ keeps the group | `test_a_state_that_cannot_be_read_keeps_the_group` | the check raised, and the answer was "not a free group" |
| 16 | every step the compensation names is a step the playbook knows | `test_every_step_the_compensation_names_is_a_step_the_playbook_knows` | the playbook's `agent_step in [...]` lists and `UNDO_STEP_ORDER` agree |
| 17 | every resource is named in the contract | `test_the_contract_names_every_step_and_its_condition` | `UNDO_RESOURCES` names every step of `UNDO_STEP_ORDER`, with a condition |
| 18 | the private state directories come before the home | `test_the_home_comes_after_the_private_state_directories` | they live inside it, and it is only removable while it is empty |
| 19 | the account comes before the private group | `test_the_account_comes_before_the_private_group` | the group is the account's own |

The **fake host** changed with the round, and it is worth saying how: the
removals the playbook DECLARES now happen on the fake host, so a decision
that reads the host after a step — the private group — sees what a real host
would show. A step that FAILS changes nothing, which is what a failure means.

### The container layer — the real playbook against a real host

`tests/test_container_undo.py`, the 14 scenarios of the previous record. The
production code changed under them (the lingering, the home as a resource of
its own, the private group, the uid re-check), and they still pass: the
scenarios build a real host, break the host's own `useradd`/`usermod`, and
read every fact with the host's own tools (`getent passwd`, `getent group`,
`id -Gn`, `passwd --status`, the entries on disk).

```console
$ AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_undo.py -q
14 passed in 153.09s
```

The container has no systemd, and the harness answers the one question the
playbook cannot do without: the playbook asks `systemctl is-active` whether
the agent's user manager is still running, and it REFUSES the removal when the
answer cannot be read. A container has no manager at all, so the harness puts
a `systemctl` in front of the host that answers the way this host really
stands — "inactive", status 3. That is the HARNESS answering for the host,
not the product being softened.

### The unit suite as a whole

```console
$ pytest -q --cov=agent_isolation --cov-report=term-missing
1798 passed, 90 skipped, 1 warning in 675.73s (0:11:15)
Required test coverage of 85.0% reached. Total coverage: 91.28%
```

## 4. What the run did NOT prove

* **It is not a host run.** The kernel is the host's, and that is all: the
  filesystem, the users, the groups and the absence of systemd are the
  image's. §1 of the procedure says a container result is never evidence
  about a host, and nothing here changes that.
* **Three of the round's decisions are covered by the UNIT layer only.** The
  **home of an ADOPTED account** (the container faults a phase that CREATES an
  account, and an adopted account is a host state the container does not
  build), the **lingering of an ADOPTED account** (a container has no systemd
  to keep a manager alive) and the **private group that is kept while the
  account still depends on it** are unit-layer claims, and they are marked as
  such here rather than quietly made.
* **The identity check is not a proof of ownership.** Nothing in this run
  shows what happens when an administrator replaces the account between the
  check and the removal: the uid is read again immediately before the removal
  and a mismatch keeps the resource, but the window is a window. The
  protection the tool offers is the serialisation of its OWN operations
  (the journal's lock), and the promise it does NOT make is a protection
  against a concurrent administrator who does not use that lock.
* **The home is checked by what it HOLDS.** A home that was replaced by a
  directory with data in it is kept and named; an EMPTY directory that
  replaced ours is taken away. That limit is stated in the README, and it is
  not a case this run covers.
* **The injection is a wrapper in front of the host's own binary.** It fails
  a CALL, not the task graph: the tasks that never ran in these scenarios —
  the pool tasks at the end of phase 1 — are not exercised by them.
* **No `manual-host` result is recorded.** The procedure of §3 has not been
  run by hand on a host, so every row above is `unit` or `container`.
