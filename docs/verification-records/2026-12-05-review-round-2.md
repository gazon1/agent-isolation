# Verification record — 2026-12-05, the second review round: ownership, identity and the outcome of every resource

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one tree. This run is the **unit** layer and the **container** layer of
§1 — the unit suite and the real identity playbook against a real host in a
throwaway container — and it is NOT a host run: §1 says so, and §4 of this
record says what that means here.

It records the second review round, which asked three questions of the take-back
of a failed phase 1: the **home** of an account that was replaced, the
**outcome** of every resource (the journal follows the compensation's answer,
not the presence of a resource), and the **claim** a compensation that could not
tell leaves behind.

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

Three findings, and no new architecture:

| The finding | What the code does now | The rule it follows |
|---|---|---|
| **1.1 The home of a replaced account** | The home is removed on its own only while the account that USES it is still the account this apply created. A replaced account — one that carries another uid — keeps its home, empty or not; an account whose identity cannot be confirmed keeps it as well | a home belongs to whoever uses it |
| **1.2 The outcome of every resource** | The compensation answers per resource (`removed`, `retained_owned`, `retained_unowned`, `failed_unknown`) and the journal reconciles its claims from that answer. `exists()` is no longer an ownership mechanism. The uid and the gids are reserved before the playbook runs and are written with the claim, so the later rollback knows WHICH resource it is looking at | a resource that is still there is not proof of anything |
| **1.3 A claim nobody could confirm** | A compensation that could not read the host — or one that did not run at all — leaves the claim as `unresolved`: `owns()` says no, and no destructive rollback may act on it until somebody has looked at the host by hand | a claim that could not be confirmed is a trail, not a permission |

And what was NOT introduced: no `TransactionManager`, no `RecoveryManager`, no
`CompensationEngine`, no saga, and no declarative engine over
`UNDO_RESOURCES` — the table stays a table. The per-resource outcome is one
small value (`errors.ResourceOutcome`) that the compensation hands to the
journal, and it lives in a leaf both `provision` and `rollback` may import.

## 3. The recorded evidence

### The unit layer — the ownership and the identity

`tests/test_ownership_and_identity.py`, 16 tests. Each row is a finding, and
each row names the tests that carry it.

| # | The claim | The tests | The verdict observed |
|---|---|---|---|
| 1 | the home of a REPLACED account is kept | `test_the_home_of_a_replaced_account_is_kept` | the `home` step did not run, the directory was still there afterwards, and the report names the reason |
| 2 | the home of a replaced account keeps its data | `test_the_home_of_a_replaced_account_keeps_its_data` | the file in the home was still there afterwards |
| 3 | the home an ADOPTED account got from this phase goes | `test_the_home_an_adopted_account_got_from_this_phase_goes` | the `home` step ran and the directory was gone afterwards — an `rmdir`, not a removal of its contents |
| 4 | a home that holds data is kept | `test_a_home_that_holds_data_is_kept` | the `home` step did not run, the data was still there, and the report is PARTIAL |
| 5 | an account that could not be removed keeps its home | `test_an_account_that_could_not_be_removed_keeps_its_home` | the `account` step FAILED (and changed nothing on the host), the `home` step did not run, and the home was still there |
| 6 | the compensation says what became of each resource | `test_the_compensation_says_what_became_of_each_resource` | the report carried `removed` for the account |
| 7 | a resource that was removed loses its claim | `test_a_resource_that_was_removed_loses_its_claim` | the journal held no claim about the account and no identity |
| 8 | a kept FOREIGN resource does not keep its claim | `test_a_kept_foreign_resource_does_not_keep_its_claim` | the account was still on the host, and the journal held no claim about it: the claim does not follow the presence |
| 9 | a kept resource of OURS keeps its claim AND its identity | `test_a_kept_resource_of_ours_keeps_its_claim_and_its_identity` | the removal failed, the claim stayed `created`, and the identity stayed the uid this apply reserved |
| 10 | the identity of what this tool created is in the journal | `test_the_identity_of_what_this_tool_created_is_kept_in_the_journal` | the uid and the two gids in the journal are the ones the playbook was told to create with |
| 11 | a REPLACED account is not removed by a later rollback | `test_a_replaced_account_is_not_removed_by_a_later_rollback` | the plan said `remove_user == False` and named the reason |
| 12 | a record WITHOUT an identity keeps the resource | `test_a_record_without_an_identity_keeps_the_resource` | a journal written before this tool kept identities cannot confirm the account, so the plan keeps it and says so |
| 13 | a repeated apply does not turn a kept resource into ours | `test_a_repeated_apply_does_not_turn_a_kept_resource_into_ours` | the claim says `adopted`, and `owns()` says no |
| 14 | a compensation that could not read the host leaves no proven claim | `test_a_compensation_that_could_not_read_the_host_leaves_no_proven_claim` | the claim is `unresolved`, and `owns()` says no |
| 15 | a compensation that did not run leaves no proven claim | `test_a_compensation_that_did_not_run_leaves_no_proven_claim` | a session started while the phase was failing, the compensation refused to run, and the claim is `unresolved` |
| 16 | a rollback may not act on an unresolved claim | `test_a_rollback_may_not_act_on_an_unresolved_claim` | the plan said `remove_user == False` |

### The container layer — the real playbook against a real host

`tests/test_container_undo.py`, the 14 scenarios of the previous record. The
production code changed under them (the identity of every resource, the home
that follows the account that uses it, the per-resource outcome), and they
still pass: the scenarios build a real host, break the host's own
`useradd`/`usermod`, and read every fact with the host's own tools
(`getent passwd`, `getent group`, `id -Gn`, `passwd --status`, the
entries on disk).

```console
$ AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_undo.py -q
14 passed, 1 warning in 170.02s (0:02:50)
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
1814 passed, 90 skipped, 1 warning in 565.68s (0:09:25); coverage 91.26% (floor 85)
```

## 4. What the run did NOT prove

* **It is not a host run.** The kernel is the host's, and that is all: the
  filesystem, the users, the groups and the absence of systemd are the
  image's. §1 of the procedure says a container result is never evidence
  about a host, and nothing here changes that.
* **The decisions of this round are covered by the UNIT layer only.** The
  **home of a replaced account** (a container does not replace an account
  between the failure and the take-back), the **journal that follows the
  outcome** and the **claim that could not be confirmed** are unit-layer
  claims, and they are marked as such here rather than quietly made.
* **The identity check is still not a proof of ownership.** Nothing in this
  run shows what happens when an administrator replaces the account between
  the check and the removal: the uid is read again immediately before the
  removal and a mismatch keeps the resource, but the window is a window. The
  protection the tool offers is the serialisation of its OWN operations (the
  journal's lock), and the promise it does NOT make is a protection against a
  concurrent administrator who does not use that lock.
* **A journal written before this version keeps its resources.** The identity
  was not recorded by the older records, and none is invented for them: a
  `rollback` that finds no identity keeps the account and the groups. That is
  a change in what a rollback does on a host whose journal predates this
  version, and it is the safe side of the rule: an unconfirmed resource is
  kept until somebody looks at the host by hand.
* **The injection is a wrapper in front of the host's own binary.** It fails
  a CALL, not the task graph: the tasks that never ran in these scenarios —
  the pool tasks at the end of phase 1 — are not exercised by them.
* **No `manual-host` result is recorded.** The procedure of §3 has not been
  run by hand on a host, so every row above is `unit` or `container`.
