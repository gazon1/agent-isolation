# Verification record — 2026-12-05, the third review round: what could be simplified, and the one gap it found

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one tree. This run is the **unit** layer and the **container** layer of
§1 — the unit suite and the real identity playbook against a real host in a
throwaway container — and it is NOT a host run: §1 says so, and §4 of this
record says what that means here.

The third review round did not ask for new behaviour. It asked what could be
**simplified**, and it named five rules. The round checked the code against them
and found that four of the five were already the case, and that the FIFTH — the
separation of ownership and identity — was implemented in only ONE of the two
paths that need it.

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

## 2. What the round checked, and what it changed

The five rules, and what the code says about each of them:

| The rule | What the code does | The verdict |
|---|---|---|
| **1. Do not grow `UNDO_RESOURCES` into a universal engine** | Three tables stay three: `UNDO_SCOPE_NAMES`, `UNDO_STEP_ORDER` and `UNDO_RESOURCE_STEPS` — the last one is the journal key → step correspondence, and it is a table | stands |
| **2. Separate ownership from identity** | `State.owned` holds the ownership, `State.identities` holds the identity, and the transitions are one rule in two paths | **changed** — see below |
| **3. No separate `CompensationEngine`** | `Rollback.compensate(request)` is the operation; there is no class around it | stands |
| **4. No Python class per Ansible task** | Python decides, Ansible executes; the steps are named in `UNDO_STEP_ORDER`, the playbook is the executor | stands |
| **5. Do not grow the journal into a universal recovery** | The journal is a versioned state, the identity of a resource, an `unresolved` claim, an atomic write and the existing lock — and nothing else | stands |

No new status, no new table, no new class, no new dependency came with the
change. The fix is in the ROLLBACK path, and it is the same vocabulary the
compensation already speaks:

| The transition | What the rollback does now |
|---|---|
| the resource belongs to somebody else — the identity did not match | the claim **goes**: a claim that says "created" for an account this script never made makes a later rollback delete somebody else's account |
| nobody could confirm the resource — no identity was recorded, or it could not be read | the claim is kept as **unresolved**: a trail, not a permission, and no destructive rollback may act on it |

Before the change, the rollback did neither: it kept the resource, **destroyed
the journal** and reported a clean "rolled back" — so the claim said
"created" about an account that was still on the host, and nothing was left
to look at. Now the claims are reconciled **before** the journal may be
destroyed, and a rollback that kept a resource it could not confirm is **not
finished**: it keeps the journal and exits non-zero.

## 3. The recorded evidence

### The unit layer — the rollback reconciles the claims

`tests/test_ownership_and_identity.py`, the two new tests of this round:

| # | The claim | The test | The verdict observed |
|---|---|---|---|
| 1 | a rollback that cannot confirm the account marks the claim UNRESOLVED | `test_a_rollback_that_cannot_confirm_the_account_marks_the_claim_unresolved` | `run()` returned `False`, the journal was still there, and the claim said `unresolved` while `owns()` said no |
| 2 | a rollback drops the claim of an account that became somebody else's | `test_a_rollback_drops_the_claim_of_an_account_that_became_somebody_elses` | the account on the host carried another uid, and the journal held no claim about it and no identity |

The file holds 18 tests in total, and the sixteen of the second round still
pass.

### The unit suite as a whole

```console
$ pytest -q --cov=agent_isolation --cov-report=term-missing
1816 passed, 90 skipped, 1 warning in 471.87s (0:07:51); coverage 91.34% (floor 85)
```

### The container layer — the real playbook against a real host

`tests/test_container_undo.py`, the same 14 scenarios as the previous records.
The production code changed under them (the rollback reconciles the claims
now), and they still pass: the scenarios build a real host, break the host's
own `useradd`/`usermod`, and read every fact with the host's own tools
(`getent passwd`, `getent group`, `id -Gn`, `passwd --status`, the entries on
disk).

```console
$ AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_undo.py -q
14 passed, 1 warning in 146.41s (0:02:26)
```

The container has no systemd, and the harness answers the one question the
playbook cannot do without: the playbook asks `systemctl is-active` whether
the agent's user manager is still running, and it REFUSES the removal when the
answer cannot be read. A container has no manager at all, so the harness puts
a `systemctl` in front of the host that answers the way this host really
stands — "inactive", status 3. That is the HARNESS answering for the host,
not the product being softened.

## 4. What the run did NOT prove

* **It is not a host run.** The kernel is the host's, and that is all: the
  filesystem, the users, the groups and the absence of systemd are the
  image's. §1 of the procedure says a container result is never evidence
  about a host, and nothing here changes that.
* **The change of this round is covered by the UNIT layer only.** A container
  does not replace an account between the journal and the rollback, and it
  does not carry a journal written before the identities existed, so neither
  row of this round is reachable there.
* **The behaviour on a host with an OLD journal changed, and it is named.**
  A journal written before this tool kept identities cannot confirm the
  account, so a rollback keeps the resources — and now it also keeps the
  journal and reports itself as not finished, where it used to destroy the
  journal and report success. That is the safe side of the rule, and it is a
  change in what a rollback does on such a host.
* **The identity check is still not a proof of ownership.** Nothing in this
  run shows what happens when an administrator replaces the account between
  the check and the removal: the uid is read again immediately before the
  removal and a mismatch keeps the resource, but the window is a window. The
  protection the tool offers is the serialisation of its OWN operations (the
  journal's lock), and the promise it does NOT make is a protection against a
  concurrent administrator who does not use that lock.
* **The injection is a wrapper in front of the host's own binary.** It fails
  a CALL, not the task graph: the tasks that never ran in these scenarios —
  the pool tasks at the end of phase 1 — are not exercised by them.
* **No `manual-host` result is recorded.** The procedure of §3 has not been
  run by hand on a host, so every row above is `unit` or `container`.
