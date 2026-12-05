# Verification record — 2026-12-04, the take-back of a failed phase 1 (container)

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one tree. This run is the **`container`** layer of §1 — the real
identity playbook against a real host in a throwaway container — and it is
NOT a host run: §1 says so, and §3 of this record says what that means here.

> **Two rows of THIS record were superseded on 2026-12-05** and are not true
> of the current code: the sudoers rule no longer outlives a failed phase
> (it is installed after the identity phase), and the home of an account the
> phase created no longer goes with it when the home predated the phase (a
> home that is on the disk without its account is refused in the preflight).
> The run of 2026-12-05 is in
> [2026-12-05-container-undo.md](2026-12-05-container-undo.md).

## 1. The environment

| What | Value |
|---|---|
| Commit | the working tree of `gazon1/make-the-provisioning-applys-transaction-and-rol` on top of `75c963508420bb06fa564b69b5b93f7bb04869c5` — the take-back changes were uncommitted when the runs below were made |
| Image | `agent-account-vm:latest` (sha256 `f75de611052330db3bd62a252dd4fbe5fee4b5f42a25c39259d4545037d89cfc`) — the image the install suite uses, and the one `tests/test_vm_install.py` checks against |
| Distro | `Fedora release 45 (Forty Five)` |
| Kernel | `7.2.10-200.fc44.x86_64` — the HOST's kernel: a container shares it, and that is the one thing about the host this run really uses |
| systemd | none in the container: the suite never asks for a user session |
| Python (system / installed tree) | `Python 3.15.2` (the image's own) |
| Ansible | `ansible-playbook [core 2.22.0]` — at `/usr/sbin/ansible-playbook`, not the `/usr/bin` the tool defaults to |
| git / bubblewrap / acl | `git version 2.56.1` / no bubblewrap / `getfacl 2.4.0` |
| Test date | `2026-12-04` |

## 2. The recorded evidence

One row per scenario of `tests/test_container_undo.py`, with the verdict that
was actually observed. Every fact is read by the HOST's own tools inside the
container (`getent passwd`, `getent group`, `id -Gn`, `passwd --status`, the
entries on disk), never by the tool's own opinion of the host.

| # | Scenario | Verdict observed | Layer |
|---|---|---|---|
| 1 | the account could not be created | the playbook failed at `Ensure the agent account exists` (`useradd: the host is busy`); the take-back reported `completed`; afterwards the account, the collaboration group and the private group the phase created are GONE, the developer's groups are the ones they were, and the home and the private state directories are absent | `container` |
| 2 | the private state could not be made | the playbook failed at `Ensure the agent's private state directories` (a FILE stands where the Gradle home has to be); the account and the two groups the phase created are gone; the home went WITH the account, and the file that was there before the phase went with the home | `container` |
| 3 | the memberships could not be applied | the playbook failed at `Reconcile the declared account facets` (the item `agent: groups`); the account, the two groups, the home and the three private state directories are gone | `container` |
| 4 | the account was adopted | the playbook failed at the item `agent: primary_group`, and the phase went on to lock the password AFTER it — Ansible carries on with the next item of a loop; the account is still there with the SAME uid, the seam membership it had before the apply is still there, the membership the phase added for the developer is gone, the password is `P` again (`unlocking agent's password (it was usable before apply)`), and the private group and the seam group — both there before the phase — are still there | `container` |
| 5 | the adopted account had no password | the same, and the password state is `NP` again (`removing the lock from agent's password (it had NO password before apply)`) | `container` |
| 6 | the privileged group was taken back | the phase took `docker` away from the account's group list and the NEXT task failed; the take-back gave it back (`returning agent to docker (it held it before apply)`) and the account is in the groups it was in before the apply | `container` |
| 7 | the pool was there before | the pool is untouched: the base, the pool, the budget `4` and the four slot files are the same before and after; the account the phase created is gone | `container` |
| 8 | the failure that is reported | every scenario raised the playbook's own `AgentAccountError` — the take-back never replaced it; the outcome of the take-back is a report (`completed`) on stderr, and the report is attached to the failure as a note only when it is NOT complete | `container` |
| 9 | the rollback after the failed apply | in every scenario the journal the failed apply left behind was there, the rollback read it and finished (`rolled back; the worktrees, their branches and their git data were not touched`), the sudoers rule was taken away and the journal was destroyed with it; in the adopted scenarios the rollback closed the seam — the account keeps its name and loses the collaboration access | `container` |

The run:

```console
$ AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_undo.py -q
13 passed in 137.82s
```

## 3. What the run did NOT prove

* **It is not a host run.** The kernel is the host's, and that is all: the
  filesystem, the users, the groups and the absence of systemd are the
  image's. §1 of the procedure says a container result is never evidence
  about a host, and nothing here changes that.
* **A shared pool this phase CREATED is not covered.** The pool is made at
  the END of phase 1, so no task boundary can fail after it exists: the
  take-back of a pool this phase created is covered by the unit layer only.
  What the container run shows is the pool that was there BEFORE.
* **The home of an account the phase created goes with the account.**
  `userdel --remove` takes the home, and the home of an account the phase
  created can be a directory that was there before the phase — row 2 shows
  it. The suite records the behaviour; it does not defend against it.
* **The sudoers rule outlives the failed phase.** It is installed BEFORE the
  phase — the rule and its claim are one operation — so the take-back does
  not take it away. The rollback that follows does (row 9).
* **The injection is a wrapper in front of the host's own binary.** It
  fails a CALL, not the task graph: the tasks that never ran in these
  scenarios — the pool tasks at the end of phase 1 — are not exercised by
  them.
* **No `manual-host` result is recorded.** The procedure of §3 has not been
  run by hand on a host, so every row above is `container`.
