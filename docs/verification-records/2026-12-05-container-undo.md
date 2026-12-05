# Verification record — 2026-12-05, the take-back of a failed phase 1, after the change (container)

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one tree. This run is the **`container`** layer of §1 — the real
identity playbook against a real host in a throwaway container — and it is
NOT a host run: §1 says so, and §3 of this record says what that means here.

**This run SUPERSEDES two rows of
[the record of 2026-12-04](2026-12-04-container-undo.md).** The take-back was
changed after that run: the sudoers rule is now installed *after* the identity
phase, and the home is only taken when this apply created it. The rows that
run recorded about those two things are wrong for the current code, and they
are not repeated here.

## 1. The environment

| What | Value |
|---|---|
| Commit | the branch's single commit, on top of `045ce070f7676bb542cfebc59f98909eddb15e10` (`origin/main`). The runs below were made on the tree that commit carries — this record excepted, since it was written after the run and amended into the commit |
| Image | `agent-account-vm:latest` (sha256 `f75de611052330db3bd62a252dd4fbe5fee4b5f42a25c39259d4545037d89cfc`) — the image the install suite uses, and the one `tests/test_vm_install.py` checks against |
| Distro | `Fedora release 45 (Container Image)` |
| Kernel | `7.2.10-200.fc44.x86_64` — the HOST's kernel: a container shares it, and that is the one thing about the host this run really uses |
| systemd | none in the container: there is no systemd, no `systemctl` and no `loginctl` — the harness answers the one question the playbook cannot do without, and §2 says how |
| Python (system / installed tree) | `Python 3.15.2` (the image's own) |
| Ansible | `ansible-playbook [core 2.22.0]` — at `/usr/sbin/ansible-playbook`, not the `/usr/bin` the tool defaults to |
| git / bubblewrap / acl | `git version 2.56.1` / no bubblewrap / `getfacl 2.4.0` |
| Test date | `2026-12-05` |

**The container has no systemd, and the harness answers the one question the
playbook cannot do without.** The playbook asks `systemctl is-active` whether
the agent's user manager is still running before it removes an account, and it
REFUSES the removal when the answer cannot be read ("the state before apply
could not be restored, so the account is left alone"). A container has no
manager at all — there is no `systemctl` to ask — so a missing `systemctl`
would leave every account the failed phase created on the host, and the
take-back would report a partial it never had.

So the harness puts a `systemctl` in front of the host that answers the way
this host really stands: there is no manager on a container, so no unit is
active — "inactive", status 3, the way systemd says it. This is the HARNESS
answering for the host, not the product being softened: the product's rule
stands exactly as it is, and a host whose answer cannot be read still stops
the removal.

## 2. The recorded evidence

One row per scenario of `tests/test_container_undo.py`, with the verdict that
was actually observed. Every fact is read by the HOST's own tools inside the
container (`getent passwd`, `getent group`, `id -Gn`, `passwd --status`, the
entries on disk), never by the tool's own opinion of the host.

| # | Scenario | Verdict observed | Layer |
|---|---|---|---|
| 1 | the account could not be created | the playbook failed at `Ensure the agent account exists` (`useradd: the host is busy`); the take-back reported `completed`; afterwards the account, the collaboration group and the private group the phase created are GONE, the developer's groups are the ones they were, and the home and the private state directories are absent | `container` |
| 2 | the private state could not be made | the playbook failed at `Ensure the agent's private state directories` (a FILE stands where the Gradle home has to be); the account was somebody ELSE's, so it was ADOPTED and it STAYS, with its home and with the file in it; the two groups it found are still there; the take-back reported `completed` and said what it kept ("kept the agent account: this script adopted it rather than created it") | `container` |
| 3 | the memberships could not be applied | the playbook failed at `Reconcile the declared account facets` (the item `agent: groups`); the account, the two groups, the home and the three private state directories are gone | `container` |
| 4 | the account was adopted | the playbook failed at the item `agent: primary_group`, and the phase went on to lock the password AFTER it — Ansible carries on with the next item of a loop; the account is still there with the SAME uid, the seam membership it had before the apply is still there, the membership the phase added for the developer is gone, the password is `P` again (`unlocking agent's password (it was usable before apply)`), and the private group and the seam group — both there before the phase — are still there | `container` |
| 5 | the adopted account had no password | the same, and the password state is `NP` again (`removing the lock from agent's password (it had NO password before apply)`) | `container` |
| 6 | the privileged group was taken back | the phase took `docker` away from the account's group list and the NEXT task failed; the take-back gave it back (`returning agent to docker (it held it before apply)`) and the account is in the groups it was in before the apply | `container` |
| 7 | the pool was there before | the pool is untouched: the base, the pool, the budget `4` and the four slot files are the same before and after; the account the phase created is gone | `container` |
| 8 | the home was there before the apply | the apply REFUSED before the first write: `the home /home/agent is already there, but the account agent is not — refusing to take over a directory this script did not create`; no account, no groups, no rule and no journal were written; the home and the FILE in it are exactly as they were; the take-back never ran (there was nothing to take back) | `container` |
| 9 | the failure that is reported | every scenario raised the playbook's own `AgentAccountError` — the take-back never replaced it; the outcome of the take-back is a report (`completed`) on stderr, and the report is attached to the failure as a note only when it is NOT complete | `container` |
| 10 | the rule after a failed phase | there is NO sudoers rule after any of the failed applies: the rule is installed after the identity phase, so a phase that fails never reached it. A rule names a user rather than a uid, and one that outlives its account starts to work for whoever takes that name next | `container` |
| 11 | the rollback after the failed apply | in every scenario the journal the failed apply left behind was there, the rollback read it and finished (`rolled back; the worktrees, their branches and their git data were not touched`), and the journal was destroyed with it; in the adopted scenarios the rollback closed the seam — the account keeps its name and loses the collaboration access | `container` |

The run:

```console
$ AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_undo.py -q
14 passed in 82.50s
```

This is the run on the tree rebased onto `045ce07`: the take-back sits next to
the intents `origin/main` writes for a crash, the preflight speaks main's
vocabulary of a host fact's status, and the harness answers the manager's
question the way §1 says.

## 3. What the run did NOT prove

* **It is not a host run.** The kernel is the host's, and that is all: the
  filesystem, the users, the groups and the absence of systemd are the
  image's. §1 of the procedure says a container result is never evidence
  about a host, and nothing here changes that.
* **A shared pool this phase CREATED is not covered.** The pool is made at
  the END of phase 1, so no task boundary can fail after it exists: the
  take-back of a pool this phase created is covered by the unit layer only.
  What the container run shows is the pool that was there BEFORE.
* **A private state directory that HOLDS DATA is not covered.** The take-back
  removes a private state directory with an `rmdir`, so only an empty one
  goes; a directory with data in it is kept and named. The scenarios break a
  HOST's binary, they do not fill a directory with data — that row is covered
  by the unit layer.
* **The injection is a wrapper in front of the host's own binary.** It
  fails a CALL, not the task graph: the tasks that never ran in these
  scenarios — the pool tasks at the end of phase 1 — are not exercised by
  them.
* **The manager's question is answered by the harness, not by a systemd.**
  The container has no systemd, so "is the agent's manager still running?" is
  answered by the wrapper of §1, the way a host with no manager answers it.
  What the run shows is that the removal happens when that state CAN be
  read; the rule that an answer which cannot be read STOPS the removal is
  covered by the unit layer, not here.
* **No `manual-host` result is recorded.** The procedure of §3 has not been
  run by hand on a host, so every row above is `container`.
