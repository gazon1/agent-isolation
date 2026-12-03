# Verification

How the claims of this repository are proven on a real host.

README.md says what the tool creates and refuses. This file says **how that is
verified**: on which host, with which commands, and what each result proves.
It is the authoritative procedure. A maintainer follows it on a disposable
supported Linux VM, records what happened, and ends up with evidence for every
claim — or with a gap that is named as a gap.

## 1. The evidence labels

Every claim carries one label. A claim with no label is not a claim, it is a
hope.

| Label | What ran | Where | What it proves | What it does NOT prove |
|---|---|---|---|---|
| `unit` | pytest, no privileges, the tool's own seams replaced by fakes | `tests/` | the decision logic, the refusals, the journal transitions | anything about the kernel, about root, or about a real `chown` |
| `container` | `install.sh` end to end in a throwaway container, real root inside it | `tests/test_container_install.py` | the shell logic against a real package manager and a real filesystem | the host: no systemd user session, no real `/dev/kvm`, no cloud image |
| `VM` | a booted Fedora Cloud guest under KVM, the shipped script as root, nothing stubbed in the guest | `tests/test_vm_install.py` | the host behaviour: ownership, ACLs, sudoers, the launcher hand-off, the rollback | anything about a host that is not the image in §2 |
| `manual-host` | a human ran the procedure of §3 on a disposable host | this file, §5 | that the procedure is followable and produced the recorded results | anything beyond the host it ran on |

**A container result is never evidence about a host.** The container image and
the cloud image differ in exactly the ways that matter here — recorded example:
Fedora Cloud ships `/` at 0775 while the container image has 0755, so the
"install is impossible on a stock image" bug was invisible in the container and
only the VM caught it.

## 2. The environment the evidence was recorded on

Record these for EVERY run. A result without them is not a result, it is an
anecdote: the same command on another kernel, another image or another
Ansible is another test.

| What | Value |
|---|---|
| Commit | `135b285cb37b0fa11caffbf300977cb6fcb99a6a` — the recorded runs of §5 were made on this commit, with the lifecycle cases of §4 and this file in it. The commit that records those results is the one after it, and differs from it only in this row and in §5 |
| Image | `Fedora-Cloud-Base-Generic-43-1.6.x86_64.qcow2` (sha256 `846574c8a97cd2d8dc1f231062d73107cc85cbbbda56335e264a46e3a6c8ab2f`) |
| Distro | `Fedora Linux 43 (Cloud)` |
| Kernel | `6.17.1-300.fc43.x86_64` |
| systemd | `258 (258-1.fc43)` |
| Python (system / installed tree) | `Python 3.14.0` (/usr/sbin/python3.14) / `Python 3.14.0` (`agent-isolation/bin/python`) |
| Ansible | `ansible-playbook [core 2.22.0]` |
| git / bubblewrap / acl | `git version 2.56.1` / `bubblewrap 0.12.0` / `getfacl 2.4.0` |
| Test date | `2026-12-03` |

The versions above are the ones the recorded evidence in §5 was produced on.
The image digest is the one `tests/vm_harness.py` checks; a run with a
different image is a different environment and says so.

To collect them in the guest:

```console
$ sudo cat /etc/fedora-release; uname -r
$ sudo /usr/local/lib/agent-isolation/bin/python -V
$ sudo /usr/local/lib/agent-isolation/bin/ansible-playbook --version | head -1
$ git --version; /usr/bin/bwrap --version; getfacl --version
```

## 3. The procedure

The procedure is one lifecycle on a disposable host, in this order. Each step
names the command, the verdict that means "it worked", and the claim the step
proves. Steps 0–2 are the setup, 3–7 the lifecycle, 8–9 the rollback, 10 the
failure path.

### 3.1 The manual procedure and its automated equivalent

Every step below has two forms, and they are NOT the same thing:

- **The manual procedure** — the commands an operator runs on a disposable
  host, and the verdict that means it worked. Running it produces NOTHING by
  itself: the results of a manual run have to be written into §5 by hand, and
  until somebody has done that, the step is unverified.
- **The automated equivalent** — the case in
  `tests/test_vm_install.py::TestVMHostLifecycle` that runs the same commands
  on the disposable guest and asserts the same verdicts. It is `VM` evidence,
  and it is produced by the suite, not by a human.

| Step | Manual procedure | Automated equivalent | What the automated case asserts |
|---|---|---|---|
| 2 | `getfacl -R -p <worktree> > /tmp/acl.before` | `acl_dump()` in the case | the ACL dump of the worktree, kept in memory and compared with the one taken after the rollback |
| 3 | `agent-account apply` | `test_the_lifecycle_from_a_fresh_host_to_a_verified_one` | exit 0, the uid of the agent, and the membership of the seam group |
| 4 | `apply` again, `diff` the two dumps | the same case | the ACL dump after the second apply is byte for byte the one before it |
| 5 | `loginctl enable-linger`, `systemctl start user@<uid>`, `check` | the same case, and `test_a_verdict_that_cannot_be_taken_is_not_a_verdict` | exit 0 and `every invariant holds` as the developer; exit 3 and `UNVERIFIED` for the caller that cannot read the agent's sudo rules |
| 6 | `agent-account run -- id -u` | the same case | exit 2 without the pool tool, exit 0 and the agent's uid with it |
| 7 | `git status`, `git hash-object -w`, `git add`, `git commit` | the same case | the reads work, the writes are refused, and the index and the refs do not move |
| 8–9 | `rollback`, then `diff` against the baseline | `test_a_rollback_restores_the_acl_state_it_captured` | the ACL state, the accounts, the journal and the files the tool did not write, compared with the captured baseline |
| 10 | `chattr +i` on the object store | `test_a_failure_at_the_acl_phase_leaves_a_journal_a_rollback_can_use`, `test_a_rollback_that_cannot_finish_keeps_the_journal` | the journal and the snapshots survive a failed apply, an incomplete rollback keeps them, and the retry finishes |

### 0. The host

A disposable, supported Linux host (Fedora 43 was used) with KVM or real
hardware, a developer account with passwordless sudo, and a worktree OUTSIDE
the developer's home — the home is closed to the agent, so a worktree inside it
cannot be authorized:

```console
$ sudo dnf -y install uv git acl bubblewrap shadow-utils sudo
$ sudo install -d -m 0755 -o "$USER" -g "$USER" /srv/agent-work
$ git init -q /srv/agent-work/wt
$ git -C /srv/agent-work/wt config user.email a@b
$ git -C /srv/agent-work/wt config user.name a
```

### 1. Install

```console
$ sudo ./install.sh
```

Verdict: `Installed:` on stdout, and a root-owned tree that is not
group/world writable.

Proves: the installer produces a tree root owns (`VM`),
`install.sh` resolves its tools from its own trusted `PATH` (`unit`),
and the console script works for an unprivileged caller (`VM`).

### 2. Capture the baseline

Before anything is provisioned, the ACL state of the worktree is read from the
kernel. This is the baseline the rollback is judged against — a reading of the
HOST, not of the tool's journal:

```console
$ sudo getfacl -R -p /srv/agent-work/wt > /tmp/acl.before
```

In the automated equivalent the dump is not written to a file: the case keeps
it in memory (`acl_dump()`) and compares it with the dump taken after the
rollback. Same reading of the host, same comparison — the file is only what
a human needs to do it by hand.

### 3. Fresh provisioning

```console
$ sudo agent-account apply --dev "$USER" /srv/agent-work/wt
```

Verdict: exit 0 and `=== done; verify with: agent-account check ...`.

Proves: the account, the seam group, the ACL grants and the sudoers rule are
created, and the journal records what was created (`unit` for the
decisions, `VM` for the result on a real host).

### 4. Idempotent re-apply

Run the same command again, on the host that is already provisioned:

```console
$ sudo getfacl -R -p /srv/agent-work/wt > /tmp/acl.after-reapply
$ sudo agent-account apply --dev "$USER" /srv/agent-work/wt
$ sudo getfacl -R -p /srv/agent-work/wt | diff - /tmp/acl.after-reapply
```

Verdict: exit 0, and `diff` prints nothing.

The re-apply runs BEFORE the agent's user manager starts (step 5): the
manager runs as the agent, and the tool refuses to change the shared pool
under a running agent session (MEASURED: "the agent's account (agent) has
running processes").

Proves: a second apply converges — it does not re-snapshot over the first
snapshot, does not change the grants, and does not claim ownership of anything
it did not create (`unit` for the journal transitions, `VM` for the
host).

### 5. Check

The agent needs a systemd user manager of its own: the launcher creates a
scope inside it, and a host where that manager was never started has no scope
to create. MEASURED on the guest: without the manager the scope probe FAILS
and `check` exits 1; with it, the same host exits 0.

```console
$ sudo loginctl enable-linger agent
$ sudo systemctl start user@"$(id -u agent)".service
$ agent-account check --dev "$USER" /srv/agent-work/wt        # unprivileged
$ sudo agent-account check --dev "$USER" /srv/agent-work/wt  # as root
```

Verdicts: the root run exits **0** and prints `every invariant holds`. The
unprivileged run exits **3** — "nothing failed, but a boundary could not be
examined" — whenever the caller cannot read the agent's sudo rules, and must
NOT print `every invariant holds`. Whether that caller is such a caller is a
property of the HOST, not of the tool: the documented developer holds one
narrow rule (`dev ALL=(agent) NOPASSWD: /usr/bin/env`) and cannot list the
agent's policy, so on that host the unprivileged run exits 3 (MEASURED:
`UNVERIFIED agent's sudo rights UNVERIFIED (needs root)`); on a host whose
developer is a full sudoer the same command can examine the boundary and
exits 0.

Proves: a probe that could not answer is never reported as a passing probe
(`unit` for the three-outcome report, `VM` for the exit codes on a real
host).

### 6. The launcher hand-off

From inside the worktree, as the developer:

```console
$ cd /srv/agent-work/wt
$ agent-account run -- id -u
```

Verdict: exit 0 and the AGENT's uid — never uid 0, never the developer's.

THE HOST MUST HAVE THE POOL TOOL. This host counts every heavy BUILD the
agent runs against a shared pool, so a launch whose agent could never take a
slot of that budget is REFUSED (exit 2, and the refusal names the pool and
says that there is no `heavy` on the agent's PATH). MEASURED on the guest:
the refusal comes first, and after a stand-in for that tool is installed in a
directory the agent can execute (`/usr/local/bin/heavy`), the same command
hands off and prints the agent's uid. The stand-in proves the HAND-OFF; it
proves nothing about the budget, which is the developer's own tool.

Proves: the developer's call becomes the agent's process, inside the namespace
and the systemd scope the tool promises (`unit` for the hand-off,
`VM` for the whole transition on a real host).

### 7. Git, inside the authorized worktree

```console
$ agent-account run -- git status --porcelain
$ agent-account run -- sh -c 'printf hello | git hash-object -w --stdin'
$ git -C /srv/agent-work/wt cat-file -t <the sha the agent printed>
$ agent-account run -- git add f                           # must be refused
$ agent-account run -- git commit -m 'the agent commits'   # must be refused
$ git -C /srv/agent-work/wt ls-files --stage               # unchanged
$ git -C /srv/agent-work/wt rev-parse HEAD                 # unchanged
```

| Operation | Expected result |
|---|---|
| `git status` | allowed — exit 0 |
| `git hash-object -w` | allowed — exit 0, and the object lands in the developer's repository |
| `git add` | refused — non-zero exit, `index.lock` |
| `git commit` | refused — non-zero exit, `index.lock` |

Verdicts: the reads exit 0 — git's own ownership guard does not turn the
agent's calls in the developer's repository into a refusal — and the object the
agent wrote is in the DEVELOPER's repository (`blob`).

WHAT THE AGENT MAY NOT DO IS PART OF THE POLICY, NOT A FAILURE: the
collaboration group gets `r-x` on the git metadata directory itself, so the
INDEX is read-only and `git add` / `git commit` are refused (MEASURED:
`fatal: Unable to create '.../.git/index.lock': Read-only file system`). The
writable parts are the object store, the refs and the logs — so what the
agent writes lands in the developer's repository without the agent being able
to rewrite the index the developer staged.

THE REFUSAL IS PROVEN BY THE STATE, NOT BY THE MESSAGE: after the two refused
commands the index (`git ls-files --stage`) and the history
(`git rev-parse HEAD`) are exactly what they were, and `git fsck` is clean.
A command that failed and changed the index anyway would be a failure that
did not hold.

SCOPE: this is the shape of a PLAIN worktree, where the index is
`.git/index` — inside the metadata directory the agent may not write. In a
LINKED worktree the index is `.git/worktrees/<name>/index`, inside a
directory the agent MAY write, and there `git add` and `git commit` work —
the measurement is recorded in the tool's own source, in the comment above the
grants in `src/agent_isolation/acl.py`. This step covers the plain worktree;
the linked one is a different shape and is NOT claimed here.

Proves: the authorized worktree is writable for the agent, the git metadata
the agent writes to is the developer's, and the policy's read-only index is
the index the developer staged (`unit` for the safe.directory handling,
`VM` for the operations themselves).

### 8. Rollback

STOP THE AGENT FIRST. The agent's own systemd user manager runs as the agent,
so the host looks like "the agent is running" and the rollback refuses to
touch it (MEASURED: "the agent's account (agent) has running processes").
That is the same precondition the provisioning side enforces — one predicate,
one message, both sides refuse.

```console
$ sudo systemctl stop user@"$(id -u agent)".service
$ sudo agent-account rollback --dev "$USER" /srv/agent-work/wt
```

Verdict: exit 0 and `=== rolled back; the worktrees, their branches and their
git data were not touched ===`.

Proves: what this tool created is removed, and what it did not create is left
alone — an ADOPTED account survives the rollback (`unit` and `VM`).

### 9. Compare with the baseline

```console
$ sudo getfacl -R -p /srv/agent-work/wt | diff - /tmp/acl.before
$ getent passwd agent || echo 'the account is gone'
$ ls /etc/sudoers.d/50-agent-account || echo 'the drop-in is gone'
$ ls /var/lib/agent-account/state.json || echo 'the journal is gone'
```

The files the tool did NOT write are compared by CONTENT and by ownership,
not by existence — a rollback that rewrote a file it had no business touching
would pass an existence check:

```console
$ stat -c '%U %G %a' /etc/sudoers.d/99-not-ours
$ cat /etc/sudoers.d/99-not-ours
$ stat -c '%U %G %a' /srv/agent-work/wt/keep-me
$ cat /srv/agent-work/wt/keep-me
```

Verdict: `diff` prints nothing; the account, the group, the sudoers drop-in
and the journal are gone; the worktree, its git history and everything the
tool did NOT create are untouched — with the content, the owner, the group
and the mode they had before.

Proves: the rollback restored the captured ACL state AND removed only the
resources the journal recorded as created. Anything else on the host — a
sudoers file of somebody else's, a file in the worktree — must survive it. A
rollback that cannot be proven to have restored the state is reported as
incomplete, and the journal is kept.

### 10. Failure injection: a partial apply, a partial rollback, a retry

The one externally visible mutation boundary worth failing on purpose is the
ACL phase: it is the last phase, so the identity phase has already changed the
host. The repository's object store is where the grants land, so it is where
the phase can be made to fail: make it immutable and the ACL phase cannot
write to it.

**10a. The apply fails.** The host is half provisioned, and the recovery data
is there:

```console
$ sudo chattr +i /srv/agent-work/wt/.git/objects
$ sudo agent-account apply --dev "$USER" /srv/agent-work/wt   # fails in the ACL phase
$ ls -l /var/lib/agent-account/state.json                      # the journal is there
$ ls /var/lib/agent-account/acl                                # the snapshots are there
$ getent passwd agent                                          # the account is there
$ sudo chattr -i /srv/agent-work/wt/.git/objects
$ sudo agent-account rollback --dev "$USER" /srv/agent-work/wt # recovers
```

Verdicts: the apply exits non-zero and names the failed playbook; the journal,
the snapshots and the account are all there; the rollback afterwards exits 0
and the host is back to the baseline of step 2.

**10b. The rollback cannot finish.** Now the grant HAS landed, and the object
store is made immutable afterwards: the restore cannot rewrite the ACL it has
to take away.

```console
$ sudo agent-account apply --dev "$USER" /srv/agent-work/wt    # succeeds
$ sudo chattr +i /srv/agent-work/wt/.git/objects
$ sudo agent-account rollback --dev "$USER" /srv/agent-work/wt # exits non-zero
$ ls /var/lib/agent-account/state.json                         # STILL there
$ sudo chattr -i /srv/agent-work/wt/.git/objects
$ sudo agent-account rollback --dev "$USER" /srv/agent-work/wt # the retry finishes
```

Verdicts: the blocked rollback exits non-zero and KEEPS the journal; the retry
exits 0 and the host is back to the baseline of step 2.

Proves: a failed apply retains enough journal and snapshots for a safe retry,
and an incomplete rollback never destroys the recovery data.

AND NOTHING MAY DELETE THE RECOVERY DATA TO MAKE A HOST LOOK CLEAN: the
cleanup between the cases of the automated equivalent fails the case when the
rollback does not finish, instead of removing the journal and the snapshots.
A case that carried on would run on a host nobody restored and would report a
result about it.


## 4. The phase matrix

One row per phase of `apply` and `rollback`, with what each phase leaves
behind when it fails. The last two columns are where the evidence for that row
lives.

| Phase | What changes on the host | What the journal holds | Failed on purpose | Verdict | Recovery data left behind | Evidence |
|---|---|---|---|---|---|---|
| Preflight | nothing | nothing | a refused precondition (a worktree in the home, a world-writable shared root) | exit 2, the host is untouched | none needed | `unit`: `test_provision.py::test_a_refused_apply_leaves_the_host_untouched` |
| Snapshot | nothing yet | one `getfacl` dump per target | `getfacl` fails | exit 2, no grant was written | the dumps taken so far | `unit`: `test_provision.py::test_a_failed_getfacl_stops_the_run` |
| Baseline | nothing yet | the password state, the memberships, the heavy pool ownership | — | — | the baseline | `unit`: `test_state.py` |
| Sudoers promotion | `/etc/sudoers.d/50-agent-account` | `owns(sudoers)` and the identity of the file | the drop-in is owned by somebody else | exit 2, before the account exists | the journal and the baseline | `unit`: `test_sudoers.py` |
| Identity phase (playbook 1) | group, account, home, memberships | the ownership claims, written AFTER the playbook | the playbook fails | exit 2, and NO claim about the account | the journal without the account claim | `unit`: `test_provision.py::test_a_failure_in_the_identity_phase_leaves_no_claim_about_the_account` |
| ACL phase (playbook 2) | the grants on the roots and the shared tree | the grants, recorded after the playbook | the object store is made immutable | exit 2 | the snapshots and the ownership claims | `unit`: `test_provision.py::test_a_failure_in_the_acl_phase_still_leaves_the_snapshots` — `VM`: `test_a_failure_at_the_acl_phase_leaves_a_journal_a_rollback_can_use` |
| Post-apply verification | nothing | — | the sudo rules cannot be read | `apply` prints a note; `check` exits 3 — never a success | the journal is intact | `unit`: `test_provision.py::test_an_unverifiable_FINAL_audit_is_only_a_warning`, `test_check.py` — `VM`: `test_a_verdict_that_cannot_be_taken_is_not_a_verdict` |
| Rollback | the snapshots are restored, what the record says it created is removed | destroyed LAST | the restore fails (the granted path was made immutable) | exit non-zero, and the journal is KEPT | the journal and the snapshots | `unit`: `test_rollback.py` — `VM`: `test_a_rollback_that_cannot_finish_keeps_the_journal` |
| Retry after a partial rollback | the same, now finishing | destroyed when the last step succeeded | — | exit 0, the host is back to the baseline | — | `VM`: `test_a_rollback_that_cannot_finish_keeps_the_journal` |

The rule the last three rows exist for: **the journal is destroyed last, or
not at all.** A rollback that could not finish keeps the recovery data, because
the next rollback falls back to REMOVING entries instead of restoring them when
the snapshots are gone.

## 5. The recorded evidence

One row per step of §3, with the verdict that was actually observed. Fill this
in every time the procedure is run; an empty table is an unverified procedure.

| # | Step | Verdict observed | Layer |
|---|---|---|---|
| 1 | install | `Installed:`; the tree is root-owned and not group/world writable | `VM` |
| 2 | baseline captured | the ACL dump of the worktree, taken before anything was provisioned and compared with the one taken after the rollback | `VM` |
| 3 | fresh provisioning | exit 0; `=== done; verify with: …`; the agent got uid 1001, the group agent-dev holds fedora and agent | `VM` |
| 4 | idempotent re-apply | exit 0; the ACL dump is byte for byte the one before it | `VM` |
| 5 | check (unprivileged / root) | exit 0 and `every invariant holds` as the developer; exit 3 with `UNVERIFIED agent's sudo rights UNVERIFIED (needs root)` as the narrow-rule developer; exit 0 as root | `VM` |
| 6 | launcher hand-off | exit 2 with "there is no `heavy` on the agent's PATH at all"; exit 0 and the agent's uid once a stand-in for that tool is installed | `VM` |
| 7 | git in the authorized worktree | `git status` exits 0 (no dubious-ownership refusal); the object the agent wrote is a `blob` in the developer's repository; `git add` and `git commit` are refused with "fatal: Unable to create '.../.git/index.lock': Read-only file system" (the index is read-only by policy), and the index and `HEAD` are unchanged after both refusals | `VM` |
| 8 | rollback | exit 0 and `=== rolled back; the worktrees, their branches and their git data were not touched ===` | `VM` |
| 9 | baseline restored | the ACL dump after the rollback is identical to the one of step 2; the account, the group, the sudoers drop-in and the journal are gone; the worktree, its history, and everything the tool did not create are not — the latter compared by content, owner, group and mode, not by existence | `VM` |
| 10 | failure injection and retry | the apply exits 2 in the ACL phase and leaves the journal, the snapshots and the account; the rollback that cannot restore exits non-zero and KEEPS the journal; the retry exits 0 and the host is back to the baseline of step 2 | `VM` |

No `manual-host` result is recorded yet: the procedure of §3 has not been
run by hand on a host, so every row of this table is `VM`.

The `VM` rows are automated: the cases in
`tests/test_vm_install.py::TestVMHostLifecycle` are §3 and §4 of this file as
code, on the disposable guest, with the same commands and the same verdicts
(the mapping is in §3.1). The `manual-host` rows are NOT: they are what a
human gets by following §3 by hand, and they belong in this table only after
somebody has run it and written down what happened. A step nobody ran is not
a `manual-host` result.

```console
$ AGENT_ISOLATION_VM_TEST=1 pytest tests/test_vm_install.py -k TestVMHostLifecycle -v
```

### 5.1 What the recorded run did NOT prove

The guest suite has cases that are NOT part of this procedure. On the
environment of §2 four of them failed, and a verdict nobody looked at is not
evidence either way — so they are recorded here with what was observed:

| Case | Verdict observed | Layer |
|---|---|---|
| `TestVMInstall::test_apply_and_check_work_through_the_installed_tool` | `check` exits 1: `a scope cannot be created here: systemd-run failed (Failed to connect to user scope bus via local transport)` — the agent's user manager was never started on that host, so the scope the launcher creates has no manager to live in | `VM` |
| `TestVMInstall::test_run_works_for_the_documented_narrow_rule_developer` | the launch is refused: `cannot inspect the shared heavy pool /var/lib/agent-account/heavy/default: Permission denied` — the caller holds no membership of the seam group, and the guest has no `heavy` at all | `VM` |
| `TestVMInstall::test_a_shared_toolchain_is_usable_and_the_home_stays_closed` | the same scope probe fails in `check`, so the run never reaches the toolchain the case is about | `VM` |
| `TestVMInstall::test_a_sigkill_during_apply_leaves_a_journal_rollback_can_use` | the journal held `user=None` when the kill landed: the account is created INSIDE the identity playbook and the journal records the ownership claim AFTER it, and the interruption fell into that window | `VM` |

These four cases are untouched by this work — the change to
`tests/test_vm_install.py` only ADDS a class after them and the reset it
uses — and they fail the same way on the base commit
`4ffb7a9e6d2f66868453fe4fa879dbc88aa7b295`. They are gaps of this environment
and of the guest suite, not of the lifecycle this file verifies, and this
file does not claim them.

The recorded runs, for the record:

| Run | Result |
|---|---|
| `pytest tests/test_vm_install.py -k TestVMHostLifecycle` (the five cases alone), on the commit of §2 | 5 passed, 13 deselected (4m21s) — the recorded run of this section |
| `pytest tests/test_vm_install.py` (the whole file, 18 cases), on the commit of §2 | 14 passed, 4 failed (9m23s) — the four above; the five cases of `TestVMHostLifecycle` are among the fourteen, alone and in the full suite |
| `pytest -q` (the unprivileged suite), on the commit of §2 | 1321 passed, 45 skipped — the five lifecycle cases are among the skips until `AGENT_ISOLATION_VM_TEST=1` is set |
| the same VM file with the lifecycle class removed, i.e. the base commit `4ffb7a9e6d2f66868453fe4fa879dbc88aa7b295` (13 cases, 5m51s) | 9 passed, 4 failed — the same four |


## 6. What is NOT evidence

- **A container run.** It proves the shell logic in a container. It proves
  nothing about the host: see §1.
- **A `check` that says the invariants hold when a boundary could not be
  examined.** A caller who cannot read the agent's sudo rules gets exit 3 and
  an UNVERIFIED line; a caller who can (a full sudoer) gets exit 0 and a
  verdict. What is NOT evidence is a report that says "every invariant holds"
  while a probe could not answer.
- **The tool saying it did it.** The journal is the tool's own claim about
  itself. The evidence is a reading of the host: `getfacl`, `getent`,
  `ls`, `id -u` from the agent's own session.
- **An `apply` that printed `=== done`.** The line says the run reached
  its end. The verdict is the `check` that follows.
- **The unit suite, for a host claim.** It runs unprivileged with the tool's
  own seams replaced. It is the authority for the DECISIONS, never for the
  host.

## 7. Reconciliation with the README

- README.md describes what the tool creates; this file describes how that is
  proven. The README links here from the suite it points at.
- The README's claims about the guest suite are the claims of §5: the tree is
  root-owned, the installed copy is the one that runs, the account is created
  and rolled back, the launcher hand-off works, and a rollback restores the
  ACL state it captured.
- `docs/architecture/agent-uid.md` does not exist in this tree and is not
  added. The rules about the numbers the agent is given live in README.md
  ("The numbers the agent is given") and in
  `src/agent_isolation/accounts.py`, and they are verified by the unit
  suite and by the guest suite — not by a document path that was never there.

