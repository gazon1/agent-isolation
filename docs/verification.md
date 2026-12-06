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
| `VM` | a booted Fedora Cloud guest under KVM, the shipped script as root, nothing stubbed in the guest | `tests/test_vm_install.py` | the host behaviour: ownership, ACLs, sudoers, the launcher hand-off, the rollback | anything about a host that is not the image of the record (§5) |
| `manual-host` | a human ran the procedure of §3 on a disposable host | the record of the run (§5) | that the procedure is followable and produced the recorded results | anything beyond the host it ran on |

**A container result is never evidence about a host.** The container image and
the cloud image differ in exactly the ways that matter here — recorded example:
Fedora Cloud ships `/` at 0775 while the container image has 0755, so the
"install is impossible on a stock image" bug was invisible in the container and
only the VM caught it.

## 2. The environment a run is recorded on

Record these for EVERY run. A result without them is not a result, it is an
anecdote: the same command on another kernel, another image or another
Ansible is another test.

| What | Value |
|---|---|
| Commit | the exact SHA the run was made on — never "the branch" |
| Image | the image and its sha256 |
| Distro | |
| Kernel | |
| systemd | |
| Python (system / installed tree) | |
| Ansible | |
| git / bubblewrap / acl | |
| Test date | |

The values of a run live in the record of that run — see §5. The image digest
is the one `tests/vm_harness.py` checks; a run with a different image is a
different environment and says so.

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
  itself: the results of a manual run have to be written into the record of the
  run by hand, and until somebody has done that, the step is unverified.
- **The automated equivalent** — the case in
  `tests/test_vm_install.py::TestVMHostLifecycle` that runs the same commands
  on the disposable guest and asserts the same verdicts. It is `VM` evidence,
  and it is produced by the suite, not by a human.

| Step | Manual procedure | Automated equivalent | What the automated case asserts |
|---|---|---|---|
| 2 | `getfacl -R -p <worktree> > /tmp/acl.before`, and the values of the control objects recorded in step 0 | `acl_dump()` and `HostBaseline.capture()` in the case | the ACL dump of the worktree, and the content, owner, group, mode and ACL of the control objects, kept in memory and compared with the ones taken after the rollback |
| 3 | `agent-account apply` | `test_the_lifecycle_from_a_fresh_host_to_a_verified_one` | exit 0, the uid of the agent, and the membership of the seam group |
| 4 | `apply` again, `diff` the two dumps | the same case | the ACL dump after the second apply is byte for byte the one before it |
| 5 | `loginctl enable-linger`, `systemctl start user@<uid>`, `check` | the same case, and `test_a_verdict_that_cannot_be_taken_is_not_a_verdict` | exit 0 and `every invariant holds` as the developer; exit 3 and `UNVERIFIED` for the caller that cannot read the agent's sudo rules — a full sudoer gets exit 0, only the narrow-rule developer gets exit 3 |
| 6 | `agent-account run -- id -u` | the same case | exit 2 without the pool tool, exit 0 and the agent's uid with it |
| 7 | `git status`, `git hash-object -w`, `git add`, `git commit`, with the pool tool of step 6 in place | `test_git_in_the_authorized_worktree_reads_but_does_not_write` | the reads work, the writes are refused, and the index and the refs do not move |
| 8–9 | `rollback`, then `diff` against the baseline | `test_a_rollback_restores_the_acl_state_it_captured` | the ACL state, the accounts, the journal and the control files, compared with the captured baseline |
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

The CONTROL OBJECTS go on the host before anything is provisioned: they are
what the tool did NOT write, and they have to survive the rollback (step 8)
untouched. The sudoers one is a comment — a RULE would change what `sudo`
does on the host, and this procedure is about the rollback, not about the
policy.

Both paths have to be FREE first. This procedure OVERWRITES what is there and
could not put it back, and the original values are recorded AFTER the write —
so a file that was already on the host would be destroyed without ever being
noticed. A symlink counts as occupied too, even one that points nowhere: it is
still a path this procedure would write through. A path that is taken STOPS
the procedure here, with nothing changed:

```console
$ sudo -n true; echo "exit: $?"                                  # 0 — sudo works
$ sudo test -e /etc/sudoers.d/99-not-ours; echo "exit: $?"       # 1 — not there as a file
$ sudo test -L /etc/sudoers.d/99-not-ours; echo "exit: $?"       # 1 — and not there as a link
$ test -e /srv/agent-work/wt/keep-me; echo "exit: $?"            # 1 — not there as a file
$ test -L /srv/agent-work/wt/keep-me; echo "exit: $?"            # 1 — and not there as a link
```

A 0 on either question means the path is OCCUPIED: stop, leave the host
as it is, and use another path. A 1 on both means the path is FREE. Any
other code means the question could not be answered — that is UNVERIFIED,
not free, and the path is treated as occupied for the same reason: nobody
may write onto a path nobody could read. The automated suite does exactly
this — it checks the path first and fails the case with a clear message
instead of overwriting what the host carries.

```console
$ printf '# a file this tool did not write\n' | sudo tee /etc/sudoers.d/99-not-ours > /dev/null
$ sudo chown root:root /etc/sudoers.d/99-not-ours
$ sudo chmod 0440 /etc/sudoers.d/99-not-ours
$ printf 'keep me\n' > /srv/agent-work/wt/keep-me
$ chmod 0600 /srv/agent-work/wt/keep-me
```

Their ORIGINAL values are recorded now — the content, the owner, the group, the
mode and the ACL — because step 9 compares the host against them, and there is
nothing to compare against if they were not written down. The ACL belongs to
the state of the file: the entries that say WHO may read it are exactly what a
rollback has to put back.

```console
$ sudo stat -c '%U %G %a' /etc/sudoers.d/99-not-ours | sudo tee /tmp/99-not-ours.meta
root root 440
$ sudo cat /etc/sudoers.d/99-not-ours | sudo tee /tmp/99-not-ours.content
# a file this tool did not write
$ stat -c '%U %G %a' /srv/agent-work/wt/keep-me | tee /tmp/keep-me.meta
fedora fedora 600
$ cat /srv/agent-work/wt/keep-me | tee /tmp/keep-me.content
keep me
$ sudo getfacl -p /etc/sudoers.d/99-not-ours | sudo tee /tmp/99-not-ours.acl
$ getfacl -p /srv/agent-work/wt/keep-me | tee /tmp/keep-me.acl
```

The owner and the group of `keep-me` are the operator's own; the sudoers
sentinel is root:root and 0440, because `sudo` reads that directory and an
ordinary user cannot even look into `/etc/sudoers.d` — every command that
touches it below is run with `sudo`.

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

The control objects of step 0 are part of the baseline as well: their values
were written down in step 0, and step 9 compares the host against them.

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

From inside the worktree, as the developer — first on a host WITHOUT the pool
tool, then with a stand-in for it:

```console
$ cd /srv/agent-work/wt
$ agent-account run -- id -u                    # must be refused: exit 2

# The path must be FREE: a host that already carries a tool of its own keeps
# it, and the stand-in is not written over it.
$ sudo test -e /usr/local/bin/heavy; echo "exit: $?"   # 1 — not there as a file
$ sudo test -L /usr/local/bin/heavy; echo "exit: $?"   # 1 — and not there as a link

# A stand-in for the pool tool, in a directory the agent can execute:
$ sudo tee /usr/local/bin/heavy >/dev/null <<'EOF'
#!/bin/sh
echo stand-in-heavy
exit 0
EOF
$ sudo chmod 0755 /usr/local/bin/heavy
$ agent-account run -- id -u                    # exit 0, the agent's uid
$ sudo rm -f /usr/local/bin/heavy              # the stand-in goes again
$ sudo test -e /usr/local/bin/heavy; echo "exit: $?"   # 1 — the stand-in is gone
```

Verdicts: the first run exits **2** and names the pool and the missing
`heavy`; the second exits 0 and prints the AGENT's uid — never uid 0, never
the developer's. The stand-in is a temporary file: it goes away with the
step, and its ABSENCE afterwards is checked as well — a cleanup that did not
work would change what the next step sees on the host.

The path is checked BEFORE the stand-in is written, and it is checked by its
RETURN CODE, so a look that was refused is never read as a free path. A
symlink counts as occupied as well, even one that points nowhere: it is still
a path the stand-in would be written through. A host whose image already
carries a tool there keeps that tool: this procedure does not overwrite it and
does not remove it afterwards, and the step is stopped there — the file
belongs to the host, not to this run.

THE HOST MUST HAVE THE POOL TOOL. This host counts every heavy BUILD the
agent runs against a shared pool, so a launch whose agent could never take a
slot of that budget is REFUSED (exit 2, and the refusal names the pool and
says that there is no `heavy` on the agent's PATH). MEASURED on the guest:
the refusal comes first, and after a stand-in for that tool is installed in a
directory the agent can execute (`/usr/local/bin/heavy`), the same command
hands off and prints the agent's uid. The stand-in proves the HAND-OFF; it
proves nothing about the budget, which is the developer's own tool — so the
stand-in is a temporary file, created for this step and removed with it.

Proves: the developer's call becomes the agent's process, inside the namespace
and the systemd scope the tool promises (`unit` for the hand-off,
`VM` for the whole transition on a real host).

### 7. Git, inside the authorized worktree

THE POOL TOOL MUST BE IN PLACE: the agent's git calls go through the
launcher, and a host that counts heavy builds against a shared pool refuses
the launch when the agent has no `heavy` on its PATH (step 6). On a host
with no shared pool there is nothing to install.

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
```

The tool's own resources must be GONE, and the check has to tell an ABSENCE
from a REFUSAL TO LOOK: `ls … || echo 'gone'` prints the same thing when
the file is not there and when the listing was denied, so a check that cannot
answer would read as a proof. The check is therefore `sudo test -e` and its
RETURN CODE, read explicitly — and `sudo` itself is checked once, so a
`sudo` that cannot run at all is never read as "the file is not there":

```console
$ sudo -n true; echo "exit: $?"                              # 0 — sudo works
$ sudo sh -c 'test -e /etc/sudoers.d/50-agent-account'; echo "exit: $?"   # 1 — not there as a file
$ sudo sh -c 'test -L /etc/sudoers.d/50-agent-account'; echo "exit: $?"   # 1 — not there as a link
$ sudo sh -c 'test -e /var/lib/agent-account/state.json'; echo "exit: $?"  # 1 — not there as a file
$ sudo sh -c 'test -L /var/lib/agent-account/state.json'; echo "exit: $?"  # 1 — not there as a link
$ sudo sh -c 'test -e /var/lib/agent-account/acl'; echo "exit: $?"        # 1 — the snapshots are gone
$ sudo sh -c 'test -L /var/lib/agent-account/acl'; echo "exit: $?"        # 1 — not there as a link
$ getent passwd agent; echo "exit: $?"                        # 2 — the account is gone
$ getent group agent-dev; echo "exit: $?"                     # 2 — the seam group is gone
$ getent group agent; echo "exit: $?"                        # 2 — the private group is gone
```

Verdict: every path check answers 1 and every `getent` answers 2.

The ACL snapshots go with the journal: they are the tool's to destroy, and a
rollback that reported success and left them behind did not finish its work.
They are never taken away by hand — they are the recovery data of a rollback
that did NOT finish, and the tool destroys them itself when it does.

The codes are part of the contract, and only those codes are read as an
answer:

| check | the resource IS there | the resource is NOT there | anything else |
| --- | --- | --- | --- |
| `getent passwd/group NAME` | 0 | 2 | UNVERIFIED |
| `test -e PATH` | 0 | 1 | UNVERIFIED |
| `test -L PATH` | 0 | 1 | UNVERIFIED |

A PATH is asked about TWICE, because `test -e` FOLLOWS a symlink: a link
whose target is gone answers 1 — as if the path were not there at all, and
a host still carrying such a link would be called clean. So the path is
there when EITHER question answers 0, and it is gone only when BOTH answer
1. The same two questions are what make a path FREE before step 0 writes to
it.

An UNEXPECTED code is not an absence: a command that failed, a lookup that
could not be answered, a `sudo` that cannot run — none of them prove that
anything is gone, and none of them may be treated as "it is not there". Such
a check is UNVERIFIED, and the run stops on it: the state of the resource is
simply not known. The automated suite reads every one of these checks the
same way, and a resource whose state could not be read is never counted as
gone and never taken away as if this run had made it.

The private group of the agent — the group with the SAME NAME as the account
— is asked about BY NAME and not on the word of the removal: `userdel
--remove` takes the account's own group away only where the host's
USERGROUPS_ENAB allows it, and a host that sets it `no` leaves the group
behind on its own. The contract is checked on the host, not on the side
effect of a command.

The control objects — the ones the tool did NOT write — are compared by
CONTENT, by ownership and by ACL, not by existence: a rollback that rewrote a
file it had no business touching, or changed who may read it, would pass an
existence check. The values recorded in step 0 are the ones to compare
against, and `diff` prints nothing when they are the same:

```console
$ sudo stat -c '%U %G %a' /etc/sudoers.d/99-not-ours | diff - /tmp/99-not-ours.meta
$ sudo cat /etc/sudoers.d/99-not-ours | diff - /tmp/99-not-ours.content
$ stat -c '%U %G %a' /srv/agent-work/wt/keep-me | diff - /tmp/keep-me.meta
$ cat /srv/agent-work/wt/keep-me | diff - /tmp/keep-me.content
$ sudo getfacl -p /etc/sudoers.d/99-not-ours | diff - /tmp/99-not-ours.acl
$ getfacl -p /srv/agent-work/wt/keep-me | diff - /tmp/keep-me.acl
```

Verdict: `diff` prints nothing; the account, the seam group, the private
group, the sudoers drop-in, the journal and the ACL snapshots are gone; and
the CONTROL OBJECTS are untouched — with the content, the owner, the group, the
mode and the ACL they had before.

The control objects are exactly these, and not "everything the tool did not
create":

- the ACL state of the test worktree;
- the agent account, the seam group and the private group of the agent;
- the sudoers drop-in of step 0, which the tool did not write;
- the file in the worktree of step 0;
- and, after the rollback, the ABSENCE of the tool's own resources.

Proves: the rollback restored the captured ACL state AND removed only the
resources the journal recorded as created. The control objects — a sudoers
file of somebody else's, a file in the worktree — must survive it. A
rollback that cannot be proven to have restored the state is reported as
incomplete, and the journal is kept.

### 10. Failure injection: a partial apply, a partial rollback, a retry

The one externally visible mutation boundary worth failing on purpose is the
ACL phase: it is the last phase, so the identity phase has already changed the
host. The repository's object store is where the grants land, so it is where
the phase can be made to fail: make it immutable and the ACL phase cannot
write to it.

A fault that was not injected is not a fault: the case would go on to measure
a scenario that never happened. So the injection is VERIFIED — `chattr` has to
succeed, and `lsattr` has to show the immutable flag afterwards; and the flag
has to be gone after it was taken away. The automated equivalent does exactly
that, and stops the case if the fault could not be set.

**10a. The apply fails.** The host is half provisioned, and the recovery data
is there:

```console
$ sudo chattr +i /srv/agent-work/wt/.git/objects
$ sudo lsattr -d /srv/agent-work/wt/.git/objects          # the immutable flag is there — the fault is real
$ sudo agent-account apply --dev "$USER" /srv/agent-work/wt   # fails in the ACL phase
$ sudo test -e /var/lib/agent-account/state.json; echo "exit: $?"  # 0 — the journal is there
$ sudo ls -l /var/lib/agent-account/acl                            # the snapshots are there
$ getent passwd agent; echo "exit: $?"                              # 0 — the account is there
$ sudo chattr -i /srv/agent-work/wt/.git/objects
$ sudo lsattr -d /srv/agent-work/wt/.git/objects          # and the flag is gone again
$ sudo agent-account rollback --dev "$USER" /srv/agent-work/wt # recovers
```

Verdicts: the apply exits 2 and names the failed playbook; the journal,
the snapshots and the account are all there; the rollback afterwards exits 0
and the host is back to the baseline of step 2.

**10b. The rollback cannot finish.** Now the grant HAS landed, and the object
store is made immutable afterwards: the restore cannot rewrite the ACL it has
to take away.

```console
$ sudo agent-account apply --dev "$USER" /srv/agent-work/wt    # succeeds
$ sudo chattr +i /srv/agent-work/wt/.git/objects
$ sudo lsattr -d /srv/agent-work/wt/.git/objects          # the immutable flag is there — the fault is real
$ sudo agent-account rollback --dev "$USER" /srv/agent-work/wt # exits non-zero
$ sudo test -e /var/lib/agent-account/state.json; echo "exit: $?"   # 0 — STILL there
$ sudo chattr -i /srv/agent-work/wt/.git/objects
$ sudo lsattr -d /srv/agent-work/wt/.git/objects          # and the flag is gone again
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
| Retirement | the surplus slot files are closed to new participants | nothing — it comes before the journal is written | a participant holds a slot | exit 2, before the first write | none needed | `unit`: `test_provision.py::TestTheRecoveryOfAPartlyExecutedApply::test_the_retirement_refuses_and_the_retry_converges` |
| Snapshot | nothing yet | one `getfacl` dump per target | `getfacl` fails | exit 2, no grant was written | the dumps taken so far | `unit`: `test_provision.py::test_a_failed_getfacl_stops_the_run` |
| Baseline | nothing yet | the password state, the memberships, the heavy pool ownership | — | — | the baseline | `unit`: `test_state.py` |
| Sudoers promotion | `/etc/sudoers.d/50-agent-account` | `owns(sudoers)` and the identity of the file | the drop-in is owned by somebody else | exit 2, before the account exists | the journal and the baseline | `unit`: `test_sudoers.py` |
| Identity phase (playbook 1) | group, account, home, memberships | the ownership claims, written AFTER the playbook | the playbook fails | exit 2, and NO claim about the account | the journal without the account claim | `unit`: `test_provision.py::test_a_failure_in_the_identity_phase_leaves_no_claim_about_the_account` |
| Ownership record | nothing | the claims about what the apply FOUND | the record cannot be written | exit 2, and the journal holds no claim about the account | the snapshots and the rule | `unit`: `test_provision.py::TestTheRecoveryOfAPartlyExecutedApply::test_the_claims_about_what_the_apply_found_are_written_after_the_playbook` |
| ACL phase (playbook 2) | the grants on the roots and the shared tree | the grants, recorded after the playbook | the object store is made immutable | exit 2 | the snapshots and the ownership claims | `unit`: `test_provision.py::test_a_failure_in_the_acl_phase_still_leaves_the_snapshots` — `VM`: `test_a_failure_at_the_acl_phase_leaves_a_journal_a_rollback_can_use` |
| Grant record | nothing | the grants, recorded after the playbook | the record cannot be written | exit 2, and the journal names no grant | the snapshots and the claims | `unit`: `test_provision.py::TestTheRecoveryOfAPartlyExecutedApply::test_the_grants_are_on_the_host_and_the_journal_does_not_know` |
| Post-apply verification | nothing | — | the sudo rules cannot be read | `apply` prints a note; `check` exits 3 — never a success | the journal is intact | `unit`: `test_provision.py::test_an_unverifiable_FINAL_audit_is_only_a_warning`, `test_check.py` — `VM`: `test_a_verdict_that_cannot_be_taken_is_not_a_verdict` |
| Rollback | the snapshots are restored, what the record says it created is removed | destroyed LAST | the restore fails (the granted path was made immutable) | exit non-zero, and the journal is KEPT | the journal and the snapshots | `unit`: `test_rollback.py` — `VM`: `test_a_rollback_that_cannot_finish_keeps_the_journal` |
| Retry after a partial rollback | the same, now finishing | destroyed when the last step succeeded | — | exit 0, the host is back to the baseline | — | `VM`: `test_a_rollback_that_cannot_finish_keeps_the_journal` |

The rule the last three rows exist for: **the journal is destroyed last, or
not at all.** A rollback that could not finish keeps the recovery data, because
the next rollback falls back to REMOVING entries instead of restoring them when
the snapshots are gone.

## 5. The record of a run

One row per step of §3, with the verdict that was actually observed, and the
layer the evidence came from. Fill this in every time the procedure is run;
an empty table is an unverified procedure.

A record is a DATED FILE of its own, in `docs/verification-records/` — so
this file stays the procedure, and the record stays the record of ONE
environment, ONE image and ONE commit. The latest record of the whole
procedure is [`2026-12-04.md`](verification-records/2026-12-04.md). The
recovery matrix of [8.4](#84-the-same-matrix-on-a-booted-guest) has a record of
its own: [`2026-12-06-round7.md`](verification-records/2026-12-06-round7.md)
is the run of the seventh review round, on the commit the tag `review7-verified`
points at;
[`2026-12-06-round9.md`](verification-records/2026-12-06-round9.md)
is the run of the ninth review round, on the commit the tag `review9-verified`
points at;
[`2026-12-06-round10.md`](verification-records/2026-12-06-round10.md)
is the run of the tenth review round, on the commit the tag `review10-verified`
points at;
[`2026-12-06-round11.md`](verification-records/2026-12-06-round11.md)
is the run of the eleventh review round, on the commit the tag
`review11-verified` points at;
[`2026-12-06-round12.md`](verification-records/2026-12-06-round12.md)
is the run of the twelfth review round, on the commit the tag
`review12-verified` points at;
[`2026-12-06-round13.md`](verification-records/2026-12-06-round13.md)
is the run of the thirteenth review round, on the commit the tag
`review13-verified` points at;
[`2026-12-06-round8.md`](verification-records/2026-12-06-round8.md)
is the run of the eighth review round, on the commit the tag `review8-verified`
points at;
[`2026-12-06-round6.md`](verification-records/2026-12-06-round6.md)
is the run of the sixth review round, on the commit the tag `review6-verified`
points at;
[`2026-12-05-round5.md`](verification-records/2026-12-05-round5.md) is the
run of the round before it, on the commit `e46f10d`;
[`2026-12-05-matrix.md`](verification-records/2026-12-05-matrix.md) is the
run of the round before that, and
[`2026-12-05.md`](verification-records/2026-12-05.md) is the history of an
earlier one.

A record holds:

- the environment of §2 — the exact commit, the image with its digest, the
  versions;
- one row per step of §3: the verdict observed and the layer it came from;
- what the run did NOT prove, with the verdicts that were observed;
- the runs themselves: the command, the counts, the time.

The `VM` rows are automated: the cases in
`tests/test_vm_install.py::TestVMHostLifecycle` are §3 and §4 of this file as
code, on the disposable guest, with the same commands and the same verdicts
(the mapping is in §3.1). A `manual-host` row is what a human gets by
following §3 by hand, and it belongs in a record only after somebody has run
it and written down what happened. A step nobody ran is not a `manual-host`
result.

```console
$ AGENT_ISOLATION_VM_TEST=1 pytest tests/test_vm_install.py -k TestVMHostLifecycle -v
```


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
- The README's claims about the guest suite are the claims of the record: the tree is
  root-owned, the installed copy is the one that runs, the account is created
  and rolled back, the launcher hand-off works, and a rollback restores the
  ACL state it captured.
- A claim the record does NOT confirm is marked as such in the README itself,
  next to the claim. The recorded run of 2026-12-04 does not confirm
  `apply`/`check` through the installed tool — the agent's user manager is
  never started on that image — and the README says so rather than leaving a
  case the record has already written down to look proven.
- `docs/architecture/agent-uid.md` does not exist in this tree and is not
  added. The rules about the numbers the agent is given live in README.md
  ("The numbers the agent is given") and in
  `src/agent_isolation/accounts.py`, and they are verified by the unit
  suite and by the guest suite — not by a document path that was never there.


## 8. The recovery contract of a partly executed apply

The CONTRACT — what each stage changes, what the journal says afterwards, what
a failure after it leaves, what a retry does — is written down in
[`docs/recovery.md`](recovery.md). That page is the authority; this section is
the EVIDENCE that it holds: one row per stage, and the test that breaks that
stage on purpose.

A row is evidence when the test asserts three things: the HOST, the JOURNAL
(read from the file, because that is what a later `rollback` believes), and the
RETRY. A test that asserts only that the run raised is not evidence for this
contract: every stage raises, and what matters is what is left behind.

| Stage | The test that breaks it on purpose |
|---|---|
| Retirement | `unit`: `test_provision.py::TestTheRecoveryOfAPartlyExecutedApply::test_the_retirement_refuses_and_the_retry_converges` |
| Snapshot and baseline | `unit`: `test_provision.py::TestTheRecoveryOfAPartlyExecutedApply::test_the_snapshots_that_were_taken_stay_and_the_retry_keeps_the_first_one` |
| Sudoers install | `unit`: `test_provision.py::TestTheRecoveryOfAPartlyExecutedApply::test_the_rule_is_taken_back_when_its_claim_cannot_be_written` |
| Phase 1 | `unit`: `test_provision.py::TestTheRecoveryOfAPartlyExecutedApply::test_a_failed_identity_phase_leaves_no_claim_about_the_account` |
| Ownership record | `unit`: `test_provision.py::TestTheRecoveryOfAPartlyExecutedApply::test_the_claims_about_what_the_apply_found_are_written_after_the_playbook` |
| Preflight audit | `unit`: `test_provision.py::TestTheRecoveryOfAPartlyExecutedApply::test_the_preflight_audit_refuses_before_the_grants_are_written` |
| Phase 2 | `unit`: `test_provision.py::TestTheRecoveryOfAPartlyExecutedApply::test_the_second_phase_fails_and_the_journal_does_not_claim_the_grants` |
| Grant record | `unit`: `test_provision.py::TestTheRecoveryOfAPartlyExecutedApply::test_the_grants_are_on_the_host_and_the_journal_does_not_know` |
| Final audit | `unit`: `test_provision.py::TestTheRecoveryOfAPartlyExecutedApply::test_the_final_audit_refuses_a_provisioned_host` |

### 8.1 The recovery matrix on a host that really changes

The table above proves the DECISIONS with the tool's own seams replaced. The
matrix in [`tests/test_recovery.py`](../tests/test_recovery.py) proves them on a
host that really changes: the fake Ansible creates the groups, the account, the
directories and the ACLs with `getfacl`/`setfacl`, and the test reads the
journal back from the disk before it rolls back.

| Case | What is broken on purpose | What the test asserts |
|---|---|---|
| before the first mutation | the playbook fails on its first task | the host is untouched, the journal names nothing, and the rollback rewrites no ACL |
| after the identity | the playbook fails after the account and its groups exist | the journal names the account, the rollback removes it, and a second apply converges |
| during the ACL phase | the playbook fails while the grants are written | the marked targets are restored and the ones outside the write-ahead are not |
| after the ACL phase, before the grants are recorded | the playbook fails after the grants and before the record | the grants are on the host, the journal does not name them, and the rollback restores the ACLs |
| during the final audit | the audit refuses | the host is fully provisioned, the record is complete, and the run ends with the refusal |

### 8.2 The two rules the matrix exists for

**No failure path claims "created" for a resource that is not there.** The
claim is written before the playbook as an INTENT, and it is taken back when
the playbook did not carry it out: a claim that survives a failed run is a
claim about a resource the host has.

**A rollback restores only what this apply may have written.** The write-ahead
in the journal marks the targets the ACL phase may touch, and the rollback
restores those and no others. The evidence is the case that fails BEFORE the
ACL phase — the rollback rewrites no ACL — and the case that fails DURING it:
a marked target goes back to the snapshot, and a change the operator made
OUTSIDE the marked targets survives.

**The limit of that is stated, not hidden.** A change the operator made INSIDE
a marked target does NOT survive: the snapshot is the state before the first
apply, and the rollback puts the target back to it. Keeping it would need a
second snapshot of the state this tool wrote and a comparison of the two — a
different architecture of the recovery. The evidence is
`tests/test_recovery.py::TestTheRecoveryOnAHostThatChanges::test_the_change_the_operator_made_inside_a_marked_target_is_lost_by_the_rollback`
and its other half,
`tests/test_recovery.py::TestTheRecoveryOnAHostThatChanges::test_the_change_the_operator_made_outside_the_marked_targets_survives_the_rollback`.

**The write-ahead is ONE write.** The marks are written in one update of the
journal, immediately before the ACL phase, so a journal never names half of the
targets of a phase that never ran. The evidence is
`tests/test_recovery.py::TestTheRecoveryOnAHostThatChanges::test_the_write_ahead_is_one_write_and_a_failure_in_it_never_starts_the_acl_phase`:
the write fails, the ACL phase does not start, the file on the disk is still a
journal that names no target, and the rollback has nothing to restore.

**The intents of an unfinished phase are not claims.** The identity phase
writes its intents in ONE update of the journal, before the playbook, and they
are not "created" claims: the phase they belong to did not finish. The
evidence is
`tests/test_recovery.py::TestTheUnfinishedWorkIsRecovered::test_a_failed_write_of_the_intents_leaves_the_journal_exactly_as_it_was`
— a write that failed leaves the file on the disk exactly as it was — and
`tests/test_recovery.py::TestTheUnfinishedWorkIsRecovered::test_a_process_that_dies_before_the_playbook_leaves_an_intent_and_nothing_else`
— a process that is killed before the playbook leaves the intents and no claim.

**A killed process is settled against the host, by the next run.** The
evidence is
`tests/test_recovery.py::TestTheUnfinishedWorkIsRecovered::test_a_process_that_dies_inside_the_playbook_claims_the_account_it_reserved`:
the account the playbook made carries the number this apply reserved, so the
rollback removes it — and
`tests/test_recovery.py::TestTheUnfinishedWorkIsRecovered::test_an_account_that_carries_another_number_is_not_removed_and_the_journal_is_kept`:
an account that carries ANOTHER number is left alone, the operator is told, and
the journal is kept.

**The identity is the permission to remove.** A claim carries the identity
the host holds now — the uid of an account, the gid of a group, the device
and the inode of a directory — and a rollback removes a resource only while
the host still carries it. The evidence is
`tests/test_rollback.py::TestTheIdentityIsThePermissionToRemove`: an account
that carries another uid, a group that carries another gid, a directory that
is not the one this tool made, and a record that names NO identity at all are
all KEPT, the operator is told, and the journal is kept.

**Only an observed and matching resource is claimed.** The evidence is
`tests/test_properties.py::test_only_an_observed_and_matching_resource_is_claimed`
— every combination of "the phase ran to the end", "there is a fact", "the
resource is there", "a number was reserved" and "the number matches" — and
`tests/test_state.py::TestThePendingPhase`: a fact nobody could look at
leaves the intent pending, a resource that is not there is settled as "not
created", a number that is not the reserved one leaves the intent pending,
and a DIRECTORY is claimed only when the phase ran to the end.

**A record from before this tool kept an identity is never guessed at.** The
evidence is `tests/test_state.py::TestTheIdentityMigration`: an old record
keeps its word and names no identity, so nothing can be confirmed against the
host from it.

**An unresolved phase STOPS the next apply.** The evidence is
`tests/test_recovery.py::TestTheUnresolvedPhaseStopsTheRun::test_an_unresolved_phase_stops_the_apply_before_the_host_is_touched`:
the playbook does not run, the sudoers rule is not written, the foreign
account is not touched, and the journal on the disk stays byte for byte the
one the interrupted run left.

**The refusal comes BEFORE the host is touched.** The evidence is
`tests/test_recovery.py::TestTheUnresolvedPhaseStopsTheRun::test_the_retirement_is_not_put_back_before_the_phase_is_settled`:
a journal that carries an unresolved phase AND an unfinished retirement
keeps the mode of the slot file closed, keeps the record of what has to be
put back, and the journal on the disk stays byte for byte the one that was
there. Putting a mode back is a change to the host too, so it waits for a
run that may go on.

**A settlement that left a resource unresolved is NOT written.** The evidence
is
`tests/test_state.py::TestThePendingPhase::test_a_settlement_that_left_a_resource_unresolved_is_not_written`:
the intent that COULD be settled is not settled in the journal either — the
settlement is all or nothing, and the next run settles both intents again,
against the host.

**An unknown is never an absence.** The evidence is
`tests/test_recovery.py::TestWhatTheHostHolds`: only ENOENT is an absence,
and EACCES, EIO and ENOTDIR are UNKNOWN — and
`tests/test_rollback.py::TestTheObservationThePlannerReads::test_a_shared_directory_that_could_not_be_checked_is_not_removed`:
a shared directory nobody could ask about is not removed, and the journal is
kept.

**A path that is not a directory is not this tool's.** The evidence is
`tests/test_recovery.py::TestAPathThatTookTheName` — a regular file and a
symlink that took the name are neither claimed nor touched — and
`tests/test_rollback.py::TestTheObservationThePlannerReads::test_a_pool_that_is_not_the_directory_this_tool_made_is_not_removed`:
the rollback keeps the path and the journal.

**An unresolved resource is not TOUCHED by a rollback.** The evidence is
`tests/test_rollback.py::TestAnUnresolvedResourceIsNotAdopted::test_the_memberships_the_primary_group_and_the_password_are_left_alone`:
the account that carries another number keeps its uid, its primary group, its
supplementary groups and its password, and no update touches it.

**An unresolved PRIVATE GROUP keeps the account as it is.** The private group
is the primary group of the account and the owner of its files, so a private
group that could not be attributed is a group somebody else may own. The
evidence is
`tests/test_rollback.py::TestAnUnresolvedResourceIsNotAdopted::test_an_unresolved_private_group_is_not_adopted`:
the plan touches no membership, no primary group and no password of the
account, and the journal is kept.

**A ROLLBACK WRITES THE IDENTITY IT CONFIRMED.** An apply that refuses
writes nothing at all — not the host, and not the journal — so the
settlement it could not make is settled again by the next run. A rollback is
the one run that may go on with an unresolved resource, and it needs the
claim: the identity it confirmed against the host is what allows it to
remove the resource. The evidence is
`tests/test_rollback.py::TestTheRollbackWritesWhatItConfirmed`: the journal
claims the account with the number the host carries, the account is taken
back, and the intent that could not be attributed stays an intent — and
`tests/test_state.py::TestThePendingPhase::test_the_partial_settlement_is_written_when_the_caller_asks_for_it`:
the settlement is written when the caller asks for the partial one.

**An unknown is never an absence for a target or for the sudoers file.** The
evidence is `tests/test_rollback.py::TestTheHostThatCouldNotBeAsked`: a
recorded target the host would not answer about is left as it is, the rule
the host would not answer about is left as it is, the journal is kept, and
the rollback says that it is incomplete.

**The retirement writes down the modes before it changes them.** The evidence
is
`tests/test_recovery.py::TestTheUnfinishedWorkIsRecovered::test_a_process_that_dies_after_a_slot_file_was_closed_gets_its_mode_back`
— a process that is killed right after the change; the next process puts the
modes back and the pool is usable again — and
`tests/test_recovery.py::TestTheUnfinishedWorkIsRecovered::test_a_slot_file_that_is_another_file_now_does_not_get_a_mode_back`
— a file that took the name is somebody else's: its mode is not put back, and
the refusal says why.

**The retry rule is a claim about the proved boundaries.** The boundaries the
matrix breaks on purpose are the five rows of §8.1, the seven of §8.4 and the
three kill cases below; the
states they do not cover — a failure during a rollback, a failure during the
second rollback, a resource the playbook created and the journal never
recorded — are named in [`docs/recovery.md`](recovery.md), and none of them is
promised here.

### 8.3 What the journal survives

The journal is written with a rename, and the directory that holds the new name
is synced afterwards. The promise is that the journal survives the death of the
process that wrote it AND a power cut after it was written.

What was NOT proved: a machine that really lost power. The evidence is the
write path — the temporary file is written and synced, it replaces the old
name, and the directory is synced afterwards — and the test that shows a failed
write leaves the old file exactly as it was:
`tests/test_recovery.py::TestTheUnfinishedWorkIsRecovered::test_a_failed_write_of_the_intents_leaves_the_journal_exactly_as_it_was`.

### 8.4 The same matrix on a booted guest

The matrix above runs against a host this repository builds: the fake Ansible
creates the groups, the account, the directories and the ACLs. The matrix
below runs on a **Fedora guest** with the real playbook, the real kernel ACLs
and the real journal on the real disk — the thing only a real host can answer.

The failure is injected in TWO places, and both of them are the tool's own
code. The PLAYBOOK RUN is broken by a wrapper: the tool runs the playbook
twice — once for the identity, once for the ACLs — so a wrapper that counts
the runs can break exactly the boundary a case is about, and everything else
about the host stays the real thing. The wrapper is the tool's own playbook
with the plan of the case in front of it; the real playbook is right there,
under its own name.

The second place is INSIDE the installed tool: one case kills the process
right after the retirement closed the slot files. The modes the retirement
took off them live nowhere but in that process, so a kill there is exactly
the case the durable record of the retirement exists for. The kill is a line
in the installed module, and it dies with `os._exit`, so nothing unwinds:
no cleanup, no journal rewrite, no `finally`.

The injected fault must not leave the test's own code on the guest, and the
cleanup cannot live in the test process: the process that is killed never runs
its `finally`, and a test that dies leaves its cleanup undone too. So the
cleanup lives ON THE GUEST: a detached reaper restores the installed playbook,
restores the patched module from the copy it made, removes the injected sudo
rule and removes the fault directory. The case waits for that to be done
BEFORE it ends, so a guest that still carries the test's code fails the case
instead of being cleaned up by the next one. The killed process puts its own
module back before it dies, and the reaper of a LATER fault takes over only
while its token still matches, so a stale reaper cannot undo a newer fault.

Like every suite that needs a guest, it is opt-in:

    AGENT_ISOLATION_VM_TEST=1 pytest tests/test_vm_install.py -k TestTheRecoveryMatrixOnARealHost -v

The run of 2026-12-05 is recorded in
[`verification-records/2026-12-05.md`](verification-records/2026-12-05.md):
6 selected, 49 deselected, 6 passed. It was made on an EARLIER commit of this
branch, so it is the history and not the proof of the current HEAD: the run
on the commit this branch points at is
[`verification-records/2026-12-06-round7.md`](verification-records/2026-12-06-round7.md).

| Case | What is broken on purpose | What the test asserts |
|---|---|---|
| before the first mutation | the preflight refuses a toolchain that is not there | the host is untouched, there is no journal, and the rollback says there is nothing to roll back |
| after the identity | the agent is given a sudo rule right after the identity phase, and the audit before the ACL phase catches it | the account is there, the journal names **no** target to restore, and the rollback removes the account **without rewriting an ACL** |
| in the middle of the identity | one of the private directories of the agent cannot be made, so the task fails after the group, the account and the home are there | the account and the private group are really there, the journal names the account created and names NO target to restore, and the rollback takes them away without rewriting an ACL |
| during the ACL phase | one grant of the ACL task cannot land, so the task fails with the grants before it written | the ACL state is the one from before the apply, and the rollback restores it |
| after the ACL phase, before the record | the journal cannot be written once the phase is through | the grants are on the host and **not** in the journal, and the rollback restores the ACLs anyway |
| during the final audit | the agent is given a sudo rule right after the ACL phase | the grants are on the host and in the journal, and the rollback restores the ACLs and takes the account away |
| right after the slot files were closed | the process is killed inside the installed tool, right after the retirement closed the slot files | the slots are closed (mode 0600) and a participant cannot open them; the journal names the files and the modes they had; the next run puts the modes back, and the pool is usable again |

Every case ends the same way: the rollback runs a **second** time. A recovery
that cannot be repeated is not a recovery.

Three more cases are proved on the same guest with a REAL SIGKILL, in the
classes `TestTheRecoveryMatrixOnARealHost` and `TestVMInstall`. The apply
is started in a transient unit of its own and the whole cgroup is killed, so
nothing unwinds, no `finally` runs, and the journal is read from the disk
exactly as the next process reads it:

- **before the identity phase**: the journal names the INTENT and not a claim,
  and the next process settles it against a host that holds nothing — the
  rollback converges and the journal is taken away;
- **after the identity phase**: the account and the private group carry the
  numbers this apply reserved, so the next process restores their identity
  and removes them — and the shared directory, which carries no number, is
  NOT removed: the rollback refuses, the journal is kept, and the operator
  takes the directory away by hand;
- **with a foreign account on the host**: the account carries another number,
  so it is not this tool's — the rollback refuses, the account is not removed,
  and the journal keeps the intent.

### 8.5 The models the property tests draw

The property tests do not draw the models that are easiest to draw. The ACL of
a path is drawn in the THREE shapes the domain allows: MASKED (a mask caps
the group class, and the effective bits of an entry under it are its own bits
capped by that mask), UNMASKED (no mask at all — nothing caps the group class,
so a mask appearing later can only CAP an entry) and INCONSISTENT (a mask is
there, but the REPORTED effective bits are not what that mask implies — a
stale snapshot, or a report that came from somewhere else).

The third shape is not decoration: it is what the policy has to survive. The
comparison of "what somebody has now" with "what somebody would have" is made
over the KERNEL's own bits — the entry's bits capped by the mask — and not
over the bits a report claims are effective. With the reported bits, an
inconsistent model can make a narrowing look like a widening, and a third
party can gain a bit in silence. The two shape-agnostic properties FAIL
against the old comparison and PASS against the new one: that is the evidence
that the models reach the code and not only the generator.

The state the property tests draw is the state the domain allows: an
unfinished phase with ONE intent per resource, an unfinished retirement with
the files it closed, and the record of a FINISHED rollback. An intent and a
claim about the same resource never coexist, because a resource the apply
still intends to create is not a resource it has claimed yet. And the intent
is settled by the number it RESERVED: a resource on the host that carries
another number is somebody else's, so it stays an intent, is not claimed, and
is reported to the operator.

### 8.6 What an unresolved resource forbids, and what a confirmed pool allows

Two rules of the rollback are proved by the cases that would break them.

**AN UNRESOLVED RESOURCE FORBIDS THE REMOVAL.** The account this apply
created carries the uid this apply reserved, and it is still NOT removed when
the private group it wears could not be attributed: the host takes the
primary group of the account away with it, and that group is somebody
else's. The evidence is the variable the playbook is asked with — the
rollback asks for `agent_remove_user: false` — and not a note in the plan:
`unit`: `tests/test_rollback.py::TestAnUnresolvedResourceIsNotRemoved`. The
same class proves that an unresolved intent keeps the account even when the
claim names it, and that a collaboration group this apply created still goes
when the unresolved intent speaks about the account and not about the group.

**THE POOL IS TAKEN FROM A CONFIRMED CLAIM.** The pool is closed to new
participants before it is removed, and closing it changes the mode of the
slot files. So it is closed only when the directory on the host is the one
the journal names — the same device and the same inode. A pool that was
replaced by a link to somebody else's directory, or by another directory, is
left exactly as it is: the mode of the foreign slot file is the same while
the playbook runs as it was before the rollback — `unit`:
`tests/test_rollback.py::TestThePoolIsTakenOnlyWhenItIsConfirmed`.

### 8.7 What the identity phase may not leave behind, and what the account may not take with it

Two rules of the tenth round are proved by the cases that would break them.

**AN UNATTRIBUTED RESOURCE STOPS THE APPLY AFTER THE IDENTITY PHASE.** The
identity phase creates the account and the groups, and what it made is
settled against the host right after it. A resource the settlement could not
attribute — an account that carries another number — stops the apply there:
the audit and the ACL phase do not run, the journal keeps the intents, and
the refusal names the resource. The evidence is the number of the playbook
runs — one, the identity phase — and the intents the journal still holds:
`unit`:
`tests/test_provision.py::TestAnUnattributedIdentityPhaseStopsTheApply`.

**THE ACCOUNT DOES NOT TAKE ITS OWN GROUP WITH IT.** The private group IS
the primary group of the account, and the host removes it together with the
account, whether or not the removal asked for the home directory as well. So
the account is removed only when that group is this tool's own: a private
group that PREDATES the apply, or one that carries ANOTHER number, is kept —
and the account that wears it is kept as well, with its memberships, its
primary group and its password. The evidence is the variable the playbook is
asked with — the rollback asks for `agent_remove_user: false` — and not a
note in the plan: `unit`:
`tests/test_rollback.py::TestTheAccountTakesItsOwnGroupWithIt`.

### 8.8 What a rule that could not be confirmed, and a target that is not a directory, do

Three rules of the eleventh round are proved by the cases that would break
them.

**A RULE THAT COULD NOT BE CONFIRMED GONE KEEPS THE JOURNAL.** The rule this
tool wrote is taken away only when the file that holds it is the file this
tool created, and the removal was carried out. A file that could not be read,
a file that took the place of ours, a record that names no file, and a
removal the host refused all leave the rule possibly in force — so the journal
is KEPT, and the rollback says that it is incomplete. The evidence is the
journal on the disk after the rollback, and not a note in the plan: `unit`:
`tests/test_rollback.py::TestTheRuleThatCouldNotBeRemovedKeepsTheJournal`.

**A RECORDED TARGET IS RESTORED AS A DIRECTORY.** EVERY recorded target is a
directory this tool granted an ACL on, and the ACL belongs to the inode the
path named. A path that took the name — a file, or a link — is not that
directory, and the snapshot is not put onto it: the ACL of that path is not
touched (`setfacl --recursive -x` follows a link and would take the entry
off somebody else's directory), and the journal that carries the snapshot is
kept. The evidence is the commands the host was asked to run, and not a note
in the plan: `unit`:
`tests/test_rollback.py::TestARecordedTreeThatIsNotATree` and
`tests/test_rollback.py::TestARecordedNodeThatIsNotADirectory`.

**A PATH THE HOST DID NOT DESCRIBE IS NOT A DIRECTORY.** The settlement of an
unfinished phase claims a directory only when the host says it IS a
directory: a path that is not a directory, and a path the host did not
describe at all, are both conflicts, and the intent stays. The evidence is
the resources the outcome names as unresolved: `unit`:
`tests/test_state.py::TestThePendingPhase`.

### 8.9 What the collaboration group does while the account stays

One rule of the twelfth round is proved by the case that would break it.

**THE COLLABORATION GROUP GOES WHILE THE ACCOUNT STAYS.** The unresolved
resource speaks about the resource it names, and about the account that wears
a private group — and it says nothing about the resources it does not name.
The collaboration group is an ownership unit of its own: this apply created
it, the host confirms it, and it goes even when the account that shared it
stays because its private group could not be attributed. The evidence is the
variables the playbook is asked with — `agent_remove_group: true` next to
`agent_remove_user: false` — and not a note in the plan: `unit`:
`tests/test_rollback.py::TestAnUnresolvedResourceIsNotRemoved`.

### 8.10 What an account that is not ours keeps, and what a broken link keeps

Two rules of the thirteenth round are proved by the cases that would break them.

**THE PRIVATE GROUP OF AN ACCOUNT THAT IS NOT OURS IS KEPT.** The private
group is the account's own group — its primary group, and the owner of its
files — so it is not taken away from an account this tool cannot attribute:
an account that carries another number, and an account that an unfinished
phase could not attribute, keep the group they wear, with the membership of
it. The group itself may be this tool's own — and it is still the account's.
The evidence is the variables the playbook is asked with —
`agent_remove_own_group: false` next to `agent_remove_user: false` — and
not a note in the plan: `unit`:
`tests/test_rollback.py::TestAnUnresolvedResourceIsNotRemoved`.

**A BROKEN LINK AT THE PATH OF THE RULE IS NOT AN ABSENCE.** The name of the
rule is asked about, and not what a link points at: a link that points
nowhere is an entry all the same. The file this tool wrote is not there any
more, and the name is taken by somebody else — so the rule is not confirmed
as gone, the journal is KEPT, and the rollback says that it is incomplete.
The evidence is the journal on the disk after the rollback: `unit`:
`tests/test_rollback.py::TestTheSudoersFileIsRemovedOnlyWhenItIsOurs`.
