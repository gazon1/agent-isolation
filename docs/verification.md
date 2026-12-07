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
| `container` | `install.sh` end to end in a throwaway container, real root inside it; and the real `apply` and the real `rollback` against the host's own binaries (`userdel`, `groupdel`, `rmdir`) and the real playbook | `tests/test_container_install.py`, `tests/test_container_takeback.py` | the shell logic against a real package manager and a real filesystem; the take-back of the account, the HOME and the private group | the host: no systemd user session, no real `/dev/kvm`, no cloud image |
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
— is asked about BY NAME and not on the word of the removal. `userdel` takes
the account's own group away only where the host's USERGROUPS_ENAB allows it,
and a host that sets it `no` leaves the group behind on its own — so the
rollback does not rely on that side effect at all: the account is moved off
the group before it goes, and the group is asked about by name afterwards. The
contract is checked on the host, not on the side effect of a command.

The HOME of the agent is asked about in the same way, and it is taken back
with an `rmdir` and not with a recursive removal: a home that was there
BEFORE the apply must survive the rollback with everything in it, and a home
this apply created is taken back only while it is empty. So the checks below
ask what is IN the home, not only whether the directory is there.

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
group, the sudoers drop-in, the journal and the ACL snapshots are gone; the
HOME of the agent is gone as well — this apply created it, so the rollback
took it back, with an `rmdir` on an empty directory; and the CONTROL OBJECTS
are untouched — with the content, the owner, the group, the mode and the ACL
they had before.

The control objects are exactly these, and not "everything the tool did not
create":

- the ACL state of the test worktree;
- the agent account, the seam group and the private group of the agent;
- the sudoers drop-in of step 0, which the tool did not write;
- the file in the worktree of step 0;
- and, after the rollback, the ABSENCE of the tool's own resources — the
  account, the groups, the journal, the snapshots and the HOME the apply
  created. A home that was there BEFORE the apply is not one of them: it must
  survive the rollback.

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

## 5. The record of a run

One row per step of §3, with the verdict that was actually observed, and the
layer the evidence came from. Fill this in every time the procedure is run;
an empty table is an unverified procedure.

A record is a DATED FILE of its own, in `docs/verification-records/` — so
this file stays the procedure, and the record stays the record of ONE
environment, ONE image and ONE commit. The latest record is
[`2026-12-07-review-round-44.md`](verification-records/2026-12-07-review-round-44.md).

A RECORD COVERS THE COMMIT IT NAMES, AND NOTHING AFTER IT. The suites of a
record ran against one commit, and a product commit that came after it is not
judged by them: the record of the round that follows names that one. So a
record is read as the evidence of its own commit, never as the evidence of the
head of the branch.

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

## 8. The cleanup rules, and what proves them

The cleanup of a retirement is the part of the recovery that runs when
everything else has gone wrong, so its rules are written down in
[`docs/recovery.md`](recovery.md) — "A cleanup that did not finish says so" —
and pinned down here.

| Rule | What it says | Evidence |
|---|---|---|
| a close that failed is REPORTED | the operator has to know that a close failed, and the process goes on to its end | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_descriptor_that_cannot_be_closed_is_not_closed_again`, `test_recovery.py::TestTheClosedSlotIsRestored::test_a_slot_that_cannot_be_closed_is_reported` |
| a close that failed is REPORTED ONCE | one close is one problem: what the kernel says about the number afterwards is part of the SAME report, and not a second one | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_close_that_failed_and_a_look_that_failed_keeps_the_handle` |
| a close that failed is NOT tried again | the kernel lets go of a descriptor even when the close reports an error, and the number may be another file's by the next release | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_descriptor_that_cannot_be_closed_is_not_closed_again` — the file that took the number is still open afterwards |
| the same, in the ROLLBACK | the file the rollback opens again to put a mode back is closed once, and the number it had is not closed again | `unit`: `test_recovery.py::TestTheClosedSlotIsRestored::test_a_slot_that_cannot_be_closed_is_reported` — the file that took the number is still open after the second rollback |
| the pool's lock is NOT reported as held after the directory was closed | closing the directory lets go of the lock, and the kernel lets go of the descriptor even when the close reports an error | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_pool_whose_lock_could_not_be_released_is_not_locked_after_the_close`, `test_a_pool_whose_lock_could_not_be_released_is_not_called_locked` |
| the pool's lock that could NOT be released explicitly is REPORTED | a release that swallowed the failure would look exactly like a release that succeeded | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_pool_whose_lock_could_not_be_released_is_not_locked_after_the_close` |
| the pool's directory is CLOSED whatever the unlock did | a release that gave up on the directory would leave it open, and the lock it holds would never be let go of | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_pool_directory_that_cannot_be_closed_is_closed_anyway` |
| the pool's directory is NAMED where the lock was taken | the release must not guess the directory from the paths of the retirement, which may have changed since the lock was taken | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_pool_directory_is_named_where_the_lock_was_taken` |
| a descriptor that is NOT open any more is not a problem | `EBADF` says the number is not a descriptor: there is nothing left to let go of | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_descriptor_that_is_not_open_any_more_is_not_a_problem` |
| a file object that was CLOSED ALREADY is not a problem, and a close that failed in ANOTHER way is | a file object that was closed already has nothing left to let go of; a `ValueError` from `os.close()` is a close that failed, and it is reported | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_descriptor_that_is_not_open_any_more_is_not_a_problem` — `unit`: `test_recovery.py::TestTheClosedSlotIsRestored::test_a_slot_whose_close_fails_in_another_way_is_reported` |
| the close of the POOL'S DIRECTORY that failed is REPORTED | a release that swallowed it would look exactly like a release that closed the directory | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_pool_directory_that_cannot_be_closed_is_reported_by_every_release` |
| an INTERRUPTED release keeps what it found and lets go of the directory | the problems that were found are the operator's, and an interrupt is not a reason to lose them — nor a reason to leave the pool's lock held | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_an_interrupted_release_keeps_what_it_found_and_lets_go_of_the_directory` |
| an INTERRUPT in the loop lets go of the FILE and of the POOL | the file that was being walked is closed and then forgotten, so no later release closes it twice; and the pool's lock must not be held after the interrupt | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_an_interrupted_release_in_the_loop_lets_go_of_the_file_and_the_pool` |
| a descriptor is GIVEN UP ON only after the close that protects it | the handle stays in the list until the kernel says the number is not a descriptor any more, and the number of the pool's directory stays where it is until the directory is closed — an interrupt in between would leave a descriptor open with nobody left to close it | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_an_interrupted_release_in_the_loop_lets_go_of_the_file_and_the_pool`, `test_a_close_that_was_interrupted_keeps_the_handle_for_the_next_release` |
| an INTERRUPTED close is ASKED ABOUT AGAIN, not tried again blindly | the kernel is the only one that knows whether the descriptor went away: a number that is not a descriptor any more is not closed again, and a number that is still this file's IS closed | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_close_that_was_interrupted_keeps_the_handle_for_the_next_release`, `test_a_close_that_was_interrupted_after_the_descriptor_went_away_is_not_tried_again` |
| a close that FAILED and a look that FAILED keeps the OWNERSHIP | the kernel would not say whose number it is, so the number is not closed — it may be another file's — and the handle stays in the list: a handle given up on there would be a descriptor open with nobody left to close it | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_close_that_failed_and_a_look_that_failed_keeps_the_handle` |
| a handle is given up on only when the CLOSE WAS ATTEMPTED | an interrupt that lands before the close leaves the handle in the list, so a later release closes it | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_handle_that_was_not_closed_is_still_in_the_list` |
| the pool's NUMBER is CHECKED before it is closed | the number may be another file's by the time the release comes, so the directory behind the number is looked at first | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_pool_directory_whose_number_belongs_to_another_file_is_not_closed` |
| a LOOK THAT FAILED is not an answer | the identity of the pool's directory could not be read, so the number is neither the pool's nor another file's: it is not closed, the ownership is KEPT for a later release, and the operator is told that the lock may still be held | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_pool_whose_identity_cannot_be_checked_is_not_given_up` |
| a path that CANNOT BE REACHED is not a file that is gone | the file is gone only when the way to it is open all the way: a directory that was renamed away, or replaced by a file, or a link among the parts that points nowhere — proves that the path does not lead to the file NOW, and not that the file is gone | `unit`: `test_recovery.py::TestTheClosedSlotIsRestored::test_a_slot_whose_parent_is_not_a_directory_keeps_its_record`, `test_a_slot_whose_directory_was_renamed_away_keeps_its_record`, `test_a_slot_behind_a_dangling_link_keeps_its_record` |
| the same, for a record that names NO identity | an older journal wrote the slot without an identity: the file is left alone, and the record is kept all the same | `unit`: `test_recovery.py::TestTheClosedSlotIsRestored::test_a_slot_without_an_identity_whose_directory_was_renamed_away_keeps_its_record`, `test_a_slot_without_an_identity_whose_parent_is_not_a_directory_keeps_its_record` |
| the file is gone only when the directory that held it is STILL THE POOL | the pool is proved by the identity the record names: a directory that took the place of the pool carries one of its own, and the file the record named may be there under another name | `unit`: `test_recovery.py::TestTheClosedSlotIsRestored::test_a_slot_whose_pool_was_replaced_by_another_directory_keeps_its_record`, `test_a_pool_that_was_replaced_keeps_the_record_even_when_the_new_one_holds_a_slot` |
| the POOL is PROVED BY ITS IDENTITY | a path says WHERE and not WHICH: the record of a closed slot carries the (device, inode) of the directory it was closed in, and a directory that took the pool's place carries one of its own — so the record is KEPT even when the directory that is found now holds a file called `slot-1` | `unit`: `test_recovery.py::TestTheClosedSlotIsRestored::test_a_pool_that_was_replaced_keeps_the_record_even_when_the_new_one_holds_a_slot`, `test_a_slot_that_is_gone_is_forgotten_when_the_pool_is_proved` |
| the journal NAMES THE POOL the slot was closed in | the record is written while the file is still open, and it names the pool by its identity then, so that a rollback can prove the directory it finds later | `unit`: `test_provision.py::TestAShrinkingPool::test_the_journal_names_the_pool_the_slot_was_closed_in` |
| a record that names NO pool CANNOT BE PROVED | a journal written before version 7 says nothing about the pool, and what such a directory HOLDS proves nothing about it — a directory that took the pool's place may hold a budget and slot files of its own — so the file is not proved gone and the record is kept | `unit`: `test_recovery.py::TestTheClosedSlotIsRestored::test_a_record_that_names_no_pool_is_not_settled_by_a_replacement_directory`, `test_a_record_that_names_no_pool_is_kept_whatever_the_directory_holds`, `test_provision.py::TestTheRetirementIsNotThrownAway::test_the_record_of_a_removed_slot_in_a_replacement_directory_is_kept` |
| a MODE IS PUT BACK ONLY ON THE FILE THE RETIREMENT NAMED | the number a handle holds may be another file's by the time the release comes, and a mode put back through it would change a file that has nothing to do with the retirement: so the file behind the number is looked at first, and the answer is compared with the identity the retirement recorded | `unit`: `test_heavy.py::TestTheCloseThatFailed::test_a_mode_is_not_put_back_on_a_descriptor_that_is_another_file_s_now` |
| a POOL WHOSE IDENTITY CANNOT BE READ IS NOT LOCKED, AND IS NOT RETIRED | the retirement cannot prove which directory it locked, and it would put modes back on a pool it may not own: so the identity is read at the moment the lock is taken, and a kernel that would not say ends the retirement there — with the descriptor closed, so that the lock is not held for good | `unit`: `test_heavy.py::TestTheAdmission::test_a_pool_whose_identity_cannot_be_read_is_not_locked_and_is_not_retired` |
| a retired slot's PATH is a PATH | the rollback walks the path the record names, and it walks it as root: a relative path is refused where the journal is read, the same rule the grant records follow | `unit`: `test_state.py::TestTheRetiredSlots::test_a_relative_path_is_refused` |
| an INTERRUPT IN THE LOCK leaves the pool FREE | the retirement never went on, so the descriptor of the pool's directory is closed there and then: a descriptor left open would hold the lock for good | `unit`: `test_heavy.py::TestTheAdmission::test_an_interrupt_in_the_lock_leaves_the_pool_free` |
| an INTERRUPT IN THE IDENTITY READ leaves the pool FREE | the lock is already taken, and the descriptor of the pool's directory is closed there and then: a descriptor left open would hold the lock for good, and the retirement has not proved which directory it locked | `unit`: `test_heavy.py::TestTheAdmission::test_an_interrupt_in_the_identity_read_leaves_the_pool_free` |
| an INTERRUPT IN THE CHANGE leaves the file WHOLE | whether the change happened is not known — but the descriptor is still open, so the file is asked: it carries the mode it had, and the change did not happen, or it carries the retired mode, and the mode is put back through that very descriptor, so the pool is left whole | `unit`: `test_heavy.py::TestTheAdmission::test_an_interrupt_in_the_change_leaves_the_file_whole`, `test_an_interrupt_before_the_change_leaves_the_file_whole` |
| an INTERRUPT IN THE CHANGE leaves a file that carries ANOTHER mode alone | the file is looked at through the descriptor that is still open, and the answer decides: the mode it had, the retired mode, or NEITHER of them — and a file that carries neither was changed by somebody else, so it is NOT touched, the record is KEPT, and the operator is told that the file was not put back | `unit`: `test_heavy.py::TestTheAdmission::test_an_interrupt_in_the_change_leaves_a_file_that_carries_another_mode_alone` |
| an INTERRUPT IN THE CLOSE of a descriptor leaves the pool FREE | a close that was interrupted is not a close that happened: the number may still be open, and that may not take the place of the failure that is on its way — so the descriptor is given to the retirement, the pool is let go of either way, and the operator is told that the descriptor may still be open | `unit`: `test_heavy.py::TestTheAdmission::test_an_interrupt_in_the_close_of_the_descriptor_leaves_the_pool_free` |
| a retirement that still OWNS something is not thrown away | a release that could not answer whether a number is still ours keeps the ownership, and the retirement is the only thing that can let go of that number: so the caller keeps it, and the operator is told that the pool's lock may still be held | `unit`: `test_provision.py::TestTheRetirementIsNotThrownAway::test_a_retirement_that_still_owns_something_is_not_thrown_away` |
| the POOL'S LOCK is taken EXCEPTION-SAFE | the descriptor of the pool's directory belongs to the retirement from the moment the open succeeds: a refusal to lock the pool, or a pool whose identity cannot be read, lets go of it THROUGH the retirement — which asks the kernel whose number it is — and the refusal keeps its place | `unit`: `test_heavy.py::TestTheAdmission::test_an_interrupt_in_the_close_of_the_pool_does_not_take_the_place_of_the_failure`, `test_an_interrupt_in_the_close_of_the_pool_does_not_take_the_place_of_the_identity_failure` |
| a close that a SIGNAL INTERRUPTED is not a close that HAPPENED | `InterruptedError` is an `OSError`, but an interrupted close has an outcome nobody knows: so the number is not given up on, the kernel is asked about it later, and the operator is told that it may still be open | `unit`: `test_heavy.py::TestTheAdmission::test_a_close_that_a_signal_interrupted_leaves_the_descriptor_owned`, `test_a_close_that_a_signal_interrupted_leaves_the_pool_owned` |
| ONE rule answers "is the file gone" | the rule belongs to the pool, because the pool's own identity is what says which directory is the pool — and the apply and the rollback ask the same question of the same file | `unit`: `test_provision.py::TestTheRetirementIsNotThrownAway::test_the_record_of_a_removed_slot_in_a_directory_that_is_not_the_pool_is_kept`, `test_recovery.py::TestTheClosedSlotIsRestored::test_a_slot_whose_pool_was_replaced_by_another_directory_keeps_its_record` |
| a REMOVED slot is not a slot that is PROVABLY gone | the record of a slot the playbook removed is taken back only when the file is provably gone: a link that points nowhere is an entry all the same, and a directory that was renamed may hold the file under another name | `unit`: `test_provision.py::TestTheRetirementIsNotThrownAway::test_the_record_of_a_removed_slot_that_cannot_be_reached_is_kept`, `test_the_record_of_a_removed_slot_in_a_directory_that_was_renamed_is_kept`, `test_the_record_of_a_removed_slot_that_is_gone_is_taken_back` |
| a JOURNAL that refuses the SETTLEMENT does not replace the FAILURE | the failure of the run is the one the operator has to see, and it carries the traceback that says where it happened — so the refusal is said WITH it, as the cause of the answer that goes out | `unit`: `test_recovery.py::TestTheCleanupThatDidNotFinish::test_a_journal_that_refuses_the_settlement_does_not_replace_the_failure` |
| a PATH that cannot be reached is not a file that is gone — for the PROVISIONER too | the record of a slot whose mode could not be put back is taken back only when the file is PROVABLY gone: a link that points nowhere is an entry all the same, and a directory that was renamed may hold the file under another name | `unit`: `test_provision.py::TestTheRetirementIsNotThrownAway::test_the_record_of_a_slot_that_cannot_be_reached_is_kept`, `test_the_record_of_a_slot_in_a_directory_that_was_renamed_is_kept`, `test_the_record_of_a_slot_that_is_gone_is_taken_back` |
| an `InterruptedError` is an INTERRUPT, not a refusal | `InterruptedError` is an `OSError`, so a lock, an identity read, an unlock or a look that was interrupted would be read as an ordinary failure: the operator's Ctrl-C would be turned into a refusal to lock the pool, or swallowed by the report. So the interrupt is caught before the ordinary error, and it goes on its way — the descriptor is let go of on the way out, and the interrupt never takes the place of the failure that was on its way | `unit`: `test_heavy.py::TestTheAdmission::test_an_interrupted_error_in_the_lock_goes_on_its_way`, `test_an_interrupted_error_in_the_identity_read_goes_on_its_way`, `test_an_interrupted_error_in_the_unlock_goes_on_its_way`, `test_an_interrupted_look_at_the_pool_is_asked_again` |
| a LOOK that was interrupted is ASKED AGAIN | the look has no side effect, so the kernel is asked once more, and the answer is taken from the kernel if the kernel gives it: an interrupt is not a reason to leave the pool's lock held | `unit`: `test_heavy.py::TestTheAdmission::test_an_interrupted_look_at_the_pool_is_asked_again` |
| an INTERRUPTED LOOK is not an ANSWER | the rule that says "is the file gone" is asked of the kernel, and so is the question "is this directory the pool": an interrupt that lands in either of them is not "the file is there" and not "this is not the pool" — it is the operator's Ctrl-C, and it goes on its way. There is no cleanup here that must not be skipped, so the interrupt is not held back for one: the record is kept, and the run stops where the operator asked it to stop | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupted_look_at_a_slot_is_not_an_answer`, `test_an_interrupted_look_at_the_pool_is_not_an_answer` |
| an INTERRUPT in the OPEN of the pool's directory is not a refusal | the operator's Ctrl-C is not "the pool directory cannot be locked", and there is no descriptor yet to let go of: the interrupt goes on its way, and the pool is not left locked by a retirement that never went on | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupt_in_the_open_of_the_pool_directory_is_not_a_refusal` |
| an INTERRUPT in the OPEN of a slot is not a refusal | "cannot close this file to new participants" is not what an interrupted open means: the slot is left exactly as it was, the pool is let go of on the way out, and the interrupt goes on its way | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupt_in_the_open_of_a_slot_is_not_a_refusal` |
| an INTERRUPTED LOOK at a slot leaves no descriptor OPEN | the file was opened, and the look at it was interrupted: the descriptor is ours, so it is closed there and then — and the interrupt goes on its way, instead of being read as "the file could not be looked at" | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupt_in_the_look_at_a_slot_leaves_no_descriptor_open` |
| an INTERRUPTED PRELIMINARY LOOK is not a refusal | the slot is looked at before it is opened, to see whether it is a plain file at all, and an interrupt that lands in that look is not "this is not a regular file": the file is not judged at all | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupt_in_the_preliminary_look_at_a_slot_is_not_a_refusal` |
| an INTERRUPTED CHANGE is not a change that PROVABLY did not happen | the change may have happened all the same, so the question is asked of the file through the descriptor that is still open: the mode goes back through that very descriptor, and the record goes back with it | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupt_in_the_change_leaves_the_file_whole` |
| an INTERRUPT in the MODE THAT GOES BACK is not swallowed | the mode may or may not be back: it is said, and the interrupt goes on its way when the cleanup is done — a mode that was not put back is a slot that is still closed to new participants | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupt_in_the_mode_that_goes_back_is_not_swallowed` |
| the SLOT'S OWN DESCRIPTOR is ASKED ABOUT AGAIN | the number a handle holds may be another file's by the time the release comes, so the file behind it is looked at — and a look that was interrupted is asked again, and the interrupt is kept: the ownership is not given up on | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_a_look_at_a_slot_descriptor_that_was_interrupted_is_asked_again` |
| an INTERRUPTED CLOSE is KEPT, and not swallowed | a close that was interrupted is not a close that happened — so the number is kept — and the interrupt is kept too: it goes on its way when the cleanup is done, and it does not take the place of the failure that was on its way | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupted_close_of_a_descriptor_is_not_swallowed` |
| an INTERRUPT in the ROLLBACK's restoration goes on its way | the mode may or may not be back, and the interrupt is not an ordinary failure of one slot: it goes on its way, and the journal is kept, because the rollback did not finish | `unit`: `test_recovery.py::TestTheClosedSlotIsRestored::test_an_interrupt_in_the_restoration_goes_on_its_way` |
| an INTERRUPT is never TEXT | a note is text, and the operator's Ctrl-C has to stay an exception: so the interrupt that lands in the cleanup of a failure is raised as the failure's CAUSE, and the failure keeps its place | `unit`: `test_heavy.py::TestTheAdmission::test_an_interrupt_in_the_close_of_the_pool_does_not_take_the_place_of_the_failure`, `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupted_close_of_a_descriptor_is_not_swallowed` — the cause of the failure is the interrupt |
| a CLOSE THAT WAS INTERRUPTED is not an ordinary CLOSE FAILURE | `InterruptedError` is an `OSError`, so a close that was interrupted used to be read as a close that failed: the handle stays in the list — a close that was interrupted is not a close that happened — and the interrupt goes on its way when the cleanup is done | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupt_in_the_close_of_a_handle_is_not_an_ordinary_close_failure` |
| TWO INTERRUPTS ARE TWO INTERRUPTS | the look at a slot was interrupted, and the close that follows it was interrupted too: the close used to be made inside a `suppress`, which hides an interrupt as well — so both of them go on their way, and the descriptor that may still be open is said | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupt_in_the_look_and_in_the_close_of_a_slot_both_go_on_their_way` |
| a JOURNAL THAT WAS INTERRUPTED keeps the RECORD | the journal does not know that the file was not closed after all: so the record is KEPT, and the interrupt that landed there is the cause of the failure — not a sentence of a report | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupt_in_the_journal_is_not_swallowed_and_the_record_is_kept` |
| a LOOK that was interrupted is asked again ONCE, and not for ever | an operator's interrupt has to go on its way, and a look that keeps being interrupted is an answer that could not be given: so the ownership is KEPT — the number may be another file's — and the operator is told | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_a_look_at_a_slot_that_is_interrupted_twice_is_not_asked_a_third_time`, `test_a_look_at_the_pool_that_is_interrupted_twice_keeps_the_lock` |
| an INTERRUPTED LOOK at a claim's identity is not an ANSWER | an observation that was interrupted is not a look that failed: the claim would be UNKNOWN, and the resource kept for a reason that is not the reason it was kept — so the interrupt goes on its way at once, and the run stops where the operator asked it to stop | `unit`: `test_claims.py::TestTheIdentityOfAProof::test_an_interrupted_look_is_not_an_answer` |
| an INTERRUPTED CLOSE in the ROLLBACK is reported, and goes on its way | the descriptor may still be open, and the note does NOT say it was let go of all the same — nobody knows that but the kernel — and the interrupt is not swallowed by the report | `unit`: `test_recovery.py::TestTheClosedSlotIsRestored::test_an_interrupted_close_of_the_descriptor_goes_on_its_way` |
| a record that CANNOT BE PROVED is kept, and the operator is told WHY | a run that ends with a record it cannot settle has to say so, and not leave the operator to find the journal and work it out alone: a record the tool cannot settle is settled by hand, and a record that is thrown away is not | `unit`: `test_provision.py::TestTheRetirementIsNotThrownAway::test_the_record_that_cannot_be_proved_is_reported` |
| `X` is EXECUTE on a regular file that is ALREADY executable | POSIX (`acl(5)`) says so, and `setfacl` does it: on an executable regular file `X` is `x` and not `r`, so the mask that the kernel really produces carries that `x` — and an unrelated named entry under it gains execute. A calculation that resolved `X` to `r` for every regular file was narrower than the kernel's mask, and the widening happened in silence | `unit`: `test_acl.py::TestMaskPreservation::test_the_X_bit_is_execute_on_a_file_that_is_already_executable`, `test_the_X_bit_is_execute_on_a_file_that_is_executable_for_the_other`, `test_a_grant_that_would_widen_an_executable_file_is_refused` |
| an IDENTITY that is not a pair of numbers is no identity | `str.isdigit()` is wider than the numbers `int()` reads, so a fact like `²:1` proves nothing and is never an error either: the verdict is UNKNOWN, and the resource it names is kept | `unit`: `test_claims.py::TestTheIdentityOfAProof::test_a_digit_that_is_not_a_number_is_no_identity`, `test_a_fact_that_cannot_be_read_is_unknown` |
| an INTERRUPT BEFORE THE CHANGE leaves nothing OPEN | nothing was changed, so there is nothing to put back — and the descriptor is closed there and then, so that it is not left open with nobody left to close it | `unit`: `test_heavy.py::TestTheAdmission::test_an_interrupt_before_the_change_leaves_nothing_open` |
| a JOURNAL that refuses does not take the CLEANUP with it | the record of the intent is taken back by a write to the journal, and a write that failed means the record is still there: the refusal does not replace the failure that is on its way, and the descriptor is closed and the pool let go of either way | `unit`: `test_heavy.py::TestTheAdmission::test_a_journal_that_refuses_the_cancellation_leaves_the_slot_whole`, `test_a_journal_that_refuses_the_cancellation_keeps_the_refusal` |
| the mode goes back only in the POOL the slot was closed in | the identity of the file is not enough — a hard link carries the same identity — so the directory the slot is found in is proved against the identity the record names, and a slot found elsewhere is not touched | `unit`: `test_recovery.py::TestTheClosedSlotIsRestored::test_a_slot_found_in_another_directory_is_not_restored` |
| the pool's own files are named by the POOL'S OWN RULE | `slot-backup` is not a slot file and a file named `slots` that says no number is not the budget — and neither of them proves that a directory is the pool: a record that names no pool is kept all the same | `unit`: `test_recovery.py::TestTheClosedSlotIsRestored::test_a_directory_that_only_looks_like_the_pool_keeps_its_record`, `test_a_directory_with_a_budget_that_says_nothing_keeps_its_record` |
| a slot file's NUMBER is an ASCII one, written as the pool writes it | `str.isdigit()` says yes to the digits of other alphabets and `int()` does not take them: `slot-²` is answered with "not a slot" and never with an error, and `slot-00` is not a name the pool ever wrote | `unit`: `test_heavy.py::TestTheLayout::test_the_pool_says_which_names_are_its_own` |
| a record that names NO pool is kept, whatever the directory holds | the budget that says a number of slots makes the directory LOOK like the pool, and it proves nothing about it: the record names no pool, so the file is not proved gone | `unit`: `test_recovery.py::TestTheClosedSlotIsRestored::test_a_record_that_names_no_pool_is_kept_whatever_the_directory_holds`, `test_a_record_without_an_identity_whose_file_is_gone_is_kept` |
| the ROLLBACK keeps what it still owns, and is not finished while the pool may be locked | a release that could not answer whether a number is still the pool's keeps the descriptor, and the rollback keeps that retirement: while the pool may still be locked the journal is kept and the operator is told | `unit`: `test_rollback.py::TestTheSharedPool::test_a_pool_whose_directory_cannot_be_looked_at_is_not_a_finished_rollback` |
| the widening is measured against the KERNEL's bits | a report that claims effective bits the mask does not imply cannot make a narrowing look like a widening | `unit`: `test_properties.py::test_the_widening_names_third_parties_only` — the property fails against the old measurement |
| our own entries are exempt in their OWN namespace | a named user and a named group are two namespaces: a user entry that carries the name of our group is a third party's entry, and widening the mask over it hands that third party a bit nobody asked for | `unit`: `test_acl.py::TestMaskPreservation::test_a_user_entry_that_carries_the_name_of_our_group_is_not_ours`, `test_a_group_entry_that_carries_the_name_of_our_user_is_not_ours`, `test_our_own_entry_in_its_own_namespace_is_not_reported` |
| the mask is RECALCULATED, and the OLD mask is not part of the union | `setfacl --modify` does not raise the old mask: the kernel computes a NEW one, and it is the union of the GROUP CLASS — the owning group and every named entry — together with the bits the grant adds. The owner (`user::`) and `other::` are outside the mask and go into nothing. So `old | wanted` is the wrong calculation twice over: it misses a widening the kernel really performs (`user::rw-, user:nobody:rw-, group::r--, mask::r--` plus `u:root:--x` gives `mask::rwx`, and `nobody` GAINS the write the old mask was hiding), and it reports a widening the kernel never performs | `unit`: `test_acl.py::TestMaskPreservation::test_the_mask_is_recalculated_from_the_group_class_and_not_from_the_old_mask`, `test_a_grant_that_would_reveal_a_hidden_bit_of_an_unrelated_entry_is_refused` |
| an INTERRUPTED look at the budget is not a missing budget | `InterruptedError` is an `OSError`, so a budget read that the operator's signal interrupted would be read as "there is no budget" — and a pool with no budget is a pool with a number nobody set. The interrupt goes on its way, and it is not an answer in either direction | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_an_interrupted_budget_is_not_a_missing_budget`, `test_an_interrupted_budget_entry_is_not_a_missing_budget`, `test_an_interrupted_pool_is_not_an_absent_pool`, `test_the_locks_that_could_not_be_read_are_not_no_locks` |
| a START TIME that could not be read is not a CHANGED identity | the identity of a process is its pid AND its start time: a pid that was given to another process is told apart by the start time, and a start time that could not be read is not "a different process" — it is an answer that could not be given, and the claim is REFUSED rather than believed | `unit`: `test_heavy.py::TestTheReservationThatCannotBeChecked::test_a_start_time_that_cannot_be_read_is_not_a_changed_identity`, `test_a_slot_that_cannot_be_looked_at_is_not_a_free_slot`, `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_the_start_time_that_could_not_be_read_is_not_an_identity` |
| TWO INTERRUPTS are TWO EXCEPTIONS | the operator's second Ctrl-C has to stay an exception: a note is prose, and prose is not a thing a caller can catch. So the interrupts are CHAINED — the one that is raised carries the one before it as its cause — and the traceback shows every interrupt of the cleanup | `unit`: `test_heavy.py::TestTheInterruptIsNotAnAnswer::test_two_interrupts_are_both_exceptions`, `test_recovery.py::TestTheClosedSlotIsRestored::test_two_interrupted_closes_are_both_exceptions` |
| the CAUSE of a refusal is shown to the operator | a refusal is not always the whole story: an interrupt that landed while a cleanup was running is raised as the refusal's cause, and the operator has to see it — the refusal says what could not be done, and the cause says that the operator's own Ctrl-C is why. The CLI turns the refusal into a `ClickException`, so there is no traceback on the way out: the cause has to be IN the one line the operator reads | `unit`: `test_cli.py::test_the_cli_shows_the_cause_of_a_refusal`, `test_a_refusal_with_a_cause_names_it` |

The close-error fake is ONE helper — `support.fakes.CloseThatReleasesAndFails` —
and it behaves the way Linux behaves: the descriptor is released FOR REAL and
the error is reported all the same. A fake that only raised would leave the
descriptor open, and the production code — which asks the kernel whether the
descriptor is still ours — would then be told the truth about a close that
did not happen. EVERY test that fakes a close ERROR uses this one helper — the
publish, the sudoers rule, the removal of the rule, the slot file and the
pool's directory — and every one of them checks the descriptor the way its
own case calls for: a close that failed on Linux RELEASED the number, and
the test says so, while an INTERRUPTED close may have left it open, and the
test says THAT instead. So no test leaves a descriptor open until the process
ends, and no test claims a release that did not happen. The helper also models
the two other ways a close can end: an INTERRUPT
before the descriptor went away (`releases=False`), and a close that fails
only the first time (`times=1`) — both of them are what the production code
asks the kernel about.

The tests that fake an INTERRUPT ask for it themselves — an interrupt is not
a close error, and it may land anywhere — and they say what the interruption
means for the descriptor: the number is not given up on, the kernel is asked
about it later, and the owner of it is the one that may close it.

And the FILE OBJECT that owned the descriptor is closed by the test that
handed the descriptor over to the fake: the fake lets go of the number for
real, and a file object that goes away later would close that number AGAIN —
and the number may be another file's by then. So no test leaves a file
object behind that closes a number it no longer owns.

The descriptor-REUSE experiment is a separate, stronger thing: it is made by
the two tests that close a descriptor the tool may close AGAIN —
`test_a_descriptor_that_cannot_be_closed_is_not_closed_again` (the retirement)
and `test_a_slot_that_cannot_be_closed_is_reported` (the rollback). They prove
that the file which takes the number is still open after the release, or the
rollback, that follows. What they prove is the NO-SECOND-CLOSE rule and
nothing else: they say nothing about how a close that failed is CLASSIFIED,
and the rows above that speak about the classification name their own tests.

These rules are `unit` evidence, and only that: they are about the tool's own
decisions and about the kernel's answer to a close, and no host claim is made
here. The host-level evidence for the recovery is the crash battery and the
guest suite named in §4.

And the proof of the POOL is no longer the number the kernel hands out:
the identity of the pool is its (device, inode) AND the marker it carries, and
the kernel REUSES inode numbers. A directory that took the place of the pool
AND was given the number the pool had would pass the comparison on the
identity alone — and it does not pass the marker, because a marker is written
when a directory is published and a directory that took the place was not
published. A pool that cannot be proved keeps its records, and the operator is
told — so the limitation costs a record that is kept, and never a record that is
thrown away.

WHAT THE GUARANTEE DOES NOT COVER. The tool protects the pool from the
AGENT: the pool and the base are root's and are not group-writable, so the
agent can neither replace them, nor put a marker of its own where the marker
is, nor take a slot file out of the pool and leave another in its place. It
does NOT protect the pool from ROOT: an administrator who replaces the pool,
knows the marker, or edits the journal can make this tool believe anything,
and no proof in the journal can tell the difference. That is the threat model,
and it is said here rather than left to be discovered.

## 9. The pool's ownership, and what proves it

The pool is the one thing the rollback takes away BEFORE anything else, and
taking it away means changing the mode of the slot files inside it. So the
question "is this pool ours?" is asked by ONE policy — the one in
[`claims`](../src/agent_isolation/claims.py) — and it is asked again right
before the change, because a plan may be a moment older than the removal.

| Rule | What it says | Evidence |
|---|---|---|
| the POOL is taken away on the SAME verdict as the account's removal | the journal's word about the pool is not enough: a pool that was replaced at the same path is somebody else's pool, and taking it away would change the modes of files that are not this tool's — so `take_pool` follows the CONFIRMED verdict, and a pool that cannot be shown to be ours is not taken away at all | `unit`: `test_recovery.py::TestThePoolThatIsNotOurs::test_the_slots_of_a_pool_that_was_made_again_keep_their_modes` |
| the identity of the POOL is asked AGAIN right before the retirement | the plan may be a moment older than the change, and the slot files of a pool that was replaced in between keep the modes they have | `unit`: `test_recovery.py::TestThePoolThatIsNotOurs::test_a_pool_that_is_replaced_after_the_plan_is_not_taken_away` |
| the identity of the BASE is asked AGAIN right before the removal | the base is removed by a path, and a base that was replaced in between is somebody else's directory: it is kept, and the playbook is not told to remove it | `unit`: `test_recovery.py::TestThePoolThatIsNotOurs::test_a_base_that_is_replaced_after_the_plan_is_not_removed` |
| a LINK at the pool's path is not a pool | the name is read with `lstat`, so a link is told apart from the directory it points at — and neither the link nor what it leads to is this tool's | `unit`: `test_recovery.py::TestThePoolThatIsNotOurs::test_a_pool_that_is_a_link_is_not_taken_away` |
| a FILE at the pool's path is not a pool either | the same rule, for the same reason: a file is not a directory of slot files | `unit`: `test_recovery.py::TestThePoolThatIsNotOurs::test_a_pool_that_is_a_file_is_not_taken_away` |
| a pool NOBODY MAY READ is not an empty one | the slot files of a pool nobody may list may be in there, and their modes are not this tool's to change | `unit`: `test_recovery.py::TestThePoolThatIsNotOurs::test_a_pool_that_cannot_be_read_is_kept` |
| a LOOK THAT FAILED is not an ANSWER | the identity of the pool could not be read, so nobody can say the pool at that path is this tool's: it is kept, and the journal is kept with it | `unit`: `test_recovery.py::TestThePoolThatIsNotOurs::test_a_pool_whose_identity_cannot_be_read_is_kept` |
| the pool is MOVED before it is removed | a removal works on a path, and a path is free to mean something else by the time the removal happens: so the pool is moved into the tool's own quarantine, and the object AT ITS NEW NAME is the one that is looked at and removed | `unit`: `test_rollback.py::TestTheSharedPool::test_the_pool_is_moved_aside_before_it_is_removed`, `test_the_base_is_moved_aside_before_it_is_removed`, `test_quarantine.py::TestTheObjectThatIsMoved::test_the_object_that_is_named_is_moved_aside` |
| the object that MOVED is the one that is looked at | the name was the thing that could be taken over; the object behind it is what the removal has to be about — and one that does not match goes back where it was, under a link that cannot replace anything | `unit`: `test_quarantine.py::TestTheObjectThatIsNotMoved::test_an_object_that_is_not_the_one_after_the_move_goes_back`, `test_an_object_that_is_not_the_one_that_was_named_is_not_moved` |
| the quarantine is PRIVATE, and it is emptied | the quarantine is root-owned and mode 0700, inside the tool's own state directory; what the playbook removes is gone, and the empty directory the tool made is removed with it | `unit`: `test_quarantine.py::TestTheObjectThatIsMoved::test_the_quarantine_is_private`, `test_quarantine.py::TestTheRemovalOfTheQuarantined::test_a_quarantined_object_is_removed` |

AND THE MARKER IS THE PROOF, AND THE IDENTITY IS THE CHECK. The
(device, inode) of an object says which object is there NOW, and the kernel
REUSES inode numbers: a file that was deleted, and another file the
filesystem gave the same number to, carry the same identity. So the heavy
directories carry a MARKER — a random token, written into a file inside
them when they were published, in a place the agent cannot write — and the
journal keeps the token. A closed slot file carries a PIN instead: a hard
link to the closed file, in a directory only root may write in, which holds
the inode alive so that the number cannot be handed out to a stranger.

| Rule | What it says | Evidence |
|---|---|---|
| the MARKER is the PROOF of a heavy directory | the token in the directory is compared with the token the journal keeps: a directory that took the pool's place carries no marker, and a marker that cannot be read is not a marker that is absent — it is UNKNOWN, and the directory is kept | `unit`: `test_claims.py::TestTheMarkerOfAProof::test_a_marker_of_another_one_is_foreign`, `test_an_absent_marker_is_foreign`, `test_an_unreadable_marker_is_unknown`, `test_recovery.py::TestTheMarkerIsTheProof::test_a_pool_whose_marker_cannot_be_read_is_not_removed` |
| the IDENTITY is the CHECK that the object at the path is the one the marker was written into | the marker says which object was made, and the identity says which object is there: a copy of the marker is not the object, so a marker of ours with an identity of another object is FOREIGN | `unit`: `test_claims.py::TestTheMarkerOfAProof::test_the_marker_and_the_identity_must_agree` |
| the PIN holds the inode of a closed slot | the link keeps the inode alive, so the number cannot be recycled while the journal names ours: a file that took the closed file's place is a different inode, and the rollback says so | `unit`: `test_recovery.py::TestTheMarkerIsTheProof::test_the_pin_holds_the_inode_of_the_closed_file`, `test_a_file_that_took_the_closed_files_place_is_not_changed` |
| a JOURNAL WITHOUT A MARKER PROVES NOTHING | a record written before this tool kept markers names a directory and a number: a name is not a proof. The resource is kept, the journal is kept, and the operator is told | `unit`: `test_claims.py::TestTheMarkerOfAProof::test_a_record_without_a_marker_is_not_a_proof`, `test_recovery.py::TestTheMarkerIsTheProof::test_a_journal_without_markers_keeps_the_pool` |
| the AGENT cannot put a marker of its own on the pool | the marker is a file only root may write, inside a directory the agent may not write: so the agent can neither change the marker nor put a file of its own where the marker is | `unit`: `test_recovery.py::TestTheMarkerIsTheProof::test_the_marker_is_root_s_alone` |

The quarantine closes the window that a check cannot: the identity is read,
the object is MOVED, and the object at its new name is the one that is
removed. The playbook is given the name inside the quarantine and never the
name somebody else may have taken over. When the object at the new name is
not the one that was named, it goes BACK — and when even that cannot be done,
it stays in the quarantine and the operator is told where it is: a recovery
record, and not a silent loss.

## 10. The install, and what it needs from the network

`install.sh` installs `ansible.posix` into the tool's own collection
directory, and the collection comes from Galaxy. That is right for a real
install: the operator gets the collection Galaxy publishes, under the pin the
shipped requirements name. It is wrong for a test, where a slow Galaxy turns
into a red suite that says nothing about the installer.

So the suite installs the SAME collection from a LOCAL artifact: the same
namespace, the same name and the same version, built by the harness with a
fixed digest, and named by the requirements the installer reads out of the
wheel. The installer itself is unchanged — it still reads the requirements
out of the artifact it validated, still checks their digest, and still runs
`ansible-galaxy collection install` on them. Only the SOURCE of the
collection differs, and it differs in a way a digest can pin.

| Rule | What it says | Evidence |
|---|---|---|
| the installer is covered on EVERY run | the integration tests install a collection from a local artifact, so the whole install — the guard, the handoff, the collections directory, the verification of what was installed — runs on every run of the suite | `unit`: `tests/test_install_sh.py::TestInstallScriptIntegration` |
| the CONTAINER installs the same local artifact | the container has no route to Galaxy, and three of its cases were red for exactly that reason: the collection is built inside the guest by the same helper, and the guest's requirements name it | `container`: `tests/test_container_install.py::TestContainerInstall` |
| the local artifact is the SAME collection | the stub carries the namespace, the name and the version the shipped requirements pin, and the shipped requirements are asserted against that pin | `unit`: `tests/test_install_sh.py::TestTheLocalCollection::test_the_artifact_carries_the_identity_the_requirements_pin` |
| the local artifact has a FIXED digest | two builds are the same bytes, so the digest pins the input and not the moment it was produced | `unit`: `tests/test_install_sh.py::TestTheLocalCollection::test_the_artifact_has_a_fixed_digest` |
| the network install is a SEPARATE, opt-in job | the install that fetches the collection from Galaxy is the one thing that needs the internet, so it runs in its own CI job, it reports, and it does not gate the merge | `unit`: `tests/test_install_sh.py::TestTheNetworkInstall::test_the_pinned_collection_is_installable_from_galaxy` (opt-in: `AGENT_ISOLATION_NETWORK_TEST=1`) |

The opt-in job is not counted as part of the green run: a red network job is
reported as a red network job, and never as a passed suite.


## 11. The bound of a command, and what it ends

A destructive command of the agent runs INSIDE the transition into the agent,
and nobody on this side of the transition can signal it — so the command is
bounded from the inside, and the bound is given to the command itself. The
bound is an ABSOLUTE deadline in the caller's own clock: the same moment for
the caller and for the command, so the time the transition took is spent
INSIDE the deadline instead of being guessed at before the command starts.

| Rule | What it says | Evidence |
|---|---|---|
| the BOUND ends the WHOLE TREE it leaves behind | the command runs in a process group of its own, and when the bound had to KILL the command, that group is killed with it: the promise does not rest on the host's `timeout` signalling the group, because a `timeout` of another family reaches the command alone | `unit`: `tests/test_systemd.py::TestTheBound::test_the_bound_kills_the_whole_tree`, `test_the_bound_ends_the_tree_even_when_the_host_s_timeout_does_not` |
| a command that STOPPED on the stop signal is not a tree killer | the kill never came for it, so a descendant that ignores the stop outlives the bound — and that descendant is the SCOPE's: `systemctl kill --kill-whom=all` is what ends a whole tree | `unit`: `tests/test_systemd.py::TestTheBound::test_the_bound_ends_the_command_and_not_a_descendant_that_ignores_the_stop` |
| the DEATH of the command is read in EVERY way a host reports it | 124 for the command that ran out of time, -9 for the signal, and 137 for the exit status: the same death, three ways, and the family of the host's `timeout` decides which one | `unit`: `tests/test_systemd.py::TestTheBound::test_the_bound_kills_the_whole_tree` |
| the ESCALATION is not read out of the STATUS alone | a status says the command ran out of time, and it does not say whether the command was KILLED or merely STOPPED: a family of `timeout` reports the escalation as 124 and the stop as 124 as well, and the two leave different trees behind. So the bound asks for a WITNESS as well: the child is watched through a pidfd, and the watch ends in the middle of the grace the bound asked for — and a `timeout` that is still alive there has not seen the stop yet, so the kill that follows the stop is still to come | `unit`: `tests/test_systemd.py::TestTheBound::test_the_bound_ends_the_tree_even_when_the_host_s_timeout_reports_the_escalation_as_124`, `tests/test_systemd.py::TestTheBound::test_a_delayed_parent_does_not_read_a_stop_as_an_escalation` |
| a host that CANNOT BOUND is refused | there is no plain command to fall back on: a command that was promised a bound and cannot have one is not run at all | `unit`: `tests/test_session_lifecycle.py::TestTheHardStop::test_a_bound_that_cannot_be_given_is_refused`, `tests/test_systemd.py::TestTheCapability::test_a_timeout_of_another_family_cannot_bound` |

WHAT THE BOUND IS NOT: it is not a CONTAINMENT. A descendant that made a
session of its own is not in the group, and the kill of the group does not
reach it — the cgroup of the scope is what holds such a process. And the stop
and the kill are still the host's `timeout`: the bound ends the group AFTER
the escalation, and it does not make the host's tool better than it is — a
host whose `timeout` cannot bound is asked about it, and refuses.

THE WITNESS OF THE ESCALATION IS THE KERNEL'S, AND NOT THE PARENT'S. The
parent's own clock is not a proof: a parent that was not scheduled wakes up
late, and a clock read after the wait would say the grace is over for a
child that stopped long before it — and the bound would kill the tree of a
command that merely STOPPED. So the child is watched through a pidfd, and
the watch ends in the middle of the grace: the kernel ends it, scheduled or
not. A child that is still alive there has not stopped yet — a `timeout`
reports the stop when the command is gone — so the kill that follows the
stop is still to come. A child that is gone had stopped, and the tree it
leaves behind is the SCOPE's. The deadline itself stays absolute, and the
duration handed to the host's `timeout` is worked out in the child, at the
last moment, so that the deadline the host arms is the caller's deadline and
not the caller's deadline less the cost of the fork.

THE WITNESS IS CONSERVATIVE WHERE IT CANNOT SEE. A watch that could not be
made at all (no pidfd), and a watch that had already ended when the parent
got to it, witness nothing: no escalation is claimed, and the tree is left to
the SCOPE. The same is true of a host whose `timeout` sends the SIGKILL
straight away — without waiting the grace out — and reports the death as 124:
the kill can only have come after the grace the bound asked for, so it would
leave the bound with the tree of a command that was KILLED and not STOPPED,
and that tree would be the SCOPE's.

AND THE WITNESS ASSUMES A PROMPT HOST. The watch ends in the middle of the
grace, so the host's `timeout` has half of the grace — a fifth of a second —
to report its stop, and a host that reports it later than that is read as an
ESCALATION: the group is killed with a command that had merely stopped. That
is the direction the doubt runs in, and it is named here rather than left to
be found out. The two families of `timeout` of this repository wait the
grace, and the rule is written for them.
