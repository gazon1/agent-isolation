# The recovery contract of a partly executed `apply`

An apply is NOT atomic. It is ten mutating stages, and a failure after any of
them leaves the earlier ones applied. This file is the written contract: what
each stage changes, what the journal says after it, what a failure leaves
behind, and what a retry does.

This file is the ONE place the contract is written down: the module
docstring of [`src/agent_isolation/provision.py`](../src/agent_isolation/provision.py)
points here, and the failure-injection battery in
[`tests/test_recovery.py`](../tests/test_recovery.py) pins it down — one test
per stage, one test per rule below, and a test that says the stage list here
and the stage list there are the same list.

## The ten stages

| Stage | What it changes | What the journal says after it | What a failure leaves | What a retry does |
|---|---|---|---|---|
| the retirement | the mode of the slot files the budget no longer covers | the INTENT to close each slot, with the mode it has, the identity of the file, and the identity of the POOL it is closed in — written BEFORE the file is closed | the slots closed, and the journal names them; a slot that was not named was not closed | the retirement is repeated, and the FIRST mode and identity are kept |
| the snapshot | nothing on the host — the ACLs are READ | one snapshot per target | the snapshots taken so far | the first snapshot of a target wins, and the retry finishes the rest |
| the sudoers rule | the file the rule is installed into | the claim, with the identity of the file | no rule and no claim: the install is taken back | the install is repeated |
| the heavy directories | the base and the pool are PUBLISHED | the pending claim about each, with the MARKER it carries and the (device, inode) it was created with | the base that was published, named by the journal | the publish is repeated, and a directory that is already there is adopted |
| phase 1 | the account, the groups, the home, the memberships | PENDING claims, each with the proof that tells our resource from somebody else's | the resources it managed to create, named by the pending claims | the playbook is repeated, and the pending claims become facts |
| the ownership record | nothing on the host | the claims, now as facts, with their proofs | the pending claims stay pending | the claims are written |
| the audit | nothing on the host | nothing | the host is provisioned, and the audit says it is not clean | the audit is repeated |
| phase 2 | the ACLs of the targets | the OBLIGATION to put the ACLs back — recorded BEFORE the phase starts | the ACLs that were written; the snapshots restore them | phase 2 is repeated |
| the grants record | nothing on the host | the grants this apply wrote | the PREVIOUS grants stay in the journal | the record is written |
| the final audit | nothing on the host | nothing | the grants are recorded, and the audit says the host is not clean | the audit is repeated |

## A closed slot is named BEFORE it is closed

The retirement closes the slot files the budget no longer covers: a file
nobody may open is a slot no participant can take. A slot that is closed
and NOT named is a slot the pool lost and nobody can explain — so the
intent is written to the journal FIRST, and the mode is changed only
after the record is there.

The record is taken back in exactly one case: the change provably did
not happen — the file is still the one the record named, and it still
carries the mode it had. In any doubt the record STAYS and the run ends
with an error: a file that MIGHT be closed is a file the rollback has to
be able to open again.

The file that is closed has to be a plain file. `chmod` and `open` both
follow a symlink, and an open of a FIFO blocks for as long as nobody
writes to it — so the file is opened without following a link and without
waiting, and the file that answers the open has to be a regular file. A
slot file that became a link or a FIFO is refused, and the refusal says
so instead of hanging.

AND THE PATH A RECORD NAMES IS A PATH. The rollback walks the path the
record names, and it walks it as root: a relative path is not a path the
journal may name, and it is refused where the journal is read — the same
rule the grant records follow. A path that cannot be recorded exactly is
refused too.

The pool directories are created by `apply` itself, before the playbook runs,
and not by the playbook: the MARKER this tool writes into the directory it
creates is the proof that tells our pool from a pool somebody else made at
the same path — and a playbook cannot say WHICH object it made.

## The pool directories are PUBLISHED, not created in place

`mkdir` with `exist_ok` says "the directory is there" — and a directory
somebody else made between the preflight and the creation would be chmodded,
claimed as ours, and taken away by a later rollback. So the creation is a
PUBLISH, and it is four steps in this order:

1. **PREPARE.** The directory is created under a name of its own —
   `.publish-<token>` inside the tool's own root-owned state directory — and
   its mode is set through a descriptor opened with `O_NOFOLLOW`. The name is
   the tool's own: an entry in the tool's own state directory is the tool's,
   and the next run sweeps it.
2. **MARK.** The directory carries a **marker**: a random token, written
   into a file INSIDE it, in a file only root may write. The marker is the
   PROOF of ownership — the (device, inode) of a directory says which
   directory is there NOW, and not which one was made, because a filesystem
   hands an inode number out again. The marker is written BEFORE the
   publish, so a directory that is visible under its own name carries it
   from the moment it is visible.
3. **RECORD.** The claim about the directory — its marker AND its
   (device, inode) — is written to the journal BEFORE the publish. A rename
   does not change what the object IS, so the journal knows the pool's
   inode before the pool is visible under its own name: a claim written
   after the publish is a claim a `kill -9` can take with it.
4. **PUBLISH.** The prepared directory is renamed onto its own name with
   `renameat2(RENAME_NOREPLACE)`, so the publish never replaces a name
   somebody else took in the meantime.

So the three answers the host can give are all honest:

* a directory that was already there is ADOPTED: this tool did not make it,
  and no identity is recorded for it;
* a directory that appears while the apply is running is a REFUSAL: it stays
  THEIRS — not chmodded, not claimed, not removed — and the prepared
  directory goes away with the refusal;
* a directory that IS published is OURS, and the journal names the object it
  really is.

A publish whose intent could not be recorded does not happen at all: a
directory nobody can prove is not published, and the prepared directory goes
away with it. A publish that was KILLED leaves the prepared directory
behind; it is swept by the next apply and by the rollback, because it is
this tool's own debris.

A publish that SUCCEEDED is a published directory, whatever the cleanup
that follows it does. The descriptor of the published directory is closed
locally, and a close that fails is REPORTED — the directory stays
published, and the claim about it stays in the journal: a claim taken back
for a directory that IS published would leave a directory on the host that
no record names.

And a state directory that cannot be listed is NOT an empty one: the debris
of a killed publish cannot be ruled out, so the run refuses instead of
publishing on top of somebody else's leftovers.

## A claim carries a proof

A claim about a resource is a promise, and the promise is only worth
something when the host can check it. So every claim carries a **proof**: what
this apply created the resource AS.

| Resource | The proof |
|---|---|
| the account | the uid this apply reserved |
| the private group | the gid this apply reserved |
| the collaboration group | the gid this apply reserved |
| the shared pool's base and pool | the MARKER this apply wrote into the directory, and the (device, inode) it was created with |
| a closed slot file | the PIN this apply made for it — a hard link that holds its inode alive — and the (device, inode) it was closed with |

THE MARKER IS THE PROOF, AND THE IDENTITY IS THE CHECK. The (device, inode)
of an object says WHICH object is there now; it does not say WHICH object was
made, because a filesystem hands an inode number out again once the file
that had it is gone. So a file that was deleted, and another file the
filesystem gave the same number to, carry the same identity — and an
identity alone would tell a rollback that the stranger's file is the one
this tool closed.

So the two heavy directories carry a MARKER: a random token, written into a
file inside the directory when it was published, in a place the agent cannot
write — the pool and the base are root's, and not group-writable. The
journal keeps the token, and the check compares the token in the directory
with the token in the journal: the same token says this is the object that
was made, and the same (device, inode) says the object at the path is the
one the token was written into.

A SLOT FILE IS A FILE, AND A FILE THAT IS DELETED FREES ITS INODE. So the
marker of a closed slot is a PIN: a hard link to the closed file, kept in a
directory only root may write in, inside the tool's own state directory. The
link holds the inode alive, so the inode cannot be handed out to a stranger,
and the rollback compares the file at the path with the pin — and not with
a number the filesystem may recycle. A slot's marker is NOT the pool's
marker: the pool's marker says the directory is ours, and it says nothing
about whether the file inside it is the one that was closed.

AND A MARKER THAT CANNOT BE READ IS NOT A MARKER THAT IS ABSENT. A marker
that is there and cannot be read is UNKNOWN: nobody may say anything about
the object, so it is KEPT, the journal is KEPT, and the operator is told.
The same goes for a marker that is simply not there: that is FOREIGN — the
object is provably not the one this tool made.

AND NOT AN EXTENDED ATTRIBUTE, BECAUSE A SLOT FILE IS THE AGENT'S TO WRITE. A
root-controlled xattr (`user.*`) would hold the token of a file neatly, and
for the pool and the base it would do: those are root's alone, so the
attribute cannot be forged. But a closed slot file is 0660 — the agent may
write it, and a file the agent may write may carry an attribute the agent
put there. The attribute would then be only as trustworthy as the file it is
pinned to, and that file is the very thing in question. The hard link has
the opposite property: it lives in a directory only root may write in, it
is made through the descriptor and not through the path, and it is kept for
as long as the journal names it.

AND A JOURNAL THAT NAMES NO MARKER CANNOT PROVE ANYTHING. A record written
before this tool kept markers says “created” and names a directory and its
(device, inode): a name and a number, not a proof. Such a record is
UNKNOWN — the resource is kept, the journal is kept, and the operator is
told. A migration that turned such a record into a confirmed one would hand
a stranger's directory to a rollback.

The proof is asked about in ONE place — `agent_isolation.claims` — and the
apply and the rollback both ask it there, so the two cannot drift apart. It
has four answers, and only one of them permits an action:

* **CONFIRMED** — the host proves it. The rollback may undo it.
* **ABSENT** — the resource is not on the host. There is nothing to undo.
* **FOREIGN** — the resource is there and it is provably somebody else's. It
  is KEPT, and the rollback says so.
* **UNKNOWN** — the resource is there and it cannot be told apart from the
  one this apply made. It is KEPT, the journal is KEPT, and the operator is
  told.

"I could not tell" is not "it is mine": a claim that cannot be proven never
becomes an action, and an UNKNOWN never becomes an APPLIED.

AND A LOOK THAT WAS INTERRUPTED IS NOT AN UNKNOWN. `InterruptedError` is an
`OSError`, so the read of an identity that was interrupted used to be read as
"could not be told" — and the claim would be UNKNOWN, and the resource would
be KEPT for a reason that is not the reason it was kept. So the interrupt
goes on its way at once: an observation that was interrupted is not an answer,
and it does not become one. The run stops where the operator asked it to
stop, and the journal is kept.

## A pending claim is not a fact

The journal holds two kinds of claim about a resource, and the difference is
the whole contract:

* a **fact** says this tool CREATED the resource. It is written AFTER the
  playbook confirmed it, and `rollback` believes it — after checking the
  proof against the host.
* a **pending claim** says this apply was ABOUT to create the resource. It is
  written BEFORE the playbook — a claim written after it is a claim a
  `kill -9` can take with it — and `rollback` does NOT believe it. The
  rollback confirms it against the host first, and acts only on the resource
  the host agrees is this tool's.

So:

* an account carrying the reserved uid is OURS: the rollback removes it;
* an account carrying another uid is FOREIGN: it is kept, and the rollback
  says so;
* a resource the host cannot tell apart from ours is KEPT, and the rollback
  reports that it is not finished.

A pending claim the host PROVES is somebody else's is not our work: the
resource is kept, and the rollback IS finished — nothing of ours is left on
the host, so there is nothing of ours left undone. A pending claim the host
cannot tell apart from ours MAY be ours, so it is kept, the journal is KEPT,
and the operator is told. The same rule the sudoers contract writes down: a
resource that is not ours is not an unfinished action of ours.

An intent the playbook did not carry out is taken back: a pending claim about
a resource that is not on the host is dropped, because there is nothing to
undo and a claim about a resource that does not exist is a claim nobody should
believe.

A retry does not turn a claim into a fact because a path or a name exists: a
pool somebody else made at our path stays FOREIGN, and the retry calls it
adopted.

## The snapshot is not an obligation

The ACL snapshot is taken before ANY write, so it exists even for an apply
that never reached the phase that writes the ACLs. A rollback that put such a
snapshot back would take an administrator's change away — the tree was
changed by somebody else in the meantime, and the snapshot is the state
BEFORE our change, not the state the administrator wanted.

So the **obligation** is a thing of its own, and it is recorded BEFORE the
phase that writes the ACLs starts. The rollback restores a snapshot only where
the obligation says so; everywhere else it leaves the ACLs alone. A record
written before the obligation existed comes forward WITH it: every earlier
rollback restored every snapshot, and a rollback that stopped doing that would
leave the ACLs of an earlier apply behind.

## No failure path writes a false `created`

A `created` claim is a promise about the host, and `rollback` believes it:
a false one makes the rollback remove somebody else's account or file. So a
failure at any of the ten stages leaves a journal that agrees with the host —
the battery asserts exactly that, stage by stage.

## A retry converges — after a failure at any stage that RAISES

A second `apply` after a failed one is the normal way forward, and it
converges. The battery proves it for each of the stages, one by one: the
retry finishes, and the journal it leaves agrees with the host.

The failures the battery injects are EXCEPTIONS — a stage that raises. A
`SIGKILL` cannot be caught, and the battery proves nothing about it; see
"What the battery does not prove".

* the pending claims from the failed run are still there, so the retry finds
  the account the failed run created and still calls it OURS — a retry that
  called it "adopted" would make the rollback keep an account this tool made;
* the retirement is repeated, and the FIRST recorded mode and identity are
  kept, so a slot closed twice is not opened twice;
* the snapshots of the targets that were taken are kept, and the retry finishes
  the ones that were not;
* the previous grants stay in the journal when the grants record failed, so
  the retry reconciles against what was really written.

When a retry cannot converge, it REFUSES, and it names the thing in the way —
the missing toolchain, the toolchain path that is not a directory, the agent
that is still running, the sudo rule the audit found. A refusal takes nothing
back: the account, the grants and the journal stay, so the next attempt
continues from there.

## `rollback` is not a universal undo

**`rollback` undoes what the journal records, and only that.**

It cannot undo:

* a resource a failed phase created and never recorded — with the pending
  claims such a resource is now named, and the rollback confirms it against
  the host, so it IS undone when the host agrees it is ours. What it cannot
  undo is a resource the host cannot tell apart from ours: it is kept, and the
  rollback says that it is not finished;
* anything the journal does not mention: a file somebody else made, a
  membership the apply never added, an account that predated the tool;
* the mode of a slot file it did not close, or a slot file the playbook
  removed — the slot files belong to the pool, not to this tool.

What it does undo, and how:

* the account and the groups it created, the memberships it added and the
  privileged groups it took away — each of them only when the host confirms
  the proof;
* the sudoers file it installed, but only when the file's identity — device,
  inode, change time, size, digest — still matches the recorded one. A file
  that was touched since is KEPT;
* the ACLs of the targets, restored from the `getfacl` dump taken before the
  write — and only where the obligation says the ACLs are ours to put back;
* the mode of every slot file the retirement closed, put back to the mode the
  journal recorded — and only onto the file that journal names, by its
  identity. A slot file that was REPLACED is somebody else's file: its mode is
  left alone, and the rollback says so;

and the mode of a slot file is judged by THREE answers, not two:

* it already carries the mode it had — there is nothing to put back, and the
  record is taken back;
* it carries the retired mode — this apply set it, so this apply may put it
  back;
* it carries a mode that is NEITHER — somebody else changed it. That mode is
  NOT overwritten, the record is KEPT, and the rollback says it is not
  finished.

A record that names no identity — one written before the identities were
kept — cannot be acted on at all: a path says WHERE, not WHICH, and the file
at that path cannot be told apart from the one this apply closed. The verdict
is UNKNOWN: the mode is not changed, the record is kept, and the operator is
told.

* the lingering it enabled, when it was the apply that enabled it — an account
  that already lingered keeps its lingering and its manager.

Unless there is NOTHING at that path: a file that is gone needs nothing put
back — there is no slot left to lose, and the record of it has nothing left
to say — so the record is taken back. The NAME is asked about, and not what a
link points at: a link that is broken is an entry all the same, and it keeps
the record.

**A PATH THAT CANNOT BE REACHED IS NOT A FILE THAT IS GONE.** A file is gone
only when the way to it is open all the way: every part of the path before
the last one is a directory that is really there, and then the only thing
missing is the file itself. When the way is NOT open — the directory that
held the slot was renamed away, or it was replaced by a file, or a link among
the parts points nowhere — the path does not lead to the file NOW, and that
is not a proof that the file is gone: it may well be there under another name.
So the record is KEPT, the mode is not changed, and the operator is told that
the slot cannot be reached. And the file is gone only when the directory that
held it is STILL THE POOL — the one that holds the budget that counts the
slots, or the slot files themselves: a directory that holds none of them may
be a directory that took the place of the pool, and the file the record named
may be there under another name.

**The journal is kept while the restoration is unfinished.** A slot file whose
mode could not be put back, a slot file that could not even be looked at, and
a slot file that was replaced: the record stays, the rollback says the host is
not back the way it was, and the next rollback finishes the job once the cause
is gone. The journal is destroyed LAST — after every step that could run has
run — so a failed step leaves the recovery state behind instead of destroying
it.

## Is there anything to roll back at all?

The PLAN says so, and not a list of resources written out in the caller: such a
list is a second copy of the truth, and it forgets the resources nobody thought
of — the private group, the home, the sudoers rule.

* there is nothing to undo — the rollback says "nothing to roll back" and
  changes nothing;
* there is something to undo — the rollback undoes it;
* there is a claim the host could not confirm — the rollback does NOT call it
  a day: the resource is on the host, it is not ours to remove, the journal is
  KEPT, and the operator is told to look at it by hand.

## The home is a resource of its own

The home of the agent is not a part of the account: it has its own lifetime,
and the journal says whether THIS apply created it.

* it was there before — it belongs to somebody else, and nothing may take it
  away. The account is removed without its home;
* this apply created it — the home goes ON ITS OWN, with an `rmdir`, and only
  while it is empty. It never goes WITH the account: a recursive removal would
  take the data of an agent along with it, and that data is not this tool's to
  delete. The private state directories inside it — `.gradle`, `.android`,
  `.cache` — are ours, so they go first, and only while they are empty;
* this apply created it, and it holds data this tool did not create — the home
  is KEPT, the journal is KEPT, and the operator is told that the rollback is
  not finished. The same goes for a home that could not be READ: a directory
  nobody may look into is a directory nobody may touch.

A record written before the home was tracked comes forward WITHOUT the fact:
"this apply created the home" is not something an old record says, and the
honest answer for it is "no" — the home was there before, so it is not ours to
remove.

Because the home is taken back with an `rmdir` and only while it is empty,
`apply` creates it EMPTY: the skeleton a host's own `useradd` copies into a new
home — `.bash_profile`, `.bashrc`, `.bash_logout` — is data this tool never wrote,
and data in the home is data the rollback may not delete. So the home this tool
creates holds nothing but the private state directories it made, and those go
back first.

## The identity is read again right before the removal

The plan reads the uid of the account and the gid of each group when it is
built, and the plan may be a moment older than the removal that follows it.
So both are read AGAIN, right before the change — each group on its own, and
the account on its own, because the two groups have different dependencies
and a check that lumped them together would let one of them hide behind the
other.

A resource that still carries the number this apply reserved goes. A resource
that carries another one was REPLACED: it is KEPT, the journal is KEPT, and
the operator is told. A resource whose number could not be read is not a proof
in either direction, so it is KEPT too.

The window between the check and the change cannot be closed — a number is an
identity check AT THE MOMENT it is observed, not a proof of ownership — and
no protection is promised against changes made outside this tool's own
admission lock.

WHAT THE GUARANTEE DOES NOT COVER, AND WHAT IT DOES. The tool protects the
pool from the AGENT: the pool and the base are root's and are not
group-writable, and the marker inside them is a file only root may write — so
the agent can neither replace the pool, nor put a marker of its own where the
marker is, nor take a slot file out of the pool and leave another in its
place. A closed slot file is not safe from the agent either, because the slot
is the agent's to open — so the PIN, and not the mode of the file, is what
proves that the file at the path is the one this apply closed.

It does NOT protect the pool from ROOT. An administrator who replaces the
pool, reads the marker, or edits the journal can make this tool believe
anything, and no proof in the journal can tell the difference. So the
contract is: the tool proves what the HOST says about an object, and the
host's word is the root's word.

## The pool is OURS only when the host says so, and it is MOVED before it goes

The pool is taken away BEFORE anything else, and taking it away means changing
the mode of the slot files inside it. So the pool is asked the same question
the account is asked — the one policy in `claims`, with the proof the journal
carries — and a pool that cannot be shown to be this tool's is not taken away
at all: its slot files keep the modes they have, its name stays where it is,
and the journal is kept with it. The identity is asked AGAIN right before the
retirement starts, because the plan may be a moment older than the change.

And a directory is not removed where it stands. A removal works on a PATH,
and a path is free to mean something else by the time the removal happens — so
the pool (and the base that holds it) are MOVED into the tool's own
quarantine: a root-owned directory, mode 0700, inside its own state
directory. The move never replaces a name, the object AT ITS NEW NAME is the
one that is looked at, and the playbook is given the name inside the
quarantine and never the name somebody else may have taken over. An object
that is not the one that was named goes BACK where it was; when even that
cannot be done, it stays in the quarantine and the operator is told where it
is.

## The private group belongs to the account

The group that carries the account's own name is the account's group: an
account that stays keeps it, or it is left without the group its files are
owned by. So the group is taken away only when the account goes in the same
run — and, when the account stays, only when the host says the account does
not use the group any more: neither as its primary group nor as a member.

The absence of an exception is not a proof that the account is gone: a refusal
to remove the account — a uid that does not match, or a uid that could not
be read — keeps the group as well, and the rollback says it is not finished.

## `userdel` must not take a group with it

`userdel` has a side effect of its own. On a host whose `/etc/login.defs` says
`USERGROUPS_ENAB yes` — the default — it removes the group named after the account
it removes, when that group is the account's primary group and holds nobody
else. So removing an account this tool created would take the PRIVATE group with
it — and when that group was ADOPTED, it was not this tool's to take.

So the account is MOVED onto another group before it goes: the collaboration
group, which is on the host while the account is, and which is removed last.
When there is no such group — or the account's primary group cannot be read —
the account is NOT removed: it stays, the journal stays, and the rollback says
why. The decision is the PLAN's, and it does not read `/etc/login.defs`: the same
rollback behaves the same way on a host that keeps its groups and on a host that
removes them.
## A cleanup that did not finish says so

The retirement puts the mode of a closed slot file back when the run ends. A
run that could not put it back — the file could not be looked at, or the mode
could not be written — leaves a pool with a slot nobody may open, and a
journal that does not name it cannot explain that.

So the release REPORTS what it could not do, the record of the slot is KEPT,
and the run says "the cleanup did not finish". When the run had already
failed, the failure that caused it is kept as the CAUSE of that message: the
first error is not lost by being said twice.

AND A CLOSE THAT FAILED IS REPORTED, AND IT IS NOT TRIED AGAIN. The kernel
lets go of a descriptor even when the close reports an error, and the number
it had may be the number of another file by the time the next release comes:
closing that number again would close a file that has nothing to do with this
retirement. So the close is tried ONCE, the problem is kept, and every release
that follows reports it — the operator has to know that a close failed, and the
process goes on to its end. The error is NOT a proof that the file is still
held open: the descriptor is let go of even then, and what the error may mean
is a writeback that failed. The same goes for the close of the file the
rollback opens again to put a mode back: the error is reported, and the mode
that was put back stays put back.

AND THE POOL'S LOCK IS NOT REPORTED AS HELD AFTER THE DIRECTORY WAS CLOSED.
The lock is let go of by the closing of the directory, and the kernel lets go
of the descriptor even when the close reports an error: the unlock failed,
and that is said — but the pool is not locked, and the operator is not sent to
a lock that is not there. The unlock that failed is REPORTED all the same: a
release that swallowed it would look exactly like a release that succeeded.

AND THE POOL'S DIRECTORY IS CLOSED WHATEVER THE UNLOCK DID. The close of the
directory is not skipped because the unlock failed, and it is not tried again
afterwards: a release that gave up on the directory would leave it open, and
the lock it holds would never be let go of.

AND A DESCRIPTOR THAT IS NOT OPEN ANY MORE IS NOT A PROBLEM. `EBADF` says the
number is not a descriptor: there is nothing left to let go of, and a report
would send the operator after a descriptor that is not open. A file object
that was closed already says the same thing, and for the same reason. The
mode that could not be put back is a problem, and it is reported as one. A
CLOSE THAT FAILED IN ANY OTHER WAY IS A CLOSE THAT FAILED: a `ValueError`
from `os.close()` is not a file object, and the number it was given may be the
number of another file — so it is reported.

AND AN INTERRUPT LOSES NOTHING. The operator's Ctrl-C is not a cleanup
failure, and the release does not swallow it: it goes on its way. The problems
that were found before it are kept, and the pool's directory is closed all the
same — an interrupt is not a reason to leave the pool's lock held. The file
that was being walked is closed all the same, and the pool's lock is let go
of even when the interrupt landed before the pool was touched at all.

AND "CLOSED ALL THE SAME" MEANS "THE CLOSE IS TRIED ALL THE SAME". A
CLOSE THAT WAS ITSELF INTERRUPTED is not a close that happened: the kernel
may not have let go of the number, and nobody but the kernel knows. So when
the close of the pool's directory is interrupted, the number is KEPT, the
lock it holds may still be held, and a later release asks the kernel again.
The statements below that say the directory is closed all the same are true
of the ATTEMPT — and nobody says the pool is free when the kernel has not
said so.

AND THE KERNEL DECIDES WHETHER A DESCRIPTOR IS STILL OURS. The handle of a
slot file stays in the list until the kernel says the number is not a
descriptor any more, and the number of the pool's directory stays where it is
until the directory was closed. A handle given up on BEFORE the close would
leave a descriptor open with nobody left to close it, and a handle given up
on after a close that DID NOT HAPPEN would leave a descriptor open for good:
the list and the number are the only things that remember them.

So an interrupted close is ASKED ABOUT AGAIN, not tried again blindly. The
kernel is the only one that knows whether the descriptor went away: a number
that is not a descriptor any more is not closed again — it may be the number
of another file by the time the next release comes — and a number that is
still this file's IS closed, because the file is still open and still ours.
And a close that failed while the descriptor went away all the same is not
tried again, because the kernel lets go of the descriptor even when the close
reports an error.

AND A CLOSE THAT FAILED AND A LOOK THAT FAILED KEEPS THE OWNERSHIP TOO. The
kernel would not say whose number it is, so the answer is neither "the
number is gone" nor "the number is another file's": the number is not
closed — it may be another file's by the time the next release comes — and
the handle stays in the list, so that a later release asks the kernel again.
A handle given up on there would be a descriptor open with nobody left to
close it.

AND THE POOL'S NUMBER IS LOOKED AT BEFORE IT IS CLOSED. The number may be the
number of another file by the time the release comes, so the directory behind
the number is looked at first: the number is closed only when it is still the
directory the lock was taken on. And A LOOK THAT FAILED IS NOT AN ANSWER: the
identity could not be read, so the number is neither the pool's nor another
file's. The number is not closed, the ownership is KEPT — a later release can
try again — and the operator is told that the lock may still be held.

AND THE POOL'S IDENTITY IS READ AT THE MOMENT THE LOCK IS TAKEN. The
retirement cannot go on without knowing WHICH directory it locked: a
retirement that cannot prove the pool it locked would put modes back on a
pool it may not own. So the identity is asked for right there, and a kernel
that would not say ends the retirement at that point — with the descriptor
closed there and then, so that the lock is not held for good, and with the
operator told which directory could not be told apart.

AND AN INTERRUPT IN THE LOCK LEAVES THE POOL FREE. The interrupt landed
inside the lock, so the retirement never went on — and the descriptor of the
pool's directory is closed there and then, so that the pool is not left
locked by a retirement that never happened. A descriptor left open would hold
the lock for good — unless the close of it was interrupted too, and then the
number is kept and the kernel is asked about it later.

AND AN INTERRUPT IN THE IDENTITY READ LEAVES THE POOL FREE. The lock is
already taken, and the identity of the directory it was taken on is read at
that moment. An interrupt that lands in that read must not leave the
descriptor open — it would hold the lock for good — so the descriptor is
closed there and then, and the interrupt goes on its way. A close that was
interrupted itself is not a close that happened: the number is kept, and the
kernel is asked about it later. The retirement does not go on either: it has
not proved which directory it locked, and it will not put modes back on a
pool it may not own.

AND AN INTERRUPT IN THE CHANGE LEAVES THE FILE WHOLE. The interrupt landed
inside the change of the mode, so whether the change happened is not known —
but the descriptor is still open, so the question is asked of the file
itself. If the file still carries the mode it had, the change did not happen,
and the record of the intent goes back. If it carries the retired mode, the
change DID happen, and the mode is put back through that very descriptor —
so that the pool is left whole — and the record goes back with it. In any
doubt the record is KEPT: a file that might be closed is a file a rollback
has to be able to open again. And the descriptor is closed there and then, so
that nothing is left open with nobody left to close it — unless the close of
it was interrupted too, and then the number is kept and the kernel is asked
about it later.

“WHOLE” IS WHAT THE COMPENSATION ACHIEVED, NOT A GUARANTEE. The file is
looked at through the descriptor that is still open, and the answer decides:
the mode it had, the retired mode, or neither of them. A file that carries
NEITHER is not touched — somebody else changed it, and a mode this tool did
not ask for is not overwritten — and the same goes for a file that cannot be
looked at and for a descriptor that is not the file the record named. In all
three cases the record is KEPT and the operator is told that the file was not
put back.

AND AN INTERRUPT BEFORE THE CHANGE LEAVES NOTHING OPEN. The interrupt landed
before the mode was changed — while the mode the file had was being read —
so nothing was changed, and there is nothing to put back. The descriptor is
closed there and then, so that it is not left open with nobody left to close
it.

AND A JOURNAL THAT REFUSES DOES NOT TAKE THE CLEANUP WITH IT. The record of
the intent is taken back by a write to the journal, and a write that failed
means the record is still there: the file is whole, but the journal does not
know it. So the record is KEPT and the operator is told — and the refusal
does not replace the failure that is on its way, and it does not take the
cleanup with it: the descriptor is closed and the pool is let go of whatever
the journal says. And the mode is put back through the descriptor it was
changed on WHEN THE CHANGE HAPPENED; when it did not happen, the file still
carries the mode it had, and there is nothing to put back.

AND A FILE THAT CANNOT BE THERE IS NOT A FILE THAT IS GONE. When one of the
parts before the last one is not a directory, the kernel says so — and that
answer is about the PATH, not about the file the record named: the directory
that held the slot may have been renamed, or replaced by a regular file, and
the slot may well be there under another name. So the record is KEPT, the
mode is not changed, and the operator is told that the slot cannot be
reached.

AND THE FILE IS GONE ONLY WHEN THE DIRECTORY THAT HELD IT IS STILL THE POOL.
The pool is proved by its IDENTITY (below), and not by what the directory
happens to hold: a directory that took the place of the pool may hold a budget
and slot files of its own, and a slot file that is missing under it says
nothing about the file the record named — that file may be there, under
another name, in the directory the pool was moved to. So the record is KEPT
there too, and the operator is told that the slot cannot be reached. The file
is gone — and the record of it is taken back — when the way to it is open
all the way AND the directory it was in is still the pool.

AND THE MODE GOES BACK ONLY IN THE POOL THE SLOT WAS CLOSED IN. The identity
of the file is not enough: a hard link carries the same identity, and a file
the record names may sit in a directory that is not the pool. So the
directory the slot is found in is proved against the identity the record
names, and a slot that is found somewhere else is NOT touched: its mode is
not put back, the record is KEPT, and the operator is told.

AND THE POOL IS PROVED BY ITS IDENTITY, WHEN THE RECORD NAMES IT. The record
of a closed slot carries the identity of the directory it was closed in — the
(device, inode) of the pool — and the directory that is found now carries its
own: they are the same directory when the two agree, and they are not when
they do not. A path says WHERE and not WHICH, and a directory that took the
place of the pool has a path of its own and an identity of its own: so the
record is KEPT, and the file the record named may be there, under another
name, in the directory the pool was moved to. This is asked of the IDENTITY
and not of what the directory happens to hold — an unrelated directory that
holds a file called `slot-1` is not the pool either, and it does not get the
record of a missing slot taken back.

AND A RECORD THAT NAMES NO POOL CANNOT BE PROVED AT ALL. A journal written
before the pool's identity was tracked (version 7) says nothing about the
pool, and there is nothing to compare: what the directory HOLDS says nothing
about it either — a directory that took the pool's place may hold a budget
and slot files of its own. So the file is not proved gone, the record is KEPT,
and the operator is told that the pool cannot be proved. Such a record is
settled by hand.

AND THE NUMBER THE KERNEL HANDS OUT IS NOT A PROOF, AND THE MARKER IS. The
identity of the pool is its (device, inode), and the kernel REUSES inode
numbers: a directory that took the place of the pool AND was given the
number the pool had would pass the comparison on the identity alone. That is
why the pool and the base carry a MARKER — a random token, written inside
the directory when it was published, in a file only root may write — and why
the token is compared with the token the journal keeps. The identity is
still checked, and it still has to agree: the marker says the directory was
made by this apply, and the identity says the object at the path is the one
the marker was written into. Neither of them is the proof alone.

AND THE PIN OF A SLOT IS WHAT HOLDS ITS INODE. A closed slot file is a file,
and a file that is deleted frees its inode for the next one: the same
number may be handed to a stranger. So the slot's marker is a hard link to
the closed file, kept in a directory only root may write in: the link holds
the inode alive, so the number cannot be recycled while the journal names
ours, and the rollback compares the file at the path with the pin. A slot
whose pin is gone — or whose record names no pin at all — is not proved, is
KEPT, and is reported to the operator: the file at that path cannot be told
apart from the one this apply closed, and nothing about its mode is changed.

THE NUMBER OF A SLOT FILE IS AN ASCII ONE, AND IT IS WRITTEN AS THE POOL
WRITES IT. `str.isdigit()` says yes to the digits of other alphabets, and
`int()` does not take them: `slot-²` has to be answered with "not a slot",
and never with an error, because a rule that raises takes the rollback down
with it. And the pool never wrote a name with a leading zero — it writes
`slot-0`, `slot-1`, … — so `slot-00` is not one of its own either.

AND THE ROLLBACK KEEPS WHAT IT STILL OWNS, AND IS NOT FINISHED WHILE THE POOL
MAY STILL BE LOCKED. A release that could not answer whether a number is still
the pool's keeps the descriptor, so that a later release can try again — and
the rollback keeps that retirement instead of throwing it away, because a
rollback that threw it away would throw the chance away with it. While the
pool may still be locked, the rollback is NOT finished: it says so, it keeps
the journal, and the operator hears what could not be let go of.

AND A PATH THAT CANNOT BE REACHED IS NOT A FILE THAT IS GONE. The parts before
the last one are FOLLOWED by the kernel, and a link among them that points
nowhere makes the whole path answer `ENOENT` — and that answer is about the
link, and not about the file the record named: the link may be repaired, and
the slot may well be there. So a path that cannot be reached keeps the
record, and the operator is told that the file cannot be told apart.

AND THE POOL'S LOCK IS TAKEN EXCEPTION-SAFE. The descriptor of the pool's
directory belongs to the RETIREMENT from the moment the open succeeds: a
retirement that refused to lock the pool, or could not tell which directory
it locked, let go of that descriptor THROUGH the retirement — and the
retirement asks the kernel whose number it is before it closes it. A
descriptor left open by a refusal would hold the pool's lock for good, and
nobody would be left to close it. The refusal itself is the failure the
operator has to see, and a cleanup that could not be done is said as a NOTE
of it.

AND A CLOSE THAT A SIGNAL INTERRUPTED IS NOT A CLOSE THAT HAPPENED.
`InterruptedError` is an `OSError`, and an ordinary close error means the
kernel let go of the number all the same — but a close that was interrupted
is a close whose outcome nobody knows. So the number is NOT given up on: the
owner of it keeps it, the kernel is asked about it later, and the operator is
told that it may still be open. The same goes for the pool's own directory:
the close of it was interrupted, so the lock it holds may still be held, and
the retirement keeps the number so that a later release can ask the kernel
again.

AND THE APPLY KEEPS WHAT IT STILL OWNS, TOO. A release that could not answer
whether a number is still ours keeps the ownership — the retirement is the
only thing that can let go of that number — so the apply does not throw the
retirement away: it keeps it, and the operator is told that the pool's lock
may still be held. This is the rule the rollback already follows, and there
is ONE rule, not one per workflow.

AND A JOURNAL THAT REFUSES THE SETTLEMENT DOES NOT REPLACE THE FAILURE. The
settlement of the records is a WRITE of the journal, and a write can fail: a
full disk, a read-only state directory. The failure of the run is the one
the operator has to see, and it carries the traceback that says where it
happened — so a refusal is said WITH it, as the cause of the answer that
goes out, and not in its place. The journal was kept, so the mode can still
be put back.

AND ONE RULE ANSWERS "IS THE FILE GONE". The rule belongs to the POOL,
because the pool's own identity is what says which directory is the pool: the
file is gone only when the way to it is open all the way, the directory that
held it is still the pool — proved by the identity the record names — and
the only thing missing is the file itself. A record that names NO pool
cannot be proved at all: what such a directory HOLDS says nothing about it
— a directory that took the pool's place may hold a budget and slot files
of its own — so the file is not gone, and the record is kept. The apply and
the rollback ask the SAME question of the SAME file, and one answer is the
one policy: the recovery record of a slot is not thrown away by an apply
that is lax where the rollback is strict.

AND AN INTERRUPT IS NOT A REFUSAL. `InterruptedError` is an `OSError`, so a
lock, an identity read, an unlock or a look that was INTERRUPTED would be
read as an ordinary failure — and the operator's Ctrl-C would be turned
into a refusal to lock the pool, or into a cleanup failure that is swallowed
by the report. So the interrupt is caught BEFORE the ordinary error, and it
goes on its way: the descriptor is let go of on the way out, the directory
is closed all the same, and the interrupt is raised when the cleanup is
done — and never in place of the failure that was on its way. The close is
TRIED all the same: a close that was interrupted itself is not a close that
happened, so the number is kept and the kernel is asked about it later.

AND AN INTERRUPT IS NEVER TEXT. There are three scopes, and one rule each:

* an OBSERVATION — a look that answers a question — that was interrupted is
  NOT an answer: the interrupt goes on its way at once, and the question is
  not answered with a guess. A claim whose identity could not be read
  because of an interrupt is not UNKNOWN: the interrupt goes on its way,
  and the claim is asked again by the run that follows;
* a CLEANUP that has to finish — a close, a mode that goes back, a release —
  KEEPS the interrupt and raises it when the cleanup is done: an interrupt
  is not a reason to leave a descriptor open or a pool locked;
* a FAILURE that is already on its way KEEPS ITS PLACE, and the interrupt
  that lands in its cleanup is NOT a note of it: a note is text, and the
  operator's Ctrl-C has to stay an exception. So the interrupt is raised as
  the failure's CAUSE, and both of them are in the chain the operator is
  shown.

So an interrupt that lands in the cleanup of a failure is never turned into a
sentence of a report: it is the cause of that failure, and the failure is
still the answer the operator reads.

AND AN INTERRUPTED LOOK IS NOT AN ANSWER EITHER. The rule that says "is the
file gone" is asked of the kernel, and so is the question "is this
directory the pool": an interrupt that lands in either of them is not "the
file is there" and not "this is not the pool" — it is the operator's Ctrl-C,
and it goes on its way. There is no cleanup here that must not be skipped, so
the interrupt is not held back for one: the record is kept, and the run stops
where the operator asked it to stop.

AND A LOOK THAT WAS INTERRUPTED IS ASKED AGAIN. The look has no side
effect, so the kernel is asked once more, and the answer is taken from the
kernel if the kernel gives it. A look that cannot be answered at all keeps
the ownership — the number may be another file's — and the operator is
told. It is asked ONCE more, and not for ever: an operator's interrupt has
to go on its way, and a look that keeps being interrupted is an answer that
could not be given. Both interrupts are kept, and both go on their way when
the cleanup is done.

## What `durable` means here

A `SIGKILL` and a power loss are two different contracts, and the word
"durable" has to pick one.

A `SIGKILL` ends the PROCESS. The bytes the kernel already accepted stay
in the page cache, and the next process reads them — so under a kill, a file
that was written and flushed is there, and the flush is what matters.

A power loss ends the MACHINE. The page cache is gone, and what survived is
what reached the disk — so under a power loss, TWO things have to reach
the disk: the BYTES of the file, and the NAME it has. The name lives in the
DIRECTORY that holds it, and a directory that was not synced does not know
about the file that was put into it.

This tool promises the second one, and the promise has three parts:

* the journal is written under a name of its own: the bytes go into the
  file, the MODE is set on the descriptor, the file is flushed, and only
  then does it take the name it was asked for — so a reader sees the old
  file or the new one and never a mix, and the file that survives a power
  loss is the file this tool meant to write, bytes and mode together;
* the directory that holds the journal is synced after that rename, and
  every directory this tool CREATES is created with its NAME made durable:
  the parent is synced right after the creation, and a chain of directories
  is synced link by link, from the top. A directory that is already there
  costs nothing — no mkdir and no sync;
* a publish syncs the directory that holds the prepared name AND the
  directory that holds the published name — the rename changed both of
  them. The sudoers rule is written by the sudoers protocol, which has the
  same order and makes a failing directory sync fail the apply.

What is NOT promised:

* a `fsync` is only as good as the filesystem's `fsync`. A filesystem that
  cannot sync a directory answers with an error, and the error is REPORTED
  and never swallowed — but a filesystem that lies is not caught;
* the chain of PARENTS above the state directory is not synced: the state
  directory is synced into its parent, and its parent is not synced into
  ITS parent;
* the contents of a pool directory are not synced file by file. The publish
  syncs the NAMES, and what a pool directory holds is the playbook's business;
* a sync that fails does not always fail the run. A directory that was
  ALREADY published stays published, and the failure is REPORTED — the
  operator is told that the host may lose it if the power goes. A directory
  that is being CREATED is a different case: the creation fails, because a
  directory that might not be there is not the one that was asked for.

## What the battery does not prove

The battery is a battery of fakes: the playbook is recorded instead of played,
and the runner answers instead of running. So it proves the CONTRACT — the
journal, the plans, the refusals and the messages — and not the behaviour of a
real kernel, a real Ansible and a real pool. The host-level evidence lives in
[`docs/verification.md`](verification.md).

And the failures the battery injects are EXCEPTIONS. A `SIGKILL` is not an
exception, and nothing the battery says is proved about it: it is the reason
the journal writes the INTENT before the write, and the reason the pool
directories are published through a prepared directory. What the battery
proves about a retry is the convergence after a failure that RAISED.

The kills have their own battery: `tests/test_crash.py` kills a real
process at eleven checkpoints, and after every kill it runs the recovery
and LOOKS at the host — the files, the accounts, the ACLs and the journal.
What a `SIGKILL` leaves behind is looked at, not assumed.

The eleven checkpoints are:

* the publish — the staging directory is created, the pending claim is
  written, the rename is done, and the base is published while the pool is
  not;
* the retirement — the retirement intent is written, and the mode is changed;
* the recovery — the mode is back and the record is not deleted;
* the provisioning — the snapshots are taken, the sudoers rule is installed,
  the account is created and the claim is not settled, and the ACLs are
  written and the grants are not recorded.

What that does NOT cover, stated plainly:

* the audits. They change nothing durable, so they have no boundary of
  their own;
* a kill INSIDE a journal write. The journal write is atomic — a reader
  sees the old file or the new one — so the kill leaves the journal as it
  was, and that is atomicity rather than a boundary of its own;
* a real Ansible run. The host is a controlled fake whose accounts and whose
  ACLs live in a FILE, so a killed child leaves them behind and the recovery
  is checked against them — but the playbook is recorded, not played, and
  the account removal is asserted through the recorded playbook variables
  and not by a real `userdel`. A real playbook in a disposable VM is a
  separate integration test;
* a power loss. The kills are `SIGKILL`s, and a power loss is a different
  contract — see "What `durable` means here" above.

## The residual contracts of #60, #61 and #62

* **#60 — the apply is not atomic.** Accepted, and written down here: the
  ten stages above, and the per-stage contract of what a failure leaves.
  The apply is deliberately not atomic; the journal is what makes a partly
  executed apply explicable.
* **#61 — the retirement is the first write.** Accepted as a contract, and
  written down in its new shape: the retirement is still the first write, and
  the journal names the closed slots — but it names them BEFORE they are
  closed, from inside the retirement, with the identity of the file it is
  about to close. A record is written for the file that is about to be closed
  and not for whatever the path may point at by then, and the record belongs
  to the apply that wrote it: a later apply that fails does not take it back.
* **#62 — the resources of a failed phase 1 are unrecorded.** Accepted as a
  contract, and closed by the pending claim: the intent is recorded before
  the playbook, the fact only after it, and the rollback confirms the intent
  against the host before it acts on it. A pending claim is never treated as a
  fact.
