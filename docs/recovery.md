# The recovery contract of a partly executed apply

This page is the authority for what a partly executed `apply` leaves behind.
It is written once here: the README says what it means for the operator, and
[`docs/verification.md`](verification.md) says how each line is proven.

## The stages

`apply` is a sequence of stages, and every stage has a durable record and a
recovery action. A stage that is **refused** stops the run; a stage that
**fails** leaves the host and the record in the state its row describes.

| Stage | What it changes on the host | The durable record | The recovery action |
|---|---|---|---|
| 1. The retirement | the surplus slot files are closed to new participants (mode 0600); the files stay | the slots, their modes and their identities, written BEFORE the modes change | a run that may go on puts the modes back before it changes anything else; a run that finds an unresolved phase refuses before it touches the host |
| 2. The snapshots and the baseline | nothing: the ACLs are read and the dumps are written | the targets with their dumps, and the baseline facts (the password state, the groups taken back, the observed memberships, the lingering) | nothing to undo — the dumps and the baseline are facts, not claims |
| 3. The sudoers rule | the file at the sudoers path is created — a link onto a free name — or left exactly as it is | the claim about that file: "created" with the identity of the file this apply wrote, or "adopted" | the rule this tool created is removed; an adopted one is kept |
| 4. Phase 1, the identity | the account, its groups, its home, the private directories and the shared `heavy` pool | the INTENTS of the phase, with the numbers reserved for it, in ONE write, before the playbook | the intents are settled against the host — see "the identity intents" — and a resource that stayed unattributed stops the apply right there, before the audit |
| 5. The ownership claims | nothing | the claims about what this apply found ("adopted") and what it made ("created"), each with the identity the host carries | the claims are what a rollback believes — and a claim is acted on only while the host still carries that identity |
| 6. The preflight audit | nothing | nothing | the refusal stops the run; phase 2 has not run |
| 7. Phase 2, the grants | the ACL grants on the worktrees, the shared toolchain and the SDK | the WRITE-AHEAD of the targets, in ONE write, immediately before the playbook | the marked targets are restored — see "the ACL write-ahead" |
| 8. The grant claims | nothing | the grants this apply wrote | the next apply revokes whatever it does not write itself |
| 9. The final audit | nothing | nothing | the refusal ends the run, and the host is fully provisioned |

A refusal in the **preflight** — before the first change — leaves the host
exactly as it was found, and no journal behind. A refusal **later** in the run
leaves the changes of the earlier stages and their records in place: the
preflight audit runs after the identity phase and the final audit after the
ACL phase, so those two refusals leave a provisioned host behind. The recovery
of such a refusal follows the rules of the stage that refused it.

**A claim is written when the phase that justifies it has run.** Every phase
that has side effects has a write-ahead: the record of what the phase may
change is written BEFORE it runs. The claims that only a FINISHED phase can
justify — the grants — are written AFTER it. An INTENT says "this phase was
going to create this"; a CLAIM says "this is here, and it is this tool's".

## The identity intents

The identity phase writes the resources it is about to create before the
playbook runs, in ONE write: the account, the groups and the shared
directories, with the uid and the gid this apply RESERVED for the account, for
its private group and for the collaboration group. A resource that carries no
number — a directory — has no identity to carry.

They are INTENTS and not claims: the phase that was to create them did not
finish, so the journal does not say "created" about a resource that is not
there yet. A claim of "created" for a resource the playbook never made would
make a rollback delete somebody else's account.

They are settled when the phase ends, and a phase that was interrupted is
settled by the NEXT run, against what the host holds. The host answers in
THREE states, and the third one is not the first one: ABSENT (observed to be
gone), PRESENT (found, with the identity and the KIND it carries) and
UNKNOWN (the host could not be asked).

- a resource that is NOT on the host was never created: the intent goes away,
  and nothing is claimed;
- a resource the host COULD NOT BE ASKED about is NOT an absent resource:
  the intent STAYS, the resource is NOT touched, and the operator is told.
  "I could not look" is not "it is not there";
- a resource that is on the host and carries the number this apply RESERVED
  for it was made by this apply: the claim is confirmed WITH THE IDENTITY the
  host carries now, and a rollback removes it;
- a resource that is on the host and carries ANOTHER number is somebody
  else's: the intent STAYS, the resource is NOT touched, and the operator is
  told. The journal is kept, because the phase is not settled;
- a DIRECTORY that is on the host after an interrupted phase STAYS as well:
  it carries no number this apply reserved, and nothing says this apply made
  it. The operator takes it away, and the journal is kept until they do;
- a path that is on the host and is NOT a directory — a regular file, or a
  symlink that took the name — is not the directory this apply made: the
  intent STAYS and the path is NOT touched.

Only ENOENT is an absence. Every other answer of the host — a permission
that was refused, an I/O error, a stale handle — means the question was NOT
answered, and the answer is UNKNOWN.

The settlement returns a VALUE and not a paragraph: the state it settled on,
the notes the operator reads, and the resources that stayed UNRESOLVED. The
callers decide on the resources and not on the wording of a warning — an
apply that may not go on and a rollback that may not finish both read that
list.

**THE PRIVATE GROUP IS A RESOURCE OF THE ACCOUNT.** The private group is the
primary group of the agent account and the owner of its files, so an intent
for it that could not be attributed is a group somebody else may own. The
account that wears it is then not touched either: its memberships, its
primary group and its password stay as they are, and the journal is kept.

A phase that ran to its end is settled by what it did: everything it was
going to create, it created, and the claim carries the identity the host
holds now — the uid of an account, the gid of a group, the device and the
inode of a directory. The number is still checked — a resource that carries
another number is somebody else's, whoever made it.

**A PHASE THAT RAN TO ITS END MAY STILL LEAVE A RESOURCE UNATTRIBUTED.** The
host is the evidence, and the host may answer with a number this apply did
not reserve. Then the apply STOPS right there — after the identity phase,
before the audit and before the ACL phase: the identity phase has already
changed the host, so the apply does not go on to change a host it does not
understand. The journal keeps the intents of the phase, so the next run
settles them again, against the host.

## The ACL write-ahead

A snapshot says that the state was READ. It does not say that the state was
CHANGED — and a rollback that restored every snapshot would put back an ACL
that this apply never touched, destroying whatever the operator made of it in
the meantime.

So the ACL phase is preceded by a write-ahead: immediately before the
playbook that writes the grants, every snapshot target that the phase may
touch is marked in the journal. The mark says "this apply may have changed
this", never "this apply changed exactly this". The limit is stated honestly:
the ACL phase writes a whole tree in one playbook run, so every snapshot
inside that tree is marked.

The marks are written in ONE update of the journal. A journal that named half
of the targets would say "the ACL phase may have changed these" when the
phase never ran, and a rollback would put back the snapshots of a phase that
did not happen.

The rule that follows:

- a failure **before** the ACL phase rewrites **no** ACL: nothing was marked,
  so a rollback has nothing to restore;
- a failure **during** the ACL phase restores the targets that were marked;
- a rollback is **safe to repeat**: the marks are sticky (the snapshot is
  first-write-wins), so a second rollback restores the same targets again;
- a repeated apply does **not** overwrite a snapshot: the first dump of a
  target is the one kept, and a `tree` dump upgrades a `node` one.

## The retirement

The retirement closes the surplus slot files to new participants (mode 0600)
and proves that no descriptor is open on the host. It removes nothing: the
files stay until the playbook removes them.

The record of the retirement — which slot files it closes, the mode each of
them had, and the identity of the file it was — is written BEFORE the change,
because the modes live nowhere else. A process that dies between the change
and the end would leave a pool with closed slots and no way to know what they
were. A retirement that is REFUSED leaves no journal at all: the refusals
happen before the record is written and before the host is touched.

Every path out of `apply` releases the retirement — a failed apply must not
leave a slot closed — and the record is cleared with them, because the modes
are back. A mode that could not be put back is reported next to the original
error, and the other slots are still released: the apply error is never
masked by a cleanup problem. A retirement whose modes could NOT be put back
keeps its record, so the next run knows what to put back.

`rollback` cannot put a slot file **back**: a slot file is a lock and not
state, so a slot the retirement closed is restored as a slot a participant may
open again, and the retirement itself is not undone. What the modes going back
buys is that the pool stays **usable**.

**THE POOL IS CLOSED ONLY WHEN IT IS CONFIRMED.** A rollback closes the pool
before it removes it, and closing it changes the mode of the slot files. So
the pool is closed only when the directory on the host is the one this tool
made — the same device and the same inode the journal names. A pool that was
replaced, by a link to somebody else's directory or by another directory, is
neither closed nor removed: its slot files are not this tool's to change. And
a pool that is not going to be removed is not closed either: there is no
removal to protect.

## The unfinished work of an earlier run

A run that is killed leaves two things behind, and both are in the journal
BEFORE the change they describe. The next `apply` and the next `rollback`
settle both of them before they change anything else.

**The unfinished phase.** The intents are settled against what the host holds
now, exactly as they are above. The settlement is **all or nothing** for an
`apply`: a settlement that left a resource UNRESOLVED is NOT written, so the
intents that could not be attributed stay as they are — and so do the ones
that could. The next run settles them again, against the host.

**A ROLLBACK WRITES THE PARTIAL SETTLEMENT.** The rollback is the one run
that may go on with an unresolved resource, and it needs the claim: the
identity it confirmed against the host is what allows it to remove the
resource, and that claim belongs in the journal. So the rollback writes the
settlement it could make — the account it confirmed is claimed, with the
number it carries — while the intent that could not be attributed stays an
intent. The journal is kept, because the phase is not fully settled.

**AN UNRESOLVED RESOURCE FORBIDS THE REMOVAL.** The rollback may go on with
an unresolved resource, and it writes the claim it confirmed — but the claim
is not a permission to remove. While a resource is UNRESOLVED, what would
take it away is refused: an account whose private group could not be
attributed stays — `userdel --remove` takes the primary group of the account
away with it, and that group is somebody else's — and a collaboration group
that could not be attributed stays as well. The intent speaks about the
resource it names, and about the account that wears a private group.

**THE COLLABORATION GROUP IS NOT PART OF THE ACCOUNT.** The unresolved
resource speaks about the resource it names, and about the account that wears
a private group — and it says nothing about the resources it does not name.
The collaboration group is an ownership unit of its own: this apply created
it, the host confirms it, and it goes even when the account that shared it
stays. Leaving it behind would keep a shared group on the host that this
apply introduced, and that is the very thing the rollback is there to undo.
The journal is kept either way, and the operator settles the conflict by
hand.

**AND THE ACCOUNT THAT STAYS LOSES THE MEMBERSHIP IN THE SHARED GROUP.**
Removing the collaboration group takes the membership of it away from every
account that wears it — and the account that stays is one of them. That is
the ONE thing the removal changes for the account that stays: the account
itself, its primary group and its password are untouched, and so is its
private group, which is always kept. The membership in the shared group
that this apply introduced goes with the group.

**AN UNRESOLVED PHASE STOPS THE NEXT RUN, BEFORE THE HOST IS TOUCHED.** A
resource that cannot be attributed to this apply is a conflict the operator
has to settle. The next `apply` REFUSES before the preflight, before the
sudoers rule, before the first write — and before the retirement is put
back, because putting a mode back is a change to the host too. So the host
is not changed at all and the journal stays as it is. The intents of the
earlier phase are NOT replaced by the intents of the new one: a new phase is
refused while an old one is unresolved, so the conflict is not lost and the
next run does not go on as if nothing had happened.

**The unfinished retirement.** The modes go back before anything else
changes — but only by a run that MAY go on. A mode that cannot be put back
is a refusal that says why, and the record stays for the next attempt. A
slot file that took the name in the meantime is somebody else's file, and
its mode is not put back.

A pool that waits for a conflict to be settled stays **half retired** while
the conflict stands: the slots are closed to new participants, because the
run that would have put their modes back refused to touch the host. The
operator settles the conflict, runs the apply again, and the modes go back
then.

## The completion of a rollback

A rollback removes what the journal says this tool created, and then it
removes its own record. The record goes LAST, and the removal is DURABLE:

- the snapshots are removed first and the record last: a cleanup that fails
  half way leaves the record — the one thing that says what has to be put
  back — and the next run retries the cleanup;
- the directory that held a name is synced after the name is gone, so a power
  cut cannot bring back a record that was removed;
- the LOCK file stays. It is not data: its INODE is the lock, and a second
  file under the same name is a second lock.

Before the record is removed, the record says that the rollback is OVER. A
power cut between the end of the rollback and the removal of the record can
bring the record back, and a record that comes back says the rollback is over:
the next run removes the leftover and does NOT undo the host a second time. A
record that says the rollback is over is leftover data and not the record of
an apply — the next `apply` starts from a clean record.

A cleanup that could not remove the record is not a success: the rollback says
so, keeps the record, and the operator is told to run it again.

## The failure matrix

A retry **converges**, or it **refuses** with a concrete reason: what is on
the host, and what the operator has to do about it. It never claims something
it did not do, and it never removes a resource it did not make.

THE CLAIM IS ABOUT THE BOUNDARIES THAT WERE PROVED, not about every failure
there is. The boundaries below are the ones the recovery matrix breaks on
purpose, and each of them has a test that reads the host, the journal and the
rollback afterwards:

| Boundary | The retry |
|---|---|
| before the first mutation | converges — nothing was changed |
| in the middle of the identity | converges — the account and the groups that are really there are adopted, and the private directories are made again |
| after the identity | converges — the resources that are there are adopted, and the ones that are not are created |
| during the ACL phase | converges — the grants are written again, and the ones that are no longer declared are taken back |
| after the ACL phase, before the grants are recorded | converges — the grants are recorded, and the next apply reconciles against them |
| during the final audit | refuses with the same concrete reason until the rule is gone, and converges after that |
| after a kill, before the identity phase | converges — nothing was created, so the intents are settled as "not created" and the journal is taken away |
| after a kill, in the middle of the identity phase | the rollback removes the account and the groups that carry the reserved numbers, and it REFUSES on the directory that cannot be attributed: that one is kept, the journal is kept, and the operator takes it away by hand |
| after a kill, with a foreign account on the host | the rollback REFUSES: the account carries another number, so it is not this tool's — it is kept, the operator is told, and the journal is kept |
| after the identity phase, with a resource that carries another number | the apply stops before the audit and the ACL phase: the journal keeps the intents, the operator settles the conflict by hand, and the next run settles the same intents again |
| after a kill, with a resource nobody could look at | the next apply REFUSES before it changes anything: the resource could not be attributed, so it is not touched, the journal stays as it is, and the operator settles the conflict by hand |
| after a kill, with a path that took the name | the same: a regular file or a symlink is not the directory this apply made, so it is neither claimed nor removed |
| after a rollback, with a sudoers rule that could not be confirmed | refuses: the rule may still be in force, so it is left alone, the journal is kept, and the operator is told |
| after a rollback, with a path that took the name of a recorded target | refuses: the snapshot is not put onto somebody else's path, its ACL is not touched, the journal is kept, and the operator is told |

The row "in the middle of the identity" is proved on the BOOTED GUEST only:
there the real playbook is broken inside a task, so the account and its
groups are really on the host when the run stops. The rows about a kill are
proved there too: the apply is really killed with SIGKILL, so the journal is
read from the disk exactly as the next process reads it.

What the rule does **not** claim:

- a failure **during a rollback**: the journal is kept, so the rollback can
  be run again, but the host is left as far as that rollback got, and the
  operator is told what it reported;
- a failure **during the second rollback**: the same;
- a resource the playbook created and the journal never recorded: it survives
  the rollback and has to be removed by hand;
- a failure **inside** a task of the ACL phase: the boundary the matrix
  breaks there is the playbook run, not the task. The identity phase IS
  broken inside a task — the private directories of the agent — so that
  boundary is proved.

## What a rollback does, and what it does not

`rollback` undoes what the journal records, and **only** that:

- a resource the journal records as "created" AND whose identity the host
  still carries is this tool's, and a rollback removes it;
- a resource the journal records as "created" and whose identity does NOT
  match the host is a CONFLICT: it is kept, the operator is told, and the
  journal is kept;
- a resource the journal records as "created" and names NO identity — a
  record written before this tool kept one — cannot be confirmed at all: it
  is kept, the operator is told, and the journal is kept;
- a resource the journal records as "adopted" is **not** this tool's, and a
  rollback keeps it;
- a resource a failed phase created and never recorded **survives** a
  rollback;
- a resource an unfinished phase was going to create and that cannot be
  attributed to this apply **survives** a rollback, and it is not TOUCHED at
  all: its memberships, its primary group and its password stay as they are,
  because they belong to somebody else's account. The journal is kept until
  the operator has looked at it;
- an ACCOUNT whose own group is not this tool's stays: the private group
  IS the primary group of the account, and the host removes that group
  together with the account. So the account is removed only when that group
  is this tool's own — created by this tool, with the number the journal
  recorded. A group that PREDATES the apply, or one that carries ANOTHER
  number, is kept, and the account that wears it is kept as well — with its
  memberships, its primary group and its password;
- the PRIVATE GROUP of an account that is NOT this tool's is kept as well:
  the private group IS the account's own group — its primary group, and the
  owner of its files — so an account that carries ANOTHER number, and an
  account that an unfinished phase could not attribute, keep the group they
  wear, with the membership of it. The group itself may be this tool's own —
  and it is still the account's: taking it away would change somebody else's
  account;
- a recorded target, or the sudoers file, that the host COULD NOT BE ASKED
  about is left exactly as it is: the observation is UNKNOWN, and an unknown
  is never an absence. The journal is kept — the snapshot and the rule may
  still be there, and a later rollback may put them back — and the rollback
  says that it is incomplete;
- the sudoers rule this tool wrote is taken away only when the file that holds
  it is the file this tool created, and the removal was carried out. A rule
  that could not be read, a file that took the place of ours, a file whose
  content is not what this tool wrote, and a removal the host refused all
  leave the rule possibly in force: nothing is removed on a guess, the
  journal is KEPT, and the rollback says that it is incomplete;
- the NAME of that rule is asked about, and not what a link points at: a link
  that points nowhere is an entry all the same. The file this tool wrote is
  not there any more, and the name is taken by somebody else — so the rule is
  NOT confirmed as gone: the journal is KEPT, and the rollback says that it
  is incomplete;
- EVERY recorded target is a directory this tool granted an ACL on, and the
  ACL belongs to the inode the path named. A path that took the name — a
  file, or a link — is somebody else's: the snapshot is not put onto it, the
  ACL of that path is not touched (`setfacl --recursive -x` follows a link),
  and the journal that carries the snapshot is kept;
- an ACL the operator changed inside a marked target does **not** survive a
  rollback — a marked target goes back to the state before the first apply.

So a rollback after a partly executed apply is not "the host as it was". It is
"the host without what the journal says this tool made".

## The boundaries of the guarantee

**The journal survives the death of the process that wrote it AND a power cut
after it was written**: the file is written with a rename, and the directory
that holds the new name is synced afterwards. The promise is about the
JOURNAL:

- the playbook's own writes to the host are not journalled step by step, and
  nothing is promised about them after a power cut;
- a write that was in flight when the power went is either the old state or
  the new one — the journal is never half a state, because every state is
  written in one piece.

What was NOT proved: this was not tested on a machine that really lost power.
The promise rests on the write path — the sync of the directory after the
rename — and on the test that shows a failed write leaves the old file exactly
as it was.

**The host may change underneath the tool.** A change the operator made
**outside** the marked targets survives a rollback: this tool never wrote that
path. A change the operator made **inside** a marked target does **not**: a
marked target goes back to the state before the first apply. Keeping it would
need a second snapshot of the state this tool wrote, a comparison of the two,
and a decision about which of them to put back — a different architecture of
the recovery. A file that took the name of one this tool wrote is somebody
else's: it is kept, and the operator is told.

**A number is a proof of identity, not of provenance.** The uid and the gid
this apply reserves make an account and a group CONFIRMABLE: the host carries
the same number, so the resource on it is the one this apply made. That is a
strong signal and not an absolute proof — a number that was taken over, or a
resource somebody else made with the number this apply reserved, looks the
same. So the rule is written in one direction only: a MATCHING number is
enough to remove a resource, and a DIFFERING one is never enough to remove
anything.

**A REPLACEMENT DIRECTORY SATISFIES A RECORDED TARGET — AND THAT IS AN
ASSUMPTION.** The journal records a target as a PATH and a snapshot, and not
as the inode of the directory that was there when the snapshot was taken. So
a directory that was created at the path afterwards — by the operator, who
settled the conflict by hand — receives the snapshot of the original one.
The tool cannot tell that directory from the original, and it does not
pretend to: the operator decides which directory occupies the recorded path,
and the rollback then treats it as the target. A directory that took the name
by itself is indistinguishable from one the operator created, and that is the
assumption this line names.

**THIS IS THE TRUST BOUNDARY OF THE TOOL, AND IT IS A LIMITATION OF
SECURITY.** The tool trusts the host it is given: a resource that carries the
reserved number AND the identity the journal recorded is this tool's, and a
rollback removes it, whatever made it. Changes made from OUTSIDE this tool —
a `useradd` that took the number, a `groupadd`, a path somebody else
replaced — are OUTSIDE the responsibility of this tool, and the tool does not
defend against them. It defends against what it CAN see: a number that
differs, a path that is not a directory, a resource nobody could look at.
Defending against the rest would need a marker the tool writes on the host
and checks later — a different architecture, and not a promise this contract
makes.

**An observation that could not be made is never an absence.** The tool asks
the host what it holds, and the host may answer with an error other than "it
is not there". Only ENOENT means the resource is gone; every other error
means the question was NOT answered, and the resource is then UNRESOLVED: it
is not touched, an apply refuses to go on, and a rollback leaves it alone.
The same holds for the KIND of a path: a regular file or a symlink that took
the name of a directory is not the directory this tool made, so it is neither
claimed nor removed.

**A directory is this tool's only when the phase that made it finished.** A
directory carries no number this apply reserved, so after an interrupted phase
its existence proves nothing. The intent stays, the rollback leaves the
directory alone, and the operator removes it by hand — and the next apply
settles the intent against the host and goes on.

**A record without an identity is never removed automatically.** The journal
keeps the identity of every resource it claims. The records written before it
did carry the word "created" and nothing else, so the resource they name
cannot be confirmed against the host: it is kept, the operator is told, and
the journal is kept. An old record is never guessed at.

**An apply is not atomic.** There is no transaction here and no undo log of
its own: the journal **is** the record. Each stage writes what it changed as
it goes, so a failure in the middle leaves the earlier stages done and
recorded, and the later ones not done and not recorded. The retry of a partly
executed apply is a re-apply and not a repair.

## How this is proved

The contract above is a claim about what the tool does **when it fails**. It
is proved twice, and the evidence is in
[`docs/verification.md`](verification.md) §8:

- against a host that really changes, with the tool's own seams replaced —
  [`tests/test_recovery.py`](../tests/test_recovery.py);
- on a booted guest, with the real playbook and the real kernel ACLs —
  [`tests/test_vm_install.py`](../tests/test_vm_install.py).
