# The recovery contract of a partly executed apply

This page is the authority for what a partly executed `apply` leaves behind.
It is written once here; the README says what it means for the operator, and
[`docs/verification.md`](verification.md) says how each line is proven.

`apply` is a sequence of stages, and every stage has a contract. A contract
answers four questions, and they are the same four for every stage:

- **What it changes on the host.**
- **What the journal says afterwards.**
- **What a failure after it leaves.**
- **What a retry does.**

The stages run in this order:

1. The retirement — the slot files the budget no longer covers.
2. The snapshots and the baseline — what the ACLs were, and what the account was.
3. The sudoers rule — the one rule the developer needs.
4. Phase 1 — the identity, the groups, the home, the pool.
5. The ownership claims — what this apply found, and what it made.
6. The preflight audit — whether the agent may leave its account.
7. Phase 2 — the worktree, SDK and toolchain grants.
8. The grant claims — what was granted.
9. The final audit — the same question, asked again at the end.

A stage that is **refused** stops the run before the host is touched. A stage
that **fails** leaves the host and the record in the state its contract
describes.

The answer about the retry holds for a failure **after** that stage. The
failure boundaries the recovery matrix proves are listed in [the retry
rule](#the-retry-rule), and the states that rule does NOT cover are named
there as well: a contract that said "it converges" for every failure there
is would be a promise nobody proved.

## The retirement

**What it changes on the host.** The surplus slot files are closed to new
participants (mode 0600), locked, and proved to have no descriptor open
anywhere on the host. The files stay closed until the playbook removes them —
the retirement itself removes nothing.

**What the journal says afterwards.** Nothing. The retirement is the first
write of the run and it comes *before* the journal is written, so a refused
retirement leaves no journal at all.

**What a failure after it leaves.** The modes go back and the files stay. Every
path out of `apply` releases the retirement — a failed apply must not leave a
slot closed — and nothing was played and nothing was recorded. A mode that
could not be put back is reported on stderr next to the original error, and
the other slots are still released: the apply error is never masked by a
cleanup problem.

**What a retry does.** It retires the same surplus slots and goes on. A
retirement that refuses (a participant holds a slot, a descriptor is open, an
entry is not a regular file) stops the run before the first write, and the host
is untouched.

**What `rollback` does not do.** It cannot put a slot file back. A slot file is
a lock and not state: its bytes are not snapshotted, and the retirement is not
in the journal. What the modes going back buys is that the pool stays
**usable** — a slot a participant may open again — and not that the retirement
can be undone.

## The snapshots and the baseline

**What it changes on the host.** Nothing. The ACLs of every target are read
and the dumps are written into the state directory; the baseline — the password
state, the privileged groups taken back, the observed memberships, the
lingering — is written into the journal.

**What the journal says afterwards.** The targets with their dumps, and the
baseline facts. No claim about ownership yet: a claim about a resource that
does not exist yet is a claim `rollback` believes.

**What a failure after it leaves.** The dumps and the baseline that were written
stay — they are **facts** about the host, not claims — and the host is unchanged.

**What a retry does.** It converges. The **first** snapshot of a target is the
one kept: a later apply does not record the state apply itself wrote, and a
`tree` dump upgrades a `node` one. The baseline is first-write-wins, so it
keeps the state from before the first apply.

## The sudoers rule

**What it changes on the host.** The file at the sudoers path is **created** — a
link onto a free name — or left exactly as it is. It is never replaced.

**What the journal says afterwards.** The claim about that file: "created", with
the identity of the file this apply wrote, or "adopted" for a file that was
already there.

**What a failure after it leaves.** The file and the claim are one operation. If
the claim cannot be written, the file this apply created is taken back and the
journal says what it said before; a file this apply did not create stays where
it is, the claim is taken back, and the operator is told where it is.

**What a retry does.** It converges. The file this apply created is found,
checked by identity and by content, and left exactly as it is — the rule is not
written twice, and the claim about it stands.

## Phase 1

**What it changes on the host.** The account (when it was not there), its groups,
its home, the private directories, the memberships, and the shared `heavy`
pool: its directories, its slot files, the retired ones removed, and the budget
written.

**What the journal says afterwards.** The **intents** — the "created" claims
about the resources this apply is about to create — written *before* the
playbook. An intent the playbook did not carry out is taken back, so the journal
claims nothing about an account this script never made; an intent whose
resource *is* on the host keeps its claim, because the playbook did make it.

**What a failure after it leaves.** The snapshots and the baseline stay, and the
claims are exactly the ones the host supports: the resources the playbook made,
and nothing else.

**What a retry does.** It converges. A resource that is on the host now is
adopted by the plan, but the sticky "created" claim of an earlier attempt is
not downgraded; a resource that is not there yet is created and claimed.

## The ownership claims

**What it changes on the host.** Nothing. The claims about what this apply
**found** are written: "adopted" for the account and the groups that were
already there, and for the heavy base and the heavy pool that existed.

**What the journal says afterwards.** The ownership claims. A resource this
apply created keeps the "created" claim it already has.

**What a failure after it leaves.** The claims that were written stay — the
account and the pool are on the host, so the claims about them are true — and
the grants are not written yet.

**What a retry does.** It converges. The claims are already there and are not
written twice.

## The preflight audit

**What it changes on the host.** Nothing. It asks whether the agent holds a sudo
rule of its own.

**What the journal says afterwards.** Nothing; the record is unchanged.

**What a failure after it leaves.** The refusal stops the run. The account and
the claims written so far stay, and the worktree grants are **not** written:
phase 2 has not run.

**What a retry does.** It refuses with the same concrete reason until the rule
is gone, and converges after that.

## Phase 2

**What it changes on the host.** The ACL grants on the worktrees, the shared
toolchain and the SDK, and the removal of the grants that are no longer
declared.

**What the journal says afterwards.** Nothing yet — the grants are recorded
*after* the playbook, so a failed apply leaves the previous record in place.

**What a failure after it leaves.** The host may carry grants the journal does
not name. The snapshots are still there, so a rollback can restore the ACLs of
the targets it knows; a grant it was never told about is not undone by it.

**What a retry does.** It converges. The playbook declares the state of the
grants, so the second run writes the same grants.

## The grant claims

**What it changes on the host.** Nothing. The journal records the grants that
were written.

**What the journal says afterwards.** The grant records — the current state of
the grants, not a history of them.

**What a failure after it leaves.** The grants are on the host and the journal
does not name them. The snapshots and the claims of the earlier stages stay.

**What a retry does.** It converges. The grants are recorded, and the next apply
revokes whatever it finds there that it does not write itself.

## The final audit

**What it changes on the host.** Nothing. The same question as the preflight
audit, asked at the end.

**What the journal says afterwards.** Nothing; the record is complete.

**What a failure after it leaves.** The host is fully provisioned and the journal
is complete, and the run ends with the refusal. The operator is told why.

**What a retry does.** It refuses with the same concrete reason until it is gone.

## Which ACLs a rollback restores

A snapshot says that the state was **read**. It does not say that the state was
**changed** — and a rollback that restored every snapshot would put back an
ACL that this apply never touched, destroying whatever the operator made of it
in the meantime.

So the ACL phase is preceded by a **write-ahead**: immediately before the
playbook that writes the grants, every snapshot target that the phase may touch
is marked in the journal. The mark says "this apply may have changed this",
never "this apply changed exactly this". The limit is stated honestly: the ACL
phase writes a whole tree in one playbook run, so every snapshot inside that
tree is marked.

The marks are written in **ONE update of the journal**. A journal that named
half of the targets would say "the ACL phase may have changed these" when the
phase never ran, and a rollback would put back the snapshots of a phase that
did not happen.

The rule that follows:

- A failure **before** the ACL phase rewrites **no** ACL: nothing was marked,
  so a rollback has nothing to restore.
- A failure **during** the ACL phase restores the targets that were marked —
  which is enough information to put those targets back.
- A rollback is **safe to repeat**: the marks are sticky (the snapshot is
  first-write-wins), so a second rollback restores the same targets again and
  changes nothing that the first one already restored.
- A repeated apply does **not** overwrite a snapshot: the first dump of a
  target is the one kept.

## What a rollback does to a change the operator made

This is the limit of the write-ahead, and it is a limit rather than a promise.

- A change the operator made **outside** the marked targets **survives** the
  rollback: this tool never wrote that path, and the operator's change is not
  the tool's to undo.
- A change the operator made **inside** a marked target is **LOST** by the
  rollback. The snapshot is the state **before the first apply**, and the
  rollback puts the target back to it.

Keeping the operator's change inside a marked target would need a second
snapshot of the state this tool wrote, a comparison of the two, and a decision
about which of them is the one to put back. That is a different architecture of
the recovery, and this one does not have it. The contract says what it does: a
marked target goes back to the state before the first apply.

## The retry rule

A retry **converges**, or it **refuses** with a concrete reason: what is on the
host, and what the operator has to do about it. It never claims something it
did not do, and it never removes a resource it did not make.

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

The row "in the middle of the identity" is proved on the BOOTED GUEST only: there
the real playbook is broken inside a task, so the account and its groups are really
on the host when the run stops.

What the rule does **not** claim:

- a failure **during a rollback**: the journal is kept, so the rollback can be
  run again, but the host is left as far as that rollback got, and the
  operator is told what it reported;
- a failure **during the second rollback**: the same;
- a resource the playbook created and the journal never recorded: it survives
  the rollback and has to be removed by hand (see below);
- a failure **inside** a task of the ACL phase: the boundary the matrix breaks
  there is the playbook run, not the task. The identity phase IS broken inside
  a task — the private directories of the agent — so that boundary is proved.

## An apply is not atomic

There is no transaction here and no undo log of its own: the journal **is** the
record. Each stage writes what it changed as it goes, so a failure in the
middle leaves the earlier stages done and recorded, and the later ones not done
and not recorded. That is why every stage above says what the journal holds
afterwards, and why the retry of a partly executed apply is a re-apply and not
a repair.

## What `rollback` is, and what it is not

`rollback` undoes what the journal records, and **only** that:

- a resource the journal records as "created" is this tool's, and a rollback
  removes it;
- a resource the journal records as "adopted" is **not** this tool's, and a
  rollback keeps it;
- a resource a failed phase created and never recorded **survives** a rollback.
  The journal does not know about it, so the rollback does not touch it: it has
  to be removed by hand;
- an ACL the operator changed inside a marked target does **not** survive a
  rollback — a marked target goes back to the state before the first apply.

So a rollback after a partly executed apply is not "the host as it was". It is
"the host without what the journal says this tool made". What it does not
cover is written down here, because an operator who believes a rollback
restores the host will not look for the rest.

## How this is proved

The contract above is a claim about what the tool does **when it fails**. It is
proved twice, and the evidence is in
[`docs/verification.md`](verification.md) §8:

- against a host that really changes, with the tool's own seams replaced —
  [`tests/test_recovery.py`](../tests/test_recovery.py);
- on a booted guest, with the real playbook and the real kernel ACLs —
  [`tests/test_vm_install.py`](../tests/test_vm_install.py).
