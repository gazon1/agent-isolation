# The recovery contract of a partly executed `apply`

An apply is NOT atomic. It is nine mutating stages, and a failure after any of
them leaves the earlier ones applied. This file is the written contract: what
each stage changes, what the journal says after it, what a failure leaves
behind, and what a retry does.

The same contract is in the module docstring of
[`src/agent_isolation/provision.py`](../src/agent_isolation/provision.py) and
it is pinned down by the failure-injection battery in
[`tests/test_recovery.py`](../tests/test_recovery.py) — one test per stage.

## The nine stages

| Stage | What it changes | What the journal says after it | What a failure leaves | What a retry does |
|---|---|---|---|---|
| the retirement of the surplus slots | the mode of the slot files the budget no longer covers | the retired slots and the mode each had | the slots closed, and the journal names them | the retirement is repeated, and the FIRST mode is kept |
| the snapshots | nothing on the host — the ACLs are READ | one snapshot per target | the snapshots taken so far | the first snapshot of a target wins, and the retry finishes the rest |
| the sudoers rule | the file the rule is installed into | the claim, with the identity of the file | no rule and no claim: the install is taken back | the install is repeated |
| phase 1 | the account, the groups, the home, the memberships | PENDING claims, not facts | the resources it managed to create, named by the pending claims | the playbook is repeated, and the pending claims become facts |
| the ownership record | nothing on the host | the claims, now as facts | the pending claims stay pending | the claims are written |
| the audit | nothing on the host | nothing | the host is provisioned, and the audit says it is not clean | the audit is repeated |
| phase 2 | the ACLs of the targets | nothing yet | the ACLs that were written; the snapshots restore them | phase 2 is repeated |
| the grants record | nothing on the host | the grants this apply wrote | the PREVIOUS grants stay in the journal | the record is written |
| the final audit | nothing on the host | nothing | the grants are recorded, and the audit says the host is not clean | the audit is repeated |

## A pending claim is not a fact

The journal holds two kinds of claim about a resource, and the difference is
the whole contract:

* a **fact** says this tool CREATED the resource. It is written AFTER the
  playbook confirmed it, and `rollback` believes it.
* a **pending claim** says this apply was ABOUT to create the resource. It is
  written BEFORE the playbook — a claim written after it is a claim a
  `kill -9` can take with it — and `rollback` does NOT believe it. The
  rollback confirms it against the host first, and acts only on the resource
  the host agrees is this tool's.

The pending claim carries the fact that tells our resource from somebody
else's: the uid the account was reserved with, the gid of the private group.
So:

* an account carrying the reserved uid is OURS: the rollback removes it;
* an account carrying another uid is FOREIGN: it is kept, and the rollback
  says so;
* a resource the host cannot tell apart from ours is KEPT, and the rollback
  reports that it is not finished.

An intent the playbook did not carry out is taken back: a pending claim about
a resource that is not on the host is dropped, because there is nothing to
undo and a claim about a resource that does not exist is a claim nobody should
believe.

## No failure path writes a false `created`

A `created` claim is a promise about the host, and `rollback` believes it:
a false one makes the rollback remove somebody else's account or file. So a
failure at any of the nine stages leaves a journal that agrees with the host —
the battery asserts exactly that, stage by stage.

## A retry converges, or stops with a reason

A second `apply` after a failed one is the normal way forward, and it
converges:

* the pending claims from the failed run are still there, so the retry finds
  the account the failed run created and still calls it OURS — a retry that
  called it "adopted" would make the rollback keep an account this tool made;
* the retirement is repeated, and the FIRST recorded mode is kept, so a slot
  closed twice is not opened twice;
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
  privileged groups it took away;
* the sudoers file it installed, but only when the file's identity — device,
  inode, change time, size, digest — still matches the recorded one. A file
  that was touched since is KEPT;
* the ACLs of the targets, restored from the `getfacl` dump taken before the
  write, so a hand-edited entry comes back byte for byte;
* the mode of every slot file the retirement closed, put back to the mode the
  journal recorded;
* the lingering it enabled, when it was the apply that enabled it — an account
  that already lingered keeps its lingering and its manager.

## The residual contracts of #60, #61 and #62

* **#60 — the apply is not atomic.** Accepted, and written down here: the
  nine stages above, and the per-stage contract of what a failure leaves.
  The apply is deliberately not atomic; the journal is what makes a partly
  executed apply explicable.
* **#61 — the retirement is the first write.** Accepted as a contract: the
  retired slots and the mode each had are recorded BEFORE the files are
  closed, so a crash in the first write still leaves a journal that explains
  the closed slot; the rollback puts the mode back; the symlink refusal of
  the retirement is unchanged.
* **#62 — the resources of a failed phase 1 are unrecorded.** Accepted as a
  contract, and closed by the pending claim: the intent is recorded before
  the playbook, the fact only after it, and the rollback confirms the intent
  against the host before it acts on it. A pending claim is never treated as a
  fact.
