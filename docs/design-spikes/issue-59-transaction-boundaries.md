# Issue 59 design spike: the transaction and rollback boundaries of `apply`

Status: spike recorded; **the boundaries are now implemented and recorded in the
README**. Issue 59 asked for two decisions to be made and written down; they
are made below and the contract they describe is the README's.

Issue: https://github.com/gazon1/agent-isolation/issues/59
Related: #62 (the resources a failed phase 1 leaves behind — the undo of that
phase is the first boundary made real), #55 (the convergence property a claim
must keep), #56 (the sudoers rule as one resource and one claim).

## Gate result

The apply is **not** an all-or-nothing transaction, and the review is right to
ask. The two candidate answers are:

* **all-or-nothing** — either everything this apply wrote is there, or
  nothing is;
* **converging re-apply** — the apply reconciles the host towards the declared
  state, and a later apply finishes what an earlier one left unfinished.

**The contract is "converging re-apply", and the boundaries inside it are
explicit.** The reason is not convenience: the host state that decides whether
an all-or-nothing rollback is even *possible* is read at the start of the run
and changes under it. The `apply` re-runs on a host that a previous `apply`
already changed; the journal holds the baseline of the FIRST apply, so a
second apply cannot tell "the account I am about to create was there before"
from "the account I am about to create is there because I created it" — except
by reading the host, which is exactly what the preflight does. An
all-or-nothing transaction over a host with a *moving baseline* would have to
invent that distinction, and every place it invents it is a place the rollback
can delete somebody else's account.

So the boundary is drawn where the facts are stable, not where the writes are
big.

### The boundaries

| Boundary | What is inside | What happens when it fails |
|---|---|---|
| **Preflight** (read-only) | every knowable refusal: the home directory, the toolchains, the heavy pool, the account and the groups, the sudoers path | the host is untouched. Nothing in the preflight leaves a change behind |
| **The slot retirement** (first write) | the slot files the budget no longer covers | the retirement is a REFUSAL — it closes the files, proves no descriptor holds them, and refuses if it cannot. A refused retirement leaves the host untouched |
| **Phase 1** (the identity playbook) | account, both groups, memberships, the private state, the shared pool | **the apply undoes its own phase.** The account scope is taken back; the journal keeps no claim about it |
| **Phase 2** (the ACL grants) | the worktree, SDK and toolchain grants | the snapshots taken before the write stay; the grants are reconciled by the next apply; the rollback restores the ACLs byte for byte |
| **The journal** | the claims, written after the resources exist | a claim about a resource that does not exist is never written |

Two of these rows carry the property the review already found and asked to see
written down:

* **the sudoers rule and its claim are one operation.** The file lands, and the
  claim about it is written after; when the claim cannot be persisted, the
  installation is taken back. There is no window in which the host and the
  journal disagree about the file.
* **the rollback plan is built from the journal**, and the journal holds only
  claims about resources that exist. The plan is a value, built by pure
  functions, and can be inspected before anything is done.

### The slot retirement: inside the boundary, and convergent

The review asked whether the slot retirement — the first write of `_apply` —
belongs inside the same transaction boundary. **It does, and it is not
undone.** The two halves of that answer are separate:

1. *Inside the boundary.* The retirement happens after the preflight and
   before the journal is written, so every refusal that could be known was
   asked before the host was touched. That was a bug once: the retirement used
   to run after the ownership records had been persisted, so a refused apply
   left a journal that claimed an ownership the run never established. The
   order is the fix.
2. *Convergent, not undone.* A retired slot file is not restored by a failed
   apply. The pool's ceiling is the NUMBER OF slot files, and a surplus file
   that came back would be a slot the budget does not cover — the number the
   operator edited would be a number nobody enforces. The next apply
   reconciles it: `surplus_slots` is computed from the files that are there,
   so the file that comes back is retired again by the next run. The
   retirement is also released on every path out of the run
   (`_release_surplus_slots` in a `finally`), so a failed apply does not
   leave the pool closed to new participants.

### What "converging re-apply" means for the operator

* A failed apply is not a broken host; it is an unfinished one. Re-running
  `apply` finishes it, and `rollback` undoes what the journal claims.
* Phase 1 is the exception, and deliberately so: a failed phase 1 is undone by
  the apply itself, because its resources are *created* resources and nobody
  asked for them. That is issue 62.
* The undo is a **convergence to the pre-phase baseline**, not to the state
  before the very first apply. The next apply must not unlock an account the
  first apply locked, and must not hand back a privileged group the first
  apply already took away — so the undo works from the facts THIS preflight
  read, not from the journal.

## Options

**Option A — all-or-nothing.** Every write is taken back when any write
fails. Refused: the host state that makes a take-back correct (was the
account there before?) is only known at the start of the run, and a second
apply runs against a host the first apply already changed. The take-back would
have to guess, and a wrong guess deletes somebody else's account. The
journal's first-write-wins rule exists precisely to avoid that guess.

**Option B — converging re-apply (chosen).** The apply reconciles; the
rollback undoes what the journal claims; a failed phase 1 is undone by the
apply itself. The cost is that "apply failed" does not mean "the host is as
it was" — it means "the host is as far along as the run got, and the next
apply reconciles it". That cost is paid for by the explicit boundary table
above and by the undo of phase 1.

**Option C — document the leak and do nothing (#62's option 3).** Refused
for the phase-1 account scope, because a failed apply would leave an account
that the next apply ADOPTS and that `rollback` then keeps forever — a
resource nobody asked for, kept by a tool whose whole promise is "removes only
what apply created". The leak is closed by the undo, not documented.

## Decision

* The apply's contract is **"converging re-apply"**, recorded in the README
  with the boundary table.
* The **slot retirement is inside the boundary** (every knowable refusal is
  asked before it) and is **convergent**: it is released on every path out,
  it is not undone, and the next apply retires it again if it came back.
* **Phase 1 is compensated on failure**: a failure is taken back by the
  apply itself. It is NOT atomic — the take-back can be completed, partial
  or failed, and on a partial or failed one the operator gets the exact list
  of the resources that are left, and removes them by hand. This is the
  implementation of issue 62, in `provision.the_undo_request` +
  `rollback.Rollback.compensate`.
* **Two take-backs, for two deaths.** The **intents** the apply writes
  before the playbook are for the **crash**: a kill leaves the run nothing to
  execute, so the claims it wrote are what a later `rollback` works from. The
  **compensation** is for the **failure**: the playbook reported an error and
  the apply takes its own resources back. Both are settled by the **identity**
  of the resource and not by its presence: a resource that is still there is
  not proof of anything. The second review round turned the limit that stood
  here into the rule itself — see "The outcome of every resource".
* **Phase 2 is convergent**: its snapshots are kept, the grants are
  reconciled by the next apply, and the rollback restores the ACLs.

The evidence for the undo is the **unit** layer: `tests/test_provision.py`
(`TestTheFailedPhaseIsUndone`), `tests/test_rollback.py`
(`TestTheCompensationUnderFailure`) and `tests/test_compensation_resources.py`
(the resources of the compensation, one at a time: the lingering, the home and
the private group), and the **container** layer:
`tests/test_container_undo.py` runs the REAL playbook against a real host in
a container and breaks the host's own `useradd`/`usermod`, so the phase fails
at a real task boundary and the facts are read by the host's own tools. The
recorded host run of 2026-12-04 injected its fault at the ACL phase, not at
the identity phase, so it did not confirm the take-back; the README says so
next to the claim.

## Gaps / open questions

* **The undo removes an account the failed phase created — but only while it
  is still THIS apply's account.** The uid, the private group's gid and the
  collaboration group's gid are compared with the identity the phase was
  told to create, and a mismatch KEEPS the resource and NAMES it. What is
  left is the window between the failure and the take-back in which an
  administrator replaces the account with a different one that carries the
  SAME uid — a collision, not a name.
* **The identity check is a check AT THE MOMENT IT IS OBSERVED — not a
  proof of ownership, and not a lock.** The uid is compared with the identity
  the phase was told to create, and the removal follows by name. The two are
  not one atomic step, and a uid is a name a person with root can change
  between them. What the tool does about it: the window is minimised (the uid
  is read again immediately before the removal, and a mismatch keeps the
  resource), the tool's own operations are serialised (the apply, the
  rollback and the compensation hold one lock on the journal), and NO
  protection is promised against a concurrent administrator who does not use
  that lock. A lock manager for `/etc/passwd` and `/etc/group` was
  considered and refused: it is a new transaction framework for a window the
  tool does not own, and the honest contract is the one above.
* **The collaboration group's gid is RESERVED BEFORE the phase, not read
  after the failure.** A gid read after the failure is the gid of whatever
  holds the name by then, so it proves nothing: the group is created with
  the gid the apply reserved (`agent_group_gid` in the playbook), and that
  is the gid the undo compares against. A group that was already there is
  not removed at all.
* **The private state directories inside an ADOPTED account's home**
  (`.gradle`, `.android`, `.cache`) that were there BEFORE the phase are the
  account's own and stay. The ones the phase CREATED are taken back: the
  preflight records which of the three did not exist, and the undo removes
  exactly those — with an `rmdir`, so only an EMPTY directory goes. A
  directory that holds data is KEPT and NAMED: what is in it may not be this
  tool's to delete.
* **The home of an account the phase created goes with the account — but
  only when THIS apply created the home.** `userdel --remove` takes the home
  too, so a home that was already on the disk is refused in the PREFLIGHT,
  before the first write: it belongs to somebody else, and nothing anywhere
  records what was in it. The preflight knows the home it is about to create
  (`Config.agent_home`, `/home/<agent_user>` by default), so it can ask the
  question before the account exists.
* **The home of an ADOPTED account is a resource of its own.** The
  account of an adopted account is not this tool's to remove, so
  `userdel --remove` is not the way its home goes: the home the phase
  CREATED (the phase creates the missing home as the parent of the private
  state directories) is taken back with an `rmdir`, so only while it holds
  nothing. A home that was there before the phase is never removed, a home
  that holds data is KEPT and NAMED, and the removal is a resource of its own
  in the compensation's order — between the private state directories and the
  account. The home is checked by what it HOLDS at the moment of the removal
  and by the identity of the account that USES it: the home of an account that
  was REPLACED is kept, empty or not, because it is the home of somebody
  else's account now. An empty directory that replaced ours is taken away
  as well, and that is the limit.
* **The LINGERING is restored, not assumed.** The phase enables the lingering
  of the account it touched, so the take-back turns it off again — unless the
  account was ALREADY lingering before the phase (a manager that pre-existed
  is not this tool's to stop), and unless the state could not be READ at all
  (a state nobody could read is not a state to guess at: the take-back
  changes nothing and says so). An account the phase CREATED had no manager
  before it, so its baseline is `no` whatever was recorded.
* **The PRIVATE GROUP is the account's own group, and it goes only while no
  account depends on it.** The dependence is read at the moment of the
  removal: the account may have survived the take-back, its primary group
  may not have been put back, and the removal itself may have failed. The
  absence of an exception is NOT the proof that the account is gone — the
  account's real state is asked. An account that is still there, an account
  that still points at the group, and a state that cannot be read keep the
  group, because taking it away would leave the account with a primary group
  that is not there.
* **The undo does not touch the sudoers rule or the ACL snapshots.** They
  keep their claims in the journal, and the rollback that follows takes them
  back with the checks it already makes. The sudoers rule is installed
  AFTER the phase — the rule and its claim are one operation — so a failed
  phase 1 leaves NO rule at all: a rule that names a user rather than a uid
  starts to work for whoever takes that name next.
* **The undo is the ACCOUNT scope only.** The heavy pool is removed only when
  it was absent before the phase AND nobody is inside it (the same proof the
  rollback asks); a pool that cannot be proven free is kept and reported.
* **A pool this phase CREATED cannot be taken back after a real failure.**
  The pool is made at the END of phase 1, so no task boundary fails after it
  exists: that row is covered by the unit layer, and the container layer
  covers the pool that was there before.

## The outcome of every resource

The second review round asked one question of the take-back that the first
round had answered with a proxy: **how do we know that a resource that is
still there is still ours?** The answer the first round used was "it exists,
so the claim stays" — and the question that followed was the right one: a
second administrator may have created the same name in the seconds between
the failure and the take-back, and a claim that says "created" for THAT
account makes a later `rollback` delete somebody else's account.

So the take-back answers **per resource**, and the journal follows the
answer:

| outcome | what the compensation did | what the journal says |
|---|---|---|
| `removed` | it is gone | the claim and the identity go with it |
| `retained_owned` | it is still there and it IS ours — the removal failed | the claim **and** the identity stay |
| `retained_unowned` | it is still there and it is NOT ours — the identity did not match | **no claim survives it** |
| `failed_unknown` | nobody could tell — the host could not be read, or the compensation did not run | the claim is kept as **unresolved**: a trail, not a permission |

The identity itself is now **in the journal**: the uid and the gids are
reserved before the playbook runs and are written with the claim, so the later
`rollback` knows which account it is looking at. A record written before this
field existed is migrated **without** one — inventing a number for a host
nobody looked at would be a lie about it — and a `rollback` that finds no
identity **keeps** the resource: it cannot confirm that the resource is this
tool's.

Two consequences worth naming:

* the HOME of an account that was **replaced** is kept, empty or not: a home
  belongs to whoever uses it, and the account that uses it says who that is.
  Before, the home was a resource of its own whenever the account stayed, and
  a replaced account's home went with an `rmdir`;
* a compensation that could not read the host leaves **no proven claim**: the
  claim stays as `unresolved`, `owns()` says no, and no destructive
  rollback may act on it until somebody has looked at the host by hand.

What was NOT introduced: no `TransactionManager`, no `RecoveryManager`, no
`CompensationEngine`, no saga, and no declarative engine over
`UNDO_RESOURCES`. The table stays a table — a documentation and test
contract — and the per-resource outcome is one small value
(`errors.ResourceOutcome`) that the compensation hands to the journal.

## The rollback reconciles the claims too

The third review round asked what could be **simplified**, and the answer was mostly
"nothing": no `CompensationEngine`, no declarative engine over `UNDO_RESOURCES`,
no Python class per Ansible task, no recovery manager, and the journal stays as
it is — a versioned state, the identity of a resource, an `unresolved` claim, an
atomic write and the existing lock. The three tables (`UNDO_SCOPE_NAMES`,
`UNDO_STEP_ORDER`, `UNDO_RESOURCE_STEPS`) stay three tables: the last one is the
journal key → step correspondence, and it is not turned into a DSL.

One real gap was found while checking, and it is the same gap in the OTHER path.
The transitions above were implemented in the **compensation**: the journal
followed the compensation's answer about each resource. The ordinary
**rollback** did not do it: a record written before the tool kept identities
says `created` and nothing else, so the rollback kept the account and the
groups, **destroyed the journal** and printed a clean "rolled back" — while the
account was still on the host and the claim about it said `created`.

The rollback now reconciles the claims with the SAME two transitions, in the
same words: a resource whose identity does not match **loses its claim**, and a
resource nobody could confirm keeps it as **unresolved**. The journal is written
**before** it is destroyed, so the claim that is not true does not survive the
rollback that found it, and the claim nobody could confirm survives it as a
trail. A rollback that kept a resource it could not confirm is therefore **not
finished**: it keeps the journal and exits non-zero, and the operator looks at
the host by hand.

The consequence is named rather than found out later: on a host whose journal
predates the identities, a `rollback` no longer destroys the journal and no
longer reports success. It keeps the resources, keeps the journal, and says it
is not finished.

## The refactors of this round

The review round that produced the gaps above asked for a small refactor
inside the fix, and not a new architecture. What was done, and what was
refused:

* **The `Rollback` object holds no state of its own.** It used to keep
  `self.state` and `self.request`, and `collect_facts()` read the
  remembered request: a hidden dependency on the mode of the run, and a way
  to answer with a stale state. The state is an ARGUMENT now —
  `collect_facts(state, undo=None)`, `build_plan(state, facts, undo=None)` —
  and the two operations say which one they are: `run()` loads the journal,
  `compensate(request)` takes the intent. One object, two operations, and
  it cannot answer for the other.
* **The resources of the compensation and their conditions are named in ONE
  table** (`UNDO_RESOURCES`): the memberships, the password, the lingering,
  the private state directories, the home, the account, the private group, the
  collaboration group and the shared pool — each with the condition under
  which it goes. No hierarchy of resources and no new classes: the table is
  the contract of the undo scope, and a resource that is not named in it is
  not taken back.
* **The order of the take-back is written in ONE place**
  (`UNDO_STEP_ORDER`), in Python, and the playbook is only the executor of
  the concrete operations: it says what a step does, and Python says when it
  happens. No graph in YAML and no workflow DSL: the steps are named, and
  each one names the playbook task that carries it. The limit that is left:
  the playbook still lists its tasks in an order of its own, so the two can
  drift apart — the unit suite checks that every step Python names is a step
  the playbook knows, and the order inside the playbook's task list is the
  part that is still duplicated.
* **No transaction framework.** A `TransactionManager`, a
  `RecoveryManager`, a `CompensationEngine` and a strategy hierarchy were
  considered and refused: the two operations are `Rollback.run()` and
  `Rollback.compensate(request)`, and a framework around them would be a
  second architecture rather than a fix.
