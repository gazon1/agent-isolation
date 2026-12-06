# Verification record — 2026-12-05, review round 5 (port onto `main`)

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one commit.

## 1. The environment

| What | Value |
|---|---|
| Base commit | `ccb6953` (`origin/main`) — the tree the port was made onto |
| Image | `Fedora-Cloud-Base-Generic-43-1.6.x86_64.qcow2` (sha256 `846574c8a97cd2d8dc1f231062d73107cc85cbbbda56335e264a46e3a6c8ab2f`) |
| Distro | `Fedora Linux 43 (Cloud)` |
| Kernel | `6.17.1-300.fc43.x86_64` |
| systemd | `258 (258-1.fc43)` |
| Python (system / installed tree) | `Python 3.14.0` (/usr/sbin/python3.14) / `Python 3.14.0` (`agent-isolation/bin/python`) |
| Ansible | `ansible-playbook [core 2.22.0]` |
| git / bubblewrap / acl | `git version 2.56.1` / `bubblewrap 0.12.0` / `getfacl 2.4.0` |
| Test date | `2026-12-05` |

The image digest is the one `tests/vm_harness.py` checks; a run with a
different image is a different environment and says so.

## 2. What this round was

The take-back of a failed phase was written against an older `main`. While the
work was under review, `main` grew its OWN answer to the same questions: a
`claims.py` with the verdicts `CONFIRMED` / `ABSENT` / `FOREIGN` / `UNKNOWN`, a
journal of version 5 (`pending`, `retired`, `proofs`) and a `docs/recovery.md`
that states the recovery contract.

This round is a PORT, not a merge: the design of `main` is canonical, and only
what `main` does NOT have came with. The parallel implementation of the
take-back — the `UndoRequest`, the `ResourceOutcome` and the journal of version
4 with its `identities` — was DROPPED, because keeping it next to the design of
`main` would have left two systems of describing ownership side by side.

What came with, and what it does:

| # | What | What it does |
|---|---|---|
| 1 | the home is a resource of its own | the journal records whether THIS apply created the home (version 6, one field); a home that was already there is never taken away, and a home this apply created goes with the account — or, when the account was adopted and stays, on its own, with an `rmdir`, and only while it is empty |
| 2 | the identities are read again right before each removal | the uid of the account and the gid of EACH group are read at the moment of the removal; a resource that was replaced in between is KEPT, and the rollback is not finished |
| 3 | the private group follows the account | the group that carries the account's own name goes when the account goes in the same run; while the account that stays still uses it as its primary group or as a member, the group is KEPT |
| 4 | the plan decides whether there is work | `RollbackPlan.has_work` answers it, and not a hand-written list of resources in the caller; the answer is three verdicts — nothing there is a successful no-op, what can be taken back is taken back, and a claim nobody could confirm keeps the journal and exits non-zero |
| 5 | a failure to write the journal never replaces the failure it settles | the settlement is isolated in its own handler at all three places where the journal is written; the phase's error goes out with its own traceback and the failed write rides along as a note |

## 3. The recorded evidence

One row per claim, with the layer that proves it.

| # | Claim | Layer |
|---|---|---|
| 1 | the plan knows whether there is work, and the three verdicts are distinguishable: nothing to do is a successful no-op, a claim the host could not confirm is NOT | `unit` |
| 2 | the uid of the account and the gid of each group are read again right before their own removal, and the two groups are read SEPARATELY | `unit` |
| 3 | a gid that changed keeps the group; a gid that could not be read keeps the group; a group that is not on the host any more is not an error | `unit` |
| 4 | the private group goes while the account that uses it stays only when the account does not point at it and is not a member of it; an account that cannot be read keeps the group | `unit` |
| 5 | the home of an adopted account is taken back on its own, with an `rmdir`, and only while it is empty | `unit` |
| 6 | a home that holds data this tool did not create is KEPT, the journal is KEPT, and the operator is told | `unit` |
| 7 | a home that was there before the apply is never looked at and never taken away | `unit` |
| 8 | the journal records `created_home` once, and the first writer wins | `unit` |
| 9 | a journal written before version 6 is read as `created_home = false` — the conservative reading: the home was there before us | `unit` |
| 10 | a failure to write the journal does not replace the failure of the phase | `unit` |

## 4. What the run did NOT prove

Named here rather than found out later:

- **The container layer did not reach the rows about the HOME.** The container
  faults a phase that CREATES an account, so the home it creates is taken with
  the account; the home of an ADOPTED account — the row where the home goes on
  its own — is a host state the container does not build. It is covered by the
  unit layer only.
- **The container layer did not reach the row about the private group that is
  kept while the account stays.** Same reason.
- **The TOCTOU window is not closed.** The identity check is a check AT THE
  MOMENT it is observed, not a proof of ownership; a concurrent administrator
  who does not take the lock on the journal is not protected against, and no
  such promise is made.
- **The private state directories of an ADOPTED home are not taken back at
  all** — a home that was already there may hold the data of somebody else.
  That is the rule, and it is not a gap.
- **A private state directory that holds DATA keeps the home with it** — this
  tool does not remove data it did not write (`shortcut:` in `rollback.py`).
- **A journal written before version 6 carries no fact about the home** — the
  rollback keeps a home it cannot prove this apply created (`shortcut:` in
  `state.py`).
- **A dry run that cannot read the home** leaves the home alone: the fact is
  `unreadable`, and an unreadable directory is a directory nobody may touch.
- **A home that emptied itself but whose `rmdir` fails** because something was
  written into it in between makes the playbook fail — honestly. The journal is
  KEPT.

## 5. The runs

| Run | Result |
|---|---|
| `pytest tests/test_rollback_resources.py` — the new file on its own | 19 passed |
| `pytest -q` (the unprivileged suite) | 1838 passed, 76 skipped (6m56s) |
| the same suite with `--cov=src/agent_isolation` | 1838 passed, 76 skipped (10m14s); coverage **88.39 %** — the floor of 85 % reached |
| `AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py` | 22 passed (15m22s) |
| `ruff check src/ tests/` | All checks passed |
| `lint-imports` | 8 kept, 0 broken (70 files, 324 dependencies) |

The container run reported `verification_commit=ccb6953be606ce416dbd0da20114a350cb434467`
and `tree=dirty`: the tree was the port on top of that commit, and the commit was
not made yet when the suite ran.
