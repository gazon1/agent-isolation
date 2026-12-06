# Verification record — 2026-12-06, review round 7 (the home is never taken away with the account)

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one commit.

## 1. The environment

| What | Value |
|---|---|
| Base commit | `ccb6953` (`origin/main`) — the tree the branch is on |
| Commit under test | `cf96a1e03dd2f6e23f31f0b6988b9e798392b307` — the tree was **clean** while the suites ran |
| Image | `agent-account-vm:latest` — id `sha256:f75de611052330db3bd62a252dd4fbe5fee4b5f42a25c39259d4545037d89cfc` |
| Distro | Fedora Linux 45 (Container Image) |
| Kernel | `7.2.10-200.fc44.x86_64` — the container shares the host's kernel |
| systemd | none in the container: the harness answers `systemctl is-active` the way a container really stands — no manager, `inactive`, status 3 |
| Python (image / unprivileged suite) | `3.15.2` / `3.14.8` |
| Ansible | `ansible-playbook [core 2.22.0]` |
| Test date | `2026-12-06` |

The image is the one the container suites run in; it is not built by this
repository, so its id is recorded rather than a digest of a source of truth
here.

**The commit under test is a commit, not a tree.** Every log of this run
carries the line:

    release evidence: verification_commit=cf96a1e03dd2f6e23f31f0b6988b9e798392b307 tree=clean

`tree=clean` says that nothing was uncommitted in the checkout the suites ran
from, and the SHA says WHICH commit that was. The round 6 record could not
say that: its runs went against a dirty tree, and the SHA it named was the
commit the round was built on top of. This record is a commit of its own,
added AFTER the run, and it changes nothing of the product:
`git diff cf96a1e..HEAD --name-only` names this file and nothing else.

## 2. What this round was

The review of round 6 asked for four things: the home must not go away with
the account, `userdel` must not take a group with it, the evidence must prove
an exact commit, and the container harness must fail when the driver fails.

| # | What | What it does |
|---|---|---|
| 1 | **the HOME is never taken away recursively** | `userdel --remove` deleted the home of the agent with everything in it. The home is a resource of its own now: it goes with an `rmdir`, and only while it is EMPTY. The removal of the ACCOUNT never takes it — `userdel` runs without `--remove`. A home that holds data this tool did not write is KEPT, and the rollback names the reason it is not finished. |
| 2 | **the apply leaves the home EMPTY** | MEASURED: `useradd -m` writes a skeleton into the home (`.bash_logout`, `.bash_profile`, `.bashrc`), and after an apply the home held `.android`, `.bash_logout`, `.bash_profile`, `.bashrc`, `.cache` and `.gradle` — so the home this apply created was never empty and the `rmdir` could never fire. The playbook no longer lets `useradd` make the home: `create_home: false` in both account tasks, and the home is created by the task that keeps it private. |
| 3 | **`userdel` takes no group with it** | MEASURED on the host: `/etc/login.defs` has `USERGROUPS_ENAB yes` by default, and `userdel` removes the account's own primary group when it is empty — a group the tool may have ADOPTED and did not create. The account is therefore moved onto the collaboration group (`usermod --gid`) BEFORE it goes; when it cannot be moved, the account STAYS and the rollback says it is not finished. Python decides, Ansible executes. |
| 4 | **the evidence proves a commit** | The suites ran on a clean tree at the exact commit this record names (§1). |
| 5 | **the harness fails when the driver fails** | `_the_results()` read the output of the scenario driver and not its exit code, so a driver that failed could still pass the case. It now fails with the diagnostics of the run. |

Two decisions are worth naming, because they are the ones that were NOT taken:

- **The tool does not manage `/etc/login.defs`.** Whether `userdel` takes the
  group with it is a property of the host, and the tool does not change a
  host setting to protect itself. The decision not to rely on the side
  effect is taken independently of `USERGROUPS_ENAB`, and both settings were
  exercised in the container (§5).
- **The rollback does not get an atomic transaction.** The home is a resource
  of its own, not a part of the removal of the account, and a rollback that
  cannot take a resource back says so and keeps the journal.

## 3. The invariants, and where each one is proven

The invariants of round 6 (I1–I11) are proven by the same suites at this
commit; §5 names the runs. These five are new.

| # | Invariant | Unit | Container |
|---|---|---|---|
| I12 | the home is never taken away recursively | `TestTheHomeIsAResourceOfItsOwn` | every scenario: the account goes, the home stays |
| I13 | the home goes only while it is empty | `test_the_home_of_an_account_this_tool_created_is_kept_when_it_holds_data`, `test_a_home_that_holds_data_is_kept` | `TestTheHomeOfAnAccountThisToolCreatedKeepsItsData` (the home holds data and stays) and `TestTheToolTakesBackWhatItCreated` (the empty home goes) |
| I14 | the apply leaves the home empty | the playbook variables (`create_home: false`, `agent_home_mode`) | the entries of the home after the apply |
| I15 | `userdel` takes no group with it | `TestTheAccountDoesNotTakeThePrivateGroupWithIt` (4 cases) | `TestTheAdoptedPrivateGroupSurvivesTheAccount` (the host removes groups with the account) and `TestTheAdoptedPrivateGroupSurvivesOnAHostThatKeepsItsGroups` (the host does not) |
| I16 | an account that cannot be moved stays | `test_an_account_that_cannot_be_moved_stays` | — (see §4) |

The container suite grew from ten scenarios to thirteen: the home that holds
data, the private group that was there before the apply, and the same on a
host whose `USERGROUPS_ENAB` is `no`.

## 4. What the run did NOT prove

Named here rather than found out later:

- **The TOCTOU window is not closed.** The identity check is a check AT THE
  MOMENT it is observed, not a proof of ownership. The tool's own operations
  are serialised by the lock on the journal, and no protection is promised
  against a concurrent administrator who does not take that lock.
- **The gid changed AFTER the plan was built is a unit case.** The container
  cannot pause between the plan and the removal — the plan is built and
  executed inside one run — so that boundary is proven where it can be: by
  the plan being a value.
- **The `usermod` of the round is proven only where the account holds no
  running processes.** The playbook stops the agent's user manager BEFORE the
  move, because `usermod` refuses an account with a running session. The
  container has no systemd user session, so that refusal was NOT measured:
  both container scenarios ran with an account that held nothing. What IS
  proven is the decision: an account that cannot be moved STAYS, and the
  rollback is not finished (`test_an_account_that_cannot_be_moved_stays`).
- **`/etc/login.defs` is not managed by this tool.** Both values of
  `USERGROUPS_ENAB` were exercised in the container and the outcome was the
  same, because the tool does not rely on the side effect at all; a host
  with a third value is not a different case.
- **A home that holds data is KEPT, and that makes the rollback unfinished on
  purpose.** The journal stays, and the operator is told why. A rollback that
  reported success here would have deleted data.
- **The private state directories of an ADOPTED home are not taken back at
  all.** A home that was already there may hold the data of somebody else.
  That is the rule, and it is not a gap.
- **A private state directory that holds DATA keeps the home with it** — this
  tool does not remove data it did not write.
- **A journal written before version 6 carries no fact about the HOME** — the
  rollback keeps a HOME it cannot prove this apply created.
- **A dry run that cannot read the HOME** leaves the HOME alone: the fact is
  `unreadable`, and an unreadable directory is a directory nobody may touch.
- **The verdict of a run is taken at the moment it is taken.** In the scenario
  where the account stays and still uses the private group, the first rollback
  keeps the group and says the rollback is not finished; the SECOND rollback
  finds the group unused, takes it back and destroys the journal. That is the
  contract of a repeated rollback working, not a bug.
- **A container is not a host.** The image has no systemd user session, no
  real `/dev/kvm` and no cloud image.

## 5. The runs

| Run | Result |
|---|---|
| `pytest -q --cov=agent_isolation` (the unprivileged suite) | 1853 passed, 102 skipped (6m00s) — coverage **91 %**, the floor of 85 % reached |
| `AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_takeback.py -v` | 26 passed (2m22s) |
| `AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -q` | 22 passed (5m34s) — the install, on the same host image |
| `ruff check src/ tests/` | All checks passed |
| `lint-imports` | 8 kept, 0 broken |

Every run of this table was made in the checkout of
`cf96a1e03dd2f6e23f31f0b6988b9e798392b307` with nothing uncommitted in it, and
each log carries the provenance line of §1.
