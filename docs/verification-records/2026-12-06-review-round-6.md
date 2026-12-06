# Verification record — 2026-12-06, review round 6 (the invariants of the take-back)

The procedure this record follows is
**[docs/verification.md](../verification.md)**. That file is the instruction
and stays stable; this file is the protocol of ONE run: one environment, one
image, one commit.

## 1. The environment

| What | Value |
|---|---|
| Base commit | `ccb6953` (`origin/main`) — the tree the branch is on |
| Commit under test | `02ed63b` (review round 5) plus this round's changes — the tree was dirty while the suites ran |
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

## 2. What this round was

The review asked for four things: the invariants written down, the sudoers
contract made explicit, the criterion of completion made the single source
of truth, and REAL Linux proof for the HOME and the private group — because
a unit test cannot tell whether `rmdir` on a home is safe.

Three changes came out of it, and one decision about a pending claim.

| # | What | What it does |
|---|---|---|
| 1 | **the sudoers rollback says whether it is finished** | `_execute_sudoers()` returns WHY the rule is still there, or nothing. An ADOPTED rule is not this tool's to remove, so it does not make the rollback unfinished; a rule this tool created whose content changed, whose identity does not match, whose file the journal cannot name, or whose removal failed IS unfinished — and the journal stays. The result is a local `str | None`, not a new framework, and the journal schema did not change. |
| 2 | **the HOME and the private group on real Linux operations** | A new container suite runs the REAL `apply` and the REAL `rollback` — the real playbook, the real `userdel`, `groupdel` and `rmdir` — inside a container, and reads the HOST's answers about itself (`getent passwd`, `getent group`, the entries on disk) instead of the tool's own opinion of the host. Ten scenarios: the tool's own account and HOME, an adopted account without a HOME, an adopted account with data in its HOME, an account that stays and still uses the private group, a changed sudoers rule, a replaced private group, a HOME removed by hand, a HOME that holds data, a HOME the host refuses to remove, and an account removed by hand. The HOME is taken back with an `rmdir` and not with `userdel --remove`: the playbook passes `agent_create_home: false`, so the `user` module does not bring the HOME back with a skeleton when the account stays. |
| 3 | **`complete` is the ONE source of truth** | The rollback is finished when every planned operation is finished: `complete = account_complete and sudoers_complete and not slot_failures`. The reason the journal was kept names EVERY reason, not the first one — the account, the sudoers rule and the slot files are separate steps, and each of them may have its own. |

And the decision the review left open: **a pending claim is an INTENT, and
the two ways it can fail are not the same thing.** A pending claim the host
PROVES is somebody else's is not our work: nothing of ours is left there,
so it does not keep the rollback unfinished. A pending claim the host cannot
tell apart from ours MAY be ours, so it is kept, the journal is KEPT and the
operator is told. A claim that says CREATED is judged the other way round: a
resource this apply made and the host cannot confirm is unfinished work of
ours, FOREIGN or not.

## 3. The invariants, and where each one is proven

The layer a check lives in is the layer that can carry it: the plan is a
value, so the decisions about it are unit cases; the HOME, the private group
and the identities are what the kernel and the account database answer, so
they are container cases.

| # | Invariant | Unit | Container |
|---|---|---|---|
| I1 | only what the tool created is removed | `tests/test_rollback_resources.py` — the adopted account, the adopted group, the adopted sudoers rule | every scenario: the adopted account, its group and its HOME all stay |
| I2 | ownership and existence are different facts | the plan, `has_work` | the scenarios where a resource is gone before the rollback starts |
| I3 | the HOME is owned independently of the account | `TestTheHomeIsAResourceOfItsOwn` (8 cases) | the scenarios B, C and "the home holds data" |
| I4 | the group stays while the account needs it | `TestThePrivateGroupFollowsTheAccount` | the scenario D, and the replaced private group |
| I5 | the removal checks the identity, not the name | `TestTheIdentitiesAreReadAgainBeforeTheRemoval` | the replaced private group (another gid) and the changed sudoers rule |
| I6 | a changed or unidentifiable resource is kept | `TestTheSudoersRuleDecidesWhetherTheRollbackIsFinished` (7 cases) | the changed sudoers rule and the replaced private group |
| I7 | the HOME is removed only while it is empty | the plan and the playbook variables | the scenarios B, "the home holds data" and "the home cannot be removed" |
| I8 | finished only when every owned resource is gone | the criterion of completion | every scenario, with the facts read from the host |
| I9 | the journal stays while something is unfinished | the same criterion | the scenarios that do not finish: the journal is there afterwards |
| I10 | a repeated rollback is safe | the plan is rebuilt from the journal | EVERY scenario runs a SECOND rollback: it either changes nothing, or it finishes what the first one could not |
| I11 | a failed journal write does not replace the original error | `tests/test_provision.py` | — (not needed: the container raises the same error) |

The migrations of the journal are covered at the unit level: every version
from 1 to 5 comes forward as the current one, and everything the old record
does not say comes forward as the honest answer — no fact about the HOME, no
baseline of the lingering, no pending claim
(`tests/test_state.py::TestEveryOldRecordComesForward`).

## 4. What the run did NOT prove

Named here rather than found out later:

- **The TOCTOU window is not closed.** The identity check is a check AT THE
  MOMENT it is observed, not a proof of ownership. The tool's own
  operations are serialised by the lock on the journal, and no protection is
  promised against a concurrent administrator who does not take that lock.
- **The gid changed AFTER the plan was built is a unit case.** The container
  cannot pause between the plan and the removal — the plan is built and
  executed inside one run — so that boundary is proven where it can be: by
  the plan being a value (`TestTheIdentitiesAreReadAgainBeforeTheRemoval`).
- **The private state directories of an ADOPTED home are not taken back at
  all.** A home that was already there may hold the data of somebody else.
  That is the rule, and it is not a gap.
- **A private state directory that holds DATA keeps the home with it** — this
  tool does not remove data it did not write (`shortcut:` in `rollback.py`).
- **A journal written before version 6 carries no fact about the HOME** — the
  rollback keeps a HOME it cannot prove this apply created (`shortcut:` in
  `state.py`).
- **A dry run that cannot read the HOME** leaves the HOME alone: the fact is
  `unreadable`, and an unreadable directory is a directory nobody may touch.
- **The verdict of a run is taken at the moment it is taken.** In the scenario
  where the account stays and still uses the private group, the first rollback
  keeps the group — at that moment the account still points at it — and says
  the rollback is not finished. The run returns the account's primary group
  to the one it had before the apply, so the SECOND rollback finds the group
  unused, takes it back and destroys the journal. That is the contract of a
  repeated rollback working, not a bug, but it does mean the first run's
  verdict is the one of the moment it was taken.
- **A container is not a host.** The image has no systemd user session, no
  real `/dev/kvm` and no cloud image; the harness answers the one systemd
  question the playbook asks the way a container really stands.

## 5. The runs

| Run | Result |
|---|---|
| `pytest -q` (the unprivileged suite) | 1848 passed, 96 skipped (5m14s) |
| the same suite with `--cov=agent_isolation` | coverage **91.17 %** — the floor of 85 % reached |
| `AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_takeback.py` | 20 passed (2m39s) |
| `AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py` | 22 passed (6m55s) — the install, on the same host image |
| `ruff check src/ tests/` | All checks passed |
| `lint-imports` | 8 kept, 0 broken |

The container runs reported `verification_commit=02ed63b7d831377ea2be20b7a7d88cda7de5581c`
and `tree=dirty`: the tree was this round on top of that commit, and the
commit was not made yet when the suites ran.
