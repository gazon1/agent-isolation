# agent-isolation

The hardened host account manager: a **dedicated unprivileged Unix account** that coding
agents run as, with the ACL layout, sudoers rule, journal and rollback that make it
usable.

An agent that runs as the interactive developer owns everything the developer owns — and
`docker` membership is root-equivalent, so a file permission means nothing. This tool
creates the "somebody else" the rest of an isolation design starts from.

```console
$ agent-account apply --dry-run ~/work/wt1     # the plan; needs no root
$ sudo agent-account apply ~/work/wt1          # one password prompt; creates it
$ agent-account check ~/work/wt1               # PASS/FAIL on every invariant
$ agent-account run -- git status              # a command AS the agent
$ agent-account heavy -- ./gradlew build       # a command in the shared heavy pool
$ sudo agent-account rollback                  # undo what apply wrote
```

## What it creates, and nothing else

| Resource | Detail |
|---|---|
| user `agent` | **locked** password — not merely absent, which is not the same thing under `nullok` — a real shell, in none of `wheel`/`docker`/`kvm` |
| group `agent-dev` | narrow: the developer **and** `agent` — both are required, and `check` fails when either is missing. The collaboration seam for authorized worktrees |
| ACLs | `--x` to traverse the developer home (path access, **never** a listing); `rX` + default `rX` on configured read-only trees; `rwX` + default `rwX` on authorized worktree roots and the shared Git directory |
| sudoers | one rule, and it is the **developer's**: re-execute `/usr/bin/env` AS `agent`. The agent holds no sudo right at all |
| the shared `heavy` pool | one directory the developer and the agent both lock in, and a slot budget both of them count against — see [The shared `heavy` pool](#the-shared-heavy-pool) |

The agent cannot write Git config or hooks: `.git/config` and `.git/hooks` are explicitly
denied, and the grant is on the common Git directory (which a linked worktree does not
carry) so commits still work.

`run` creates **nothing** on the host for the filesystem view: that view is a mount
namespace, private to the launched process — see [Filesystem visibility](#filesystem-visibility).

An **adopted** account whose `passwd --status` reads `P` (usable password) or `NP` (no
password at all) is locked by `apply`; `NP` matters because a PAM stack with `nullok`
accepts it as a login. `L` is left alone. A status that cannot be read is a refusal, not
a silent skip, and `rollback` restores the recorded original — `P` and `NP` are unlocked
back, `L` is never unlocked.

### What a worktree root may contain

The grant on an authorized root is **recursive**, so every `.git` metadata directory
inside it is reached. That is safe only for the root's own repository, which is
provisioned deliberately. Two layouts are therefore refused outright, before the first
write:

| Layout | Why it is refused |
|---|---|
| a nested repository (`vendor/lib/.git`) | its `.git/config` and `.git/hooks` would be writable through the outer recursive grant. Writing `config` picks `core.hooksPath`; writing `hooks/` provides a program git runs as the developer |
| a submodule (`.git` is a file naming `../.git/modules/<name>`) | same, and the target is inside the shared store |

Authorize a root that contains no nested repositories, or remove them. Per-nested-repo
protection is not implemented; refusing is the honest answer until it is.

A **linked worktree nested inside** an authorized root is refused for the same reason.
Authorize the linked worktree itself instead — that is the supported layout, and it works:
its `.git` is a pointer file, and the invariant is that the pointer names
`<common>/worktrees/<name>` while git reports `<common>` as the common dir. `apply`
refuses a pointer that is a symlink, is owned by the agent, is group/world writable, or
resolves outside `<common>/worktrees`; it also denies ACL entries on the pointer. `check`
verifies the same four properties, so a pointer edited after provisioning to name a
repository the operator did not authorize is reported as a failure rather than certified.

### Privileged groups

`wheel`, `docker`, `kvm`, `disk`, `lxd` and `incus-admin` are refused, in the primary and
in the supplementary list, and `apply` reconciles an adopted account out of them. The
policy is **membership of a root-equivalent capability**, not a fixed distro list: `docker`
alone defeats every file permission, `disk` exposes block devices, and `lxd`/`incus-admin`
reach container-root paths. The list is deliberately the same on every distribution;
groups that exist only on some (`sudo` on Debian, `adm`, `systemd-journal`) are not
treated as privileged, because they grant log or sudo *reading* rather than an
unmediated path to root. A group whose installer makes it root-equivalent on your
distribution and is not listed here is a gap to report, not something `check` will guess.

## Project manifests and the host policy

A project may **ask** for what it needs. It may not **grant** it to itself.

Two documents, and they are not equal:

| Document | Path | Written by | May say |
|---|---|---|---|
| project manifest | `<project>/.agent-isolation.yaml` | the project — **untrusted input**, even when it is committed | **names only** |
| host policy | `/etc/agent-isolation/policy.yaml` | root, outside every checkout | what a name is worth |

The manifest is untrusted because it lives *in* the project: anybody who can write the
project can write it, and being in git is not a grant. The host policy is the trust
anchor — root-owned, outside every checkout, and the only thing that says what a name
means. Its path is **fixed**, not an option: a caller that could name its own policy
would own the authority. A host with no policy file allows nothing, so its absence is
not permission. And root-owned is not a wish: the privileged half **checks** it (see
below).

### The manifest

```yaml
# <project>/.agent-isolation.yaml
version: 1
capabilities:
  - git
resources:
  - tree
```

That is the whole schema. A manifest may not carry a path, a mode, a user, a group, a
device, a limit or a Bubblewrap argument: unknown keys are **refused**, not ignored, so
a project cannot believe it asked for something it did not get. A name the host policy
does not define is a refusal too, and the refusal names what *is* allowed. The same
name twice is a refusal as well — an ambiguous request has no honest reading.

### The host policy

```yaml
# /etc/agent-isolation/policy.yaml
version: 1
capabilities:
  git:
    executables:
      - /usr/bin/git
    devices: []                       # device nodes the agent may open
    settings:
      GIT_CONFIG_NOSYSTEM: "1"
resources:
  tree:
    paths:
      - path: "."                     # relative to the project; ".." is refused
        mode: read-write
    git_common_dir: read-write
  sdk:
    paths:
      - path: /opt/android-sdk
        mode: read-only
```

| Field | Meaning |
|---|---|
| `capabilities.<name>.executables` | absolute paths of the commands the agent may **find on its `PATH`** — not an execution allowlist, see below |
| `capabilities.<name>.devices` | absolute device nodes under `/dev` the agent may open |
| `capabilities.<name>.settings` | environment variables the host fixes for the agent (a name and a literal, never an expansion) |
| `resources.<name>.paths[].path` | an absolute path, or one relative to the project (`..` is refused, and the resolved path must still be inside the project). The path must exist and be a directory: the plan may not promise a grant that `apply` will not write. Every directory of the path must be one only the host can change: owned by root, by the owner of the host policy, or by the owner of the project tree (inside the project tree only), and not writable by group or other — a group-writable directory is refused everywhere, inside the project tree as well, because the agent is in the group of the developer. The one exception to the write rule is a **sticky** directory: there only the owner of an entry may replace that entry, so the entry below it must be one the host owns |
| `resources.<name>.paths[].mode` | `read-only` or `read-write` |
| `resources.<name>.git_common_dir` | `read-write` — a **declaration** that this profile covers the project tree and the shared Git directory that serves it. The ACL layer grants that directory for every authorized root anyway, so the field records the boundary; it does not control the grant |

The mode lives in the host policy because the host policy is the authority: the manifest
may neither widen a grant nor narrow one. Two modes, and no third.

Two capabilities that say **different** things about one setting are a refusal: the
order the manifest happens to list them in is not a precedence rule anybody wrote down.
The same value twice is the same meaning, and is accepted.

### The trust anchor is checked, not assumed

`/etc/agent-isolation/policy.yaml` is only the trust anchor while it really is root's
own file. The privileged half — the half that writes the grants — therefore refuses a
policy that is a symlink, that is group- or world-writable, that belongs to somebody
else, or that sits anywhere under a directory somebody else can write. A policy that
fails the check is refused before it is read; it is never parsed and then obeyed.

The unprivileged half does not demand this: it grants nothing and only shapes the
agent's own environment.

### What the resolved plan does

`agent-account plan --project DIR` prints the plan the two documents resolve to, and
that plan is what both halves of the tool use:

| Plan half | What it changes |
|---|---|
| read-only paths | granted like an SDK: `rX` on the tree, probed by the kernel in `check` |
| the project tree | the only path the manifest may have written; the write itself comes from the operator's own roots, see below |
| executables | the agent's `PATH` becomes the directories of the approved executables (plus the operator's own toolchain directories), and the system directories are gone |
| settings | appended **last** to the environment, so the root-owned policy wins over what the tool would have chosen on its own |
| devices | recorded in the plan; the ACL layer does not enforce them — device access is host-enforced, and the plan documents it rather than pretending to grant it |

**`PATH` is not an execution boundary.** The approved executables narrow what the agent
*finds*; the filesystem ACL is what decides what it may *run*, and a command the agent
knows the path of is still reachable if the ACL allows it. An empty executable list is
not a deny-all either: it means the resolved plan carries no executables — the manifest
named no capability that has any — and the system `PATH` stays as it was.

**The ACL layer never follows a symlink.** The grant is applied by pathname, so the
question is what could change that path between the resolution and the write. Two
answers, and both are closed. The ACL is applied *physically* (`setfacl --physical`),
so a symlink at the granted path is refused rather than followed — measured, not
assumed. But `--physical` protects the **last** component only: the components above
it are resolved by the kernel, and a symlink there *is* followed, so the grant lands
on the target — also measured. That is why a resource path outside the project has
to be a path only the host can change: every directory of it, the path itself
included, must be owned by root (or by the owner of the host policy) and must not be
writable by group or other, so there is nobody who can swap it between the
resolution and the write. A path *inside* the project is checked as well, because
the project tree may sit **under** a directory anybody may rename: every directory
of the chain must be owned by root, by the owner of the host policy, or — **inside
the tree only** — by the owner of the project tree, and must not be writable by
group or other. A group-writable directory is refused **everywhere**, inside the
project tree as well: the agent is in the group of the developer, so a directory the
team shares is a directory the agent may write, and an entry it may rename is a path
it may point elsewhere. The ownership exception stops at the tree:
above it the owner of the project tree is not trusted either — the operator
may rename an entry there, the grant is written by root, and it would land on a
directory of the host that the operator cannot read. So a resource path *inside*
the project is granted only when the project tree itself sits under a directory
the host owns (`/srv/...`, `/opt/...`); under a developer home it is refused, and
the refusal names the directory. The one exception to the write rule is a **sticky**
directory (`/tmp`): there only the owner of an entry may replace that entry, so
the entry below it must be one the host owns — otherwise its owner may rename it
and the grant lands somewhere else. And a read-only path
**inside** the project can only be granted while the
project is *not* one of the operator's authorized roots — that overlap is a refusal —
so nothing inside the project is writable by the agent, and there is nobody who could
swap a directory there. The plan hands the ACL layer the canonical path anyway, never
the spelling the manifest used.

**The roots on the command line are the operator's grant, not the manifest's.** `apply
ROOT…` writes the agent's write access to those roots, and it does so whether or not a
manifest exists — the operator names them, and the operator is the one who runs the
tool with `sudo`. The plan can add read-only grants, and it can refuse to make a
project writable, but it can neither take away nor widen the operator's own grant. A
project that asks for a writable tree nobody authorized is a refusal, not a silent
absence.

A project with no manifest resolves to an empty plan, and the tool then behaves exactly
as it did before manifests existed. Something that is not a regular file where the
manifest belongs — a directory, a FIFO, a dangling symlink — is a refusal, not an
empty plan: a manifest that cannot be read is not a manifest that asks for nothing.

The privileged half **re-resolves** the plan for itself, from the manifest and the
root-owned policy, instead of taking it from the caller: the plan says which grants
root writes, so it must come from the documents and not from the unprivileged process
that asked for them. `apply` and `check` additionally require the project tree to be
among the roots they were given — a project asking for a writable tree nobody
authorized is a refusal, not a silent absence.

Every refusal is exit code `2`, and every one of them says why:

| Refusal | Why it exists |
|---|---|
| a manifest key that is not in the schema | the project asked for authority the host never granted |
| a name the host policy does not define | the policy is the authority; its absence is not permission |
| the same name twice | an ambiguous request has no honest reading |
| a duplicate key in the host policy | PyYAML keeps the **last** of two identical keys and says nothing, so the trust anchor would have two meanings |
| a key Python cannot use (a sequence) | YAML allows it and a mapping does not, so the document has no honest reading |
| a path that walks out of the project (`..`) | the project would reach a host directory |
| a path that leaves the project through a symlink | the project owns its tree, so it can put a symlink where a directory is expected |
| something that is not a regular file where the manifest belongs | a manifest that cannot be read is a refusal; an empty plan would say "nothing was asked for" instead of the truth |
| a path that cannot be resolved (a symlink loop, a dangling symlink) | the manifest is untrusted input, so a malformed path is a refusal and never a traceback |
| a resource path that does not exist or is a file, not a directory | the ACL layer grants the directories that are there; a path that is not there would be listed in the plan as authorized and never granted |
| a host resource path whose directory somebody else can change | the ACL is applied by pathname and root writes it, so an ancestor somebody else may rename is a way to point the grant at another directory between the resolution and the write |
| a project tree under a directory somebody else can rename, or a world-writable one | the same race, one level up: the project tree is the operator's, but the chain above it is not necessarily the host's |
| a group-writable directory anywhere in the chain | the agent is in the group of the developer, so a shared directory is a directory the agent may write, and an entry it may rename is a path it may point elsewhere |
| an entry below a sticky directory that the host does not own | the sticky bit stops anybody from replacing an entry that is not theirs, but the owner of an entry may replace it — so the grant would land on another directory |
| a project tree inside an authorized root | the agent may write there, so it can rename the project tree and let the grant land elsewhere |
| a host policy that is a symlink, is writable by others, or is not root's own | the trust anchor is checked, not assumed |
| write access to anything but the project tree | a writable host path is a grant this tool has no mechanism for |
| a read-only path that overlaps an authorized root | a named-user `rX` wins over the group `rwX`, so the plan would silently take the operator's write grant away |
| two capabilities that say different things about one setting | the order the manifest lists them in is not a precedence rule |
| `git_common_dir` on a profile that does not cover the project tree | the shared Git directory belongs to the tree it serves |

## Coding-agent launchers

One launcher is integrated: `agent-account run`. Every other way of starting a coding
agent is either routed through it or **explicitly** deferred, and the list is here so
that "deferred" is a decision rather than an omission.

| Launcher | Where it lives | Status |
|---|---|---|
| `agent-account run --project DIR -- CMD` | this repository | **integrated** — the supported way to start a command as the agent |
| desktop application's PTY daemon | the desktop application's repository | **integrated by contract**: it must exec `agent-account run --project <dir> -- <cmd>` and start no agent process itself |
| `gazon1/pi-afk-runner` | `gazon1/pi-afk-runner` | **integrated by contract**: same — exec the trusted launcher, start nothing itself |
| ACP clients | — | **deferred, explicitly**: ACP has its own lifecycle and security requirements, which are not agreed here. Do not add ACP integration until they are |

The desktop daemon and `pi-afk-runner` live in other repositories, so this repository
delivers the contract they must satisfy, not the change itself: the one-line switch
from "spawn the agent myself" to "exec `agent-account run`" belongs to those
repositories.

### The identity of descendants, not just of the launcher

`run` hands the command over in **one exec**:

```console
$ agent-account run --project ~/work/wt1 -- sh -c 'id -u; ps -o user= -p $$'
```

There is no shell in the middle and no second process to lose the identity: `sudo`
becomes `/usr/bin/env -i …`, which becomes `bubblewrap`, which becomes the command. So the
real and effective uid of the launched process — **and of every descendant it starts** — is
the agent's uid, with the agent's supplementary groups, and the environment is the one the
launcher built and not the developer's. `env -i` is what makes that last part true: a
secret in the developer's shell cannot reach a descendant that the agent started.

The command runs inside a **mount namespace** in which the developer's home is empty and
only the approved resources exist inside it — see [Filesystem visibility](#filesystem-visibility). A
launch that cannot be isolated is refused, never downgraded.

A descendant cannot climb out of that either: the agent holds no sudo rule at all, so
`run` refuses to start when the agent's sudo rights cannot be **inspected**
(`sudo -u agent … sudo -n -l`), and `check` reports the same boundary.

### Lifecycle: restart, failure, termination, cleanup

| Moment | What happens |
|---|---|
| start | one `exec`, no daemonizing and no background helper: the tool's process *becomes* the transition |
| failure before the hand-over | `exec` failed (`sudo` missing, not executable, denied) — a refusal with exit code `2`, and **nothing** is left running |
| failure after the hand-over | `sudo` is running, so its own message and exit code are the honest answer; the tool does not translate them |
| termination | `SIGINT`/`SIGTERM` reach the foreground process group, so the agent's own processes die with it; `sudo` exits when the command exits |
| the process tree as a unit | the whole session is one systemd scope (`agent-session-<pid>.scope`), so `systemctl --user stop agent-session-<pid>.scope` terminates the tree as a unit. A host that cannot hold a scope is refused, limits or not — see [Resource limits](#resource-limits-systemd-cgroups-and-the-scope) |
| cleanup | nothing to clean up: no state file, no lock, no daemon. `run` holds no lock and writes nothing |
| restart | the **caller** owns the restart. The tool never respawns anything: a supervisor that wants a restart policy runs `agent-account run` again |

## Filesystem visibility

The ACL layer decides what the agent may **access**. It does not decide what the agent may
**see**, and the difference is not academic: the developer's home is granted `--x` — path
access, never a listing — so a mode-0644 dotfile in it is still *openable* by the agent
today. `run` therefore builds a **mount namespace** for the agent: a view of the filesystem
in which the developer's home is empty and only the approved resources exist inside it.

| What the agent sees | How |
|---|---|
| the whole host filesystem, **read-only** | `--ro-bind / /` |
| a private `/tmp` | `--tmpfs /tmp` |
| the developer's home, **empty** | `--tmpfs <dev home>` |
| the SDK and the toolchains, **read-only** | `--ro-bind` of every approved read-only path |
| the project tree, **read-write** | `--bind` of every path the plan grants for writing; otherwise of the tree the launch is for |
| the Git common directory, **read-only** | `--ro-bind` — the same `r-x` the ACL layer grants it |
| `objects`, `refs`, `logs`, `worktrees` | `--bind` — the four directories git genuinely writes |
| `config` and `hooks` | `--ro-bind` — writing `config` picks `core.hooksPath` |
| the agent's own home, **read-write** | `--bind` |
| `/dev`, and the devices the plan names | `--dev /dev`, `--dev-bind` |

Outside the developer's home the host filesystem stays **visible, read-only**: this is a
filesystem *view*, not an allowlist of paths. The issue asks for the developer's home to be
hidden and for the approved resources and the **required runtime paths** — the toolchain, the
libraries, `/etc` — to keep working, so the host's own directories stay where they are and
lose only the right to be changed. What the agent may *change* there is still the ACL
layer's business: a read-only mount is a mount flag, not a grant, and the kernel refuses a
write the ACLs do not cover (measured: the agent could not write in a tree the ACL layer
never covered).

The namespace does not make the agent root, so the kernel's DAC and POSIX ACLs apply inside
it exactly as outside — the mount flags decide what is *visible*, the ACL layer still
decides what may be *changed*. Measured: with bubblewrap 0.12 the process inside keeps its
own uid and carries **no capabilities at all** (`CapPrm=CapEff=CapBnd=0`), so there is no
`CAP_DAC_OVERRIDE` to bypass anything; and with bubblewrap 0.13.1 in the disposable Fedora
45 container a write to a root-owned mode-0600 file was refused inside the namespace, the
same answer the same file gets outside it.

The mounts come from the **resolved plan** and the operator's own configuration — and, when
there is no plan, from the tree the launch starts in. A project
manifest cannot reach them: it may only *name* things (see `policy.py`), and the schema
forbids every key it does not define — a manifest carrying `bwrap_args`, `paths` or
`systemd_properties` is a refusal, not a default.

The Git boundary is the one the ACL layer already draws, so the two cannot disagree about
where git may write. The ACL layer grants `.git/` itself `r-x` — no write on the
*directory* — and grants `objects/`, `refs/`, `logs/` and `worktrees/` `rwX`; the namespace
binds the same four read-write and the common directory read-only. The directory is the
whole boundary, because git writes its metadata by **lock-and-rename**, and a rename needs
write on the directory, not on the target: a fresh `config.lock` renamed over `config` is
how a `core.hooksPath` gets in.

So what the agent can do with git follows from where its index lives:

| Worktree | The index | What git can do inside the namespace |
|---|---|---|
| plain (`.git/` is a directory) | `.git/index` | read: `status`, `log`, `diff`. Not write: `git add` needs `.git/index.lock`, and `.git/` is `r-x` |
| linked (`.git` is a pointer file) | `.git/worktrees/<name>/index` | the whole workflow: `add`, `commit`, `checkout -b` — the index is under `worktrees/`, which the ACL layer grants `rwX` |

A `.git` that is a **symlink** is refused, exactly as the ACL layer refuses it: the ACL
layer applies its grants physically, so a symlinked metadata path carries no grant, and a
launch that trusted one would hand the agent a write the layer never granted. A `.git` that
names nothing is not a worktree, and the launch is refused rather than mounting a tree whose
Git boundary would be a guess.

Measured on this host, inside the namespace the launcher builds: in a linked worktree
`git add`, `git commit` and `git checkout -b` all succeed, and the commit reaches the
developer's own repository. In a plain worktree `git status` succeeds and `git add` fails
with `Unable to create '…/.git/index.lock': Read-only file system` — the same operation
the ACL layer refuses, with the same outcome: the layer's error is `Permission denied`,
the namespace's is `EROFS`, and both mean "not yours". `git config --local` fails in both
(`could not lock config file .git/config`).

The writable trees are the **plan's** trees when the plan names any: the plan is the resolved
policy, and a launch may not widen it. A plan that names none still has one tree — the
project the launch is **for**. `run --project tree` writes `tree`: the write the ACL layer
grants the roots it was applied to stays, and the manifest's silence about the project
tree is not a refusal to write it (the manifest may only *name* resources, and the tree
the agent works in is not one of them). The directory the developer happens to sit in is
never that tree: `run --project tree` from another worktree does not hand the agent a
write in the worktree it is sitting in. Without a project — `run` without `--project` —
there is no resolved policy at all, and the tree the launch **starts in** is the writable
one: the **worktree** it starts in, because a directory inside a worktree is not a root —
git writes into the worktree's root, and that root is what the ACL layer was applied to.
A launch from `wt/src` therefore binds `wt`, not `wt/src`, and the agent starts in `wt/src`.
Measured on the disposable Fedora 45 container, as the real agent uid: from `wt1/src` the
launch used to mount nothing writable, start the agent in `/`, and leave `wt1` invisible
(it lives inside the developer's home); with the rule it binds `wt1`, the agent starts in
`wt1/src`, and the write lands in the developer's own tree — while the developer's secret
stays invisible.

Every writable tree — the plan's or the launch's — answers to the same rules, because
the ACL layer is the authority on what the agent may change: it must be a git worktree, it
must not be the developer's home itself, and — inside the home — it needs the operator's
`--allow-in-home` opt-in, which the ACL layer demands for the same reason. `run` takes that
opt-in too, because `apply` refuses an in-home root without it. A tree that **contains**
the developer's home is refused for the same reason the home itself is: the writable bind
is mounted *over* the tmpfs that hides the home, so the home would come back with it —
visible, and writable. Measured: with a tree containing the home bound writable, the
developer's secret was readable inside the namespace; the refusal keeps it invisible. A tree the ACL
layer's **rules** would refuse — one that is not a git worktree, the developer's home
itself, one inside the home without the opt-in, or one that contains it — is **not mounted writable**: a plan
that names the developer's home cannot bind it back over the tmpfs that hides it. Such a plan gets **no** writable tree
at all — not the launch's own tree — because substituting another tree would hand the agent a
write the resolved policy never named. `run` says so when it happens:

```console
$ agent-account run --project ~/ -- sh -c 'id -u'
agent-account: filesystem isolation: bubblewrap (mount namespace: the developer's home is hidden, the approved trees are bound)
agent-account: not writable: /home/developer (the ACL layer's rules would not authorize it)
```

The report names the launch's own tree as well as the plan's: a launch that silently mounted
nothing writable would look like a working one — the agent would start, and every write would
fail.

The launch does not check a tree against the operator's own roots, because `run` is given
none: it grants nothing and asks for no roots. The ACL layer stays the authority on what
the agent may change — a writable bind is a **mount flag, not a grant**, and the kernel
still refuses a write the ACLs do not cover (measured: the agent could not write in a
tree the ACL layer never covered).

Git's own ownership guard is handled in the environment the launcher builds
(`GIT_CONFIG_COUNT` / `safe.directory`), because inside the namespace the agent owns
nothing and the developer's worktree is the developer's: measured on Fedora 44 / git
2.56, git answered "detected dubious ownership" for the agent in the developer's tree.

### The mechanism: Bubblewrap

**Decision: GO with Bubblewrap**, run by the agent itself inside the `sudo` transition `run`
already performs.

| Mechanism | Verdict | Why |
|---|---|---|
| **Bubblewrap** | **GO** | no root, no setuid, no new privileged surface: it builds a user namespace and a mount namespace of its own. The sudoers rule stays the one it is (`/usr/bin/env`, any arguments), so there is no new root-owned helper and no new sudo rule |
| systemd `ProtectHome=` / `InaccessiblePaths=` / `BindReadOnlyPaths=` / `ReadWritePaths=` | NO-GO **for the filesystem view** | the contract fits well, but these are **unit properties**: reaching them means a transient unit in the **system** manager, which means root, which means a new root-owned helper and a new sudo rule for the developer. The agent has no login session, so there is no user manager to ask either. systemd IS used — for the **cgroup limits and the process tree**, in the developer's own **user** manager, unprivileged — but not for the filesystem: that half stays entirely with Bubblewrap. See [Resource limits](#resource-limits-systemd-cgroups-and-the-scope) |
| Anthropic `sandbox-runtime` (SRT) | NO-GO | it is a **policy owner of its own** — allow/deny lists plus an HTTP proxy for the network — on a pinned Node runtime: the host would have to install and maintain it, and it would duplicate the plan this tool already resolves. Its network proxy is a *feature* for an Anthropic-hosted agent and a **dependency** for anything else: an application that does not speak the proxy is not filtered by it |

The NO-GO for SRT is a **measurement**, not a judgement. Both mechanisms were exercised
on one disposable Linux host — a Fedora 45 container running as the real agent uid (1001,
group `agent-dev`), with the account provisioned and the ACLs applied — by running the
same probe script inside each of them. The answers were the same on every probe but one:

| Probe | Bubblewrap | SRT |
|---|---|---|
| read a secret in the developer's home | denied | denied |
| write the protected `.git/config` | denied | denied |
| write the protected `.git/hooks` | denied | denied |
| write in the authorized worktree | allowed | allowed |
| write in the git metadata the ACL layer grants | allowed | allowed |
| write in a worktree nobody authorized | denied | denied |
| read a worktree nobody authorized (**inside the developer's home**, which the namespace hides) | denied | denied |
| write the agent's own home | allowed | allowed |
| read `/etc/passwd` | allowed | allowed |
| connect to a unix socket in the developer's home | denied | denied |
| **egress to the network** | **allowed** | **denied** |

The unauthorized worktree in these probes sits **inside the developer's home**, and that is
what the namespace hides. Outside the home the host filesystem stays visible and read-only,
and the kernel's DAC decides what the agent may read: a world-readable file there is still
readable, and only the write is taken away.

The one difference is the network, and it is exactly the difference between a filesystem
mechanism and a policy owner of its own: SRT filters traffic through its HTTP proxy, so
anything that does not speak the proxy is not filtered by it, and the host has to install
and maintain a pinned Node runtime to get it. Bubblewrap says nothing about the network:
this is a filesystem view, and the network stays the host's business. (Listing the
developer's home is the same in both and is not a leak — the home is mounted **empty**, so
the listing succeeds and shows nothing.)

Bubblewrap was measured, on this host, on bubblewrap 0.12: the source of a bind is
resolved in the **original** root (so an approved resource under the developer's home is
still found after the tmpfs went over it), and a mount made later covers one made earlier
— which is why the private `/tmp` and the empty home are mounted **before** the binds that
live under them.

### Prerequisites, and the refusal when they are missing

`run` **refuses** (exit code `2`) when the namespace cannot be built. There is no flag that
turns the isolation off and no path that launches the agent without it: a launch that
silently skipped enforcement would report a success it did not deliver.

| Requirement | Refusal |
|---|---|
| `/usr/bin/bwrap` is executable | `filesystem isolation is not available: /usr/bin/bwrap is missing or not executable — install the bubblewrap package` |
| unprivileged user namespaces are allowed (`/proc/sys/user/max_user_namespaces`, and where the kernel has it `/proc/sys/kernel/unprivileged_userns_clone`, are not `0`) | `filesystem isolation is not available: unprivileged user namespaces are disabled on this host` |

The check is a **pre-flight**, not a proof: a host whose kernel or AppArmor policy refuses the
namespace when Bubblewrap starts it fails inside Bubblewrap, before the agent's command runs.
The launch is refused either way — there is no unsandboxed fallback — but the refusal comes
from Bubblewrap, not from `run`.

`run` reports the mechanism before the hand-over:

```console
$ agent-account run --project ~/work/wt1 -- sh -c 'id -u'
agent-account: filesystem isolation: bubblewrap (mount namespace: the developer's home is hidden, the approved trees are bound)
2001
```

### What the namespace is NOT

| Limit | What it means |
|---|---|
| **the agent uid is shared** | the namespace is per *launch*, so two agents are two namespaces — but the ACL layer does **not** isolate two processes of the agent uid **from each other**. A second process of that uid can read what the first wrote wherever the ACLs allow it. The dedicated uid is the isolation from the *developer*; it was never isolation between agents |
| **Unix sockets and inherited descriptors** | a mount namespace touches neither. A socket inside an approved tree is still reachable, and a descriptor the developer held open is still open — `sudo` closes what it does not need (everything above stderr), but a socket passed *in* by the caller is not closed by the namespace |
| **the network is not isolated** | this is a filesystem view. Nothing here filters traffic, and an application that expects to be filtered by a proxy is not filtered by it |
| **`/proc` is the host's** | the developer's process list is visible, exactly as it was before. The namespace hides *files*, not processes |
| **it is a visibility mechanism, not a privilege boundary** | inside the namespace the agent is exactly as powerful as its uid allows. The ACL layer remains the authority on what it may *access*; the namespace only removes what it may *see* |

## The shared `heavy` pool

[`heavy`](https://github.com/mokevnin/heavy) is a **cooperative counting semaphore**: a
command holds an exclusive `flock` on a slot file while it runs, and the kernel gives the
slot back when the holder dies. One pool, shared by the developer and the agent, means the
two take turns on a busy machine instead of doubling the load.

`apply` provisions the pool, `run` points the agent at it, and the developer's own side is
one verb:

```console
$ agent-account heavy -- ./gradlew build     # the developer counts against the budget
$ agent-account run -- ./gradlew build       # the agent counts against the SAME budget
```

| Path | Owner | Mode | Why it is what it is |
|---|---|---|---|
| `<state_dir>/heavy/` | root:agent-dev | 2750 | the BASE: not group-writable, so neither identity can put a pool of its own beside the shared one |
| `<state_dir>/heavy/default/` | root:agent-dev | 2750 | the POOL: not group-writable, so no participant can add or remove a slot file |
| `…/default/slot-N` | root:agent-dev | 0660 | the slot: both identities open it read/write and take the `flock`. Root owns it, so neither can replace it |
| `…/default/slots` | root:agent-dev | 0644 | the BUDGET: the slot count, read by both sides, writable by root only |

There is no separate holder file: `heavy` v0.1.2 writes the holder record — the pid, the
timestamp and the command — **into the slot file it has just locked**, and truncates it again
when it releases the slot. That is why the slot files are group-writable: the participant has to
be able to write into the file it holds the lock on.

The budget is enforced by the **filesystem**, not by the promise of the two participants:

* the number of slot files **is** the budget — `heavy` opens `slot-0 … slot-N-1` and creates
  the ones that are missing, and it cannot create one in a directory the group may not write,
  so a participant that asks for more slots than the pool has is refused with `EACCES` rather
  than given extra slots;
* a root-owned slot file cannot be replaced — a replaced slot file is a **second inode**, and
  two inodes are two locks, which is exactly how a pool oversubscribes;
* the budget file is read by **both** sides, so the two identities cannot disagree about how
  many slots the pool has.

The budget file is **root-owned and the operator's**: `apply` declares the number that is
already in it, so an operator's own edit survives a re-`apply`. A file that is **not there**
gets the default (four slots) — that is a pool that has not been given a budget yet. A file
that **is there and does not carry a usable number** is a **refusal**: `apply` will not
replace it with a number of its own, because the developer and the agent would then count
against a budget neither of them chose. Put the slot count back into it, or remove it and
re-run `apply`.

**A budget that shrinks retires the slot files it no longer covers.** The ceiling is the
number of slot *files*, so a pool of four slot files with a budget of two can still hand out
four slots — and the number the operator edited would be a number nobody enforces. `apply`
therefore removes the surplus files, and it does so **before** it writes the new budget: a
pool that cannot shrink keeps the budget it had, so the operator's number and the pool's
capacity still agree. A surplus slot that **a participant holds** is a **refusal** (exit
code `2`), and the host is left untouched: removing a file somebody holds does not take the
lock away from them, their build would keep running against an inode nobody else can open,
and the next pool with a fresh file of the same name would be a second lock for one logical
slot. `apply` locks every surplus file itself while the playbook removes it, and asks the
**kernel** (`/proc/locks`) who holds what — a marker in the environment is a claim, not a
proof.

`rollback` treats the two directories as **separate ownership units**: a base directory that
predated `apply` is the host's own and stays, while a pool this tool created inside it goes.
A pool that is **in use** is not removed at all: `rollback` reads the kernel first and
refuses, changing nothing, when a participant holds a slot — and it locks every slot file
while the playbook removes the pool, so nobody can arrive in the gap between the check and
the removal.

`check` verifies all of it: the ownership, the modes, the slot numbering, the budget, and —
with the kernel rather than with the modes — that the agent can really open a slot read/write.
A host with **no pool at all** is a NOTE, not a failure: the
agent then counts against its own private pool under its own home, and the launch says so on
the way out. A pool that is *there* and is not what it has to be **is** a failure — that is a
broken budget.

### What the pool is NOT

| Limit | What it means |
|---|---|
| **it is not a resource boundary** | `heavy` counts; it does not cap. A process that ignores it, or one whose wrapper dies while its child keeps working, is not counted at all. The enforceable cap is a cgroup — see [Resource limits](#resource-limits-systemd-cgroups-and-the-scope) |
| **the wrapper's death is not the work's death** | `heavy` holds the lock in the wrapper. If the wrapper is killed and its child keeps running, the slot is given back while the work still runs — a participant that frees the pool early is a participant that broke the budget for everybody else |
| **`CI` disables it** | `heavy` takes no slot when `CI` is set to a **non-empty** value in the environment, so an unattended build runs unaccounted. An empty `CI=` still takes a slot |
| **`--on-timeout run` runs without a slot** | and a command already inside one (`HEAVY_HELD`) takes no second slot |

### The developer's side, and what it refuses

`agent-account heavy -- CMD` runs the command under `heavy` against the shared pool. It
**refuses** (exit code `2`) rather than running the command unaccounted — a command that
silently does not count is worse than a command that never started:

| Refusal | Why |
|---|---|
| no pool on this host | there is nothing to share, and the developer's own private pool would be a pool the agent cannot see |
| the session does not carry `agent-dev` | the slot files belong to that group. A group added after the last login is in NSS and **not** in the running session: log out and in again, or run under `sg agent-dev` |
| `CI` is set to a non-empty value | `heavy` would not take a slot. An empty `CI=` still takes one, so it is not refused |
| `HEAVY_HELD` names the shared pool, but no ancestor really holds a slot of it | `heavy` would run the command without taking a second slot. The marker is a claim in the environment; it is believed only when the kernel shows one of our ancestors holding the `flock` on a slot of that pool |
| no `heavy` on the `PATH` | there is nothing to hand the command to |

The membership is worth stating because it is easy to get wrong: measured on this host, the
developer was in `agent-dev` in NSS and **not** in the running session.

## Resource limits: systemd, cgroups and the scope

`heavy` coordinates; **cgroups cap**. Those are different things, and only one of them is
enforceable, so the enforceable one is the kernel's.

The limits live in the **root-owned host policy** — never in a project manifest, because a
limit in a checked-in file is a request from an untrusted document, and a request is not a
policy:

```yaml
# /etc/agent-isolation/policy.yaml
version: 1
limits:
  cpu_quota: "50%"       # a share of ONE cpu (200% is two)
  memory_high: "512M"    # soft: above it the cgroup is throttled and reclaimed
  memory_max: "1G"       # hard: above it the kernel kills a process
  tasks_max: 64          # how many processes the session may have
```

`run` puts the whole session — the `sudo` transition, the namespace, the agent — into **one
systemd scope** in the developer's own user manager:

```console
$ agent-account run --project ~/work/wt1 -- ./gradlew build
agent-account: filesystem isolation: bubblewrap (mount namespace: the developer's home is hidden, the approved trees are bound)
agent-account: systemd scope: agent-session-12345.scope (the agent's process tree is one unit; stop it with `systemctl --user stop agent-session-12345.scope`) — limits: CPUQuota=50%, MemoryHigh=512M, MemoryMax=1G, TasksMax=64
```

**Why the user manager and not the system manager.** The agent has no login session, so there
is no system unit for it, and a system unit would mean root and a new sudo rule. The user
manager needs neither: it is the developer's own manager, it accepts a transient scope from
anybody who may talk to that bus, and it applies the cgroup controllers the user's
`user@.service` delegates (measured on this host: `memory.max`, `cpu.max` and `pids.max` are
all set on the scope's cgroup). Bubblewrap decides what the agent may **see**; systemd decides
what it may **consume**. The two do not overlap.

| Question | Answer |
|---|---|
| A limit that was declared but cannot be applied — a note? | **No, a refusal.** A host with no user manager cannot hold a scope, and a cap that was promised and cannot be applied is not a cap |
| No limits in the policy? | The session still runs **in a scope** — the scope is what tracks the process tree as a unit — and it is simply uncapped. `check` says in a NOTE that no ceiling is declared, and it still **creates a real scope** to prove the unit can be held: a host whose `run` refuses must not pass `check`. Nothing is promised that cannot be delivered |
| No user manager at all? | **A refusal, limits or not.** The scope is not only the cap; it is the unit that owns the agent's process tree. A tree that nothing owns outlives the session, and that is the lifecycle management the launch promises. There is no flag that turns the scope off |
| How does `check` know the limits are **enforced**? | It creates a scope with the SAME properties and reads `memory.max`, `memory.high`, `pids.max` and `cpu.max` back from **inside** it. The declaration is a request; the cgroup file is the answer. A scope cannot be told to stay after its command exits (`--remain-after-exit` is refused in scope mode), so it is gone before `systemctl show` could ask it anything |
| Whose manager does the check ask? | The developer's. A user manager only answers the user it belongs to, so a check run as root asks the developer's manager *as the developer* |
| Is the check's question the launcher's question? | **Yes, and it is the same predicate.** Both ask for the tool that creates the scope — at the absolute path `/usr/bin/systemd-run`, never whatever a `PATH` would resolve to — **and** the manager that would hold it. A socket on its own is not enough: a host that has the manager but no `systemd-run` cannot hold a scope, and `check` must not certify a host whose `run` refuses |

### The limits are not a boundary between agents

| Limit | What it means |
|---|---|
| **the agent uid is shared** | two agent sessions are two scopes, but they are the **same uid**: the cgroup bounds each session, while the filesystem cannot tell the two apart. A second session of that uid reads what the first one wrote wherever the ACLs allow it — and the same holds for the files either of them creates. The dedicated uid is the isolation from the *developer*; it was never isolation between agents |
| **the scope is not a sandbox** | it bounds resources and tracks the process tree; it grants no permission of its own. What the agent may *reach* is still the ACL layer's business, and what it may *see* is still Bubblewrap's |
| **the developer's own work is not capped** | the scope covers the agent's session. The developer's own builds are bounded by the **pool**, not by a cgroup |

## Install

Prerequisites: a Linux host with ACL support, `sudo`, [`bubblewrap`](https://github.com/containers/bubblewrap) (`/usr/bin/bwrap`, for the filesystem view `run` builds), and [`uv`](https://docs.astral.sh/uv/).

```console
$ sudo ./install.sh
```

That installs, **root-owned and outside any project checkout**:

| Path | Contents |
|---|---|
| `/usr/local/lib/agent-isolation/agent-isolation/` | the tool's own venv: code, `click`, `pydantic`, `ansible-core` |
| `/usr/local/lib/agent-isolation/collections/` | the `ansible.posix` collection the playbook imports |
| `/usr/local/bin/agent-account` | the CLI, a symlink into that venv |

### Trust boundary and privileges

`sudo ./install.sh` executes `install.sh` itself as root. The checkout, including
`install.sh`, and the build environment must be trusted. A checkout writable by an
untrusted agent can replace `install.sh` and gain root execution. Do not run it from an
untrusted checkout. This installer builds the wheel from that checkout; it does **not**
currently accept or verify a separately supplied trusted wheel artifact, and a checksum
verified by code in the same untrusted checkout is not a trust boundary.

What runs as which identity:

| Step | Runs as | Purpose |
|---|---|---|
| `uv build --wheel` | invoking user (`$SUDO_USER`) | build wheel from checkout without root build hooks |
| `uv export --frozen --format requirements-txt --no-emit-project --no-dev` | invoking user (`$SUDO_USER`) | export the committed lock as hashed requirements (artifact hashes included). `--no-dev` keeps the development-only tools — `ruff`, `import-linter` — out of the **root-owned** runtime venv, which the elevated half re-executes |
| Path/trust checks, staging, `uv venv`, `uv pip install --require-hashes --no-deps --no-build`, symlink, `chown`/`chmod`, install rollback | root | trusted filesystem and package placement into the install prefix; dependency artifacts are verified against lock hashes |
| `ansible-galaxy collection install` | invoking user (`$SUDO_USER`) | install collections without executing artifact code as root |
| Post-install `python -I -c ...` / `ansible-playbook --version` checks | invoking user (`$SUDO_USER`) | verify installed artifact without executing it as root |

The installer resets `PATH` to a known-safe value before privileged operations and resolves
`uv` from that PATH. It refuses install roots whose existing path components are not
root-owned or are group/world-writable. For paths that do not exist yet, it validates the
nearest existing ancestor before creating directories.

**Artifact and dependency trust boundary:** the wheel is built from the trusted checkout
by the invoking user, so the checkout can influence the installed artifact. Root does
not execute build hooks or artifact verification/collection-install code during
installation, but a compromised wheel is still a compromised install. Dependency
resolution is fixed by `uv.lock`; `install.sh` exports hashed requirements from that
lock and installs dependencies with `uv pip install --require-hashes --no-deps
--no-build`, so dependency artifacts are verified against lock hashes rather than
selected only by version. Treat the checkout, including `install.sh`, and the build
environment as part of the trusted computing base.

The checkout is never linked into what root executes. Delete or modify it afterwards and
`apply` still runs the same installed code.

Verify the layout without touching the host:

```console
$ /usr/local/lib/agent-isolation/agent-isolation/bin/python -I -c 'import agent_isolation; print(agent_isolation.__file__)'
$ agent-account --help
```

### Upgrade

Re-run the installer from a newer trusted checkout:

```console
$ sudo ./install.sh
```

It replaces the venv in place and reinstalls the collections at their pinned version.
The account, its ACLs and the journal are untouched — an upgrade is not a reprovision.
Confirm with `agent-account check`.

### Install failures and manual recovery

The installer keeps the previous install in a staging backup before replacing `$LIB`.
On a normal install/upgrade failure, it restores the previous install when a backup exists.
On a first install with no backup, it removes the partial `$LIB` instead of leaving a
half-installed root-owned tree.

If rollback itself fails, the installer does **not** delete the backup or staging
directory. It prints the surviving backup path and preserved staging directory path; leave
them in place and recover manually before retrying. A typical recovery is to inspect those
paths, then move the preserved backup back to the install prefix as root:

```console
# paths are printed by install.sh on failure; inspect before moving
sudo rm -rf /usr/local/lib/agent-isolation
sudo mv <printed-backup-path> /usr/local/lib/agent-isolation
```

After manual recovery, re-run `agent-account --help` or `agent-account check` as
appropriate, then retry the install from a trusted checkout.

### Rollback of the install (not the account)

```console
$ sudo ./install.sh --uninstall
```

Removes the installed code and the symlink. The account survives; remove it with
`agent-account rollback` **before** uninstalling if that is the intent.

### Rollback of the account

```console
$ sudo agent-account rollback --dry-run   # what it will undo
$ sudo agent-account rollback
```

Rollback removes only what `apply` **created**, from the journal it left in
`/var/lib/agent-account`. An `agent` account or group that predated this tool is
**adopted**, not deleted. ACLs are restored from the `getfacl` dump taken before each
write, so a hand-edited entry comes back byte for byte. The shared `heavy` pool follows the
same rule: it is removed only when the journal says this tool created it — a pool that
predated `apply` is somebody else's and is left exactly as it is.

## Supported interface

The CLI is the contract. Everything on this list is stable; anything else is internal.

```
agent-account [OPTIONS] apply    [ROOTS...]
agent-account [OPTIONS] check    [ROOTS...]
agent-account [OPTIONS] plan --project DIR
agent-account [OPTIONS] run -- COMMAND [ARGS...]
agent-account [OPTIONS] heavy -- COMMAND [ARGS...]
agent-account [OPTIONS] rollback [ROOTS...]
```

| Option | Meaning | Default |
|---|---|---|
| `--dev USER` | the interactive developer | `$SUDO_USER`, then the caller |
| `--agent-user NAME` | the account to create or adopt | `agent` |
| `--agent-group NAME` | the collaboration group | `agent-dev` |
| `--sdk-dir REL` | a read-only SDK, relative to `$HOME` | none (skipped) |
| `--toolchain REL` | a read-only toolchain directory, repeatable | none (skipped) |
| `--project DIR` | the project whose manifest is read and resolved against the root-owned host policy | none (no manifest, nothing changes) |
| `--dry-run` | print the plan, change nothing | off |
| `--allow-in-home` | accept a root inside `$HOME` (`apply` and `run`) | off |

Exit codes: `0` every invariant holds **and** every security boundary was verified,
`1` at least one invariant does not hold, `2` usage or error, `3` nothing failed but at
least one security boundary could not be examined — so the host is **not** certified.

`check` needs no root, but reading another user's sudo rules does. Run unprivileged, it
reports that as `UNVERIFIED` and exits `3` rather than certifying a boundary it could not
look at; `sudo agent-account check` verifies it. Automation should treat `0` as the only
success and `3` as "ask again as root", never as "the boundary holds".

`run` applies the same rule, and refuses to launch when the agent's sudo rights cannot
be **inspected**. It asks *inside the transition it is about to make*
(`sudo -u agent … sudo -n -l`), not with `sudo -l -U agent`: `sudoers(5)` restricts
listing another account's privileges to root and to users who may run anything as root,
which the documented developer — holding only
`dev ALL=(agent) NOPASSWD: /usr/bin/env` — does not. Measured on exactly that host:
`sudo -n -l -U agent` answers "Sorry, user dev is not allowed to execute 'list' as
agent", so a check built on it made `run` unusable for its intended caller.

`run` also refuses to launch when the **filesystem view** cannot be built — no
`bubblewrap`, or unprivileged user namespaces disabled on the host. There is no option to
skip it: an unisolated launch that reports success is the failure this refuses to make.

A behavioural probe is not a substitute either: against a command-scoped grant
(`agent ALL=(root) NOPASSWD: /usr/bin/bash`) `sudo -n true` fails while
`sudo /usr/bin/bash` still succeeds, so "this command is refused" never proves "no rule
exists". The one ambiguity left is that a password-requiring rule lists exactly like no
rule at all; the agent's password state separates them, read the same way, and a usable
password refuses the launch.

There is deliberately **no** option to point the tool at another Ansible, another
collection directory, or a `PYTHONPATH`. An Ansible collection is Python code, and the
privileged half resolves both from its own installation: `--ansible-collections` (or an
`ANSIBLE_COLLECTIONS_PATH` in the environment) would otherwise be a way to make root
import code from a writable directory.

**Nothing host-specific is assumed.** The Singularity consumer passes
`--agent-group sing-dev --sdk-dir Android/Sdk --toolchain .local/share/mise
--toolchain .local/bin`; a plain host passes none of them and gets the account, the
worktree grants and the sudoers rule alone.

### Compatibility

- **Python 3.12–3.15**, Linux with ACL support. SELinux is *queried* by `check`, not configured.
  `ansible-core` is a range rather than a pin because no single version covers that span:
  2.21.x cannot run its own entry points on Python 3.15 (`ansible-galaxy --version` and
  `ansible-playbook --version` die with `AttributeError: module 'dataclasses' has no
  attribute '_is_type'`, while `import ansible` still succeeds), and 2.22.0 needs
  Python ≥ 3.13. The committed lock resolves **both** with `python_full_version` markers,
  so one hashed requirements file installs the right one for the host — 2.22.0 on 3.13+,
  2.21.x below — and `install.sh` refuses an interpreter outside 3.12–3.15 up front
  instead of failing later inside Ansible.
- The journal in `/var/lib/agent-account` is read by shape: a state file written by the
  pre-extraction `sing` script is still understood, so a host can be adopted without
  re-provisioning.
- `--agent-group` changes what the collaboration seam is called. An existing host that
  used `sing-dev` must pass it, or `apply` will create a second group.

## Development

```console
$ pytest
```

The suite runs **against `src/`**, not the installed copy, and needs no root: the seams
are objects (`Deps.accounts`, `Runner._exec`, `Deps.ansible_factory`, `Deps.execvp`)
rather than stub binaries. Tests that exercise real `setfacl`/`getfacl` create throwaway
trees and skip when the tools are absent.

The suite is pytest: tests are plain functions/classes, shared setup lives in fixtures
(`tests/conftest.py` plus `tests/support/`), and the per-case scratch tree is the
built-in `tmp_path` fixture.

`apply` needs root and is not covered by that suite; `check` is the verdict you run on a
real host.

### The installer, on a real VM

`tests/test_install_sh.py` covers `install.sh`'s logic with root operations shimmed, which
cannot answer "does `chown` really reach root, does `runuser` really drop privileges, does
the lock resolve over the network". So there is a second suite that boots Fedora Cloud
under KVM and runs the shipped script as root, with nothing stubbed in the guest:

```console
$ AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -v   # ~17 min
$ AGENT_ISOLATION_VM_TEST=1        pytest tests/test_vm_install.py -v          # ~10 min
```

These are a pair, and the split is not arbitrary. The **container** suite is the filter:
real root, real `chown`, real `runuser`, a real network, one throwaway container per case.
The **VM** suite is the authority. A container cannot answer what the VM can —
recorded example: Fedora Cloud ships `/` at 0775 while the container image has 0755, so the
"install is impossible on a stock image" bug was invisible in the container and only the VM
caught it. Run the container one first, the VM one before release.

Both suites are order-independent: every case establishes the state it needs — an
installed tree, a provisioned host — instead of inheriting it from the case before, so a
case can be selected on its own and means the same thing.

Neither suite runs in ordinary CI — CI has neither docker nor KVM — so they are also not
run automatically before a release. That makes them easy to forget, and a green CI run
says nothing about the privileged paths they cover. Before a release, run both by hand
and treat a failure in either as blocking:

```console
$ AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -v   # ~17 min
$ AGENT_ISOLATION_VM_TEST=1        pytest tests/test_vm_install.py -v          # ~10 min
```

It is opt-in and skips without that variable, so the ordinary suite stays fast and
offline. It needs `/dev/kvm`, `qemu-system-x86_64`, `genisoimage` and `ssh`, and downloads
the Cloud image once into `~/.cache/isolation-vm/` (about 600 MB, digest-verified). Each
run boots a fresh overlay of the cached base, so the base is never mutated and the VM is
destroyed afterwards even on failure.

| Variable | Meaning |
|---|---|
| `AGENT_ISOLATION_CONTAINER_TEST` | opt in to the fast container suite |
| `AGENT_ISOLATION_VM_IMAGE` | use this local qcow2 instead of downloading |
| `AGENT_ISOLATION_VM_IMAGE_SHA256` | verify that image (required for a non-default URL) |
| `AGENT_ISOLATION_VM_CACHE` | where the download is cached |

It asserts what only a booted host can show: the tree ends up root-owned and not
group/world writable, the installed copy keeps working when the checkout is edited
afterwards, the collections land where `resolve_ansible` looks, the console script runs
for an unprivileged user, no build artifact is root-owned, `apply`/`check` succeed through
the installed tool, an upgrade leaves no staging directory behind, a failed upgrade leaves
the previous tree working, and `--uninstall` removes code without touching the account.

## Layout

```
src/agent_isolation/
  cli.py            the Click commands, and the only place an exit code is chosen
  bootstrap.py      process composition: trusted environment, privilege re-exec, the graph
  config.py         Config and the validated path/name types
  errors.py         AgentAccountError and describe_validation_error; no Click
  runner.py         Result and Runner: subprocess execution, and --dry-run
  accounts.py       passwd/group records and the boundary predicates
  git.py            Git operations, worktree validation and refusal
  ansible.py        playbook invocation and the trusted temp/config environment
  acl.py            ACL parsing, mask policy and the grant calculation
  state.py          State, the atomic store, its lock, and the Journal
  provision.py      apply
  check.py          check, and the three-outcome Report
  launcher.py       run
  rollback.py       rollback
  ansible/agent-account.yml   the declarative half: group, account, home, ACLs
  ansible/requirements.yml    the pinned collection
tests/conftest.py             the shared fixtures (scratch tree, quiet runner)
tests/support/                the fakes and builders the fixtures build on
tests/test_accounts.py        passwd/group records and the boundary predicates
tests/test_acl.py             ACL parsing, mask policy and the grant calculation
tests/test_ansible.py         playbook invocation and the trusted temp environment
tests/test_architecture.py    the import graph and the layout contract
tests/test_bootstrap.py       process composition: trusted environment, privilege re-exec
tests/test_check.py           check, and the three-outcome Report
tests/test_config.py          Config and the validated path/name types
tests/test_policy.py          the group and account naming policy
tests/test_provision.py       apply
tests/test_runner.py          Result and Runner
tests/test_rollback.py        rollback
tests/test_state.py           State, the atomic store, its lock, and the Journal
tests/test_install_sh.py      install.sh, with root operations shimmed
tests/test_container_install.py  install.sh end to end in a container (opt-in, fast)
tests/test_vm_install.py      install.sh end to end on a booted VM (opt-in, authoritative)
tests/vm_harness.py           the cloud-init/KVM harness that suite uses
install.sh                    the root-owned install
```

Dependencies point one way: `cli` → `bootstrap` → the four workflows → the
infrastructure leaves (`acl`, `state`, `git`, `ansible`) → `accounts` → `config`,
`runner` → `errors`. `pyproject.toml` states that as Import Linter contracts and
`uv run lint-imports` fails when an arrow points backwards, so a workflow cannot
quietly reach for the CLI and nothing below the composition root can import Click.
The graph is built in `bootstrap.py` with plain factories: seven objects for
`apply` (`Config`, `Runner`, `SystemAccounts`, `Git`, `Ansible`, `StateStore`,
`Provisioner`), constructed once per process, with the `StateStore` lock held by
the verb that needs it rather than owned by a container.

Dishka was spiked and rejected. Its providers resolved the graph, but they only
restated the constructors `bootstrap.py` already writes, and it cannot express the
one lifecycle that matters here — the lock has to be held by the VERB across
several steps, not owned by a scope. A container would have added a `Provider`
class per dependency and a `Deps`-shaped object back for tests, which is what
`Deps` already is. Revisit only if a scope or resource lifecycle appears that
explicit factories genuinely cannot express.

The split is deliberate: Ansible makes the host match a declaration, and knows nothing
about *which* resources may be removed, which targets need a snapshot first, who wrote the
sudoers file, or what the kernel actually permits. Those stay in Python.
