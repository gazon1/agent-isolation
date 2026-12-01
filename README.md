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
$ sudo agent-account rollback                  # undo what apply wrote
```

## What it creates, and nothing else

| Resource | Detail |
|---|---|
| user `agent` | **locked** password — not merely absent, which is not the same thing under `nullok` — a real shell, in none of `wheel`/`docker`/`kvm` |
| group `agent-dev` | narrow: the developer **and** `agent` — both are required, and `check` fails when either is missing. The collaboration seam for authorized worktrees |
| ACLs | **nothing** on the developer home — no traverse bit, no read bit; `rX` + default `rX` on the shared SDK and the shared toolchains; `--x` on the explicitly approved directories on the way to them; `rwX` + default `rwX` on authorized worktree roots and the shared Git directory |
| sudoers | one rule, and it is the **developer's**: re-execute `/usr/bin/env` AS `agent`. The agent holds no sudo right at all |

The sudoers file and the **claim** the journal makes about it are one operation. The file
is installed first, and the claim — whether this tool **created** the file or only
**adopted** it — is written right after it, never before: a claim on a file that never
landed is a claim `rollback` would act on. When the claim cannot be persisted at all — a
full disk, a read-only state directory — the installation is **taken back**: the file this
apply created is removed, and the host is what it was. A file that was already there, with
exactly this rule, is **not** this tool's to remove: it stays, and the next `apply`
records it as adopted, which is what `rollback` does with an adopted file anyway. Either
way there is never an installed file the journal knows nothing about.

The take-back moves the file **aside** first — into a **private directory of its own**, mode
`0700`, whose name carries a dot, so sudo ignores it in an include directory — and looks at
*that* entry. Nothing outside that directory is ever read or removed: the move, the opening,
the check and the removal all go through that directory's own descriptor, and nobody but its
owner can put anything in it. What is removed is not "a file with the right bytes" but **the
file this apply installed**: the tool keeps the descriptor it wrote the rule through, and the
identity of the file — its device and its inode — is read from *that* descriptor, so no name
can point the answer at another file. A look-alike is not ours to remove, so a file that was
replaced — even by one holding exactly the same rule, even by a symlink whose target holds
the rule — is put back where it was and never deleted. The name is looked at once more right
before the removal, and the removal is *proven* afterwards by the link count of the
descriptor, so a file that was swapped in between the read and the removal is put back rather
than deleted. If the directory itself cannot be synced afterwards, the removal is **not**
guaranteed to survive a crash, and the error says so: the operator is told to look at the file
rather than left with a claim that reads "the host is what it was" when the host may not be.

The installation itself is decided the same way. The name of the temporary file is checked
against the descriptor the rule was written through — and the file that **lands** is checked
again, so a name that was taken over between that check and the rename cannot install
somebody else's rule where sudo reads it. A file that is not this apply's is moved **out** of
the include directory into a private place of its own, the rule is not installed, and no claim
is written for it. When no private place can be made, the file is given a **name of its own**
in the same directory — a name with a dot in it, which sudo ignores in an include directory —
so the place where sudo reads the rule holds no file that nobody validated. That file is
**moved**, never removed: a move cannot destroy a file, and the move is the kernel's
`renameat2` with `RENAME_NOREPLACE` (Python has no wrapper for it, so it is called through
`ctypes`), so it lands on a name that is **free**. A name somebody else took in the meantime
is never replaced, and no placeholder of this tool's is there to be swapped for somebody
else's file. Where the kernel has no such move, the file is not moved at all: refusing is
safe, replacing somebody else's file is not.

The move is only accepted when the identity of the file can be read **before** and **after**
it and the two are the same. Both answers come from a **descriptor**: the file is **held**
open while it is moved, and the identity after the move is read through a descriptor too. A
held inode is alive — the kernel does not hand the number of a living inode to another file
— so the file that takes the name in the meantime cannot be given the number of the file
that is moved, and the two answers are about **two files** and not about two numbers that
may happen to coincide. A file whose identity cannot be read is **not moved** — moving
it would be moving somebody else's file without knowing which file that is — and a file
whose identity cannot be read after the move is left where it landed, with the refusal
saying **UNRESOLVED**. If a file took the name in the meantime, it is put back where it was
and the move is refused — the error then says **UNRESOLVED** and tells the operator to remove
it by hand. The file itself is never removed either way: it is not this script's to remove.

The claim is checked on both sides as well. The claim says "the file at this path is this
script's", so it is written only while that is still true — the file is compared with the
descriptor once more, immediately before the claim — and it is compared once more after the
claim is written: a claim that has become untrue is **taken back**, because a claim `rollback`
believes is worse than no claim.

The private place is **held** by a descriptor from the moment it is created — the interval
between the creation and the pin is one system call — and on the path where the place is
used and then removed it stays held until it is removed: a held inode is alive, so the
number of the directory this apply made cannot be handed to another directory, and every
later comparison of identities decides. The name is looked at again after the place is
opened, and a place that was taken over in the meantime is refused — nothing is moved into
it, and the operator is told to look for it by hand. A place that was taken over before it
could be held is refused as well: the place has to be a private directory of this script's
own — mode `0700`, its own owner, empty — and a directory of somebody else is not. The
place is removed by **the name that still holds it**, not by the name it was created with:
the directory is looked up by its own identity, so a place that was renamed away is removed
under the name it now has, and the name that was taken over — with an empty directory or
with any other — is somebody else's and is left alone. The last look at that name and the
removal are two steps, and the kernel has no "remove this directory only if it is this one":
the gap is left open on purpose, and only an actor who can put entries into the directory
the rule lives in can use it — root, for a rule in `/etc/sudoers.d` — and such an actor can
write any rule there anyway.

A refusal never removes the place by its name. A place that cannot be identified, opened,
checked or listed is **left where it is**, for the operator: the kernel has no "remove this
directory only if it is this one", and a removal by the name would destroy the directory
that took the name — somebody else's directory, with somebody else's files in it. Every
descriptor such a refusal opened is closed, and the file that is not this apply's is still
moved out of the place where sudo reads it, by a name of its own. A refusal says what it
knows: a place whose identity cannot be **read** is not reported as a place that was taken
over — the two are different facts, and only one of them is an intervention of somebody
else.

The agent cannot write Git config or hooks: `.git/config` and `.git/hooks` are explicitly
denied, and the grant is on the common Git directory (which a linked worktree does not
carry) so commits still work.

`run` creates **nothing** on the host for the filesystem view: that view is a mount
namespace, private to the launched process — see [Filesystem visibility](#filesystem-visibility).

An **adopted** account whose `passwd --status` reads `P` (usable password) or `NP` (no
password at all) is locked by `apply`; `NP` matters because a PAM stack with `nullok`
accepts it as a login, so locking it is the conservative policy that takes the account
out of the usable-credential set whatever the host's PAM configuration permits. `L` is
left alone. A status that cannot be read is a refusal, not a silent skip, and `rollback`
restores the recorded original — `P` and `NP` are unlocked back, `L` is never unlocked.

**The supported guarantee is about password authentication.** The account carries no
usable password and therefore no password login; it is reached through
`agent-account run`, which hands the agent its own unprivileged uid. SSH keys and other
token or provider-based authentication are outside what this tool manages and outside its
guarantee — an agent-owned `~/.ssh/authorized_keys` is not managed here, and its persistence
is the operator's and the agent's own business.

### The shared toolchain root

The developer's home is **closed** to the agent: it carries no ACL entry for `agent` at
all, not even a traverse bit. A traverse bit there opened every world-readable file under
it (`.gitconfig`, `.envrc`, the mode-0644 dotfiles) to an agent that had no business
reading them, so the grant is gone.

The price is that a toolchain the agent needs can no longer live in the home. It lives
under a **host-managed shared root**, and this tool owns nothing in it — the operator
creates the root and moves the toolchain in:

| Path | Owner | Mode | Contents |
|---|---|---|---|
| `/opt/agent-toolchains` | `root:root` | `0755` | the container; the **operator** creates it, and neither it nor the toolchain inside it belongs to this tool |

`--toolchain-root` names the root (default `/opt/agent-toolchains`). `--sdk-dir` and
`--toolchain` name a directory inside it — a relative path resolves against the root, an
absolute path is taken as it is. The toolchain itself is the **host's data**: move it
there, or bind-mount it there. `apply` never moves, copies or re-owns it, never changes
the root's ownership or mode, and never copies the developer's private configuration
into the agent's home.

```console
$ sudo install -d -o root -g root -m 0755 /opt/agent-toolchains
$ sudo mv ~/.local/share/mise /opt/agent-toolchains/mise   # or: mount --bind …
$ sudo agent-account apply --toolchain mise ~/work/wt1
```

Ownership and permissions, deliberately:

| Resource | Owner | Mode | Why |
|---|---|---|---|
| the shared root | `root:root` | `0755` | the host's own directory; a `0755` root already opens the way for everybody, so no entry of ours is written on it, and nothing in it is writable by the agent — `apply` refuses a writable one, `check` fails it |
| a shared toolchain | the host's | as it is | the agent gets `rX` (read + execute) and a default `rX`, never write: the agent must not install into somebody else's toolchain |
| the directories on the way to it | the host's | `--x` for the agent, **only where the host's own permissions do not open the way** | a grant on the leaf is unreachable through an ancestor that cannot be traversed; the path is opened, never listed — and where the host opens the way itself, no entry of ours is written there |
| the developer's home | the developer | unchanged | **no** entry for the agent: not a traverse bit, not a read bit |
| the agent's own caches | `agent` | private | `run` points `GRADLE_USER_HOME` and the rest at the agent's own home |

The traverse grant is **conditional**, and that is the point. It is written only where
the host's own permissions do not open the way for the agent: the owner's bit, the
owning group's bit, the world's bit, or a named group entry the agent is in. The
`execute` bit on a directory resolves **any** name under it, so a `--x` of ours on a
directory the host already opens is a second and persistent way in — it would keep the
agent walking a directory the operator closed afterwards, which is the very thing the
operator did. Where the host opens the way, `apply` therefore **removes** the entry of
ours instead of writing it: a host provisioned by an earlier version is repaired
instead of being left holding the path open, and `check` fails on an entry of ours
that sits on such a directory. An entry of ours is not counted as the host's own
permission — that would make the repair take away the very access it is meant to keep.

A **required** toolchain that is not there is a refusal, before the first write: `apply`
stops and names the path, and `check` fails. A toolchain declared with
`--optional-toolchain` may be absent — its absence is reported and skipped, and an
absent optional toolchain grants **nothing at all**: not even the `--x` on the
directories on the way to it. A path that does not exist must not open the ancestors
it does not belong to. An optional toolchain that **is** there is a toolchain like any
other: `check` asks the kernel whether the agent can really use it, and only its
absence is optional. "Absent" means absent: a path that is there but is **not a
directory** is a malformed declaration, so `apply` refuses it and `check` fails on it.

The shared root and the toolchains under it must not be **writable by the agent**.
A writable toolchain is a replaced toolchain: the agent can put its own binary
where the host's one is expected, and that binary then runs with the developer's
credentials. So `apply` refuses before the first write when a shared path is
world-writable without the sticky bit, is group-writable and the agent is in the
owning group, belongs to the agent, or carries a named ACL entry (`user:agent:rw-`)
that gives the agent write; and `check` asks the kernel whether the agent can write
to each shared path and fails when it can. A world-writable directory **with** the
sticky bit (mode `1777`, like `/tmp`) is exempt: the agent cannot rename or remove
what it does not own there. `apply` never changes the shared root's ownership or
mode — that is the host's to fix.

The refusal reaches **inside** the toolchain, because the grant on it is recursive:
a grant cannot take a write bit away, so a world-writable file below the root stays
writable and is a binary the agent can replace even when the root itself is `0755`.
`apply` names the file, and `check` fails on it.

A **default** ACL entry counts as well, because it says what the files created in a
directory will carry: `default:group:agent-dev:rwx` on the shared root makes every
toolchain file the host installs there writable by the agent, while the tree reads as
read-only until those files exist. `apply` refuses such a shared path, and `check`
fails on it. The sticky bit does not cover it: a sticky directory protects its
**entries** — nobody may rename or remove what it does not own — and says nothing
about the contents of a file created in it.

The **unnamed** default entries reach the agent as well, and they are the ones a
named-entry check drops. `default:other::rw-` makes every file created in the
directory writable by every user, the agent included — and the mask never caps
`other`, so the write is real whatever `default:mask::` says. `default:group::rwx`
hands write to the group of the files created there, and **which group that is
depends on the directory's setgid bit**:

* **with** the setgid bit the group of a new file is pinned to the directory's own
  group, so the entry reaches the agent only when the agent is in that group;
* **without** it the new file carries the **creator's** fsgid — and the creator is
  the host, which installs the toolchain with the fsgid it runs under. The seam
  group the agent shares with the developer is exactly such an fsgid, so the group
  of the new file is one the agent may be in, whatever group owns the directory.
  A shared root the agent is not in still hands it a writable toolchain the moment
  the host installs one, and `apply` refuses it.

`default:user::rwx` is the creator's entry, and the creator is the host: it grants
the agent nothing.

A **symlink inside** the toolchain is weighed by its **target**: the agent writes
through the link, so the target's mode, owner and ACL are the facts that count. A
target outside the toolchain is read on its own, and `apply` refuses when it cannot be
read — an unreadable target is not a clean one. A link to a **directory** reaches
everything under that directory, so the tree under it is audited too — a writable file
below the target would otherwise escape the audit while the agent reaches it through
the link. A symlink that points **into the developer's home** is refused outright: the
grant on a shared resource is recursive and the kernel follows the link, so the agent
would reach the home's files through the toolchain. A symlink to a **directory that is
not inside a granted tree** is refused as well — including a link that points at a
directory that merely *holds* a granted tree (`/opt` above `/opt/agent-toolchains/mise`):
the recursive grant covers the tree it was applied to and nothing else, so the target
carries no grant of ours — the agent cannot traverse it and the toolchain behind the
link is unusable, while `apply` reported success. Such a link would hand the agent the
ancestor's own contents too, and only the toolchain below it was approved: the traverse
grant on the way down says nothing about them. Move such a target under the shared root,
or point the configuration at it.

A **hard link** is refused for the same reason a symlink into the home is: a hard
link shares the **inode**, and the grant on a shared resource is written on the inode.
A file in the toolchain that is also named in the developer's home (`~/.ssh/config`,
`~/.gitconfig`) would therefore carry the agent's entry under **both** names, and the
agent would read that private file through the toolchain. The other name is not
something this tool can see — the inode does not say where it is — so `apply` refuses
a hard-linked file in the shared tree and `check` fails on it. Copy the file instead
of linking it.

The ACL of a path is read from the **kernel's own xattr** (`system.posix_acl_access`,
and `system.posix_acl_default` for a directory): one syscall per path, no subprocess,
and no `getfacl --recursive` dump to parse. A path with no extended ACL has no such
xattr at all — its ACL is then the three entries the mode already says. `getfacl` is
still run for one thing only: the snapshot of the ACLs before `apply` writes, because
that text is what `setfacl --restore` reads back at rollback.

The mode, the owner and the ACL of a path are read through **one open descriptor**, so
they cannot describe two different objects: a path replaced while the audit looks at it
is either the object that was audited or a refusal. What the audit cannot read is not
skipped either — a directory it may not list, or a path whose ACL it cannot read, is a
refusal in `apply` and UNVERIFIED in `check`, never a silent pass.

A shared resource may not be a directory that **contains** the developer's home.
The grant on a toolchain is recursive, so `--toolchain /` would hand the agent `rX`
over the whole filesystem, the home's readable dotfiles included — and the removal
of the old home grant could not take it back. Name the toolchain itself, not a
directory that holds it.

`check` proves the toolchain is usable, not merely granted: it asks the kernel for the
permission bits **and starts one of the toolchain's binaries** as the agent. A file can
carry the execute bit and still be unstartable — a script whose interpreter is gone, a
binary whose dynamic loader is gone — so only running it answers the question. A binary
that starts but does not finish is reported as `UNVERIFIED`: it proves the kernel accepted
it, not what it does.

That probe is asked of the resources the agent **runs** — the SDK and the toolchains. A
read-only **data** resource named by the project plan is not one of them: a directory of
datasets with nothing to run in it is a perfectly good read-only resource, and asking it
for an executable would fail a valid configuration. Such a resource is still granted, and
still probed for read and traverse.

A toolchain may be a **symlink** (`/opt/agent-toolchains/mise` → `/mnt/shared/mise`). A
POSIX ACL belongs to an inode, and a symlink has none of its own to hold one, so the
grant is written on the **real** directory and the agent reaches the toolchain through
the link exactly as the operator declared it. A symlink *among the directories on the
way* is not granted at all: the kernel checks the target's permissions, not the link's.

A worktree inside the developer's home is refused: reaching it would mean traversing the
home. `--allow-in-home` is gone with the grant it paid for.

The home's own mode is part of the boundary, and `apply` refuses **before the first
write** when the agent can traverse the home: removing this tool's ACL grant does not
take the ordinary traverse permission away, so a world-traversable home (mode `0755`)
still lets the agent walk in and open every world-readable file under it. A `0700`
home keeps the agent out. A `0750` home keeps it out only while the agent is **not** a
member of the home's owning group: `apply` preserves the agent's existing
non-privileged supplementary groups — and puts the agent in the seam group itself, so a
home owned by that group is refused as well. A home **owned by the agent** is refused
too: its owner traverses it with the owner bit whatever the mode says, and may re-chmod
its own directory. `apply` does not `chmod` somebody else's
home: it names the path and the mode and stops. `check` asks the kernel as the agent
and fails when the home can be traversed anyway.

`run` hands the agent the SDK this tool provisioned — the one named by `--sdk-dir` under
the shared root — but only when the caller has no `ANDROID_HOME` of their own: the
caller's value wins, as it always has. Issue #9 moved the SDK out of the developer's
home, so an inherited value that still points there names a path the agent cannot open,
and the Android build dies with a permission error while provisioning and the ACL
checks looked fine. **That is a migration for the caller, not a launcher change**: point
the environment at the shared SDK —

    export ANDROID_HOME=/opt/agent-toolchains/Android/Sdk

— and the agent can open it. The launcher does not rewrite the caller's environment
behind their back.

**What this issue did not change about the launcher.** Issue #9 is about the filesystem,
not about the command environment, and the launcher was not turned into a sandbox. The
command the agent runs is built exactly as it was before: the caller's environment wins,
`ANDROID_HOME` included. The search path for the toolchain binaries is the same one it
always was, derived from the configured toolchains; only the toolchains' location
changed, because they had to leave the home. Nothing else about how the agent's command
is built was touched.

**What a second `apply` does with the grants it wrote earlier.** The tool remembers
what it granted: the journal keeps the identity of every ACL entry it wrote — where,
who, which kind, and whether it covers the tree or the default entries. A toolchain
the operator moves or drops from the configuration must not keep the agent's entry:
the entry *is* the way the agent reaches it, so a resource nobody authorizes any more
would still be reachable. The next `apply` therefore takes back the entries that are no
longer declared — the recursive `rX` on the old toolchain and its default entries, and
the `--x` traverse grant on an intermediate directory that is no longer on the way to
anything. The removals are written **before** the new grants, so an entry the
configuration still declares is in place again in the same run, and a removal never
takes away what the run is about to grant. `check` asks the same question from the
other side: a grant from an earlier configuration that is still in place is a **FAIL** —
the agent keeps access nobody authorized — and the journal is what it compares the host
against.

### The numbers the agent is given

A **new** account does not get whatever number the system hands out: `apply` **reserves**
the uid and the gid of the agent's own private group before the first write, and the
playbook creates the account and the group **with** those numbers. A number that is in
no database is not a number nobody owns — the files of a deleted account keep its
numbers, and the next account created takes them, inheriting whatever those files
still hold.

A number is **taken** when any of these says so:

* it is the uid of an account, or the gid of a group;
* it is the **primary gid of an account**, even when no group record carries that gid —
  a `passwd` entry may name a gid the group database does not know, and that number
  still owns the account's files;
* it is `0` — root's uid and root's group are never free;
* it owns something **in the audited scope** (below) and belongs to no account and no
  group — the leftover of a deleted one.

The audited scope is **bounded**, and the bound is deliberate:

| Scope | Depth | Why |
|---|---|---|
| the directory that holds the homes (the parent of the developer's home) | one level | a home directory says by itself who owns it; a directory of a live account holds that account's own files |
| the shared toolchain root | through | the toolchain is read by the agent and must not be owned by a leftover number |

The **root of a scope is part of the scope**: the directory that holds the homes owns
the homes, and a directory owned by a leftover number is as much a leftover as the
files under it. The agent that inherited that number would own the directory the
homes live in — and a directory it owns can be replaced.

**This is not a machine-wide ownership guarantee.** A file owned by a deleted account
**outside** that scope — under `/var/lib`, under `/srv`, in a home directory that is not
the one this tool knows — is not seen by the reservation, and its number may be handed
to the agent's own group. Where that matters, the operator's own cleanup is the fix:
remove the files of the deleted account, or take the number out of use before the
account is created. A scope that is **not there** is nothing to read; a scope that is
there and **cannot be read** — an unreadable directory, a file whose ownership cannot
be read — is a **refusal**, before the first write, and never a guess: a reservation
made from a half-read scope would call a leftover number free.

An entry that **vanishes** while the scope is read — a directory deleted between the
moment it was stat'ed and the moment it was walked — gets the answer of a scope that is
not there: it is **skipped**, not refused. There is nothing left there to own anything.
The refusal is for a scope that is **there** and cannot be read.

An **adopted** account keeps the uid it has, and a private group that already exists
keeps its gid: nothing is reserved, and nothing is scanned, for a group this apply is
not going to create.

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
| read-only paths | granted like an SDK: `rX` on the tree, probed by the kernel in `check` for read and traverse — not for an executable, a data resource has nothing to run |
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
nothing of it comes back; the approved resources — the SDK, the toolchain — live under the
shared root, outside the home, and stay visible, read-only — see [Filesystem visibility](#filesystem-visibility). A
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
| cleanup | nothing to clean up: no state file, no lock, no daemon. `run` holds no lock and writes nothing |
| restart | the **caller** owns the restart. The tool never respawns anything: a supervisor that wants a restart policy runs `agent-account run` again |

## Filesystem visibility

The ACL layer decides what the agent may **access**. It does not decide what the agent may
**see**, and the difference is not academic: the developer's home carries **no** grant for
the agent — not even a traverse bit — so a mode-0644 dotfile in it is already out of
reach, but a filesystem *view* is what makes the whole home gone rather than merely
unreadable. `run` therefore builds a **mount namespace** for the agent: the developer's home
is an empty tmpfs, and nothing of it comes back — the approved resources live under the
**shared root**, outside the home, and stay where they are, read-only.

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

### What this issue changed in the namespace, and what it did not

The namespace is not a second enforcement layer, and this issue did not make it one. What
changed here is the **mirror** of the ACL layer's decision, and nothing else:

- the developer's home carries no grant for the agent any more, so nothing inside it comes
  back into the namespace — the approved resources live under the shared root, outside the
  home;
- a root inside the developer's home is refused, because the opt-in that used to bring it
  back (`--allow-in-home`) is gone together with the traverse grant it paid for.

The mechanism is untouched: the same Bubblewrap mount namespace, the same `--ro-bind` of the
approved read-only paths, the same `--bind` of the writable trees, and the same refusals.
Runtime namespace *enforcement* — the sandbox itself, and the question of what else it should
hide — is tracked separately and is not this issue's business.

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
the ACL layer is the authority on what the agent may change: it must be a git worktree, and
it must not be inside the developer's home — the ACL layer refuses such a root outright,
because reaching it would mean traversing the home, and the opt-in that used to bring it
back is gone with the grant it paid for. A tree that **contains**
the developer's home is refused for the same reason the home itself is: the writable bind
is mounted *over* the tmpfs that hides the home, so the home would come back with it —
visible, and writable. Measured: with a tree containing the home bound writable, the
developer's secret was readable inside the namespace; the refusal keeps it invisible. A tree the ACL
layer's **rules** would refuse — one that is not a git worktree, the developer's home
itself, one inside the home, or one that contains it — is **not mounted writable**: a plan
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
| systemd `ProtectHome=` / `InaccessiblePaths=` / `BindReadOnlyPaths=` / `ReadWritePaths=` | NO-GO | the contract fits well, but these are **unit properties**: reaching them means a transient unit in the **system** manager, which means root, which means a new root-owned helper and a new sudo rule for the developer. The agent has no login session, so there is no user manager to ask either |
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
| `agent_isolation.artifact` (the preparation component) | invoking user (`$SUDO_USER`) | build the wheel from the checkout with `uv build --wheel`, without root build hooks, refuse anything that is not exactly the expected artifact, report the digest of the bytes it validated and the digest of the Ansible requirements it read out of that wheel |
| `uv export --frozen --format requirements-txt --no-emit-project --no-dev` | invoking user (`$SUDO_USER`) | export the committed lock as hashed requirements (artifact hashes included). `--no-dev` keeps the development-only tools — `ruff`, `import-linter` — out of the **root-owned** runtime venv, which the elevated half re-executes |
| Path/trust checks, staging, artifact handoff and re-validation, `uv venv`, `uv pip install --require-hashes --no-deps --no-build`, symlink, `chown`/`chmod`, install rollback | root | trusted filesystem and package placement into the install prefix; dependency artifacts are verified against lock hashes |
| `ansible-galaxy collection install` | invoking user (`$SUDO_USER`) | install collections without executing artifact code as root |
| Post-install `python -I -c ...` / `ansible-playbook --version` checks | invoking user (`$SUDO_USER`) | verify installed artifact without executing it as root |

The installer resets `PATH` to a known-safe value before privileged operations and resolves
`uv` from that PATH. It refuses install roots whose existing path components are not
root-owned or are group/world-writable. For paths that do not exist yet, it validates the
nearest existing ancestor before creating directories.

**Artifact and dependency trust boundary:** the wheel is built from the trusted checkout
by the invoking user, so the checkout can influence the installed artifact. Root does
not execute build hooks or artifact verification/collection-install code during
installation, but a compromised wheel is still a compromised install. The preparation
itself is `agent_isolation.artifact`: it runs as the invoking user (it refuses to run
as root), builds into a directory of its own so a stale wheel cannot be selected, and
accepts the result only if exactly one regular file is there and its name and version
match the project metadata. It also reports the digest of the bytes it validated.
Refusing to run as root is decided from the uid map, not from the
effective uid alone: a user namespace maps its own uid 0 onto a uid of its parent namespace,
so the parent's uid 0 says nothing about the host — a chain of namespaces of any depth can
map a uid onto the host's uid 0. The kernel prints a uid map in the terms of the process
that reads it, so the outer field of a map is the id in our own namespace
that stands for a host id (4294967295 means the host's uid 0 has no id here). Our own map
(`/proc/self/uid_map`) settles the common case on its own: a single line covering every id
maps our ids onto the host's ids one to one, and the host's uid 0 is then our uid 0 — pid 1
is not consulted at all. Inside a user namespace the host's own map is read through pid 1,
and believed only when it is such a map: its outer field is then the id in our namespace
that stands for the host's uid 0. That one number covers the whole chain: if the host's
uid 0 has no id in our namespace, no
process in it can be host root; if it has one, that id is the host's root and the build is
refused exactly when its effective uid is that id. That comparison is made for every
effective uid, not only for uid 0: the id that stands for the host's uid 0 may be any
of ours, and it carries the host's root privileges just the same. A map that cannot be
read, cannot be parsed, does not look like the host's own map or disagrees with our own
map about the ids we have fails closed.
`install.sh` starts it as a file of the trusted checkout in isolated mode
(`python3 -I`), so neither `PYTHONPATH` nor a package of the same name in the current
directory can replace the component.
`install.sh` does not take that path on trust — it canonicalises it, refuses a symlink
or anything outside the staging directory, and then copies the artifact into a
root-owned directory the invoking user cannot write to. The copy must match the
reported digest and is the only thing root installs: the builder owns the directory the
wheel was built in and could otherwise replace it between the checks and the
privileged install. The copy opens the source without following a symlink and without
blocking, so a FIFO put in place of the wheel cannot hang the privileged install. That
copy needs GNU coreutils `dd` (`iflag=nofollow,nonblock`, `oflag=nofollow`); a `dd` that
does not support them fails the copy, and the installer stops rather than copying the
file the unsafe way. The size of the artifact is not under the installer's control, so
both the preparation and the copy are bounded: the component reads at most 256 MiB of
the wheel into memory, the copy writes at most that many bytes into the root-owned
directory, and a member of the wheel may not expand beyond 16 MiB — a truncated copy
does not match the reported digest and is refused. The
Ansible requirements are read out of the validated wheel and
reported with their own digest; the protected copy of that sidecar must match it as
well, so the manifest the collections are installed from is the one the artifact
carries and cannot be swapped in afterwards. Dependency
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

An `apply` that cannot journal the sudoers file leaves the host in a state a human has
to finish: the file is moved aside into a **private directory of its own** —
`<sudoers-dir>/.agent-isolation-taken-back.<random>/entry`, a directory of mode `0700` whose
name carries a dot, so sudo ignores it in an include directory — and the error names that
path. Look at it before doing anything — it is either this tool's rule (the install did not
take, and the file can go) or somebody else's file (move it back by hand). The removal of
such a file is not durable across a crash unless the directory could be synced, and the error
says whether it was; when it could not be, re-check the path after a reboot rather than
trusting the message alone.

A file that was **replaced** while the install was in flight is never removed, even
when it holds exactly the same rule: the tool removes the file it wrote — the same
device and the same inode, read from the descriptor it wrote the rule through — and puts
anything else back where it was.

An `apply` whose **installed file was taken over** — somebody else's file took the name of
the temporary file between the check of that name and the rename that installs it — does
not install the rule at all. The file that landed is moved out of the include directory into
the same kind of private place (`<sudoers-dir>/.agent-isolation-taken-back.<random>/entry`),
no claim is written, and the error says so: the directory where sudo reads the rule holds
no file that was not validated. That file is not this tool's to remove — look at it and move
it back by hand.

If such a file cannot be moved out of the include directory at all — no private place could
be made and no name of its own could be given — the error says **UNRESOLVED**: a file nobody
validated is still where sudo reads it, and only the operator can end that. Remove it by hand
before running the tool again.

The same is true when the file is taken over *after* the rule was installed: the ownership
claim is taken back, so the journal never claims a file this script does not own.

### The name of its own: a move that lands on a free name

When no private place can be used, the foreign file is moved to a name of its own —
`.<name>.not-ours-<pid>-<n>` in the same directory, with a dot in it, so sudo ignores it
there. That move is `renameat2(RENAME_NOREPLACE)`: it lands on a name that is **free**, and
it is ONE kernel call, so the file is never under two names at once and a name taken in the
meantime is never replaced — the tool's own placeholder is not needed at all, and a
substituted destination is preserved rather than overwritten. If the kernel offers no such
move, the file is **not** moved: the tool refuses instead of replacing something.

The move counts only when the identity of the file can be read before it and after it and
the two are the same. A file whose identity cannot be read before the move is not moved at
all — the error says it cannot be identified and tells the operator to look at it — and a
file whose identity cannot be read after the move is left where it landed, with the refusal
saying **UNRESOLVED**. Nothing is removed in either case.

The same is true when a file takes the name of the foreign file **while it is being moved**:
the move cannot destroy anything, so that file is put back where it was, the move is refused,
and the error says **UNRESOLVED**. Nothing of somebody else's is lost either way.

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
write, so a hand-edited entry comes back byte for byte.

## Supported interface

The CLI is the contract. Everything on this list is stable; anything else is internal.

```
agent-account [OPTIONS] apply    [ROOTS...]
agent-account [OPTIONS] check    [ROOTS...]
agent-account [OPTIONS] plan --project DIR
agent-account [OPTIONS] run -- COMMAND [ARGS...]
agent-account [OPTIONS] rollback [ROOTS...]
```

| Option | Meaning | Default |
|---|---|---|
| `--dev USER` | the interactive developer | `$SUDO_USER`, then the caller |
| `--agent-user NAME` | the account to create or adopt | `agent` |
| `--agent-group NAME` | the collaboration group | `agent-dev` |
| `--toolchain-root PATH` | the host-managed directory the shared toolchains live in | `/opt/agent-toolchains` |
| `--sdk-dir PATH` | a **required** read-only SDK: absolute, or relative to the shared root | none (skipped) |
| `--toolchain PATH` | a **required** read-only toolchain: absolute, or relative to the shared root; repeatable | none (skipped) |
| `--optional-toolchain PATH` | a read-only toolchain that may be absent; repeatable | none (skipped) |
| `--project DIR` | the project whose manifest is read and resolved against the root-owned host policy | none (no manifest, nothing changes) |
| `--dry-run` | print the plan, change nothing | off |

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
`--agent-group sing-dev --toolchain-root /opt/agent-toolchains --sdk-dir Android/Sdk
--toolchain mise --toolchain bin`, against the shared root that holds those directories;
a plain host passes none of them and gets the account, the worktree grants and the
sudoers rule alone.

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
- The developer's home is closed to the agent. A host that provisioned a toolchain under
  the home has to move it under the shared root (`--toolchain-root`, default
  `/opt/agent-toolchains`) and pass `--toolchain`/`--sdk-dir` for it; `--allow-in-home`
  and a root inside `$HOME` are refused, because reaching either would mean traversing
  the home. `apply` on a host provisioned by an earlier version removes the old
  `user:agent:--x` entry from the home, and `rollback` restores the ACL the host had.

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
  acl.py            ACL reading (from the kernel's xattr), mask policy and the grant calculation
  state.py          State, the atomic store, its lock, and the Journal
  artifact.py       the wheel preparation the installer runs as the invoking user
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
tests/test_kernel_acl.py      the boundary, answered by the kernel in a user namespace
tests/test_ansible_acl.py     the declarative ACLs, matched against the kernel's answer
tests/test_artifact.py        the wheel preparation: selection, validation, refusals
tests/test_install_sh.py      install.sh, with root operations shimmed
tests/test_container_install.py  install.sh end to end in a container (opt-in, fast)
tests/test_vm_install.py      install.sh end to end on a booted VM (opt-in, authoritative)
tests/vm_harness.py           the cloud-init/KVM harness that suite uses
install.sh                    the root-owned install
```

Dependencies point one way: `cli` → `bootstrap` → the four workflows → the
infrastructure leaves (`acl`, `state`, `git`, `ansible`) → `accounts` → `config`,
`runner` → `errors`. `pyproject.toml` states that as Import Linter
contracts and
`uv run lint-imports` fails when an arrow points backwards, so a workflow cannot
quietly reach for the CLI and nothing below the composition root can import Click.
`artifact` sits outside that graph: it is the installer's preparation script, not
a module the package imports. It imports the standard library alone and is
executed as a file, so it imports nothing of the package either — the Import
Linter layers keep it in the bottom row precisely to forbid that import.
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
