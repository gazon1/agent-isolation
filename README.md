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
| ACLs | **nothing** on the developer home — no traverse bit, no read bit; `rX` + default `rX` on the shared SDK and the shared toolchains; `--x` on the explicitly approved directories on the way to them; `rwX` + default `rwX` on authorized worktree roots and the shared Git directory |
| sudoers | one rule, and it is the **developer's**: re-execute `/usr/bin/env` AS `agent`. The agent holds no sudo right at all |
| the shared `heavy` pool | one directory the developer and the agent both lock in, and a slot budget both of them count against — see [The shared `heavy` pool](#the-shared-heavy-pool) |
| the `agent` user manager | the account **lingers** (`loginctl enable-linger agent`): a system account has no manager of its own, and the scope that owns a session lives in it — a session nothing owns cannot be terminated as a unit. `apply` enables it and waits for it to answer, and **refuses** when it does not: a successful `apply` means the account **lingers** — the marker systemd keeps is read back — and its manager **really creates a scope**, the very thing the launcher does, asked the very way it asks it. A socket is not an answer: a manager that died leaves its socket behind. The wait is a CEILING, not a hope: it lasts 15 seconds, and every probe is given the time that is LEFT of it, so a `sudo` or a `systemd-run` that never answers cannot keep `apply` waiting past the deadline it promised — a probe that does not answer in time is a failed attempt, not a crash. The refusal takes nothing back: the account, the grants and the journal stay, so another `apply` or a `rollback` continues from there (the manager may be starting slowly); `check` is the verdict on a manager that is not there; `rollback` stops it and takes the lingering back **when the apply is what enabled it** — the lingering an account had before the apply is recorded, and a rollback restores exactly that: an account that already lingered keeps its lingering and its manager, because a rollback undoes what the apply did and not what it found. A baseline that was **never recorded** is a refusal to remove the account: nothing can confirm that the account would be back the way it was, so the account stays, the journal stays, the command exits non-zero, and the lingering is restored by hand |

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

**`X` is `x` on a file that is ALREADY executable, and `r` on one that is not.** POSIX
(`acl(5)`) says so, and `setfacl` does it: on a **regular file** the `X` of `rX` means
*execute* when the file carries an execute bit for **somebody** — the owner, the group
or the other — and *read* when it carries none at all. A **directory** always gets `x`,
because a directory nobody may enter is of no use. So `rX` on a toolchain means
"read everywhere, and execute on the programs" — and the tool measures the mask it is
about to write against the mode the file really carries, so a grant that would widen an
executable file is seen as the widening it is, and is refused.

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
| `capabilities.<name>.devices` | absolute **device nodes** under `/dev` the agent may open — and the agent has to be able to open it, see [the devices](#the-devices-a-capability-the-agent-has-to-have) |
| `capabilities.<name>.settings` | environment variables the host fixes for the agent (a name and a literal, never an expansion). The pool's own variables — `HEAVY_DIR`, `HEAVY_POOL`, `HEAVY_SLOTS`, `HEAVY_HELD` — may not be set here: they are the launcher's, and a policy that set one would move the agent off the shared budget. `PATH` may not be set here either: the executable check is made against the PATH the launcher builds, and the command runs with THAT one — a capability declares the executables it grants, and the launcher builds the PATH from them |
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

**A policy this reader cannot INSPECT is not an absent policy.** The question "is there a
policy here?" is asked with `lstat`, and only a file that is genuinely **not there** is the
no-limits default. Every other error means "I could not look", and the answer to "what do
the host limits say?" is then "I cannot be told" — which is a **refusal**, never a green
light: a policy under a directory the developer may not traverse used to look exactly like a
host that declares no limits, and the agent ran **uncapped**. A cap that cannot be read is a
cap that cannot be applied, and the agent is not launched without one.

### What the resolved plan does

`agent-account plan --project DIR` prints the plan the two documents resolve to, and
that plan is what both halves of the tool use:

| Plan half | What it changes |
|---|---|
| read-only paths | granted like an SDK: `rX` on the tree, probed by the kernel in `check` for read and traverse — not for an executable, a data resource has nothing to run |
| the project tree | the only path the manifest may have written; the write itself comes from the operator's own roots, see below |
| executables | the agent's `PATH` becomes the directories of the approved executables (plus the operator's own toolchain directories), and the system directories are gone |
| settings | appended **last** to the environment, so the root-owned policy wins over what the tool would have chosen on its own — except the pool's own variables, which the policy may not set at all (see [the agent's side](#the-agents-side-and-what-it-refuses)) |
| devices | recorded in the plan and bound into the namespace with `--dev-bind`; the ACL layer does not enforce them — device access is host-enforced, and the plan documents it rather than pretending to grant it. A device the agent cannot open is a **refusal**, not a note: see [the devices](#the-devices-a-capability-the-agent-has-to-have) |

**`PATH` is not an execution boundary.** The approved executables narrow what the agent
*finds*; the filesystem ACL is what decides what it may *run*, and a command the agent
knows the path of is still reachable if the ACL allows it. An empty executable list is
not a deny-all either: it means the resolved plan carries no executables — the manifest
named no capability that has any — and the system `PATH` stays as it was.

### The devices: a capability the agent has to have

`--dev-bind` makes a node **visible** inside the namespace; it grants **nothing**. The
access decision is the host's, applied to the agent's real uid and groups — measured on
this host with bubblewrap 0.12.0: the same process, outside the namespace and inside it,
got the same answers. `/dev/kvm` (`root:kvm 0660`) opened read-write because the caller
was in the `kvm` group, `/dev/loop0` (`root:disk 0660`) was refused with `EACCES`
because it was not, and `/etc/shadow` was refused inside the namespace too. The namespace
grants no access the host does not, and takes none away.

So a device the agent may not open on the host stays unopenable inside, and a plan that
names one promises a capability the agent does not have. The agent is deliberately kept
out of the privileged device groups (`kvm`, `disk`, … — see `PRIVILEGED_GROUPS`), so a
device only a member of one of those may open is one the agent cannot have.

**The rule is the kernel's own, and the ACL is part of it.** The mode's owner/group/other
bits are only the *whole* of it: a path that carries a POSIX ACL is decided by the ACL's
entries — a **named** entry for the user, a named entry for one of the groups, and the
**mask** that caps the group class (the owner's own entry is not capped by it). So the
answer is read from the mode **and** from `system.posix_acl_access`, through one
descriptor, so the two cannot describe two different objects.

**A device capability means the node can be opened read/write.** A node the agent may
only read is a node it cannot use the way a device is used — `/dev/kvm` opened read-only
is not a hypervisor — so a plan that promises it promises half a capability. `run` and
`check` ask the same question, and ask it the same way.

Two refusals, and both are refusals rather than notes:

- `run` refuses the launch when the plan names a device the agent cannot open
  read/write — the kernel's own rule, applied to the agent's uid and groups;
- `check` asks the kernel, **as the agent**, with `test -r` **and** `test -w`, and
  **fails** — or reports **UNVERIFIED** when the transition does not work — the same
  question, measured rather than predicted.

The two ways out are the operator's: drop the device from the root-owned host policy, or
make the node openable **read/write** by the agent on this host — with the mode bits, or
with a POSIX ACL entry for the agent on that one node (`setfacl -m u:agent:rw <node>`).
The tool does not put the agent into a device group to make a plan work: a group
membership is exactly what the boundary refuses.

A path under `/dev` that is not a **device node** is refused as well: `--dev-bind` binds
what the path resolves to, so a path that points at an ordinary file would put that file
into the namespace.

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
| a host policy this reader cannot inspect (a path it may not look at) | "I could not look" is not "it is not there" — an unreadable policy is a refusal, and the agent is not launched uncapped |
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
| the admission step | between the environment and the namespace, the launch is re-checked **as the agent** — a refusal here (exit code `2`) happens before the sandbox exists, so nothing of the session is left behind: see [The commitment is made INSIDE the transition](#the-commitment-is-made-inside-the-transition) |
| failure after the hand-over | `sudo` is running, so its own message and exit code are the honest answer; the tool does not translate them |
| termination | `SIGINT`/`SIGTERM` reach the **foreground process group**, so the processes in that group die with the launcher; a descendant that made a POSIX session of its own (`setsid`) is outside that group and does not — the FULL cancellation is `agent-account session <id> --stop` (or `--kill` for the hard stop), which ends the scope, and the cgroup with it |
| the process tree as a unit | the whole session is one systemd scope (`agent-session-<id>.scope`) in the **agent's own** user manager, and `agent-account session <id> --stop` (or `--kill`) terminates the tree as a unit — and reports whether the tree is really gone afterwards. A host that cannot hold a scope is refused, limits or not — see [Resource limits](#resource-limits-systemd-cgroups-and-the-scope) |
| cleanup | nothing to clean up: no state file, no lock, no daemon. `run` holds no lock and writes nothing |
| restart | the **caller** owns the restart. The tool never respawns anything: a supervisor that wants a restart policy runs `agent-account run` again |

## The external process-runner contract

`run` is a non-interactive **process runner**, and an external client — a supervisor, the
desktop application, `pi-afk-runner` — may use it as one. This section is the contract:
what the client passes, what it gets back, how it cancels, and what it may not assume.
Nothing in it opens a second way in: `run` stays the only supported transition.

The launcher's capabilities are advertised as versioned JSON, not by parsing help text:

```console
$ agent-account capabilities
{"capabilities":{"invocation_registry":true,"session_id_before_command":true},"launcher_version":"0.1.0","version":1}
```

`invocation_registry` means `run --invocation-id` + `agent-account invocation <id>` are
available (the durable recovery path for issue #87, capabilities schema version 1). A client
that does not see it keeps the fail-closed behavior.

### What the client passes

| What | The contract |
|---|---|
| the command | an **argv vector**: `agent-account run --project DIR -- CMD [ARGS...]`. No shell is involved, so nothing is word-split, globbed or interpreted; a client that wants a shell asks for one by name (`-- /bin/sh -c '…'`) |
| the session | the client does **not** name it: the launcher mints the id — 32 lowercase hexadecimal characters — and it is published on a line of its own (`agent-account: session: <id>`) **by the admission step, from inside the scope** — so the id the client is given names a session that exists. A client that could name the session could hand the same name to two launches, and a name that names two sessions stops the wrong one. The client keeps the id it is given, and that id is the ONLY handle it needs afterwards |
| the invocation id | optional: `--invocation-id ID` names the host's launch attempt. The launcher records `invocation_id -> session_id` durably **before** the transition (in `$XDG_RUNTIME_DIR/agent-isolation/invocations/` by default, override with `AGENT_ISOLATION_INVOCATIONS_DIR`), so a host that crashed before it wrote the published session id down can recover it with `agent-account invocation ID`. Reusing an invocation id is refused. |
| the project | `--project DIR` names the ONE authorized worktree the launch is for. It is the tree the manifest is resolved against, and the launch refuses a project the host policy does not authorize (exit `2`) |
| the working directory | the effective cwd is the **caller's own directory when it is inside a tree this launch may write**, the first such tree otherwise, and `/` when there is none. A client that selects a project therefore starts the launch **with its working directory inside that project**: the cwd is then the project's own path, and it is visible inside the namespace **at that same path**, because the project tree is bound there. MEASURED on this host: `run --project /tmp/probe-wt -- pwd` from `/tmp` printed `/tmp/probe-wt`, and from `/tmp/probe-wt/sub` printed `/tmp/probe-wt/sub` — with the project's own files listed inside the namespace |
| the environment | the launcher **builds** the environment — `env -i` plus the names the host policy fixes — and the command inherits that. The **PATH** in it is the launcher's own: the executable check is made against the PATH the launcher builds, and the command runs with THAT one — so the host policy may not set a PATH of its own (see [Descriptors are refused](#descriptors-are-refused)). There is deliberately **no** environment passthrough: a client cannot add a variable, and a token in the caller's shell cannot reach a descendant |
| the descriptors | **refused** — see [Descriptors are refused](#descriptors-are-refused) |

### What the client gets back

- **stdio is transparent.** The command's stdin is the client's stdin, and its stdout and
  stderr are the client's own. The launcher's own lines — the isolation mechanism, the
  scope, the trees it could not write — go to **stderr**, so a client that reads stdout
  reads the command's stdout and nothing else.
- **the exit status is the command's own.** The launcher does not translate it. MEASURED on
  this host: `run -- /usr/bin/id -u` printed `1001` and exited `0`;
  `run -- /bin/sh -c 'exit 7'` exited `7`; a piped stdin reached the command and came
  back on stdout.
- **a failure BEFORE the hand-over is the launcher's own refusal**: exit code `2`, a
  named cause, and **nothing** left running — no scope, no process.
- **a failure AFTER the hand-over is the command's**: `sudo`'s message and exit code are
  the honest answer, and the tool does not translate them.

### Cancellation: the scope is the authority

The session's whole process tree is one systemd **scope** — `agent-session-<id>.scope` —
in the **agent's own** user manager, where `<id>` is the session id the launcher minted and
printed. The scope holds the **cgroup**, so the cancellation reaches every
descendant: a descendant that made a new POSIX session of its own (`setsid`) is still in
the cgroup and dies with it. A POSIX process group is not enough — the launcher hands over
to a child that may have left the group, and a group would leave that child running.

The client asks through the supported verb:

```console
$ agent-account session <id>          # -> running | stopped | unknown
$ agent-account session <id> --stop   # stops the scope, then reports the state AFTER
$ agent-account session <id> --kill   # kills the scope outright, then reports the state AFTER
```

`--stop` exits `0` **only** when the cleanup is confirmed: the scope is gone, so nothing
of that session is left running. The verb's own exit code is never the answer, and
neither is the state **before** the stop — a scope that held the workload a moment ago
says nothing about the tree that is there now. **Only the state after the stop is
evidence**, so that is the one the verb asks for and the one it reports. `unknown`
(exit `3`) means the manager could not be asked, or answered something the tool cannot
read: unknown is **never** `stopped` and never a success.

**`--stop` is graceful, `--kill` is the hard stop.** `--stop` asks the scope to end: the
processes get `SIGTERM`, and the scope's own stop timeout (`TimeoutStopSec` — the
agent's manager default is 45 s) decides how long they may take to leave. `--kill`
asks nothing: `SIGKILL` to **every** process in the scope at once — no signal to
ignore, no timeout to wait for. MEASURED in one experiment on this host: the
scope-wide kill took **0.06 s**, where the graceful stop of the same scope took the
manager's whole **45 s** and had to end in the manager's own kill anyway. That is
what the two experiments measured — it is not a promise about any host's timings.

**THE CONFIRMATION IS THE SAME FOR BOTH, AND IT IS THE ONLY ANSWER.** The verb acts
first and asks the scope afterwards, until it says `stopped` (or `unknown`), for **2 s**
at most. `unknown` is never `stopped`: a manager that could not be asked has
confirmed nothing, so the answer is `unknown` and the exit code is `3`. A scope that
holds no processes is already stopped, and it is reported as it is **without a kill** —
which is what makes `--kill` safe to repeat. A kill that **failed** is a failed
operation, not a cleanup: it is `unknown` too, even when the scope happens to be gone
afterwards. The kill's exit code is not the **success** criterion — a `0` proves
nothing, and only the state after it does — and a **failed** signal is not a success
either: the operation that could not confirm what it did reports `unknown`.

**THE HARD STOP IS BOUNDED, AND THE BOUND IS THE DEADLINE.** The question asked before
the kill and the kill itself share one **5 s** budget. The question is asked inside
the transition into the agent (`sudo --user=agent -- env -i … systemctl --user …`), so
the process that answers it runs as the **agent** — and the developer cannot signal
it. So the command carries a bound **of its own**: the caller's **absolute deadline**,
written in the host's monotonic clock, and the command is told to stop (`SIGTERM`) and
then killed (`SIGKILL`) before that deadline is spent. The deadline is absolute and not
a duration, so whatever the transition costs is spent **inside** it instead of being
guessed at before the command is even started. A question that cannot be given a
bound is **not asked at all**: a destructive command that nobody confirmed is worse
than no command.

**WHAT THE BOUND GUARANTEES, AND WHAT IT DOES NOT.** It guarantees that the COMMAND is
dead by the deadline, and that the tool stops **waiting** by it. It does not promise
that the verb returns within a wall-clock time: `subprocess` cannot interrupt the
creation of a process, and a process stuck in an uninterruptible sleep can outlive any
wait. And the transition itself may be slow — MEASURED on this host: 0.30 s with a cold
PAM cache, 0.04 s when it is warm — so there are three outcomes, and only one of them
is a cleanup:

| outcome | what it means | what is reported |
| --- | --- | --- |
| the command was **not run** | the deadline was spent before the command started, or no bound could be given | `unknown` (exit `3`) — nothing was sent |
| the command **ran, and was not confirmed** | the question ran out of time, or the transition itself hung | `unknown` (exit `3`) — the tool stops waiting, and the command is bound to the deadline from the inside |
| the command **ran and the scope was checked afterwards** | the state after the operation proves the tree is gone | `stopped` (exit `0`) |

**WHAT THE BOUND NEEDS FROM THE HOST.** Two things, inside the transition: **GNU
coreutils `timeout`** — the tool that stops the command and then kills its process
group — and **`/usr/bin/python3`**, which reads the monotonic clock the deadline is
written in and hands `timeout` what is left of it. The host is asked whether it can do
this, not whether the files are there: a `timeout` that is not coreutils' cannot bound
a command, and then the kill is **not sent at all** (`unknown`, exit `3`). The python
is the host's own: `install.sh` refuses to install the tool without `/usr/bin/python3`
(it builds the venv from it), so a host that has the tool has it. The host is asked
**when a bound is wanted**, not when the tool starts: a command that only prints a
report asks the host nothing. And the ask is given **what is left of the deadline**:
the probe runs two commands, and it may not take more than the question it was to
enable — so a host that cannot be asked in time is a host that cannot bound, and
nothing is sent.

**THE BOUND IS ABOUT THE COMMAND, NOT ABOUT A TREE.** `timeout` escalates to the kill
only while the command it watches is still running, so a descendant that ignores the
stop can outlive it. Ending a whole tree is the **scope**'s job:
`systemctl kill --kill-whom=all` reaches every process the unit holds, the descendant
that made a POSIX session of its own included.

The hard stop reaches the same tree as the graceful one and one step further: it is
sent to the **cgroup**, so a descendant that made a POSIX session of its own (`setsid`)
and ignored `SIGTERM` dies with it. One scope, the agent's own manager, nothing outside
that session touched. The two stops are **not** interchangeable: asking for both is
refused (exit `2`) rather than guessed at.

**THE SCOPE IS CREATED DURING THE LAUNCH**, so the first moments of a session answer
`unknown`: the launch is running and its scope does not exist yet — MEASURED on this
host: 0.77 s between the start of the launch and the scope's existence. A scope that is
not there yet is not a session that is **gone**, so the answer is `unknown` and the
client asks again. That is the whole of the timing rule, and it is a rule because the
other answer would be a lie: `stopped` is the word that means "the tree is gone", and a
client that read `unknown` as `stopped` would report a cleanup that never happened.

The scope that is not there is told from the scope that is gone by the **agent's own
journal**: it remembers the scope that was started (`Started agent-session-<id>.scope`)
and says nothing about a name that never was. A scope the journal remembers and the
manager no longer holds is `stopped`; a scope the journal does not remember is
`unknown`, because it may simply not exist yet.

**The hard stop carries that proof with it.** A scope that was **seen** holding a tree
before the kill is a scope that existed, so a manager that lets go of it afterwards has
ended it: the journal is not asked again, and the answer is `stopped` without it. The
journal stays what it was for — a scope nobody saw. A kill that **failed** is `unknown`
whatever the scope looks like afterwards: a signal that was refused proves nothing.

**Only `not-found` is the journal's business.** `LoadState=loaded` is read for the
state of the scope itself; any other load state (`error`, `bad-setting`, `masked`), a
missing property or an answer that cannot be read is `unknown`, even when the scope
existed before. `TasksCurrent` is the property that **decides**, so an answer without it
is an answer that could not be read: no tasks means no proof, and no proof is never
`stopped`. A journal line proves that a scope *once ran* — it does not prove that
today's answer means the tree ended normally, so a manager that says `error` is never
read as `stopped`.

The **session id** is the client's handle, and it is published on a line of its own —
`agent-account: session: <id>` — so a client that wraps the launcher in a process of its
own (a shell, `uv run`, a supervisor) has the name without parsing the report around it.

**It is published by the ADMISSION STEP, from inside the scope.** The launcher speaks
before the transition, where the scope may still be refused — `sudo` may not run, the
agent's user manager may not answer — and a client that was handed the id of a session
that does not exist has to guess whether to keep polling. Inside the scope the session
exists, and the agent's command has not started yet: so the id is published before the
work begins, and a refusal that comes after that (the admission check itself) still
leaves the client a session it can ask about.

**The invocation registry closes the crash window (issue #87).** A host that names the
launch with `run --invocation-id ID` gets a durable record `invocation_id -> session_id`
written **before** the transition. If the host crashes after the session was published on
stderr but before it wrote the id down, it can recover the session after restart:

```console
$ agent-account invocation ID
{"agent_user":"agent","created_at":...,"invocation_id":"ID","session_id":"...","version":1}
$ agent-account session <session_id> --agent-user <agent_user>         # authoritative systemd state
$ agent-account session <session_id> --agent-user <agent_user> --stop  # only after state is known
```

The record is one JSON file per invocation in `$XDG_RUNTIME_DIR/agent-isolation/invocations/`
(override with `AGENT_ISOLATION_INVOCATIONS_DIR`, an absolute path to a safe per-user `0700`
directory; no `/tmp` fallback). Reusing an invocation id is refused, so one name never points
at two sessions. The registry stores only the stable mapping; **systemd scope state is
authoritative**. After recovery the host must use **both** recovered fields: `session_id` and
`agent_user` (the session is in that user's systemd manager; a non-default agent account will
return the wrong answer / miss the scope if `--agent-user` is omitted).

Treat `unknown` as uncertainty, **not** as `stopped` and **not** as permission to launch a
replacement: the mapping may exist while the scope is not created yet, or the manager may be
temporarily unanswerable. If the original launcher may still be in flight, retry the state
query with a bounded deadline before taking a destructive fallback; if the outcome remains
unknown, stay fail-closed (do not start a second agent for the same invocation). Records are
not auto-deleted (runtime-dir records disappear with the user session); a host may delete a
record only after it has confirmed the invocation is resolved and no recovery is needed. A
host that does not pass `--invocation-id` keeps the previous behavior (session id on stderr
only).

The pid is not the handle: it is the launcher's own pid, and a client that took the pid
of a wrapper instead would name nothing at all.

**The launcher's exit is not the session's end**, and the scope is what says so. MEASURED on
this host: a launcher killed outright (`SIGKILL`) left a descendant that had made a
POSIX session of its own alive, the scope was still `active`, and `session <id>` said
`running` — a client that reads the launcher's exit as "the run is over" would be wrong
about a process that is still there. The stop is what ends it, and it ends the descendant
too.

### Descriptors are refused

A caller may open the executable it means to run and exec THAT descriptor, so the inode
is pinned even when the path is swapped. **That guarantee does not survive this
launcher**: `sudo` closes the descriptors it does not need, `env -i` rebuilds the
environment, and the admission step and bubblewrap are two more boundaries between the
caller and the command. Preserving a documented allowlist end to end would mean four
boundaries to keep and to test, so the contract **refuses** the descriptor instead of
pretending to keep it:

```console
$ agent-account run -- /proc/self/fd/3
agent-account: /proc/self/fd/3 is a descriptor, and this launcher does not carry descriptors: sudo closes what it does not need, and the namespace is built behind it — so the descriptor would name something else by the time the command ran. Run the tool by its absolute path under the root-owned shared toolchain instead.
```

The name is also asked of the **kernel**: the launcher resolves it with `openat2()` and
`RESOLVE_NO_MAGICLINKS`, so the path is walked the way the kernel walks it. A
name that reaches `/proc/self/fd` through a symlink is refused, and so is a name that
reaches it the long way round — a link to `/proc/self/fd` followed by `../fd/66` is a
descriptor, and no textual normalization may call it an ordinary path. The plain
spellings (`/proc//self/fd/3`, `/proc/self/./fd/3`) are caught by the TEXT of the
name as well, because the kernel's own answer to a magic link is the FILE behind the
descriptor, not the name that spelled it.

**The syscall number is per ABI, and an ABI without one is refused.** `openat2` is 437 on
x86 and on the architectures that take their numbers from the asm-generic table, but not
everywhere: the MIPS tables count from 4000 (o32), 5000 (n64) and 6000 (n32), and Alpha has
a table of its own. The launcher looks the number up for the architecture it runs on, and
refuses an architecture whose number it does not know — because a wrong number is not a
failed syscall, it is another syscall.

**A bare name is a PATH lookup, and the PATH is checked too.** `run -- make` does not
name a file: `execvp` walks the `PATH` the agent is given, and the first element that
carries the name is the file that runs. So the launcher asks the kernel about every
candidate that agent's own `PATH` holds, in that order, and a candidate that is a
descriptor — or that the kernel could not answer about — refuses the launch. A candidate
that is not there is skipped, exactly as `execvp` skips it; a candidate that is not
KNOWN is not, because "not known" is not "known not to be", and a `PATH` the command may
reach is a `PATH` the launch has to be able to vouch for. The refusal names the
candidate, so the caller sees the file that was refused and not only the name it typed.

**The check FAILS CLOSED, on purpose.** `execvp` would stop at the FIRST element of the
`PATH` that carries the name, so a descriptor in a LATER element is a file this command
never reaches — refusing it anyway is a POLICY, not a hole: the agent may put a file of
its own into a directory it may write, and the launch cannot know what it will put there
later. So a `PATH` that holds a descriptor anywhere refuses the launch, even where the
command would have run something else today. It is the conservative side of the promise:
the launch vouches for the whole `PATH` it hands over, not only for the element the
command happens to pick.

**The check is made against the HOST's view, and that is the whole of the promise.** The
command runs inside a mount namespace, and the namespace is not the host: it has a
private `/tmp`, a fresh `/proc`, an empty home where the developer's home was, and the
approved trees bound at their own paths. A name that resolves on the host may therefore
resolve to a DIFFERENT file inside — and the check cannot see that, because the
namespace does not exist yet when it runs. What it does promise is narrower and true:
the HOST's resolution of the name crosses no magic link.

**The check is PRELIMINARY, and it is not a security boundary.** It says what the NAME
resolves to AT THE MOMENT it is asked: the kernel opens the name with `O_PATH`, the
launcher reads the answer and closes the descriptor again. Nothing keeps it, so the file
that RUNS is resolved a second time — by `execvp`, after `sudo`, the admission step and
bubblewrap — and a name in a directory the agent may write can be swapped in between. The
promise is therefore about the name and about the moment: `the name was not a descriptor
when it was checked`. It is NOT `the file that runs is the file that was checked`, and
keeping THAT promise would mean carrying the descriptor through four boundaries, which
this contract deliberately does not do. What the check is for is narrower, and is the
thing this tool exists to prevent: a descriptor is refused as the INPUT executable. A tool the
caller has to TRUST is run by absolute path under the root-owned shared toolchain, where the
agent cannot swap the name — that is the way out of this window, and it is a way out of the
others too.

**The name is walked where the command will run.** The agent does not start in the
developer's own directory: it starts in the tree the project names, and a RELATIVE name
is resolved against THAT directory. So the check resolves the name against the same
directory the namespace hands to `--chdir`, and the two cannot drift: a developer who
launches from `/tmp` while the worktree holds `alias -> /proc/self` would have
`./alias/fd/1` resolved against `/tmp` — a name that is not there — while the command,
starting in the worktree, walks the magic link. The base is the same path inside and
outside the namespace, because bubblewrap binds every writable tree at its own path.

**Three answers, because "not a descriptor" is not one answer.** The kernel resolved the
name (a path); the name is not there (`ENOENT`, `ENOTDIR` — also a path); or the
kernel could not TELL. The third **refuses** the launch: `EPERM` may be a seccomp
filter refusing `openat2` itself, `EACCES` is the DEVELOPER's permission while the
command runs as the agent, whose credentials differ — and "I could not ask" is not "no",
so the check fails CLOSED. That refusal says what the kernel answered and does NOT call
the name a descriptor: a refusal about the wrong thing sends the caller looking for a
descriptor that is not there.

**`ELOOP` is not always a magic link.** It is also what a symlink loop answers, so the
kernel is asked again without the refusal of magic links: a name that resolves then
crossed a magic link (and names the descriptor it crossed), while a name that loops
again is a path the kernel could not resolve SAFELY. Both are refused; only the first is
called a descriptor.

The alternative is named, and it is the honest one: a client that needs an executable it
can trust runs it **by absolute path under the root-owned shared toolchain**
(`--sdk-dir`, `--toolchain`), which is root-owned and read-only to the agent and needs
no descriptor. The refusal is about the *descriptor*, not about the path: an ordinary
command such as `run -- ./gradlew build` is unchanged.

### What the contract deliberately does not include

- no daemon, no job manager, no long-running supervisor API, no ACP client and no second
  sandbox: `run` is an exec-style launcher, and the **caller** owns the restart.
- no arbitrary environment passthrough, and no manifest that can pass raw paths, bubblewrap
  arguments or systemd properties: a manifest names host-approved capabilities, and the
  root-owned host policy is what decides.
- no unit names and no systemd properties: the client names a **session id** and nothing
  else, so it cannot widen a scope or set a limit it was never granted.

### The handle is an id, not a pid

A pid is a name the kernel hands out again, so a session named after a pid could be
stopped through a handle that has come to mean a **different** session. The scope is
named after the session id instead — 32 lowercase hexadecimal characters, minted by the
launcher and **practically unique** (`uuid4` is random, not a proof) — so the only thing
that answers to an id is the session that was given it. The pid is not lost by this: it
stays in the launch's report as **diagnostic** information about where the session came
from, and it is simply not what the client names.

The client does not get to name the session: the launcher mints the id, and the admission
step publishes it from inside the scope. A client that could choose the name could hand
the same name to two launches, and the stop would land on the wrong one — so the name is
minted where it is minted once.

The limit that is left is the obvious one: there is **no lookup**. An id a client did
not write down cannot be asked about later — the tool keeps no registry of sessions, and
that is deliberate: a registry is state that outlives the session, and `run` writes
nothing.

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
| the **runtime baseline** — the executables, the libraries, and the named host files | `--ro-bind` of every path in the baseline, resolved through its symlinks |
| a **fresh procfs mount** — the files are the sandbox's own, the process list is still the host's | `--proc /proc` (a new procfs **mount**, *not* a PID namespace — every host process stays visible) |
| a private `/tmp` | `--tmpfs /tmp` |
| the developer's home, **empty** | `--tmpfs <dev home>` |
| the SDK and the toolchains, **read-only** | `--ro-bind` of every approved read-only path |
| the project tree, **read-write** | `--bind` of every path the plan grants for writing; otherwise of the tree the launch is for |
| the Git common directory, **read-only** | `--ro-bind` — the same `r-x` the ACL layer grants it |
| `objects`, `refs`, `logs`, `worktrees` | `--bind` — the four directories git genuinely writes |
| `config` and `hooks` | `--ro-bind` — writing `config` picks `core.hooksPath` |
| the agent's own home, **read-write** | `--bind` |
| `/dev`, and the devices the plan names | `--dev /dev`, `--dev-bind` — a device is only *visible* there; the host's own rule (the mode's bits **and** the POSIX ACL entries) decides whether the agent may open it read/write, and a plan that names one the agent cannot open is refused |

Outside the developer's home the host filesystem is **not** visible: the namespace is the
**system** the agent runs on, and nothing more. The runtime baseline is a list of named
paths — the executables and the libraries they are linked against, the loader's cache and
configuration, the name service's two databases and its configuration, the resolver's and the
hosts' configuration, the time zone, the machine's identity, the certificate store, and the
service and protocol names — and a path that is not named is not in the namespace at all.
`/etc/shadow` is deliberately **not** among them: it holds the password hashes, and no
program the agent runs needs them.

A read-only `/` would have been the simpler thing to build, and it would have shown the
agent everything the developer keeps: the issue asks for filesystem profiles that expose
**only the declared paths**, and a read-only host root exposes every one of them. So the
baseline is named, and the host's own directories are not bound into the namespace. What the
agent may *change* in the paths that are bound is still the ACL layer's business: a
read-only mount is a mount flag, not a grant, and the kernel refuses a write the ACLs do
not cover (measured: the agent could not write in a tree the ACL layer never covered).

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
| systemd `ProtectHome=` / `InaccessiblePaths=` / `BindReadOnlyPaths=` / `ReadWritePaths=` | NO-GO **for the filesystem view** | the contract fits well, but these are **unit properties**: reaching them means a transient unit in the **system** manager, which means root, which means a new root-owned helper and a new sudo rule for the developer. The agent has no login session, so there is no user manager to ask either. systemd IS used — for the **cgroup limits and the process tree**, in the **agent's own** **user** manager, unprivileged — but not for the filesystem: that half stays entirely with Bubblewrap. See [Resource limits](#resource-limits-systemd-cgroups-and-the-scope) |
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
what the namespace hides. Outside the home the namespace is the **system** the agent runs on:
the named runtime baseline, the approved resources and the project's own trees — nothing
else of the host. Where a path is bound, the kernel's DAC still decides what the agent may
read: a world-readable file there is still readable, and only the write is taken away.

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
| **the network is not isolated** | this is a filesystem view. Nothing here filters traffic, and an application that expects to be filtered by a proxy is not filtered by it — see [The network and the process list are the host's](#the-network-and-the-process-list-are-the-hosts) |
| **`/proc` is a fresh mount, not a private process list** | `--proc /proc` mounts a procfs of the sandbox's own, but the PID namespace is **not** unshared (deliberately: the `heavy` slot holder record names a pid, and a pid that only means something inside the sandbox is a pid the operator cannot use). The developer's process list is visible, exactly as it was before. The namespace hides *files*, not processes — see [The network and the process list are the host's](#the-network-and-the-process-list-are-the-hosts) |
| **it is a visibility mechanism, not a privilege boundary** | inside the namespace the agent is exactly as powerful as its uid allows. The ACL layer remains the authority on what it may *access*; the namespace only removes what it may *see* |

## The network and the process list are the host's

The namespace this tool builds is a **filesystem** view, and it is worth being exact about
what it is not: it is **not** network isolation and it is **not** process isolation. Both
were measured, on this host, from inside the namespace a real launch builds.

| What | Measured from inside the namespace | What it means |
|---|---|---|
| the network namespace | `readlink /proc/self/ns/net` → `net:[4026531833]` — **the same** as outside | the agent shares the host's network stack: no `--unshare-net`, no filter, no proxy |
| the PID namespace | `readlink /proc/self/ns/pid` → `pid:[4026531836]` — **the same** as outside | the agent shares the host's process list |
| `/proc` | the host's pids (639 inside, 635 outside — the four extra are the launch's own chain) | `--proc /proc` is a fresh **mount** of the host's procfs, not a private list |
| `/proc/1/comm` | `systemd` — the host's init | the host's process metadata is visible |
| `/proc/1/environ` | `Permission denied` | the kernel's own rules still apply: the agent reads what its uid may read |
| a loopback listener | a socket on `127.0.0.1:18099` was reached and answered from inside the namespace | the agent can talk to anything on the host's loopback |

So the launcher must never be described as a network-isolated container: **the agent can
attempt connections to loopback, to private LAN addresses and to host-local services**, and
whether they answer is decided by *their* authentication and firewall rules, not by this
tool.

### Why the PID namespace is shared on purpose

The shared PID namespace is not an oversight. The `heavy` pool's slot-holder record names
a **host** pid, so the operator can see who holds a slot and can end it; a pid that only
means something inside the sandbox is a pid the operator cannot use. The cost of that
decision is the visibility above: the agent can see the host's process list, and with it
the command lines of processes it has no other business reading. `/proc/1/environ` stays
unreadable — that is the kernel's DAC, not this tool's — but a process that puts a secret
on its **command line** is exposed to the agent. The trade is deliberate, and it is
written down here so that nobody mistakes it for a gap.

### The threat-model checklist: services that must not trust the agent uid

"Unprivileged" is not "untrusted" once the agent shares the host's network. Every service
below is reachable from inside the namespace, and each one has to decide for itself whether
a request from the agent's uid is a request from *the developer*. The rule of thumb:
**nothing may treat "it came from localhost" as "it came from the developer"**.

- **developer databases** — Postgres, MySQL, Redis, Mongo and anything else listening on
  loopback with an auth rule a local socket satisfies (`trust`, `peer`). The agent is a
  local client, so a permissive rule is an open door; check `pg_hba.conf`'s `local`
  lines, and the equivalent in the others.
- **local APIs** — a dev server, an internal admin API, a tool whose token lives in the
  developer's environment. The agent cannot read the developer's environment, but it can
  *ask* the API, and an API that trusts the source address answers.
- **browser debugging endpoints** — a browser started with `--remote-debugging-port` (the
  DevTools/CDP endpoint, which reads and drives the logged-in browser), the Android
  emulator's adb port, and any other debugging listener on loopback. These are the
  sharpest edge: they are unauthenticated by design, and they reach the developer's
  sessions.
- **container and VM control sockets** — `docker.sock`, `podman.sock`, `libvirtd`'s
  socket. The agent is in no privileged group here, so the socket's own mode refuses it —
  but a host that grants the agent's group access to one of those sockets hands it
  root-equivalent power over the host.
- **cloud metadata and link-local endpoints** — `169.254.169.254` and the other metadata
  addresses. Most providers refuse them from a source they do not recognize, but that check
  belongs to the provider, not to this tool.

What this tool does about it: **nothing, deliberately**. The agent's uid is a *filesystem
and privilege* boundary, not a network one, and pretending otherwise in the documentation
would be worse than the limitation itself.

### The decision: an accepted limitation, not a policy to build now

**Shared host networking is the supported profile, and it is an accepted limitation.** The
ledger on both sides:

- the tools an agent runs need **outbound** access — a provider's API, a package index, a
  knowledge tool — and a deny-by-default egress policy that keeps that working is a policy
  somebody has to maintain;
- the alternative — a host-managed firewall or proxy in front of the agent — is **host**
  configuration, not something a launcher can build in the agent's own namespace:
  `--unshare-net` would need a veth pair and a routing table the developer does not have;
- the issue that asked for this documentation asked for the visibility to be stated, the
  threat model to be written down and a decision to be recorded. The decision is:
  **out of scope for now**, accepted with the checklist above.

What a future change would have to look like, so that "we did not build it" is a decision
and not an omission:

- the restriction is enforced by **maintained host facilities** — `nftables`/`iptables` in
  the host's own namespace, or a proxy the host runs — not by a packet filter, an HTTP proxy
  or a network-namespace manager written here;
- it is proved by **real VM tests**: the required provider access works from inside the real
  namespace, and the disallowed loopback and LAN destinations fail;
- the existing behaviour stays unchanged until that policy and its migration are agreed: the
  tools that need the network must keep working, and a silently broken AI tool is worse than
  a documented limit.

## The shared `heavy` pool

[`heavy`](https://github.com/mokevnin/heavy) is a **cooperative counting semaphore**: a
command holds an exclusive `flock` on a slot file while it runs, and the kernel gives the
slot back when the holder dies. One pool, shared by the developer and the agent, means the
two take turns on a busy machine instead of doubling the load.

`apply` provisions the pool, `run` points the agent at it, and the developer's own side is
one verb:

```console
$ agent-account heavy -- ./gradlew build     # the developer counts against the budget
$ agent-account run -- ./gradlew build       # the agent's session; its BUILDS count
```

**The environment NAMES the pool; the UNIT decides who takes a slot.** The environment
(`HEAVY_DIR`, `HEAVY_POOL`, `HEAVY_SLOTS`) configures the commands that RUN `heavy` — and
whether the agent's own command is one of them is the unit the host declares (see [What the
pool counts](#what-the-pool-counts-the-command-or-the-builds)).

Under the unit `command`, `run` hands the agent's command to the real `heavy` binary itself,
inside the sandbox, against the shared pool:

```
heavy --dir <base> --pool default --slots N --no-skip-ci -- <the agent's command>
```

`--no-skip-ci` is not optional there: `heavy` skips the slot when `CI` is set to a non-empty
value, so without it the agent's own unattended build would be the one command nobody counts.

Under the unit `build` — **the default** — the agent's command is **not** wrapped: the session
takes no slot of its own, and every heavy build the agent runs takes a slot of its own. So the
agent runs its builds THROUGH `heavy`, exactly as the developer does:

```console
$ heavy -- ./gradlew build                   # inside the agent's session
```

`run` **refuses** a host that counts builds and has no `heavy` the agent can run on its
`PATH` — neither one that is not there, nor one the agent cannot execute (the file and the
directories on the way to it are asked of the kernel about the **agent's** uid and groups,
not the developer's) — because without one none of the agent's builds could ever take a slot,
and the budget would count nothing at all. It refuses a host whose policy sets a **non-empty
`CI`** for the agent as well: `heavy` would then skip the slot of every build the agent runs.
And it refuses a session launched **under a slot an ancestor holds** — the marker that would
cover the agent's builds exempts every one of them, so one ancestor's slot would cover an
unlimited number of concurrent agent builds.

The pool's **BASE** directory is bound read-write into the namespace — `heavy` looks for the
pool at `$HEAVY_DIR/$HEAVY_POOL`, so the directory that HOLDS the pool has to be the one
inside the namespace — and the pool directory's own mode keeps the budget the filesystem
enforces.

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

**"Not there" is asked about the ENTRY, never about the target.** The budget's path is
inspected with `lstat`, so a **dangling symlink** at it is not an absent budget: a link to
nothing is a link that exists, and answering "four slots" to a broken declaration is a number
nobody chose. A link is not a budget either — the number has to live in the file both
identities read — so a budget that is a link, a directory or a device is a **refusal**, as is
a budget this reader may not **inspect** at all: "I could not look" is not "it is not there",
and a cap that cannot be read is a cap that cannot be applied.

**A budget that shrinks retires the slot files it no longer covers.** The ceiling is the
number of slot *files*, so a pool of four slot files with a budget of two can still hand out
four slots — and the number the operator edited would be a number nobody enforces. `apply`
therefore removes the surplus files, and it does so **before** it writes the new budget: a
pool that cannot shrink keeps the budget it had, so the operator's number and the pool's
capacity still agree. A surplus slot that **a participant holds** is a **refusal** (exit
code `2`), and the host is left untouched: removing a file somebody holds does not take the
lock away from them, their build would keep running against an inode nobody else can open,
and the next pool with a fresh file of the same name would be a second lock for one logical
slot.

**The retirement is a preflight, and it runs before the journal is written.** A retirement
can be refused — a participant holds the slot, a descriptor is still open, the file cannot be
inspected — and a refusal that leaves an ownership record behind is not a refusal of a
host that was left untouched: the journal would claim a possession the run never
established, and `rollback` would then undo something `apply` never did. So everything
that can refuse comes first: the retirement of the surplus slots, and the check that the
collaboration seam group holds nobody but the developer and the agent. Only then are the
ownership records written, and only then does the playbook run.

**A lock is not an admission mechanism, so the file is.** A participant that opens the slot
file and *waits* for the lock is not stopped by a lock: when the lock is released it takes
one on an inode that is about to be unlinked, and the fresh file of the same name is then a
second lock for one logical slot. So the retirement takes the slot away in three steps, and
in this order:

1. **close** the file to new participants — the slot file becomes owner-only (`0600`), and a
   participant that has not opened it yet cannot;
2. **lock** it — a file somebody holds is a refusal, and the refusal puts the modes back;
3. **prove** it is empty — the kernel's own lock table (`/proc/locks`, which names every
   holder *and* every process blocked for the lock) and the open descriptors of every
   process on the host (`/proc/<pid>/fd`, compared by **inode**, so a participant that
   opened the file through another path is still found).

The slot stays closed to participants until the playbook has removed it, and a proof that
cannot be obtained is a **refusal**: "I could not look" is not "nobody is in there". The
descriptor scan needs a reader that may look into every process, so `apply` and `rollback`
ask for it as root — which they already are.

**A slot file is a plain file, and an entry that is not one stops the pool.** `heavy` opens
`slot-N`, so an entry named `slot-N` that is a *symlink* is not a slot — it is a file the
pool opens instead of a slot, as the participant that may open the pool. `chmod` and `open`
follow a symlink as well, so retiring such an entry would change the mode of, and open,
whatever it points at — as root. Such a pool is not operated on at all: `apply` refuses it
before the first write, `check` names the entry, and the retirement itself opens the file
with `O_NOFOLLOW` and refuses a link whatever the caller did.

**The pool's own path has to be a real directory.** Ansible *resolves* the path it is given —
measured with ansible-core 2.21.5: a symlink at the pool's path is followed, and the owner,
the group and the mode are then set on whatever it points at, while the pool itself is never
made. So `apply` refuses a pool path that is a symlink or anything but a directory, before the
journal is written and before the playbook runs, and the playbook itself is told not to follow
a link (`follow: false`) for the case where one appears in between. `check` names such a path
as a failure, and "created" and "adopted" are asked about the *entry* (`lstat`), so a link is
never adopted as ours.

**A descriptor that cannot be inspected is not a descriptor that is gone.** The proof that a
pool is free reads `/proc/<pid>/fd`, and on a hardened host `stat` on another user's
descriptor can fail with `EPERM` — and the descriptor it hides may be the very one that holds
our slot. So the two failures are told apart: `ENOENT` and `ESRCH` are the ordinary races of
a live machine (the descriptor was closed, the process exited) and the descriptor holds
nothing *now*; **every other error means "I could not look"**, and the answer to "is the pool
free" is then "I cannot be told" — which is a refusal, never a green light. The same rule
covers the pool's own files: a slot file this reader may not inspect cannot be proven free
either.

`rollback` treats the two directories as **separate ownership units**: a base directory that
predated `apply` is the host's own and stays, while a pool this tool created inside it goes.
And the pool is taken away **before** anything else is changed — the retirement *is* the
preflight, so there is no separate "is the pool busy?" question whose answer could drift
away from the question the removal asks. A pool that is **in use** is not removed at all: the
three steps above run first, and a refusal there happens before a single ACL is restored and
before the account is touched. The pool stays closed and locked until the playbook has
removed it, and a rollback that failed puts the modes back — a pool that was not removed is
a pool that still works. A **dry run** changes nothing, so it cannot close the pool; it asks
the same question read-only (the kernel's lock table and the open descriptors) and refuses
the same pools.

The pool is taken away only when the host **confirms** it is this tool's pool: the identity
the journal carries is compared with the one the directory carries now, and the answer is
asked again right before the retirement starts, because the plan may be a moment older than
the change. A pool that was replaced at the same path is somebody else's pool — its slot
files keep their modes, its name stays where it is, and the journal is kept. And a directory
is not removed where it stands: the pool (and the base) are **moved** into the tool's own
quarantine — a root-owned directory, mode 0700, inside its own state directory — and the
object **at its new name** is the one that is looked at and removed. So the removal can never
act on a path that somebody else took over in the meantime.

`check` verifies all of it: the ownership, the modes, the slot numbering, the budget, and —
with the kernel rather than with the modes — that the agent can really open a slot read/write
and really **read the budget**: the budget is the file both identities count against, and a
budget one of them cannot read is a budget they can disagree about.
A host with **no pool at all** is a NOTE, not a failure: the
agent then counts against its own private pool under its own home, and the launch says so on
the way out. A pool that is *there* and is not what it has to be **is** a failure — that is a
broken budget.

### What the pool is NOT

| Limit | What it means |
|---|---|
| **it is not a resource boundary** | `heavy` counts; it does not cap. A process that ignores it, or one whose wrapper dies while its child keeps working, is not counted at all. The enforceable cap is a cgroup — see [Resource limits](#resource-limits-systemd-cgroups-and-the-scope) |
| **the wrapper's death is not the work's death** | `heavy` holds the lock in the wrapper. If the wrapper is killed and its child keeps running, the slot is given back while the work still runs — a participant that frees the pool early is a participant that broke the budget for everybody else |
| **`CI` disables it** | `heavy` takes no slot when `CI` is set to a **non-empty** value in the environment, so an unattended build runs unaccounted. An empty `CI=` still takes a slot. The agent's side does not leave that to chance: under the unit `command` `run` passes `--no-skip-ci`, so the agent's command is counted whatever `CI` says, and under the unit `build` — where the agent runs `heavy` itself — `run` **refuses** a host whose policy sets a non-empty `CI` for the agent |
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
| `HEAVY_HELD` names the shared pool, and the kernel **cannot say** whether an ancestor holds a slot | "I could not ask" is not "no". `/proc/locks` unreadable, the ancestor chain unwalkable, or the holder's descriptors unreadable — the claim can neither be confirmed nor dismissed, and `heavy` would still run the command **without** taking a slot. A claim that cannot be checked is not a claim that is disproved, and a command that would not count is not a command this tool runs |
| no `heavy` on the `PATH` | there is nothing to hand the command to |

The membership is worth stating because it is easy to get wrong: measured on this host, the
developer was in `agent-dev` in NSS and **not** in the running session.

### The agent's side, and what it refuses

`agent-account run -- CMD` counts the command against the same pool, inside the sandbox.
**What it does with the pool is the unit's business**: under the unit `command` it hands the
command to `heavy` itself, and under the unit `build` — the default — the session takes no
slot and the agent's own builds take a slot each (see [What the pool
counts](#what-the-pool-counts-the-command-or-the-builds)). It **refuses** (exit code `2`) in
the same cases the developer's side does, and for the same reason — a command that silently
does not count is worse than a command that never started:

| Refusal | Why |
|---|---|
| the host has a shared pool, but no `heavy` the AGENT can run | the agent's command would run uncounted. The **agent's** `PATH` is the question, not the developer's: the developer's home is closed to the agent, and a *shim* is not a binary — measured on this host, the mise shim answered "heavy is not a valid shim" for the agent, so a shim on the `PATH` is skipped and the real install tree is used instead |
| `HEAVY_HELD` names the shared pool, but no ancestor really holds a slot of it | the marker is a claim in the environment, and a developer can set it by hand. It is believed only when the kernel shows one of our ancestors holding the `flock` on a slot of that pool — the same proof the developer's verb demands |
| `HEAVY_HELD` names the shared pool, and the kernel **cannot say** whether an ancestor holds a slot | the proof is the kernel's, and the kernel has **three** answers: it names one of our ancestors, it names nobody of ours, or it will not answer at all. The third is not the second: `/proc/locks` unreadable, the ancestor chain unwalkable, or the holder's descriptors unreadable. A session that may really be covered by an ancestor's slot would then have every build it runs **exempt** from the budget (the marker exempts every `heavy` the session runs), or would **wait** for the slot its own ancestor holds. Neither is a launch this tool can vouch for, so the launch is refused — with the two ways out named: launch the agent **outside** the `heavy` run that holds the slot, or declare the unit `command` |
| an ancestor really holds a slot of the shared pool, and the unit is `build` | the marker exempts **every** heavy build the agent runs, so one ancestor's slot would cover an unlimited number of concurrent agent builds. The session may not be launched under a held slot in this unit: launch the agent **outside** the `heavy` run that holds the slot, or declare the unit `command`, where the session is the workload the ancestor's slot covers |
| the shared pool's path is a file, a link or a device | it is a **broken** pool, not an absent one. `Path.is_dir()` follows links and answers False for every error it meets, so a broken pool used to look exactly like a host with no shared pool — and the agent then counted against a private pool while the developer counted against the shared one, which is the budget neither of them was counting |
| the shared pool cannot be inspected | "I could not look" is not "it is not there". The question is asked about the pool's **entry** with `lstat`, and an entry this reader may not inspect is a refusal — the developer's own verb asks the same question the same way |
| the host policy sets **PATH** | the policy's settings are appended to the agent's environment **last**, so they win — and the `PATH` is the launcher's: the executable check is made against the PATH the launcher builds, and the command runs with THAT one. A policy that set a `PATH` of its own would make the check answer about a file the command never reaches. A capability declares the executables it grants, and the launcher builds the `PATH` from them |
| the host policy sets one of the **pool's own variables** — `HEAVY_DIR`, `HEAVY_POOL`, `HEAVY_SLOTS`, `HEAVY_HELD` | the policy's settings are appended to the agent's environment **last**, so they win — measured on this host: `/usr/bin/env -i A=first A=second` keeps `A=second`. A policy that set one of these would move the agent off the shared budget: to a pool of its own, to a pool that does not exist, to a bigger budget than the pool has, or — with `HEAVY_HELD` — to **no budget at all**, because a command that sees its own pool named in `HEAVY_HELD` takes no slot. The pool is the tool's to configure; the policy declares what the agent may do, not which pool it counts against |
| the agent cannot run the **admission step** | the step is what commits the launch, and it runs as the agent — so a tool the agent cannot reach cannot admit anything. The preflight asks about the interpreter, the package AND the module the step IS (`session.py`: the step runs `python -I -m agent_isolation.session`), so a package the agent can enter but not import is refused here and not by a permission error deep inside the transition. The launcher refuses with the reason, instead of handing the agent a step that would die inside `sudo` with a permission error |
| the host's architecture has no `openat2` number this tool knows | the syscall number is per ABI — 437 on x86 and on the asm-generic architectures, 4437 (o32), 6437 (n32) and 5437 (n64) on the MIPS tables, 547 on Alpha — and a wrong number is not a failed syscall, it is another syscall. The launch is refused rather than made with a number that may be something else entirely |
| the **admission step** finds the host changed | the launch was admitted against "shared" and the pool is gone, or it was admitted against "private" and the pool has appeared — or `apply` holds the lock right now. The step refuses (exit code `2`) and the launch does not happen: see [The commitment is made INSIDE the transition](#the-commitment-is-made-inside-the-transition) |

A host with **no shared pool** is not a refusal: there is no budget to keep, the agent counts
against its own private pool under its own home, and the launch says so on the way out.

A command that is already **covered** — `agent-account heavy -- agent-account run -- CMD`,
where the outer `heavy` holds a slot of the shared pool — takes no second one: a second wait
for a pool that is already ours is how a nested command deadlocks. The proof is the kernel's,
and `HEAVY_HELD` is carried into the sandbox so that a command inside it that knows about
`heavy` does not take a second slot either.

**That is the unit `command`, and only there.** Under the unit `build` — the default — the
same nesting is a **refusal**, because the marker exempts *every* build the agent runs, not
one of them: see [What the pool counts](#what-the-pool-counts-the-command-or-the-builds).

### What the pool counts: the command, or the builds

The unit is a decision about the **machine** — how many heavy builds this host runs at once —
so it is declared by the root-owned host policy (`limits.heavy_accounting`), and the two
units are exclusive:

| Unit | What the shared budget counts | What it is for |
|---|---|---|
| `build` (the default) | every heavy **build** the agent runs is a workload of its own: the session takes **no** slot, so two builds the agent runs at the same time count as two — and nothing exempts them, so a session may not be launched under a slot an ancestor holds | the budget is about builds: a long-running coding agent, whose session is not one build |
| `command` | the agent's **command** is one heavy workload: it holds a slot of the shared pool for as long as it runs, and a `heavy` inside it is the same workload, so it takes no second slot | `run -- ./gradlew build`: one build, one slot — and every build that session runs counts as that ONE workload |

The default is `build`, and the default is the right one: it is the unit that counts what the
budget is **about**. Issue #14 asks that "concurrent developer and agent builds cannot exceed
the configured cooperative slot budget", and under the unit `command` a session that runs four
builds at once holds **one** slot — so those four builds run on top of the developer's while
every participant believes it is counted. That is the budget exceeded from the inside, by the
tool that was supposed to keep it.

The cost of `build` is that **participation is the agent's**, exactly as it is the developer's:
the pool is a cooperative semaphore, so a build counts only when it is run *through* `heavy`.
The launcher hands the agent the pool's name (`HEAVY_DIR`, `HEAVY_POOL`, `HEAVY_SLOTS`), so
participation is one command away, and it **refuses** when no `heavy` the agent can run is on
its `PATH` — neither one that is not there, nor one the agent cannot execute — otherwise none
of the agent's builds could ever take a slot, and the budget would count nothing at all.

"Can run" means what the **kernel** says about the **agent**: the binary needs the execute
bit for the agent's uid and groups, and every directory on the way to it needs the traverse
bit for them. A binary the *developer* can execute is not a binary the agent can — the
developer's home is closed to the agent (issue #9), and `run` drops the developer's
environment on purpose. The directories above the shared resource are the operator's grant
(the provisioning side writes the traverse entries for them); the tree from the shared
resource down to the binary is the launcher's to check.

And under this unit the launcher **refuses** a host whose policy sets a non-empty `CI` for
the agent: `heavy` takes no slot when `CI` is set to a non-empty value (measured on v0.1.2),
and here there is no `--no-skip-ci` the launcher could add, because the one running `heavy`
is the agent. A policy that sets `CI` would silently un-count every heavy build the agent
runs — the oversubscription the pool exists to prevent, arranged by the policy itself.

For the same reason the pool's **own** variables are not the policy's to set. The policy's
settings are appended to the agent's environment last, so they win over what the launcher
chose — measured on this host: `/usr/bin/env -i A=first A=second` keeps `A=second`. That is
right for the settings the policy exists to fix, and a hole for `HEAVY_DIR`, `HEAVY_POOL`,
`HEAVY_SLOTS` and `HEAVY_HELD`: a policy that set one of them would move the agent off the
shared budget — to a pool of its own (the agent's builds uncounted against the budget the
developer counts), to a pool that does not exist (the agent's builds fail), to a bigger budget
than the pool has, or, with `HEAVY_HELD`, to **no budget at all**, because a command that sees
its own pool named in `HEAVY_HELD` takes no slot. So a policy that sets one of them is
**refused**, and the refusal names the way out: remove it — the pool is the tool's to
configure, and the policy declares what the agent may do, not which pool it counts against.

The **PATH** is the launcher's for the same reason, and for one more: the executable check
is made against the PATH the launcher builds, and the command runs with THAT one — so a
policy that set a PATH of its own would make the check answer about a file the command
never reaches. So a policy that sets `PATH` is refused too, with the same way out:
remove it — a capability declares the executables it grants, and the launcher builds the
PATH from them.

**The unit decides whether the SESSION takes a slot; the KERNEL decides whether the
marker is passed on — and in the unit `build` it never is.** Measured on `heavy` v0.1.2: a
command that sees its own pool named in `HEAVY_HELD` runs at once, **without** taking a slot —
and the exemption is for **every** `heavy` that command runs, not for one of them.

So in the unit `build` a session may not be launched under a slot an ancestor holds: with the
marker, one ancestor's slot would cover an unlimited number of concurrent agent builds, and
the developer's own build would be counted against a budget of one — the pool would keep the
number while the number stopped meaning anything. Without the marker, the agent's own
`heavy` builds would **wait** for a slot the ancestor is holding, while the ancestor waits for
the agent: a deadlock, on a pool with one slot and a developer who launched the agent inside
their own `heavy` run. `run` therefore **refuses** that launch and names the two ways out:
launch the agent **outside** the `heavy` run that holds the slot — every build the agent runs
then takes a slot of its own — or declare the unit `command`, where the session **is** the
workload and the ancestor's slot covers it, which is what that unit says and what it costs.

In the unit `command` the marker goes in exactly when the kernel proves that an ancestor holds
a slot of the shared pool: the session is that one workload, and a `heavy` inside it is the
same workload, so it takes no second slot.

**"The kernel cannot say" is a third answer, and it is not "no".** The proof rests on
`/proc/locks`, on the ancestor chain, and on the holder's own descriptors; when one of them
cannot be read, the question is unanswered — not answered "no". Under the unit `build` a
session whose inherited marker names the shared pool is then **refused**, because an
ancestor's slot may really be there, and the session's builds would either run exempt from
the budget or wait for that slot. A **proven** absence is not a refusal: the launch goes on
as usual.

What no unit can count: a build the agent runs **without** `heavy`. The pool is a
cooperative semaphore, and issue #14 forbids writing a scheduler of its own — so a build
that never says `heavy` is invisible to the budget, whichever unit the host declares. That
is a property of the tool, not a gap in it, and it is the same hole the developer's side has:
a developer's build counts only when it says `heavy` too (`agent-account heavy -- CMD`). A
host that would rather have the launcher hold one slot for the whole agent session — every
build the session runs counted as that one workload — declares the unit `command`.

### The commitment is made INSIDE the transition

A host with no shared pool gives the agent its own private one. That fallback is only
honest while **nobody is provisioning** the shared pool — and the two sides now enforce
that between them:

| Who | What it refuses | Why |
|---|---|---|
| `agent-account run` | a launch that would fall back to a private pool **while `apply` or `rollback` holds the state directory's lock** | `apply` creates the shared pool while the launcher may commit to the private one, and the agent's build then runs against a pool nobody else can see — next to the developer's build, which counts against the shared budget that is being created. The agent's build was uncounted, and the whole point of the pool is that the two identities can trust the number |
| the **admission step**, inside the launch | a launch whose decision no longer matches the host | the launcher decided "private" a moment ago, and the pool has appeared since — or `apply` is holding the lock right now. Either way the launch would run against a budget that is not the one it was admitted for |
| `sudo agent-account apply` | provisioning while the **agent's account has live processes** | a session that was started when the pool did not exist keeps running against the private pool, so the developer's builds count against the shared budget that has just appeared and the agent's build counts against nothing. So the pool is provisioned with the agent's workloads **stopped** |
| `sudo agent-account rollback` | removing the shared pool while the **agent's account has live processes** | the same precondition, the other way round: the session keeps counting against a budget that is being taken away, and the developer's builds then count against a budget that no longer exists |
| `sudo agent-account apply` / `rollback` | provisioning while the agent's processes **cannot be listed** | the scan that answers "is the agent idle?" is answered by the **kernel**, through `/proc`. A scan that could not be made — `/proc` not enumerable, a process that cannot be inspected — is **not** the answer "there are none". An empty list is the answer that lets the shared pool be changed, so an unanswerable scan is a **refusal**: "I could not look" is not "there are none" |

**What "the agent's account has live processes" means, exactly.** The answer comes from
the kernel: `/proc` is enumerated, and every process whose owner is the agent's uid is
counted — except the ones that are not sessions. There are two ways to fail that scan,
and they are **not** the same thing. A process that **disappears** while the list is read
(`ENOENT`, `ESRCH`) is skipped — it is gone, and a process that is gone cannot be holding
anything. A process that **cannot be inspected** (any other error, or a `/proc` that
cannot be enumerated at all) is a **refusal**: it may still be holding the pool, and the
shared pool must not be changed under a session that may still be running. Reading "I
could not look" as "there are none" is the one failure this rule exists to prevent.

**And the agent's own manager is not a session.** A manager that lingers lives as long as
the account does, and it is idle infrastructure: it holds no pool and runs no build.
Counting it would make every later `apply` and `rollback` refuse a host the agent is
doing nothing on. It is told apart by the **cgroup the kernel puts it in** — systemd
starts the manager of an account in `user@<uid>.service`, and the manager, with the
`(sd-pam)` helper it spawns, runs in that unit's own `init.scope`.

**The rollback undoes what the apply did, and not what it found.** `apply` records the
lingering the account had BEFORE it ran — `yes`, `no`, or `unknown` for a state
nobody could read — and `rollback` restores exactly that. An account that already
lingered keeps its lingering, and the manager that was already running is not stopped:
it may be serving other processes of that account. An account that did not, and that
the apply enabled, has it turned off again — and the rollback CONFIRMS the marker is
gone before it removes anything, because an account cannot be removed while its manager
still runs. A state that was never recorded is never assumed: a journal written before
this baseline existed says `unknown`, never `no`, and the rollback says so instead of
pretending it restored something it never read.

And `unknown` is a **refusal**, not a guess. The rollback cannot undo a lingering it
never saw — turning it off would take away a manager it did not start, and leaving it
on may leave a manager running that it did — so it does not remove the account, it
keeps the journal, it exits non-zero, and it says what has to be restored by hand. The
decision is the **plan's** (`AccountAction.remove_user`), not a condition inside the
playbook: the playbook is told not to remove the account, and the account's own group
stays with it.

The exception is the exception, and it has to be **proven**: only a process the kernel
places in that scope is left out. A process that cannot be placed — a legacy hierarchy,
whose file names no unified line, or one that was gone before it could be read — is
**counted**, and the pool stays where it is.

**Where the commitment is made.** The launcher *decides*; the launch *commits*. Those are
not the same moment, and the gap between them is exactly where the two sides could each be
right and still oversubscribe the machine. So the decision is **re-checked inside the
transition**, by a step that runs **as the agent**:

```console
sudo --non-interactive --user=agent -- /usr/bin/env -i <the environment> \
  <the tool's own python> -I -m agent_isolation.session \
  --lock <state_dir>/lock --pool <state_dir>/heavy/default --decision shared|private \
  -- /usr/bin/bwrap <the namespace> -- <the agent's command>
```

That step is a process of the agent's uid for the **whole session**: it `exec`s
`bubblewrap` in place, so the pid it was born as is the pid of the sandboxed agent. Two
things follow, and they are the two halves of one argument:

* the step checks the host **after its own process exists**. If `apply` or `rollback` is
  holding the state lock, or the pool has appeared where there was none (or vanished
  where there was one), the step **refuses** — exit code `2`, with the reason — and the
  launch does not happen;
* the provisioning side looks for **the agent's own processes** while it holds the state
  lock, and the step is one of them. So `apply` and `rollback` see the launch and refuse.

Whichever side moves first, the other finds the other's evidence. The residual window
ends in a **loud refusal**, never in a silent split.

The step runs the **tool's own installed interpreter and package** — the same idiom the
bootstrap uses to re-exec itself — because the agent has to be able to run it at all: a
step the agent cannot run would die inside `sudo` with a permission error that says
nothing about the real cause. So the tool has to be installed where the agent can reach
it; a checkout under the developer's home is **refused** by the launcher with that
reason, because the home is closed to the agent (issue #9).

The lock is read from the **kernel's own lock table** (`/proc/locks`), not from the lock
file: the lock belongs to root and is not readable by the developer, and the developer is
the one who has to ask. A kernel that will not answer is a **refusal**, not a green light.

The probe is taken as late as it can be, and the step re-checks it once more inside the
transition: a launch that starts in the middle of a provisioning run is told to wait for
it to finish and run again, and a provisioning run that starts under a live launch is
told the same.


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
  cpu_quota: "50%"       # a share of ONE cpu (200% is two); 1% is the floor
  memory_high: "512M"    # soft: above it the cgroup is throttled and reclaimed
  memory_max: "1G"       # hard: above it the kernel kills a process
  tasks_max: 64          # how many tasks (processes AND threads) the session may have
  heavy_accounting: build   # what the shared pool counts: every heavy build, or the command
```

A `cpu_quota` below **1%** is refused at the policy. MEASURED on this host
(systemd 259): the kernel's smallest quota is 1ms over systemd's 100ms period,
and below that systemd lengthens the *period* instead of the quota —
`CPUQuota=0.1%` reads `cpu.max` = `1000 1000000`, not `100 100000` — so the
limit that would be enforced is not the one that was declared.

`memory_max` brings its **swap cap** with it: `run` declares `MemorySwapMax=0` beside
every `MemoryMax`, and `check` reads the kernel's `memory.swap.max` back to prove it.
MEASURED on this host (systemd 259): a scope given `MemoryMax=100M` on its own reports
`memory.swap.max` = `max`, so a session that exceeds its memory limit swaps instead of
being stopped — a cap that is declared and not enforced. You do not set it in the
policy, and it is not a separate limit: without a `memory_max` there is nothing for it
to bound.

A memory limit is a size in **systemd's** syntax, and systemd's suffixes are
**UPPERCASE**: `512M`, `1G`, `192.192T`. MEASURED on this host (systemd 259):
`MemoryMax=192.192T` parses, and `MemoryMax=192.192t` is "Failed to parse
MemoryMax= value '192.192t': Invalid argument". A lowercase suffix is refused
at the policy — where the answer can still be a clear one — rather than read
as the uppercase one it looks like: a policy that accepted it would promise a
limit that systemd never applies.

`run` puts the whole session — the `sudo` transition, the namespace, the agent — into **one
systemd scope** in the **agent's own** user manager:

```console
$ agent-account run --project ~/work/wt1 -- ./gradlew build
agent-account: filesystem isolation: bubblewrap (mount namespace: the developer's home is hidden, the approved trees are bound)
agent-account: session: 9f2c1d4b7a6e5f3081b2c3d4e5f60718
agent-account: systemd scope: agent-session-9f2c1d4b7a6e5f3081b2c3d4e5f60718.scope (the agent's process tree is one unit, in agent's own user manager; stop it with `agent-account session 9f2c1d4b7a6e5f3081b2c3d4e5f60718 --stop`) — limits: CPUQuota=50%, MemoryHigh=512M, MemoryMax=1G, MemorySwapMax=0, TasksMax=64
```

The two lines about the session are printed by the **admission step**, from inside the
scope: the launcher speaks before the transition, where the scope may still be refused,
and a client that was handed the id of a session that does not exist has to guess
whether to keep polling.

**Why the AGENT's manager and not the developer's.** A manager belongs to ONE user and answers
that user and nobody else, so a scope created in the developer's manager does not hold the
agent's tree. MEASURED on this host: such a scope is **gone** the moment the uid changes —
`LoadState=not-found`, `ControlGroup=` empty — and the agent's process ends up in the session
scope systemd gives a process that changed its uid
(`/user.slice/user-1001.slice/session-<id>.scope`), where `memory.max` and `pids.max` are
`max`: **the declared limits were not applied to the agent at all**.

So the scope is created **by the agent**, inside the very `sudo` transition the launch already
performs, with the agent's runtime directory (`/run/user/<uid>`) in the environment. Then the
scope's cgroup is `…/user@1001.service/app.slice/agent-session-<id>.scope`, and the kernel
holds `memory.max=536870912` and `pids.max=64` for the agent's tree — the limits are on the
tree the agent really runs in.

**Why the runtime directory is in the transition and not in the sandbox.** `systemd-run --user`
without `XDG_RUNTIME_DIR` answers "Failed to connect to user scope bus via local transport:
$DBUS_SESSION_BUS_ADDRESS and $XDG_RUNTIME_DIR not defined" (MEASURED), so the transition
carries it. Inside the Bubblewrap namespace `/run` does not exist (MEASURED), so the variable
is **removed** from the agent's environment (`bwrap --unsetenv XDG_RUNTIME_DIR`) and
`/run/user/<uid>` is **not bound** into the namespace: an agent that could reach its own user
manager could create scopes of its own and step out of the cgroup limits the launch promised.

**Why the user manager and not the system manager.** The agent has no login session, so there
is no system unit for it, and a system unit would mean root and a new sudo rule. The user
manager needs neither: it is the developer's own manager, it accepts a transient scope from
anybody who may talk to that bus, and on a host with the **unified (cgroup v2)** hierarchy it
applies the cgroup controllers the user's `user@.service` delegates (measured on this host:
`memory.max`, `cpu.max` and `pids.max` are all set on the scope's cgroup). Bubblewrap decides
what the agent may **see**; systemd decides what it may **consume**. The two do not overlap.
The unified hierarchy is not a detail: a user manager is an unprivileged service, and systemd
grants the controllers to unprivileged services on the unified hierarchy only — on the legacy
one the limits would be declared and never applied, so `run` refuses a host that declares them
there.

| Question | Answer |
|---|---|
| A limit that was declared but cannot be applied — a note? | **No, a refusal.** An account with no user manager cannot hold a scope, and a cap that was promised and cannot be applied is not a cap |
| No limits in the policy? | The session still runs **in a scope** — the scope is what tracks the process tree as a unit — and it is simply uncapped. `check` says in a NOTE that no ceiling is declared, and it still **creates a real scope** to prove the unit can be held: a host whose `run` refuses must not pass `check`. Nothing is promised that cannot be delivered |
| No user manager at all? | **A refusal, limits or not.** The scope is not only the cap; it is the unit that owns the agent's process tree. A tree that nothing owns outlives the session, and that is the lifecycle management the launch promises. There is no flag that turns the scope off. The manager that is asked for is the **agent's**: the developer's manager cannot hold the agent's tree, and a scope it did hold would apply no limit to it |
| How does `check` know the limits are **enforced**? | It creates a scope with the SAME properties and reads `memory.max`, `memory.high`, `memory.swap.max`, `pids.max` and `cpu.max` back from **inside** it. The declaration is a request; the cgroup file is the answer. A scope cannot be told to stay after its command exits (`--remain-after-exit` is refused in scope mode), so it is gone before `systemctl show` could ask it anything. The scope is created **as the agent**, through the same `sudo` transition the launch uses — so the answer is about the manager the launch will really reach |
| What if the host does not run the **unified** hierarchy? | **UNVERIFIED in `check`, and a REFUSAL in `run`.** The probe reads `/proc/self/cgroup` first and reports the hierarchy it ran in: `unified` (cgroup v2 only), `hybrid` (both), or `legacy` (cgroup v1 only). `memory.max` and `cpu.max` are **v2** files — a v1 host has no such files, and reporting "the file is not there" as "the limit is not enforced" would be a claim about a limit this tool cannot see. So on a non-unified host `check` says **UNVERIFIED** and exits `3`: the limits are **DECLARED** to systemd, and this tool does not read the v1 path back. And `run` **refuses** a launch that declares limits there, because the manager that would hold the scope is an *unprivileged* service and systemd does not grant the controllers to one on the legacy hierarchy — `systemd.resource-control(5)`: "controller delegation to less privileged code is only safe on the unified control group hierarchy. Accordingly, access to the specified controllers will not be granted to unprivileged services on the legacy hierarchy, even when requested." The limits would be declared and **never applied**, and a cap that is not applied is not a cap. A host that declares **no** limits still launches: the scope tracks and terminates the agent's process tree as a unit, and that needs no controller at all. The two ways out are named in the refusal: drop the limits (a lifecycle-only scope), or run on a unified (cgroup v2) host |
| Is the number in the cgroup file the number that was declared? | **Not exactly, and both differences are measured on this host.** systemd parses a size in **exact decimal** — `192.192T` is 211317338765524, where a binary float says ...525 — and the kernel then holds the limit **floored to whole pages**, so `1.234G` (1324997410) is held as 1324994560. The floor is always DOWN, so the kernel never enforces more than was declared. `check` compares the declaration with what the kernel can hold: a float, or an unfloored number, would report a mismatch that does not exist — and would miss a real one |
| Whose manager does the check ask? | The **agent's**, and **exactly one** of them. A user manager only answers the user it belongs to, so the check creates the scope *as the agent* — the same transition the launch performs — and the answer is about the manager the launch will really reach. The agent's manager listens at the conventional `/run/user/<uid>`: the agent is a system account without a login session, so that is where systemd starts its manager, and the developer may not read the agent's process environments, so the directory cannot be asked for — it is where that manager listens |
| What if the agent's manager is not there? | **A refusal in `run`, and UNVERIFIED in `check`.** The launch asks the agent's manager directly — the socket it listens on, or the `user@.service` template systemd would start it from — and if there is none, the launch refuses: a tree that nothing owns is a tree whose processes outlive the session. `check` cannot ask a manager that is not there, so it answers **UNVERIFIED** and exits `3`: the boundary was not examined, and that is not a pass and not a failure |
| What if the account does **not** linger? | **`apply` refuses, and it asks the question separately.** The manager of an account that does not linger stops with the last session of that account, and the agent is a system account without a login session — so there is no manager for the launcher to reach. `apply` reads the marker systemd keeps (`/var/lib/systemd/linger/<user>`) back and asks it as its own question: a manager that is running *right now* is not a manager that *stays*, and the launcher needs the one that stays. The refusal takes nothing back — the account, the grants and the journal stay — and it names the two ways forward: `apply` again, or `rollback` |
| A mark is not a proof — what if the socket is **stale**? | The manager is **asked**, and its answer is what counts. A socket left behind by a manager that is gone looks exactly like a live one, so the mark proves nothing: `check` creates a scope in the manager it addressed, reads the cgroup back, and the scope is gone; `apply` asks the same question and **refuses** when the scope cannot be created. The socket is only the **gate** the probe waits behind — `systemd-run --user` starts a manager on demand, so a probe that started one would answer a question nobody asked. Asking is free of side effects — the scope is created, the cgroup is read, the scope is gone — and it is the same question the launcher asks |
| What if the probe itself hangs? | **The wait is bounded, and the probe is told so.** The readiness probe runs a command on the host (`sudo`, `systemd-run`), and a command that never answers must not turn a 15-second wait into an unbounded one. Every attempt is given the time that is LEFT of the deadline, and the command itself is run with that same deadline — so a hanging `sudo` is killed when the time is up and the attempt counts as **failed** (exit `124`), not as a crash. The wait then ends at the deadline and `apply` refuses |
| Is there a fallback to another manager? | **No.** A check that answered about a manager the launch will never reach certifies a launch that cannot start: the launch reaches the **agent's** manager, and if that one is gone the launch refuses. There is exactly one manager the launch will reach, and it is the only one the check may ask |
| How is the scope stopped? | **As the agent.** The developer's own `systemctl --user` cannot stop it — a manager answers one user. The supported verb is `agent-account session <id> --stop`: it performs the transition the launch itself uses (as the agent, with `XDG_RUNTIME_DIR=/run/user/<uid>`), so it needs no rule of its own, and it confirms the state **after** the stop rather than trusting the stop's own exit code — it prints `stopped` and exits `0` only once the unit is really gone, and `unknown` and exits `3` otherwise. MEASURED on this host: stopping it takes the whole tree with it, descendants included. The same verb with `--kill` is the hard stop — `SIGKILL` to every process in the scope, at once, no timeout to wait for — and it is confirmed by the same state-after query, so a kill that found the scope already gone is `stopped` and a kill that could not be confirmed is exit `3` |
| Is the check's question the launcher's question? | **Yes, and it is the same predicate.** Both ask for the tool that creates the scope — at the absolute path `/usr/bin/systemd-run`, never whatever a `PATH` would resolve to — **and** the manager that would hold it. A socket on its own is not enough: a host that has the manager but no `systemd-run` cannot hold a scope, and `check` must not certify a host whose `run` refuses. The scope the check creates is created **the way the launch creates it** — as the agent, in the agent's manager, with the agent's runtime directory — and only the command inside it differs: a reader instead of the agent's work |

### The limits are not a boundary between agents

| Limit | What it means |
|---|---|
| **the agent uid is shared** | two agent sessions are two scopes, but they are the **same uid**: the cgroup bounds each session, while the filesystem cannot tell the two apart. A second session of that uid reads what the first one wrote wherever the ACLs allow it — and the same holds for the files either of them creates. The dedicated uid is the isolation from the *developer*; it was never isolation between agents |
| **the scope is not a sandbox** | it bounds resources and tracks the process tree; it grants no permission of its own. What the agent may *reach* is still the ACL layer's business, and what it may *see* is still Bubblewrap's |
| **the developer's own work is not capped** | the scope covers the agent's session. The developer's own builds are bounded by the **pool**, not by a cgroup |

## Recovery of a partly executed apply

An `apply` that dies half way leaves the host in a state the journal describes, and
`rollback` undoes exactly what the journal says this tool made — and nothing else.

A rollback is **not** "the host as it was". A claim the host **confirms** is this
tool's, and the rollback removes the resource; a claim the host proves is somebody
else's is kept; and a claim the host cannot tell apart from ours is kept as well —
the journal is kept, and the operator is told. "I could not tell" is not "it is
mine": a claim that cannot be proven never becomes an action.

The proof is what makes a claim actable: the journal keeps the uid of the account,
the gid of each group, and the device and the inode of the shared directories. A
resource that carries **another** number is not this tool's, whoever made it: it is
kept, it is named, and the journal is kept until the operator has looked at it. The
identity of a resource is read **again right before the removal**, because a number
is an identity check at the moment it is observed and not a proof of ownership.

The shared directories are **published**, not created in place: a directory that was
already there is adopted, a directory that appears while the apply is running is a
refusal and stays THEIRS — not chmodded, not claimed, not removed — and only a
published directory is ours, because the journal names the inode it really is.

The **slot files** a retirement closes are named in the journal BEFORE they are
closed, with the mode they had and the identity of the file they are: a file that is
closed and not named is a slot the pool lost and nobody can explain. The record is
taken back only when the change provably did not happen — in any doubt it STAYS, and
the run ends with an error.

The **private group** of the agent is a resource of its account: it is the primary
group of the account and the owner of its files. So the group is taken away only
when the account goes in the same run, and the account is moved onto the
collaboration group before it goes — `userdel` removes the group named after the
account it removes, and that group is not this tool's to take when it was adopted.

The **home** of the agent is a resource of its own: it goes on its own, with an
`rmdir`, and only while it is empty. Data in it is data this tool never wrote, and
data in the home is data the rollback may not delete.

The **ACL snapshots** are not obligations: the obligation to put an ACL back is
recorded before the phase that writes the ACLs starts, and the rollback restores a
snapshot only where the obligation says so. Everywhere else it leaves the ACLs alone
— a change the operator made inside a marked target is lost, and a change made
outside the marked targets survives.

The **sudoers rule** this tool wrote is gone only when the file that holds it is
gone, or was never this tool's file. Nothing is removed on a guess: the journal is
kept, and the operator is told what was left alone.

The **pool** is closed and taken away only when the directory on the host is the one
this tool made: a pool that was replaced — by a link to somebody else's directory,
or by another directory — is left exactly as it is, and its slot files are not
touched.

| Situation | What is left on the host | What the operator does |
|---|---|---|
| The apply was refused before its first change | nothing: the host is as it was found | do what the refusal named, and run the apply again |
| The apply died in the middle of the identity phase | the account and the groups that are really there | run the rollback: the resources the host confirms are removed, and the ones it proves are somebody else's are left alone and named |
| The apply died after the identity phase, and a shared directory is there | the account, the groups, and the shared directory | the directory carries no number, so nothing says this apply made it: it is kept, the journal is kept, and the operator takes it away by hand before running the rollback again |
| The apply died during the ACL phase | the grants it may have written | run the rollback: the targets it marked go back to the ACL they had before the first apply, and every other path is left alone |
| The apply died, and a resource could not be attributed to it | the resource itself, untouched, and the journal | the journal is kept on purpose: look at the resource the refusal named, settle it, and run the rollback again |
| The account on the host carries another number | the account, the private group it wears, and its memberships | the rollback kept the account and its group: the identity is in conflict, so the group is not taken away from it — settle the conflict by hand, and run the rollback again |
| The path of the sudoers rule is taken by somebody else | the file that is there now, and the journal | the rule was not confirmed as gone: look at the path the rollback named, and run the rollback again |
| A slot file could not be opened again | the slot, closed to new participants, and the journal | the record of the slot is kept, because it is the only thing that says what has to be put back: put the mode back by hand, and run the rollback again |
| A close reported an error | an ordinary close that reported an error lets go of the descriptor all the same: Linux closes it and says what went wrong — a writeback that failed, most of the time. A close that was INTERRUPTED is a different case — by a signal or by the operator: the number may still be open, and the tool asks the kernel about it | read what the report says about the MODE: a mode that was put back stays put back, and a mode that was not is still closed to new participants and is named. The pool's lock is not held either — the closing of its directory lets go of it — **unless the close of the pool's directory was interrupted too**: then the kernel may not have let go of the number, and the tool says so and keeps it, so the lock MAY still be held. Check with the recovery procedure in `docs/recovery.md` before starting another run against that pool |
| The rollback itself could not finish | the host as far as the rollback got, and the journal | the journal is kept on purpose — run the rollback again |

A retry **converges**, or it **refuses with a concrete reason**: what is on the host,
and what the operator has to do about it. It never claims something it did not do,
and it never removes a resource it did not make.

The tool **trusts the host it is given**: a resource that carries the number this
apply reserved **and** the identity the journal recorded is this tool's, and a
rollback removes it, whatever made it. Changes made from outside this tool — a
`useradd` that took the number, a `groupadd`, a path somebody else replaced — are
outside the responsibility of this tool, and the tool does not defend against them.
That is a **limitation of security**, and it is stated here rather than left to be
discovered.

The contract of every stage — what it changes, what the journal says afterwards,
what a failure after it leaves, what a retry does — is written down in
[`docs/recovery.md`](docs/recovery.md). How each of those lines is proven is in
[`docs/verification.md`](docs/verification.md).

## Install

Prerequisites: a Linux host with ACL support, `sudo`, [`bubblewrap`](https://github.com/containers/bubblewrap) (`/usr/bin/bwrap`, for the filesystem view `run` builds), and [`uv`](https://docs.astral.sh/uv/).

Two more are needed by the **hard stop** (`session <id> --kill`) and by the installer:
`/usr/bin/python3` (the installer builds the tool's venv from it, and the bound reads
the monotonic clock with it) and **GNU coreutils `timeout`** (`/usr/bin/timeout` — the
tool that stops the command, and kills it if it does not stop). A host whose `timeout`
is not coreutils' cannot bound a command, and the kill is then **not sent at all**:
the verb reports `unknown` (exit `3`).

The bound is about the **command**, not about a tree: GNU `timeout` escalates to the
kill only while the command it watches is still running, so a descendant that ignores
the stop can outlive the bound. Ending a whole tree is the **scope**'s job —
`systemctl kill --kill-whom=all` reaches every process of the unit, descendant or not.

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
write, so a hand-edited entry comes back byte for byte. The shared `heavy` pool follows the
same rule: it is removed only when the journal says this tool created it — a pool that
predated `apply` is somebody else's and is left exactly as it is.

The journal holds two kinds of claim, and the ORDER is the difference between a
rollback that can undo an interrupted `apply` and one that cannot. A resource this apply
**found** is claimed **after** the playbook that confirmed it: a resource that predated
`apply` cannot be ours, so the claim about it cannot be wrong. A resource this apply
**creates** is claimed **before** the playbook, as a **pending claim** — because a claim
written after it is a claim a `kill -9` can take with it, and the account would then be on
the host with nothing in the journal to undo it.

A pending claim is an INTENT and not a fact, so the rollback does not believe it: it
confirms it against the host first, and each resource carries its own **proof** — the
account answers to the uid this apply reserved, the private group to the gid it
reserved, the collaboration group to the gid the playbook was told to use, and the
heavy directories to the identity (device and inode) of the object this tool created.
The proof decides one of four verdicts: **confirmed** (ours, so it may be undone),
**absent** (nothing to undo, so the claim is taken back), **foreign** (somebody else's,
so it is kept), and **unknown** (present, but not provable — it is kept, the journal is
kept, and the operator is told). Existence is not ownership: a retry never turns an
unknown claim into ours just because a path with that name is there.

A claim this apply **created** and the host cannot confirm is unfinished work of ours:
the resource is kept, the journal is kept, and the rollback is not finished. A
**pending** claim the host PROVES is somebody else's is not our work at all: the
resource is kept, and the rollback is finished — nothing of ours is left on the host.

The HOME is a resource of its own, and not a part of the account. It is taken back only
when THIS apply created it: a home that was already there belongs to somebody else and
is never taken away. It goes ON ITS OWN, with an `rmdir`, and only while it is empty —
never WITH the account: a recursive removal would take the data of an agent along with
it, and that data is not this tool's to delete. So `apply` creates the home EMPTY (the
skeleton a host's own `useradd` copies into it is data this tool never wrote), and the
rollback removes it with a plain `rmdir`, which takes a directory only while it holds
nothing. A home that holds data this tool did not create is KEPT, the journal is KEPT,
and the operator is told that the rollback is not finished.

The identity of every resource is read AGAIN right before it goes: the uid of the account
and the gid of each group are checked at the moment of the removal, not remembered from
the plan. A resource that was replaced in between is KEPT, and the rollback says it is
not finished. The private group — the group that carries the account's own name — belongs
to the account: it goes when the account goes in the same run, and it is KEPT while the
account that stays still uses it as its primary group or as a member. A state that could
not be read is not a proof in either direction, so the resource stays.

`userdel` has a side effect of its own: on a host whose `/etc/login.defs` says
`USERGROUPS_ENAB yes`, it removes the group named after the account it removes — the
private group — when that group is the account's primary one. So the removal of an
account this tool created would take a group this tool ADOPTED with it, and the
rollback would destroy a group it never created. The account is therefore MOVED onto
another group — the collaboration group, which lives until the account is gone — before
it goes. When there is no such group on the host, the account is NOT removed at all: it
stays, the journal stays, and the operator is told why. The decision is the plan's, and
it does not depend on what the host's `userdel` happens to do — the same rollback behaves
the same way on a host that keeps its groups and on a host that removes them.
The pool directories are PUBLISHED, not created in place: the directory is prepared
under a name of its own inside the tool's own state directory, the claim about it — its
(device, inode) — is written to the journal BEFORE it is published, and the publish never
replaces a name. So a directory that somebody else made while the apply was running is
refused, not adopted and not chmodded.

An apply is not atomic — it is ten mutating stages, and a failure after any of them
leaves the earlier ones applied. What each stage leaves behind, what a retry does with
it, and what `rollback` cannot undo are written down in
[**docs/recovery.md**](docs/recovery.md).

## Supported interface

The CLI is the contract. Everything on this list is stable; anything else is internal.

```
agent-account [OPTIONS] apply    [ROOTS...]
agent-account [OPTIONS] check    [ROOTS...]
agent-account [OPTIONS] plan --project DIR
agent-account [OPTIONS] run -- COMMAND [ARGS...]
agent-account [OPTIONS] heavy -- COMMAND [ARGS...]
agent-account [OPTIONS] session ID [--stop | --kill]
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

`session ID` is the lifecycle of a launched session: the id is the one the launcher
minted and published (`agent-account: session: <id>`) — the admission step publishes it,
from inside the scope, so the id names a session that really exists — and the client does
not name it. It
prints ONE word — `running`, `stopped` or `unknown` — and
`unknown` is never `stopped`, so the verb exits `3` when it could not tell — which includes
the first moments of a launch, whose scope is created during it. With `--stop` it
stops the scope FIRST and reports the state **after** the stop, so the exit code is `0` only
when the cleanup is confirmed; with `--kill` it kills the whole scope outright —
`SIGKILL` to every process in it, no signal it can ignore and no timeout to wait for —
and confirms the cleanup the same way. The two are different operations and asking for
both is refused (exit `2`). The contract it keeps is written down in
[The external process-runner contract](#the-external-process-runner-contract).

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

The heavy suites are marked, so the mode is a command. A marker never STARTS
anything — the environment variable is what opts in, so an ordinary run stays
offline:

```console
# every ordinary test — no docker, no KVM
$ uv run pytest -m "not container and not vm"

# the container E2E suite
$ AGENT_ISOLATION_CONTAINER_TEST=1 uv run pytest -m container -v

# the VM E2E suite
$ AGENT_ISOLATION_VM_TEST=1 uv run pytest -m vm -v
```

The **systemd live suite** is opt-in in the same way, and for the same reason — it puts
a real transient scope on a real user manager:

```console
$ AGENT_ISOLATION_SYSTEMD_TEST=1 uv run pytest tests/test_systemd_live.py -v
```

It needs the provisioned `agent` account, its own systemd user manager
(`/run/user/<uid>`) and the `sudo` rule the tool writes, so it runs on a disposable
host and **not** in the ordinary CI: the GitHub runner has neither a user manager for
the runner's account nor the `agent` account, and the suite would skip there rather
than prove anything. The hard stop (`--kill`) is therefore proved on a real host by
that suite, and by the process-tree tests in `tests/test_systemd.py`, which need no
manager at all.

For a diagnosis, pytest itself answers — no extra plugin is needed:

```console
$ uv run pytest --collect-only -q      # what would run
$ uv run pytest --durations=20         # what took the time
$ uv run pytest --setup-show           # what each fixture built
$ uv run pytest --lf                   # the failures of the last run
$ uv run pytest --ff                   # the failures of the last run, first
```

The suite runs **against `src/`**, not the installed copy, and needs no root: the seams
are objects (`Deps.accounts`, `Runner._exec`, `Deps.ansible_factory`, `Deps.execvp`)
rather than stub binaries. Tests that exercise real `setfacl`/`getfacl` create throwaway
trees and skip when the tools are absent.

The suite is pytest: tests are plain functions/classes, shared setup lives in fixtures
(`tests/conftest.py` plus `tests/support/`), and the per-case scratch tree is the
built-in `tmp_path` fixture. A test that runs a command goes through the one
helper in `tests/support/proc.py`: an argv (never a shell string), a timeout
that cannot be switched off, and a failure that says what ran, how it ended and
what it said. A command that timed out and a command that refused are different
exceptions, so the two are never confused. The timeout ends the command it
started; a process that command spawned outlives it, so a case that needs the
whole tree gone starts it in its own session and signals the group. The
timeout ends the WAITING too: a descendant that inherited stdout keeps its
pipe open, and the helper closes it instead of waiting for the end of a pipe
that is not its own. A command that could not be ended at all is reported as
such — the timeout and the cleanup are two facts, and the second one is not
swallowed.

`apply` needs root and is not covered by that suite; `check` is the verdict you run on a
real host.

### Writing tests here

A test depends on the behavior it needs, and on nothing else. That is the whole rule, and
the ways it is broken are specific:

- **Ask for what the test needs, not what the fixture has.** The shared builders
  (`make_context()`, `Host`) are used by many tests, so a field added to them for one test
  becomes a field every test carries. A test that needs one more thing on the host builds
  that thing itself, or asks for a narrow helper of its own.
- **Do not grow a shared fixture for a one-off convenience.** A field nobody else reads is
  a field nobody else has to understand, and a test that depends on it is a test that
  cannot be read on its own. The exception is a fact about the HOST that every test of
  that host needs.
- **Simplify the helpers a test touches.** When a test has to work around a shared
  helper, the helper is usually the thing to fix — but only for the tests that touch it.
  The others are left alone.
- **A test does not migrate the suite.** The rule is about the test being written now.
  Rewriting every other test to match it is a campaign, and a campaign nobody asked for is
  a change nobody can review.
- **`Host` and `make_context()` stay.** They are the shared language of the suite. The
  rule is about what a new test adds to them, not about removing them.

### The launcher, on a real host

`tests/test_launcher_live.py` answers the one question the fast suite cannot: does the argv
`Launcher.command()` really builds reach the agent, or does something between the launcher
and the agent refuse it? The fast tests pin the SHAPE of that argv and run a hand-written
`sudo --user=agent env -i sh -c ...`, which is close enough to look right and far enough to
miss two real bugs this suite was written for.

```console
$ AGENT_ISOLATION_LAUNCHER_TEST=1 pytest tests/test_launcher_live.py -v
```

It builds the command with the production builder and executes **that** argv, then reads the
answer back from inside the sandbox: the real and effective uid, the groups, and the
environment. The caller sets a sentinel secret; the suite proves it is absent from the
descendant, while the launcher-built `HOME`, `USER`, `LOGNAME`, `PATH`, `TMPDIR` and the
root-owned policy's settings are present and win where they overlap.

**Prerequisites, and what a missing one does.** The host needs `sudo` with the
non-interactive rule the tool writes (`(<agent>) NOPASSWD: /usr/bin/env`), the provisioned
agent account, bubblewrap, `/usr/bin/systemd-run`, and the agent's own systemd user manager
(`/run/user/<uid>`). The tree under test must be a real git worktree outside `/tmp` with
the ACL grant `apply` writes — the sandbox mounts a fresh `/tmp` and only binds what it was
told about, and the write itself is still the host's POSIX decision.

On an ordinary developer host a missing prerequisite **skips**, with every missing item
named at once instead of one per run. On a runner that declared itself with
`AGENT_ISOLATION_LAUNCHER_REQUIRED=1` it **fails** with the same list and an actionable
diagnostic: a skip on the host that was configured for the suite is a green run for a claim
nobody checked.

| Variable | Meaning |
|---|---|
| `AGENT_ISOLATION_LAUNCHER_TEST` | opt in to the live launcher suite |
| `AGENT_ISOLATION_LAUNCHER_REQUIRED` | this host MUST be able to run it: missing prerequisites fail, not skip |
| `AGENT_ISOLATION_LAUNCHER_AGENT` | the agent account, when it is not `agent` |
| `AGENT_ISOLATION_LAUNCHER_GROUP` | the collaboration group, when it is not `agent-dev` |

**On a disposable host**, the whole setup is: install the tool, run `apply` on one worktree,
and make sure the agent's manager is startable. Nothing else is created and nothing is left
behind — the suite builds its tree under `/var/tmp`, grants it with `setfacl`, and removes
it on the way out.

### The installer's `PATH`, proved by running it

`tests/test_install_sh.py` drives the real `install.sh` in a user namespace with a hostile
`PATH` in front of everything, holding marker executables named for the tools whose
resolution matters (`stat`, `readlink`, `dirname`, `uv`, `install`, `mktemp`, `chmod`,
`chown`, `sha256sum`, `runuser`, `su`, `python3`, ...). A marker that runs leaves a trace
file; the test asserts no trace exists and the install still succeeds with the trusted
tools.

A passing case is only evidence if the harness would CATCH the failure, so a companion test
runs a **sabotaged copy** of the script with the safe `PATH` assignment replaced by the
hostile directory, and asserts a marker `stat`/`dirname`/`readlink` really runs. That is what
makes "no marker ran" mean the reset did its job instead of meaning the markers were inert.

### The installer, on a real VM

`tests/test_install_sh.py` covers `install.sh`'s logic with root operations shimmed, which
cannot answer "does `chown` really reach root, does `runuser` really drop privileges, does
the lock resolve over the network". So there is a second suite that boots Fedora Cloud
under KVM and runs the shipped script as root, with nothing stubbed in the guest:

```console
$ AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -v   # ~17 min
$ AGENT_ISOLATION_VM_TEST=1        pytest tests/test_vm_install.py -v          # ~10 min
```

These are a pair, and the split is not arbitrary. The **container** suite is an opt-in
integration/E2E suite: real root, real `chown`, real `runuser`, a real network, one
throwaway container per case. The **VM** suite is the authoritative host-environment
evidence. A container cannot answer what the VM can — recorded example: Fedora Cloud
ships `/` at 0775 while the container image has 0755, so the "install is impossible on
a stock image" bug was invisible in the container and only the VM caught it.

Running the container suite first is a convenience, not a gate: it fails faster, so it
saves the ~10 minutes a VM run costs before it reports the same broken install. It says
nothing about the host environment the VM suite covers, and a container PASS is never a
substitute for a VM result. The VM evidence is what a release candidate rests on; the
container evidence is recorded separately, as its own result.

Both suites are order-independent: every case establishes the state it needs — an
installed tree, a provisioned host — instead of inheriting it from the case before, so a
case can be selected on its own and means the same thing.

Neither suite runs in ordinary CI — CI has neither docker nor KVM — so they are also not
run automatically before a release. That makes them easy to forget, and a green CI run
says nothing about the privileged paths they cover.

Before a release, run the suites by hand and record every result — a failure in
any of them is blocking, and a suite that could not run is **NOT RUN**, never a
pass. The third suite, the external process-runner contract suite (issue #66),
does not exist yet, so until it does it is recorded as `NOT RUN` with a reason
and the risk that leaves uncovered:

```console
$ AGENT_ISOLATION_CONTAINER_TEST=1 pytest tests/test_container_install.py -v   # ~17 min
$ AGENT_ISOLATION_VM_TEST=1        pytest tests/test_vm_install.py -v          # ~10 min
```

The record is a YAML file per candidate under `docs/releases/`, and
[`docs/release-checklist.md`](docs/release-checklist.md) is the process that produces
it: the exact candidate commit and the tag that names it, and for each of the three
suites — container, VM, and the process-runner contract — the command, the
environment, the date, the result and the retained log. A `NOT RUN` carries a reason
and an explicit acceptance of the risk it leaves uncovered, so missing infrastructure
is visible instead of silently green. `RELEASED` is possible only when all three
suites are `PASS`; any `FAIL` and any `NOT RUN` mean `HELD`.
`tests/test_release_evidence.py` checks every record in three levels — the shape of
the record, the claims that point at a file or at git, and whether the decision may
follow from the results — so one that drops a suite, points at a log that is not
there, or claims a decision the results do not support fails CI.

`tests/support/release_evidence.py` has ONE entry point for that: `validate_release_record(path,
repo_root)` checks a whole record and returns it, in the order a reader meets the
record — the YAML (a key written twice is refused), the schema, the logs, the tag and
the commit, the baseline, the decision. CI calls exactly that. The individual checks
stay public, because a unit test wants to break one thing at a time.

It is opt-in and skips without that variable, so the ordinary suite stays fast and
offline. It needs `/dev/kvm`, `qemu-system-x86_64`, `genisoimage` and `ssh`, and downloads
the Cloud image once into `~/.cache/isolation-vm/` (about 600 MB, digest-verified). Each
run boots a fresh overlay of the cached base, so the base is never mutated and the VM is
destroyed afterwards even on failure.

| Variable | Meaning |
|---|---|
| `AGENT_ISOLATION_CONTAINER_TEST` | opt in to the container integration/E2E suite |
| `AGENT_ISOLATION_VM_IMAGE` | use this local qcow2 instead of downloading |
| `AGENT_ISOLATION_VM_IMAGE_SHA256` | verify that image (required for a non-default URL) |
| `AGENT_ISOLATION_VM_CACHE` | where the download is cached |

It asserts what only a booted host can show: the tree ends up root-owned and not
group/world writable, the installed copy keeps working when the checkout is edited
afterwards, the collections land where `resolve_ansible` looks, the console script runs
for an unprivileged user, no build artifact is root-owned, `apply`/`check` succeed through
the installed tool, an upgrade leaves no staging directory behind, a failed upgrade leaves
the previous tree working, and `--uninstall` removes code without touching the account.

What the suite asserts is not the same as what a run has CONFIRMED. The recorded run of 2026-12-04 — [the record](docs/verification-records/2026-12-04.md) — confirmed the install, the copy that runs, the account, the launcher hand-off and the rollback that restores the ACL state it captured. It did **not** confirm the `apply`/`check` case: on that image the agent's systemd user manager is never started, so `check` cannot create the scope the launcher needs (`systemd-run failed: Failed to connect to user scope bus via local transport`). The case is still in the suite and still fails there — it is a gap of that environment, written down in §3 of the record, not a claim quietly made here.

The **host lifecycle** — a fresh provision, an idempotent re-apply, `check`, the
launcher's hand-off, git inside an authorized worktree, a rollback that restores the ACL
state it captured, a failure that leaves a host half-provisioned, a rollback that cannot
finish and keeps its journal, and a verdict that could not be taken — is verified on the
same guest, in `tests/test_vm_install.py::TestVMHostLifecycle`. The procedure those cases
follow, the evidence labels and the phase matrix are in
**[docs/verification.md](docs/verification.md)**.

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
  claims.py         the one place that decides whether a resource is ours: the proof
                    of each resource, and the confirmed/absent/foreign/unknown verdicts
  renameat2.py      the rename that publishes a directory without ever replacing a name
  artifact.py       the wheel preparation the installer runs as the invoking user
  provision.py      apply
  check.py          check, and the three-outcome Report
  launcher.py       run
  rollback.py       rollback
  ansible/agent-account.yml   the declarative half: group, account, home, ACLs
  ansible/requirements.yml    the pinned collection
tests/conftest.py             the shared fixtures (the scratch tree)
tests/support/                the fakes and builders the fixtures build on
tests/support/proc.py         the one helper every subprocess test runs through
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
tests/test_rollback_matrix.py  the failure boundaries of a rollback, and what each must leave
tests/test_recovery.py         the recovery contract: the failure injection after every
                              mutating stage, and what a retry does with what it leaves
tests/test_state.py           State, the atomic store, its lock, and the Journal
tests/test_proc.py             the contract of the one subprocess helper
tests/test_kernel_acl.py      the boundary, answered by the kernel in a user namespace
tests/test_ansible_acl.py     the declarative ACLs, matched against the kernel's answer
tests/test_artifact.py        the wheel preparation: selection, validation, refusals
tests/test_install_sh.py      install.sh, with root operations shimmed
tests/test_container_install.py  install.sh end to end in a container (opt-in, fast)
tests/test_vm_install.py      install.sh end to end on a booted VM (opt-in, authoritative)
tests/test_launcher_live.py   the production launcher's hand-off on a real host (opt-in)
tests/vm_harness.py           the cloud-init/KVM harness that suite uses
tests/test_release_evidence.py  the release records in docs/releases, checked
tests/support/release_evidence.py  the release record model, the three checks, and the one entry point
docs/verification.md          how the claims are proven on a host: the evidence labels, the
                              procedure, the phase matrix and the recorded evidence
docs/recovery.md              the recovery contract of a partly executed apply: the ten
                              stages, the pending claims and their proofs, the retry,
                              and what rollback cannot undo
docs/verification-records/    the dated record of a run: the environment, the observed verdicts
                              and what the run did not prove
install.sh                    the root-owned install
docs/release-checklist.md     the process that produces a release record
docs/releases/                one YAML record per release candidate, and its logs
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
