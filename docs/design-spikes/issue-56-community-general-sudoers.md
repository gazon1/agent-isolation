# Issue 56 design spike: `community.general.sudoers` as the writer of the sudoers rule

Status: spike recorded; **no production implementation justified** — the Python leaf
`agent_isolation.sudoers` stays.

Issue: https://github.com/gazon1/agent-isolation/issues/56
Parent: #51. Related: #32, #57 (the `os.link` primitive), #58 (coordinator/leaf shape),
#59 (transaction and rollback boundaries).

## Gate result

The review asks the sudoers rule to be written by the Ansible module
`community.general.sudoers`. The module cannot satisfy the guarantees the
protocol in this repository makes about the file at the path, so the answer is
**no** — and the reason is not "Ansible modules are less testable" but four
concrete, measured behaviours.

Measured on this host (Fedora 44, `community.general` 14.1.0 installed into a
scratch collections directory, `ansible-core` 2.21.5, the module run for real
against a path in that directory):

| What the protocol in this repo guarantees | What `community.general.sudoers` does |
|---|---|
| a file this tool did not write is never replaced | **overwrites** it — the module reported `first_changed: true` for a file it had not written |
| the rule is installed atomically, and the mode is right before the bytes are readable | `open(file, "w")` + `chmod 0440` — not atomic, and `EACCES` against the `0440` root-owned file this project's own apply creates |
| the installed bytes are `config.sudoers_rule` | **generates** the rule text itself; the format differs from the configured rule |
| the file name belongs to this project (`50-agent-account`) | `name` **is** the file name, so the module's `name` and the file name are the same thing — the tool's own naming and the module's argument collide |
| the rule is removed only when the journal says this tool created it | `state: absent` deletes unconditionally |
| no new dependency | adds `community.general`; the repo pins `ansible.posix` 2.2.2 only (`src/agent_isolation/ansible/requirements.yml`) |

The review's own escape hatch applies: the module is not usable for a path
another administrator may own.

`ansible.builtin.copy` with `force: false` is a usable **never-replace**
primitive — `ansible/modules/copy.py:575-583` ends in
`module.exit_json(msg="file already exists", ..., changed=False)`. It is still
not a replacement: it skips **silently**, and it cannot tell "our rule" from "a
foreign file". Silence is exactly what this protocol must not have: the
developer has to be told that the path holds somebody else's file.

## What the leaf already gives, and a module cannot

The leaf `agent_isolation.sudoers` is a **leaf** in the import-linter contracts
(`pyproject.toml`): it depends on `errors` and `runner` and on nothing else in
the project. It offers four things a module call does not:

1. **Identity, not names.** The file that lands is compared with the file the
   apply wrote by device and inode, read from an open descriptor — a name can
   be pointed at another file at any moment, a descriptor cannot.
2. **A file and its claim are one operation.** When the ownership record cannot
   be persisted, the installation is taken back, so the host and the journal
   always agree. A module that writes the file and returns cannot do this; the
   record is written by the caller, after the module returned.
3. **A dry run asks the same questions.** The check is the same code path; only
   the writing is left out.
4. **Refusals with words.** Every refusal names the path and says what was not
   done and what the operator has to look at.

## Candidate shape, only if the module changes

Do not implement this shape until a module with these properties exists.

1. **A never-replace write that is loud.** The module must refuse to write a
   file it did not write, and say so in the task result — not skip silently.
2. **Bytes, not generated text.** The rule must be given, not composed by the
   module, so that the installed file and `config.sudoers_rule` are the same
   thing.
3. **The file name and the rule are separate arguments**, so this project keeps
   its own naming convention.
4. **Ownership-aware removal.** The removal must be possible only for a file
   this tool recorded as created, with the content check this repository
   already does (`rollback._execute_sudoers`).

Until then the module is a *writing* tool, and this protocol is a *promotion*
protocol — the difference is the refusal.

## The other three review points

Recorded here for completeness; each has its own issue.

- **#57 — `os.link` instead of the `renameat2` ctypes wrapper.** Accepted and
  implemented: `RENAME_NOREPLACE` needs kernel ≥ 3.15 and returns `EINVAL` on a
  filesystem without support, `os.link` works everywhere and raises
  `FileExistsError` on a taken name. The temporary file now carries a dot, so
  `sudo` does not read it in an include directory while it waits for the link.
- **#58 — `Provisioner` as coordinator, the protocol as a leaf.** Already true:
  `provision.py` makes no direct mutating calls (only `runner.capture` reads and
  `self.ansible.run`), and the layering contract keeps the leaf leaf. What is
  missing is a guard that fails when a coordinator grows a mutating call again.
- **#59 — transaction and rollback boundaries.** Mostly covered already: every
  knowable refusal is asked before the first write, the rollback plan is built
  from the journal, and the file and its claim are one operation. The one gap —
  no provision-level test for a second apply after a failed apply — is closed.

## Appendix — reproducing the measured probes

```bash
# The module, against a path that already holds a file it did not write.
mkdir -p ~/.cache/agent-isolation-tmp/probe && cd ~/.cache/agent-isolation-tmp
ansible-galaxy collection install community.general -p ./collections   # -> 14.1.0
ANSIBLE_COLLECTIONS_PATH=./collections ansible-playbook -i localhost, -c local \
  -e probe_dir=$PWD/probe probe.yml
# -> the file at the path is rewritten; `first_changed: true` for content the
#    module did not write.

# The never-replace primitive that does work, but silently.
ANSIBLE_COLLECTIONS_PATH=./collections ansible-playbook -i localhost, -c local \
  -e probe_dir=$PWD/probe probe_copy.yml
# -> "file already exists", changed=false, the foreign content preserved.

# The portable never-replace link.
python3 - <<'EOF'
import os, pathlib
d = pathlib.Path("linktest").resolve()
(d / "taken").write_text("somebody else's")
try:
    os.link(d / "taken", d / "taken2")
except FileExistsError as error:
    print("FileExistsError", error.errno)   # 17, the taken content untouched
EOF
```

## Gaps / open questions

- **The module cannot be exercised as root here.** This session runs as uid
  1000, so the `0440` root-owned target an actual apply creates could not be
  written to; the overwrite probe therefore ran against a `0644` target. The
  `EACCES` conclusion follows from the module's `open(file, "w")` on a file
  this project creates `0440` root-owned, which is what the mode setting in
  `_create_the_rule_file` does.
- **No module offers a "refuse loudly" write today.** A community module
  proposal is possible but is not this project's job; the spike's answer is
  "no" for now, not "never".
- **The `community.general` dependency would be new** for a repository that
  pins one collection. That alone is not the reason — the overwrite is.

## Decision

Keep the Python leaf `agent_isolation.sudoers` as the writer of the sudoers
rule, and keep the module out of the dependency set.

Revisit only when a module can refuse to write a file it did not write, takes
the rule as bytes, and separates the file name from the rule — then this spike
is a candidate shape, not a decision.
