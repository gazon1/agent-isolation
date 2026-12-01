# Issue 27 design spike: capability leases and on-demand resource lifecycle

Status: spike recorded; **no production implementation justified yet**.

Issue: https://github.com/gazon1/agent-isolation/issues/27  
Parent: #4. Related: #13 policy, #14 heavy pool, #15 systemd/Bubblewrap lifecycle, #10/#26 launcher/session boundary.

## Gate result

Issue 27 requires a concrete resource and one actual caller/session workflow before
implementation. This repository currently has **no concrete on-demand resource** that needs
lifecycle coordination beyond what systemd already provides.

Evidence in the current tree:

- No MCP server, emulator, adb, or resource-lease code exists (`rg -in --glob '!docs/design-spikes/**' "mcp|model context protocol|emulator|adb|lease" src/ README.md docs/` finds only `/dev/kvm` boundary checks and heavy slot-retirement prose; the design spike itself is excluded by the glob).
- `heavy` already provides cooperative build-slot coordination (#14); issue 27 explicitly excludes replacing it.
- `run` already places every agent session in one systemd user scope owned by the agent's user manager, with cgroup limits declared by host policy (#15). The scope tracks and terminates the process tree as a unit.
- Host policy (#13) already resolves named capabilities/resources/devices into a deterministic execution plan; it has no lease/resource-lifecycle concept because no concrete resource has required one.
- The launcher already has an admission step (`agent_isolation.session`) that re-checks host state inside the transition before the sandbox starts.

Because no concrete resource/caller/workflow is demonstrated, the spike outcome is
**no new production code**. A generic lease manager, MCP gateway, scheduler, supervisor,
cgroup manager, sandbox backend, or workflow engine would violate issue scope.

## What systemd already provides (measured on this host)

Host probe, Fedora 44, systemd 259 (`systemd 259.9-1.fc44`), user manager active for uid 1000:

| Probe | Result | Relevance |
|---|---|---|
| `systemd-run --user --scope --unit=... -p CollectMode=inactive-or-failed -- ...` | scope ran, command executed, scope active while command ran | current session lifecycle primitive; already used by `agent_isolation.systemd` |
| `systemd-run --user --unit=... --collect --wait -p Type=oneshot -- ...` | transient service ran and exited success | on-demand one-shot/startup primitive |
| transient service with `BindsTo=<scope>.scope` and `After=<scope>.scope` | service became active while scope held | native dependency/cleanup edge for a resource bound to a session scope |
| `systemd-run --user --unit=... --on-active=1h --timer-property=AccuracySec=1s -- ...` | timer became active | native timer primitive; only relevant if a proven resource needs delayed/periodic cleanup |

These probes show that systemd can express transient unit lifecycle and simple dependency
edges without a custom supervisor. They do **not** prove a missing project requirement.

## Candidate shape, only if a concrete resource appears later

Do not implement this shape until Phase 0 names one real resource and caller/session flow.

1. **Concrete resource first.** Pick one resource (example class: local MCP server, emulator, or other long-running helper) and one caller/session workflow. "MCP server or emulator" is not a requirement.
2. **Model it as a systemd transient unit.** Prefer a transient *service* for a long-running process owned by systemd; keep the existing *scope* for the agent session. Use native properties/dependencies (`BindsTo`, `PartOf`, `StopWhenUnneeded`, `CollectMode`, `RuntimeMaxSec`, resource controls) only as needed by the proven case.
3. **Authorization stays in #13 host policy.** Any new name would be a host-policy-owned capability/resource name resolved into the existing execution plan. No project-manifest paths, devices, arbitrary unit properties, or arbitrary command lines.
4. **No exposure before readiness.** A tool/endpoint must not be exposed until authorization and readiness succeed. Readiness failure cleans up the partially started resource.
5. **Session binding.** If resource is session-scoped, bind cleanup to the session scope/unit and prove stop on session exit. If shared, prove reference counting only for that resource; do not add a generic lease registry unless systemd deps/references/timers are shown insufficient.
6. **Durable state only with proof.** A durable lease registry/file lock is acceptable only if restart/reconnect/reference semantics cannot be represented safely with systemd state. Reuse existing project facilities (`StateStore` lock patterns) rather than inventing a separate state system.
7. **Process tree ownership.** systemd owns the resource process tree/cgroup; no custom supervisor/cgroup manager.

## Minimum systemd/client prerequisites (if implemented later)

- Linux host with systemd user manager available for the agent account (`user@<uid>.service` reachable or startable), same constraint already required by `run`.
- Unified cgroup v2 for enforced resource-control properties, same constraint already enforced for agent session limits.
- `systemd-run`, `systemctl --user`, and `systemd-analyze`/`journalctl` available for diagnosis; no extra Python D-Bus/client library required for an initial shell-out spike.
- If a future implementation needs richer unit introspection than shelling out, evaluate `pystemd`/D-Bus against the trust boundary before adding a dependency; do not add it preemptively.


Additional probe (recorded): stopping a holder scope (`systemd-run --user --scope ... sleep`) caused a transient service with `BindsTo=<holder>.scope` + `After=<holder>.scope` to become inactive (observed locally with systemd 259). This demonstrates a native dependency-driven stop path, not a project lease protocol.

## Appendix — reproducing the measured probes

Host probe, Fedora 44, systemd 259 (`systemd 259.9-1.fc44`), user manager active for uid 1000.

```bash
# Transient scope: the scope ran, the command executed, the scope was active while it ran.
systemd-run --user --scope --unit=<holder> -p CollectMode=inactive-or-failed -- <command>

# Transient one-shot service: it ran and exited successfully.
systemd-run --user --unit=<svc> --collect --wait -p Type=oneshot -- <command>

# Transient timer: it became active.
systemd-run --user --unit=<timer> --on-active=1h --timer-property=AccuracySec=1s -- <command>

# Holder scope plus the transient service bound to it: stopping the holder stops the service.
systemd-run --user --scope --unit=<holder> -- /bin/sleep 300
systemd-run --user --unit=<svc> -p BindsTo=<holder>.scope -p After=<holder>.scope -- /bin/sleep 300
systemctl --user stop <holder>.scope
```

Observed: the transient scope held the command, the bound transient service followed its holder into
the inactive state, and the timer became active. All four probes were expressible with native systemd
facilities — no custom supervisor, cgroup manager, scheduler or D-Bus client.

## Gaps / open questions

- **No concrete resource selected.** Until one is named, acceptance criteria requiring idempotent acquire/release, shared-reference tests, readiness cleanup, and restart semantics cannot be honestly satisfied.
- **Session identity for shared consumers.** Current launcher exposes a session scope unit name; a shared resource would need a defined consumer identity and proof that systemd dependency edges or a small durable record can represent it safely.
- **Tool exposure path.** Issue 27 mentions not exposing a tool until authorization/readiness succeed and revoking access before releasing final reference. This repository currently has no generic tool gateway; any future work must define a narrow route for the proven resource, not a gateway.
- **Manager lifecycle.** Agent user manager is started on demand in current launcher flow; a resource that must outlive the session would need explicit lifecycle/linger policy, justified by the concrete resource.
- **Restart semantics.** `systemd` can restart units, but project policy must decide whether an agent-requested resource is restartable, idempotent, and what "ready" means.

## Decision

Do **not** implement a lease coordinator/resource lifecycle subsystem now. The required
design spike finds no demonstrated concrete resource in this repository, and existing
systemd/launcher/policy/heavy components already cover current lifecycle needs.

Revisit implementation only when a real resource and caller/session workflow are named and
the Phase 0 checks in #27 are completed for that resource.
