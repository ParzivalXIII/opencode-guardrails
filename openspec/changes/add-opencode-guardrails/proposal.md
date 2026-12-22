# Proposal

## Why

OpenCode sessions currently rely on agent instructions, ad-hoc permissions, and per-project CI for engineering safety, but there is no reusable, deterministic enforcement layer that runs inside the shared OpenCode server regardless of which model or agent performs the work. This change adds a lightweight global server plugin that enforces explicit tool/permission/filesystem policies, runs bounded post-execution quality checks on identifiable modified files, and records structured execution state with a read-only status interface — complementing (not replacing) OpenCode's native permissions, project test suites, and CI.

## What Changes

- Add a new global OpenCode server plugin (`opencode-guardrails`, TypeScript, Promise-based V2 plugin API) installed under `~/.config/opencode/plugins/` and loaded by the existing v2.6.6 background service.
- Add a versioned, validated policy configuration (protected paths, destructive shell patterns, external quality-check commands) loaded and validated at activation; invalid configuration prevents enforcement activation (fail closed), and policy changes require an explicit service restart.
- Add policy-engine enforcement through native interception points: `ctx.permission.hook("evaluate")` for permission decisions and `ctx.tool.hook("execute.before")` for pre-execution file-operation inspection, with structured violation records (ruleId, target, remediation, overrideRequired) and actionable rejection messages.
- Add path-safety evaluation (relative/absolute, traversal, symlinks, non-existent targets, session working-directory boundaries) that fails closed when a protected-path operation cannot be resolved.
- Add post-execution quality gates via `ctx.tool.hook("execute.after")` limited to reliably identifiable modified files (native write/edit/patch), with strict timeouts (3 s default / 5 s max), bounded output, a single concurrent external-check slot, and non-blocking warning behaviour on all check failures.
- Add bounded persistent state in native `ctx.storage`: latest-per-session snapshots (64 entries / 7-day expiry) and a chronological event ring (512 events / 1 MiB serialized cap), concurrency-safe, retaining only minimal operational metadata.
- Add a read-only `guardrails_status` tool reporting plugin/runtime version, activation health, policy version, registered hooks, recent violations/findings, availability warnings, and retention limits.
- Add unit/fixture tests covering policy, path, check, and state contracts, plus live VPS acceptance tests against the real service (activation, blocked fixture, missing-binary warning, timeout, retention overflow, restart recovery, resource measurements).

## Capabilities

### New Capabilities

- `plugin-activation`: Global discovery, startup validation, hook registration, health/fail-closed semantics, and activation logging of the guardrails plugin on the v2.6.6 server.
- `policy-enforcement`: Deterministic policy-engine evaluation, path safety, permission-hook decisions, pre-execution tool rejection with structured violation records, and narrow shell-command restrictions.
- `quality-gates`: Post-execution quality checks on identifiable modified files with strict resource limits and non-blocking failure behaviour.
- `execution-observability`: Bounded event/session state persistence in native plugin storage and the read-only status interface that exposes health, policy status, and recent findings.

### Modified Capabilities

(none — no existing specs)

## Impact

- **New code**: plugin package under `~/.config/opencode/plugins/opencode-guardrails/` (developed in this repo, installed globally), sources `src/{policy,paths,checks,state}.ts`, `index.ts`, `test/*`.
- **Dependencies**: `@opencode/plugin` pinned to 2.6.6 (matching the runtime); `typescript` + `@types/node` as devDependencies for typechecking; no database, logging framework, process-management framework, or shell parser introduced.
- **Runtime**: executes inside the existing `opencode serve --service` process (user systemd timer `opencode-service-start.timer`); no sidecar/daemon added. External check processes spawned transiently with `shell: false` and argument arrays.
- **Host**: quality-check commands limited to binaries verified present on the VPS (`node` v26.15.0, `jq`, `npx` on PATH; no linters on PATH) — unverified check rules stay capability-only and disabled.
- **Operations**: plugin install and policy changes require `opencode service restart`; live acceptance tests restart the shared service (authorized).
- **Non-goals**: no CI replacement, security sandbox, repo-wide analysis, autonomous review agent, second orchestrator, GUI/TUI, RPC part, database-backed observability, project-specific policy overrides, or shell-based touched-file detection in this release.
