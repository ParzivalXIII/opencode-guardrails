# opencode-guardrails

A **global OpenCode v2.6.6 server plugin** that enforces explicit tool, permission, and
filesystem policy, runs bounded post-execution quality checks, records bounded operational
state, and exposes a read-only `guardrails_status` tool.

The plugin runs inside the existing `opencode serve --service` process — no sidecar or extra
resident process. Package version `0.1.0`, TypeScript ESM (`"type": "module"`), entry `index.ts`.

## What it does

Four hooks plus one read-only tool, registered at activation:

| Hook / tool | Responsibility |
|---|---|
| `event.subscribe` | Observational feed under a single elected leader; event-id dedupe and allowlisted metadata only. |
| `tool.execute.before` | Extracts native `write`/`edit`/`patch` targets, resolves paths, evaluates protected-path rules, and rejects hard denials before execution by throwing the host-aliased `Tool.Error` from `@opencode/plugin/promise/tool`. Persists canonical violation records. |
| `permission.evaluate` | Shell rules (literal `deny`, regex `ask` escalation) over parsed command segments plus a joined fallback, and file write-class protected-path decisions; respects native `deny` without duplicate plugin decisions. |
| `tool.execute.after` | Bounded `node --check` / `jq empty` checks on completed `write`/`edit`/`patch` with identifiable paths; never blocks or modifies the tool result. |
| `guardrails_status` | Read-only status tool reporting versions, health, hooks, policy categories, bounded usage counters, availability warnings, and recent violations/findings/events/snapshots. No prompts, arguments, or file contents. |

## Requirements

- OpenCode **v2.6.6** (`@opencode/plugin` pinned to `2.6.6`).
- Node.js — verified on **v26.15.0**; `npm` for the local scripts.
- `node` and `jq` on `PATH` for the two configured quality checks (host-verified: `/usr/bin/node` v26.15.0, `/usr/bin/jq` 1.7).

## Install and activate

The service discovers global plugins under `~/.config/opencode/plugins/`, including symlinked
package directories:

```bash
ln -s /home/parzival/Projects/opencode-guardrails \
      ~/.config/opencode/plugins/opencode-guardrails
/home/parzival/.opencode/bin/opencode plugin list
/home/parzival/.opencode/bin/opencode service restart
```

Confirm activation with the read-only `guardrails_status` tool (via an agent or Code Mode):
expect `status: "active"`, `reason: null`, `pluginVersion: "0.1.0"`,
`runtimeVersion: "2.6.6"`, `policyVersion: "1"`, the four hooks above,
`policyCategories` protected 4 / shell 6 / checks 2, and `availabilityWarnings: []`.

Policy is loaded and validated **only at activation** and frozen for the service process epoch.
Editing `policy.json` while the service runs does not change enforcement (a same-process hot
reload logs `guardrails.policy.frozen` and reuses the persisted policy); run
`opencode service restart` after any policy edit. See [docs/operations.md](docs/operations.md)
for the full install, policy-edit, rollback, and diagnostics procedures.

## Policy overview

[policy.json](policy.json) is version `1` with `enforcement: "on"` and **12 rules**:

- **4 protected-path rules** — `PROTECTED_HOME_SECRETS` (`~/.ssh/**`, `~/.gnupg/**`, `~/.aws/**`),
  `PROTECTED_SERVICE_CONFIG` (`~/.config/systemd/user/**`), and
  `PROTECTED_OPENCODE_STATE` (`~/.local/share/opencode/**`) hard-deny;
  `PROTECTED_GIT_INTERNALS` (`.git/`, `../.git/`, `../../.git/`, session-relative) uses native
  `ask` escalation. Traversal (`../`) hardening is enforced by the path resolver.
- **6 shell rules** — 3 literal `deny` (`mkfs`, `wipefs`, fork bomb) and 3 regex `ask`
  (`rm -rf /`, `dd ... of=/dev/`, `git push ... --delete`).
- **2 quality checks** — `node --check {file}` for `.js`/`.mjs`/`.cjs`, `jq empty {file}` for `.json`.

Rule semantics, rationale, and the change procedure are documented in
[docs/policy-rules.md](docs/policy-rules.md).

## Repository layout

| Path | Purpose |
|---|---|
| [index.ts](index.ts) | Plugin entry (`Plugin.define`), activation sequence, policy-epoch freeze, status-first registration. |
| [src/](src/) | Policy/path/target engines, ordered hook registry, enforcement, permission evaluation, checks, quality, state, status. |
| [test/](test/) | 12 `node --test` files (187 tests). |
| [policy.json](policy.json) | Approved v1 rule matrix (4 protected paths / 6 shell rules / 2 checks). |
| [docs/](docs/) | Operations guide, policy rules, API verification, implementation report, activation log evidence, and `docs/evidence/`. |
| [docs/evidence/](docs/evidence/) | 58 historical acceptance and probe evidence files (3.4 MB; read-only archive). |
| [probe/](probe/) | Throwaway Phase 1 observational probe plugin source, retained for reference (not installed). |
| [openspec/specs/](openspec/specs/) | Four durable main specs: `plugin-activation`, `policy-enforcement`, `quality-gates`, `execution-observability`. |
| [openspec/changes/archive/2026-12-22-add-opencode-guardrails/](openspec/changes/archive/2026-12-22-add-opencode-guardrails/) | Archived change artifacts (proposal, design, tasks, spec deltas). |
| [.agents/](.agents/) | Project-local OpenSpec workflow skills. |

## Verification

Current verified results (Node v26.15.0, 2026-12-24):

```bash
npm test                    # 187 tests, 187 pass, 0 fail, 0 skipped
npm run typecheck           # tsc --noEmit, exit 0
npx tsc --noEmit            # exit 0
```

Live service (`opencode serve --service`, v2.6.6): `guardrails_status` reports `active`,
`policyVersion: "1"`, four hooks, approved categories, and zero availability warnings.
No CI is configured, and no system linter is installed on the host.

## Documentation map

- [docs/operations.md](docs/operations.md) — install, activation, restart, policy editing, rollback, diagnostics.
- [docs/policy-rules.md](docs/policy-rules.md) — approved rule matrix, matcher semantics, rationale, host binary verification.
- [docs/api-verification.md](docs/api-verification.md) — OpenCode v2.6.6 plugin API probe evidence and design implications.
- [docs/implementation-report.md](docs/implementation-report.md) — architecture, accepted results, known limitations (§9), Oracle findings remediation (§10).
- [docs/activation-log-evidence.log](docs/activation-log-evidence.log) — foreground stdout capture of activation/frozen-policy entries.
- [docs/evidence/](docs/evidence/) — historical acceptance and probe evidence records.

## Known limitations

- In service mode stdout goes to `/dev/null`, so plugin `console.*` activation and frozen-policy
  lines do not appear in `opencode.log`; captured foreground output is in
  [docs/activation-log-evidence.log](docs/activation-log-evidence.log).
- Raw HTTP `POST /api/session/:id/shell` bypasses permission evaluation (native OpenCode gap);
  the plugin makes no sandbox claim.
- No system linter binaries on the host; lint-based checks remain capability-only.
- `.git` nesting deeper than two levels above the session directory is not covered by the fixed
  session-relative prefix list.
- Ask-escalation shell rules and real native `patch` execution were unit-tested only.
- Per-location plugin instances share one SQLite `kv` namespace and coordinate through
  process-wide `globalThis` plus bounded write-conflict retries.

Full detail in [docs/implementation-report.md](docs/implementation-report.md) §9 and §10.
