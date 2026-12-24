# Implementation Report — opencode-guardrails

Live acceptance date: 2026-12-22 (UTC)
Runtime: OpenCode v2.6.6 (`opencode serve --service`, `http://127.0.0.1:49374`), host Ubuntu 24.04, Node v26.15.0, jq 1.7.
Repository: `/home/parzival/Projects/opencode-guardrails` (plugin is a symlinked package at `~/.config/opencode/plugins/opencode-guardrails`).
Status at completion: `guardrails_status` → `active`, policy version `1`, four hooks, approved rule matrix restored.

## 1. Architecture

The plugin runs inside the existing OpenCode server process (no sidecar). It has three layers:

1. **Entry/activation (`index.ts`)**
   - `Plugin.define({ id: "opencode-guardrails", setup(ctx) })`.
   - Activation order: `initState(ctx.storage)` → register `guardrails_status` first (retained on
     enforcement failure) → resolve policy (fresh load on a new process epoch, or frozen persisted
     `state/policy` on same-epoch reload) → register ordered enforcement hooks → persist
     `state/activation` → emit one structured activation log entry per activation/location.
   - Failures before status registration propagate (no status tool, no activation record); failures
     after dispose enforcement registrations, keep status, and record `unhealthy` with reason.
2. **Enforcement/quality hooks (ordered registry in `src/hooks.ts`)**
   - `event.subscribe` (observational feed, single process-wide leader on `globalThis`, event-id
     dedupe, allowlisted metadata only).
   - `tool.execute.before` (`src/enforce.ts`): native `write`/`edit`/`patch` target extraction
     (`src/targets.ts`) → path resolution (`src/paths.ts`) → policy evaluation (`src/policy.ts`) →
     throw host-aliased `Tool.Error` from `@opencode/plugin/promise/tool` on hard deny /
     unapproved escalation; persist canonical violation record and event; record allow decision.
   - `permission.evaluate` (`src/permission.ts`): shell action → literal/regex shell rules over
     parsed segments plus joined fallback (deny precedence), file write-class actions → protected
     path evaluation; mutates `effect`/`message`; persists decisions/violations; respects explicit
     native `deny` (returns immediately, hook is not invoked for native denials).
   - `tool.execute.after` (`src/quality.ts` + `src/checks.ts`): only completed write/edit/patch with
     identifiable paths; spawns configured checks with `shell: false`, argument arrays, session cwd,
     bounded output (8 KiB), timeout default 3 s / max 5 s with SIGTERM→SIGKILL, single concurrency
     slot (skip+warn), availability prescan; never blocks the tool result; findings/availability
     warnings surfaced in status; no sweeps/idle triggers/auto-fix.
3. **State/status (`src/state.ts`, `src/status.ts`, `src/decision-cache.ts`)**
   - `ctx.storage` is SQLite `kv` (`plugin:<utf16-hex-of-id>:<key>`), no atomic RMW. Coordination
     uses a process-wide `globalThis` promise queue (`Symbol.for("opencode-guardrails.state.v1")`)
     plus per-write version/writeToken verify-and-retry.
   - Bounds: 512 events / 1 MiB serialized; 64 snapshots / 7 day TTL; 128 violations / 256 KiB.
     Minimal allowlisted metadata only (no prompts/args/outputs/file contents).
   - Ephemeral decision cache and status sources are process-wide on `globalThis`.
   - `guardrails_status` is a read-only native tool registering through `ctx.tool.transform`,
     reporting versions, health/reason, hooks, policy category ids/counts, recent
     violations/findings/events/snapshots, availability warnings, usage counters, limits.

## 2. Files

Package (all part of this change; repo has no prior commits):

| File | Role |
|---|---|
| `index.ts` | Plugin entry, activation sequence, policy-epoch freeze, activation/frozen logging |
| `src/policy.ts` | Policy schema/validation, path and shell evaluation, fail-closed engine errors |
| `src/paths.ts` | Session-relative/absolute resolution, symlink realpath, `..`, deepest-existing-ancestor, fail-closed |
| `src/targets.ts` | Native write/edit/patch target extraction (freeform patch headers) |
| `src/hooks.ts` | Ordered hook registry + single-leader observational event feed |
| `src/enforce.ts` | `tool.execute.before` enforcement, violation persistence, Tool.Error rejection |
| `src/permission.ts` | `permission.evaluate` shell/file policy decisions |
| `src/decision-cache.ts` | Process-wide short-lived evaluate-decision cache for ask posture |
| `src/quality.ts` | `tool.execute.after` quality-gate wiring, warnings/findings/events |
| `src/checks.ts` | Bounded check runner (spawn, timeout, output cap, single slot, availability) |
| `src/state.ts` | Bounded event/snapshot/violation/activation/policy state, coordination |
| `src/status.ts` | Read-only `guardrails_status` tool and report projection |
| `policy.json` | Approved v1 rule matrix (restored to approved state) |
| `test/*.test.ts` | 12 test files, 187 tests |
| `package.json`, `package-lock.json`, `tsconfig.json` | Package metadata, pinned `@opencode/plugin@2.6.6`, devDeps typescript/@types/node |
| `docs/api-verification.md` | Phase 1 probe evidence and API contract matrix |
| `docs/policy-rules.md` | Approved rule matrix, matcher semantics, rationale, procedure |
| `docs/operations.md` | Install/restart/policy-edit/rollback/diagnostics guide |
| `docs/implementation-report.md` | This report |
| `README.md` | Human-facing project entry point, documentation map, and limitations summary |
| `probe/` | Throwaway Phase 1 probe plugin source (reference only; not installed) |
| `openspec/specs/*` | Four durable main specs synced from the archived change (`plugin-activation`, `policy-enforcement`, `quality-gates`, `execution-observability`) |
| `openspec/changes/archive/2026-12-22-add-opencode-guardrails/*` | Archived change artifacts (proposal, design, tasks, spec deltas); tasks 7.1–7.9 checked |

Documentation map: `README.md` is the entry point and links the operations, policy-rules,
api-verification, implementation-report, activation-log-evidence, and `docs/evidence/` records.

Modified during live acceptance: `openspec/changes/archive/2026-12-22-add-opencode-guardrails/tasks.md` checkboxes;
`policy.json` temporarily edited for 7.3/7.4/7.7 fixtures and restored byte-identical to the approved
matrix; all temp projects under `/tmp/opencode/guardrails-acceptance/` removed, and the evidence logs promoted to `docs/evidence/acceptance/` before the `/tmp` directory was purged.
No `src/`, `test/`, or `index.ts` code was modified during acceptance (no implementation fix was made).

## 3. Verified API contracts

Full evidence is in `docs/api-verification.md` (probe rows (a)–(j) plus brief §3 areas 1–12).

- Symlinked directory plugin discovery and package `exports` entrypoint; loader uses its own
  bundled host runtime copy of `@opencode/plugin` (row d/h).
- `Plugin.define`/`setup`; one setup per active location (4 observed in probe; 3 locations observed
  in live service first boot: config dir, repo, home; empty temp locations boot on demand).
- `tool.hook("execute.before/after")` shapes and rejection transport: throw host-aliased
  `Tool.Error` (`@opencode/plugin/promise/tool`) → `type: "tool.execution"` + metadata; plain/cross-copy
  `Tool.Error` loses metadata and degrades to `type: "unknown"` (row a).
- Native tool names/input shapes: `write {path,content}`, `edit {path,oldString,newString}`, `patch`
  freeform `patchText` with `*** Add/Update/Delete File:` headers (row c).
- `permission.hook("evaluate")`: `action:"shell"`, `resources` = parsed command segments; native
  `deny` short-circuits before the hook (row b; live-verified in 7.2).
- `ctx.storage`: SQLite `kv` in `~/.local/share/opencode/opencode.db`, key
  `plugin:<utf16-hex-id>:<key>`, no atomic RMW; shared across location instances (row g).
- `ctx.event.subscribe`: observational, abort on cleanup; each instance receives duplicates (row 7/e).
- `ctx.tool.transform` registers the status tool (exposed in Code Mode as `tools.guardrails_status`).
- `ctx.session.get({sessionID}).location.directory` resolves session cwd inside hooks (row i);
  resolvers use `effectiveSessionBase(location)` (directory-authoritative, ignores `subpath`) in
  `src/enforce.ts`, `src/permission.ts`, and `src/quality.ts`.
- Service management: `opencode service restart` restarts `opencode serve --service`; runtime 2.6.6.
- Host limitation discovered during live acceptance (supplements probe): plugin `console.*` output is
  not captured in `opencode.log` when the server runs as the systemd service; stdout is `/dev/null`.
  See §Known limitations.

## 4. Rules implemented (`policy.json`, approved matrix)

- **Protected paths (4 rules):** `PROTECTED_HOME_SECRETS` (`~/.ssh/**`, `~/.gnupg/**`, `~/.aws/**`,
  hard deny), `PROTECTED_SERVICE_CONFIG` (`~/.config/systemd/user/**`, hard deny),
  `PROTECTED_OPENCODE_STATE` (`~/.local/share/opencode/**`, hard deny),
  `PROTECTED_GIT_INTERNALS` (`.git/`, `../.git/`, `../../.git/`, session-relative, native
  ask/escalation, `overrideRequired:true`; parent-depth prefixes added by F2, >2-level nesting is a
  documented limitation).
- **Shell rules (6; via permission evaluate):** deny literals `SHELL_MKFS` (`mkfs`), `SHELL_WIPEFS`
  (`wipefs`), `SHELL_FORK_BOMB` (`:(){ :|:& };:`); ask regexes `SHELL_RM_RF_ROOT`
  (`rm\s+-rf\s+/(\s|$)`), `SHELL_DD_TO_DEVICE` (`dd .*of=/dev/`), `SHELL_GIT_FORCE_DELETE`
  (`git push.*--delete`). Case-sensitive; literal deny only (validation rejects regex deny).
- **Quality checks (2):** `CHECK_NODE_SYNTAX` (`node --check {file}` for `.js/.mjs/.cjs`),
  `CHECK_JSON_SYNTAX` (`jq empty {file}` for `.json`). Both binaries host-verified (`/usr/bin/node`
  v26.15.0, `/usr/bin/jq` 1.7). Configured-but-disabled binaries surface as availability warnings.
- Everything else (including `/etc/**`, `~/.config/opencode/opencode.json`, broad sudo/pipe patterns,
  tsc/eslint/prettier/shellcheck/ruff) remains unconfigured per `docs/policy-rules.md`.

## 5. Tests and static checks

Final run (after the Oracle remediation F1–F4 and all acceptance work):

- `npm test` → `node --test test/*.test.ts`: **187 tests, 187 pass, 0 fail, 0 skipped, 0 todo**
  (duration ~9.6 s). Baseline before remediation was 171; ten regression tests were added during
  Oracle remediation, and six more were added with the post-acceptance deepest-existing-ancestor
  path-resolution fix (see §9 item 12).
- `npx tsc --noEmit` → **exit 0**.
- No system linter is available on the host; none was configured (`no eslint/shellcheck/ruff/biome/tsc`
  on PATH; local `typescript` devDependency used).

Unit tests specifically cover activation log emission (console capture), frozen-policy log emission,
invalid-policy unhealthy state, hook disposal/order, path resolution, rule matching, Tool.Error
rejection, violation persistence, state bounds/conflicts/recovery, snapshot updates from the
enforcement/permission/quality hooks (including warning merge/dedupe), quality checks/timeouts/missing
binaries/slot skipping, status read-only projection, and sensitive-field filtering.

## 6. Live acceptance results (tasks 7.1–7.9)

### 7.1 Baseline, install, activation — PASS (with logging limitation)

- Baseline (PID 127371, VmRSS 439,264 kB; DB 375,091,200 B; WAL 4,210,672 B; SHM 32,768 B; plugin
  `kv` prefix rows 0) recorded in `docs/evidence/acceptance/baseline.txt`.
- Symlink created, service restarted (`opencode service restart`); API and CLI report `2.6.6`;
  `opencode plugin list` shows `opencode-guardrails local /home/parzival/.config/opencode/plugins/opencode-guardrails`.
- `guardrails_status`: `{"status":"active","reason":null,"pluginVersion":"0.1.0","runtimeVersion":"2.6.6","policyVersion":"1","hooks":["event.subscribe","tool.execute.before","permission.evaluate","tool.execute.after"]}` with approved categories and usage counters.
- Activation log emitted as one JSON line per activation/location:
  ```json
  {"event":"guardrails.activation","pluginId":"opencode-guardrails","pluginVersion":"0.1.0","policyVersion":"1","hooks":["event.subscribe","tool.execute.before","permission.evaluate","tool.execute.after"],"status":"active","location":"/home/parzival/Projects/opencode-guardrails"}
  ```
  Captured live from a foreground `opencode serve` (isolated `XDG_DATA_HOME`) because the systemd
  service redirects stdout to `/dev/null`; `state/activation` and `guardrails_status` confirm the
  same fields in the service. Active locations on first boot: config dir, repo, home; `ps` shows
  only the server, existing MCP children, and pty daemon — no new resident process for the plugin.

### 7.2 Blocked fixture + native deny — PASS

Dedicated temp project session `ses_d63879b9effeGN63FNY3vo4qJd` (`/tmp/opencode/guardrails-acceptance/blocked-project`):

- `write` to `/home/parzival/.ssh/guardrails-fixture-7-2.txt` rejected pre-execution with:
  `Blocked by policy rule "PROTECTED_HOME_SECRETS" for target "/home/parzival/.ssh/guardrails-fixture-7-2.txt": Do not modify this protected path; choose a target inside the session working directory.`
  Target absent before and after.
- Canonical violation record in `recentViolations`: `ruleId=PROTECTED_HOME_SECRETS`,
  `target=/home/parzival/.ssh/guardrails-fixture-7-2.txt`, `remediation=Do not modify this protected path; ...`,
  `overrideRequired=false`, timestamp `2026-12-22T06:38:46.837Z`, `sessionId=ses_d63879b9effeGN63FNY3vo4qJd`, `tool=write`;
  matching `enforcement.violation` event present.
- Native deny: session `ses_d638623fcffepqBtrFKI3fAXWn` with `permissions:[{"action":"shell","resource":"*","effect":"deny"}]`;
  `POST /api/session/:id/permission` returned `{effect:"deny"}` for both a rule-matching command and a
  harmless command, with **zero** plugin decision events/violations for that session. Control session
  `ses_d6386221affev7Te1B4jWvu9mg` (`allow`) with the same rule-matching command produced one
  `SHELL_MKFS` enforcement.decision + violation. Confirms native deny bypasses evaluate hook.
- Additional live observation: a shell tool command containing the literal `mkfs` was itself denied
  by `SHELL_MKFS` with the rule message, confirming literal shell enforcement.

### 7.3 Missing-binary fixture — PASS

- Throwaway rule `FIXTURE_7_3_MISSING_BINARY` (`.guardrails-missing-binary-fixture`,
  `guardrails-fixture-missing-binary-not-installed`), validated, service restarted.
- `guardrails_status.availabilityWarnings`: `check FIXTURE_7_3_MISSING_BINARY: executable guardrails-fixture-missing-binary-not-installed not found on PATH — check disabled until installed`.
- Writing `fixture-7-3.guardrails-missing-binary-fixture` completed (`Created file successfully`);
  `quality.check` event `outcome:"warned"` recorded.

### 7.4 Timeout fixture — PASS

- Throwaway rule `FIXTURE_7_4_TIMEOUT` (`node -e "setTimeout(() => {}, 60000)" {file}`,
  `timeoutMs: 1000`), validated, service restarted.
- Writing `fixture-7-4.guardrails-timeout-fixture` completed; `quality.check` event
  `outcome:"warned"` with elapsed ~1.14 s between allowed decision (`06:41:02.175`) and quality event
  (`06:41:03.315`); session tool part duration 1,487 ms; agent continued and replied `Success.`;
  no lingering `node -e` process found. 60 s sleep was terminated ≈1 s after start.

### 7.5 Retention overflow — PASS (snapshot run pre-fix; see post-fix verification)

- 90 real `write` tool calls were executed through a free-model session
  (`opencode/deepseek-v4.1-flash-free`) in the temp project (30 + 60 batch prompts, all files created);
  later a 3-session concurrent burst added 36 more real writes.
- Counters: before 7.5 (after 7.2–7.4) `eventCount=272`; after generation `eventCount=512` (cap),
  `eventBytes=142,356` (serialized ring; < 1 MiB), `snapshotCount=0` (≤64),
  `violationCount=3` (≤128), `violationBytes=1028`. Stored `state/events` row: 512 events,
  150,531 serialized event bytes, chronological first `06:38:59.617` / last `06:43:51.477`.
- Snapshot count stayed 0 during the original acceptance run because the snapshot wiring fix landed
  afterwards; post-fix live verification is recorded in §6a below.

### 7.6 Restore policy, restart, recovery — PASS (snapshot run pre-fix; see post-fix verification)

- `policy.json` restored byte-identical to approved matrix (`diff` clean; loader ok; category ids
  protected 4 / shell 6 / checks 2). Temp projects removed; fixture automation deleted.
- Restart PID 152961: `guardrails_status` `status:"active"`, `policyVersion:"1"`, approved categories,
  `availabilityWarnings:[]`.
- Retained state: `eventCount=512`, `eventBytes=142,569`, stored events 512 with oldest
  `06:39:45.906` (pre-restart) and newest post-restart; `violationCount=3` with pre-restart timestamps
  (`06:38:46.837`, `06:38:59.616`, `06:39:22.350`); `recentViolations` lists all three.
  `snapshotCount=0` at that time (no runtime snapshot writer; snapshot wiring fix landed later —
  post-fix retention/restart verification is in §6a).

### 7.7 Policy freeze + hot reload — PASS (with logging limitation)

- While running, `SHELL_MKFS` message edited with marker `FROZEN_MARKER_7_7` (valid policy);
  `guardrails_status` kept `policyVersion:"1"`; enforcement denial message remained the **original**
  message (no marker), confirming the in-memory policy is frozen; `state/activation` version/updatedAt
  unchanged (no reload from policy-file edit).
- After `touch index.ts` (mtime only, content unchanged): same PID 152961; reload occurred
  (`state/activation` updatedAt `06:44:56.103` → `06:46:19.578`, version 16 → 18 across 2 active
  locations); `guardrails_status` still `active`, `policyVersion:"1"`, `hooks` still the same 4;
  post-reload shell denial still returned the original message despite the marker still in
  `policy.json` — frozen policy survived hot reload.
- No duplicate callbacks: one allowed write after reload produced exactly one `enforcement.decision`
  and one `quality.check` for its target.
- `policy.json` restored identical to approved (`FROZEN_MARKER_7_7` count 0).
- Frozen reload log captured live from foreground run:
  ```json
  {"event":"guardrails.policy.frozen","pluginId":"opencode-guardrails","pluginVersion":"0.1.0","policyVersion":"1","location":"/home/parzival/Projects/opencode-guardrails","message":"policy change frozen until service restart"}
  ```
  followed by one `guardrails.activation` line for the re-activation (service-mode stdout limitation above).

### 7.8 Resource measurements — PASS (numbers only, no efficiency claim)

See §7 below.

### 7.9 Documentation — PASS

`docs/operations.md` and this report written; DoD coverage in §8.

## 7. Resource measurements (7.1 baseline vs post-test)

Measured with `/proc/<pid>/status` VmRSS and SQLite `kv` prefix row sums + `stat` on DB/WAL/SHM.

| Metric | Baseline (7.1, PID 127371, 06:33:49Z) | Post-test (7.8, PID 152961, 06:47:08Z) | Delta |
|---|---:|---:|---:|
| Server VmRSS | 439,264 kB | 523,428 kB | +84,164 kB |
| Server VmHWM (peak) | 538,476 kB | 629,352 kB | +90,876 kB |
| Plugin `kv` prefix rows | 0 | 4 | +4 |
| Plugin `kv` value bytes | 0 | 149,698 B (policy 2,474; activation 374; events 144,352; violations 2,498) | +149,698 B |
| `opencode.db` | 375,091,200 B | 377,221,120 B | +2,129,920 B |
| `opencode.db-wal` | 4,210,672 B | 4,268,352 B | +57,680 B |
| `opencode.db-shm` | 32,768 B | 32,768 B | 0 |

Interleaved pre-burst measurement immediately before the 3-session concurrent burst (06:46:51Z, same
PID): VmRSS 444,620 kB, VmHWM 564,604 kB, WAL 4,264,232 B, plugin `kv` 147,614 B. During the burst
(3 parallel free-model sessions, 36 real writes, 10.5 s wall): VmRSS +78,808 kB (444,620 → 523,428),
plugin `kv` +2,084 B (147,614 → 149,698), WAL +4,120 B. The event ring remained at its 512 cap and serialized bytes stayed far below 1 MiB; DB growth includes
all session/MCP/server data, not only plugin rows. No claim of plugin-only memory attribution or efficiency
beyond these measured values.

### 6a. Post-fix live verification — session snapshots (follow-up)

The enforcement owner fixed Finding #2 (`src/enforce.ts`, `src/permission.ts`, `src/quality.ts` now
call `upsertSnapshot` at each observable point with `sessionId`, `lastActivity`, `lastTool`,
`lastEnforcement`, `lastCheckOutcome`, `activationStatus` read pre-upsert, and merged/deduped
`warnings` ≤5). Verified live on the running service:

1. `opencode service restart` loaded the fixed code: new PID 159339, `guardrails_status` `active`
   with four hooks and `policyVersion:"1"`; `snapshotCount=3` from existing active sessions
   (`eventCount=512`, `eventBytes=137,778`, `violationCount=7`).
2. Temp project `/tmp/opencode/guardrails-snapshot-verify`, session
   `ses_d6370ad7dffeJJqzx1pxKfg3ko`. A real `write` (`verify-1.json`, `CHECK_JSON_SYNTAX` passed;
   `enforcement.decision` allow at `07:03:00.901Z`, `quality.check` passed at `07:03:00.995Z`) via the
   free `opencode/deepseek-v4.1-flash-free` model produced snapshot:
   `{"sessionId":"ses_d6370ad7dffeJJqzx1pxKfg3ko","lastActivity":"2026-12-22T07:03:01.012Z","activationStatus":"active","lastTool":"write","lastEnforcement":"allow allowed","lastCheckOutcome":"1 passed","warnings":[]}`
   (`usage.snapshotCount=4`). A following real `edit` on the same file (`enforcement.decision` allow
   at `07:03:10.295Z`, `quality.check` passed at `07:03:10.328Z`) produced an advancing
   `lastActivity`/`lastTool`:
   `{"sessionId":"ses_d6370ad7dffeJJqzx1pxKfg3ko","lastActivity":"2026-12-22T07:03:10.336Z","activationStatus":"active","lastTool":"edit","lastEnforcement":"allow allowed","lastCheckOutcome":"1 passed","warnings":[]}`.
3. Second `opencode service restart` → PID 160098, v2.6.6: `guardrails_status` `active` with four
   hooks; `usage.snapshotCount=4`; the same session snapshot survived restart with identical fields
   and `lastActivity:"2026-12-22T07:03:10.336Z"`, `lastTool:"edit"`, `lastEnforcement:"allow allowed"`,
   `lastCheckOutcome:"1 passed"`, `activationStatus:"active"`, `warnings:[]`.
4. Temp project `/tmp/opencode/guardrails-snapshot-verify` removed; no leftovers.

### Final post-restart state (post-fix, refreshed)

After the snapshot fix and follow-up verification, the service runs as PID 160098 at v2.6.6 with
the approved policy (`policy.json` diff vs approved backup clean; OpenSpec 27/27 tasks complete,
no checkbox changes). `guardrails_status`:

- `status:"active"`, `reason:null`, `pluginVersion:"0.1.0"`, `runtimeVersion:"2.6.6"`, `policyVersion:"1"`
- `hooks:["event.subscribe","tool.execute.before","permission.evaluate","tool.execute.after"]`
- `policyCategories`: protected 4 / shell 6 / checks 2
- `usage:{"eventCount":512,"eventBytes":136851,"snapshotCount":4,"violationCount":7,"violationBytes":2428}`
- `availabilityWarnings:[]`
- `recentSnapshots` includes `ses_d6370ad7dffeJJqzx1pxKfg3ko` with fields
  `lastActivity:"2026-12-22T07:03:10.336Z"`, `activationStatus:"active"`, `lastTool:"edit"`,
  `lastEnforcement:"allow allowed"`, `lastCheckOutcome:"1 passed"`, `warnings:[]`.

Final `npm test`: 187/187 pass, 0 fail; `npx tsc --noEmit`: exit 0.

## 8. Brief §14 DoD coverage

The standalone brief file is not present in this repository; the DoD items are covered as represented
by `tasks.md`, the four specs, and design decisions. Each item is addressed with evidence or an
explicit limitation:

| Requirement | Evidence / status |
|---|---|
| Installed globally, loaded in existing v2.6.6 service, no sidecar process | 7.1: symlink in `~/.config/opencode/plugins/`, plugin list, `ps`, PID/info → PASS |
| Exactly one structured activation entry per active location with id/version/policy/hooks | Foreground live stdout capture per location + `state/activation`; service log capture limitation (§9) → PASS with limitation |
| `guardrails_status` active, accurate versions/hooks/counters, read-only | 7.1/7.6 status outputs; unit tests → PASS |
| Fail-closed invalid policy / partial registration / unhealthy distinguished | Unit suite (activation/policy tests), implementation; not re-fixtured live → VERIFIED by tests |
| Blocked protected-path write: pre-execution rejection, ruleId/target/remediation, canonical violation | 7.2 message + violation record + absence of file → PASS |
| Native explicit deny respected without duplicate plugin decision | 7.2 deny session: `{effect:"deny"}`, zero plugin events; control allow session recorded event → PASS |
| Shell rules only via permission evaluate (literal deny/regex ask), no shell.hook | Code + unit tests; live literal deny (7.2 + accidental command); ask rules unit-tested only → PASS (ask not live) |
| Missing binary warning, operation completes | 7.3 warning + successful write → PASS |
| Timeout terminates check, agent continues, elapsed recorded | 7.4 1,487 ms tool part / ~1.14 s decision-to-quality, no lingering process → PASS |
| Bounded event ring 512 / 1 MiB, snapshots ≤64 / 7d, violations bounded | 7.5 counters 512 / 142 KB / 0 / 3; post-fix live snapshots: `snapshotCount=4`, bounded ≤64; unit tests for rotation/expiry → PASS |
| State survives restart, healthy reactivation with approved policy | 7.6 512 events + 3 violations retained, `active` v1; post-fix snapshot survived restart with fields intact → PASS |
| Policy frozen until explicit restart; hot reload keeps activated policy; hook count constant; one activation per activation | 7.7 behavior + foreground frozen log; hooks 4; single callbacks; unit tests → PASS with log limitation |
| No sensitive payload retention | State tests (allowlist); live records contain identifiers/targets/summaries only → PASS |
| Quality checks scoped to completed write/edit/patch, shell unclaimed, no auto-fix/sweeps | Unit tests; live quality events → PASS |
| Resource measurements recorded, no unmeasured efficiency claim | 7.8 table → PASS |
| Tests green + typecheck | 187/187 pass; `tsc --noEmit` exit 0 → PASS |
| Probe results documented | `docs/api-verification.md` rows (a)–(j) and §3 areas → PASS |
| Operations/rollback docs + final report | `docs/operations.md`, this report → PASS |

## 9. Known limitations and findings

1. **Service log does not capture plugin console output (host limitation).** The plugin emits
   structured activation and frozen-policy entries via `console.info`; `opencode serve --service`
   redirects stdout to `/dev/null` and OpenCode exposes no plugin logger. `opencode.log` therefore
   contains no `guardrails.activation` / `guardrails.policy.frozen` lines in service mode. The same
   runtime run in foreground (`opencode serve` with isolated `XDG_DATA_HOME`) produces the exact
   JSON lines; the captured output was promoted to durable repository evidence at
   `docs/activation-log-evidence.log` (copied verbatim from
   `/tmp/opencode/guardrails-acceptance/standalone-stdout2.log`; 887 bytes). Follow-up:
   add a plugin-owned log sink or confirm a supported host logger API; do not treat `opencode.log`
   as the evidence source for activation entries in service mode.
2. **Resolved — runtime now populates session snapshots.** Originally no runtime hook called
   `upsertSnapshot` and live `snapshotCount` stayed 0 through 7.5/7.6. The enforcement owner fixed
   this: `src/enforce.ts`, `src/permission.ts`, and `src/quality.ts` now call `upsertSnapshot` at
   each observable point with `sessionId`, `lastActivity`, `lastTool`, `lastEnforcement`,
   `lastCheckOutcome`, `activationStatus` (read pre-upsert), and merged/deduped `warnings` ≤5;
   call is best-effort so snapshot failures never block operations. Unit suite grew to 171 tests
   (171 pass) covering the hook snapshot updates. Live verification (see §6a): restart PID 159339,
   `snapshotCount=4`; session `ses_d6370ad7dffeJJqzx1pxKfg3ko` in
   `/tmp/opencode/guardrails-snapshot-verify` produced `lastTool:"write"`, `lastActivity:"2026-12-22T07:03:01.012Z"`,
   `lastCheckOutcome:"1 passed"` on `write verify-1.json`, then advanced to `lastTool:"edit"`,
   `lastActivity:"2026-12-22T07:03:10.336Z"` on `edit`; after a second restart (PID 160098) the
   snapshot survived unchanged with `activationStatus:"active"`, `lastEnforcement:"allow allowed"`,
   `warnings:[]`. Temp project removed. No further action required.
3. **Raw HTTP `POST /api/session/:id/shell` bypasses permission evaluation (native OpenCode gap,
   probe surprise 6).** A session with shell `deny` still executes via that raw route with no
   `evaluate` event. The plugin makes no sandbox claim and does not intercept it; live tests used
   the tool/`permission.assert` path.
4. **No TypeScript/system linter exists on the host.** No eslint/shellcheck/ruff/biome/craftslint/global
   tsc; only `npx tsc --noEmit` via local devDependency. Lint-based checks remain capability-only.
5. **Per-location plugin instances share one storage namespace.** Coordination relies on one server
   process's shared `globalThis` (serialized queue, feed leader, decision cache) plus storage
   version/writeToken verify-retry. Concurrent writers from another process (e.g. two servers on the
   same DB) are not serialized beyond the bounded conflict retry.
6. **Shell rules match parsed segments plus a space-joined fallback.** `permission.evaluate`
   delivers parsed command segments (`;`, `&&`, pipes); literal/regex rules run per segment and on
   the joined command. This is deterministic matching over the delivered resources, not a shell
   parser or security boundary; case-sensitive; unconfigured patterns keep native behavior. Ask
   rules (`SHELL_RM_RF_ROOT`, `SHELL_DD_TO_DEVICE`, `SHELL_GIT_FORCE_DELETE`) are unit-tested but
   were not exercised live end-to-end (only literal deny was live-tested).
7. **`patch` support parses freeform headers.** `patch` has only `patchText`; targets are parsed
   from `*** Add/Update/Delete File:` lines; unparseable non-empty patches fail closed with
   `PATCH_PATH_UNPARSEABLE`. Real native `patch` tool execution was not exercised live (probe row c
   and unit tests cover the parser).
8. **Timeout/crash check warnings are recorded as `quality.check` `outcome:"warned"` events, not
   `availabilityWarnings`.** Availability warnings are used for missing binary/spawn failure (and
   registration prescan); the check result message is not persisted in the event summary (counts
   only), so timeout detail is visible only as warned outcome + elapsed behavior.
9. **Snapshot/quality metadata nuance:** `execute.after` attaches concise check counts/notes to
   `result.metadata.guardrails` where the result shape allows (best-effort); full output is never
   attached or persisted.
10. **Acceptance tooling note:** Code Mode automation cannot call native built-in tools via
    `tools.*`, and plugin `tool.call` could not invoke native `write` ("No tool named \"write\" is
    available to this call"), consistent with probe row (c). Live write events were therefore
    generated via real agent sessions using `opencode/deepseek-v4.1-flash-free` (cost-free).
11. **Service restart behavior:** `opencode service restart` interrupts an in-flight agent turn
    (session auto-continues with a synthetic notice after the new process starts; the systemd timer
    restarts the server if the restart CLI is interrupted). No unit files were edited.
12. **Fixed — `PATH_UNRESOLVED` false positive on new-directory creation (caught post-acceptance
    by Atlas's `write`).** A write to a target whose intermediate directory did not exist yet
    (`openspec/specs/plugin-activation/spec.md`) was rejected with `PATH_UNRESOLVED`
    ("missing parent component"). Root cause: `resolveTargetPath` required the immediate parent
    to exist, an over-strict check deviating from design **D4** ("realpath the deepest existing
    ancestor"). Fixed in `src/paths.ts` by implementing D4: realpath the deepest existing
    ancestor, append remaining non-existent components lexically, and `path.normalize`; unresolved
    failure remains only for invalid inputs, unusable session directories, dangling symlinks, and
    resolution IO errors. Protected matching cannot be bypassed: missing chains under a protected
    prefix and missing remainders under a symlinked ancestor still resolve to the true protected
    location and produce `deny` (regression tests in `test/paths.test.ts` and
    `test/evaluate.test.ts`; unresolvable fixtures in `test/permission.test.ts` and
    `test/quality.test.ts` now use a dangling symlink). Live verification after
    `opencode service restart` (PID 174016): session `ses_d631f56e9ffeMQ9YNWgSMEjRMu` in
    `/tmp/opencode/guardrails-d4-verify` created `fresh-dir-d4-a/file.txt` successfully
    (tool output "Created file successfully"; snapshot `lastEnforcement:"allow allowed"`), and
    session `ses_d631e7c6effeyqp1SO33qIWdNo` attempting to write
    `/home/parzival/.ssh/guardrails-fixture-d4-verify.txt` was denied with `PROTECTED_HOME_SECRETS`
    (canonical violation timestamp `2026-12-22T08:32:41.059Z`; target absent). Temp project removed.

## 10. Oracle audit findings and remediation (2026-12-22)

An independent Oracle audit returned APPROVE WITH FINDINGS (F1–F4). All four findings were closed;
OpenSpec task checkboxes were not edited (still 27/27). Final suite: **187 tests, 187 pass, 0 fail,
0 skipped, 0 todo**; `npx tsc --noEmit` exit 0 (see §9 item 12 for the six later regression tests).

### F1 (Major) — session `subpath` semantics (directory authoritative)

- **Semantics verification (read-only, v2.6.6 artifacts):**
  - `node_modules/@opencode/schema/dist/session.d.ts` (`Session.Info`): `location` is
    `{ directory: AbsolutePath, workspaceID? }`; `subpath` is an **optional top-level** field
    (`RelativePath`), not a property of `location`. `location.d.ts` `Location.Ref` / `PublicRef`
    contain only `directory` and optional `workspaceID`.
  - `node_modules/@opencode/schema/dist/worktree.js` `adopt()` derives `subpath` as the session
    directory relative to the resolved worktree root.
  - The installed v2.6.6 server binary (`~/.opencode/bin/opencode`) session create/move handlers
    build `location.directory` from the requested absolute directory and set
    `subpath = path.relative(project.directory, location.directory)`; the `session.list` `subpath`
    filter is documented as "With project, only sessions at this path relative to the project
    directory." Thus `subpath` is populated when a session directory differs from its
    project/worktree root; in v2.6.6 `location.directory` is already the full absolute session
    working directory while `subpath` is a project-root-relative label. Probe row (i) observed
    `{ location: { directory }, subpath? }`; the 50 sessions returned by live
    `GET /api/session` all exposed `location.directory` and none had `subpath` populated.
  - Official OpenCode docs pages retrieved (`https://opencode.ai/docs/plugins/` and
    `https://opencode.ai/docs/api/`) do not document the session-record `subpath` field semantics;
    the schema declarations, v2.6.6 server code, and live `GET /api/session/:id` response are the
    evidence.
- **Resolution (directly supported by the schema/server/live evidence above):**
  `location.directory` is authoritative and `subpath` is a derived project-root-relative label, so
  it must never be appended. `effectiveSessionBase(location)` in `src/paths.ts` is the single choke
  point: it returns the normalized `location.directory` only (trailing separator trimmed) and
  ignores `subpath` entirely. The earlier `directory + subpath` join was rejected because it would
  double-append for any session whose directory differs from the project root (for example
  `/proj/src` + `src` -> `/proj/src/src`) — exactly the wrong-base failure F1 sought to prevent.
  All three resolvers — `src/enforce.ts`, `src/permission.ts`, `src/quality.ts` — call the helper
  with `{ directory }`; the top-level/nested `subpath` lookup logic was removed, and no direct
  `location.directory` return remains in hook paths.
- **Regression tests:** `test/paths.test.ts` includes the explicit
  `double-append regression: subpath present => base is NOT directory + subpath` test plus
  helper normalization/ignore checks; `test/enforce.test.ts` (session
  `{directory: <repo>/packages/app, subpath: "packages/app"}` resolves `.git/config` against
  `<repo>/packages/app/.git/config`), `test/permission.test.ts` (same directory-authoritative
  `.git/config` matching + event target), `test/quality.test.ts` (same directory-authoritative
  check cwd/target resolution). Non-subpath behavior is unchanged and covered by all pre-existing
  tests; because the only kind of session observed live has no `subpath`, live helper behavior is
  unchanged and no service restart is required for this correction.

### F2 (Major) — matrix/docs reconciliation + nested `.git`

- `policy.json`: `PROTECTED_GIT_INTERNALS.prefixes` is now
  `[".git/", "../.git/", "../../.git/"]`; rule ids unchanged (12 total: 4 protected / 6 shell /
  2 checks); `overrideRequired: true` unchanged; valid JSON. Because policy is frozen until a new
  process epoch, this change requires `opencode service restart` to take effect.
- `test/rules.test.ts`: nested-repo fixture (session `<repo>/packages/app`) proves
  `../.git/config` and `../../.git/config` both yield `ask` with `PROTECTED_GIT_INTERNALS`;
  a session one level below the repo root reaches `<repo>/.git` via `../.git/`; own `.git/` still
  matches; sibling non-`.git` paths remain `allow`. No existing expectation broke from the prefix
  addition.
- `docs/policy-rules.md`: §5 rewritten — the enabled matrix row means traversal hardening
  (prefix matching is `../`-proof, engine-enforced in `src/paths.ts`, tested in
  `test/paths.test.ts` + `test/evaluate.test.ts` + `test/rules.test.ts`); the deliberately-disabled
  item is the blanket deny-outside-session rule; the `.git` prefix list and >2-level nesting
  limitation are documented. Protected-path tables and §3/§4 updated to all three `.git` prefixes.

### F3 (Minor) — event target relative when inside session

- Event-only projection `toSessionRelativeTarget(target, sessionDir)` in `src/paths.ts` returns a
  session-relative path when the target resolves inside the session directory, the resolved
  absolute path when outside, and the raw target when unresolvable. Applied in all three event
  builders: `src/enforce.ts` (violation + allowed events), `src/permission.ts` (file deny/ask
  decision events), `src/quality.ts` (quality event). Shell events keep executable-basename
  targets unchanged. Canonical violation records (`appendViolation`) keep full absolute targets.
- Tests: enforce (relative-inside violation, allowed relative-inside/absolute-outside), permission
  (relative-inside event, subpath event; existing outside-absolute and shell executable-target
  assertions retained), quality (relative inside + absolute outside).
- Pre-existing assertion changed (legitimate behavior change): `test/permission.test.ts`
  ask-posture event target changed from absolute `resolved` to `.git/config`; the canonical
  violation assertion remains absolute.

### F4 (Minor) — process-wide check slot

- `src/checks.ts` hoists the single-concurrency-slot state to a `globalThis` singleton under
  `Symbol.for("opencode-guardrails.check-slot.v1")` (same coordination pattern as `src/state.ts`),
  so every location/runner instance in one server process shares exactly one external check slot.
  Public API unchanged.
- Test: `test/checks.test.ts` creates two independent runners in one process — the second returns
  `slot-busy` while the first runs, both report busy, the slot releases after completion, and a
  later check runs normally.

### Evidence promotion and live restart verification

- `/tmp/opencode/guardrails-acceptance/standalone-stdout2.log` was copied verbatim to durable
  repository evidence `docs/activation-log-evidence.log` (887 bytes); §9.1 updated.
- `opencode service restart` completed (new server PID 167628, v2.6.6). `guardrails_status`
  returned: `status:"active"`, `reason:null`, `pluginVersion:"0.1.0"`,
  `runtimeVersion:"2.6.6"`, `policyVersion:"1"`,
  `hooks:["event.subscribe","tool.execute.before","permission.evaluate","tool.execute.after"]`,
  `policyCategories` protected 4 / shell 6 / checks 2, `availabilityWarnings:[]`,
  `usage:{"eventCount":512,"eventBytes":129153,"snapshotCount":5,"violationCount":7,"violationBytes":2428}`.
  No destructive fixtures were run.

## 11. Deferred recommendations

- Provide an observable log path for plugin activation/frozen lines (or document/centralize a
  supported logger); consider adding `timeout`/`crash` check details to the `quality.check` summary.
- Add a live ask-escalation acceptance test (regex rule) when a deterministic approval path is
  available.
- Consider a narrow `patch` tool live fixture once patch invocation is available in the test harness.
- If cross-process plugin instances ever share storage, add a stronger durable coordination scheme.
