# API Verification — OpenCode v2.6.6 Plugin Contracts

Verification date: 2026-12-22
Runtime: OpenCode v2.6.6 (`/home/parzival/.opencode/bin/opencode`, server `127.0.0.1:49374`, server process `opencode serve --service`)
Host: Ubuntu 24.04, Node v26.15.0 (`node`), `jq` present, Bun-compiled OpenCode server (`argv: ["bun","/$bunfs/root/opencode","serve","--service"]`)

## Method and evidence sources

- **Declarations:** `@opencode/plugin@2.6.6` downloaded from npm (`npm pack @opencode/plugin@2.6.6`) and compared against the installed host copy at `~/.config/opencode/node_modules/@opencode/plugin` (2.5.1). Promise-API declarations are identical except one `experimental.generate` type doc/omission (`speech`); `dist/promise/{plugin,tool,permission,shell,storage,event,command,registration,session}.d.ts` are unchanged. Host schema declarations read from `~/.config/opencode/node_modules/@opencode/schema/dist/{tool,permission,config}.d.ts`.
- **Probe plugin:** throwaway `opencode-guardrails-probe` in `probe/` (own `package.json` + local `node_modules` with `@opencode/plugin@2.6.6`), installed as the directory symlink `~/.config/opencode/plugins/opencode-guardrails-probe -> /home/parzival/Projects/opencode-guardrails/probe`, activated by `opencode service restart`. The probe is log-only; the only intentional throws occur for fixture writes to `/tmp/opencode/probe-triggers/{plain-error,tool-error,schema-tool-error}*`.
- **Observed log:** `probe` writes NDJSON to `/tmp/opencode/probe/events.ndjson` with local timestamp, server PID, instance ID, and observed values. Server loader logs are in `~/.local/share/opencode/log/opencode.log`.
- **Loader selected module behavior:** local direct Node check of the packed package reports `define.name === "define"` and `Error.name === "Error"`; inside the live server the same imports reported minified names (`define.name === "a3H"`, `Error.name === "Je"`), proving the loader maps `@opencode/plugin` entrypoints to its own bundled host runtime instance.

Probe instance IDs are `<pid>-<sequence>-<epochMs>`; live server process for the main test run was PID 119489. At one point four locations were active in that single process: `/home/parzival/.config/opencode`, `/home/parzival/Projects/opencode-guardrails`, `/home/parzival`, `/tmp/opencode/probe-project` → four simultaneous plugin instances (activeCount 4).

---

## Brief §3 area verification

| # | Area | Verdict | Evidence | Gate for |
|---|---|---|---|---|
| 1 | `Plugin.define` / `setup` | **VERIFIED** | `dist/promise/plugin.js`: `define(plugin){return plugin}`; `plugin.d.ts`: `{ id, setup(ctx): Promise<Cleanup\|void>\|Cleanup\|void }`, `Cleanup = () => Promise<void>\|void`. Probe default-exported `Plugin.define({ id: "guardrails.probe", setup })`; `ctxKeys` observed = `agent, aisdk, app, command, credential, event, experimental, generate, integration, location, mcp, model, options, permission, plugin, provider, reference, rpc, session, shell, skill, storage, tool, vcs, websearch, worktree`. `setup` ran on every activation; returned cleanup function ran on every unload. Loaded per active location (4 concurrent instances observed). | — |
| 2 | `tool.hook("execute.before")` | **VERIFIED** | `tool.d.ts` `ToolHooks["execute.before"]`: `{ tool: string; info?: Info; codemode: boolean; sessionID; agent; messageID; id: Tool.CallID; input: unknown }`; only `execute.before` may reject a call (`adapter.js`: `Effect.tryPromise(... catch: toolError)`, comment “Only execute.before may reject a call”). Runtime events observed with exactly those fields; real `write`/`edit`/`shell` inputs observed (see row c); throw aborts before execution (row a). Registration resolves to `{ dispose: function }`. | — |
| 3 | `tool.hook("execute.after")` | **VERIFIED** | `tool.d.ts`: `{ tool, info?, codemode, sessionID, agent, messageID, id, input } & ({status:"completed"; result} \| {status:"error"; error: Tool.Error})`; `adapter.js` wraps callback in `Effect.promise` (unlike `execute.before`, a throw here is not caught by the adapter). Runtime: completed writes/edits/shell calls observed with MUTABLE `result` (`keys: ["output","content", "metadata"]`; edit result included `metadata.files` patch data); error status observed for `edit` on a missing file (`status:"error"`, `error` tags `Tool.Error` with message). When `execute.before` threw, `execute.after` did **not** fire for that call. | — |
| 4 | `permission.hook("evaluate")` | **DIFFERS** (hook contract verified; shell resource shape differs from design wording) | `permission.d.ts` `PermissionEvaluation`: `{ sessionID, agent?, action: string, resources: ReadonlyArray<string>, metadata?, source?, effect: "allow"\|"deny"\|"ask", message? }`; `adapter.js` passes the same mutable event object through callback and ignores callback return. Runtime: `action === "shell"` for `shell` tool and `permission.assert`. **DIFFERS:** `resources` is an array of parsed simple-command/Pipeline segments, not one full command string. Example: command `` ls -la …; echo "---SERVER---"; opencode api GET /api/info 2>&1 | head -c 300 `` produced `resources: ["ls -la ~/.config/opencode/plugins/", "echo \"---PLUGIN LIST---\"", "opencode plugin list 2>&1", "echo \"---EVENT COUNT---\"", "wc -l /tmp/opencode/probe/events.ndjson 2>&1", "echo \"---SERVER---\"", "opencode api GET /api/info 2>&1", "head -c 300"]`. Allowed operations invoke `evaluate` with `effect: "allow"`. Native deny short-circuits before hook (row b). Authored rule matching must evaluate each resource (or an explicitly joined command) and be tested for pipeline/`;` splitting; the design text's “full command string” is not what the hook supplies. Effect/message mutability is declared and adapter pass-through is visible in source; live mutation was not performed by the observational probe. | — |
| 5 | `shell.hook("create.before")` | **VERIFIED** (availability only; no rejection API) | `shell.d.ts`: `ShellCreateBefore { command: string; cwd: string; timeout: number; shell: string; env: Record<string,string\|undefined> }`; callback returns `Promise<void>\|void`, no effect/return value. Runtime: registration succeeded (`{dispose}`); fired for both `shell` tool calls (`command`, `cwd`, `timeout: 120000`, `shell: "/bin/bash"`, `env` 38 keys) and direct session shell API calls (`timeout: 0`, session `cwd`). Fires before `permission.evaluate` for shell tool calls. Cannot reject → not usable as a claim/deny point (confirms D2). | — |
| 6 | `ctx.storage` get/set/remove/scan | **VERIFIED** | `storage.d.ts`: `get(key): Promise<Schema.Json\|undefined>`, `set(key, Schema.Json): Promise<void>`, `remove(key): Promise<void>`, `scan({prefix, after?, limit?}) -> {entries: {key,value}[], next?}`. Runtime round-trip, scan and remove verified; remove makes subsequent `get` return `undefined`. Storage is persisted in SQLite `~/.local/share/opencode/opencode.db`, table `kv`, with key `plugin:00670075006100720064007200610069006c0073002e00700072006f00620065:<key>` (UTF-16 hex of `guardrails.probe`), value JSON text; shared by all plugin instances; no RMW atomicity (row g). | — |
| 7 | `ctx.event.subscribe` | **VERIFIED** | `event.d.ts`: `subscribe(options?: {types?: readonly Type[]; signal?: AbortSignal; onActivity?: () => void}) => AsyncIterable<SelectedEvent<...>>`; `adapter.js` wraps each iterator in a per-plugin finalizer. Runtime: started with `types` filter; only requested types delivered (`config.updated`, `plugin.updated`, `session.created`, `session.tool.called/success/failed`, `shell.created`). Abort via `AbortController` on cleanup ended iteration cleanly (`event.subscribe.ended ... aborted:true`). Important observation: each live plugin instance has its own subscription and receives duplicated copies of global events (same event observed by all 4 instances). | — |
| 8 | `ctx.tool.transform` | **VERIFIED** | `tool.d.ts`: `Transform<ToolEditor> = (cb:(editor: ToolEditor) => void) => Promise<Registration>`; editor methods `list/get/namespace/add/update/remove`. Adapter wraps `editor.add/update` for Promise execute. Runtime: `guardrails_probe_ping` added via transform; `ctx.tool.list()` after transform included it (`hasProbePing: true`, count 37); tool was exposed through Code Mode (`tools.guardrails_probe_ping`) and invoked successfully. `ctx.tool.list()` returns built-in tool `input` values as Effect Schema objects (function with `.fields/.ast`; property names in `ast.propertySignatures`), not JSON Schema. | — |
| 9 | `ctx.command.transform` | **VERIFIED** | `command.d.ts`: `CommandDomain.transform(cb: (editor: CommandEditor) => void)` where `CommandEditor` has only `add({name, description?, execute(input: CommandInvocation): Promise<void>})`; `CommandInvocation = { sessionID, prompt: PromptInput.Prompt, delivery: SessionInbox.Delivery }`; no output channel/remove/update. Runtime: `probe-echo`, `probe-cleanup`, `probe-storage`, `probe-cross-rmw`, `probe-permission-assert`, `probe-deliver` added. `editor.add` callback ran asynchronously ~0.4–0.5s after `await ctx.command.transform(...)` resolved (transform batching/reload); commands then appeared in `opencode api GET /api/command`. `POST /api/session/:id/command` returned HTTP 204 No Content; execute logged `{ sessionID, prompt: { text, files, agents, skills }, delivery: "steer" }`. No output is produced unless the command calls `ctx.session.prompt(...)`; with `resume: false`, that created a user inbox item (`msg_...`, payload `text: "PROBE_COMMAND_DELIVERED:deliver-test-1"`, `delivery: "steer"`), with session messages still empty; normal resume runs a model turn. | — |
| 10 | Error handling (`Tool.Error`, plain `Error`) | **VERIFIED** (see row a for detail) | `@opencode/schema/tool` `Error` is an Effect Schema class tagged `"Tool.Error"` with `{ message, error?, metadata? }`. Adapter: `const toolError = (error) => error instanceof Tool.Error ? error : new Tool.Error({ message: error instanceof Error ? error.message : String(error), error });`. Throws from `execute.before` abort calls; host-aliased `Tool.Error` preserves `metadata`; cross-copy/local `Tool.Error` does not (instanceof fails; message preserved via wrapper, metadata dropped). | — |
| 11 | Plugin loading / discovery | **VERIFIED** | Global discovery finds direct files and directory packages (via package `exports`) under `~/.config/opencode/plugins/`; symlinked directory confirmed (row h). Log format `msg="loading plugin" id=<path-or-id> entrypoint=<file-url>`. Loader logs each plugin twice per location boot but invokes `setup` once per location boot; file watcher started for imported entry file. Editing the entry file triggers config reload for every active location (cleanup → setup); editing a non-imported policy file does not (row f). `ctx.plugin.list()` returns `{location, data: Plugin.Info[]}`; `opencode plugin list` shows `guardrails.probe local /home/parzival/.config/opencode/plugins/opencode-guardrails-probe`. | — |
| 12 | Service management | **VERIFIED** | `opencode service status` → `http://127.0.0.1:49374`; `opencode service get` → `{"remote":{},"remoteAccepted":true}`; `opencode service restart` restarted server (PID 112445 → 119489; observed log `cli starting ... args=["service","restart"]` and `serve --service` restart sequence). Server runs as compiled Bun process, parent systemd user manager; plugin code runs inside server PID (no extra plugin process; probe spawns no children). `opencode api GET /api/info` reports version `2.6.6`, pid, URLs. No systemd unit files were edited. | — |

---

## Required probe rows

Rows **(a)–(g)** are Phase 2/3 gates. Gate mapping: (a) → task 4.1; (b) → task 4.2 (and live task 7.2); (c) → task 4.1; (d) → task 4.1 (and D1/D3); (e) → tasks 2.4, 4.1, 4.2; (f) → tasks 2.4, 4.1 (activation/reload consistency, D7); (g) → tasks 2.4, 4.1, 4.2.

| Row | Verdict | Gate for | Key evidence |
|---|---|---|---|
| **a** | **VERIFIED** | 4.1 | Throw from `execute.before` aborts; plain Error → `{type:"unknown"}`; host `Tool.Error` from `@opencode/plugin/promise/tool` → `{type:"tool.execution"}`, metadata preserved; cross-copy `@opencode/schema/tool` Error → `{type:"unknown"}`, metadata lost (instanceof, not structural tag). No `execute.after` for rejected call. Details below. |
| **b** | **VERIFIED** | 4.2 | Native `deny` rule does not invoke `evaluate`: `ctx.permission.assert` for session with `[{action:"shell",resource:"*",effect:"deny"}]` rejected `Tool.Error`/`Permission.BlockedError` ("Permission denied: shell") with zero `evaluate` events; allow session resolved and one `evaluate` event logged (`effect:"allow"`). |
| **c** | **VERIFIED** (schema + real write/edit; real patch execution not exercised) | 4.1 | Native tool names include `write`, `edit`, `patch`, `shell`, `read`, `glob`, `grep` (plus MCP/plugin tools). `ctx.tool.list()` schema property signatures: `write {path:String, content:String}` → exactly `path`, `content`; real write input `["content","path"]`. `edit {path:String, oldString:String, newString:String, replaceAll:Boolean}`; real edit input `["newString","oldString","path"]`. `patch` has a single freeform string field `patchText` (tool `Info` has `freeform`; description documents `*** Begin Patch` / `*** Add File:` / `*** Delete File:` / `*** Update File:` format); no separate path field. Real patch call could not be exercised from the `sisyphus-junior` call scope (`toolCtx.tool.call("patch", …)` returned “No tool named "patch" is available to this call”); schema + description are authoritative for path extraction (paths must be parsed from `patchText`). `shell` real input `["command","workdir"]`. |
| **d** | **VERIFIED** | 4.1 (D1/D3) | Loader uses its own bundled host runtime copy of `@opencode/plugin` (`define.name="a3H"`, `Tool.Error` name `"Je"` in-server) — not the unminified local 2.6.6 package (`define.name="define"`, `Error.name="Error"`) and not the 2.5.1 copy in `~/.config/opencode/node_modules/@opencode/plugin` (that path never resolved). `@opencode/plugin/promise/tool` re-export points at the host instance; `@opencode/schema/tool` resolves to the probe's local 2.6.6 copy (`sameAsPromiseToolError: false`). `import.meta.resolve()` reports local file URLs, but runtime class identity/name and the metadata test prove loader aliasing. |
| **e** | **VERIFIED** | 2.4, 4.1, 4.2 | One `setup` per active location per service start (not two per location): PID 119489 booted config-dir, repo, home, and probe-project locations → 4 setups / 4 live instances; loader logs 2 × `loading plugin` per location boot while `setup` runs once. New location boot triggers a new setup dynamically. On entry-file edit: all 4 locations reloaded; observed strict order per location: `cleanup.start` → `cleanup.end` (abort) → `event.subscribe.ended` → `setup.start` → `setup.end`; activeCount returned/stayed 4; each instance registers 6 hooks (before, after, evaluate, shell, tool.transform, command.transform); no duplicate hook callbacks per callID after reload (`hook.tool.execute.before`/`after` counts all 1 per callID/instance). Old process shutdown ran cleanup (PID 112445 `cleanup.start/end`, `event.subscribe.ended aborted:true`). |
| **f** | **VERIFIED** | 2.4, 4.1 (D7) | Editing `probe/probe-policy.json` while running triggered **no** reload, no watcher line, no new setup/cleanup; setup only re-reads policy at setup (policy remained stage-1). Editing `probe/index.ts` triggered reload across all active locations (cleanup→setup each); new setups re-read policy and logged `policy: stage-2`. Watcher started for `probe/index.ts` (real path) only, not policy file. Thus source edits reload and re-read policy; policy-only edits do not reload but also would not take effect until a reload/restart (D7 epoch freeze still needed for source-triggered reloads). |
| **g** | **VERIFIED** | 2.4, 4.1, 4.2 | On-disk storage: SQLite `/home/parzival/.local/share/opencode/opencode.db`, table `kv`, key `plugin:<utf16be hex of plugin id>:<key>` (observed `plugin:00670075006100720064007200610069006c0073002e00700072006f00620065:probe/setup`), value JSON text; DB is 365,088,768 bytes with `-wal`/`-shm`. Multiple live instances: 4 in one process (one per active location); all share storage keys. RMW concurrency: two concurrent cycles `get`→sleep→`set(before+1)` both read 0 and wrote 1, final 1 (expected 2) — lost update; 8-cycle staggered test finished 8; cross-instance two live instances on key `probe/cross-rmw-2` both read `undefined`, both wrote 1, final 1. No atomic RMW or cross-instance serialization in `ctx.storage`. All plugin instances share the same process `globalThis` (observed shared instance sequence), which is the supported in-process coordination point; storage itself is shared across instances/locations. |
| **h** | **VERIFIED** | — | Symlinked package directory discovered and loaded: `~/.config/opencode/plugins/opencode-guardrails-probe` → `/home/parzival/Projects/opencode-guardrails/probe`; `opencode plugin list` shows `guardrails.probe local /home/parzival/.config/opencode/plugins/opencode-guardrails-probe`; loader `entrypoint` resolved to `/home/parzival/Projects/opencode-guardrails/probe/index.ts`; `import.meta.url` realpath resolved to repo `probe/index.ts`; `package.json` exports `.` → `./index.ts`; local `node_modules` resolved under real path. Watcher line recorded real path of entry file. |
| **i** | **VERIFIED** | — | Inside `execute.before`, `execute.after`, and `permission.evaluate`, `await ctx.session.get({sessionID})` returned `{ location: { directory }, subpath? }`: repo session → `/home/parzival/Projects/opencode-guardrails`; probe-project session → `/tmp/opencode/probe-project` (cross-location lookup from repo trigger). `shell.create.before.cwd` was `/home/parzival/Projects/opencode-guardrails` for the repo shell tool and `/tmp/opencode/probe-project` for a probe-project session shell. `ctx.location` is the plugin instance's location, not necessarily the session's (design D4 must use `session.location.directory` + `session.subpath`). **Supersession note (Oracle F1 remediation, 2026-12-22):** the probe-time parenthetical was corrected — in v2.6.6 `location.directory` is already the full absolute session working directory and `subpath` is a derived project-root-relative label that must NOT be appended; `effectiveSessionBase(location)` in `src/paths.ts` is authoritative (see `docs/implementation-report.md` §10 F1). |
| **j** | **VERIFIED** | — | `command.transform` adds commands asynchronously (~0.5s after setup transform promise resolves); `session.command` returns HTTP 204 and execute receives `{sessionID, prompt:{text,...}, delivery:"steer"}`; no output channel exists. `ctx.session.prompt({sessionID, text, delivery, resume:false})` inserted a user inbox item (`msg_...`, payload text, delivery steer); session messages stayed empty until resumed. Delivery therefore requires `ctx.session.prompt`, i.e. a model round-trip; no synchronous/deterministic command output path → no `/guardrails` command in v1. |

### Row (a) detailed evidence

Probe throw mechanisms (only on fixture path writes):

```json
// hook.tool.execute.before (write) input
{"tool":"write","input":{"content":"plain error trigger fixture\n","path":"/tmp/opencode/probe-triggers/plain-error.txt"}}
// trigger.plain_error
{"tool":"write","field":"path","value":"/tmp/opencode/probe-triggers/plain-error.txt"}
```

Observed tool results and persisted session tool states:

```json
// plain Error
{"error":{"type":"unknown","message":"PROBE_PLAIN_ERROR_MESSAGE"},"content":[]}
// session tool part state
{"status":"error","input":{"content":"plain error trigger fixture\n","path":"/tmp/opencode/probe-triggers/plain-error.txt"},
 "error":{"type":"unknown","message":"PROBE_PLAIN_ERROR_MESSAGE"},"metadata":null}

// Tool.Error imported from @opencode/plugin/promise/tool
{"error":{"type":"tool.execution","message":"PROBE_TOOL_ERROR_MESSAGE"},"content":[]}
// session tool part state
{"status":"error","error":{"type":"tool.execution","message":"PROBE_TOOL_ERROR_MESSAGE"},
 "metadata":{"probe":"metadata-honored","code":42}}

// Tool.Error imported from @opencode/schema/tool (local 2.6.6 copy; different identity)
{"error":{"type":"unknown","message":"PROBE_SCHEMA_TOOL_ERROR_MESSAGE"},"content":[]}
// session tool part state
{"status":"error","error":{"type":"unknown","message":"PROBE_SCHEMA_TOOL_ERROR_MESSAGE"},"metadata":null}
```

File was not created for any rejected write (parent `/tmp/opencode/probe-triggers` did not exist before the first rejected write). The same `callID` of the rejected write has exactly one `hook.tool.execute.before` event and **no** `hook.tool.execute.after` event.

### Row (b) detailed evidence

```json
// session created with native deny ruleset
{"permissions":[{"action":"shell","resource":"*","effect":"deny"}]}
// ctx.permission.assert({sessionID, action:"shell", resources:["echo probe-assert-deny"]})
{"event":"permission.assert","sessionID":"ses_d63d1869dffe9bxvLC7jvCyd8l","action":"shell",
 "resources":["echo probe-assert-deny"],"outcome":"rejected",
 "error":{"name":"Tool.Error","message":"Permission denied: shell","tag":"Tool.Error",
          "errorField":{"name":"Permission.BlockedError","message":"Permission denied: shell","tag":"Permission.BlockedError"}}}
// evaluate events for that session: none

// allow session
{"permissions":[{"action":"shell","resource":"*","effect":"allow"}]}
{"event":"permission.assert","sessionID":"ses_d63cfed82ffe3SESK1xTh06Q90","action":"shell",
 "resources":["echo probe-assert-allow"],"outcome":"resolved"}
{"event":"hook.permission.evaluate","sessionID":"ses_d63cfed82ffe3SESK1xTh06Q90","action":"shell",
 "resources":["echo probe-assert-allow"],"effect":"allow"}
```

Caveat observed: the HTTP `POST /api/session/{id}/shell` route executed commands even for sessions with `permissions: [{action:"shell",resource:"*",effect:"deny"}]` and did not invoke `evaluate`; live acceptance tests for permission enforcement must exercise the agent/tool or `permission.assert` flow, not the raw session-shell route. This is recorded for Atlas/implementation awareness.

### Row (g) detailed evidence

```
kv row:
key   = plugin:00670075006100720064007200610069006c0073002e00700072006f00620065:probe/setup
value = {"instanceId":"119489-3-...","policy":{"version":"stage-1",...}}
```

Single-instance concurrent cycles (`ctx.storage`, same probe instance):

```json
{"event":"storage.tests","key":"probe/rmw-test",
 "sequential":{"cycles":[{"before":0,"wrote":1},{"before":1,"wrote":2}],"final":2},
 "concurrent":{"cycles":[{"label":"concurrent-A","before":0,"wrote":1},{"label":"concurrent-B","before":0,"wrote":1}],
               "final":1,"expectedIfSerialized":2},
 "wide":{"final":8,"expectedIfSerialized":8},
 "remove":{"afterSet":{"hello":"world"}},
 "scanAll":{"count":2,"keys":["probe/rmw-test","probe/setup"],"entryKeys":[["key","value"],["key","value"]]},
 "scanPrefix":{"count":2,"keys":["probe/rmw-test","probe/setup"]}}
```

Cross-instance concurrent cycles (instances 22 and 23, different locations, same key):

```json
{"event":"storage.cross_rmw","instanceId":"119489-22-...","key":"probe/cross-rmw-2","token":"B","wrote":1,"final":1}
{"event":"storage.cross_rmw","instanceId":"119489-23-...","key":"probe/cross-rmw-2","token":"A","wrote":1,"final":1}
```

(`before` omitted from JSON because value was `undefined` in both; both computed `1` from the same initial state.)

### Row (e)/(f) reload evidence excerpt

```
05:12:45.829 cleanup.start  PID112445-1  activeInstances:[112445-1]  (service restart shutdown)
05:13:40.523 setup.start    119489-1     location /home/parzival/.config/opencode
05:13:40.968 setup.start    119489-2     location /home/parzival/Projects/opencode-guardrails
05:14:20.212 setup.start    119489-3     location /home/parzival
05:16:22.178 setup.start    119489-4     location /tmp/opencode/probe-project
05:17:24     probe-policy.json edited (stage-1 -> stage-2): no setup/cleanup/reload event
05:17:51..55 probe/index.ts edited: each location cleanup.start -> cleanup.end -> event.subscribe.ended
             -> setup.start (policy:"stage-2") -> setup.end
...
cleanup.start {"eventCount":2} -> cleanup.end {"aborted":true} -> event.subscribe.ended {"aborted":true}
```

`command.transform` callback timing excerpt:

```json
// logged by setup after awaiting all registrations (registration log happens before callback)
{"event":"registration","name":"command.transform","hasDispose":true,"existingCommands":["init",...],"added":[],"skipped":[]}
// ~0.45 s later
{"event":"command.transform.callback","instanceId":"119489-21-...",
 "added":["probe-echo","probe-cleanup","probe-storage","probe-cross-rmw","probe-permission-assert","probe-deliver"]}
```

---

## Deployment implications

### D1 — Symlink vs copy

**Use a symlink** `~/.config/opencode/plugins/opencode-guardrails -> /home/parzival/Projects/opencode-guardrails` (or the plugin package directory). Symlinked-directory discovery is verified (row h): the loader resolves the package entry through the symlink, executes the real path (and its `node_modules`), reports the symlink path as the plugin source, and watches the real entry file. A copy-sync fallback is unnecessary for discovery; keep it only as an operational fallback if symlinks are later restricted. Note that deleting the symlink does not itself unregister the running plugin; an explicit `opencode service restart` is required, and `opencode plugin list`/loader log confirm removal.

### D3 — Rejection mechanism

Use an `execute.before` hook that throws **`Tool.Error` imported from `@opencode/plugin/promise/tool`**:

```ts
import { Error as ToolError } from "@opencode/plugin/promise/tool";
throw new ToolError({ message, metadata });
```

Verified: any throw from `execute.before` aborts the call before execution; plain `Error` and cross-copy `@opencode/schema/tool` `Tool.Error` surface with `type:"unknown"` and lose `metadata`; the promise/tool re-export (host-aliased runtime class) surfaces as `type:"tool.execution"` and preserves `metadata` (tested with `{probe:"metadata-honored",code:42}`). The adapter's `instanceof Tool.Error` check means a structural `_tag: "Tool.Error"` object is not enough. Put `ruleId`, target, and remediation in `message` (user-facing) and in a persisted canonical violation record (the rejection never becomes a pass); if structured metadata is honored it may carry the short record, but storage remains canonical. Never import `Tool.Error` from `@opencode/schema/tool`.

### D5 — Storage strategy

Do **not** rely on `ctx.storage` read-modify-write atomicity or on a single live plugin instance:

- Four live plugin instances existed in one server process (one per active location), all sharing one storage namespace.
- Two concurrent RMW cycles within one instance and two instances racing on one key both produced lost updates (`final 1`, expected `2`).
- `ctx.storage` does expose per-call `get/set/remove/scan` and persists to `~/.local/share/opencode/opencode.db` (`kv` table, keys `plugin:<hex(pluginId)>:<key>`); it has no CAS/transaction API.
- All plugin instances in the one server process share `globalThis` (observed shared sequence/active-instance state), and there is one server process per service; this is the supported in-process coordination point. Use a single process-wide serialized update queue keyed on `globalThis` (shared across location instances and reloads) for event/state writes, or a storage version/CAS retry scheme if strict durability across process overlap is needed. Also account for per-instance `event.subscribe` duplication: either elect one event-recording leader (via shared `globalThis`/storage marker) or deduplicate by event ID; otherwise every event is observed by every active location's instance. The spec's “no lost events” and bounded counters must be tested with two instances (and after reload) because a per-instance promise chain alone is insufficient. For size measurement in task 7.8, measure the `kv` row values for the `plugin:<hex>:` prefix (and the overall DB/WAL files) since there is no separate per-plugin storage file; baseline DB was `opencode.db` 365,088,768 bytes with WAL sidecar.

### Additional operational notes for Atlas

- **Per-location instancing vs “exactly one activation log entry”:** the loader instantiates the plugin once per active location, not once per service start. A spec requirement for exactly one structured activation entry must be implemented with a process-wide leader/dedupe (or specify one entry per activation/location); otherwise acceptance task 7.1 will observe one entry per active location. Cleanup/registration ordering was clean per location on reload (cleanup → setup, no duplicate hooks).
- **Policy freeze (D7):** policy-file edits alone do not trigger reload, but source-file edits do trigger reload of every location and `setup` re-reads the policy file (observed stage-1 → stage-2). A persisted process-epoch marker/freeze check in setup is required to keep the previously activated policy across source-triggered same-process reloads.
- **Shell rule matching:** evaluate's `resources` is an array of parsed command segments; adjust rule matching and tests to cover segment boundaries/pipelines and the actual action string `"shell"`.
- **Patch tool:** input is `{ patchText: string }` (freeform patch envelope with `*** Add/Update/Delete File:` headers); no `path` field exists for direct extraction.

---

## Probe lifecycle / cleanup

Probe storage keys were removed via the probe's `probe-cleanup` command (`removed: ["probe/cross-rmw-1","probe/cross-rmw-2","probe/rmw-test","probe/setup"]`, `errors: []`); SQLite `kv` query for the probe namespace afterwards returned 0 rows. The probe symlink was removed from `~/.config/opencode/plugins/` (which triggered cleanup of all four live instances: `cleanup.start` → `cleanup.end` → `event.subscribe.ended aborted:true` per instance) and `opencode service restart` was run. Post-restart verification: server PID 127371; `opencode plugin list` lists only the five pre-existing plugins (no `guardrails.probe`); `~/.config/opencode/plugins/` contains no probe entry; server log run `c2f2a08a` loads only the pre-existing plugins; no probe `setup` events were appended after 05:19; probe `kv` rows remain 0. The throwaway probe source remains under `probe/` in this repo for reference; the evidence log was promoted to `docs/evidence/probe/events.ndjson` (the original `/tmp/opencode/probe/` directory was purged after promotion).
