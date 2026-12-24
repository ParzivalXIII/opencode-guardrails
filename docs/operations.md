# Operations — opencode-guardrails

Operational guide for the `opencode-guardrails` global OpenCode v2.6.6 server plugin.
See `README.md` at the repository root for the project entry point and documentation map.
Validated against the live service on 2026-12-22 (see `docs/implementation-report.md`).

## 1. Layout and files

| Path | Purpose |
|---|---|
| `/home/parzival/Projects/opencode-guardrails` | Plugin package repository (`package.json`, `index.ts`, `src/`, `test/`, `policy.json`) |
| `~/.config/opencode/plugins/opencode-guardrails` | Install symlink → repository directory (verified discovery under v2.6.6) |
| `policy.json` (repo root) | Versioned enforcement policy (protected paths, shell rules, quality checks) |
| `~/.local/share/opencode/opencode.db` | SQLite storage. Plugin state lives in table `kv` under `plugin:<utf16-hex-of-plugin-id>:<key>`; plugin id `opencode-guardrails` → `plugin:006f00700065006e0063006f00640065002d00670075006100720064007200610069006c0073:` |
| `~/.local/share/opencode/log/opencode.log` | OpenCode server log |

Plugin storage keys: `state/activation`, `state/policy`, `state/events`, `state/snapshots`, `state/violations`.

## 2. Install (and upgrade)

The service loads global plugins from `~/.config/opencode/plugins/` at startup; symlinked package
directories are supported (probe row h in `docs/api-verification.md`). The plugin runs inside the
existing `opencode serve --service` process; no sidecar or extra resident process is created.

```bash
ln -s /home/parzival/Projects/opencode-guardrails \
      ~/.config/opencode/plugins/opencode-guardrails
/home/parzival/.opencode/bin/opencode plugin list   # expect opencode-guardrails local
/home/parzival/.opencode/bin/opencode service restart
```

Verify after restart:

- `/home/parzival/.opencode/bin/opencode api GET /api/info` → `version: 2.6.6`.
- Use the read-only `guardrails_status` tool (via an agent/Code Mode) and expect:
  - `status: "active"`, `reason: null`
  - `pluginVersion: "0.1.0"`, `runtimeVersion: "2.6.6"`, `policyVersion: "1"`
  - `hooks: ["event.subscribe","tool.execute.before","permission.evaluate","tool.execute.after"]`
  - `policyCategories` with the approved rule ids in `docs/policy-rules.md`
  - `usage` counters, `limits`, `availabilityWarnings`, recent violations/findings/events/snapshots.
- `ps` shows only the existing server and transient children; the plugin adds no process.

The plugin is instantiated once per active location (e.g. `~/.config/opencode`, the repo directory,
`/home/parzival`). All instances share one storage namespace and coordinate through a process-wide
`globalThis` queue (design D5); the event feed is owned by a single elected leader instance.

### Activation logging note

The plugin emits one structured JSON activation entry per activation/location via `console.info`
(`{"event":"guardrails.activation", ...}`). Under the systemd-managed service
(`opencode serve --service`), stdout is redirected to `/dev/null` and OpenCode exposes no plugin
logger, so these entries are **not** retained in `~/.local/share/opencode/log/opencode.log`.
They can be observed by running the same runtime in the foreground (stdout attached); captured
output is preserved at `docs/activation-log-evidence.log`. The activation record is always
persisted in `state/activation` and reported by `guardrails_status`.
See `docs/implementation-report.md` §Known limitations.

## 3. Restart

Restarts are required after installing/removing the plugin or changing `policy.json`.

```bash
/home/parzival/.opencode/bin/opencode service restart
```

The service is also ensured by the user systemd timer `opencode-service-start.timer` (every 2 min,
`opencode service start`); do not edit the unit files. An in-flight agent session is interrupted
by a server restart and continues from the new process with a synthetic "server restarted" notice.
Restarting while connected from an active agent shell may terminate the shell tool call; the
new server is started by the systemd timer if the restart CLI is interrupted.

## 4. Policy editing

Policy is loaded and validated **only at activation**. Editing `policy.json` while the service runs
does **not** change enforcement: the policy file change does not trigger a reload, and a
source-triggered hot reload within the same process reuses the persisted `state/policy` and logs
`guardrails.policy.frozen` (`"policy change frozen until service restart"`).

Procedure:

1. Edit `policy.json` (schema: `version`, `enforcement` `"on"|"off"`, `protectedPaths[]`,
   `shellRules[]`, `checks[]`; see `docs/policy-rules.md`).
2. Validate before restart:
   ```bash
   cd /home/parzival/Projects/opencode-guardrails
   node --input-type=module -e "const m=await import('./src/policy.ts');const r=await m.loadPolicyFile('./policy.json');console.log(JSON.stringify({ok:r.ok,errors:r.errors}))"
   ```
   An invalid policy activates the plugin as `unhealthy` with the reason and registers no enforcement
   hooks (fail closed).
3. Restart the service (`opencode service restart`) so a new process epoch loads the file.
4. Confirm via `guardrails_status`: `status: "active"`, `policyVersion` and `policyCategories`
   match the intended matrix.
5. If using throwaway fixture rules, restore the approved `policy.json` (see `docs/policy-rules.md`)
   and restart again.

Note: `policy.json` must remain valid JSON with no unknown keys; `timeoutMs` on checks must be an
integer 1–5000; `effect: "deny"` is permitted only for literal shell rules.

## 5. Rollback

Removing the plugin directory/symlink and restarting leaves native OpenCode behavior untouched:

```bash
rm ~/.config/opencode/plugins/opencode-guardrails
/home/parzival/.opencode/bin/opencode service restart
/home/parzival/.opencode/bin/opencode plugin list   # opencode-guardrails absent
```

The plugin's persisted `kv` rows (`plugin:006f...:state/*`) are not removed automatically. They
are bounded (512 events / 1 MiB, 64 snapshots / 7 days, 128 violations / 256 KiB) and harmless if
left; remove them only deliberately while the service is stopped if a clean slate is required.
No systemd unit files or other global config are modified by install/rollback.

## 6. Diagnostics

- **Status:** invoke the read-only `guardrails_status` tool. It never mutates state; repeated calls
  over unchanged state produce identical JSON. It exposes no prompts, command arguments, or file
  contents.
- **Storage size:**
  ```bash
  stat -c '%n %s' ~/.local/share/opencode/opencode.db{,-wal,-shm}
  python3 - <<'PY'
  import sqlite3,json
  p="plugin:006f00700065006e0063006f00640065002d00670075006100720064007200610069006c0073:"
  con=sqlite3.connect("file:/home/parzival/.local/share/opencode/opencode.db?mode=ro",uri=True)
  tot=0
  for k,v in con.execute("SELECT key,value FROM kv WHERE key LIKE ?",(p+"%",)):
      b=len(v.encode()); tot+=b; print(k.split(':',2)[2],b)
  print("total",tot)
  PY
  ```
- **Server RSS:** `grep -E 'VmRSS|VmHWM' /proc/$(opencode api GET /api/info | jq -r .pid)/status`.
- **Logs:** `~/.local/share/opencode/log/opencode.log` records plugin loading (`loading plugin`) and
  watcher events. Plugin activation/frozen-policy `console.info` lines are not captured there in
  service mode (see §2 note); capture stdout with a foreground `opencode serve` if those lines are
  needed.
- **Storage reset (optional):** with the service stopped, delete rows with the plugin key prefix
  from `kv`; never delete the SQLite database itself.

## 7. Maintenance / verification commands

```bash
cd /home/parzival/Projects/opencode-guardrails
npm test                    # node --test test/*.test.ts (187 tests)
npx tsc --noEmit            # TypeScript typecheck (exit 0; local devDependency)
```

No system linter is installed on the host (no eslint/shellcheck/ruff/biome on PATH).
