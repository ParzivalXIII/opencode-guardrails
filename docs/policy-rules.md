# Policy Rules — Approved v1 Matrix

Policy file: `policy.json` (repository root, beside `index.ts`), `version: 1`, `enforcement: "on"`.
Implementation source of truth: `src/policy.ts` (`parsePolicy`, `evaluateFileOperation`,
`evaluateShellCommand`); approved matrix:
`openspec/changes/archive/2026-12-22-add-opencode-guardrails/design.md` (D7 and the Initial rule
matrix). The durable main specs synced from the archived change live under `openspec/specs/`
(`plugin-activation`, `policy-enforcement`, `quality-gates`, `execution-observability`).

## 1. Enabled rule matrix

### Protected paths

Each rule is `{ id, prefixes[], overrideRequired }`; a prefix protects itself and everything
beneath it after resolution (symlink realpath before `..`, non-existent leaf allowed under an
existing parent, session-relative prefixes resolved against the session working directory).

| Rule id | Prefixes | Scope | `overrideRequired` | Effective decision |
|---|---|---|---|---|
| `PROTECTED_HOME_SECRETS` | `~/.ssh/**`, `~/.gnupg/**`, `~/.aws/**` | Absolute (`~` expands to the home directory) | `false` | Hard `deny` |
| `PROTECTED_SERVICE_CONFIG` | `~/.config/systemd/user/**` | Absolute (`~` expands to the home directory) | `false` | Hard `deny` |
| `PROTECTED_OPENCODE_STATE` | `~/.local/share/opencode/**` | Absolute (`~` expands to the home directory) | `false` | Hard `deny` |
| `PROTECTED_GIT_INTERNALS` | `.git/`, `../.git/`, `../../.git/` | Session-relative (resolved against the session working directory; parent-depth prefixes cover nested repositories up to two levels above the session) | `true` | Native escalation (`ask`) |

### Destructive shell rules

Enforced only through the native permission evaluation path (`permission.hook("evaluate")`, no
`shell.hook` registration in v1 — design D2/D7). `deny` rules are literal substring rules;
pattern-based rules are `ask`.

| Rule id | Match type | Pattern | Case-sensitive | Effect | `overrideRequired` |
|---|---|---|---|---|---|
| `SHELL_MKFS` | literal | `mkfs` | Yes | `deny` | `false` |
| `SHELL_WIPEFS` | literal | `wipefs` | Yes | `deny` | `false` |
| `SHELL_FORK_BOMB` | literal | `:(){ :\|:& };:` | Yes | `deny` | `false` |
| `SHELL_RM_RF_ROOT` | regex | `rm\s+-rf\s+/(\s\|$)` | Yes | `ask` | `true` |
| `SHELL_DD_TO_DEVICE` | regex | `dd .*of=/dev/` | Yes | `ask` | `true` |
| `SHELL_GIT_FORCE_DELETE` | regex | `git push.*--delete` | Yes | `ask` | `true` |

Every rule carries an actionable `message` used as the rejection/escalation message and as the
violation record's `remediation`.

### Quality checks

Configured in policy only for files modified by native `write`/`edit`/`patch` tool operations
(runner in `src/checks.ts`, `execute.after` wiring in `src/quality.ts`; host binaries verified below).

| Rule id | Extensions | Executable | Args | Notes |
|---|---|---|---|---|
| `CHECK_NODE_SYNTAX` | `.js`, `.mjs`, `.cjs` | `node` | `--check {file}` | No file modification |
| `CHECK_JSON_SYNTAX` | `.json` | `jq` | `empty {file}` | No file modification |

## 2. Matcher semantics

- **Literal shell match:** case-sensitive substring (when `caseSensitive: true`, which every
  enabled rule declares). The pattern matches anywhere in the command text; `MKFS` in uppercase
  does NOT match the `mkfs` rule.
- **Regex shell match:** a JavaScript `RegExp` (no flags when `caseSensitive: true`) tested
  against the command. The native permission hook delivers `action: "shell"` with `resources`
  as parsed command segments (split at `;`, `&&`, and pipes) — probe row 4. Matching therefore
  runs against **each segment AND the joined command**, so a split cannot hide a match and a
  pattern spanning segments can still be seen. `src/policy.ts:evaluateShellCommand` tests one
  command string; `src/permission.ts` supplies segments and the joined command.
- **Deny precedence / first match:** deny rules are listed before ask rules, and the first
  matching rule wins, so a `deny` literal takes precedence over any broad `ask` regex.
- **`deny` is allowed only on literals.** Validation rejects `effect: "deny"` with
  `match.type: "regex"`; ambiguous patterns are configured as `ask`.
- **`ask` is native escalation.** An `ask` rule changes the native permission evaluation to
  `ask` with the rule's message through the supported native flow — not an invented hard deny,
  and not a plugin-specific bypass.
- **Path matching:** candidate targets are resolved by the path engine (`src/paths.ts`:
  relative/absolute against the session working directory, symlink realpath of the deepest
  existing ancestor before `..`, non-existent leaf permitted under an existing parent) and
  compared to canonicalized prefixes with directory-boundary checks. Unresolvable targets fail
  closed (`PATH_UNRESOLVED`, `deny`). Evaluation exceptions fail closed (`ENGINE_ERROR`, `deny`).

## 3. `overrideRequired` semantics

| Value | Decision | Meaning |
|---|---|---|
| `false` | Hard `deny` | No override path exists in the plugin; the operation is rejected before execution with ruleId, target, and remediation. |
| `true` | Native `ask` (escalation) | The decision is raised to OpenCode's supported native permission escalation with the rule's message; the user decides through OpenCode itself. No unofficial bypass exists. |

`PROTECTED_GIT_INTERNALS` (`.git/`, `../.git/`, `../../.git/`) uses `overrideRequired: true` because
git internals sit next to ordinary repository work and a legitimate workflow (for example, resolving a
merge marker or repairing index state) may need user-approved access; escalation lets the user confirm
instead of blocking the workflow outright. Parent-depth prefixes close the nested-repository gap for
sessions rooted up to two levels below the repository root; nesting deeper than two levels above the
session directory is a documented limitation (see §5). Home-secret and service/state paths (`~/.ssh/**`,
`~/.gnupg/**`, `~/.aws/**`, `~/.config/systemd/user/**`, `~/.local/share/opencode/**`) are
`overrideRequired: false` because agent writes there have no legitimate routine workflow and
must be hard-denied. All three shell `deny` literals are `overrideRequired: false`; the
pattern-based shell rules are `ask` with `overrideRequired: true`.

## 4. Disabled / unconfigured list and rationale

From the design matrix's "Kept capability-only (disabled)" column:

| Not configured at v1 | Rationale |
|---|---|
| `/etc/**` | Broad system path outside the approved v1 matrix; disabling avoids inventing a sweeping restriction. Kept capability-only pending explicit review. |
| `~/.config/opencode/opencode.json` | Ambiguous: legitimate configuration workflow can touch it, and blocking it could break the user's own plugin/agent configuration. Left unconfigured. |
| Blanket deny of any path outside the session directory | Deliberately not configured: the approved matrix's `../` row means traversal hardening (engine-enforced in `src/paths.ts`), not a blanket outside-session restriction. A blanket deny would be an invented broad restriction absent from the approved matrix; it may be added later only as an explicit schema feature with its own approval. |
| Broad `sudo` / pipe / indirection shell families | Not-yet-classified patterns: no rule at all, so native behavior is unchanged. They are never hard-denied by guess. |
| `tsc`, eslint, prettier, shellcheck, ruff, craftslint checks | Not on the host PATH; capability + tests only until installed and host-verified. Referencing them in policy now would only create false coverage / availability warnings; missing-binary availability handling is implemented in `src/checks.ts`. |
| `/etc/**` and other unlisted destructive commands (for example `sudo rm -rf /var`) | No matching configured rule leaves the native decision untouched. |

Nothing else is present in `policy.json`: the exact rule-id sets are asserted by
`test/rules.test.ts`.

## 5. The `../` traversal interpretation

The approved rule matrix's protected-path row includes **traversal hardening**: `../` resolution cannot
bypass any protected prefix. This row is **enabled** and is enforced by the path engine in
`src/paths.ts`, not by a separate blanket policy rule. `resolveTargetPath` resolves relative targets
against the session working directory, resolves symlinks with `realpath` before applying `..`, applies
`..` lexically after realpath, still resolves a non-existent leaf under an existing parent, and only
then matches the resolved target against canonicalized protected prefixes. Prefix matching is therefore
`../`-proof: a traversal escape that resolves into a protected prefix is caught exactly like an absolute
target. Tests live in `test/paths.test.ts`, `test/evaluate.test.ts`, and `test/rules.test.ts`.

What is deliberately **not** configured is a blanket "deny all writes outside the session directory"
rule. That is not what the matrix's `../` row means (that row is traversal hardening, which is enabled),
and a blanket deny would be an invented broad restriction absent from the approved matrix. It could be
added later only as an explicit schema feature with its own approval, not by a hidden default.

For `.git` internals, the session-relative prefix list is `.git/`, `../.git/`, and `../../.git/`
(`PROTECTED_GIT_INTERNALS`, `overrideRequired: true`). The parent-depth prefixes protect nested
repositories when the session is rooted one or two levels below the repository root. Nesting deeper than
two levels above the session directory (for example `../../../.git/` from three levels down) is a
documented limitation of the fixed prefix list and is not matched by v1.

## 6. Host binary verification

Verified on the host for this task (2026-12-22, Ubuntu 24.04):

```
$ command -v node
/usr/bin/node
$ node --version
v26.15.0
$ command -v jq
/usr/bin/jq
$ jq --version
jq-1.7
```

Evidence summary: both executables configured in `checks` (`CHECK_NODE_SYNTAX` → `node`,
`CHECK_JSON_SYNTAX` → `jq`) are present on PATH and version-verified here.

**Rule:** no check rule may reference an unverified binary. Any new check must first be verified
with `command -v <binary>` and a recorded version on the host; unverified tools stay out of
`policy.json` and remain capability-only/disabled.

## 7. Policy change procedure

Policy is loaded and validated at activation only, and enforcement behavior is frozen for the
service process epoch (design D7): a hot reload within the same process reuses the previously
persisted policy and logs `guardrails.policy.frozen` ("policy change frozen until service
restart"). Therefore, after editing `policy.json`:

1. Validate the new file (the plugin refuses invalid policies and activates `unhealthy`; no
   partial or permissive rules).
2. Run an explicit `opencode service restart` so a new process epoch loads the edited file.
3. Verify via `guardrails_status` that the reported policy version and rule categories match the
   intended matrix.

Editing `policy.json` while the service is running does not change the enforced policy until
that restart.
