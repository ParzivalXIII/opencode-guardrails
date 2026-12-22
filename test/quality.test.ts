import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, beforeEach, test } from "node:test";
import { fileURLToPath } from "node:url";

import type { Context as PluginContext } from "@opencode/plugin/promise/plugin";
import type { PermissionEvaluation } from "@opencode/plugin/promise/permission";
import type { ToolHooks } from "@opencode/plugin/promise/tool";

import {
  createCheckRunner,
  isExecutableAvailable,
  type CheckOutcome,
  type CheckResult,
  type CheckRule,
  type CheckRunRequest,
  type CheckRunReport,
} from "../src/checks.ts";
import { EXECUTE_BEFORE_HOOK_NAME } from "../src/enforce.ts";
import { listEnforcementHooks, type EnforcementDeps } from "../src/hooks.ts";
import { PERMISSION_EVALUATE_HOOK_NAME } from "../src/permission.ts";
import type { PolicyConfig } from "../src/policy.ts";
import {
  createQualityHookDefinition,
  EXECUTE_AFTER_HOOK_NAME,
  formatMissingBinaryWarning,
  QUALITY_EVENT_TYPE,
  type QualityRunner,
} from "../src/quality.ts";
import { buildStatusReport, resetStatusSources } from "../src/status.ts";
import { initState, resetStateForTests, type StateApi, type StorageLike } from "../src/state.ts";

const QUALITY_SOURCE = fileURLToPath(new URL("../src/quality.ts", import.meta.url));
const POLICY_FILE = fileURLToPath(new URL("../policy.json", import.meta.url));

let root = "";
let sessionDir = "";
let okFile = "";
let badFile = "";
let notesFile = "";
let protectedDir = "";
let protectedFile = "";
let subpathRoot = "";
let subpathEffectiveDir = "";

before(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "guardrails-quality-")));
  sessionDir = path.join(root, "session");
  fs.mkdirSync(sessionDir, { recursive: true });
  okFile = path.join(sessionDir, "ok.js");
  badFile = path.join(sessionDir, "bad.js");
  notesFile = path.join(sessionDir, "notes.txt");
  protectedDir = path.join(root, "protected");
  protectedFile = path.join(protectedDir, "secret.txt");
  subpathRoot = path.join(root, "nested", "repo");
  subpathEffectiveDir = path.join(subpathRoot, "packages", "app");
  fs.mkdirSync(subpathEffectiveDir, { recursive: true });
  fs.writeFileSync(okFile, "const ok = 1;\n");
  fs.writeFileSync(badFile, "const = ;\n");
  fs.writeFileSync(notesFile, "plain text\n");
  fs.mkdirSync(protectedDir, { recursive: true });
  fs.writeFileSync(protectedFile, "secret");
  fs.symlinkSync(
    path.join(root, "quality-missing-target.js"),
    path.join(sessionDir, "dangling-link.js"),
    "file",
  );
});

after(() => {
  if (root !== "") {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

beforeEach(() => {
  resetStatusSources();
  resetStateForTests();
});

function makePolicy(overrides: Partial<PolicyConfig> = {}): PolicyConfig {
  return {
    version: 1,
    enforcement: "on",
    protectedPaths: [],
    shellRules: [],
    checks: [],
    ...overrides,
  };
}

function nodeCheckRule(overrides: Partial<CheckRule> = {}): CheckRule {
  return {
    id: "CHECK_NODE_SYNTAX",
    extensions: [".js", ".mjs", ".cjs"],
    file: "node",
    args: ["--check", "{file}"],
    ...overrides,
  };
}

function createFakeStorage(): StorageLike {
  const data = new Map<string, unknown>();
  return {
    async get(key: string): Promise<unknown> {
      const value = data.get(key);
      return value === undefined ? undefined : structuredClone(value);
    },
    async set(key: string, value: unknown): Promise<void> {
      data.set(key, structuredClone(value));
    },
  };
}

function createState(): StateApi {
  resetStateForTests();
  return initState(createFakeStorage());
}

function makeResult(
  overrides: Partial<CheckResult> & { outcome: CheckOutcome },
): CheckResult {
  return {
    file: null,
    ruleId: null,
    reason: null,
    message: null,
    durationMs: 1,
    exitCode: null,
    signal: null,
    stdout: "",
    stderr: "",
    outputTruncated: false,
    findings: null,
    timedOut: false,
    terminated: false,
    ...overrides,
  };
}

function createFakeRunner(
  handler: (request: CheckRunRequest) => Promise<CheckRunReport> | CheckRunReport,
): { runner: QualityRunner; requests: CheckRunRequest[] } {
  const requests: CheckRunRequest[] = [];
  return {
    requests,
    runner: {
      async runChecks(request: CheckRunRequest): Promise<CheckRunReport> {
        requests.push(request);
        return await handler(request);
      },
    },
  };
}

interface ExecuteAfterHookEntry {
  readonly name: string;
  readonly callback: (event: ToolHooks["execute.after"]) => Promise<void> | void;
}

interface PermissionHookEntry {
  readonly name: string;
  readonly callback: (event: PermissionEvaluation) => Promise<void> | void;
}

interface MockContextOptions {
  sessionDirectory?: string | null;
  sessionSubpath?: string | null;
}

interface MockContext {
  ctx: PluginContext;
  toolHooks: ExecuteAfterHookEntry[];
  permissionHooks: PermissionHookEntry[];
  sessionGetCalls: Array<{ sessionID: string }>;
}

function createMockContext(options: MockContextOptions = {}): MockContext {
  const toolHooks: ExecuteAfterHookEntry[] = [];
  const permissionHooks: PermissionHookEntry[] = [];
  const sessionGetCalls: Array<{ sessionID: string }> = [];
  const ctx = {
    tool: {
      hook: async (
        name: string,
        callback: (event: ToolHooks["execute.after"]) => Promise<void> | void,
      ) => {
        toolHooks.push({ name, callback });
        return { dispose: async () => {} };
      },
    },
    permission: {
      hook: async (
        name: string,
        callback: (event: PermissionEvaluation) => Promise<void> | void,
      ) => {
        permissionHooks.push({ name, callback });
        return { dispose: async () => {} };
      },
    },
    session: {
      get: async (input: { sessionID: string }) => {
        sessionGetCalls.push(input);
        if (options.sessionDirectory === null) {
          return { location: {} };
        }
        return {
          id: input.sessionID,
          location: { directory: options.sessionDirectory ?? sessionDir },
          ...(typeof options.sessionSubpath === "string" && options.sessionSubpath.length > 0
            ? { subpath: options.sessionSubpath }
            : {}),
        };
      },
    },
  } as unknown as PluginContext;
  return { ctx, toolHooks, permissionHooks, sessionGetCalls };
}

async function registerQualityHook(
  definition: ReturnType<typeof createQualityHookDefinition>,
  mock: MockContext,
  state: StateApi,
  policy: PolicyConfig,
): Promise<ExecuteAfterHookEntry["callback"]> {
  const deps: EnforcementDeps = {
    ctx: mock.ctx,
    state,
    policy,
    pluginVersion: "0.1.0-test",
    appVersion: "2.6.6-test",
    location: sessionDir,
  };
  await definition.register(deps);
  assert.equal(mock.toolHooks.length, 1);
  assert.equal(mock.toolHooks[0].name, "execute.after");
  return mock.toolHooks[0].callback;
}

interface CompletedOverrides {
  tool?: string;
  input?: unknown;
  sessionID?: string;
  agent?: string;
  result?: Record<string, unknown>;
}

function makeCompletedEvent(overrides: CompletedOverrides = {}): ToolHooks["execute.after"] {
  return {
    tool: overrides.tool ?? "write",
    codemode: false,
    sessionID: overrides.sessionID ?? "ses_quality_1",
    agent: overrides.agent ?? "build",
    messageID: "msg_quality_test",
    id: "call_quality_1",
    input: overrides.input ?? { path: "ok.js", content: "const ok = 1;\n" },
    status: "completed",
    result: overrides.result ?? {
      output: "written",
      content: "ok",
      metadata: { files: ["ok.js"] },
    },
  } as unknown as ToolHooks["execute.after"];
}

function makeErrorEvent(overrides: CompletedOverrides = {}): ToolHooks["execute.after"] {
  return {
    tool: overrides.tool ?? "write",
    codemode: false,
    sessionID: overrides.sessionID ?? "ses_quality_error",
    agent: overrides.agent ?? "build",
    messageID: "msg_quality_test",
    id: "call_quality_error",
    input: overrides.input ?? { path: "ok.js", content: "const ok = 1;\n" },
    status: "error",
    error: { name: "Tool.Error", message: "boom" },
  } as unknown as ToolHooks["execute.after"];
}

function resultMetadata(event: ToolHooks["execute.after"]): Record<string, unknown> {
  const result = (event as unknown as { result?: { metadata?: Record<string, unknown> } }).result;
  assert.ok(result, "event result must exist");
  return result.metadata ?? {};
}

async function statusReport(state: StateApi) {
  return buildStatusReport({
    pluginVersion: "0.1.0-test",
    appVersion: "2.6.6-test",
    state,
  });
}

test("completed edit with matching check: runner gets absolutized paths and configured rules; findings attach counts and allowlisted status fields", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule({ id: "CHECK_FIXTURE" })] });
  const fake = createFakeRunner((request) => ({
    results: [
      makeResult({
        file: request.files[0] ?? null,
        ruleId: "CHECK_FIXTURE",
        outcome: "findings",
        exitCode: 2,
        message: "check exited with code 2",
        findings: "bad.js:1 SyntaxError: Unexpected token\nFULL-OUTPUT-LINE-MUST-NOT-LEAK",
      }),
    ],
    warnings: [],
  }));
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const event = makeCompletedEvent({
    tool: "edit",
    input: { path: "bad.js", oldString: "a", newString: "b" },
    result: { output: "edited", content: "ok", metadata: { files: ["bad.js"] } },
  });
  await callback(event);

  assert.equal(fake.requests.length, 1);
  assert.equal(fake.requests[0].sessionDir, sessionDir);
  assert.deepEqual(fake.requests[0].files, [badFile]);
  assert.deepEqual(fake.requests[0].rules, policy.checks);
  assert.deepEqual(mock.sessionGetCalls, [{ sessionID: "ses_quality_1" }]);

  const metadata = resultMetadata(event);
  assert.deepEqual(metadata.files, ["bad.js"]);
  const guardrails = metadata.guardrails as Record<string, unknown>;
  assert.equal(guardrails.checked, 1);
  assert.equal(guardrails.passed, 0);
  assert.equal(guardrails.findings, 1);
  assert.equal(guardrails.warned, 0);
  assert.equal(guardrails.skipped, 0);
  const notes = guardrails.notes as string[];
  assert.equal(notes.length, 1);
  assert.equal(notes[0].includes("\n"), false, "finding note must be a single line");
  assert.equal(
    JSON.stringify(metadata).includes("FULL-OUTPUT-LINE-MUST-NOT-LEAK"),
    false,
    "full check output must stay out of result metadata",
  );

  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, QUALITY_EVENT_TYPE);
  assert.equal(events[0].tool, "edit");
  assert.equal(events[0].sessionId, "ses_quality_1");
  assert.equal(events[0].outcome, "findings");
  assert.ok(events[0].summary.includes("1 findings"));
  assert.equal(events[0].target, "bad.js");

  const report = await statusReport(state);
  assert.equal(report.recentFindings.length, 1);
  const finding = report.recentFindings[0];
  assert.deepEqual(Object.keys(finding).sort(), [
    "outcome",
    "ruleId",
    "summary",
    "target",
    "timestamp",
  ]);
  assert.equal(finding.ruleId, "CHECK_FIXTURE");
  assert.equal(finding.target, "bad.js");
  assert.equal(finding.outcome, "findings");
  assert.ok(finding.summary.includes("check exited with code 2"));
  assert.equal(
    finding.summary.includes("FULL-OUTPUT-LINE-MUST-NOT-LEAK"),
    false,
    "finding summary must stay short",
  );
  assert.ok(finding.timestamp !== null && !Number.isNaN(Date.parse(finding.timestamp)));
});

test("session subpath is ignored: directory alone is authoritative for check cwd, target resolution, and event target", async () => {
  const state = createState();
  const mock = createMockContext({
    sessionDirectory: subpathEffectiveDir,
    sessionSubpath: "packages/app",
  });
  const policy = makePolicy({ checks: [nodeCheckRule()] });
  const fake = createFakeRunner(() => ({ results: [], warnings: [] }));
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const event = makeCompletedEvent({
    tool: "write",
    sessionID: "ses_quality_subpath",
    input: { path: "new.js", content: "const x = 1;\n" },
  });
  await callback(event);

  assert.equal(fake.requests.length, 1);
  assert.equal(fake.requests[0].sessionDir, subpathEffectiveDir);
  assert.deepEqual(fake.requests[0].files, [path.join(subpathEffectiveDir, "new.js")]);
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].target, "new.js");
});

test("quality event target is session-relative inside the session and absolute outside", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule()] });
  const fake = createFakeRunner(() => ({ results: [], warnings: [] }));
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  await callback(
    makeCompletedEvent({
      tool: "write",
      sessionID: "ses_quality_targets_1",
      input: { path: okFile, content: "const ok = 1;\n" },
    }),
  );
  await callback(
    makeCompletedEvent({
      tool: "write",
      sessionID: "ses_quality_targets_2",
      input: { path: protectedFile, content: "outside" },
    }),
  );

  const events = await state.listEvents();
  assert.equal(events.length, 2);
  assert.equal(events[0].sessionId, "ses_quality_targets_1");
  assert.equal(events[0].target, "ok.js");
  assert.equal(events[1].sessionId, "ses_quality_targets_2");
  assert.equal(events[1].target, protectedFile);
});

test('status "error" runs no checks and records nothing', async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule()] });
  const fake = createFakeRunner(() => ({ results: [], warnings: [] }));
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const event = makeErrorEvent();
  await assert.doesNotReject(async () => callback(event));

  assert.equal(fake.requests.length, 0);
  assert.deepEqual(await state.listEvents(), []);
  assert.equal(mock.sessionGetCalls.length, 0);
});

test("completed shell tool records one skipped event, never invokes the runner, and leaves metadata untouched", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule()] });
  const fake = createFakeRunner(() => ({ results: [], warnings: [] }));
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const result = { output: "done", metadata: { exitCode: 0 } };
  const event = makeCompletedEvent({
    tool: "shell",
    input: { command: "touch created.js", workdir: sessionDir },
    result,
  });
  await callback(event);

  assert.equal(fake.requests.length, 0);
  assert.equal(mock.sessionGetCalls.length, 0);
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, QUALITY_EVENT_TYPE);
  assert.equal(events[0].outcome, "skipped");
  assert.equal(events[0].tool, "shell");
  assert.equal(events[0].summary, "shell execution: modified files not identifiable — no automatic check");
  assert.deepEqual(result.metadata, { exitCode: 0 });
});

test("completed bash tool (case-insensitive) records one skipped event and never invokes the runner", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule()] });
  const fake = createFakeRunner(() => ({ results: [], warnings: [] }));
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const result = { output: "done", metadata: { exitCode: 0 } };
  const event = makeCompletedEvent({
    tool: "BASH",
    input: { command: "echo hi > created.js", workdir: sessionDir },
    result,
  });
  await callback(event);

  assert.equal(fake.requests.length, 0);
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, QUALITY_EVENT_TYPE);
  assert.equal(events[0].outcome, "skipped");
  assert.equal(events[0].summary, "shell execution: modified files not identifiable — no automatic check");
  assert.deepEqual(result.metadata, { exitCode: 0 });
});

test("completed read tool records no event and never invokes the runner", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule()] });
  const fake = createFakeRunner(() => ({ results: [], warnings: [] }));
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const result = { output: "file contents", metadata: {} };
  const event = makeCompletedEvent({
    tool: "read",
    input: { path: "ok.js" },
    result,
  });
  await callback(event);

  assert.equal(fake.requests.length, 0);
  assert.deepEqual(await state.listEvents(), []);
  assert.deepEqual(result.metadata, {});
});

test("unparseable patch records one skipped event and spawns nothing", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule()] });
  const fake = createFakeRunner(() => ({ results: [], warnings: [] }));
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const event = makeCompletedEvent({
    tool: "patch",
    input: { patchText: "this is not a patch envelope" },
  });
  await callback(event);

  assert.equal(fake.requests.length, 0);
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, QUALITY_EVENT_TYPE);
  assert.equal(events[0].outcome, "skipped");
  assert.ok(events[0].summary.includes("could not be identified"));
  const guardrails = resultMetadata(event).guardrails as Record<string, unknown>;
  assert.equal(guardrails.checked, 0);
  assert.equal(guardrails.skipped, 1);
});

test("unresolvable target path is passed as null, skipped without spawning, and recorded", async () => {
  const state = createState();
  const mock = createMockContext();
  const marker = path.join(root, "spawn-marker.txt");
  const policy = makePolicy({
    checks: [
      {
        id: "FIXTURE_SPAWN_MARKER",
        extensions: [".js"],
        file: "node",
        args: ["-e", `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "spawned")`],
      },
    ],
  });
  const runner = createCheckRunner();
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const event = makeCompletedEvent({
    tool: "write",
    input: { path: "dangling-link.js", content: "const x = 1;\n" },
  });
  await callback(event);

  assert.equal(fs.existsSync(marker), false, "no check process may be spawned for an unidentifiable file");
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "skipped");
  const guardrails = resultMetadata(event).guardrails as Record<string, unknown>;
  assert.equal(guardrails.checked, 1);
  assert.equal(guardrails.skipped, 1);
  assert.equal(guardrails.passed, 0);
});

test("missing binary raises a registration-time availability warning and the hook still returns cleanly", async () => {
  const state = createState();
  const mock = createMockContext();
  const missingBinary = "guardrails-definitely-missing-binary-xyz";
  const policy = makePolicy({
    checks: [
      {
        id: "FIXTURE_MISSING_BINARY",
        extensions: [".js"],
        file: missingBinary,
        args: [],
      },
    ],
  });
  const runner = createCheckRunner();
  const definition = createQualityHookDefinition({ runner });
  const callback = await registerQualityHook(definition, mock, state, policy);

  // Pre-scan ran inside register(), before any tool hook fired.
  const afterRegister = await statusReport(state);
  const expectedWarning = `check FIXTURE_MISSING_BINARY: executable ${missingBinary} not found on PATH — check disabled until installed`;
  assert.ok(afterRegister.availabilityWarnings.includes(expectedWarning));

  const event = makeCompletedEvent({ tool: "write", input: { path: "ok.js", content: "const ok = 1;\n" } });
  await assert.doesNotReject(async () => callback(event));

  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "warned");
  const guardrails = resultMetadata(event).guardrails as Record<string, unknown>;
  assert.equal(guardrails.warned, 1);
  assert.equal(guardrails.passed, 0);

  const afterRun = await statusReport(state);
  assert.ok(afterRun.availabilityWarnings.includes(expectedWarning));
});

test("runner availability warnings from a report are published through status", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule({ id: "CHECK_WARN_REPORT" })] });
  const fake = createFakeRunner((request) => ({
    results: [
      makeResult({
        file: request.files[0] ?? null,
        ruleId: "CHECK_WARN_REPORT",
        outcome: "warned",
        reason: "missing-binary",
        message: "check executable not available",
      }),
    ],
    warnings: [
      {
        ruleId: "CHECK_WARN_REPORT",
        executable: "node",
        reason: "missing-binary",
        message: "spawn ENOENT",
      },
    ],
  }));
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const event = makeCompletedEvent();
  await callback(event);

  const report = await statusReport(state);
  assert.ok(
    report.availabilityWarnings.includes(
      "check CHECK_WARN_REPORT: executable node not found on PATH — check disabled until installed",
    ),
  );
  const events = await state.listEvents();
  assert.equal(events[0].outcome, "warned");
});

test("internal runner failure is swallowed and records a best-effort warned event", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule()] });
  const fake = createFakeRunner(() => {
    throw new Error("runner exploded");
  });
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const event = makeCompletedEvent();
  await assert.doesNotReject(async () => callback(event));

  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, QUALITY_EVENT_TYPE);
  assert.equal(events[0].outcome, "warned");
  assert.ok(events[0].summary.includes("infrastructure"));
  assert.ok(events[0].summary.includes("runner exploded"));
});

test("no sweep: only tool.execute.after is registered and no source references session.idle", async () => {
  const names = listEnforcementHooks().map((hook) => hook.name);
  assert.equal(EXECUTE_AFTER_HOOK_NAME, "tool.execute.after");
  assert.ok(names.includes(EXECUTE_AFTER_HOOK_NAME));
  assert.equal(
    names.some((name) => name.includes("session.idle")),
    false,
    "no hook may register a session.idle trigger",
  );

  const srcDir = path.dirname(QUALITY_SOURCE);
  for (const entry of fs.readdirSync(srcDir)) {
    if (!entry.endsWith(".ts")) continue;
    const source = fs.readFileSync(path.join(srcDir, entry), "utf8");
    assert.equal(
      source.includes("session.idle"),
      false,
      `${entry} must not reference session.idle`,
    );
  }

  const definition = listEnforcementHooks().find((hook) => hook.name === EXECUTE_AFTER_HOOK_NAME);
  assert.ok(definition);
  const state = createState();
  const mock = createMockContext();
  const registration = await definition.register({
    ctx: mock.ctx,
    state,
    policy: makePolicy(),
    pluginVersion: "0.1.0-test",
    appVersion: "2.6.6-test",
    location: sessionDir,
  });
  assert.deepEqual(
    mock.toolHooks.map((entry) => entry.name),
    ["execute.after"],
  );
  await registration.dispose();
});

test("no auto-fix: quality module spawns nothing itself and configured check args contain no fix/format flags", async () => {
  const source = fs.readFileSync(QUALITY_SOURCE, "utf8");
  assert.equal(source.includes("child_process"), false);
  assert.equal(/\bspawn\s*\(/.test(source), false);
  assert.equal(/\bexec\s*\(/.test(source), false);
  const forbiddenFlags = /--fix|--write|prettier|eslint\s+--fix|ruff|shellcheck/i;
  assert.equal(forbiddenFlags.test(source), false);

  const parsed = JSON.parse(fs.readFileSync(POLICY_FILE, "utf8")) as {
    checks: Array<{ id: string; file: string; args: string[]; extensions: string[] }>;
  };
  for (const rule of parsed.checks) {
    for (const arg of rule.args) {
      assert.equal(
        /--fix|--write|prettier|eslint\s+--fix|ruff|shellcheck/i.test(arg),
        false,
        `check ${rule.id} must not include an auto-fix/format flag: ${arg}`,
      );
    }
  }
});

test("end-to-end real runner: passing check leaves the target byte-identical and metadata carries counts", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule()] });
  const realRunner = createCheckRunner();
  const requests: CheckRunRequest[] = [];
  const runner: QualityRunner = {
    runChecks(request: CheckRunRequest): Promise<CheckRunReport> {
      requests.push(request);
      return realRunner.runChecks(request);
    },
  };
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const beforeBytes = fs.readFileSync(okFile);
  const event = makeCompletedEvent({ tool: "write", input: { path: "ok.js", content: "const ok = 1;\n" } });
  await callback(event);

  const afterBytes = fs.readFileSync(okFile);
  assert.equal(Buffer.compare(beforeBytes, afterBytes), 0, "passing check must not modify the file");
  assert.equal(requests.length, 1);
  assert.equal(requests[0].sessionDir, sessionDir);
  assert.deepEqual(requests[0].files, [okFile]);
  assert.deepEqual(requests[0].rules, policy.checks);

  const metadata = resultMetadata(event);
  assert.deepEqual(metadata.files, ["ok.js"]);
  const guardrails = metadata.guardrails as Record<string, unknown>;
  assert.equal(guardrails.checked, 1);
  assert.equal(guardrails.passed, 1);
  assert.equal(guardrails.findings, 0);
  assert.equal(guardrails.warned, 0);
  assert.equal(guardrails.skipped, 0);
  assert.equal("notes" in guardrails, false);

  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "passed");
  assert.equal(events[0].summary, "Quality checks: 1 passed, 0 findings, 0 warned, 0 skipped");
});

test("end-to-end real runner: syntax findings are annotated concisely without failing and without leaking full output", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule()] });
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: createCheckRunner(), isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const beforeBytes = fs.readFileSync(badFile);
  const event = makeCompletedEvent({ tool: "edit", input: { path: "bad.js", oldString: "a", newString: "b" } });
  await assert.doesNotReject(async () => callback(event));

  const afterBytes = fs.readFileSync(badFile);
  assert.equal(Buffer.compare(beforeBytes, afterBytes), 0);

  const guardrails = resultMetadata(event).guardrails as Record<string, unknown>;
  assert.equal(guardrails.findings, 1);
  assert.equal(guardrails.checked, 1);
  const notes = guardrails.notes as string[];
  assert.equal(notes.length, 1);
  assert.equal(notes[0].includes("\n"), false);
  assert.ok(notes[0].length <= 160);
  assert.ok(JSON.stringify(resultMetadata(event)).length < 1000);

  const events = await state.listEvents();
  assert.equal(events[0].outcome, "findings");
  const report = await statusReport(state);
  assert.equal(report.recentFindings.length, 1);
  assert.equal(report.recentFindings[0].ruleId, "CHECK_NODE_SYNTAX");
  assert.equal(report.recentFindings[0].outcome, "findings");
  assert.deepEqual(Object.keys(report.recentFindings[0]).sort(), [
    "outcome",
    "ruleId",
    "summary",
    "target",
    "timestamp",
  ]);
});

test("check outcomes populate snapshot lastCheckOutcome and bounded deduped warnings", async () => {
  const state = createState();
  await state.setActivation({
    status: "active",
    pluginVersion: "0.1.0-test",
    runtimeVersion: "2.6.6-test",
    policyVersion: "1",
    hooks: [EXECUTE_AFTER_HOOK_NAME],
    reason: null,
  });
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule({ id: "CHECK_SNAPSHOT" })] });
  const warningRules = ["WARN_A", "WARN_B", "WARN_C", "WARN_D", "WARN_E", "WARN_F", "WARN_A"];
  let runCount = 0;
  const fake = createFakeRunner((request) => {
    runCount += 1;
    if (runCount === 1) {
      return {
        results: [
          makeResult({ file: request.files[0] ?? null, ruleId: "CHECK_SNAPSHOT", outcome: "passed" }),
          makeResult({ file: request.files[0] ?? null, ruleId: "CHECK_SNAPSHOT", outcome: "passed" }),
          makeResult({
            file: request.files[0] ?? null,
            ruleId: "CHECK_SNAPSHOT",
            outcome: "findings",
            message: "check reported findings",
            findings: "bad.js:1 bad",
          }),
        ],
        warnings: warningRules.map((ruleId) => ({
          ruleId,
          executable: "tool",
          reason: "missing-binary" as const,
          message: "missing",
        })),
      };
    }
    return {
      results: [
        makeResult({ file: request.files[0] ?? null, ruleId: "CHECK_SNAPSHOT", outcome: "passed" }),
      ],
      warnings: [],
    };
  });
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const first = makeCompletedEvent({
    tool: "edit",
    sessionID: "ses_quality_snapshot",
    input: { path: "bad.js", oldString: "a", newString: "b" },
  });
  await callback(first);
  let snapshots = await state.listSnapshots();
  assert.equal(snapshots.length, 1);
  let snapshot = snapshots[0];
  assert.equal(snapshot.sessionId, "ses_quality_snapshot");
  assert.equal(snapshot.lastTool, "edit");
  assert.equal(snapshot.lastCheckOutcome, "2 passed, 1 findings");
  assert.equal(snapshot.activationStatus, "active");
  assert.ok(!Number.isNaN(Date.parse(snapshot.lastActivity)));
  assert.equal(snapshot.warnings.length, 5);
  assert.equal(new Set(snapshot.warnings).size, 5);
  assert.equal(snapshot.warnings.filter((warning) => warning.includes("WARN_A")).length, 1);
  assert.ok(snapshot.warnings.includes(formatMissingBinaryWarning("WARN_F", "tool")));
  assert.equal(snapshot.warnings.some((warning) => warning.includes("WARN_B")), false);

  // A subsequent run with no runner warnings must preserve the existing warnings.
  const second = makeCompletedEvent({
    tool: "write",
    sessionID: "ses_quality_snapshot",
    input: { path: "ok.js", content: "const ok = 1;\n" },
  });
  await callback(second);
  snapshots = await state.listSnapshots();
  snapshot = snapshots[0];
  assert.equal(snapshot.lastTool, "write");
  assert.equal(snapshot.lastCheckOutcome, "1 passed");
  assert.equal(snapshot.activationStatus, "active");
  assert.equal(snapshot.warnings.length, 5);
  assert.ok(snapshot.warnings.includes(formatMissingBinaryWarning("WARN_F", "tool")));
});

test("skipped quality outcomes populate the snapshot lastCheckOutcome", async () => {
  const state = createState();
  await state.setActivation({
    status: "active",
    pluginVersion: "0.1.0-test",
    runtimeVersion: "2.6.6-test",
    policyVersion: "1",
    hooks: [EXECUTE_AFTER_HOOK_NAME],
    reason: null,
  });
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule()] });
  const fake = createFakeRunner(() => ({ results: [], warnings: [] }));
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    state,
    policy,
  );

  const event = makeCompletedEvent({
    tool: "shell",
    sessionID: "ses_quality_skip",
    input: { command: "touch created.js", workdir: sessionDir },
  });
  await callback(event);

  const snapshots = await state.listSnapshots();
  assert.equal(snapshots.length, 1);
  assert.equal(snapshots[0].sessionId, "ses_quality_skip");
  assert.equal(snapshots[0].lastTool, "shell");
  assert.equal(snapshots[0].lastCheckOutcome, "1 skipped");
  assert.equal(snapshots[0].activationStatus, "active");
});

test("snapshot persistence failures never break the quality hook", async () => {
  const baseState = createState();
  const failingState: StateApi = {
    ...baseState,
    async upsertSnapshot() {
      throw new Error("snapshot store unavailable");
    },
  };
  const mock = createMockContext();
  const policy = makePolicy({ checks: [nodeCheckRule()] });
  const fake = createFakeRunner(() => ({
    results: [
      makeResult({ file: okFile, ruleId: "CHECK_NODE_SYNTAX", outcome: "passed" }),
    ],
    warnings: [],
  }));
  const callback = await registerQualityHook(
    createQualityHookDefinition({ runner: fake.runner, isAvailable: async () => true }),
    mock,
    failingState,
    policy,
  );

  const event = makeCompletedEvent({
    sessionID: "ses_quality_failure",
    input: { path: "ok.js", content: "const ok = 1;\n" },
  });
  await assert.doesNotReject(async () => callback(event));

  const events = await baseState.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "passed");
});

test("cross-hook accumulation: enforce -> permission -> quality snapshot carries the union of fields", async () => {
  const state = createState();
  await state.setActivation({
    status: "active",
    pluginVersion: "0.1.0-test",
    runtimeVersion: "2.6.6-test",
    policyVersion: "1",
    hooks: [EXECUTE_BEFORE_HOOK_NAME, PERMISSION_EVALUATE_HOOK_NAME, EXECUTE_AFTER_HOOK_NAME],
    reason: null,
  });
  const mock = createMockContext();
  const policy = makePolicy({
    protectedPaths: [{ id: "protect-secret", prefixes: [protectedDir], overrideRequired: false }],
    checks: [nodeCheckRule({ id: "CHECK_FIXTURE" })],
  });
  const fake = createFakeRunner(() => ({
    results: [
      makeResult({ file: okFile, ruleId: "CHECK_FIXTURE", outcome: "passed" }),
    ],
    warnings: [
      {
        ruleId: "WARN_FIXTURE",
        executable: "tool",
        reason: "missing-binary" as const,
        message: "missing",
      },
    ],
  }));

  const beforeDefinition = listEnforcementHooks().find(
    (hook) => hook.name === EXECUTE_BEFORE_HOOK_NAME,
  );
  assert.ok(beforeDefinition);
  const permissionDefinition = listEnforcementHooks().find(
    (hook) => hook.name === PERMISSION_EVALUATE_HOOK_NAME,
  );
  assert.ok(permissionDefinition);
  const deps: EnforcementDeps = {
    ctx: mock.ctx,
    state,
    policy,
    pluginVersion: "0.1.0-test",
    appVersion: "2.6.6-test",
    location: sessionDir,
  };
  await beforeDefinition.register(deps);
  await permissionDefinition.register(deps);
  const qualityDefinition = createQualityHookDefinition({
    runner: fake.runner,
    isAvailable: async () => true,
  });
  await qualityDefinition.register(deps);

  const beforeEntry = mock.toolHooks.find((entry) => entry.name === "execute.before");
  assert.ok(beforeEntry);
  const beforeCallback = beforeEntry.callback as unknown as (
    event: ToolHooks["execute.before"],
  ) => Promise<void> | void;
  const permissionEntry = mock.permissionHooks.find((entry) => entry.name === "evaluate");
  assert.ok(permissionEntry);
  const permissionCallback = permissionEntry.callback;
  const afterEntry = mock.toolHooks.find((entry) => entry.name === "execute.after");
  assert.ok(afterEntry);
  const afterCallback = afterEntry.callback;

  const sessionID = "ses_cross_snapshot";
  await beforeCallback({
    tool: "write",
    codemode: false,
    sessionID,
    agent: "build",
    messageID: "msg_cross",
    id: "call_cross_before",
    input: { path: "ok.js", content: "const ok = 1;\n" },
  } as unknown as ToolHooks["execute.before"]);
  let snapshots = await state.listSnapshots();
  assert.equal(snapshots.length, 1);
  const firstActivity = snapshots[0].lastActivity;
  assert.equal(snapshots[0].lastTool, "write");
  assert.equal(snapshots[0].lastEnforcement, "allow allowed");
  assert.equal(snapshots[0].activationStatus, "active");
  await new Promise((resolve) => setTimeout(resolve, 15));

  const permissionEvent = {
    sessionID,
    agent: "build",
    action: "edit",
    resources: [protectedFile],
    effect: "allow",
  } as unknown as PermissionEvaluation;
  await permissionCallback(permissionEvent);
  assert.equal(permissionEvent.effect, "deny");
  snapshots = await state.listSnapshots();
  assert.equal(snapshots.length, 1);
  const secondActivity = snapshots[0].lastActivity;
  assert.equal(snapshots[0].lastTool, "edit");
  assert.equal(snapshots[0].lastEnforcement, "deny protect-secret");
  assert.equal(snapshots[0].activationStatus, "active");
  assert.ok(Date.parse(secondActivity) > Date.parse(firstActivity));
  await new Promise((resolve) => setTimeout(resolve, 15));

  const afterEvent = makeCompletedEvent({
    tool: "edit",
    sessionID,
    input: { path: "ok.js", oldString: "a", newString: "b" },
  });
  await afterCallback(afterEvent);
  snapshots = await state.listSnapshots();
  assert.equal(snapshots.length, 1);
  const finalSnapshot = snapshots[0];
  assert.equal(finalSnapshot.sessionId, sessionID);
  assert.equal(finalSnapshot.activationStatus, "active");
  assert.equal(finalSnapshot.lastTool, "edit");
  assert.equal(finalSnapshot.lastEnforcement, "deny protect-secret");
  assert.equal(finalSnapshot.lastCheckOutcome, "1 passed");
  assert.deepEqual(finalSnapshot.warnings, [formatMissingBinaryWarning("WARN_FIXTURE", "tool")]);
  assert.ok(Date.parse(finalSnapshot.lastActivity) > Date.parse(secondActivity));
});

test("policy.json checks reference only host-verified node and jq binaries", async () => {
  const parsed = JSON.parse(fs.readFileSync(POLICY_FILE, "utf8")) as {
    checks: Array<{ id: string; file: string; args: string[]; extensions: string[] }>;
  };
  assert.ok(Array.isArray(parsed.checks));
  assert.deepEqual(
    parsed.checks.map((rule) => rule.id).sort(),
    ["CHECK_JSON_SYNTAX", "CHECK_NODE_SYNTAX"],
  );
  const allowedBinaries = new Set(["node", "jq"]);
  for (const rule of parsed.checks) {
    assert.ok(allowedBinaries.has(rule.file), `unverified check binary: ${rule.file}`);
    assert.equal(
      await isExecutableAvailable(rule.file),
      true,
      `${rule.file} must be available on PATH`,
    );
  }
});
