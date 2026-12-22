import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { beforeEach, test } from "node:test";

import type { Context as PluginContext } from "@opencode/plugin/promise/plugin";

import {
  DEFAULT_STATE_LIMITS,
  STATE_KEYS,
  currentProcessEpoch,
  initState,
  resetStateForTests,
  type StateApi,
  type StorageLike,
} from "../src/state.ts";
import {
  STATUS_TOOL_NAME,
  addAvailabilityWarning,
  buildStatusReport,
  resetStatusSources,
  registerStatusTool,
  setAvailabilityWarnings,
  setPolicyCategories,
  setRecentFindings,
  summarizePolicyCategories,
  type PolicyCategorySource,
  type StatusDeps,
  type StatusToolContext,
  type StatusToolDefinition,
} from "../src/status.ts";

const T0 = Date.UTC(2026, 5, 1, 0, 0, 0);
const DAY_MS = 24 * 60 * 60 * 1000;

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

function asRecord(value: unknown): Record<string, unknown> {
  assert.ok(typeof value === "object" && value !== null && !Array.isArray(value));
  return value as Record<string, unknown>;
}

interface FakeStorage {
  storage: StorageLike;
  raw(): Record<string, unknown>;
}

function createFakeStorage(): FakeStorage {
  const data = new Map<string, unknown>();
  const storage: StorageLike = {
    async get(key: string): Promise<unknown> {
      const value = data.get(key);
      return value === undefined ? undefined : structuredClone(value);
    },
    async set(key: string, value: unknown): Promise<void> {
      data.set(key, structuredClone(value));
    },
  };
  return {
    storage,
    raw(): Record<string, unknown> {
      const result: Record<string, unknown> = {};
      for (const [key, value] of data.entries()) result[key] = structuredClone(value);
      return result;
    },
  };
}

const POLICY_SOURCE: PolicyCategorySource = {
  protectedPaths: [{ id: "protected-ssh", prefixes: ["~/.ssh/**"], overrideRequired: false }],
  shellRules: [
    {
      id: "shell-deny-mkfs",
      match: { type: "literal", pattern: "mkfs", caseSensitive: true },
      effect: "deny",
      message: "Formatting filesystems is blocked by policy.",
      overrideRequired: false,
    },
  ],
  checks: [
    {
      id: "node-check",
      extensions: [".js"],
      file: "node",
      args: ["--check", "{file}"],
    },
  ],
};

const READ_METHODS = new Set([
  "getActivation",
  "listViolations",
  "listEvents",
  "listSnapshots",
  "usage",
  "limits",
]);

const WRITE_METHODS = [
  "appendEvent",
  "appendViolation",
  "upsertSnapshot",
  "setActivation",
  "updateActivation",
  "runMaintenance",
] as const;

function baseDeps(state: StateApi, overrides: Partial<StatusDeps> = {}): StatusDeps {
  return {
    pluginVersion: "0.1.0-package",
    appVersion: "2.6.6-app",
    state,
    recentLimit: 20,
    ...overrides,
  };
}

function spyState(api: StateApi): { state: StateApi; calls: string[] } {
  const calls: string[] = [];
  const target = api as unknown as Record<string, unknown>;
  const wrapped: Record<string, unknown> = {};
  for (const key of Object.keys(target)) {
    const value = target[key];
    if (typeof value === "function") {
      wrapped[key] = (...args: unknown[]) => {
        calls.push(key);
        return (value as (...inner: unknown[]) => unknown).apply(api, args);
      };
    } else {
      wrapped[key] = value;
    }
  }
  return { state: wrapped as unknown as StateApi, calls };
}

interface MockToolContext {
  ctx: StatusToolContext;
  transformCallCount(): number;
  added: StatusToolDefinition[];
}

function createMockToolContext(): MockToolContext {
  const added: StatusToolDefinition[] = [];
  let count = 0;
  const ctx: StatusToolContext = {
    tool: {
      transform: async (callback) => {
        count += 1;
        callback({
          add: (tool) => {
            added.push(tool);
          },
        });
        return { dispose: async () => {} };
      },
    },
  };
  return { ctx, transformCallCount: () => count, added };
}

async function seedActive(api: StateApi, hooks: string[] = ["guardrails_status"]): Promise<void> {
  await api.setActivation({
    status: "active",
    pluginVersion: "0.2.0",
    runtimeVersion: "2.6.6",
    policyVersion: "1",
    hooks,
    reason: null,
    processEpoch: currentProcessEpoch(),
    updatedAt: iso(T0),
  });
}

beforeEach(() => {
  resetStateForTests();
  resetStatusSources();
});

test("StatusToolContext accepts the real plugin context type", () => {
  const acceptsPluginContext = (ctx: PluginContext): StatusToolContext => ctx;
  assert.equal(typeof acceptsPluginContext, "function");
});

test("summarizePolicyCategories exposes only rule ids and counts", () => {
  const summary = summarizePolicyCategories(POLICY_SOURCE);
  assert.deepEqual(summary, {
    protectedPaths: { count: 1, ruleIds: ["protected-ssh"] },
    shellRules: { count: 1, ruleIds: ["shell-deny-mkfs"] },
    checks: { count: 1, ruleIds: ["node-check"] },
  });
  const serialized = JSON.stringify(summary);
  for (const secret of [
    "~/.ssh/**",
    "--check",
    "{file}",
    "caseSensitive",
    "Formatting filesystems is blocked by policy.",
  ]) {
    assert.equal(serialized.includes(secret), false, `category summary leaked ${secret}`);
  }
  for (const forbiddenField of ['"pattern"', '"match"', '"args"', '"prefixes"', '"message"']) {
    assert.equal(serialized.includes(forbiddenField), false, `category summary leaked ${forbiddenField}`);
  }
});

test("healthy report includes all required fields with accurate values", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });
  const hooks = ["guardrails_status", "tool.execute.before", "permission.evaluate"];
  await seedActive(api, hooks);

  const firstEvent = await api.appendEvent({
    id: "evt-1",
    timestamp: iso(T0 + 1000),
    sessionId: "s1",
    eventType: "tool.decision",
    tool: "write",
    agent: "build",
    outcome: "allowed",
    summary: "allowed write",
  });
  const secondEvent = await api.appendEvent({
    id: "evt-2",
    timestamp: iso(T0 + 2000),
    sessionId: "s1",
    eventType: "tool.decision",
    tool: "edit",
    agent: "build",
    ruleId: "protected-ssh",
    target: "~/.ssh/id_ed25519",
    outcome: "denied",
    summary: "blocked edit to protected path",
  });
  const violation = await api.appendViolation({
    ruleId: "protected-ssh",
    target: "~/.ssh/id_ed25519",
    remediation: "Choose a target inside the session working directory.",
    overrideRequired: false,
    timestamp: iso(T0 + 2000),
    sessionId: "s1",
    tool: "edit",
  });
  await api.upsertSnapshot({
    sessionId: "s1",
    lastActivity: iso(T0 + 3000),
    activationStatus: "active",
    lastTool: "edit",
    lastEnforcement: "denied",
    lastCheckOutcome: "findings",
    warnings: ["node --check reported findings for src/a.js"],
  });

  const finding = {
    ruleId: "node-check",
    target: "src/a.js",
    outcome: "findings",
    summary: "node --check reported 2 findings for src/a.js",
    timestamp: iso(T0 + 4000),
  };
  const availabilityWarnings = ["tsc check disabled: executable not verified on host"];
  const report = await buildStatusReport(
    baseDeps(api, {
      getPolicyCategories: () => summarizePolicyCategories(POLICY_SOURCE),
      getAvailabilityWarnings: () => availabilityWarnings,
      getRecentFindings: () => [finding],
    }),
  );

  assert.equal(report.status, "active");
  assert.equal(report.reason, null);
  assert.equal(report.pluginVersion, "0.2.0");
  assert.equal(report.runtimeVersion, "2.6.6");
  assert.equal(report.policyVersion, "1");
  assert.deepEqual(report.hooks, hooks);
  assert.equal(report.activationUpdatedAt, iso(T0));
  assert.deepEqual(report.policyCategories, {
    protectedPaths: { count: 1, ruleIds: ["protected-ssh"] },
    shellRules: { count: 1, ruleIds: ["shell-deny-mkfs"] },
    checks: { count: 1, ruleIds: ["node-check"] },
  });
  assert.deepEqual(report.recentViolations, [violation]);
  assert.deepEqual(report.recentFindings, [
    {
      ruleId: "node-check",
      target: "src/a.js",
      outcome: "findings",
      summary: "node --check reported 2 findings for src/a.js",
      timestamp: iso(T0 + 4000),
    },
  ]);
  assert.deepEqual(report.recentEvents, [firstEvent.event, secondEvent.event]);
  assert.deepEqual(report.recentSnapshots, await api.listSnapshots());
  assert.equal(report.recentSnapshots.length, 1);
  assert.deepEqual(report.availabilityWarnings, availabilityWarnings);

  const expectedUsage = await api.usage();
  assert.deepEqual(report.usage, expectedUsage);
  assert.equal(report.usage.eventCount, 2);
  assert.equal(report.usage.snapshotCount, 1);
  assert.equal(report.usage.violationCount, 1);
  const raw = fake.raw();
  const rawEvents = asRecord(raw[STATE_KEYS.events]).events;
  assert.ok(Array.isArray(rawEvents));
  assert.equal(report.usage.eventBytes, Buffer.byteLength(JSON.stringify(rawEvents), "utf8"));
  const rawViolations = asRecord(raw[STATE_KEYS.violations]).violations;
  assert.ok(Array.isArray(rawViolations));
  assert.equal(
    report.usage.violationBytes,
    Buffer.byteLength(JSON.stringify(rawViolations), "utf8"),
  );

  assert.deepEqual(report.limits, { ...DEFAULT_STATE_LIMITS });
  assert.deepEqual(report.limits, {
    maxEvents: 512,
    maxEventBytes: 1024 * 1024,
    maxSnapshots: 64,
    snapshotTtlMs: 7 * DAY_MS,
    maxViolations: 128,
    maxViolationBytes: 256 * 1024,
  });
  assert.deepEqual(Object.keys(report).sort(), [
    "activationUpdatedAt",
    "availabilityWarnings",
    "hooks",
    "limits",
    "pluginVersion",
    "policyCategories",
    "policyVersion",
    "reason",
    "recentEvents",
    "recentFindings",
    "recentSnapshots",
    "recentViolations",
    "runtimeVersion",
    "status",
    "usage",
  ]);
});

test("unhealthy activation is reported honestly with its reason and never as active", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });
  const reason = "policy validation failed: checks[0].args must be an array of strings";
  await api.setActivation({
    status: "unhealthy",
    pluginVersion: "0.2.0",
    runtimeVersion: "2.6.6",
    policyVersion: "1",
    hooks: [],
    reason,
  });

  const report = await buildStatusReport(baseDeps(api));
  assert.equal(report.status, "unhealthy");
  assert.notEqual(report.status, "active");
  assert.equal(report.reason, reason);
  assert.deepEqual(report.hooks, []);
  assert.equal(report.policyVersion, "1");
  assert.equal(JSON.stringify(report).includes('"status":"active"'), false);
});

test("inactive activation reports inactive with its reason and retained policy version", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });
  const reason = 'enforcement disabled by policy (enforcement: "off")';
  await api.setActivation({
    status: "inactive",
    pluginVersion: "0.2.0",
    runtimeVersion: "2.6.6",
    policyVersion: "1",
    hooks: [],
    reason,
  });

  const report = await buildStatusReport(baseDeps(api));
  assert.equal(report.status, "inactive");
  assert.notEqual(report.status, "active");
  assert.equal(report.reason, reason);
  assert.deepEqual(report.hooks, []);
  assert.equal(report.policyVersion, "1");
});

test("missing activation record reports unhealthy, never active, with a reason", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });

  const report = await buildStatusReport(baseDeps(api));
  assert.equal(report.status, "unhealthy");
  assert.match(report.reason ?? "", /not been recorded/);
  assert.deepEqual(report.hooks, []);
  assert.equal(report.policyVersion, null);
  assert.equal(report.pluginVersion, "0.1.0-package");
  assert.equal(report.runtimeVersion, "2.6.6-app");
});

test("unhealthy activation without a stored reason still surfaces a reason", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });
  await api.setActivation({
    status: "unhealthy",
    pluginVersion: "0.2.0",
    runtimeVersion: "2.6.6",
    policyVersion: "1",
    hooks: [],
    reason: null,
  });

  const report = await buildStatusReport(baseDeps(api));
  assert.equal(report.status, "unhealthy");
  assert.ok((report.reason ?? "").length > 0);
});

test("status reads and tool executions are read-only and byte-identical for unchanged state", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });
  await seedActive(api);
  await api.appendEvent({
    id: "e1",
    timestamp: iso(T0 + 1000),
    sessionId: "s1",
    eventType: "tool.decision",
    tool: "write",
    agent: "build",
    outcome: "allowed",
    summary: "ok",
  });
  await api.appendViolation({
    ruleId: "r1",
    target: "src/a.ts",
    remediation: "fix",
    overrideRequired: false,
    timestamp: iso(T0 + 2000),
    sessionId: "s1",
    tool: "write",
  });
  await api.upsertSnapshot({
    sessionId: "s1",
    lastActivity: iso(T0 + 3000),
    activationStatus: "active",
    lastTool: "write",
  });

  const { state: watched, calls } = spyState(api);
  const deps = baseDeps(watched);
  const before = fake.raw();

  const first = await buildStatusReport(deps);
  const second = await buildStatusReport(deps);
  const firstJson = JSON.stringify(first);
  assert.equal(JSON.stringify(second), firstJson);
  assert.equal(JSON.stringify(await buildStatusReport(deps)), firstJson);

  const mock = createMockToolContext();
  const registration = await registerStatusTool(mock.ctx, deps);
  assert.equal(mock.transformCallCount(), 1);
  const tool = mock.added[0];
  if (tool === undefined) throw new Error("status tool was not registered");
  const resultA = await tool.execute();
  const resultB = await tool.execute();
  assert.equal(resultA.content, firstJson);
  assert.equal(resultB.content, firstJson);
  await registration.dispose();

  assert.ok(calls.length > 0);
  for (const method of calls) {
    assert.equal(READ_METHODS.has(method), true, `unexpected StateApi method: ${method}`);
  }
  for (const writeMethod of WRITE_METHODS) {
    assert.equal(calls.includes(writeMethod), false, `write method invoked: ${writeMethod}`);
  }
  assert.deepEqual(fake.raw(), before);
  assert.equal(JSON.stringify(fake.raw()), JSON.stringify(before));
});

test("status report never includes prompts, arguments, or file contents", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });
  const secretPrompt = "SECRET_PROMPT_MARKER";
  const secretArgs = "SECRET_ARGS_MARKER";
  const secretContent = "SECRET_FILE_CONTENT_MARKER";
  const secretOutput = "SECRET_OUTPUT_MARKER";
  const secretKey = "SECRET_API_KEY_MARKER";

  await api.appendEvent({
    id: "evt-dirty",
    timestamp: iso(T0),
    sessionId: "s1",
    eventType: "tool.decision",
    tool: "write",
    agent: "build",
    outcome: "denied",
    summary: "safe summary",
    prompt: secretPrompt,
    args: { path: secretArgs, content: secretContent },
    content: secretContent,
    output: secretOutput,
    apiKey: secretKey,
  });
  await api.appendViolation({
    ruleId: "r1",
    target: "src/a.ts",
    remediation: "use another path",
    overrideRequired: false,
    timestamp: iso(T0),
    sessionId: "s1",
    tool: "write",
    prompt: secretPrompt,
    args: { text: secretArgs },
    fileContent: secretContent,
    output: secretOutput,
    apiKey: secretKey,
  });
  await api.upsertSnapshot({
    sessionId: "s1",
    lastActivity: iso(T0),
    activationStatus: "active",
    lastTool: "write",
    prompt: secretPrompt,
    args: { text: secretArgs },
    content: secretContent,
    apiKey: secretKey,
  });
  await api.setActivation({
    status: "active",
    pluginVersion: "0.2.0",
    runtimeVersion: "2.6.6",
    policyVersion: "1",
    hooks: ["guardrails_status"],
    reason: null,
    prompt: secretPrompt,
    apiKey: secretKey,
  });

  const dirtyFinding = {
    ruleId: "node-check",
    target: "src/a.js",
    outcome: "findings",
    summary: "safe finding summary",
    timestamp: iso(T0),
    prompt: secretPrompt,
    args: { text: secretArgs },
    content: secretContent,
    output: secretOutput,
    apiKey: secretKey,
  };
  const report = await buildStatusReport(
    baseDeps(api, {
      getRecentFindings: async () => [dirtyFinding],
      getAvailabilityWarnings: () => ["safe availability warning"],
    }),
  );

  const serialized = JSON.stringify(report);
  for (const secret of [secretPrompt, secretArgs, secretContent, secretOutput, secretKey]) {
    assert.equal(serialized.includes(secret), false, `status leaked ${secret}`);
  }
  for (const forbiddenField of [
    '"prompt"',
    '"args"',
    '"content"',
    '"fileContent"',
    '"output"',
    '"apiKey"',
  ]) {
    assert.equal(serialized.includes(forbiddenField), false, `status leaked field ${forbiddenField}`);
  }
  assert.deepEqual(report.recentFindings, [
    {
      ruleId: "node-check",
      target: "src/a.js",
      outcome: "findings",
      summary: "safe finding summary",
      timestamp: iso(T0),
    },
  ]);
  assert.deepEqual(Object.keys(report.recentEvents[0] ?? {}).sort(), [
    "agent",
    "eventType",
    "id",
    "outcome",
    "sessionId",
    "summary",
    "timestamp",
    "tool",
  ]);
  assert.deepEqual(Object.keys(report.recentViolations[0] ?? {}).sort(), [
    "overrideRequired",
    "remediation",
    "ruleId",
    "sessionId",
    "target",
    "timestamp",
    "tool",
  ]);
  assert.deepEqual(Object.keys(report.recentSnapshots[0] ?? {}).sort(), [
    "activationStatus",
    "lastActivity",
    "lastCheckOutcome",
    "lastEnforcement",
    "lastTool",
    "sessionId",
    "warnings",
  ]);
});

test("registration adds guardrails_status once per call and repeated calls do not throw", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });
  await seedActive(api);
  const deps = baseDeps(api, {
    getPolicyCategories: () => summarizePolicyCategories(POLICY_SOURCE),
    getAvailabilityWarnings: () => ["warn-1"],
    getRecentFindings: () => [],
  });
  const expected = JSON.stringify(await buildStatusReport(deps));

  const mock = createMockToolContext();
  const registrationOne = await registerStatusTool(mock.ctx, deps);
  assert.equal(mock.transformCallCount(), 1);
  const registrationTwo = await registerStatusTool(mock.ctx, deps);
  assert.equal(mock.transformCallCount(), 2);
  await Promise.all([registrationOne.dispose(), registrationTwo.dispose()]);

  assert.equal(mock.added.length, 2);
  for (const tool of mock.added) {
    assert.equal(tool.name, STATUS_TOOL_NAME);
    assert.equal(tool.name, "guardrails_status");
    assert.ok(tool.description.length > 0);
    assert.equal(asRecord(tool.input).type, "object");
    const result = await tool.execute();
    assert.equal(result.content, expected);
    const parsed = asRecord(JSON.parse(result.content));
    assert.equal(parsed.status, "active");
    assert.equal(parsed.pluginVersion, "0.2.0");
    assert.equal(parsed.runtimeVersion, "2.6.6");
  }
});

test("module status sources expose the seam populated by later check tasks", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });
  await seedActive(api);

  setAvailabilityWarnings(['check "tsc" disabled: executable unavailable']);
  addAvailabilityWarning("  check \"tsc\" disabled: executable unavailable  ");
  addAvailabilityWarning("");
  addAvailabilityWarning("timeout fixture warning");
  setRecentFindings([
    {
      ruleId: "node-check",
      target: "src/a.js",
      outcome: "findings",
      summary: "findings recorded",
    },
  ]);
  setPolicyCategories(summarizePolicyCategories(POLICY_SOURCE));

  const report = await buildStatusReport(baseDeps(api));
  assert.deepEqual(report.availabilityWarnings, [
    'check "tsc" disabled: executable unavailable',
    "timeout fixture warning",
  ]);
  assert.deepEqual(report.recentFindings, [
    {
      ruleId: "node-check",
      target: "src/a.js",
      outcome: "findings",
      summary: "findings recorded",
      timestamp: null,
    },
  ]);
  assert.deepEqual(report.policyCategories, {
    protectedPaths: { count: 1, ruleIds: ["protected-ssh"] },
    shellRules: { count: 1, ruleIds: ["shell-deny-mkfs"] },
    checks: { count: 1, ruleIds: ["node-check"] },
  });

  const explicit = await buildStatusReport(
    baseDeps(api, {
      getAvailabilityWarnings: () => ["explicit-warning"],
      getRecentFindings: () => [],
      getPolicyCategories: () => null,
    }),
  );
  assert.deepEqual(explicit.availabilityWarnings, ["explicit-warning"]);
  assert.deepEqual(explicit.recentFindings, []);
  assert.deepEqual(explicit.policyCategories, {
    protectedPaths: { count: 0, ruleIds: [] },
    shellRules: { count: 0, ruleIds: [] },
    checks: { count: 0, ruleIds: [] },
  });

  resetStatusSources();
  const cleared = await buildStatusReport(baseDeps(api));
  assert.deepEqual(cleared.availabilityWarnings, []);
  assert.deepEqual(cleared.recentFindings, []);
  assert.deepEqual(cleared.policyCategories, {
    protectedPaths: { count: 0, ruleIds: [] },
    shellRules: { count: 0, ruleIds: [] },
    checks: { count: 0, ruleIds: [] },
  });
});

test("recent collections honor recentLimit while usage reflects full stored state", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });
  await seedActive(api);
  for (let i = 0; i < 3; i += 1) {
    await api.appendEvent({
      id: `evt-${i}`,
      timestamp: iso(T0 + i * 1000),
      sessionId: "s1",
      eventType: "tool.decision",
      tool: "write",
      agent: "build",
      outcome: "allowed",
      summary: `event-${i}`,
    });
    await api.appendViolation({
      ruleId: `r-${i}`,
      target: `t-${i}`,
      remediation: "fix",
      overrideRequired: false,
      timestamp: iso(T0 + i * 1000),
      sessionId: "s1",
      tool: "write",
    });
    await api.upsertSnapshot({
      sessionId: `s-${i}`,
      lastActivity: iso(T0 + i * 1000),
      activationStatus: "active",
    });
  }

  const report = await buildStatusReport(baseDeps(api, { recentLimit: 2 }));
  assert.deepEqual(
    report.recentEvents.map((event) => event.id),
    ["evt-1", "evt-2"],
  );
  assert.deepEqual(
    report.recentViolations.map((violation) => violation.ruleId),
    ["r-1", "r-2"],
  );
  assert.deepEqual(
    report.recentSnapshots.map((snapshot) => snapshot.sessionId),
    ["s-2", "s-1"],
  );
  assert.equal(report.usage.eventCount, 3);
  assert.equal(report.usage.violationCount, 3);
  assert.equal(report.usage.snapshotCount, 3);
});
