import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, test } from "node:test";

import type { Context as PluginContext } from "@opencode/plugin/promise/plugin";

import plugin, {
  ACTIVATION_EVENT,
  ACTIVATION_FAILED_EVENT,
  ENFORCEMENT_OFF_REASON,
  PLUGIN_ID,
  POLICY_FROZEN_EVENT,
  POLICY_STATE_KEY,
  activate,
} from "../index.ts";
import { addEnforcementHook, resetFeedLeaderForTests } from "../src/hooks.ts";
import { loadPolicyFile, parsePolicy, type PolicyConfig } from "../src/policy.ts";
import {
  STATE_KEYS,
  currentProcessEpoch,
  initState,
  resetStateForTests,
  type StorageLike,
} from "../src/state.ts";
import { resetStatusSources } from "../src/status.ts";

const PLUGIN_VERSION = JSON.parse(
  await readFile(new URL("../package.json", import.meta.url), "utf8"),
) as { version: string };

// Registered in this order: event feed (`./src/hooks.ts`) then the side-effect
// modules imported by `index.ts`: enforce, permission, quality.
const EXPECTED_HOOK_NAMES = [
  "event.subscribe",
  "tool.execute.before",
  "permission.evaluate",
  "tool.execute.after",
];

const EXPECTED_HOOK_CALLS = [
  "tool.hook:execute.before",
  "permission.hook:evaluate",
  "tool.hook:execute.after",
];

interface FakeStorage {
  storage: StorageLike;
  raw(): Record<string, unknown>;
  getKey(key: string): unknown;
  getCalls: string[];
  setCalls: Array<{ key: string; value: unknown }>;
}

function createFakeStorage(onStep?: (step: string) => void): FakeStorage {
  const data = new Map<string, unknown>();
  const getCalls: string[] = [];
  const setCalls: Array<{ key: string; value: unknown }> = [];
  const storage: StorageLike = {
    async get(key: string): Promise<unknown> {
      getCalls.push(key);
      onStep?.(`storage.get:${key}`);
      const value = data.get(key);
      return value === undefined ? undefined : structuredClone(value);
    },
    async set(key: string, value: unknown): Promise<void> {
      setCalls.push({ key, value: structuredClone(value) });
      onStep?.(`storage.set:${key}`);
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
    getKey(key: string): unknown {
      const value = data.get(key);
      return value === undefined ? undefined : structuredClone(value);
    },
    getCalls,
    setCalls,
  };
}

interface SubscribeCall {
  readonly signal: AbortSignal | undefined;
  readonly types: readonly string[] | undefined;
}

interface MockContext {
  ctx: PluginContext;
  storage: FakeStorage;
  subscribeCalls: SubscribeCall[];
  hookCalls: string[];
  hookDisposeCalls: string[];
  toolTransformCalls: number;
  addedTools: unknown[];
  statusDisposeCount: () => number;
}

interface MockContextOptions {
  onStep?: (step: string) => void;
  feedFactory?: (signal: AbortSignal) => AsyncIterable<unknown>;
  failStatusRegistration?: boolean;
  appVersion?: string;
  locationDirectory?: string;
  storage?: FakeStorage;
}

async function* abortableFeed(signal: AbortSignal): AsyncIterable<unknown> {
  await new Promise<void>((resolve) => {
    if (signal.aborted) resolve();
    else signal.addEventListener("abort", () => resolve(), { once: true });
  });
}

function createMockContext(options: MockContextOptions = {}): MockContext {
  const storage = options.storage ?? createFakeStorage(options.onStep);
  const onStep = options.onStep;
  const subscribeCalls: SubscribeCall[] = [];
  const hookCalls: string[] = [];
  const hookDisposeCalls: string[] = [];
  const addedTools: unknown[] = [];
  let toolTransformCalls = 0;
  let statusDisposeCount = 0;

  const ctx = {
    app: {
      name: "opencode",
      version: options.appVersion ?? "2.6.6",
      channel: "stable",
    },
    location: {
      directory: options.locationDirectory ?? "/tmp/guardrails-test-location",
    },
    storage: storage.storage,
    tool: {
      transform: async (callback: (editor: { add: (tool: unknown) => void }) => void) => {
        toolTransformCalls += 1;
        onStep?.("tool.transform");
        if (options.failStatusRegistration === true) {
          throw new Error("status registration exploded");
        }
        callback({ add: (tool) => addedTools.push(tool) });
        return {
          dispose: async () => {
            statusDisposeCount += 1;
            onStep?.("status.dispose");
          },
        };
      },
      hook: async (name: string) => {
        hookCalls.push(`tool.hook:${name}`);
        onStep?.(`tool.hook:${name}`);
        return {
          dispose: async () => {
            hookDisposeCalls.push(`tool.hook:${name}`);
          },
        };
      },
    },
    permission: {
      hook: async (name: string) => {
        hookCalls.push(`permission.hook:${name}`);
        onStep?.(`permission.hook:${name}`);
        return {
          dispose: async () => {
            hookDisposeCalls.push(`permission.hook:${name}`);
          },
        };
      },
    },
    shell: {
      hook: async (name: string) => {
        hookCalls.push(`shell.hook:${name}`);
        onStep?.(`shell.hook:${name}`);
        return {
          dispose: async () => {
            hookDisposeCalls.push(`shell.hook:${name}`);
          },
        };
      },
    },
    event: {
      subscribe: (subscribeOptions: { signal?: AbortSignal; types?: readonly string[] } = {}) => {
        onStep?.("event.subscribe");
        subscribeCalls.push({
          signal: subscribeOptions.signal,
          types: subscribeOptions.types,
        });
        const signal = subscribeOptions.signal ?? new AbortController().signal;
        return options.feedFactory ? options.feedFactory(signal) : abortableFeed(signal);
      },
    },
  } as unknown as PluginContext;

  return {
    ctx,
    storage,
    subscribeCalls,
    hookCalls,
    hookDisposeCalls,
    get toolTransformCalls() {
      return toolTransformCalls;
    },
    addedTools,
    statusDisposeCount: () => statusDisposeCount,
  };
}

interface ControllableFeed {
  iterable: AsyncIterable<unknown>;
  push(event: unknown): void;
  end(): void;
}

function createControllableFeed(): ControllableFeed {
  const queue: unknown[] = [];
  const resolvers: Array<(result: IteratorResult<unknown>) => void> = [];
  let ended = false;
  const deliver = (value: unknown): void => {
    const resolver = resolvers.shift();
    if (resolver !== undefined) resolver({ value, done: false });
    else queue.push(value);
  };
  const finish = (): void => {
    ended = true;
    while (resolvers.length > 0) {
      resolvers.shift()?.({ value: undefined, done: true });
    }
  };
  const iterable: AsyncIterable<unknown> = {
    [Symbol.asyncIterator]() {
      return {
        next(): Promise<IteratorResult<unknown>> {
          if (queue.length > 0) {
            return Promise.resolve({ value: queue.shift(), done: false });
          }
          if (ended) return Promise.resolve({ value: undefined, done: true });
          return new Promise((resolve) => {
            resolvers.push(resolve);
          });
        },
        return(): Promise<IteratorResult<unknown>> {
          finish();
          return Promise.resolve({ value: undefined, done: true });
        },
      };
    },
  };
  return {
    iterable,
    push: deliver,
    end: finish,
  };
}

interface ConsoleCapture<T> {
  result: T;
  raw: string[];
  entries: Record<string, unknown>[];
}

async function captureConsoleInfo<T>(fn: () => Promise<T>): Promise<ConsoleCapture<T>> {
  const original = console.info;
  const raw: string[] = [];
  console.info = (...args: unknown[]) => {
    raw.push(args.map((arg) => (typeof arg === "string" ? arg : String(arg))).join(" "));
  };
  try {
    const result = await fn();
    const entries = raw.map((line) => {
      const parsed: unknown = JSON.parse(line);
      assert.ok(typeof parsed === "object" && parsed !== null && !Array.isArray(parsed));
      return parsed as Record<string, unknown>;
    });
    return { result, raw, entries };
  } finally {
    console.info = original;
  }
}

function activationEntries(entries: Record<string, unknown>[]): Record<string, unknown>[] {
  return entries.filter((entry) => entry.event === ACTIVATION_EVENT);
}

function assertNoShellHook(mock: MockContext): void {
  assert.equal(
    mock.hookCalls.some((call) => call.startsWith("shell.hook:")),
    false,
    "ctx.shell.hook must never be registered",
  );
  assert.equal(
    mock.hookDisposeCalls.some((call) => call.startsWith("shell.hook:")),
    false,
    "ctx.shell.hook must never be disposed/registered",
  );
}

async function waitFor(condition: () => boolean, timeoutMs = 2000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error("timed out waiting for condition");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function validPolicyJson(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    version: 1,
    enforcement: "on",
    protectedPaths: [],
    shellRules: [],
    checks: [],
    ...overrides,
  });
}

function policyWithRule(ruleId: string): string {
  return validPolicyJson({
    protectedPaths: [{ id: ruleId, prefixes: ["~/.ssh/**"], overrideRequired: false }],
  });
}

function asPolicy(json: string): PolicyConfig {
  const parsed = parsePolicy(JSON.parse(json));
  if (!parsed.ok) throw new Error("fixture policy is invalid");
  return parsed.policy;
}

const tempDirs: string[] = [];

async function writePolicyFixture(content: string): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "guardrails-activation-"));
  tempDirs.push(dir);
  const filePath = path.join(dir, "policy.json");
  await writeFile(filePath, content, "utf8");
  return filePath;
}

function parseActivationRecord(storage: FakeStorage): Record<string, unknown> {
  const raw = storage.getKey(STATE_KEYS.activation);
  assert.ok(typeof raw === "object" && raw !== null && !Array.isArray(raw));
  const activation = (raw as Record<string, unknown>).activation;
  assert.ok(typeof activation === "object" && activation !== null && !Array.isArray(activation));
  return activation as Record<string, unknown>;
}

beforeEach(() => {
  resetStateForTests();
  resetStatusSources();
  resetFeedLeaderForTests();
});

afterEach(async () => {
  resetFeedLeaderForTests();
  resetStatusSources();
  resetStateForTests();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) await rm(dir, { recursive: true, force: true });
  }
});

test("plugin entry resolves and keeps the guardrails id", () => {
  assert.equal(plugin.id, "opencode-guardrails");
  assert.equal(plugin.id, PLUGIN_ID);
  assert.equal(typeof plugin.setup, "function");
});

test("status tool is registered before any other step and fresh success emits one activation entry", async () => {
  const policyPath = await writePolicyFixture(validPolicyJson());
  const steps: string[] = [];
  const storage = createFakeStorage((step) => steps.push(step));
  const mock = createMockContext({ storage, onStep: (step) => steps.push(step) });
  const loadSteps: string[] = [];

  const capture = await captureConsoleInfo(async () =>
    activate(mock.ctx, {
      policyPath,
      loadPolicy: async (filePath) => {
        loadSteps.push("policy.load");
        steps.push("policy.load");
        return loadPolicyFile(filePath);
      },
    }),
  );

  // Registration order: status first, then storage/activation lookup, policy load, hooks.
  assert.equal(steps[0], "tool.transform");
  assert.equal(mock.toolTransformCalls, 1);
  const indexOf = (step: string): number => steps.indexOf(step);
  assert.ok(indexOf("tool.transform") < indexOf("storage.get:state/activation"));
  assert.ok(indexOf("storage.get:state/activation") < indexOf("policy.load"));
  assert.ok(indexOf("policy.load") < indexOf("event.subscribe"));
  assert.equal(loadSteps.length, 1);

  // Exactly one activation log call with all required fields (fresh success).
  assert.equal(capture.entries.length, 1);
  const entry = capture.entries[0];
  assert.deepEqual(entry, {
    event: "guardrails.activation",
    pluginId: "opencode-guardrails",
    pluginVersion: PLUGIN_VERSION.version,
    policyVersion: "1",
    hooks: EXPECTED_HOOK_NAMES,
    status: "active",
    location: "/tmp/guardrails-test-location",
  });

  // Activation record is active with the hook list and current epoch.
  const activation = parseActivationRecord(mock.storage);
  assert.equal(activation.status, "active");
  assert.deepEqual(activation.hooks, EXPECTED_HOOK_NAMES);
  assert.equal(activation.policyVersion, "1");
  assert.equal(activation.pluginVersion, PLUGIN_VERSION.version);
  assert.equal(activation.runtimeVersion, "2.6.6");
  assert.equal(activation.reason, null);
  assert.deepEqual(activation.processEpoch, currentProcessEpoch());

  // Policy persisted under state/policy.
  const storedPolicy = mock.storage.getKey(POLICY_STATE_KEY) as { policy: PolicyConfig };
  assert.ok(storedPolicy !== undefined);
  assert.deepEqual(storedPolicy.policy, asPolicy(validPolicyJson()));

  // Status tool is invocable and reports the same hook list.
  const tool = mock.addedTools[0] as {
    name: string;
    execute(): Promise<{ content: string }>;
  };
  assert.equal(tool.name, "guardrails_status");
  const report = JSON.parse((await tool.execute()).content) as Record<string, unknown>;
  assert.equal(report.status, "active");
  assert.deepEqual(report.hooks, EXPECTED_HOOK_NAMES);

  // The three enforcement hooks are registered in order; shell.hook never is,
  // and no session.idle trigger exists anywhere.
  assert.deepEqual(mock.hookCalls, EXPECTED_HOOK_CALLS);
  assertNoShellHook(mock);
  assert.equal(mock.hookCalls.some((call) => call.includes("session.idle")), false);
  assert.equal(mock.subscribeCalls.length, 1);
  assert.ok(!(mock.subscribeCalls[0]?.types ?? []).includes("session.idle"));
  assert.equal(capture.raw.join("\n").includes("session.idle"), false);

  await capture.result();
  assert.equal(mock.subscribeCalls[0]?.signal?.aborted, true);
  assert.equal(mock.statusDisposeCount(), 1);
  assert.deepEqual(
    [...mock.hookDisposeCalls].sort(),
    [
      "permission.hook:evaluate",
      "tool.hook:execute.after",
      "tool.hook:execute.before",
    ],
  );
  assertNoShellHook(mock);
});

test("load failure before status registration leaves no activation record, no status tool, and no success line", async () => {
  const policyPath = await writePolicyFixture(validPolicyJson());
  const storage = createFakeStorage();
  const mock = createMockContext({ storage, failStatusRegistration: true });

  const capture = await captureConsoleInfo(async () => {
    await assert.rejects(activate(mock.ctx, { policyPath }), /status registration exploded/);
  });

  assert.equal(mock.toolTransformCalls, 1);
  assert.equal(mock.addedTools.length, 0);
  assert.equal(storage.getKey(STATE_KEYS.activation), undefined);
  assert.equal(storage.getKey(POLICY_STATE_KEY), undefined);
  assert.equal(activationEntries(capture.entries).length, 0);
  const failures = capture.entries.filter((entry) => entry.event === ACTIVATION_FAILED_EVENT);
  assert.equal(failures.length, 1);
  assert.match(String(failures[0]?.reason), /status registration exploded/);
  assert.equal(mock.subscribeCalls.length, 0);
});

test("registration failure after status disposes enforcement registrations, records unhealthy, keeps status, and never reports active", async () => {
  const policyPath = await writePolicyFixture(validPolicyJson());
  const storage = createFakeStorage();
  const mock = createMockContext({ storage });

  const removeFailingHook = addEnforcementHook({
    name: "test.throwing-hook",
    register() {
      throw new Error("simulated hook registration failure");
    },
  });

  let cleanup: (() => Promise<void> | void) | undefined;
  const capture = await captureConsoleInfo(async () => {
    try {
      cleanup = await activate(mock.ctx, { policyPath });
    } finally {
      removeFailingHook();
    }
  });

  // All four built-in hooks registered before the throwing hook; the feed is
  // aborted and every enforcement hook registration is disposed.
  assert.equal(mock.subscribeCalls.length, 1);
  assert.equal(mock.subscribeCalls[0]?.signal?.aborted, true);
  assert.deepEqual(mock.hookCalls, EXPECTED_HOOK_CALLS);
  assert.deepEqual(
    [...mock.hookDisposeCalls].sort(),
    [
      "permission.hook:evaluate",
      "tool.hook:execute.after",
      "tool.hook:execute.before",
    ],
  );
  assertNoShellHook(mock);

  // Status tool retained (not disposed during setup failure).
  assert.equal(mock.statusDisposeCount(), 0);
  assert.equal(mock.addedTools.length, 1);
  const tool = mock.addedTools[0] as { execute(): Promise<{ content: string }> };
  const report = JSON.parse((await tool.execute()).content) as Record<string, unknown>;
  assert.equal(report.status, "unhealthy");
  assert.match(String(report.reason), /simulated hook registration failure/);
  assert.deepEqual(report.hooks, []);

  // Activation record is unhealthy with reason and no hooks; active never written.
  const activation = parseActivationRecord(mock.storage);
  assert.equal(activation.status, "unhealthy");
  assert.match(String(activation.reason), /simulated hook registration failure/);
  assert.deepEqual(activation.hooks, []);
  for (const call of mock.storage.setCalls) {
    if (call.key !== STATE_KEYS.activation) continue;
    const value = call.value as { activation?: { status?: string } };
    assert.notEqual(value.activation?.status, "active");
  }

  // No activation success line; one distinct failure line.
  assert.equal(activationEntries(capture.entries).length, 0);
  const failures = capture.entries.filter((entry) => entry.event === ACTIVATION_FAILED_EVENT);
  assert.equal(failures.length, 1);
  assert.match(String(failures[0]?.reason), /simulated hook registration failure/);

  // Normal unload disposes status and releases the leader flag.
  assert.ok(cleanup !== undefined);
  await cleanup();
  assert.equal(mock.statusDisposeCount(), 1);
});

test("invalid policy fixture yields unhealthy, no enforcement registrations, retained status, and an activation failure line", async () => {
  const policyPath = await writePolicyFixture("{ not valid json");
  const storage = createFakeStorage();
  const mock = createMockContext({ storage });

  const capture = await captureConsoleInfo(async () => {
    const cleanup = await activate(mock.ctx, { policyPath });
    await cleanup();
  });

  const activation = parseActivationRecord(mock.storage);
  assert.equal(activation.status, "unhealthy");
  assert.match(String(activation.reason), /policy configuration is invalid/);
  assert.deepEqual(activation.hooks, []);
  assert.equal(activation.policyVersion, "");
  assert.equal(mock.subscribeCalls.length, 0);
  assert.deepEqual(mock.hookCalls, []);
  assertNoShellHook(mock);
  assert.equal(mock.storage.getKey(POLICY_STATE_KEY), undefined);

  assert.equal(activationEntries(capture.entries).length, 0);
  assert.equal(
    capture.entries.filter((entry) => entry.event === ACTIVATION_FAILED_EVENT).length,
    1,
  );
  // Status tool registered and retained until unload; cleanup disposed it only on unload.
  assert.equal(mock.addedTools.length, 1);
  assert.equal(mock.statusDisposeCount(), 1);
});

test('enforcement "off" records inactive with reason, registers zero enforcement hooks, and persists the policy', async () => {
  const policyPath = await writePolicyFixture(validPolicyJson({ enforcement: "off" }));
  const storage = createFakeStorage();
  const mock = createMockContext({ storage });

  const capture = await captureConsoleInfo(async () => activate(mock.ctx, { policyPath }));

  assert.equal(capture.entries.length, 1);
  assert.deepEqual(capture.entries[0], {
    event: "guardrails.activation",
    pluginId: "opencode-guardrails",
    pluginVersion: PLUGIN_VERSION.version,
    policyVersion: "1",
    hooks: [],
    status: "inactive",
    location: "/tmp/guardrails-test-location",
  });

  const activation = parseActivationRecord(mock.storage);
  assert.equal(activation.status, "inactive");
  assert.equal(activation.reason, ENFORCEMENT_OFF_REASON);
  assert.deepEqual(activation.hooks, []);
  assert.equal(activation.policyVersion, "1");
  assert.equal(mock.subscribeCalls.length, 0);
  assert.deepEqual(mock.hookCalls, []);
  assertNoShellHook(mock);

  const storedPolicy = mock.storage.getKey(POLICY_STATE_KEY) as { policy: PolicyConfig };
  assert.equal(storedPolicy.policy.enforcement, "off");

  const tool = mock.addedTools[0] as { execute(): Promise<{ content: string }> };
  const report = JSON.parse((await tool.execute()).content) as Record<string, unknown>;
  assert.equal(report.status, "inactive");
  assert.equal(report.reason, ENFORCEMENT_OFF_REASON);
  assert.equal(report.policyVersion, "1");
  assert.deepEqual(report.hooks, []);

  await capture.result();
});

test("same-epoch hot reload freezes the persisted policy without re-reading the policy file", async () => {
  const policyPath = await writePolicyFixture(policyWithRule("rule-frozen"));
  const storage = createFakeStorage();

  const firstMock = createMockContext({ storage });
  const firstCapture = await captureConsoleInfo(async () => activate(firstMock.ctx, { policyPath }));
  const firstCleanup = firstCapture.result;
  await firstCleanup();
  assert.equal(activationEntries(firstCapture.entries).length, 1);

  // Change the file content to something invalid: a re-read would fail activation.
  await writeFile(policyPath, "{ changed and invalid", "utf8");

  let loadCalls = 0;
  const secondMock = createMockContext({ storage });
  const capture = await captureConsoleInfo(async () =>
    activate(secondMock.ctx, {
      policyPath,
      loadPolicy: async (filePath) => {
        loadCalls += 1;
        return loadPolicyFile(filePath);
      },
    }),
  );

  assert.equal(loadCalls, 0);
  const entries = capture.entries;
  assert.equal(
    entries.filter((entry) => entry.event === POLICY_FROZEN_EVENT).length,
    1,
  );
  assert.equal(activationEntries(entries).length, 1);
  assert.equal(activationEntries(entries)[0]?.status, "active");

  const activation = parseActivationRecord(storage);
  assert.equal(activation.status, "active");
  assert.deepEqual(activation.hooks, EXPECTED_HOOK_NAMES);
  assert.equal(activation.policyVersion, "1");

  // Stored policy still governs (rule-frozen), not the changed file.
  const storedPolicy = storage.getKey(POLICY_STATE_KEY) as { policy: PolicyConfig };
  assert.equal(storedPolicy.policy.protectedPaths[0]?.id, "rule-frozen");

  const tool = secondMock.addedTools[0] as { execute(): Promise<{ content: string }> };
  const report = JSON.parse((await tool.execute()).content) as {
    policyCategories: { protectedPaths: { ruleIds: string[] } };
  };
  assert.deepEqual(report.policyCategories.protectedPaths.ruleIds, ["rule-frozen"]);
  await capture.result();
});

test("new process epoch loads the policy file fresh and replaces the stored policy", async () => {
  const policyPath = await writePolicyFixture(policyWithRule("rule-fresh"));
  const storage = createFakeStorage();
  const api = initState(storage.storage);
  const oldEpoch = {
    pid: currentProcessEpoch().pid,
    startedAt: "2001-01-01T00:00:00.000Z",
  };
  await api.setActivation({
    status: "active",
    pluginVersion: PLUGIN_VERSION.version,
    runtimeVersion: "2.6.6",
    policyVersion: "1",
    hooks: EXPECTED_HOOK_NAMES,
    reason: null,
    processEpoch: oldEpoch,
  });
  await storage.storage.set(POLICY_STATE_KEY, {
    policy: asPolicy(policyWithRule("rule-old")),
  });

  // Fresh initState seeded above; activate rebinds the same storage.
  let loadCalls = 0;
  const mock = createMockContext({ storage });
  const capture = await captureConsoleInfo(async () =>
    activate(mock.ctx, {
      policyPath,
      loadPolicy: async (filePath) => {
        loadCalls += 1;
        return loadPolicyFile(filePath);
      },
    }),
  );

  assert.equal(loadCalls, 1);
  assert.equal(
    capture.entries.filter((entry) => entry.event === POLICY_FROZEN_EVENT).length,
    0,
  );
  assert.equal(activationEntries(capture.entries).length, 1);

  const storedPolicy = storage.getKey(POLICY_STATE_KEY) as { policy: PolicyConfig };
  assert.equal(storedPolicy.policy.protectedPaths[0]?.id, "rule-fresh");
  const activation = parseActivationRecord(storage);
  assert.equal(activation.status, "active");
  assert.deepEqual(activation.processEpoch, currentProcessEpoch());

  const tool = mock.addedTools[0] as { execute(): Promise<{ content: string }> };
  const report = JSON.parse((await tool.execute()).content) as {
    policyCategories: { protectedPaths: { ruleIds: string[] } };
  };
  assert.deepEqual(report.policyCategories.protectedPaths.ruleIds, ["rule-fresh"]);
  await capture.result();
});

test("event feed subscribes with an abort signal, maps allowlisted fields, dedupes by id, and aborts on cleanup", async () => {
  const policyPath = await writePolicyFixture(validPolicyJson());
  const feed = createControllableFeed();
  const mock = createMockContext({ feedFactory: () => feed.iterable });

  const capture = await captureConsoleInfo(async () => activate(mock.ctx, { policyPath }));
  const cleanup = capture.result;
  assert.equal(activationEntries(capture.entries).length, 1);

  assert.equal(mock.subscribeCalls.length, 1);
  const signal = mock.subscribeCalls[0]?.signal;
  assert.ok(signal instanceof AbortSignal);
  assert.equal(signal.aborted, false);

  const secretPrompt = "SECRET_PROMPT_MARKER";
  const secretContent = "SECRET_FILE_CONTENT_MARKER";
  const createdAt = Date.UTC(2026, 6, 1, 12, 0, 0);
  feed.push({
    id: "evt-1",
    type: "session.tool.called",
    created: createdAt,
    data: {
      sessionID: "ses-1",
      tool: "write",
      agent: "build",
      prompt: secretPrompt,
      input: { content: secretContent, apiKey: "SECRET_KEY_MARKER" },
    },
  });

  const api = initState(mock.storage.storage);
  await waitFor(() => mock.storage.getKey(STATE_KEYS.events) !== undefined);
  const eventsAfterFirst = await api.listEvents();
  assert.equal(eventsAfterFirst.length, 1);
  const stored = eventsAfterFirst[0];
  assert.equal(stored?.id, "evt-1");
  assert.equal(stored?.sessionId, "ses-1");
  assert.equal(stored?.eventType, "session.tool.called");
  assert.equal(stored?.tool, "write");
  assert.equal(stored?.agent, "build");
  assert.equal(stored?.outcome, "called");
  assert.equal(stored?.summary, "Observed session.tool.called");
  assert.equal(stored?.timestamp, new Date(createdAt).toISOString());
  assert.deepEqual(Object.keys(stored ?? {}).sort(), [
    "agent",
    "eventType",
    "id",
    "outcome",
    "sessionId",
    "summary",
    "timestamp",
    "tool",
  ]);
  const serialized = JSON.stringify(stored);
  assert.equal(serialized.includes(secretPrompt), false);
  assert.equal(serialized.includes(secretContent), false);
  assert.equal(serialized.includes("SECRET_KEY_MARKER"), false);

  // Duplicate id is ignored; a subsequent distinct id is recorded.
  feed.push({ id: "evt-1", type: "session.tool.called", data: { sessionID: "ses-1" } });
  feed.push({ id: "evt-2", type: "session.tool.success", data: { sessionID: "ses-1" } });
  await waitFor(() => {
    const raw = mock.storage.getKey(STATE_KEYS.events) as { events?: unknown[] } | undefined;
    return (raw?.events?.length ?? 0) === 2;
  });
  const eventsAfterDupes = await api.listEvents();
  assert.deepEqual(
    eventsAfterDupes.map((event) => event.id),
    ["evt-1", "evt-2"],
  );
  assert.equal(eventsAfterDupes[1]?.outcome, "completed");

  await cleanup();
  assert.equal(signal.aborted, true);
  feed.end();
});

test("leader election allows only one event feed subscription per globalThis and releases it on cleanup", async () => {
  const policyPath = await writePolicyFixture(validPolicyJson());
  const capture = await captureConsoleInfo(async () => {
    const cleanups: Array<() => Promise<void> | void> = [];

    const first = createMockContext();
    const firstCleanup = await activate(first.ctx, { policyPath });
    cleanups.push(firstCleanup);
    assert.equal(first.subscribeCalls.length, 1);
    assert.equal(parseActivationRecord(first.storage).status, "active");
    assert.deepEqual(first.hookCalls, EXPECTED_HOOK_CALLS);
    assertNoShellHook(first);

    const second = createMockContext();
    const secondCleanup = await activate(second.ctx, { policyPath });
    cleanups.push(secondCleanup);
    assert.equal(second.subscribeCalls.length, 0);
    assert.deepEqual(parseActivationRecord(second.storage).hooks, EXPECTED_HOOK_NAMES);

    const third = createMockContext();
    const thirdCleanup = await activate(third.ctx, { policyPath });
    cleanups.push(thirdCleanup);
    assert.equal(third.subscribeCalls.length, 0);

    // Non-leader cleanup must not release the leader's ownership.
    await secondCleanup();
    const fourth = createMockContext();
    const fourthCleanup = await activate(fourth.ctx, { policyPath });
    cleanups.push(fourthCleanup);
    assert.equal(fourth.subscribeCalls.length, 0);

    // Leader cleanup releases the flag; a later instance can subscribe.
    await firstCleanup();
    const fifth = createMockContext();
    const fifthCleanup = await activate(fifth.ctx, { policyPath });
    cleanups.push(fifthCleanup);
    assert.equal(fifth.subscribeCalls.length, 1);

    for (const cleanup of [thirdCleanup, fourthCleanup, fifthCleanup]) await cleanup();
    return cleanups.length;
  });
  assert.equal(capture.result, 5);
  assert.equal(activationEntries(capture.entries).length, 5);
});

test("event-stream gaps and an empty feed change no enforcement decisions and appendEvent works without any feed", async () => {
  const policyPath = await writePolicyFixture(validPolicyJson());

  // Enforcement-independence: appendEvent works directly with no feed/setup.
  const standaloneStorage = createFakeStorage();
  const standaloneState = initState(standaloneStorage.storage);
  const appended = await standaloneState.appendEvent({
    id: "direct-1",
    sessionId: "ses-direct",
    eventType: "tool.decision",
    tool: "write",
    agent: "build",
    outcome: "allowed",
    summary: "direct enforcement event",
  });
  assert.equal(appended.appended, true);
  assert.equal((await standaloneState.listEvents()).length, 1);

  // A feed that ends immediately yields zero events and records nothing.
  async function* emptyFeed(): AsyncIterable<unknown> {
    yield undefined as never;
    return;
  }
  const emptyMock = createMockContext({ feedFactory: () => emptyFeed() });
  const emptyCapture = await captureConsoleInfo(async () => activate(emptyMock.ctx, { policyPath }));
  const emptyCleanup = emptyCapture.result;
  assert.equal(activationEntries(emptyCapture.entries).length, 1);
  assert.deepEqual(emptyMock.hookCalls, EXPECTED_HOOK_CALLS);
  assertNoShellHook(emptyMock);
  assert.equal(emptyMock.storage.getKey(STATE_KEYS.events), undefined);
  await emptyCleanup();

  // A feed that throws mid-stream records the earlier event, swallows the stream
  // error, and leaves enforcement untouched (no enforcement hooks exist here).
  async function* failingFeed(): AsyncIterable<unknown> {
    yield { id: "gap-1", type: "session.tool.called", data: { sessionID: "ses-gap" } };
    throw new Error("simulated stream gap");
  }
  const gapStorage = createFakeStorage();
  const gapMock = createMockContext({ storage: gapStorage, feedFactory: () => failingFeed() });
  const gapCapture = await captureConsoleInfo(async () => activate(gapMock.ctx, { policyPath }));
  const gapCleanup = gapCapture.result;
  await waitFor(() => {
    const raw = gapStorage.getKey(STATE_KEYS.events) as { events?: unknown[] } | undefined;
    return (raw?.events?.length ?? 0) === 1;
  });
  const gapState = initState(gapStorage.storage);
  const gapEvents = await gapState.listEvents();
  assert.equal(gapEvents[0]?.id, "gap-1");
  assert.deepEqual(gapMock.hookCalls, EXPECTED_HOOK_CALLS);
  assertNoShellHook(gapMock);
  assert.equal(gapCapture.entries.some((entry) => entry.event === ACTIVATION_FAILED_EVENT), false);
  // Let the thrown stream error settle through the consumer's catch path.
  await new Promise((resolve) => setTimeout(resolve, 20));
  await gapCleanup();

  // Event recording still works after the stream interruption.
  const afterGap = await gapState.appendEvent({
    id: "after-gap",
    sessionId: "ses-gap",
    eventType: "tool.decision",
    tool: "write",
    agent: "build",
    outcome: "allowed",
    summary: "post-gap decision",
  });
  assert.equal(afterGap.appended, true);
});
