import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { beforeEach, test } from "node:test";

import {
  DEFAULT_STATE_LIMITS,
  STATE_KEYS,
  currentProcessEpoch,
  initState,
  resetStateForTests,
  sanitizeActivationInput,
  sanitizeEventInput,
  sanitizeSnapshotInput,
  sanitizeViolationInput,
  type GuardrailEvent,
  type StorageLike,
} from "../src/state.ts";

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

function baseEvent(i: number) {
  return {
    timestamp: iso(T0 + i * 1000),
    sessionId: "s1",
    eventType: "tool.decision",
    tool: "write",
    agent: "build",
    outcome: "allowed",
    summary: `event-${i}`,
  };
}

beforeEach(() => {
  resetStateForTests();
});

test("default limits match the spec values", () => {
  assert.equal(DEFAULT_STATE_LIMITS.maxEvents, 512);
  assert.equal(DEFAULT_STATE_LIMITS.maxEventBytes, 1024 * 1024);
  assert.equal(DEFAULT_STATE_LIMITS.maxSnapshots, 64);
  assert.equal(DEFAULT_STATE_LIMITS.snapshotTtlMs, 7 * DAY_MS);
  assert.equal(DEFAULT_STATE_LIMITS.maxViolations, 128);
  assert.equal(DEFAULT_STATE_LIMITS.maxViolationBytes, 256 * 1024);
});

test("initState validates storage and limits() returns an isolated copy of overrides", () => {
  assert.throws(
    () => initState({} as StorageLike),
    /storage must provide get and set/,
  );
  const fake = createFakeStorage();
  const api = initState(fake.storage, { limits: { maxEvents: 10 } });
  assert.equal(api.limits().maxEvents, 10);
  assert.equal(api.limits().maxEventBytes, 1024 * 1024);
  const copy = api.limits();
  copy.maxEvents = 999;
  assert.equal(api.limits().maxEvents, 10);
});

test("appendEvent stores allowlisted fields and lists out-of-order input chronologically", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage);

  const second = await api.appendEvent({
    id: "evt-2",
    timestamp: iso(T0 + 2000),
    sessionId: "s1",
    eventType: "tool.decision",
    tool: "write",
    agent: "build",
    ruleId: "protected-path",
    target: "src/a.ts",
    outcome: "allowed",
    summary: "allowed write",
  });
  assert.deepEqual(second, {
    appended: true,
    event: {
      timestamp: iso(T0 + 2000),
      sessionId: "s1",
      eventType: "tool.decision",
      tool: "write",
      agent: "build",
      outcome: "allowed",
      summary: "allowed write",
      id: "evt-2",
      ruleId: "protected-path",
      target: "src/a.ts",
    },
  });

  await api.appendEvent({
    id: "evt-1",
    timestamp: iso(T0 + 1000),
    sessionId: "s1",
    eventType: "tool.decision",
    tool: "write",
    agent: "build",
    outcome: "allowed",
    summary: "first",
  });
  await api.appendEvent({
    id: "evt-3",
    timestamp: iso(T0 + 3000),
    sessionId: "s1",
    eventType: "tool.decision",
    tool: "write",
    agent: "build",
    outcome: "allowed",
    summary: "third",
  });

  const events = await api.listEvents();
  assert.deepEqual(events.map((event) => event.id), ["evt-1", "evt-2", "evt-3"]);
  assert.deepEqual(events.map((event) => event.timestamp), [
    iso(T0 + 1000),
    iso(T0 + 2000),
    iso(T0 + 3000),
  ]);
  assert.deepEqual(
    (await api.listEvents({ limit: 2 })).map((event) => event.id),
    ["evt-2", "evt-3"],
  );
  assert.deepEqual(await api.listEvents({ limit: 0 }), []);
});

test("missing or invalid timestamps default to the injected clock", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });
  const result = await api.appendEvent({
    sessionId: "s1",
    eventType: "tool.decision",
    tool: "write",
    agent: "build",
    outcome: "allowed",
    summary: "no timestamp",
  });
  assert.equal(result.event.timestamp, iso(T0));
  const invalid = await api.appendEvent({
    timestamp: "not-a-date",
    sessionId: "s1",
    eventType: "tool.decision",
    tool: "write",
    agent: "build",
    outcome: "allowed",
    summary: "invalid timestamp",
  });
  assert.equal(invalid.event.timestamp, iso(T0));
});

test("event count rotation keeps the 512 newest events and evicts the oldest", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage);

  for (let i = 0; i < 513; i += 1) {
    const result = await api.appendEvent({
      ...baseEvent(i),
      sessionId: `s-${i % 7}`,
    });
    assert.equal(result.appended, true);
  }

  const events = await api.listEvents();
  assert.equal(events.length, 512);
  assert.equal(events[0]?.summary, "event-1");
  assert.equal(events[511]?.summary, "event-512");
  assert.equal(events.some((event) => event.summary === "event-0"), false);
  assert.equal((await api.usage()).eventCount, 512);
});

test("event byte rotation evicts oldest before 512 when the serialized ring exceeds its cap", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, {
    limits: { maxEventBytes: 800, maxEvents: 512 },
  });
  const padding = "x".repeat(120);

  for (let i = 0; i < 6; i += 1) {
    await api.appendEvent({
      ...baseEvent(i),
      summary: `evt-${i}-${padding}`,
    });
  }

  const events = await api.listEvents();
  const bytes = Buffer.byteLength(JSON.stringify(events), "utf8");
  assert.ok(bytes <= 800, `expected serialized ring <= 800 bytes, got ${bytes}`);
  assert.ok(events.length < 6);
  assert.ok(events.length >= 1);
  assert.equal(events[events.length - 1]?.summary?.startsWith("evt-5-"), true);
  assert.equal(events.some((event) => event.summary.startsWith("evt-0-")), false);
  assert.equal((await api.usage()).eventBytes, bytes);
});

test("snapshot upsert merges fields for the same session", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });

  await api.upsertSnapshot({
    sessionId: "s1",
    lastActivity: iso(T0),
    activationStatus: "active",
    lastTool: "write",
    warnings: ["initial warning"],
  });
  const merged = await api.upsertSnapshot({
    sessionId: "s1",
    lastCheckOutcome: "passed",
  });
  assert.equal(merged.lastTool, "write");
  assert.equal(merged.lastCheckOutcome, "passed");
  assert.equal(merged.activationStatus, "active");
  assert.deepEqual(merged.warnings, ["initial warning"]);

  await api.upsertSnapshot({ sessionId: "s1", warnings: ["updated warning"] });
  const snapshots = await api.listSnapshots();
  assert.equal(snapshots.length, 1);
  assert.deepEqual(snapshots[0]?.warnings, ["updated warning"]);
});

test("snapshot count eviction keeps 64 sessions, evicting oldest last-activity first", async () => {
  const clock = T0 + 100 * 1000;
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => clock });

  for (let i = 0; i < 65; i += 1) {
    await api.upsertSnapshot({
      sessionId: `s-${String(i).padStart(2, "0")}`,
      lastActivity: iso(T0 + i * 1000),
      activationStatus: "active",
      lastTool: "write",
    });
  }

  const snapshots = await api.listSnapshots();
  assert.equal(snapshots.length, 64);
  assert.equal(snapshots.some((snapshot) => snapshot.sessionId === "s-00"), false);
  assert.equal(snapshots.some((snapshot) => snapshot.sessionId === "s-01"), true);
  assert.equal(snapshots[0]?.sessionId, "s-64");
  assert.equal(snapshots[snapshots.length - 1]?.sessionId, "s-01");
  assert.equal((await api.usage()).snapshotCount, 64);
});

test("snapshots expire after 7 days on a maintenance pass and on snapshot writes", async () => {
  const fake = createFakeStorage();
  let clock = T0;
  const api = initState(fake.storage, { now: () => clock });

  await api.upsertSnapshot({
    sessionId: "s-old",
    lastActivity: iso(clock),
    activationStatus: "active",
  });

  clock = T0 + 7 * DAY_MS;
  assert.equal((await api.runMaintenance()).prunedSnapshots, 0);
  assert.equal((await api.listSnapshots()).length, 1);

  clock += 1;
  assert.equal((await api.runMaintenance()).prunedSnapshots, 1);
  assert.equal((await api.listSnapshots()).length, 0);

  clock = T0;
  await api.upsertSnapshot({
    sessionId: "s-stale",
    lastActivity: iso(clock),
    activationStatus: "active",
  });
  clock = T0 + 8 * DAY_MS;
  await api.upsertSnapshot({
    sessionId: "s-fresh",
    lastActivity: iso(clock),
    activationStatus: "active",
  });
  const remaining = await api.listSnapshots();
  assert.deepEqual(remaining.map((snapshot) => snapshot.sessionId), ["s-fresh"]);
});

test("appendViolation persists all canonical fields and drops extra fields", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });

  const record = await api.appendViolation({
    ruleId: "protected-ssh",
    target: "~/.ssh/id_ed25519",
    remediation: "Use a session-local key path",
    overrideRequired: true,
    timestamp: iso(T0),
    sessionId: "s1",
    tool: "write",
    prompt: "SECRET_PROMPT",
    args: { path: "~/.ssh/id_ed25519" },
    output: "SECRET_OUTPUT",
    apiKey: "SECRET_KEY",
  });

  assert.deepEqual(record, {
    ruleId: "protected-ssh",
    target: "~/.ssh/id_ed25519",
    remediation: "Use a session-local key path",
    overrideRequired: true,
    timestamp: iso(T0),
    sessionId: "s1",
    tool: "write",
  });
  assert.deepEqual(await api.listViolations(), [record]);
});

test("violation count rotation keeps the 128 newest records", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage);

  for (let i = 0; i < 129; i += 1) {
    await api.appendViolation({
      ruleId: `r-${i}`,
      target: `target-${i}`,
      remediation: "fix",
      overrideRequired: false,
      timestamp: iso(T0 + i * 1000),
      sessionId: "s1",
      tool: "write",
    });
  }

  const violations = await api.listViolations();
  assert.equal(violations.length, 128);
  assert.equal(violations[0]?.ruleId, "r-1");
  assert.equal(violations[127]?.ruleId, "r-128");
  assert.equal(violations.some((violation) => violation.ruleId === "r-0"), false);
  assert.equal((await api.usage()).violationCount, 128);
});

test("violation byte rotation evicts oldest before 128 when the serialized ring exceeds its cap", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, {
    limits: { maxViolationBytes: 900, maxViolations: 128 },
  });
  const padding = "y".repeat(140);

  for (let i = 0; i < 8; i += 1) {
    await api.appendViolation({
      ruleId: `r-${i}`,
      target: `t-${i}`,
      remediation: `fix-${i}-${padding}`,
      overrideRequired: false,
      timestamp: iso(T0 + i * 1000),
      sessionId: "s1",
      tool: "write",
    });
  }

  const violations = await api.listViolations();
  const bytes = Buffer.byteLength(JSON.stringify(violations), "utf8");
  assert.ok(bytes <= 900, `expected serialized ring <= 900 bytes, got ${bytes}`);
  assert.ok(violations.length < 8);
  assert.ok(violations.length >= 1);
  assert.equal(violations[violations.length - 1]?.ruleId, "r-7");
  assert.equal(violations.some((violation) => violation.ruleId === "r-0"), false);
  assert.equal((await api.usage()).violationBytes, bytes);
});

test("concurrent appends from two clients sharing the singleton lose no events and dedupe by id", async () => {
  const fake = createFakeStorage();
  const clientA = initState(fake.storage);
  const clientB = initState(fake.storage);
  assert.equal(clientA, clientB);

  const uniqueCount = 60;
  const uniqueTasks = Array.from({ length: uniqueCount }, (_, i) => {
    const client = i % 2 === 0 ? clientA : clientB;
    return client.appendEvent({
      id: `unique-${i}`,
      timestamp: iso(T0 + ((i * 37) % uniqueCount) * 1000),
      sessionId: `s-${i % 5}`,
      eventType: "tool.decision",
      tool: "write",
      agent: "build",
      outcome: "allowed",
      summary: `unique event ${i}`,
    });
  });
  const uniqueResults = await Promise.all(uniqueTasks);
  assert.equal(uniqueResults.filter((result) => result.appended).length, uniqueCount);

  const uniqueEvents = await clientA.listEvents();
  assert.equal(uniqueEvents.length, uniqueCount);
  assert.equal(new Set(uniqueEvents.map((event) => event.id)).size, uniqueCount);
  for (let i = 1; i < uniqueEvents.length; i += 1) {
    const previous = Date.parse(uniqueEvents[i - 1]?.timestamp ?? "");
    const current = Date.parse(uniqueEvents[i]?.timestamp ?? "");
    assert.ok(previous <= current, "events must be listed chronologically");
  }

  const duplicateCount = 10;
  const duplicateTasks: Promise<{ appended: boolean; event: GuardrailEvent }>[] = [];
  for (let round = 0; round < 5; round += 1) {
    for (let i = 0; i < duplicateCount; i += 1) {
      const client = (round + i) % 2 === 0 ? clientA : clientB;
      duplicateTasks.push(
        client.appendEvent({
          id: `dup-${i}`,
          timestamp: iso(T0 + (1000 + i) * 1000),
          sessionId: "s-dup",
          eventType: "tool.decision",
          tool: "write",
          agent: "build",
          outcome: "allowed",
          summary: `duplicate ${i}`,
        }),
      );
    }
  }
  const duplicateResults = await Promise.all(duplicateTasks);
  assert.equal(duplicateResults.filter((result) => result.appended).length, duplicateCount);

  const allEvents = await clientA.listEvents();
  assert.equal(allEvents.length, uniqueCount + duplicateCount);
  for (let i = 0; i < duplicateCount; i += 1) {
    assert.equal(allEvents.filter((event) => event.id === `dup-${i}`).length, 1);
  }

  // 60 unique writes + 10 first writes for the deduped ids = 70 stored versions.
  const envelope = asRecord(fake.raw()[STATE_KEYS.events]);
  assert.equal(envelope.version, 70);
});

test("versioned writes detect an external overwrite and retry against fresh state", async () => {
  const fake = createFakeStorage();
  const base = fake.storage;
  let sabotage = true;
  const storage: StorageLike = {
    async get(key: string): Promise<unknown> {
      return base.get(key);
    },
    async set(key: string, value: unknown): Promise<void> {
      await base.set(key, value);
      if (key === STATE_KEYS.events && sabotage) {
        sabotage = false;
        const current = asRecord(await base.get(key));
        const nextVersion = (current.version as number) + 1;
        await base.set(key, {
          ...current,
          events: [],
          version: nextVersion,
          writeToken: "rogue-writer",
        });
      }
    },
  };

  const api = initState(storage, { maxConflictRetries: 3 });
  const result = await api.appendEvent(baseEvent(0));
  assert.equal(result.appended, true);

  const events = await api.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0]?.summary, "event-0");
  assert.equal(asRecord(fake.raw()[STATE_KEYS.events]).version, 3);
});

test("persistent write conflicts fail after the bounded retry budget", async () => {
  const fake = createFakeStorage();
  const base = fake.storage;
  const storage: StorageLike = {
    async get(key: string): Promise<unknown> {
      return base.get(key);
    },
    async set(key: string, value: unknown): Promise<void> {
      await base.set(key, value);
      if (key === STATE_KEYS.events) {
        const current = asRecord(await base.get(key));
        const nextVersion = (current.version as number) + 1;
        await base.set(key, {
          ...current,
          version: nextVersion,
          writeToken: "rogue-writer",
        });
      }
    },
  };

  const api = initState(storage, { maxConflictRetries: 2 });
  await assert.rejects(
    api.appendEvent(baseEvent(0)),
    /concurrent update conflict on state\/events after 3 attempt/,
  );
});

test("state recovers from storage after the module singleton is reset", async () => {
  const fake = createFakeStorage();
  const first = initState(fake.storage, { now: () => T0 });

  await first.appendEvent({ ...baseEvent(0), id: "evt-1" });
  await first.appendEvent({
    ...baseEvent(1),
    id: "evt-2",
    tool: "edit",
    outcome: "denied",
    ruleId: "r1",
    target: "src/a.ts",
  });
  await first.appendViolation({
    ruleId: "r1",
    target: "src/a.ts",
    remediation: "fix",
    overrideRequired: true,
    timestamp: iso(T0 + 1000),
    sessionId: "s1",
    tool: "edit",
  });
  await first.upsertSnapshot({
    sessionId: "s1",
    lastActivity: iso(T0),
    activationStatus: "active",
    lastTool: "write",
    lastEnforcement: "allowed",
    lastCheckOutcome: "passed",
    warnings: ["w1"],
  });
  const epoch = currentProcessEpoch();
  const activation = await first.setActivation({
    status: "active",
    pluginVersion: "0.1.0",
    runtimeVersion: "2.6.6",
    policyVersion: "policy-1",
    hooks: ["guardrails_status", "tool.execute.before", "permission.evaluate"],
    reason: null,
    processEpoch: epoch,
    updatedAt: iso(T0),
  });

  const before = {
    events: await first.listEvents(),
    violations: await first.listViolations(),
    snapshots: await first.listSnapshots(),
    activation,
    usage: await first.usage(),
  };

  resetStateForTests();
  const second = initState(fake.storage, { now: () => T0 + 2000 });

  assert.deepEqual(await second.listEvents(), before.events);
  assert.deepEqual(await second.listViolations(), before.violations);
  assert.deepEqual(await second.listSnapshots(), before.snapshots);
  assert.deepEqual(await second.getActivation(), before.activation);
  assert.deepEqual(await second.usage(), before.usage);
});

test("activation persists all fields, defaults the process epoch, and serializes updater merges", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });
  assert.equal(await api.getActivation(), null);

  const epoch = currentProcessEpoch();
  const stored = await api.setActivation({
    status: "active",
    pluginVersion: "0.1.0",
    runtimeVersion: "2.6.6",
    policyVersion: "policy-1",
    hooks: ["guardrails_status", "tool.execute.before", "permission.evaluate"],
    reason: null,
    processEpoch: epoch,
    updatedAt: iso(T0),
    prompt: "SECRET_PROMPT",
    apiKey: "SECRET_KEY",
  });
  assert.deepEqual(stored, {
    status: "active",
    pluginVersion: "0.1.0",
    runtimeVersion: "2.6.6",
    policyVersion: "policy-1",
    hooks: ["guardrails_status", "tool.execute.before", "permission.evaluate"],
    reason: null,
    processEpoch: { pid: epoch.pid, startedAt: epoch.startedAt },
    updatedAt: iso(T0),
  });

  const versionBefore = asRecord(fake.raw()[STATE_KEYS.activation]).version;
  const unchanged = await api.updateActivation(() => undefined);
  assert.equal(unchanged?.policyVersion, "policy-1");
  assert.equal(asRecord(fake.raw()[STATE_KEYS.activation]).version, versionBefore);

  await Promise.all([
    api.updateActivation((current) =>
      current ? { ...current, hooks: [...current.hooks, "hook-a"] } : undefined,
    ),
    api.updateActivation((current) =>
      current ? { ...current, hooks: [...current.hooks, "hook-b"] } : undefined,
    ),
  ]);
  const final = await api.getActivation();
  assert.equal(final?.hooks.length, 5);
  assert.deepEqual(final?.hooks.slice(-2).sort(), ["hook-a", "hook-b"]);

  const unhealthy = await api.setActivation({
    status: "unhealthy",
    pluginVersion: "0.1.0",
    runtimeVersion: "2.6.6",
    policyVersion: "policy-1",
    hooks: [],
    reason: "invalid policy configuration",
  });
  assert.equal(unhealthy.status, "unhealthy");
  assert.equal(unhealthy.reason, "invalid policy configuration");
  assert.deepEqual(unhealthy.processEpoch, currentProcessEpoch());
});

test("stored state contains only allowlisted fields and no sensitive payload values", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });
  const markers = [
    "SECRET_PROMPT_TEXT",
    "SECRET_TOOL_ARGS",
    "SECRET_OUTPUT_BODY",
    "SECRET_FILE_CONTENT",
    "SECRET_API_KEY_VALUE",
    "SECRET_NESTED_VALUE",
  ];

  await api.appendEvent({
    id: "evt-1",
    timestamp: iso(T0),
    sessionId: "s1",
    eventType: "tool.decision",
    tool: "write",
    agent: "build",
    outcome: "denied",
    summary: "blocked write",
    ruleId: "r1",
    target: "src/a.ts",
    prompt: "SECRET_PROMPT_TEXT",
    args: { path: "src/a.ts", content: "SECRET_TOOL_ARGS" },
    output: "SECRET_OUTPUT_BODY",
    content: "SECRET_FILE_CONTENT",
    apiKey: "SECRET_API_KEY_VALUE",
    nested: { value: "SECRET_NESTED_VALUE" },
  });
  await api.appendViolation({
    ruleId: "r1",
    target: "src/a.ts",
    remediation: "choose another path",
    overrideRequired: true,
    timestamp: iso(T0),
    sessionId: "s1",
    tool: "write",
    prompt: "SECRET_PROMPT_TEXT",
    toolArgs: { text: "SECRET_TOOL_ARGS" },
    output: "SECRET_OUTPUT_BODY",
    fileContent: "SECRET_FILE_CONTENT",
    apiKey: "SECRET_API_KEY_VALUE",
  });
  await api.upsertSnapshot({
    sessionId: "s1",
    lastActivity: iso(T0),
    activationStatus: "active",
    lastTool: "write",
    lastEnforcement: "denied",
    lastCheckOutcome: "findings",
    warnings: ["node --check reported findings"],
    prompt: "SECRET_PROMPT_TEXT",
    args: { text: "SECRET_TOOL_ARGS" },
    output: "SECRET_OUTPUT_BODY",
    content: "SECRET_FILE_CONTENT",
    apiKey: "SECRET_API_KEY_VALUE",
  });
  await api.setActivation({
    status: "active",
    pluginVersion: "0.1.0",
    runtimeVersion: "2.6.6",
    policyVersion: "1",
    hooks: ["guardrails_status"],
    reason: null,
    updatedAt: iso(T0),
    prompt: "SECRET_PROMPT_TEXT",
    apiKey: "SECRET_API_KEY_VALUE",
  });

  const raw = fake.raw();
  const serialized = JSON.stringify(raw);
  for (const marker of markers) {
    assert.equal(serialized.includes(marker), false, `unexpected persistence of ${marker}`);
  }

  const events = asRecord(raw[STATE_KEYS.events]).events;
  assert.ok(Array.isArray(events));
  assert.deepEqual(Object.keys(asRecord(events[0])).sort(), [
    "agent",
    "eventType",
    "id",
    "outcome",
    "ruleId",
    "sessionId",
    "summary",
    "target",
    "timestamp",
    "tool",
  ]);

  const violations = asRecord(raw[STATE_KEYS.violations]).violations;
  assert.ok(Array.isArray(violations));
  assert.deepEqual(Object.keys(asRecord(violations[0])).sort(), [
    "overrideRequired",
    "remediation",
    "ruleId",
    "sessionId",
    "target",
    "timestamp",
    "tool",
  ]);

  const latest = asRecord(asRecord(raw[STATE_KEYS.snapshots]).latestBySession);
  assert.deepEqual(Object.keys(asRecord(latest.s1)).sort(), [
    "activationStatus",
    "lastActivity",
    "lastCheckOutcome",
    "lastEnforcement",
    "lastTool",
    "sessionId",
    "warnings",
  ]);

  const activation = asRecord(asRecord(raw[STATE_KEYS.activation]).activation);
  assert.deepEqual(Object.keys(activation).sort(), [
    "hooks",
    "pluginVersion",
    "policyVersion",
    "processEpoch",
    "reason",
    "runtimeVersion",
    "status",
    "updatedAt",
  ]);
  assert.deepEqual(Object.keys(asRecord(activation.processEpoch)).sort(), [
    "pid",
    "startedAt",
  ]);
});

test("sanitizer functions are pure allowlist projections", () => {
  const event = sanitizeEventInput(
    {
      timestamp: iso(T0),
      sessionId: "s1",
      eventType: "tool.decision",
      tool: "write",
      agent: "build",
      outcome: "allowed",
      summary: "ok",
      prompt: "SECRET",
      apiKey: "SECRET",
    },
    () => T0,
  );
  assert.deepEqual(Object.keys(event).sort(), [
    "agent",
    "eventType",
    "outcome",
    "sessionId",
    "summary",
    "timestamp",
    "tool",
  ]);

  const violation = sanitizeViolationInput(
    {
      ruleId: "r1",
      target: "src/a.ts",
      remediation: "fix",
      overrideRequired: 1,
      timestamp: iso(T0),
      sessionId: "s1",
      tool: "write",
      prompt: "SECRET",
    },
    () => T0,
  );
  assert.equal(violation.overrideRequired, false);
  assert.deepEqual(Object.keys(violation).sort(), [
    "overrideRequired",
    "remediation",
    "ruleId",
    "sessionId",
    "target",
    "timestamp",
    "tool",
  ]);

  const snapshot = sanitizeSnapshotInput(
    {
      sessionId: "s1",
      lastActivity: iso(T0),
      activationStatus: "active",
      lastTool: "write",
      warnings: ["ok", { message: "nested" }],
      prompt: "SECRET",
    },
    undefined,
    () => T0,
  );
  assert.deepEqual(snapshot.warnings, ["ok"]);
  assert.deepEqual(Object.keys(snapshot).sort(), [
    "activationStatus",
    "lastActivity",
    "lastCheckOutcome",
    "lastEnforcement",
    "lastTool",
    "sessionId",
    "warnings",
  ]);

  const activation = sanitizeActivationInput(
    {
      status: "inactive",
      pluginVersion: "1",
      runtimeVersion: "2",
      policyVersion: "3",
      hooks: ["h", 2],
      reason: "enforcement off",
      processEpoch: { pid: 1, startedAt: "start", extra: "drop" },
      updatedAt: iso(T0),
      apiKey: "SECRET",
    },
    () => T0,
  );
  assert.deepEqual(activation.hooks, ["h"]);
  assert.deepEqual(activation.processEpoch, { pid: 1, startedAt: "start" });
  assert.deepEqual(Object.keys(activation).sort(), [
    "hooks",
    "pluginVersion",
    "policyVersion",
    "processEpoch",
    "reason",
    "runtimeVersion",
    "status",
    "updatedAt",
  ]);
});

test("usage counters and byte totals match persisted state", async () => {
  const fake = createFakeStorage();
  const api = initState(fake.storage, { now: () => T0 });

  await api.appendEvent({ ...baseEvent(2) });
  await api.appendEvent({ ...baseEvent(0) });
  await api.appendViolation({
    ruleId: "r1",
    target: "src/a.ts",
    remediation: "fix",
    overrideRequired: false,
    timestamp: iso(T0),
    sessionId: "s1",
    tool: "write",
  });
  await api.upsertSnapshot({
    sessionId: "s1",
    lastActivity: iso(T0),
    activationStatus: "active",
  });
  await api.upsertSnapshot({
    sessionId: "s2",
    lastActivity: iso(T0 + 1000),
    activationStatus: "inactive",
  });

  const raw = fake.raw();
  const events = asRecord(raw[STATE_KEYS.events]).events;
  const violations = asRecord(raw[STATE_KEYS.violations]).violations;
  const latest = asRecord(asRecord(raw[STATE_KEYS.snapshots]).latestBySession);
  assert.ok(Array.isArray(events));
  assert.ok(Array.isArray(violations));

  assert.deepEqual(await api.usage(), {
    eventCount: 2,
    eventBytes: Buffer.byteLength(JSON.stringify(events), "utf8"),
    snapshotCount: Object.keys(latest).length,
    violationCount: 1,
    violationBytes: Buffer.byteLength(JSON.stringify(violations), "utf8"),
  });
});
