import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, beforeEach, test } from "node:test";

import type { Context as PluginContext } from "@opencode/plugin/promise/plugin";
import { Error as ToolError } from "@opencode/plugin/promise/tool";
import type { ToolHooks } from "@opencode/plugin/promise/tool";

import { resetDecisionCacheForTests, recordEvaluateDecision } from "../src/decision-cache.ts";
import {
  EXECUTE_BEFORE_HOOK_NAME,
  PATCH_PATH_UNPARSEABLE_RULE_ID,
  SESSION_DIR_UNRESOLVED_RULE_ID,
} from "../src/enforce.ts";
import { listEnforcementHooks, type EnforcementDeps } from "../src/hooks.ts";
import type { PolicyConfig } from "../src/policy.ts";
import { initState, resetStateForTests, type StateApi, type StorageLike } from "../src/state.ts";

let root = "";
let sessionDir = "";
let protectedDir = "";
let protectedFile = "";
let subpathRoot = "";
let subpathEffectiveDir = "";

before(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "guardrails-enforce-")));
  sessionDir = path.join(root, "work", "session");
  protectedDir = path.join(root, "protected");
  protectedFile = path.join(protectedDir, "secret.txt");
  subpathRoot = path.join(root, "nested", "repo");
  subpathEffectiveDir = path.join(subpathRoot, "packages", "app");

  fs.mkdirSync(path.join(sessionDir, ".git"), { recursive: true });
  fs.writeFileSync(path.join(sessionDir, ".git", "config"), "config");
  fs.mkdirSync(protectedDir, { recursive: true });
  fs.writeFileSync(protectedFile, "secret");
  fs.mkdirSync(path.join(subpathEffectiveDir, ".git"), { recursive: true });
  fs.writeFileSync(path.join(subpathEffectiveDir, ".git", "config"), "config");
});

after(() => {
  if (root !== "") {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

beforeEach(() => {
  resetDecisionCacheForTests();
});

function makePolicy(overrides: Partial<PolicyConfig> = {}): PolicyConfig {
  return {
    version: 1,
    enforcement: "on",
    protectedPaths: [
      { id: "protect-secret", prefixes: [protectedDir], overrideRequired: false },
      { id: "protect-git", prefixes: [".git/"], overrideRequired: true },
    ],
    shellRules: [],
    checks: [],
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

interface ExecuteBeforeHookEntry {
  readonly name: string;
  readonly callback: (event: ToolHooks["execute.before"]) => Promise<void> | void;
}

interface MockContext {
  ctx: PluginContext;
  toolHooks: ExecuteBeforeHookEntry[];
  sessionGetCalls: Array<{ sessionID: string }>;
}

interface MockContextOptions {
  sessionDirectory?: string | null;
  sessionSubpath?: string | null;
  throwOnSessionGet?: boolean;
}

function createMockContext(options: MockContextOptions = {}): MockContext {
  const toolHooks: ExecuteBeforeHookEntry[] = [];
  const sessionGetCalls: Array<{ sessionID: string }> = [];
  const ctx = {
    tool: {
      hook: async (
        name: string,
        callback: (event: ToolHooks["execute.before"]) => Promise<void> | void,
      ) => {
        toolHooks.push({ name, callback });
        return { dispose: async () => {} };
      },
    },
    session: {
      get: async (input: { sessionID: string }) => {
        sessionGetCalls.push(input);
        if (options.throwOnSessionGet === true) {
          throw new Error("session lookup failed");
        }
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
  return { ctx, toolHooks, sessionGetCalls };
}

async function registerExecuteBefore(
  mock: MockContext,
  state: StateApi,
  policy: PolicyConfig,
): Promise<ExecuteBeforeHookEntry["callback"]> {
  const definition = listEnforcementHooks().find(
    (hook) => hook.name === EXECUTE_BEFORE_HOOK_NAME,
  );
  assert.ok(definition, "tool.execute.before definition must be registered");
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
  assert.equal(mock.toolHooks[0].name, "execute.before");
  return mock.toolHooks[0].callback;
}

let callSequence = 0;

function makeEvent(
  overrides: {
    tool?: string;
    input?: unknown;
    sessionID?: string;
    agent?: string;
  } = {},
): ToolHooks["execute.before"] {
  callSequence += 1;
  return {
    tool: overrides.tool ?? "write",
    codemode: false,
    sessionID: overrides.sessionID ?? "ses_enforce_1",
    agent: overrides.agent ?? "build",
    messageID: "msg_enforce_test",
    id: `call_${callSequence}`,
    input: overrides.input ?? { path: "allowed.txt", content: "hello" },
  } as unknown as ToolHooks["execute.before"];
}

function toolErrorMetadata(error: unknown): Record<string, unknown> {
  const metadata = (error as { metadata?: unknown }).metadata;
  assert.ok(typeof metadata === "object" && metadata !== null && !Array.isArray(metadata));
  return metadata as Record<string, unknown>;
}

test("protected-path write rejects with ToolError message and metadata and persists the record", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const event = makeEvent({ tool: "write", input: { path: protectedFile, content: "pwn" } });

  await assert.rejects(
    async () => callback(event),
    (error: unknown) => {
      assert.ok(error instanceof ToolError, "expected host-aliased Tool.Error instance");
      const message = (error as Error).message;
      const metadata = toolErrorMetadata(error);
      assert.equal(metadata.ruleId, "protect-secret");
      assert.equal(metadata.target, protectedFile);
      assert.equal(typeof metadata.remediation, "string");
      assert.ok((metadata.remediation as string).length > 0);
      assert.equal(metadata.overrideRequired, false);
      assert.match(message, /protect-secret/);
      assert.ok(message.includes(protectedFile));
      assert.ok(message.includes(metadata.remediation as string));
      return true;
    },
  );

  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  const record = violations[0];
  assert.equal(record.ruleId, "protect-secret");
  assert.equal(record.target, protectedFile);
  assert.equal(record.overrideRequired, false);
  assert.ok(record.remediation.length > 0);
  assert.equal(record.sessionId, "ses_enforce_1");
  assert.equal(record.tool, "write");
  assert.ok(!Number.isNaN(Date.parse(record.timestamp)));

  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, "enforcement.violation");
  assert.equal(events[0].outcome, "denied");
  assert.equal(events[0].ruleId, "protect-secret");
  assert.equal(events[0].target, protectedFile);
  assert.equal(events[0].sessionId, "ses_enforce_1");
  assert.equal(events[0].tool, "write");
  assert.equal(events[0].agent, "build");
});

test("session subpath is ignored: directory alone is authoritative for relative resolution and .git prefix", async () => {
  const state = createState();
  const mock = createMockContext({
    sessionDirectory: subpathEffectiveDir,
    sessionSubpath: "packages/app",
  });
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const event = makeEvent({
    tool: "write",
    sessionID: "ses_enforce_subpath",
    input: { path: ".git/config", content: "tampered" },
  });

  const resolved = path.join(subpathEffectiveDir, ".git", "config");
  await assert.rejects(async () => callback(event), (error: unknown) => {
    assert.ok(error instanceof ToolError);
    const metadata = toolErrorMetadata(error);
    assert.equal(metadata.ruleId, "protect-git");
    assert.equal(metadata.overrideRequired, true);
    assert.equal(metadata.target, resolved);
    return true;
  });

  // Canonical violation keeps the absolute target; the event target is
  // session-relative because it resolves inside the effective session base.
  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].target, resolved);
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, "enforcement.violation");
  assert.equal(events[0].target, ".git/config");
});

test("allowed event target is session-relative inside and absolute outside", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const insideAbsolute = path.join(sessionDir, "inside-abs.txt");
  const outsideAbsolute = path.join(root, "outside-allowed.txt");

  await callback(
    makeEvent({ tool: "write", input: { path: insideAbsolute, content: "ok" } }),
  );
  await callback(
    makeEvent({ tool: "write", input: { path: outsideAbsolute, content: "ok" } }),
  );

  const events = await state.listEvents();
  assert.equal(events.length, 2);
  assert.equal(events[0].target, "inside-abs.txt");
  assert.equal(events[1].target, outsideAbsolute);
});

test("edit target paths are evaluated from the native path field", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const event = makeEvent({
    tool: "edit",
    sessionID: "ses_enforce_edit",
    input: { path: protectedFile, oldString: "secret", newString: "leaked" },
  });

  await assert.rejects(async () => callback(event), (error: unknown) => {
    assert.ok(error instanceof ToolError);
    assert.equal(toolErrorMetadata(error).ruleId, "protect-secret");
    return true;
  });

  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].tool, "edit");
  assert.equal(violations[0].sessionId, "ses_enforce_edit");
  assert.equal(violations[0].target, protectedFile);
});

test("allowed write passes and records exactly one allow decision event", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const event = makeEvent({
    tool: "write",
    input: { path: "allowed.txt", content: "ok" },
  });

  await callback(event);

  assert.deepEqual(await state.listViolations(), []);
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, "enforcement.decision");
  assert.equal(events[0].outcome, "allowed");
  assert.equal(events[0].tool, "write");
  assert.equal(events[0].sessionId, "ses_enforce_1");
  assert.ok(events[0].summary.includes("allowed.txt"));
  assert.equal(mock.sessionGetCalls.length, 1);
});

test("patch with multiple allowed targets batches one allow event per tool call", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const patchText = [
    "*** Begin Patch",
    "*** Add File: first.txt",
    "+a",
    "*** Add File: second.txt",
    "+b",
    "*** End Patch",
  ].join("\n");
  const event = makeEvent({ tool: "patch", input: { patchText } });

  await callback(event);

  assert.deepEqual(await state.listViolations(), []);
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, "enforcement.decision");
  assert.equal(events[0].outcome, "allowed");
  assert.ok(events[0].summary.includes("2 path"));
  assert.ok(events[0].summary.includes("first.txt"));
});

test("patch target paths parsed from headers are enforced", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const patchText = [
    "*** Begin Patch",
    `*** Update File: ${protectedFile}`,
    "@@",
    "-a",
    "+b",
    "*** End Patch",
  ].join("\n");
  const event = makeEvent({ tool: "patch", input: { patchText } });

  await assert.rejects(async () => callback(event), (error: unknown) => {
    assert.ok(error instanceof ToolError);
    const metadata = toolErrorMetadata(error);
    assert.equal(metadata.ruleId, "protect-secret");
    assert.equal(metadata.target, protectedFile);
    return true;
  });

  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].tool, "patch");
  assert.equal(violations[0].target, protectedFile);
});

test("ask-posture path fails closed without a cached evaluate decision and passes with one", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const sessionID = "ses_enforce_ask";
  const rawTarget = ".git/config";
  const resolvedTarget = path.join(sessionDir, ".git", "config");

  const blockedEvent = makeEvent({
    tool: "edit",
    sessionID,
    input: { path: rawTarget, oldString: "a", newString: "b" },
  });
  await assert.rejects(async () => callback(blockedEvent), (error: unknown) => {
    assert.ok(error instanceof ToolError);
    const metadata = toolErrorMetadata(error);
    assert.equal(metadata.ruleId, "protect-git");
    assert.equal(metadata.target, resolvedTarget);
    assert.equal(metadata.overrideRequired, true);
    const message = (error as Error).message;
    assert.match(message, /protect-git/);
    assert.ok(message.includes(resolvedTarget));
    assert.ok(message.includes(metadata.remediation as string));
    assert.match(message, /requires explicit approval for rule protect-git/);
    return true;
  });

  let violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, "protect-git");
  assert.equal(violations[0].overrideRequired, true);
  assert.equal(violations[0].target, resolvedTarget);
  let events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "escalated-blocked");
  assert.equal(events[0].ruleId, "protect-git");

  // A decision cached for another session must not unlock this session.
  recordEvaluateDecision("ses_other", rawTarget, "allow");
  const secondBlocked = makeEvent({
    tool: "edit",
    sessionID,
    input: { path: rawTarget, oldString: "a", newString: "b" },
  });
  await assert.rejects(async () => callback(secondBlocked));
  violations = await state.listViolations();
  assert.equal(violations.length, 2);

  // Native permission flow recorded an ask decision for this session + resource.
  recordEvaluateDecision(sessionID, rawTarget, "ask");
  const allowedEvent = makeEvent({
    tool: "edit",
    sessionID,
    input: { path: rawTarget, oldString: "a", newString: "b" },
  });
  await callback(allowedEvent);
  events = await state.listEvents();
  assert.equal(events.length, 3);
  assert.equal(events[2].outcome, "allowed");
  assert.equal(events[2].tool, "edit");
  assert.equal(events[2].sessionId, sessionID);
});

test("empty or whitespace-only patch is a no-op", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());

  for (const patchText of ["", "  \n\t\n"]) {
    const event = makeEvent({ tool: "patch", input: { patchText } });
    await callback(event);
  }

  assert.deepEqual(await state.listEvents(), []);
  assert.deepEqual(await state.listViolations(), []);
  assert.equal(mock.sessionGetCalls.length, 0);
});

test("non-empty patch without parseable headers fails closed with PATCH_PATH_UNPARSEABLE", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const event = makeEvent({
    tool: "patch",
    input: { patchText: "*** Begin Patch\nnot a file header\n*** End Patch" },
  });

  await assert.rejects(async () => callback(event), (error: unknown) => {
    assert.ok(error instanceof ToolError);
    const metadata = toolErrorMetadata(error);
    assert.equal(metadata.ruleId, PATCH_PATH_UNPARSEABLE_RULE_ID);
    assert.equal(metadata.overrideRequired, false);
    assert.equal(typeof metadata.target, "string");
    const message = (error as Error).message;
    assert.match(message, /PATCH_PATH_UNPARSEABLE/);
    assert.match(message, /rewrite the patch with explicit/);
    assert.ok(message.includes(metadata.remediation as string));
    return true;
  });

  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, PATCH_PATH_UNPARSEABLE_RULE_ID);
  assert.equal(violations[0].sessionId, "ses_enforce_1");
  assert.equal(violations[0].tool, "patch");

  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, "enforcement.violation");
  assert.equal(events[0].outcome, "denied");
  assert.equal(events[0].ruleId, PATCH_PATH_UNPARSEABLE_RULE_ID);
});

test("session directory lookup failure fails closed with SESSION_DIR_UNRESOLVED", async () => {
  const state = createState();
  const mock = createMockContext({ throwOnSessionGet: true });
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const event = makeEvent({ tool: "write", input: { path: "allowed.txt", content: "ok" } });

  await assert.rejects(async () => callback(event), (error: unknown) => {
    assert.ok(error instanceof ToolError);
    const metadata = toolErrorMetadata(error);
    assert.equal(metadata.ruleId, SESSION_DIR_UNRESOLVED_RULE_ID);
    assert.equal(metadata.target, "allowed.txt");
    assert.equal(metadata.overrideRequired, false);
    const message = (error as Error).message;
    assert.match(message, /SESSION_DIR_UNRESOLVED/);
    assert.ok(message.includes("allowed.txt"));
    assert.ok(message.includes(metadata.remediation as string));
    return true;
  });

  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, SESSION_DIR_UNRESOLVED_RULE_ID);
  assert.equal(violations[0].target, "allowed.txt");
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "denied");
});

test("session record without a working directory fails closed with SESSION_DIR_UNRESOLVED", async () => {
  const state = createState();
  const mock = createMockContext({ sessionDirectory: null });
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const event = makeEvent({ tool: "write", input: { path: "allowed.txt", content: "ok" } });

  await assert.rejects(async () => callback(event), (error: unknown) => {
    assert.ok(error instanceof ToolError);
    assert.equal(toolErrorMetadata(error).ruleId, SESSION_DIR_UNRESOLVED_RULE_ID);
    return true;
  });
  assert.equal((await state.listViolations()).length, 1);
});

test("policy evaluation exceptions fail closed with ENGINE_ERROR", async () => {
  const state = createState();
  const mock = createMockContext();
  const throwingPolicy = Object.defineProperty({}, "protectedPaths", {
    get() {
      throw new Error("boom");
    },
  }) as unknown as PolicyConfig;
  const callback = await registerExecuteBefore(mock, state, throwingPolicy);
  const event = makeEvent({ tool: "write", input: { path: "allowed.txt", content: "ok" } });

  await assert.rejects(async () => callback(event), (error: unknown) => {
    assert.ok(error instanceof ToolError);
    const metadata = toolErrorMetadata(error);
    assert.equal(metadata.ruleId, "ENGINE_ERROR");
    assert.equal(metadata.overrideRequired, false);
    const message = (error as Error).message;
    assert.match(message, /ENGINE_ERROR/);
    assert.match(message, /boom/);
    return true;
  });

  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, "ENGINE_ERROR");
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "denied");
  assert.equal(events[0].ruleId, "ENGINE_ERROR");
});

test("unexpected exceptions inside the hook fail closed with ENGINE_ERROR", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const event = {
    tool: "write",
    codemode: false,
    sessionID: "ses_enforce_boom",
    agent: "build",
    messageID: "msg_boom",
    id: "call_boom",
    get input(): unknown {
      throw new Error("input getter exploded");
    },
  } as unknown as ToolHooks["execute.before"];

  await assert.rejects(async () => callback(event), (error: unknown) => {
    assert.ok(error instanceof ToolError);
    const metadata = toolErrorMetadata(error);
    assert.equal(metadata.ruleId, "ENGINE_ERROR");
    assert.match((error as Error).message, /input getter exploded/);
    return true;
  });

  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, "ENGINE_ERROR");
  assert.equal(violations[0].sessionId, "ses_enforce_boom");
  assert.equal(violations[0].tool, "write");
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "denied");
  assert.equal(events[0].ruleId, "ENGINE_ERROR");
});

test("the tool input object is never mutated", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());

  const input = Object.freeze({ path: "allowed.txt", content: "unchanged" });
  const event = makeEvent({ tool: "write", input });
  await callback(event);
  assert.equal(event.input, input);
  assert.deepEqual(input, { path: "allowed.txt", content: "unchanged" });

  const patchInput = Object.freeze({
    patchText: "*** Begin Patch\n*** Add File: new.txt\n+x\n*** End Patch",
  });
  const patchEvent = makeEvent({ tool: "patch", input: patchInput });
  await callback(patchEvent);
  assert.deepEqual(patchInput, {
    patchText: "*** Begin Patch\n*** Add File: new.txt\n+x\n*** End Patch",
  });
});

test("tools outside write/edit/patch are untouched", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());
  const event = makeEvent({ tool: "read", input: { path: protectedFile } });

  await callback(event);

  assert.equal(mock.sessionGetCalls.length, 0);
  assert.deepEqual(await state.listEvents(), []);
  assert.deepEqual(await state.listViolations(), []);
});

async function seedActiveActivation(state: StateApi): Promise<void> {
  await state.setActivation({
    status: "active",
    pluginVersion: "0.1.0-test",
    runtimeVersion: "2.6.6-test",
    policyVersion: "1",
    hooks: [EXECUTE_BEFORE_HOOK_NAME],
    reason: null,
  });
}

test("enforcement decisions populate the session snapshot fields", async () => {
  const state = createState();
  await seedActiveActivation(state);
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, state, makePolicy());

  const allowedEvent = makeEvent({
    tool: "write",
    input: { path: "allowed.txt", content: "ok" },
  });
  await callback(allowedEvent);
  let snapshots = await state.listSnapshots();
  assert.equal(snapshots.length, 1);
  assert.equal(snapshots[0].sessionId, "ses_enforce_1");
  assert.equal(snapshots[0].lastTool, "write");
  assert.equal(snapshots[0].lastEnforcement, "allow allowed");
  assert.equal(snapshots[0].activationStatus, "active");
  assert.ok(!Number.isNaN(Date.parse(snapshots[0].lastActivity)));

  const askEvent = makeEvent({
    tool: "edit",
    input: { path: ".git/config", oldString: "a", newString: "b" },
  });
  await assert.rejects(async () => callback(askEvent));
  snapshots = await state.listSnapshots();
  assert.equal(snapshots.length, 1);
  assert.equal(snapshots[0].lastTool, "edit");
  assert.equal(snapshots[0].lastEnforcement, "ask protect-git");
  assert.equal(snapshots[0].activationStatus, "active");

  const denyEvent = makeEvent({
    tool: "write",
    input: { path: protectedFile, content: "pwn" },
  });
  await assert.rejects(async () => callback(denyEvent));
  snapshots = await state.listSnapshots();
  assert.equal(snapshots.length, 1);
  assert.equal(snapshots[0].lastTool, "write");
  assert.equal(snapshots[0].lastEnforcement, "deny protect-secret");
  assert.equal(snapshots[0].activationStatus, "active");
});

test("snapshot persistence failures never block allowed operations or suppress rejections", async () => {
  const baseState = createState();
  const failingState: StateApi = {
    ...baseState,
    async upsertSnapshot() {
      throw new Error("snapshot store unavailable");
    },
  };
  const mock = createMockContext();
  const callback = await registerExecuteBefore(mock, failingState, makePolicy());

  const allowedEvent = makeEvent({
    tool: "write",
    input: { path: "allowed.txt", content: "ok" },
  });
  await assert.doesNotReject(async () => callback(allowedEvent));
  let events = await baseState.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "allowed");

  const blockedEvent = makeEvent({
    tool: "write",
    input: { path: protectedFile, content: "pwn" },
  });
  await assert.rejects(async () => callback(blockedEvent), (error: unknown) => {
    assert.ok(error instanceof ToolError);
    assert.equal(toolErrorMetadata(error).ruleId, "protect-secret");
    return true;
  });
  events = await baseState.listEvents();
  assert.equal(events.length, 2);
  assert.equal(events[1].outcome, "denied");
  assert.equal((await baseState.listViolations()).length, 1);
});

test("enforcement decisions do not depend on the observational event subscription", async () => {
  const state = createState();
  const mock = createMockContext();
  assert.equal("event" in (mock.ctx as unknown as Record<string, unknown>), false);
  const callback = await registerExecuteBefore(mock, state, makePolicy());

  const allowed = makeEvent({ tool: "write", input: { path: "allowed.txt", content: "ok" } });
  await callback(allowed);
  const blocked = makeEvent({ tool: "write", input: { path: protectedFile, content: "pwn" } });
  await assert.rejects(async () => callback(blocked), (error: unknown) => {
    assert.ok(error instanceof ToolError);
    assert.equal(toolErrorMetadata(error).ruleId, "protect-secret");
    return true;
  });

  const events = await state.listEvents();
  assert.equal(events.length, 2);
  assert.equal(events[0].outcome, "allowed");
  assert.equal(events[1].outcome, "denied");
  assert.equal((await state.listViolations()).length, 1);
});
