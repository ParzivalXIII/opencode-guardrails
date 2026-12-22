import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, beforeEach, test } from "node:test";

import type { PermissionEvaluation } from "@opencode/plugin/promise/permission";
import type { Context as PluginContext } from "@opencode/plugin/promise/plugin";
import { Error as ToolError } from "@opencode/plugin/promise/tool";
import type { ToolHooks } from "@opencode/plugin/promise/tool";

import {
  getRecentEvaluateDecision,
  hasRecentEvaluateDecision,
  resetDecisionCacheForTests,
} from "../src/decision-cache.ts";
import { EXECUTE_BEFORE_HOOK_NAME } from "../src/enforce.ts";
import { listEnforcementHooks, type EnforcementDeps } from "../src/hooks.ts";
import {
  evaluateShellCommand,
  type PolicyConfig,
} from "../src/policy.ts";
import { PERMISSION_EVALUATE_HOOK_NAME } from "../src/permission.ts";
import { initState, resetStateForTests, type StateApi, type StorageLike } from "../src/state.ts";

let root = "";
let sessionDir = "";
let protectedDir = "";
let protectedFile = "";
let allowedTarget = "";
let subpathRoot = "";
let subpathEffectiveDir = "";

before(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "guardrails-permission-")));
  sessionDir = path.join(root, "work", "session");
  protectedDir = path.join(root, "protected");
  protectedFile = path.join(protectedDir, "secret.txt");
  subpathRoot = path.join(root, "nested", "repo");
  subpathEffectiveDir = path.join(subpathRoot, "packages", "app");

  fs.mkdirSync(path.join(sessionDir, ".git"), { recursive: true });
  fs.writeFileSync(path.join(sessionDir, ".git", "config"), "config");
  fs.mkdirSync(protectedDir, { recursive: true });
  fs.writeFileSync(protectedFile, "secret");
  allowedTarget = path.join(sessionDir, "in-bounds.txt");
  fs.writeFileSync(allowedTarget, "ok");
  fs.symlinkSync(
    path.join(root, "permission-missing-target.txt"),
    path.join(sessionDir, "dangling-link.txt"),
    "file",
  );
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

function shellPolicy(): PolicyConfig {
  return makePolicy({
    shellRules: [
      {
        id: "shell-mkfs-deny",
        match: { type: "literal", pattern: "mkfs", caseSensitive: true },
        effect: "deny",
        message: "mkfs is blocked by policy",
        overrideRequired: false,
      },
      {
        id: "shell-rm-rf-ask",
        match: { type: "regex", pattern: "rm\\s+-rf\\s+/(\\s|$)", caseSensitive: true },
        effect: "ask",
        message: "Review recursive root delete",
        overrideRequired: true,
      },
      {
        id: "shell-alpha-ask",
        match: { type: "regex", pattern: "alpha\\s+beta", caseSensitive: true },
        effect: "ask",
        message: "Review joined alpha beta",
        overrideRequired: true,
      },
    ],
  });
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

interface PermissionHookEntry {
  readonly name: string;
  readonly callback: (event: PermissionEvaluation) => Promise<void> | void;
}

interface ExecuteBeforeHookEntry {
  readonly name: string;
  readonly callback: (event: ToolHooks["execute.before"]) => Promise<void> | void;
}

interface MockContext {
  ctx: PluginContext;
  permissionHooks: PermissionHookEntry[];
  toolHooks: ExecuteBeforeHookEntry[];
  shellHookCalls: string[];
  sessionGetCalls: Array<{ sessionID: string }>;
}

interface MockContextOptions {
  sessionDirectory?: string | null;
  sessionSubpath?: string | null;
  throwOnSessionGet?: boolean;
}

function createMockContext(options: MockContextOptions = {}): MockContext {
  const permissionHooks: PermissionHookEntry[] = [];
  const toolHooks: ExecuteBeforeHookEntry[] = [];
  const shellHookCalls: string[] = [];
  const sessionGetCalls: Array<{ sessionID: string }> = [];
  const ctx = {
    permission: {
      hook: async (
        name: string,
        callback: (event: PermissionEvaluation) => Promise<void> | void,
      ) => {
        permissionHooks.push({ name, callback });
        return { dispose: async () => {} };
      },
    },
    tool: {
      hook: async (
        name: string,
        callback: (event: ToolHooks["execute.before"]) => Promise<void> | void,
      ) => {
        toolHooks.push({ name, callback });
        return { dispose: async () => {} };
      },
    },
    shell: {
      hook: async (name: string) => {
        shellHookCalls.push(name);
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
  return { ctx, permissionHooks, toolHooks, shellHookCalls, sessionGetCalls };
}

async function registerPermission(
  mock: MockContext,
  state: StateApi,
  policy: PolicyConfig,
): Promise<PermissionHookEntry["callback"]> {
  const definition = listEnforcementHooks().find(
    (hook) => hook.name === PERMISSION_EVALUATE_HOOK_NAME,
  );
  assert.ok(definition, "permission.evaluate definition must be registered");
  const deps: EnforcementDeps = {
    ctx: mock.ctx,
    state,
    policy,
    pluginVersion: "0.1.0-test",
    appVersion: "2.6.6-test",
    location: sessionDir,
  };
  await definition.register(deps);
  assert.equal(mock.permissionHooks.length, 1);
  assert.equal(mock.permissionHooks[0].name, "evaluate");
  return mock.permissionHooks[0].callback;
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
  await definition.register({
    ctx: mock.ctx,
    state,
    policy,
    pluginVersion: "0.1.0-test",
    appVersion: "2.6.6-test",
    location: sessionDir,
  });
  const entry = mock.toolHooks[0];
  assert.ok(entry);
  assert.equal(entry.name, "execute.before");
  return entry.callback;
}

function makeEvaluateEvent(overrides: {
  action: string;
  resources: readonly string[];
  effect?: "allow" | "ask" | "deny";
  message?: string;
  sessionID?: string;
  agent?: string;
}): PermissionEvaluation {
  const event: {
    sessionID: string;
    agent: string;
    action: string;
    resources: string[];
    effect: "allow" | "ask" | "deny";
    message?: string;
  } = {
    sessionID: overrides.sessionID ?? "ses_perm_1",
    agent: overrides.agent ?? "build",
    action: overrides.action,
    resources: [...overrides.resources],
    effect: overrides.effect ?? "allow",
  };
  if (overrides.message !== undefined) event.message = overrides.message;
  return event as unknown as PermissionEvaluation;
}

function toolErrorMetadata(error: unknown): Record<string, unknown> {
  const metadata = (error as { metadata?: unknown }).metadata;
  assert.ok(typeof metadata === "object" && metadata !== null && !Array.isArray(metadata));
  return metadata as Record<string, unknown>;
}

test("4.2: protected write resource is denied with message, event, violation and cached decision", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerPermission(mock, state, makePolicy());
  const event = makeEvaluateEvent({ action: "write", resources: [protectedFile] });

  await callback(event);

  assert.equal(event.effect, "deny");
  assert.ok(typeof event.message === "string");
  assert.match(event.message, /protect-secret/);
  assert.match(event.message, /Do not modify this protected path/);

  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  const record = violations[0];
  assert.equal(record.ruleId, "protect-secret");
  assert.equal(record.target, protectedFile);
  assert.equal(record.overrideRequired, false);
  assert.ok(record.remediation.length > 0);
  assert.equal(record.sessionId, "ses_perm_1");
  assert.equal(record.tool, "write");
  assert.ok(!Number.isNaN(Date.parse(record.timestamp)));

  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, "enforcement.decision");
  assert.equal(events[0].outcome, "denied");
  assert.equal(events[0].ruleId, "protect-secret");
  assert.equal(events[0].target, protectedFile);
  assert.equal(events[0].tool, "write");
  assert.equal(events[0].agent, "build");
  assert.equal(events[0].sessionId, "ses_perm_1");

  const cached = getRecentEvaluateDecision("ses_perm_1", protectedFile);
  assert.ok(cached);
  assert.equal(cached.effect, "deny");
  assert.equal(hasRecentEvaluateDecision("ses_perm_1", protectedFile), false);
});

test("4.2: ask-posture protected resource escalates to ask and caches an ask decision", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerPermission(mock, state, makePolicy());
  const event = makeEvaluateEvent({ action: "edit", resources: [".git/config"] });
  const resolved = path.join(sessionDir, ".git", "config");

  await callback(event);

  assert.equal(event.effect, "ask");
  assert.ok(typeof event.message === "string");
  assert.match(event.message, /protect-git/);
  assert.ok(event.message.includes(resolved));
  assert.match(event.message, /Confirm this modification through native OpenCode permission escalation/);

  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, "protect-git");
  assert.equal(violations[0].target, resolved);
  assert.equal(violations[0].overrideRequired, true);
  assert.equal(violations[0].tool, "edit");

  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, "enforcement.decision");
  assert.equal(events[0].outcome, "escalated");
  assert.equal(events[0].ruleId, "protect-git");
  // Event targets are session-relative when inside the session directory; the
  // canonical violation record above keeps the absolute resolved target.
  assert.equal(events[0].target, ".git/config");

  assert.equal(getRecentEvaluateDecision("ses_perm_1", ".git/config")?.effect, "ask");
  assert.equal(hasRecentEvaluateDecision("ses_perm_1", ".git/config"), true);
});

test("session subpath is ignored: directory alone is authoritative for .git matching and event targets", async () => {
  const state = createState();
  const mock = createMockContext({
    sessionDirectory: subpathEffectiveDir,
    sessionSubpath: "packages/app",
  });
  const callback = await registerPermission(mock, state, makePolicy());
  const event = makeEvaluateEvent({ action: "edit", resources: [".git/config"] });

  await callback(event);

  assert.equal(event.effect, "ask");
  const resolved = path.join(subpathEffectiveDir, ".git", "config");
  assert.ok(typeof event.message === "string");
  assert.ok(event.message.includes(resolved));

  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, "protect-git");
  assert.equal(violations[0].target, resolved);
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].ruleId, "protect-git");
  assert.equal(events[0].target, ".git/config");
});

test("4.2: read-class actions are untouched", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerPermission(mock, state, makePolicy());
  const event = makeEvaluateEvent({
    action: "read",
    resources: [protectedFile, ".git/config"],
  });

  await callback(event);

  assert.equal(event.effect, "allow");
  assert.equal(event.message, undefined);
  assert.equal(mock.sessionGetCalls.length, 0);
  assert.deepEqual(await state.listEvents(), []);
  assert.deepEqual(await state.listViolations(), []);
  assert.equal(hasRecentEvaluateDecision("ses_perm_1", protectedFile), false);
  assert.equal(hasRecentEvaluateDecision("ses_perm_1", ".git/config"), false);
});

test("4.2: non-path resources on write-class actions are untouched", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerPermission(mock, state, makePolicy());
  const event = makeEvaluateEvent({
    action: "write",
    resources: ["plain-filename", "just-a-name"],
  });

  await callback(event);

  assert.equal(event.effect, "allow");
  assert.equal(event.message, undefined);
  assert.equal(mock.sessionGetCalls.length, 0);
  assert.deepEqual(await state.listEvents(), []);
  assert.deepEqual(await state.listViolations(), []);
});

test("4.2: allowed file-operation decisions leave the effect untouched and populate the cache", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerPermission(mock, state, makePolicy());

  const allowEvent = makeEvaluateEvent({ action: "create", resources: [allowedTarget] });
  await callback(allowEvent);
  assert.equal(allowEvent.effect, "allow");
  assert.equal(allowEvent.message, undefined);
  assert.deepEqual(await state.listEvents(), []);
  assert.deepEqual(await state.listViolations(), []);
  assert.equal(getRecentEvaluateDecision("ses_perm_1", allowedTarget)?.effect, "allow");
  assert.equal(hasRecentEvaluateDecision("ses_perm_1", allowedTarget), true);

  // Native `ask` is preserved when no rule matches, and cached as ask.
  const askEvent = makeEvaluateEvent({
    action: "write",
    resources: [allowedTarget],
    effect: "ask",
    message: "native ask",
  });
  await callback(askEvent);
  assert.equal(askEvent.effect, "ask");
  assert.equal(askEvent.message, "native ask");
  assert.equal(getRecentEvaluateDecision("ses_perm_1", allowedTarget)?.effect, "ask");
});

test("4.2: unresolvable path on a write-class action fails closed with PATH_UNRESOLVED", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerPermission(mock, state, makePolicy());
  const unresolvable = path.join(sessionDir, "dangling-link.txt");
  const event = makeEvaluateEvent({ action: "write", resources: [unresolvable] });

  await callback(event);

  assert.equal(event.effect, "deny");
  assert.ok(typeof event.message === "string");
  assert.match(event.message, /PATH_UNRESOLVED/);
  assert.match(event.message, /Resolve the path to a real location inside the session directory/);
  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, "PATH_UNRESOLVED");
  assert.equal(violations[0].target, unresolvable);
  assert.equal(violations[0].overrideRequired, false);
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "denied");
  assert.equal(events[0].ruleId, "PATH_UNRESOLVED");
});

test("4.2: unavailable session directory fails closed for write-class actions", async () => {
  for (const options of [{ throwOnSessionGet: true }, { sessionDirectory: null }]) {
    const state = createState();
    const mock = createMockContext(options);
    const callback = await registerPermission(mock, state, makePolicy());
    const event = makeEvaluateEvent({ action: "write", resources: [allowedTarget] });

    await callback(event);

    assert.equal(event.effect, "deny");
    assert.ok(typeof event.message === "string");
    assert.match(event.message, /PATH_UNRESOLVED/);
    assert.match(event.message, /session working directory unavailable/);
    const violations = await state.listViolations();
    assert.equal(violations.length, 1);
    assert.equal(violations[0].ruleId, "PATH_UNRESOLVED");
    const events = await state.listEvents();
    assert.equal(events.length, 1);
    assert.equal(events[0].outcome, "denied");
  }
});

test("4.2: file-op evaluation exceptions fail closed with ENGINE_ERROR", async () => {
  const state = createState();
  const mock = createMockContext();
  const throwingPolicy = Object.defineProperty({}, "protectedPaths", {
    get() {
      throw new Error("boom");
    },
  }) as unknown as PolicyConfig;
  const callback = await registerPermission(mock, state, throwingPolicy);
  const event = makeEvaluateEvent({ action: "write", resources: [allowedTarget] });

  await callback(event);

  assert.equal(event.effect, "deny");
  assert.ok(typeof event.message === "string");
  assert.match(event.message, /ENGINE_ERROR/);
  assert.match(event.message, /boom/);
  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, "ENGINE_ERROR");
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "denied");
  assert.equal(events[0].ruleId, "ENGINE_ERROR");
});

test("4.2: shell rule-read exceptions fail closed with ENGINE_ERROR and executable-only target", async () => {
  const state = createState();
  const mock = createMockContext();
  const throwingPolicy = Object.defineProperty({}, "shellRules", {
    get() {
      throw new Error("shell rules unavailable");
    },
  }) as unknown as PolicyConfig;
  const callback = await registerPermission(mock, state, throwingPolicy);
  const event = makeEvaluateEvent({ action: "shell", resources: ["echo hello world"] });

  await callback(event);

  assert.equal(event.effect, "deny");
  assert.ok(typeof event.message === "string");
  assert.match(event.message, /ENGINE_ERROR/);
  assert.match(event.message, /shell rules unavailable/);
  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, "ENGINE_ERROR");
  assert.equal(violations[0].target, "echo");
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "denied");
  assert.equal(events[0].target, "echo");
  const serialized = JSON.stringify({ violations, events });
  assert.equal(serialized.includes("hello world"), false);
});

test("4.2: explicit native denials are respected and produce no plugin decision", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerPermission(mock, state, shellPolicy());
  const event = makeEvaluateEvent({
    action: "shell",
    resources: ["mkfs.ext4 /dev/sdb"],
    effect: "deny",
    message: "native deny",
  });

  await callback(event);

  assert.equal(event.effect, "deny");
  assert.equal(event.message, "native deny");
  assert.deepEqual(await state.listEvents(), []);
  assert.deepEqual(await state.listViolations(), []);
  assert.equal(mock.sessionGetCalls.length, 0);
});

test("4.3: literal deny matches a segment and persists an executable-only target", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerPermission(mock, state, shellPolicy());
  const event = makeEvaluateEvent({
    action: "shell",
    resources: ["ls -la", "/sbin/mkfs.ext4 /dev/sdb", "echo done"],
  });

  await callback(event);

  assert.equal(event.effect, "deny");
  assert.equal(event.message, "mkfs is blocked by policy");
  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, "shell-mkfs-deny");
  assert.equal(violations[0].target, "mkfs.ext4");
  assert.equal(violations[0].remediation, "mkfs is blocked by policy");
  assert.equal(violations[0].overrideRequired, false);
  assert.equal(violations[0].sessionId, "ses_perm_1");
  assert.equal(violations[0].tool, "shell");
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, "enforcement.decision");
  assert.equal(events[0].outcome, "denied");
  assert.equal(events[0].ruleId, "shell-mkfs-deny");
  assert.equal(events[0].target, "mkfs.ext4");
  assert.equal(events[0].tool, "shell");
  const serialized = JSON.stringify({ violations, events });
  assert.equal(serialized.includes("/dev/sdb"), false);
  assert.equal(serialized.includes("ls -la"), false);
  assert.equal(serialized.includes("echo done"), false);
});

test("4.3: regex ask matches and escalates with the rule message", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerPermission(mock, state, shellPolicy());
  const event = makeEvaluateEvent({
    action: "shell",
    resources: ["rm -rf /", "echo hi"],
  });

  await callback(event);

  assert.equal(event.effect, "ask");
  assert.equal(event.message, "Review recursive root delete");
  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, "shell-rm-rf-ask");
  assert.equal(violations[0].target, "rm");
  assert.equal(violations[0].remediation, "Review recursive root delete");
  assert.equal(violations[0].overrideRequired, true);
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "escalated");
  assert.equal(events[0].ruleId, "shell-rm-rf-ask");
  assert.equal(events[0].target, "rm");
});

test("4.3: joined-command fallback catches a pattern split across segments", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = shellPolicy();
  const callback = await registerPermission(mock, state, policy);

  // Neither segment alone matches the configured regex...
  assert.equal(evaluateShellCommand(policy, "echo alpha").kind, "allow");
  assert.equal(evaluateShellCommand(policy, "beta now").kind, "allow");

  // ...but the space-joined command does.
  const event = makeEvaluateEvent({
    action: "shell",
    resources: ["echo alpha", "beta now"],
  });
  await callback(event);

  assert.equal(event.effect, "ask");
  assert.equal(event.message, "Review joined alpha beta");
  const violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, "shell-alpha-ask");
  assert.equal(violations[0].target, "echo");
  assert.equal(violations[0].overrideRequired, true);
  const events = await state.listEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].outcome, "escalated");
  assert.equal(events[0].ruleId, "shell-alpha-ask");
});

test("4.3: deny takes precedence over ask across segments and within one segment", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({
    shellRules: [
      {
        id: "ask-rm",
        match: { type: "regex", pattern: "rm\\s+-rf", caseSensitive: true },
        effect: "ask",
        message: "Review rm -rf",
        overrideRequired: true,
      },
      {
        id: "deny-mkfs",
        match: { type: "literal", pattern: "mkfs", caseSensitive: true },
        effect: "deny",
        message: "mkfs is blocked by policy",
        overrideRequired: false,
      },
    ],
  });
  const callback = await registerPermission(mock, state, policy);

  const acrossSegments = makeEvaluateEvent({
    action: "shell",
    resources: ["rm -rf /tmp/x", "mkfs.ext4 /dev/sdb"],
  });
  await callback(acrossSegments);
  assert.equal(acrossSegments.effect, "deny");
  assert.equal(acrossSegments.message, "mkfs is blocked by policy");

  const sameSegment = makeEvaluateEvent({
    action: "shell",
    resources: ["rm -rf /tmp/x && mkfs /dev/sdb"],
  });
  await callback(sameSegment);
  assert.equal(sameSegment.effect, "deny");
  assert.equal(sameSegment.message, "mkfs is blocked by policy");

  const violations = await state.listViolations();
  assert.equal(violations.length, 2);
  assert.deepEqual(
    violations.map((record) => record.ruleId),
    ["deny-mkfs", "deny-mkfs"],
  );
  assert.equal(violations[0].target, "mkfs.ext4");
  assert.equal(JSON.stringify(violations).includes("/dev/sdb"), false);
});

test("4.3: unconfigured commands leave the native effect and message untouched", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerPermission(mock, state, shellPolicy());

  const nativeAsk = makeEvaluateEvent({
    action: "shell",
    resources: ["ls -la", "rm -rf ./build"],
    effect: "ask",
    message: "native ask",
  });
  await callback(nativeAsk);
  assert.equal(nativeAsk.effect, "ask");
  assert.equal(nativeAsk.message, "native ask");

  const nativeAllow = makeEvaluateEvent({
    action: "shell",
    resources: ["ls -la", "cat README.md"],
  });
  await callback(nativeAllow);
  assert.equal(nativeAllow.effect, "allow");
  assert.equal(nativeAllow.message, undefined);

  assert.deepEqual(await state.listEvents(), []);
  assert.deepEqual(await state.listViolations(), []);
});

test("4.3: caseSensitive is honored for literal shell rules", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy({
    shellRules: [
      {
        id: "deny-sensitive",
        match: { type: "literal", pattern: "MKFS", caseSensitive: true },
        effect: "deny",
        message: "uppercase mkfs blocked",
        overrideRequired: false,
      },
      {
        id: "deny-insensitive",
        match: { type: "literal", pattern: "wipefs", caseSensitive: false },
        effect: "deny",
        message: "wipefs blocked",
        overrideRequired: false,
      },
    ],
  });
  const callback = await registerPermission(mock, state, policy);

  const wrongCase = makeEvaluateEvent({
    action: "shell",
    resources: ["mkfs.ext4 /dev/sda"],
  });
  await callback(wrongCase);
  assert.equal(wrongCase.effect, "allow");
  assert.equal(wrongCase.message, undefined);
  assert.equal((await state.listViolations()).length, 0);

  const rightCase = makeEvaluateEvent({
    action: "shell",
    resources: ["MKFS.ext4 /dev/sda"],
  });
  await callback(rightCase);
  assert.equal(rightCase.effect, "deny");
  assert.equal(rightCase.message, "uppercase mkfs blocked");
  let violations = await state.listViolations();
  assert.equal(violations.length, 1);
  assert.equal(violations[0].ruleId, "deny-sensitive");
  assert.equal(violations[0].target, "MKFS.ext4");

  const insensitive = makeEvaluateEvent({
    action: "shell",
    resources: ["WIPEFS -a /dev/sda"],
  });
  await callback(insensitive);
  assert.equal(insensitive.effect, "deny");
  assert.equal(insensitive.message, "wipefs blocked");
  violations = await state.listViolations();
  assert.equal(violations.length, 2);
  assert.equal(violations[1].ruleId, "deny-insensitive");
  assert.equal(violations[1].target, "WIPEFS");
});

test("4.3: the permission hook never registers any shell.hook", async () => {
  const state = createState();
  const mock = createMockContext();
  const callback = await registerPermission(mock, state, shellPolicy());

  assert.equal(mock.permissionHooks.length, 1);
  assert.equal(mock.permissionHooks[0].name, "evaluate");
  assert.equal(mock.toolHooks.length, 0);

  const event = makeEvaluateEvent({
    action: "shell",
    resources: ["mkfs.ext4 /dev/sdb"],
  });
  await callback(event);
  assert.equal(event.effect, "deny");
  assert.equal(mock.shellHookCalls.length, 0);
});

test("4.2: permission decisions populate the session snapshot fields", async () => {
  const state = createState();
  await state.setActivation({
    status: "active",
    pluginVersion: "0.1.0-test",
    runtimeVersion: "2.6.6-test",
    policyVersion: "1",
    hooks: [PERMISSION_EVALUATE_HOOK_NAME],
    reason: null,
  });
  const mock = createMockContext();
  const callback = await registerPermission(mock, state, shellPolicy());
  const sessionID = "ses_snapshot_perm";

  const shellEvent = makeEvaluateEvent({
    action: "shell",
    sessionID,
    resources: ["mkfs.ext4 /dev/sdb"],
  });
  await callback(shellEvent);
  let snapshots = await state.listSnapshots();
  assert.equal(snapshots.length, 1);
  assert.equal(snapshots[0].sessionId, sessionID);
  assert.equal(snapshots[0].lastTool, "shell");
  assert.equal(snapshots[0].lastEnforcement, "deny shell-mkfs-deny");
  assert.equal(snapshots[0].activationStatus, "active");
  assert.ok(!Number.isNaN(Date.parse(snapshots[0].lastActivity)));

  const allowEvent = makeEvaluateEvent({
    action: "write",
    sessionID,
    resources: [allowedTarget],
  });
  await callback(allowEvent);
  snapshots = await state.listSnapshots();
  assert.equal(snapshots.length, 1);
  assert.equal(snapshots[0].lastTool, "write");
  assert.equal(snapshots[0].lastEnforcement, "allow allowed");
  assert.equal(snapshots[0].activationStatus, "active");

  const askEvent = makeEvaluateEvent({
    action: "edit",
    sessionID,
    resources: [".git/config"],
  });
  await callback(askEvent);
  snapshots = await state.listSnapshots();
  assert.equal(snapshots.length, 1);
  assert.equal(snapshots[0].lastTool, "edit");
  assert.equal(snapshots[0].lastEnforcement, "ask protect-git");
  assert.equal(snapshots[0].activationStatus, "active");
});

test("4.2: snapshot persistence failures never break permission evaluation", async () => {
  const baseState = createState();
  const failingState: StateApi = {
    ...baseState,
    async upsertSnapshot() {
      throw new Error("snapshot store unavailable");
    },
  };
  const mock = createMockContext();
  const callback = await registerPermission(mock, failingState, makePolicy());
  const event = makeEvaluateEvent({ action: "write", resources: [protectedFile] });

  await assert.doesNotReject(async () => callback(event));

  assert.equal(event.effect, "deny");
  assert.equal((await baseState.listViolations()).length, 1);
  assert.equal((await baseState.listEvents()).length, 1);
});

test("cross-contract: permission evaluate decision unlocks execute.before ask posture", async () => {
  const state = createState();
  const mock = createMockContext();
  const policy = makePolicy();
  const permissionCallback = await registerPermission(mock, state, policy);
  const toolCallback = await registerExecuteBefore(mock, state, policy);
  const sessionID = "ses_cross_1";
  const rawTarget = ".git/config";
  let sequence = 0;

  const makeEditEvent = (): ToolHooks["execute.before"] => {
    sequence += 1;
    return {
      tool: "edit",
      codemode: false,
      sessionID,
      agent: "build",
      messageID: "msg_cross",
      id: `call_cross_${sequence}`,
      input: { path: rawTarget, oldString: "a", newString: "b" },
    } as unknown as ToolHooks["execute.before"];
  };

  // Step 1: execute.before fails closed before the permission flow has run.
  await assert.rejects(async () => toolCallback(makeEditEvent()), (error: unknown) => {
    assert.ok(error instanceof ToolError);
    const metadata = toolErrorMetadata(error);
    assert.equal(metadata.ruleId, "protect-git");
    assert.equal(metadata.overrideRequired, true);
    return true;
  });
  assert.equal(hasRecentEvaluateDecision(sessionID, rawTarget), false);

  // Step 2: permission evaluate runs for the same session + resource and
  // records an ask decision (native escalation flow).
  const permissionEvent = makeEvaluateEvent({
    action: "edit",
    sessionID,
    resources: [rawTarget],
  });
  await permissionCallback(permissionEvent);
  assert.equal(permissionEvent.effect, "ask");
  assert.equal(hasRecentEvaluateDecision(sessionID, rawTarget), true);

  // Step 3: execute.before now consults the cache and proceeds.
  await toolCallback(makeEditEvent());

  const events = await state.listEvents();
  const last = events[events.length - 1];
  assert.equal(last.outcome, "allowed");
  assert.equal(last.tool, "edit");
  assert.equal(last.sessionId, sessionID);

  const violations = await state.listViolations();
  assert.equal(
    violations.some(
      (record) => record.ruleId === "protect-git" && record.overrideRequired === true,
    ),
    true,
  );
});
