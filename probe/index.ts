// Throwaway observational probe plugin for OpenCode v2.6.6 contract verification.
// Log-only by default. The ONLY intentional throws happen for fixture write/edit
// targets under /tmp/opencode/probe-triggers/{plain-error,tool-error}*.
import { appendFileSync, mkdirSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Plugin } from "@opencode/plugin";
import { Error as ToolError } from "@opencode/plugin/promise/tool";
import { Error as SchemaToolError } from "@opencode/schema/tool";
import { Effect } from "effect";

const LOG_DIR = "/tmp/opencode/probe";
const LOG_FILE = join(LOG_DIR, "events.ndjson");
const TRIGGER_PREFIX = "/tmp/opencode/probe-triggers/";
const ENTRY_FILE = fileURLToPath(import.meta.url);
const ENTRY_DIR = dirname(ENTRY_FILE);

const G = (globalThis.__opencodeGuardrailsProbe ??= {
  instanceSeq: 0,
  active: new Map(),
  eventTotal: 0,
  callTotal: 0,
  hookTotals: {},
});

function truncate(value, max = 300) {
  if (typeof value !== "string") return value;
  return value.length <= max ? value : `${value.slice(0, max)}...[len=${value.length}]`;
}

function describeError(err) {
  if (err === undefined || err === null) return err;
  if (typeof err !== "object") return { type: typeof err, value: truncate(String(err)) };
  const out = {
    type: typeof err,
    name: err.name,
    message: err.message,
    tag: err._tag,
    metadata: err.metadata,
    keys: Object.keys(err),
    constructorName: err.constructor?.name,
  };
  if (err.error && err.error !== err) out.errorField = describeError(err.error);
  if (typeof err.stack === "string") out.stackTop = err.stack.split("\n").slice(0, 3).join("\n");
  return out;
}

function replacer(_key, value) {
  if (typeof value === "bigint") return String(value);
  if (typeof value === "function") return `[Function ${value.name || "anonymous"}]`;
  if (value instanceof Error) return describeError(value);
  return value;
}

function safeLog(event, data = {}) {
  try {
    mkdirSync(LOG_DIR, { recursive: true });
    const record = {
      ts: new Date().toISOString(),
      pid: process.pid,
      event,
      ...data,
    };
    appendFileSync(LOG_FILE, `${JSON.stringify(record, replacer)}\n`);
  } catch (err) {
    console.error("[guardrails-probe] failed to write event log", err);
  }
}

function summarizeInput(input) {
  if (input === null || typeof input !== "object") {
    return { type: typeof input, value: truncate(String(input), 200) };
  }
  const out = {};
  for (const [key, value] of Object.entries(input)) {
    if (typeof value === "string") {
      if (/^(content|newString|oldString|patchText|old_string|new_string|patch)$/i.test(key)) {
        out[key] = { type: "string", length: value.length, preview: truncate(value.slice(0, 120).replace(/\n/g, "\\n"), 160) };
      } else {
        out[key] = truncate(value, 400);
      }
    } else if (value === null || ["number", "boolean"].includes(typeof value)) {
      out[key] = value;
    } else if (Array.isArray(value)) {
      out[key] = { type: `array(${value.length})` };
    } else if (typeof value === "object") {
      out[key] = { type: "object", keys: Object.keys(value).slice(0, 20) };
    } else {
      out[key] = { type: typeof value };
    }
  }
  return out;
}

async function runCrossInstanceRmw(ctx, instanceId, key, token) {
  const record = { instanceId, key, token, step: "start" };
  try {
    const before = await ctx.storage.get(key);
    record.before = before;
    record.startedAt = Date.now();
    await sleep(600);
    record.wrote = Number(before ?? 0) + 1;
    await ctx.storage.set(key, record.wrote);
    await sleep(50);
    record.final = await ctx.storage.get(key);
  } catch (err) {
    record.error = describeError(err);
  }
  safeLog("storage.cross_rmw", record);
}

async function runPermissionAssert(ctx, instanceId, sessionID, action, resources, token) {
  const record = { instanceId, sessionID, action, resources, token };
  try {
    await ctx.permission.assert({ sessionID, action, resources });
    record.outcome = "resolved";
  } catch (err) {
    record.outcome = "rejected";
    record.error = describeError(err);
  }
  safeLog("permission.assert", record);
}

function pathValuesFromInput(input) {
  const values = [];
  if (input === null || typeof input !== "object") return values;
  for (const [key, value] of Object.entries(input)) {
    if (typeof value === "string" && /path|file|target/i.test(key)) {
      values.push({ key, value });
    }
  }
  return values;
}

function describeSchemaValue(value) {
  const result = {
    typeof: typeof value,
    ctor: value?.constructor?.name,
  };
  if (typeof value === "function") {
    result.name = value.name;
    result.length = value.length;
    result.keys = Object.keys(value).slice(0, 30);
  } else if (value && typeof value === "object") {
    result.keys = Object.keys(value).slice(0, 30);
  }
  const names = new Set();
  const seen = new WeakSet();
  const walk = (node, depth) => {
    if (node === null || node === undefined || depth > 6) return;
    if (typeof node === "function") {
      if (node.name) names.add(`fn:${node.name}`);
      return;
    }
    if (typeof node !== "object") return;
    if (seen.has(node)) return;
    seen.add(node);
    if (typeof node.name === "string") names.add(node.name);
    if (Array.isArray(node.propertySignatures)) {
      for (const sig of node.propertySignatures) {
        if (typeof sig?.name === "string") names.add(sig.name);
      }
    }
    if (node.properties && typeof node.properties === "object" && !Array.isArray(node.properties)) {
      for (const key of Object.keys(node.properties)) names.add(key);
    }
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    for (const key of Object.keys(node)) {
      walk(node[key], depth + 1);
    }
  };
  try {
    walk(value, 0);
  } catch (err) {
    result.walkError = describeError(err);
  }
  result.candidateNames = Array.from(names).slice(0, 100);
  if (value?.ast && typeof value.ast === "object") {
    result.astTag = value.ast._tag;
    result.astKeys = Object.keys(value.ast).slice(0, 30);
    if (Array.isArray(value.ast.propertySignatures)) {
      result.propertySignatures = value.ast.propertySignatures.map((sig) => ({
        name: sig?.name,
        valueType: sig?.type?._tag,
        typeKeys: sig?.type && typeof sig.type === "object" ? Object.keys(sig.type).slice(0, 10) : undefined,
      }));
    }
  }
  return result;
}

function summarizeToolList(tools) {
  return tools.map((tool) => {
    const input = tool.input;
    let inputSummary;
    if (typeof input === "string") inputSummary = { kind: "string", length: input.length };
    else if (input && typeof input === "object") inputSummary = { kind: "object", keys: Object.keys(input) };
    else inputSummary = { kind: typeof input };
    return {
      id: tool.id,
      name: tool.name,
      description: ["write", "edit", "patch"].includes(tool.name) ? truncate(tool.description, 700) : undefined,
      keys: Object.keys(tool),
      input: inputSummary,
      inputSchema: ["write", "edit", "patch"].includes(tool.name) ? describeSchemaValue(input) : undefined,
    };
  });
}

async function lookupSession(ctx, sessionID, source, instanceId) {
  try {
    const session = await ctx.session.get({ sessionID });
    safeLog("session.lookup", {
      instanceId,
      source,
      sessionID,
      directory: session?.location?.directory,
      subpath: session?.subpath,
      location: session?.location,
      sessionKeys: session && typeof session === "object" ? Object.keys(session) : undefined,
    });
  } catch (err) {
    safeLog("session.lookup.error", { instanceId, source, sessionID, error: describeError(err) });
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function runStorageTests(ctx, instanceId, trigger) {
  const key = "probe/rmw-test";
  const results = { instanceId, trigger, key };

  try {
    await ctx.storage.set(key, 0);
    results.initial = await ctx.storage.get(key);

    // Two sequential read-modify-write cycles (control).
    const seq = [];
    for (const label of ["seq-1", "seq-2"]) {
      const before = await ctx.storage.get(key);
      const next = Number(before ?? 0) + 1;
      await ctx.storage.set(key, next);
      seq.push({ label, before, wrote: next });
    }
    results.sequential = { cycles: seq, final: await ctx.storage.get(key) };

    // Two rapid concurrent cycles that each read then write after a short delay.
    await ctx.storage.set(key, 0);
    const concurrent = await Promise.all(
      ["concurrent-A", "concurrent-B"].map(async (label) => {
        const readAt = Date.now();
        const before = await ctx.storage.get(key);
        await sleep(40);
        const next = Number(before ?? 0) + 1;
        await ctx.storage.set(key, next);
        return { label, readAt, before, wrote: next };
      }),
    );
    results.concurrent = {
      cycles: concurrent,
      final: await ctx.storage.get(key),
      expectedIfSerialized: 2,
    };

    // Eight overlapping cycles (wide race) to check for lost updates at scale.
    await ctx.storage.set(key, 0);
    const wide = await Promise.all(
      Array.from({ length: 8 }, async (_, i) => {
        const before = await ctx.storage.get(key);
        await sleep(10 + i * 5);
        const current = await ctx.storage.get(key);
        await ctx.storage.set(key, Number(current ?? 0) + 1);
        return { i, before, wrote: Number(current ?? 0) + 1 };
      }),
    );
    results.wide = { cycles: wide, final: await ctx.storage.get(key), expectedIfSerialized: 8 };

    // Basic get / set / scan / remove semantics.
    const removeKey = "probe/remove-test";
    await ctx.storage.set(removeKey, { hello: "world" });
    results.remove = {
      afterSet: await ctx.storage.get(removeKey),
    };
    await ctx.storage.remove(removeKey);
    results.remove.afterRemove = await ctx.storage.get(removeKey);

    const scanAll = await ctx.storage.scan({ prefix: "" });
    results.scanAll = {
      count: scanAll.entries.length,
      keys: scanAll.entries.map((entry) => entry.key),
      next: scanAll.next,
      entryKeys: scanAll.entries.map((entry) => Object.keys(entry)),
    };
    const scanPrefix = await ctx.storage.scan({ prefix: "probe/", limit: 3 });
    results.scanPrefix = {
      count: scanPrefix.entries.length,
      keys: scanPrefix.entries.map((entry) => entry.key),
      next: scanPrefix.next,
    };
    results.finalValue = await ctx.storage.get(key);
  } catch (err) {
    results.error = describeError(err);
  }

  safeLog("storage.tests", results);
}

function packageFromResolvedUrl(url) {
  if (!url || typeof url !== "string" || !url.startsWith("file:")) return undefined;
  try {
    let dir = dirname(fileURLToPath(url));
    for (let i = 0; i < 8; i += 1) {
      const pkgPath = join(dir, "package.json");
      try {
        const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
        if (pkg && typeof pkg.name === "string" && pkg.name.startsWith("@opencode/")) {
          return { name: pkg.name, version: pkg.version, packageJson: pkgPath };
        }
      } catch (err) {
        if (err?.code !== "ENOENT") return { error: describeError(err) };
      }
      const parent = dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  } catch (err) {
    return { error: describeError(err) };
  }
  return undefined;
}

async function moduleFingerprint() {
  const specs = [
    "@opencode/plugin",
    "@opencode/plugin/promise/tool",
    "@opencode/schema/tool",
    "@opencode/schema/permission",
    "effect",
  ];
  const resolved = {};
  for (const spec of specs) {
    try {
      const url = import.meta.resolve(spec);
      resolved[spec] = { url, package: packageFromResolvedUrl(url) };
    } catch (err) {
      resolved[spec] = { error: describeError(err) };
    }
  }
  let schemaToolIdentity;
  try {
    const schemaTool = await import("@opencode/schema/tool");
    const SchemaToolError = schemaTool?.Error;
    schemaToolIdentity = {
      loaded: true,
      hasError: typeof SchemaToolError === "function",
      sameAsPromiseToolError: SchemaToolError === ToolError,
      schemaToolErrorName: SchemaToolError?.name,
      promiseToolErrorName: ToolError?.name,
      schemaToolErrorTag: SchemaToolError ? new SchemaToolError({ message: "identity-check" })?._tag : undefined,
      promiseToolErrorTag: ToolError ? new ToolError({ message: "identity-check" })?._tag : undefined,
    };
  } catch (err) {
    schemaToolIdentity = { loaded: false, error: describeError(err) };
  }
  let requestUrl;
  try {
    requestUrl = fileURLToPath(import.meta.url);
  } catch {
    requestUrl = undefined;
  }
  return {
    entryUrl: import.meta.url,
    entryFile: ENTRY_FILE,
    entryRealpath: (() => {
      try {
        return realpathSync(ENTRY_FILE);
      } catch (err) {
        return describeError(err);
      }
    })(),
    entryDir: ENTRY_DIR,
    pluginDefine: { name: Plugin?.define?.name, type: typeof Plugin?.define },
    toolErrorName: ToolError?.name,
    toolErrorTag: (() => {
      try {
        return new ToolError({ message: "tag-check" })?._tag;
      } catch (err) {
        return describeError(err);
      }
    })(),
    resolved,
    schemaToolIdentity,
    requestUrl,
  };
}

function readPolicyFile() {
  const path = join(ENTRY_DIR, "probe-policy.json");
  try {
    const raw = readFileSync(path, "utf8");
    return { path, raw: truncate(raw, 500), parsed: JSON.parse(raw) };
  } catch (err) {
    return { path, error: describeError(err) };
  }
}

export default Plugin.define({
  id: "guardrails.probe",

  async setup(ctx) {
    G.instanceSeq += 1;
    const instanceId = `${process.pid}-${G.instanceSeq}-${Date.now()}`;
    const startedAt = Date.now();
    G.active.set(instanceId, { startedAt, setupSeq: G.instanceSeq });
    const abortController = new AbortController();
    const registrations = [];
    const state = { cleanupReason: undefined, eventCount: 0 };

    safeLog("setup.start", {
      instanceId,
      setupSeq: G.instanceSeq,
      activeInstances: Array.from(G.active.keys()),
      activeCount: G.active.size,
      pid: process.pid,
      ppid: process.ppid,
      argv: process.argv,
      processCwd: process.cwd(),
      env: { OPENCODE_SESSION_ID: process.env.OPENCODE_SESSION_ID ?? null },
      location: ctx.location,
      options: ctx.options,
      ctxKeys: Object.keys(ctx).sort(),
      policy: readPolicyFile(),
    });

    const fingerprints = await moduleFingerprint();
    safeLog("module.fingerprint", { instanceId, ...fingerprints });

    try {
      const plugins = await ctx.plugin.list();
      safeLog("plugin.list", {
        instanceId,
        plugins: plugins?.data?.map((plugin) => ({
          id: plugin.id,
          source: plugin.source,
          state: plugin.state,
          features: plugin.features,
        })),
        rawKeys: plugins && typeof plugins === "object" ? Object.keys(plugins) : undefined,
      });
    } catch (err) {
      safeLog("plugin.list.error", { instanceId, error: describeError(err) });
    }

    try {
      const tools = await ctx.tool.list();
      safeLog("tool.list", {
        instanceId,
        count: tools.length,
        names: tools.map((tool) => tool.name),
        writeEditPatch: summarizeToolList(tools.filter((tool) => ["write", "edit", "patch", "shell", "bash"].includes(tool.name))),
        allSummaries: summarizeToolList(tools),
      });
    } catch (err) {
      safeLog("tool.list.error", { instanceId, error: describeError(err) });
    }

    try {
      const commands = await ctx.command.list();
      safeLog("command.list", {
        instanceId,
        names: commands?.data?.map((command) => command.name),
        rawKeys: commands && typeof commands === "object" ? Object.keys(commands) : undefined,
      });
    } catch (err) {
      safeLog("command.list.error", { instanceId, error: describeError(err) });
    }

    // Storage exercise (get/set/remove/scan).
    try {
      const setupKey = `probe/setup`;
      await ctx.storage.set(setupKey, { instanceId, startedAt, policy: readPolicyFile().parsed });
      const roundTrip = await ctx.storage.get(setupKey);
      const scan = await ctx.storage.scan({ prefix: "probe/", limit: 10 });
      safeLog("storage.setup", {
        instanceId,
        roundTrip,
        scanCount: scan.entries.length,
        scanKeys: scan.entries.map((entry) => entry.key),
        scanNext: scan.next,
      });
    } catch (err) {
      safeLog("storage.setup.error", { instanceId, error: describeError(err) });
    }

    // --- execute.before ---
    try {
      const reg = await ctx.tool.hook("execute.before", async (event) => {
        G.callTotal += 1;
        G.hookTotals["tool.execute.before"] = (G.hookTotals["tool.execute.before"] ?? 0) + 1;
        try {
          const nonTrigger = !["write", "edit", "patch", "shell"].includes(event.tool);
          safeLog("hook.tool.execute.before", {
            instanceId,
            activeInstances: Array.from(G.active.keys()),
            activeCount: G.active.size,
            tool: event.tool,
            toolInfoName: event.info?.name,
            input: summarizeInput(event.input),
            inputKeys: event.input && typeof event.input === "object" ? Object.keys(event.input) : undefined,
            codemode: event.codemode,
            sessionID: event.sessionID,
            agent: event.agent,
            messageID: event.messageID,
            callID: event.id,
            infoPresent: Boolean(event.info),
            infoKeys: event.info && typeof event.info === "object" ? Object.keys(event.info) : undefined,
            eventKeys: Object.keys(event),
            nonTrigger,
          });

          if (["write", "edit", "patch"].includes(event.tool)) {
            await lookupSession(ctx, event.sessionID, `tool.${event.tool}.before`, instanceId);
          }

          for (const candidate of pathValuesFromInput(event.input)) {
            if (!candidate.value.includes(TRIGGER_PREFIX)) continue;
            const raw = candidate.value;
            if (raw.includes("/plain-error")) {
              safeLog("trigger.plain_error", { instanceId, tool: event.tool, field: candidate.key, value: raw });
              throw new Error("PROBE_PLAIN_ERROR_MESSAGE");
            }
            if (raw.includes("/tool-error")) {
              safeLog("trigger.tool_error", { instanceId, tool: event.tool, field: candidate.key, value: raw });
              throw new ToolError({
                message: "PROBE_TOOL_ERROR_MESSAGE",
                metadata: { probe: "metadata-honored", code: 42 },
              });
            }
            if (raw.includes("/schema-tool-error")) {
              safeLog("trigger.schema_tool_error", { instanceId, tool: event.tool, field: candidate.key, value: raw });
              throw new SchemaToolError({
                message: "PROBE_SCHEMA_TOOL_ERROR_MESSAGE",
                metadata: { schemaCopy: true, code: 77 },
              });
            }
            if (raw.includes("/run-storage-tests")) {
              safeLog("trigger.storage_tests", { instanceId, tool: event.tool, field: candidate.key, value: raw });
              void runStorageTests(ctx, instanceId, raw);
            }
            if (raw.includes("/session-lookup-")) {
              const marker = raw.split("/session-lookup-")[1]?.split("/")[0]?.split(".")[0];
              if (marker) {
                safeLog("trigger.session_lookup", { instanceId, marker });
                await lookupSession(ctx, marker, "trigger.session-lookup", instanceId);
              }
            }
          }
        } catch (err) {
          // Intentional trigger errors must propagate to test execute.before rejection.
          if (
            err instanceof Error &&
            ["PROBE_PLAIN_ERROR_MESSAGE", "PROBE_TOOL_ERROR_MESSAGE", "PROBE_SCHEMA_TOOL_ERROR_MESSAGE"].includes(err.message)
          ) {
            throw err;
          }
          safeLog("hook.tool.execute.before.error", { instanceId, error: describeError(err) });
        }
      });
      registrations.push({ name: "tool.execute.before", reg });
      safeLog("registration", { instanceId, name: "tool.execute.before", hasDispose: typeof reg?.dispose === "function" });
    } catch (err) {
      safeLog("registration.error", { instanceId, name: "tool.execute.before", error: describeError(err) });
    }

    // --- execute.after ---
    try {
      const reg = await ctx.tool.hook("execute.after", async (event) => {
        G.hookTotals["tool.execute.after"] = (G.hookTotals["tool.execute.after"] ?? 0) + 1;
        try {
          const record = {
            instanceId,
            activeInstances: Array.from(G.active.keys()),
            tool: event.tool,
            codemode: event.codemode,
            sessionID: event.sessionID,
            agent: event.agent,
            messageID: event.messageID,
            callID: event.id,
            status: event.status,
            input: summarizeInput(event.input),
            inputKeys: event.input && typeof event.input === "object" ? Object.keys(event.input) : undefined,
            eventKeys: Object.keys(event),
          };
          if (event.status === "completed") {
            const result = event.result;
            record.result = {
              keys: result && typeof result === "object" ? Object.keys(result) : undefined,
              contentType: typeof result?.content,
              contentIsArray: Array.isArray(result?.content),
              contentLength: typeof result?.content === "string" ? result.content.length : undefined,
              metadata: result?.metadata,
              outputType: typeof result?.output,
            };
          } else {
            record.error = describeError(event.error);
          }
          safeLog("hook.tool.execute.after", record);
          if (["write", "edit", "patch"].includes(event.tool)) {
            await lookupSession(ctx, event.sessionID, `tool.${event.tool}.after`, instanceId);
          }
        } catch (err) {
          safeLog("hook.tool.execute.after.error", { instanceId, error: describeError(err) });
        }
      });
      registrations.push({ name: "tool.execute.after", reg });
      safeLog("registration", { instanceId, name: "tool.execute.after", hasDispose: typeof reg?.dispose === "function" });
    } catch (err) {
      safeLog("registration.error", { instanceId, name: "tool.execute.after", error: describeError(err) });
    }

    // --- permission evaluate ---
    try {
      const reg = await ctx.permission.hook("evaluate", async (event) => {
        G.hookTotals["permission.evaluate"] = (G.hookTotals["permission.evaluate"] ?? 0) + 1;
        try {
          safeLog("hook.permission.evaluate", {
            instanceId,
            activeInstances: Array.from(G.active.keys()),
            sessionID: event.sessionID,
            agent: event.agent,
            action: event.action,
            resources: Array.isArray(event.resources) ? event.resources.map((r) => truncate(r, 400)) : event.resources,
            resourceCount: Array.isArray(event.resources) ? event.resources.length : undefined,
            metadata: event.metadata,
            source: event.source,
            effect: event.effect,
            message: event.message,
            eventKeys: Object.keys(event),
          });
          if (event.sessionID) {
            await lookupSession(ctx, event.sessionID, "permission.evaluate", instanceId);
          }
        } catch (err) {
          safeLog("hook.permission.evaluate.error", { instanceId, error: describeError(err) });
        }
      });
      registrations.push({ name: "permission.evaluate", reg });
      safeLog("registration", { instanceId, name: "permission.evaluate", hasDispose: typeof reg?.dispose === "function" });
    } catch (err) {
      safeLog("registration.error", { instanceId, name: "permission.evaluate", error: describeError(err) });
    }

    // --- shell create.before ---
    try {
      const reg = await ctx.shell.hook("create.before", async (event) => {
        G.hookTotals["shell.create.before"] = (G.hookTotals["shell.create.before"] ?? 0) + 1;
        try {
          safeLog("hook.shell.create.before", {
            instanceId,
            activeInstances: Array.from(G.active.keys()),
            command: truncate(event.command, 400),
            cwd: event.cwd,
            timeout: event.timeout,
            shell: event.shell,
            envKeys: event.env && typeof event.env === "object" ? Object.keys(event.env) : undefined,
            eventKeys: Object.keys(event),
          });
        } catch (err) {
          safeLog("hook.shell.create.before.error", { instanceId, error: describeError(err) });
        }
      });
      registrations.push({ name: "shell.create.before", reg });
      safeLog("registration", { instanceId, name: "shell.create.before", hasDispose: typeof reg?.dispose === "function" });
    } catch (err) {
      safeLog("registration.error", { instanceId, name: "shell.create.before", error: describeError(err) });
    }

    // --- tool.transform (register a read-only probe tool) ---
    try {
      const registeredTool = await ctx.tool.transform((editor) => {
        editor.add({
          name: "guardrails_probe_ping",
          description: "Probe tool registered by the throwaway guardrails probe plugin; returns pong or calls another tool when call_tool is set.",
          input: {
            type: "object",
            properties: {
              call_tool: { type: "string" },
              args: { type: "object" },
            },
            additionalProperties: false,
          },
          execute: async (input, toolCtx) => {
            safeLog("probe.tool.invoked", {
              instanceId,
              input: summarizeInput(input),
              contextKeys: toolCtx && typeof toolCtx === "object" ? Object.keys(toolCtx) : undefined,
              sessionID: toolCtx?.sessionID,
              agent: toolCtx?.agent,
              hasToolCall: typeof toolCtx?.tool?.call === "function",
            });
            if (input && typeof input.call_tool === "string") {
              try {
                const result = await Effect.runPromise(toolCtx.tool.call(input.call_tool, input.args ?? {}));
                safeLog("probe.tool.call_result", {
                  instanceId,
                  calledTool: input.call_tool,
                  result: summarizeInput(result),
                });
                return { content: `probe tool.call ok: ${truncate(JSON.stringify(result), 600)}` };
              } catch (err) {
                safeLog("probe.tool.call_error", {
                  instanceId,
                  calledTool: input.call_tool,
                  error: describeError(err),
                });
                return { content: `probe tool.call failed: ${truncate(String(err?.message ?? err), 500)}` };
              }
            }
            return { content: "pong" };
          },
        });
      });
      registrations.push({ name: "tool.transform", reg: registeredTool });
      safeLog("registration", { instanceId, name: "tool.transform", hasDispose: typeof registeredTool?.dispose === "function" });
      try {
        const toolsAfter = await ctx.tool.list();
        safeLog("tool.list.after_transform", {
          instanceId,
          count: toolsAfter.length,
          hasProbePing: toolsAfter.some((tool) => tool.name === "guardrails_probe_ping"),
          names: toolsAfter.map((tool) => tool.name),
        });
      } catch (err) {
        safeLog("tool.list.after_transform.error", { instanceId, error: describeError(err) });
      }
    } catch (err) {
      safeLog("registration.error", { instanceId, name: "tool.transform", error: describeError(err) });
    }

    // --- command.transform (register probe commands) ---
    try {
      let existingCommands = [];
      try {
        const commands = await ctx.command.list();
        existingCommands = commands?.data?.map((command) => command.name) ?? [];
      } catch (err) {
        safeLog("command.list.pre_transform.error", { instanceId, error: describeError(err) });
      }
      const added = [];
      const skipped = [];
      const registeredCommand = await ctx.command.transform((editor) => {
        if (!existingCommands.includes("probe-echo")) {
          editor.add({
            name: "probe-echo",
            description: "Probe command: logs invocation metadata without calling ctx.session.prompt.",
            execute: async (input) => {
              safeLog("command.probe-echo", {
                instanceId,
                sessionID: input?.sessionID,
                prompt: summarizeInput(input?.prompt),
                promptKeys: input?.prompt && typeof input.prompt === "object" ? Object.keys(input.prompt) : undefined,
                promptText: truncate(input?.prompt?.text, 400),
                delivery: input?.delivery,
                inputKeys: input && typeof input === "object" ? Object.keys(input) : undefined,
              });
            },
          });
          added.push("probe-echo");
        } else {
          skipped.push("probe-echo");
        }
        if (!existingCommands.includes("probe-cleanup")) {
          editor.add({
            name: "probe-cleanup",
            description: "Probe command: removes probe storage keys.",
            execute: async (input) => {
              const removed = [];
              const errors = [];
              try {
                const scan = await ctx.storage.scan({ prefix: "" });
                for (const entry of scan.entries) {
                  if (entry.key.startsWith("probe/") || entry.key.includes("guardrails.probe") || entry.key.includes("probe/")) {
                    try {
                      await ctx.storage.remove(entry.key);
                      removed.push(entry.key);
                    } catch (err) {
                      errors.push({ key: entry.key, error: describeError(err) });
                    }
                  }
                }
                safeLog("command.probe-cleanup", {
                  instanceId,
                  sessionID: input?.sessionID,
                  removed,
                  errors,
                  scannedKeys: scan.entries.map((entry) => entry.key),
                });
              } catch (err) {
                safeLog("command.probe-cleanup.error", { instanceId, sessionID: input?.sessionID, error: describeError(err) });
              }
            },
          });
          added.push("probe-cleanup");
        } else {
          skipped.push("probe-cleanup");
        }
        if (!existingCommands.includes("probe-storage")) {
          editor.add({
            name: "probe-storage",
            description: "Probe command: runs storage tests.",
            execute: async (input) => {
              safeLog("command.probe-storage", { instanceId, sessionID: input?.sessionID, text: input?.prompt?.text });
              await runStorageTests(ctx, instanceId, `command:${input?.prompt?.text ?? ""}`);
            },
          });
          added.push("probe-storage");
        } else {
          skipped.push("probe-storage");
        }
        if (!existingCommands.includes("probe-cross-rmw")) {
          editor.add({
            name: "probe-cross-rmw",
            description: "Probe command: cross-instance read-modify-write test. text = key|token",
            execute: async (input) => {
              const [key, token] = String(input?.prompt?.text ?? "").split("|");
              await runCrossInstanceRmw(ctx, instanceId, key || "probe/cross-rmw", token || "no-token");
            },
          });
          added.push("probe-cross-rmw");
        } else {
          skipped.push("probe-cross-rmw");
        }
        if (!existingCommands.includes("probe-permission-assert")) {
          editor.add({
            name: "probe-permission-assert",
            description: "Probe command: sessionID|action|resource1|...",
            execute: async (input) => {
              const parts = String(input?.prompt?.text ?? "").split("|");
              const [sessionID, action, ...resources] = parts;
              await runPermissionAssert(ctx, instanceId, sessionID, action, resources, input?.prompt?.text);
            },
          });
          added.push("probe-permission-assert");
        } else {
          skipped.push("probe-permission-assert");
        }
        if (!existingCommands.includes("probe-deliver")) {
          editor.add({
            name: "probe-deliver",
            description: "Probe command: calls ctx.session.prompt with resume:false to observe command output delivery.",
            execute: async (input) => {
              safeLog("command.probe-deliver.start", {
                instanceId,
                sessionID: input?.sessionID,
                text: input?.prompt?.text,
                delivery: input?.delivery,
              });
              try {
                const result = await ctx.session.prompt({
                  sessionID: input.sessionID,
                  text: `PROBE_COMMAND_DELIVERED:${input?.prompt?.text ?? ""}`,
                  delivery: input.delivery,
                  resume: false,
                });
                safeLog("command.probe-deliver.result", {
                  instanceId,
                  sessionID: input?.sessionID,
                  result: summarizeInput(result),
                });
              } catch (err) {
                safeLog("command.probe-deliver.error", { instanceId, error: describeError(err) });
              }
            },
          });
          added.push("probe-deliver");
        } else {
          skipped.push("probe-deliver");
        }
        safeLog("command.transform.callback", { instanceId, added: [...added], skipped: [...skipped] });
      });
      registrations.push({ name: "command.transform", reg: registeredCommand });
      safeLog("registration", {
        instanceId,
        name: "command.transform",
        hasDispose: typeof registeredCommand?.dispose === "function",
        existingCommands,
        added,
        skipped,
      });
    } catch (err) {
      safeLog("registration.error", { instanceId, name: "command.transform", error: describeError(err) });
    }

    // --- event.subscribe (observational) ---
    const eventTypes = [
      "session.tool.called",
      "session.tool.success",
      "session.tool.failed",
      "permission.asked",
      "permission.replied",
      "session.created",
      "session.idle",
      "shell.created",
      "config.updated",
      "plugin.updated",
    ];
    try {
      const iterable = ctx.event.subscribe({ types: eventTypes, signal: abortController.signal });
      safeLog("event.subscribe.start", { instanceId, types: eventTypes, hasSymbolAsyncIterator: typeof iterable?.[Symbol.asyncIterator] === "function" });
      (async () => {
        try {
          for await (const ev of iterable) {
            state.eventCount += 1;
            G.eventTotal += 1;
            if (state.eventCount <= 80) {
              const data = ev?.data;
              safeLog("event.subscribe.event", {
                instanceId,
                n: state.eventCount,
                type: ev?.type,
                keys: ev && typeof ev === "object" ? Object.keys(ev) : undefined,
                dataKeys: data && typeof data === "object" ? Object.keys(data).slice(0, 15) : undefined,
                sessionID: data?.sessionID,
                tool: data?.tool,
                status: data?.status,
              });
            }
          }
          safeLog("event.subscribe.ended", { instanceId, count: state.eventCount, aborted: abortController.signal.aborted });
        } catch (err) {
          safeLog("event.subscribe.error", {
            instanceId,
            count: state.eventCount,
            aborted: abortController.signal.aborted,
            error: describeError(err),
          });
        }
      })();
    } catch (err) {
      safeLog("event.subscribe.start.error", { instanceId, error: describeError(err) });
    }

    safeLog("setup.end", {
      instanceId,
      setupSeq: G.instanceSeq,
      durationMs: Date.now() - startedAt,
      registrationNames: registrations.map((entry) => entry.name),
      activeInstances: Array.from(G.active.keys()),
      activeCount: G.active.size,
      hookTotals: G.hookTotals,
    });

    return async () => {
      state.cleanupReason = "setup-cleanup";
      safeLog("cleanup.start", {
        instanceId,
        activeInstances: Array.from(G.active.keys()),
        eventCount: state.eventCount,
        hookTotals: G.hookTotals,
      });
      try {
        abortController.abort();
      } catch (err) {
        safeLog("cleanup.abort.error", { instanceId, error: describeError(err) });
      }
      G.active.delete(instanceId);
      safeLog("cleanup.end", {
        instanceId,
        activeInstances: Array.from(G.active.keys()),
        activeCount: G.active.size,
        aborted: abortController.signal.aborted,
        eventCount: state.eventCount,
      });
    };
  },
});
