/**
 * OpenCode guardrails plugin entry and activation sequence (tasks 2.2, 2.6).
 *
 * Activation order (spec plugin-activation, design D5/D7/D8):
 * 1. `initState(ctx.storage)` binds the process-wide serialized state queue.
 * 2. `guardrails_status` is registered FIRST so health stays observable when a
 *    later step fails; its handle is kept apart from enforcement registrations
 *    and is never disposed on activation failure (only on normal unload).
 * 3. Policy resolution: compare the persisted activation record's
 *    `processEpoch` with `currentProcessEpoch()`.
 *    - Same epoch (hot reload, no service restart): reuse the policy persisted
 *      under `state/policy` (D7 freeze) and log a structured
 *      `guardrails.policy.frozen` line; the policy file is NOT re-read.
 *    - New epoch (fresh process) or no activation record: load and validate
 *      `policy.json` beside this file.
 * 4. On fresh success persist the validated policy under `state/policy`.
 * 5. Enforcement hooks (ordered registry in `src/hooks.ts`, extended by the
 *    self-registering enforcement/quality modules imported below: event feed,
 *    `tool.execute.before`, `permission.evaluate`, `tool.execute.after`) are
 *    registered when `enforcement: "on"`.
 *    `enforcement: "off"` registers no enforcement hooks and records
 *    `inactive` with a reason; the policy version is still persisted/reported.
 * 6. Activation state is written (`active` only after every hook registered)
 *    and exactly one structured `guardrails.activation` log line is emitted.
 * 7. Returned cleanup aborts the feed, disposes all registrations (including
 *    status on unload) and releases the feed leader flag.
 *
 * Failure semantics: a failure BEFORE status registration (initState or the
 * status transform) is allowed to propagate so the server log carries the load
 * error, with no activation record and no status tool written. Any failure
 * AFTER status registration is caught: enforcement/feed registrations created
 * so far are disposed, `state/activation` is set to `unhealthy` with the
 * reason, a distinct `guardrails.activation.failed` line is logged, the status
 * tool is retained, and setup returns a cleanup instead of throwing.
 */

import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Plugin } from "@opencode/plugin";
import type { Cleanup, Context as PluginContext } from "@opencode/plugin/promise/plugin";

import { registerEnforcementHooks, type RegisteredEnforcementHooks } from "./src/hooks.ts";
// Side-effect imports: each module self-registers its enforcement hook through
// `addEnforcementHook`. Order here determines registration order after the
// event feed registered by `./src/hooks.ts`:
//   enforce → tool.execute.before, permission → permission.evaluate,
//   quality → tool.execute.after.
import "./src/enforce.ts";
import "./src/permission.ts";
import "./src/quality.ts";
import {
  formatPolicyIssues,
  loadPolicyFile,
  parsePolicy,
  type PolicyConfig,
  type PolicyLoadResult,
} from "./src/policy.ts";
import {
  currentProcessEpoch,
  initState,
  type ActivationStatus,
  type ProcessEpoch,
  type StateApi,
  type StorageLike,
} from "./src/state.ts";
import {
  registerStatusTool,
  setPolicyCategories,
  summarizePolicyCategories,
  type StatusDeps,
  type StatusToolRegistration,
} from "./src/status.ts";

export const PLUGIN_ID = "opencode-guardrails";

/**
 * Design-delta storage key (beyond D5's four): the validated policy persisted
 * for the process-epoch freeze (D7). Never read from `policy.json` on a
 * same-epoch hot reload.
 */
export const POLICY_STATE_KEY = "state/policy";

export const ENFORCEMENT_OFF_REASON = 'enforcement disabled by policy (enforcement: "off")';

export const ACTIVATION_EVENT = "guardrails.activation";
export const ACTIVATION_FAILED_EVENT = "guardrails.activation.failed";
export const POLICY_FROZEN_EVENT = "guardrails.policy.frozen";

const PLUGIN_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_POLICY_PATH = path.join(PLUGIN_DIR, "policy.json");

export interface ActivationOptions {
  /** Override the plugin package version reported in activation records. */
  pluginVersion?: string;
  /** Override the policy file path (tests use fixtures). */
  policyPath?: string;
  /** Override the policy file loader (tests may spy on reads). */
  loadPolicy?: (filePath: string) => Promise<PolicyLoadResult>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readPluginVersion(): string {
  try {
    const raw = readFileSync(path.join(PLUGIN_DIR, "package.json"), "utf8");
    const parsed: unknown = JSON.parse(raw);
    if (isRecord(parsed) && typeof parsed.version === "string" && parsed.version.length > 0) {
      return parsed.version;
    }
    return "unknown";
  } catch (error) {
    void error;
    return "unknown";
  }
}

const DEFAULT_PLUGIN_VERSION = readPluginVersion();

function describeError(error: unknown): string {
  if (error instanceof Error && error.message.length > 0) return error.message;
  return String(error);
}

function toStorageLike(ctx: PluginContext): StorageLike {
  const storage = ctx.storage;
  return {
    async get(key: string): Promise<unknown> {
      return storage.get(key);
    },
    async set(key: string, value: unknown): Promise<void> {
      await storage.set(key, value as Parameters<PluginContext["storage"]["set"]>[1]);
    },
  };
}

function resolveAppVersion(ctx: PluginContext): string {
  const app = ctx.app as unknown;
  if (isRecord(app) && typeof app.version === "string") return app.version;
  return "";
}

function resolveLocation(ctx: PluginContext): string {
  const location = ctx.location as unknown;
  if (isRecord(location) && typeof location.directory === "string") return location.directory;
  return "";
}

function isSameEpoch(left: ProcessEpoch, right: ProcessEpoch): boolean {
  return left.pid === right.pid && left.startedAt === right.startedAt;
}

function readStoredPolicy(raw: unknown): PolicyConfig | null {
  if (raw === undefined || raw === null) return null;
  const candidate = isRecord(raw) && "policy" in raw ? raw.policy : raw;
  const parsed = parsePolicy(candidate);
  return parsed.ok ? parsed.policy : null;
}

async function persistPolicy(storage: StorageLike, policy: PolicyConfig): Promise<void> {
  await storage.set(POLICY_STATE_KEY, { policy });
}

interface PolicyResolution {
  kind: "fresh" | "frozen";
  policy: PolicyConfig;
}

async function resolvePolicy(params: {
  state: StateApi;
  storage: StorageLike;
  epoch: ProcessEpoch;
  policyPath: string;
  loadPolicy: (filePath: string) => Promise<PolicyLoadResult>;
}): Promise<PolicyResolution> {
  const { state, storage, epoch, policyPath, loadPolicy } = params;
  const activation = await state.getActivation();
  if (activation !== null && isSameEpoch(activation.processEpoch, epoch)) {
    const frozen = readStoredPolicy(await storage.get(POLICY_STATE_KEY));
    if (frozen !== null) {
      return { kind: "frozen", policy: frozen };
    }
    throw new Error(
      "frozen policy state is unavailable for this process epoch; restart the service to reload policy",
    );
  }

  const result = await loadPolicy(policyPath);
  if (!result.ok) {
    throw new Error(`policy configuration is invalid: ${formatPolicyIssues(result.errors)}`);
  }
  return { kind: "fresh", policy: result.policy };
}

interface ActivationLogFields {
  pluginVersion: string;
  policyVersion: string;
  hooks: string[];
  status: ActivationStatus;
  location: string;
}

function logActivation(fields: ActivationLogFields): void {
  console.info(
    JSON.stringify({
      event: ACTIVATION_EVENT,
      pluginId: PLUGIN_ID,
      pluginVersion: fields.pluginVersion,
      policyVersion: fields.policyVersion,
      hooks: fields.hooks,
      status: fields.status,
      location: fields.location,
    }),
  );
}

function logActivationFailure(fields: {
  pluginVersion: string;
  policyVersion: string | null;
  reason: string;
  location: string;
}): void {
  console.info(
    JSON.stringify({
      event: ACTIVATION_FAILED_EVENT,
      pluginId: PLUGIN_ID,
      pluginVersion: fields.pluginVersion,
      policyVersion: fields.policyVersion,
      status: "unhealthy",
      reason: fields.reason,
      location: fields.location,
    }),
  );
}

function logFrozenPolicy(fields: {
  pluginVersion: string;
  policyVersion: string;
  location: string;
}): void {
  console.info(
    JSON.stringify({
      event: POLICY_FROZEN_EVENT,
      pluginId: PLUGIN_ID,
      pluginVersion: fields.pluginVersion,
      policyVersion: fields.policyVersion,
      location: fields.location,
      message: "policy change frozen until service restart",
    }),
  );
}

function createCleanup(
  statusRegistration: StatusToolRegistration,
  enforcement: RegisteredEnforcementHooks | null,
): Cleanup {
  let cleaned = false;
  return async () => {
    if (cleaned) return;
    cleaned = true;
    if (enforcement !== null) {
      try {
        await enforcement.dispose();
      } catch (error) {
        void error;
      }
    }
    try {
      await statusRegistration.dispose();
    } catch (error) {
      void error;
    }
  };
}

/**
 * Run the full activation sequence for one plugin instance. Exported for
 * unit tests; `Plugin.define` wires it with default options.
 */
export async function activate(
  ctx: PluginContext,
  options: ActivationOptions = {},
): Promise<Cleanup> {
  const storage = toStorageLike(ctx);
  const state = initState(storage);
  const pluginVersion = options.pluginVersion ?? DEFAULT_PLUGIN_VERSION;
  const appVersion = resolveAppVersion(ctx);
  const location = resolveLocation(ctx);
  const policyPath = options.policyPath ?? DEFAULT_POLICY_PATH;
  const loadPolicy = options.loadPolicy ?? loadPolicyFile;
  const epoch = currentProcessEpoch();

  const statusDeps: StatusDeps = {
    pluginVersion,
    appVersion,
    state,
  };

  // Step 2: status tool first. A failure here is a load failure: no status
  // tool, no activation record, no activation success line; propagate so the
  // server log carries the load error.
  let statusRegistration: StatusToolRegistration;
  try {
    statusRegistration = await registerStatusTool(ctx, statusDeps);
  } catch (error) {
    logActivationFailure({
      pluginVersion,
      policyVersion: null,
      reason: `status tool registration failed: ${describeError(error)}`,
      location,
    });
    throw error;
  }

  // Step 3-6: everything after status registration is fail-closed but not
  // fatal to plugin loading. Status stays registered to report unhealthy.
  let enforcement: RegisteredEnforcementHooks | null = null;
  let policyVersion: string | null = null;

  try {
    const resolution = await resolvePolicy({ state, storage, epoch, policyPath, loadPolicy });
    const policy = resolution.policy;
    policyVersion = String(policy.version);

    if (resolution.kind === "fresh") {
      await persistPolicy(storage, policy);
    } else {
      logFrozenPolicy({ pluginVersion, policyVersion, location });
    }

    setPolicyCategories(summarizePolicyCategories(policy));

    if (policy.enforcement === "off") {
      await state.setActivation({
        status: "inactive",
        pluginVersion,
        runtimeVersion: appVersion,
        policyVersion,
        hooks: [],
        reason: ENFORCEMENT_OFF_REASON,
        processEpoch: epoch,
      });
      logActivation({
        pluginVersion,
        policyVersion,
        hooks: [],
        status: "inactive",
        location,
      });
    } else {
      enforcement = await registerEnforcementHooks({
        ctx,
        state,
        policy,
        pluginVersion,
        appVersion,
        location,
      });
      // `active` is recorded only after every enforcement registration succeeded.
      await state.setActivation({
        status: "active",
        pluginVersion,
        runtimeVersion: appVersion,
        policyVersion,
        hooks: enforcement.names,
        reason: null,
        processEpoch: epoch,
      });
      logActivation({
        pluginVersion,
        policyVersion,
        hooks: enforcement.names,
        status: "active",
        location,
      });
    }
  } catch (error) {
    const reason = describeError(error);
    if (enforcement !== null) {
      try {
        await enforcement.dispose();
      } catch (disposeError) {
        void disposeError;
      }
      enforcement = null;
    }
    try {
      await state.setActivation({
        status: "unhealthy",
        pluginVersion,
        runtimeVersion: appVersion,
        policyVersion: policyVersion ?? "",
        hooks: [],
        reason,
        processEpoch: epoch,
      });
    } catch (recordError) {
      logActivationFailure({
        pluginVersion,
        policyVersion,
        reason: `${reason}; additionally failed to record activation state: ${describeError(recordError)}`,
        location,
      });
      return createCleanup(statusRegistration, null);
    }
    logActivationFailure({
      pluginVersion,
      policyVersion,
      reason,
      location,
    });
    return createCleanup(statusRegistration, null);
  }

  return createCleanup(statusRegistration, enforcement);
}

export default Plugin.define({
  id: PLUGIN_ID,
  setup(ctx) {
    return activate(ctx);
  },
});
