/**
 * Pre-execution file-operation enforcement (task 4.1).
 *
 * Registers `tool.hook("execute.before")` through the ordered registry
 * (`addEnforcementHook`). For supported file-modification tools (`write`,
 * `edit`, `patch`) it extracts target paths via `src/targets.ts`, resolves the
 * session working directory from `ctx.session.get({ sessionID })`, evaluates
 * each path with `evaluateFileOperation`, and rejects violations by throwing a
 * `Tool.Error` imported from `@opencode/plugin/promise/tool` (the host-aliased
 * class; never the `@opencode/schema/tool` copy — design D3).
 *
 * Ask-posture contract (shared with `src/permission.ts`):
 * When `evaluateFileOperation` returns `kind: "ask"` (a protected-path rule
 * with `overrideRequired: true`, e.g. the session-relative `.git/` rule), this
 * hook consults `hasRecentEvaluateDecision(sessionID, rawPath)`. That cache is
 * populated by the permission `evaluate` hook (task 4.2) when it produces an
 * `allow` or `ask` decision for the same session + resource (the native
 * permission flow ran and passed, including any user approval). If a recent
 * decision exists, execution proceeds; otherwise the hook fails closed by
 * persisting an `escalated-blocked` violation/event and throwing a `Tool.Error`
 * whose remediation states that explicit approval is required for the rule and
 * target.
 *
 * Other guarantees:
 * - Hard `deny` decisions persist the canonical `{ ruleId, target,
 *   remediation, overrideRequired }` violation record and an
 *   `enforcement.violation` event before throwing.
 * - Allowed tool calls (including cached ask-posture passes) record exactly one
 *   `enforcement.decision` / `allowed` event per tool call (summarized as path
 *   count + first path, never file contents).
 * - Unparseable non-empty patches fail closed with `PATCH_PATH_UNPARSEABLE`;
 *   empty/whitespace patches are no-ops. Session lookup failures fail closed
 *   with `SESSION_DIR_UNRESOLVED`; evaluation exceptions fail closed with
 *   `ENGINE_ERROR`. Any unexpected exception inside the hook becomes an
 *   `ENGINE_ERROR` rejection, never a silent pass.
 * - The event input object is never mutated. The hook performs no repository
 *   scans; it only resolves the configured paths.
 */

import { Error as ToolError } from "@opencode/plugin/promise/tool";
import type { ToolHooks } from "@opencode/plugin/promise/tool";
import type { Context as PluginContext } from "@opencode/plugin/promise/plugin";

import { hasRecentEvaluateDecision } from "./decision-cache.ts";
import {
  addEnforcementHook,
  type EnforcementHookDefinition,
  type HookRegistration,
} from "./hooks.ts";
import {
  ENGINE_ERROR_RULE_ID,
  evaluateFileOperation,
  type DecisionRecord,
  type PolicyConfig,
} from "./policy.ts";
import type { ActivationStatus, StateApi } from "./state.ts";
import { extractFileOpTargets } from "./targets.ts";
import { effectiveSessionBase, toSessionRelativeTarget } from "./paths.ts";

type ExecuteBeforeEvent = ToolHooks["execute.before"];

export const EXECUTE_BEFORE_HOOK_NAME = "tool.execute.before";
export const PATCH_PATH_UNPARSEABLE_RULE_ID = "PATCH_PATH_UNPARSEABLE";
export const SESSION_DIR_UNRESOLVED_RULE_ID = "SESSION_DIR_UNRESOLVED";

const PATCH_PATH_UNPARSEABLE_REMEDIATION =
  "rewrite the patch with explicit `*** Add/Update/Delete File:` headers";
const SESSION_DIR_UNRESOLVED_REMEDIATION = "Resolve the session working directory and retry.";
const ENGINE_ERROR_REMEDIATION =
  "Fix the policy configuration or evaluation error before retrying.";
const UNPARSEABLE_TARGET = "<unparseable patch>";

interface ExecuteBeforeDeps {
  readonly ctx: PluginContext;
  readonly state: StateApi;
  readonly policy: PolicyConfig;
}

interface PendingRejection {
  readonly record: DecisionRecord;
  readonly message: string;
  readonly outcome: "denied" | "escalated-blocked";
  readonly summary: string;
}

interface InspectOutcome {
  readonly rejection: PendingRejection | null;
  readonly operation: string | null;
  readonly paths: readonly string[];
  readonly sessionDir: string | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function describeError(error: unknown): string {
  try {
    if (error instanceof Error && error.message.length > 0) return error.message;
    return String(error);
  } catch {
    return "unknown error";
  }
}

function readEventString(event: unknown, key: string): string {
  try {
    if (typeof event === "object" && event !== null) {
      const value = (event as Record<string, unknown>)[key];
      if (typeof value === "string") return value;
    }
  } catch (error) {
    void error;
  }
  return "";
}

interface SnapshotUpdate {
  readonly sessionId: string;
  readonly lastActivity: string;
  readonly lastTool: string;
  readonly lastEnforcement: string;
  readonly activationStatus?: ActivationStatus;
}

async function readActivationStatus(
  state: StateApi,
): Promise<ActivationStatus | undefined> {
  try {
    const activation = await state.getActivation();
    if (activation === null) return undefined;
    const status = activation.status;
    if (status === "active" || status === "inactive" || status === "unhealthy") {
      return status;
    }
    return undefined;
  } catch (error) {
    void error;
    return undefined;
  }
}

async function upsertSnapshotBestEffort(
  state: StateApi,
  update: SnapshotUpdate,
): Promise<void> {
  try {
    await state.upsertSnapshot({
      sessionId: update.sessionId,
      lastActivity: update.lastActivity,
      lastTool: update.lastTool,
      lastEnforcement: update.lastEnforcement,
      ...(update.activationStatus !== undefined
        ? { activationStatus: update.activationStatus }
        : {}),
    });
  } catch (error) {
    // Snapshot updates are best-effort; never block or fail the operation.
    void error;
  }
}

function formatLastEnforcement(
  effect: "allow" | "ask" | "deny",
  ruleId?: string,
): string {
  const label = ruleId !== undefined && ruleId.length > 0 ? ruleId : "allowed";
  return `${effect} ${label}`;
}

async function recordExecuteBeforeSnapshot(
  state: StateApi,
  event: unknown,
  lastEnforcement: string,
): Promise<void> {
  // Read activation state first (awaited) before the queued upsert; never call
  // getActivation from inside a queued state operation.
  const activationStatus = await readActivationStatus(state);
  await upsertSnapshotBestEffort(state, {
    sessionId: readEventString(event, "sessionID"),
    lastActivity: new Date().toISOString(),
    lastTool: readEventString(event, "tool"),
    lastEnforcement,
    ...(activationStatus !== undefined ? { activationStatus } : {}),
  });
}

function blockedMessage(record: DecisionRecord): string {
  return `Blocked by policy rule "${record.ruleId}" for target "${record.target}": ${record.remediation}`;
}

function metadataFor(record: DecisionRecord): Record<string, string | boolean> {
  return {
    ruleId: record.ruleId,
    target: record.target,
    remediation: record.remediation,
    overrideRequired: record.overrideRequired,
  };
}

function fallbackRecord(
  ruleId: string,
  target: string,
  remediation: string,
  overrideRequired: boolean,
): DecisionRecord {
  return { ruleId, target, remediation, overrideRequired };
}

async function resolveSessionDirectory(
  ctx: PluginContext,
  sessionID: string,
): Promise<string | null> {
  try {
    const session: unknown = await ctx.session.get({ sessionID });
    if (!isRecord(session)) return null;
    const location = session.location;
    if (!isRecord(location)) return null;
    const directory = location.directory;
    if (typeof directory !== "string" || directory.length === 0) return null;
    return effectiveSessionBase({ directory });
  } catch (error) {
    void error;
    return null;
  }
}

async function persistRejection(
  state: StateApi,
  sessionID: string,
  tool: string,
  agent: string,
  rejection: PendingRejection,
  sessionDir: string | null,
): Promise<void> {
  const { record } = rejection;
  try {
    await state.appendViolation({
      ruleId: record.ruleId,
      target: record.target,
      remediation: record.remediation,
      overrideRequired: record.overrideRequired,
      sessionId: sessionID,
      tool,
    });
  } catch (error) {
    // Rejection still proceeds fail-closed even if storage is unavailable.
    void error;
  }
  try {
    await state.appendEvent({
      sessionId: sessionID,
      eventType: "enforcement.violation",
      tool,
      agent,
      ruleId: record.ruleId,
      target: toSessionRelativeTarget(record.target, sessionDir),
      outcome: rejection.outcome,
      summary: rejection.summary,
    });
  } catch (error) {
    void error;
  }
}

async function inspectExecuteBefore(
  event: ExecuteBeforeEvent,
  deps: ExecuteBeforeDeps,
): Promise<InspectOutcome> {
  const extracted = extractFileOpTargets(event.tool, event.input);
  if (extracted === null) {
    return { rejection: null, operation: null, paths: [], sessionDir: null };
  }

  if (extracted.unparseable) {
    const record = fallbackRecord(
      PATCH_PATH_UNPARSEABLE_RULE_ID,
      UNPARSEABLE_TARGET,
      PATCH_PATH_UNPARSEABLE_REMEDIATION,
      false,
    );
    return {
      rejection: {
        record,
        message: blockedMessage(record),
        outcome: "denied",
        summary: `Denied ${event.tool} with unparseable patch headers (${PATCH_PATH_UNPARSEABLE_RULE_ID})`,
      },
      operation: extracted.operation,
      paths: extracted.paths,
      sessionDir: null,
    };
  }

  if (extracted.paths.length === 0) {
    // Empty/whitespace patch: explicit no-op.
    return { rejection: null, operation: null, paths: [], sessionDir: null };
  }

  const sessionDir = await resolveSessionDirectory(deps.ctx, event.sessionID);
  if (sessionDir === null) {
    const target = extracted.paths[0] ?? "";
    const record = fallbackRecord(
      SESSION_DIR_UNRESOLVED_RULE_ID,
      target,
      SESSION_DIR_UNRESOLVED_REMEDIATION,
      false,
    );
    return {
      rejection: {
        record,
        message: blockedMessage(record),
        outcome: "denied",
        summary: `Denied ${extracted.operation} because the session directory could not be resolved (${SESSION_DIR_UNRESOLVED_RULE_ID})`,
      },
      operation: extracted.operation,
      paths: extracted.paths,
      sessionDir: null,
    };
  }

  for (const rawPath of extracted.paths) {
    const decision = evaluateFileOperation(deps.policy, rawPath, sessionDir, extracted.operation);

    if (decision.kind === "allow") {
      continue;
    }

    if (decision.kind === "deny") {
      const record =
        decision.record ??
        fallbackRecord(ENGINE_ERROR_RULE_ID, rawPath, ENGINE_ERROR_REMEDIATION, false);
      const message =
        decision.message !== undefined && decision.message.length > 0
          ? decision.message
          : blockedMessage(record);
      return {
        rejection: {
          record,
          message,
          outcome: "denied",
          summary:
            decision.summary !== undefined && decision.summary.length > 0
              ? decision.summary
              : `Denied ${extracted.operation} by policy rule ${record.ruleId}`,
        },
        operation: extracted.operation,
        paths: extracted.paths,
        sessionDir,
      };
    }

    // `ask` posture (overrideRequired: true): only proceed when the native
    // permission flow recently produced an allow/ask decision for this resource.
    const record =
      decision.record ??
      fallbackRecord(ENGINE_ERROR_RULE_ID, rawPath, ENGINE_ERROR_REMEDIATION, true);
    if (hasRecentEvaluateDecision(event.sessionID, rawPath)) {
      continue;
    }
    const approvalPhrase = `requires explicit approval for rule ${record.ruleId} on ${record.target}`;
    return {
      rejection: {
        record,
        message: `${blockedMessage(record)} (${approvalPhrase})`,
        outcome: "escalated-blocked",
        summary: `Blocked ${extracted.operation} awaiting explicit approval for rule ${record.ruleId}`,
      },
      operation: extracted.operation,
      paths: extracted.paths,
      sessionDir,
    };
  }

  return { rejection: null, operation: extracted.operation, paths: extracted.paths, sessionDir };
}

async function runExecuteBefore(
  event: ExecuteBeforeEvent,
  deps: ExecuteBeforeDeps,
): Promise<void> {
  try {
    const outcome = await inspectExecuteBefore(event, deps);

    if (outcome.rejection !== null) {
      const rejection = outcome.rejection;
      await persistRejection(
        deps.state,
        event.sessionID,
        event.tool,
        readEventString(event, "agent"),
        rejection,
        outcome.sessionDir,
      );
      const effect = rejection.outcome === "escalated-blocked" ? "ask" : "deny";
      await recordExecuteBeforeSnapshot(
        deps.state,
        event,
        formatLastEnforcement(effect, rejection.record.ruleId),
      );
      throw new ToolError({
        message: rejection.message,
        metadata: metadataFor(rejection.record),
      });
    }

    if (outcome.operation !== null && outcome.paths.length > 0) {
      const firstPath = outcome.paths[0] ?? "";
      try {
        await deps.state.appendEvent({
          sessionId: event.sessionID,
          eventType: "enforcement.decision",
          tool: event.tool,
          agent: readEventString(event, "agent"),
          target: toSessionRelativeTarget(firstPath, outcome.sessionDir),
          outcome: "allowed",
          summary: `Allowed ${outcome.operation} of ${outcome.paths.length} path(s): ${firstPath}`,
        });
      } catch (error) {
        // Decision logging is observational; an allowed operation still proceeds.
        void error;
      }
      await recordExecuteBeforeSnapshot(
        deps.state,
        event,
        formatLastEnforcement("allow"),
      );
    }
  } catch (error) {
    if (error instanceof ToolError) {
      throw error;
    }
    // Any unexpected error fails closed with ENGINE_ERROR.
    const detail = describeError(error);
    const target = "";
    const record = fallbackRecord(
      ENGINE_ERROR_RULE_ID,
      target,
      ENGINE_ERROR_REMEDIATION,
      false,
    );
    const rejection: PendingRejection = {
      record,
      message: `${blockedMessage(record)} (${detail})`,
      outcome: "denied",
      summary: `Denied ${readEventString(event, "tool")} after enforcement engine error (${ENGINE_ERROR_RULE_ID})`,
    };
    await persistRejection(
      deps.state,
      readEventString(event, "sessionID"),
      readEventString(event, "tool"),
      readEventString(event, "agent"),
      rejection,
      null,
    );
    await recordExecuteBeforeSnapshot(
      deps.state,
      event,
      formatLastEnforcement("deny", ENGINE_ERROR_RULE_ID),
    );
    throw new ToolError({
      message: rejection.message,
      metadata: metadataFor(record),
    });
  }
}

const executeBeforeHook: EnforcementHookDefinition = {
  name: EXECUTE_BEFORE_HOOK_NAME,
  async register({ ctx, state, policy }): Promise<HookRegistration> {
    const registration = await ctx.tool.hook("execute.before", async (event) => {
      await runExecuteBefore(event, { ctx, state, policy });
    });
    return {
      dispose: () => registration.dispose(),
    };
  },
};

addEnforcementHook(executeBeforeHook);
