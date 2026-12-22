/**
 * Permission evaluation enforcement (tasks 4.2 and 4.3).
 *
 * Registers ONE hook through the ordered registry (`addEnforcementHook`) under
 * the name `permission.evaluate`. It handles both permission-action classes:
 *
 * 1. Shell actions (`event.action === "shell"`; probe-verified shape): the
 *    `evaluate` hook delivers `resources` as an array of parsed command
 *    segments. Configured `policy.shellRules` are matched against every
 *    segment (primary) and, when more than one segment exists, against the
 *    space-joined command as a fallback for patterns split by segmentation
 *    (design D7). Deny precedence applies across all candidates: any matching
 *    `deny` rule yields `effect: "deny"`; otherwise the first matching `ask`
 *    rule yields `effect: "ask"`; otherwise the native effect is untouched.
 *    On a match the hook sets `event.message` to the rule message, records an
 *    `enforcement.decision` event, and persists a violation record whose
 *    `target` is ONLY the matched candidate's leading executable basename —
 *    never the full command (no complete tool-argument retention). No
 *    `shell.hook` registration of any kind is made (design D2).
 *
 * 2. File-operation actions (non-shell): write-class actions detected by
 *    action name (`write|edit|patch|create|update|delete|remove|move|rename|
 *    save|apply`, case-insensitive) are evaluated for path-like resources
 *    (containing `/`, starting with `.` or `~`) against `protectedPaths` using
 *    the session working directory from `ctx.session.get({ sessionID })`.
 *    `deny` sets `effect: "deny"` with the rule message (which carries the
 *    remediation); `ask` sets `effect: "ask"` with the rule message; `allow`
 *    leaves the native effect untouched. Resolution failures and an
 *    unavailable session directory fail closed (`deny`, `PATH_UNRESOLVED`
 *    remediation). Read-class actions and non-path resources are untouched:
 *    the approved rule matrix targets writes only, so no read enforcement is
 *    invented here.
 *
 * Ask-posture contract (shared with `src/enforce.ts`): for every evaluated
 * file-operation resource the hook records the effective decision via
 * `recordEvaluateDecision(sessionID, resource, effectiveEffect)` — including
 * deny decisions for inspection and allow-through decisions where the native
 * effect is left unchanged — so task 4.1's execute.before hook can distinguish
 * a protected-path rule with `overrideRequired: true` that went through the
 * native permission flow from one that did not. A stored `deny` never unlocks
 * pre-execution enforcement (`hasRecentEvaluateDecision` accepts only `allow`
 * or `ask`).
 *
 * Explicit native denials are respected: the evaluate hook is not invoked for
 * them (probe row (b)), and if an event already carries `effect: "deny"` this
 * hook returns immediately without recording a duplicate decision.
 *
 * Structured events are recorded for every deny/ask this hook sets; untouched
 * allows are not recorded as events here (task 4.1 records its own allow
 * decision events). Evaluation exceptions fail closed with an `ENGINE_ERROR`
 * deny and a persisted error record.
 */

import path from "node:path";

import type { PermissionEvaluation } from "@opencode/plugin/promise/permission";
import type { Context as PluginContext } from "@opencode/plugin/promise/plugin";

import { recordEvaluateDecision } from "./decision-cache.ts";
import {
  addEnforcementHook,
  type EnforcementHookDefinition,
  type HookRegistration,
} from "./hooks.ts";
import {
  ENGINE_ERROR_RULE_ID,
  PATH_UNRESOLVED_RULE_ID,
  evaluateFileOperation,
  evaluateShellCommand,
  type DecisionRecord,
  type EvaluationDecision,
  type FileOperationKind,
  type PolicyConfig,
  type ShellRule,
} from "./policy.ts";
import type { ActivationStatus, StateApi } from "./state.ts";
import { effectiveSessionBase, toSessionRelativeTarget } from "./paths.ts";

export const PERMISSION_EVALUATE_HOOK_NAME = "permission.evaluate";

const PATH_UNRESOLVED_REMEDIATION =
  "Resolve the path to a real location inside the session directory.";
const ENGINE_ERROR_REMEDIATION =
  "Fix the policy configuration or evaluation error before retrying.";

const WRITE_CLASS_ACTION = /write|edit|patch|create|update|delete|remove|move|rename|save|apply/i;

interface EvaluateDeps {
  readonly ctx: PluginContext;
  readonly state: StateApi;
  readonly policy: PolicyConfig;
}

interface ShellDecisionMatch {
  readonly effect: "deny" | "ask";
  readonly decision: EvaluationDecision;
  readonly candidate: string;
}

interface PersistDecisionInput {
  readonly sessionID: string;
  readonly agent: string;
  readonly action: string;
  readonly effect: "deny" | "ask";
  readonly record: DecisionRecord;
  readonly summary: string;
  /** Session-relative event target when resolvable inside the session; canonical record keeps absolute. */
  readonly eventTarget?: string;
}

interface DecisionSummary {
  readonly effect: "allow" | "ask" | "deny";
  readonly ruleId?: string;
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

function formatLastEnforcement(effect: "allow" | "ask" | "deny", ruleId?: string): string {
  const label = ruleId !== undefined && ruleId.length > 0 ? ruleId : "allowed";
  return `${effect} ${label}`;
}

async function recordPermissionSnapshot(
  state: StateApi,
  event: unknown,
  action: string,
  summary: DecisionSummary,
): Promise<void> {
  // Read activation state first (awaited) before the queued upsert; never call
  // getActivation from inside a queued state operation.
  const activationStatus = await readActivationStatus(state);
  await upsertSnapshotBestEffort(state, {
    sessionId: readEventString(event, "sessionID"),
    lastActivity: new Date().toISOString(),
    lastTool: action,
    lastEnforcement: formatLastEnforcement(summary.effect, summary.ruleId),
    ...(activationStatus !== undefined ? { activationStatus } : {}),
  });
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

function readEventField(event: unknown, key: string): unknown {
  try {
    if (typeof event === "object" && event !== null) {
      const value = (event as Record<string, unknown>)[key];
      return value;
    }
  } catch (error) {
    void error;
  }
  return undefined;
}

function readEventString(event: unknown, key: string): string {
  const value = readEventField(event, key);
  return typeof value === "string" ? value : "";
}

function readResources(event: unknown): string[] {
  const value = readEventField(event, "resources");
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === "string");
}

function looksLikePath(resource: string): boolean {
  if (resource.length === 0) return false;
  return (
    resource.includes("/") || resource.startsWith(".") || resource.startsWith("~")
  );
}

function operationForAction(action: string): FileOperationKind {
  if (/patch/i.test(action)) return "patch";
  if (/edit/i.test(action)) return "edit";
  return "write";
}

function buildShellCandidates(resources: readonly string[]): string[] {
  const segments: string[] = [];
  for (const resource of resources) {
    if (resource.length > 0) segments.push(resource);
  }
  const candidates = [...segments];
  if (segments.length > 1) {
    candidates.push(segments.join(" "));
  }
  return candidates;
}

/** Leading executable token only; full command and arguments are never retained. */
function leadingExecutable(candidate: string): string {
  const trimmed = candidate.trim();
  if (trimmed.length === 0) return "";
  const firstToken = trimmed.split(/\s+/, 1)[0] ?? "";
  let token = firstToken;
  const quote = token[0];
  if ((quote === '"' || quote === "'") && token.length > 1) {
    const close = token.indexOf(quote, 1);
    token = close === -1 ? token.slice(1) : token.slice(1, close);
  }
  const base = path.posix.basename(token);
  return base.length > 0 && base !== "/" && base !== "." ? base : token;
}

function makeShellPolicy(shellRules: ShellRule[]): PolicyConfig {
  return {
    version: 1,
    enforcement: "on",
    protectedPaths: [],
    shellRules,
    checks: [],
  };
}

async function resolveSessionDirectory(
  ctx: PluginContext,
  sessionID: string,
): Promise<string | null> {
  if (sessionID.length === 0) return null;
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

async function persistPermissionDecision(
  state: StateApi,
  input: PersistDecisionInput,
): Promise<void> {
  const { sessionID, agent, action, effect, record, summary } = input;
  const eventTarget = input.eventTarget ?? record.target;
  try {
    await state.appendViolation({
      ruleId: record.ruleId,
      target: record.target,
      remediation: record.remediation,
      overrideRequired: record.overrideRequired,
      sessionId: sessionID,
      tool: action,
    });
  } catch (error) {
    // The permission effect is still applied fail-closed if storage is down.
    void error;
  }
  try {
    await state.appendEvent({
      sessionId: sessionID,
      eventType: "enforcement.decision",
      tool: action,
      agent,
      ruleId: record.ruleId,
      target: eventTarget,
      outcome: effect === "deny" ? "denied" : "escalated",
      summary,
    });
  } catch (error) {
    void error;
  }
}

async function handleShellEvaluate(
  event: PermissionEvaluation,
  action: string,
  deps: EvaluateDeps,
): Promise<DecisionSummary | null> {
  const candidates = buildShellCandidates(readResources(event));
  if (candidates.length === 0) return null;

  // Read the rule list once (a throwing getter fails closed via the caller).
  const rawRules: unknown = deps.policy.shellRules;
  if (!Array.isArray(rawRules)) {
    throw new TypeError("policy.shellRules must be an array");
  }
  const entries: unknown[] = rawRules;
  const denyRules = entries.filter(
    (rule) => isRecord(rule) && rule.effect === "deny",
  ) as ShellRule[];
  const askRules = entries.filter(
    (rule) => isRecord(rule) && rule.effect === "ask",
  ) as ShellRule[];
  const denyPolicy = makeShellPolicy(denyRules);
  const askPolicy = makeShellPolicy(askRules);

  // Deny precedence: scan every candidate (segments + joined fallback) first.
  let match: ShellDecisionMatch | null = null;
  for (const candidate of candidates) {
    const decision = evaluateShellCommand(denyPolicy, candidate);
    if (decision.kind === "deny") {
      match = { effect: "deny", decision, candidate };
      break;
    }
  }
  if (match === null) {
    for (const candidate of candidates) {
      const decision = evaluateShellCommand(askPolicy, candidate);
      if (decision.kind === "ask") {
        match = { effect: "ask", decision, candidate };
        break;
      }
      if (decision.kind === "deny") {
        // Engine error path during ask scanning still fails closed.
        match = { effect: "deny", decision, candidate };
        break;
      }
    }
  }
  if (match === null) {
    return { effect: event.effect === "ask" ? "ask" : "allow" };
  }

  const decisionRecord: DecisionRecord = match.decision.record ?? {
    ruleId: ENGINE_ERROR_RULE_ID,
    target: "",
    remediation: ENGINE_ERROR_REMEDIATION,
    overrideRequired: match.effect !== "deny",
  };
  const executable = leadingExecutable(match.candidate);
  const violationRecord: DecisionRecord = {
    ruleId: decisionRecord.ruleId,
    target: executable,
    remediation: decisionRecord.remediation,
    overrideRequired: decisionRecord.overrideRequired,
  };

  event.effect = match.effect;
  event.message =
    match.decision.message !== undefined && match.decision.message.length > 0
      ? match.decision.message
      : match.effect === "deny"
        ? `Blocked by policy rule "${decisionRecord.ruleId}"`
        : `Escalation required by policy rule "${decisionRecord.ruleId}"`;

  await persistPermissionDecision(deps.state, {
    sessionID: readEventString(event, "sessionID"),
    agent: readEventString(event, "agent"),
    action,
    effect: match.effect,
    record: violationRecord,
    summary: `${match.effect === "deny" ? "Denied" : "Escalated"} shell command matching rule ${decisionRecord.ruleId}`,
  });
  return { effect: match.effect, ruleId: decisionRecord.ruleId };
}

async function handleFileEvaluate(
  event: PermissionEvaluation,
  action: string,
  deps: EvaluateDeps,
): Promise<DecisionSummary | null> {
  const resources = readResources(event).filter((resource) => looksLikePath(resource));
  if (resources.length === 0) return null;

  const sessionID = readEventString(event, "sessionID");
  const agent = readEventString(event, "agent");
  const operation = operationForAction(action);
  const sessionDir = await resolveSessionDirectory(deps.ctx, sessionID);

  if (sessionDir === null) {
    const first = resources[0] ?? "";
    const record: DecisionRecord = {
      ruleId: PATH_UNRESOLVED_RULE_ID,
      target: first,
      remediation: PATH_UNRESOLVED_REMEDIATION,
      overrideRequired: false,
    };
    event.effect = "deny";
    event.message = `Blocked by policy rule "${PATH_UNRESOLVED_RULE_ID}" for target "${first}": ${PATH_UNRESOLVED_REMEDIATION} (session working directory unavailable)`;
    for (const resource of resources) {
      recordEvaluateDecision(sessionID, resource, "deny");
    }
    await persistPermissionDecision(deps.state, {
      sessionID,
      agent,
      action,
      effect: "deny",
      record,
      summary: `Denied ${action} with unresolved session directory (${PATH_UNRESOLVED_RULE_ID})`,
    });
    return { effect: "deny", ruleId: PATH_UNRESOLVED_RULE_ID };
  }

  let denyDecision: EvaluationDecision | null = null;
  let askDecision: EvaluationDecision | null = null;
  let deniedResource = "";
  const evaluated: string[] = [];

  for (const resource of resources) {
    evaluated.push(resource);
    const decision = evaluateFileOperation(deps.policy, resource, sessionDir, operation);
    if (decision.kind === "deny" && denyDecision === null) {
      denyDecision = decision;
      deniedResource = resource;
    } else if (decision.kind === "ask" && askDecision === null) {
      askDecision = decision;
    }
  }

  if (denyDecision !== null) {
    const record: DecisionRecord = denyDecision.record ?? {
      ruleId: ENGINE_ERROR_RULE_ID,
      target: deniedResource,
      remediation: ENGINE_ERROR_REMEDIATION,
      overrideRequired: false,
    };
    const message =
      denyDecision.message !== undefined && denyDecision.message.length > 0
        ? denyDecision.message
        : `Blocked by policy rule "${record.ruleId}" for target "${record.target}": ${record.remediation}`;
    event.effect = "deny";
    event.message = message;
    for (const resource of evaluated) {
      recordEvaluateDecision(sessionID, resource, "deny");
    }
    await persistPermissionDecision(deps.state, {
      sessionID,
      agent,
      action,
      effect: "deny",
      record,
      eventTarget: toSessionRelativeTarget(record.target, sessionDir),
      summary:
        denyDecision.summary !== undefined && denyDecision.summary.length > 0
          ? denyDecision.summary
          : `Denied ${action} by policy rule ${record.ruleId}`,
    });
    return { effect: "deny", ruleId: record.ruleId };
  }

  if (askDecision !== null) {
    const record: DecisionRecord = askDecision.record ?? {
      ruleId: ENGINE_ERROR_RULE_ID,
      target: evaluated[0] ?? "",
      remediation: ENGINE_ERROR_REMEDIATION,
      overrideRequired: true,
    };
    const message =
      askDecision.message !== undefined && askDecision.message.length > 0
        ? askDecision.message
        : `Escalation required by policy rule "${record.ruleId}" for target "${record.target}": ${record.remediation}`;
    event.effect = "ask";
    event.message = message;
    for (const resource of evaluated) {
      recordEvaluateDecision(sessionID, resource, "ask");
    }
    await persistPermissionDecision(deps.state, {
      sessionID,
      agent,
      action,
      effect: "ask",
      record,
      eventTarget: toSessionRelativeTarget(record.target, sessionDir),
      summary:
        askDecision.summary !== undefined && askDecision.summary.length > 0
          ? askDecision.summary
          : `Escalated ${action} by policy rule ${record.ruleId}`,
    });
    return { effect: "ask", ruleId: record.ruleId };
  }

  // All resources allowed: leave the native effect untouched, but record the
  // effective decision so task 4.1's ask-posture check can consult it.
  const effective: "allow" | "ask" = event.effect === "ask" ? "ask" : "allow";
  for (const resource of evaluated) {
    recordEvaluateDecision(sessionID, resource, effective);
  }
  return { effect: effective };
}

function failClosedTarget(action: string, resources: readonly string[]): string {
  const first = resources.find((resource) => resource.length > 0) ?? "";
  if (action === "shell") return leadingExecutable(first);
  const pathLike = resources.find((resource) => looksLikePath(resource));
  return pathLike ?? first;
}

async function handleEvaluate(
  event: PermissionEvaluation,
  deps: EvaluateDeps,
): Promise<void> {
  // Explicit native denials are respected and never recorded as our decision.
  if (event.effect === "deny") return;

  const action = readEventString(event, "action");
  try {
    let summary: DecisionSummary | null = null;
    if (action === "shell") {
      summary = await handleShellEvaluate(event, action, deps);
    } else if (action.length > 0 && WRITE_CLASS_ACTION.test(action)) {
      summary = await handleFileEvaluate(event, action, deps);
    }
    if (summary !== null) {
      await recordPermissionSnapshot(deps.state, event, action, summary);
    }
  } catch (error) {
    const detail = describeError(error);
    const resources = readResources(event);
    const target = failClosedTarget(action, resources);
    const record: DecisionRecord = {
      ruleId: ENGINE_ERROR_RULE_ID,
      target,
      remediation: ENGINE_ERROR_REMEDIATION,
      overrideRequired: false,
    };
    event.effect = "deny";
    event.message = `Blocked by policy rule "${ENGINE_ERROR_RULE_ID}" for target "${target}": ${ENGINE_ERROR_REMEDIATION} (${detail})`;
    await persistPermissionDecision(deps.state, {
      sessionID: readEventString(event, "sessionID"),
      agent: readEventString(event, "agent"),
      action,
      effect: "deny",
      record,
      summary: `Denied ${action} after permission evaluation error (${ENGINE_ERROR_RULE_ID})`,
    });
    await recordPermissionSnapshot(deps.state, event, action, {
      effect: "deny",
      ruleId: ENGINE_ERROR_RULE_ID,
    });
  }
}

const permissionEvaluateHook: EnforcementHookDefinition = {
  name: PERMISSION_EVALUATE_HOOK_NAME,
  async register({ ctx, state, policy }): Promise<HookRegistration> {
    const registration = await ctx.permission.hook("evaluate", async (event) => {
      await handleEvaluate(event, { ctx, state, policy });
    });
    return {
      dispose: () => registration.dispose(),
    };
  },
};

addEnforcementHook(permissionEvaluateHook);
