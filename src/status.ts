/**
 * Read-only `guardrails_status` tool (design D8, spec execution-observability).
 *
 * Registration happens first during setup, before policy loading and
 * enforcement hook registration (task 2.2), so health stays observable when a
 * later registration or policy load fails. `buildStatusReport` calls only
 * read-only `StateApi` methods (`getActivation`, `listEvents`, `listSnapshots`,
 * `listViolations`, `usage`, `limits`) and never mutates persisted state.
 * Repeated calls over unchanged state produce byte-identical JSON (no clocks,
 * no randomness).
 *
 * Every reported value is projected through an explicit allowlist: versions,
 * activation status + reason, registered hooks, policy category ids/counts,
 * recent violations/events/snapshots/findings, availability warnings, usage
 * counters, and retention limits. Command arguments, prompts, file contents,
 * tool output bodies, credentials, and other payload fields are never exposed.
 *
 * Seams for later tasks:
 * - Task 2.2 calls `registerStatusTool(ctx, deps)` as its first step and keeps
 *   that registration when enforcement registration fails (do not dispose it
 *   with enforcement registrations). It supplies `deps.appVersion` from
 *   `ctx.app.version` and policy categories via `deps.getPolicyCategories` or
 *   `setPolicyCategories(summarizePolicyCategories(policy))`.
 * - Tasks 5.2/5.3 populate availability warnings and recent quality findings
 *   through `setAvailabilityWarnings(...)` / `addAvailabilityWarning(...)` and
 *   `setRecentFindings(...)`, or by passing explicit `getAvailabilityWarnings`
 *   / `getRecentFindings` providers in `StatusDeps` (explicit deps win over the
 *   process-shared registry).
 */

import type {
  ActivationStatus,
  GuardrailEvent,
  SessionSnapshot,
  StateApi,
  StateLimits,
  StateUsage,
  ViolationRecord,
} from "./state.ts";

export const STATUS_TOOL_NAME = "guardrails_status";

export const DEFAULT_RECENT_LIMIT = 20;

const STATUS_TOOL_DESCRIPTION =
  "Read-only guardrails status: activation health and reason, plugin/runtime/policy versions, " +
  "registered hooks, configured policy category ids and counts, recent violations, recent quality " +
  "findings, external-tool availability warnings, usage counters, and retention limits. " +
  "Never exposes prompts, command arguments, or file contents.";

export interface PolicyCategorySummaryEntry {
  count: number;
  ruleIds: string[];
}

/** Configured policy category identifiers and counts only (no patterns/messages/args). */
export interface PolicyCategorySummary {
  protectedPaths: PolicyCategorySummaryEntry;
  shellRules: PolicyCategorySummaryEntry;
  checks: PolicyCategorySummaryEntry;
}

/** Structural source for `summarizePolicyCategories`; accepts a `PolicyConfig`. */
export interface PolicyCategorySource {
  readonly protectedPaths?: readonly unknown[];
  readonly shellRules?: readonly unknown[];
  readonly checks?: readonly unknown[];
}

/** Short quality-check finding summary; allowlisted fields only. */
export interface StatusFinding {
  ruleId: string | null;
  target: string | null;
  outcome: string;
  summary: string;
  timestamp: string | null;
}

export interface StatusFindingInput {
  ruleId?: string | null;
  target?: string | null;
  outcome?: string;
  summary?: string;
  timestamp?: string | null;
}

export interface StatusDeps {
  /** Plugin package version (fallback when no activation record is stored). */
  pluginVersion: string;
  /** OpenCode runtime version observed at registration (`ctx.app.version`). */
  appVersion: string;
  state: StateApi;
  /** Policy categories; falls back to `setPolicyCategories(...)` registry. */
  getPolicyCategories?: () => PolicyCategorySummary | null | undefined;
  /** Availability warnings; falls back to `setAvailabilityWarnings(...)` registry. */
  getAvailabilityWarnings?: () => readonly string[];
  /** Recent quality findings; falls back to `setRecentFindings(...)` registry. */
  getRecentFindings?: () => readonly StatusFindingInput[] | Promise<readonly StatusFindingInput[]>;
  /** Most recent N records listed per collection (default `DEFAULT_RECENT_LIMIT`). */
  recentLimit?: number;
}

export interface StatusReport {
  status: ActivationStatus;
  reason: string | null;
  pluginVersion: string;
  runtimeVersion: string;
  policyVersion: string | null;
  hooks: string[];
  activationUpdatedAt: string | null;
  policyCategories: PolicyCategorySummary;
  recentViolations: ViolationRecord[];
  recentFindings: StatusFinding[];
  recentEvents: GuardrailEvent[];
  recentSnapshots: SessionSnapshot[];
  availabilityWarnings: string[];
  usage: StateUsage;
  limits: StateLimits;
}

/** Minimal structural slice of the plugin context used by the status tool. */
export interface StatusToolDefinition {
  name: string;
  description: string;
  input: { [key: string]: unknown };
  execute: () => Promise<{ content: string }>;
}

export interface StatusToolEditor {
  add(tool: StatusToolDefinition): void;
}

export interface StatusToolRegistration {
  dispose(): Promise<void> | void;
}

export interface StatusToolContext {
  readonly tool: {
    transform(callback: (editor: StatusToolEditor) => void): Promise<StatusToolRegistration>;
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringOrEmpty(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function nullableNonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function normalizeActivationStatus(value: unknown): ActivationStatus {
  return value === "active" || value === "inactive" || value === "unhealthy"
    ? value
    : "unhealthy";
}

function countValue(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : 0;
}

function projectStringArray(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((item): item is string => typeof item === "string" && item.length > 0);
}

function emptyPolicyCategories(): PolicyCategorySummary {
  return {
    protectedPaths: { count: 0, ruleIds: [] },
    shellRules: { count: 0, ruleIds: [] },
    checks: { count: 0, ruleIds: [] },
  };
}

function categoryRuleIds(raw: unknown): string[] {
  if (!isRecord(raw)) return [];
  const ids = raw.ruleIds;
  if (!Array.isArray(ids)) return [];
  return ids.filter((id): id is string => typeof id === "string" && id.length > 0);
}

function projectPolicyCategories(raw: unknown): PolicyCategorySummary {
  if (!isRecord(raw)) return emptyPolicyCategories();
  const projectEntry = (entry: unknown): PolicyCategorySummaryEntry => {
    const ruleIds = categoryRuleIds(entry);
    return { count: ruleIds.length, ruleIds };
  };
  return {
    protectedPaths: projectEntry(raw.protectedPaths),
    shellRules: projectEntry(raw.shellRules),
    checks: projectEntry(raw.checks),
  };
}

/**
 * Summarize a validated policy as category rule ids and counts. Never copies
 * rule patterns, prefixes, messages, or command argument arrays.
 */
export function summarizePolicyCategories(policy: PolicyCategorySource): PolicyCategorySummary {
  const ids = (entries: readonly unknown[] | undefined): string[] => {
    if (!Array.isArray(entries)) return [];
    const result: string[] = [];
    for (const entry of entries) {
      if (!isRecord(entry)) continue;
      const id = entry.id;
      if (typeof id === "string" && id.length > 0) result.push(id);
    }
    return result;
  };
  const protectedPathIds = ids(policy.protectedPaths);
  const shellRuleIds = ids(policy.shellRules);
  const checkIds = ids(policy.checks);
  return {
    protectedPaths: { count: protectedPathIds.length, ruleIds: protectedPathIds },
    shellRules: { count: shellRuleIds.length, ruleIds: shellRuleIds },
    checks: { count: checkIds.length, ruleIds: checkIds },
  };
}

interface StoredStatusSources {
  availabilityWarnings: string[];
  recentFindings: StatusFinding[];
  policyCategories: PolicyCategorySummary | null;
}

const STATUS_SOURCES_KEY = Symbol.for("opencode-guardrails.status.sources.v1");

function isStoredStatusSources(value: unknown): value is StoredStatusSources {
  if (!isRecord(value)) return false;
  return (
    Array.isArray(value.availabilityWarnings) &&
    Array.isArray(value.recentFindings) &&
    (value.policyCategories === null || isRecord(value.policyCategories))
  );
}

function getStatusStore(): StoredStatusSources {
  const holder = globalThis as unknown as Record<symbol, unknown>;
  const existing = holder[STATUS_SOURCES_KEY];
  if (isStoredStatusSources(existing)) return existing;
  const created: StoredStatusSources = {
    availabilityWarnings: [],
    recentFindings: [],
    policyCategories: null,
  };
  holder[STATUS_SOURCES_KEY] = created;
  return created;
}

/** Replace the availability warnings reported by `guardrails_status`. */
export function setAvailabilityWarnings(warnings: readonly string[]): void {
  getStatusStore().availabilityWarnings = projectStringArray(warnings);
}

/** Append one availability warning (deduplicated) for `guardrails_status`. */
export function addAvailabilityWarning(warning: string): void {
  if (typeof warning !== "string") return;
  const text = warning.trim();
  if (text.length === 0) return;
  const store = getStatusStore();
  if (!store.availabilityWarnings.includes(text)) store.availabilityWarnings.push(text);
}

/** Replace the recent quality-check findings reported by `guardrails_status`. */
export function setRecentFindings(findings: readonly StatusFindingInput[]): void {
  const sanitized: StatusFinding[] = [];
  if (Array.isArray(findings)) {
    for (const finding of findings) {
      const projected = projectFinding(finding);
      if (projected !== null) sanitized.push(projected);
    }
  }
  getStatusStore().recentFindings = sanitized;
}

/** Replace the policy category summary reported by `guardrails_status`. */
export function setPolicyCategories(categories: PolicyCategorySummary | null): void {
  getStatusStore().policyCategories =
    categories === null ? null : projectPolicyCategories(categories);
}

/** Clear process-shared status sources between tests. */
export function resetStatusSources(): void {
  const holder = globalThis as unknown as Record<symbol, unknown>;
  delete holder[STATUS_SOURCES_KEY];
}

function projectFinding(raw: unknown): StatusFinding | null {
  if (!isRecord(raw)) return null;
  const ruleId = nullableNonEmptyString(raw.ruleId);
  const target = nullableNonEmptyString(raw.target);
  const outcome = stringOrEmpty(raw.outcome);
  const summary = stringOrEmpty(raw.summary);
  const timestamp = nullableNonEmptyString(raw.timestamp);
  if (
    ruleId === null &&
    target === null &&
    outcome.length === 0 &&
    summary.length === 0 &&
    timestamp === null
  ) {
    return null;
  }
  return { ruleId, target, outcome, summary, timestamp };
}

interface ActivationSummary {
  status: ActivationStatus;
  reason: string | null;
  pluginVersion: string;
  runtimeVersion: string;
  policyVersion: string;
  hooks: string[];
  updatedAt: string;
}

function projectActivation(raw: unknown): ActivationSummary | null {
  if (!isRecord(raw)) return null;
  const hooks = Array.isArray(raw.hooks)
    ? raw.hooks.filter((hook): hook is string => typeof hook === "string")
    : [];
  return {
    status: normalizeActivationStatus(raw.status),
    reason: nullableNonEmptyString(raw.reason),
    pluginVersion: stringOrEmpty(raw.pluginVersion),
    runtimeVersion: stringOrEmpty(raw.runtimeVersion),
    policyVersion: stringOrEmpty(raw.policyVersion),
    hooks,
    updatedAt: stringOrEmpty(raw.updatedAt),
  };
}

function projectEvent(raw: unknown): GuardrailEvent | null {
  if (!isRecord(raw)) return null;
  const event: GuardrailEvent = {
    timestamp: stringOrEmpty(raw.timestamp),
    sessionId: stringOrEmpty(raw.sessionId),
    eventType: stringOrEmpty(raw.eventType),
    tool: stringOrEmpty(raw.tool),
    agent: stringOrEmpty(raw.agent),
    outcome: stringOrEmpty(raw.outcome),
    summary: stringOrEmpty(raw.summary),
  };
  if (typeof raw.id === "string") event.id = raw.id;
  if (typeof raw.ruleId === "string") event.ruleId = raw.ruleId;
  if (typeof raw.target === "string") event.target = raw.target;
  return event;
}

function projectViolation(raw: unknown): ViolationRecord | null {
  if (!isRecord(raw)) return null;
  return {
    ruleId: stringOrEmpty(raw.ruleId),
    target: stringOrEmpty(raw.target),
    remediation: stringOrEmpty(raw.remediation),
    overrideRequired: raw.overrideRequired === true,
    timestamp: stringOrEmpty(raw.timestamp),
    sessionId: stringOrEmpty(raw.sessionId),
    tool: stringOrEmpty(raw.tool),
  };
}

function projectSnapshot(raw: unknown): SessionSnapshot | null {
  if (!isRecord(raw)) return null;
  const sessionId = stringOrEmpty(raw.sessionId);
  if (sessionId.length === 0) return null;
  return {
    sessionId,
    lastActivity: stringOrEmpty(raw.lastActivity),
    activationStatus: normalizeActivationStatus(raw.activationStatus),
    lastTool: nullableNonEmptyString(raw.lastTool),
    lastEnforcement: nullableNonEmptyString(raw.lastEnforcement),
    lastCheckOutcome: nullableNonEmptyString(raw.lastCheckOutcome),
    warnings: projectStringArray(raw.warnings),
  };
}

function projectUsage(raw: unknown): StateUsage {
  const record = isRecord(raw) ? raw : {};
  return {
    eventCount: countValue(record.eventCount),
    eventBytes: countValue(record.eventBytes),
    snapshotCount: countValue(record.snapshotCount),
    violationCount: countValue(record.violationCount),
    violationBytes: countValue(record.violationBytes),
  };
}

function projectLimits(raw: unknown): StateLimits {
  const record = isRecord(raw) ? raw : {};
  return {
    maxEvents: countValue(record.maxEvents),
    maxEventBytes: countValue(record.maxEventBytes),
    maxSnapshots: countValue(record.maxSnapshots),
    snapshotTtlMs: countValue(record.snapshotTtlMs),
    maxViolations: countValue(record.maxViolations),
    maxViolationBytes: countValue(record.maxViolationBytes),
  };
}

function projectArray<T>(raw: unknown, project: (item: unknown) => T | null): T[] {
  if (!Array.isArray(raw)) return [];
  const result: T[] = [];
  for (const item of raw) {
    const projected = project(item);
    if (projected !== null) result.push(projected);
  }
  return result;
}

function takeLast<T>(items: T[], limit: number): T[] {
  if (limit <= 0) return [];
  return items.slice(-limit);
}

function takeFirst<T>(items: T[], limit: number): T[] {
  if (limit <= 0) return [];
  return items.slice(0, limit);
}

function resolveRecentLimit(value: number | undefined): number {
  if (value === undefined) return DEFAULT_RECENT_LIMIT;
  return Number.isInteger(value) && value >= 0 ? value : DEFAULT_RECENT_LIMIT;
}

function resolvePolicyCategories(deps: StatusDeps): PolicyCategorySummary {
  const provider = deps.getPolicyCategories;
  if (provider !== undefined) return projectPolicyCategories(provider());
  const stored = getStatusStore().policyCategories;
  return stored === null ? emptyPolicyCategories() : projectPolicyCategories(stored);
}

function resolveAvailabilityWarnings(deps: StatusDeps): string[] {
  const raw =
    deps.getAvailabilityWarnings !== undefined
      ? deps.getAvailabilityWarnings()
      : getStatusStore().availabilityWarnings;
  return projectStringArray(raw);
}

async function resolveRecentFindings(deps: StatusDeps, limit: number): Promise<StatusFinding[]> {
  const raw =
    deps.getRecentFindings !== undefined
      ? await deps.getRecentFindings()
      : getStatusStore().recentFindings;
  return takeLast(projectArray(raw, projectFinding), limit);
}

/**
 * Build a read-only status report. Calls only read methods on `deps.state`
 * (`getActivation`, `listViolations`, `listEvents`, `listSnapshots`, `usage`,
 * `limits`). Never calls mutating methods (`appendEvent`, `appendViolation`,
 * `upsertSnapshot`, `setActivation`, `updateActivation`, `runMaintenance`).
 */
export async function buildStatusReport(deps: StatusDeps): Promise<StatusReport> {
  const limit = resolveRecentLimit(deps.recentLimit);
  const state = deps.state;
  const [rawActivation, rawViolations, rawEvents, rawSnapshots, rawUsage, findings] =
    await Promise.all([
      state.getActivation(),
      state.listViolations({ limit }),
      state.listEvents({ limit }),
      state.listSnapshots(),
      state.usage(),
      resolveRecentFindings(deps, limit),
    ]);
  const rawLimits = state.limits();

  const activation = projectActivation(rawActivation);
  const status: ActivationStatus = activation === null ? "unhealthy" : activation.status;
  let reason: string | null = activation === null ? null : activation.reason;
  if (activation === null) {
    reason = "activation state has not been recorded";
  } else if (status === "unhealthy" && (reason === null || reason.length === 0)) {
    reason = "activation unhealthy without a recorded reason";
  }

  const pluginVersion =
    activation !== null && activation.pluginVersion.length > 0
      ? activation.pluginVersion
      : deps.pluginVersion;
  const runtimeVersion =
    activation !== null && activation.runtimeVersion.length > 0
      ? activation.runtimeVersion
      : deps.appVersion;
  const policyVersion =
    activation !== null && activation.policyVersion.length > 0 ? activation.policyVersion : null;

  return {
    status,
    reason,
    pluginVersion,
    runtimeVersion,
    policyVersion,
    hooks: activation === null ? [] : [...activation.hooks],
    activationUpdatedAt:
      activation !== null && activation.updatedAt.length > 0 ? activation.updatedAt : null,
    policyCategories: resolvePolicyCategories(deps),
    recentViolations: takeLast(projectArray(rawViolations, projectViolation), limit),
    recentFindings: findings,
    recentEvents: takeLast(projectArray(rawEvents, projectEvent), limit),
    recentSnapshots: takeFirst(projectArray(rawSnapshots, projectSnapshot), limit),
    availabilityWarnings: resolveAvailabilityWarnings(deps),
    usage: projectUsage(rawUsage),
    limits: projectLimits(rawLimits),
  };
}

/** Construct the `guardrails_status` native tool definition from injected deps. */
export function createStatusTool(deps: StatusDeps): StatusToolDefinition {
  return {
    name: STATUS_TOOL_NAME,
    description: STATUS_TOOL_DESCRIPTION,
    input: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: async () => {
      const report = await buildStatusReport(deps);
      return { content: JSON.stringify(report) };
    },
  };
}

/**
 * Register the read-only `guardrails_status` tool through `ctx.tool.transform`.
 * Intended to be called first during setup; the returned registration retains
 * status availability and must not be disposed with enforcement registrations
 * when a later activation step fails (task 2.2).
 */
export async function registerStatusTool(
  ctx: StatusToolContext,
  deps: StatusDeps,
): Promise<StatusToolRegistration> {
  return ctx.tool.transform((editor) => {
    editor.add(createStatusTool(deps));
  });
}
