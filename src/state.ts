/**
 * Bounded persistent operational state for the guardrails plugin.
 *
 * Storage reality (probe row (g)): the host `ctx.storage` is a shared SQLite `kv`
 * table with `get`/`set` only — no atomic read-modify-write and no cross-instance
 * locking. One server process can host several plugin instances (one per active
 * location) that all share storage and `globalThis`. Coordination therefore uses a
 * process-wide singleton stored under `Symbol.for("opencode-guardrails.state.v1")`
 * on `globalThis`:
 *
 * 1. Every mutation runs through one promise queue on that singleton, so all
 *    read-modify-write cycles in the process are serialized (including across
 *    plugin instances and module reloads).
 * 2. Every stored payload carries a monotonic `version` (plus an internal write
 *    token) and writes are verified by reading back; a mismatch retries the
 *    mutation against fresh state a bounded number of times as a second line of
 *    defense for cross-restart/interleaving writers.
 *
 * Event ordering rule: accepted events are kept sorted ascending by timestamp
 * (stable for equal timestamps). Out-of-order submissions are accepted and listed
 * chronologically; eviction always removes the chronologically oldest records
 * first. An event whose own serialized size exceeds the byte limit cannot fit and
 * is evicted immediately.
 *
 * `listEvents` / `listViolations` return records chronological ascending (oldest
 * first); a `limit` returns the most recent N in chronological order.
 * `listSnapshots` returns snapshots newest-last-activity first.
 *
 * Dedupe: `appendEvent` accepts an optional non-empty `id`; if a retained event
 * already has that id the submission is ignored (`appended: false`). The id is
 * persisted on the stored event (the only field beyond the brief §7 event
 * schema) so dedupe still works after a restart. The dedupe window is the
 * retained ring, which is what survives restarts.
 *
 * Process epoch: the D7 policy-freeze marker (pid + start marker) is folded into
 * the `state/activation` record as `processEpoch`; `currentProcessEpoch()` returns
 * the stable marker for the current process so setup can compare it against the
 * persisted activation record.
 *
 * Minimal-metadata filter: every record is reconstructed through an explicit
 * field allowlist (`sanitizeEventInput`, `sanitizeViolationInput`,
 * `sanitizeSnapshotInput`, `sanitizeActivationInput`) so extra fields — prompts,
 * tool args, outputs, file contents, secrets — are never persisted.
 */

import { Buffer } from "node:buffer";

export const STATE_KEYS = {
  activation: "state/activation",
  events: "state/events",
  snapshots: "state/snapshots",
  violations: "state/violations",
} as const;

export interface StateLimits {
  maxEvents: number;
  maxEventBytes: number;
  maxSnapshots: number;
  snapshotTtlMs: number;
  maxViolations: number;
  maxViolationBytes: number;
}

/** Spec defaults; tests may override any subset through `StateOptions.limits`. */
export const DEFAULT_STATE_LIMITS: Readonly<StateLimits> = Object.freeze({
  maxEvents: 512,
  maxEventBytes: 1024 * 1024,
  maxSnapshots: 64,
  snapshotTtlMs: 7 * 24 * 60 * 60 * 1000,
  maxViolations: 128,
  maxViolationBytes: 256 * 1024,
});

export const DEFAULT_MAX_CONFLICT_RETRIES = 3;

export interface StorageLike {
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
}

export interface StateOptions {
  limits?: Partial<StateLimits>;
  now?: () => number;
  maxConflictRetries?: number;
}

export type ActivationStatus = "active" | "inactive" | "unhealthy";

export interface ProcessEpoch {
  pid: number;
  startedAt: string;
}

export interface GuardrailEvent {
  id?: string;
  timestamp: string;
  sessionId: string;
  eventType: string;
  tool: string;
  agent: string;
  ruleId?: string;
  target?: string;
  outcome: string;
  summary: string;
}

export interface GuardrailEventInput {
  id?: string;
  timestamp?: string;
  sessionId: string;
  eventType: string;
  tool: string;
  agent: string;
  ruleId?: string;
  target?: string;
  outcome: string;
  summary: string;
  [key: string]: unknown;
}

export interface ViolationRecord {
  ruleId: string;
  target: string;
  remediation: string;
  overrideRequired: boolean;
  timestamp: string;
  sessionId: string;
  tool: string;
}

export interface ViolationRecordInput {
  ruleId: string;
  target: string;
  remediation: string;
  overrideRequired: boolean;
  timestamp?: string;
  sessionId: string;
  tool: string;
  [key: string]: unknown;
}

export interface SessionSnapshot {
  sessionId: string;
  lastActivity: string;
  activationStatus: ActivationStatus;
  lastTool: string | null;
  lastEnforcement: string | null;
  lastCheckOutcome: string | null;
  warnings: string[];
}

export interface SnapshotInput {
  sessionId: string;
  lastActivity?: string;
  activationStatus?: ActivationStatus;
  lastTool?: string | null;
  lastEnforcement?: string | null;
  lastCheckOutcome?: string | null;
  warnings?: readonly string[];
  [key: string]: unknown;
}

export interface ActivationRecord {
  status: ActivationStatus;
  pluginVersion: string;
  runtimeVersion: string;
  policyVersion: string;
  hooks: string[];
  reason: string | null;
  processEpoch: ProcessEpoch;
  updatedAt: string;
}

export interface ActivationInput {
  status: ActivationStatus;
  pluginVersion: string;
  runtimeVersion: string;
  policyVersion: string;
  hooks: readonly string[];
  reason?: string | null;
  processEpoch?: ProcessEpoch;
  updatedAt?: string;
  [key: string]: unknown;
}

export interface StateUsage {
  eventCount: number;
  eventBytes: number;
  snapshotCount: number;
  violationCount: number;
  violationBytes: number;
}

export interface EventListOptions {
  limit?: number;
}

export interface StateApi {
  appendEvent(
    event: GuardrailEventInput,
  ): Promise<{ appended: boolean; event: GuardrailEvent }>;
  listEvents(options?: EventListOptions): Promise<GuardrailEvent[]>;
  appendViolation(record: ViolationRecordInput): Promise<ViolationRecord>;
  listViolations(options?: EventListOptions): Promise<ViolationRecord[]>;
  upsertSnapshot(input: SnapshotInput): Promise<SessionSnapshot>;
  listSnapshots(): Promise<SessionSnapshot[]>;
  getActivation(): Promise<ActivationRecord | null>;
  setActivation(input: ActivationInput): Promise<ActivationRecord>;
  /**
   * Atomic read-modify-write for `state/activation` within the process queue.
   * The updater may be invoked again on a conflict retry, so it must be pure.
   * Returning `null`/`undefined` performs no write.
   */
  updateActivation(
    updater: (current: ActivationRecord | null) => ActivationInput | null | undefined,
  ): Promise<ActivationRecord | null>;
  /** Expire stale snapshots and enforce snapshot limits (state maintenance pass). */
  runMaintenance(): Promise<{ prunedSnapshots: number }>;
  usage(): Promise<StateUsage>;
  /** Resolved retention limits (copy) for the status interface. */
  limits(): StateLimits;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readString(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  return typeof value === "string" ? value : undefined;
}

function toIsoTimestamp(value: unknown, now: () => number): string {
  if (typeof value === "string") {
    const parsed = Date.parse(value);
    if (!Number.isNaN(parsed)) return new Date(parsed).toISOString();
  }
  return new Date(now()).toISOString();
}

function timestampMs(iso: string): number {
  const parsed = Date.parse(iso);
  return Number.isNaN(parsed) ? 0 : parsed;
}

function serializedBytes(value: unknown): number {
  const json = JSON.stringify(value);
  return json === undefined ? 0 : Buffer.byteLength(json, "utf8");
}

function isActivationStatus(value: unknown): value is ActivationStatus {
  return value === "active" || value === "inactive" || value === "unhealthy";
}

function sanitizeActivationStatus(value: unknown): ActivationStatus {
  return isActivationStatus(value) ? value : "unhealthy";
}

function pickNullableString(
  record: Record<string, unknown>,
  key: string,
  fallback: string | null,
): string | null {
  if (!(key in record)) return fallback;
  const value = record[key];
  if (value === null) return null;
  return typeof value === "string" ? value : fallback;
}

const PROCESS_EPOCH_KEY = Symbol.for("opencode-guardrails.process-epoch.v1");

function isProcessEpoch(value: unknown): value is ProcessEpoch {
  if (!isRecord(value)) return false;
  return (
    typeof value.pid === "number" &&
    Number.isInteger(value.pid) &&
    value.pid >= 0 &&
    typeof value.startedAt === "string"
  );
}

/**
 * Stable process-epoch marker (pid + start marker) for the current process.
 * Cached on `globalThis` so module reloads within the same process observe the
 * same marker; D7 policy-freeze logic compares it against `state/activation`.
 */
export function currentProcessEpoch(): ProcessEpoch {
  const holder = globalThis as unknown as Record<symbol, unknown>;
  const existing = holder[PROCESS_EPOCH_KEY];
  if (isProcessEpoch(existing)) return { pid: existing.pid, startedAt: existing.startedAt };
  const epoch: ProcessEpoch = {
    pid: process.pid,
    startedAt: new Date(Date.now() - Math.round(process.uptime() * 1000)).toISOString(),
  };
  holder[PROCESS_EPOCH_KEY] = epoch;
  return { pid: epoch.pid, startedAt: epoch.startedAt };
}

function sanitizeProcessEpoch(value: unknown): ProcessEpoch {
  if (isProcessEpoch(value)) return { pid: value.pid, startedAt: value.startedAt };
  return currentProcessEpoch();
}

/** Allowlist projection for event records. Extra fields are always dropped. */
export function sanitizeEventInput(
  raw: unknown,
  now: () => number = Date.now,
): GuardrailEvent {
  if (!isRecord(raw)) throw new TypeError("state: event record must be an object");
  const event: GuardrailEvent = {
    timestamp: toIsoTimestamp(raw.timestamp, now),
    sessionId: readString(raw, "sessionId") ?? "",
    eventType: readString(raw, "eventType") ?? "",
    tool: readString(raw, "tool") ?? "",
    agent: readString(raw, "agent") ?? "",
    outcome: readString(raw, "outcome") ?? "",
    summary: readString(raw, "summary") ?? "",
  };
  const id = readString(raw, "id");
  if (id !== undefined) event.id = id;
  const ruleId = readString(raw, "ruleId");
  if (ruleId !== undefined) event.ruleId = ruleId;
  const target = readString(raw, "target");
  if (target !== undefined) event.target = target;
  return event;
}

/** Allowlist projection for canonical violation records. */
export function sanitizeViolationInput(
  raw: unknown,
  now: () => number = Date.now,
): ViolationRecord {
  if (!isRecord(raw)) throw new TypeError("state: violation record must be an object");
  return {
    ruleId: readString(raw, "ruleId") ?? "",
    target: readString(raw, "target") ?? "",
    remediation: readString(raw, "remediation") ?? "",
    overrideRequired: raw.overrideRequired === true,
    timestamp: toIsoTimestamp(raw.timestamp, now),
    sessionId: readString(raw, "sessionId") ?? "",
    tool: readString(raw, "tool") ?? "",
  };
}

/** Allowlist projection for session snapshots, merging over an existing snapshot. */
export function sanitizeSnapshotInput(
  raw: unknown,
  existing: SessionSnapshot | undefined,
  now: () => number = Date.now,
): SessionSnapshot {
  if (!isRecord(raw)) throw new TypeError("state: snapshot record must be an object");
  const sessionId = readString(raw, "sessionId") ?? existing?.sessionId;
  if (sessionId === undefined || sessionId.length === 0) {
    throw new TypeError("state: snapshot requires a non-empty sessionId");
  }
  const lastActivity = "lastActivity" in raw
    ? toIsoTimestamp(raw.lastActivity, now)
    : new Date(now()).toISOString();
  const activationStatus = isActivationStatus(raw.activationStatus)
    ? raw.activationStatus
    : (existing?.activationStatus ?? "inactive");

  let warnings: string[];
  if ("warnings" in raw) {
    const rawWarnings = raw.warnings;
    warnings = Array.isArray(rawWarnings)
      ? rawWarnings.filter((item): item is string => typeof item === "string")
      : [...(existing?.warnings ?? [])];
  } else {
    warnings = [...(existing?.warnings ?? [])];
  }

  return {
    sessionId,
    lastActivity,
    activationStatus,
    lastTool: pickNullableString(raw, "lastTool", existing?.lastTool ?? null),
    lastEnforcement: pickNullableString(raw, "lastEnforcement", existing?.lastEnforcement ?? null),
    lastCheckOutcome: pickNullableString(
      raw,
      "lastCheckOutcome",
      existing?.lastCheckOutcome ?? null,
    ),
    warnings,
  };
}

/** Allowlist projection for the activation record (includes process epoch). */
export function sanitizeActivationInput(
  raw: unknown,
  now: () => number = Date.now,
): ActivationRecord {
  if (!isRecord(raw)) throw new TypeError("state: activation record must be an object");
  const hooks = Array.isArray(raw.hooks)
    ? raw.hooks.filter((hook): hook is string => typeof hook === "string")
    : [];
  const reasonRaw = raw.reason;
  const reason = typeof reasonRaw === "string" ? reasonRaw : null;
  return {
    status: sanitizeActivationStatus(raw.status),
    pluginVersion: readString(raw, "pluginVersion") ?? "",
    runtimeVersion: readString(raw, "runtimeVersion") ?? "",
    policyVersion: readString(raw, "policyVersion") ?? "",
    hooks,
    reason,
    processEpoch: sanitizeProcessEpoch(raw.processEpoch),
    updatedAt: "updatedAt" in raw
      ? toIsoTimestamp(raw.updatedAt, now)
      : new Date(now()).toISOString(),
  };
}

interface ResolvedStateOptions {
  limits: StateLimits;
  now: () => number;
  maxConflictRetries: number;
}

function assertPositiveInteger(name: string, value: number): void {
  if (!Number.isInteger(value) || value < 1) {
    throw new RangeError(`state: ${name} must be a positive integer`);
  }
}

function resolveOptions(options: StateOptions = {}): ResolvedStateOptions {
  const limits: StateLimits = { ...DEFAULT_STATE_LIMITS, ...(options.limits ?? {}) };
  assertPositiveInteger("maxEvents", limits.maxEvents);
  assertPositiveInteger("maxEventBytes", limits.maxEventBytes);
  assertPositiveInteger("maxSnapshots", limits.maxSnapshots);
  assertPositiveInteger("maxViolations", limits.maxViolations);
  assertPositiveInteger("maxViolationBytes", limits.maxViolationBytes);
  if (!Number.isFinite(limits.snapshotTtlMs) || limits.snapshotTtlMs < 0) {
    throw new RangeError("state: snapshotTtlMs must be a non-negative finite number");
  }
  const maxConflictRetries = options.maxConflictRetries ?? DEFAULT_MAX_CONFLICT_RETRIES;
  if (!Number.isInteger(maxConflictRetries) || maxConflictRetries < 0) {
    throw new RangeError("state: maxConflictRetries must be a non-negative integer");
  }
  return {
    limits,
    now: options.now ?? Date.now,
    maxConflictRetries,
  };
}

function envelopeVersion(raw: unknown): number {
  if (isRecord(raw) && typeof raw.version === "number" && Number.isFinite(raw.version)) {
    return raw.version;
  }
  return 0;
}

function extractArray(raw: unknown, key: string): unknown[] {
  if (isRecord(raw)) {
    const value = raw[key];
    if (Array.isArray(value)) return value;
  }
  return [];
}

function sortChronologically<T extends { timestamp: string }>(items: T[]): T[] {
  return items.sort((left, right) => timestampMs(left.timestamp) - timestampMs(right.timestamp));
}

function readStoredEvents(raw: unknown, now: () => number): GuardrailEvent[] {
  const events: GuardrailEvent[] = [];
  for (const item of extractArray(raw, "events")) {
    if (!isRecord(item)) continue;
    events.push(sanitizeEventInput(item, now));
  }
  return sortChronologically(events);
}

function readStoredViolations(raw: unknown, now: () => number): ViolationRecord[] {
  const records: ViolationRecord[] = [];
  for (const item of extractArray(raw, "violations")) {
    if (!isRecord(item)) continue;
    records.push(sanitizeViolationInput(item, now));
  }
  return sortChronologically(records);
}

function readStoredSnapshots(
  raw: unknown,
  now: () => number,
): Record<string, SessionSnapshot> {
  const snapshots: Record<string, SessionSnapshot> = Object.create(null) as Record<
    string,
    SessionSnapshot
  >;
  const latest = isRecord(raw) ? raw.latestBySession : undefined;
  if (!isRecord(latest)) return snapshots;
  for (const [sessionId, value] of Object.entries(latest)) {
    if (sessionId.length === 0 || !isRecord(value)) continue;
    snapshots[sessionId] = sanitizeSnapshotInput({ ...value, sessionId }, undefined, now);
  }
  return snapshots;
}

function readStoredActivation(raw: unknown, now: () => number): ActivationRecord | null {
  if (!isRecord(raw) || !isRecord(raw.activation)) return null;
  return sanitizeActivationInput(raw.activation, now);
}

function enforceEventLimits(events: GuardrailEvent[], limits: StateLimits): GuardrailEvent[] {
  const sorted = sortChronologically(events);
  while (sorted.length > limits.maxEvents) sorted.shift();
  while (sorted.length > 0 && serializedBytes(sorted) > limits.maxEventBytes) sorted.shift();
  return sorted;
}

function enforceViolationLimits(
  records: ViolationRecord[],
  limits: StateLimits,
): ViolationRecord[] {
  const sorted = sortChronologically(records);
  while (sorted.length > limits.maxViolations) sorted.shift();
  while (sorted.length > 0 && serializedBytes(sorted) > limits.maxViolationBytes) sorted.shift();
  return sorted;
}

function pruneSnapshots(
  map: Record<string, SessionSnapshot>,
  limits: StateLimits,
  nowMs: number,
): Record<string, SessionSnapshot> {
  const entries = Object.entries(map).filter(([, snapshot]) => {
    const age = nowMs - timestampMs(snapshot.lastActivity);
    return age <= limits.snapshotTtlMs;
  });
  entries.sort((left, right) => {
    const diff = timestampMs(left[1].lastActivity) - timestampMs(right[1].lastActivity);
    if (diff !== 0) return diff;
    return left[0] < right[0] ? -1 : left[0] > right[0] ? 1 : 0;
  });
  while (entries.length > limits.maxSnapshots) entries.shift();
  const pruned: Record<string, SessionSnapshot> = Object.create(null) as Record<
    string,
    SessionSnapshot
  >;
  for (const [sessionId, snapshot] of entries) {
    pruned[sessionId] = snapshot;
  }
  return pruned;
}

function applyLimit<T>(items: T[], limit: number | undefined): T[] {
  if (limit === undefined) return items;
  if (!Number.isFinite(limit)) return items;
  const count = Math.max(0, Math.floor(limit));
  if (count === 0) return [];
  return items.slice(-count);
}

interface Coordinator {
  queue: Promise<unknown>;
  storage: StorageLike | null;
  options: ResolvedStateOptions;
  api: StateApi | null;
}

const STATE_SINGLETON_KEY = Symbol.for("opencode-guardrails.state.v1");

function isCoordinator(value: unknown): value is Coordinator {
  if (!isRecord(value)) return false;
  const queue = value.queue;
  return (
    typeof queue === "object" &&
    queue !== null &&
    typeof (queue as { then?: unknown }).then === "function" &&
    "storage" in value &&
    "options" in value &&
    "api" in value
  );
}

function getCoordinator(): Coordinator {
  const holder = globalThis as unknown as Record<symbol, unknown>;
  const existing = holder[STATE_SINGLETON_KEY];
  if (isCoordinator(existing)) return existing;
  const coordinator: Coordinator = {
    queue: Promise.resolve(),
    storage: null,
    options: resolveOptions(),
    api: null,
  };
  holder[STATE_SINGLETON_KEY] = coordinator;
  return coordinator;
}

function enqueue<T>(coordinator: Coordinator, task: () => Promise<T>): Promise<T> {
  const run = coordinator.queue.then(
    () => task(),
    () => task(),
  );
  coordinator.queue = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

function requireStorage(coordinator: Coordinator): StorageLike {
  if (coordinator.storage === null) {
    throw new Error("state: initState(storage) must be called before using the state API");
  }
  return coordinator.storage;
}

let writeSequence = 0;
const PROCESS_WRITE_ID = `${process.pid}-${Date.now().toString(36)}-${Math.random()
  .toString(36)
  .slice(2, 10)}`;

function nextWriteToken(): string {
  writeSequence += 1;
  return `${PROCESS_WRITE_ID}-${writeSequence}`;
}

interface MutationOutcome<TResult> {
  changed: boolean;
  payload?: Record<string, unknown>;
  result: TResult;
}

async function mutateStored<TResult>(
  coordinator: Coordinator,
  key: string,
  mutate: (raw: unknown, options: ResolvedStateOptions) => MutationOutcome<TResult>,
): Promise<TResult> {
  return enqueue(coordinator, async () => {
    const storage = requireStorage(coordinator);
    const options = coordinator.options;
    const maxAttempts = options.maxConflictRetries + 1;

    for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
      const raw = await storage.get(key);
      const baseVersion = envelopeVersion(raw);
      const outcome = mutate(raw, options);
      if (!outcome.changed) return outcome.result;
      if (outcome.payload === undefined) {
        throw new Error(`state: mutation for ${key} changed without a payload`);
      }
      const nextVersion = baseVersion + 1;
      const token = nextWriteToken();
      const stored: Record<string, unknown> = {
        ...outcome.payload,
        version: nextVersion,
        writeToken: token,
      };
      await storage.set(key, stored);
      const verify = await storage.get(key);
      if (
        isRecord(verify) &&
        verify.version === nextVersion &&
        verify.writeToken === token
      ) {
        return outcome.result;
      }
    }

    throw new Error(
      `state: concurrent update conflict on ${key} after ${maxAttempts} attempt(s)`,
    );
  });
}

function createStateApi(coordinator: Coordinator): StateApi {
  async function appendEvent(
    input: GuardrailEventInput,
  ): Promise<{ appended: boolean; event: GuardrailEvent }> {
    const event = sanitizeEventInput(input, coordinator.options.now);
    return mutateStored<{ appended: boolean; event: GuardrailEvent }>(
      coordinator,
      STATE_KEYS.events,
      (raw, options) => {
        const existing = readStoredEvents(raw, options.now);
        if (event.id !== undefined && event.id.length > 0) {
          const duplicate = existing.find((item) => item.id === event.id);
          if (duplicate !== undefined) {
            return { changed: false, result: { appended: false, event: duplicate } };
          }
        }
        const next = enforceEventLimits([...existing, event], options.limits);
        return {
          changed: true,
          payload: { events: next },
          result: { appended: true, event },
        };
      },
    );
  }

  async function listEvents(options: EventListOptions = {}): Promise<GuardrailEvent[]> {
    const storage = requireStorage(coordinator);
    const raw = await storage.get(STATE_KEYS.events);
    const events = readStoredEvents(raw, coordinator.options.now);
    return applyLimit(events, options.limit);
  }

  async function appendViolation(input: ViolationRecordInput): Promise<ViolationRecord> {
    const violation = sanitizeViolationInput(input, coordinator.options.now);
    return mutateStored(coordinator, STATE_KEYS.violations, (raw, options) => {
      const existing = readStoredViolations(raw, options.now);
      const next = enforceViolationLimits([...existing, violation], options.limits);
      return {
        changed: true,
        payload: { violations: next },
        result: violation,
      };
    });
  }

  async function listViolations(options: EventListOptions = {}): Promise<ViolationRecord[]> {
    const storage = requireStorage(coordinator);
    const raw = await storage.get(STATE_KEYS.violations);
    const records = readStoredViolations(raw, coordinator.options.now);
    return applyLimit(records, options.limit);
  }

  async function upsertSnapshot(input: SnapshotInput): Promise<SessionSnapshot> {
    return mutateStored(coordinator, STATE_KEYS.snapshots, (raw, options) => {
      if (!isRecord(input)) throw new TypeError("state: snapshot record must be an object");
      const map = readStoredSnapshots(raw, options.now);
      const sessionId = readString(input, "sessionId");
      const existing = sessionId !== undefined && sessionId.length > 0
        ? map[sessionId]
        : undefined;
      const snapshot = sanitizeSnapshotInput(input, existing, options.now);
      const merged: Record<string, SessionSnapshot> = Object.create(null) as Record<
        string,
        SessionSnapshot
      >;
      for (const [id, stored] of Object.entries(map)) merged[id] = stored;
      merged[snapshot.sessionId] = snapshot;
      const latestBySession = pruneSnapshots(merged, options.limits, options.now());
      return {
        changed: true,
        payload: { latestBySession },
        result: snapshot,
      };
    });
  }

  async function listSnapshots(): Promise<SessionSnapshot[]> {
    const storage = requireStorage(coordinator);
    const raw = await storage.get(STATE_KEYS.snapshots);
    const snapshots = Object.values(readStoredSnapshots(raw, coordinator.options.now));
    snapshots.sort((left, right) => {
      const diff = timestampMs(right.lastActivity) - timestampMs(left.lastActivity);
      if (diff !== 0) return diff;
      return left.sessionId < right.sessionId ? -1 : left.sessionId > right.sessionId ? 1 : 0;
    });
    return snapshots;
  }

  async function getActivation(): Promise<ActivationRecord | null> {
    const storage = requireStorage(coordinator);
    const raw = await storage.get(STATE_KEYS.activation);
    return readStoredActivation(raw, coordinator.options.now);
  }

  async function updateActivation(
    updater: (current: ActivationRecord | null) => ActivationInput | null | undefined,
  ): Promise<ActivationRecord | null> {
    return mutateStored<ActivationRecord | null>(
      coordinator,
      STATE_KEYS.activation,
      (raw, options) => {
        const current = readStoredActivation(raw, options.now);
        const nextInput = updater(current);
        if (nextInput === null || nextInput === undefined) {
          return { changed: false, result: current };
        }
        const activation = sanitizeActivationInput(nextInput, options.now);
        return {
          changed: true,
          payload: { activation },
          result: activation,
        };
      },
    );
  }

  async function setActivation(input: ActivationInput): Promise<ActivationRecord> {
    const record = await updateActivation(() => input);
    if (record === null) {
      throw new Error("state: activation update did not produce a record");
    }
    return record;
  }

  async function runMaintenance(): Promise<{ prunedSnapshots: number }> {
    return mutateStored(coordinator, STATE_KEYS.snapshots, (raw, options) => {
      const map = readStoredSnapshots(raw, options.now);
      const before = Object.keys(map).length;
      const latestBySession = pruneSnapshots(map, options.limits, options.now());
      const after = Object.keys(latestBySession).length;
      if (after === before) {
        return { changed: false, result: { prunedSnapshots: 0 } };
      }
      return {
        changed: true,
        payload: { latestBySession },
        result: { prunedSnapshots: before - after },
      };
    });
  }

  async function usage(): Promise<StateUsage> {
    const storage = requireStorage(coordinator);
    const now = coordinator.options.now;
    const [rawEvents, rawSnapshots, rawViolations] = await Promise.all([
      storage.get(STATE_KEYS.events),
      storage.get(STATE_KEYS.snapshots),
      storage.get(STATE_KEYS.violations),
    ]);
    const events = readStoredEvents(rawEvents, now);
    const snapshots = readStoredSnapshots(rawSnapshots, now);
    const violations = readStoredViolations(rawViolations, now);
    return {
      eventCount: events.length,
      eventBytes: serializedBytes(events),
      snapshotCount: Object.keys(snapshots).length,
      violationCount: violations.length,
      violationBytes: serializedBytes(violations),
    };
  }

  function limits(): StateLimits {
    return { ...coordinator.options.limits };
  }

  return {
    appendEvent,
    listEvents,
    appendViolation,
    listViolations,
    upsertSnapshot,
    listSnapshots,
    getActivation,
    setActivation,
    updateActivation,
    runMaintenance,
    usage,
    limits,
  };
}

/**
 * Bind a storage implementation and return the process-wide shared state API.
 * Calling this from multiple plugin instances in the same process rebinds the
 * shared coordinator (same queue and API object) to the latest storage/options.
 */
export function initState(storage: StorageLike, options: StateOptions = {}): StateApi {
  if (typeof (storage as unknown) !== "object" || storage === null) {
    throw new TypeError("state: storage must provide get and set");
  }
  const candidate = storage as unknown as { get?: unknown; set?: unknown };
  if (typeof candidate.get !== "function" || typeof candidate.set !== "function") {
    throw new TypeError("state: storage must provide get and set");
  }
  const coordinator = getCoordinator();
  coordinator.storage = storage;
  coordinator.options = resolveOptions(options);
  if (coordinator.api === null) {
    coordinator.api = createStateApi(coordinator);
  }
  return coordinator.api;
}

/** Clear the globalThis singleton between test cases (tests only). */
export function resetStateForTests(): void {
  const holder = globalThis as unknown as Record<symbol, unknown>;
  delete holder[STATE_SINGLETON_KEY];
}
