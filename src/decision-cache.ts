/**
 * Process-wide ephemeral decision cache (shared contract between the
 * permission evaluate hook in `src/permission.ts` and the execute.before
 * enforcement hook in `src/enforce.ts`).
 *
 * `permission.evaluate` (task 4.2) records the effective decision it produced
 * for a file-operation resource. `tool.execute.before` (task 4.1) consults
 * this cache when a protected-path rule has `overrideRequired: true`
 * (an "ask posture" rule such as `.git/`): if a recent evaluate decision exists
 * for the same session + raw target, the native permission flow has already
 * run and passed for that resource, so execution may proceed; otherwise the
 * pre-execution hook fails closed.
 *
 * Both `allow` and `ask` count as "ran and passed" for `hasRecentEvaluateDecision`.
 * A stored `deny` is kept for diagnostics/inspection but never unlocks
 * pre-execution enforcement.
 *
 * The map is stored on `globalThis` under a `Symbol.for` key so all plugin
 * location instances (and module reloads) in one process share it. Entries
 * expire after 60 s and the map is bounded to 256 entries, evicting expired
 * entries on every write and then the oldest entries when full.
 */

import path from "node:path";

export type EvaluateDecisionEffect = "allow" | "ask" | "deny";

export interface EvaluateDecisionEntry {
  effect: EvaluateDecisionEffect;
  at: number;
}

export const DECISION_TTL_MS = 60_000;
export const MAX_DECISION_ENTRIES = 256;

const DECISION_CACHE_KEY = Symbol.for("opencode-guardrails.decision-cache.v1");

type DecisionMap = Map<string, EvaluateDecisionEntry>;

function holder(): Record<symbol, unknown> {
  return globalThis as unknown as Record<symbol, unknown>;
}

function getCache(): DecisionMap {
  const existing = holder()[DECISION_CACHE_KEY];
  if (existing instanceof Map) return existing as DecisionMap;
  const created: DecisionMap = new Map();
  holder()[DECISION_CACHE_KEY] = created;
  return created;
}

function normalizeTarget(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (trimmed.length === 0) return "";
  return path.normalize(trimmed);
}

function cacheKey(sessionID: string, rawPath: string): string {
  return `${sessionID}\u0000${normalizeTarget(rawPath)}`;
}

/** Record the effective decision the permission evaluate hook produced. */
export function recordEvaluateDecision(
  sessionID: string,
  rawPath: string,
  effect: EvaluateDecisionEffect,
  now: number = Date.now(),
): void {
  if (typeof sessionID !== "string" || typeof rawPath !== "string") return;
  const cache = getCache();
  const cutoff = now - DECISION_TTL_MS;
  for (const [key, entry] of cache.entries()) {
    if (entry.at < cutoff) cache.delete(key);
  }
  const key = cacheKey(sessionID, rawPath);
  // Re-insert so the entry counts as the newest for cap eviction order.
  cache.delete(key);
  while (cache.size >= MAX_DECISION_ENTRIES) {
    const oldest = cache.keys().next().value as string | undefined;
    if (oldest === undefined) break;
    cache.delete(oldest);
  }
  cache.set(key, { effect, at: now });
}

/**
 * Whether the native permission flow recently ran and passed for this resource
 * (an `allow` or `ask` decision). Expired entries are dropped.
 */
export function hasRecentEvaluateDecision(
  sessionID: string,
  rawPath: string,
  now: number = Date.now(),
): boolean {
  const entry = getRecentEvaluateDecision(sessionID, rawPath, now);
  if (entry === null) return false;
  return entry.effect === "allow" || entry.effect === "ask";
}

/** Read the cached decision entry (including `deny`) for diagnostics/tests. */
export function getRecentEvaluateDecision(
  sessionID: string,
  rawPath: string,
  now: number = Date.now(),
): EvaluateDecisionEntry | null {
  if (typeof sessionID !== "string" || typeof rawPath !== "string") return null;
  const cache = getCache();
  const key = cacheKey(sessionID, rawPath);
  const entry = cache.get(key);
  if (entry === undefined) return null;
  if (now - entry.at > DECISION_TTL_MS) {
    cache.delete(key);
    return null;
  }
  return { effect: entry.effect, at: entry.at };
}

/** Clear the process-wide cache (tests only). */
export function resetDecisionCacheForTests(): void {
  delete holder()[DECISION_CACHE_KEY];
}
