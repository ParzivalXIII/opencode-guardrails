/**
 * Ordered enforcement-hook registry (task 2.2 seam) and the observational
 * event feed (task 2.6).
 *
 * Later wiring tasks append their definitions through `addEnforcementHook`:
 * - task 4.1: `tool.hook("execute.before")`
 * - tasks 4.2/4.3: `permission.hook("evaluate")`
 * - task 5.2: `tool.hook("execute.after")`
 *
 * Registration is ordered by insertion. Each definition's `register(deps)` is
 * awaited in order; if any registration throws, every registration created so
 * far is disposed (LIFO) and the error is rethrown to the activation sequence,
 * which records the unhealthy state (fail-closed: never partially active).
 *
 * Event feed (D5): the host instantiates one plugin per active location and
 * each instance receives duplicated event streams. The feed is therefore
 * process-wide: one instance elects itself leader through a `globalThis` flag
 * (`Symbol.for("opencode-guardrails.feed-leader.v1")`) and owns the single
 * `ctx.event.subscribe` subscription; other instances register a no-op
 * disposable with the same hook name so the per-location hook list stays
 * identical. Events are forwarded to `state.appendEvent` with the event's id
 * as the dedupe key, mapping only allowlisted metadata fields (sessionId,
 * eventType, tool, agent, outcome, summary) — never payloads. The feed is
 * observational only: iteration errors, aborted streams and storage failures
 * during append are swallowed so they can never affect setup or enforcement.
 */

import type { Context as PluginContext } from "@opencode/plugin/promise/plugin";

import type { PolicyConfig } from "./policy.ts";
import type { GuardrailEventInput, StateApi } from "./state.ts";

export interface HookRegistration {
  dispose(): Promise<void> | void;
}

export interface EnforcementDeps {
  readonly ctx: PluginContext;
  readonly state: StateApi;
  readonly policy: PolicyConfig;
  readonly pluginVersion: string;
  readonly appVersion: string;
  readonly location: string;
}

export interface EnforcementHookDefinition {
  /** Stable hook name reported in the activation record and status interface. */
  readonly name: string;
  register(deps: EnforcementDeps): Promise<HookRegistration> | HookRegistration;
}

export interface RegisteredEnforcementHooks {
  readonly names: string[];
  dispose(): Promise<void>;
}

export const EVENT_FEED_HOOK_NAME = "event.subscribe";

const FEED_LEADER_KEY = Symbol.for("opencode-guardrails.feed-leader.v1");

/**
 * Curated public event types observed for diagnostics. Tool/permission events
 * only: excludes high-volume streaming deltas. Observational only.
 */
const OBSERVED_EVENT_TYPES = [
  "session.created",
  "session.tool.called",
  "session.tool.success",
  "session.tool.failed",
  "permission.asked",
  "permission.replied",
  "shell.created",
] as const;

function leaderHolder(): Record<symbol, unknown> {
  return globalThis as unknown as Record<symbol, unknown>;
}

function tryAcquireFeedLeader(token: object): boolean {
  const holder = leaderHolder();
  if (holder[FEED_LEADER_KEY] !== undefined) return false;
  holder[FEED_LEADER_KEY] = token;
  return true;
}

function releaseFeedLeader(token: object): void {
  const holder = leaderHolder();
  if (holder[FEED_LEADER_KEY] === token) delete holder[FEED_LEADER_KEY];
}

/** Test-only: clear the process-wide feed leader flag. */
export function resetFeedLeaderForTests(): void {
  delete leaderHolder()[FEED_LEADER_KEY];
}

/** Whether some live instance currently owns the event feed. */
export function isFeedLeaderActive(): boolean {
  return leaderHolder()[FEED_LEADER_KEY] !== undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function outcomeForEventType(type: string): string {
  if (type === "session.tool.called") return "called";
  if (type.endsWith(".success")) return "completed";
  if (type.endsWith(".failed")) return "failed";
  if (type === "permission.asked") return "asked";
  if (type === "permission.replied") return "replied";
  if (type === "shell.created" || type === "session.created") return "created";
  return "observed";
}

/**
 * Project a raw public server event onto the allowlisted event record.
 * Only identifiers, event type/tool/agent, an outcome label and a fixed short
 * summary are copied; no payload, input, output, prompt or content fields.
 */
export function mapPublicEventToGuardrailEvent(raw: unknown): GuardrailEventInput | null {
  if (!isRecord(raw)) return null;
  const type = typeof raw.type === "string" ? raw.type : "";
  if (type.length === 0) return null;
  const data = isRecord(raw.data) ? raw.data : {};
  const sessionId = typeof data.sessionID === "string" ? data.sessionID : "";
  const tool = typeof data.tool === "string" ? data.tool : "";
  const agent = typeof data.agent === "string" ? data.agent : "";
  const mapped: GuardrailEventInput = {
    sessionId,
    eventType: type,
    tool,
    agent,
    outcome: outcomeForEventType(type),
    summary: `Observed ${type}`,
  };
  if (typeof raw.id === "string" && raw.id.length > 0) mapped.id = raw.id;
  if (typeof raw.created === "number" && Number.isFinite(raw.created)) {
    mapped.timestamp = new Date(raw.created).toISOString();
  }
  return mapped;
}

async function consumeEventFeed(iterable: AsyncIterable<unknown>, state: StateApi): Promise<void> {
  try {
    for await (const raw of iterable) {
      const event = mapPublicEventToGuardrailEvent(raw);
      if (event === null) continue;
      try {
        await state.appendEvent(event);
      } catch (error) {
        // Observational feed: a failed append never affects setup or enforcement.
        void error;
      }
    }
  } catch (error) {
    // Observational feed: a stream error or abort is swallowed.
    void error;
  }
}

const eventFeedHook: EnforcementHookDefinition = {
  name: EVENT_FEED_HOOK_NAME,
  register({ ctx, state }) {
    const token = {};
    if (!tryAcquireFeedLeader(token)) {
      // Another instance in this process owns the feed; keep the hook name for
      // a uniform per-location hook list but do not subscribe.
      return {
        dispose() {},
      };
    }
    const controller = new AbortController();
    let iterable: AsyncIterable<unknown>;
    try {
      iterable = ctx.event.subscribe({
        types: [...OBSERVED_EVENT_TYPES],
        signal: controller.signal,
      }) as AsyncIterable<unknown>;
    } catch (error) {
      releaseFeedLeader(token);
      throw error;
    }
    void consumeEventFeed(iterable, state);
    let disposed = false;
    return {
      dispose() {
        if (disposed) return;
        disposed = true;
        controller.abort();
        releaseFeedLeader(token);
      },
    };
  },
};

const enforcementHooks: EnforcementHookDefinition[] = [eventFeedHook];

/**
 * Append an enforcement hook definition to the ordered registry.
 * Returns a remover (used by tests). Registering an already-known name replaces
 * the existing definition in place so reloads cannot duplicate a hook.
 */
export function addEnforcementHook(definition: EnforcementHookDefinition): () => void {
  const existingIndex = enforcementHooks.findIndex((hook) => hook.name === definition.name);
  if (existingIndex === -1) {
    enforcementHooks.push(definition);
  } else {
    enforcementHooks[existingIndex] = definition;
  }
  return () => {
    const index = enforcementHooks.indexOf(definition);
    if (index !== -1) enforcementHooks.splice(index, 1);
  };
}

/** Snapshot of the ordered enforcement hook registry. */
export function listEnforcementHooks(): readonly EnforcementHookDefinition[] {
  return [...enforcementHooks];
}

async function disposeHookEntries(
  entries: readonly { registration: HookRegistration }[],
): Promise<void> {
  for (const entry of [...entries].reverse()) {
    try {
      await entry.registration.dispose();
    } catch (error) {
      void error;
    }
  }
}

/**
 * Register every enforcement hook in order. On any registration failure all
 * registrations created so far are disposed before the error is rethrown
 * (fail-closed: no partial enforcement).
 */
export async function registerEnforcementHooks(
  deps: EnforcementDeps,
): Promise<RegisteredEnforcementHooks> {
  const created: { name: string; registration: HookRegistration }[] = [];
  try {
    for (const definition of [...enforcementHooks]) {
      const registration = await definition.register(deps);
      created.push({ name: definition.name, registration });
    }
  } catch (error) {
    await disposeHookEntries(created);
    throw error;
  }
  let disposed = false;
  return {
    names: created.map((entry) => entry.name),
    async dispose() {
      if (disposed) return;
      disposed = true;
      await disposeHookEntries(created);
    },
  };
}
