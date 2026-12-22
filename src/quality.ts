/**
 * Post-execution quality gate wiring (task 5.2; configuration confirmation 5.3).
 *
 * Registers `tool.hook("execute.after")` through the ordered enforcement
 * registry (`addEnforcementHook`) under the name `tool.execute.after`.
 *
 * Contract (design D6, spec quality-gates):
 * - Only completed executions (`status === "completed"`) are considered; an
 *   errored execution returns immediately and records nothing.
 * - Only native file-modification tools with extractable targets (`write`,
 *   `edit`, `patch` via `src/targets.ts`) are checked. Shell-created files are
 *   never claimed: completed shell-class tools (`bash`/`shell`) record one
 *   skipped `quality.check` event with unidentifiable modified files and never
 *   invoke the runner; other unsupported tools stay silent.
 * - An unparseable patch envelope or an empty target list records one skipped
 *   `quality.check` event and spawns nothing.
 * - Target paths are absolutized against the effective session working directory
 *   (`ctx.session.get({ sessionID }).location.directory`; directory is authoritative,
 *   `subpath` is an ignored label; resolved via `src/paths.ts`). Paths that cannot be resolved become `null` entries passed
 *   to the runner, which records `skipped/unidentifiable-file` without spawning.
 * - Checks run through the injected/default check runner with the configured
 *   `policy.checks` rules; the runner owns `shell: false`, argument arrays,
 *   timeouts, the single concurrency slot, output bounds, and never modifies
 *   files. This module never spawns or invokes any command itself and never
 *   auto-fixes/formats.
 * - One `quality.check` event is appended per tool call (short summary only),
 *   findings are published through `setRecentFindings` using allowlisted fields
 *   only, and runner availability warnings are published through
 *   `addAvailabilityWarning`.
 * - Concise counts (plus at most a one-line findings note per file) are attached
 *   to `event.result.metadata.guardrails` when the result shape allows. Full
 *   check output is never placed in result metadata.
 * - The entire hook body is wrapped so it can NEVER throw or block/fail the
 *   tool result: any internal failure is swallowed after a best-effort
 *   `quality.check` event with outcome `warned` and an infrastructure summary.
 * - At registration time an availability pre-scan checks each configured check
 *   executable with `isExecutableAvailable`; missing executables are surfaced
 *   as external-tool availability warnings immediately (configured-but-disabled
 *   checks are never executed and operations remain unblocked).
 * - No session-idle trigger and no repository sweep is registered here or
 *   anywhere else in the plugin.
 */

import type { Context as PluginContext } from "@opencode/plugin/promise/plugin";
import type { ToolHooks } from "@opencode/plugin/promise/tool";

import {
  isExecutableAvailable,
  runChecks as runConfiguredChecks,
  type CheckAvailabilityWarning,
  type CheckRunReport,
  type CheckRunRequest,
  type CheckResult,
} from "./checks.ts";
import {
  addEnforcementHook,
  type EnforcementDeps,
  type EnforcementHookDefinition,
  type HookRegistration,
} from "./hooks.ts";
import { effectiveSessionBase, resolveTargetPath, toSessionRelativeTarget } from "./paths.ts";
import { addAvailabilityWarning, setRecentFindings, type StatusFindingInput } from "./status.ts";
import type { ActivationStatus, StateApi } from "./state.ts";
import { extractFileOpTargets } from "./targets.ts";

type ExecuteAfterEvent = ToolHooks["execute.after"];

export const EXECUTE_AFTER_HOOK_NAME = "tool.execute.after";
export const QUALITY_EVENT_TYPE = "quality.check";

const QUALITY_EVENT_PREFIX = "Quality checks";
const SHELL_SKIPPED_SUMMARY = "shell execution: modified files not identifiable — no automatic check";
const SHELL_TOOLS = new Set(["bash", "shell"]);
const MAX_NOTE_CHARS = 160;
const MAX_SUMMARY_CHARS = 200;
const MAX_EVENT_SUMMARY_DETAIL_CHARS = 160;
const MAX_SNAPSHOT_WARNINGS = 5;

export interface QualityRunner {
  runChecks(request: CheckRunRequest): Promise<CheckRunReport>;
}

export type ExecutableAvailabilityChecker = (file: string) => Promise<boolean>;

export interface QualityHookOptions {
  /** Override the check runner (tests inject a deterministic fake). */
  runner?: QualityRunner;
  /** Override executable availability probing (tests may inject). */
  isAvailable?: ExecutableAvailabilityChecker;
}

export interface QualityCheckCounts {
  checked: number;
  passed: number;
  findings: number;
  warned: number;
  skipped: number;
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

function truncate(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  return `${text.slice(0, Math.max(0, maxChars - 1))}…`;
}

function firstNonEmptyLine(text: string): string {
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.length > 0) return trimmed;
  }
  return "";
}

function isShellTool(tool: string): boolean {
  return SHELL_TOOLS.has(tool.trim().toLowerCase());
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

/** Exact external-tool availability warning text for a missing executable. */
export function formatMissingBinaryWarning(ruleId: string, executable: string): string {
  return `check ${ruleId}: executable ${executable} not found on PATH — check disabled until installed`;
}

function runnerWarningText(warning: CheckAvailabilityWarning): string {
  if (warning.reason === "missing-binary") {
    return formatMissingBinaryWarning(warning.ruleId, warning.executable);
  }
  const detail = firstNonEmptyLine(warning.message) || "unavailable";
  return truncate(`check ${warning.ruleId}: executable ${warning.executable} failed: ${detail}`, MAX_SUMMARY_CHARS);
}

function countOutcomes(results: readonly CheckResult[]): QualityCheckCounts {
  const counts: QualityCheckCounts = {
    checked: results.length,
    passed: 0,
    findings: 0,
    warned: 0,
    skipped: 0,
  };
  for (const result of results) {
    if (result.outcome === "passed") counts.passed += 1;
    else if (result.outcome === "findings") counts.findings += 1;
    else if (result.outcome === "warned") counts.warned += 1;
    else if (result.outcome === "skipped") counts.skipped += 1;
  }
  return counts;
}

function summarizeOutcome(counts: QualityCheckCounts): string {
  if (counts.findings > 0) return "findings";
  if (counts.warned > 0) return "warned";
  if (counts.passed > 0) return "passed";
  return "skipped";
}

function summarizeCounts(counts: QualityCheckCounts): string {
  return `${counts.passed} passed, ${counts.findings} findings, ${counts.warned} warned, ${counts.skipped} skipped`;
}

function findingDetail(result: CheckResult): string {
  const firstLine = firstNonEmptyLine(
    result.findings ?? result.message ?? result.stderr ?? result.stdout ?? "",
  );
  return truncate(firstLine, MAX_NOTE_CHARS);
}

function buildFindingEntries(
  results: readonly CheckResult[],
  targetByFile: ReadonlyMap<string, string>,
): StatusFindingInput[] {
  const timestamp = new Date().toISOString();
  const entries: StatusFindingInput[] = [];
  for (const result of results) {
    if (result.outcome !== "findings") continue;
    const target =
      result.file === null ? null : (targetByFile.get(result.file) ?? result.file);
    const base =
      result.message !== null && result.message.length > 0
        ? result.message
        : "check reported findings";
    const detail = findingDetail(result);
    const summary = truncate(detail.length > 0 ? `${base}: ${detail}` : base, MAX_SUMMARY_CHARS);
    // Allowlisted fields only: ruleId, target, outcome, summary, timestamp.
    entries.push({
      ruleId: result.ruleId,
      target,
      outcome: result.outcome,
      summary,
      timestamp,
    });
  }
  return entries;
}

function buildFindingNotes(
  results: readonly CheckResult[],
  targetByFile: ReadonlyMap<string, string>,
): string[] {
  const seenFiles = new Set<string>();
  const notes: string[] = [];
  for (const result of results) {
    if (result.outcome !== "findings") continue;
    const fileKey = result.file ?? "";
    if (seenFiles.has(fileKey)) continue;
    seenFiles.add(fileKey);
    const display = result.file === null ? "unknown" : (targetByFile.get(result.file) ?? result.file);
    const detail = findingDetail(result);
    const note = detail.length > 0 ? `${display}: ${detail}` : `${display}: check reported findings`;
    notes.push(truncate(note, MAX_NOTE_CHARS));
  }
  return notes;
}

function attachMetadata(event: unknown, counts: QualityCheckCounts, notes: readonly string[]): void {
  try {
    const result = (event as { result?: unknown } | null)?.result;
    if (!isRecord(result)) return;
    const existing = isRecord(result.metadata) ? result.metadata : {};
    const guardrails: Record<string, unknown> = {
      checked: counts.checked,
      passed: counts.passed,
      findings: counts.findings,
      warned: counts.warned,
      skipped: counts.skipped,
    };
    if (notes.length > 0) {
      guardrails.notes = [...notes];
    }
    (result as Record<string, unknown>).metadata = { ...existing, guardrails };
  } catch (error) {
    // Metadata attachment is best-effort; the tool result must stay usable.
    void error;
  }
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

interface QualityEventFields {
  sessionID: string;
  tool: string;
  agent: string;
  target?: string;
  outcome: string;
  summary: string;
}

async function appendQualityEvent(state: StateApi, fields: QualityEventFields): Promise<void> {
  try {
    await state.appendEvent({
      sessionId: fields.sessionID,
      eventType: QUALITY_EVENT_TYPE,
      tool: fields.tool,
      agent: fields.agent,
      ...(fields.target !== undefined && fields.target.length > 0 ? { target: fields.target } : {}),
      outcome: fields.outcome,
      summary: truncate(fields.summary, MAX_SUMMARY_CHARS),
    });
  } catch (error) {
    // Recording is observational; a storage failure never blocks the tool result.
    void error;
  }
}

function summarizeSnapshotOutcome(counts: QualityCheckCounts): string {
  const parts: string[] = [];
  if (counts.passed > 0) parts.push(`${counts.passed} passed`);
  if (counts.findings > 0) parts.push(`${counts.findings} findings`);
  if (counts.warned > 0) parts.push(`${counts.warned} warned`);
  if (counts.skipped > 0) parts.push(`${counts.skipped} skipped`);
  if (parts.length === 0) return "no checks";
  return parts.join(", ");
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

/**
 * Merge newly reported runner warning strings onto the session's existing
 * snapshot warnings: dedupe keeping the newest occurrence, retain the most
 * recent `MAX_SNAPSHOT_WARNINGS`. Returns `undefined` when there is nothing to
 * add so the existing stored warnings are preserved untouched.
 */
async function mergeSnapshotWarnings(
  state: StateApi,
  sessionID: string,
  additions: readonly string[],
): Promise<string[] | undefined> {
  if (additions.length === 0) return undefined;
  let existing: string[] = [];
  try {
    const snapshots = await state.listSnapshots();
    const snapshot = snapshots.find((item) => item.sessionId === sessionID);
    if (snapshot !== undefined) existing = [...snapshot.warnings];
  } catch (error) {
    void error;
  }
  const candidates = [...existing, ...additions];
  const recent: string[] = [];
  const seen = new Set<string>();
  for (
    let index = candidates.length - 1;
    index >= 0 && recent.length < MAX_SNAPSHOT_WARNINGS;
    index -= 1
  ) {
    const warning = candidates[index];
    if (typeof warning !== "string" || warning.length === 0) continue;
    if (seen.has(warning)) continue;
    seen.add(warning);
    recent.push(warning);
  }
  recent.reverse();
  return recent;
}

interface QualitySnapshotInput {
  readonly sessionID: string;
  readonly tool: string;
  readonly lastCheckOutcome: string;
  readonly warnings?: readonly string[];
}

async function recordQualitySnapshot(
  state: StateApi,
  input: QualitySnapshotInput,
): Promise<void> {
  try {
    // Read activation state / existing warnings first (awaited) before the
    // queued upsert; never call state reads from inside a queued operation.
    const activationStatus = await readActivationStatus(state);
    const warnings =
      input.warnings !== undefined
        ? await mergeSnapshotWarnings(state, input.sessionID, input.warnings)
        : undefined;
    await state.upsertSnapshot({
      sessionId: input.sessionID,
      lastActivity: new Date().toISOString(),
      lastTool: input.tool,
      lastCheckOutcome: input.lastCheckOutcome,
      ...(activationStatus !== undefined ? { activationStatus } : {}),
      ...(warnings !== undefined ? { warnings } : {}),
    });
  } catch (error) {
    // Snapshot updates are best-effort; never block or fail the tool result.
    void error;
  }
}

interface ResolvedTarget {
  raw: string;
  resolved: string | null;
}

async function processExecuteAfter(
  event: ExecuteAfterEvent,
  deps: EnforcementDeps,
  runner: QualityRunner,
): Promise<void> {
  const status = readEventString(event, "status");
  if (status !== "completed") return;

  const sessionID = readEventString(event, "sessionID");
  const tool = readEventString(event, "tool");
  const agent = readEventString(event, "agent");

  const input = isRecord(event) ? (event as Record<string, unknown>).input : undefined;
  const extracted = extractFileOpTargets(tool, input);
  if (extracted === null) {
    // Shell-created files are never claimed as automatically detected, but the
    // skipped outcome is recorded with unidentifiable modified files
    // (quality-gates spec scenario "Shell-created files are not auto-detected").
    // All other unsupported tools (read, grep, ...) stay silent.
    if (isShellTool(tool)) {
      await appendQualityEvent(deps.state, {
        sessionID,
        tool,
        agent,
        outcome: "skipped",
        summary: SHELL_SKIPPED_SUMMARY,
      });
      await recordQualitySnapshot(deps.state, {
        sessionID,
        tool,
        lastCheckOutcome: "1 skipped",
      });
    }
    return;
  }

  if (extracted.unparseable) {
    const counts: QualityCheckCounts = {
      checked: 0,
      passed: 0,
      findings: 0,
      warned: 0,
      skipped: 1,
    };
    attachMetadata(event, counts, []);
    await appendQualityEvent(deps.state, {
      sessionID,
      tool,
      agent,
      outcome: "skipped",
      summary: `${QUALITY_EVENT_PREFIX} skipped: modified file paths could not be identified`,
    });
    await recordQualitySnapshot(deps.state, {
      sessionID,
      tool,
      lastCheckOutcome: summarizeSnapshotOutcome(counts),
    });
    return;
  }

  if (extracted.paths.length === 0) {
    const counts: QualityCheckCounts = {
      checked: 0,
      passed: 0,
      findings: 0,
      warned: 0,
      skipped: 1,
    };
    attachMetadata(event, counts, []);
    await appendQualityEvent(deps.state, {
      sessionID,
      tool,
      agent,
      outcome: "skipped",
      summary: `${QUALITY_EVENT_PREFIX} skipped: no applicable target path`,
    });
    await recordQualitySnapshot(deps.state, {
      sessionID,
      tool,
      lastCheckOutcome: summarizeSnapshotOutcome(counts),
    });
    return;
  }

  const sessionDir = await resolveSessionDirectory(deps.ctx, sessionID);
  const resolvedTargets: ResolvedTarget[] = extracted.paths.map((raw) => {
    if (sessionDir === null) return { raw, resolved: null };
    const resolution = resolveTargetPath(raw, sessionDir);
    return { raw, resolved: resolution.ok ? resolution.resolved : null };
  });

  const targetByFile = new Map<string, string>();
  for (const entry of resolvedTargets) {
    if (entry.resolved !== null) targetByFile.set(entry.resolved, entry.raw);
  }

  const report = await runner.runChecks({
    sessionDir: sessionDir ?? "",
    files: resolvedTargets.map((entry) => entry.resolved),
    rules: deps.policy.checks,
  });

  const results = Array.isArray(report?.results) ? report.results : [];
  const warnings = Array.isArray(report?.warnings) ? report.warnings : [];
  const warningStrings: string[] = [];
  for (const warning of warnings) {
    const warningText = runnerWarningText(warning);
    warningStrings.push(warningText);
    try {
      addAvailabilityWarning(warningText);
    } catch (error) {
      void error;
    }
  }

  const counts = countOutcomes(results);
  const findings = buildFindingEntries(results, targetByFile);
  if (findings.length > 0) {
    try {
      setRecentFindings(findings);
    } catch (error) {
      void error;
    }
  }

  const notes = buildFindingNotes(results, targetByFile);
  attachMetadata(event, counts, notes);

  const qualityTarget = resolvedTargets[0]?.raw ?? "";
  await appendQualityEvent(deps.state, {
    sessionID,
    tool,
    agent,
    target: toSessionRelativeTarget(qualityTarget, sessionDir),
    outcome: summarizeOutcome(counts),
    summary: `${QUALITY_EVENT_PREFIX}: ${summarizeCounts(counts)}`,
  });
  await recordQualitySnapshot(deps.state, {
    sessionID,
    tool,
    lastCheckOutcome: summarizeSnapshotOutcome(counts),
    warnings: warningStrings,
  });
}

async function runExecuteAfter(
  event: ExecuteAfterEvent,
  deps: EnforcementDeps,
  runner: QualityRunner,
): Promise<void> {
  try {
    await processExecuteAfter(event, deps, runner);
  } catch (error) {
    const detail = truncate(firstNonEmptyLine(describeError(error)) || "unknown error", MAX_EVENT_SUMMARY_DETAIL_CHARS);
    await appendQualityEvent(deps.state, {
      sessionID: readEventString(event, "sessionID"),
      tool: readEventString(event, "tool"),
      agent: readEventString(event, "agent"),
      outcome: "warned",
      summary: `${QUALITY_EVENT_PREFIX} infrastructure warning: ${detail}`,
    });
    await recordQualitySnapshot(deps.state, {
      sessionID: readEventString(event, "sessionID"),
      tool: readEventString(event, "tool"),
      lastCheckOutcome: "warned",
    });
  }
}

async function prescanCheckExecutables(
  deps: EnforcementDeps,
  isAvailable: ExecutableAvailabilityChecker,
): Promise<void> {
  const rules = Array.isArray(deps.policy.checks) ? deps.policy.checks : [];
  for (const rule of rules) {
    let available = false;
    try {
      available = await isAvailable(rule.file);
    } catch (error) {
      void error;
      available = false;
    }
    if (!available) {
      try {
        addAvailabilityWarning(formatMissingBinaryWarning(rule.id, rule.file));
      } catch (error) {
        void error;
      }
    }
  }
}

const defaultRunner: QualityRunner = {
  runChecks(request: CheckRunRequest): Promise<CheckRunReport> {
    return runConfiguredChecks(request);
  },
};

/** Build the `tool.execute.after` hook definition, optionally with injected deps. */
export function createQualityHookDefinition(
  options: QualityHookOptions = {},
): EnforcementHookDefinition {
  const runner = options.runner ?? defaultRunner;
  const isAvailable = options.isAvailable ?? isExecutableAvailable;
  return {
    name: EXECUTE_AFTER_HOOK_NAME,
    async register(deps: EnforcementDeps): Promise<HookRegistration> {
      // Registration-time side effect: surface configured-but-disabled checks
      // (binary absent from PATH) as external-tool availability warnings without
      // ever executing them.
      await prescanCheckExecutables(deps, isAvailable);
      const registration = await deps.ctx.tool.hook("execute.after", async (event) => {
        try {
          await runExecuteAfter(event, deps, runner);
        } catch (error) {
          // Absolute last resort: a quality-gate failure must never throw.
          void error;
        }
      });
      return {
        dispose: () => registration.dispose(),
      };
    },
  };
}

addEnforcementHook(createQualityHookDefinition());
