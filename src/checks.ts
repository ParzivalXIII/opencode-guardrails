import { spawn, type ChildProcess } from "node:child_process";
import { constants as fsConstants } from "node:fs";
import { access } from "node:fs/promises";
import { delimiter, extname, join } from "node:path";

import type { CheckRule } from "./policy.ts";

export type { CheckRule } from "./policy.ts";

export const DEFAULT_CHECK_TIMEOUT_MS = 3000;
export const MAX_CHECK_TIMEOUT_MS = 5000;
export const MAX_OUTPUT_BYTES = 8192;
export const SIGKILL_ESCALATION_MS = 250;
export const OUTPUT_TRUNCATION_MARKER = "\n...[truncated]";

export type CheckOutcome = "passed" | "findings" | "warned" | "skipped";
export type CheckWarnReason = "missing-binary" | "crash" | "timeout" | "spawn-failure";
export type CheckSkipReason = "no-applicable-check" | "slot-busy" | "unidentifiable-file";

export interface CheckResult {
  file: string | null;
  ruleId: string | null;
  outcome: CheckOutcome;
  reason: CheckWarnReason | CheckSkipReason | null;
  message: string | null;
  durationMs: number;
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  outputTruncated: boolean;
  findings: string | null;
  timedOut: boolean;
  terminated: boolean;
}

export interface CheckAvailabilityWarning {
  ruleId: string;
  executable: string;
  reason: "missing-binary" | "spawn-failure";
  message: string;
}

export interface CheckRunReport {
  results: CheckResult[];
  warnings: CheckAvailabilityWarning[];
}

export interface CheckRunRequest {
  sessionDir: string;
  files: readonly (string | null | undefined)[];
  rules: readonly CheckRule[];
}

export interface CheckRunner {
  runChecks(request: CheckRunRequest): Promise<CheckRunReport>;
  isBusy(): boolean;
}

interface OutputCapture {
  push(chunk: Buffer | string): void;
  result(): { text: string; truncated: boolean };
}

function createOutputCapture(): OutputCapture {
  const chunks: Buffer[] = [];
  let size = 0;
  let truncated = false;

  return {
    push(chunk: Buffer | string): void {
      const buffer = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      if (size >= MAX_OUTPUT_BYTES) {
        truncated = true;
        return;
      }
      const remaining = MAX_OUTPUT_BYTES - size;
      if (buffer.length <= remaining) {
        chunks.push(buffer);
        size += buffer.length;
        return;
      }
      chunks.push(buffer.subarray(0, remaining));
      size = MAX_OUTPUT_BYTES;
      truncated = true;
    },
    result(): { text: string; truncated: boolean } {
      const raw = Buffer.concat(chunks, size);
      if (!truncated) {
        return { text: raw.toString("utf8"), truncated: false };
      }
      const marker = Buffer.from(OUTPUT_TRUNCATION_MARKER, "utf8");
      const keepBytes = Math.max(0, MAX_OUTPUT_BYTES - marker.length);
      const kept = raw.subarray(0, Math.min(raw.length, keepBytes));
      return {
        text: Buffer.concat([kept, marker]).toString("utf8"),
        truncated: true,
      };
    },
  };
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function resolveCheckTimeoutMs(timeoutMs: number | undefined): number {
  if (timeoutMs === undefined || !Number.isFinite(timeoutMs)) {
    return DEFAULT_CHECK_TIMEOUT_MS;
  }
  if (timeoutMs > MAX_CHECK_TIMEOUT_MS) {
    return MAX_CHECK_TIMEOUT_MS;
  }
  if (timeoutMs < 1) {
    return 1;
  }
  return Math.floor(timeoutMs);
}

function buildArgs(rule: CheckRule, file: string): string[] {
  let substituted = false;
  const args = rule.args.map((arg) => {
    if (arg.includes("{file}")) {
      substituted = true;
      return arg.split("{file}").join(file);
    }
    return arg;
  });
  if (!substituted) {
    args.push(file);
  }
  return args;
}

function matchesExtension(file: string, rule: CheckRule): boolean {
  const extension = extname(file);
  return extension.length > 0 && rule.extensions.includes(extension);
}

function baseResult(file: string | null, ruleId: string | null): CheckResult {
  return {
    file,
    ruleId,
    outcome: "passed",
    reason: null,
    message: null,
    durationMs: 0,
    exitCode: null,
    signal: null,
    stdout: "",
    stderr: "",
    outputTruncated: false,
    findings: null,
    timedOut: false,
    terminated: false,
  };
}

export async function isExecutableAvailable(
  file: string,
  pathValue: string | undefined = process.env.PATH,
): Promise<boolean> {
  if (typeof file !== "string" || file.trim().length === 0) {
    return false;
  }

  const candidates: string[] = [];
  if (file.includes("/") || file.includes("\\")) {
    candidates.push(file);
  } else {
    const envPath = pathValue ?? "";
    for (const directory of envPath.split(delimiter)) {
      if (directory.length === 0) {
        continue;
      }
      candidates.push(join(directory, file));
    }
  }

  for (const candidate of candidates) {
    try {
      await access(candidate, fsConstants.X_OK);
      return true;
    } catch {
      continue;
    }
  }
  return false;
}

interface CheckSlotState {
  busy: boolean;
}

const CHECK_SLOT_KEY = Symbol.for("opencode-guardrails.check-slot.v1");

function isCheckSlotState(value: unknown): value is CheckSlotState {
  return (
    typeof value === "object" &&
    value !== null &&
    "busy" in value &&
    typeof (value as { busy?: unknown }).busy === "boolean"
  );
}

/**
 * Process-wide single-concurrency-slot coordination shared by every check
 * runner instance and plugin location in this server process (and across
 * module reloads). A runner created before a reload observes the same slot.
 */
function getCheckSlotState(): CheckSlotState {
  const holder = globalThis as unknown as Record<symbol, unknown>;
  const existing = holder[CHECK_SLOT_KEY];
  if (isCheckSlotState(existing)) return existing;
  const state: CheckSlotState = { busy: false };
  holder[CHECK_SLOT_KEY] = state;
  return state;
}

export function createCheckRunner(): CheckRunner {
  const slot = getCheckSlotState();

  function runSingleCheck(
    sessionDir: string,
    file: string,
    rule: CheckRule,
    warnings: CheckAvailabilityWarning[],
  ): Promise<CheckResult> {
    if (slot.busy) {
      const skipped = baseResult(file, rule.id);
      skipped.outcome = "skipped";
      skipped.reason = "slot-busy";
      skipped.message = `skipped: check slot busy for rule "${rule.id}" on "${file}"`;
      return Promise.resolve(skipped);
    }

    slot.busy = true;
    const startedAt = Date.now();
    const timeoutMs = resolveCheckTimeoutMs(rule.timeoutMs);
    const args = buildArgs(rule, file);
    const captureOut = createOutputCapture();
    const captureErr = createOutputCapture();

    const result = baseResult(file, rule.id);

    return new Promise<CheckResult>((resolve) => {
      let settled = false;
      let child: ChildProcess | undefined;
      let timeoutTimer: NodeJS.Timeout | undefined;
      let killTimer: NodeJS.Timeout | undefined;
      let timedOut = false;
      let terminated = false;
      let terminationSignal = "SIGTERM";

      const finish = (partial: Partial<CheckResult>): void => {
        if (settled) {
          return;
        }
        settled = true;
        if (timeoutTimer !== undefined) {
          clearTimeout(timeoutTimer);
        }
        if (killTimer !== undefined) {
          clearTimeout(killTimer);
        }
        slot.busy = false;

        const out = captureOut.result();
        const err = captureErr.result();
        result.durationMs = Date.now() - startedAt;
        result.stdout = out.text;
        result.stderr = err.text;
        result.outputTruncated = out.truncated || err.truncated;
        result.timedOut = timedOut;
        result.terminated = terminated;
        Object.assign(result, partial);

        if (result.outcome === "findings") {
          const parts = [err.text.trim(), out.text.trim()].filter((part) => part.length > 0);
          result.findings = parts.join("\n");
          if (result.message === null) {
            result.message = `check exited with code ${String(result.exitCode)}`;
          }
        }

        resolve(result);
      };

      try {
        child = spawn(rule.file, args, {
          shell: false,
          cwd: sessionDir,
          stdio: ["ignore", "pipe", "pipe"],
          windowsHide: true,
        });
      } catch (error) {
        const message = `failed to spawn check executable "${rule.file}": ${errorMessage(error)}`;
        warnings.push({
          ruleId: rule.id,
          executable: rule.file,
          reason: "spawn-failure",
          message,
        });
        finish({ outcome: "warned", reason: "spawn-failure", message });
        return;
      }

      child.stdout?.on("data", (chunk: Buffer | string) => captureOut.push(chunk));
      child.stderr?.on("data", (chunk: Buffer | string) => captureErr.push(chunk));

      timeoutTimer = setTimeout(() => {
        if (settled) {
          return;
        }
        timedOut = true;
        terminated = true;
        terminationSignal = "SIGTERM";
        child?.kill("SIGTERM");
        killTimer = setTimeout(() => {
          if (settled) {
            return;
          }
          terminationSignal = "SIGKILL";
          child?.kill("SIGKILL");
        }, SIGKILL_ESCALATION_MS);
      }, timeoutMs);

      child.on("error", (error: NodeJS.ErrnoException) => {
        const missing = error.code === "ENOENT";
        const reason: CheckAvailabilityWarning["reason"] = missing ? "missing-binary" : "spawn-failure";
        const message = missing
          ? `check executable "${rule.file}" is not available: ${error.message}`
          : `check executable "${rule.file}" failed to start: ${error.message}`;
        warnings.push({
          ruleId: rule.id,
          executable: rule.file,
          reason,
          message,
        });
        finish({ outcome: "warned", reason, message });
      });

      child.on("close", (code, signal) => {
        if (settled) {
          return;
        }
        if (timedOut) {
          finish({
            outcome: "warned",
            reason: "timeout",
            message: `check timed out after ${timeoutMs} ms and was terminated (${terminationSignal})`,
            exitCode: code,
            signal,
          });
          return;
        }
        if (signal !== null) {
          finish({
            outcome: "warned",
            reason: "crash",
            message: `check process crashed with signal ${signal}`,
            exitCode: code,
            signal,
          });
          return;
        }
        if (code === 0) {
          finish({ outcome: "passed", exitCode: 0, signal: null });
          return;
        }
        finish({ outcome: "findings", exitCode: code, signal: null });
      });
    });
  }

  async function runChecks(request: CheckRunRequest): Promise<CheckRunReport> {
    const results: CheckResult[] = [];
    const warnings: CheckAvailabilityWarning[] = [];

    for (const rawFile of request.files) {
      if (typeof rawFile !== "string" || rawFile.trim().length === 0) {
        const skipped = baseResult(null, null);
        skipped.outcome = "skipped";
        skipped.reason = "unidentifiable-file";
        skipped.message = "skipped: modified file path is not identifiable";
        results.push(skipped);
        continue;
      }

      const matchingRules = request.rules.filter((rule) => matchesExtension(rawFile, rule));
      if (matchingRules.length === 0) {
        const extension = extname(rawFile);
        const skipped = baseResult(rawFile, null);
        skipped.outcome = "skipped";
        skipped.reason = "no-applicable-check";
        skipped.message = `skipped: no configured check applies to extension "${extension.length > 0 ? extension : "(none)"}"`;
        results.push(skipped);
        continue;
      }

      for (const rule of matchingRules) {
        const result = await runSingleCheck(request.sessionDir, rawFile, rule, warnings);
        results.push(result);
      }
    }

    return { results, warnings };
  }

  return {
    runChecks,
    isBusy(): boolean {
      return slot.busy;
    },
  };
}

const defaultRunner = createCheckRunner();

export function runChecks(request: CheckRunRequest): Promise<CheckRunReport> {
  return defaultRunner.runChecks(request);
}

export function isCheckSlotBusy(): boolean {
  return defaultRunner.isBusy();
}
