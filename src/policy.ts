import { readFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { resolveAbsolutePath, resolveTargetPath } from "./paths.ts";

export const SUPPORTED_POLICY_VERSION = 1;

export type EnforcementMode = "on" | "off";
export type ShellRuleEffect = "deny" | "ask";
export type ShellMatchType = "literal" | "regex";

export interface ProtectedPathRule {
  id: string;
  prefixes: string[];
  overrideRequired: boolean;
}

export interface ShellMatch {
  type: ShellMatchType;
  pattern: string;
  caseSensitive: boolean;
}

export interface ShellRule {
  id: string;
  match: ShellMatch;
  effect: ShellRuleEffect;
  message: string;
  overrideRequired: boolean;
}

export interface CheckRule {
  id: string;
  extensions: string[];
  file: string;
  args: string[];
  timeoutMs?: number;
}

export interface PolicyConfig {
  version: number;
  enforcement: EnforcementMode;
  protectedPaths: ProtectedPathRule[];
  shellRules: ShellRule[];
  checks: CheckRule[];
}

export interface PolicyIssue {
  path: string;
  message: string;
  ruleId?: string;
}

export interface PolicyLoadSuccess {
  ok: true;
  policy: PolicyConfig;
}

export interface PolicyLoadFailure {
  ok: false;
  errors: PolicyIssue[];
}

export type PolicyLoadResult = PolicyLoadSuccess | PolicyLoadFailure;

const ROOT_KEYS = new Set(["version", "enforcement", "protectedPaths", "shellRules", "checks"]);
const PROTECTED_PATH_KEYS = new Set(["id", "prefixes", "overrideRequired"]);
const SHELL_RULE_KEYS = new Set(["id", "match", "effect", "message", "overrideRequired"]);
const SHELL_MATCH_KEYS = new Set(["type", "pattern", "caseSensitive"]);
const CHECK_KEYS = new Set(["id", "extensions", "file", "args", "timeoutMs"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function pushIssue(
  errors: PolicyIssue[],
  path: string,
  message: string,
  ruleId?: string,
): void {
  const issue: PolicyIssue = { path, message };
  if (ruleId !== undefined) {
    issue.ruleId = ruleId;
  }
  errors.push(issue);
}

function checkUnknownKeys(
  record: Record<string, unknown>,
  allowed: Set<string>,
  atPath: string,
  errors: PolicyIssue[],
  ruleId?: string,
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) {
      const keyPath = atPath === "$" ? `$.${key}` : `${atPath}.${key}`;
      pushIssue(errors, keyPath, `unknown property "${key}"`, ruleId);
    }
  }
}

function validateRuleId(
  entry: Record<string, unknown>,
  atPath: string,
  seenIds: Set<string>,
  errors: PolicyIssue[],
): string | undefined {
  const id = entry.id;
  if (id === undefined) {
    pushIssue(errors, `${atPath}.id`, "rule id is required");
    return undefined;
  }
  if (typeof id !== "string" || id.trim().length === 0) {
    pushIssue(errors, `${atPath}.id`, "rule id must be a non-empty string");
    return undefined;
  }
  if (seenIds.has(id)) {
    pushIssue(errors, `${atPath}.id`, `duplicate rule id "${id}"`, id);
    return id;
  }
  seenIds.add(id);
  return id;
}

function getRuleArray(
  raw: Record<string, unknown>,
  key: "protectedPaths" | "shellRules" | "checks",
  errors: PolicyIssue[],
): unknown[] | undefined {
  const value = raw[key];
  if (value === undefined) {
    pushIssue(errors, key, `${key} is required and must be an array`);
    return undefined;
  }
  if (!Array.isArray(value)) {
    pushIssue(errors, key, `${key} must be an array`);
    return undefined;
  }
  return value;
}

function validateProtectedPaths(
  entries: unknown[] | undefined,
  errors: PolicyIssue[],
  seenIds: Set<string>,
): ProtectedPathRule[] {
  const rules: ProtectedPathRule[] = [];
  if (entries === undefined) {
    return rules;
  }

  entries.forEach((entry, index) => {
    const atPath = `protectedPaths[${index}]`;
    if (!isRecord(entry)) {
      pushIssue(errors, atPath, "protected path rule must be an object");
      return;
    }

    const ruleId = validateRuleId(entry, atPath, seenIds, errors);
    const issue = (subPath: string, message: string): void => {
      pushIssue(errors, `${atPath}.${subPath}`, message, ruleId);
    };
    checkUnknownKeys(entry, PROTECTED_PATH_KEYS, atPath, errors, ruleId);

    const prefixes: string[] = [];
    if (!Array.isArray(entry.prefixes) || entry.prefixes.length === 0) {
      issue("prefixes", "prefixes must be a non-empty array of strings");
    } else {
      entry.prefixes.forEach((prefix, prefixIndex) => {
        if (typeof prefix !== "string" || prefix.trim().length === 0) {
          issue(`prefixes[${prefixIndex}]`, "prefix must be a non-empty string");
        } else {
          prefixes.push(prefix);
        }
      });
    }

    let overrideRequired = false;
    if (entry.overrideRequired !== undefined) {
      if (typeof entry.overrideRequired !== "boolean") {
        issue("overrideRequired", "overrideRequired must be a boolean");
      } else {
        overrideRequired = entry.overrideRequired;
      }
    }

    rules.push({ id: ruleId ?? "", prefixes, overrideRequired });
  });

  return rules;
}

function validateShellRules(
  entries: unknown[] | undefined,
  errors: PolicyIssue[],
  seenIds: Set<string>,
): ShellRule[] {
  const rules: ShellRule[] = [];
  if (entries === undefined) {
    return rules;
  }

  entries.forEach((entry, index) => {
    const atPath = `shellRules[${index}]`;
    if (!isRecord(entry)) {
      pushIssue(errors, atPath, "shell rule must be an object");
      return;
    }

    const ruleId = validateRuleId(entry, atPath, seenIds, errors);
    const issue = (subPath: string, message: string): void => {
      pushIssue(errors, `${atPath}.${subPath}`, message, ruleId);
    };
    checkUnknownKeys(entry, SHELL_RULE_KEYS, atPath, errors, ruleId);

    let matchType: ShellMatchType | undefined;
    let pattern = "";
    let caseSensitive = true;

    if (!isRecord(entry.match)) {
      issue("match", "match is required and must be an object");
    } else {
      const match = entry.match;
      const matchPath = `${atPath}.match`;
      checkUnknownKeys(match, SHELL_MATCH_KEYS, matchPath, errors, ruleId);

      if (match.type !== "literal" && match.type !== "regex") {
        issue("match.type", 'match.type must be "literal" or "regex"');
      } else {
        matchType = match.type;
      }

      if (typeof match.pattern !== "string" || match.pattern.length === 0) {
        issue("match.pattern", "match.pattern must be a non-empty string");
      } else {
        pattern = match.pattern;
      }

      if (match.caseSensitive !== undefined) {
        if (typeof match.caseSensitive !== "boolean") {
          issue("match.caseSensitive", "match.caseSensitive must be a boolean");
        } else {
          caseSensitive = match.caseSensitive;
        }
      }

      if (matchType === "regex" && pattern.length > 0) {
        try {
          new RegExp(pattern, caseSensitive ? "" : "i");
        } catch (error) {
          issue("match.pattern", `invalid regular expression: ${errorMessage(error)}`);
        }
      }
    }

    let effect: ShellRuleEffect = "ask";
    if (entry.effect === "deny" || entry.effect === "ask") {
      effect = entry.effect;
      if (effect === "deny" && matchType === "regex") {
        issue("effect", '"deny" is only allowed for literal match rules; use "ask" for regex rules');
      }
    } else {
      issue("effect", 'effect must be "deny" or "ask"');
    }

    let message = "";
    if (typeof entry.message !== "string" || entry.message.trim().length === 0) {
      issue("message", "message must be a non-empty string");
    } else {
      message = entry.message;
    }

    let overrideRequired = false;
    if (typeof entry.overrideRequired !== "boolean") {
      issue("overrideRequired", "overrideRequired must be a boolean");
    } else {
      overrideRequired = entry.overrideRequired;
    }

    rules.push({
      id: ruleId ?? "",
      match: { type: matchType ?? "literal", pattern, caseSensitive },
      effect,
      message,
      overrideRequired,
    });
  });

  return rules;
}

function validateChecks(
  entries: unknown[] | undefined,
  errors: PolicyIssue[],
  seenIds: Set<string>,
): CheckRule[] {
  const rules: CheckRule[] = [];
  if (entries === undefined) {
    return rules;
  }

  entries.forEach((entry, index) => {
    const atPath = `checks[${index}]`;
    if (!isRecord(entry)) {
      pushIssue(errors, atPath, "check rule must be an object");
      return;
    }

    const ruleId = validateRuleId(entry, atPath, seenIds, errors);
    const issue = (subPath: string, message: string): void => {
      pushIssue(errors, `${atPath}.${subPath}`, message, ruleId);
    };
    checkUnknownKeys(entry, CHECK_KEYS, atPath, errors, ruleId);

    const extensions: string[] = [];
    if (!Array.isArray(entry.extensions) || entry.extensions.length === 0) {
      issue("extensions", "extensions must be a non-empty array of strings");
    } else {
      entry.extensions.forEach((extension, extensionIndex) => {
        if (typeof extension !== "string" || extension.trim().length === 0) {
          issue(`extensions[${extensionIndex}]`, "extension must be a non-empty string");
        } else {
          extensions.push(extension);
        }
      });
    }

    let file = "";
    if (typeof entry.file !== "string" || entry.file.trim().length === 0) {
      issue("file", "file must be a non-empty string");
    } else {
      file = entry.file;
    }

    const args: string[] = [];
    if (!Array.isArray(entry.args)) {
      issue("args", "args must be an array of strings");
    } else {
      entry.args.forEach((arg, argIndex) => {
        if (typeof arg !== "string") {
          issue(`args[${argIndex}]`, "arg must be a string");
        } else {
          args.push(arg);
        }
      });
    }

    let timeoutMs: number | undefined;
    if (entry.timeoutMs !== undefined) {
      if (
        typeof entry.timeoutMs !== "number" ||
        !Number.isInteger(entry.timeoutMs) ||
        entry.timeoutMs < 1 ||
        entry.timeoutMs > 5000
      ) {
        issue("timeoutMs", "timeoutMs must be an integer between 1 and 5000");
      } else {
        timeoutMs = entry.timeoutMs;
      }
    }

    const check: CheckRule = { id: ruleId ?? "", extensions, file, args };
    if (timeoutMs !== undefined) {
      check.timeoutMs = timeoutMs;
    }
    rules.push(check);
  });

  return rules;
}

export function parsePolicy(raw: unknown): PolicyLoadResult {
  const errors: PolicyIssue[] = [];

  if (!isRecord(raw)) {
    pushIssue(errors, "$", "policy must be a JSON object");
    return { ok: false, errors };
  }
  checkUnknownKeys(raw, ROOT_KEYS, "$", errors);

  const version = raw.version;
  if (version === undefined) {
    pushIssue(
      errors,
      "version",
      `policy version is required (expected ${SUPPORTED_POLICY_VERSION})`,
    );
  } else if (
    typeof version !== "number" ||
    !Number.isInteger(version) ||
    version !== SUPPORTED_POLICY_VERSION
  ) {
    pushIssue(
      errors,
      "version",
      `unsupported policy version ${String(version)}; expected ${SUPPORTED_POLICY_VERSION}`,
    );
  }

  let enforcement: EnforcementMode = "on";
  if (raw.enforcement !== undefined) {
    if (raw.enforcement === "on" || raw.enforcement === "off") {
      enforcement = raw.enforcement;
    } else {
      pushIssue(errors, "enforcement", 'enforcement must be "on" or "off"');
    }
  }

  const seenIds = new Set<string>();
  const protectedPaths = validateProtectedPaths(
    getRuleArray(raw, "protectedPaths", errors),
    errors,
    seenIds,
  );
  const shellRules = validateShellRules(
    getRuleArray(raw, "shellRules", errors),
    errors,
    seenIds,
  );
  const checks = validateChecks(getRuleArray(raw, "checks", errors), errors, seenIds);

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    policy: {
      version: SUPPORTED_POLICY_VERSION,
      enforcement,
      protectedPaths,
      shellRules,
      checks,
    },
  };
}

export async function loadPolicyFile(filePath: string): Promise<PolicyLoadResult> {
  let text: string;
  try {
    text = await readFile(filePath, "utf8");
  } catch (error) {
    return {
      ok: false,
      errors: [
        {
          path: "$",
          message: `failed to read policy file "${filePath}": ${errorMessage(error)}`,
        },
      ],
    };
  }

  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    return {
      ok: false,
      errors: [
        {
          path: "$",
          message: `malformed policy JSON: ${errorMessage(error)}`,
        },
      ],
    };
  }

  return parsePolicy(raw);
}

export function formatPolicyIssues(issues: readonly PolicyIssue[]): string {
  return issues.map((issue) => `${issue.path}: ${issue.message}`).join("; ");
}

export type DecisionKind = "allow" | "ask" | "deny";

export type FileOperationKind = "write" | "edit" | "patch";

export interface DecisionRecord {
  ruleId: string;
  target: string;
  remediation: string;
  overrideRequired: boolean;
}

export interface EvaluationDecision {
  kind: DecisionKind;
  record?: DecisionRecord;
  message?: string;
  summary?: string;
}

export const PATH_UNRESOLVED_RULE_ID = "PATH_UNRESOLVED";
export const ENGINE_ERROR_RULE_ID = "ENGINE_ERROR";

const PATH_DENY_REMEDIATION =
  "Do not modify this protected path; choose a target inside the session working directory.";
const PATH_ESCALATION_REMEDIATION =
  "Confirm this modification through native OpenCode permission escalation, or choose a target inside the session working directory.";
const PATH_UNRESOLVED_REMEDIATION =
  "Resolve the path to a real location inside the session directory.";
const ENGINE_ERROR_REMEDIATION =
  "Fix the policy configuration or evaluation error before retrying.";

function safeTargetString(value: unknown): string {
  try {
    return typeof value === "string" ? value : String(value);
  } catch {
    return "<unprintable>";
  }
}

function safeErrorMessage(error: unknown): string {
  try {
    if (error instanceof Error && error.message.length > 0) {
      return error.message;
    }
    return String(error);
  } catch {
    return "unknown error";
  }
}

function violationDecision(
  kind: "ask" | "deny",
  ruleId: string,
  target: string,
  remediation: string,
  overrideRequired: boolean,
  summary: string,
  detail?: string,
): EvaluationDecision {
  const record: DecisionRecord = { ruleId, target, remediation, overrideRequired };
  const verb = kind === "deny" ? "Blocked" : "Escalated";
  const base = `${verb} by policy rule "${ruleId}" for target "${target}": ${remediation}`;
  const message = detail !== undefined && detail.length > 0 ? `${base} (${detail})` : base;
  return { kind, record, message, summary };
}

function engineErrorDecision(
  scope: "file" | "shell",
  rawValue: unknown,
  error: unknown,
): EvaluationDecision {
  const target = safeTargetString(rawValue);
  const detail = safeErrorMessage(error);
  const record: DecisionRecord = {
    ruleId: ENGINE_ERROR_RULE_ID,
    target,
    remediation: ENGINE_ERROR_REMEDIATION,
    overrideRequired: false,
  };
  return {
    kind: "deny",
    record,
    message: `Blocked by policy rule "${ENGINE_ERROR_RULE_ID}" for target "${target}": ${ENGINE_ERROR_REMEDIATION} (${detail})`,
    summary: `Policy engine error denied ${scope} operation (${ENGINE_ERROR_RULE_ID})`,
  };
}

function canonicalizeProtectedPrefix(
  rawPrefix: string,
  sessionDir: string,
): string | undefined {
  if (
    typeof rawPrefix !== "string" ||
    rawPrefix.trim().length === 0 ||
    rawPrefix.includes("\0")
  ) {
    return undefined;
  }

  let prefix = rawPrefix;
  if (prefix === "~") {
    prefix = os.homedir();
  } else if (prefix.startsWith("~/")) {
    prefix = `${os.homedir()}${prefix.slice(1)}`;
  }

  if (prefix.endsWith("/**")) {
    prefix = prefix.slice(0, -3);
    if (prefix.length === 0) {
      prefix = "/";
    }
  }

  if (path.isAbsolute(prefix)) {
    const resolved = resolveAbsolutePath(prefix);
    return resolved.ok ? resolved.resolved : undefined;
  }

  // Session-relative prefix: realpath-based resolution when the path exists,
  // lexical `path.resolve(sessionDir, prefix)` normalization as fallback so a
  // not-yet-existing directory (for example `.git` in a non-git project) still
  // protects. A well-formed relative prefix is never skipped as malformed.
  const sessionBase = resolveAbsolutePath(sessionDir);
  const base = sessionBase.ok ? sessionBase.resolved : sessionDir;
  const candidate = path.resolve(base, prefix);
  const resolved = resolveAbsolutePath(candidate);
  return resolved.ok ? resolved.resolved : candidate;
}

function targetMatchesPrefix(target: string, prefix: string): boolean {
  if (target === prefix) {
    return true;
  }
  const boundary = prefix.endsWith(path.sep) ? prefix : `${prefix}${path.sep}`;
  return target.startsWith(boundary);
}

function isUsableProtectedPathRule(rule: unknown): rule is ProtectedPathRule {
  if (!isRecord(rule)) {
    return false;
  }
  if (typeof rule.id !== "string" || rule.id.trim().length === 0) {
    return false;
  }
  if (!Array.isArray(rule.prefixes) || rule.prefixes.length === 0) {
    return false;
  }
  for (const prefix of rule.prefixes) {
    if (typeof prefix !== "string" || prefix.trim().length === 0) {
      return false;
    }
  }
  return typeof rule.overrideRequired === "boolean";
}

function isUsableShellRule(rule: unknown): rule is ShellRule {
  if (!isRecord(rule)) {
    return false;
  }
  if (typeof rule.id !== "string" || rule.id.trim().length === 0) {
    return false;
  }
  const match = rule.match;
  if (!isRecord(match)) {
    return false;
  }
  if (match.type !== "literal" && match.type !== "regex") {
    return false;
  }
  if (typeof match.pattern !== "string" || match.pattern.length === 0) {
    return false;
  }
  if (typeof match.caseSensitive !== "boolean") {
    return false;
  }
  if (rule.effect !== "deny" && rule.effect !== "ask") {
    return false;
  }
  if (rule.effect === "deny" && match.type === "regex") {
    return false;
  }
  if (typeof rule.message !== "string" || rule.message.trim().length === 0) {
    return false;
  }
  if (typeof rule.overrideRequired !== "boolean") {
    return false;
  }
  if (match.type === "regex") {
    try {
      new RegExp(match.pattern, match.caseSensitive ? "" : "i");
    } catch {
      return false;
    }
  }
  return true;
}

function shellRuleMatches(rule: ShellRule, command: string): boolean {
  const { type, pattern, caseSensitive } = rule.match;
  if (type === "literal") {
    return caseSensitive
      ? command.includes(pattern)
      : command.toLowerCase().includes(pattern.toLowerCase());
  }
  return new RegExp(pattern, caseSensitive ? "" : "i").test(command);
}

/**
 * Evaluate a file-modification target against the configured protected-path rules.
 * Matching runs on the resolved target path from `resolveTargetPath`; a protected
 * prefix protects itself and everything beneath it. Prefixes may be absolute,
 * `~`-rooted, or session-relative (resolved against `sessionDir`: realpath when
 * present, lexical `path.resolve` fallback otherwise). Fail-closed: an unresolved
 * target yields a `deny` decision with the `PATH_UNRESOLVED` rule id, and any
 * thrown evaluation error yields a `deny` with `ENGINE_ERROR`. A rule with
 * `overrideRequired: true` produces an `ask` (native escalation) decision; a rule
 * with `overrideRequired: false` is a hard `deny`. Malformed rule entries are
 * ignored as invalid.
 */
export function evaluateFileOperation(
  policy: PolicyConfig,
  rawTarget: string,
  sessionDir: string,
  operation: FileOperationKind,
): EvaluationDecision {
  try {
    const resolved = resolveTargetPath(rawTarget, sessionDir);
    if (!resolved.ok) {
      const target = safeTargetString(rawTarget);
      return violationDecision(
        "deny",
        PATH_UNRESOLVED_RULE_ID,
        target,
        PATH_UNRESOLVED_REMEDIATION,
        false,
        `Denied ${safeTargetString(operation)} of unresolved path (${PATH_UNRESOLVED_RULE_ID})`,
        resolved.detail,
      );
    }

    const rules: unknown = policy.protectedPaths;
    if (!Array.isArray(rules)) {
      throw new TypeError("policy.protectedPaths must be an array");
    }

    for (const rule of rules) {
      if (!isUsableProtectedPathRule(rule)) {
        continue;
      }
      let matched = false;
      for (const rawPrefix of rule.prefixes) {
        const prefix = canonicalizeProtectedPrefix(rawPrefix, sessionDir);
        if (prefix === undefined) {
          continue;
        }
        if (targetMatchesPrefix(resolved.resolved, prefix)) {
          matched = true;
          break;
        }
      }
      if (!matched) {
        continue;
      }

      const kind: "ask" | "deny" = rule.overrideRequired ? "ask" : "deny";
      const remediation = rule.overrideRequired
        ? PATH_ESCALATION_REMEDIATION
        : PATH_DENY_REMEDIATION;
      const operationText = safeTargetString(operation);
      const summary = `${kind === "deny" ? "Denied" : "Escalation required for"} ${operationText} to protected path (rule ${rule.id})`;
      return violationDecision(
        kind,
        rule.id,
        resolved.resolved,
        remediation,
        rule.overrideRequired,
        summary,
      );
    }

    return { kind: "allow" };
  } catch (error) {
    return engineErrorDecision("file", rawTarget, error);
  }
}

/**
 * Evaluate a full shell command string against the configured shell rules.
 * `literal` rules perform substring matching honoring `caseSensitive`; `regex`
 * rules test a JavaScript RegExp. The first matching rule wins: `effect: "deny"`
 * yields a `deny`, `effect: "ask"` yields an `ask`. No matching rule yields
 * `allow` with no record. Any thrown evaluation error fails closed with an
 * `ENGINE_ERROR` deny; malformed rule entries are ignored as invalid.
 */
export function evaluateShellCommand(
  policy: PolicyConfig,
  command: string,
): EvaluationDecision {
  try {
    if (typeof command !== "string") {
      throw new TypeError("shell command must be a string");
    }

    const rules: unknown = policy.shellRules;
    if (!Array.isArray(rules)) {
      throw new TypeError("policy.shellRules must be an array");
    }

    for (const rule of rules) {
      if (!isUsableShellRule(rule)) {
        continue;
      }
      if (!shellRuleMatches(rule, command)) {
        continue;
      }

      const kind: "ask" | "deny" = rule.effect === "deny" ? "deny" : "ask";
      const record: DecisionRecord = {
        ruleId: rule.id,
        target: command,
        remediation: rule.message,
        overrideRequired: rule.overrideRequired,
      };
      return {
        kind,
        record,
        message: rule.message,
        summary: `${kind === "deny" ? "Denied" : "Escalation required for"} shell command matching rule ${rule.id}`,
      };
    }

    return { kind: "allow" };
  } catch (error) {
    return engineErrorDecision("shell", command, error);
  }
}
