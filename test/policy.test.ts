import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  formatPolicyIssues,
  loadPolicyFile,
  parsePolicy,
  type PolicyConfig,
  type PolicyIssue,
} from "../src/policy.ts";

function validRawPolicy(): Record<string, unknown> {
  return {
    version: 1,
    protectedPaths: [
      { id: "protected-ssh", prefixes: ["~/.ssh"], overrideRequired: false },
    ],
    shellRules: [
      {
        id: "shell-mkfs-deny",
        match: { type: "literal", pattern: "mkfs" },
        effect: "deny",
        message: "mkfs is blocked",
        overrideRequired: false,
      },
      {
        id: "shell-rm-rf-ask",
        match: { type: "regex", pattern: "rm\\s+-rf\\s+/(\\s|$)", caseSensitive: true },
        effect: "ask",
        message: "Review recursive root delete",
        overrideRequired: true,
      },
    ],
    checks: [
      {
        id: "check-node-js",
        extensions: [".js", ".mjs", ".cjs"],
        file: "node",
        args: ["--check"],
        timeoutMs: 3000,
      },
      {
        id: "check-jq-json",
        extensions: [".json"],
        file: "jq",
        args: ["empty"],
      },
    ],
  };
}

function issuesPaths(issues: PolicyIssue[]): string[] {
  return issues.map((issue) => issue.path);
}

async function withPolicyFile(
  contents: string,
  run: (filePath: string) => Promise<void>,
): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), "guardrails-policy-"));
  try {
    const filePath = join(dir, "policy.json");
    await writeFile(filePath, contents, "utf8");
    await run(filePath);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("valid policy loads, defaults enforcement to on, and preserves rule ids", async () => {
  const raw = validRawPolicy();
  // Omit optional properties to exercise defaults.
  (raw.protectedPaths as Record<string, unknown>[])[0] = {
    id: "protected-ssh",
    prefixes: ["~/.ssh"],
  };
  const shellRules = raw.shellRules as Record<string, unknown>[];
  shellRules[0] = {
    id: "shell-mkfs-deny",
    match: { type: "literal", pattern: "mkfs" },
    effect: "deny",
    message: "mkfs is blocked",
    overrideRequired: false,
  };

  await withPolicyFile(JSON.stringify(raw), async (filePath) => {
    const result = await loadPolicyFile(filePath);
    assert.equal(result.ok, true);
    if (!result.ok) return;

    const policy: PolicyConfig = result.policy;
    assert.equal(policy.version, 1);
    assert.equal(policy.enforcement, "on");
    assert.deepEqual(
      policy.protectedPaths.map((rule) => rule.id),
      ["protected-ssh"],
    );
    assert.equal(policy.protectedPaths[0].overrideRequired, false);
    assert.deepEqual(
      policy.shellRules.map((rule) => rule.id),
      ["shell-mkfs-deny", "shell-rm-rf-ask"],
    );
    assert.equal(policy.shellRules[0].match.caseSensitive, true);
    assert.equal(policy.shellRules[0].effect, "deny");
    assert.equal(policy.shellRules[0].overrideRequired, false);
    assert.equal(policy.shellRules[1].match.caseSensitive, true);
    assert.equal(policy.shellRules[1].effect, "ask");
    assert.equal(policy.checks[0].timeoutMs, 3000);
    assert.equal(policy.checks[1].timeoutMs, undefined);
    assert.deepEqual(
      policy.checks.map((rule) => rule.id),
      ["check-node-js", "check-jq-json"],
    );
  });
});

test("explicit enforcement off and on are both valid", () => {
  for (const enforcement of ["on", "off"] as const) {
    const raw = validRawPolicy();
    raw.enforcement = enforcement;
    const result = parsePolicy(raw);
    assert.equal(result.ok, true);
    if (result.ok) {
      assert.equal(result.policy.enforcement, enforcement);
    }
  }
});

test("malformed JSON fails without returning a partial policy", async () => {
  await withPolicyFile('{ "version": 1, "shellRules": [', async (filePath) => {
    const result = await loadPolicyFile(filePath);
    assert.equal(result.ok, false);
    assert.equal("policy" in result, false);
    if (result.ok) return;
    assert.equal(result.errors.length, 1);
    assert.equal(result.errors[0].path, "$");
    assert.match(result.errors[0].message, /malformed policy JSON/);
  });
});

test("missing or unreadable policy file fails", async () => {
  const result = await loadPolicyFile(
    join(tmpdir(), "guardrails-policy-does-not-exist", "policy.json"),
  );
  assert.equal(result.ok, false);
  assert.equal("policy" in result, false);
  if (result.ok) return;
  assert.equal(result.errors[0].path, "$");
  assert.match(result.errors[0].message, /failed to read policy file/);
});

test("missing, non-numeric, or unsupported version fails", () => {
  const missing = validRawPolicy();
  delete missing.version;
  const missingResult = parsePolicy(missing);
  assert.equal(missingResult.ok, false);
  assert.equal("policy" in missingResult, false);
  if (!missingResult.ok) {
    assert.deepEqual(issuesPaths(missingResult.errors), ["version"]);
  }

  for (const version of [0, 2, "1", null, 1.5]) {
    const raw = validRawPolicy();
    raw.version = version;
    const result = parsePolicy(raw);
    assert.equal(result.ok, false, `version ${String(version)} should fail`);
    assert.equal("policy" in result, false);
    if (!result.ok) {
      assert.deepEqual(issuesPaths(result.errors), ["version"]);
    }
  }
});

test("missing rule ids fail in every rule category", () => {
  const missingProtected = validRawPolicy();
  delete (missingProtected.protectedPaths as Record<string, unknown>[])[0].id;
  const protectedResult = parsePolicy(missingProtected);
  assert.equal(protectedResult.ok, false);
  if (!protectedResult.ok) {
    assert.ok(issuesPaths(protectedResult.errors).includes("protectedPaths[0].id"));
  }

  const missingShell = validRawPolicy();
  delete (missingShell.shellRules as Record<string, unknown>[])[0].id;
  const shellResult = parsePolicy(missingShell);
  assert.equal(shellResult.ok, false);
  if (!shellResult.ok) {
    assert.ok(issuesPaths(shellResult.errors).includes("shellRules[0].id"));
  }

  const missingCheck = validRawPolicy();
  delete (missingCheck.checks as Record<string, unknown>[])[0].id;
  const checkResult = parsePolicy(missingCheck);
  assert.equal(checkResult.ok, false);
  if (!checkResult.ok) {
    assert.ok(issuesPaths(checkResult.errors).includes("checks[0].id"));
  }
});

test("duplicate rule ids fail, including across rule categories", () => {
  const duplicate = validRawPolicy();
  (duplicate.checks as Record<string, unknown>[])[1].id = "shell-mkfs-deny";
  const result = parsePolicy(duplicate);
  assert.equal(result.ok, false);
  assert.equal("policy" in result, false);
  if (!result.ok) {
    assert.equal(result.errors.length, 1);
    assert.equal(result.errors[0].path, "checks[1].id");
    assert.equal(result.errors[0].ruleId, "shell-mkfs-deny");
    assert.match(result.errors[0].message, /duplicate rule id/);
  }
});

test("invalid regex in a shell rule fails validation", () => {
  const raw = validRawPolicy();
  (raw.shellRules as Record<string, unknown>[])[1].match = {
    type: "regex",
    pattern: "(unclosed",
    caseSensitive: true,
  };
  const result = parsePolicy(raw);
  assert.equal(result.ok, false);
  assert.equal("policy" in result, false);
  if (!result.ok) {
    assert.equal(result.errors[0].path, "shellRules[1].match.pattern");
    assert.equal(result.errors[0].ruleId, "shell-rm-rf-ask");
    assert.match(result.errors[0].message, /invalid regular expression/);
  }
});

test("invalid shell rule effect, message, and overrideRequired fail", () => {
  const badEffect = validRawPolicy();
  (badEffect.shellRules as Record<string, unknown>[])[0].effect = "allow";
  const effectResult = parsePolicy(badEffect);
  assert.equal(effectResult.ok, false);
  if (!effectResult.ok) {
    assert.ok(issuesPaths(effectResult.errors).includes("shellRules[0].effect"));
  }

  const nonStringMessage = validRawPolicy();
  (nonStringMessage.shellRules as Record<string, unknown>[])[0].message = 42;
  const messageResult = parsePolicy(nonStringMessage);
  assert.equal(messageResult.ok, false);
  if (!messageResult.ok) {
    assert.ok(issuesPaths(messageResult.errors).includes("shellRules[0].message"));
  }

  const missingOverride = validRawPolicy();
  delete (missingOverride.shellRules as Record<string, unknown>[])[0].overrideRequired;
  const overrideResult = parsePolicy(missingOverride);
  assert.equal(overrideResult.ok, false);
  if (!overrideResult.ok) {
    assert.ok(issuesPaths(overrideResult.errors).includes("shellRules[0].overrideRequired"));
  }

  const denyRegex = validRawPolicy();
  (denyRegex.shellRules as Record<string, unknown>[])[1].effect = "deny";
  const denyRegexResult = parsePolicy(denyRegex);
  assert.equal(denyRegexResult.ok, false);
  if (!denyRegexResult.ok) {
    assert.ok(issuesPaths(denyRegexResult.errors).includes("shellRules[1].effect"));
  }
});

test("out-of-range or malformed timeoutMs fails while boundary values pass", () => {
  for (const timeoutMs of [0, -1, 5001, 3000.5, "3000", null]) {
    const raw = validRawPolicy();
    (raw.checks as Record<string, unknown>[])[0].timeoutMs = timeoutMs;
    const result = parsePolicy(raw);
    assert.equal(result.ok, false, `timeoutMs ${String(timeoutMs)} should fail`);
    assert.equal("policy" in result, false);
    if (!result.ok) {
      assert.ok(issuesPaths(result.errors).includes("checks[0].timeoutMs"));
    }
  }

  for (const timeoutMs of [1, 5000]) {
    const raw = validRawPolicy();
    (raw.checks as Record<string, unknown>[])[0].timeoutMs = timeoutMs;
    const result = parsePolicy(raw);
    assert.equal(result.ok, true);
    if (result.ok) {
      assert.equal(result.policy.checks[0].timeoutMs, timeoutMs);
    }
  }
});

test("empty rule arrays are valid", () => {
  const raw = {
    version: 1,
    protectedPaths: [],
    shellRules: [],
    checks: [],
  };
  const result = parsePolicy(raw);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.policy.enforcement, "on");
  assert.deepEqual(result.policy.protectedPaths, []);
  assert.deepEqual(result.policy.shellRules, []);
  assert.deepEqual(result.policy.checks, []);
});

test("failure result is a discriminated failure with no partial policy", () => {
  const raw = validRawPolicy();
  // First rule valid, second rule invalid, plus an invalid check.
  (raw.shellRules as Record<string, unknown>[])[1].effect = "allow";
  (raw.checks as Record<string, unknown>[])[0].timeoutMs = 9000;

  const result = parsePolicy(raw);
  assert.equal(result.ok, false);
  assert.equal("policy" in result, false);
  assert.deepEqual(Object.keys(result).sort(), ["errors", "ok"]);
  if (!result.ok) {
    assert.equal(result.errors.length, 2);
    assert.deepEqual(
      issuesPaths(result.errors).sort(),
      ["checks[0].timeoutMs", "shellRules[1].effect"],
    );
    const formatted = formatPolicyIssues(result.errors);
    assert.match(formatted, /shellRules\[1\]\.effect/);
    assert.match(formatted, /checks\[0\]\.timeoutMs/);
  }
});

test("invalid enforcement values, non-object roots, and missing arrays fail", () => {
  const badEnforcement = validRawPolicy();
  badEnforcement.enforcement = "partial";
  const enforcementResult = parsePolicy(badEnforcement);
  assert.equal(enforcementResult.ok, false);
  if (!enforcementResult.ok) {
    assert.ok(issuesPaths(enforcementResult.errors).includes("enforcement"));
  }

  for (const root of [null, "policy", 42, []]) {
    const result = parsePolicy(root);
    assert.equal(result.ok, false);
    assert.equal("policy" in result, false);
    if (!result.ok) {
      assert.deepEqual(result.errors, [
        { path: "$", message: "policy must be a JSON object" },
      ]);
    }
  }

  const missingSections = { version: 1 };
  const sectionsResult = parsePolicy(missingSections);
  assert.equal(sectionsResult.ok, false);
  if (!sectionsResult.ok) {
    assert.deepEqual(
      issuesPaths(sectionsResult.errors).sort(),
      ["checks", "protectedPaths", "shellRules"],
    );
  }
});

test("malformed rule fields and unknown properties are rejected", () => {
  const raw = validRawPolicy();
  (raw.protectedPaths as Record<string, unknown>[])[0] = {
    id: "protected-ssh",
    prefixes: [],
    overrideRequired: "no",
    extra: true,
  };
  (raw.shellRules as Record<string, unknown>[])[0].match = {
    type: "glob",
    pattern: "",
    caseSensitive: "yes",
  };
  (raw.checks as Record<string, unknown>[])[0] = {
    id: "check-node-js",
    extensions: [],
    file: "",
    args: ["--check", 1],
    timeoutMs: 3000,
    extra: "field",
  };

  const result = parsePolicy(raw);
  assert.equal(result.ok, false);
  assert.equal("policy" in result, false);
  if (result.ok) return;
  const paths = issuesPaths(result.errors);
  for (const expected of [
    "protectedPaths[0].prefixes",
    "protectedPaths[0].overrideRequired",
    "protectedPaths[0].extra",
    "shellRules[0].match.type",
    "shellRules[0].match.pattern",
    "shellRules[0].match.caseSensitive",
    "checks[0].extensions",
    "checks[0].file",
    "checks[0].args[1]",
    "checks[0].extra",
  ]) {
    assert.ok(paths.includes(expected), `expected issue for ${expected}`);
  }
});
