import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";

import {
  evaluateFileOperation,
  evaluateShellCommand,
  type PolicyConfig,
  type ProtectedPathRule,
  type ShellRule,
} from "../src/policy.ts";

let root = "";
let home = "";
let sessionDir = "";
let otherDir = "";
let plainSessionDir = "";
let protectedDir = "";
let protectedFile = "";
let protectedSiblingDir = "";

before(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "guardrails-evaluate-")));
  home = path.join(root, "home");
  sessionDir = path.join(root, "work", "session");
  otherDir = path.join(root, "other");
  plainSessionDir = path.join(root, "work", "plain");
  protectedDir = path.join(root, "protected");
  protectedFile = path.join(protectedDir, "secret.txt");
  protectedSiblingDir = path.join(root, "protected-other");

  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(path.join(home, ".ssh"), { recursive: true });
  fs.mkdirSync(path.join(sessionDir, "sub"), { recursive: true });
  fs.mkdirSync(path.join(sessionDir, ".git"), { recursive: true });
  fs.mkdirSync(path.join(otherDir, ".git"), { recursive: true });
  fs.mkdirSync(plainSessionDir, { recursive: true });
  fs.mkdirSync(protectedDir, { recursive: true });
  fs.mkdirSync(protectedSiblingDir, { recursive: true });

  fs.writeFileSync(path.join(sessionDir, "in-bounds.txt"), "ok");
  fs.writeFileSync(path.join(sessionDir, ".git", "config"), "config");
  fs.writeFileSync(path.join(otherDir, ".git", "config"), "config");
  fs.writeFileSync(protectedFile, "secret");

  // Symlinks inside the session directory pointing at protected fixtures.
  fs.symlinkSync(protectedDir, path.join(sessionDir, "protected-link"), "dir");
  fs.symlinkSync(protectedFile, path.join(sessionDir, "secret-link.txt"), "file");
  fs.symlinkSync(
    path.join(root, "evaluate-missing-target.txt"),
    path.join(sessionDir, "dangling-link.txt"),
    "file",
  );
});

after(() => {
  if (root !== "") {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

function makePolicy(overrides: Partial<PolicyConfig> = {}): PolicyConfig {
  return {
    version: 1,
    enforcement: "on",
    protectedPaths: [
      { id: "protect-fixture", prefixes: [protectedDir], overrideRequired: false },
    ],
    shellRules: [],
    checks: [],
    ...overrides,
  };
}

function denyShellPolicy(): PolicyConfig {
  return makePolicy({
    shellRules: [
      {
        id: "shell-mkfs-deny",
        match: { type: "literal", pattern: "mkfs", caseSensitive: true },
        effect: "deny",
        message: "mkfs is blocked by policy",
        overrideRequired: false,
      },
      {
        id: "shell-wipefs-deny",
        match: { type: "literal", pattern: "WIPEFS", caseSensitive: false },
        effect: "deny",
        message: "wipefs is blocked by policy",
        overrideRequired: false,
      },
    ],
  });
}

function askShellPolicy(): PolicyConfig {
  return makePolicy({
    shellRules: [
      {
        id: "shell-rm-rf-ask",
        match: {
          type: "regex",
          pattern: "rm\\s+-rf\\s+/(\\s|$)",
          caseSensitive: true,
        },
        effect: "ask",
        message: "Review recursive root delete",
        overrideRequired: true,
      },
    ],
  });
}

test("explicit protected-path violation is denied with a canonical record and message", () => {
  const decision = evaluateFileOperation(makePolicy(), protectedFile, sessionDir, "write");
  assert.equal(decision.kind, "deny");
  assert.ok(decision.record);
  assert.deepEqual(Object.keys(decision.record).sort(), [
    "overrideRequired",
    "remediation",
    "ruleId",
    "target",
  ]);
  assert.equal(decision.record.ruleId, "protect-fixture");
  assert.equal(decision.record.target, protectedFile);
  assert.equal(decision.record.overrideRequired, false);
  assert.ok(decision.record.remediation.length > 0);
  assert.match(decision.message ?? "", /protect-fixture/);
  assert.ok(decision.message?.includes(protectedFile));
  assert.ok(decision.message?.includes(decision.record.remediation));
  assert.ok(decision.summary && decision.summary.length > 0);
});

test("allowed paths inside the session return allow with no record", () => {
  const policy = makePolicy();

  const existing = evaluateFileOperation(policy, "in-bounds.txt", sessionDir, "write");
  assert.deepEqual(existing, { kind: "allow" });
  assert.equal(existing.record, undefined);

  const newLeaf = evaluateFileOperation(policy, "sub/new-file.txt", sessionDir, "patch");
  assert.deepEqual(newLeaf, { kind: "allow" });
  assert.equal(newLeaf.record, undefined);
});

test("protected prefix matching respects directory boundaries", () => {
  const policy = makePolicy();
  const siblingTarget = path.join(protectedSiblingDir, "allowed.txt");

  const sibling = evaluateFileOperation(policy, siblingTarget, sessionDir, "write");
  assert.deepEqual(sibling, { kind: "allow" });

  const directoryItself = evaluateFileOperation(policy, protectedDir, sessionDir, "write");
  assert.equal(directoryItself.kind, "deny");
  assert.equal(directoryItself.record?.ruleId, "protect-fixture");
  assert.equal(directoryItself.record?.target, protectedDir);
});

test("overrideRequired true on a path rule yields ask, not deny", () => {
  const policy = makePolicy({
    protectedPaths: [
      { id: "protect-escalate", prefixes: [protectedDir], overrideRequired: true },
    ],
  });

  const decision = evaluateFileOperation(policy, protectedFile, sessionDir, "edit");
  assert.equal(decision.kind, "ask");
  assert.ok(decision.record);
  assert.equal(decision.record.ruleId, "protect-escalate");
  assert.equal(decision.record.target, protectedFile);
  assert.equal(decision.record.overrideRequired, true);
  assert.match(decision.record.remediation, /escalation/i);
  assert.match(decision.message ?? "", /protect-escalate/);
  assert.ok(decision.message?.includes(protectedFile));
  assert.match(decision.summary ?? "", /Escalation/i);
});

test("~ expansion and trailing /** are canonicalized against a fake home", () => {
  const previousHome = process.env.HOME;
  process.env.HOME = home;
  try {
    assert.equal(os.homedir(), home);

    const policy = makePolicy({
      protectedPaths: [
        { id: "protect-ssh", prefixes: ["~/.ssh/**"], overrideRequired: false },
      ],
    });

    const sshTarget = path.join(home, ".ssh", "id_rsa");
    const decision = evaluateFileOperation(policy, sshTarget, sessionDir, "write");
    assert.equal(decision.kind, "deny");
    assert.equal(decision.record?.ruleId, "protect-ssh");
    assert.equal(decision.record?.target, sshTarget);

    const homeSibling = evaluateFileOperation(
      policy,
      path.join(home, "notes.txt"),
      sessionDir,
      "write",
    );
    assert.deepEqual(homeSibling, { kind: "allow" });
  } finally {
    if (previousHome === undefined) {
      delete process.env.HOME;
    } else {
      process.env.HOME = previousHome;
    }
  }
});

test("relative traversal into a protected prefix is resolved and denied", () => {
  const traversal = path.join("..", "..", "protected", "secret.txt");
  const decision = evaluateFileOperation(makePolicy(), traversal, sessionDir, "write");
  assert.equal(decision.kind, "deny");
  assert.equal(decision.record?.ruleId, "protect-fixture");
  assert.equal(decision.record?.target, protectedFile);
  assert.equal(decision.record?.overrideRequired, false);
});

test("symlinks resolving to a protected target are denied using the resolved path", () => {
  const policy = makePolicy();

  const fileLink = evaluateFileOperation(policy, "secret-link.txt", sessionDir, "write");
  assert.equal(fileLink.kind, "deny");
  assert.equal(fileLink.record?.target, protectedFile);
  assert.notEqual(fileLink.record?.target, path.join(sessionDir, "secret-link.txt"));

  const dirLink = evaluateFileOperation(
    policy,
    path.join("protected-link", "secret.txt"),
    sessionDir,
    "edit",
  );
  assert.equal(dirLink.kind, "deny");
  assert.equal(dirLink.record?.target, protectedFile);
});

test("non-existent targets under a protected directory are denied", () => {
  const policy = makePolicy({
    protectedPaths: [
      { id: "protect-glob", prefixes: [`${protectedDir}/**`], overrideRequired: false },
    ],
  });
  const nonExistent = path.join(protectedDir, "not-yet.txt");

  const absolute = evaluateFileOperation(policy, nonExistent, sessionDir, "write");
  assert.equal(absolute.kind, "deny");
  assert.equal(absolute.record?.ruleId, "protect-glob");
  assert.equal(absolute.record?.target, nonExistent);

  const viaTraversal = evaluateFileOperation(
    policy,
    path.join("..", "..", "protected", "new-file.txt"),
    sessionDir,
    "write",
  );
  assert.equal(viaTraversal.kind, "deny");
  assert.equal(viaTraversal.record?.ruleId, "protect-glob");
  assert.equal(viaTraversal.record?.target, path.join(protectedDir, "new-file.txt"));
});

test("session-relative prefixes resolve against the session directory", () => {
  const hardPolicy = makePolicy({
    protectedPaths: [
      { id: "protect-git-hard", prefixes: [".git/"], overrideRequired: false },
    ],
  });
  const hard = evaluateFileOperation(hardPolicy, ".git/config", sessionDir, "write");
  assert.equal(hard.kind, "deny");
  assert.equal(hard.record?.ruleId, "protect-git-hard");
  assert.equal(hard.record?.target, path.join(sessionDir, ".git", "config"));
  assert.equal(hard.record?.overrideRequired, false);

  const askPolicy = makePolicy({
    protectedPaths: [
      { id: "protect-git", prefixes: [".git/"], overrideRequired: true },
    ],
  });
  const ask = evaluateFileOperation(askPolicy, ".git/config", sessionDir, "edit");
  assert.equal(ask.kind, "ask");
  assert.equal(ask.record?.ruleId, "protect-git");
  assert.equal(ask.record?.target, path.join(sessionDir, ".git", "config"));
  assert.equal(ask.record?.overrideRequired, true);

  const sibling = evaluateFileOperation(
    askPolicy,
    path.join(otherDir, ".git", "config"),
    sessionDir,
    "write",
  );
  assert.deepEqual(sibling, { kind: "allow" });
});

test("non-existent session-relative prefix still matches via lexical fallback", () => {
  const policy = makePolicy({
    protectedPaths: [
      { id: "protect-git-absent", prefixes: [".git/"], overrideRequired: true },
    ],
  });
  const target = path.join(plainSessionDir, ".git");
  const decision = evaluateFileOperation(policy, target, plainSessionDir, "write");
  assert.equal(decision.kind, "ask");
  assert.equal(decision.record?.ruleId, "protect-git-absent");
  assert.equal(decision.record?.target, target);
  assert.equal(decision.record?.overrideRequired, true);
});

test("unresolved paths fail closed with PATH_UNRESOLVED", () => {
  const policy = makePolicy();

  const dangling = path.join(sessionDir, "dangling-link.txt");
  const absolute = evaluateFileOperation(policy, dangling, sessionDir, "write");
  assert.equal(absolute.kind, "deny");
  assert.equal(absolute.record?.ruleId, "PATH_UNRESOLVED");
  assert.equal(absolute.record?.target, dangling);
  assert.equal(absolute.record?.overrideRequired, false);
  assert.match(absolute.record?.remediation ?? "", /resolve the path to a real location/i);
  assert.match(absolute.message ?? "", /PATH_UNRESOLVED/);
  assert.ok(absolute.message?.includes(dangling));
  assert.ok(absolute.message?.includes(absolute.record?.remediation ?? ""));

  const relative = evaluateFileOperation(policy, "dangling-link.txt", sessionDir, "edit");
  assert.equal(relative.kind, "deny");
  assert.equal(relative.record?.ruleId, "PATH_UNRESOLVED");
  assert.equal(relative.record?.target, "dangling-link.txt");
});

test("missing intermediate directories resolve via deepest-existing-ancestor and are allowed", () => {
  const policy = makePolicy();

  const relative = evaluateFileOperation(policy, "missing/deeper/file.txt", sessionDir, "write");
  assert.deepEqual(relative, { kind: "allow" });

  const freshNested = path.join(sessionDir, "fresh-dir", "new-sub", "file.txt");
  const absolute = evaluateFileOperation(policy, freshNested, sessionDir, "write");
  assert.deepEqual(absolute, { kind: "allow" });
});

test("missing-chain target under a protected prefix is still denied", () => {
  const policy = makePolicy();
  const target = path.join(protectedDir, "newdir", "file.ts");

  const decision = evaluateFileOperation(policy, target, sessionDir, "write");

  assert.equal(decision.kind, "deny");
  assert.equal(decision.record?.ruleId, "protect-fixture");
  assert.equal(decision.record?.target, target);
  assert.equal(decision.record?.overrideRequired, false);
});

test("missing remainder under a symlinked ancestor resolves to the real protected target and is denied", () => {
  const policy = makePolicy();

  const decision = evaluateFileOperation(
    policy,
    "protected-link/newdir/file.ts",
    sessionDir,
    "write",
  );

  assert.equal(decision.kind, "deny");
  assert.equal(decision.record?.ruleId, "protect-fixture");
  assert.equal(decision.record?.target, path.join(protectedDir, "newdir", "file.ts"));
});

test("internal evaluation exceptions fail closed with ENGINE_ERROR and never throw", () => {
  const throwingPolicy = Object.defineProperty({}, "protectedPaths", {
    get() {
      throw new Error("boom");
    },
  }) as unknown as PolicyConfig;
  const fromGetter = evaluateFileOperation(
    throwingPolicy,
    "in-bounds.txt",
    sessionDir,
    "write",
  );
  assert.equal(fromGetter.kind, "deny");
  assert.equal(fromGetter.record?.ruleId, "ENGINE_ERROR");
  assert.equal(fromGetter.record?.target, "in-bounds.txt");
  assert.equal(fromGetter.record?.overrideRequired, false);
  assert.match(fromGetter.message ?? "", /ENGINE_ERROR/);
  assert.match(fromGetter.message ?? "", /boom/);

  const fromNullPolicy = evaluateFileOperation(
    null as unknown as PolicyConfig,
    "in-bounds.txt",
    sessionDir,
    "write",
  );
  assert.equal(fromNullPolicy.kind, "deny");
  assert.equal(fromNullPolicy.record?.ruleId, "ENGINE_ERROR");

  const fromMalformedCommand = evaluateShellCommand(makePolicy(), 42 as unknown as string);
  assert.equal(fromMalformedCommand.kind, "deny");
  assert.equal(fromMalformedCommand.record?.ruleId, "ENGINE_ERROR");
  assert.equal(fromMalformedCommand.record?.overrideRequired, false);
  assert.match(fromMalformedCommand.message ?? "", /ENGINE_ERROR/);

  const badShellPolicy = {
    version: 1,
    enforcement: "on",
    protectedPaths: [],
    shellRules: null,
    checks: [],
  } as unknown as PolicyConfig;
  const fromBadRules = evaluateShellCommand(badShellPolicy, "ls -la");
  assert.equal(fromBadRules.kind, "deny");
  assert.equal(fromBadRules.record?.ruleId, "ENGINE_ERROR");
});

test("shell literal deny rules honor case sensitivity and return the rule message", () => {
  const policy = denyShellPolicy();

  const sensitive = evaluateShellCommand(policy, "sudo mkfs.ext4 /dev/sdb");
  assert.equal(sensitive.kind, "deny");
  assert.equal(sensitive.record?.ruleId, "shell-mkfs-deny");
  assert.equal(sensitive.record?.target, "sudo mkfs.ext4 /dev/sdb");
  assert.equal(sensitive.record?.remediation, "mkfs is blocked by policy");
  assert.equal(sensitive.record?.overrideRequired, false);
  assert.equal(sensitive.message, "mkfs is blocked by policy");
  assert.ok(sensitive.summary?.includes("shell-mkfs-deny"));

  // Case-sensitive rule does not match differently-cased command.
  const wrongCase = evaluateShellCommand(policy, "sudo MKFS.ext4 /dev/sdb");
  assert.deepEqual(wrongCase, { kind: "allow" });

  // Case-insensitive rule matches regardless of case.
  const insensitive = evaluateShellCommand(policy, "wipefs -a /dev/sdb");
  assert.equal(insensitive.kind, "deny");
  assert.equal(insensitive.record?.ruleId, "shell-wipefs-deny");
  assert.equal(insensitive.message, "wipefs is blocked by policy");
});

test("shell regex ask rules escalate with the rule message", () => {
  const policy = askShellPolicy();

  const ask = evaluateShellCommand(policy, "rm -rf /");
  assert.equal(ask.kind, "ask");
  assert.equal(ask.record?.ruleId, "shell-rm-rf-ask");
  assert.equal(ask.record?.target, "rm -rf /");
  assert.equal(ask.record?.remediation, "Review recursive root delete");
  assert.equal(ask.record?.overrideRequired, true);
  assert.equal(ask.message, "Review recursive root delete");
  assert.match(ask.summary ?? "", /shell-rm-rf-ask/);

  const spaced = evaluateShellCommand(policy, "rm -rf / --no-preserve-root");
  assert.equal(spaced.kind, "ask");
  assert.equal(spaced.record?.ruleId, "shell-rm-rf-ask");

  const anchoredNonMatch = evaluateShellCommand(policy, "rm -rf ./build");
  assert.deepEqual(anchoredNonMatch, { kind: "allow" });
});

test("commands matching no shell rule return allow with no record", () => {
  const decision = evaluateShellCommand(denyShellPolicy(), "ls -la /tmp");
  assert.deepEqual(decision, { kind: "allow" });
  assert.equal(decision.record, undefined);
  assert.equal(decision.message, undefined);
});

test("enforcement off is not special-cased by the engine", () => {
  const pathPolicy = makePolicy({ enforcement: "off" });
  const pathDecision = evaluateFileOperation(pathPolicy, protectedFile, sessionDir, "write");
  assert.equal(pathDecision.kind, "deny");

  const shellPolicy = denyShellPolicy();
  shellPolicy.enforcement = "off";
  const shellDecision = evaluateShellCommand(shellPolicy, "mkfs.ext4 /dev/sdb");
  assert.equal(shellDecision.kind, "deny");
});

test("malformed rule entries are tolerated as invalid without crashing or matching", () => {
  const malformedShellPolicy = makePolicy({
    shellRules: [
      {
        id: "",
        match: { type: "literal", pattern: "rm", caseSensitive: true },
        effect: "deny",
        message: "missing id",
        overrideRequired: false,
      },
      {
        id: "bad-regex",
        match: { type: "regex", pattern: "(unclosed", caseSensitive: true },
        effect: "ask",
        message: "invalid regex",
        overrideRequired: true,
      },
      {
        id: "bad-effect",
        match: { type: "literal", pattern: "rm", caseSensitive: true },
        effect: "allow",
        message: "invalid effect",
        overrideRequired: false,
      },
      { id: "garbage", match: "not-an-object" },
      null,
    ] as unknown as ShellRule[],
  });
  assert.deepEqual(evaluateShellCommand(malformedShellPolicy, "rm -rf ./build"), {
    kind: "allow",
  });

  const malformedPathPolicy = makePolicy({
    protectedPaths: [
      { id: "bad-prefixes", prefixes: [], overrideRequired: false },
      { id: "non-boolean-override", prefixes: [protectedDir], overrideRequired: "yes" },
      "not-an-object",
      null,
    ] as unknown as ProtectedPathRule[],
  });
  const skipped = evaluateFileOperation(
    malformedPathPolicy,
    path.join(sessionDir, "sub", "new-file.txt"),
    sessionDir,
    "write",
  );
  assert.deepEqual(skipped, { kind: "allow" });

  const withValidRule = makePolicy({
    protectedPaths: [
      null,
      { id: "bad-prefixes", prefixes: [], overrideRequired: false },
      { id: "protect-fixture", prefixes: [protectedDir], overrideRequired: false },
    ] as unknown as ProtectedPathRule[],
  });
  const denied = evaluateFileOperation(withValidRule, protectedFile, sessionDir, "write");
  assert.equal(denied.kind, "deny");
  assert.equal(denied.record?.ruleId, "protect-fixture");
});
