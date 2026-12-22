import assert from "node:assert/strict";
import { access, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";

import {
  createCheckRunner,
  isExecutableAvailable,
  MAX_OUTPUT_BYTES,
  OUTPUT_TRUNCATION_MARKER,
  resolveCheckTimeoutMs,
  type CheckRule,
} from "../src/checks.ts";

async function tempDir(t: TestContext): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "guardrails-checks-"));
  t.after(async () => {
    await rm(dir, { recursive: true, force: true });
  });
  return dir;
}

function nodeRule(id: string, args: string[], timeoutMs?: number): CheckRule {
  const rule: CheckRule = {
    id,
    extensions: [".js"],
    file: "node",
    args,
  };
  if (timeoutMs !== undefined) {
    rule.timeoutMs = timeoutMs;
  }
  return rule;
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

test("success: exiting 0 yields passed with captured output", async (t) => {
  const dir = await tempDir(t);
  const file = join(dir, "ok.js");
  await writeFile(file, "const ok = 1;\n");

  const runner = createCheckRunner();
  const report = await runner.runChecks({
    sessionDir: dir,
    files: [file],
    rules: [nodeRule("fixture-success", ["-e", 'process.stdout.write("check-ok-output");'])],
  });

  assert.equal(report.results.length, 1);
  const result = report.results[0];
  assert.equal(result.outcome, "passed");
  assert.equal(result.ruleId, "fixture-success");
  assert.equal(result.file, file);
  assert.equal(result.exitCode, 0);
  assert.equal(result.signal, null);
  assert.equal(result.reason, null);
  assert.equal(result.timedOut, false);
  assert.ok(result.stdout.includes("check-ok-output"));
  assert.equal(result.outputTruncated, false);
  assert.equal(report.warnings.length, 0);
});

test("findings: non-zero exit records findings, not an infrastructure warning", async (t) => {
  const dir = await tempDir(t);
  const file = join(dir, "bad.js");
  await writeFile(file, "const bad = 1;\n");

  const runner = createCheckRunner();
  const report = await runner.runChecks({
    sessionDir: dir,
    files: [file],
    rules: [
      nodeRule("fixture-findings", [
        "-e",
        'process.stderr.write("lint finding: unused var\\n"); process.stdout.write("detail line\\n"); process.exit(2);',
      ]),
    ],
  });

  const result = report.results[0];
  assert.equal(result.outcome, "findings");
  assert.equal(result.reason, null);
  assert.equal(result.exitCode, 2);
  assert.equal(result.signal, null);
  assert.ok(result.findings !== null);
  assert.ok(result.findings.includes("lint finding: unused var"));
  assert.ok(result.findings.includes("detail line"));
  assert.equal(result.outputTruncated, false);
  assert.equal(report.warnings.length, 0);
});

test("missing executable: warns without throwing and exposes availability warning", async (t) => {
  const dir = await tempDir(t);
  const file = join(dir, "missing.js");
  await writeFile(file, "const missing = 1;\n");

  const runner = createCheckRunner();
  const report = await runner.runChecks({
    sessionDir: dir,
    files: [file],
    rules: [
      {
        id: "fixture-missing-binary",
        extensions: [".js"],
        file: "definitely-not-a-real-binary-xyz",
        args: [],
      },
    ],
  });

  const result = report.results[0];
  assert.equal(result.outcome, "warned");
  assert.equal(result.reason, "missing-binary");
  assert.ok(result.message !== null);
  assert.ok(result.message.includes("definitely-not-a-real-binary-xyz"));
  assert.equal(report.warnings.length, 1);
  assert.equal(report.warnings[0].ruleId, "fixture-missing-binary");
  assert.equal(report.warnings[0].reason, "missing-binary");
  assert.equal(report.warnings[0].executable, "definitely-not-a-real-binary-xyz");
});

test("crash: signal death is warned with crash reason", async (t) => {
  const dir = await tempDir(t);
  const file = join(dir, "crash.js");
  await writeFile(file, "const crash = 1;\n");

  const runner = createCheckRunner();
  const report = await runner.runChecks({
    sessionDir: dir,
    files: [file],
    rules: [nodeRule("fixture-crash", ["-e", "process.kill(process.pid, 'SIGSEGV');"], 5000)],
  });

  const result = report.results[0];
  assert.equal(result.outcome, "warned");
  assert.equal(result.reason, "crash");
  assert.ok(result.signal !== null);
  assert.ok(result.message !== null);
  assert.ok(result.message.includes("signal"));
});

test("timeout: kills the process and reports timeout with termination evidence", async (t) => {
  const dir = await tempDir(t);
  const file = join(dir, "slow.js");
  await writeFile(file, "const slow = 1;\n");
  const pidFile = join(dir, "child.pid");
  const script = `require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setTimeout(() => {}, 10000);`;

  const runner = createCheckRunner();
  const started = Date.now();
  const report = await runner.runChecks({
    sessionDir: dir,
    files: [file],
    rules: [nodeRule("fixture-timeout", ["-e", script], 300)],
  });
  const elapsed = Date.now() - started;

  const result = report.results[0];
  assert.equal(result.outcome, "warned");
  assert.equal(result.reason, "timeout");
  assert.equal(result.timedOut, true);
  assert.equal(result.terminated, true);
  assert.ok(result.message !== null);
  assert.ok(result.message.includes("timed out"));
  assert.ok(elapsed >= 250, `elapsed should be near the timeout, got ${elapsed}ms`);
  assert.ok(elapsed < 2000, `check did not terminate promptly, elapsed ${elapsed}ms`);

  const pid = Number(await readFile(pidFile, "utf8"));
  assert.ok(Number.isInteger(pid) && pid > 0);
  assert.equal(isProcessAlive(pid), false, "timed-out child process must be gone");
});

test("timeout: escalates SIGTERM to SIGKILL when the child ignores SIGTERM", async (t) => {
  const dir = await tempDir(t);
  const file = join(dir, "ignore-term.js");
  await writeFile(file, "const stubborn = 1;\n");
  const script = "process.on('SIGTERM', () => {}); setTimeout(() => {}, 10000);";

  const runner = createCheckRunner();
  const started = Date.now();
  const report = await runner.runChecks({
    sessionDir: dir,
    files: [file],
    rules: [nodeRule("fixture-stubborn", ["-e", script], 250)],
  });
  const elapsed = Date.now() - started;

  const result = report.results[0];
  assert.equal(result.outcome, "warned");
  assert.equal(result.reason, "timeout");
  assert.equal(result.timedOut, true);
  assert.equal(result.terminated, true);
  assert.equal(result.signal, "SIGKILL");
  assert.ok(elapsed < 2000, `SIGKILL escalation took too long, elapsed ${elapsed}ms`);
});

test("bounded output: stdout and stderr are capped with an explicit marker", async (t) => {
  const dir = await tempDir(t);
  const file = join(dir, "noisy.js");
  await writeFile(file, "const noisy = 1;\n");

  const runner = createCheckRunner();
  const report = await runner.runChecks({
    sessionDir: dir,
    files: [file],
    rules: [
      nodeRule("fixture-noisy", [
        "-e",
        'process.stdout.write("A".repeat(20000)); process.stderr.write("B".repeat(20000));',
      ]),
    ],
  });

  const result = report.results[0];
  assert.equal(result.outcome, "passed");
  assert.equal(result.outputTruncated, true);
  assert.ok(result.stdout.includes(OUTPUT_TRUNCATION_MARKER));
  assert.ok(result.stderr.includes(OUTPUT_TRUNCATION_MARKER));
  assert.ok(Buffer.byteLength(result.stdout, "utf8") <= MAX_OUTPUT_BYTES);
  assert.ok(Buffer.byteLength(result.stderr, "utf8") <= MAX_OUTPUT_BYTES);
  assert.ok(!result.stdout.includes("A".repeat(9000)));
  assert.ok(!result.stderr.includes("B".repeat(9000)));
});

test("concurrency: second check is skipped while the slot is busy, then runs normally", async (t) => {
  const dir = await tempDir(t);
  const file = join(dir, "slot.js");
  await writeFile(file, "const slot = 1;\n");
  const rule = nodeRule("fixture-slot", ["-e", "setTimeout(() => {}, 500);"], 3000);

  const runner = createCheckRunner();
  const firstPromise = runner.runChecks({ sessionDir: dir, files: [file], rules: [rule] });
  assert.equal(runner.isBusy(), true);

  const second = await runner.runChecks({ sessionDir: dir, files: [file], rules: [rule] });
  assert.equal(second.results.length, 1);
  const skipped = second.results[0];
  assert.equal(skipped.outcome, "skipped");
  assert.equal(skipped.ruleId, "fixture-slot");
  assert.equal(skipped.reason, "slot-busy");
  assert.ok(skipped.message !== null && skipped.message.length > 0);
  assert.equal(runner.isBusy(), true);

  const first = await firstPromise;
  assert.equal(first.results[0].outcome, "passed");
  assert.equal(runner.isBusy(), false);

  const third = await runner.runChecks({ sessionDir: dir, files: [file], rules: [rule] });
  assert.equal(third.results[0].outcome, "passed");
});

test("two independently-created runners share one process-wide check slot", async (t) => {
  const dir = await tempDir(t);
  const file = join(dir, "shared-slot.js");
  await writeFile(file, "const shared = 1;\n");
  const rule = nodeRule("fixture-shared-slot", ["-e", "setTimeout(() => {}, 500);"], 3000);

  const firstRunner = createCheckRunner();
  const secondRunner = createCheckRunner();
  const firstPromise = firstRunner.runChecks({ sessionDir: dir, files: [file], rules: [rule] });
  assert.equal(firstRunner.isBusy(), true);
  assert.equal(secondRunner.isBusy(), true, "slot state must be shared across runner instances");

  const second = await secondRunner.runChecks({ sessionDir: dir, files: [file], rules: [rule] });
  assert.equal(second.results.length, 1);
  assert.equal(second.results[0].outcome, "skipped");
  assert.equal(second.results[0].reason, "slot-busy");

  const first = await firstPromise;
  assert.equal(first.results[0].outcome, "passed");
  assert.equal(firstRunner.isBusy(), false);
  assert.equal(secondRunner.isBusy(), false);

  const third = await secondRunner.runChecks({ sessionDir: dir, files: [file], rules: [rule] });
  assert.equal(third.results[0].outcome, "passed");
});

test("no applicable check: skips without spawning any process", async (t) => {
  const dir = await tempDir(t);
  const file = join(dir, "notes.txt");
  await writeFile(file, "plain text\n");
  const counterFile = join(dir, "spawned.txt");

  const rule: CheckRule = {
    id: "fixture-js-only",
    extensions: [".js"],
    file: "node",
    args: [
      "-e",
      `require("node:fs").writeFileSync(${JSON.stringify(counterFile)}, "spawned");`,
    ],
  };

  const runner = createCheckRunner();
  const report = await runner.runChecks({ sessionDir: dir, files: [file], rules: [rule] });

  assert.equal(report.results.length, 1);
  const result = report.results[0];
  assert.equal(result.outcome, "skipped");
  assert.equal(result.reason, "no-applicable-check");
  assert.equal(result.ruleId, null);

  let spawned = true;
  try {
    await access(counterFile);
  } catch {
    spawned = false;
  }
  assert.equal(spawned, false, "no process may be spawned when no check applies");
});

test("unidentifiable file: skipped without spawning", async (t) => {
  const dir = await tempDir(t);
  const counterFile = join(dir, "spawned.txt");
  const rule: CheckRule = {
    id: "fixture-never",
    extensions: [".js"],
    file: "node",
    args: [
      "-e",
      `require("node:fs").writeFileSync(${JSON.stringify(counterFile)}, "spawned");`,
    ],
  };

  const runner = createCheckRunner();
  const report = await runner.runChecks({
    sessionDir: dir,
    files: [null, undefined, "", "   "],
    rules: [rule],
  });

  assert.equal(report.results.length, 4);
  for (const result of report.results) {
    assert.equal(result.outcome, "skipped");
    assert.equal(result.reason, "unidentifiable-file");
    assert.equal(result.ruleId, null);
  }

  let spawned = true;
  try {
    await access(counterFile);
  } catch {
    spawned = false;
  }
  assert.equal(spawned, false);
});

test("args passed verbatim with shell: false and no shell interpretation", async (t) => {
  const dir = await tempDir(t);
  const file = join(dir, "args.js");
  await writeFile(file, "const args = 1;\n");
  const captureFile = join(dir, "argv.json");

  const script = `require("node:fs").writeFileSync(${JSON.stringify(captureFile)}, JSON.stringify(process.argv.slice(1)));`;
  const rule = nodeRule("fixture-args", ["-e", script, "$(echo hi)", "a;b"]);

  const runner = createCheckRunner();
  const report = await runner.runChecks({ sessionDir: dir, files: [file], rules: [rule] });
  assert.equal(report.results[0].outcome, "passed");

  const captured = JSON.parse(await readFile(captureFile, "utf8")) as string[];
  assert.deepEqual(captured, ["$(echo hi)", "a;b", file]);
});

test("never modifies files and runs in the session working directory", async (t) => {
  const dir = await tempDir(t);
  const file = join(dir, "keep.js");
  const original = "const untouched = 1;\n";
  await writeFile(file, original);

  const script =
    'process.stdout.write(process.cwd() + "\\n" + require("node:fs").readFileSync(process.argv[1], "utf8"));';
  const runner = createCheckRunner();
  const report = await runner.runChecks({
    sessionDir: dir,
    files: [file],
    rules: [nodeRule("fixture-readonly", ["-e", script])],
  });

  const result = report.results[0];
  assert.equal(result.outcome, "passed");
  assert.ok(result.stdout.includes(dir));
  assert.ok(result.stdout.includes(original.trim()));
  assert.equal(await readFile(file, "utf8"), original);
});

test("timeout resolution defaults to 3 s and clamps to 5 s maximum", () => {
  assert.equal(resolveCheckTimeoutMs(undefined), 3000);
  assert.equal(resolveCheckTimeoutMs(250), 250);
  assert.equal(resolveCheckTimeoutMs(5000), 5000);
  assert.equal(resolveCheckTimeoutMs(9000), 5000);
  assert.equal(resolveCheckTimeoutMs(0), 1);
});

test("isExecutableAvailable detects host binaries and reports missing ones", async () => {
  assert.equal(await isExecutableAvailable("node"), true);
  assert.equal(await isExecutableAvailable("definitely-not-a-real-binary-xyz"), false);
  assert.equal(await isExecutableAvailable(""), false);
});
