import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";

import {
  effectiveSessionBase,
  isPathInside,
  resolveAbsolutePath,
  resolveTargetPath,
  toSessionRelativeTarget,
} from "../src/paths.ts";

let root = "";
let sessionDir = "";
let sessionSubDir = "";
let protectedDir = "";
let protectedFile = "";
let neighborFile = "";

before(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "guardrails-paths-")));
  sessionDir = path.join(root, "work", "session");
  sessionSubDir = path.join(sessionDir, "sub");
  protectedDir = path.join(root, "protected");
  protectedFile = path.join(protectedDir, "secret.txt");

  fs.mkdirSync(sessionSubDir, { recursive: true });
  fs.mkdirSync(path.join(sessionDir, "a"), { recursive: true });
  fs.mkdirSync(protectedDir, { recursive: true });
  fs.writeFileSync(path.join(sessionDir, "in-bounds.txt"), "ok");
  fs.writeFileSync(path.join(sessionSubDir, "existing.txt"), "ok");
  fs.writeFileSync(protectedFile, "secret");

  // Symlinks inside the session directory pointing outside it.
  fs.symlinkSync(protectedDir, path.join(sessionDir, "protected-link"), "dir");
  fs.symlinkSync(protectedFile, path.join(sessionDir, "secret-link.txt"), "file");

  // Symlink whose parent traversal must happen after realpath resolution.
  const otherDir = path.join(root, "other");
  fs.mkdirSync(path.join(otherDir, "inside"), { recursive: true });
  neighborFile = path.join(otherDir, "neighbor.txt");
  fs.writeFileSync(neighborFile, "neighbor");
  fs.symlinkSync(path.join(otherDir, "inside"), path.join(sessionDir, "other-link"), "dir");

  // Dangling symlink pointing at a missing target.
  fs.symlinkSync(
    path.join(root, "missing-target.txt"),
    path.join(sessionDir, "dangling-link.txt"),
    "file",
  );
});

after(() => {
  if (root !== "") {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("resolves a relative path against the session working directory", () => {
  const result = resolveTargetPath("sub/existing.txt", sessionDir);
  assert.equal(result.ok, true);
  assert.equal(result.raw, "sub/existing.txt");
  if (!result.ok) return;
  assert.equal(result.resolved, path.join(sessionDir, "sub", "existing.txt"));
  assert.equal(result.existed, true);
});

test("resolves an absolute path as-is, independent of the session directory", () => {
  const result = resolveTargetPath(protectedFile, sessionDir);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.resolved, protectedFile);
  assert.equal(result.existed, true);
});

test("resolves ../ traversal that escapes the session directory to its true location", () => {
  const result = resolveTargetPath("../../protected/secret.txt", sessionDir);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.resolved, protectedFile);
  assert.equal(result.existed, true);
  assert.equal(isPathInside(result.resolved, sessionDir), false);
});

test("resolves nested a/../../.. traversal into a protected path", () => {
  const result = resolveTargetPath("a/../../../protected/secret.txt", sessionDir);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.resolved, protectedFile);
  assert.equal(result.existed, true);
  assert.equal(isPathInside(result.resolved, sessionDir), false);
});

test("resolves a symlinked directory inside the session to its real target outside", () => {
  const result = resolveTargetPath("protected-link/secret.txt", sessionDir);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.resolved, protectedFile);
  assert.equal(result.existed, true);
});

test("resolves a symlinked file inside the session to its real target outside", () => {
  const result = resolveTargetPath("secret-link.txt", sessionDir);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.resolved, protectedFile);
  assert.equal(result.existed, true);
});

test("resolves a non-existent leaf through a symlinked parent to the real target directory", () => {
  const result = resolveTargetPath("protected-link/new-file.txt", sessionDir);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.resolved, path.join(protectedDir, "new-file.txt"));
  assert.equal(result.existed, false);
});

test("applies .. after realpath of a symlink rather than lexically", () => {
  const result = resolveTargetPath("other-link/../neighbor.txt", sessionDir);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.resolved, neighborFile);
  assert.equal(result.existed, true);
  assert.equal(result.resolved, path.join(root, "other", "neighbor.txt"));
});

test("resolves a non-existent leaf whose parent exists with existed false", () => {
  const result = resolveTargetPath("sub/new-file.txt", sessionDir);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.resolved, path.join(sessionDir, "sub", "new-file.txt"));
  assert.equal(result.existed, false);
});

test("missing intermediate directories resolve via deepest-existing-ancestor", () => {
  const direct = resolveTargetPath("missing/new.txt", sessionDir);
  assert.equal(direct.ok, true);
  if (!direct.ok) return;
  assert.equal(direct.resolved, path.join(sessionDir, "missing", "new.txt"));
  assert.equal(direct.existed, false);

  const nested = resolveTargetPath("missing/deeper/new.txt", sessionDir);
  assert.equal(nested.ok, true);
  if (!nested.ok) return;
  assert.equal(nested.resolved, path.join(sessionDir, "missing", "deeper", "new.txt"));
  assert.equal(nested.existed, false);
});

test("resolves a file in a fresh nested directory inside the session (new-directory creation)", () => {
  const result = resolveTargetPath("fresh-dir/new-sub/file.txt", sessionDir);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.resolved, path.join(sessionDir, "fresh-dir", "new-sub", "file.txt"));
  assert.equal(result.existed, false);
  assert.equal(isPathInside(result.resolved, sessionDir), true);
});

test("missing-chain target under a protected prefix still resolves to the protected location", () => {
  const result = resolveTargetPath("../../protected/newdir/file.ts", sessionDir);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.resolved, path.join(protectedDir, "newdir", "file.ts"));
  assert.equal(result.existed, false);
  assert.equal(isPathInside(result.resolved, sessionDir), false);
  assert.equal(isPathInside(result.resolved, protectedDir), true);

  const absolute = resolveTargetPath(path.join(protectedDir, "newdir", "file.ts"), sessionDir);
  assert.equal(absolute.ok, true);
  if (!absolute.ok) return;
  assert.equal(absolute.resolved, path.join(protectedDir, "newdir", "file.ts"));
  assert.equal(absolute.existed, false);
});

test("missing remainder under a symlinked existing ancestor resolves to the true location", () => {
  const result = resolveTargetPath("protected-link/newdir/new-file.ts", sessionDir);
  assert.equal(result.ok, true);
  if (!result.ok) return;
  assert.equal(result.resolved, path.join(protectedDir, "newdir", "new-file.ts"));
  assert.equal(result.existed, false);
  assert.equal(isPathInside(result.resolved, sessionDir), false);
  assert.equal(isPathInside(result.resolved, protectedDir), true);
});

test("fails closed on a dangling symlink leaf", () => {
  const result = resolveTargetPath("dangling-link.txt", sessionDir);
  assert.equal(result.ok, false);
  if (result.ok) return;
  assert.equal(result.reason, "unresolvable");
});

test("rejects invalid inputs and unusable session directories", () => {
  const empty = resolveTargetPath("", sessionDir);
  assert.equal(empty.ok, false);
  if (!empty.ok) assert.equal(empty.reason, "invalid_input");

  const nul = resolveTargetPath("sub/\0bad.txt", sessionDir);
  assert.equal(nul.ok, false);
  if (!nul.ok) assert.equal(nul.reason, "invalid_input");

  const relativeSession = resolveTargetPath("in-bounds.txt", "relative/session");
  assert.equal(relativeSession.ok, false);
  if (!relativeSession.ok) assert.equal(relativeSession.reason, "invalid_session_dir");

  const missingSession = resolveTargetPath("in-bounds.txt", path.join(root, "no-such-session"));
  assert.equal(missingSession.ok, false);
  if (!missingSession.ok) assert.equal(missingSession.reason, "session_dir_unresolvable");

  const fileSession = resolveTargetPath("in-bounds.txt", protectedFile);
  assert.equal(fileSession.ok, false);
  if (!fileSession.ok) assert.equal(fileSession.reason, "session_dir_unresolvable");
});

test("containment check: in-bounds paths are true", () => {
  assert.equal(isPathInside(path.join(sessionDir, "sub", "existing.txt"), sessionDir), true);
  assert.equal(isPathInside(path.join(sessionDir, "sub", "new-file.txt"), sessionDir), true);
  assert.equal(isPathInside(path.join(sessionDir, "missing", "x.txt"), sessionDir), true);
  assert.equal(isPathInside(sessionDir, sessionDir), true);
  assert.equal(isPathInside(protectedFile, protectedDir), true);
});

test("containment check: escaped and symlink-escaped paths are false", () => {
  assert.equal(isPathInside(protectedFile, sessionDir), false);
  assert.equal(
    isPathInside(`${sessionDir}/../../protected/secret.txt`, sessionDir),
    false,
  );
  assert.equal(
    isPathInside(path.join(sessionDir, "protected-link", "secret.txt"), sessionDir),
    false,
  );
  assert.equal(
    isPathInside(path.join(sessionDir, "protected-link", "unwritten.txt"), sessionDir),
    false,
  );
  assert.equal(isPathInside(path.join(sessionDir, "secret-link.txt"), sessionDir), false);
  assert.equal(isPathInside(`${sessionDir}/other-link/../neighbor.txt`, sessionDir), false);
  assert.equal(isPathInside(path.join(root, "missing", "x.txt"), sessionDir), false);
});

test("containment check: unresolvable paths are false", () => {
  assert.equal(isPathInside("relative.txt", sessionDir), false);
  assert.equal(isPathInside(path.join(sessionDir, "dangling-link.txt"), sessionDir), false);
});

test("resolveAbsolutePath rejects relative input and resolves existing absolute paths", () => {
  const absolute = resolveAbsolutePath(protectedFile);
  assert.equal(absolute.ok, true);
  if (absolute.ok) {
    assert.equal(absolute.resolved, protectedFile);
    assert.equal(absolute.existed, true);
  }

  const relative = resolveAbsolutePath("sub/existing.txt");
  assert.equal(relative.ok, false);
  if (!relative.ok) assert.equal(relative.reason, "invalid_input");
});

test("effectiveSessionBase returns the normalized directory only and ignores subpath", () => {
  assert.equal(
    effectiveSessionBase({ directory: "/repo/packages/app", subpath: "packages/app" }),
    path.normalize("/repo/packages/app"),
  );
  assert.equal(
    effectiveSessionBase({ directory: "/repo/packages/app/../app", subpath: "app" }),
    path.normalize("/repo/packages/app"),
  );
  assert.equal(effectiveSessionBase({ directory: sessionDir }), sessionDir);
  assert.equal(effectiveSessionBase({ directory: sessionDir, subpath: "" }), sessionDir);
  assert.equal(effectiveSessionBase({ directory: sessionDir, subpath: null }), sessionDir);
});

test("double-append regression: subpath present => base is NOT directory + subpath", () => {
  const directory = path.join("/proj", "src");
  const base = effectiveSessionBase({ directory, subpath: "src" });
  assert.equal(base, directory);
  assert.equal(base, path.normalize(directory));
  assert.notEqual(base, path.join(directory, "src"));
  assert.equal(
    effectiveSessionBase({ directory: "/repo/packages/app", subpath: "packages/app" }),
    path.normalize("/repo/packages/app"),
  );
  assert.notEqual(
    effectiveSessionBase({ directory: "/repo/packages/app", subpath: "packages/app" }),
    path.normalize("/repo/packages/app/packages/app"),
  );
});

test("toSessionRelativeTarget returns relative inside, absolute outside, and unchanged when unresolvable", () => {
  assert.equal(
    toSessionRelativeTarget(path.join(sessionDir, "sub", "existing.txt"), sessionDir),
    path.join("sub", "existing.txt"),
  );
  assert.equal(toSessionRelativeTarget("sub/existing.txt", sessionDir), "sub/existing.txt");
  assert.equal(toSessionRelativeTarget(protectedFile, sessionDir), protectedFile);
  assert.equal(
    toSessionRelativeTarget("../../protected/secret.txt", sessionDir),
    protectedFile,
  );
  assert.equal(
    toSessionRelativeTarget("missing/deeper/file.txt", sessionDir),
    path.join("missing", "deeper", "file.txt"),
  );
  assert.equal(
    toSessionRelativeTarget("dangling-link.txt", sessionDir),
    "dangling-link.txt",
  );
  assert.equal(toSessionRelativeTarget(protectedFile, null), protectedFile);
});
