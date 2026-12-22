import fs from "node:fs";
import path from "node:path";

export type PathResolutionFailureReason =
  | "invalid_input"
  | "invalid_session_dir"
  | "session_dir_unresolvable"
  | "unresolvable";

export interface ResolvedPath {
  ok: true;
  raw: string;
  resolved: string;
  existed: boolean;
}

export interface UnresolvedPath {
  ok: false;
  raw: string;
  reason: PathResolutionFailureReason;
  detail: string;
}

export type PathResolution = ResolvedPath | UnresolvedPath;

type WalkResult =
  | { ok: true; resolved: string; existed: boolean }
  | { ok: false; reason: "unresolvable"; detail: string };

type PrefixResolution =
  | { kind: "complete"; resolved: string }
  | { kind: "missing"; ancestor: string; remainder: string[] }
  | { kind: "error"; detail: string };

function errorCode(error: unknown): string | undefined {
  if (typeof error === "object" && error !== null && "code" in error) {
    const code = (error as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

/**
 * Walk path components while every component exists, realpath'ing each one so
 * symlinks are followed before any `..` applies. Returns the first genuinely
 * absent component and the deepest existing (real) ancestor, or an error for
 * genuinely unresolvable conditions (non-ENOENT IO errors, dangling symlink).
 */
function resolveExistingPrefix(tokens: string[], base: string): PrefixResolution {
  let current = base;

  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index] ?? "";
    if (token === "" || token === ".") {
      continue;
    }
    if (token === "..") {
      // `current` is always a real path, so lexical `..` happens after symlink resolution.
      current = path.dirname(current);
      continue;
    }

    const candidate = path.join(current, token);
    try {
      current = fs.realpathSync(candidate);
      continue;
    } catch (error) {
      const code = errorCode(error);
      if (code !== "ENOENT") {
        return {
          kind: "error",
          detail: `realpath failed for ${candidate} (${code ?? "unknown error"})`,
        };
      }
    }

    // realpath reported ENOENT. A dangling symlink is still unresolvable
    // (following it could redirect an operation elsewhere); otherwise this is
    // the first genuinely absent component.
    let danglingSymlink = false;
    try {
      fs.lstatSync(candidate);
      danglingSymlink = true;
    } catch (statError) {
      const statCode = errorCode(statError);
      if (statCode !== "ENOENT") {
        return {
          kind: "error",
          detail: `stat failed for ${candidate} (${statCode ?? "unknown error"})`,
        };
      }
    }
    if (danglingSymlink) {
      return {
        kind: "error",
        detail: `dangling symlink at ${candidate}`,
      };
    }

    return { kind: "missing", ancestor: current, remainder: tokens.slice(index) };
  }

  return { kind: "complete", resolved: current };
}

/**
 * Resolve a path per design D4: realpath the deepest existing ancestor, append
 * the remaining non-existent components lexically, and normalize. A normalized
 * path that lands back in existing territory is re-walked so symlinks there are
 * still resolved before protected-path matching.
 */
function walkPath(raw: string, base: string): WalkResult {
  const first = resolveExistingPrefix(raw.split(path.sep), base);
  if (first.kind === "error") {
    return { ok: false, reason: "unresolvable", detail: first.detail };
  }
  if (first.kind === "complete") {
    return { ok: true, resolved: first.resolved, existed: true };
  }

  const normalized = path.normalize(path.join(first.ancestor, ...first.remainder));
  const root = path.parse(normalized).root;
  const second = resolveExistingPrefix(
    normalized.split(path.sep),
    root === "" ? path.sep : root,
  );
  if (second.kind === "error") {
    return { ok: false, reason: "unresolvable", detail: second.detail };
  }
  if (second.kind === "complete") {
    return { ok: true, resolved: second.resolved, existed: true };
  }
  return {
    ok: true,
    resolved: path.normalize(path.join(second.ancestor, ...second.remainder)),
    existed: false,
  };
}

function resolveSessionDir(
  sessionDir: string,
):
  | { ok: true; path: string }
  | { ok: false; reason: "invalid_session_dir" | "session_dir_unresolvable"; detail: string } {
  if (
    typeof sessionDir !== "string" ||
    sessionDir.length === 0 ||
    sessionDir.includes("\0") ||
    !path.isAbsolute(sessionDir)
  ) {
    return {
      ok: false,
      reason: "invalid_session_dir",
      detail: "session working directory must be an absolute filesystem path",
    };
  }

  let real: string;
  try {
    real = fs.realpathSync(sessionDir);
  } catch (error) {
    return {
      ok: false,
      reason: "session_dir_unresolvable",
      detail: `session working directory cannot be resolved (${errorCode(error) ?? "unknown error"})`,
    };
  }

  try {
    if (!fs.statSync(real).isDirectory()) {
      return {
        ok: false,
        reason: "session_dir_unresolvable",
        detail: "session working directory is not a directory",
      };
    }
  } catch (error) {
    return {
      ok: false,
      reason: "session_dir_unresolvable",
      detail: `session working directory cannot be inspected (${errorCode(error) ?? "unknown error"})`,
    };
  }

  return { ok: true, path: real };
}

/**
 * Resolve a tool input path against a caller-supplied session working directory.
 * Never consults `process.cwd()`. Relative inputs start at the resolved session
 * directory; absolute inputs start at the filesystem root. Symlinks are resolved
 * before `..` segments are applied. Per design D4, the deepest existing ancestor
 * is realpath'd and non-existent remainder components are appended lexically
 * (`existed: false` when the full target does not exist). Only genuinely
 * unresolvable inputs — invalid strings, unusable session directories, dangling
 * symlinks, or operating-system resolution errors — return `{ ok: false }` so
 * the caller can fail closed.
 */
export function resolveTargetPath(raw: string, sessionDir: string): PathResolution {
  if (typeof raw !== "string" || raw.length === 0 || raw.includes("\0")) {
    return {
      ok: false,
      raw: String(raw),
      reason: "invalid_input",
      detail: "target path must be a non-empty string without NUL bytes",
    };
  }

  const session = resolveSessionDir(sessionDir);
  if (!session.ok) {
    return { ok: false, raw, reason: session.reason, detail: session.detail };
  }

  const root = path.parse(raw).root;
  const base = path.isAbsolute(raw) ? (root === "" ? path.sep : root) : session.path;
  const result = walkPath(raw, base);
  if (!result.ok) {
    return { ok: false, raw, reason: result.reason, detail: result.detail };
  }
  return { ok: true, raw, resolved: result.resolved, existed: result.existed };
}

/**
 * Compute the effective session working directory from a session location
 * record.
 *
 * Verified OpenCode v2.6.6 semantics: `location.directory` is the full absolute
 * session working directory, while `subpath` is a derived label relative to the
 * project directory (`path.relative(project.directory, location.directory)`).
 * It is NOT an appendable path component; joining it would double-append the
 * path (e.g. `/proj/src` + `src` -> `/proj/src/src`). `directory` alone is
 * authoritative and `subpath` is intentionally ignored.
 *
 * Returns the normalized directory (trailing separator trimmed). Downstream
 * resolution still validates that the base is an absolute, resolvable
 * directory. See `docs/implementation-report.md` §10 (F1).
 */
export function effectiveSessionBase(location: {
  directory: string;
  subpath?: string | null;
}): string {
  const normalized = path.normalize(location.directory);
  if (
    normalized.length > 1 &&
    normalized.endsWith(path.sep) &&
    normalized !== path.parse(normalized).root
  ) {
    return normalized.slice(0, -1);
  }
  return normalized;
}

/**
 * Resolve an absolute filesystem path with the same symlink-before-`..` rules as
 * `resolveTargetPath`, without needing a session directory. Intended for
 * canonicalizing configured protected-path prefixes. Relative input is rejected.
 */
export function resolveAbsolutePath(raw: string): PathResolution {
  if (typeof raw !== "string" || raw.length === 0 || raw.includes("\0")) {
    return {
      ok: false,
      raw: String(raw),
      reason: "invalid_input",
      detail: "path must be a non-empty string without NUL bytes",
    };
  }
  if (!path.isAbsolute(raw)) {
    return {
      ok: false,
      raw,
      reason: "invalid_input",
      detail: "absolute path required",
    };
  }

  const root = path.parse(raw).root;
  const result = walkPath(raw, root === "" ? path.sep : root);
  if (!result.ok) {
    return { ok: false, raw, reason: result.reason, detail: result.detail };
  }
  return { ok: true, raw, resolved: result.resolved, existed: result.existed };
}

/**
 * Containment check: true when `candidate` resolves inside `directory` (or is
 * `directory` itself). Both paths are resolved through `resolveAbsolutePath`
 * before comparison, so `..` segments and symlinks cannot escape the boundary.
 * Unresolvable inputs return false (fail closed).
 */
export function isPathInside(candidate: string, directory: string): boolean {
  const resolvedCandidate = resolveAbsolutePath(candidate);
  const resolvedDirectory = resolveAbsolutePath(directory);
  if (!resolvedCandidate.ok || !resolvedDirectory.ok) {
    return false;
  }
  const relative = path.relative(resolvedDirectory.resolved, resolvedCandidate.resolved);
  if (relative === "") {
    return true;
  }
  return (
    relative !== ".." &&
    !relative.startsWith(`..${path.sep}`) &&
    !path.isAbsolute(relative)
  );
}

/**
 * Event-target projection: a target that resolves inside the session directory
 * is returned session-relative (for example `src/foo.ts`); a target resolving
 * outside the session directory is returned as its resolved absolute path.
 * Unresolvable targets are returned unchanged so callers can keep raw values.
 * Canonical violation records keep their own absolute targets and must not use
 * this projection.
 */
export function toSessionRelativeTarget(
  target: string,
  sessionDir: string | null | undefined,
): string {
  if (typeof target !== "string" || target.length === 0) return target;
  if (typeof sessionDir !== "string" || sessionDir.length === 0) return target;
  const resolvedTarget = resolveTargetPath(target, sessionDir);
  if (!resolvedTarget.ok) return target;
  if (!isPathInside(resolvedTarget.resolved, sessionDir)) {
    return resolvedTarget.resolved;
  }
  const resolvedSession = resolveAbsolutePath(sessionDir);
  if (!resolvedSession.ok) return target;
  const relative = path.relative(resolvedSession.resolved, resolvedTarget.resolved);
  return relative.length === 0 ? "." : relative;
}
