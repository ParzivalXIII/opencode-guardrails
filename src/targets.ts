/**
 * File-modification tool target extraction (task 4.1; reused by task 5.2).
 *
 * Native input shapes are probe-verified (design D3, docs/api-verification.md
 * row (c)):
 * - `write`: `{ path, content }`
 * - `edit`: `{ path, oldString, newString, replaceAll? }`
 * - `patch`: a single freeform `patchText` field with no path field; target
 *   paths live in `*** Add File: <path>` / `*** Update File: <path>` /
 *   `*** Delete File: <path>` header lines.
 *
 * Relative paths are returned raw so callers resolve them against the session
 * working directory. Unsupported tools return `null` and stay untouched.
 * A non-empty patch with zero parseable path headers, or a supported tool whose
 * input does not carry a string path, is marked `unparseable: true` so the
 * enforcement layer can fail closed.
 */

export type FileOperation = "write" | "edit" | "patch";

export interface ExtractedFileOpTargets {
  operation: FileOperation;
  paths: string[];
  unparseable: boolean;
}

const PATCH_PATH_HEADER = /^\*\*\* (?:Add|Update|Delete) File:[ \t]*([^\r\n]+)$/gm;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function extractSinglePath(
  operation: "write" | "edit",
  input: unknown,
): ExtractedFileOpTargets {
  if (!isRecord(input)) {
    return { operation, paths: [], unparseable: true };
  }
  const rawPath = input.path;
  if (typeof rawPath !== "string") {
    return { operation, paths: [], unparseable: true };
  }
  return { operation, paths: [rawPath], unparseable: false };
}

function extractPatchTargets(input: unknown): ExtractedFileOpTargets {
  if (!isRecord(input)) {
    return { operation: "patch", paths: [], unparseable: true };
  }
  const patchText = input.patchText;
  if (typeof patchText !== "string") {
    return { operation: "patch", paths: [], unparseable: true };
  }
  if (patchText.trim().length === 0) {
    // Empty/whitespace-only patch is a no-op, not a parse failure.
    return { operation: "patch", paths: [], unparseable: false };
  }

  const paths: string[] = [];
  const seen = new Set<string>();
  for (const match of patchText.matchAll(PATCH_PATH_HEADER)) {
    const candidate = (match[1] ?? "").trim();
    if (candidate.length === 0) continue;
    if (seen.has(candidate)) continue;
    seen.add(candidate);
    paths.push(candidate);
  }

  if (paths.length === 0) {
    return { operation: "patch", paths: [], unparseable: true };
  }
  return { operation: "patch", paths, unparseable: false };
}

/**
 * Extract target paths for a supported file-modification tool, or `null` when
 * the tool is outside the write/edit/patch scope.
 */
export function extractFileOpTargets(
  tool: string,
  input: unknown,
): ExtractedFileOpTargets | null {
  switch (tool) {
    case "write":
      return extractSinglePath("write", input);
    case "edit":
      return extractSinglePath("edit", input);
    case "patch":
      return extractPatchTargets(input);
    default:
      return null;
  }
}
