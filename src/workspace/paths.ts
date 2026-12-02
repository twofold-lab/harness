import { existsSync, realpathSync } from "node:fs";
import path from "node:path";
import type { ResolvedTargetPath } from "../gate/types.js";

const IS_WINDOWS = process.platform === "win32";

function stripWindowsExtendedPrefix(p: string): string {
  if (IS_WINDOWS && p.startsWith("\\\\?\\")) {
    return p.slice(4);
  }
  return p;
}

/**
 * Resolves the realpath of the target or its nearest existing ancestor so symlink
 * escapes are caught even when writing a brand-new file inside a symlinked folder.
 */
export function resolveNearestRealpath(targetPath: string): string {
  const absolute = path.resolve(targetPath);
  const missingTail: string[] = [];
  let cursor = absolute;

  while (!existsSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    missingTail.unshift(path.basename(cursor));
    cursor = parent;
  }

  let base = cursor;
  if (existsSync(cursor)) {
    try {
      base = realpathSync.native ? realpathSync.native(cursor) : realpathSync(cursor);
    } catch {
      base = cursor;
    }
  }

  return stripWindowsExtendedPrefix(
    missingTail.length > 0 ? path.join(base, ...missingTail) : base,
  );
}

function normalizeForCompare(p: string): string {
  const cleaned = stripWindowsExtendedPrefix(path.resolve(p));
  return IS_WINDOWS ? cleaned.toLowerCase() : cleaned;
}

export function isPathInsideRoot(candidateRealpath: string, rootRealpath: string): boolean {
  const candidate = normalizeForCompare(candidateRealpath);
  const root = normalizeForCompare(rootRealpath);
  if (candidate === root) return true;
  const sep = path.sep;
  const rootWithSep = root.endsWith(sep) ? root : `${root}${sep}`;
  return candidate.startsWith(rootWithSep);
}

export function resolveTargetPath(
  rawPath: string,
  cwd: string,
  workspaceRoots: readonly string[],
): ResolvedTargetPath {
  const absCandidate = path.isAbsolute(rawPath) ? rawPath : path.resolve(cwd, rawPath);
  const realCandidate = resolveNearestRealpath(absCandidate);

  const roots = workspaceRoots.length > 0 ? workspaceRoots : [cwd];
  for (const root of roots) {
    const realRoot = resolveNearestRealpath(root);
    if (isPathInsideRoot(realCandidate, realRoot)) {
      const rel = path.relative(realRoot, realCandidate).replace(/\\/g, "/");
      return {
        raw: rawPath,
        relativePath: rel,
        outsideWorkspace: false,
      };
    }
  }

  return {
    raw: rawPath,
    relativePath: null,
    outsideWorkspace: true,
  };
}
