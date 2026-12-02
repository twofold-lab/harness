/**
 * Zero-dependency POSIX/Windows glob matcher supporting `*`, `**`, and `?`.
 * Always normalizes backslashes to `/` before matching.
 */
export function normalizePosixPath(input: string): string {
  const cleaned = input.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+/g, "/");
  return cleaned === "." ? "" : cleaned;
}

export function globToRegExp(pattern: string, caseInsensitive = false): RegExp {
  const norm = normalizePosixPath(pattern);
  let regex = "^";
  let i = 0;
  while (i < norm.length) {
    const ch = norm[i]!;
    if (ch === "*") {
      if (norm[i + 1] === "*") {
        // Handle `**/` matching zero or more directories
        if (norm[i + 2] === "/") {
          regex += "(?:.*/)?";
          i += 3;
          continue;
        }
        regex += ".*";
        i += 2;
        continue;
      }
      regex += "[^/]*";
      i += 1;
      continue;
    }
    if (ch === "?") {
      regex += "[^/]";
      i += 1;
      continue;
    }
    if ("\\^$.|+()[]{}".includes(ch)) {
      regex += `\\${ch}`;
    } else {
      regex += ch;
    }
    i += 1;
  }
  regex += "$";
  return new RegExp(regex, caseInsensitive ? "i" : "");
}

export function matchesGlob(targetPath: string, pattern: string, caseInsensitive = false): boolean {
  const normTarget = normalizePosixPath(targetPath);
  const re = globToRegExp(pattern, caseInsensitive);
  return re.test(normTarget);
}

export function matchesAnyGlob(
  targetPath: string,
  patterns: readonly string[],
  caseInsensitive = false,
): string | null {
  for (const pattern of patterns) {
    if (matchesGlob(targetPath, pattern, caseInsensitive)) {
      return pattern;
    }
  }
  return null;
}

export function matchesToolPattern(toolName: string, pattern: string): boolean {
  if (pattern === "*" || pattern === toolName) return true;
  if (pattern.startsWith("mcp:") && toolName.startsWith("mcp_")) {
    return true;
  }
  const re = globToRegExp(pattern, true);
  return re.test(toolName);
}
