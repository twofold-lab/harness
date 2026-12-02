export const CANDIDATE_TOKEN_REGEX = /\b[A-Za-z0-9_/+-]{22,}={0,2}\b/g;

const BENIGN_FILE_EXTENSIONS = [
  ".md", ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".yaml", ".yml",
  ".toml", ".sql", ".html", ".css", ".scss", ".txt", ".sh", ".py", ".go", ".cs", ".graphql",
];

export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const counts = new Map<number, number>();
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    counts.set(code, (counts.get(code) ?? 0) + 1);
  }
  const len = input.length;
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function isHexDigest(token: string): boolean {
  return (token.length === 40 || token.length === 64) && /^[0-9a-f]+$/.test(token);
}

function isBenignSegment(seg: string): boolean {
  if (seg.length === 0) return true;
  if (/^[a-z]+$/.test(seg)) return true;
  if (/^\d+$/.test(seg)) return true;
  if (seg.length <= 8 && /^[A-Z]+$/.test(seg)) return true;
  if (/^[A-Z][a-z]+$/.test(seg)) return true;
  if (/^[a-z]{1,12}\d{1,4}$/.test(seg)) return true;
  if (/^[A-Z]{1,8}\d{1,4}$/.test(seg)) return true;
  return false;
}

export function isBenignSegmentedIdentifier(token: string): boolean {
  if (!token.includes("-") && !token.includes("_") && !token.includes("/")) {
    return false;
  }
  if (token.includes("+") || token.includes("=")) {
    return false;
  }
  // Multi-directory filesystem path (e.g. "twofold/runs/worktrees/run_mx6e5cn9_xxymj1/test/redact")
  const pathParts = token.split("/").filter((s) => s.length > 0);
  if (pathParts.length >= 3 && pathParts.every((p) => p.length <= 36 && /^[A-Za-z0-9._-]+$/.test(p))) {
    return true;
  }
  const segments = token.split(/[-_/]/).filter((s) => s.length > 0);
  if (segments.length < 2) return false;
  return segments.every(isBenignSegment);
}

export function hasBenignFileExtension(input: string, tokenEnd: number): boolean {
  const rest = input.slice(tokenEnd);
  for (const ext of BENIGN_FILE_EXTENSIONS) {
    if (rest.startsWith(ext)) {
      const next = rest[ext.length];
      if (!next || !/[A-Za-z0-9_]/.test(next)) {
        return true;
      }
    }
  }
  return false;
}

function isNonDigestHexSecret(token: string): boolean {
  if (token.length < 32 || isHexDigest(token)) return false;
  if (!/^[0-9a-fA-F]+$/.test(token)) return false;
  return /[a-fA-F]/.test(token) && /\d/.test(token) && shannonEntropy(token) >= 3.0;
}

export function isHighEntropySecret(token: string): boolean {
  if (token.length < 24 || isHexDigest(token) || token.startsWith("REDACTED")) {
    return false;
  }
  if (isBenignSegmentedIdentifier(token)) {
    return false;
  }
  if (isNonDigestHexSecret(token)) {
    return true;
  }
  const hasUpper = /[A-Z]/.test(token);
  const hasLower = /[a-z]/.test(token);
  const hasDigit = /\d/.test(token);
  const classes = Number(hasUpper) + Number(hasLower) + Number(hasDigit);
  return classes >= 2 && shannonEntropy(token) >= 3.85;
}
