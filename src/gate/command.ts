import type { CommandPolicyConfig } from "../contract/types.js";
import { matchesAnyGlob } from "./glob.js";
import type { GateDecision } from "./types.js";

/**
 * Splits a shell command line into top-level segments separated by `&&`, `||`, `;`, `|`, or newlines
 * while respecting single and double quotes.
 */
export function splitCommandSegments(commandLine: string): string[] {
  const segments: string[] = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < commandLine.length; i++) {
    const ch = commandLine[i]!;
    const next = commandLine[i + 1];

    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      current += ch;
      continue;
    }

    if (!inSingle && !inDouble) {
      if (ch === "\n" || ch === ";") {
        if (current.trim()) segments.push(current.trim());
        current = "";
        continue;
      }
      if ((ch === "&" && next === "&") || (ch === "|" && next === "|")) {
        if (current.trim()) segments.push(current.trim());
        current = "";
        i += 1;
        continue;
      }
      if (ch === "|") {
        if (current.trim()) segments.push(current.trim());
        current = "";
        continue;
      }
    }
    current += ch;
  }

  if (current.trim()) {
    segments.push(current.trim());
  }
  return segments;
}

/**
 * Matches a command line or segment against a wildcard pattern (`*` matches any characters).
 * Case-insensitive to handle Windows PowerShell/CMD commands cleanly.
 */
export function matchCommandPattern(command: string, pattern: string): boolean {
  const escaped = pattern
    .trim()
    .replace(/[.+?^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*");
  const re = new RegExp(`^${escaped}$`, "i");
  return re.test(command.trim());
}

/**
 * Detects shell redirection / file-write targets inside a command line so a shell
 * command cannot quietly bypass `write_file` deny lists (e.g., `echo x > .env`, `Set-Content twofold.json`).
 */
export function extractCommandWriteTargets(commandLine: string): string[] {
  const targets: string[] = [];

  // POSIX & PowerShell redirection: `> file`, `>> file`, `1> file`
  const redirectRe = /(?:^|\s)\d?>>?\s*(?:"([^"]+)"|'([^']+)'|([^\s;|&]+))/g;
  let match: RegExpExecArray | null;
  while ((match = redirectRe.exec(commandLine)) !== null) {
    const target = match[1] ?? match[2] ?? match[3];
    if (target && !target.startsWith("&") && target !== "/dev/null" && target.toLowerCase() !== "nul") {
      targets.push(target);
    }
  }

  // PowerShell file mutators: Set-Content / Add-Content / Out-File / tee
  const cmdletRe =
    /\b(?:Set-Content|Add-Content|Out-File|tee)\b(?:\s+-[A-Za-z]+)*\s+(?:"([^"]+)"|'([^']+)'|([^\s;|&]+))/gi;
  while ((match = cmdletRe.exec(commandLine)) !== null) {
    const target = match[1] ?? match[2] ?? match[3];
    if (target && !target.startsWith("-")) {
      targets.push(target);
    }
  }

  return targets;
}

const HARD_CODED_DANGEROUS_PATTERNS: ReadonlyArray<{ id: string; re: RegExp; reason: string }> = [
  {
    id: "CMD_ENCODED_POWERSHELL",
    re: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|ec|enc|encodedcommand)\b/i,
    reason: "Encoded PowerShell commands are blocked by deterministic command policy",
  },
  {
    id: "CMD_PIPE_TO_SHELL",
    re: /\b(?:curl|wget|irm|Invoke-RestMethod|Invoke-WebRequest)\b[^\n]*\|\s*(?:sh|bash|zsh|pwsh|powershell|iex|Invoke-Expression)\b/i,
    reason: "Piping remote downloads directly into a shell/interpreter is denied",
  },
];

export interface CommandEvaluation {
  decision: GateDecision;
  ruleId: string;
  reason?: string;
}

/**
 * Evaluates a command string with strict precedence: Deny > Ask > Allow.
 * Evaluates both the full command line and every individual pipeline/chained segment.
 */
export function evaluateCommandPolicy(
  commandLine: string,
  policy: CommandPolicyConfig,
  denyWriteGlobs: readonly string[],
  caseInsensitivePaths = false,
): CommandEvaluation {
  const trimmed = commandLine.trim();
  if (!trimmed) {
    return { decision: "deny", ruleId: "CMD_EMPTY", reason: "Empty command line" };
  }

  for (const builtIn of HARD_CODED_DANGEROUS_PATTERNS) {
    if (builtIn.re.test(trimmed)) {
      return { decision: "deny", ruleId: builtIn.id, reason: builtIn.reason };
    }
  }

  // Check shell redirection / write targets against denied & immutable paths
  const writeTargets = extractCommandWriteTargets(trimmed);
  for (const target of writeTargets) {
    const deniedGlob = matchesAnyGlob(target, denyWriteGlobs, caseInsensitivePaths);
    if (deniedGlob) {
      return {
        decision: "deny",
        ruleId: "CMD_WRITE_DENIED_PATH",
        reason: `Command attempts to write to protected path "${target}" (matches "${deniedGlob}")`,
      };
    }
  }

  const segments = splitCommandSegments(trimmed);
  const candidates = [trimmed, ...segments];

  // 1. Deny always wins (checks whole line + every segment)
  for (const denyPattern of policy.deny) {
    if (candidates.some((c) => matchCommandPattern(c, denyPattern))) {
      return {
        decision: "deny",
        ruleId: "CMD_POLICY_DENY",
        reason: `Command matched deny rule "${denyPattern}"`,
      };
    }
  }

  // 2. Ask wins over Allow
  for (const askPattern of policy.ask) {
    if (candidates.some((c) => matchCommandPattern(c, askPattern))) {
      return {
        decision: "ask",
        ruleId: "CMD_POLICY_ASK",
        reason: `Command matched ask rule "${askPattern}"`,
      };
    }
  }

  // 3. Allow requires EVERY segment (or the whole line) to be allowed
  if (policy.allow.some((p) => matchCommandPattern(trimmed, p))) {
    return { decision: "allow", ruleId: "CMD_POLICY_ALLOW" };
  }
  if (
    segments.length > 0 &&
    segments.every((seg) => policy.allow.some((p) => matchCommandPattern(seg, p)))
  ) {
    return { decision: "allow", ruleId: "CMD_POLICY_ALLOW" };
  }

  return {
    decision: "ask",
    ruleId: "CMD_DEFAULT_ASK",
    reason: "Command is not in policy.commands.allow",
  };
}
