import {
  CANDIDATE_TOKEN_REGEX,
  hasBenignFileExtension,
  isHighEntropySecret,
} from "./entropy.js";
import { BUILTIN_REDACT_RULES, type BuiltinRedactRule } from "./rules.js";
import type {
  CustomRedactRule,
  RedactFinding,
  RedactResult,
  Redactor,
  RedactorOptions,
} from "./types.js";

async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function randomVaultId(): string {
  const bytes = new Uint8Array(12);
  globalThis.crypto.getRandomValues(bytes);
  return `vlt_${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

interface ActiveRule {
  id: string;
  category: RedactFinding["category"];
  severity: RedactFinding["severity"];
  pattern: RegExp;
  validate?: (match: string) => boolean;
}

function ensureGlobal(re: RegExp): RegExp {
  const flags = re.flags.includes("g") ? re.flags : `${re.flags}g`;
  return new RegExp(re.source, flags);
}

function selectRules(options: RedactorOptions): ActiveRule[] {
  const piiSet = new Set(options.pii ?? ["email", "phone", "ssn", "credit_card"]);
  const secretsOpt = options.secrets ?? "all";
  const secretAllowSet = Array.isArray(secretsOpt) ? new Set(secretsOpt) : null;

  const active: ActiveRule[] = [];
  for (const rule of BUILTIN_REDACT_RULES as readonly BuiltinRedactRule[]) {
    if (rule.category === "pii") {
      if (rule.piiKind && piiSet.has(rule.piiKind)) {
        active.push({
          id: rule.id,
          category: rule.category,
          severity: rule.severity,
          pattern: ensureGlobal(rule.pattern),
          validate: rule.validate,
        });
      }
      continue;
    }
    if (secretsOpt === "off") continue;
    if (secretAllowSet && !secretAllowSet.has(rule.id)) continue;
    active.push({
      id: rule.id,
      category: rule.category,
      severity: rule.severity,
      pattern: ensureGlobal(rule.pattern),
      validate: rule.validate,
    });
  }

  for (const custom of (options.customRules ?? []) as readonly CustomRedactRule[]) {
    active.push({
      id: custom.id,
      category: custom.category ?? "custom",
      severity: custom.severity ?? "high",
      pattern: ensureGlobal(custom.pattern),
    });
  }

  return active;
}

function isInsidePlaceholder(text: string, index: number): boolean {
  const prefix = text.slice(Math.max(0, index - 48), index);
  const lastOpen = prefix.lastIndexOf("[REDACTED:");
  if (lastOpen === -1) return false;
  return !prefix.slice(lastOpen).includes("]");
}

export function createRedactor(options: RedactorOptions = {}): Redactor {
  const activeRules = selectRules(options);
  const enableEntropy = options.entropy ?? true;
  const vaults = new Map<string, Map<string, string>>();

  async function redact(
    input: string,
    redactOpts?: { reversible?: boolean },
  ): Promise<RedactResult> {
    if (!input) {
      return { text: input, findings: [] };
    }

    const reversible = redactOpts?.reversible ?? false;
    const vaultMap = reversible ? new Map<string, string>() : null;
    const findings: RedactFinding[] = [];
    const counters = new Map<string, number>();

    let current = input;

    for (const rule of activeRules) {
      const re = ensureGlobal(rule.pattern);
      let match: RegExpExecArray | null;
      let out = "";
      let lastEnd = 0;

      while ((match = re.exec(current)) !== null) {
        const raw = match[0];
        if (raw.length === 0) {
          re.lastIndex += 1;
          continue;
        }
        const start = match.index;
        const end = start + raw.length;

        if (isInsidePlaceholder(current, start) || (rule.validate && !rule.validate(raw))) {
          continue;
        }

        const count = (counters.get(rule.id) ?? 0) + 1;
        counters.set(rule.id, count);
        const placeholder = reversible
          ? `[REDACTED:${rule.id}:${count}]`
          : `[REDACTED:${rule.id}]`;

        if (vaultMap) {
          vaultMap.set(placeholder, raw);
        }

        out += current.slice(lastEnd, start) + placeholder;
        lastEnd = end;
        findings.push({
          ruleId: rule.id,
          category: rule.category,
          severity: rule.severity,
          start,
          end,
          placeholder,
          fingerprintSha256: await sha256Hex(raw),
        });
      }

      if (lastEnd > 0) {
        out += current.slice(lastEnd);
        current = out;
      }
    }

    if (enableEntropy) {
      const re = ensureGlobal(CANDIDATE_TOKEN_REGEX);
      let match: RegExpExecArray | null;
      let out = "";
      let lastEnd = 0;

      while ((match = re.exec(current)) !== null) {
        const raw = match[0];
        const start = match.index;
        const end = start + raw.length;
        if (
          isInsidePlaceholder(current, start) ||
          hasBenignFileExtension(current, end) ||
          !isHighEntropySecret(raw)
        ) {
          continue;
        }

        const ruleId = "HIGH_ENTROPY_TOKEN";
        const count = (counters.get(ruleId) ?? 0) + 1;
        counters.set(ruleId, count);
        const placeholder = reversible
          ? `[REDACTED:${ruleId}:${count}]`
          : `[REDACTED:${ruleId}]`;

        if (vaultMap) {
          vaultMap.set(placeholder, raw);
        }

        out += current.slice(lastEnd, start) + placeholder;
        lastEnd = end;
        findings.push({
          ruleId,
          category: "high_entropy",
          severity: "medium",
          start,
          end,
          placeholder,
          fingerprintSha256: await sha256Hex(raw),
        });
      }

      if (lastEnd > 0) {
        out += current.slice(lastEnd);
        current = out;
      }
    }

    let vaultId: string | undefined;
    if (vaultMap && vaultMap.size > 0) {
      vaultId = randomVaultId();
      vaults.set(vaultId, vaultMap);
    }

    return {
      text: current,
      findings,
      ...(vaultId ? { vaultId } : {}),
    };
  }

  function rehydrate(text: string, vaultId: string): string {
    const vaultMap = vaults.get(vaultId);
    if (!vaultMap) {
      throw new Error(`Unknown redaction vaultId "${vaultId}"`);
    }
    let output = text;
    for (const [placeholder, original] of vaultMap.entries()) {
      output = output.split(placeholder).join(original);
    }
    return output;
  }

  async function scanDiff(unifiedDiff: string): Promise<RedactFinding[]> {
    const findings: RedactFinding[] = [];
    let currentFile = "unknown";
    let currentLine = 0;

    for (const rawLine of unifiedDiff.split(/\r?\n/)) {
      if (rawLine.startsWith("+++ ")) {
        const target = rawLine.slice(4).trim();
        currentFile = target.startsWith("b/") ? target.slice(2) : target;
        continue;
      }
      if (rawLine.startsWith("@@ ")) {
        const hunk = /\+(\d+)/.exec(rawLine);
        if (hunk?.[1]) {
          currentLine = Number(hunk[1]) - 1;
        }
        continue;
      }
      if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
        currentLine += 1;
        const added = rawLine.slice(1);
        const res = await redact(added, { reversible: false });
        for (const f of res.findings) {
          findings.push({
            ...f,
            file: currentFile,
            line: currentLine,
          });
        }
      } else if (rawLine.startsWith(" ")) {
        currentLine += 1;
      }
    }

    return findings;
  }

  async function redactValue<T>(
    value: T,
  ): Promise<{ value: T; findings: RedactFinding[]; changed: boolean }> {
    const allFindings: RedactFinding[] = [];
    let changed = false;
    const seen = new WeakSet<object>();

    async function walk(node: unknown): Promise<unknown> {
      if (typeof node === "string") {
        const res = await redact(node, { reversible: false });
        if (res.findings.length > 0) {
          changed = true;
          allFindings.push(...res.findings);
        }
        return res.text;
      }
      if (Array.isArray(node)) {
        if (seen.has(node)) return "[CIRCULAR]";
        seen.add(node);
        const out: unknown[] = [];
        for (const item of node) {
          out.push(await walk(item));
        }
        return out;
      }
      if (node !== null && typeof node === "object") {
        if (seen.has(node)) return "[CIRCULAR]";
        seen.add(node);
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          out[k] = await walk(v);
        }
        return out;
      }
      return node;
    }

    const scrubbed = (await walk(value)) as T;
    return { value: scrubbed, findings: allFindings, changed };
  }

  return {
    redact,
    rehydrate,
    scanDiff,
    redactValue,
  };
}
