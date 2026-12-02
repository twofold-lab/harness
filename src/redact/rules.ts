import type { RedactCategory, RedactSeverity } from "./types.js";

export interface BuiltinRedactRule {
  id: string;
  category: RedactCategory;
  severity: RedactSeverity;
  piiKind?: "email" | "phone" | "ssn" | "credit_card";
  pattern: RegExp;
  validate?: (match: string) => boolean;
}

function luhnCheck(raw: string): boolean {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Calibrated deterministic secret & PII detection rules ported from Twofold's
 * tf-redact bypass corpus. Ordered from multi-line/high-specificity to general.
 */
export const BUILTIN_REDACT_RULES: readonly BuiltinRedactRule[] = [
  {
    id: "PEM_PRIVATE_KEY",
    category: "secret",
    severity: "high",
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    id: "CONNECTION_STRING",
    category: "secret",
    severity: "high",
    pattern:
      /(?:(?:postgres(?:ql)?|mysql|mssql|sqlserver|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|https?|ssh|sftp|ftp):\/\/[^:\s/]+:[^@\s]+@[^\s"'`<>]+|(?:AccountKey|SharedAccessKey|Password)\s*=\s*[^;\s"']{6,})/gi,
  },
  {
    id: "AWS_KEY",
    category: "secret",
    severity: "high",
    pattern:
      /(?:\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|aws_secret_access_key['"]?\s*[:=]\s*['"]?[A-Za-z0-9/+=]{32,}['"]?)/gi,
  },
  {
    id: "GCP_KEY",
    category: "secret",
    severity: "high",
    pattern: /\b(?:AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,})\b/g,
  },
  {
    id: "PROVIDER_TOKEN",
    category: "secret",
    severity: "high",
    pattern:
      /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|rk_live_[A-Za-z0-9]{20,}|xox[baprs]-[0-9A-Za-z-]{16,}|re_[A-Za-z0-9_]{20,}|npm_[A-Za-z0-9]{24,})\b/g,
  },
  {
    id: "JWT_TOKEN",
    category: "secret",
    severity: "high",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  },
  {
    id: "BEARER_TOKEN",
    category: "secret",
    severity: "high",
    pattern: /\b(?:Bearer\s+[A-Za-z0-9._~+/=-]{16,}|Basic\s+[A-Za-z0-9+/=]{12,})/gi,
  },
  {
    id: "SECRET_ASSIGNMENT",
    category: "secret",
    severity: "high",
    pattern:
      /\b(?:(?:[a-z0-9_.-]*[_-])?(?:api[-_]?key|secret[-_]?key|client[-_]?secret|access[-_]?token|auth[-_]?token|refresh[-_]?token|id[-_]?token|session[-_]?token|bearer[-_]?token|webhook[-_]?secret|private[-_]?key|signing[-_]?secret|secret|password|passwd)['"]?\s*[:=]\s*(?:"[^\s"`;,}\]<>]{8,}"|'[^\s'`;,}\]<>]{8,}'|[^\s"'`;,&}\]<>]{8,})|(?:token|credentials?)['"]?\s*[:=]\s*(?:"[^\s"`<>]{8,}"|'[^\s'`<>]{8,}'))/gi,
  },
  {
    id: "EMAIL_ADDRESS",
    category: "pii",
    severity: "medium",
    piiKind: "email",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  },
  {
    id: "SSN",
    category: "pii",
    severity: "high",
    piiKind: "ssn",
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
  },
  {
    id: "PHONE_NUMBER",
    category: "pii",
    severity: "medium",
    piiKind: "phone",
    pattern: /(?:\+1[-.\s]?)?\(\d{3}\)[-.\s]?\d{3}[-.\s]?\d{4}\b|\+\d{1,3}[-.\s]\d{2,4}[-.\s]\d{3,4}[-.\s]\d{4}\b/g,
  },
  {
    id: "CREDIT_CARD",
    category: "pii",
    severity: "high",
    piiKind: "credit_card",
    pattern: /\b(?:\d[ -]?){13,19}\b/g,
    validate: luhnCheck,
  },
];
