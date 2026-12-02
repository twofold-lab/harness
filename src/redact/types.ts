export type RedactCategory = "secret" | "pii" | "high_entropy" | "custom";
export type RedactSeverity = "high" | "medium" | "low";

export interface RedactFinding {
  ruleId: string;
  category: RedactCategory;
  severity: RedactSeverity;
  start: number;
  end: number;
  placeholder: string;
  fingerprintSha256: string;
  file?: string;
  line?: number;
}

export interface RedactResult {
  text: string;
  findings: RedactFinding[];
  vaultId?: string;
}

export interface RedactorOptions {
  entropy?: boolean;
  pii?: ReadonlyArray<"email" | "phone" | "ssn" | "credit_card">;
  secrets?: "all" | "off" | readonly string[];
  customRules?: readonly CustomRedactRule[];
}

export interface CustomRedactRule {
  id: string;
  pattern: RegExp;
  category?: RedactCategory;
  severity?: RedactSeverity;
}

export interface Redactor {
  redact(input: string, options?: { reversible?: boolean }): Promise<RedactResult>;
  rehydrate(text: string, vaultId: string): string;
  scanDiff(unifiedDiff: string): Promise<RedactFinding[]>;
  redactValue<T>(value: T): Promise<{ value: T; findings: RedactFinding[]; changed: boolean }>;
}
