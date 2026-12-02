export type AuditEventType =
  | "session_start"
  | "pre_tool"
  | "post_tool"
  | "pre_invocation"
  | "post_invocation"
  | "verify"
  | "stop";

export interface AuditEntry {
  seq: number;
  timestamp: string;
  runId: string;
  conversationId: string;
  event: AuditEventType;
  payload: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
}

export interface AuditChainVerification {
  valid: boolean;
  checkedCount: number;
  brokenAtSeq?: number;
  reason?: string;
}

export interface VerificationStepResult {
  name: string;
  command: string;
  passed: boolean;
  exitCode: number;
  durationMs: number;
  outputExcerpt?: string;
}

export interface UsageTotals {
  inputTokens: number;
  outputTokens: number;
  thinkingTokens: number;
  cacheReadTokens?: number;
  totalTokens: number;
}

export type RunStatus = "passed" | "failed" | "blocked" | "budget_exceeded" | "aborted";

export interface RunReceipt {
  schemaVersion: "0.1";
  runId: string;
  conversationId: string;
  createdAt: string;
  adapter: {
    name: string;
    version?: string;
    model?: string;
  };
  repo: {
    baseRef: string;
    baseCommit: string;
    headCommit?: string;
    branch?: string;
  };
  contractHash: string;
  status: RunStatus;
  summary: {
    invocations: number;
    toolCalls: number;
    deniedCalls: number;
    redactedCount: number;
    taintEvents: number;
    verifyRetries: number;
    durationSeconds: number;
    usage?: UsageTotals;
  };
  filesChanged: string[];
  scopeViolations: string[];
  diffSecretCount: number;
  verification: VerificationStepResult[];
  audit: {
    entryCount: number;
    firstHash: string;
    lastHash: string;
    file: string;
  };
  receiptHash: string;
}

export interface ReceiptVerificationResult {
  valid: boolean;
  receiptHashValid: boolean;
  auditChain?: AuditChainVerification;
  reason?: string;
}
