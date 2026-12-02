import type { RedactFinding } from "../redact/types.js";

export type GateDecision = "allow" | "ask" | "force_ask" | "deny";

export interface ToolCallEnvelope {
  callId: string;
  toolName: string;
  args: Record<string, unknown>;
  /**
   * Optional pre-normalized workspace-relative paths resolved by Tier 1 host helpers.
   * Each entry carries both the relative path (or null if outside workspace) and whether it escaped.
   */
  resolvedPaths?: ResolvedTargetPath[];
}

export interface ResolvedTargetPath {
  raw: string;
  relativePath: string | null;
  outsideWorkspace: boolean;
}

export interface GateEvaluation {
  decision: GateDecision;
  ruleId: string;
  reason?: string;
  /**
   * Shallow top-level key overrides for Antigravity PreToolUse `overwrite`.
   */
  overwriteArgs?: Record<string, unknown>;
  taintTriggered?: boolean;
  findings?: RedactFinding[];
}

export interface TaintRecord {
  stepIdx: number;
  source: string;
  timestamp: string;
}

export interface SessionState {
  conversationId: string;
  runId: string;
  contractHash: string;
  startedAtMs: number;
  invocations: number;
  toolCalls: number;
  deniedCalls: number;
  redactedCount: number;
  verifyRetries: number;
  totalTokens: number;
  taintedBy: TaintRecord[];
  warnedBudget80: boolean;
  warnedTaintCount: number;
  lastAuditSeq: number;
  lastAuditHash: string;
}

export interface InvocationEvaluation {
  action: "allow" | "warn" | "terminate";
  ruleId: string;
  reason?: string;
  systemMessage?: string;
  userMarkdown?: string;
  findings?: RedactFinding[];
}

export interface StopEvaluationInput {
  executionNum: number;
  terminationReason: string;
  fullyIdle: boolean;
  continuationActive: boolean;
  hasDirtyChanges: boolean;
}

export interface StopEvaluation {
  shouldVerify: boolean;
  ruleId: string;
  reason: string;
}
