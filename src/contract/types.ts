export type AdapterName = "antigravity" | "claude" | "codex" | "gemini" | "acp";

export type FailMode = "closed" | "open";
export type RedactMode = "enforce" | "warn" | "off";
export type TaintedSinkAction = "deny" | "force_ask" | "ask" | "allow";
export type PiiKind = "email" | "phone" | "ssn" | "credit_card";

export interface AntigravityAdapterConfig {
  model: string;
  mode: "accept-edits" | "auto" | "plan";
  sandbox: boolean;
  effort?: "low" | "medium" | "high" | "xhigh" | "max";
  binary?: string;
}

export interface AdapterConfig {
  default: AdapterName;
  antigravity: AntigravityAdapterConfig;
}

export interface ScopeConfig {
  allowWrite: string[];
  denyWrite: string[];
  denyRead: string[];
}

export interface TaintToSinkConfig {
  enabled: boolean;
  taintSources: string[];
  guardedSinks: string[];
  onTaintedSink: TaintedSinkAction;
}

export interface CommandPolicyConfig {
  allow: string[];
  ask: string[];
  deny: string[];
}

export interface PolicyConfig {
  failMode: FailMode;
  allowHarnessEdit: boolean;
  taintToSink: TaintToSinkConfig;
  commands: CommandPolicyConfig;
}

export interface RedactConfig {
  mode: RedactMode;
  entropy: boolean;
  pii: PiiKind[];
  secrets: "all" | "off" | string[];
  rewriteToolArgs: boolean;
  blockOnDiffLeak: boolean;
}

export interface BudgetsConfig {
  maxInvocations: number;
  maxToolCalls: number;
  maxTokens: number;
  maxWallClockSeconds: number;
  maxVerifyRetries: number;
}

export interface VerifyStep {
  name: string;
  command: string;
  timeoutSeconds: number;
}

export interface ReceiptsConfig {
  dir: string;
  includeDiffPatch: boolean;
  prSummary: boolean;
}

export interface TwofoldContract {
  version: "0.1";
  adapter: AdapterConfig;
  scope: ScopeConfig;
  policy: PolicyConfig;
  redact: RedactConfig;
  budgets: BudgetsConfig;
  verify: VerifyStep[];
  receipts: ReceiptsConfig;
}

export interface ContractValidationResult {
  valid: boolean;
  errors: string[];
  contract?: TwofoldContract;
}
