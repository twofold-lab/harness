import type { AgentAdapter, HarnessEvent } from "../adapters/types.js";
import type { RunReceipt } from "../receipt/types.js";

export interface ReceiptSink {
  write(receipt: RunReceipt, artifacts: { summaryMarkdown?: string; diffPatch?: string }): Promise<void>;
}

export interface ApprovalProvider {
  requestApproval(request: {
    runId: string;
    toolName: string;
    reason: string;
  }): Promise<"allow" | "deny">;
}

export interface RunHarnessOptions {
  cwd: string;
  task: string;
  adapter?: AgentAdapter;
  model?: string;
  mode?: "accept-edits" | "auto" | "plan";
  sandbox?: boolean;
  keepWorktree?: boolean;
  requireChanges?: boolean;
  onEvent?: (event: HarnessEvent) => void;
  receiptSink?: ReceiptSink;
}

export interface RunHarnessResult {
  receipt: RunReceipt;
  receiptPath: string;
  summaryPath?: string;
  worktreePath?: string;
  branchName?: string;
}
