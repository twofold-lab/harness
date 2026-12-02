import type { AdapterName } from "../contract/types.js";
import type { UsageTotals } from "../receipt/types.js";

export type UsageDelta = UsageTotals;

export type HarnessEvent =
  | {
      type: "init";
      conversationId: string;
      cwd?: string;
      model?: string;
      permissionMode?: string;
      tools?: string[];
    }
  | { type: "text_delta"; stepIndex: number; text: string }
  | {
      type: "tool_start";
      stepIndex: number;
      toolName: string;
      args: Record<string, unknown>;
    }
  | {
      type: "tool_end";
      stepIndex: number;
      toolName: string;
      output?: string;
      error?: string;
      durationSeconds?: number;
    }
  | {
      type: "turn_result";
      conversationId: string;
      status: string;
      response: string;
      error?: string;
      durationSeconds: number;
      numTurns: number;
      deltaUsage: UsageDelta;
      cumulativeUsage: UsageTotals;
    }
  | { type: "stderr"; text: string };

export interface AdapterProbeResult {
  adapter: AdapterName;
  available: boolean;
  version?: string;
  binaryPath?: string;
  notes?: string[];
}

export interface AgentSessionOptions {
  cwd: string;
  model?: string;
  mode?: "accept-edits" | "auto" | "plan";
  effort?: "low" | "medium" | "high" | "xhigh" | "max";
  sandbox?: boolean;
  settingsPath?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
}

export interface AgentSession {
  readonly conversationId: Promise<string>;
  sendTurn(prompt: string): AsyncIterable<HarnessEvent>;
  abort(): Promise<void>;
  close(): Promise<void>;
}

export interface AgentAdapter {
  readonly id: AdapterName;
  probe(): Promise<AdapterProbeResult>;
  startSession(options: AgentSessionOptions): Promise<AgentSession>;
}
