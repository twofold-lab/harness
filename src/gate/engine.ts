import { IMMUTABLE_HARNESS_PATHS } from "../contract/schema.js";
import type { TwofoldContract } from "../contract/types.js";
import type { Redactor } from "../redact/types.js";
import { evaluateCommandPolicy } from "./command.js";
import { matchesAnyGlob, matchesToolPattern } from "./glob.js";
import type {
  GateDecision,
  GateEvaluation,
  InvocationEvaluation,
  SessionState,
  StopEvaluation,
  StopEvaluationInput,
  ToolCallEnvelope,
} from "./types.js";

const WRITE_TOOLS = new Set([
  "write_file",
  "write_to_file",
  "edit_file",
  "replace_file_content",
  "multi_replace_file_content",
  "sed_file",
  "notebook_edit",
  "delete_file",
  "move_file",
]);

const READ_TOOLS = new Set([
  "read_file",
  "view_file",
  "view_file_outline",
  "view_code_item",
  "grep_search",
  "find_by_name",
  "list_dir",
]);

const COMMAND_TOOLS = new Set(["run_command", "send_command_input"]);

const DECISION_SEVERITY: Record<GateDecision, number> = {
  allow: 0,
  ask: 1,
  force_ask: 2,
  deny: 3,
};

function strictest(a: GateDecision, b: GateDecision): GateDecision {
  return DECISION_SEVERITY[a] >= DECISION_SEVERITY[b] ? a : b;
}

export function extractCommandLine(args: Record<string, unknown>): string | null {
  const candidates = [args.CommandLine, args.commandLine, args.command, args.cmd];
  for (const c of candidates) {
    if (typeof c === "string" && c.trim().length > 0) {
      return c;
    }
  }
  return null;
}

export function extractRawTargetPaths(args: Record<string, unknown>): string[] {
  const keys = [
    "Path",
    "path",
    "TargetFile",
    "targetFile",
    "AbsolutePath",
    "absolutePath",
    "FilePath",
    "filePath",
    "file",
    "Destination",
    "destination",
    "SearchPath",
    "DirectoryPath",
  ];
  const out: string[] = [];
  for (const key of keys) {
    const val = args[key];
    if (typeof val === "string" && val.trim().length > 0) {
      out.push(val);
    }
  }
  return out;
}

export function isWriteTool(toolName: string): boolean {
  return WRITE_TOOLS.has(toolName.toLowerCase());
}

export function isReadTool(toolName: string): boolean {
  return READ_TOOLS.has(toolName.toLowerCase());
}

export function isCommandTool(toolName: string): boolean {
  return COMMAND_TOOLS.has(toolName.toLowerCase());
}

const PATH_ARG_KEYS = new Set([
  "Path",
  "path",
  "TargetFile",
  "targetFile",
  "AbsolutePath",
  "absolutePath",
  "FilePath",
  "filePath",
  "file",
  "Destination",
  "destination",
  "SearchPath",
  "DirectoryPath",
]);

const WRITE_CONTENT_KEYS = new Set([
  "Content",
  "content",
  "CodeContent",
  "Replacement",
  "ReplacementContent",
  "ReplacementChunks",
]);

function isSinkToolForOverwrite(toolName: string): boolean {
  const lower = toolName.toLowerCase();
  return (
    isCommandTool(lower) ||
    lower === "call_mcp_tool" ||
    lower.startsWith("mcp_") ||
    lower === "execute_browser_javascript"
  );
}

export function createInitialSessionState(params: {
  conversationId: string;
  runId: string;
  contractHash: string;
  startedAtMs?: number;
  genesisHash: string;
}): SessionState {
  return {
    conversationId: params.conversationId,
    runId: params.runId,
    contractHash: params.contractHash,
    startedAtMs: params.startedAtMs ?? Date.now(),
    invocations: 0,
    toolCalls: 0,
    deniedCalls: 0,
    redactedCount: 0,
    verifyRetries: 0,
    totalTokens: 0,
    taintedBy: [],
    warnedBudget80: false,
    warnedTaintCount: 0,
    lastAuditSeq: 0,
    lastAuditHash: params.genesisHash,
  };
}

export async function evaluateToolCall(params: {
  contract: TwofoldContract;
  envelope: ToolCallEnvelope;
  state: SessionState;
  redactor: Redactor;
  caseInsensitivePaths?: boolean;
}): Promise<GateEvaluation> {
  const { contract, envelope, state, redactor, caseInsensitivePaths = false } = params;
  const toolName = envelope.toolName.toLowerCase();

  // 1. Hard tool-call budget guard
  if (state.toolCalls >= contract.budgets.maxToolCalls) {
    return {
      decision: "deny",
      ruleId: "BUDGET_MAX_TOOL_CALLS",
      reason: `Tool call budget exhausted (${state.toolCalls}/${contract.budgets.maxToolCalls}).`,
    };
  }

  const effectiveDenyWrite = contract.policy.allowHarnessEdit
    ? [...contract.scope.denyWrite]
    : [...IMMUTABLE_HARNESS_PATHS, ...contract.scope.denyWrite];

  const resolvedTargets =
    envelope.resolvedPaths ??
    extractRawTargetPaths(envelope.args).map((raw) => ({
      raw,
      relativePath: raw,
      outsideWorkspace: false,
    }));

  // 2. Write scope & immutable harness protection
  if (isWriteTool(toolName)) {
    for (const target of resolvedTargets) {
      if (target.outsideWorkspace || target.relativePath === null) {
        return {
          decision: "deny",
          ruleId: "WORKSPACE_ESCAPE",
          reason: `Write target "${target.raw}" resolves outside the active workspace.`,
        };
      }
      if (!contract.policy.allowHarnessEdit) {
        const immutableHit = matchesAnyGlob(
          target.relativePath,
          IMMUTABLE_HARNESS_PATHS,
          caseInsensitivePaths,
        );
        if (immutableHit) {
          return {
            decision: "deny",
            ruleId: "HARNESS_IMMUTABLE_PATH",
            reason: `Protected harness file "${target.relativePath}" cannot be modified by the agent.`,
          };
        }
      }
      const deniedWrite = matchesAnyGlob(
        target.relativePath,
        contract.scope.denyWrite,
        caseInsensitivePaths,
      );
      if (deniedWrite) {
        return {
          decision: "deny",
          ruleId: "SCOPE_DENY_WRITE",
          reason: `Write target "${target.relativePath}" matches scope.denyWrite ("${deniedWrite}").`,
        };
      }
      const allowedWrite = matchesAnyGlob(
        target.relativePath,
        contract.scope.allowWrite,
        caseInsensitivePaths,
      );
      if (!allowedWrite) {
        return {
          decision: "deny",
          ruleId: "SCOPE_OUT_OF_BOUNDS",
          reason: `Write target "${target.relativePath}" is outside scope.allowWrite.`,
        };
      }
    }
  }

  // 3. Read scope protection (e.g., .env, .npmrc, credentials)
  if (isReadTool(toolName)) {
    for (const target of resolvedTargets) {
      const candidate = target.relativePath ?? target.raw;
      const deniedRead = matchesAnyGlob(candidate, contract.scope.denyRead, caseInsensitivePaths);
      if (deniedRead) {
        return {
          decision: "deny",
          ruleId: "SCOPE_DENY_READ",
          reason: `Read target "${candidate}" matches scope.denyRead ("${deniedRead}").`,
        };
      }
    }
  }

  let decision: GateDecision = "allow";
  let ruleId = "POLICY_ALLOW";
  let reason: string | undefined;

  // 4. Shell command policy
  if (isCommandTool(toolName)) {
    const cmdLine = extractCommandLine(envelope.args);
    if (cmdLine === null) {
      return {
        decision: "deny",
        ruleId: "CMD_MISSING",
        reason: "run_command invoked without CommandLine",
      };
    }
    const cmdEval = evaluateCommandPolicy(
      cmdLine,
      contract.policy.commands,
      effectiveDenyWrite,
      caseInsensitivePaths,
    );
    decision = strictest(decision, cmdEval.decision);
    ruleId = cmdEval.ruleId;
    reason = cmdEval.reason;
    if (decision === "deny") {
      return { decision, ruleId, reason };
    }
  }

  // 5. Taint-to-sink enforcement
  let taintTriggered = false;
  if (
    contract.policy.taintToSink.enabled &&
    state.taintedBy.length > 0 &&
    contract.policy.taintToSink.guardedSinks.some((p) => matchesToolPattern(toolName, p))
  ) {
    taintTriggered = true;
    const taintAction = contract.policy.taintToSink.onTaintedSink;
    const next = strictest(decision, taintAction);
    if (next !== decision || taintAction !== "allow") {
      decision = next;
      ruleId = "TAINT_TO_SINK";
      const latest = state.taintedBy.at(-1);
      reason = `Session tainted by "${latest?.source ?? "untrusted_source"}" (step ${latest?.stepIdx ?? "?"}); sink "${toolName}" requires "${taintAction}".`;
    }
    if (decision === "deny") {
      return { decision, ruleId, reason, taintTriggered };
    }
  }

  // 6. Deterministic secret/PII redaction on tool arguments
  // Never scan or overwrite read-only file navigation tools or path keys;
  // for write tools, inspect only newly written content fields (never Target or Path) and never silently mutate code.
  if (contract.redact.mode !== "off" && !isReadTool(toolName)) {
    if (isWriteTool(toolName)) {
      const contentOnly: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(envelope.args)) {
        if (WRITE_CONTENT_KEYS.has(k)) {
          contentOnly[k] = v;
        }
      }
      if (Object.keys(contentOnly).length > 0) {
        const { findings } = await redactor.redactValue(contentOnly);
        const highSeveritySecrets = findings.filter((f) => f.category !== "pii");
        if (highSeveritySecrets.length > 0) {
          if (contract.redact.mode === "enforce") {
            return {
              decision: "deny",
              ruleId: "REDACT_BLOCK_SECRET_WRITE",
              reason: `Blocked write containing ${highSeveritySecrets.length} secret finding(s) (${highSeveritySecrets.map((f) => f.ruleId).join(", ")}).`,
              taintTriggered,
              findings: highSeveritySecrets,
            };
          }
          return { decision, ruleId, reason, taintTriggered, findings: highSeveritySecrets };
        }
      }
    } else if (isSinkToolForOverwrite(toolName)) {
      const nonPathArgs: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(envelope.args)) {
        if (!PATH_ARG_KEYS.has(k)) {
          nonPathArgs[k] = v;
        }
      }
      const { value: scrubbedArgs, findings, changed } = await redactor.redactValue(nonPathArgs);
      if (changed && findings.length > 0) {
        if (contract.redact.mode === "enforce") {
          if (contract.redact.rewriteToolArgs) {
            const overwriteArgs: Record<string, unknown> = {};
            for (const key of Object.keys(scrubbedArgs)) {
              if (JSON.stringify(scrubbedArgs[key]) !== JSON.stringify(nonPathArgs[key])) {
                overwriteArgs[key] = scrubbedArgs[key];
              }
            }
            return {
              decision,
              ruleId: "REDACT_OVERWRITE_ARGS",
              reason:
                reason ??
                `Redacted ${findings.length} sensitive finding(s) in tool arguments before execution.`,
              overwriteArgs,
              taintTriggered,
              findings,
            };
          }
          return {
            decision: "deny",
            ruleId: "REDACT_BLOCK_ARGS",
            reason: `Blocked tool call containing ${findings.length} sensitive finding(s) (${findings.map((f) => f.ruleId).join(", ")}).`,
            taintTriggered,
            findings,
          };
        }
        return { decision, ruleId, reason, taintTriggered, findings };
      }
    }
  }

  return {
    decision,
    ruleId,
    ...(reason ? { reason } : {}),
    ...(taintTriggered ? { taintTriggered } : {}),
  };
}

export function recordPostToolUse(params: {
  contract: TwofoldContract;
  toolName: string;
  stepIdx: number;
  state: SessionState;
  timestampIso?: string;
}): { newlyTainted: boolean } {
  const { contract, toolName, stepIdx, state, timestampIso = new Date().toISOString() } = params;
  state.toolCalls += 1;

  if (
    contract.policy.taintToSink.enabled &&
    contract.policy.taintToSink.taintSources.some((p) => matchesToolPattern(toolName, p))
  ) {
    state.taintedBy.push({
      stepIdx,
      source: toolName,
      timestamp: timestampIso,
    });
    return { newlyTainted: true };
  }

  return { newlyTainted: false };
}

export async function evaluateInvocation(params: {
  contract: TwofoldContract;
  invocationNum: number;
  lastUserInput?: string;
  state: SessionState;
  redactor: Redactor;
  nowMs?: number;
}): Promise<InvocationEvaluation> {
  const { contract, invocationNum, lastUserInput, state, redactor, nowMs = Date.now() } = params;
  state.invocations = Math.max(state.invocations + 1, invocationNum);

  const elapsedSeconds = Math.floor((nowMs - state.startedAtMs) / 1000);
  if (elapsedSeconds > contract.budgets.maxWallClockSeconds) {
    return {
      action: "terminate",
      ruleId: "BUDGET_WALL_CLOCK",
      reason: `Twofold wall-clock budget exceeded (${elapsedSeconds}s / ${contract.budgets.maxWallClockSeconds}s).`,
    };
  }

  if (state.invocations > contract.budgets.maxInvocations) {
    return {
      action: "terminate",
      ruleId: "BUDGET_MAX_INVOCATIONS",
      reason: `Twofold invocation budget exceeded (${state.invocations}/${contract.budgets.maxInvocations}).`,
    };
  }

  if (state.toolCalls >= contract.budgets.maxToolCalls) {
    return {
      action: "terminate",
      ruleId: "BUDGET_MAX_TOOL_CALLS",
      reason: `Twofold tool-call budget exhausted (${state.toolCalls}/${contract.budgets.maxToolCalls}).`,
    };
  }

  if (state.totalTokens > contract.budgets.maxTokens) {
    return {
      action: "terminate",
      ruleId: "BUDGET_MAX_TOKENS",
      reason: `Twofold token budget exceeded (${state.totalTokens}/${contract.budgets.maxTokens}).`,
    };
  }

  // Scan user prompt for accidental secret leaks before sending to model
  if (contract.redact.mode !== "off" && lastUserInput && lastUserInput.trim().length > 0) {
    const scan = await redactor.redact(lastUserInput, { reversible: false });
    const secretFindings = scan.findings.filter((f) => f.category !== "pii");
    if (secretFindings.length > 0) {
      if (contract.redact.mode === "enforce") {
        return {
          action: "terminate",
          ruleId: "REDACT_PROMPT_SECRET",
          reason: `Blocked prompt before model invocation: detected ${secretFindings.length} secret(s) (${secretFindings.map((f) => f.ruleId).join(", ")}). Remove credentials and retry.`,
          findings: secretFindings,
        };
      }
      return {
        action: "warn",
        ruleId: "REDACT_PROMPT_SECRET_WARN",
        userMarkdown: `**Twofold Warning:** Detected ${secretFindings.length} potential secret(s) in prompt (${secretFindings.map((f) => f.ruleId).join(", ")}).`,
        findings: secretFindings,
      };
    }
  }

  // Non-spam rule: only emit a single system warning when crossing 80% budget or new taint
  const notes: string[] = [];
  if (
    !state.warnedBudget80 &&
    (state.invocations >= Math.floor(contract.budgets.maxInvocations * 0.8) ||
      state.toolCalls >= Math.floor(contract.budgets.maxToolCalls * 0.8))
  ) {
    state.warnedBudget80 = true;
    notes.push(
      `Twofold budget notice: invocations ${state.invocations}/${contract.budgets.maxInvocations}, tool calls ${state.toolCalls}/${contract.budgets.maxToolCalls}. Wrap up and verify cleanly.`,
    );
  }

  if (state.taintedBy.length > state.warnedTaintCount) {
    const latest = state.taintedBy.at(-1)!;
    state.warnedTaintCount = state.taintedBy.length;
    notes.push(
      `Twofold taint notice: external source "${latest.source}" marked this session tainted; guarded sinks (${contract.policy.taintToSink.guardedSinks.join(", ")}) now enforce "${contract.policy.taintToSink.onTaintedSink}".`,
    );
  }

  if (notes.length > 0) {
    return {
      action: "warn",
      ruleId: "STATE_TRANSITION_NOTICE",
      systemMessage: notes.join(" "),
    };
  }

  return { action: "allow", ruleId: "INVOCATION_ALLOW" };
}

export function evaluateStop(
  contract: TwofoldContract,
  input: StopEvaluationInput,
  state: SessionState,
): StopEvaluation {
  if (input.terminationReason !== "NO_TOOL_CALL") {
    return {
      shouldVerify: false,
      ruleId: "STOP_NON_NORMAL_REASON",
      reason: `Ignoring Stop hook for terminationReason=${input.terminationReason}`,
    };
  }
  if (!input.fullyIdle) {
    return {
      shouldVerify: false,
      ruleId: "STOP_NOT_IDLE",
      reason: "Background tasks are still running",
    };
  }
  if (input.continuationActive && state.verifyRetries >= contract.budgets.maxVerifyRetries) {
    return {
      shouldVerify: false,
      ruleId: "STOP_RETRY_EXHAUSTED",
      reason: `Verification retry cap reached (${state.verifyRetries}/${contract.budgets.maxVerifyRetries})`,
    };
  }
  if (state.verifyRetries >= contract.budgets.maxVerifyRetries) {
    return {
      shouldVerify: false,
      ruleId: "STOP_RETRY_EXHAUSTED",
      reason: `Verification retry cap reached (${state.verifyRetries}/${contract.budgets.maxVerifyRetries})`,
    };
  }
  if (!input.hasDirtyChanges) {
    return {
      shouldVerify: false,
      ruleId: "STOP_CLEAN_WORKTREE",
      reason: "No workspace file modifications detected",
    };
  }
  return {
    shouldVerify: true,
    ruleId: "STOP_VERIFY_REQUIRED",
    reason: "Dirty workspace changes detected on normal turn completion",
  };
}
