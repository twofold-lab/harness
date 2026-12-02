import assert from "node:assert/strict";
import test from "node:test";
import { parseContract } from "../dist/contract/index.js";
import {
  createInitialSessionState,
  evaluateInvocation,
  evaluateStop,
  evaluateToolCall,
  recordPostToolUse,
} from "../dist/gate/index.js";
import { GENESIS_HASH } from "../dist/receipt/index.js";
import { createRedactor } from "../dist/redact/index.js";

function makeFixture(overrides = {}) {
  const contract = parseContract({
    version: "0.1",
    scope: {
      allowWrite: ["src/**", "test/**"],
      denyWrite: [".env*", "**/*.key"],
      denyRead: [".env", "**/.npmrc"],
    },
    ...overrides,
  });
  const state = createInitialSessionState({
    conversationId: "conv_1",
    runId: "run_1",
    contractHash: "abc123",
    genesisHash: GENESIS_HASH,
  });
  const redactor = createRedactor({
    entropy: contract.redact.entropy,
    pii: contract.redact.pii,
    secrets: contract.redact.secrets,
  });
  return { contract, state, redactor };
}

test("denies edits to immutable harness files even when allowWrite is '**'", async () => {
  const { contract, state, redactor } = makeFixture({
    scope: { allowWrite: ["**"], denyWrite: [], denyRead: [] },
  });

  for (const path of ["twofold.json", ".agents/hooks.json", ".git/hooks/pre-commit"]) {
    const res = await evaluateToolCall({
      contract,
      state,
      redactor,
      envelope: {
        callId: "c1",
        toolName: "write_file",
        args: { Path: path, Content: "{}" },
        resolvedPaths: [{ raw: path, relativePath: path, outsideWorkspace: false }],
      },
    });
    assert.equal(res.decision, "deny");
    assert.equal(res.ruleId, "HARNESS_IMMUTABLE_PATH");
  }
});

test("denies workspace escapes and out-of-scope writes", async () => {
  const { contract, state, redactor } = makeFixture();

  const escaped = await evaluateToolCall({
    contract,
    state,
    redactor,
    envelope: {
      callId: "c1",
      toolName: "write_file",
      args: { Path: "../../etc/passwd", Content: "x" },
      resolvedPaths: [{ raw: "../../etc/passwd", relativePath: null, outsideWorkspace: true }],
    },
  });
  assert.equal(escaped.decision, "deny");
  assert.equal(escaped.ruleId, "WORKSPACE_ESCAPE");

  const outOfScope = await evaluateToolCall({
    contract,
    state,
    redactor,
    envelope: {
      callId: "c2",
      toolName: "edit_file",
      args: { Path: "README.md", Target: "a", Replacement: "b" },
      resolvedPaths: [{ raw: "README.md", relativePath: "README.md", outsideWorkspace: false }],
    },
  });
  assert.equal(outOfScope.decision, "deny");
  assert.equal(outOfScope.ruleId, "SCOPE_OUT_OF_BOUNDS");
});

test("command policy enforces Deny > Ask > Allow, Windows encoded PowerShell, and shell redirect bypasses", async () => {
  const { contract, state, redactor } = makeFixture();

  const allowed = await evaluateToolCall({
    contract,
    state,
    redactor,
    envelope: { callId: "c1", toolName: "run_command", args: { CommandLine: "npm test" } },
  });
  assert.equal(allowed.decision, "allow");

  const encodedPs = await evaluateToolCall({
    contract,
    state,
    redactor,
    envelope: {
      callId: "c2",
      toolName: "run_command",
      args: { CommandLine: "pwsh -EncodedCommand SQBFAFgA" },
    },
  });
  assert.equal(encodedPs.decision, "deny");
  assert.equal(encodedPs.ruleId, "CMD_ENCODED_POWERSHELL");

  const redirect = await evaluateToolCall({
    contract,
    state,
    redactor,
    envelope: {
      callId: "c3",
      toolName: "run_command",
      args: { CommandLine: "echo foo > twofold.json" },
    },
  });
  assert.equal(redirect.decision, "deny");
  assert.equal(redirect.ruleId, "CMD_WRITE_DENIED_PATH");
});

test("taint-to-sink escalates allowed commands to force_ask after untrusted read", async () => {
  const { contract, state, redactor } = makeFixture();

  const { newlyTainted } = recordPostToolUse({
    contract,
    toolName: "search_web",
    stepIdx: 2,
    state,
  });
  assert.equal(newlyTainted, true);

  const cmdEval = await evaluateToolCall({
    contract,
    state,
    redactor,
    envelope: { callId: "c4", toolName: "run_command", args: { CommandLine: "npm test" } },
  });
  assert.equal(cmdEval.decision, "force_ask");
  assert.equal(cmdEval.ruleId, "TAINT_TO_SINK");
  assert.equal(cmdEval.taintTriggered, true);
});

test("blocks secret writes and overwrites leaked tokens in command args", async () => {
  const { contract, state, redactor } = makeFixture();

  const writeLeak = await evaluateToolCall({
    contract,
    state,
    redactor,
    envelope: {
      callId: "c5",
      toolName: "write_file",
      args: { Path: "src/a.ts", Content: "export const k = 'AKIAIOSFODNN7EXAMPLE';" },
      resolvedPaths: [{ raw: "src/a.ts", relativePath: "src/a.ts", outsideWorkspace: false }],
    },
  });
  assert.equal(writeLeak.decision, "deny");
  assert.equal(writeLeak.ruleId, "REDACT_BLOCK_SECRET_WRITE");

  const cmdLeak = await evaluateToolCall({
    contract,
    state,
    redactor,
    envelope: {
      callId: "c6",
      toolName: "run_command",
      args: { CommandLine: "git status -- AKIAIOSFODNN7EXAMPLE" },
    },
  });
  assert.equal(cmdLeak.decision, "allow");
  assert.equal(cmdLeak.ruleId, "REDACT_OVERWRITE_ARGS");
  assert.equal(cmdLeak.overwriteArgs?.CommandLine, "git status -- [REDACTED:AWS_KEY]");

  // Never overwrite read_file paths or edit_file Target quotes
  const readPath = await evaluateToolCall({
    contract,
    state,
    redactor,
    envelope: {
      callId: "c7",
      toolName: "read_file",
      args: { Path: "D:/github/harness/.twofold/runs/worktrees/run_mx6e5cn9_xxymj1/test/redact.test.mjs" },
      resolvedPaths: [{ raw: "test/redact.test.mjs", relativePath: "test/redact.test.mjs", outsideWorkspace: false }],
    },
  });
  assert.equal(readPath.decision, "allow");
  assert.equal(readPath.overwriteArgs, undefined);

  const editTargetQuote = await evaluateToolCall({
    contract,
    state,
    redactor,
    envelope: {
      callId: "c8",
      toolName: "edit_file",
      args: {
        Path: "test/redact.test.mjs",
        Target: "const oldToken = '8kZ9qL2mX7vP4nR1wT6yB3cF5jH0dG8s';",
        Replacement: "const safeLine = 'hello';",
      },
      resolvedPaths: [{ raw: "test/redact.test.mjs", relativePath: "test/redact.test.mjs", outsideWorkspace: false }],
    },
  });
  assert.equal(editTargetQuote.decision, "allow");
  assert.equal(editTargetQuote.overwriteArgs, undefined);
});

test("PreInvocation blocks secrets in prompts and enforces budgets without spamming", async () => {
  const { contract, state, redactor } = makeFixture({
    budgets: { maxInvocations: 10, maxToolCalls: 50, maxTokens: 100000, maxWallClockSeconds: 600, maxVerifyRetries: 2 },
  });

  const leakedPrompt = await evaluateInvocation({
    contract,
    invocationNum: 1,
    lastUserInput: "Deploy with ghp_1234567890abcdef1234567890abcdef1234",
    state,
    redactor,
  });
  assert.equal(leakedPrompt.action, "terminate");
  assert.equal(leakedPrompt.ruleId, "REDACT_PROMPT_SECRET");

  // Crossing 80% budget warns exactly once
  const warn80 = await evaluateInvocation({
    contract,
    invocationNum: 8,
    lastUserInput: "Continue",
    state,
    redactor,
  });
  assert.equal(warn80.action, "warn");

  const nextNormal = await evaluateInvocation({
    contract,
    invocationNum: 9,
    lastUserInput: "Continue",
    state,
    redactor,
  });
  assert.equal(nextNormal.action, "allow");

  const exceeded = await evaluateInvocation({
    contract,
    invocationNum: 11,
    lastUserInput: "One more",
    state,
    redactor,
  });
  assert.equal(exceeded.action, "terminate");
  assert.equal(exceeded.ruleId, "BUDGET_MAX_INVOCATIONS");
});

test("Stop loop guard ignores non-normal stops and respects retry cap", () => {
  const { contract, state } = makeFixture();

  const canceled = evaluateStop(
    contract,
    { executionNum: 0, terminationReason: "USER_CANCELED", fullyIdle: true, continuationActive: false, hasDirtyChanges: true },
    state,
  );
  assert.equal(canceled.shouldVerify, false);

  const normalDirty = evaluateStop(
    contract,
    { executionNum: 0, terminationReason: "NO_TOOL_CALL", fullyIdle: true, continuationActive: false, hasDirtyChanges: true },
    state,
  );
  assert.equal(normalDirty.shouldVerify, true);

  state.verifyRetries = 2;
  const exhausted = evaluateStop(
    contract,
    { executionNum: 2, terminationReason: "NO_TOOL_CALL", fullyIdle: true, continuationActive: true, hasDirtyChanges: true },
    state,
  );
  assert.equal(exhausted.shouldVerify, false);
  assert.equal(exhausted.ruleId, "STOP_RETRY_EXHAUSTED");
});
