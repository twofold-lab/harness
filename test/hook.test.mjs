import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { verifyRunReceipt } from "../dist/receipt/index.js";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const hookEntry = path.join(rootDir, "dist", "hook-entry.cjs");

function invokeHook(payload, env) {
  const stdout = execFileSync(process.execPath, [hookEntry], {
    input: typeof payload === "string" ? payload : JSON.stringify(payload),
    encoding: "utf8",
    env: { ...process.env, ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });
  return JSON.parse(stdout);
}

test("bundled hook-entry.cjs executes full Antigravity lifecycle and produces verified receipt", async () => {
  const workDir = mkdtempSync(path.join(os.tmpdir(), "twofold-hook-work-"));
  const stateDir = mkdtempSync(path.join(os.tmpdir(), "twofold-hook-state-"));
  try {
    writeFileSync(
      path.join(workDir, "twofold.json"),
      JSON.stringify({
        version: "0.1",
        scope: { allowWrite: ["src/**"], denyWrite: [".env*"], denyRead: [".env"] },
      }),
      "utf8",
    );

    const common = {
      conversationId: "conv-e2e-1",
      cwd: workDir,
      workspacePaths: [workDir],
      modelName: "auto",
    };

    // 1. SessionStart emits systemMessage + user_markdown status card
    const startOut = invokeHook({ ...common, hookEventName: "SessionStart" }, { PLUGIN_DATA: stateDir });
    assert.ok(startOut.injectSteps?.[0]?.systemMessage?.metadata?.user_markdown?.includes("Twofold Harness Active"));

    // 2. PreToolUse denies editing twofold.json
    const denyOut = invokeHook(
      {
        ...common,
        hookEventName: "PreToolUse",
        stepIdx: 1,
        toolCall: { id: "t1", name: "write_file", args: { Path: "twofold.json", Content: "{}" } },
      },
      { PLUGIN_DATA: stateDir },
    );
    assert.equal(denyOut.decision, "deny");

    // 3. PreToolUse overwrites leaked secret in run_command args without storing plaintext in audit.jsonl
    const overwriteOut = invokeHook(
      {
        ...common,
        hookEventName: "PreToolUse",
        stepIdx: 2,
        toolCall: {
          id: "t2",
          name: "run_command",
          args: { CommandLine: "git status -- AKIAIOSFODNN7EXAMPLE" },
        },
      },
      { PLUGIN_DATA: stateDir },
    );
    assert.equal(overwriteOut.decision, "allow");
    assert.equal(overwriteOut.overwrite?.CommandLine, "git status -- [REDACTED:AWS_KEY]");

    // 4. PostToolUse on search_web taints session -> next run_command becomes force_ask
    invokeHook(
      {
        ...common,
        hookEventName: "PostToolUse",
        stepIdx: 3,
        toolCall: { id: "t3", name: "search_web", args: { query: "docs" } },
      },
      { PLUGIN_DATA: stateDir },
    );

    const taintedOut = invokeHook(
      {
        ...common,
        hookEventName: "PreToolUse",
        stepIdx: 4,
        toolCall: { id: "t4", name: "run_command", args: { CommandLine: "npm test" } },
      },
      { PLUGIN_DATA: stateDir },
    );
    assert.equal(taintedOut.decision, "force_ask");

    // 5. Stop seals receipt.json and hash-chained audit.jsonl
    const stopOut = invokeHook(
      {
        ...common,
        hookEventName: "Stop",
        executionNum: 0,
        terminationReason: "NO_TOOL_CALL",
        fullyIdle: true,
        continuationActive: false,
      },
      { PLUGIN_DATA: stateDir },
    );
    assert.deepEqual(stopOut, {});

    const convDir = path.join(stateDir, "conv-e2e-1");
    const auditRaw = readFileSync(path.join(convDir, "audit.jsonl"), "utf8");
    assert.ok(!auditRaw.includes("AKIAIOSFODNN7EXAMPLE"), "audit.jsonl must never store raw secrets");

    const auditEntries = auditRaw
      .split(/\r?\n/)
      .filter(Boolean)
      .map((l) => JSON.parse(l));
    const receipt = JSON.parse(readFileSync(path.join(convDir, "receipt.json"), "utf8"));
    const verified = await verifyRunReceipt(receipt, auditEntries);
    assert.equal(verified.valid, true);
    assert.equal(verified.auditChain?.checkedCount, 6);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
    rmSync(stateDir, { recursive: true, force: true });
  }
});

test("hook-entry.cjs fails closed on malformed JSON stdin", () => {
  const out = invokeHook("{bad json", {});
  assert.equal(out.decision, "deny");
});

test("hook-entry.cjs converts ask to deny in non-interactive conductor mode", () => {
  const workDir = mkdtempSync(path.join(os.tmpdir(), "twofold-hook-cond-"));
  const stateDir = mkdtempSync(path.join(os.tmpdir(), "twofold-hook-cond-state-"));
  try {
    const out = invokeHook(
      {
        conversationId: "conv-cond-1",
        cwd: workDir,
        workspacePaths: [workDir],
        hookEventName: "PreToolUse",
        stepIdx: 1,
        toolCall: { id: "t1", name: "run_command", args: { CommandLine: "dir" } },
      },
      { TWOFOLD_CONDUCTOR: "1", TWOFOLD_STATE_DIR: stateDir },
    );
    assert.equal(out.decision, "deny");
    assert.ok(out.reason?.includes("Non-interactive conductor denied"));
  } finally {
    rmSync(workDir, { recursive: true, force: true });
    rmSync(stateDir, { recursive: true, force: true });
  }
});
