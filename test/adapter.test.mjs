import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { emptyUsage, parseAgyStreamJsonLine } from "../dist/adapters/index.js";
import { verifyRunReceipt } from "../dist/receipt/index.js";
import { runHarness } from "../dist/runner/index.js";

test("parseAgyStreamJsonLine parses init, tool steps, and computes exact per-turn usage deltas", () => {
  let usage = emptyUsage();

  const initRes = parseAgyStreamJsonLine(
    JSON.stringify({
      conversation_id: "conv_abc",
      init: { cwd: "/repo", model: "gemini-3", permission_mode: "accept-edits", tools: ["read_file"] },
    }),
    usage,
  );
  assert.equal(initRes.event?.type, "init");
  assert.equal(initRes.event?.conversationId, "conv_abc");

  const toolStart = parseAgyStreamJsonLine(
    JSON.stringify({
      step_update: {
        step_index: 2,
        state: "ACTIVE",
        step_type: "tool",
        tool_name: "run_command",
        tool_info: { name: "run_command", parameters: { CommandLine: "npm test" } },
      },
    }),
    usage,
  );
  assert.equal(toolStart.event?.type, "tool_start");
  assert.equal(toolStart.event?.toolName, "run_command");

  const turn1 = parseAgyStreamJsonLine(
    JSON.stringify({
      result: {
        conversation_id: "conv_abc",
        status: "ok",
        response: "Turn 1 done",
        duration_seconds: 2.5,
        num_turns: 1,
        usage: { input_tokens: 1000, output_tokens: 200, thinking_tokens: 50, total_tokens: 1250 },
      },
    }),
    usage,
  );
  usage = turn1.nextCumulativeUsage;
  assert.equal(turn1.event?.type, "turn_result");
  assert.equal(turn1.event?.deltaUsage.totalTokens, 1250);

  // Turn 2 reports cumulative totals; delta must subtract turn 1
  const turn2 = parseAgyStreamJsonLine(
    JSON.stringify({
      result: {
        conversation_id: "conv_abc",
        status: "ok",
        response: "Turn 2 fixed",
        duration_seconds: 5.0,
        num_turns: 2,
        usage: { input_tokens: 1400, output_tokens: 350, thinking_tokens: 100, total_tokens: 1850 },
      },
    }),
    usage,
  );
  assert.equal(turn2.event?.deltaUsage.inputTokens, 400);
  assert.equal(turn2.event?.deltaUsage.outputTokens, 150);
  assert.equal(turn2.event?.deltaUsage.totalTokens, 600);
  assert.equal(turn2.event?.cumulativeUsage.totalTokens, 1850);
});

test("Outer Conductor isolates git worktree, retries failed verification on warm session, and emits verified receipt", async () => {
  const repoDir = mkdtempSync(path.join(os.tmpdir(), "twofold-conductor-repo-"));
  try {
    execFileSync("git", ["init", "-b", "main"], { cwd: repoDir, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "test@twofold.tech"], { cwd: repoDir, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Twofold Test"], { cwd: repoDir, stdio: "ignore" });

    writeFileSync(path.join(repoDir, "src.txt"), "initial\n", "utf8");
    writeFileSync(
      path.join(repoDir, "twofold.json"),
      JSON.stringify({
        version: "0.1",
        scope: { allowWrite: ["src.txt"], denyWrite: [".env*"], denyRead: [] },
        budgets: { maxInvocations: 10, maxToolCalls: 20, maxTokens: 100000, maxWallClockSeconds: 120, maxVerifyRetries: 2 },
        verify: [
          {
            name: "must-contain-ready",
            command: `node -e "const fs=require('fs'); if(!fs.readFileSync('src.txt','utf8').includes('READY_PASS')) process.exit(1)"`,
            timeoutSeconds: 15,
          },
        ],
      }),
      "utf8",
    );
    execFileSync("git", ["add", "."], { cwd: repoDir, stdio: "ignore" });
    execFileSync("git", ["commit", "-m", "init"], { cwd: repoDir, stdio: "ignore" });

    // Mock warm adapter: turn 1 writes failing content, turn 2 fixes it inside the isolated worktree
    let turnCount = 0;
    const mockAdapter = {
      id: "antigravity",
      async probe() {
        return { adapter: "antigravity", available: true, version: "mock" };
      },
      async startSession(opts) {
        return {
          conversationId: Promise.resolve("conv_mock_warm"),
          async *sendTurn() {
            turnCount += 1;
            if (turnCount === 1) {
              writeFileSync(path.join(opts.cwd, "src.txt"), "FAILING\n", "utf8");
            } else {
              writeFileSync(path.join(opts.cwd, "src.txt"), "READY_PASS\n", "utf8");
            }
            yield { type: "init", conversationId: "conv_mock_warm", model: "mock" };
            yield {
              type: "turn_result",
              conversationId: "conv_mock_warm",
              status: "ok",
              response: `done turn ${turnCount}`,
              durationSeconds: 0.1,
              numTurns: turnCount,
              deltaUsage: { inputTokens: 100, outputTokens: 20, thinkingTokens: 0, totalTokens: 120 },
              cumulativeUsage: {
                inputTokens: 100 * turnCount,
                outputTokens: 20 * turnCount,
                thinkingTokens: 0,
                totalTokens: 120 * turnCount,
              },
            };
          },
          async abort() {},
          async close() {},
        };
      },
    };

    const result = await runHarness({
      cwd: repoDir,
      task: "Update src.txt to OK",
      adapter: mockAdapter,
      keepWorktree: false,
    });

    assert.equal(turnCount, 2, "expected 1 retry turn after verify gate failed");
    assert.equal(result.receipt.status, "passed");
    assert.equal(result.receipt.summary.verifyRetries, 1);
    assert.equal(result.receipt.summary.usage?.totalTokens, 240);
    // Original working tree must remain untouched because run happened in isolated worktree
    assert.equal(readFileSync(path.join(repoDir, "src.txt"), "utf8"), "initial\n");

    const verified = await verifyRunReceipt(result.receipt);
    assert.equal(verified.valid, true);
  } finally {
    rmSync(repoDir, { recursive: true, force: true });
  }
});
