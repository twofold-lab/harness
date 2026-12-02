import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  rmdirSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AntigravityAdapter, emptyUsage } from "../adapters/antigravity.js";
import { HookStateStore } from "../hook/state.js";
import { buildRunReceipt, GENESIS_HASH } from "../receipt/chain.js";
import { formatReceiptMarkdown } from "../receipt/format.js";
import type { RunStatus, UsageTotals } from "../receipt/types.js";
import { loadWorkspaceContract } from "../workspace/config.js";
import { createWorktree, getRepoInfo, removeWorktree } from "../workspace/git.js";
import type { RunHarnessOptions, RunHarnessResult } from "./types.js";
import { runIndependentVerification } from "./verifier.js";

function resolveHookEntryPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, "..", "hook-entry.cjs");
}

function stageEphemeralHooks(
  worktreeDir: string,
  hookEntryPath: string,
  stateDir: string,
  runId: string,
): void {
  const agentsDir = path.join(worktreeDir, ".agents");
  mkdirSync(agentsDir, { recursive: true });
  const cmd = `node "${hookEntryPath}" --conductor --run-id "${runId}" --state-dir "${stateDir}"`;
  const hooksJson = {
    "twofold-conductor": {
      SessionStart: [{ type: "command", command: cmd, timeout: 10 }],
      PreToolUse: [{ matcher: "*", hooks: [{ type: "command", command: cmd, timeout: 10 }] }],
      PostToolUse: [{ matcher: "*", hooks: [{ type: "command", command: cmd, timeout: 10 }] }],
      PreInvocation: [{ type: "command", command: cmd, timeout: 10 }],
      Stop: [{ type: "command", command: cmd, timeout: 30 }],
    },
  };
  writeFileSync(path.join(agentsDir, "hooks.json"), JSON.stringify(hooksJson, null, 2), "utf8");
}

export async function runHarness(options: RunHarnessOptions): Promise<RunHarnessResult> {
  const startedAt = Date.now();
  const repo = getRepoInfo(options.cwd);
  const loaded = await loadWorkspaceContract(options.cwd);
  const { contract, contractHash } = loaded;

  const runId = `run_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  const runsRoot = path.resolve(repo.rootDir, contract.receipts.dir);
  const runDir = path.join(runsRoot, runId);
  const stateDir = path.join(runDir, "state");
  mkdirSync(stateDir, { recursive: true });

  const adapter =
    options.adapter ?? new AntigravityAdapter({ binary: contract.adapter.antigravity.binary });

  // Isolate execution in a dedicated git worktree whenever inside a committed git repository
  let executionDir = repo.rootDir;
  let worktreePath: string | undefined;
  let branchName: string | undefined;
  let linkedNodeModulesPath: string | undefined;

  if (repo.isGitRepo && repo.baseCommit !== "UNCOMMITTED") {
    branchName = `twofold/${runId}`;
    worktreePath = path.join(runsRoot, "worktrees", runId);
    mkdirSync(path.dirname(worktreePath), { recursive: true });
    createWorktree({
      repoRoot: repo.rootDir,
      worktreePath,
      branchName,
      baseRef: repo.baseCommit,
    });
    executionDir = worktreePath;

    // Share read-only node_modules via junction/symlink so verification commands work instantly
    const rootNodeModules = path.join(repo.rootDir, "node_modules");
    const wtNodeModules = path.join(worktreePath, "node_modules");
    if (existsSync(rootNodeModules) && !existsSync(wtNodeModules)) {
      try {
        symlinkSync(
          rootNodeModules,
          wtNodeModules,
          process.platform === "win32" ? "junction" : "dir",
        );
        linkedNodeModulesPath = wtNodeModules;
      } catch {
        // non-fatal; project may not use node_modules
      }
    }
  }

  const hookEntryPath = resolveHookEntryPath();
  const hadExistingHooks = existsSync(path.join(executionDir, ".agents", "hooks.json"));
  let originalHooksBackup: string | null = null;
  if (hadExistingHooks) {
    originalHooksBackup = readFileSync(path.join(executionDir, ".agents", "hooks.json"), "utf8");
  }
  stageEphemeralHooks(executionDir, hookEntryPath, stateDir, runId);

  let conversationId = runId;
  let finalUsage: UsageTotals = emptyUsage();
  let verifyRetries = 0;
  let status: RunStatus = "failed";

  const session = await adapter.startSession({
    cwd: executionDir,
    model: options.model ?? contract.adapter.antigravity.model,
    mode: options.mode ?? contract.adapter.antigravity.mode,
    effort: contract.adapter.antigravity.effort,
    sandbox: options.sandbox ?? contract.adapter.antigravity.sandbox,
    env: {
      TWOFOLD_CONDUCTOR: "1",
      TWOFOLD_RUN_ID: runId,
      TWOFOLD_STATE_DIR: stateDir,
    },
  });

  let report = await runIndependentVerification(executionDir, contract);

  try {
    let prompt = options.task;
    let attempt = 0;

    while (true) {
      let turnError: string | undefined;
      for await (const event of session.sendTurn(prompt)) {
        options.onEvent?.(event);
        if (event.type === "init" && event.conversationId) {
          conversationId = event.conversationId;
        }
        if (event.type === "turn_result") {
          if (event.conversationId) conversationId = event.conversationId;
          finalUsage = event.cumulativeUsage;
          turnError = event.error;
        }
      }

      report = await runIndependentVerification(executionDir, contract);
      const missingRequiredChanges =
        Boolean(options.requireChanges) && report.filesChanged.length === 0;
      if (missingRequiredChanges) {
        report.passed = false;
        report.failureSummary.push(
          "No repository files were modified, but --require-changes is enabled. Complete the requested file edit before stopping.",
        );
      }
      if (report.passed && !turnError) {
        status = "passed";
        break;
      }

      if (attempt >= contract.budgets.maxVerifyRetries) {
        status = report.scopeViolations.length > 0 || report.diffFindings.length > 0 ? "blocked" : "failed";
        break;
      }

      attempt += 1;
      verifyRetries = attempt;
      prompt = [
        `Twofold independent verification failed (retry ${attempt}/${contract.budgets.maxVerifyRetries}).`,
        `Fix the issues below within allowed write scope and stop when clean:`,
        ...report.failureSummary.map((line) => `- ${line}`),
        ...(turnError ? [`- Agent error: ${turnError}`] : []),
      ].join("\n");
    }
  } finally {
    await session.close();

    // Restore or clean ephemeral .agents/hooks.json so the worktree diff stays clean
    const hooksPath = path.join(executionDir, ".agents", "hooks.json");
    if (originalHooksBackup !== null) {
      writeFileSync(hooksPath, originalHooksBackup, "utf8");
    } else if (existsSync(hooksPath)) {
      rmSync(hooksPath, { force: true });
    }
  }

  // Pull hash-chained audit telemetry recorded by the hooks during the run
  const store = new HookStateStore(executionDir, conversationId, stateDir);
  const state = store.loadOrInit(contractHash);
  const auditEntries = store.readAuditEntries();

  // Copy/link audit.jsonl into runDir for self-contained verification
  const runAuditPath = path.join(runDir, "audit.jsonl");
  if (existsSync(store.auditPath)) {
    writeFileSync(runAuditPath, readFileSync(store.auditPath, "utf8"), "utf8");
  } else {
    writeFileSync(runAuditPath, "", "utf8");
  }

  const receipt = await buildRunReceipt({
    schemaVersion: "0.1",
    runId,
    conversationId,
    createdAt: new Date().toISOString(),
    adapter: {
      name: adapter.id,
      model: options.model ?? contract.adapter.antigravity.model,
    },
    repo: {
      baseRef: repo.baseRef,
      baseCommit: repo.baseCommit,
      ...(branchName ? { branch: branchName } : {}),
    },
    contractHash,
    status,
    summary: {
      invocations: state.invocations,
      toolCalls: state.toolCalls,
      deniedCalls: state.deniedCalls,
      redactedCount: state.redactedCount,
      taintEvents: state.taintedBy.length,
      verifyRetries,
      durationSeconds: Math.max(0, Math.round((Date.now() - startedAt) / 1000)),
      ...(finalUsage.totalTokens > 0 ? { usage: finalUsage } : {}),
    },
    filesChanged: report.filesChanged,
    scopeViolations: report.scopeViolations,
    diffSecretCount: report.diffFindings.length,
    verification: report.steps,
    audit: {
      entryCount: auditEntries.length,
      firstHash: auditEntries[0]?.entryHash ?? GENESIS_HASH,
      lastHash: auditEntries.at(-1)?.entryHash ?? GENESIS_HASH,
      file: runAuditPath,
    },
  });

  const receiptPath = path.join(runDir, "receipt.json");
  writeFileSync(receiptPath, JSON.stringify(receipt, null, 2), "utf8");

  let summaryPath: string | undefined;
  let summaryMarkdown: string | undefined;
  if (contract.receipts.prSummary) {
    summaryMarkdown = formatReceiptMarkdown(receipt);
    summaryPath = path.join(runDir, "summary.md");
    writeFileSync(summaryPath, summaryMarkdown, "utf8");
  }

  if (contract.receipts.includeDiffPatch && report.diffText.trim().length > 0) {
    writeFileSync(path.join(runDir, "diff.patch"), report.diffText, "utf8");
  }

  if (options.receiptSink) {
    await options.receiptSink.write(receipt, {
      summaryMarkdown,
      diffPatch: report.diffText,
    });
  }

  // Keep worktree by default if there are changes to inspect, unless caller asks to drop it
  if (worktreePath && options.keepWorktree === false) {
    if (linkedNodeModulesPath && existsSync(linkedNodeModulesPath)) {
      try {
        const st = lstatSync(linkedNodeModulesPath);
        if (st.isSymbolicLink()) {
          if (process.platform === "win32") {
            rmdirSync(linkedNodeModulesPath);
          } else {
            unlinkSync(linkedNodeModulesPath);
          }
        }
      } catch {
        // ignore junction cleanup failure
      }
    }
    removeWorktree(repo.rootDir, worktreePath);
    worktreePath = undefined;
  }

  return {
    receipt,
    receiptPath,
    ...(summaryPath ? { summaryPath } : {}),
    ...(worktreePath ? { worktreePath } : {}),
    ...(branchName ? { branchName } : {}),
  };
}
