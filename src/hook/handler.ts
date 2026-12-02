import { execSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import path from "node:path";
import {
  evaluateInvocation,
  evaluateStop,
  evaluateToolCall,
  extractRawTargetPaths,
  recordPostToolUse,
} from "../gate/engine.js";
import { matchesAnyGlob } from "../gate/glob.js";
import { buildRunReceipt, GENESIS_HASH } from "../receipt/chain.js";
import { formatReceiptMarkdown } from "../receipt/format.js";
import { createRedactor } from "../redact/engine.js";
import { loadWorkspaceContract } from "../workspace/config.js";
import { getChangedFiles, getRepoInfo, getWorkingTreeDiff } from "../workspace/git.js";
import { resolveTargetPath } from "../workspace/paths.js";
import type { AnyHookInput, HookOutput } from "./protocol.js";
import { HookStateStore } from "./state.js";

const CASE_INSENSITIVE_PATHS = process.platform === "win32";

function summarizeContractForModel(
  allowWrite: readonly string[],
  denyWrite: readonly string[],
  verifyCount: number,
  maxInvocations: number,
  maxToolCalls: number,
): string {
  return [
    `Twofold Harness active (deterministic policy enforcement).`,
    `Allowed writes: ${allowWrite.join(", ")}.`,
    `Denied writes include immutable harness files and: ${denyWrite.join(", ")}.`,
    `Budgets: ${maxInvocations} invocations, ${maxToolCalls} tool calls. Verify gates: ${verifyCount}.`,
  ].join(" ");
}

function renderStatusCardMarkdown(params: {
  contractPath: string | null;
  contractHash: string;
  allowWrite: readonly string[];
  verifyCount: number;
  maxInvocations: number;
  maxToolCalls: number;
}): string {
  const source = params.contractPath ? `\`twofold.json\`` : "default contract";
  return [
    `**Twofold Harness Active** (${source} · \`${params.contractHash.slice(0, 10)}\`)`,
    `- Write scope: \`${params.allowWrite.slice(0, 5).join("`, `")}${params.allowWrite.length > 5 ? "`, …" : "`"}`,
    `- Budgets: ${params.maxInvocations} invocations · ${params.maxToolCalls} tool calls · ${params.verifyCount} verify gate(s)`,
  ].join("\n");
}

export async function handleHookEvent(input: AnyHookInput): Promise<HookOutput> {
  const cwd = input.cwd || process.cwd();
  const workspaceRoots =
    input.workspacePaths && input.workspacePaths.length > 0 ? input.workspacePaths : [cwd];

  let loaded;
  try {
    loaded = await loadWorkspaceContract(cwd);
  } catch (err) {
    if (input.hookEventName === "PreToolUse") {
      return {
        decision: "deny",
        reason: `Twofold contract failed closed: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    return {};
  }

  const { contract, contractHash, contractPath } = loaded;
  const redactor = createRedactor({
    entropy: contract.redact.entropy,
    pii: contract.redact.pii,
    secrets: contract.redact.secrets,
  });

  const store = new HookStateStore(cwd, input.conversationId || "local");
  const state = store.loadOrInit(contractHash);

  switch (input.hookEventName) {
    case "SessionStart": {
      await store.appendAudit(state, "session_start", {
        contractPath: contractPath ?? "default",
        contractHash,
        modelName: input.modelName ?? "unknown",
      });
      return {
        injectSteps: [
          {
            systemMessage: {
              systemMessage: summarizeContractForModel(
                contract.scope.allowWrite,
                contract.scope.denyWrite,
                contract.verify.length,
                contract.budgets.maxInvocations,
                contract.budgets.maxToolCalls,
              ),
              metadata: {
                user_markdown: renderStatusCardMarkdown({
                  contractPath,
                  contractHash,
                  allowWrite: contract.scope.allowWrite,
                  verifyCount: contract.verify.length,
                  maxInvocations: contract.budgets.maxInvocations,
                  maxToolCalls: contract.budgets.maxToolCalls,
                }),
              },
            },
          },
        ],
      };
    }

    case "PreToolUse": {
      const rawPaths = extractRawTargetPaths(input.toolCall.args ?? {});
      const resolvedPaths = rawPaths.map((raw) => resolveTargetPath(raw, cwd, workspaceRoots));

      const evaluation = await evaluateToolCall({
        contract,
        envelope: {
          callId: input.toolCall.id,
          toolName: input.toolCall.name,
          args: input.toolCall.args ?? {},
          resolvedPaths,
        },
        state,
        redactor,
        caseInsensitivePaths: CASE_INSENSITIVE_PATHS,
      });

      const isConductorManaged = process.env.TWOFOLD_CONDUCTOR === "1";
      let effectiveDecision = evaluation.decision;
      let effectiveReason = evaluation.reason;

      // In headless Outer Conductor Mode without an interactive UI, `ask`/`force_ask`
      // aborts the agy turn; downgrade to an explicit `deny` with guidance so the agent adapts.
      if (
        isConductorManaged &&
        (effectiveDecision === "ask" || effectiveDecision === "force_ask")
      ) {
        effectiveDecision = "deny";
        effectiveReason = `Non-interactive conductor denied unapproved action (policy=${evaluation.decision}, rule=${evaluation.ruleId}): ${evaluation.reason ?? "requires approval"}. Use allowed tools or commands instead.`;
      }

      if (effectiveDecision === "deny") {
        state.deniedCalls += 1;
      }
      if (evaluation.findings && evaluation.findings.length > 0) {
        state.redactedCount += evaluation.findings.length;
      }

      const { value: safeArgs } = await redactor.redactValue(input.toolCall.args ?? {});
      await store.appendAudit(state, "pre_tool", {
        callId: input.toolCall.id,
        stepIdx: input.stepIdx,
        toolName: input.toolCall.name,
        decision: effectiveDecision,
        ruleId: evaluation.ruleId,
        reason: effectiveReason,
        taintTriggered: evaluation.taintTriggered ?? false,
        findingCount: evaluation.findings?.length ?? 0,
        args: safeArgs,
      });

      return {
        decision: effectiveDecision,
        ...(effectiveReason ? { reason: effectiveReason } : {}),
        ...(evaluation.overwriteArgs ? { overwrite: evaluation.overwriteArgs } : {}),
      };
    }

    case "PostToolUse": {
      const { newlyTainted } = recordPostToolUse({
        contract,
        toolName: input.toolCall.name,
        stepIdx: input.stepIdx,
        state,
      });

      await store.appendAudit(state, "post_tool", {
        callId: input.toolCall.id,
        stepIdx: input.stepIdx,
        toolName: input.toolCall.name,
        error: input.error,
        newlyTainted,
      });

      return {};
    }

    case "PreInvocation": {
      const evalRes = await evaluateInvocation({
        contract,
        invocationNum: input.invocationNum,
        lastUserInput: input.lastUserInput,
        state,
        redactor,
      });

      if (evalRes.findings && evalRes.findings.length > 0) {
        state.redactedCount += evalRes.findings.length;
      }

      await store.appendAudit(state, "pre_invocation", {
        invocationNum: input.invocationNum,
        action: evalRes.action,
        ruleId: evalRes.ruleId,
        reason: evalRes.reason,
        findingCount: evalRes.findings?.length ?? 0,
      });

      if (evalRes.action === "terminate") {
        return {
          injectSteps: [
            {
              errorMessage: {
                userMessage: evalRes.reason ?? "Blocked by Twofold Harness policy.",
              },
            },
          ],
          terminationBehavior: "terminate",
        };
      }

      if (evalRes.action === "warn") {
        return {
          injectSteps: [
            {
              systemMessage: {
                systemMessage: evalRes.systemMessage ?? "",
                ...(evalRes.userMarkdown ? { metadata: { user_markdown: evalRes.userMarkdown } } : {}),
              },
            },
          ],
          terminationBehavior: "",
        };
      }

      return {};
    }

    case "PostInvocation": {
      await store.appendAudit(state, "post_invocation", {
        invocationNum: input.invocationNum,
      });
      return {};
    }

    case "Stop": {
      const changedFiles = getChangedFiles(cwd);
      const stopEval = evaluateStop(
        contract,
        {
          executionNum: input.executionNum,
          terminationReason: input.terminationReason,
          fullyIdle: input.fullyIdle,
          continuationActive: input.continuationActive,
          hasDirtyChanges: changedFiles.length > 0,
        },
        state,
      );

      // In Outer Conductor Mode (TWOFOLD_CONDUCTOR=1), verification runs out-of-process in the conductor.
      const isConductorManaged = process.env.TWOFOLD_CONDUCTOR === "1";

      const failures: string[] = [];
      let diffSecretCount = 0;
      const scopeViolations: string[] = [];

      if (stopEval.shouldVerify && !isConductorManaged) {
        // 1. Check scope of changed files
        for (const file of changedFiles) {
          const denied = matchesAnyGlob(file, contract.scope.denyWrite, CASE_INSENSITIVE_PATHS);
          const allowed = matchesAnyGlob(file, contract.scope.allowWrite, CASE_INSENSITIVE_PATHS);
          if (denied || !allowed) {
            scopeViolations.push(file);
          }
        }
        if (scopeViolations.length > 0) {
          failures.push(`Out-of-scope modified files: ${scopeViolations.join(", ")}`);
        }

        // 2. Scan diff for secret leaks
        if (contract.redact.mode !== "off" && contract.redact.blockOnDiffLeak) {
          const diff = getWorkingTreeDiff(cwd);
          const diffFindings = (await redactor.scanDiff(diff)).filter((f) => f.category !== "pii");
          diffSecretCount = diffFindings.length;
          if (diffSecretCount > 0) {
            failures.push(
              `Diff secret scan detected ${diffSecretCount} secret(s): ${diffFindings
                .slice(0, 5)
                .map((f) => `${f.ruleId} (${f.file ?? "?"}:${f.line ?? "?"})`)
                .join(", ")}`,
            );
          }
        }

        // 3. Run configured fast verify commands if present and no secret/scope failure yet
        if (failures.length === 0 && contract.verify.length > 0) {
          for (const step of contract.verify) {
            try {
              execSync(step.command, {
                cwd,
                timeout: step.timeoutSeconds * 1000,
                stdio: ["ignore", "pipe", "pipe"],
                encoding: "utf8",
              });
            } catch (err) {
              const e = err as { status?: number; stderr?: string; stdout?: string };
              const excerpt = `${e.stderr ?? ""}\n${e.stdout ?? ""}`.trim().slice(0, 500);
              failures.push(
                `Verify gate "${step.name}" (${step.command}) failed (exit ${e.status ?? 1}): ${excerpt}`,
              );
              break;
            }
          }
        }

        if (failures.length > 0) {
          state.verifyRetries += 1;
          await store.appendAudit(state, "stop", {
            decision: "continue",
            verifyRetries: state.verifyRetries,
            failures,
          });
          return {
            decision: "continue",
            reason: `Twofold verification gate failed (retry ${state.verifyRetries}/${contract.budgets.maxVerifyRetries}). Fix and re-verify:\n- ${failures.join("\n- ")}`,
          };
        }
      }

      // Seal session receipt into state dir
      await store.appendAudit(state, "stop", {
        decision: "stop",
        terminationReason: input.terminationReason,
        changedFileCount: changedFiles.length,
        diffSecretCount,
      });

      const entries = store.readAuditEntries();
      const repo = getRepoInfo(cwd);
      const receipt = await buildRunReceipt({
        schemaVersion: "0.1",
        runId: state.runId,
        conversationId: state.conversationId,
        createdAt: new Date().toISOString(),
        adapter: { name: "antigravity", model: input.modelName },
        repo: {
          baseRef: repo.baseRef,
          baseCommit: repo.baseCommit,
          branch: repo.branch,
        },
        contractHash,
        status: failures.length > 0 || scopeViolations.length > 0 || diffSecretCount > 0 ? "failed" : "passed",
        summary: {
          invocations: state.invocations,
          toolCalls: state.toolCalls,
          deniedCalls: state.deniedCalls,
          redactedCount: state.redactedCount,
          taintEvents: state.taintedBy.length,
          verifyRetries: state.verifyRetries,
          durationSeconds: Math.max(0, Math.round((Date.now() - state.startedAtMs) / 1000)),
        },
        filesChanged: changedFiles,
        scopeViolations,
        diffSecretCount,
        verification: [],
        audit: {
          entryCount: entries.length,
          firstHash: entries[0]?.entryHash ?? GENESIS_HASH,
          lastHash: entries.at(-1)?.entryHash ?? GENESIS_HASH,
          file: store.auditPath,
        },
      });

      writeFileSync(path.join(store.baseDir, "receipt.json"), JSON.stringify(receipt, null, 2), "utf8");
      writeFileSync(path.join(store.baseDir, "summary.md"), formatReceiptMarkdown(receipt), "utf8");

      return {};
    }
  }
}
