import { runHarness } from "../../runner/conductor.js";

export async function runConductorCommand(args: {
  cwd: string;
  task: string;
  model?: string;
  mode?: "accept-edits" | "auto" | "plan";
  sandbox?: boolean;
  keepWorktree?: boolean;
  requireChanges?: boolean;
  json?: boolean;
}): Promise<number> {
  const result = await runHarness({
    cwd: args.cwd,
    task: args.task,
    model: args.model,
    mode: args.mode,
    sandbox: args.sandbox,
    keepWorktree: args.keepWorktree,
    requireChanges: args.requireChanges,
    onEvent: args.json
      ? undefined
      : (ev) => {
          if (ev.type === "init") {
            process.stderr.write(`[twofold] session ${ev.conversationId} (${ev.model ?? "auto"})\n`);
          } else if (ev.type === "tool_start") {
            process.stderr.write(`[twofold] tool -> ${ev.toolName}\n`);
          } else if (ev.type === "turn_result") {
            process.stderr.write(
              `[twofold] turn ${ev.numTurns} ${ev.status} (${ev.deltaUsage.totalTokens} tokens)\n`,
            );
          }
        },
  });

  if (args.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    process.stdout.write(`\nTwofold Run ${result.receipt.status.toUpperCase()} — ${result.receipt.runId}\n`);
    process.stdout.write(`  Files:    ${result.receipt.filesChanged.length} changed\n`);
    process.stdout.write(`  Receipt:  ${result.receiptPath}\n`);
    if (result.summaryPath) {
      process.stdout.write(`  Summary:  ${result.summaryPath}\n`);
    }
    if (result.branchName) {
      process.stdout.write(`  Branch:   ${result.branchName}\n`);
    }
    if (result.worktreePath) {
      process.stdout.write(`  Worktree: ${result.worktreePath}\n`);
    }
  }

  return result.receipt.status === "passed" ? 0 : 1;
}
