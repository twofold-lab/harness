#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { handleHookEvent } from "../hook/handler.js";
import type { AnyHookInput } from "../hook/protocol.js";
import { runCheckCommand } from "./commands/check.js";
import { runDoctorCommand } from "./commands/doctor.js";
import { runInitCommand } from "./commands/init.js";
import { runConductorCommand } from "./commands/run.js";
import { runVerifyCommand } from "./commands/verify.js";

const HELP = `twofold — Deterministic Meta-Harness Primitive (Antigravity-first)

Usage:
  twofold init [--force]                      Create twofold.json for the current repo
  twofold check [--format text|json|sarif]    Scan working diff / file / stdin for leaks & scope violations
                [--file <path>] [--stdin]
  twofold verify <receipt.json> [--json]      Verify RunReceipt SHA-256 hash & audit hash chain offline
  twofold doctor [--json]                     Verify node, git, agy CLI, contract & hook latency
  twofold run --task "<prompt>" [options]     Run Antigravity in an isolated worktree with verify & receipt
              [--model <id>] [--mode accept-edits|auto|plan] [--no-sandbox]
              [--require-changes] [--drop-worktree] [--json]
  twofold hook                                Execute one Antigravity lifecycle hook event from stdin JSON
`;

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);

  if (!command || command === "-h" || command === "--help" || command === "help") {
    process.stdout.write(HELP);
    process.exit(0);
  }

  if (command === "-v" || command === "--version") {
    process.stdout.write("0.1.0\n");
    process.exit(0);
  }

  const cwd = process.cwd();

  switch (command) {
    case "init": {
      const { values } = parseArgs({
        args: rest,
        options: { force: { type: "boolean", default: false } },
      });
      process.exit(await runInitCommand({ cwd, force: Boolean(values.force) }));
    }

    case "check": {
      const { values } = parseArgs({
        args: rest,
        options: {
          format: { type: "string", default: "text" },
          file: { type: "string" },
          stdin: { type: "boolean", default: false },
        },
      });
      const fmt = values.format === "json" || values.format === "sarif" ? values.format : "text";
      process.exit(
        await runCheckCommand({
          cwd,
          format: fmt,
          file: values.file,
          stdin: Boolean(values.stdin),
        }),
      );
    }

    case "verify": {
      const { values, positionals } = parseArgs({
        args: rest,
        allowPositionals: true,
        options: {
          audit: { type: "string" },
          json: { type: "boolean", default: false },
        },
      });
      const receiptPath = positionals[0];
      if (!receiptPath) {
        process.stderr.write("Usage: twofold verify <receipt.json> [--audit <audit.jsonl>] [--json]\n");
        process.exit(1);
      }
      process.exit(
        await runVerifyCommand({
          receiptPath,
          auditPath: values.audit,
          json: Boolean(values.json),
        }),
      );
    }

    case "doctor": {
      const { values } = parseArgs({
        args: rest,
        options: { json: { type: "boolean", default: false } },
      });
      process.exit(await runDoctorCommand({ cwd, json: Boolean(values.json) }));
    }

    case "run": {
      const { values, positionals } = parseArgs({
        args: rest,
        allowPositionals: true,
        options: {
          task: { type: "string", short: "t" },
          model: { type: "string" },
          mode: { type: "string" },
          "no-sandbox": { type: "boolean", default: false },
          "drop-worktree": { type: "boolean", default: false },
          "require-changes": { type: "boolean", default: false },
          json: { type: "boolean", default: false },
        },
      });
      const task = values.task ?? positionals.join(" ").trim();
      if (!task) {
        process.stderr.write('Usage: twofold run --task "<prompt>"\n');
        process.exit(1);
      }
      const mode =
        values.mode === "accept-edits" || values.mode === "auto" || values.mode === "plan"
          ? values.mode
          : undefined;
      process.exit(
        await runConductorCommand({
          cwd,
          task,
          model: values.model,
          mode,
          sandbox: values["no-sandbox"] ? false : undefined,
          keepWorktree: values["drop-worktree"] ? false : true,
          requireChanges: Boolean(values["require-changes"]),
          json: Boolean(values.json),
        }),
      );
    }

    case "hook": {
      const raw = readFileSync(0, "utf8").trim();
      if (!raw) {
        process.stdout.write("{}\n");
        process.exit(0);
      }
      const input = JSON.parse(raw) as AnyHookInput;
      const out = await handleHookEvent(input);
      process.stdout.write(`${JSON.stringify(out)}\n`);
      process.exit(0);
    }

    default: {
      process.stderr.write(`Unknown command "${command}". Run \`twofold --help\` for usage.\n`);
      process.exit(1);
    }
  }
}

void main();
