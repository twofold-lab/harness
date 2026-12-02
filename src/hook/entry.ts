import { readFileSync } from "node:fs";
import { handleHookEvent } from "./handler.js";
import type { AnyHookInput } from "./protocol.js";

function applyCliOverrides(argv: string[]): void {
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--state-dir" && argv[i + 1]) {
      process.env.TWOFOLD_STATE_DIR = argv[i + 1];
      i += 1;
    } else if (arg === "--run-id" && argv[i + 1]) {
      process.env.TWOFOLD_RUN_ID = argv[i + 1];
      i += 1;
    } else if (arg === "--conductor") {
      process.env.TWOFOLD_CONDUCTOR = "1";
    }
  }
}

async function main(): Promise<void> {
  applyCliOverrides(process.argv.slice(2));
  let raw = "";
  try {
    raw = readFileSync(0, "utf8");
  } catch {
    process.stdout.write("{}\n");
    return;
  }

  const trimmed = raw.trim();
  if (!trimmed) {
    process.stdout.write("{}\n");
    return;
  }

  let input: AnyHookInput;
  try {
    input = JSON.parse(trimmed) as AnyHookInput;
  } catch (err) {
    process.stdout.write(
      `${JSON.stringify({
        decision: "deny",
        reason: `Twofold hook failed closed on malformed JSON stdin: ${String(err)}`,
      })}\n`,
    );
    return;
  }

  try {
    const output = await handleHookEvent(input);
    process.stdout.write(`${JSON.stringify(output)}\n`);
  } catch (err) {
    if (input.hookEventName === "PreToolUse") {
      process.stdout.write(
        `${JSON.stringify({
          decision: "deny",
          reason: `Twofold hook failed closed: ${err instanceof Error ? err.message : String(err)}`,
        })}\n`,
      );
    } else {
      process.stdout.write("{}\n");
    }
  }
}

void main();
