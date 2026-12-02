import { execFileSync, spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import type { UsageTotals } from "../receipt/types.js";
import type {
  AdapterProbeResult,
  AgentAdapter,
  AgentSession,
  AgentSessionOptions,
  HarnessEvent,
} from "./types.js";

export function resolveAgyBinary(explicitPath?: string): string | null {
  if (explicitPath && existsSync(explicitPath)) {
    return explicitPath;
  }

  // Check PATH via platform locator
  try {
    const locator = process.platform === "win32" ? "where.exe" : "which";
    const found = execFileSync(locator, ["agy"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    })
      .split(/\r?\n/)
      .map((s) => s.trim())
      .find(Boolean);
    if (found && existsSync(found)) {
      return found;
    }
  } catch {
    // fallback to standard install paths
  }

  const fallbacks =
    process.platform === "win32"
      ? [
          path.join(process.env.LOCALAPPDATA ?? path.join(os.homedir(), "AppData", "Local"), "agy", "bin", "agy.exe"),
        ]
      : [
          path.join(os.homedir(), ".local", "bin", "agy"),
          "/usr/local/bin/agy",
        ];

  for (const candidate of fallbacks) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }

  return null;
}

export function emptyUsage(): UsageTotals {
  return {
    inputTokens: 0,
    outputTokens: 0,
    thinkingTokens: 0,
    cacheReadTokens: 0,
    totalTokens: 0,
  };
}

function extractUsage(raw: unknown): UsageTotals {
  if (!raw || typeof raw !== "object") return emptyUsage();
  const obj = raw as Record<string, unknown>;
  const inputTokens = Number(obj.input_tokens ?? obj.inputTokens ?? 0) || 0;
  const outputTokens = Number(obj.output_tokens ?? obj.outputTokens ?? 0) || 0;
  const thinkingTokens = Number(obj.thinking_tokens ?? obj.thinkingTokens ?? 0) || 0;
  const cacheReadTokens = Number(obj.cache_read_tokens ?? obj.cacheReadTokens ?? 0) || 0;
  const totalTokens =
    Number(obj.total_tokens ?? obj.totalTokens ?? 0) ||
    inputTokens + outputTokens + thinkingTokens;

  return {
    inputTokens,
    outputTokens,
    thinkingTokens,
    cacheReadTokens,
    totalTokens,
  };
}

export function computeUsageDelta(current: UsageTotals, previous: UsageTotals): UsageTotals {
  return {
    inputTokens: Math.max(0, current.inputTokens - previous.inputTokens),
    outputTokens: Math.max(0, current.outputTokens - previous.outputTokens),
    thinkingTokens: Math.max(0, current.thinkingTokens - previous.thinkingTokens),
    cacheReadTokens: Math.max(
      0,
      (current.cacheReadTokens ?? 0) - (previous.cacheReadTokens ?? 0),
    ),
    totalTokens: Math.max(0, current.totalTokens - previous.totalTokens),
  };
}

/**
 * Pure parser for one NDJSON line emitted by `agy --output-format stream-json`.
 * Tracks cumulative usage to emit accurate per-turn deltas across warm sessions.
 */
export function parseAgyStreamJsonLine(
  line: string,
  prevCumulativeUsage: UsageTotals,
): { event: HarnessEvent | null; nextCumulativeUsage: UsageTotals } {
  const trimmed = line.trim();
  if (!trimmed || !trimmed.startsWith("{")) {
    return { event: null, nextCumulativeUsage: prevCumulativeUsage };
  }

  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(trimmed) as Record<string, unknown>;
  } catch {
    return { event: null, nextCumulativeUsage: prevCumulativeUsage };
  }

  if (parsed.init && typeof parsed.init === "object") {
    const init = parsed.init as Record<string, unknown>;
    return {
      event: {
        type: "init",
        conversationId: String(parsed.conversation_id ?? init.conversation_id ?? ""),
        cwd: typeof init.cwd === "string" ? init.cwd : undefined,
        model: typeof init.model === "string" ? init.model : undefined,
        permissionMode: typeof init.permission_mode === "string" ? init.permission_mode : undefined,
        tools: Array.isArray(init.tools) ? init.tools.map(String) : undefined,
      },
      nextCumulativeUsage: prevCumulativeUsage,
    };
  }

  if (parsed.step_update && typeof parsed.step_update === "object") {
    const step = parsed.step_update as Record<string, unknown>;
    const stepIndex = Number(step.step_index ?? 0) || 0;
    const state = String(step.state ?? "");
    const stepType = String(step.step_type ?? "");

    if (typeof step.text_delta === "string" && step.text_delta.length > 0) {
      return {
        event: { type: "text_delta", stepIndex, text: step.text_delta },
        nextCumulativeUsage: prevCumulativeUsage,
      };
    }

    if (stepType === "tool" || step.tool_name || step.tool_info) {
      const toolInfo = (step.tool_info ?? {}) as Record<string, unknown>;
      const toolName = String(step.tool_name ?? toolInfo.name ?? "unknown");
      if (state === "ACTIVE") {
        const args =
          toolInfo.parameters && typeof toolInfo.parameters === "object"
            ? (toolInfo.parameters as Record<string, unknown>)
            : {};
        return {
          event: { type: "tool_start", stepIndex, toolName, args },
          nextCumulativeUsage: prevCumulativeUsage,
        };
      }
      if (state === "DONE") {
        return {
          event: {
            type: "tool_end",
            stepIndex,
            toolName,
            output: typeof toolInfo.output === "string" ? toolInfo.output : undefined,
            error: typeof toolInfo.error === "string" ? toolInfo.error : undefined,
            durationSeconds:
              typeof step.duration_seconds === "number" ? step.duration_seconds : undefined,
          },
          nextCumulativeUsage: prevCumulativeUsage,
        };
      }
    }
    return { event: null, nextCumulativeUsage: prevCumulativeUsage };
  }

  if (parsed.result && typeof parsed.result === "object") {
    const res = parsed.result as Record<string, unknown>;
    const cumulativeUsage = extractUsage(res.usage);
    const deltaUsage = computeUsageDelta(cumulativeUsage, prevCumulativeUsage);
    return {
      event: {
        type: "turn_result",
        conversationId: String(res.conversation_id ?? parsed.conversation_id ?? ""),
        status: String(res.status ?? "unknown"),
        response: typeof res.response === "string" ? res.response : "",
        error: typeof res.error === "string" ? res.error : undefined,
        durationSeconds: Number(res.duration_seconds ?? 0) || 0,
        numTurns: Number(res.num_turns ?? 1) || 1,
        deltaUsage,
        cumulativeUsage,
      },
      nextCumulativeUsage: cumulativeUsage,
    };
  }

  return { event: null, nextCumulativeUsage: prevCumulativeUsage };
}

class WarmAgySession implements AgentSession {
  private readonly child: ChildProcessWithoutNullStreams;
  private readonly lineQueue: string[] = [];
  private readonly pendingWaiters: Array<(line: string | null) => void> = [];
  private closed = false;
  private cumulativeUsage: UsageTotals = emptyUsage();
  private resolveConversationId!: (id: string) => void;
  readonly conversationId: Promise<string>;

  constructor(child: ChildProcessWithoutNullStreams) {
    this.child = child;
    this.conversationId = new Promise<string>((resolve) => {
      this.resolveConversationId = resolve;
    });

    const rl = createInterface({ input: child.stdout });
    rl.on("line", (line) => {
      const waiter = this.pendingWaiters.shift();
      if (waiter) {
        waiter(line);
      } else {
        this.lineQueue.push(line);
      }
    });

    const finish = () => {
      this.closed = true;
      this.resolveConversationId("");
      while (this.pendingWaiters.length > 0) {
        this.pendingWaiters.shift()?.(null);
      }
    };

    rl.on("close", finish);
    child.on("exit", finish);
    child.on("error", finish);
  }

  private nextLine(): Promise<string | null> {
    if (this.lineQueue.length > 0) {
      return Promise.resolve(this.lineQueue.shift()!);
    }
    if (this.closed) {
      return Promise.resolve(null);
    }
    return new Promise((resolve) => {
      this.pendingWaiters.push(resolve);
    });
  }

  async *sendTurn(prompt: string): AsyncIterable<HarnessEvent> {
    if (this.closed) {
      throw new Error("Antigravity warm session is already closed");
    }

    const payload = JSON.stringify({
      event: "user",
      message: { content: prompt },
    });
    this.child.stdin.write(`${payload}\n`);

    while (true) {
      const line = await this.nextLine();
      if (line === null) break;

      const { event, nextCumulativeUsage } = parseAgyStreamJsonLine(line, this.cumulativeUsage);
      this.cumulativeUsage = nextCumulativeUsage;
      if (!event) continue;

      if (event.type === "init" && event.conversationId) {
        this.resolveConversationId(event.conversationId);
      }
      if (event.type === "turn_result" && event.conversationId) {
        this.resolveConversationId(event.conversationId);
      }

      yield event;

      if (event.type === "turn_result") {
        break;
      }
    }
  }

  async abort(): Promise<void> {
    if (!this.closed) {
      this.child.kill("SIGTERM");
      this.closed = true;
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      this.child.stdin.end();
    } catch {
      // ignore
    }
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        try {
          this.child.kill("SIGTERM");
        } catch {
          // ignore
        }
        resolve();
      }, 3000);
      this.child.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
}

export class AntigravityAdapter implements AgentAdapter {
  readonly id = "antigravity" as const;
  private readonly explicitBinary?: string;

  constructor(options?: { binary?: string }) {
    this.explicitBinary = options?.binary;
  }

  async probe(): Promise<AdapterProbeResult> {
    const binaryPath = resolveAgyBinary(this.explicitBinary);
    if (!binaryPath) {
      return {
        adapter: "antigravity",
        available: false,
        notes: [
          "agy binary not found on PATH or default install location.",
          process.platform === "win32"
            ? "Install via: irm https://antigravity.google/cli/install.ps1 | iex"
            : "Install via: curl -fsSL https://antigravity.google/cli/install.sh | bash",
        ],
      };
    }

    try {
      const version = execFileSync(binaryPath, ["--version"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      }).trim();
      const notes: string[] = [];
      if (process.platform === "win32") {
        notes.push(
          "Windows host detected: OS terminal --sandbox may degrade silently; Twofold worktree + PreToolUse defense-in-depth is active.",
        );
      }
      return {
        adapter: "antigravity",
        available: true,
        version,
        binaryPath,
        notes,
      };
    } catch (err) {
      return {
        adapter: "antigravity",
        available: false,
        binaryPath,
        notes: [`Failed to execute agy --version: ${String(err)}`],
      };
    }
  }

  async startSession(options: AgentSessionOptions): Promise<AgentSession> {
    const binaryPath = resolveAgyBinary(this.explicitBinary);
    if (!binaryPath) {
      throw new Error(
        "Antigravity CLI (agy) not found. Run `twofold doctor` for installation instructions.",
      );
    }

    const args: string[] = [
      "--input-format",
      "stream-json",
      "--output-format",
      "stream-json",
    ];

    if (options.mode !== "plan") {
      args.push("--disable-slash-commands");
    }

    if (options.mode) {
      args.push("--mode", options.mode);
    }
    if (options.model && options.model !== "auto") {
      args.push("--model", options.model);
    }
    if (options.effort) {
      args.push("--effort", options.effort);
    }
    if (options.sandbox) {
      args.push("--sandbox");
    }
    if (options.settingsPath) {
      args.push("--settings", options.settingsPath);
    }

    const child = spawn(binaryPath, args, {
      cwd: options.cwd,
      env: { ...process.env, ...(options.env ?? {}) },
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });

    return new WarmAgySession(child);
  }
}
