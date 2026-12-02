import type {
  AdapterName,
  ContractValidationResult,
  PiiKind,
  TwofoldContract,
  VerifyStep,
} from "./types.js";

/**
 * Paths that an agent must never modify unless explicitly overridden by a human
 * outside the agent loop (`policy.allowHarnessEdit === true`).
 */
export const IMMUTABLE_HARNESS_PATHS: readonly string[] = [
  "twofold.json",
  ".twofold/**",
  ".agents/hooks.json",
  ".agent/hooks.json",
  "hooks.json",
  ".git/**",
  ".git/hooks/**",
];

export const DEFAULT_CONTRACT: TwofoldContract = {
  version: "0.1",
  adapter: {
    default: "antigravity",
    antigravity: {
      model: "auto",
      mode: "accept-edits",
      sandbox: true,
    },
  },
  scope: {
    allowWrite: ["**"],
    denyWrite: [".env*", "**/*.pem", "**/*.key", "**/*credentials*"],
    denyRead: [".env", ".env.local", "**/.npmrc", "**/*credentials*"],
  },
  policy: {
    failMode: "closed",
    allowHarnessEdit: false,
    taintToSink: {
      enabled: true,
      taintSources: ["search_web", "read_url_content", "mcp:*"],
      guardedSinks: ["run_command", "call_mcp_tool"],
      onTaintedSink: "force_ask",
    },
    commands: {
      allow: ["git status*", "git diff*", "npm test", "npm run check", "npm run build"],
      ask: ["npm install*", "pnpm install*", "pnpm add*", "git commit*"],
      deny: [
        "rm -rf*",
        "git push*",
        "git reset --hard*",
        "curl*|*sh*",
        "wget*|*sh*",
        "Invoke-Expression*",
        "iex *",
      ],
    },
  },
  redact: {
    mode: "enforce",
    entropy: true,
    pii: ["email", "phone", "ssn", "credit_card"],
    secrets: "all",
    rewriteToolArgs: true,
    blockOnDiffLeak: true,
  },
  budgets: {
    maxInvocations: 40,
    maxToolCalls: 160,
    maxTokens: 300_000,
    maxWallClockSeconds: 600,
    maxVerifyRetries: 2,
  },
  verify: [],
  receipts: {
    dir: ".twofold/runs",
    includeDiffPatch: true,
    prSummary: true,
  },
};

const VALID_ADAPTERS = new Set<AdapterName>(["antigravity", "claude", "codex", "gemini", "acp"]);
const VALID_MODES = new Set(["accept-edits", "auto", "plan"]);
const VALID_EFFORTS = new Set(["low", "medium", "high", "xhigh", "max"]);
const VALID_FAIL_MODES = new Set(["closed", "open"]);
const VALID_REDACT_MODES = new Set(["enforce", "warn", "off"]);
const VALID_TAINT_ACTIONS = new Set(["deny", "force_ask", "ask", "allow"]);
const VALID_PII = new Set<PiiKind>(["email", "phone", "ssn", "credit_card"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function asStringArray(value: unknown, field: string, errors: string[], fallback: string[]): string[] {
  if (value === undefined) return [...fallback];
  if (!Array.isArray(value) || !value.every((v) => typeof v === "string")) {
    errors.push(`${field} must be an array of strings`);
    return [...fallback];
  }
  return [...value];
}

function asPositiveInt(value: unknown, field: string, errors: string[], fallback: number, min = 0): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isInteger(value) || value < min) {
    errors.push(`${field} must be an integer >= ${min}`);
    return fallback;
  }
  return value;
}

export function validateContract(raw: unknown): ContractValidationResult {
  const errors: string[] = [];
  if (!isRecord(raw)) {
    return { valid: false, errors: ["Contract root must be a JSON object"] };
  }

  const version = raw.version === undefined ? "0.1" : raw.version;
  if (version !== "0.1") {
    errors.push(`Unsupported contract version "${String(version)}"; expected "0.1"`);
  }

  // Adapter
  const rawAdapter = isRecord(raw.adapter) ? raw.adapter : {};
  if (raw.adapter !== undefined && !isRecord(raw.adapter)) {
    errors.push("adapter must be an object");
  }
  const defaultAdapter = (rawAdapter.default ?? DEFAULT_CONTRACT.adapter.default) as AdapterName;
  if (typeof defaultAdapter !== "string" || !VALID_ADAPTERS.has(defaultAdapter)) {
    errors.push(`adapter.default must be one of ${[...VALID_ADAPTERS].join(", ")}`);
  }

  const rawAgy = isRecord(rawAdapter.antigravity) ? rawAdapter.antigravity : {};
  const agyMode = (rawAgy.mode ?? DEFAULT_CONTRACT.adapter.antigravity.mode) as
    | "accept-edits"
    | "auto"
    | "plan";
  if (typeof agyMode !== "string" || !VALID_MODES.has(agyMode)) {
    errors.push("adapter.antigravity.mode must be accept-edits, auto, or plan");
  }
  const agyEffort = rawAgy.effort as "low" | "medium" | "high" | "xhigh" | "max" | undefined;
  if (agyEffort !== undefined && (typeof agyEffort !== "string" || !VALID_EFFORTS.has(agyEffort))) {
    errors.push("adapter.antigravity.effort must be low, medium, high, xhigh, or max");
  }

  // Scope
  const rawScope = isRecord(raw.scope) ? raw.scope : {};
  if (raw.scope !== undefined && !isRecord(raw.scope)) {
    errors.push("scope must be an object");
  }
  const scope = {
    allowWrite: asStringArray(rawScope.allowWrite, "scope.allowWrite", errors, DEFAULT_CONTRACT.scope.allowWrite),
    denyWrite: asStringArray(rawScope.denyWrite, "scope.denyWrite", errors, DEFAULT_CONTRACT.scope.denyWrite),
    denyRead: asStringArray(rawScope.denyRead, "scope.denyRead", errors, DEFAULT_CONTRACT.scope.denyRead),
  };

  // Policy
  const rawPolicy = isRecord(raw.policy) ? raw.policy : {};
  if (raw.policy !== undefined && !isRecord(raw.policy)) {
    errors.push("policy must be an object");
  }
  const failMode = (rawPolicy.failMode ?? DEFAULT_CONTRACT.policy.failMode) as "closed" | "open";
  if (typeof failMode !== "string" || !VALID_FAIL_MODES.has(failMode)) {
    errors.push("policy.failMode must be closed or open");
  }
  const allowHarnessEdit =
    rawPolicy.allowHarnessEdit === undefined ? false : Boolean(rawPolicy.allowHarnessEdit);

  const rawTaint = isRecord(rawPolicy.taintToSink) ? rawPolicy.taintToSink : {};
  const onTaintedSink = (rawTaint.onTaintedSink ??
    DEFAULT_CONTRACT.policy.taintToSink.onTaintedSink) as "deny" | "force_ask" | "ask" | "allow";
  if (typeof onTaintedSink !== "string" || !VALID_TAINT_ACTIONS.has(onTaintedSink)) {
    errors.push("policy.taintToSink.onTaintedSink must be deny, force_ask, ask, or allow");
  }

  const rawCommands = isRecord(rawPolicy.commands) ? rawPolicy.commands : {};
  const commands = {
    allow: asStringArray(rawCommands.allow, "policy.commands.allow", errors, DEFAULT_CONTRACT.policy.commands.allow),
    ask: asStringArray(rawCommands.ask, "policy.commands.ask", errors, DEFAULT_CONTRACT.policy.commands.ask),
    deny: asStringArray(rawCommands.deny, "policy.commands.deny", errors, DEFAULT_CONTRACT.policy.commands.deny),
  };

  // Redact
  const rawRedact = isRecord(raw.redact) ? raw.redact : {};
  if (raw.redact !== undefined && !isRecord(raw.redact)) {
    errors.push("redact must be an object");
  }
  const redactMode = (rawRedact.mode ?? DEFAULT_CONTRACT.redact.mode) as "enforce" | "warn" | "off";
  if (typeof redactMode !== "string" || !VALID_REDACT_MODES.has(redactMode)) {
    errors.push("redact.mode must be enforce, warn, or off");
  }
  let pii: PiiKind[] = [...DEFAULT_CONTRACT.redact.pii];
  if (rawRedact.pii !== undefined) {
    if (!Array.isArray(rawRedact.pii) || !rawRedact.pii.every((v) => typeof v === "string" && VALID_PII.has(v as PiiKind))) {
      errors.push(`redact.pii must be an array of: ${[...VALID_PII].join(", ")}`);
    } else {
      pii = [...(rawRedact.pii as PiiKind[])];
    }
  }
  let secrets: "all" | "off" | string[] = DEFAULT_CONTRACT.redact.secrets;
  if (rawRedact.secrets !== undefined) {
    if (rawRedact.secrets === "all" || rawRedact.secrets === "off") {
      secrets = rawRedact.secrets;
    } else if (Array.isArray(rawRedact.secrets) && rawRedact.secrets.every((v) => typeof v === "string")) {
      secrets = [...rawRedact.secrets];
    } else {
      errors.push('redact.secrets must be "all", "off", or an array of rule IDs');
    }
  }

  // Budgets
  const rawBudgets = isRecord(raw.budgets) ? raw.budgets : {};
  if (raw.budgets !== undefined && !isRecord(raw.budgets)) {
    errors.push("budgets must be an object");
  }
  const budgets = {
    maxInvocations: asPositiveInt(rawBudgets.maxInvocations, "budgets.maxInvocations", errors, DEFAULT_CONTRACT.budgets.maxInvocations, 1),
    maxToolCalls: asPositiveInt(rawBudgets.maxToolCalls, "budgets.maxToolCalls", errors, DEFAULT_CONTRACT.budgets.maxToolCalls, 1),
    maxTokens: asPositiveInt(rawBudgets.maxTokens, "budgets.maxTokens", errors, DEFAULT_CONTRACT.budgets.maxTokens, 1000),
    maxWallClockSeconds: asPositiveInt(rawBudgets.maxWallClockSeconds, "budgets.maxWallClockSeconds", errors, DEFAULT_CONTRACT.budgets.maxWallClockSeconds, 10),
    maxVerifyRetries: asPositiveInt(rawBudgets.maxVerifyRetries, "budgets.maxVerifyRetries", errors, DEFAULT_CONTRACT.budgets.maxVerifyRetries, 0),
  };

  // Verify steps
  const verify: VerifyStep[] = [];
  if (raw.verify !== undefined) {
    if (!Array.isArray(raw.verify)) {
      errors.push("verify must be an array");
    } else {
      raw.verify.forEach((item, idx) => {
        if (!isRecord(item) || typeof item.name !== "string" || typeof item.command !== "string") {
          errors.push(`verify[${idx}] must have string name and command`);
          return;
        }
        const timeoutSeconds = asPositiveInt(item.timeoutSeconds, `verify[${idx}].timeoutSeconds`, errors, 120, 1);
        verify.push({ name: item.name, command: item.command, timeoutSeconds });
      });
    }
  }

  // Receipts
  const rawReceipts = isRecord(raw.receipts) ? raw.receipts : {};
  const receipts = {
    dir: typeof rawReceipts.dir === "string" && rawReceipts.dir.length > 0
      ? rawReceipts.dir
      : DEFAULT_CONTRACT.receipts.dir,
    includeDiffPatch:
      rawReceipts.includeDiffPatch === undefined
        ? DEFAULT_CONTRACT.receipts.includeDiffPatch
        : Boolean(rawReceipts.includeDiffPatch),
    prSummary:
      rawReceipts.prSummary === undefined
        ? DEFAULT_CONTRACT.receipts.prSummary
        : Boolean(rawReceipts.prSummary),
  };

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  const contract: TwofoldContract = {
    version: "0.1",
    adapter: {
      default: defaultAdapter,
      antigravity: {
        model: typeof rawAgy.model === "string" ? rawAgy.model : DEFAULT_CONTRACT.adapter.antigravity.model,
        mode: agyMode,
        sandbox: rawAgy.sandbox === undefined ? DEFAULT_CONTRACT.adapter.antigravity.sandbox : Boolean(rawAgy.sandbox),
        ...(agyEffort ? { effort: agyEffort } : {}),
        ...(typeof rawAgy.binary === "string" ? { binary: rawAgy.binary } : {}),
      },
    },
    scope,
    policy: {
      failMode,
      allowHarnessEdit,
      taintToSink: {
        enabled: rawTaint.enabled === undefined ? DEFAULT_CONTRACT.policy.taintToSink.enabled : Boolean(rawTaint.enabled),
        taintSources: asStringArray(rawTaint.taintSources, "policy.taintToSink.taintSources", errors, DEFAULT_CONTRACT.policy.taintToSink.taintSources),
        guardedSinks: asStringArray(rawTaint.guardedSinks, "policy.taintToSink.guardedSinks", errors, DEFAULT_CONTRACT.policy.taintToSink.guardedSinks),
        onTaintedSink,
      },
      commands,
    },
    redact: {
      mode: redactMode,
      entropy: rawRedact.entropy === undefined ? DEFAULT_CONTRACT.redact.entropy : Boolean(rawRedact.entropy),
      pii,
      secrets,
      rewriteToolArgs:
        rawRedact.rewriteToolArgs === undefined
          ? DEFAULT_CONTRACT.redact.rewriteToolArgs
          : Boolean(rawRedact.rewriteToolArgs),
      blockOnDiffLeak:
        rawRedact.blockOnDiffLeak === undefined
          ? DEFAULT_CONTRACT.redact.blockOnDiffLeak
          : Boolean(rawRedact.blockOnDiffLeak),
    },
    budgets,
    verify,
    receipts,
  };

  return { valid: true, errors: [], contract };
}

export function parseContract(raw: unknown): TwofoldContract {
  const result = validateContract(raw);
  if (!result.valid || !result.contract) {
    throw new Error(`Invalid twofold.json contract:\n- ${result.errors.join("\n- ")}`);
  }
  return result.contract;
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[key];
      if (v !== undefined) {
        out[key] = canonicalize(v);
      }
    }
    return out;
  }
  return value;
}

export async function hashContract(contract: TwofoldContract): Promise<string> {
  const bytes = new TextEncoder().encode(JSON.stringify(canonicalize(contract)));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}
