import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { createInitialSessionState } from "../gate/engine.js";
import type { SessionState } from "../gate/types.js";
import { GENESIS_HASH, createAuditEntry } from "../receipt/chain.js";
import type { AuditEntry, AuditEventType } from "../receipt/types.js";

function sanitizeId(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 64);
  return cleaned.length > 0 ? cleaned : "default";
}

export function resolveStateRoot(cwd: string): string {
  const envDir = process.env.TWOFOLD_STATE_DIR || process.env.PLUGIN_DATA;
  if (envDir && envDir.trim().length > 0) {
    return path.resolve(envDir);
  }
  return path.join(os.tmpdir(), "twofold-harness-state", sanitizeId(path.basename(cwd)));
}

export class HookStateStore {
  readonly baseDir: string;
  readonly statePath: string;
  readonly auditPath: string;
  readonly conversationId: string;

  constructor(cwd: string, conversationId: string, stateRootOverride?: string) {
    this.conversationId = conversationId || "local";
    const safeId = sanitizeId(this.conversationId);
    this.baseDir = path.join(stateRootOverride ? path.resolve(stateRootOverride) : resolveStateRoot(cwd), safeId);
    this.statePath = path.join(this.baseDir, "state.json");
    this.auditPath = path.join(this.baseDir, "audit.jsonl");
    mkdirSync(this.baseDir, { recursive: true });
  }

  loadOrInit(contractHash: string): SessionState {
    if (existsSync(this.statePath)) {
      try {
        const parsed = JSON.parse(readFileSync(this.statePath, "utf8")) as SessionState;
        if (parsed && typeof parsed.conversationId === "string") {
          return parsed;
        }
      } catch {
        // reinitialize on corrupt state
      }
    }
    const runId =
      process.env.TWOFOLD_RUN_ID ||
      `run_${Date.now().toString(36)}_${sanitizeId(this.conversationId).slice(0, 8)}`;
    const initial = createInitialSessionState({
      conversationId: this.conversationId,
      runId,
      contractHash,
      genesisHash: GENESIS_HASH,
    });
    this.save(initial);
    return initial;
  }

  save(state: SessionState): void {
    writeFileSync(this.statePath, JSON.stringify(state, null, 2), "utf8");
  }

  async appendAudit(
    state: SessionState,
    event: AuditEventType,
    payload: Record<string, unknown>,
  ): Promise<AuditEntry> {
    const seq = state.lastAuditSeq + 1;
    const entry = await createAuditEntry({
      seq,
      runId: state.runId,
      conversationId: state.conversationId,
      event,
      payload,
      prevHash: state.lastAuditHash,
    });
    appendFileSync(this.auditPath, `${JSON.stringify(entry)}\n`, "utf8");
    state.lastAuditSeq = entry.seq;
    state.lastAuditHash = entry.entryHash;
    this.save(state);
    return entry;
  }

  readAuditEntries(): AuditEntry[] {
    if (!existsSync(this.auditPath)) return [];
    const lines = readFileSync(this.auditPath, "utf8")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    return lines.map((l) => JSON.parse(l) as AuditEntry);
  }
}
