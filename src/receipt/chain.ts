import { canonicalJson, sha256Hex } from "./crypto.js";
import type {
  AuditChainVerification,
  AuditEntry,
  AuditEventType,
  ReceiptVerificationResult,
  RunReceipt,
} from "./types.js";

export const GENESIS_HASH = "0".repeat(64);

export async function computeAuditEntryHash(
  unsigned: Omit<AuditEntry, "entryHash">,
): Promise<string> {
  return sha256Hex(canonicalJson(unsigned));
}

export async function createAuditEntry(params: {
  seq: number;
  runId: string;
  conversationId: string;
  event: AuditEventType;
  payload: Record<string, unknown>;
  prevHash: string;
  timestamp?: string;
}): Promise<AuditEntry> {
  const unsigned: Omit<AuditEntry, "entryHash"> = {
    seq: params.seq,
    timestamp: params.timestamp ?? new Date().toISOString(),
    runId: params.runId,
    conversationId: params.conversationId,
    event: params.event,
    payload: params.payload,
    prevHash: params.prevHash,
  };
  return {
    ...unsigned,
    entryHash: await computeAuditEntryHash(unsigned),
  };
}

export async function verifyAuditChain(
  entries: readonly AuditEntry[],
): Promise<AuditChainVerification> {
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    const expectedSeq = i + 1;
    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        checkedCount: i,
        brokenAtSeq: entry.seq,
        reason: `Expected seq ${expectedSeq}, found ${entry.seq}`,
      };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        checkedCount: i,
        brokenAtSeq: entry.seq,
        reason: "Previous hash mismatch",
      };
    }
    const { entryHash, ...unsigned } = entry;
    const recomputed = await computeAuditEntryHash(unsigned);
    if (recomputed !== entryHash) {
      return {
        valid: false,
        checkedCount: i,
        brokenAtSeq: entry.seq,
        reason: "Entry hash tampered",
      };
    }
    expectedPrev = entryHash;
  }

  return { valid: true, checkedCount: entries.length };
}

export async function computeReceiptHash(
  unsigned: Omit<RunReceipt, "receiptHash">,
): Promise<string> {
  return sha256Hex(canonicalJson(unsigned));
}

export async function buildRunReceipt(
  unsigned: Omit<RunReceipt, "receiptHash">,
): Promise<RunReceipt> {
  return {
    ...unsigned,
    receiptHash: await computeReceiptHash(unsigned),
  };
}

export async function verifyRunReceipt(
  receipt: RunReceipt,
  auditEntries?: readonly AuditEntry[],
): Promise<ReceiptVerificationResult> {
  const { receiptHash, ...unsigned } = receipt;
  const expectedHash = await computeReceiptHash(unsigned);
  const receiptHashValid = expectedHash === receiptHash;

  if (!receiptHashValid) {
    return {
      valid: false,
      receiptHashValid: false,
      reason: "RunReceipt receiptHash does not match canonical receipt body",
    };
  }

  if (auditEntries) {
    const auditChain = await verifyAuditChain(auditEntries);
    if (!auditChain.valid) {
      return {
        valid: false,
        receiptHashValid: true,
        auditChain,
        reason: `Audit chain invalid at seq ${auditChain.brokenAtSeq ?? "?"}: ${auditChain.reason ?? "tampered"}`,
      };
    }
    if (auditEntries.length !== receipt.audit.entryCount) {
      return {
        valid: false,
        receiptHashValid: true,
        auditChain,
        reason: `Audit entryCount mismatch: receipt declares ${receipt.audit.entryCount}, found ${auditEntries.length}`,
      };
    }
    const lastHash = auditEntries.at(-1)?.entryHash ?? GENESIS_HASH;
    if (lastHash !== receipt.audit.lastHash) {
      return {
        valid: false,
        receiptHashValid: true,
        auditChain,
        reason: "Audit chain head hash does not match receipt.audit.lastHash",
      };
    }
    return { valid: true, receiptHashValid: true, auditChain };
  }

  return { valid: true, receiptHashValid: true };
}
