import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { verifyRunReceipt } from "../../receipt/chain.js";
import type { AuditEntry, RunReceipt } from "../../receipt/types.js";

export async function runVerifyCommand(args: {
  receiptPath: string;
  auditPath?: string;
  json?: boolean;
}): Promise<number> {
  const resolvedReceipt = path.resolve(args.receiptPath);
  if (!existsSync(resolvedReceipt)) {
    process.stderr.write(`Receipt file not found: ${resolvedReceipt}\n`);
    return 1;
  }

  const receipt = JSON.parse(readFileSync(resolvedReceipt, "utf8")) as RunReceipt;

  const candidateAuditPaths = [
    args.auditPath ? path.resolve(args.auditPath) : null,
    receipt.audit?.file && existsSync(receipt.audit.file) ? receipt.audit.file : null,
    path.join(path.dirname(resolvedReceipt), "audit.jsonl"),
  ].filter((p): p is string => Boolean(p && existsSync(p)));

  let auditEntries: AuditEntry[] | undefined;
  const resolvedAudit = candidateAuditPaths[0];
  if (resolvedAudit) {
    const rawLines = readFileSync(resolvedAudit, "utf8")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    auditEntries = rawLines.map((l) => JSON.parse(l) as AuditEntry);
  }

  const result = await verifyRunReceipt(receipt, auditEntries);

  if (args.json) {
    process.stdout.write(
      `${JSON.stringify({ ...result, receiptPath: resolvedReceipt, auditPath: resolvedAudit ?? null }, null, 2)}\n`,
    );
    return result.valid ? 0 : 1;
  }

  if (result.valid) {
    process.stdout.write(`VERIFIED: ${receipt.runId}\n`);
    process.stdout.write(`  Receipt hash: ${receipt.receiptHash}\n`);
    if (result.auditChain) {
      process.stdout.write(
        `  Audit chain:  ${result.auditChain.checkedCount} entries intact (head ${receipt.audit.lastHash.slice(0, 16)}...)\n`,
      );
    }
    return 0;
  }

  process.stderr.write(`VERIFICATION FAILED: ${result.reason ?? "Invalid receipt or audit chain"}\n`);
  return 1;
}
