import assert from "node:assert/strict";
import test from "node:test";
import {
  buildRunReceipt,
  createAuditEntry,
  formatFindingsSarif,
  formatReceiptMarkdown,
  GENESIS_HASH,
  verifyAuditChain,
  verifyRunReceipt,
} from "../dist/receipt/index.js";

test("hash-chained audit log verifies cleanly and catches tampering", async () => {
  const e1 = await createAuditEntry({
    seq: 1,
    runId: "run_1",
    conversationId: "conv_1",
    event: "session_start",
    payload: { b: 2, a: 1 },
    prevHash: GENESIS_HASH,
    timestamp: "2026-12-02T00:00:00.000Z",
  });
  const e2 = await createAuditEntry({
    seq: 2,
    runId: "run_1",
    conversationId: "conv_1",
    event: "pre_tool",
    payload: { toolName: "run_command", decision: "allow" },
    prevHash: e1.entryHash,
    timestamp: "2026-12-02T00:00:01.000Z",
  });

  const ok = await verifyAuditChain([e1, e2]);
  assert.equal(ok.valid, true);
  assert.equal(ok.checkedCount, 2);

  // Tamper payload
  const tampered = structuredClone(e2);
  tampered.payload.decision = "deny";
  const bad = await verifyAuditChain([e1, tampered]);
  assert.equal(bad.valid, false);
  assert.equal(bad.brokenAtSeq, 2);
});

test("RunReceipt builds deterministic hash, verifies offline, and formats Markdown + SARIF", async () => {
  const e1 = await createAuditEntry({
    seq: 1,
    runId: "run_xyz",
    conversationId: "conv_xyz",
    event: "session_start",
    payload: {},
    prevHash: GENESIS_HASH,
  });

  const receipt = await buildRunReceipt({
    schemaVersion: "0.1",
    runId: "run_xyz",
    conversationId: "conv_xyz",
    createdAt: "2026-12-02T00:00:00.000Z",
    adapter: { name: "antigravity", model: "auto" },
    repo: { baseRef: "main", baseCommit: "1234567890abcdef", branch: "twofold/run_xyz" },
    contractHash: "a".repeat(64),
    status: "passed",
    summary: {
      invocations: 3,
      toolCalls: 5,
      deniedCalls: 1,
      redactedCount: 0,
      taintEvents: 0,
      verifyRetries: 0,
      durationSeconds: 12,
    },
    filesChanged: ["src/foo.ts"],
    scopeViolations: [],
    diffSecretCount: 0,
    verification: [{ name: "tests", command: "npm test", passed: true, exitCode: 0, durationMs: 420 }],
    audit: {
      entryCount: 1,
      firstHash: e1.entryHash,
      lastHash: e1.entryHash,
      file: ".twofold/runs/run_xyz/audit.jsonl",
    },
  });

  const verified = await verifyRunReceipt(receipt, [e1]);
  assert.equal(verified.valid, true);
  assert.equal(verified.receiptHashValid, true);
  assert.equal(verified.auditChain?.valid, true);

  // Tamper receipt status
  const forged = { ...receipt, status: "blocked" };
  const forgedRes = await verifyRunReceipt(forged, [e1]);
  assert.equal(forgedRes.valid, false);
  assert.equal(forgedRes.receiptHashValid, false);

  const md = formatReceiptMarkdown(receipt);
  assert.ok(md.includes("## Twofold Run Receipt — PASS"));
  assert.ok(md.includes("run_xyz"));

  const sarif = formatFindingsSarif([
    {
      ruleId: "AWS_KEY",
      category: "secret",
      severity: "high",
      fingerprintSha256: "f".repeat(64),
      file: "src/a.ts",
      line: 4,
    },
  ]);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, 1);
});
