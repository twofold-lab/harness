import type { RunReceipt } from "./types.js";

export interface SarifFinding {
  ruleId: string;
  category: string;
  severity: "high" | "medium" | "low";
  fingerprintSha256: string;
  file?: string;
  line?: number;
}

export function formatReceiptMarkdown(receipt: RunReceipt): string {
  const badge =
    receipt.status === "passed"
      ? "PASS"
      : receipt.status === "blocked"
        ? "BLOCKED"
        : receipt.status.toUpperCase();

  const lines: string[] = [
    `## Twofold Run Receipt — ${badge}`,
    "",
    `- **Run ID:** \`${receipt.runId}\``,
    `- **Adapter:** \`${receipt.adapter.name}\`${receipt.adapter.model ? ` (\`${receipt.adapter.model}\`)` : ""}`,
    `- **Base Commit:** \`${receipt.repo.baseCommit.slice(0, 12)}\`${receipt.repo.branch ? ` → \`${receipt.repo.branch}\`` : ""}`,
    `- **Contract SHA-256:** \`${receipt.contractHash.slice(0, 16)}...\``,
    `- **Receipt SHA-256:** \`${receipt.receiptHash.slice(0, 16)}...\``,
    `- **Audit Chain:** ${receipt.audit.entryCount} entries (head \`${receipt.audit.lastHash.slice(0, 16)}...\`)`,
    "",
    "### Policy & Budget Summary",
    "",
    "| Metric | Value |",
    "| --- | --- |",
    `| Invocations | ${receipt.summary.invocations} |`,
    `| Tool calls | ${receipt.summary.toolCalls} |`,
    `| Denied calls | ${receipt.summary.deniedCalls} |`,
    `| Redactions | ${receipt.summary.redactedCount} |`,
    `| Taint events | ${receipt.summary.taintEvents} |`,
    `| Verify retries | ${receipt.summary.verifyRetries} |`,
    `| Files changed | ${receipt.filesChanged.length} |`,
    `| Diff secret leaks | ${receipt.diffSecretCount} |`,
    `| Duration | ${receipt.summary.durationSeconds}s |`,
  ];

  if (receipt.scopeViolations.length > 0) {
    lines.push("", "### Scope Violations", "");
    for (const v of receipt.scopeViolations) {
      lines.push(`- \`${v}\``);
    }
  }

  if (receipt.verification.length > 0) {
    lines.push("", "### Verification Gates", "", "| Gate | Status | Exit | Duration |", "| --- | --- | --- | --- |");
    for (const v of receipt.verification) {
      lines.push(`| ${v.name} | ${v.passed ? "PASS" : "FAIL"} | ${v.exitCode} | ${v.durationMs}ms |`);
    }
  }

  lines.push(
    "",
    `_Verify offline with \`twofold verify ${receipt.audit.file.replace(/audit\.jsonl$/, "receipt.json")}\`_`,
  );

  return lines.join("\n");
}

/**
 * Formats RedactFinding[] as valid SARIF 2.1.0 for GitHub Code Scanning / CI uploads.
 */
export function formatFindingsSarif(
  findings: readonly SarifFinding[],
  toolVersion = "0.1.0",
): Record<string, unknown> {
  const uniqueRules = new Map<string, SarifFinding>();
  for (const f of findings) {
    if (!uniqueRules.has(f.ruleId)) uniqueRules.set(f.ruleId, f);
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Twofold Harness",
            version: toolVersion,
            informationUri: "https://github.com/twofold-lab/harness",
            rules: Array.from(uniqueRules.values()).map((f) => ({
              id: f.ruleId,
              name: f.ruleId,
              shortDescription: { text: `Deterministic ${f.category} detection (${f.ruleId})` },
              defaultConfiguration: {
                level: f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "note",
              },
            })),
          },
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "note",
          message: {
            text: `Detected ${f.category} (${f.ruleId}); fingerprint ${f.fingerprintSha256.slice(0, 12)}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file ?? "input" },
                region: {
                  startLine: f.line ?? 1,
                },
              },
            },
          ],
        })),
      },
    ],
  };
}
