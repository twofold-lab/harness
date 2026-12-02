import { readFileSync } from "node:fs";
import { IMMUTABLE_HARNESS_PATHS } from "../../contract/schema.js";
import { matchesAnyGlob } from "../../gate/glob.js";
import { formatFindingsSarif } from "../../receipt/format.js";
import { createRedactor } from "../../redact/engine.js";
import type { RedactFinding } from "../../redact/types.js";
import { loadWorkspaceContract } from "../../workspace/config.js";
import { getChangedFiles, getWorkingTreeDiff } from "../../workspace/git.js";

const CASE_INSENSITIVE = process.platform === "win32";

export async function runCheckCommand(args: {
  cwd: string;
  format: "text" | "json" | "sarif";
  file?: string;
  stdin?: boolean;
}): Promise<number> {
  const loaded = await loadWorkspaceContract(args.cwd);
  const { contract, contractHash, contractPath } = loaded;

  const redactor = createRedactor({
    entropy: contract.redact.entropy,
    pii: contract.redact.pii,
    secrets: contract.redact.secrets,
  });

  let findings: RedactFinding[] = [];
  let scopeViolations: string[] = [];

  if (args.stdin) {
    const text = readFileSync(0, "utf8");
    const res = await redactor.redact(text, { reversible: false });
    findings = res.findings.map((f) => ({ ...f, file: "stdin", line: 1 }));
  } else if (args.file) {
    const text = readFileSync(args.file, "utf8");
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const res = await redactor.redact(lines[i]!, { reversible: false });
      for (const f of res.findings) {
        findings.push({ ...f, file: args.file, line: i + 1 });
      }
    }
  } else {
    const diff = getWorkingTreeDiff(args.cwd);
    findings = await redactor.scanDiff(diff);
    const changedFiles = getChangedFiles(args.cwd);
    const effectiveDeny = contract.policy.allowHarnessEdit
      ? [...contract.scope.denyWrite]
      : [...IMMUTABLE_HARNESS_PATHS, ...contract.scope.denyWrite];

    for (const f of changedFiles) {
      const denied = matchesAnyGlob(f, effectiveDeny, CASE_INSENSITIVE);
      const allowed = matchesAnyGlob(f, contract.scope.allowWrite, CASE_INSENSITIVE);
      if (denied || !allowed) {
        scopeViolations.push(f);
      }
    }
  }

  const secretFindings = findings.filter((f) => f.category !== "pii");
  const passed = secretFindings.length === 0 && scopeViolations.length === 0;

  if (args.format === "sarif") {
    process.stdout.write(`${JSON.stringify(formatFindingsSarif(findings), null, 2)}\n`);
    return passed ? 0 : 1;
  }

  if (args.format === "json") {
    process.stdout.write(
      `${JSON.stringify(
        {
          passed,
          contractPath: contractPath ?? "default",
          contractHash,
          scopeViolations,
          findings,
        },
        null,
        2,
      )}\n`,
    );
    return passed ? 0 : 1;
  }

  process.stdout.write(
    `Twofold Check — ${passed ? "PASS" : "FAIL"} (${contractPath ?? "default contract"} · ${contractHash.slice(0, 12)})\n`,
  );
  if (scopeViolations.length > 0) {
    process.stdout.write(`Scope violations (${scopeViolations.length}):\n`);
    for (const v of scopeViolations) {
      process.stdout.write(`  - ${v}\n`);
    }
  }
  if (findings.length > 0) {
    process.stdout.write(`Redaction findings (${findings.length}):\n`);
    for (const f of findings) {
      process.stdout.write(
        `  - [${f.severity}] ${f.ruleId} (${f.category}) at ${f.file ?? "input"}:${f.line ?? 1} · sha256:${f.fingerprintSha256.slice(0, 12)}\n`,
      );
    }
  } else if (scopeViolations.length === 0) {
    process.stdout.write("No secret leaks or scope violations detected.\n");
  }

  return passed ? 0 : 1;
}
