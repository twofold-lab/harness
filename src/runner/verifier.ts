import { execSync } from "node:child_process";
import { IMMUTABLE_HARNESS_PATHS } from "../contract/schema.js";
import type { TwofoldContract } from "../contract/types.js";
import { matchesAnyGlob } from "../gate/glob.js";
import type { VerificationStepResult } from "../receipt/types.js";
import { createRedactor } from "../redact/engine.js";
import type { RedactFinding } from "../redact/types.js";
import { getChangedFiles, getWorkingTreeDiff } from "../workspace/git.js";

const CASE_INSENSITIVE = process.platform === "win32";

export interface IndependentVerificationReport {
  passed: boolean;
  filesChanged: string[];
  scopeViolations: string[];
  diffFindings: RedactFinding[];
  steps: VerificationStepResult[];
  diffText: string;
  failureSummary: string[];
}

export async function runIndependentVerification(
  cwd: string,
  contract: TwofoldContract,
): Promise<IndependentVerificationReport> {
  const filesChanged = getChangedFiles(cwd).filter(
    // Exclude ephemeral conductor hook staging file
    (f) => f !== ".agents/hooks.json" && !f.startsWith(".twofold/"),
  );

  const effectiveDeny = contract.policy.allowHarnessEdit
    ? [...contract.scope.denyWrite]
    : [...IMMUTABLE_HARNESS_PATHS, ...contract.scope.denyWrite];

  const scopeViolations: string[] = [];
  for (const file of filesChanged) {
    const denied = matchesAnyGlob(file, effectiveDeny, CASE_INSENSITIVE);
    const allowed = matchesAnyGlob(file, contract.scope.allowWrite, CASE_INSENSITIVE);
    if (denied || !allowed) {
      scopeViolations.push(file);
    }
  }

  const diffText = getWorkingTreeDiff(cwd);
  let diffFindings: RedactFinding[] = [];
  if (contract.redact.mode !== "off") {
    const redactor = createRedactor({
      entropy: contract.redact.entropy,
      pii: contract.redact.pii,
      secrets: contract.redact.secrets,
    });
    diffFindings = (await redactor.scanDiff(diffText)).filter((f) => f.category !== "pii");
  }

  const steps: VerificationStepResult[] = [];
  const failureSummary: string[] = [];

  if (scopeViolations.length > 0) {
    failureSummary.push(`Scope violations: ${scopeViolations.join(", ")}`);
  }
  if (contract.redact.blockOnDiffLeak && diffFindings.length > 0) {
    failureSummary.push(
      `Secret leak(s) detected in diff: ${diffFindings
        .slice(0, 5)
        .map((f) => `${f.ruleId} at ${f.file ?? "?"}:${f.line ?? "?"}`)
        .join(", ")}`,
    );
  }

  for (const step of contract.verify) {
    const started = Date.now();
    try {
      execSync(step.command, {
        cwd,
        timeout: step.timeoutSeconds * 1000,
        stdio: ["ignore", "pipe", "pipe"],
        encoding: "utf8",
      });
      steps.push({
        name: step.name,
        command: step.command,
        passed: true,
        exitCode: 0,
        durationMs: Date.now() - started,
      });
    } catch (err) {
      const e = err as { status?: number; stderr?: string; stdout?: string; message?: string };
      const combined = `${e.stderr ?? ""}\n${e.stdout ?? ""}`.trim() || (e.message ?? "");
      const excerpt = combined.length > 1500 ? `...\n${combined.slice(-1500)}` : combined;
      steps.push({
        name: step.name,
        command: step.command,
        passed: false,
        exitCode: e.status ?? 1,
        durationMs: Date.now() - started,
        outputExcerpt: excerpt,
      });
      failureSummary.push(
        `Verify gate "${step.name}" (${step.command}) exited ${e.status ?? 1}:\n${excerpt}`,
      );
      break;
    }
  }

  const passed =
    scopeViolations.length === 0 &&
    (!contract.redact.blockOnDiffLeak || diffFindings.length === 0) &&
    steps.every((s) => s.passed);

  return {
    passed,
    filesChanged,
    scopeViolations,
    diffFindings,
    steps,
    diffText,
    failureSummary,
  };
}
