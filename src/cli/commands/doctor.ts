import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AntigravityAdapter } from "../../adapters/antigravity.js";
import { loadWorkspaceContract } from "../../workspace/config.js";
import { getRepoInfo } from "../../workspace/git.js";

interface DoctorCheck {
  name: string;
  status: "ok" | "warn" | "fail";
  detail: string;
}

export async function runDoctorCommand(args: { cwd: string; json?: boolean }): Promise<number> {
  const checks: DoctorCheck[] = [];

  // 1. Node version
  const nodeMajor = Number(process.versions.node.split(".")[0]);
  checks.push({
    name: "node",
    status: nodeMajor >= 22 ? "ok" : "fail",
    detail: `v${process.versions.node} (requires >=22.0.0)`,
  });

  // 2. Git availability + repo
  const repo = getRepoInfo(args.cwd);
  try {
    const gitVer = execFileSync("git", ["--version"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
    checks.push({
      name: "git",
      status: "ok",
      detail: `${gitVer}${repo.isGitRepo ? ` (repo root: ${repo.rootDir})` : " (not inside a git repo)"}`,
    });
  } catch {
    checks.push({ name: "git", status: "fail", detail: "git binary not found on PATH" });
  }

  // 3. Antigravity CLI probe
  const agy = new AntigravityAdapter();
  const agyProbe = await agy.probe();
  checks.push({
    name: "antigravity-cli",
    status: agyProbe.available ? "ok" : "warn",
    detail: agyProbe.available
      ? `agy ${agyProbe.version ?? ""} at ${agyProbe.binaryPath}${agyProbe.notes?.length ? ` — ${agyProbe.notes[0]}` : ""}`
      : agyProbe.notes?.join(" ") ?? "agy CLI unavailable",
  });

  // 4. Contract validation
  try {
    const loaded = await loadWorkspaceContract(args.cwd);
    checks.push({
      name: "contract",
      status: "ok",
      detail: loaded.contractPath
        ? `${loaded.contractPath} (sha256:${loaded.contractHash.slice(0, 12)})`
        : `using built-in default contract (run \`twofold init\` to create twofold.json)`,
    });
  } catch (err) {
    checks.push({
      name: "contract",
      status: "fail",
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  // 5. Hook shim bundle & real latency benchmark
  const here = path.dirname(fileURLToPath(import.meta.url));
  const hookEntry = path.resolve(here, "..", "..", "hook-entry.cjs");
  if (!existsSync(hookEntry)) {
    checks.push({
      name: "hook-shim",
      status: "fail",
      detail: `Missing bundled hook shim at ${hookEntry} (run npm run build)`,
    });
  } else {
    const samplePayload = JSON.stringify({
      conversationId: "doctor-bench",
      hookEventName: "PreToolUse",
      cwd: args.cwd,
      workspacePaths: [args.cwd],
      stepIdx: 1,
      toolCall: { id: "bench_1", name: "read_file", args: { Path: "README.md" } },
    });
    const benchStateDir = path.join(os.tmpdir(), "twofold-doctor-bench");
    const t0 = performance.now();
    try {
      const stdout = execFileSync(process.execPath, [hookEntry], {
        input: samplePayload,
        encoding: "utf8",
        env: { ...process.env, TWOFOLD_STATE_DIR: benchStateDir },
        stdio: ["pipe", "pipe", "pipe"],
      });
      const elapsedMs = Math.round((performance.now() - t0) * 10) / 10;
      const parsed = JSON.parse(stdout) as { decision?: string };
      checks.push({
        name: "hook-latency",
        status: elapsedMs <= 150 ? "ok" : "warn",
        detail: `${elapsedMs}ms cold spawn (decision=${parsed.decision ?? "none"}) at ${hookEntry}`,
      });
    } catch (err) {
      checks.push({
        name: "hook-latency",
        status: "fail",
        detail: `Hook execution failed: ${String(err)}`,
      });
    }
  }

  const hasFailure = checks.some((c) => c.status === "fail");

  if (args.json) {
    process.stdout.write(`${JSON.stringify({ ok: !hasFailure, checks }, null, 2)}\n`);
    return hasFailure ? 1 : 0;
  }

  process.stdout.write("Twofold Harness Doctor\n\n");
  for (const c of checks) {
    const tag = c.status === "ok" ? "[OK]  " : c.status === "warn" ? "[WARN]" : "[FAIL]";
    process.stdout.write(`${tag} ${c.name}: ${c.detail}\n`);
  }

  return hasFailure ? 1 : 0;
}
