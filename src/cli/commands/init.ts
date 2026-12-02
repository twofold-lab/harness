import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { DEFAULT_CONTRACT } from "../../contract/schema.js";
import type { TwofoldContract, VerifyStep } from "../../contract/types.js";
import { getRepoInfo } from "../../workspace/git.js";

export async function runInitCommand(args: { cwd: string; force: boolean }): Promise<number> {
  const repo = getRepoInfo(args.cwd);
  const targetDir = repo.isGitRepo ? repo.rootDir : path.resolve(args.cwd);
  const targetPath = path.join(targetDir, "twofold.json");

  if (existsSync(targetPath) && !args.force) {
    process.stderr.write(`twofold.json already exists at ${targetPath}. Pass --force to overwrite.\n`);
    return 1;
  }

  const contract: TwofoldContract = structuredClone(DEFAULT_CONTRACT);
  const verify: VerifyStep[] = [];
  const allowWrite = new Set<string>(["src/**", "tests/**", "test/**", "docs/**", "README.md"]);

  const pkgPath = path.join(targetDir, "package.json");
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as {
        scripts?: Record<string, string>;
      };
      const scripts = pkg.scripts ?? {};
      if (scripts.check) {
        verify.push({ name: "check", command: "npm run check", timeoutSeconds: 90 });
      } else if (scripts.typecheck) {
        verify.push({ name: "typecheck", command: "npm run typecheck", timeoutSeconds: 90 });
      }
      if (scripts.test) {
        verify.push({ name: "test", command: "npm test", timeoutSeconds: 120 });
      }
      if (scripts.build) {
        verify.push({ name: "build", command: "npm run build", timeoutSeconds: 120 });
      }
      allowWrite.add("package.json");
    } catch {
      // keep defaults
    }
  }

  contract.scope.allowWrite = Array.from(allowWrite);
  contract.verify = verify;

  writeFileSync(targetPath, `${JSON.stringify(contract, null, 2)}\n`, "utf8");
  process.stdout.write(`Initialized ${targetPath} (${verify.length} verify gate(s) detected).\n`);
  return 0;
}
