import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

export interface GitRepoInfo {
  isGitRepo: boolean;
  rootDir: string;
  baseRef: string;
  baseCommit: string;
  branch: string;
}

function runGit(args: string[], cwd: string): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

export function getRepoInfo(cwd: string): GitRepoInfo {
  try {
    const rootDir = runGit(["rev-parse", "--show-toplevel"], cwd);
    let baseCommit = "UNCOMMITTED";
    try {
      baseCommit = runGit(["rev-parse", "HEAD"], rootDir);
    } catch {
      baseCommit = "UNCOMMITTED";
    }
    let branch = "detached";
    try {
      branch = runGit(["rev-parse", "--abbrev-ref", "HEAD"], rootDir);
    } catch {
      branch = "detached";
    }
    return {
      isGitRepo: true,
      rootDir,
      baseRef: branch === "detached" ? baseCommit : branch,
      baseCommit,
      branch,
    };
  } catch {
    return {
      isGitRepo: false,
      rootDir: path.resolve(cwd),
      baseRef: "none",
      baseCommit: "none",
      branch: "none",
    };
  }
}

export function getChangedFiles(cwd: string): string[] {
  try {
    const raw = execFileSync("git", ["status", "--porcelain=v1", "-uall"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const files: string[] = [];
    for (const line of raw.split(/\r?\n/)) {
      if (line.length < 4) continue;
      let filePart = line.slice(3).trim();
      const arrowIdx = filePart.indexOf(" -> ");
      if (arrowIdx !== -1) {
        filePart = filePart.slice(arrowIdx + 4).trim();
      }
      if (filePart.startsWith('"') && filePart.endsWith('"')) {
        filePart = filePart.slice(1, -1);
      }
      if (filePart.length > 0) {
        files.push(filePart.replace(/\\/g, "/"));
      }
    }
    return files;
  } catch {
    return [];
  }
}

export function getWorkingTreeDiff(cwd: string): string {
  const chunks: string[] = [];
  try {
    const trackedDiff = execFileSync("git", ["diff", "HEAD"], {
      cwd,
      encoding: "utf8",
      maxBuffer: 20 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (trackedDiff.trim()) chunks.push(trackedDiff);
  } catch {
    // Unborn HEAD fallback
    try {
      const staged = execFileSync("git", ["diff", "--cached"], {
        cwd,
        encoding: "utf8",
        maxBuffer: 20 * 1024 * 1024,
        stdio: ["ignore", "pipe", "pipe"],
      });
      if (staged.trim()) chunks.push(staged);
    } catch {
      // ignore
    }
  }

  // Synthesize unified diff chunks for untracked text files so diff secret scan catches new files too
  try {
    const untracked = execFileSync(
      "git",
      ["ls-files", "--others", "--exclude-standard"],
      { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    )
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);

    for (const relFile of untracked) {
      const posixRel = relFile.replace(/\\/g, "/");
      if (posixRel === ".agents/hooks.json" || posixRel.startsWith(".twofold/")) {
        continue;
      }
      const fullPath = path.join(cwd, relFile);
      if (!existsSync(fullPath)) continue;
      try {
        const buf = readFileSync(fullPath);
        // Skip binary files or >2MB blobs
        if (buf.length > 2 * 1024 * 1024 || buf.includes(0)) continue;
        const lines = buf.toString("utf8").split(/\r?\n/);
        chunks.push(
          `--- /dev/null\n+++ b/${relFile.replace(/\\/g, "/")}\n@@ -0,0 +1,${lines.length} @@\n${lines.map((l) => `+${l}`).join("\n")}\n`,
        );
      } catch {
        // skip unreadable
      }
    }
  } catch {
    // ignore
  }

  return chunks.join("\n");
}

export function createWorktree(params: {
  repoRoot: string;
  worktreePath: string;
  branchName: string;
  baseRef?: string;
}): void {
  const args = ["worktree", "add", "-b", params.branchName, params.worktreePath];
  if (params.baseRef && params.baseRef !== "none" && params.baseRef !== "UNCOMMITTED") {
    args.push(params.baseRef);
  }
  execFileSync("git", args, {
    cwd: params.repoRoot,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

export function removeWorktree(repoRoot: string, worktreePath: string): void {
  try {
    execFileSync("git", ["worktree", "remove", "--force", worktreePath], {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch {
    // best-effort cleanup
  }
}
