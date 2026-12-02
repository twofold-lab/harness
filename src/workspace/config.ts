import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { DEFAULT_CONTRACT, hashContract, parseContract } from "../contract/schema.js";
import type { TwofoldContract } from "../contract/types.js";

export interface LoadedWorkspaceContract {
  contract: TwofoldContract;
  contractPath: string | null;
  contractHash: string;
  isDefault: boolean;
  repoRoot: string;
}

/**
 * Pure filesystem walk-up (zero subprocess spawns) to locate both the nearest git root
 * and twofold.json. Keeps synchronous PreToolUse/PostToolUse hooks fast on all platforms.
 */
export function findContractAndRoot(startDir: string): {
  contractPath: string | null;
  repoRoot: string;
} {
  let cursor = path.resolve(startDir);
  let contractPath: string | null = null;
  let gitRoot: string | null = null;

  for (let depth = 0; depth < 25; depth++) {
    if (!contractPath) {
      const candidate = path.join(cursor, "twofold.json");
      if (existsSync(candidate)) {
        contractPath = candidate;
      }
    }
    if (existsSync(path.join(cursor, ".git"))) {
      gitRoot = cursor;
      break;
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }

  return {
    contractPath,
    repoRoot: gitRoot ?? path.resolve(startDir),
  };
}

export async function loadWorkspaceContract(cwd: string): Promise<LoadedWorkspaceContract> {
  const { contractPath, repoRoot } = findContractAndRoot(cwd);

  if (!contractPath) {
    return {
      contract: DEFAULT_CONTRACT,
      contractPath: null,
      contractHash: await hashContract(DEFAULT_CONTRACT),
      isDefault: true,
      repoRoot,
    };
  }

  const rawText = readFileSync(contractPath, "utf8");
  const parsed = JSON.parse(rawText) as unknown;
  const contract = parseContract(parsed);

  return {
    contract,
    contractPath,
    contractHash: await hashContract(contract),
    isDefault: false,
    repoRoot,
  };
}
