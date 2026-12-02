import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const distDir = path.join(rootDir, "dist");

rmSync(distDir, { recursive: true, force: true });

const tscScript = path.join(rootDir, "node_modules", "typescript", "bin", "tsc");

execFileSync(process.execPath, [tscScript, "-p", path.join(rootDir, "tsconfig.json")], {
  cwd: rootDir,
  stdio: "inherit",
});

// Single-file zero-dependency CJS hook shim for <25ms synchronous Antigravity hook execution
// Works identically under `cmd /c` on Windows and `sh -c` on Unix.
await build({
  entryPoints: [path.join(rootDir, "src", "hook", "entry.ts")],
  outfile: path.join(distDir, "hook-entry.cjs"),
  bundle: true,
  platform: "node",
  format: "cjs",
  target: "node22",
  minifySyntax: true,
  sourcemap: false,
});

const cliEntry = path.join(distDir, "cli", "index.js");
if (existsSync(cliEntry) && process.platform !== "win32") {
  chmodSync(cliEntry, 0o755);
}
