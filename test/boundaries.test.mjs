import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const srcDir = path.join(rootDir, "src");

function listTsFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry);
    if (statSync(full).isDirectory()) {
      out.push(...listTsFiles(full));
    } else if (entry.endsWith(".ts")) {
      out.push(full);
    }
  }
  return out;
}

function extractImports(content) {
  const specs = [];
  const re = /(?:from|import)\s+["']([^"']+)["']/g;
  let m;
  while ((m = re.exec(content)) !== null) {
    specs.push(m[1]);
  }
  return specs;
}

test("package.json declares zero runtime dependencies", () => {
  const pkg = JSON.parse(readFileSync(path.join(rootDir, "package.json"), "utf8"));
  assert.deepEqual(pkg.dependencies ?? {}, {});
});

test("Tier 0 modules (contract, redact, gate, receipt) have zero node:* or external imports", () => {
  const tier0 = ["contract", "redact", "gate", "receipt"];
  for (const mod of tier0) {
    const files = listTsFiles(path.join(srcDir, mod));
    assert.ok(files.length > 0, `expected files in src/${mod}`);
    for (const file of files) {
      const content = readFileSync(file, "utf8");
      for (const spec of extractImports(content)) {
        assert.ok(
          !spec.startsWith("node:"),
          `Tier 0 module ${path.relative(rootDir, file)} must not import "${spec}"`,
        );
        assert.ok(
          spec.startsWith("."),
          `Tier 0 module ${path.relative(rootDir, file)} must not import external package "${spec}"`,
        );
      }
    }
  }
});

test("Unidirectional internal DAG boundaries are strictly enforced", () => {
  const allowedCrossDeps = {
    contract: new Set([]),
    redact: new Set([]),
    receipt: new Set([]),
    gate: new Set(["contract", "redact"]),
    workspace: new Set(["contract", "gate"]),
    adapters: new Set(["contract", "receipt"]),
  };

  for (const [mod, allowed] of Object.entries(allowedCrossDeps)) {
    const modDir = path.join(srcDir, mod);
    for (const file of listTsFiles(modDir)) {
      const content = readFileSync(file, "utf8");
      for (const spec of extractImports(content)) {
        if (!spec.startsWith(".")) continue;
        const resolved = path.resolve(path.dirname(file), spec.replace(/\.js$/, ".ts"));
        const rel = path.relative(srcDir, resolved).replace(/\\/g, "/");
        const targetMod = rel.split("/")[0];
        if (targetMod === mod) continue;
        assert.ok(
          allowed.has(targetMod),
          `Boundary violation: src/${mod} (${path.basename(file)}) imported src/${targetMod} via "${spec}"`,
        );
      }
    }
  }
});
