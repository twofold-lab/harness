import assert from "node:assert/strict";
import test from "node:test";
import { createRedactor } from "../dist/redact/index.js";

test("detects and redacts high-risk secrets across providers", async () => {
  const redactor = createRedactor();
  const sample = [
    "aws=AKIAIOSFODNN7EXAMPLE",
    "gh=ghp_1234567890abcdef1234567890abcdef1234",
    "pg=postgres://admin:superSecretPass99@db.example.com:5432/prod",
    "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "bearer=Bearer AbCdEf1234567890GhIjKlMnOpQrStUv",
  ].join("\n");

  const res = await redactor.redact(sample);
  assert.ok(res.findings.length >= 5, `expected >=5 findings, got ${res.findings.length}`);
  assert.ok(!res.text.includes("AKIAIOSFODNN7EXAMPLE"));
  assert.ok(!res.text.includes("ghp_1234567890abcdef"));
  assert.ok(!res.text.includes("superSecretPass99"));
  assert.ok(!res.text.includes("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
  assert.ok(res.findings.every((f) => /^[0-9a-f]{64}$/.test(f.fingerprintSha256)));
});

test("supports reversible redaction and exact rehydration", async () => {
  const redactor = createRedactor();
  const input = "Contact alice@example.com using token ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456";
  const res = await redactor.redact(input, { reversible: true });
  assert.ok(res.vaultId);
  assert.notEqual(res.text, input);
  assert.ok(!res.text.includes("alice@example.com"));
  assert.ok(!res.text.includes("ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456"));

  const restored = redactor.rehydrate(res.text, res.vaultId);
  assert.equal(restored, input);
});

test("calibrated entropy detector catches random tokens while ignoring git hashes & identifiers", async () => {
  const redactor = createRedactor({ pii: [] });
  const benign = [
    "commit 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "short 5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
    "file src/product-portfolio-structured-v2.ts",
    "slug order_summary_wave01_pg17",
    "D:/github/harness/.twofold/runs/worktrees/run_mx6e5cn9_xxymj1/test/redact.test.mjs",
  ].join("\n");

  const benignRes = await redactor.redact(benign);
  assert.equal(benignRes.findings.length, 0, `unexpected findings: ${JSON.stringify(benignRes.findings)}`);

  const secretRes = await redactor.redact("raw=8kZ9qL2mX7vP4nR1wT6yB3cF5jH0dG8s");
  assert.equal(secretRes.findings.length, 1);
  assert.equal(secretRes.findings[0].ruleId, "HIGH_ENTROPY_TOKEN");
});

test("scanDiff reports exact file & line numbers on added lines only", async () => {
  const redactor = createRedactor({ pii: [] });
  const diff = [
    "--- a/src/config.ts",
    "+++ b/src/config.ts",
    "@@ -10,4 +10,5 @@",
    " const ok = true;",
    "-const oldKey = 'ghp_OLDREMOVED12345678901234567890';",
    "+const safe = 'hello';",
    "+const leaked = 'AKIAIOSFODNN7EXAMPLE';",
  ].join("\n");

  const findings = await redactor.scanDiff(diff);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, "AWS_KEY");
  assert.equal(findings[0].file, "src/config.ts");
  assert.equal(findings[0].line, 12);
});

test("redactValue recursively scrubs nested objects without leaking plaintext", async () => {
  const redactor = createRedactor({ pii: ["email"] });
  const { value, findings, changed } = await redactor.redactValue({
    CommandLine: "curl -H 'Authorization: Bearer AbCdEf1234567890GhIjKlMnOpQrStUv' https://example.com",
    nested: { owner: "ops@twofold.tech" },
  });
  assert.equal(changed, true);
  assert.equal(findings.length, 2);
  assert.ok(!value.CommandLine.includes("AbCdEf1234567890GhIjKlMnOpQrStUv"));
  assert.equal(value.nested.owner, "[REDACTED:EMAIL_ADDRESS]");
});

test("redacts valid Luhn credit card numbers as CREDIT_CARD while leaving invalid-Luhn 16-digit numbers untouched", async () => {
  const redactor = createRedactor();
  const input = [
    "validDashed=4532-0151-1283-0366",
    "validCompact=4111111111111111",
    "invalidDashed=4532-0151-1283-0367",
    "invalidCompact=4111111111111112",
  ].join("\n");

  const res = await redactor.redact(input);
  assert.equal(res.findings.length, 2);
  assert.ok(res.findings.every((f) => f.ruleId === "CREDIT_CARD"));
  assert.equal(
    res.text,
    [
      "validDashed=[REDACTED:CREDIT_CARD]",
      "validCompact=[REDACTED:CREDIT_CARD]",
      "invalidDashed=4532-0151-1283-0367",
      "invalidCompact=4111111111111112",
    ].join("\n"),
  );
});
