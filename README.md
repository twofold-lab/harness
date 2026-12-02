# Twofold Harness (`@twofold-lab/harness`)

**The coding agent is stochastic; the harness must be deterministic.**

Twofold Harness is an open-source, zero-runtime-dependency **meta-harness primitive** targeting **Google Antigravity (`agy`)** first (with a clean `AgentAdapter` seam for additional coding agents). It wraps your agent loop in deterministic repo contracts (`twofold.json`), secret/PII redaction, taint-to-sink enforcement, isolated git worktrees, independent post-run verification, and cryptographically hash-chained **Run Receipts**.

## Two Modes, One Deterministic Core

1. **Mode A — Native Antigravity Plugin (`plugin.json` + `hooks.json`)**  
   Enforces `twofold.json` live across Antigravity App, IDE, and CLI via all lifecycle hooks (`SessionStart`, `PreToolUse` with argument `overwrite`, `PostToolUse`, `PreInvocation`, and loop-safe `Stop`), powered by a pre-bundled single-file CJS hook shim (`dist/hook-entry.cjs`).
2. **Mode B — Outer Conductor (`twofold run`)**  
   Creates an isolated `git worktree`, stages ephemeral `.agents/hooks.json`, drives a warm `agy --input-format stream-json --output-format stream-json` process, runs independent out-of-process verification gates (`scope`, diff secret scan, repo checks/tests/builds) with bounded retries, and emits a SHA-256 verified `receipt.json`, `audit.jsonl`, and PR-ready `summary.md`.

## Breakout-Ready Architecture

All Tier 0 primitives have **zero runtime npm dependencies**, **zero `node:*` imports**, and use standard **Web Crypto (`crypto.subtle`)** so they run identically on Node, Cloudflare Workers, Vercel Edge, Bun, and Deno — and can be broken out into standalone `@twofold-lab/*` packages without API breakage:

- `@twofold-lab/harness/contract` — `twofold.json` schema, validation, canonical hashing
- `@twofold-lab/harness/redact` — secret, PII, Shannon-entropy, diff scanner & reversible vault
- `@twofold-lab/harness/gate` — `Deny > Ask > Allow` policy engine, path globs, Windows/POSIX command analysis, taint-to-sink, budgets
- `@twofold-lab/harness/receipt` — canonical-JSON SHA-256 hash-chained `AuditEntry`, `RunReceipt`, offline verifier, PR Markdown & SARIF 2.1.0 formatters
- `@twofold-lab/harness/adapters` — `AgentAdapter` interface + `AntigravityAdapter` (`stream-json`)

## Quick Start

```sh
pnpm install
pnpm run check
pnpm test
node ./dist/cli/index.js doctor
```

Validate the bundled Antigravity plugin strictly with the official CLI:

```sh
agy plugin validate . --strict --json
```

## CLI Commands

```sh
twofold init                     # Scaffold twofold.json for the current repository
twofold check [--format sarif]   # Scan working diff or file for secrets & scope violations
twofold verify <receipt.json>    # Offline cryptographic check of receiptHash + audit.jsonl chain
twofold doctor                   # Check Node, Git, agy CLI, contract & cold hook spawn latency
twofold run --task "<prompt>"    # Run Antigravity in an isolated git worktree with verification
```

## License

MIT — © 2026 Twofold
