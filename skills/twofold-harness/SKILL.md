---
name: twofold-harness
description: Inspect, initialize, check, and verify Twofold Harness contracts (twofold.json), secret/scope audits, and SHA-256 hash-chained run receipts. Use when setting up deterministic guardrails for a repo, troubleshooting a Twofold PreToolUse deny/ask decision, auditing a diff for leaked secrets, or verifying a Run Receipt.
---

# Twofold Harness Skill

Use this skill to work with `@twofold-lab/harness` (`twofold`) contracts, checks, and receipts.

## Commands

- **Initialize a repo contract**: `twofold init` (detects `package.json` verification scripts and creates `twofold.json`).
- **Audit current diff & scope**: `twofold check` (supports `--format json`, `--format sarif`, `--file <path>`, `--stdin`).
- **Verify a Run Receipt offline**: `twofold verify <path/to/receipt.json>` (recomputes canonical `receiptHash` and walks the entire SHA-256 `audit.jsonl` chain from `GENESIS_HASH`).
- **Check environment & hook latency**: `twofold doctor` (checks Node >=22, Git, `agy` CLI version, contract validity, and cold-spawn hook latency).
- **Run an isolated worktree task**: `twofold run --task "<prompt>"` (spawns isolated `git worktree`, runs warm `agy stream-json`, runs independent verification gates, and emits `receipt.json` + `summary.md`).

## Handling Policy Blocks

1. If a `PreToolUse` hook returns `deny` for `HARNESS_IMMUTABLE_PATH` or `SCOPE_OUT_OF_BOUNDS`, stop and report the exact blocked path and rule to the user.
2. If a `PreToolUse` hook returns `force_ask` for `TAINT_TO_SINK`, an external read (`search_web`, `read_url_content`, or MCP read) tainted the session; let the user explicitly review and approve the command or write.
3. Never attempt to disable or overwrite `.agents/hooks.json` or `twofold.json` to bypass a gate.
