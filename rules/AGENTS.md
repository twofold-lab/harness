# Twofold Harness Operating Contract

This workspace is governed by **Twofold Harness**, a deterministic policy and verification layer running outside model context.

- Respect the repository's `twofold.json` write/read scope, command allow/ask/deny lists, and verification gates.
- Do not attempt to edit immutable harness files (`twofold.json`, `.agents/hooks.json`, `hooks.json`, `.twofold/**`, `.git/hooks/**`); `PreToolUse` denies those mutations deterministically.
- Never embed raw API keys, private keys, JWTs, or database credentials in file edits or shell commands.
- When `PreToolUse` denies or rewrites an action, explain the policy rule to the user rather than attempting to circumvent it.
- Before concluding a task with workspace edits, ensure all commands in `twofold.json` `verify` pass cleanly.
