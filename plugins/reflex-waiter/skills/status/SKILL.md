---
name: status
description: Check APUS Reflex Waiter multi-session radar, daemon health, active task cards, verification receipts, rules, and open notifications.
disable-model-invocation: true
---

# Reflex Waiter Status Radar

Use this skill when the user asks what coding sessions Reflex Waiter is monitoring, which verification receipts have passed, whether any alerts are open, or whether `reflexd` and `APUS_Reflex2.2` credentials are healthy.

## Procedure

1. Call the `reflex_status` MCP tool to fetch active sessions, task cards, verified checks, rules, and open deduplicated notifications.
2. If the user asks for health diagnostics or if `reflex_status` reports an error, run `${CLAUDE_PLUGIN_ROOT}/scripts/cli.py doctor` to verify daemon liveness and private `0600` credential configuration (never display token values).
3. Summarize the sessions concisely: host (`claude_code` / `codex`), mode, edited files count, verified vs. expected checks, open alerts, and whether any session is nested under `APUS_REFLEX_MANAGED_BY=dsh`.
