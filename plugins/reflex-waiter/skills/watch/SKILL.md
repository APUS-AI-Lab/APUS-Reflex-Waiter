---
name: watch
description: Configure APUS Reflex Waiter watch mode (assist, semi, auto), task card goal, constraints, and expected verification checks for the current coding session.
disable-model-invocation: true
---

# Configure Reflex Waiter Watch Mode

Use this skill when the user wants to enable, tune, or inspect Reflex Waiter supervision for the current coding session.

## Procedure

1. Parse the user's requested mode (`assist`, `semi`, or `auto`), explicit goal, `"do not modify"` constraints, and required verification checks (such as `test`, `typecheck`, `lint`, `build`). Default to `semi` if omitted.
2. Call the `reflex_watch` MCP tool with the parsed arguments:
   - `mode`: `"assist"` (observe & notify only), `"semi"` (block hard redlines, test-cheating, premature stops, and auto-allow safe readonly checks), or `"auto"` (also auto-answer confirmed 4-gate fixed preferences in Claude Code).
   - `goal`: concise task objective.
   - `constraints`: list of explicit boundaries the agent must preserve.
   - `expected_checks`: list of checks that must pass before `Stop` is allowed.
3. If the MCP tool is unavailable in the current shell, fall back to running `${CLAUDE_PLUGIN_ROOT}/scripts/cli.py watch --mode <mode> --goal "<goal>" --constraint "..." --check "..."`.
4. Confirm the active mode, constraints, and required checks back to the user in 2–4 concise lines. Never echo API keys or private tokens.
