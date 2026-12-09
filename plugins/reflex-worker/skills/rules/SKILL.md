---
name: rules
description: Inspect, approve, or disable local APUS Reflex Worker project preference rules stored in ~/.config/apus-reflex/rules.json.
disable-model-invocation: true
---

# Manage Reflex Preference Rules

Use this skill when the user wants to list proposed or active preference rules, approve a rule for 4-gate auto-answering, or disable/revoke an existing rule.

## Procedure

1. Determine the requested action:
   - `list`: inspect all rules (`proposed`, `active`, `degraded_to_advise`, `disabled`).
   - `approve`: promote a `proposed` or `degraded_to_advise` rule by `rule_id` to `active`.
   - `disable`: revoke an `active` or `proposed` rule by `rule_id`.
2. Call the `reflex_rules` MCP tool (`action` plus `rule_id` when approving or disabling).
3. If MCP is unavailable, run `${CLAUDE_PLUGIN_ROOT}/scripts/cli.py rules <list|approve|disable> [--id <rule_id>]`.
4. Present a compact table showing `id`, `status`, `preferred_option_id`, `evidence_count`, and the target `question`. Remind the user that a single human override automatically degrades an `active` rule back to `degraded_to_advise`.
