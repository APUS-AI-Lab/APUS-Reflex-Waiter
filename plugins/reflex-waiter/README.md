# APUS Reflex Waiter

APUS Reflex Waiter is a 600ms silent dual-host System-1 waiter plugin for **Claude Code** and **Codex CLI**, powered by `APUS_Reflex2.2` (`/v1/systemone`) and backed by a zero-dependency Python 3.10+ local daemon (`reflexd`).

## Capabilities

- **Stop Verification Guard**: Tracks edited files, explicit task constraints, and command receipts, blocking premature completion when required `test`, `typecheck`, `lint`, or `build` checks are missing (bounded to at most 2 stop blocks per turn).
- **PreToolUse Anti-Cheat & Redline Guard**: Blocks deterministic hard redlines (`docker run`, `runpodctl`, `git push --force`, `rm -rf`, secret exfiltration) in under 1 ms locally, and runs `APUS_Reflex2.2` Reflex Pulses on sensitive edits or shell commands to stop test-assertion weakening and package-manager drift.
- **PostToolUse Loop Breaker**: Detects repeating error fingerprints across consecutive failures and injects course-correction context plus a deduplicated desktop alert (macOS and Linux).
- **Permission Triage & 4-Gate Preference Auto-Answer**: Auto-allows pure read-only commands in `semi`/`auto` mode, notifies the user for high-risk approvals, and safely auto-answers confirmed fixed preferences in Claude Code `AskUserQuestion` only when all four deterministic gates pass (with automatic single-override circuit breaking).
- **Nested Harness Deduplication**: Automatically suppresses duplicate notifications and Stop blocks when invoked as a child subagent of APUS Reflex Harness (`APUS_REFLEX_MANAGED_BY=dsh` or `APUS_REFLEX_PARENT_SESSION`).
- **Fail-Open Design**: If credentials are missing, the endpoint times out, or `reflexd` is unavailable, every hook fails open to `{}` without stalling the host agent.

## Installation

### Claude Code

```sh
claude plugin marketplace add APUS-AI-Lab/APUS-Reflex-Waiter
claude plugin install reflex-waiter@apus-reflex
```

### Codex CLI

```sh
codex plugin marketplace add APUS-AI-Lab/APUS-Reflex-Waiter
codex plugin add reflex-waiter@apus-reflex
```

In Codex CLI, newly installed plugin hooks start in `untrusted` state. Open `/hooks` inside Codex and approve the `reflex-waiter` hooks once so lifecycle interception activates.

## Credentials

Store your `APUS_Reflex2.2` Bearer token in a private `0600` file outside Git (or export `REFLEX_API_KEY` / `REFLEX22_API_KEY`):

```sh
python3 scripts/cli.py set-token
python3 scripts/cli.py doctor
```

Group- or world-readable token files are rejected automatically. All payloads sent to `https://aihub-v2.apusapps.com/v1/systemone` are scrubbed for credentials and private keys before transmission.
