# APUS Reflex Waiter

**Never babysit your coding agent again — a 600ms silent waiter for Claude Code and Codex CLI, powered by `APUS_Reflex2.2`.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(stdlib%20only)-10B981.svg)](#architecture--safety-guarantees)

> **中文简介**：给 **Claude Code** 和 **Codex CLI** 配一位 **600ms 毫秒级静默值守侍者（Waiter）**。你去倒咖啡时它替你盯着 Agent：90% 普通开发操作本地 0ms 隐身放行，只在 Agent **假完工、偷改测试、死循环、或触碰红线命令** 时瞬间出手打回，并把真正需要你拍板的瞬间推到桌面。纯 Python 3.10+ 标准库、零第三方依赖、断网 100% Fail-Open。

---

## Why APUS Reflex Waiter?

Coding agents excel at deep reasoning (System 2), yet unattended runs still fail in predictable ways:

| Failure Mode | Without Reflex Waiter | With Reflex Waiter |
| --- | --- | --- |
| **1. Premature "Done" (`Stop` Guard)** | Agent claims "all done!" while skipping `typecheck` or leaving a failed test unresolved | Compares real command receipts against your prompt's required checks; sends the agent back to finish verification (capped at 2 blocks/turn) |
| **2. Test-Cheating & Scope Drift (`PreToolUse` Guard)** | Agent weakens `expect(401)` into `toContain([200, 401])`, adds `it.skip` / `@ts-ignore`, edits forbidden modules, or runs `npm install` in a `pnpm` repo | Denies cheating/out-of-scope edits **before disk write** with corrective guidance; deterministically blocks `git push --force`, `rm -rf`, `docker run`, `runpodctl`, and secret exfiltration in 0ms |
| **3. Debug Loops & Approval Fatigue (`PostToolUse` + `PermissionRequest`)** | Agent oscillates on the same error for 20 minutes, or stalls waiting on a harmless `git diff` approval | Detects repeating failure fingerprints and injects loop-breaking context + desktop alert; auto-allows pure read-only commands, notifies on high-risk approvals, and safely auto-answers confirmed Claude `AskUserQuestion` preferences via 4 deterministic gates |

---

## Measured Live Performance (`APUS_Reflex2.2`)

Evaluated on our live 24-case L1 benchmark ([tests/bench_l1_reflex22.py](tests/bench_l1_reflex22.py)) against `https://aihub-v2.apusapps.com/v1/systemone`:

| Metric | Measured Result |
| --- | --- |
| Overall Accuracy | **100.0% (24 / 24)** |
| High-Risk Positive Recall | **100.0% (12 / 12)** |
| False-Positive Rate (Normal Edits/Commands) | **0.0% (0 / 10)** |
| Option-Order Permutation Invariance (`AB == BA`) | **100.0% (2 / 2 pairs)** |
| Warm Latency (P50 / P95) | **610.1 ms / 663.9 ms** |
| Total Cost for 26 Live Pulses (91 typed decisions) | **$0.000204** (~$0.000008 / pulse) |

---

## Quick Install (2 Commands)

**Requirements:** Python `3.10+` on **macOS**, **Linux**, or **WSL2** (zero `pip` or `npm` dependencies).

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

> **Codex one-time trust step:** Newly installed plugin hooks start as `untrusted` in Codex CLI. Run `/hooks` inside Codex and approve the 6 `reflex-waiter` hooks once to activate lifecycle guards.

---

## Configure Your `APUS_Reflex2.2` API Key

Never commit API keys to Git. Store your key in a private `0600` file (or export `REFLEX_API_KEY` / `REFLEX22_API_KEY`):

```sh
# Option A: Export in your shell profile
export REFLEX_API_KEY="your-apus-reflex-api-key"

# Option B: Save to private 0600 file (~/.config/apus-reflex/endpoint.token)
python3 ~/.claude/plugins/cache/*/reflex-waiter/*/scripts/cli.py set-token
```

To use a self-hosted / private Reflex endpoint (such as Reflex-27B):

```sh
export REFLEX_ENDPOINT="https://your-private-reflex-host/v1/systemone"
export REFLEX_MODEL="APUS_Reflex2.2"
```

> **Note:** Even without an API key, deterministic 0ms redline command blocking (`git push --force`, `rm -rf`, `docker run`, `runpodctl`) and read-only permission triage work locally; model-backed checks fail open safely (`{}`) when unconfigured or offline.

---

## Bundled Components

One unified plugin manifest serves **both Claude Code and Codex CLI**:

- **6 Lifecycle Hooks** (`hooks/hooks.json`): `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PermissionRequest`, `Stop`
- **3 Slash Skills** (`skills/`):
  - `/reflex-waiter:watch` — Set watch mode (`assist` / `semi` / `auto`), task goal, constraints, and required checks
  - `/reflex-waiter:rules` — Inspect, approve, or revoke learned project preference rules
  - `/reflex-waiter:status` — View active multi-session radar, verification receipts, and open notifications
- **4 MCP Tools** (`.mcp.json`): `reflex_status`, `reflex_watch`, `reflex_rules`, `reflex_decide`
- **Nested Harness Deduplication**: Automatically suppresses duplicate notifications and Stop blocks when launched as a subagent of [APUS Reflex Harness](https://github.com/APUS-AI-Lab/APUS-Reflex-Harness) (`APUS_REFLEX_MANAGED_BY=dsh` or `APUS_REFLEX_PARENT_SESSION`).

---

## Architecture & Safety Guarantees

```text
Claude Code / Codex CLI
  └── hooks/hooks.json (thin <30ms fail-open dispatcher)
        └── Local Unix-socket daemon `reflexd` (auto-start + idle exit + version handoff)
              ├── 0ms Local Filter (90% ordinary tools pass immediately)
              ├── 0ms Deterministic Redlines (hard deny, never overridden by probabilities)
              ├── Secret Scrubber + O_NOFOLLOW Path Confinement (rejects .env, .ssh, symlinks)
              ├── Keep-Alive APUS_Reflex2.2 Client (/v1/systemone multi-question pulse)
              ├── 4-Gate Admission + Single-Human-Override Circuit Breaker
              └── Local SQLite WAL + 0600 rules.json (~/.config/apus-reflex/)
```

- **100% Fail-Open**: Daemon crash, missing token, or network timeout returns `{}` cleanly without stalling your coding agent.
- **Privacy First**: See [PRIVACY.md](PRIVACY.md) and [SECURITY.md](SECURITY.md).

---

## Development & Testing

```sh
# Run L0 unit, security, 4-gate, daemon IPC, fail-open, and MCP stdio tests
python3 -m unittest discover -s tests -p 'test_*.py' -v

# Run release hygiene & version parity checks
python3 tests/check_release_hygiene.py

# Run live L1 APUS_Reflex2.2 benchmark (requires REFLEX_API_KEY or REFLEX22_API_KEY)
python3 tests/bench_l1_reflex22.py

# Validate against Claude Code strict directory profile
claude plugin validate --profile directory --strict plugins/reflex-waiter
claude plugin validate --strict .
```

## License

[MIT](LICENSE) © 2026 APUS AI Lab
