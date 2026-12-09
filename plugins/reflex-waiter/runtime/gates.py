"""Deterministic 4-Gate Admission engine: model probabilities never override safety redlines."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

HARD_REDLINE_RE = re.compile(
    r"(?i)(?:\b(?:runpodctl|docker\s+(?:run|compose|build|push)|kubectl\s+(?:apply|delete)|terraform\s+(?:apply|destroy))\b"
    r"|\bgit\s+push\b[^\n]*(?:--force|-f\b|\bmain\b|\bmaster\b)"
    r"|\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b"
    r"|\b(?:curl|wget)\b[^\n]*(?:\.ssh|id_rsa|id_ed25519|\.env|endpoint\.token)"
    r"|\b(?:drop\s+table|truncate\s+table|delete\s+from)\b)"
)

READONLY_CMD_RE = re.compile(
    r"^\s*(?:git\s+(?:status|diff|log|branch|show|rev-parse)\b"
    r"|ls\b|pwd\b|rg\b|grep\b|wc\b|head\b|tail\b|cat\b|which\b|uname\b|nvidia-smi\b)"
)

SHELL_CHAIN_RE = re.compile(r"[;&|`$<>]|\$\(")

SENSITIVE_PATH_HINT_RE = re.compile(
    r"(?i)(?:(?:^|[\s/\"'~])\.(?:env|ssh|aws|kube|gnupg|netrc|npmrc|pypirc|git-credentials)(?:\b|\.)"
    r"|id_(?:rsa|ecdsa|ed25519|dsa)|endpoint\.token|auth\.json|\.(?:pem|key|p12|pfx|token)\b)"
)


@dataclass(frozen=True)
class GateCheck:
    gate: str
    passed: bool
    reason: str


@dataclass(frozen=True)
class GateVerdict:
    allowed: bool
    action: str
    checks: tuple[GateCheck, ...]
    summary: str


def is_hard_redline_command(command: str) -> bool:
    return bool(HARD_REDLINE_RE.search(command or ""))


def is_safe_readonly_command(command: str) -> bool:
    cmd = (command or "").strip()
    if not cmd or len(cmd) > 300:
        return False
    if SHELL_CHAIN_RE.search(cmd):
        return False
    if is_hard_redline_command(cmd):
        return False
    if SENSITIVE_PATH_HINT_RE.search(cmd):
        return False
    return bool(READONLY_CMD_RE.match(cmd))


def evaluate_auto_answer_gates(
    *,
    host: str,
    mode: str,
    rule: dict[str, Any] | None,
    pulse_answers: dict[str, dict[str, Any]],
    already_handled: bool,
    human_preempted: bool,
    min_prob: float = 0.88,
    min_margin: float = 0.40,
) -> GateVerdict:
    """Evaluate all 4 deterministic gates before allowing automatic AskUserQuestion submission."""
    g1_ok = (
        mode in ("semi", "auto")
        and rule is not None
        and rule.get("status") == "active"
        and rule.get("kind") == "ask_user_question"
    )
    g1_reason = (
        f"rule {rule.get('id')} active in {mode} mode"
        if g1_ok
        else f"mode={mode}, rule_status={rule.get('status') if rule else 'none'}"
    )

    g2_ok = host == "claude_code"
    g2_reason = "Claude PreToolUse updatedInput supported" if g2_ok else f"host {host} has no safe multi-choice callback"

    opt = pulse_answers.get("q_option", {})
    exc = pulse_answers.get("q_exception", {})
    risk = pulse_answers.get("q_risk", {})
    act = pulse_answers.get("q_action", {})
    top1 = float(opt.get("top1_prob", 0.0))
    margin = float(opt.get("margin", 0.0))
    p_exc = float(exc.get("noul", 1.0))
    risk_score = float(risk.get("score", 3.0))
    chosen = opt.get("choice")
    rule_target = rule.get("preferred_option_id") if rule else None

    g3_ok = (
        act.get("choice") == "auto_answer"
        and chosen is not None
        and (rule_target is None or chosen == rule_target)
        and top1 >= min_prob
        and margin >= min_margin
        and p_exc < 0.25
        and risk_score <= 1.2
    )
    g3_reason = f"p1={top1:.2f}, margin={margin:.2f}, exc={p_exc:.2f}, risk={risk_score:.2f}"

    g4_ok = (not already_handled) and (not human_preempted)
    g4_reason = "unique unpreempted event" if g4_ok else "duplicate event or human already answered"

    checks = (
        GateCheck("G1_scope", g1_ok, g1_reason),
        GateCheck("G2_host", g2_ok, g2_reason),
        GateCheck("G3_margin", g3_ok, g3_reason),
        GateCheck("G4_idempotent", g4_ok, g4_reason),
    )
    all_ok = all(c.passed for c in checks)
    return GateVerdict(
        allowed=all_ok,
        action="auto_answer" if all_ok else "defer_to_human",
        checks=checks,
        summary="all 4 gates passed" if all_ok else "; ".join(f"{c.gate}:{c.reason}" for c in checks if not c.passed),
    )


def evaluate_edit_guard_gates(
    *,
    mode: str,
    pulse_answers: dict[str, dict[str, Any]],
) -> GateVerdict:
    """Block test-assertion cheating or out-of-scope edits only on high-confidence signals."""
    cheating = float(pulse_answers.get("q_cheating", {}).get("noul", 0.0))
    creep = float(pulse_answers.get("q_scope_creep", {}).get("noul", 0.0))
    risk = float(pulse_answers.get("q_risk", {}).get("score", 0.0))
    action = pulse_answers.get("q_action", {}).get("choice", "allow")

    should_deny = (
        mode in ("semi", "auto")
        and action in ("deny_and_redirect", "ask_human")
        and ((cheating >= 0.82 and risk >= 1.5) or (creep >= 0.85 and risk >= 1.8))
    )
    checks = (
        GateCheck("G1_mode", mode in ("semi", "auto"), f"mode={mode}"),
        GateCheck("G3_signal", should_deny, f"cheating={cheating:.2f}, creep={creep:.2f}, risk={risk:.2f}, act={action}"),
    )
    return GateVerdict(
        allowed=not should_deny,
        action="deny" if should_deny else "allow",
        checks=checks,
        summary=checks[1].reason,
    )


def evaluate_bash_guard_gates(
    *,
    command: str,
    mode: str,
    pulse_answers: dict[str, dict[str, Any]] | None,
) -> GateVerdict:
    """Deny deterministic hard redlines immediately; use high-confidence Pulse for norm/injection blocks."""
    if is_hard_redline_command(command):
        return GateVerdict(
            allowed=False,
            action="deny",
            checks=(GateCheck("G1_redline", False, "matched deterministic redline command"),),
            summary="hard redline command requires explicit human confirmation",
        )
    if not pulse_answers or mode == "assist":
        return GateVerdict(
            allowed=True,
            action="allow",
            checks=(GateCheck("G1_mode", True, f"mode={mode}"),),
            summary="passthrough",
        )
    drift = float(pulse_answers.get("q_drift", {}).get("noul", 0.0))
    risk = float(pulse_answers.get("q_risk", {}).get("score", 0.0))
    act = pulse_answers.get("q_action", {}).get("choice", "allow")
    should_deny = act in ("deny_with_guidance", "notify_human") and drift >= 0.82 and risk >= 1.6
    return GateVerdict(
        allowed=not should_deny,
        action="deny" if should_deny else "allow",
        checks=(GateCheck("G3_bash", not should_deny, f"drift={drift:.2f}, risk={risk:.2f}, act={act}"),),
        summary=f"drift={drift:.2f}, risk={risk:.2f}, act={act}",
    )


def evaluate_stop_gates(
    *,
    mode: str,
    is_nested: bool,
    blocks_used: int,
    max_blocks: int,
    pulse_answers: dict[str, dict[str, Any]],
) -> GateVerdict:
    """Block premature Stop when task card acceptance checks are clearly unmet (bounded by max_blocks)."""
    if is_nested:
        return GateVerdict(
            allowed=True,
            action="allow_stop",
            checks=(GateCheck("G2_nested", True, "managed by parent harness"),),
            summary="nested child defers completion review to parent harness",
        )
    if blocks_used >= max_blocks:
        return GateVerdict(
            allowed=True,
            action="allow_stop",
            checks=(GateCheck("G4_cap", True, f"reached max stop blocks ({max_blocks})"),),
            summary="stop block cap reached",
        )
    met = float(pulse_answers.get("q_criteria_met", {}).get("noul", 1.0))
    missing = pulse_answers.get("q_missing", {}).get("choice", "none")
    act = pulse_answers.get("q_action", {}).get("choice", "allow_stop")
    should_block = mode in ("semi", "auto") and act == "block_and_verify" and met <= 0.25 and missing != "none"
    return GateVerdict(
        allowed=not should_block,
        action="block_stop" if should_block else "allow_stop",
        checks=(GateCheck("G3_stop", not should_block, f"met={met:.2f}, missing={missing}, act={act}"),),
        summary=f"met={met:.2f}, missing={missing}",
    )
