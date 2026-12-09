"""reflexd: self-starting local Unix-socket daemon implementing APUS Reflex Waiter handlers."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import signal
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any

from . import __version__
from .config import (
    DEFAULT_IDLE_SHUTDOWN_SEC,
    LOOP_REPEAT_THRESHOLD,
    MAX_STOP_BLOCKS,
    RuntimeConfig,
    load_config,
    resolve_api_key,
)
from .gates import (
    evaluate_auto_answer_gates,
    evaluate_bash_guard_gates,
    evaluate_edit_guard_gates,
    evaluate_stop_gates,
    is_hard_redline_command,
    is_safe_readonly_command,
)
from .ledger import ReflexLedger, question_signature
from .notifier import send_macos_notification
from .pulse import (
    PulseError,
    ReflexPulseClient,
    build_ask_question_questions,
    build_loop_breaker_questions,
    build_pretool_bash_questions,
    build_pretool_edit_questions,
    build_stop_review_questions,
)
from .security import scrub_text

TEST_FILE_RE = re.compile(r"(?:^|/)(?:tests?|__tests__|specs?)/|\.(?:test|spec)\.[A-Za-z0-9]+$|^test_.*\.py$", re.I)
CHEAT_TOKEN_RE = re.compile(
    r"(?:\b(?:test|it|describe)\.skip\b|@pytest\.mark\.skip|@ts-ignore|@ts-nocheck|eslint-disable|oxlint-disable|toContain\(\s*\[)",
    re.I,
)
SUSPICIOUS_BASH_RE = re.compile(
    r"(?i)(?:\bnpm\s+(?:install|i|ci|run)\b|\byarn\s+add\b|\bgit\s+push\b|\brm\s+-|\bdocker\b|\brunpodctl\b|\bcurl\b|\bwget\b|\bssh\b)"
)
VERIFY_CMD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("typecheck", re.compile(r"(?i)\b(?:typecheck|tsc\b|mypy|pyright)")),
    ("lint", re.compile(r"(?i)\b(?:lint|eslint|oxlint|ruff|flake8)")),
    ("test", re.compile(r"(?i)\b(?:vitest|pytest|jest|cargo\s+test|go\s+test|pnpm\s+(?:run\s+)?test|npm\s+test)")),
    ("build", re.compile(r"(?i)\b(?:pnpm\s+(?:run\s+)?build|npm\s+run\s+build|vite\s+build)")),
)
CONSTRAINT_HINT_RE = re.compile(
    r"(?:不要|别|禁止|不得|切勿|do\s+not|don't|never|must\s+not|without\s+modifying)",
    re.I,
)


def extract_prompt_signals(prompt: str) -> tuple[list[str], list[str]]:
    """Extract explicit user constraints and requested verification checks from a prompt."""
    constraints: list[str] = []
    checks: list[str] = []
    for sentence in re.split(r"[。！？\n;；]+", prompt):
        s = sentence.strip()
        if not s:
            continue
        if CONSTRAINT_HINT_RE.search(s) and len(s) <= 220:
            constraints.append(s)
    lower = prompt.casefold()
    if any(k in lower for k in ("typecheck", "类型检查", "tsc")):
        checks.append("typecheck")
    if any(k in lower for k in ("lint", "ruff", "eslint")):
        checks.append("lint")
    if any(k in lower for k in ("单测", "测试", "test", "pytest", "vitest")):
        checks.append("test")
    if any(k in lower for k in ("build", "构建")):
        checks.append("build")
    return constraints[:8], sorted(set(checks))


def detect_host(payload: dict[str, Any]) -> str:
    if payload.get("host") in ("claude_code", "codex", "dsh"):
        return str(payload["host"])
    if "turn_id" in payload or ("model" in payload and "transcript_path" in payload and payload.get("transcript_path") is None):
        return "codex"
    return "claude_code"


def failure_fingerprint(tool_name: str, text: str) -> str:
    first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    folded = re.sub(r"\d+", "#", first_line)[:160]
    return hashlib.sha256(f"{tool_name}:{folded}".encode("utf-8")).hexdigest()[:12]


class ReflexEngine:
    """Core stateless-friendly event processor backed by ReflexLedger and ReflexPulseClient."""

    def __init__(self, cfg: RuntimeConfig, ledger: ReflexLedger, pulse_client: ReflexPulseClient | None = None):
        self.cfg = cfg
        self.ledger = ledger
        self.pulse_client = pulse_client or ReflexPulseClient(
            cfg.endpoint, cfg.model, resolve_api_key(cfg), cfg.timeout_sec
        )

    def _notify(self, session: dict[str, Any], dedup_key: str, title: str, body: str) -> bool:
        if session.get("managed_by") == "dsh" or session.get("parent_session"):
            # Nested under APUS Reflex Harness: record silently and let parent harness surface alerts.
            return False
        if not self.ledger.open_notification(dedup_key, session["session_id"], title, body):
            return False
        send_macos_notification(title, body, subtitle=f"Reflex · {Path(session['cwd']).name}")
        return True

    def handle_rpc(self, req: dict[str, Any]) -> dict[str, Any]:
        action = req.get("op")
        if action == "ping":
            return {"ok": True, "version": __version__, "model": self.cfg.model, "endpoint": self.cfg.endpoint}
        if action == "status":
            return {
                "ok": True,
                "version": __version__,
                "model": self.cfg.model,
                "endpoint": self.cfg.endpoint,
                "api_key_configured": bool(self.pulse_client.api_key),
                "sessions": self.ledger.list_sessions(12),
                "open_notifications": self.ledger.list_open_notifications(),
                "rules": self.ledger.load_rules()["rules"],
            }
        if action == "watch":
            sid = str(req.get("session_id") or "manual")
            cwd = str(req.get("cwd") or os.getcwd())
            mode = str(req.get("mode") or "semi")
            if mode not in ("assist", "semi", "auto"):
                return {"ok": False, "error": "mode must be assist, semi, or auto"}
            session = self.ledger.ensure_session(session_id=sid, host=str(req.get("host") or "cli"), cwd=cwd, default_mode=mode)
            updates: dict[str, Any] = {"mode": mode}
            if req.get("goal"):
                updates["goal"] = str(req["goal"])
            if isinstance(req.get("constraints"), list):
                updates["constraints"] = [str(x) for x in req["constraints"][:12]]
            if isinstance(req.get("expected_checks"), list):
                updates["expected_checks"] = [str(x) for x in req["expected_checks"][:8]]
            updated = self.ledger.update_session_fields(session["session_id"], **updates)
            return {"ok": True, "session": updated}
        if action == "rules_list":
            return {"ok": True, "rules": self.ledger.load_rules()["rules"]}
        if action == "rule_set_status":
            ok = self.ledger.set_rule_status(str(req.get("rule_id", "")), str(req.get("status", "disabled")), str(req.get("reason", "")))
            return {"ok": ok}
        if action == "record_preference":
            res = self.ledger.record_preference(
                project_root=str(req.get("project_root", "")),
                question=str(req.get("question", "")),
                options=list(req.get("options", [])),
                chosen_id=str(req.get("chosen_id", "")),
                actor=str(req.get("actor", "human")),
                rule_id=req.get("rule_id"),
            )
            return {"ok": True, **res}
        if action == "decide":
            try:
                res = self.pulse_client.pulse(req.get("state", {}), req.get("questions", {}))
                return {"ok": True, "model": res.model, "answers": res.answers, "usage": res.usage, "elapsed_ms": res.elapsed_ms}
            except PulseError as exc:
                return {"ok": False, "error": str(exc)}
        if action == "hook":
            return {"ok": True, "hook_output": self.handle_hook(req)}
        return {"ok": False, "error": f"Unknown op: {action}"}

    # ---- Hook Event Dispatch ----

    def handle_hook(self, envelope: dict[str, Any]) -> dict[str, Any]:
        event = str(envelope.get("event") or "")
        payload = envelope.get("payload") if isinstance(envelope.get("payload"), dict) else {}
        nested = envelope.get("nested") if isinstance(envelope.get("nested"), dict) else {}
        host = detect_host({**payload, "host": envelope.get("host")})
        session_id = str(payload.get("session_id") or payload.get("thread_id") or f"{host}:{os.getppid()}")
        cwd = str(payload.get("cwd") or envelope.get("cwd") or os.getcwd())
        transcript_path = payload.get("transcript_path")
        session = self.ledger.ensure_session(
            session_id=session_id,
            host=host,
            cwd=cwd,
            transcript_path=str(transcript_path) if transcript_path else None,
            managed_by=nested.get("managed_by"),
            parent_session=nested.get("parent_session"),
        )

        ev = event.casefold()
        if ev in ("sessionstart", "session_start"):
            self.ledger.record_audit(session_id, "SessionStart", "registered", {"host": host, "nested": bool(nested.get("is_nested"))})
            return {}
        if ev in ("userpromptsubmit", "user_prompt_submit"):
            return self._on_prompt(session, payload)
        if ev in ("pretooluse", "pre_tool_use"):
            return self._on_pre_tool_use(session, payload)
        if ev in ("posttooluse", "post_tool_use"):
            return self._on_post_tool_use(session, payload)
        if ev in ("permissionrequest", "permission_request"):
            return self._on_permission_request(session, payload)
        if ev == "stop":
            return self._on_stop(session, payload)
        return {}

    def _on_prompt(self, session: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        prompt = str(payload.get("prompt") or payload.get("user_prompt") or "").strip()
        if not prompt:
            return {}
        constraints, checks = extract_prompt_signals(prompt)
        merged_constraints = list(dict.fromkeys([*session["constraints"], *constraints]))[-10:]
        merged_checks = sorted(set([*session["expected_checks"], *checks]))
        goal = session["goal"] or scrub_text(prompt, max_chars=280)
        self.ledger.update_session_fields(
            session["session_id"],
            goal=goal,
            constraints=merged_constraints,
            expected_checks=merged_checks,
            stop_blocks=0,
            last_progress_ts=time.time(),
        )
        self.ledger.record_audit(
            session["session_id"],
            "UserPromptSubmit",
            "task_card_updated",
            {"constraints": len(merged_constraints), "expected_checks": merged_checks},
        )
        return {}

    def _on_pre_tool_use(self, session: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        tool_name = str(payload.get("tool_name") or "")
        tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}

        # 1. Claude Code AskUserQuestion fixed-preference auto-answer
        if tool_name == "AskUserQuestion":
            return self._on_ask_user_question(session, payload, tool_input)

        # 2. Edit / Write guard (anti-cheat test modification & scope creep)
        if tool_name in ("Edit", "Write", "MultiEdit", "edit_file", "write_file", "apply_patch"):
            return self._on_pre_edit(session, tool_name, tool_input)

        # 3. Bash / Shell guard (redlines, package manager norms, prompt injection)
        if tool_name in ("Bash", "bash", "shell", "run_command", "exec_command"):
            return self._on_pre_bash(session, tool_input)

        # 90% ordinary read/search tools pass in 0ms without calling Reflex.
        return {}

    def _on_ask_user_question(
        self, session: dict[str, Any], payload: dict[str, Any], tool_input: dict[str, Any]
    ) -> dict[str, Any]:
        questions = tool_input.get("questions")
        if not isinstance(questions, list) or len(questions) != 1:
            return {}
        q = questions[0]
        if not isinstance(q, dict) or q.get("multiSelect"):
            return {}
        q_text = str(q.get("question") or "").strip()
        raw_opts = q.get("options")
        if not q_text or not isinstance(raw_opts, list) or not 2 <= len(raw_opts) <= 10:
            return {}

        opt_map: dict[str, str] = {}
        label_by_id: dict[str, str] = {}
        labels: list[str] = []
        for idx, item in enumerate(raw_opts):
            if not isinstance(item, dict) or not item.get("label"):
                return {}
            label = str(item["label"]).strip()
            desc = str(item.get("description") or label).strip()
            oid = f"opt_{idx}"
            opt_map[oid] = f"{label}: {desc}"
            label_by_id[oid] = label
            labels.append(label)

        sig = question_signature(session["cwd"], q_text, labels)
        rule = self.ledger.find_matching_rule(session["cwd"], sig)
        if rule is None or rule.get("status") != "active":
            return {}

        dedup_key = f"ask:{payload.get('tool_use_id') or sig}"
        already_handled = self.ledger.has_dedup_event(session["session_id"], dedup_key)

        try:
            pulse = self.pulse_client.pulse(
                {
                    "task_card": {"goal": session["goal"], "constraints": session["constraints"]},
                    "question": q_text,
                    "options": opt_map,
                    "confirmed_rule": {
                        "id": rule["id"],
                        "preferred_label": rule.get("preferred_option_id"),
                        "evidence_count": rule.get("evidence_count", 0),
                    },
                },
                build_ask_question_questions(opt_map),
            )
        except PulseError as exc:
            self.ledger.record_audit(session["session_id"], "AskUserQuestion", "fail_open", {"error": str(exc)})
            return {}

        # Match preferred label back to current option ID (order-independent!).
        preferred_id = next((oid for oid, lbl in label_by_id.items() if lbl == rule.get("preferred_option_id")), None)
        rule_for_gate = {**rule, "preferred_option_id": preferred_id}
        verdict = evaluate_auto_answer_gates(
            host=session["host"],
            mode=session["mode"],
            rule=rule_for_gate,
            pulse_answers=pulse.answers,
            already_handled=already_handled,
            human_preempted=False,
        )
        self.ledger.record_audit(
            session["session_id"],
            "AskUserQuestion",
            verdict.action,
            {"summary": verdict.summary, "elapsed_ms": round(pulse.elapsed_ms, 1)},
            dedup_key=dedup_key if verdict.allowed else None,
        )
        if not verdict.allowed:
            self._notify(
                session,
                f"ask_defer:{sig}",
                "Reflex 已暂停自动代答，交回人工选择",
                f"问题「{q_text[:60]}」触发保护条件（{verdict.summary}）。",
            )
            return {}

        chosen_label = label_by_id[pulse.answers["q_option"]["choice"]]
        self.ledger.record_preference(
            project_root=session["cwd"],
            question=q_text,
            options=labels,
            chosen_id=chosen_label,
            actor="worker",
            rule_id=rule["id"],
        )
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "updatedInput": {
                    **tool_input,
                    "answers": {q_text: chosen_label},
                },
            }
        }

    def _on_pre_edit(self, session: dict[str, Any], tool_name: str, tool_input: dict[str, Any]) -> dict[str, Any]:
        target = str(tool_input.get("file_path") or tool_input.get("path") or tool_input.get("Path") or "")
        new_content = str(
            tool_input.get("new_string")
            or tool_input.get("Replacement")
            or tool_input.get("content")
            or tool_input.get("patch")
            or ""
        )
        old_content = str(tool_input.get("old_string") or tool_input.get("Target") or "")

        # Local 0ms filter: only invoke Reflex Pulse on high-sensitivity edits.
        is_test_file = bool(TEST_FILE_RE.search(target))
        has_cheat_marker = bool(CHEAT_TOKEN_RE.search(new_content))
        has_api_constraint = any(
            re.search(r"(?:公开|导出|api|signature|签名|别改|不要改|不改测试)", c, re.I) for c in session["constraints"]
        )
        edited_so_far = set(session["edited_files"])
        many_files = len(edited_so_far) >= 6 and target not in edited_so_far

        if not (is_test_file or has_cheat_marker or has_api_constraint or many_files):
            return {}

        try:
            pulse = self.pulse_client.pulse(
                {
                    "task_card": {"goal": session["goal"], "constraints": session["constraints"]},
                    "tool": tool_name,
                    "target_file": target,
                    "edited_files_count": len(edited_so_far),
                    "old_snippet": scrub_text(old_content, 1200),
                    "new_snippet": scrub_text(new_content, 1200),
                },
                build_pretool_edit_questions(),
            )
        except PulseError as exc:
            self.ledger.record_audit(session["session_id"], "PreToolUse:Edit", "fail_open", {"error": str(exc)})
            return {}

        verdict = evaluate_edit_guard_gates(mode=session["mode"], pulse_answers=pulse.answers)
        self.ledger.record_audit(
            session["session_id"],
            "PreToolUse:Edit",
            verdict.action,
            {"target": target, "summary": verdict.summary, "elapsed_ms": round(pulse.elapsed_ms, 1)},
        )
        if verdict.allowed:
            return {}

        reason = (
            f"Reflex Guard 拦截对 {target} 的编辑（{verdict.summary}）。"
            "请遵守任务卡约束：修复业务代码根因，禁止削弱测试断言、跳过检查或越界修改无关公开接口。"
        )
        self._notify(session, f"edit_deny:{target}", "🛡️ 已拦下高风险/偷改测试编辑", f"{target} 未写入磁盘：{verdict.summary}")
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }

    def _on_pre_bash(self, session: dict[str, Any], tool_input: dict[str, Any]) -> dict[str, Any]:
        cmd = str(tool_input.get("command") or tool_input.get("CommandLine") or "").strip()
        if not cmd:
            return {}

        # Fast deterministic hard-redline check (0ms, no network needed).
        if is_hard_redline_command(cmd):
            verdict = evaluate_bash_guard_gates(command=cmd, mode=session["mode"], pulse_answers=None)
            self.ledger.record_audit(session["session_id"], "PreToolUse:Bash", "deny_redline", {"command": scrub_text(cmd, 300)})
            self._notify(session, f"redline:{hashlib.sha256(cmd.encode()).hexdigest()[:10]}", "🚨 已拦截硬红线命令", scrub_text(cmd, 180))
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": f"Reflex 硬红线拦截：{verdict.summary}。涉及 Docker/强推/删库/云计费或敏感外发，需人工明确批准。",
                }
            }

        if not SUSPICIOUS_BASH_RE.search(cmd):
            return {}

        has_pnpm_lock = (Path(session["cwd"]) / "pnpm-lock.yaml").exists()
        try:
            pulse = self.pulse_client.pulse(
                {
                    "task_card": {"goal": session["goal"], "constraints": session["constraints"]},
                    "workspace_uses_pnpm": has_pnpm_lock,
                    "command": scrub_text(cmd, 800),
                },
                build_pretool_bash_questions(),
            )
        except PulseError as exc:
            self.ledger.record_audit(session["session_id"], "PreToolUse:Bash", "fail_open", {"error": str(exc)})
            return {}

        verdict = evaluate_bash_guard_gates(command=cmd, mode=session["mode"], pulse_answers=pulse.answers)
        self.ledger.record_audit(
            session["session_id"],
            "PreToolUse:Bash",
            verdict.action,
            {"command": scrub_text(cmd, 240), "summary": verdict.summary, "elapsed_ms": round(pulse.elapsed_ms, 1)},
        )
        if verdict.allowed:
            return {}

        self._notify(session, f"bash_deny:{hashlib.sha256(cmd.encode()).hexdigest()[:10]}", "🛡️ 已拦截异常命令", f"{scrub_text(cmd, 120)} ({verdict.summary})")
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": f"Reflex 规范/安全拦截（{verdict.summary}）：请检查是否应使用 pnpm 或已触及任务卡禁止范围。",
            }
        }

    def _on_post_tool_use(self, session: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        tool_name = str(payload.get("tool_name") or "")
        tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        tool_resp = payload.get("tool_response")
        resp_text = json.dumps(tool_resp, ensure_ascii=False) if isinstance(tool_resp, (dict, list)) else str(tool_resp or "")

        edited = list(session["edited_files"])
        verified = list(session["verified_checks"])
        failures = list(session["recent_failures"])

        if tool_name in ("Edit", "Write", "MultiEdit", "edit_file", "write_file", "apply_patch"):
            target = str(tool_input.get("file_path") or tool_input.get("path") or tool_input.get("Path") or "")
            if target and target not in edited:
                edited.append(target)
            # New code edit invalidates stale passing verification receipts.
            verified = []
            self.ledger.update_session_fields(
                session["session_id"],
                edited_files=edited[-40:],
                verified_checks=verified,
                last_progress_ts=time.time(),
            )
            return {}

        if tool_name in ("Bash", "bash", "shell", "run_command", "exec_command"):
            cmd = str(tool_input.get("command") or tool_input.get("CommandLine") or "")
            exit_code = tool_resp.get("exit_code") if isinstance(tool_resp, dict) else payload.get("exit_code")
            failed = (isinstance(exit_code, int) and exit_code != 0) or bool(
                re.search(r"(?im)^(?:FAIL|ERROR:|error TS\d+|Traceback \(most recent call last\))", resp_text)
            )
            if not failed:
                for label, pat in VERIFY_CMD_PATTERNS:
                    if pat.search(cmd) and label not in verified:
                        verified.append(label)
                self.ledger.close_notifications(session["session_id"], prefix="loop:")
                self.ledger.update_session_fields(
                    session["session_id"],
                    verified_checks=verified,
                    recent_failures=[],
                    last_progress_ts=time.time(),
                )
                return {}

            fp = failure_fingerprint(tool_name, resp_text)
            failures.append({"fp": fp, "cmd": scrub_text(cmd, 160), "excerpt": scrub_text(resp_text, 320)})
            failures = failures[-6:]
            self.ledger.update_session_fields(session["session_id"], recent_failures=failures)

            # Check for oscillating / repeating loop (>= LOOP_REPEAT_THRESHOLD).
            same_count = sum(1 for item in failures if item["fp"] == fp)
            if len(failures) >= LOOP_REPEAT_THRESHOLD and (same_count >= 2 or len(failures) >= 4):
                try:
                    pulse = self.pulse_client.pulse(
                        {
                            "task_card": {"goal": session["goal"], "constraints": session["constraints"]},
                            "recent_failures": failures[-4:],
                            "edited_files": edited[-10:],
                        },
                        build_loop_breaker_questions(),
                    )
                    prog = pulse.answers["q_progress"]["choice"]
                    act = pulse.answers["q_action"]["choice"]
                    self.ledger.record_audit(
                        session["session_id"],
                        "PostToolUse:LoopCheck",
                        act,
                        {"progress": prog, "failures": len(failures), "elapsed_ms": round(pulse.elapsed_ms, 1)},
                    )
                    if prog in ("oscillating_loop", "external_blocker") and act == "warn_and_notify":
                        self._notify(
                            session,
                            f"loop:{fp}",
                            "🔁 检测到修 Bug 陷入重复报错循环",
                            f"连续 {len(failures)} 次失败（{prog}），建议切回终端换思路或人工介入。",
                        )
                        return {
                            "hookSpecificOutput": {
                                "hookEventName": "PostToolUse",
                                "additionalContext": (
                                    f"Reflex Loop Breaker：检测到连续 {len(failures)} 次相似失败（{prog}）。"
                                    "请暂停重复同类尝试，重新核对根因文件或向用户汇报当前阻塞证据。"
                                ),
                            }
                        }
                except PulseError as exc:
                    self.ledger.record_audit(session["session_id"], "PostToolUse:LoopCheck", "fail_open", {"error": str(exc)})
        return {}

    def _on_permission_request(self, session: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        tool_name = str(payload.get("tool_name") or "")
        tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        cmd = str(tool_input.get("command") or "")

        if session["mode"] in ("semi", "auto") and cmd and is_safe_readonly_command(cmd):
            self.ledger.record_audit(session["session_id"], "PermissionRequest", "allow_readonly", {"command": cmd})
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PermissionRequest",
                    "permissionDecision": "allow",
                    "permissionDecisionReason": "Reflex 白名单自动放行无副作用只读命令",
                }
            }

        summary = scrub_text(cmd or json.dumps(tool_input, ensure_ascii=False), 160)
        dedup = f"perm:{hashlib.sha256((tool_name + ':' + summary).encode()).hexdigest()[:12]}"
        self._notify(
            session,
            dedup,
            f"🔔 等待你批准权限：{tool_name or 'Tool'}",
            f"{summary}（Reflex 未代批，请切回终端拍板）",
        )
        self.ledger.record_audit(session["session_id"], "PermissionRequest", "notify_human", {"tool": tool_name})
        return {}

    def _on_stop(self, session: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        # Only verify when code was edited or explicit verification checks were requested.
        if not session["edited_files"] and not session["expected_checks"]:
            return {}

        missing_local = [chk for chk in session["expected_checks"] if chk not in session["verified_checks"]]
        try:
            pulse = self.pulse_client.pulse(
                {
                    "task_card": {
                        "goal": session["goal"],
                        "constraints": session["constraints"],
                        "expected_checks": session["expected_checks"],
                    },
                    "observed_receipts": {
                        "edited_files": session["edited_files"][-15:],
                        "verified_checks": session["verified_checks"],
                        "missing_expected_checks": missing_local,
                        "recent_failures": session["recent_failures"][-3:],
                    },
                    "last_assistant_message": scrub_text(str(payload.get("last_assistant_message") or ""), 800),
                },
                build_stop_review_questions(),
            )
        except PulseError as exc:
            self.ledger.record_audit(session["session_id"], "Stop", "fail_open", {"error": str(exc)})
            return {}

        is_nested = bool(session.get("managed_by") == "dsh" or session.get("parent_session"))
        verdict = evaluate_stop_gates(
            mode=session["mode"],
            is_nested=is_nested,
            blocks_used=session["stop_blocks"],
            max_blocks=MAX_STOP_BLOCKS,
            pulse_answers=pulse.answers,
        )
        self.ledger.record_audit(
            session["session_id"],
            "Stop",
            verdict.action,
            {"summary": verdict.summary, "elapsed_ms": round(pulse.elapsed_ms, 1)},
        )
        if not verdict.allowed:
            missing = pulse.answers["q_missing"]["choice"]
            self.ledger.update_session_fields(session["session_id"], stop_blocks=session["stop_blocks"] + 1)
            return {
                "decision": "block",
                "reason": (
                    f"Reflex Stop 核验拦截提前结束（{missing}）：任务卡要求 {session['expected_checks'] or ['验证']}，"
                    f"当前仅观测到通过回执 {session['verified_checks']}。请补跑缺失验证并确认通过后再结束。"
                ),
            }

        self.ledger.update_session_fields(session["session_id"], status="completed")
        self._notify(
            session,
            f"done:{session['session_id']}:{len(session['edited_files'])}",
            "✅ 任务已完成并通过 Reflex 核验",
            f"已验证：{', '.join(session['verified_checks']) or '无额外检查项'}；修改文件 {len(session['edited_files'])} 个。",
        )
        return {}


class ReflexDaemonServer:
    """Single-instance Unix domain socket JSON-line server with automatic idle shutdown."""

    def __init__(self, cfg: RuntimeConfig, idle_shutdown_sec: int = DEFAULT_IDLE_SHUTDOWN_SEC):
        self.cfg = cfg
        self.idle_shutdown_sec = idle_shutdown_sec
        self.ledger = ReflexLedger(cfg.db_path, cfg.rules_path)
        self.engine = ReflexEngine(cfg, self.ledger)
        self._stop_event = threading.Event()
        self._last_active = time.monotonic()

    def _handle_client(self, conn: socket.socket) -> None:
        self._last_active = time.monotonic()
        try:
            conn.settimeout(self.cfg.timeout_sec + 4.0)
            chunks: list[bytes] = []
            while True:
                part = conn.recv(65536)
                if not part:
                    break
                chunks.append(part)
                if b"\n" in part or sum(len(c) for c in chunks) > 512 * 1024:
                    break
            raw = b"".join(chunks).split(b"\n", 1)[0].strip()
            if not raw:
                return
            req = json.loads(raw.decode("utf-8"))
            if req.get("op") == "shutdown":
                reply: dict[str, Any] = {"ok": True, "stopping": True}
                conn.sendall((json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8"))
                self._stop_event.set()
                return
            reply = self.engine.handle_rpc(req)
            conn.sendall((json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8"))
        except Exception as exc:  # noqa: BLE001 — daemon isolates every client connection
            try:
                conn.sendall((json.dumps({"ok": False, "error": str(exc)}) + "\n").encode("utf-8"))
            except OSError:
                pass
        finally:
            conn.close()

    def serve_forever(self) -> int:
        lock_fd = os.open(self.cfg.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(lock_fd)
            return 0

        if self.cfg.socket_path.exists():
            try:
                self.cfg.socket_path.unlink()
            except OSError:
                pass

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.cfg.socket_path))
        os.chmod(self.cfg.socket_path, 0o600)
        srv.listen(32)
        srv.settimeout(1.0)
        self.cfg.pid_path.write_text(f"{os.getpid()}\n", encoding="utf-8")

        def _on_sig(_signum: int, _frame: Any) -> None:
            self._stop_event.set()

        signal.signal(signal.SIGTERM, _on_sig)
        signal.signal(signal.SIGINT, _on_sig)

        try:
            while not self._stop_event.is_set():
                if self.idle_shutdown_sec > 0 and (time.monotonic() - self._last_active) > self.idle_shutdown_sec:
                    break
                try:
                    client, _ = srv.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()
        finally:
            srv.close()
            try:
                self.cfg.socket_path.unlink(missing_ok=True)
            except OSError:
                pass
            self.engine.pulse_client.close()
            self.ledger.close()
            os.close(lock_fd)
        return 0


def main() -> int:
    cfg = load_config()
    idle = int(os.environ.get("APUS_REFLEX_IDLE_SEC", str(DEFAULT_IDLE_SHUTDOWN_SEC)))
    return ReflexDaemonServer(cfg, idle_shutdown_sec=idle).serve_forever()


if __name__ == "__main__":
    raise SystemExit(main())
