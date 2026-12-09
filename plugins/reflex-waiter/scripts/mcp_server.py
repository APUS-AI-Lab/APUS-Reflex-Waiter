#!/usr/bin/env python3
"""Stdio JSON-RPC 2.0 MCP server bundled inside the dual-host APUS Reflex Waiter plugin."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from runtime import __version__
from runtime.config import load_config
from runtime.security import SecurityError, read_project_file
from scripts.hook_dispatch import _send_socket, ensure_daemon

MAX_RPC_BYTES = 128 * 1024

TOOLS = [
    {
        "name": "reflex_status",
        "description": "Inspect Reflex Waiter multi-session radar, active task cards, rules, and open notifications.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "reflex_watch",
        "description": "Configure Reflex Waiter watch mode (assist, semi, auto), task goal, constraints, and expected verification checks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "mode": {"type": "string", "enum": ["assist", "semi", "auto"]},
                "goal": {"type": "string", "maxLength": 500},
                "constraints": {"type": "array", "items": {"type": "string"}, "maxItems": 12},
                "expected_checks": {"type": "array", "items": {"type": "string"}, "maxItems": 8},
            },
            "required": ["mode"],
            "additionalProperties": False,
        },
    },
    {
        "name": "reflex_rules",
        "description": "List, approve (active), or revoke (disabled) local project preference rules.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "approve", "disable"]},
                "rule_id": {"type": "string"},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "reflex_decide",
        "description": "Run a typed multi-candidate decision on APUS_Reflex2.2 with optional safe project-relative files.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task": {"type": "string", "maxLength": 1500},
                "files": {"type": "array", "items": {"type": "string"}, "maxItems": 8},
                "context": {"type": "string", "maxLength": 8000},
                "candidates": {
                    "type": "array",
                    "minItems": 2,
                    "maxItems": 20,
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "description": {"type": "string"},
                        },
                        "required": ["id", "description"],
                        "additionalProperties": False,
                    },
                },
            },
            "required": ["task", "candidates"],
            "additionalProperties": False,
        },
    },
]


def _daemon_call(req: dict[str, Any], timeout_sec: float = 10.0) -> dict[str, Any]:
    cfg = load_config()
    if not ensure_daemon(cfg.socket_path):
        return {"ok": False, "error": "Cannot reach or start local reflexd daemon"}
    try:
        return _send_socket(cfg.socket_path, req, timeout_sec=timeout_sec)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "reflex_status":
        return _daemon_call({"op": "status"})
    if name == "reflex_watch":
        return _daemon_call({"op": "watch", "cwd": os.getcwd(), **args})
    if name == "reflex_rules":
        act = args.get("action")
        if act == "list":
            return _daemon_call({"op": "rules_list"})
        if act in ("approve", "disable"):
            rid = str(args.get("rule_id") or "")
            if not rid:
                return {"ok": False, "error": "rule_id is required for approve/disable"}
            status = "active" if act == "approve" else "disabled"
            return _daemon_call({"op": "rule_set_status", "rule_id": rid, "status": status})
        return {"ok": False, "error": f"Unknown rules action: {act}"}
    if name == "reflex_decide":
        root = Path(os.getcwd()).resolve()
        sources: list[dict[str, str]] = []
        for rel in args.get("files", []):
            try:
                sources.append({"path": rel, "content": read_project_file(root, rel)})
            except SecurityError as exc:
                return {"ok": False, "error": str(exc)}
        criteria = {c["id"]: c["description"] for c in args.get("candidates", [])}
        state = {"context": args.get("context", ""), "sources": sources}
        questions = {"choice": {"type": "choice", "instructions": args["task"], "criteria": criteria}}
        return _daemon_call({"op": "decide", "state": state, "questions": questions})
    return {"ok": False, "error": f"Unknown tool: {name}"}


def handle_rpc_line(raw: str) -> dict[str, Any] | None:
    try:
        req = json.loads(raw)
    except ValueError:
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON"}}
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}}
    if "id" not in req:
        return None
    rid = req["id"]
    method = req["method"]
    params = req.get("params") if isinstance(req.get("params"), dict) else {}
    if method == "initialize":
        versions = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
        wanted = params.get("protocolVersion")
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": wanted if wanted in versions else versions[0],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "reflex-waiter", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        res = _call_tool(str(params.get("name") or ""), params.get("arguments") or {})
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                "isError": not bool(res.get("ok")),
            },
        }
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}}


def main() -> int:
    while raw := sys.stdin.buffer.readline(MAX_RPC_BYTES + 1):
        if len(raw) > MAX_RPC_BYTES:
            return 2
        reply = handle_rpc_line(raw.decode("utf-8", errors="replace"))
        if reply is not None:
            print(json.dumps(reply, ensure_ascii=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
