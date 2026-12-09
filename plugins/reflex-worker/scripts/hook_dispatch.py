#!/usr/bin/env python3
"""Thin fail-open hook dispatcher forwarding Claude Code and Codex hooks to local reflexd."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from runtime import __version__
from runtime.config import load_config, nested_delegation_context


def _send_socket(sock_path: Path, req: dict[str, Any], timeout_sec: float) -> dict[str, Any]:
    raw = (json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout_sec)
        client.connect(str(sock_path))
        client.sendall(raw)
        client.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        while True:
            part = client.recv(65536)
            if not part:
                break
            chunks.append(part)
            if b"\n" in part or sum(len(c) for c in chunks) > 512 * 1024:
                break
    return json.loads(b"".join(chunks).split(b"\n", 1)[0].decode("utf-8"))


def ensure_daemon(cfg_sock: Path, timeout_sec: float = 1.5) -> bool:
    """Ping reflexd or auto-spawn it in the background; restart gracefully on version mismatch."""
    try:
        pong = _send_socket(cfg_sock, {"op": "ping"}, timeout_sec=0.35)
        if pong.get("ok") and pong.get("version") == __version__:
            return True
        if pong.get("ok") and pong.get("version") != __version__:
            try:
                _send_socket(cfg_sock, {"op": "shutdown"}, timeout_sec=0.35)
            except OSError:
                pass
            time.sleep(0.15)
    except (OSError, ValueError):
        pass

    if os.environ.get("APUS_REFLEX_NO_AUTOSTART") == "1":
        return False

    env = {**os.environ, "PYTHONPATH": str(PLUGIN_ROOT)}
    try:
        subprocess.Popen(
            [sys.executable, "-m", "runtime.daemon"],
            cwd=str(PLUGIN_ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        return False

    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            pong = _send_socket(cfg_sock, {"op": "ping"}, timeout_sec=0.2)
            if pong.get("ok"):
                return True
        except (OSError, ValueError):
            time.sleep(0.05)
    return False


def dispatch(event: str, raw_stdin: str) -> dict[str, Any]:
    """Send one hook event to reflexd and always fail open to {} on any error or timeout."""
    cfg = load_config()
    try:
        payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
    except ValueError:
        payload = {}

    if not ensure_daemon(cfg.socket_path):
        return {}

    is_fast_event = event.casefold() in ("sessionstart", "session_start", "userpromptsubmit", "user_prompt_submit")
    req_timeout = 1.0 if is_fast_event else max(cfg.timeout_sec + 1.5, 4.0)
    envelope = {
        "op": "hook",
        "event": event,
        "cwd": os.getcwd(),
        "nested": nested_delegation_context(),
        "payload": payload,
    }
    try:
        reply = _send_socket(cfg.socket_path, envelope, timeout_sec=req_timeout)
        out = reply.get("hook_output")
        return out if isinstance(out, dict) else {}
    except (OSError, ValueError):
        return {}


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    event = args[0] if args else "Unknown"
    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    result = dispatch(event, raw)
    print(json.dumps(result, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
