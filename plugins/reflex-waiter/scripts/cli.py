#!/usr/bin/env python3
"""Direct operator CLI for APUS Reflex Waiter (doctor, status, watch, rules, token setup)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from runtime import __version__
from runtime.config import load_config, resolve_api_key
from scripts.hook_dispatch import _send_socket, ensure_daemon


def _call(req: dict[str, object]) -> int:
    cfg = load_config()
    if not ensure_daemon(cfg.socket_path):
        print(json.dumps({"ok": False, "error": "reflexd unavailable"}))
        return 1
    out = _send_socket(cfg.socket_path, req, timeout_sec=10.0)
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out.get("ok") else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="APUS Reflex Waiter CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Check daemon, credential permissions, and endpoint config")
    sub.add_parser("status", help="Inspect multi-session radar and open notifications")
    sub.add_parser("stop-daemon", help="Gracefully stop local reflexd")

    p_watch = sub.add_parser("watch", help="Update watch mode and task card")
    p_watch.add_argument("--mode", choices=["assist", "semi", "auto"], default="semi")
    p_watch.add_argument("--session-id", default="cli")
    p_watch.add_argument("--goal", default="")
    p_watch.add_argument("--constraint", action="append", default=[])
    p_watch.add_argument("--check", action="append", default=[])

    p_rules = sub.add_parser("rules", help="Manage project preference rules")
    p_rules.add_argument("action", choices=["list", "approve", "disable"])
    p_rules.add_argument("--id", default="")

    sub.add_parser("set-token", help="Save API key into 0600 ~/.config/apus-reflex/endpoint.token")

    args = parser.parse_args(argv)
    cfg = load_config()

    if args.cmd == "set-token":
        token = (sys.stdin.read() if not sys.stdin.isatty() else getpass.getpass("Reflex API Key: ")).strip()
        if len(token) < 16:
            print("Token looks invalid (too short).", file=sys.stderr)
            return 1
        fd = os.open(cfg.token_path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(token + "\n")
        os.chmod(cfg.token_path, 0o600)
        print(f"Saved private 0600 token to {cfg.token_path} (value suppressed).")
        return 0

    if args.cmd == "doctor":
        key_ok = resolve_api_key(cfg) is not None
        daemon_ok = ensure_daemon(cfg.socket_path)
        print(
            json.dumps(
                {
                    "version": __version__,
                    "state_dir": str(cfg.state_dir),
                    "socket": str(cfg.socket_path),
                    "endpoint": cfg.endpoint,
                    "model": cfg.model,
                    "api_key_ready": key_ok,
                    "daemon_running": daemon_ok,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0 if (key_ok and daemon_ok) else 1

    if args.cmd == "status":
        return _call({"op": "status"})
    if args.cmd == "stop-daemon":
        try:
            print(json.dumps(_send_socket(cfg.socket_path, {"op": "shutdown"}, timeout_sec=2.0)))
        except OSError:
            print(json.dumps({"ok": True, "already_stopped": True}))
        return 0
    if args.cmd == "watch":
        return _call(
            {
                "op": "watch",
                "session_id": args.session_id,
                "cwd": os.getcwd(),
                "mode": args.mode,
                "goal": args.goal,
                "constraints": args.constraint,
                "expected_checks": args.check,
            }
        )
    if args.cmd == "rules":
        if args.action == "list":
            return _call({"op": "rules_list"})
        status = "active" if args.action == "approve" else "disabled"
        return _call({"op": "rule_set_status", "rule_id": args.id, "status": status})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
