"""Local SQLite + shared JSON rules ledger (cross-host memory with zero weight tuning)."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from typing import Any


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def question_signature(project_root: str, question: str, option_labels: list[str]) -> str:
    norm_q = " ".join(question.casefold().split())
    norm_opts = sorted(" ".join(o.casefold().split()) for o in option_labels)
    raw = _canonical_json([project_root, norm_q, norm_opts]).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


class ReflexLedger:
    """Persistent task cards, tool receipts, deduplicated alerts, and preference rules."""

    def __init__(self, db_path: Path, rules_path: Path):
        self.db_path = db_path
        self.rules_path = rules_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        if not self.rules_path.exists():
            self.save_rules({"version": 1, "rules": []})

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                host TEXT NOT NULL,
                cwd TEXT NOT NULL,
                transcript_path TEXT,
                mode TEXT NOT NULL DEFAULT 'semi',
                managed_by TEXT,
                parent_session TEXT,
                goal TEXT DEFAULT '',
                constraints_json TEXT NOT NULL DEFAULT '[]',
                expected_checks_json TEXT NOT NULL DEFAULT '[]',
                verified_checks_json TEXT NOT NULL DEFAULT '[]',
                edited_files_json TEXT NOT NULL DEFAULT '[]',
                recent_failures_json TEXT NOT NULL DEFAULT '[]',
                stop_blocks INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'running',
                last_progress_ts REAL NOT NULL,
                updated_ts REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                session_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                dedup_key TEXT,
                action TEXT NOT NULL,
                detail_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS preference_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                project_root TEXT NOT NULL,
                signature TEXT NOT NULL,
                question TEXT NOT NULL,
                options_json TEXT NOT NULL,
                chosen_id TEXT NOT NULL,
                actor TEXT NOT NULL,
                rule_id TEXT
            );
            CREATE TABLE IF NOT EXISTS notifications (
                dedup_key TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                ts REAL NOT NULL,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open'
            );
            """
        )
        self._conn.commit()

    # ---- Rules JSON (shared with APUS Reflex Harness & Codex & Claude Code) ----

    def load_rules(self) -> dict[str, Any]:
        with self._lock:
            try:
                data = json.loads(self.rules_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("rules"), list):
                    return data
            except (OSError, ValueError):
                pass
            return {"version": 1, "rules": []}

    def save_rules(self, payload: dict[str, Any]) -> None:
        with self._lock:
            self.rules_path.parent.mkdir(parents=True, exist_ok=True)
            encoded = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=self.rules_path.parent, delete=False) as tmp:
                tmp.write(encoded)
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp_path = Path(tmp.name)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.rules_path)

    def upsert_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            doc = self.load_rules()
            rules = [r for r in doc["rules"] if r.get("id") != rule["id"]]
            rules.append(rule)
            doc["rules"] = rules
            self.save_rules(doc)
            return rule

    def set_rule_status(self, rule_id: str, status: str, reason: str = "") -> bool:
        with self._lock:
            doc = self.load_rules()
            changed = False
            for rule in doc["rules"]:
                if rule.get("id") == rule_id:
                    rule["status"] = status
                    rule["updated_ts"] = time.time()
                    if reason:
                        rule["last_reason"] = reason
                    changed = True
            if changed:
                self.save_rules(doc)
            return changed

    def find_matching_rule(self, project_root: str, signature: str) -> dict[str, Any] | None:
        doc = self.load_rules()
        for rule in doc["rules"]:
            if (
                rule.get("kind") == "ask_user_question"
                and rule.get("project_root") == project_root
                and rule.get("signature") == signature
            ):
                return rule
        return None

    # ---- Session & Task Card ----

    def ensure_session(
        self,
        *,
        session_id: str,
        host: str,
        cwd: str,
        transcript_path: str | None = None,
        managed_by: str | None = None,
        parent_session: str | None = None,
        default_mode: str = "semi",
    ) -> dict[str, Any]:
        with self._lock:
            now = time.time()
            row = self._conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            if row is None:
                self._conn.execute(
                    """
                    INSERT INTO sessions (
                        session_id, host, cwd, transcript_path, mode, managed_by, parent_session,
                        last_progress_ts, updated_ts
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (session_id, host, cwd, transcript_path or "", default_mode, managed_by, parent_session, now, now),
                )
                self._conn.commit()
                return self.get_session(session_id)
            updates: dict[str, Any] = {"updated_ts": now}
            if transcript_path:
                updates["transcript_path"] = transcript_path
            if cwd:
                updates["cwd"] = cwd
            if managed_by:
                updates["managed_by"] = managed_by
            if parent_session:
                updates["parent_session"] = parent_session
            cols = ", ".join(f"{k} = ?" for k in updates)
            self._conn.execute(f"UPDATE sessions SET {cols} WHERE session_id = ?", [*updates.values(), session_id])
            self._conn.commit()
            return self.get_session(session_id)

    def get_session(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            if row is None:
                raise KeyError(f"Unknown session {session_id}")
            return {
                "session_id": row["session_id"],
                "host": row["host"],
                "cwd": row["cwd"],
                "transcript_path": row["transcript_path"],
                "mode": row["mode"],
                "managed_by": row["managed_by"],
                "parent_session": row["parent_session"],
                "goal": row["goal"],
                "constraints": json.loads(row["constraints_json"]),
                "expected_checks": json.loads(row["expected_checks_json"]),
                "verified_checks": json.loads(row["verified_checks_json"]),
                "edited_files": json.loads(row["edited_files_json"]),
                "recent_failures": json.loads(row["recent_failures_json"]),
                "stop_blocks": int(row["stop_blocks"]),
                "status": row["status"],
                "last_progress_ts": float(row["last_progress_ts"]),
                "updated_ts": float(row["updated_ts"]),
            }

    def update_session_fields(self, session_id: str, **fields: Any) -> dict[str, Any]:
        with self._lock:
            json_map = {
                "constraints": "constraints_json",
                "expected_checks": "expected_checks_json",
                "verified_checks": "verified_checks_json",
                "edited_files": "edited_files_json",
                "recent_failures": "recent_failures_json",
            }
            cols: list[str] = ["updated_ts = ?"]
            vals: list[Any] = [time.time()]
            for k, v in fields.items():
                if k in json_map:
                    cols.append(f"{json_map[k]} = ?")
                    vals.append(json.dumps(v, ensure_ascii=False))
                else:
                    cols.append(f"{k} = ?")
                    vals.append(v)
            vals.append(session_id)
            self._conn.execute(f"UPDATE sessions SET {', '.join(cols)} WHERE session_id = ?", vals)
            self._conn.commit()
            return self.get_session(session_id)

    def list_sessions(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT session_id FROM sessions ORDER BY updated_ts DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self.get_session(r["session_id"]) for r in rows]

    # ---- Audit & Deduplication ----

    def has_dedup_event(self, session_id: str, dedup_key: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM audit_events WHERE session_id = ? AND dedup_key = ? LIMIT 1",
                (session_id, dedup_key),
            ).fetchone()
            return row is not None

    def record_audit(
        self, session_id: str, event_type: str, action: str, detail: dict[str, Any], dedup_key: str | None = None
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit_events (ts, session_id, event_type, dedup_key, action, detail_json) VALUES (?, ?, ?, ?, ?, ?)",
                (time.time(), session_id, event_type, dedup_key, action, json.dumps(detail, ensure_ascii=False)),
            )
            self._conn.commit()

    def recent_audit(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, session_id, event_type, action, detail_json FROM audit_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                {
                    "ts": r["ts"],
                    "session_id": r["session_id"],
                    "event_type": r["event_type"],
                    "action": r["action"],
                    "detail": json.loads(r["detail_json"]),
                }
                for r in rows
            ]

    # ---- Preferences & Auto-Circuit-Breaker ----

    def record_preference(
        self,
        *,
        project_root: str,
        question: str,
        options: list[str],
        chosen_id: str,
        actor: str,
        rule_id: str | None = None,
    ) -> dict[str, Any]:
        """Record a selection, propose a rule after 3 consistent human choices, or trip breaker on override."""
        with self._lock:
            sig = question_signature(project_root, question, options)
            self._conn.execute(
                """
                INSERT INTO preference_history (ts, project_root, signature, question, options_json, chosen_id, actor, rule_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (time.time(), project_root, sig, question, json.dumps(options, ensure_ascii=False), chosen_id, actor, rule_id),
            )
            self._conn.commit()

            existing = self.find_matching_rule(project_root, sig)
            if actor == "human" and existing is not None and existing.get("status") == "active":
                if chosen_id != existing.get("preferred_option_id"):
                    # Single human override immediately degrades rule to advise-only.
                    self.set_rule_status(
                        existing["id"],
                        "degraded_to_advise",
                        reason=f"human overrode {existing.get('preferred_option_id')} -> {chosen_id}",
                    )
                    return {"signature": sig, "event": "circuit_breaker_tripped", "rule_id": existing["id"]}

            # Check if 3+ consistent human selections warrant a proposed rule.
            if actor == "human" and existing is None:
                rows = self._conn.execute(
                    "SELECT chosen_id FROM preference_history WHERE project_root = ? AND signature = ? AND actor = 'human' ORDER BY id DESC LIMIT 5",
                    (project_root, sig),
                ).fetchall()
                picks = [r["chosen_id"] for r in rows]
                if len(picks) >= 3 and len(set(picks[:3])) == 1:
                    proposal = {
                        "id": f"pref-{sig[:8]}",
                        "kind": "ask_user_question",
                        "project_root": project_root,
                        "signature": sig,
                        "question": question,
                        "options": options,
                        "preferred_option_id": picks[0],
                        "status": "proposed",
                        "evidence_count": len(picks),
                        "created_ts": time.time(),
                    }
                    self.upsert_rule(proposal)
                    return {"signature": sig, "event": "rule_proposed", "rule_id": proposal["id"]}

            return {"signature": sig, "event": "recorded", "rule_id": existing["id"] if existing else None}

    # ---- Deduplicated Pending Notifications ----

    def open_notification(self, dedup_key: str, session_id: str, title: str, body: str) -> bool:
        """Insert a deduplicated notification; returns True only if newly created."""
        with self._lock:
            row = self._conn.execute("SELECT status FROM notifications WHERE dedup_key = ?", (dedup_key,)).fetchone()
            if row is not None and row["status"] == "open":
                return False
            self._conn.execute(
                """
                INSERT OR REPLACE INTO notifications (dedup_key, session_id, ts, title, body, status)
                VALUES (?, ?, ?, ?, ?, 'open')
                """,
                (dedup_key, session_id, time.time(), title, body),
            )
            self._conn.commit()
            return True

    def close_notifications(self, session_id: str, prefix: str = "") -> int:
        with self._lock:
            if prefix:
                cur = self._conn.execute(
                    "UPDATE notifications SET status = 'closed' WHERE session_id = ? AND status = 'open' AND dedup_key LIKE ?",
                    (session_id, prefix + "%"),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE notifications SET status = 'closed' WHERE session_id = ? AND status = 'open'",
                    (session_id,),
                )
            self._conn.commit()
            return cur.rowcount

    def list_open_notifications(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT dedup_key, session_id, ts, title, body FROM notifications WHERE status = 'open' ORDER BY ts DESC"
            ).fetchall()
            return [dict(r) for r in rows]
