#!/usr/bin/env python3
"""Release hygiene gate: version parity, JSON validity, secret scan, and EOF newline checks."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins" / "reflex-waiter"

SECRET_PATTERNS = (
    re.compile(r"BLOskNv"),
    re.compile(r"y2yj_"),
    re.compile(r"213\.173\.111\.33"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{24,}\b"),
)


def main() -> int:
    errors: list[str] = []

    # 1. Version parity across runtime + manifests
    init_text = (PLUGIN / "runtime" / "__init__.py").read_text(encoding="utf-8")
    m = re.search(r'__version__\s*=\s*"([^"]+)"', init_text)
    if not m:
        errors.append("Cannot parse __version__ in runtime/__init__.py")
        runtime_ver = ""
    else:
        runtime_ver = m.group(1)

    claude_mp = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    codex_mp = json.loads((ROOT / ".agents" / "plugins" / "marketplace.json").read_text(encoding="utf-8"))
    claude_pl = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    codex_pl = json.loads((PLUGIN / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8"))

    if claude_pl.get("version") != runtime_ver:
        errors.append(f"Claude plugin.json version {claude_pl.get('version')} != runtime {runtime_ver}")
    if codex_pl.get("version") != runtime_ver:
        errors.append(f"Codex plugin.json version {codex_pl.get('version')} != runtime {runtime_ver}")
    mp_entry = next((p for p in claude_mp.get("plugins", []) if p.get("name") == "reflex-waiter"), {})
    if mp_entry.get("version") != runtime_ver:
        errors.append(f"Claude marketplace.json version {mp_entry.get('version')} != runtime {runtime_ver}")
    if not any(p.get("name") == "reflex-waiter" for p in codex_mp.get("plugins", [])):
        errors.append("Codex marketplace.json missing reflex-waiter entry")

    # 2. Validate JSON files, trailing newlines, executable scripts, and zero secret leaks
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts or ".git" in path.parts:
            continue
        rel = path.relative_to(ROOT).as_posix()
        if path.suffix == ".png":
            if path.stat().st_size < 100 or path.stat().st_size > 2 * 1024 * 1024:
                errors.append(f"Icon size out of range: {rel}")
            continue
        raw = path.read_bytes()
        if not raw.endswith(b"\n") or raw.endswith(b"\n\n"):
            errors.append(f"File must end with exactly one trailing newline: {rel}")
        text = raw.decode("utf-8")
        if path.suffix == ".json":
            try:
                json.loads(text)
            except ValueError as exc:
                errors.append(f"Invalid JSON in {rel}: {exc}")
        if path.name not in ("test_plugin_core.py", "check_release_hygiene.py", "security.py"):
            for pat in SECRET_PATTERNS:
                if pat.search(text):
                    errors.append(f"Potential secret match ({pat.pattern}) in {rel}")

    for script in sorted((PLUGIN / "scripts").glob("*.py")):
        if not os.access(script, os.X_OK):
            errors.append(f"Script missing executable bit (+x): {script.relative_to(ROOT)}")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"OK: release hygiene passed (version={runtime_ver})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
