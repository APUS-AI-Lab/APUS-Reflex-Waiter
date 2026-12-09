"""Path confinement, symlink-race protection, and credential scrubbing before remote calls."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any

FORBIDDEN_NAME_RE = re.compile(
    r"^(?:\.(?:env|envrc|git|ssh|aws|gnupg|kube|config|docker)(?:\.|$)"
    r"|\.?(?:netrc|npmrc|pypirc|git-credentials|htpasswd|auth\.json)$"
    r"|id_(?:rsa|ecdsa|ed25519|dsa)"
    r"|(?:credentials?|secrets?|tokens?|private[-_]?key|service[-_]?account)(?:[-_.]|$))"
    r"|\.(?:pem|key|p12|pfx|kdbx|keystore|token)$",
    re.IGNORECASE,
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:hf_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{18,})\b"),
    re.compile(r"(?i)(\bAuthorization\s*:\s*Bearer\s+)[!#-~]{16,}"),
    re.compile(r"(?im)(\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|reflex22?_api_key)\b\s*[:=]\s*[\"']?)[^\s\"'`,;]{12,}"),
)

REDACTION = "[REDACTED_SECRET]"


class SecurityError(Exception):
    """Raised when a requested path escapes the project root or names credential material."""


def contains_secret(text: str) -> bool:
    return any(p.search(text) for p in SECRET_PATTERNS)


def scrub_text(text: str, max_chars: int = 8000) -> str:
    """Replace recognizable credentials with a redaction marker and clamp length."""
    cleaned = text
    for pat in SECRET_PATTERNS:
        if pat.groups >= 1:
            cleaned = pat.sub(rf"\1{REDACTION}", cleaned)
        else:
            cleaned = pat.sub(REDACTION, cleaned)
    cleaned = cleaned.replace("\x00", "")
    if len(cleaned) > max_chars:
        half = max_chars // 2 - 20
        cleaned = cleaned[:half] + "\n...[truncated]...\n" + cleaned[-half:]
    return cleaned


def scrub_payload(obj: Any, max_str: int = 6000) -> Any:
    """Recursively sanitize any JSON-serializable object before sending to an external API."""
    if isinstance(obj, str):
        return scrub_text(obj, max_chars=max_str)
    if isinstance(obj, list):
        return [scrub_payload(item, max_str=max_str) for item in obj[:64]]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(obj.items()):
            if idx >= 64:
                break
            key_s = str(k)
            if re.search(r"(?:api[_-]?key|token|secret|password|authorization)", key_s, re.I):
                out[key_s] = REDACTION
            else:
                out[key_s] = scrub_payload(v, max_str=max_str)
        return out
    return obj


def is_forbidden_path(rel_path: str) -> bool:
    if not rel_path or len(rel_path) > 512:
        return True
    p = PurePosixPath(rel_path.replace("\\", "/"))
    if p.is_absolute() or not p.parts or ".." in p.parts:
        return True
    if any(ord(ch) < 32 for ch in rel_path):
        return True
    return any(FORBIDDEN_NAME_RE.search(part) for part in p.parts)


def read_project_file(root: Path, rel_path: str, max_bytes: int = 24_000) -> str:
    """Open a project-relative UTF-8 regular file without following symlinks."""
    if is_forbidden_path(rel_path):
        raise SecurityError("Path escapes workspace or names credential material")
    root = root.resolve()
    p = PurePosixPath(rel_path.replace("\\", "/"))
    parent_fd: int | None = None
    try:
        parent_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        for part in p.parts[:-1]:
            child_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = child_fd
        fd = os.open(p.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise SecurityError("Only regular project files are permitted")
            if info.st_size > max_bytes:
                raise SecurityError(f"File exceeds {max_bytes} byte limit")
            with os.fdopen(fd, "rb", closefd=False) as fh:
                raw = fh.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise SecurityError(f"File exceeds {max_bytes} byte limit")
            text = raw.decode("utf-8")
            if "\x00" in text:
                raise SecurityError("Binary file rejected")
            return scrub_text(text, max_chars=max_bytes)
        finally:
            os.close(fd)
    except OSError as exc:
        raise SecurityError(f"Cannot safely open {rel_path}") from exc
    except UnicodeError as exc:
        raise SecurityError(f"File {rel_path} is not valid UTF-8") from exc
    finally:
        if parent_fd is not None:
            os.close(parent_fd)
