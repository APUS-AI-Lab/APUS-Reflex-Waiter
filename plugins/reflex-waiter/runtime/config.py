"""Configuration, private state paths, and 0600 credential resolution for APUS Reflex Waiter."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from . import __version__

DEFAULT_ENDPOINT = "https://aihub-v2.apusapps.com/v1/systemone"
DEFAULT_MODEL = "APUS_Reflex2.2"
DEFAULT_TIMEOUT_SEC = 10.0
DEFAULT_PULSE_TIMEOUT_SEC = 6.0
DEFAULT_IDLE_SHUTDOWN_SEC = 1800
MAX_STOP_BLOCKS = 2
STALL_WINDOW_SEC = 600
LOOP_REPEAT_THRESHOLD = 3

TOKEN_PATTERN = re.compile(r"^[!-~]{16,4096}$")


@dataclass(frozen=True)
class RuntimeConfig:
    state_dir: Path
    socket_path: Path
    lock_path: Path
    pid_path: Path
    rules_path: Path
    db_path: Path
    token_path: Path
    endpoint: str
    model: str
    timeout_sec: float
    version: str = __version__


def state_dir_path() -> Path:
    override = os.environ.get("APUS_REFLEX_HOME")
    base = Path(override).expanduser() if override else Path.home() / ".config" / "apus-reflex"
    return base.resolve()


def ensure_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        # Filesystems without POSIX chmod semantics keep default permissions.
        pass
    return path


def load_config() -> RuntimeConfig:
    root = ensure_private_dir(state_dir_path())
    cfg_file = root / "config.json"
    file_cfg: dict[str, object] = {}
    if cfg_file.is_file() and not cfg_file.is_symlink():
        try:
            loaded = json.loads(cfg_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                file_cfg = loaded
        except (OSError, ValueError):
            file_cfg = {}

    endpoint = str(
        os.environ.get("REFLEX_ENDPOINT")
        or os.environ.get("REFLEX22_ENDPOINT")
        or file_cfg.get("endpoint")
        or DEFAULT_ENDPOINT
    ).strip()
    model = str(
        os.environ.get("REFLEX_MODEL")
        or os.environ.get("REFLEX22_MODEL")
        or file_cfg.get("model")
        or DEFAULT_MODEL
    ).strip()

    raw_timeout = os.environ.get("REFLEX_TIMEOUT_SEC") or file_cfg.get("timeout_sec") or DEFAULT_PULSE_TIMEOUT_SEC
    try:
        timeout_sec = max(1.0, min(60.0, float(raw_timeout)))
    except (TypeError, ValueError):
        timeout_sec = DEFAULT_PULSE_TIMEOUT_SEC

    # macOS Unix domain socket paths are capped around 104 bytes.
    sock_override = os.environ.get("APUS_REFLEX_SOCKET")
    if sock_override:
        socket_path = Path(sock_override)
    else:
        candidate = root / "reflexd.sock"
        if len(str(candidate)) < 96:
            socket_path = candidate
        else:
            digest = hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:10]
            socket_path = Path("/tmp") / f"apus-reflexd-{os.getuid()}-{digest}.sock"

    return RuntimeConfig(
        state_dir=root,
        socket_path=socket_path,
        lock_path=root / "reflexd.lock",
        pid_path=root / "reflexd.pid",
        rules_path=root / "rules.json",
        db_path=root / "ledger.sqlite",
        token_path=root / "endpoint.token",
        endpoint=endpoint,
        model=model,
        timeout_sec=timeout_sec,
    )


def resolve_api_key(cfg: RuntimeConfig) -> str | None:
    """Resolve Bearer credential from env or 0600 private token file; never raises on missing."""
    for env_name in ("REFLEX_API_KEY", "REFLEX22_API_KEY", "APUS_API_KEY"):
        val = os.environ.get(env_name)
        if val is not None:
            stripped = val.strip()
            return stripped if TOKEN_PATTERN.fullmatch(stripped) else None

    path = cfg.token_path
    if not path.exists() or path.is_symlink() or not path.is_file():
        return None
    try:
        info = path.stat()
        if info.st_uid != os.getuid():
            return None
        if stat.S_IMODE(info.st_mode) & 0o077:
            # Refuse group/world-readable credential files.
            return None
        val = path.read_text(encoding="utf-8").strip()
        return val if TOKEN_PATTERN.fullmatch(val) else None
    except (OSError, UnicodeError):
        return None


def nested_delegation_context(env: dict[str, str] | None = None) -> dict[str, str | None]:
    """Detect when Claude Code or Codex is running as a child subagent of APUS Reflex Harness."""
    src = env if env is not None else os.environ
    managed_by = (src.get("APUS_REFLEX_MANAGED_BY") or "").strip() or None
    parent_session = (src.get("APUS_REFLEX_PARENT_SESSION") or "").strip() or None
    return {
        "managed_by": managed_by,
        "parent_session": parent_session,
        "is_nested": bool(managed_by == "dsh" or parent_session),
    }
