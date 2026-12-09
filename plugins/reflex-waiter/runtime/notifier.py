"""Deduplicated desktop notifications (macOS osascript + Linux notify-send) without shell interpolation."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess


def send_macos_notification(title: str, body: str, subtitle: str = "APUS Reflex Waiter") -> bool:
    """Deliver a native desktop notification safely via argv; never raises."""
    if os.environ.get("APUS_REFLEX_DISABLE_NOTIFY") == "1":
        return False
    clean_title = " ".join(title.split())[:120]
    clean_sub = " ".join(subtitle.split())[:80]
    clean_body = " ".join(body.split())[:240]
    system = platform.system()

    if system == "Darwin":
        script = (
            "on run argv\n"
            "  display notification (item 3 of argv) with title (item 1 of argv) subtitle (item 2 of argv)\n"
            "end run\n"
        )
        try:
            subprocess.run(
                ["osascript", "-", clean_title, clean_sub, clean_body],
                input=script,
                text=True,
                capture_output=True,
                timeout=3,
                check=False,
            )
            return True
        except (OSError, subprocess.SubprocessError):
            return False

    if system == "Linux" and shutil.which("notify-send"):
        try:
            subprocess.run(
                ["notify-send", f"{clean_title} ({clean_sub})", clean_body],
                text=True,
                capture_output=True,
                timeout=3,
                check=False,
            )
            return True
        except (OSError, subprocess.SubprocessError):
            return False

    return False
