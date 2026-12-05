"""Failure diagnostics capture: prove flaky-test causes, never mask.

When a subprocess-based test fails, the interesting question is what
the machine looked like at that moment. This helper writes ONE JSON
diagnostics file per failure into the OS temp folder (never the
repo, never git) so the next failure carries evidence instead of
another guess.

Safety contract (hard rules, no exceptions):

- DIAGNOSTICS ONLY. No retries, no sleeps, no re-runs. The caller
  still fails; this module only records why it might have.
- REDACTED. stdout/stderr tails pass through the shared scrubber,
  and the local home directory is replaced with "~" so usernames
  never land in a diagnostics file.
- METADATA ONLY. File names and sizes are recorded; file contents
  are never copied into diagnostics.
"""

from __future__ import annotations

import json
import logging
import platform
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from agentshield.threat_lab.scrubber import scrub_text

logger = logging.getLogger("agentshield.threat_lab.diagnostics")

DIAGNOSTICS_DIR_NAME = "kryomshield-diagnostics"
_TAIL_LINES = 100


def default_diagnostics_dir() -> Path:
    """Temp diagnostics folder (OS temp, outside the repo)."""
    return Path(tempfile.gettempdir()) / DIAGNOSTICS_DIR_NAME


def _redact(text: Any, home: str) -> str:
    """Scrub secrets and the local home path from one text blob."""
    cleaned = scrub_text(text)
    if home:
        cleaned = cleaned.replace(home, "~")
    return cleaned


def _tail(text: Any, home: str) -> list[str]:
    """Last 100 lines of a text blob, redacted line by line."""
    lines = _redact(text, home).splitlines()
    lines = [line[:300] for line in lines]
    return lines[-_TAIL_LINES:]


def _file_inventory(folder: Path | None) -> list[dict[str, Any]]:
    """Name + size inventory of a folder (contents never read)."""
    if folder is None:
        return []
    try:
        root = Path(folder)
        if not root.exists():
            return []
        rows = []
        for item in sorted(root.rglob("*")):
            try:
                if item.is_file():
                    rows.append({
                        "name": item.relative_to(root).as_posix(),
                        "size_bytes": item.stat().st_size,
                    })
            except OSError:
                continue
        return rows[:200]
    except OSError:
        return []


def capture_failure_diagnostics(
    test_name: str,
    output_dir: str | Path | None = None,
    returncode: int | None = None,
    stdout: Any = "",
    stderr: Any = "",
    started_at: float | None = None,
    ended_at: float | None = None,
    extra: dict[str, Any] | None = None,
    target_dir: str | Path | None = None,
) -> str:
    """Write one redacted diagnostics JSON; return its path (str).

    Never raises: diagnostics must not turn one failure into two.
    The file records environment + timing + tails + a file
    inventory, nothing else.
    """
    try:
        home = str(Path.home())
        end = float(ended_at) if ended_at is not None else time.time()
        start = float(started_at) if started_at is not None else end
        folder = Path(target_dir) if target_dir else \
            default_diagnostics_dir()
        folder.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(end))
        safe_name = "".join(
            c if c.isalnum() else "-" for c in str(test_name))[-60:]
        path = folder / f"diag-{stamp}-{safe_name}.json"
        payload = {
            "test_name": str(test_name),
            "timestamp": time.strftime(
                "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(end)),
            "python_version": sys.version.split()[0],
            "os": f"{platform.system()} {platform.release()}",
            "cwd": _redact(Path.cwd().as_posix(), home),
            "temp_dir": _redact(
                str(output_dir) if output_dir else "", home),
            "temp_dir_exists": bool(output_dir) and Path(
                str(output_dir)).exists(),
            "files": _file_inventory(
                Path(str(output_dir)) if output_dir else None),
            "returncode": returncode,
            "stdout_tail": _tail(stdout, home),
            "stderr_tail": _tail(stderr, home),
            "timing": {
                "started_at": start, "ended_at": end,
                "duration_seconds": round(max(0.0, end - start), 3),
            },
            "extra": {
                str(k): _redact(v, home)[:300]
                for k, v in (extra or {}).items()
            },
        }
        path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False,
                       default=str),
            encoding="utf-8")
        logger.warning("Failure diagnostics written: %s", path.name)
        return str(path)
    except Exception as exc:  # diagnostics must never mask a failure
        logger.warning("Diagnostics capture failed (%s).",
                       type(exc).__name__)
        return ""


__all__ = [
    "DIAGNOSTICS_DIR_NAME",
    "capture_failure_diagnostics",
    "default_diagnostics_dir",
]
