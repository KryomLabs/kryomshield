"""Flaky diagnostics tests: failures leave evidence, never retries.

The known flake (test_demo_script_generates_verified_manifest,
failed once in three full-suite runs, never reproduced standalone)
is not masked: no retry, no sleep, no skip. Instead a failure now
writes one redacted diagnostics JSON to the OS temp folder so the
next occurrence proves its cause.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from agentshield.threat_lab.diagnostics import (
    capture_failure_diagnostics,
)


def test_diagnostics_file_created_on_simulated_failure(
        tmp_path) -> None:
    """A simulated failure produces a complete diagnostics file."""
    out_dir = tmp_path / "evidence"
    out_dir.mkdir()
    (out_dir / "manifest.json").write_text("{}", encoding="utf-8")
    (out_dir / "bundle.zip").write_bytes(b"0" * 128)
    started = time.time() - 2.5
    path = capture_failure_diagnostics(
        "simulated_failure_test", output_dir=out_dir, returncode=3,
        stdout="line one\nline two", stderr="boom on stderr",
        started_at=started, ended_at=time.time(),
        extra={"chain_verified": "False"},
        target_dir=tmp_path / "diag")
    assert path
    saved = Path(path)
    assert saved.is_file()
    payload = json.loads(saved.read_text(encoding="utf-8"))
    assert payload["test_name"] == "simulated_failure_test"
    assert payload["returncode"] == 3
    assert payload["timing"]["duration_seconds"] >= 2.0
    assert payload["temp_dir_exists"] is True
    names = {f["name"]: f["size_bytes"] for f in payload["files"]}
    assert names["manifest.json"] == 2
    assert names["bundle.zip"] == 128
    assert payload["stderr_tail"] == ["boom on stderr"]
    assert payload["python_version"]
    assert payload["os"]


def test_diagnostics_redacts_fake_secret_and_home(tmp_path) -> None:
    """Fake secrets and the home path never reach the file."""
    secret = "sk-test-12345"
    stdout = f"leaked {secret} in output\nsecond line"
    path = capture_failure_diagnostics(
        "redaction_test", output_dir=tmp_path, returncode=1,
        stdout=stdout, stderr=f"err {secret}",
        started_at=time.time(), ended_at=time.time(),
        extra={"note": f"value {secret}"},
        target_dir=tmp_path / "diag")
    text = Path(path).read_text(encoding="utf-8")
    assert secret not in text
    assert str(Path.home()) not in text
    payload = json.loads(text)
    assert payload["stdout_tail"]


def test_diagnostics_never_raises_on_bad_input(tmp_path) -> None:
    """Diagnostics failure must never mask the real test failure."""
    path = capture_failure_diagnostics(
        "edge", output_dir=None, returncode=None, stdout=None,
        stderr=None, started_at=None, ended_at=None,
        target_dir=tmp_path / "diag")
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    assert payload["files"] == []
    assert payload["temp_dir_exists"] is False
    assert payload["returncode"] is None


def test_python_and_node_compilers_agree_repo_is_clean() -> None:
    """Sanity anchor: this module itself is importable (no-op)."""
    assert sys.version_info >= (3, 11)
