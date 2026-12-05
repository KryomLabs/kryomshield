"""Console secret-handling guard tests (Gap 3).

Static guarantees over the shipped console JS: credentials must live
in tab-scoped sessionStorage and carry the client-side TTL envelope.
No console JS may use localStorage; no secret literal may appear in
source.
The classic dashboard (deleted 2026-12-02) kept only non-secret
layout state in localStorage; its runtime key had migrated to
sessionStorage too.
"""

import re
from pathlib import Path

WEB = Path("app/dashboard_web")
CONSOLE_JS = sorted(WEB.glob("console*.js"))


def _read(path):
    return Path(path).read_text(encoding="utf-8")


def test_console_js_files_exist():
    assert len(CONSOLE_JS) == 11, [p.name for p in CONSOLE_JS]


def test_localstorage_not_used_in_console_js():
    """Console JS keeps everything in tab-scoped sessionStorage."""
    for path in CONSOLE_JS:
        source = _read(path)
        assert "localStorage" not in source, path.name
        assert "kryomshield_api_key" not in source


def test_credentials_use_tab_scope_with_ttl():
    """Key/token writes go to sessionStorage with an expiry envelope."""
    api = _read(WEB / "console-api.js")
    assert "SECRET_TTL_MS" in api
    assert "sessionStorage.setItem" in api
    assert '"kryomshield_session_token"' in api  # console-owned session key
    assert "kryomshield_ent_session" not in api  # dead key must stay dead


def test_no_hardcoded_secret_literals_in_console_js():
    """No `key = "value"`-style secret literals in shipped console JS."""
    pattern = re.compile(
        r"(api[_-]?key|password|passwd|secret)\s*[:=]\s*[\"'][^\"'\s]{4,}",
        re.IGNORECASE,
    )
    for path in CONSOLE_JS:
        for lineno, line in enumerate(_read(path).splitlines(), start=1):
            if "STORAGE" in line or "SECRET_TTL_MS" in line:
                continue  # key *names*, not key *values*
            assert not pattern.search(line), f"{path.name}:{lineno}: {line.strip()}"


def test_classic_files_deleted_nothing_to_audit():
    """Classic page deleted 2026-12-02: no legacy JS left to audit."""
    for name in ("index.html", "style.css", "app.js", "enterprise.js",
                 "twin.js", "defense.js"):
        assert not (WEB / name).exists(), name
