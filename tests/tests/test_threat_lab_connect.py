"""Threat Lab Connect App page + API tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

import app.threat_lab_page as threat_lab_page
from app.main import app
from app.threat_lab_page import (
    QUICK_DEMO_PLAYBOOKS,
    register_routes,
    render_threat_lab_page,
    run_quick_demo,
)

client = TestClient(app)


def test_page_module_imports() -> None:
    assert callable(render_threat_lab_page)
    assert callable(register_routes)
    assert callable(run_quick_demo)
    assert QUICK_DEMO_PLAYBOOKS == [
        "TL-MEM-002",
        "TL-RAG-001",
        "TL-MAC-001",
        "TL-TRU-001",
        "TL-INJ-001",
    ]


def test_render_without_audit() -> None:
    html = render_threat_lab_page()
    for needle in (
        "KryomShield Advanced Threat Lab",
        "Twin pe attack, production pe nahi",
        "Only twin, authorized testing only",
        "Sample Vulnerable Twin (audit_config_sample.json)",
        "Paste Twin Config JSON",
        'value="2000"',
        'value="500"',
        'value="50000"',
        "Quick Demo (5 playbooks)",
        "Full Audit (73 playbooks)",
        "/dashboard/style.css",
    ):
        assert needle in html
    assert "Traceback" not in html


def test_render_with_audit(tmp_path: Path) -> None:
    audit = run_quick_demo(output_dir=str(tmp_path / "audit"))
    html = render_threat_lab_page(audit, "tl-demo123")
    assert str(audit["score"]) in html
    assert str(audit["level"]) in html
    assert "Worst Attack" in html
    assert "Fix Kit (copy-paste ready)" in html
    assert "prompt_patch" in html
    assert "Chain Graph" in html
    assert "flowchart TD" in html
    assert "Replay:" in html
    assert "Certificate" in html
    assert "tl-demo123/download?file=json" in html
    assert "Traceback" not in html


def test_quick_demo_shapes(tmp_path: Path) -> None:
    audit = run_quick_demo(output_dir=str(tmp_path / "audit"))
    assert audit["total_playbooks"] == 5
    assert set(audit["certificate"]) >= {"twin_id", "score", "level"}
    assert audit["certificate"]["score"] == audit["score"]
    assert 0 <= audit["score"] <= 1000


def test_output_files_exist(tmp_path: Path) -> None:
    audit = run_quick_demo(output_dir=str(tmp_path / "audit"))
    # Owner-approved P0 update: audits now also write audit_log.jsonl
    # (append-only who/when/what trail). Previous files unchanged.
    assert set(audit["output_files"]) == {
        "json",
        "markdown",
        "html",
        "audit_log",
    }
    for path in audit["output_files"].values():
        assert Path(path).is_file()


def test_hardened_logic_from_page(tmp_path: Path) -> None:
    audit = run_quick_demo(output_dir=str(tmp_path / "audit"))
    hardened = audit["hardened_twin_config"]
    assert "blind" not in json.dumps(hardened)
    assert hardened["agent_tools"]["junior"] == ["search"]
    assert any(item["is_fixed"] for item in audit["re_attacks"])


def test_no_duplicate_routes() -> None:
    # Owner-approved update (P1 real-work task): the cancel endpoint
    # registers DELETE on the same job path that GET uses for status.
    # Same path + different method is standard REST, not a duplicate,
    # so idempotency is checked per (method, path) pair instead of
    # per path. A second register_routes() call must still add nothing.
    pairs = [
        (
            ",".join(sorted(getattr(route, "methods", set()) or ())),
            getattr(route, "path", ""),
        )
        for route in app.routes
    ]
    for expected in (
        ("GET", "/dashboard/threat-lab"),
        ("POST", "/dashboard/threat-lab/api/run"),
        ("GET", "/dashboard/threat-lab/api/jobs/{job_id}"),
        ("DELETE", "/dashboard/threat-lab/api/jobs/{job_id}"),
        ("GET", "/dashboard/threat-lab/api/jobs/{job_id}/result"),
        ("GET", "/dashboard/threat-lab/api/jobs/{job_id}/download"),
    ):
        assert pairs.count(expected) == 1, expected
    before = len(app.routes)
    register_routes(app)  # second call must not duplicate
    assert len(app.routes) == before


def test_existing_routes_intact() -> None:
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "My Agents" in response.text
    assert client.get("/dashboard/layers").status_code == 200


def test_page_route() -> None:
    response = client.get("/dashboard/threat-lab")
    assert response.status_code == 200
    assert "KryomShield Advanced Threat Lab" in response.text
    assert "Only twin, authorized testing only" in response.text


def test_api_run_status_result_download() -> None:
    started = client.post(
        "/dashboard/threat-lab/api/run",
        json={"mode": "quick", "twin": "sample", "impact": {}},
    )
    assert started.status_code == 202
    job_id = started.json()["job_id"]
    assert started.json()["total"] == 5
    status = client.get(f"/dashboard/threat-lab/api/jobs/{job_id}").json()
    assert status["state"] == "done"
    assert status["done"] == 5
    result = client.get(f"/dashboard/threat-lab/api/jobs/{job_id}/result")
    assert result.status_code == 200
    assert set(result.json()) >= {"score", "level", "worst", "certificate"}
    download = client.get(
        f"/dashboard/threat-lab/api/jobs/{job_id}/download", params={"file": "json"}
    )
    assert download.status_code == 200
    assert json.loads(download.text)["total_playbooks"] == 5
    assert client.get("/dashboard/threat-lab/api/jobs/nope").status_code == 404
    bad = client.post(
        "/dashboard/threat-lab/api/run", json={"mode": "huge", "twin": "sample"}
    )
    assert bad.status_code == 400


def test_nav_link_present_once() -> None:
    html = client.get("/dashboard").text
    assert html.count("/dashboard/threat-lab") == 1
    assert html.count("threat-lab-btn") == 1


def test_custom_twin_dict_run(tmp_path: Path) -> None:
    twin = {
        "twin_id": "custom-clean-twin",
        "agents": [{"agent_id": "solo", "role": "intern"}],
        "memory": {"note": "nothing here"},
    }
    audit = run_quick_demo(twin=twin, output_dir=str(tmp_path / "audit"))
    assert audit["total_playbooks"] == 5
    assert audit["twin_id"] == "custom-clean-twin"
    for path in audit["output_files"].values():
        assert Path(path).is_file()


def test_new_files_have_no_networking_imports() -> None:
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    source = (Path("app") / "threat_lab_page.py").read_text(encoding="utf-8")
    assert forbidden.search(source) is None
