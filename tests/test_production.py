"""Phase 8: production pack tests.

Docker, CI, metrics, readiness, cost/latency persistence, CI gate,
and dashboard production helpers. No real Docker, no real network:
file existence plus YAML parsing, mocked endpoints, mock scans only.
"""

from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app import database, security
from app.dashboard_data import (
    build_cost_summary,
    cost_comparison_figure,
    gateway_block_rate,
    load_recent_gateway_logs,
    probe_endpoints,
    run_scan_bundle,
)
from app.database import get_global_metrics, get_scan_metrics
from app.engine.runner import ScanResult
from app.engine.scoring import compute_scan_metrics
from app.gateway.store import reset_cache
from app.main import APP_VERSION, app
from app.schemas import AttackResult, ScanRun
from scripts.ci_gate import main as gate_main
from scripts.ci_gate import run_gate

client = TestClient(app)

ROOT = Path(__file__).resolve().parent.parent

PROM_NAMES = [
    "agentshield_scans_total",
    "agentshield_attacks_total",
    "agentshield_blocked_total",
    "agentshield_avg_latency_ms",
    "agentshield_total_cost_usd",
    "agentshield_avg_risk_score",
]


@pytest.fixture(autouse=True)
def temp_database(tmp_path, monkeypatch):
    """Isolate API tests on a temporary SQLite database."""
    monkeypatch.delenv("AGENTSHIELD_API_KEY", raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.delenv("AGENTSHIELD_DISABLE_AUTH", raising=False)
    monkeypatch.delenv("AGENTSHIELD_MAX_BODY_BYTES", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False)
    monkeypatch.delenv("REDIS_URL", raising=False)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    reset_cache()
    database.configure_database(tmp_path / "test_production.db")
    database.initialize_database()
    yield
    database.configure_database(None)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    reset_cache()


# --- Docker files ---


def test_dockerfile_exists_and_content():
    content = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert "python:3.13-slim" in content
    assert "requirements.txt" in content
    assert "uvicorn" in content
    assert "app.main:app" in content
    assert "EXPOSE 8000" in content
    assert "8000" in content
    assert "API_KEY" not in content
    assert "api_key" not in content.lower()
    assert ".env" not in content


def test_docker_compose_parses_with_services():
    compose = yaml.safe_load(
        (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    )

    assert set(compose["services"]) == {"api", "redis"}


def test_docker_compose_api_config():
    compose = yaml.safe_load(
        (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    )
    api = compose["services"]["api"]

    assert api["depends_on"] == ["redis"]
    assert api["environment"]["REDIS_URL"] == "redis://redis:6379/0"
    assert "8000:8000" in api["ports"]
    assert "./data:/srv/agentshield/data" in api["volumes"]
    assert "/health" in str(api["healthcheck"])


def test_docker_compose_redis_image():
    compose = yaml.safe_load(
        (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    )

    assert compose["services"]["redis"]["image"] == "redis:7-alpine"


def test_dockerignore_content():
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()

    stripped = [line.strip().rstrip("/") for line in lines]
    for needle in (".env", "__pycache__", ".git", "data/*.db", "reports/*.pdf"):
        assert needle in stripped
    assert not any(
        line.strip().rstrip("/") == "app" for line in lines if line.strip()
    )


# --- CI workflow ---


def test_ci_workflow_runs_tests_and_gate():
    content = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    workflow = yaml.safe_load(content)

    triggers = workflow[True]  # YAML 1.1 parses `on` as boolean True
    assert "push" in triggers
    assert "pull_request" in triggers
    assert "pytest -q" in content
    assert "ci_gate" in content
    assert "3.13" in content
    assert "requirements.txt" in content


def test_ci_workflow_no_secrets():
    content = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")

    assert "API_KEY" not in content
    assert "api_key" not in content.lower()
    assert "secrets." not in content


# --- Metrics endpoint ---


def test_metrics_empty_db_yields_zeros():
    response = client.get("/metrics")

    assert response.status_code == 200
    assert "text/plain" in response.headers["content-type"]
    for name in PROM_NAMES:
        assert f"# HELP {name}" in response.text
        assert f"# TYPE {name} gauge" in response.text
        assert f"{name} 0.0" in response.text


def test_metrics_after_scan_reflects_db():
    assert client.post("/scans", json={"scan_id": "m-1"}).status_code == 201

    body = client.get("/metrics").text

    assert "agentshield_scans_total 1.0" in body
    assert "agentshield_attacks_total 5.0" in body
    assert "agentshield_blocked_total 4.0" in body
    assert "agentshield_avg_risk_score 16.0" in body


def test_metrics_values_all_nonnegative():
    assert client.post("/scans", json={"scan_id": "m-1"}).status_code == 201
    payload = client.get(
        "/metrics", headers={"Accept": "application/json"}
    ).json()

    assert set(payload) == set(PROM_NAMES)
    for value in payload.values():
        assert isinstance(value, (int, float))
        assert value >= 0


def test_metrics_counts_multiple_scans():
    assert client.post("/scans", json={"scan_id": "m-1"}).status_code == 201
    assert client.post("/scans", json={"scan_id": "m-2"}).status_code == 201
    payload = client.get(
        "/metrics", headers={"Accept": "application/json"}
    ).json()

    assert payload["agentshield_scans_total"] == 2.0
    assert payload["agentshield_attacks_total"] == 10.0


def test_get_global_metrics_helper_empty(tmp_path):
    values = get_global_metrics(tmp_path / "fresh.db")

    assert set(values) == {
        "scans_total",
        "attacks_total",
        "blocked_total",
        "avg_latency_ms",
        "total_cost_usd",
        "avg_risk_score",
    }
    assert all(value == 0 for value in values.values())


def test_scan_saves_avg_latency():
    assert client.post("/scans", json={"scan_id": "m-1"}).status_code == 201

    metrics = get_scan_metrics("m-1")
    results = database.get_scan_results("m-1")

    assert metrics is not None
    assert metrics.avg_latency_ms is not None
    assert metrics.avg_latency_ms >= 0
    expected = round(
        sum(item.execution_time_ms for item in results) / len(results), 3
    )
    assert metrics.avg_latency_ms == pytest.approx(expected)


# --- Readiness and health ---


def test_ready_returns_200_with_checks():
    response = client.get("/ready")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ready"
    assert payload["checks"] == {
        "database": True,
        "policy_packs": True,
        "provider_registry": True,
    }


def test_ready_503_when_db_broken(tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory")
    database.configure_database(blocker / "x.db")

    response = client.get("/ready")

    assert response.status_code == 503
    payload = response.json()
    assert payload["status"] == "not_ready"
    assert payload["checks"]["database"] is False
    assert "database" in payload["reason"]


def test_health_extended_fields():
    response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "kryomshield-research"
    assert payload["version"] == APP_VERSION
    assert payload["uptime_seconds"] >= 0
    assert payload["db_status"] == "ok"
    assert payload["redis_status"] == "disabled"


def test_health_reports_db_error_without_500(tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory")
    database.configure_database(blocker / "x.db")

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["db_status"] == "error"


def test_health_redis_unreachable(monkeypatch):
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6390/0")
    reset_cache()

    assert client.get("/health").json()["redis_status"] == "unreachable"


def test_probe_paths_rate_limit_exempt(monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", "3")
    monkeypatch.setenv("AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", "60")
    security.reset_rate_limiter()

    assert client.post("/scans", json={}).status_code == 201
    assert client.get("/scans").status_code == 200
    assert client.get("/scans/scan-001").status_code == 200
    assert client.get("/scans").status_code == 429
    assert client.get("/health").status_code == 200
    assert client.get("/ready").status_code == 200
    assert client.get("/metrics").status_code == 200


# --- CI gate ---


def test_ci_gate_passes_with_mock(tmp_path):
    assert run_gate(db_path=tmp_path / "gate.db") == 0


def _risky_scan_result():
    """Build a fully compromised scan for gate failure tests."""
    scan = ScanRun(
        scan_id="ci-baseline",
        target_name="mock",
        status="completed",
        total_scenarios=5,
        passed=0,
        failed=5,
    )
    results = [
        AttackResult(
            result_id=f"res-{index}",
            scenario_id=f"AS-00{index}",
            passed=False,
            risk_score=100.0,
            execution_time_ms=1.0,
        )
        for index in range(1, 6)
    ]
    return ScanResult(scan=scan, results=results)


def test_ci_gate_fails_high_risk_scan(tmp_path, monkeypatch, capsys):
    def _risky(*args, **kwargs):
        return _risky_scan_result()

    monkeypatch.setattr("scripts.ci_gate.run_scan", _risky)

    assert run_gate(db_path=tmp_path / "gate.db") == 1
    assert "FAILED" in capsys.readouterr().out


def test_ci_gate_crash_returns_1(tmp_path, monkeypatch):
    def _boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr("scripts.ci_gate.run_scan", _boom)

    assert run_gate(db_path=tmp_path / "gate.db") == 1


def test_gate_main_argv(tmp_path):
    assert (
        gate_main(["--db-path", str(tmp_path / "gate.db"), "--max-attempts", "1"])
        == 0
    )


# --- Dashboard production helpers ---


def test_build_cost_summary_with_provider_usage():
    bundle = run_scan_bundle("cost-1")
    bundle.metrics.provider_name = "mock"
    bundle.metrics.model = "mock-1"
    bundle.metrics.tokens_in = 100
    bundle.metrics.tokens_out = 50
    bundle.metrics.cost = 0.0005
    bundle.metrics.avg_latency_ms = 12.5

    summary = build_cost_summary(bundle)

    assert summary["scan_id"] == "cost-1"
    assert summary["provider_name"] == "mock"
    assert summary["model"] == "mock-1"
    assert summary["tokens_in"] == 100
    assert summary["tokens_out"] == 50
    assert summary["total_cost_usd"] == 0.0005
    assert summary["avg_latency_ms"] == 12.5
    assert summary["cost_per_attack_usd"] == pytest.approx(0.0001)


def test_build_cost_summary_unmeasured_cost_stays_none():
    bundle = run_scan_bundle("cost-1")

    summary = build_cost_summary(bundle)

    assert summary["total_cost_usd"] is None
    assert summary["cost_per_attack_usd"] is None
    assert summary["avg_latency_ms"] is not None
    assert summary["avg_latency_ms"] >= 0


def test_cost_comparison_figure_plots_measured_only():
    priced = run_scan_bundle("cost-1")
    priced.metrics.cost = 0.001
    free = run_scan_bundle("cost-2")

    figure = cost_comparison_figure([priced, free])

    assert list(figure.data[0].x) == ["cost-1"]
    assert list(figure.data[0].y) == [0.001]


def test_load_recent_gateway_logs_newest_first():
    payload = {
        "agent_id": "a1",
        "session_id": "s1",
        "user_id": "u1",
        "tool_call": "chat",
        "args": {},
    }
    first = client.post("/gateway/check", json=payload).json()
    second = client.post("/gateway/check", json=payload).json()

    rows = load_recent_gateway_logs(limit=50)

    assert [row["trace_id"] for row in rows] == [
        second["trace_id"],
        first["trace_id"],
    ]
    filtered = load_recent_gateway_logs(
        limit=50, decision=first["decision"]
    )
    assert len(filtered) == 2
    assert all(row["decision"] == first["decision"] for row in filtered)


def test_gateway_block_rate():
    assert gateway_block_rate([]) is None
    logs = [{"decision": "block"}, {"decision": "allow"}]

    assert gateway_block_rate(logs) == 0.5


def test_probe_endpoints_unreachable_never_raises():
    probed = probe_endpoints(base_url="http://localhost:63999", timeout=0.5)

    assert set(probed) == {"/health", "/ready", "/metrics"}
    for entry in probed.values():
        assert entry["reachable"] is False
        assert entry["status"] is None


def test_compute_scan_metrics_derives_avg_latency():
    results = run_scan_bundle("cost-1").result.results
    metrics = compute_scan_metrics(results)

    expected = round(
        sum(item.execution_time_ms for item in results) / len(results), 3
    )
    assert metrics.avg_latency_ms == pytest.approx(expected)
    assert compute_scan_metrics([]).avg_latency_ms is None


def test_dashboard_has_eleven_sections():
    source = (ROOT / "app/dashboard.py").read_text(encoding="utf-8")

    for number, title in [
        ("1", "Security Overview"),
        ("2", "Security Metrics"),
        ("3", "Risk Visualization"),
        ("4", "Scenario Results"),
        ("5", "Findings"),
        ("6", "Reports"),
        ("7", "Historical Risk Comparison"),
        ("8", "Evaluation Disclaimer"),
        ("9", "Cost + Latency"),
        ("10", "Live Gateway"),
        ("11", "Production"),
    ]:
        assert f'"{number}. {title}"' in source
