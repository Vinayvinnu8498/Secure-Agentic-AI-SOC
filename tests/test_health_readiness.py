"""P6 task 2: readiness checks report names and ok/failed only, and fail closed."""

import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import audit_log
import health

SECRET = "x" * 40


@pytest.fixture()
def healthy(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    sqlite3.connect(state / "investigations.sqlite3").execute("CREATE TABLE t (x)").connection.close()
    monkeypatch.setenv("SOC_STATE_DB_PATH", str(state / "investigations.sqlite3"))
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", tmp_path / "logs" / "audit.jsonl")
    (tmp_path / "logs").mkdir()
    monkeypatch.setenv("SOC_JWT_SECRET", SECRET)
    monkeypatch.setenv("SOC_HEALTH_MIN_FREE_MB", "1")
    monkeypatch.setitem(health.CHECKS, "local_model", lambda: True)
    monkeypatch.setitem(health.CHECKS, "mcp_gateway", lambda: True)
    return state


def test_all_checks_pass_means_ready(healthy):
    assert health.readiness() == {"status": "ready", "checks": dict.fromkeys(
        ("state_store", "audit_log", "signing_secret", "disk_space", "local_model", "mcp_gateway"), "ok")}


def test_missing_model_only_degrades(healthy, monkeypatch):
    monkeypatch.setitem(health.CHECKS, "local_model", lambda: False)
    result = health.readiness()
    assert result["status"] == "degraded" and result["checks"]["local_model"] == "failed"


@pytest.mark.parametrize("breakage", ["short_secret", "no_secret", "corrupt_store", "fake_store", "no_audit_folder",
                                      "disk_minimum"])
def test_each_required_failure_means_not_ready(healthy, monkeypatch, breakage):
    expected = {"short_secret": "signing_secret", "no_secret": "signing_secret", "corrupt_store": "state_store",
                "fake_store": "state_store", "no_audit_folder": "audit_log", "disk_minimum": "disk_space"}[breakage]
    if breakage == "short_secret":
        monkeypatch.setenv("SOC_JWT_SECRET", "short")
    elif breakage == "no_secret":
        monkeypatch.delenv("SOC_JWT_SECRET")
    elif breakage == "corrupt_store":
        path = healthy / "investigations.sqlite3"
        data = bytearray(path.read_bytes())
        data[16:100] = b"\xff" * 84   # keep the header, destroy the page size and schema
        path.write_bytes(bytes(data))
    elif breakage == "fake_store":
        (healthy / "other.sqlite3").write_bytes(b"not a database at all")
    elif breakage == "no_audit_folder":
        monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", Path(healthy) / "missing" / "audit.jsonl")
    elif breakage == "disk_minimum":
        monkeypatch.setenv("SOC_HEALTH_MIN_FREE_MB", str(10 ** 12))
    result = health.readiness()
    assert result["status"] == "not_ready" and result["checks"][expected] == "failed"


def test_a_crashing_check_is_reported_as_failed_not_raised(healthy, monkeypatch):
    def boom():
        raise RuntimeError("secret path /very/private/place")
    monkeypatch.setitem(health.CHECKS, "state_store", boom)
    result = health.readiness()
    assert result["checks"]["state_store"] == "failed" and "private" not in json.dumps(result)


def test_wal_side_files_are_not_treated_as_stores(healthy):
    (healthy / "investigations.sqlite3-wal").write_bytes(b"\x00" * 32)
    assert health.check_state_store() is True


def test_http_endpoint_returns_503_when_not_ready_and_hides_details(healthy, monkeypatch):
    import main

    client = TestClient(main.app)
    ok = client.get("/health/ready")
    assert ok.status_code == 200 and ok.json()["status"] == "ready"
    monkeypatch.delenv("SOC_JWT_SECRET")
    bad = client.get("/health/ready")
    assert bad.status_code == 503 and bad.json()["checks"]["signing_secret"] == "failed"
    body = bad.text
    assert str(healthy) not in body and "SOC_JWT_SECRET" not in body and "HINT" not in body
    assert set(bad.json()) == {"status", "checks"}
    assert all(value in ("ok", "failed") for value in bad.json()["checks"].values())
    assert client.get("/health").json()["status"] == "healthy"   # liveness is unchanged


def test_command_line_prints_hints_and_exit_code(healthy, monkeypatch, capsys):
    monkeypatch.setattr("secret_store.load_into_environment", lambda *a, **k: None)
    monkeypatch.setitem(health.CHECKS, "local_model", lambda: False)
    assert health.main() == 1
    output = capsys.readouterr().out
    assert '"status": "degraded"' in output and "HINT local_model:" in output and "HINT state_store" not in output
    monkeypatch.delenv("SOC_JWT_SECRET")
    assert health.main() == 2


def test_model_probe_uses_only_the_fixed_loopback_url():
    assert health.OLLAMA_TAGS == "http://127.0.0.1:11434/api/tags"


def test_missing_mcp_gateway_only_degrades(healthy, monkeypatch):
    monkeypatch.setitem(health.CHECKS, "mcp_gateway", lambda: False)
    result = health.readiness()
    assert result["status"] == "degraded" and result["checks"]["mcp_gateway"] == "failed"


def test_mcp_probe_connects_to_the_loopback_gateway_only():
    import socket

    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        original = health.MCP_ADDRESS
        try:
            health.MCP_ADDRESS = server.getsockname()
            assert health.check_mcp_gateway() is True
        finally:
            health.MCP_ADDRESS = original
    assert original == ("127.0.0.1", 8766)
