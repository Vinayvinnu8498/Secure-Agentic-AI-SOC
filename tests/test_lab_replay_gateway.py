"""SOC-LAB-001: preserve the trust boundary for analyst-collected Windows metadata."""

import hashlib
import json

import pytest

import tool_gateway
from review_service import ReviewerContext
from SOC_LAB_001_prepare_evidence import build_prepared
from safe_evidence import EvidenceBatch


@pytest.fixture
def approved_snapshot(tmp_path, monkeypatch):
    """Tiny synthetic test fixture, not a claim about the user's Windows logs."""
    source = {
        "case_id": "SOC-LAB-001",
        "collection_type": "observed_event_metadata",
        "collected_at_utc": "2026-11-23T22:17:53Z",
        "assessment": "Unknown; sample for gateway tests only",
        "defender": {
            "old_hash": "0x7744E86D",
            "changed_setting": "WdConfigHash",
            "source": "Microsoft-Windows-Windows Defender/Operational",
            "timestamp_utc": "2026-11-22T18:42:52Z",
            "event_id": 5007,
            "new_hash": "0x846E910C",
            "record_id": 8977,
        },
        "powershell_event_references": [{
            "record_id": 50919,
            "event_id": 4104,
            "timestamp_utc": "2026-11-22T18:40:50Z",
            "script_block_id": "4f944a76-39a9-4f67-849b-2b5bee1e77a0",
        }],
        "known_gaps": ["No causal relationship established"],
    }
    raw = json.dumps(source).encode("utf-8")
    (tmp_path / "SOC-LAB-001-observed.json").write_bytes(raw)
    (tmp_path / "SOC-LAB-001-prepared.json").write_text(
        json.dumps(build_prepared(raw)), encoding="utf-8",
    )
    monkeypatch.setattr(tool_gateway, "LAB_COLLECTION_DIR", tmp_path)
    monkeypatch.setattr(tool_gateway, "LAB_SNAPSHOT_SHA256", hashlib.sha256(raw).hexdigest())
    events = []
    monkeypatch.setattr(tool_gateway, "write_audit_event", lambda **event: events.append(event))
    return tmp_path, events


def test_approved_replay_reuses_validated_contract(approved_snapshot, monkeypatch):
    import evidence_adapters
    import evidence_sources

    monkeypatch.setattr(
        evidence_adapters,
        "WINDOWS_SNAPSHOT_SHA256",
        tool_gateway.LAB_SNAPSHOT_SHA256,
    )
    monkeypatch.setattr(
        evidence_sources,
        "WINDOWS_SNAPSHOT_SHA256",
        tool_gateway.LAB_SNAPSHOT_SHA256,
    )

    _, events = approved_snapshot
    result = tool_gateway.get_authorized_evidence_case(
        "SOC-LAB-001", ReviewerContext("analyst-lab", "security_analyst"),
        thread_id="lab-test-thread",
    )
    assert result["tool_lookup"]["tool"] == "lookup_approved_lab_case"
    assert result["tool_lookup"]["action_executed"] is False
    assert result["evidence_case"]["case_id"] == "SOC-LAB-001"
    assert len(result["evidence_case"]["events"]) == 2
    assert result["evidence_case"]["known_gaps"]
    batch = EvidenceBatch.model_validate(result["validated_evidence"])
    assert batch.case_id == "SOC-LAB-001" and batch.mode == "replay"
    assert len(batch.records) == 2
    assert all(r.source_event_id in {"DEF-5007-8977", "PS-4104-50919"} for r in batch.records)
    assert any(e["event_type"] == "tool_access_allowed" and e["thread_id"] == "lab-test-thread" for e in events)


def test_other_role_is_denied_even_if_files_exist(approved_snapshot):
    _, events = approved_snapshot
    with pytest.raises(PermissionError):
        tool_gateway.get_authorized_evidence_case(
            "SOC-LAB-001", ReviewerContext("viewer", "viewer"))
    assert any(e["event_type"] == "tool_access_denied" for e in events)


def test_changed_source_bytes_fail_closed(approved_snapshot):
    folder, _ = approved_snapshot
    (folder / "SOC-LAB-001-observed.json").write_bytes(b'{}')
    with pytest.raises(ValueError, match="hash mismatch"):
        tool_gateway.get_authorized_evidence_case(
            "SOC-LAB-001", ReviewerContext("analyst", "security_analyst"))


def test_changed_prepared_batch_fails_closed(approved_snapshot):
    folder, _ = approved_snapshot
    target = folder / "SOC-LAB-001-prepared.json"
    payload = json.loads(target.read_text())
    payload["evidence_case"]["events"][0]["details"] += " FALSE"
    target.write_text(json.dumps(payload))
    with pytest.raises(ValueError, match="differs from approved"):
        tool_gateway.get_authorized_evidence_case(
            "SOC-LAB-001", ReviewerContext("analyst", "security_analyst"))


def test_invalid_alert_tool_arguments_cannot_choose_paths(approved_snapshot):
    with pytest.raises(ValueError):
        tool_gateway.execute_agent_tool(
            "lookup_approved_lab_case", {"alert_id": "SOC-LAB-002"},
            ReviewerContext("analyst", "security_analyst"))
    with pytest.raises(ValueError):
        tool_gateway.execute_agent_tool(
            "lookup_approved_lab_case", {"alert_id": "SOC-LAB-001", "path": "../secrets"},
            ReviewerContext("analyst", "security_analyst"))


def test_legacy_synthetic_tool_remains_separate(approved_snapshot):
    lookup = tool_gateway.execute_agent_tool(
        "lookup_simulated_alert", {"alert_id": "SOC-001"},
        ReviewerContext("analyst", "security_analyst"))
    assert lookup["data"]["source"] == "identity-sim"
    assert lookup["tool"] == "lookup_simulated_alert"
    with pytest.raises(ValueError):
        tool_gateway.execute_agent_tool(
            "lookup_simulated_alert", {"alert_id": "SOC-LAB-001"},
            ReviewerContext("analyst", "security_analyst"))


def test_http_lab_replay_requires_standard_evidence_mode(monkeypatch, tmp_path):
    """The lab replay cannot be mislabeled as an agentic or MCP investigation."""
    import secrets
    import time
    import jwt
    from fastapi.testclient import TestClient
    import audit_log
    import main
    from auth import JWT_ISSUER, JWT_AUDIENCE, JWT_ALGORITHM

    secret = secrets.token_urlsafe(48)
    monkeypatch.setenv("SOC_JWT_SECRET", secret)
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")
    now = int(time.time())
    token = jwt.encode({
        "sub": "lab-test-analyst",
        "role": "security_analyst",
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now, "nbf": now, "exp": now + 300,
    }, secret, algorithm=JWT_ALGORITHM)
    headers = {"Authorization": "Bearer " + token}
    alert = {
        "alert_id": "SOC-LAB-001",
        "source": "windows-eventlog-replay",
        "severity": "medium",
        "description": "Historical Windows Defender WdConfigHash change with nearby PowerShell metadata.",
    }
    client = TestClient(main.app)
    for query in (
        "?evidence_mode=true&agentic_mode=true",
        "?evidence_mode=true&mcp_preflight=true",
    ):
        response = client.post("/alerts/agent/investigate" + query, headers=headers, json=alert)
        assert response.status_code == 400
    wrong_source = dict(alert, source="identity-sim")
    response = client.post(
        "/alerts/agent/investigate?evidence_mode=true",
        headers=headers, json=wrong_source,
    )
    assert response.status_code == 400
