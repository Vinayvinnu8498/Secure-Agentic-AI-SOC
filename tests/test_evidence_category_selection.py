"""Milestone 210A: bounded, read-only selections over approved SOC evidence."""

import copy
import json

import pytest

import audit_log
import tool_gateway
from review_service import ReviewerContext


@pytest.fixture(autouse=True)
def isolated_audit(monkeypatch, tmp_path):
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")


@pytest.fixture
def analyst():
    return ReviewerContext("analyst-210a", "security_analyst")


@pytest.mark.parametrize(
    ("category", "expected_ids"),
    [
        ("authentication", ["EV-001", "EV-002", "EV-003"]),
        ("device", ["EV-004"]),
        ("file", ["EV-005"]),
    ],
)
def test_category_returns_consistent_validated_evidence(
    analyst, category, expected_ids
):
    result = tool_gateway.get_authorized_evidence_category(
        "SOC-001", analyst, category=category, thread_id="thread-210a"
    )
    assert set(result) == {
        "tool_lookup",
        "evidence_case",
        "validated_evidence",
        "qualified_evidence",
    }

    qualified = result["qualified_evidence"]
    assert qualified["contract_version"] == "3.0"
    assert qualified["case_id"] == "CASE-001"
    assert qualified["mode"] == "replay"
    assert len(qualified["records"]) == len(expected_ids)
    assert {
        record["source_event_id"]
        for record in qualified["records"]
    } == set(expected_ids)
    assert all(
        record["provenance"]["acquisition_kind"]
        == "synthetic_fixture"
        for record in qualified["records"]
    )
    assert result["tool_lookup"]["action_executed"] is False
    assert result["validated_evidence"]["mode"] == "replay"
    assert result["evidence_case"]["case_id"] == "CASE-001"
    assert [e["event_id"] for e in result["evidence_case"]["events"]] == expected_ids
    assert [r["source_event_id"] for r in result["validated_evidence"]["records"]] == expected_ids
    assert "No verified MFA outcome" in result["evidence_case"]["known_gaps"]

    # The unchanged graph boundary must accept the selected evidence pair.
    from soc_graph import _build_validated_ollama_case

    rebuilt = _build_validated_ollama_case(result)
    assert [e["event_id"] for e in rebuilt["events"]] == expected_ids

    entries = [json.loads(line) for line in audit_log.AUDIT_LOG_PATH.read_text().splitlines()]
    assert len(entries) == 1
    assert entries[0]["event_type"] == "tool_access_allowed"
    assert entries[0]["thread_id"] == "thread-210a"


def test_unauthorized_actor_is_denied(analyst):
    viewer = ReviewerContext("viewer-210a", "soc_viewer")
    with pytest.raises(PermissionError):
        tool_gateway.get_authorized_evidence_category(
            "SOC-001", viewer, category="device"
        )
    entries = [json.loads(line) for line in audit_log.AUDIT_LOG_PATH.read_text().splitlines()]
    assert entries[-1]["event_type"] == "tool_access_denied"


@pytest.mark.parametrize("category", ["mfa", "ip_reputation", "all", "file;rm -rf", "", None, ["file"], {"file": True}])
def test_unsupported_category_fails_before_lookup(monkeypatch, analyst, category):
    def must_not_lookup(*args, **kwargs):
        pytest.fail("Unsupported category must not invoke gateway")

    monkeypatch.setattr(tool_gateway, "get_authorized_evidence_case", must_not_lookup)
    with pytest.raises(ValueError, match="Unsupported evidence category"):
        tool_gateway.get_authorized_evidence_category(
            "SOC-001", analyst, category=category
        )


def test_unknown_alert_is_not_mapped(analyst):
    with pytest.raises(LookupError):
        tool_gateway.get_authorized_evidence_category(
            "SOC-999", analyst, category="authentication"
        )


@pytest.mark.parametrize(
    "mutate",
    [
        lambda response: response["validated_evidence"]["records"][4].update(
            {"details": "tampered file event"}
        ),
        lambda response: response["evidence_case"]["events"][4].update(
            {"time": "2026-11-18T12:00:00Z"}
        ),
        lambda response: response["validated_evidence"].update(
            {"mode": "live"}
        ),
        lambda response: response["validated_evidence"]["records"].pop(),
        lambda response: response.pop("validated_evidence"),
    ],
)
def test_full_batch_corruption_fails_even_outside_selected_category(
    monkeypatch, analyst, mutate
):
    original = tool_gateway.get_authorized_evidence_case

    def corrupted(*args, **kwargs):
        response = original(*args, **kwargs)
        mutate(response)
        return response

    monkeypatch.setattr(tool_gateway, "get_authorized_evidence_case", corrupted)
    with pytest.raises((ValueError, TypeError)):
        tool_gateway.get_authorized_evidence_category(
            "SOC-001", analyst, category="authentication"
        )


def test_empty_category_does_not_invent_evidence(monkeypatch, analyst):
    original = tool_gateway.get_authorized_evidence_case

    def remove_file_events(*args, **kwargs):
        response = original(*args, **kwargs)
        response["evidence_case"]["events"] = [
            event for event in response["evidence_case"]["events"]
            if event["type"] != "file_access"
        ]
        response["validated_evidence"]["records"] = [
            record for record in response["validated_evidence"]["records"]
            if record["source_event_id"] != "EV-005"
        ]
        return response

    monkeypatch.setattr(tool_gateway, "get_authorized_evidence_case", remove_file_events)
    with pytest.raises(LookupError, match="No verified evidence"):
        tool_gateway.get_authorized_evidence_category(
            "SOC-001", analyst, category="file"
        )


def test_selector_does_not_mutate_gateway_result(monkeypatch, analyst):
    original = tool_gateway.get_authorized_evidence_case
    result = original("SOC-001", analyst)
    before = copy.deepcopy(result)
    monkeypatch.setattr(tool_gateway, "get_authorized_evidence_case", lambda *a, **kw: result)
    selected = tool_gateway.get_authorized_evidence_category(
        "SOC-001", analyst, category="device"
    )
    assert result == before
    selected["evidence_case"]["events"][0]["details"] = "mutated"
    assert result == before


def test_full_gateway_remains_backward_compatible(analyst):
    full = tool_gateway.get_authorized_evidence_case("SOC-001", analyst)
    assert [e["event_id"] for e in full["evidence_case"]["events"]] == [
        "EV-001", "EV-002", "EV-003", "EV-004", "EV-005"
    ]
