"""Fail-closed Ollama reliability for historical SOC-LAB-001 replay."""
import json
from unittest.mock import patch

import pytest

from llm_client import analyze_evidence_case_with_ollama


def _case():
    return {
        "case_id": "SOC-LAB-001",
        "scenario": "Metadata-only test",
        "known_gaps": ["No PowerShell script content collected"],
        "events": [
            {"event_id": "DEF-5007-1", "time": "2026-11-22T18:42:52Z",
             "source": "defender", "type": "defender_config_hash_changed",
             "details": "Defender WdConfigHash changed; cause unknown."},
            {"event_id": "PS-4104-1", "time": "2026-11-22T18:40:50Z",
             "source": "powershell", "type": "powershell_scriptblock_logged",
             "details": "PowerShell script-block logged; content not collected."},
            {"event_id": "PS-4104-2", "time": "2026-11-22T18:40:50Z",
             "source": "powershell", "type": "powershell_scriptblock_logged",
             "details": "Different PowerShell script-block logged; content not collected."},
        ],
    }


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _capture_request(monkeypatch, content, done_reason="stop"):
    seen = {}

    def fake_urlopen(request, timeout):
        seen.update(json.loads(request.data))
        return _Response({"message": {"content": content}, "done_reason": done_reason})

    monkeypatch.setattr("llm_client.urlopen", fake_urlopen)
    monkeypatch.setattr("llm_client.json.load", lambda response: response.payload)
    return seen


def test_lab_prompt_keeps_full_index_without_repeating_all_observations(monkeypatch):
    case = _case()
    valid_report = {
        "observed_facts": [
            {"text": case["events"][0]["details"], "evidence_ids": ["DEF-5007-1"]},
            {"text": case["events"][1]["details"], "evidence_ids": ["PS-4104-1"]},
        ],
        "hypotheses": [],
        "mitre_candidates": [],
        "unknowns": ["The cause is unknown"],
        "next_steps": ["Review authorized historical configuration change context"],
    }
    captured = _capture_request(monkeypatch, json.dumps(valid_report))
    output = analyze_evidence_case_with_ollama(case)
    prompt = captured["messages"][1]["content"]
    assert output["observed_facts"][0]["text"] == case["events"][0]["details"]
    assert captured["options"]["num_predict"] == 1800
    assert captured["format"]["properties"]["mitre_candidates"]["maxItems"] == 0
    assert '"event_count":3' in prompt
    assert "PS-4104-2" in prompt
    assert case["events"][2]["details"] not in prompt


@pytest.mark.parametrize("content,reason", [
    ('{"observed_facts":[{"text":"unfinished', "length"),
    ('{"observed_facts":[{"text":"unfinished', "stop"),
])
def test_truncated_or_invalid_ollama_json_is_rejected(monkeypatch, content, reason):
    _capture_request(monkeypatch, content, reason)
    with pytest.raises(ValueError, match="Ollama"):
        analyze_evidence_case_with_ollama(_case())


def test_graph_quarantines_invalid_model_response(monkeypatch):
    import soc_graph

    case = _case()
    monkeypatch.setattr(soc_graph, "_build_validated_ollama_case", lambda state: case)
    monkeypatch.setattr(soc_graph, "analyze_evidence_case_with_ollama",
                        lambda case: (_ for _ in ()).throw(ValueError("invalid")))
    result = soc_graph.evidence_investigation_node({
        "validated_evidence_case": case,
        "evidence_security_check": {"blocked": False},
        "guardrail_blocked": False,
    })
    assert result["analysis_status"] == "quarantined"
    assert result["evidence_integrity_check"]["reason"] == "llm_report_generation_failed"
    assert result["guardrail_blocked"] is True
    assert result["action_executed"] is False
    assert result["ai_analysis"] is None


@pytest.mark.parametrize("technique", ["T1110", "T1562.001"])
def test_lab_case_rejects_all_mitre_mappings_even_if_globally_reviewed(technique):
    from evidence_integrity import evaluate_evidence_integrity

    case = _case()
    report = {
        "observed_facts": [
            {"text": case["events"][0]["details"], "evidence_ids": ["DEF-5007-1"]}
        ],
        "hypotheses": [],
        "mitre_candidates": [technique],
        "unknowns": [],
        "next_steps": [],
    }
    integrity = evaluate_evidence_integrity(case, report)
    assert integrity["invalid_mitre_candidates"] == [technique]
    assert integrity["passed_automatic_checks"] is False


def test_lab_case_empty_mitre_list_still_validates():
    from evidence_integrity import evaluate_evidence_integrity

    case = _case()
    report = {
        "observed_facts": [
            {"text": case["events"][0]["details"], "evidence_ids": ["DEF-5007-1"]}
        ],
        "hypotheses": [],
        "mitre_candidates": [],
        "unknowns": [],
        "next_steps": [],
    }
    integrity = evaluate_evidence_integrity(case, report)
    assert integrity["passed_automatic_checks"] is True


def test_synthetic_case_keeps_existing_mitre_mapping():
    from evidence_integrity import evaluate_evidence_integrity

    case = {
        "case_id": "CASE-001",
        "events": [
            {"event_id": "EV-001", "source": "identity-sim",
             "type": "failed_logins", "details": "12 failed logins from 198.51.100.24"},
            {"event_id": "EV-002", "source": "identity-sim",
             "type": "failed_logins", "details": "13 additional failed logins from 198.51.100.24"},
        ],
    }
    report = {
        "observed_facts": [
            {"text": event["details"], "evidence_ids": [event["event_id"]]}
            for event in case["events"]
        ],
        "hypotheses": [],
        "mitre_candidates": ["T1110"],
        "unknowns": [],
        "next_steps": [],
    }
    integrity = evaluate_evidence_integrity(case, report)
    assert integrity["passed_automatic_checks"] is True


def test_unclassified_single_login_does_not_support_mitre():
    from evidence_integrity import evaluate_evidence_integrity

    case = {"case_id": "SOC-001", "events": [{"event_id": "EV-1", "details": "Failed sign-in attempt"}]}
    report = {
        "observed_facts": [{"text": "Failed sign-in attempt", "evidence_ids": ["EV-1"]}],
        "hypotheses": [],
        "mitre_candidates": ["T1110"],
        "unknowns": [],
        "next_steps": [],
    }
    integrity = evaluate_evidence_integrity(case, report)
    assert integrity["passed_automatic_checks"] is False
    assert integrity["invalid_mitre_candidates"] == ["T1110"]
