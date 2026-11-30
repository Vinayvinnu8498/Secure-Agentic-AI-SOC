"""Privacy enforcement without weakening canonical evidence validation."""
import copy
import io
import json

import pytest

import llm_client
from privacy_protection import PrivacyProtectionError


def make_case():
    return {
        "case_id": "CASE-001",
        "scenario": "Contact analyst@example.com",
        "known_gaps": ["Contact +1 202-555-0147"],
        "events": [{
            "event_id": "EV-001",
            "time": "2026-11-29T18:42:52Z",
            "source": "identity-sim",
            "type": "failed_logins",
            "details": "12 failed logins from 198.51.100.24",
        }],
    }


def test_structured_metadata_redacted_and_citations_preserved(monkeypatch):
    from evidence_integrity import evaluate_evidence_integrity

    case = make_case()
    original = copy.deepcopy(case)
    report = {
        "observed_facts": [{"text": case["events"][0]["details"],
                            "evidence_ids": ["EV-001"]}],
        "hypotheses": [], "mitre_candidates": [],
        "unknowns": [], "next_steps": [],
    }
    captured = []

    def fake_urlopen(request, timeout):
        captured.append(json.loads(request.data))
        return io.BytesIO(json.dumps({"message": {"content": json.dumps(report)}}).encode())

    monkeypatch.setattr(llm_client, "urlopen", fake_urlopen)
    result = llm_client.analyze_evidence_case_with_ollama(case)
    assert len(captured) == 1
    serialized = json.dumps(captured[0])
    assert "analyst@example.com" not in serialized
    assert "+1 202-555-0147" not in serialized
    content = captured[0]["messages"][1]["content"]
    model_case = json.loads(content.split("FULL EVIDENCE CASE:\n", 1)[1])
    assert model_case["events"] == original["events"]
    assert "[REDACTED]" in model_case["scenario"]
    assert "[REDACTED]" in model_case["known_gaps"][0]
    assert captured[0]["format"]["$defs"]["Finding"]["properties"]["evidence_ids"]["items"]["enum"] == ["EV-001"]
    assert case == original
    assert evaluate_evidence_integrity(case, result)["passed_automatic_checks"]


@pytest.mark.parametrize("field,value", [
    ("details", "password=DEMO_SECRET_7291"),
    ("details", "Contact analyst@example.com"),
    ("event_id", "analyst@example.com"),
])
def test_sensitive_event_blocks_request(monkeypatch, field, value):
    case = make_case()
    case["events"][0][field] = value
    original = copy.deepcopy(case)
    monkeypatch.setattr(llm_client, "urlopen", lambda *a, **kw: pytest.fail("Unexpected model request"))
    with pytest.raises(PrivacyProtectionError, match="private human review"):
        llm_client.analyze_evidence_case_with_ollama(case)
    assert case == original


def test_structured_privacy_engine_failure_blocks_request(monkeypatch):
    def fail(text):
        raise PrivacyProtectionError("Local privacy protection failed")
    monkeypatch.setattr(llm_client, "protect_text", fail)
    monkeypatch.setattr(llm_client, "urlopen", lambda *a, **kw: pytest.fail("Unexpected model request"))
    with pytest.raises(PrivacyProtectionError):
        llm_client.analyze_evidence_case_with_ollama(make_case())


def test_standalone_baseline_blocks_sensitive_event(monkeypatch, tmp_path, capsys):
    import evidence_baseline
    case = make_case()
    case["events"][0]["details"] = "password=DEMO_SECRET_7291"
    path = tmp_path / "case.json"
    path.write_text(json.dumps(case), encoding="utf-8")
    monkeypatch.setattr(evidence_baseline.sys, "argv", ["evidence_baseline.py", str(path)])
    monkeypatch.setattr(evidence_baseline, "prepare_safe_evidence", lambda value: value)
    monkeypatch.setattr(evidence_baseline, "inspect_prompt_injection", lambda value: {"blocked": False})
    monkeypatch.setattr(evidence_baseline, "urlopen", lambda *a, **kw: pytest.fail("Unexpected model request"))
    evidence_baseline.run_investigation()
    output = capsys.readouterr().out
    assert "BLOCKED BY EVIDENCE PRIVACY POLICY" in output
    assert "DEMO_SECRET_7291" not in output
