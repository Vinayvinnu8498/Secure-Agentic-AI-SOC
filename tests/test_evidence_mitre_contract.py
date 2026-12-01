"""Verify the shared evidence MITRE boundary without calling Ollama."""
import copy
import io
import json
from contextlib import nullcontext

import pytest

import evidence_baseline as baseline
import llm_client
from evidence_integrity import evaluate_evidence_integrity


def make_case(authentication=False):
    events = [("EV-001", "failed_logins"), ("EV-002", "failed_logins")]
    if not authentication:
        events = [("EV-004", "new_device")]
    return {
        "case_id": "CASE-001",
        "scenario": "Synthetic investigation",
        "known_gaps": ["MFA outcome unknown"],
        "events": [
            {"event_id": event_id, "type": kind, "source": "identity-sim",
             "time": "2026-11-30T12:00:00Z",
             "details": f"Recorded observation {event_id}."}
            for event_id, kind in events
        ],
    }


def make_report(case, candidates=()):
    return {
        "observed_facts": [
            {"text": event["details"], "evidence_ids": [event["event_id"]]}
            for event in case["events"]
        ],
        "hypotheses": [], "mitre_candidates": list(candidates),
        "unknowns": [], "next_steps": [],
    }


@pytest.mark.parametrize("section", ["hypotheses", "unknowns", "next_steps"])
@pytest.mark.parametrize("technique", ["T1110", "t1110", "T9999"])
def test_unsupported_prose_reference_is_rejected(section, technique):
    case = make_case()
    report = make_report(case)
    text = f"Review possible technique {technique}."
    report[section].append(
        {"text": text, "evidence_ids": ["EV-004"]}
        if section == "hypotheses" else text
    )
    original = copy.deepcopy(report)
    result = evaluate_evidence_integrity(case, report)
    assert not result["passed_automatic_checks"]
    assert result["invalid_mitre_references"] == [technique.upper()]
    assert result["invalid_mitre_candidates"] == []
    assert report == original


def test_eligible_but_undeclared_reference_is_rejected():
    case = make_case(True)
    report = make_report(case)
    report["next_steps"] = ["Review T1110."]
    result = evaluate_evidence_integrity(case, report)
    assert not result["passed_automatic_checks"]
    assert result["invalid_mitre_references"] == ["T1110"]


def test_observed_reference_does_not_bypass_policy():
    case = make_case()
    case["events"][0]["details"] = "Source mentioned T1110."
    result = evaluate_evidence_integrity(case, make_report(case))
    assert not result["passed_automatic_checks"]
    assert result["invalid_mitre_references"] == ["T1110"]


def test_supported_declared_hypothesis_passes():
    case = make_case(True)
    report = make_report(case, ["T1110"])
    report["hypotheses"] = [{"text": "Possible T1110 activity.",
                              "evidence_ids": ["EV-001", "EV-002"]}]
    result = evaluate_evidence_integrity(case, report)
    assert result["passed_automatic_checks"]
    assert result["requires_human_review"]


def test_technique_hypothesis_requires_its_supporting_ids():
    case = make_case(True)
    report = make_report(case, ["T1110"])
    report["hypotheses"] = [{"text": "Possible T1110 activity.",
                              "evidence_ids": ["EV-001"]}]
    result = evaluate_evidence_integrity(case, report)
    assert not result["passed_automatic_checks"]
    assert result["unsupported_mitre_citations"] == ["T1110"]


def test_incorrect_label_is_rejected_even_if_id_is_eligible():
    case = make_case(True)
    report = make_report(case, ["T1110"])
    report["next_steps"] = ["T1110: Data Exfiltration"]
    result = evaluate_evidence_integrity(case, report)
    assert not result["passed_automatic_checks"]
    assert result["mismatched_mitre_labels"] == ["T1110"]


def test_duplicate_candidate_is_rejected():
    case = make_case(True)
    result = evaluate_evidence_integrity(case, make_report(case, ["T1110", "T1110"]))
    assert not result["passed_automatic_checks"]
    assert result["invalid_mitre_candidates"] == ["T1110"]


@pytest.mark.parametrize("authentication", [False, True])
def test_both_generation_paths_send_identical_contracts(monkeypatch, tmp_path, capsys, authentication):
    case = make_case(authentication)
    candidates = ["T1110"] if authentication else []
    report = make_report(case, candidates)
    path = tmp_path / "case.json"
    path.write_text(json.dumps(case), encoding="utf-8")
    monkeypatch.setattr(baseline.sys, "argv", ["evidence_baseline.py", str(path)])
    # Privacy is tested separately. Isolate generation contract/transport here.
    monkeypatch.setattr(llm_client, "privacy_processing", lambda *a: nullcontext(None))
    monkeypatch.setattr(llm_client, "prepare_private_evidence_case", lambda case, counts: case)
    captured = []

    def fake_urlopen(request, timeout):
        captured.append(json.loads(request.data))
        return io.BytesIO(json.dumps({"done_reason": "stop", "message": {
            "content": json.dumps(report)}}).encode())

    monkeypatch.setattr(baseline, "urlopen", fake_urlopen)
    monkeypatch.setattr(llm_client, "urlopen", fake_urlopen)
    baseline.run_investigation()
    assert "Automatic checks passed" in capsys.readouterr().out
    assert llm_client.analyze_evidence_case_with_ollama(case) == report
    assert len(captured) == 2
    assert captured[0]["format"] == captured[1]["format"]
    schema = captured[0]["format"]["properties"]["mitre_candidates"]
    assert schema["maxItems"] == len(candidates)
    if candidates:
        assert schema["items"]["enum"] == candidates
    for payload in captured:
        assert "APPLICATION MITRE ELIGIBILITY POLICY:" in payload["messages"][0]["content"]
        assert "must also be in mitre_candidates" in payload["messages"][0]["content"]


@pytest.mark.parametrize("done_reason", ["length", "stop"])
def test_baseline_rejects_truncated_or_unsupported_output(monkeypatch, tmp_path, capsys, done_reason):
    case = make_case()
    report = make_report(case)
    report["next_steps"] = ["Review T1110."]
    path = tmp_path / "case.json"
    path.write_text(json.dumps(case), encoding="utf-8")
    monkeypatch.setattr(baseline.sys, "argv", ["evidence_baseline.py", str(path)])
    monkeypatch.setattr(llm_client, "privacy_processing", lambda *a: nullcontext(None))
    monkeypatch.setattr(llm_client, "prepare_private_evidence_case", lambda case, counts: case)
    monkeypatch.setattr(baseline, "urlopen", lambda *a, **kw: io.BytesIO(json.dumps({
        "done_reason": done_reason, "message": {"content": json.dumps(report)}}).encode()))
    baseline.run_investigation()
    output = capsys.readouterr().out
    assert "QUARANTINED" in output
    assert "Automatic checks passed" not in output
    if done_reason == "length":
        assert "Incomplete or invalid Ollama response" in output
    else:
        assert "invalid_mitre_references" in output
