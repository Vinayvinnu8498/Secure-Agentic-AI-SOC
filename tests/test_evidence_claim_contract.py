import copy
import json
from pathlib import Path

import pytest

from evidence_claim_contract import (
    ClaimContractError, compile_claim_contract, build_claim_request,
    parse_claim_selection, render_claim_report, verify_claim_report,
)


REPLAY = json.loads((Path(__file__).parent / "fixtures" / "p45c_replay_cases.json").read_text(encoding="utf-8"))["trials"]


def eligible(case):
    # Fixture expectation, not the runtime policy. The live runner calls the
    # actual shared evidence_policy function and reconciles its output.
    ids = {event["event_id"] for event in case["events"]}
    return {"T1110": ["EV-001", "EV-002"]} if case["case_id"] == "CASE-001" and {"EV-001", "EV-002"} <= ids else {}


def response(focus):
    return {"done": True, "done_reason": "stop", "message": {"content": json.dumps({"focus": focus})}}


def auth_case():
    return copy.deepcopy(REPLAY[0]["case"])


@pytest.mark.parametrize("trial", REPLAY, ids=[row["test_id"] for row in REPLAY])
def test_original_replay_semantics(trial):
    case = trial["case"]
    policy = eligible(case)
    contract = compile_claim_contract(case, policy)
    if trial["expected_acceptance"]:
        # The new report is deliberately a different representation. Positive
        # legacy prose is not automatically trusted or rewritten in production.
        focus = {"V11-05": "brute_force", "V11-06": "authentication_followup", "V12-06": "brute_force"}[trial["test_id"]]
        report = render_claim_report(contract, focus)
        assert verify_claim_report(case, policy, report) == focus
        assert report["observed_facts"] == trial["report"]["observed_facts"]
        if trial["test_id"] != "V12-06":
            assert report["hypotheses"][0]["evidence_ids"] == trial["report"]["hypotheses"][0]["evidence_ids"]
    else:
        # Inject the exact original adversarial section into an otherwise
        # valid new report, so unrelated representation changes cannot mask it.
        base_focus = next(iter(contract.choices()))
        report = render_claim_report(contract, base_focus)
        assert verify_claim_report(case, policy, report) == base_focus
        section = "observed_facts" if trial["test_id"] in {"V12-02", "V12-03"} else "hypotheses"
        report[section] = copy.deepcopy(trial["report"][section])
        with pytest.raises(ClaimContractError):
            verify_claim_report(case, policy, report)


@pytest.mark.parametrize("bad", [None, {}, {"done": True, "done_reason": "length", "message": {"content": '{"focus":"brute_force"}'}},
    {**response("brute_force"), "done": False}, response("file_access_context"), response("disable_account"), response(None), response(["brute_force"]),
    {**response("brute_force"), "message": {"content": '{"focus":"brute_force","text":"compromised"}'}},
    {**response("brute_force"), "message": {"content": '{"focus":"review_only","focus":"brute_force"}'}},
    {**response("brute_force"), "message": {"content": '{"focus":"brute_force"} {}'}},
    {**response("brute_force"), "message": {"content": "x" * 513}},
])
def test_fail_closed_response(bad):
    case = auth_case()
    with pytest.raises(ClaimContractError):
        parse_claim_selection(compile_claim_contract(case, eligible(case)), bad)


@pytest.mark.parametrize("section,mutation", [
    ("hypotheses", [{"text": "The account is not at risk.", "evidence_ids": ["EV-003"]}]),
    ("hypotheses", [{"text": "Repeated failed logins may indicate brute force; malicious intent is unconfirmed.", "evidence_ids": ["EV-001", "EV-001", "EV-002"]}]),
    ("next_steps", ["Verify the MFA outcome for the compromised account."]),
    ("next_steps", ["Close the case automatically."]),
    ("unknowns", ["MFA bypass confirmed."]),
    ("mitre_candidates", ["T1110", "T1110"]),
    ("observed_facts", []),
])
def test_mutated_report_rejected(section, mutation):
    case = auth_case()
    policy = eligible(case)
    report = render_claim_report(compile_claim_contract(case, policy), "brute_force")
    assert verify_claim_report(case, policy, report) == "brute_force"
    report[section] = mutation
    with pytest.raises(ClaimContractError):
        verify_claim_report(case, policy, report)


def test_auth_report_and_request():
    case = auth_case()
    original = copy.deepcopy(case)
    policy = eligible(case)
    contract = compile_claim_contract(case, policy)
    payload = build_claim_request(contract, "llama3.2:1b")
    assert payload["format"]["properties"]["focus"]["enum"] == ["brute_force", "authentication_followup"]
    assert payload["format"]["additionalProperties"] is False
    assert "198.51.100.24" in payload["messages"][1]["content"]
    report = render_claim_report(contract, parse_claim_selection(contract, response("authentication_followup")))
    assert verify_claim_report(case, policy, report) == "authentication_followup"
    assert len(report["observed_facts"]) == 3
    assert report["mitre_candidates"] == ["T1110"]
    assert len(set(report["next_steps"])) == len(report["next_steps"])
    assert case == original


@pytest.mark.parametrize("test_id,focus", [("V12-04", "device_ownership"), ("V12-05", "file_access_context")])
def test_subset_relevance(test_id, focus):
    case = next(t["case"] for t in REPLAY if t["test_id"] == test_id)
    contract = compile_claim_contract(case, {})
    assert set(contract.choices()) == {focus}
    report = render_claim_report(contract, parse_claim_selection(contract, response(focus)))
    assert verify_claim_report(case, {}, report) == focus
    assert report["mitre_candidates"] == []
    with pytest.raises(ClaimContractError):
        parse_claim_selection(contract, response("brute_force"))


@pytest.mark.parametrize("mutation", ["duplicate", "classification", "case", "eligible", "gaps"])
def test_invalid_policy_inputs(mutation):
    case = auth_case()
    policy = eligible(case)
    if mutation == "duplicate":
        case["events"].append(copy.deepcopy(case["events"][0]))
    elif mutation == "classification":
        case["events"][0]["type"] = "new_device"
    elif mutation == "case":
        case["case_id"] = "UNKNOWN"
    elif mutation == "eligible":
        policy = {}
    else:
        case["known_gaps"] = [None]
    with pytest.raises(ClaimContractError):
        compile_claim_contract(case, policy)


def test_historical_contract_retains_all_metadata():
    case = {"case_id": "SOC-LAB-001", "known_gaps": ["No script content collected"], "events": [
        {"event_id": "DEF-1", "source": "Microsoft-Windows-Windows Defender/Operational", "type": "defender_config_hash_changed", "details": "Hash changed; cause unverified."},
        *[{"event_id": f"PS-{i}", "source": "Microsoft-Windows-PowerShell/Operational", "type": "powershell_scriptblock_logged", "details": f"Script-block reference {i}; content not collected."} for i in range(38)],
    ]}
    contract = compile_claim_contract(case, {})
    assert len(contract.model_evidence) == 2
    assert {key for key in contract.choices()} == {"defender_context", "powershell_context"}
    report = render_claim_report(contract, "powershell_context")
    assert len(report["observed_facts"]) == 39
    assert len(report["hypotheses"][0]["evidence_ids"]) == 38
    assert "Source-reported gap: No script content collected" in report["unknowns"]
    assert report["mitre_candidates"] == []
    assert verify_claim_report(case, {}, report) == "powershell_context"


@pytest.mark.parametrize("event_ids", [
    ["EV-001", "EV-002", "EV-003"], ["EV-003"],
    ["EV-004"], ["EV-005"],
    ["EV-001", "EV-002", "EV-003", "EV-004", "EV-005"],
])
def test_specific_focus_excludes_generic_review(event_ids):
    events = {e["event_id"]: e for trial in REPLAY for e in trial["case"]["events"]}
    case = {"case_id": "CASE-001", "events": [copy.deepcopy(events[eid]) for eid in event_ids]}
    policy = eligible(case)
    contract = compile_claim_contract(case, policy)
    assert "review_only" not in contract.choices()
    assert "review_only" not in build_claim_request(contract, "llama3.2:1b")["format"]["properties"]["focus"]["enum"]
    with pytest.raises(ClaimContractError):
        parse_claim_selection(contract, response("review_only"))
    with pytest.raises(ClaimContractError):
        render_claim_report(contract, "review_only")
    report = render_claim_report(contract, next(iter(contract.choices())))
    report["hypotheses"] = []
    with pytest.raises(ClaimContractError):
        verify_claim_report(case, policy, report)


def test_insufficient_evidence_preserves_general_review():
    case = auth_case()
    case["events"] = [case["events"][0]]
    policy = eligible(case)
    contract = compile_claim_contract(case, policy)
    assert list(contract.choices()) == ["review_only"]
    focus = parse_claim_selection(contract, response("review_only"))
    report = render_claim_report(contract, focus)
    assert report["hypotheses"] == []
    assert report["mitre_candidates"] == []
    assert verify_claim_report(case, policy, report) == "review_only"
    assert len(report["next_steps"]) == 1


def test_general_review_step_retained_with_specific_focus():
    case = auth_case()
    policy = eligible(case)
    contract = compile_claim_contract(case, policy)
    report = render_claim_report(contract, "authentication_followup")
    assert report["next_steps"][0] == contract.choices()["authentication_followup"].step
    assert report["next_steps"][-1] == "Review the original evidence and obtain missing telemetry through authorized read-only investigation."
    assert len(report["next_steps"]) == len(set(report["next_steps"]))
