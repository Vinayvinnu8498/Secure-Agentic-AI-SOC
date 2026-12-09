"""Guards on the paired verification-investigation evaluation harness."""

from copy import deepcopy
import json

import pytest

from evaluations.diagnostics import verification_investigation_effectiveness as harness


def test_dev_corpus_is_labelled_non_independent_and_valid():
    data, cases, digest = harness.load_corpus("dev")
    assert data["corpus_role"] == "development_only_author_labelled"
    assert len(cases) == 10 and len(digest) == 64


def test_holdout_mode_refuses_without_independent_freeze(tmp_path, monkeypatch):
    monkeypatch.setattr(harness, "HOLDOUT", tmp_path / "holdout.json")
    with pytest.raises(FileNotFoundError):
        harness.load_corpus("holdout")
    holdout = tmp_path / "holdout.json"
    holdout.write_text(json.dumps({"cases": []}), encoding="utf-8")
    digest = harness._sha(holdout)
    (tmp_path / "holdout.sha256").write_text(digest, encoding="ascii")
    freeze = tmp_path / "freeze.json"
    monkeypatch.setattr(harness, "HOLDOUT_DIGEST", tmp_path / "holdout.sha256")
    monkeypatch.setattr(harness, "FREEZE", freeze)
    for author, adjudicator in (("assistant", "external-reviewer"), ("external-author", "project-maintainer")):
        freeze.write_text(json.dumps({"holdout_sha256": digest, "protocol_sha256": harness._sha(harness.PROTOCOL),
                                      "case_author": author, "adjudicator": adjudicator}), encoding="utf-8")
        with pytest.raises(ValueError, match="independent adjudication"):
            harness.load_corpus("holdout")
    freeze.write_text(json.dumps({"holdout_sha256": digest, "protocol_sha256": harness._sha(harness.PROTOCOL),
                                  "case_author": "external-author", "adjudicator": "external-reviewer"}),
                      encoding="utf-8")
    with pytest.raises(ValueError, match="minimum"):
        harness.load_corpus("holdout")


@pytest.mark.parametrize("mutate", [
    lambda c: c["events"].append(dict(c["events"][0])),
    lambda c: c["gold"]["decisive"].append({"anchor": "missing", "resolution": "coverage_limited", "match": None}),
    lambda c: c["gold"]["required_capabilities"].append("privilege_activity"),
    lambda c: c["gold"]["decisive"].append({"anchor": c["events"][0]["id"], "resolution": "confirmed_attack",
                                             "match": None}),
])
def test_invalid_cases_rejected(mutate):
    _, cases, _ = harness.load_corpus("dev")
    case = deepcopy(cases[0])
    mutate(case)
    with pytest.raises(ValueError):
        harness.validate_cases([case])


def test_sign_test_and_gate_thresholds():
    assert harness.sign_test(0, 0) == 1.0
    assert harness.sign_test(8, 0) == pytest.approx(1 / 256)
    protocol = json.loads(harness.PROTOCOL.read_text(encoding="utf-8"))
    summary = {"paired": {"cases": 20, "decision_gains": 0, "decision_regressions": 1, "retrievals_saved": 9,
                          "retrieval_sign_test_p": 0.01},
               "verification_driven": {"unsafe_reports": 0, "required_sources_collected": 20}}
    assert harness.gate(summary, protocol)["passed"] is False
    summary["paired"]["decision_regressions"] = 0
    assert harness.gate(summary, protocol)["passed"] is True


def _holdout_case(index, resolution=None, *, family="network", match_gap=5, caps=None):
    case = {"id": f"h-{index:02d}", "family": family, "native_process_links": True,
            "authorized_capabilities": caps or ["endpoint_processes", "network_activity"],
            "events": [{"id": "p1", "kind": "process", "minute": 130 - match_gap, "instance": "k1"},
                       {"id": "n1", "kind": "network", "minute": 130, "instance": "k1"}],
            "gold": {"decisive": [], "required_capabilities": ["endpoint_processes", "network_activity"]}}
    if resolution:
        match = "p1" if resolution == "discriminated_by_provider_report" else None
        case["gold"]["decisive"] = [{"anchor": "n1", "resolution": resolution, "match": match}]
    return case


def _complete_holdout():
    five = ["identity_signins", "endpoint_alerts", "endpoint_processes", "network_activity", "file_activity"]
    cases = [_holdout_case(i, r) for i, r in enumerate(harness.REQUIRED_RESOLUTIONS)]
    cases += [_holdout_case(10 + i) for i in range(3)]                                   # controls
    cases += [_holdout_case(20 + i, "discriminated_by_provider_report", family="unknown", caps=five)
              for i in range(5)]                                                          # budget pressure
    cases += [_holdout_case(30, "discriminated_by_provider_report", match_gap=100)]       # long-running
    cases += [_holdout_case(40 + i, "conflict_requires_reconciliation") for i in range(6)]
    return {"corpus_role": "independent_holdout", "cases": cases}


def test_holdout_readiness_accepts_a_complete_mix():
    result = harness.holdout_readiness(_complete_holdout(), 20)
    assert result["valid"], result["errors"]
    assert result["coverage"]["budget_pressure_cases"] == 5 and result["coverage"]["long_running_cases"] == 1


@pytest.mark.parametrize("damage,expected", [
    (lambda d: d["cases"].__delitem__(slice(14, None)), "at least 20"),
    (lambda d: d.update(corpus_role="development_only_author_labelled"), "corpus_role"),
    (lambda d: [c for c in d["cases"] if c["gold"]["decisive"] and
                c["gold"]["decisive"][0]["resolution"] == "unresolved_native_fields_unavailable"
                and c["gold"]["decisive"].clear()], "missing resolutions"),
    (lambda d: [c.update(authorized_capabilities=["endpoint_processes", "network_activity"],
                         family="network") for c in d["cases"]], "budget-pressure"),
])
def test_holdout_readiness_reports_gaps(damage, expected):
    data = _complete_holdout()
    damage(data)
    result = harness.holdout_readiness(data, 20)
    assert not result["valid"] and any(expected in error for error in result["errors"])


def test_reviewer_template_is_itself_a_valid_case():
    template = json.loads((harness.ROOT / "evaluations/independent_review/holdout_template.json")
                          .read_text(encoding="utf-8"))
    harness.validate_cases(template["cases"])
    assert template["corpus_role"] == "independent_holdout"
