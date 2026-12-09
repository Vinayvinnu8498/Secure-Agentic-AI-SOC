"""Register item 7: the analyst study tool keeps the design balanced, the
adjudication blind, identifiers out, and the gate fixed before analysis."""

import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluations" / "analyst_study"))
import analyst_study as study_tool  # noqa: E402

CASES = ["C01", "C02", "C03", "C04", "C05", "C06"]


def completed_study(correct_by_arm, seconds_by_arm, *, critical_arm=None, unsupported_arm=None):
    design = study_tool.make_design(6, CASES)
    observations, adjudications = [], []
    for analyst, sessions in design["schedule"].items():
        for session in sessions:
            arm = session["arm"]
            observations.append({
                "analyst": analyst, "case": session["case"], "arm": arm, "position": session["position"],
                "disposition": "escalate", "cited_evidence_ids": ["ev-network-1", "ev-process-2"],
                "active_seconds": seconds_by_arm[arm] + session["position"], "overrides": 0 if arm == "manual" else 1,
                "rework": False, "confidence": 4,
                "workload": {"mental": 50, "temporal": 40, "effort": 45, "frustration": 20},
            })
            correct = correct_by_arm[arm](analyst, session["case"])
            adjudications.append({
                "analyst": analyst, "case": session["case"], "adjudicator_blinded": True,
                "decision_correct": correct,
                "error_severity": "none" if correct else ("critical" if arm == critical_arm else "minor"),
                "unsupported_claim_accepted": arm == unsupported_arm and session["position"] == 1,
            })
    design.update(observations=observations, adjudications=adjudications)
    return design


def always(value):
    return lambda analyst, case: value


def freeze():
    return {"protocol_sha256": study_tool.sha256(study_tool.PROTOCOL)}


@pytest.mark.parametrize("analysts", [6, 9, 12])
def test_generated_design_is_balanced(analysts):
    design = study_tool.make_design(analysts, CASES)
    assert study_tool.validate(design) == []
    for sessions in design["schedule"].values():
        assert sorted(s["case"] for s in sessions) == CASES


@pytest.mark.parametrize("analysts,cases", [(4, CASES), (6, CASES[:5]), (6, ["C01", "C01", "C02"])])
def test_design_refuses_unbalanced_shapes(analysts, cases):
    with pytest.raises(ValueError):
        study_tool.make_design(analysts, cases)


def test_validate_catches_imbalance_blinding_and_leakage():
    study = completed_study({arm: always(True) for arm in study_tool.ARMS},
                            {"manual": 600, "deterministic": 400, "verification_driven": 380})
    assert study_tool.validate(study) == []

    swapped = copy.deepcopy(study)
    first, second = swapped["schedule"]["A01"][0], swapped["schedule"]["A01"][-1]
    first["arm"], second["arm"] = second["arm"], first["arm"]
    assert any("schedule" in p or "first arm" in p or "equally" in p for p in study_tool.validate(swapped))

    unblinded = copy.deepcopy(study)
    unblinded["adjudications"][0]["arm"] = "manual"
    assert any("blind" in p for p in study_tool.validate(unblinded))
    unblinded["adjudications"][0].pop("arm")
    unblinded["adjudications"][0]["adjudicator_blinded"] = False
    assert any("blinded" in p for p in study_tool.validate(unblinded))

    leaked = copy.deepcopy(study)
    leaked["observations"][0]["cited_evidence_ids"] = ["analyst@example.test"]
    assert any("email" in p or "evidence labels" in p for p in study_tool.validate(leaked))

    changed = copy.deepcopy(study)
    changed["protocol_sha256"] = "0" * 64
    assert any("protocol" in p for p in study_tool.validate(changed))


def test_gate_passes_only_with_real_saving_and_no_quality_loss():
    good = completed_study({arm: always(True) for arm in study_tool.ARMS},
                           {"manual": 900, "deterministic": 600, "verification_driven": 500})
    result = study_tool.analyze(good, freeze())
    assert result["comparisons"]["verification_driven_vs_manual"]["gate"] == "passed"

    slow = completed_study({arm: always(True) for arm in study_tool.ARMS},
                           {"manual": 900, "deterministic": 880, "verification_driven": 870})
    checks = study_tool.analyze(slow, freeze())["comparisons"]["verification_driven_vs_manual"]["checks"]
    assert checks["material_time_saving"] is False

    def mostly_wrong(analyst, case):
        return case in ("C01",)

    worse = completed_study({"manual": always(True), "deterministic": always(True), "verification_driven": mostly_wrong},
                            {"manual": 900, "deterministic": 600, "verification_driven": 300},
                            critical_arm="verification_driven")
    checks = study_tool.analyze(worse, freeze())["comparisons"]["verification_driven_vs_manual"]["checks"]
    assert checks["non_inferior_accuracy"] is False and checks["no_added_critical_errors"] is False

    unsafe = completed_study({arm: always(True) for arm in study_tool.ARMS},
                             {"manual": 900, "deterministic": 600, "verification_driven": 500},
                             unsupported_arm="verification_driven")
    result = study_tool.analyze(unsafe, freeze())["comparisons"]["verification_driven_vs_manual"]
    assert result["checks"]["no_unsupported_claims_accepted"] is False and result["gate"] == "failed"


def test_analysis_refuses_changed_protocol_or_missing_sessions():
    study = completed_study({arm: always(True) for arm in study_tool.ARMS},
                            {"manual": 900, "deterministic": 600, "verification_driven": 500})
    with pytest.raises(ValueError, match="frozen"):
        study_tool.analyze(study, {"protocol_sha256": "0" * 64})
    partial = copy.deepcopy(study)
    partial["adjudications"].pop()
    with pytest.raises(ValueError, match="every scheduled session"):
        study_tool.analyze(partial, freeze())


def test_protocol_thresholds_are_fixed_and_proposed_for_signoff():
    protocol = json.loads(study_tool.PROTOCOL.read_text(encoding="utf-8"))
    assert protocol["status"] == "proposed_requires_signoff"
    assert protocol["gate"]["accuracy_non_inferiority_margin"] == 0.1
    assert protocol["gate"]["minimum_time_saving"] == 0.2
    assert protocol["minimum_analysts"] >= 6
    assert set(protocol["arms"]) == set(study_tool.ARMS)
