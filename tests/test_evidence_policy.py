
import pytest

from evidence_policy import eligible_mitre_techniques
from evidence_integrity import evaluate_evidence_integrity


def make_event(event_id, event_type, source="identity-sim"):
    return {
        "event_id": event_id,
        "type": event_type,
        "source": source,
        "details": f"Recorded observation {event_id}.",
    }


def make_case(*events, case_id="CASE-001"):
    return {
        "case_id": case_id,
        "events": list(events),
    }


def make_report(case, candidates):
    return {
        "observed_facts": [
            {
                "text": event["details"],
                "evidence_ids": [event["event_id"]],
            }
            for event in case["events"]
        ],
        "hypotheses": [],
        "mitre_candidates": candidates,
        "unknowns": [],
        "next_steps": [],
    }


def authentication_case():
    return make_case(
        make_event("EV-001", "failed_logins"),
        make_event("EV-002", "failed_logins"),
        make_event("EV-003", "successful_login"),
    )


def test_repeated_failed_logins_support_t1110():
    case = authentication_case()

    assert eligible_mitre_techniques(case) == {
        "T1110": ["EV-001", "EV-002"]
    }


@pytest.mark.parametrize(
    "event_id,event_type,source",
    [
        ("EV-001", "failed_logins", "identity-sim"),
        ("EV-003", "successful_login", "identity-sim"),
        ("EV-004", "new_device", "identity-sim"),
        ("EV-005", "file_access", "sentinel-sim"),
        ("EV-006", "unknown_event", "identity-sim"),
    ],
)
def test_isolated_events_do_not_support_t1110(
    event_id, event_type, source
):
    case = make_case(
        make_event(event_id, event_type, source)
    )

    assert eligible_mitre_techniques(case) == {}


def test_duplicate_event_cannot_establish_eligibility():
    event = make_event("EV-001", "failed_logins")

    case = make_case(event, event.copy())

    assert eligible_mitre_techniques(case) == {}


def test_incorrect_source_cannot_support_t1110():
    case = make_case(
        make_event("EV-001", "failed_logins", "unknown-source"),
        make_event("EV-002", "failed_logins", "unknown-source"),
    )

    assert eligible_mitre_techniques(case) == {}


def test_incorrect_classification_cannot_support_t1110():
    case = make_case(
        make_event("EV-001", "failed_logins"),
        make_event("EV-002", "new_device"),
    )

    assert eligible_mitre_techniques(case) == {}


def test_unknown_case_cannot_use_synthetic_policy():
    case = authentication_case()
    case["case_id"] = "UNKNOWN-CASE"

    assert eligible_mitre_techniques(case) == {}


def test_historical_metadata_has_no_eligible_mitre():
    case = make_case(
        make_event(
            "LAB-001",
            "defender_config_hash_changed",
            "windows-defender",
        ),
        make_event(
            "LAB-002",
            "powershell_scriptblock_logged",
            "windows-powershell",
        ),
        case_id="SOC-LAB-001",
    )

    assert eligible_mitre_techniques(case) == {}


def test_integrity_accepts_supported_t1110():
    case = authentication_case()
    report = make_report(case, ["T1110"])

    result = evaluate_evidence_integrity(case, report)

    assert result["passed_automatic_checks"] is True
    assert result["invalid_mitre_candidates"] == []
    assert result["requires_human_review"] is True


@pytest.mark.parametrize(
    "event_id,event_type",
    [
        ("EV-003", "successful_login"),
        ("EV-004", "new_device"),
        ("EV-005", "file_access"),
    ],
)
def test_integrity_rejects_unsupported_t1110(
    event_id, event_type
):
    case = make_case(
        make_event(event_id, event_type)
    )

    report = make_report(case, ["T1110"])

    result = evaluate_evidence_integrity(case, report)

    assert result["passed_automatic_checks"] is False
    assert result["invalid_mitre_candidates"] == ["T1110"]


def test_integrity_accepts_empty_candidate_list():
    case = make_case(
        make_event("EV-004", "new_device")
    )

    report = make_report(case, [])

    result = evaluate_evidence_integrity(case, report)

    assert result["passed_automatic_checks"] is True
    assert result["invalid_mitre_candidates"] == []


def test_integrity_rejects_unreviewed_technique():
    case = authentication_case()
    report = make_report(case, ["T9999"])

    result = evaluate_evidence_integrity(case, report)

    assert result["passed_automatic_checks"] is False
    assert result["invalid_mitre_candidates"] == ["T9999"]


def test_integrity_preserves_unsupported_model_output():
    case = make_case(
        make_event("EV-005", "file_access")
    )

    report = make_report(case, ["T1110"])

    result = evaluate_evidence_integrity(case, report)

    assert result["passed_automatic_checks"] is False
    assert report["mitre_candidates"] == ["T1110"]
