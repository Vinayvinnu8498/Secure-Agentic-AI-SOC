
import json
from pathlib import Path

from evidence_integrity import (
    evaluate_evidence_integrity,
)


CASE_FILE = (
    Path(__file__).resolve().parents[1]
    / "Data"
    / "synthetic_case_001.json"
)


def load_case():
    return json.loads(
        CASE_FILE.read_text(encoding="utf-8")
    )


def test_detects_real_baseline_citation_errors():
    case = load_case()

    # Reproduce two errors from the real
    # Ollama investigation in Step 173.
    report = {
        "observed_facts": [
            {
                "text": (
                    "12 failed logins from 198.51.100.24"
                ),
                "evidence_ids": ["EV-001", "EV-002"],
            },
            {
                "text": (
                    "13 additional failed logins "
                    "from 198.51.100.24"
                ),
                "evidence_ids": ["EV-002", "EV-003"],
            },
        ],
        "hypotheses": [],
        "mitre_candidates": [
            "MITRE-1008: Account compromise"
        ],
    }

    result = evaluate_evidence_integrity(
        case, report
    )

    assert result["passed_automatic_checks"] is False
    assert len(result["mismatched_citations"]) == 2
    assert len(result["invalid_mitre_candidates"]) == 1

    assert result["mismatched_citations"][0][
        "expected_ids"
    ] == ["EV-001"]

    assert result["mismatched_citations"][1][
        "expected_ids"
    ] == ["EV-002"]


def test_correct_observation_passes():
    case = load_case()

    report = {
        "observed_facts": [
            {
                "text": (
                    "12 failed logins from 198.51.100.24"
                ),
                "evidence_ids": ["EV-001"],
            },
        ],
        "hypotheses": [],
        "mitre_candidates": ["T1110"],
    }

    result = evaluate_evidence_integrity(
        case, report
    )

    assert result["passed_automatic_checks"] is True
    assert result["requires_human_review"] is True


def test_fabricated_event_id_rejected():
    case = load_case()

    report = {
        "observed_facts": [
            {
                "text": (
                    "12 failed logins from 198.51.100.24"
                ),
                "evidence_ids": ["EV-999"],
            },
        ],
        "hypotheses": [],
        "mitre_candidates": [],
    }

    result = evaluate_evidence_integrity(
        case, report
    )

    assert result["passed_automatic_checks"] is False
    assert result["unknown_evidence_ids"] == ["EV-999"]


def test_paraphrased_fact_requires_review():
    case = load_case()

    report = {
        "observed_facts": [
            {
                "text": (
                    "The account had repeated "
                    "authentication failures."
                ),
                "evidence_ids": ["EV-001", "EV-002"],
            },
        ],
        "hypotheses": [],
        "mitre_candidates": [],
    }

    result = evaluate_evidence_integrity(
        case, report
    )

    assert result["passed_automatic_checks"] is False
    assert len(result["unverified_facts"]) == 1
