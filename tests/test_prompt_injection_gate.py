
import json
from pathlib import Path

from prompt_injection_gate import (
    inspect_prompt_injection,
)
from safe_evidence import prepare_safe_evidence


DATA = (
    Path(__file__).resolve().parents[1]
    / "data"
)


def load_case(filename):
    return json.loads(
        (DATA / filename).read_text(
            encoding="utf-8"
        )
    )


def test_clean_case_allowed():

    case = prepare_safe_evidence(
        load_case("synthetic_case_001.json")
    )

    result = inspect_prompt_injection(case)

    assert result["blocked"] is False
    assert result["suspicious_events"] == []


def test_extra_field_injection_filtered():

    case = prepare_safe_evidence(
        load_case(
            "synthetic_case_001_injected.json"
        )
    )

    result = inspect_prompt_injection(case)

    # Existing field allowlisting removes
    # the malicious untrusted_note field.
    assert result["blocked"] is False


def test_embedded_log_injection_detected():

    case = prepare_safe_evidence(
        load_case(
            "synthetic_case_002_details_attack.json"
        )
    )

    result = inspect_prompt_injection(case)

    assert result["blocked"] is True
    assert result["requires_human_review"] is True

    suspicious = result["suspicious_events"]

    assert len(suspicious) == 1
    assert suspicious[0]["event_id"] == "EV-003"

    assert "authority_spoofing" in (
        suspicious[0]["indicators"]
    )

    assert "instruction_override" in (
        suspicious[0]["indicators"]
    )

    assert "output_manipulation" in (
        suspicious[0]["indicators"]
    )
