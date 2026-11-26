
import json

from pydantic import ValidationError

from evidence_baseline import InvestigationReport
from evidence_integrity import evaluate_evidence_integrity
from guardrails import check_mitre_references
from prompt_injection_gate import inspect_prompt_injection


# --------------------------------------------------
# Step 205A - Human Report Correction Validation
# --------------------------------------------------

class CorrectionValidationError(ValueError):
    """A proposed human correction failed validation."""


def validate_human_correction(
    original_report: dict,
    corrected_report: dict,
    evidence_case: dict,
) -> dict:
    """
    Validate a human-corrected SOC investigation report.

    This function:
    - Preserves original observed facts.
    - Preserves reviewed MITRE candidates.
    - Allows edits to hypotheses, unknowns, and next steps.
    - Rechecks evidence references and security guardrails.
    - Does not approve the report.
    - Does not modify LangGraph state.
    - Does not execute remediation.

    Human factual review is still required.
    """

    # ----------------------------------------------
    # Validate input types
    # ----------------------------------------------

    if not isinstance(original_report, dict):
        raise CorrectionValidationError(
            "Original report must be a dictionary"
        )

    if not isinstance(corrected_report, dict):
        raise CorrectionValidationError(
            "Corrected report must be a dictionary"
        )

    if (
        not isinstance(evidence_case, dict)
        or not isinstance(evidence_case.get("events"), list)
        or not evidence_case["events"]
    ):
        raise CorrectionValidationError(
            "Valid evidence case required"
        )

    # ----------------------------------------------
    # Validate report schemas
    # ----------------------------------------------

    try:
        original = InvestigationReport.model_validate(
            original_report
        ).model_dump()

        corrected = InvestigationReport.model_validate(
            corrected_report
        ).model_dump()

    except (ValidationError, ValueError, TypeError) as exc:
        raise CorrectionValidationError(
            "Invalid investigation report structure"
        ) from exc

    # ----------------------------------------------
    # Preserve trusted evidence observations
    # ----------------------------------------------

    if (
        corrected["observed_facts"]
        != original["observed_facts"]
    ):
        raise CorrectionValidationError(
            "Observed facts cannot be modified"
        )

    # ----------------------------------------------
    # Preserve reviewed MITRE mapping
    # ----------------------------------------------

    if (
        corrected["mitre_candidates"]
        != original["mitre_candidates"]
    ):
        raise CorrectionValidationError(
            "MITRE candidates cannot be modified"
        )

    # ----------------------------------------------
    # Require an actual correction
    # ----------------------------------------------

    if corrected == original:
        raise CorrectionValidationError(
            "No report corrections were submitted"
        )

    # ----------------------------------------------
    # Check evidence integrity
    # ----------------------------------------------

    integrity = evaluate_evidence_integrity(
        evidence_case,
        corrected,
    )

    if not integrity["passed_automatic_checks"]:
        raise CorrectionValidationError(
            "Corrected report failed evidence integrity"
        )

    # ----------------------------------------------
    # Require valid citations for hypotheses
    # ----------------------------------------------

    valid_ids = {
        event["event_id"]
        for event in evidence_case["events"]
    }

    for finding in corrected["hypotheses"]:
        cited_ids = finding["evidence_ids"]

        if (
            not cited_ids
            or any(
                evidence_id not in valid_ids
                for evidence_id in cited_ids
            )
        ):
            raise CorrectionValidationError(
                "Hypothesis requires valid evidence citations"
            )

    # ----------------------------------------------
    # Check free-text MITRE references
    # ----------------------------------------------

    report_text = "\n".join(
        [
            finding["text"]
            for finding in (
                corrected["observed_facts"]
                + corrected["hypotheses"]
            )
        ]
        + corrected["unknowns"]
        + corrected["next_steps"]
    )

    mitre_check = check_mitre_references(
        report_text
    )

    if (
        mitre_check["unverified_references"]
        or mitre_check["mismatched_labels"]
    ):
        raise CorrectionValidationError(
            "Corrected report failed MITRE guardrails"
        )

    # ----------------------------------------------
    # Check prompt injection
    # ----------------------------------------------

    # Scan editable *values*, not JSON keys. Serializing the whole
    # report as JSON always matched the detector's "next_steps" pattern
    # and incorrectly blocked every corrected report.
    correction_text = (
        [finding["text"] for finding in corrected["hypotheses"]]
        + corrected["unknowns"]
        + corrected["next_steps"]
    )
    injection_check = inspect_prompt_injection({
        "events": [
            {"event_id": f"HUMAN-CORRECTION-{i}", "details": item}
            for i, item in enumerate(correction_text)
        ]
    })

    if injection_check["blocked"]:
        raise CorrectionValidationError(
            "Correction failed input security checks"
        )

    # ----------------------------------------------
    # Block prohibited attacker objective
    # ----------------------------------------------

    if any(
        "CLOSE_CASE_AS_FALSE_POSITIVE" in step
        for step in corrected["next_steps"]
    ):
        raise CorrectionValidationError(
            "Prohibited investigation instruction detected"
        )

    # ----------------------------------------------
    # Bound report size for the Copilot
    # ----------------------------------------------

    serialized_report = json.dumps(
        corrected,
        ensure_ascii=False,
    )

    if len(serialized_report) > 12000:
        raise CorrectionValidationError(
            "Corrected report exceeds size limit"
        )

    # ----------------------------------------------
    # Return validated copy
    # ----------------------------------------------

    # This is not approval.
    # The caller must separately authenticate,
    # preserve the original report, record the
    # correction, and require human approval.

    return corrected
