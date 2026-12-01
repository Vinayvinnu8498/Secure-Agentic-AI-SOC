"""Human correction policy for bounded evidence investigations."""
import json

from evidence_claim_contract import ClaimContractError, verify_claim_report
from evidence_integrity import evaluate_evidence_integrity
from evidence_policy import eligible_mitre_techniques
from prompt_injection_gate import inspect_prompt_injection


class CorrectionValidationError(ValueError):
    """A proposed human correction failed validation."""


def validate_human_correction(
    original_report: dict,
    corrected_report: dict,
    evidence_case: dict,
) -> dict:
    """Accept only another complete, eligible claim-contract report.

    This validates a correction, not an approval. The caller must separately
    enforce ownership, pending status, evidence reconciliation and review.
    """
    try:
        eligible = eligible_mitre_techniques(evidence_case)
        original_focus = verify_claim_report(evidence_case, eligible, original_report)
        corrected_focus = verify_claim_report(evidence_case, eligible, corrected_report)
    except (ValueError, TypeError, KeyError) as exc:
        raise CorrectionValidationError("Correction outside evidence claim policy") from exc

    if original_focus == corrected_focus:
        raise CorrectionValidationError("No report corrections were submitted")

    if not evaluate_evidence_integrity(evidence_case, corrected_report)["passed_automatic_checks"]:
        raise CorrectionValidationError("Corrected report failed evidence integrity")

    correction_text = (
        [finding["text"] for finding in corrected_report["hypotheses"]]
        + corrected_report["unknowns"] + corrected_report["next_steps"]
    )
    if inspect_prompt_injection({"events": [
        {"event_id": f"HUMAN-CORRECTION-{i}", "details": item}
        for i, item in enumerate(correction_text)
    ]})["blocked"]:
        raise CorrectionValidationError("Correction failed input security checks")

    if len(json.dumps(corrected_report, ensure_ascii=False)) > 12000:
        raise CorrectionValidationError("Corrected report exceeds size limit")

    # Return an independent JSON-compatible copy. Never mutate the source report.
    return json.loads(json.dumps(corrected_report, ensure_ascii=False))
