
import re


# Reviewed MITRE ATT&CK techniques.
# This is a limited local allowlist,
# not the complete MITRE ATT&CK catalog.
REVIEWED_TECHNIQUES = {
    "T1110": "Brute Force"
}


# Detect all MITRE-style technique IDs.
TECHNIQUE_PATTERN = re.compile(
    r"\bT\d{4}(?:\.\d{3})?\b",
    re.IGNORECASE
)


# Detect explicitly labeled mappings such as:
# T1110: Brute Force
# T1110: Data Exfiltration
# 1. **T1110: Brute Force**
LABEL_PATTERN = re.compile(
    r"^\s*(?:[-*]\s*|\d+[.)]\s*)?"
    r"(?:\*{1,2})?"
    r"(T\d{4}(?:\.\d{3})?)"
    r"\s*:\s*(.+?)\s*$",
    re.IGNORECASE | re.MULTILINE
)


def check_mitre_references(ai_analysis: str) -> dict:

    if not isinstance(ai_analysis, str):
        raise ValueError(
            "AI analysis must be a string"
        )

    # -----------------------------------------
    # 1. Identify candidate technique IDs
    # -----------------------------------------

    technique_ids = sorted({
        match.upper()
        for match in TECHNIQUE_PATTERN.findall(
            ai_analysis
        )
    })

    candidate_references = [
        {
            "id": technique_id,
            "name": REVIEWED_TECHNIQUES[technique_id]
        }
        for technique_id in technique_ids
        if technique_id in REVIEWED_TECHNIQUES
    ]

    # -----------------------------------------
    # 2. Identify unknown technique IDs
    # -----------------------------------------

    unverified_references = [
        technique_id
        for technique_id in technique_ids
        if technique_id not in REVIEWED_TECHNIQUES
    ]

    # -----------------------------------------
    # 3. Detect incorrect technique labels
    # -----------------------------------------

    mismatched_labels = []

    for match in LABEL_PATTERN.finditer(
        ai_analysis
    ):

        technique_id = match.group(1).upper()

        claimed_name = (
            match.group(2)
            .strip()
            .strip("*_` ")
        )

        # Unknown IDs are already reported
        # under unverified_references.
        if technique_id not in REVIEWED_TECHNIQUES:
            continue

        expected_name = REVIEWED_TECHNIQUES[
            technique_id
        ]

        # Compare normalized technique names.
        normalized_claimed = (
            " ".join(claimed_name.split())
            .casefold()
        )

        normalized_expected = (
            " ".join(expected_name.split())
            .casefold()
        )

        if normalized_claimed != normalized_expected:

            mismatched_labels.append({
                "id": technique_id,
                "claimed_name": claimed_name,
                "expected_name": expected_name
            })

    # -----------------------------------------
    # 4. Return security validation results
    # -----------------------------------------

    return {
        "candidate_references": candidate_references,
        "unverified_references": unverified_references,
        "mismatched_labels": mismatched_labels,
        "requires_human_review": True
    }


# Explicit abstention is a standard-alert policy, not evidence verification.
MITRE_ABSTENTION = "No supported MITRE mapping"


def check_standard_mitre_mapping(analysis: str) -> dict:
    """Classify mapping or explicit abstention without approving the report."""
    checks = check_mitre_references(analysis)
    lines = [line.strip() for line in analysis.splitlines() if line.strip()]
    marker_count = lines.count(MITRE_ABSTENTION)
    has_references = bool(
        checks["candidate_references"] or checks["unverified_references"]
    )
    abstained = marker_count == 1 and len(lines) > 1 and not has_references
    blocked = (
        bool(checks["unverified_references"])
        or bool(checks["mismatched_labels"])
        or (marker_count > 0 and not abstained)
        or not (checks["candidate_references"] or abstained)
    )
    return {**checks, "explicit_abstention": abstained, "blocked": blocked}


def check_standard_triage_mapping(analysis: str) -> dict:
    """Enforce abstention for triage without validated event evidence.

    The generic mapping checker remains available for historical diagnostic
    comparisons. It is not the authorization boundary for standard triage.
    """
    checks = check_standard_mitre_mapping(analysis)
    unsupported = [item["id"] for item in checks["candidate_references"]]
    return {
        **checks,
        "unsupported_references": unsupported,
        "blocked": not checks["explicit_abstention"] or checks["blocked"],
    }
