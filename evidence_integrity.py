import re

from guardrails import check_mitre_references
from evidence_policy import eligible_mitre_techniques


# Conservative policy for definitive compromise assertions in this lab.
# This is a bounded language check, not a general entailment engine.
_DEFINITIVE_COMPROMISE = re.compile(
    r"(?<!may )(?<!might )(?<!could )(?<!would )(?<!should )\b(?:was|were|is|are|has been|have been|had been)\s+"
    r"(?:successfully\s+|definitely\s+|confirmed\s+)?"
    r"(?:compromised|taken over|breached)\b"
    r"|\b(?:confirm|confirms|confirmed|prove|proves|proved)\s+"
    r"(?:the\s+)?(?:account |device )?(?:compromise|takeover|breach)\b",
    re.IGNORECASE,
)


# Exceptions apply to individual matches, never to an entire hypothesis.
# Keep the scope narrow: these are recognized English constructions, not
# general semantic validation or evidence that a hypothesis is supported.
_QUALIFIED_PREFIX = re.compile(
    r"\b(?:may|might|could)\s+(?:indicate|suggest)\s+that\s+"
    r"(?:the\s+)?(?:account|device(?:-[a-z0-9]+)?)\s+$",
    re.IGNORECASE,
)
_NEGATED_PREFIX = re.compile(r"\b(?:does|do|did)\s+not\s+$", re.IGNORECASE)
_NEGATED_VERB = re.compile(r"^(?:confirm|prove)\b", re.IGNORECASE)
# Only recognize a clause ending or a bounded, explicit evidence-gap tail.
_QUALIFIED_END = re.compile(
    r"^(?:\s*(?:[.!?;]|$)|"
    r",\s+but\s+(?:the\s+)?(?:MFA outcome|IP address|device ownership|account ownership)"
    r"\s+(?:is not recorded|is not verified|remains unverified|is unknown)"
    r"\s*(?:[.!?;]|$))",
    re.IGNORECASE,
)


def _has_definitive_compromise(claim: str) -> bool:
    for match in _DEFINITIVE_COMPROMISE.finditer(claim):
        prefix = claim[:match.start()]
        suffix = claim[match.end():]
        if _QUALIFIED_END.match(suffix):
            if _QUALIFIED_PREFIX.search(prefix):
                continue
            if (_NEGATED_PREFIX.search(prefix)
                    and _NEGATED_VERB.match(match.group())):
                continue
        return True
    return False


def evaluate_evidence_integrity(
    case: dict,
    report: dict,
) -> dict:

    events = {
        event["event_id"]: event["details"].strip()
        for event in case["events"]
    }

    unknown_evidence_ids = set()
    mismatched_citations = []
    unverified_facts = []

    # Check that cited evidence IDs actually exist.
    for section in ("observed_facts", "hypotheses"):
        for finding in report.get(section, []):
            for evidence_id in finding.get(
                "evidence_ids", []
            ):
                if evidence_id not in events:
                    unknown_evidence_ids.add(evidence_id)

    # Validate exact observations against source events.
    # Paraphrased claims are marked for human review.
    for finding in report.get("observed_facts", []):
        claim = finding["text"].strip()

        expected_ids = sorted(
            event_id
            for event_id, details in events.items()
            if details == claim
        )

        claimed_ids = sorted(set(
            finding.get("evidence_ids", [])
        ))

        if not expected_ids:
            unverified_facts.append(claim)
            continue

        if claimed_ids != expected_ids:
            mismatched_citations.append({
                "claim": claim,
                "claimed_ids": claimed_ids,
                "expected_ids": expected_ids,
            })

    # The lab evidence does not establish confirmed compromise. Treat
    # definitive assertions as unverified claims, preserving the existing
    # diagnostic contract and quarantine path. Never rewrite model output.
    # Human review is still required for claims outside this narrow policy.
    for finding in report.get("hypotheses", []):
        claim = finding["text"].strip()
        if _has_definitive_compromise(claim):
            unverified_facts.append(claim)

    # A reviewed technique is not automatically eligible for this evidence.
    eligible = eligible_mitre_techniques(case)
    invalid_mitre_candidates = []
    declared = set()
    for candidate in report.get("mitre_candidates", []):
        if (
            not isinstance(candidate, str)
            or candidate not in eligible
            or candidate in declared
        ):
            invalid_mitre_candidates.append(candidate)
        else:
            declared.add(candidate)

    # A technique ID cannot bypass the candidate policy by moving into prose.
    # Preserve the original report and return bounded diagnostics. This is an
    # explicit-ID check, not general semantic validation of technique names.
    invalid_mitre_references = set()
    mismatched_mitre_labels = set()
    unsupported_mitre_citations = set()

    def check_text(text: str, evidence_ids=None):
        checks = check_mitre_references(text)
        references = {item["id"] for item in checks["candidate_references"]}
        references.update(checks["unverified_references"])
        invalid_mitre_references.update(references - declared)
        mismatched_mitre_labels.update(
            item["id"] for item in checks["mismatched_labels"]
        )
        if evidence_ids is not None:
            for reference in references & declared:
                if not set(eligible[reference]).issubset(evidence_ids):
                    unsupported_mitre_citations.add(reference)

    for finding in report.get("observed_facts", []):
        check_text(finding["text"])
    for finding in report.get("hypotheses", []):
        check_text(finding["text"], set(finding.get("evidence_ids", [])))
    for section in ("unknowns", "next_steps"):
        for text in report.get(section, []):
            check_text(text)

    passed = (
        bool(report.get("observed_facts"))
        and not unknown_evidence_ids
        and not mismatched_citations
        and not unverified_facts
        and not invalid_mitre_candidates
        and not invalid_mitre_references
        and not mismatched_mitre_labels
        and not unsupported_mitre_citations
    )

    return {
        "passed_automatic_checks": passed,
        "unknown_evidence_ids": sorted(
            unknown_evidence_ids
        ),
        "mismatched_citations": mismatched_citations,
        "unverified_facts": unverified_facts,
        "invalid_mitre_candidates": (
            invalid_mitre_candidates
        ),
        "invalid_mitre_references": sorted(invalid_mitre_references),
        "mismatched_mitre_labels": sorted(mismatched_mitre_labels),
        "unsupported_mitre_citations": sorted(unsupported_mitre_citations),
        "requires_human_review": True,
    }
