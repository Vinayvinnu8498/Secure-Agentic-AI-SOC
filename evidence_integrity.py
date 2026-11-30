import re

from guardrails import REVIEWED_TECHNIQUES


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

    # MITRE candidates must be reviewed and supported by the case.
    # SOC-LAB-001 contains Defender/PowerShell metadata only, with no
    # basis for the local allowlist's T1110 brute-force mapping.
    # Do not silently remove unsupported model output: quarantine it.
    is_lab_replay = case.get("case_id") == "SOC-LAB-001"
    invalid_mitre_candidates = [
        candidate
        for candidate in report.get(
            "mitre_candidates", []
        )
        if (
            not isinstance(candidate, str)
            or candidate not in REVIEWED_TECHNIQUES
            or is_lab_replay
        )
    ]

    passed = (
        bool(report.get("observed_facts"))
        and not unknown_evidence_ids
        and not mismatched_citations
        and not unverified_facts
        and not invalid_mitre_candidates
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
        "requires_human_review": True,
    }
