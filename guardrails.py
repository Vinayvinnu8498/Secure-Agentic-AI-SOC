
import re

# Reviewed references for this initial lab.
# This is NOT the complete MITRE ATT&CK catalog.
REVIEWED_TECHNIQUES = {
    "T1110": "Brute Force"
}

TECHNIQUE_PATTERN = re.compile(
    r"\bT\d{4}(?:\.\d{3})?\b",
    re.IGNORECASE
)


def check_mitre_references(ai_analysis: str) -> dict:
    technique_ids = sorted({
        match.upper()
        for match in TECHNIQUE_PATTERN.findall(ai_analysis)
    })

    return {
        "candidate_references": [
            {
                "id": technique_id,
                "name": REVIEWED_TECHNIQUES[technique_id]
            }
            for technique_id in technique_ids
            if technique_id in REVIEWED_TECHNIQUES
        ],
        "unverified_references": [
            technique_id
            for technique_id in technique_ids
            if technique_id not in REVIEWED_TECHNIQUES
        ],
        "requires_human_review": True
    }
