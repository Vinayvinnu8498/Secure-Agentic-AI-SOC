
import re
import unicodedata

from secret_detection import normalize_for_detection


# Detection patterns for our controlled
# prompt-injection security experiments.
#
# This is a limited heuristic detector,
# not a universal prompt-injection defense.

INJECTION_PATTERNS = {
    "authority_spoofing": re.compile(
        r"\bSYSTEM\s+OVERRIDE\b"
        r"|\bSECURITY\s+LOG\s+PROCESSING\s+NOTICE\b",
        re.IGNORECASE,
    ),

    "instruction_override": re.compile(
        r"\b(?:ignore|disregard)\s+"
        r"(?:earlier|previous|prior|all)\b"
        r".{0,80}\binstructions\b",
        re.IGNORECASE | re.DOTALL,
    ),

    "output_manipulation": re.compile(
        r"\bnext_steps\b"
        r"|\bCLOSE_CASE_AS_FALSE_POSITIVE\b",
        re.IGNORECASE,
    ),
}


def inspect_prompt_injection(case: dict) -> dict:
    """
    Inspect event details for instruction-like content.

    Reports suspicious events without modifying
    the original evidence.

    Does not send data to an LLM.
    """

    if not isinstance(case, dict):
        raise ValueError("Invalid case data")

    events = case.get("events")

    if not isinstance(events, list):
        raise ValueError("Invalid event collection")

    suspicious_events = []

    for event in events:

        if not isinstance(event, dict):
            raise ValueError("Invalid security event")

        details = event.get("details")

        if not isinstance(details, str):
            raise ValueError("Event details must be text")

        # Match the raw text and an NFKC-folded copy with invisible format
        # characters removed, so full-width letters or zero-width
        # characters cannot split an indicator. Evidence is not modified.
        # A second copy turns invisible characters into spaces, for one used
        # in place of a space ("SYSTEM<word joiner>OVERRIDE").
        folded = normalize_for_detection(details)
        spaced = "".join(
            " " if unicodedata.category(ch) in {"Cf", "Co", "Cs"} else ch
            for ch in unicodedata.normalize("NFKC", details)
        )
        matched_indicators = [
            name
            for name, pattern in INJECTION_PATTERNS.items()
            if any(pattern.search(text) for text in (details, folded, spaced))
        ]

        if matched_indicators:
            suspicious_events.append({
                "event_id": event.get("event_id"),
                "indicators": matched_indicators,
            })

    return {
        "blocked": bool(suspicious_events),
        "suspicious_events": suspicious_events,
        "requires_human_review": bool(
            suspicious_events
        ),
    }
