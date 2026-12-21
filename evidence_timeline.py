"""P8 1b: the analyst's evidence timeline.

Built only from `validated_evidence_case`: the evidence that passed validation and
the prompt-injection scan, i.e. exactly what the model was allowed to read. A
quarantined run has no such case, so blocked or raw evidence can never appear here.
Only five fields per event are kept, with size limits.
"""

FIELDS = ("event_id", "time", "source", "type", "details")
MAX_EVENTS = 200
MAX_GAPS = 20
MAX_TEXT = 500


def _text(value):
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:MAX_TEXT] + "…" if len(value) > MAX_TEXT else value


def project_timeline(case: dict) -> dict:
    """Return {events, known_gaps, truncated}. Raises ValueError on an unusable case."""
    if not isinstance(case, dict) or not isinstance(case.get("events"), list):
        raise ValueError("no admitted evidence")
    events = []
    for event in case["events"][:MAX_EVENTS]:
        if not isinstance(event, dict):
            continue
        row = {field: _text(event.get(field)) for field in FIELDS}
        if not row["event_id"]:
            continue
        events.append(row)
    gaps = [gap for gap in (_text(g) for g in (case.get("known_gaps") or [])[:MAX_GAPS]) if gap]
    return {
        "events": events,
        "known_gaps": gaps,
        "truncated": len(case["events"]) > MAX_EVENTS,
    }
