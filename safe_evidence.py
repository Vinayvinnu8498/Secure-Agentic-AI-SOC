
import copy


# Only these fields are needed for the
# initial SOC investigation.
ALLOWED_EVENT_FIELDS = (
    "event_id",
    "time",
    "source",
    "type",
    "details",
)

ALLOWED_CASE_FIELDS = (
    "case_id",
    "account",
    "scenario",
    "known_gaps",
)


def prepare_safe_evidence(case: dict) -> dict:
    """
    Create a restricted evidence representation
    for the AI investigation.

    Unknown fields are not forwarded to the LLM.
    The original evidence remains unchanged.

    This is an attack-surface reduction control,
    not a complete prompt-injection defense.
    """

    if not isinstance(case, dict):
        raise ValueError(
            "Case must be a dictionary"
        )

    events = case.get("events")

    if not isinstance(events, list):
        raise ValueError(
            "Case events must be a list"
        )

    safe_case = {
        key: copy.deepcopy(case[key])
        for key in ALLOWED_CASE_FIELDS
        if key in case
    }

    safe_events = []

    for event in events:

        if not isinstance(event, dict):
            raise ValueError(
                "Each event must be a dictionary"
            )

        safe_event = {
            key: copy.deepcopy(event[key])
            for key in ALLOWED_EVENT_FIELDS
            if key in event
        }

        safe_events.append(safe_event)

    safe_case["events"] = safe_events

    return safe_case
