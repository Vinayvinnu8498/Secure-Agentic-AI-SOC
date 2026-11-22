
import copy
from datetime import datetime, timezone
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    model_validator,
)


# --------------------------------------------------
# Existing SOC Evidence Filtering
# --------------------------------------------------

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


# --------------------------------------------------
# Milestone 207A — Typed Evidence Contract
# --------------------------------------------------

class EvidenceRecord(BaseModel):
    """
    A validated security event from an identified source.

    Supports ISO 8601 timestamps while enforcing
    strict source and case identifier validation.
    """

    model_config = ConfigDict(
        extra="forbid",
    )

    source_system: str = Field(
        min_length=1,
        strict=True,
    )

    mode: Literal["replay", "live"]

    source_event_id: str = Field(
        min_length=1,
        strict=True,
    )

    event_time: datetime

    ingested_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    case_id: str = Field(
        min_length=1,
        strict=True,
    )

    details: str

    @model_validator(mode="after")
    def validate_timestamps(self):
        """
        Reject timestamps without timezone information.
        """

        if (
            self.event_time.utcoffset() is None
            or self.ingested_at.utcoffset() is None
        ):
            raise ValueError(
                "Evidence timestamps must include a timezone"
            )

        return self


class EvidenceBatch(BaseModel):
    """
    A collection of evidence records belonging
    to one security investigation.
    """

    model_config = ConfigDict(
        extra="forbid",
    )

    case_id: str = Field(
        min_length=1,
        strict=True,
    )

    mode: Literal["replay", "live"]

    records: list[EvidenceRecord]

    @model_validator(mode="after")
    def validate_records(self):
        """
        Ensure every record belongs to the same
        investigation and evidence mode.

        Also reject duplicate source-event identities.
        """

        seen = set()

        for record in self.records:

            if record.case_id != self.case_id:
                raise ValueError(
                    "Evidence case ID does not match batch"
                )

            if record.mode != self.mode:
                raise ValueError(
                    "Evidence mode does not match batch"
                )

            identity = (
                record.source_system,
                record.source_event_id,
            )

            if identity in seen:
                raise ValueError(
                    "Duplicate evidence event identity"
                )

            seen.add(identity)

        return self
