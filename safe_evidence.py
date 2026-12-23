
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
# SOC Evidence Filtering
# --------------------------------------------------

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
# P4.5 — Versioned Typed Evidence Contract
# --------------------------------------------------

class EvidenceRecord(BaseModel):
    """
    A validated security event from an identified source.

    Event classification is required and must originate
    from the authorized evidence producer.

    Classification format validation does not establish
    factual accuracy or malicious activity.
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

    event_type: str = Field(
        min_length=1,
        max_length=80,
        pattern=r"^[a-z][a-z0-9_]*$",
        strict=True,
    )

    event_time: datetime

    ingested_at: datetime = Field(
        # Whole seconds, for the same reason as microsoft_evidence.acquired.
        default_factory=lambda: datetime.now(timezone.utc).replace(microsecond=0)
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
    A versioned collection of evidence records belonging
    to one security investigation.

    Legacy batches must not silently satisfy the current
    evidence contract.
    """

    model_config = ConfigDict(
        extra="forbid",
    )

    contract_version: Literal["2.0"]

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

# P5.1: additive acquisition contract. Not admitted by the v2 runtime.
class EvidenceProvenance(BaseModel):
    """Adapter-supplied acquisition metadata; shape validation is not attestation."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    source_namespace: str = Field(strict=True, pattern=r"^[a-z][a-z0-9_.-]{0,95}$")
    adapter_id: str = Field(strict=True, pattern=r"^[a-z][a-z0-9_.-]{0,79}$")
    acquisition_kind: Literal["synthetic_fixture", "historical_snapshot", "live_query"]
    acquired_at: datetime
    snapshot_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$", strict=True)

    @model_validator(mode="after")
    def validate_acquisition(self):
        if self.acquired_at.utcoffset() is None:
            raise ValueError("Acquisition timestamp requires timezone")
        if self.acquisition_kind != "live_query" and self.snapshot_sha256 is None:
            raise ValueError("Replay acquisition requires snapshot digest")
        return self


class QualifiedEvidenceRecord(EvidenceRecord):
    """Native identity is distinct from a stable, derived citation identity."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    source_event_id: str = Field(strict=True, min_length=1, max_length=512)
    ingested_at: datetime  # Explicit acquisition input; never reconstructed.
    provenance: EvidenceProvenance

    @model_validator(mode="after")
    def validate_provenance(self):
        if not self.source_event_id.strip() or self.source_event_id != self.source_event_id.strip():
            raise ValueError("Invalid native event identity")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in self.source_event_id):
            raise ValueError("Invalid native event identity")
        if (self.mode == "live") != (self.provenance.acquisition_kind == "live_query"):
            raise ValueError("Acquisition mode mismatch")
        if self.event_time > self.provenance.acquired_at or self.provenance.acquired_at > self.ingested_at:
            raise ValueError("Invalid acquisition chronology")
        return self

    @property
    def evidence_id(self) -> str:
        import hashlib
        import json

        # Structured encoding avoids separator ambiguity. Namespace must be
        # assigned by the trusted registry, including source instance scope.
        identity = json.dumps([self.provenance.source_namespace, self.source_event_id],
                              ensure_ascii=True, separators=(",", ":"))
        return "E3-" + hashlib.sha256(identity.encode("ascii")).hexdigest()


class QualifiedEvidenceBatch(BaseModel):
    """Explicit v3 contract; no implicit conversion from legacy evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    contract_version: Literal["3.0"]
    case_id: str = Field(strict=True, min_length=1, max_length=128)
    mode: Literal["replay", "live"]
    records: tuple[QualifiedEvidenceRecord, ...] = Field(min_length=1, max_length=200)

    @model_validator(mode="after")
    def validate_records(self):
        seen = set()
        for record in self.records:
            if record.case_id != self.case_id or record.mode != self.mode:
                raise ValueError("Evidence case or mode mismatch")
            if record.evidence_id in seen:
                raise ValueError("Duplicate qualified evidence identity")
            seen.add(record.evidence_id)
        return self
