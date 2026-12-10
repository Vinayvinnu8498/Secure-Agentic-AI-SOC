
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import uuid4

from review_service import ReviewerContext


FAILURE_CLASSES = frozenset({
    "provider_authorization_denied", "provider_rejected", "provider_throttled",
    "provider_unreachable", "provider_clock_skew", "invalid_provider_response",
    "token_unavailable", "contract_violation", "other",
})


def failure_class_of(error):
    """A fixed category for a failed retrieval; never the provider's own message."""
    category = getattr(type(error), "failure_class", None)
    if category in FAILURE_CLASSES:
        return category
    if isinstance(error, (PermissionError, ValueError)):
        return "contract_violation"
    return "other"


@dataclass(frozen=True)
class EvidenceGrant:
    case_id: str
    owner_id: str
    capabilities: frozenset[str]
    start: datetime
    end: datetime
    expires_at: datetime

    def __post_init__(self):
        if not self.case_id or not self.owner_id:
            raise ValueError("Case and owner required")

        if not isinstance(self.capabilities, frozenset):
            raise ValueError("Immutable capabilities required")

        if not self.capabilities:
            raise ValueError("Empty capability grant")

        for timestamp in (self.start, self.end, self.expires_at):
            if timestamp.utcoffset() is None:
                raise ValueError("Timezone-aware timestamps required")

        if self.start >= self.end:
            raise ValueError("Invalid grant window")


class MicrosoftEvidenceGateway:
    def __init__(self, *, service, grant_lookup, audit_writer):
        self._service = service
        self._grant_lookup = grant_lookup
        self._audit_writer = audit_writer

    def _audit(self, request_id, capability, outcome, count=None, failure_class=None):
        event = {
            "event_type": "microsoft_evidence_retrieval",
            "request_id": request_id,
            "capability": capability,
            "outcome": outcome,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action_executed": False,
        }

        if count is not None:
            event["record_count"] = count

        if failure_class is not None:
            event["failure_class"] = failure_class

        if self._audit_writer(event) is not True:
            raise PermissionError("Evidence audit unavailable")


    def require_active_grant(self, actor, case_id):
        if not isinstance(actor, ReviewerContext):
            raise PermissionError("Trusted investigator required")

        if actor.role not in {
            "security_analyst",
            "incident_manager",
        }:
            raise PermissionError("Unauthorized investigator")

        grant = self._grant_lookup(case_id)

        if (
            not isinstance(grant, EvidenceGrant)
            or grant.case_id != case_id
            or grant.owner_id != actor.user_id
        ):
            raise PermissionError("Evidence grant unavailable")

        if datetime.now(timezone.utc) >= grant.expires_at:
            raise PermissionError("Evidence grant expired")

        return grant

    async def retrieve(
        self, actor, *, case_id, capability, start, end, limit=100
    ):
        request_id = str(uuid4())

        safe_capability = (
            capability
            if capability in {
                "entra_signins",
                "sentinel_signins",
                "sentinel_role_changes",
                "defender_alerts",
                "entra_role_changes",
                "defender_email_events",
                "defender_process_events",
                "defender_file_events",
                "defender_network_events",
            }
            else "unsupported"
        )

        self._audit(request_id, safe_capability, "requested")

        try:
            grant = self.require_active_grant(actor, case_id)

            if capability not in grant.capabilities:
                raise PermissionError("Capability not granted")

            if (
                start.utcoffset() is None
                or end.utcoffset() is None
                or not grant.start <= start < end <= grant.end
            ):
                raise PermissionError("Query outside approved window")

            self._audit(request_id, safe_capability, "authorized")

        except Exception:
            self._audit(request_id, safe_capability, "denied")
            raise

        try:
            result = await self._service.retrieve(
                actor,
                case_id=case_id,
                capability=capability,
                start=start,
                end=end,
                limit=limit,
            )

            if result.get("action_executed") is not False:
                raise PermissionError("Read-only evidence contract violated")

            if result.get("capability") != capability:
                raise ValueError("Capability mismatch")

        except Exception as error:
            self._audit(request_id, safe_capability, "failed", failure_class=failure_class_of(error))
            raise

        self._audit(
            request_id,
            safe_capability,
            "completed",
            count=result["record_count"],
        )

        return result
