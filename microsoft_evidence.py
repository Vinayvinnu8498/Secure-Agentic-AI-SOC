
from datetime import datetime, timezone
from uuid import UUID

from review_service import ReviewerContext
from safe_evidence import (
    EvidenceProvenance,
    QualifiedEvidenceRecord,
    QualifiedEvidenceBatch,
)

from microsoft_connectors import MicrosoftEvidenceConnector
from process_instance_identity import NATIVE_PROCESS_LINK_CAPABILITIES, microsoft_adapter_id

from microsoft_entities import (
    extract_defender_entities,
    require_private_live_source_id,
    validate_entity_details,
)


from correlation_identity import (
    EntityType,
    load_correlation_identity,
)



CAPABILITIES = {
    "entra_signins": (
        "entra", "Microsoft Entra ID", "identity_signin"
    ),
    "sentinel_signins": (
        "sentinel", "Microsoft Sentinel", "identity_signin"
    ),
    "sentinel_role_changes": (
        "sentinel_audit", "Microsoft Sentinel", "directory_role_membership"
    ),
    "defender_alerts": (
        "defender", "Microsoft Defender XDR", "security_alert"
    ),
    "defender_network_events": (
        "defender_network", "Microsoft Defender XDR", "endpoint_network_connection"
    ),
    "defender_file_events": (
        "defender_file", "Microsoft Defender XDR", "endpoint_file_activity"
    ),
    "defender_process_events": (
        "defender_process", "Microsoft Defender XDR", "endpoint_process_creation"
    ),
    "defender_email_events": (
        "defender_email", "Microsoft Defender XDR", "email_processing"
    ),
    "entra_role_changes": (
        "entra_audit", "Microsoft Entra ID", "directory_role_membership"
    ),
}

AUTHORIZED_ROLES = frozenset({
    "security_analyst",
    "incident_manager",
})


class AuthorizedMicrosoftEvidence:
    def __init__(
        self,
        connector: MicrosoftEvidenceConnector,
        *,
        tenant_id,
        allowed_capabilities,
        native_process_links=False,
    ):
        self.connector = connector
        self.tenant_id = UUID(tenant_id).hex

        allowed = frozenset(allowed_capabilities)
        if not allowed <= CAPABILITIES.keys():
            raise ValueError("Unknown evidence capability")

        self.allowed_capabilities = allowed
        if type(native_process_links) is not bool:
            raise ValueError("Invalid native process links setting")
        self.native_process_links = native_process_links

    async def retrieve(
        self,
        actor,
        *,
        case_id,
        capability,
        start,
        end,
        limit=100,
    ):
        if (
            not isinstance(actor, ReviewerContext)
            or not isinstance(actor.user_id, str)
            or not actor.user_id.strip()
            or actor.role not in AUTHORIZED_ROLES
        ):
            raise PermissionError("Unauthorized investigator")

        if capability not in self.allowed_capabilities:
            raise PermissionError("Evidence capability not authorized")

        if (
            not isinstance(case_id, str)
            or not case_id.strip()
            or len(case_id) > 128
        ):
            raise ValueError("Invalid case identity")

        native = self.native_process_links and capability in NATIVE_PROCESS_LINK_CAPABILITIES
        scope = {"tenant_id": self.tenant_id} if capability == "sentinel_role_changes" else {}
        if native:
            scope["native_process_links"] = True
        result = await self.connector.retrieve(
            capability,
            start=start,
            end=end,
            limit=limit,
            **scope,
        )

        if result.get("capability") != capability:
            raise ValueError("Evidence capability mismatch")

        # Whole seconds: microsecond digits (e.g. "06.984769") can look like a phone number to the privacy
        # filter, which then refused about 1 in 7 live acquisitions at random (found by a GitHub CI flake, 2026-12-22).
        acquired = datetime.now(timezone.utc).replace(microsecond=0)
        namespace, source_system, event_type = CAPABILITIES[capability]

        if capability in {"sentinel_signins", "sentinel_role_changes"}:
            workspace = UUID(self.connector.workspace_id).hex
            namespace = f"ms.{namespace}.{self.tenant_id}.{workspace}"
        else:
            namespace = f"ms.{namespace}.{self.tenant_id}"

        records = []
        audit_events = {}

        correlation = (
            load_correlation_identity()
            if result["records"]
            else None
        )

        def entity_reference(entity_type, value):

            if correlation is None:
                return None

            return correlation.derive(
                tenant_id=self.tenant_id,
                case_id=case_id,
                entity_type=entity_type,
                value=value,
            )


        for item in result["records"]:
            if capability == "entra_signins":
                native_id = item.get("id")
                event_time = item.get("createdDateTime")
                details = {
                    "account_entity": entity_reference(
                        EntityType.ACCOUNT,
                        item.get("userPrincipalName"),
                    ),
                    "ip_entity": entity_reference(
                        EntityType.IP_ADDRESS,
                        item.get("ipAddress"),
                    ),
                    "status": item.get("status"),
                }

            elif capability == "defender_network_events":
                from network_evidence import normalize_network_event
                native_id, event_time, details = normalize_network_event(
                    item, entity_reference=entity_reference, native_process_links=native,
                )

            elif capability == "defender_file_events":
                from file_evidence import normalize_file_event
                native_id, event_time, details = normalize_file_event(
                    item, entity_reference=entity_reference,
                )

            elif capability == "defender_process_events":
                from process_evidence import normalize_process_event
                native_id, event_time, details = normalize_process_event(
                    item, entity_reference=entity_reference, native_process_links=native,
                )

            elif capability == "defender_email_events":
                from email_evidence import normalize_email_event
                native_id, event_time, details = normalize_email_event(
                    item, entity_reference=entity_reference,
                )

            elif capability == "entra_role_changes":
                from privilege_evidence import normalize_role_change
                native_id = item.get("id")
                event_time = item.get("activityDateTime")
                details = normalize_role_change(item, entity_reference=entity_reference)

            elif capability == "sentinel_role_changes":
                from sentinel_audit_evidence import normalize_sentinel_audit
                native_id, event_time, details = normalize_sentinel_audit(
                    item, tenant_id=self.tenant_id, entity_reference=entity_reference,
                )

            elif capability == "sentinel_signins":
                native_id = item.get("Id")
                event_time = item.get("TimeGenerated")
                details = {
                    "account_entity": entity_reference(
                        EntityType.ACCOUNT,
                        item.get("UserPrincipalName"),
                    ),
                    "ip_entity": entity_reference(
                        EntityType.IP_ADDRESS,
                        item.get("IPAddress"),
                    ),
                    "result_type": item.get("ResultType"),
                }

            else:
                native_id = item.get("id")
                event_time = item.get("createdDateTime")
                details = {
                    "title": item.get("title"),
                    "severity": item.get("severity"),
                    "status": item.get("status"),
                    "category": item.get("category"),
                    "entities": extract_defender_entities(
                        item,
                        correlation=correlation,
                        tenant_id=self.tenant_id,
                        case_id=case_id,
                    ),
                }

            if (
                not isinstance(native_id, str)
                or not native_id.strip()
                or not isinstance(event_time, str)
            ):
                raise ValueError("Missing native evidence identity")

            timestamp = datetime.fromisoformat(
                event_time.replace("Z", "+00:00")
            )

            if timestamp.utcoffset() is None:
                raise ValueError("Evidence timestamp requires timezone")

            if not start <= timestamp < end:
                raise ValueError("Evidence outside authorized time range")

            if capability == "sentinel_role_changes":
                content = (event_time, details)
                if native_id in audit_events:
                    if audit_events[native_id] != content:
                        raise ValueError("Conflicting AuditLogs event identity")
                    continue
                audit_events[native_id] = content

            import json

            validate_entity_details(
                json.dumps(
                    details,
                    ensure_ascii=False,
                    allow_nan=False,
                ),
                capability,
                native_process_links=native,
            )

            records.append(
                QualifiedEvidenceRecord(
                    source_system=source_system,
                    source_event_id=native_id,
                    event_type=event_type,
                    event_time=timestamp,
                    ingested_at=acquired,
                    case_id=case_id,
                    mode="live",
                    details=json.dumps(
                        details,
                        ensure_ascii=False,
                        allow_nan=False,
                    ),
                    provenance=EvidenceProvenance(
                        source_namespace=namespace,
                        adapter_id=microsoft_adapter_id(capability, native_process_links=native),
                        acquisition_kind="live_query",
                        acquired_at=acquired,
                    ),
                )
            )

        batch = (
            QualifiedEvidenceBatch(
                contract_version="3.0",
                case_id=case_id,
                mode="live",
                records=tuple(records),
            )
            if records else None
        )

        # Apply security admission before releasing evidence
        # to MCP, LangGraph or any durable investigation state.
        if batch is not None:
            from llm_client import _protect_alert_data
            from prompt_injection_gate import inspect_prompt_injection

            for record in batch.records:
                require_private_live_source_id(record.source_event_id, capability)

            serialized = batch.model_dump(mode="json")

            if _protect_alert_data(serialized) != serialized:
                raise PermissionError("Sensitive evidence admission denied")

            import json

            security_check = inspect_prompt_injection({
                "events": [
                    {
                        "event_id": record.evidence_id,
                        "details": json.dumps(
                            record.model_dump(mode="json"),
                            ensure_ascii=False,
                            allow_nan=False,
                        ),
                    }
                    for record in batch.records
                ]
            })

            if security_check["blocked"]:
                raise PermissionError("Unsafe evidence admission denied")

        return {
            "capability": capability,
            "qualified_evidence": (
                batch.model_dump(mode="json")
                if batch else None
            ),
            "record_count": len(records),
            "truncated": result["truncated"],
            "action_executed": False,
        }
