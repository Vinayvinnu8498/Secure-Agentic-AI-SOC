
import json
import os
from datetime import datetime
from pathlib import Path
from uuid import UUID

from audit_log import write_audit_event
from persistent_state import PersistentInvestigationOwners
from microsoft_connector_config import MicrosoftConnectorConfig
from microsoft_auth import MicrosoftTokenProvider
from microsoft_connectors import MicrosoftEvidenceConnector
from microsoft_evidence import AuthorizedMicrosoftEvidence
from microsoft_evidence_gateway import (
    EvidenceGrant,
    MicrosoftEvidenceGateway,
)


def build_microsoft_gateway(actor, thread_id):
    identifier = UUID(thread_id)

    if identifier.version != 4 or str(identifier) != thread_id:
        raise PermissionError("Invalid investigation identifier")

    config = MicrosoftConnectorConfig.from_environment()

    if config is None:
        raise PermissionError("Microsoft connectors disabled")

    owners = PersistentInvestigationOwners()

    if owners.get(thread_id) != actor.user_id:
        raise PermissionError("Investigation access denied")

    # Grants are provisioned through trusted administrator configuration.
    # Neither MCP callers nor the planner may create these grants.
    grant_path = os.environ.get("SOC_MICROSOFT_GRANTS_FILE")

    if not grant_path:
        raise PermissionError("Evidence grants not configured")

    def grant_lookup(case_id):
        if case_id != thread_id:
            return None

        raw = Path(grant_path).read_bytes()

        if len(raw) > 262144:
            raise PermissionError("Grant configuration too large")

        grants = json.loads(raw)
        entry = grants.get(case_id)

        if entry is None:
            return None

        owner = owners.get(case_id)

        if owner != actor.user_id or entry["owner_id"] != owner:
            raise PermissionError("Grant ownership mismatch")

        if str(UUID(entry["tenant_id"])) != config.tenant_id:
            raise PermissionError("Grant tenant mismatch")

        if entry.get("workspace_id") != config.workspace_id:
            raise PermissionError("Grant workspace mismatch")

        capabilities = frozenset(entry["capabilities"])

        if not capabilities <= config.capabilities:
            raise PermissionError("Grant capability mismatch")

        return EvidenceGrant(
            case_id=case_id,
            owner_id=owner,
            capabilities=capabilities,
            start=datetime.fromisoformat(entry["start"]),
            end=datetime.fromisoformat(entry["end"]),
            expires_at=datetime.fromisoformat(entry["expires_at"]),
        )

    def audit_writer(event):
        write_audit_event(
            event_type="microsoft_evidence_" + event["outcome"],
            outcome=event["outcome"],
            alert_id=None,
            thread_id=thread_id,
            actor_id=actor.user_id,
            tool_name="lookup_microsoft_evidence",
            microsoft_metadata={
                key: event[key]
                for key in (
                    "request_id",
                    "capability",
                    "record_count",
                    "failure_class",
                )
                if key in event
            },
        )

        return True

    provider = MicrosoftTokenProvider.from_environment(config)

    connector = MicrosoftEvidenceConnector(
        provider,
        workspace_id=config.workspace_id,
    )

    service = AuthorizedMicrosoftEvidence(
        connector,
        tenant_id=config.tenant_id,
        allowed_capabilities=config.capabilities,
        native_process_links=config.native_process_links,
    )

    return MicrosoftEvidenceGateway(
        service=service,
        grant_lookup=grant_lookup,
        audit_writer=audit_writer,
    )



def resolve_authorized_planning_scope(
    actor, thread_id, *, start, end
):
    from investigation_capabilities import (
        resolve_microsoft_bindings,
    )

    gateway = build_microsoft_gateway(actor, thread_id)
    grant = gateway.require_active_grant(actor, thread_id)

    config = MicrosoftConnectorConfig.from_environment()

    if config is None:
        raise PermissionError("Evidence sources unavailable")

    if (
        not isinstance(start, datetime)
        or not isinstance(end, datetime)
        or start.utcoffset() is None
        or end.utcoffset() is None
        or not grant.start <= start < end <= grant.end
        or (end - start).total_seconds() > 86400
    ):
        raise PermissionError("Planning window not authorized")

    return resolve_microsoft_bindings(
        configured_operations=config.capabilities,
        granted_operations=grant.capabilities,
    )
