
"""Structured entity extraction for Microsoft security evidence."""

import json
import re

from correlation_identity import EntityType


MAX_ALERT_ENTITIES = 100

_OPAQUE_LIVE_ID_CAPABILITIES = frozenset({
    "entra_signins", "sentinel_signins", "entra_role_changes", "defender_alerts",
})

ENTITY_PATTERNS = {
    "account_entity": re.compile(
        r"ENT1-account-[0-9a-f]{64}"
    ),
    "ip_entity": re.compile(
        r"ENT1-ip_address-[0-9a-f]{64}"
    ),
    "entra_device_entity": re.compile(
        r"ENT1-device-[0-9a-f]{64}"
    ),
}


def require_private_live_source_id(source_event_id, capability):
    """Reject private native identifiers before issuing a stable evidence citation."""
    if capability not in _OPAQUE_LIVE_ID_CAPABILITIES:
        return

    from privacy_protection import UNTRUSTED_TEXT_POLICY_VERSION, protect_text

    if protect_text(source_event_id, policy_version=UNTRUSTED_TEXT_POLICY_VERSION).text != source_event_id:
        raise PermissionError("Sensitive native evidence identity denied")


def extract_defender_entities(
    item,
    *,
    correlation,
    tenant_id,
    case_id,
):

    evidence = item.get("evidence")

    if evidence is None:
        evidence = []

    if (
        not isinstance(evidence, list)
        or len(evidence) > MAX_ALERT_ENTITIES
    ):
        raise ValueError("Invalid Defender entity evidence")

    references = set()

    for entry in evidence:

        if not isinstance(entry, dict):
            raise ValueError("Invalid Defender evidence entry")

        evidence_type = entry.get("@odata.type")

        if evidence_type == (
            "#microsoft.graph.security.userEvidence"
        ):

            account = entry.get("userAccount")

            if not isinstance(account, dict):
                continue

            field = "account_entity"
            kind = EntityType.ACCOUNT
            value = account.get("userPrincipalName")

        elif evidence_type == (
            "#microsoft.graph.security.deviceEvidence"
        ):

            # Entra device UUID only. Never substitute the
            # Defender machine ID or device display name.
            field = "entra_device_entity"
            kind = EntityType.DEVICE
            value = entry.get("azureAdDeviceId")

        else:
            continue

        reference = correlation.derive(
            tenant_id=tenant_id,
            case_id=case_id,
            entity_type=kind,
            value=value,
        )

        if reference is not None:
            references.add((field, reference))

    return [
        {
            "entity_type": field,
            "entity_id": reference,
        }
        for field, reference in sorted(references)
    ]


def validate_entity_details(details, capability, *, native_process_links=False):

    if not isinstance(details, str):
        raise ValueError("Invalid normalized evidence details")

    if capability == "defender_network_events":
        from network_evidence import parse_network_details
        return parse_network_details(details, native_process_links=native_process_links)

    if capability == "defender_file_events":
        from file_evidence import parse_file_details
        return parse_file_details(details)

    if capability == "defender_process_events":
        from process_evidence import parse_process_details
        return parse_process_details(details, native_process_links=native_process_links)

    if capability == "defender_email_events":
        from email_evidence import parse_email_details
        return parse_email_details(details)

    if capability in {"entra_role_changes", "sentinel_role_changes"}:
        from privilege_evidence import parse_role_details
        return parse_role_details(details)

    try:
        parsed = json.loads(details)
    except (ValueError, TypeError):
        raise ValueError(
            "Invalid normalized evidence JSON"
        ) from None

    if not isinstance(parsed, dict):
        raise ValueError("Invalid normalized evidence object")

    if capability in {
        "entra_signins",
        "sentinel_signins",
    }:

        expected = {
            "account_entity",
            "ip_entity",
            (
                "status"
                if capability == "entra_signins"
                else "result_type"
            ),
        }

        if set(parsed) != expected:
            raise ValueError(
                "Invalid sign-in entity contract"
            )

        for field in ("account_entity", "ip_entity"):

            value = parsed[field]

            if value is None:
                continue

            if (
                type(value) is not str
                or not ENTITY_PATTERNS[field].fullmatch(value)
            ):
                raise ValueError(
                    "Invalid sign-in entity reference"
                )

    elif capability == "defender_alerts":

        expected = {
            "title",
            "severity",
            "status",
            "category",
            "entities",
        }

        if set(parsed) != expected:
            raise ValueError(
                "Invalid Defender entity contract"
            )

        entities = parsed["entities"]

        if (
            not isinstance(entities, list)
            or len(entities) > MAX_ALERT_ENTITIES
        ):
            raise ValueError("Invalid alert entity inventory")

        seen = set()

        for entity in entities:

            if (
                not isinstance(entity, dict)
                or set(entity) != {
                    "entity_type",
                    "entity_id",
                }
            ):
                raise ValueError("Invalid alert entity")

            field = entity["entity_type"]
            reference = entity["entity_id"]

            if (
                type(field) is not str
                or field not in {
                    "account_entity",
                    "entra_device_entity",
                }
                or type(reference) is not str
                or not ENTITY_PATTERNS[field].fullmatch(
                    reference
                )
            ):
                raise ValueError(
                    "Invalid alert entity reference"
                )

            key = (field, reference)

            if key in seen:
                raise ValueError(
                    "Duplicate alert entity reference"
                )

            seen.add(key)

    else:
        raise ValueError("Unsupported entity contract")
