"""Privacy-minimized Defender email processing observations."""

import json
import re
from datetime import timedelta

from correlation_identity import EntityType
from microsoft_hunting import canonical_hunting_timestamp, reject_hunting_injection


EMAIL_NAMESPACE = re.compile(r"ms\.defender_email\.([0-9a-f]{32})")
EVENT_REFERENCE = re.compile(r"ENT1-email-event-[0-9a-f]{64}")
ACCOUNT_REFERENCE = re.compile(r"ENT1-account-[0-9a-f]{64}")
DELIVERY_ACTIONS = {"delivered", "junked", "blocked", "replaced", "unknown"}
HUNTING_COLUMNS = {
    "Timestamp": "DateTime",
    "NetworkMessageId": "String",
    "ReportId": "String",
    "RecipientEmailAddress": "String",
    "DeliveryAction": "String",
    "ThreatTypes": "String",
}


def normalize_email_event(item, *, entity_reference):
    reject_hunting_injection(item)
    if not re.search(r"\bphish\b", item["ThreatTypes"], re.IGNORECASE):
        raise ValueError("Email evidence outside phishing query scope")
    message_id, report_id = item["NetworkMessageId"], item["ReportId"]
    timestamp, recipient = item["Timestamp"], item["RecipientEmailAddress"]
    if not (
        0 < len(message_id.strip()) <= len(message_id) <= 256
        and 0 < len(report_id.strip()) <= len(report_id) <= 256
        and 0 < len(timestamp) <= 64
        and len(recipient) <= 320
    ):
        raise ValueError("Invalid email evidence identity")

    event_ref = entity_reference(
        EntityType.EMAIL_EVENT,
        json.dumps([
            message_id.strip(), report_id.strip(), canonical_hunting_timestamp(timestamp),
            recipient.strip().lower(),
        ], ensure_ascii=False),
    )
    action = item["DeliveryAction"].lower()
    details = {
        "recipient_account_entity": entity_reference(EntityType.ACCOUNT, recipient),
        "delivery_action": action if action in DELIVERY_ACTIONS else "unknown",
    }
    return event_ref, timestamp, details


def validate_email_details(details):
    if type(details) is not dict or details.keys() != {"recipient_account_entity", "delivery_action"}:
        raise ValueError("Invalid email evidence details")
    action, recipient = details["delivery_action"], details["recipient_account_entity"]
    if type(action) is not str or action not in DELIVERY_ACTIONS:
        raise ValueError("Invalid email delivery action")
    if recipient is not None and (type(recipient) is not str or not ACCOUNT_REFERENCE.fullmatch(recipient)):
        raise ValueError("Invalid email recipient reference")
    return details


def parse_email_details(raw):
    def unique(pairs):
        values = dict(pairs)
        if len(values) != len(pairs):
            raise ValueError("Duplicate email evidence detail")
        return values

    return validate_email_details(json.loads(raw, object_pairs_hook=unique))


def validate_email_record(record):
    if (
        record.event_type != "email_processing"
        or record.source_system != "Microsoft Defender XDR"
        or not EMAIL_NAMESPACE.fullmatch(record.provenance.source_namespace)
        or record.provenance.adapter_id != "microsoft.defender_email_events.v1"
        or record.provenance.acquisition_kind != "live_query"
        or record.mode != "live"
        or not EVENT_REFERENCE.fullmatch(record.source_event_id)
    ):
        raise ValueError("Invalid email evidence provenance")
    return parse_email_details(record.details)


def associate_email_and_authentication(email_records, findings, records):
    from investigation_correlation import SOURCE_NAMESPACE

    links = []
    for email in sorted(email_records, key=lambda record: record.evidence_id):
        details = validate_email_record(email)
        if details["delivery_action"] != "delivered":
            continue
        tenant = EMAIL_NAMESPACE.fullmatch(email.provenance.source_namespace).group(1)
        for finding in findings:
            source = SOURCE_NAMESPACE.fullmatch(finding["source_namespace"])
            if (
                tenant != (source.group(1) or source.group(2))
                or details["recipient_account_entity"] != finding["account_entity"]
            ):
                continue
            ids = finding["supporting_evidence_ids"]
            first = min(records[evidence_id].event_time for evidence_id in ids)
            last = max(records[evidence_id].event_time for evidence_id in ids)
            if not email.event_time < first <= last <= email.event_time + timedelta(minutes=30):
                continue
            links.append({
                "relationship": "reported_phishing_delivery_and_later_authentication_sequence",
                "email_evidence_id": email.evidence_id,
                "authentication_evidence_ids": list(ids),
                "relationship_basis": ["same_tenant", "matching_recipient_address_and_upn", "bounded_activity_time"],
                "causation_established": False,
                "compromise_established": False,
                "requires_human_review": True,
            })
    return links
