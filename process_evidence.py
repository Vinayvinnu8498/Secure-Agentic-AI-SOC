"""Privacy-minimized Defender process creation observations."""

import json
import re

from correlation_identity import EntityType
from microsoft_hunting import canonical_hunting_timestamp, reject_hunting_injection


PROCESS_NAMESPACE = re.compile(r"ms\.defender_process\.([0-9a-f]{32})")
EVENT_REFERENCE = re.compile(r"ENT1-process-event-[0-9a-f]{64}")
DETAIL_REFERENCES = {
    "device_entity": re.compile(r"ENT1-defender-device-[0-9a-f]{64}"),
    "image_entity": re.compile(r"ENT1-process-image-[0-9a-f]{64}"),
}
HUNTING_COLUMNS = {
    "Timestamp": "DateTime",
    "DeviceId": "String",
    "ReportId": "String",
    "ActionType": "String",
    "FileName": "String",
}


def normalize_process_event(item, *, entity_reference):
    reject_hunting_injection(item)
    if item["ActionType"] != "ProcessCreated":
        raise ValueError("Process evidence outside creation query scope")

    timestamp = item["Timestamp"]
    device = entity_reference(EntityType.DEFENDER_DEVICE, item["DeviceId"])
    image = entity_reference(EntityType.PROCESS_IMAGE, item["FileName"])
    report_id = item["ReportId"]
    if device is None or image is None or not re.fullmatch(r"[0-9]{1,19}", report_id):
        raise ValueError("Invalid process evidence identity")

    second, fraction = canonical_hunting_timestamp(timestamp)
    event_ref = entity_reference(
        EntityType.PROCESS_EVENT,
        json.dumps([device, int(report_id), (second, fraction)]),
    )
    recorded_at = f"{second.removesuffix('+00:00')}.{fraction}Z"
    return event_ref, recorded_at, {"device_entity": device, "image_entity": image}


def parse_process_details(raw):
    def unique(pairs):
        details = dict(pairs)
        if len(details) != len(pairs):
            raise ValueError("Duplicate process evidence detail")
        return details

    details = json.loads(raw, object_pairs_hook=unique)
    if type(details) is not dict or details.keys() != DETAIL_REFERENCES.keys():
        raise ValueError("Invalid process evidence details")
    for name, pattern in DETAIL_REFERENCES.items():
        if type(details[name]) is not str or not pattern.fullmatch(details[name]):
            raise ValueError("Invalid process entity reference")
    return details


def validate_process_record(record):
    if (
        record.event_type != "endpoint_process_creation"
        or record.source_system != "Microsoft Defender XDR"
        or not PROCESS_NAMESPACE.fullmatch(record.provenance.source_namespace)
        or record.provenance.adapter_id != "microsoft.defender_process_events.v1"
        or record.provenance.acquisition_kind != "live_query"
        or record.mode != "live"
        or not EVENT_REFERENCE.fullmatch(record.source_event_id)
    ):
        raise ValueError("Invalid process evidence provenance")
    return parse_process_details(record.details)
