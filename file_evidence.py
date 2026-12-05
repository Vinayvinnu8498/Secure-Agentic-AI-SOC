"""Defender file-system observations without raw file paths."""

import json
import re
from collections import defaultdict

from correlation_identity import EntityType
from microsoft_hunting import (
    canonical_hunting_timestamp,
    reject_hunting_injection,
    unique_json_object,
)


FILE_NAMESPACE = re.compile(r"ms\.defender_file\.([0-9a-f]{32})")
EVENT_REFERENCE = re.compile(r"ENT1-file-event-[0-9a-f]{64}")
DEVICE_REFERENCE = re.compile(r"ENT1-defender-device-[0-9a-f]{64}")
PATH_REFERENCE = re.compile(r"ENT1-file-path-[0-9a-f]{64}")
FILE_ACTIONS = {
    "FileCreated": "creation",
    "FileModified": "modification",
    "FileDeleted": "deletion",
    "FileRenamed": "rename",
}
REQUEST_PROTOCOLS = {"local", "smb", "nfs", "unknown"}
LABEL_PRESENCE = {"present", "unreported"}
HUNTING_COLUMNS = {
    "Timestamp": "DateTime",
    "DeviceId": "String",
    "ReportId": "String",
    "ActionType": "String",
    "RequestProtocol": "String",
    "LabelPresence": "String",
    "PathKey": "String",
}


def normalize_file_event(item, *, entity_reference):
    reject_hunting_injection(item)
    action = FILE_ACTIONS.get(item["ActionType"])
    if action is None:
        raise ValueError("File evidence outside activity query scope")
    device = entity_reference(EntityType.DEFENDER_DEVICE, item["DeviceId"])
    report_id, path_key = item["ReportId"], item["PathKey"]
    if device is None or not re.fullmatch(r"[0-9]{1,19}", report_id):
        raise ValueError("Invalid file evidence identity")
    if path_key and not re.fullmatch(r"[0-9a-fA-F]{64}", path_key):
        raise ValueError("Invalid file path key")
    second, fraction = canonical_hunting_timestamp(item["Timestamp"])
    event_ref = entity_reference(
        EntityType.FILE_EVENT,
        json.dumps([device, int(report_id), (second, fraction)]),
    )
    protocol = item["RequestProtocol"].lower()
    details = {
        "action": action,
        "device_entity": device,
        "path_entity": entity_reference(EntityType.FILE_PATH, path_key),
        "request_protocol": protocol if protocol in REQUEST_PROTOCOLS else "unknown",
        "sensitivity_label": item["LabelPresence"],
    }
    recorded_at = f"{second.removesuffix('+00:00')}.{fraction}Z"
    return event_ref, recorded_at, details


def parse_file_details(raw):
    details = json.loads(raw, object_pairs_hook=unique_json_object)
    if type(details) is not dict or details.keys() != {
        "action", "device_entity", "path_entity", "request_protocol", "sensitivity_label",
    }:
        raise ValueError("Invalid file evidence details")
    for key, allowed in (
        ("action", FILE_ACTIONS.values()),
        ("request_protocol", REQUEST_PROTOCOLS),
        ("sensitivity_label", LABEL_PRESENCE),
    ):
        if type(details[key]) is not str or details[key] not in allowed:
            raise ValueError("Invalid file observation value")
    device, path = details["device_entity"], details["path_entity"]
    if type(device) is not str or not DEVICE_REFERENCE.fullmatch(device):
        raise ValueError("Invalid file device reference")
    if path is not None and (type(path) is not str or not PATH_REFERENCE.fullmatch(path)):
        raise ValueError("Invalid file path reference")
    return details


def validate_file_record(record):
    if (
        record.event_type != "endpoint_file_activity"
        or record.source_system != "Microsoft Defender XDR"
        or not FILE_NAMESPACE.fullmatch(record.provenance.source_namespace)
        or record.provenance.adapter_id != "microsoft.defender_file_events.v1"
        or record.provenance.acquisition_kind != "live_query"
        or record.mode != "live"
        or not EVENT_REFERENCE.fullmatch(record.source_event_id)
    ):
        raise ValueError("Invalid file evidence provenance")
    return parse_file_details(record.details)


def group_file_path_observations(records):
    groups = defaultdict(list)
    for record in records:
        details = validate_file_record(record)
        if details["path_entity"] is not None:
            groups[(
                record.case_id, record.provenance.source_namespace,
                details["device_entity"], details["path_entity"],
            )].append(record)
    return [
        {
            "relationship": "observations_at_same_reported_path_on_device",
            "device_entity": device,
            "path_entity": path,
            "evidence_ids": [
                record.evidence_id
                for record in sorted(group, key=lambda item: (item.event_time, item.evidence_id))
            ],
            "file_object_equivalence_established": False,
            "causation_established": False,
            "requires_human_review": True,
        }
        for (_, _, device, path), group in sorted(groups.items())
        if len(group) > 1
    ]
