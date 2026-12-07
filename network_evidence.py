"""Privacy-minimized Defender network connection observations."""

import json
import re

from correlation_identity import EntityType
from microsoft_hunting import (
    canonical_hunting_timestamp,
    reject_hunting_injection,
    unique_json_object,
)
from process_instance_identity import (
    PROCESS_INSTANCE_FIELD, microsoft_adapter_id, process_instance_reference, validate_process_instance_reference,
)


NETWORK_NAMESPACE = re.compile(r"ms\.defender_network\.([0-9a-f]{32})")
EVENT_REFERENCE = re.compile(r"ENT1-network-event-[0-9a-f]{64}")
DETAIL_REFERENCES = {
    "device_entity": re.compile(r"ENT1-defender-device-[0-9a-f]{64}"),
    "remote_ip_entity": re.compile(r"ENT1-ip_address-[0-9a-f]{64}"),
    "image_entity": re.compile(r"ENT1-process-image-[0-9a-f]{64}"),
    "account_entity": re.compile(r"ENT1-account-[0-9a-f]{64}"),
}
NETWORK_ACTIONS = {"ConnectionSuccess": "success", "ConnectionFailed": "failure"}
PROTOCOLS = {"tcp", "udp", "unknown"}
HUNTING_COLUMNS = {
    "Timestamp": "DateTime",
    "DeviceId": "String",
    "ReportId": "String",
    "ActionType": "String",
    "RemoteIP": "String",
    "RemotePort": "String",
    "Protocol": "String",
    "InitiatingProcessFileName": "String",
    "InitiatingProcessAccountUpn": "String",
}


def normalize_network_event(item, *, entity_reference, native_process_links=False):
    reject_hunting_injection(item)
    action = NETWORK_ACTIONS.get(item["ActionType"])
    if action is None:
        raise ValueError("Network evidence outside connection query scope")
    device = entity_reference(EntityType.DEFENDER_DEVICE, item["DeviceId"])
    report_id = item["ReportId"]
    if device is None or not re.fullmatch(r"[0-9]{1,19}", report_id):
        raise ValueError("Invalid network evidence identity")
    raw_port = item["RemotePort"]
    if raw_port and (not re.fullmatch(r"[0-9]{1,5}", raw_port) or int(raw_port) > 65535):
        raise ValueError("Invalid network remote port")
    second, fraction = canonical_hunting_timestamp(item["Timestamp"])
    event_ref = entity_reference(
        EntityType.NETWORK_EVENT,
        json.dumps([device, int(report_id), (second, fraction)]),
    )
    protocol = item["Protocol"].lower()
    details = {
        "action": action,
        "device_entity": device,
        "remote_ip_entity": entity_reference(EntityType.IP_ADDRESS, item["RemoteIP"]),
        "remote_port": int(raw_port or "0") or None,
        "protocol": protocol if protocol in PROTOCOLS else "unknown",
        "image_entity": entity_reference(EntityType.PROCESS_IMAGE, item["InitiatingProcessFileName"]),
        "account_entity": entity_reference(EntityType.ACCOUNT, item["InitiatingProcessAccountUpn"]),
    }
    if native_process_links:
        details[PROCESS_INSTANCE_FIELD] = process_instance_reference(
            item["ProcessInstanceKey"], device=device, entity_reference=entity_reference,
        )
    recorded_at = f"{second.removesuffix('+00:00')}.{fraction}Z"
    return event_ref, recorded_at, details


def parse_network_details(raw, *, native_process_links=False):
    details = json.loads(raw, object_pairs_hook=unique_json_object)
    expected = DETAIL_REFERENCES.keys() | {"action", "remote_port", "protocol"}
    if native_process_links:
        expected.add(PROCESS_INSTANCE_FIELD)
    if type(details) is not dict or details.keys() != expected:
        raise ValueError("Invalid network evidence details")
    action, protocol, port = (details[field] for field in ("action", "protocol", "remote_port"))
    if (
        type(action) is not str or action not in NETWORK_ACTIONS.values()
        or type(protocol) is not str or protocol not in PROTOCOLS
        or port is not None and (type(port) is not int or not 1 <= port <= 65535)
    ):
        raise ValueError("Invalid network observation value")
    for name, pattern in DETAIL_REFERENCES.items():
        value = details[name]
        if value is None and name != "device_entity":
            continue
        if type(value) is not str or not pattern.fullmatch(value):
            raise ValueError("Invalid network entity reference")
    if native_process_links:
        validate_process_instance_reference(details[PROCESS_INSTANCE_FIELD])
    return details


def validate_network_record(record):
    adapter = record.provenance.adapter_id
    native = adapter == microsoft_adapter_id("defender_network_events", native_process_links=True)
    if (
        record.event_type != "endpoint_network_connection"
        or record.source_system != "Microsoft Defender XDR"
        or not NETWORK_NAMESPACE.fullmatch(record.provenance.source_namespace)
        or adapter != microsoft_adapter_id("defender_network_events", native_process_links=native)
        or record.provenance.acquisition_kind != "live_query"
        or record.mode != "live"
        or not EVENT_REFERENCE.fullmatch(record.source_event_id)
    ):
        raise ValueError("Invalid network evidence provenance")
    return parse_network_details(record.details, native_process_links=native)
