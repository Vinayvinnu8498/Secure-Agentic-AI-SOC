"""Validate and scope hashed process-instance hints from Defender hunting."""

import json
import re

from correlation_identity import EntityType


NATIVE_PROCESS_LINK_CAPABILITIES = frozenset({"defender_process_events", "defender_network_events"})
PROCESS_INSTANCE_FIELD = "process_instance_entity"
_PROVIDER_DIGEST = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)
_PROCESS_INSTANCE_REFERENCE = re.compile(r"ENT1-process-instance-[0-9a-f]{64}", re.ASCII)


def microsoft_adapter_id(capability, *, native_process_links=False):
    version = "v2" if native_process_links and capability in NATIVE_PROCESS_LINK_CAPABILITIES else "v1"
    return f"microsoft.{capability}.{version}"


def process_instance_reference(value, *, device, entity_reference):
    if value == "":
        return None
    if type(value) is not str or not _PROVIDER_DIGEST.fullmatch(value):
        raise ValueError("Invalid Defender process instance digest")
    # Process Start Key is scoped to a device. The device itself has already
    # been scoped to the case and tenant without retaining its native value.
    return entity_reference(EntityType.PROCESS_INSTANCE, json.dumps([device, value.lower()]))


def validate_process_instance_reference(value):
    if value is not None and (type(value) is not str or not _PROCESS_INSTANCE_REFERENCE.fullmatch(value)):
        raise ValueError("Invalid Defender process instance reference")
