
"""Case-scoped pseudonymous security entity identities."""

import hashlib
import hmac
import ipaddress
import json
import re

from enum import Enum
from uuid import UUID


class EntityType(str, Enum):
    ACCOUNT = "account"
    IP_ADDRESS = "ip_address"
    DEVICE = "device"
    EMAIL_EVENT = "email-event"
    PROCESS_EVENT = "process-event"
    FILE_EVENT = "file-event"
    NETWORK_EVENT = "network-event"
    DIRECTORY_AUDIT_EVENT = "directory-audit-event"
    FILE_PATH = "file-path"
    DEFENDER_DEVICE = "defender-device"
    PROCESS_IMAGE = "process-image"
    PROCESS_INSTANCE = "process-instance"


ACCOUNT_PATTERN = re.compile(
    r"^[a-zA-Z0-9._%+!#'~-]+@[a-zA-Z0-9.-]+$"
)

PLACEHOLDERS = frozenset({
    "unknown",
    "none",
    "null",
    "redacted",
    "masked",
    "anonymous",
    "n/a",
})


def normalize_entity(entity_type, value):

    if not isinstance(entity_type, EntityType):
        raise ValueError("Unsupported entity type")

    if entity_type in (
        EntityType.EMAIL_EVENT, EntityType.PROCESS_EVENT, EntityType.FILE_EVENT,
        EntityType.NETWORK_EVENT, EntityType.DIRECTORY_AUDIT_EVENT,
    ):
        return value if type(value) is str and 0 < len(value) <= 4096 else None

    if type(value) is not str or len(value) > 320:
        return None

    value = value.strip()

    if (
        not value
        or value.lower() in PLACEHOLDERS
        or any(ord(char) < 32 or ord(char) == 127
               for char in value)
    ):
        return None

    if entity_type in (EntityType.DEFENDER_DEVICE, EntityType.FILE_PATH):
        return value.lower()

    if entity_type == EntityType.PROCESS_IMAGE:
        return value

    if entity_type == EntityType.PROCESS_INSTANCE:
        try:
            parts = json.loads(value)
        except (ValueError, TypeError, RecursionError):
            return None

        if type(parts) is not list or len(parts) != 2:
            return None

        device, digest = parts

        if (
            type(device) is not str
            or not re.fullmatch(
                r"ENT1-defender-device-[0-9a-f]{64}", device
            )
            or type(digest) is not str
            or not re.fullmatch(r"[0-9a-fA-F]{64}", digest)
        ):
            return None

        return json.dumps(
            [device, digest.lower()],
            ensure_ascii=True,
            separators=(",", ":"),
        )

    if entity_type == EntityType.ACCOUNT:

        # Accept conservative UPN-shaped identities only.
        # Display names are not reliable account identifiers.
        if not ACCOUNT_PATTERN.fullmatch(value):
            return None

        return value.lower()

    if entity_type == EntityType.IP_ADDRESS:

        if "%" in value:
            return None

        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None

        if address.is_unspecified or address.is_multicast:
            return None

        if isinstance(address, ipaddress.IPv6Address):
            if address.ipv4_mapped is not None:
                address = address.ipv4_mapped

        return address.compressed

    if entity_type == EntityType.DEVICE:

        # Accept stable UUID identifiers rather than
        # potentially ambiguous device display names.
        try:
            identifier = UUID(value)
        except ValueError:
            return None

        if identifier.int == 0:
            return None

        return identifier.hex

    return None


class CorrelationIdentity:

    def __init__(self, key):

        if type(key) is not bytes or len(key) < 32:
            raise ValueError(
                "Correlation key must contain at least 32 bytes"
            )

        self._key = key

    def derive(
        self,
        *,
        tenant_id,
        case_id,
        entity_type,
        value,
    ):

        tenant = UUID(tenant_id)

        if tenant.int == 0:
            raise ValueError("Invalid tenant identity")

        if (
            type(case_id) is not str
            or not case_id.strip()
            or len(case_id) > 128
            or any(ord(char) < 32 or ord(char) == 127
                   for char in case_id)
        ):
            raise ValueError("Invalid case identity")

        normalized = normalize_entity(
            entity_type,
            value,
        )

        if normalized is None:
            return None

        payload = json.dumps(
            [
                "soc.entity.v1",
                tenant.hex,
                case_id,
                entity_type.value,
                normalized,
            ],
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("ascii")

        digest = hmac.new(
            self._key,
            payload,
            hashlib.sha256,
        ).hexdigest()

        return f"ENT1-{entity_type.value}-{digest}"

def load_correlation_identity():
    """Load a dedicated deployment-provided correlation key."""

    import os
    import re

    encoded = os.environ.get("SOC_CORRELATION_KEY", "")

    if not re.fullmatch(r"[0-9a-fA-F]{64}", encoded):
        raise RuntimeError(
            "Correlation identity configuration unavailable"
        )

    key = bytes.fromhex(encoded)

    if len(set(key)) < 8:
        raise RuntimeError(
            "Invalid correlation identity configuration"
        )

    return CorrelationIdentity(key)
