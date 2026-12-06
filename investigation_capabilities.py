
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from adaptive_investigation import (
    EvidenceCapability,
    InvestigationObjective,
    InvestigationPlan,
    InvestigationBudget,
)


class IncidentFamily(str, Enum):
    IDENTITY = "identity"
    ENDPOINT = "endpoint"
    DATA_EXPOSURE = "data_exposure"
    NETWORK = "network"
    PRIVILEGE = "privilege"
    EMAIL = "email"
    COMBINED = "combined"
    UNKNOWN = "unknown"


INCIDENT_OBJECTIVES = MappingProxyType({
    IncidentFamily.IDENTITY: (
        InvestigationObjective.ESTABLISH_IDENTITY_ACTIVITY,
        InvestigationObjective.ASSESS_PRIVILEGE_CHANGES,
        InvestigationObjective.ESTABLISH_ENDPOINT_ACTIVITY,
    ),
    IncidentFamily.ENDPOINT: (
        InvestigationObjective.ESTABLISH_ENDPOINT_ACTIVITY,
        InvestigationObjective.ESTABLISH_NETWORK_ACTIVITY,
        InvestigationObjective.ESTABLISH_IDENTITY_ACTIVITY,
    ),
    IncidentFamily.DATA_EXPOSURE: (
        InvestigationObjective.DETERMINE_DATA_EXPOSURE,
        InvestigationObjective.ESTABLISH_IDENTITY_ACTIVITY,
    ),
    IncidentFamily.NETWORK: (
        InvestigationObjective.ESTABLISH_NETWORK_ACTIVITY,
        InvestigationObjective.ESTABLISH_ENDPOINT_ACTIVITY,
        InvestigationObjective.ESTABLISH_IDENTITY_ACTIVITY,
    ),
    IncidentFamily.PRIVILEGE: (
        InvestigationObjective.ASSESS_PRIVILEGE_CHANGES,
        InvestigationObjective.ESTABLISH_IDENTITY_ACTIVITY,
    ),
    IncidentFamily.EMAIL: (
        InvestigationObjective.ESTABLISH_EMAIL_ACTIVITY,
        InvestigationObjective.ESTABLISH_IDENTITY_ACTIVITY,
        InvestigationObjective.ESTABLISH_ENDPOINT_ACTIVITY,
    ),
    IncidentFamily.COMBINED: (
        InvestigationObjective.ESTABLISH_IDENTITY_ACTIVITY,
        InvestigationObjective.ASSESS_PRIVILEGE_CHANGES,
        InvestigationObjective.ESTABLISH_EMAIL_ACTIVITY,
        InvestigationObjective.ESTABLISH_ENDPOINT_ACTIVITY,
        InvestigationObjective.DETERMINE_DATA_EXPOSURE,
        InvestigationObjective.ESTABLISH_NETWORK_ACTIVITY,
    ),
    IncidentFamily.UNKNOWN: (
        InvestigationObjective.VALIDATE_ALERT,
    ),
})


@dataclass(frozen=True)
class CapabilityBinding:
    capability: EvidenceCapability
    provider: str
    operation: str


MICROSOFT_BINDINGS = (
    CapabilityBinding(
        EvidenceCapability.IDENTITY_SIGNINS,
        "microsoft",
        "entra_signins",
    ),
    CapabilityBinding(
        EvidenceCapability.IDENTITY_SIGNINS,
        "microsoft",
        "sentinel_signins",
    ),
    CapabilityBinding(
        EvidenceCapability.ENDPOINT_ALERTS,
        "microsoft",
        "defender_alerts",
    ),
    CapabilityBinding(
        EvidenceCapability.NETWORK_ACTIVITY,
        "microsoft",
        "defender_network_events",
    ),
    CapabilityBinding(
        EvidenceCapability.FILE_ACTIVITY,
        "microsoft",
        "defender_file_events",
    ),
    CapabilityBinding(
        EvidenceCapability.ENDPOINT_PROCESSES,
        "microsoft",
        "defender_process_events",
    ),
    CapabilityBinding(
        EvidenceCapability.EMAIL_ACTIVITY,
        "microsoft",
        "defender_email_events",
    ),
    CapabilityBinding(
        EvidenceCapability.PRIVILEGE_ACTIVITY,
        "microsoft",
        "entra_role_changes",
    ),
    CapabilityBinding(
        EvidenceCapability.PRIVILEGE_ACTIVITY,
        "microsoft",
        "sentinel_role_changes",
    ),
)


def resolve_microsoft_bindings(
    *,
    configured_operations: frozenset[str],
    granted_operations: frozenset[str],
) -> tuple[CapabilityBinding, ...]:

    approved_operations = (
        configured_operations & granted_operations
    )

    return tuple(
        binding
        for binding in MICROSOFT_BINDINGS
        if binding.operation in approved_operations
    )


def resolve_capability(
    capability: EvidenceCapability,
    bindings: tuple[CapabilityBinding, ...],
) -> tuple[CapabilityBinding, ...]:

    return tuple(
        binding
        for binding in bindings
        if binding.capability == capability
    )


def build_investigation_plan(
    *,
    incident_family: IncidentFamily,
    bindings: tuple[CapabilityBinding, ...],
    budget: InvestigationBudget | None = None,
) -> InvestigationPlan:

    if not isinstance(incident_family, IncidentFamily):
        raise ValueError("Invalid incident family")

    if any(
        binding not in MICROSOFT_BINDINGS
        for binding in bindings
    ):
        raise PermissionError("Unregistered capability binding")

    objectives = INCIDENT_OBJECTIVES[incident_family]

    capabilities = frozenset(
        binding.capability
        for binding in bindings
    )

    return InvestigationPlan(
        objectives=objectives,
        authorized_capabilities=capabilities,
        budget=budget or InvestigationBudget(),
    )
