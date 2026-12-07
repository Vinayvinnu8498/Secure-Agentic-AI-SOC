
from dataclasses import dataclass
from uuid import UUID
import os

from process_instance_identity import NATIVE_PROCESS_LINK_CAPABILITIES


WORKSPACE_CAPABILITIES = frozenset({"sentinel_signins", "sentinel_role_changes"})

SUPPORTED_CAPABILITIES = WORKSPACE_CAPABILITIES | frozenset({
    "entra_signins",
    "defender_alerts",
    "entra_role_changes",
    "defender_email_events",
    "defender_process_events",
    "defender_file_events",
    "defender_network_events",
})


@dataclass(frozen=True)
class MicrosoftConnectorConfig:
    tenant_id: str
    workspace_id: str | None
    capabilities: frozenset[str]
    native_process_links: bool = False

    def __post_init__(self):
        object.__setattr__(
            self, "tenant_id", str(UUID(self.tenant_id))
        )

        if self.workspace_id is not None:
            object.__setattr__(
                self,
                "workspace_id",
                str(UUID(self.workspace_id)),
            )

        if not isinstance(self.capabilities, frozenset):
            raise ValueError("Immutable capability configuration required")

        if not self.capabilities <= SUPPORTED_CAPABILITIES:
            raise ValueError("Unsupported Microsoft capability")

        if (type(self.native_process_links) is not bool
                or (self.native_process_links and not self.capabilities & NATIVE_PROCESS_LINK_CAPABILITIES)):
            raise ValueError("Native process links require an approved Defender process or network capability")

        if (
            self.capabilities & WORKSPACE_CAPABILITIES
            and not self.workspace_id
        ):
            raise ValueError("Sentinel workspace required")

    @classmethod
    def from_environment(cls):
        enabled = os.environ.get(
            "SOC_MICROSOFT_CONNECTORS_ENABLED", "false"
        ).lower()

        if enabled == "false":
            return None

        if enabled != "true":
            raise ValueError("Invalid connector enablement setting")

        tenant = os.environ.get("SOC_MICROSOFT_TENANT_ID")

        if not tenant:
            raise ValueError("Approved Microsoft tenant required")

        workspace = os.environ.get("SOC_SENTINEL_WORKSPACE_ID")

        capabilities = frozenset(
            item.strip()
            for item in os.environ.get(
                "SOC_MICROSOFT_CAPABILITIES", ""
            ).split(",")
            if item.strip()
        )

        if not capabilities:
            raise ValueError("No approved capabilities configured")

        native_process_links = os.environ.get("SOC_MICROSOFT_NATIVE_PROCESS_LINKS", "false").lower()
        if native_process_links not in {"true", "false"}:
            raise ValueError("Invalid native process links setting")

        return cls(
            tenant_id=tenant,
            workspace_id=workspace,
            capabilities=capabilities,
            native_process_links=native_process_links == "true",
        )
