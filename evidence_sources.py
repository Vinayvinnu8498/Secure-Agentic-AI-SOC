"""Closed replay source policy. Not a runtime admission or authentication API."""
from dataclasses import dataclass
from hashlib import sha256
from types import MappingProxyType
import re

from safe_evidence import QualifiedEvidenceBatch

WINDOWS_SNAPSHOT_SHA256 = "a8d30bddbc96f5ec1f1fb60c02dc791b1a8a3306304e19b0af59360b72c64b3e"


@dataclass(frozen=True)
class SourcePolicy:
    case_id: str
    source_system: str
    adapter_id: str
    acquisition_kind: str
    event_types: frozenset[str]
    snapshot_sha256: str
    native_types: tuple[tuple[str, str], ...] = ()


class SourceRegistry:
    """Construct only at trusted application startup, never from request data."""

    def __init__(self, *, approved_fixture_sha256: str):
        if not isinstance(approved_fixture_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", approved_fixture_sha256):
            raise ValueError("Approved fixture digest required")
        self._policies = MappingProxyType({
            "lab.synthetic.identity": SourcePolicy(
                "CASE-001", "identity-sim", "synthetic.fixture.v1", "synthetic_fixture",
                frozenset({"failed_logins", "successful_login", "new_device"}), approved_fixture_sha256,
                (("EV-001", "failed_logins"), ("EV-002", "failed_logins"),
                 ("EV-003", "successful_login"), ("EV-004", "new_device"))),
            "lab.synthetic.sentinel": SourcePolicy(
                "CASE-001", "sentinel-sim", "synthetic.fixture.v1", "synthetic_fixture",
                frozenset({"file_access"}), approved_fixture_sha256, (("EV-005", "file_access"),)),
            "lab.windows.defender": SourcePolicy(
                "SOC-LAB-001", "Microsoft-Windows-Windows Defender/Operational",
                "windows.snapshot.v1", "historical_snapshot",
                frozenset({"defender_config_hash_changed"}), WINDOWS_SNAPSHOT_SHA256),
            "lab.windows.powershell": SourcePolicy(
                "SOC-LAB-001", "Microsoft-Windows-PowerShell/Operational",
                "windows.snapshot.v1", "historical_snapshot",
                frozenset({"powershell_scriptblock_logged"}), WINDOWS_SNAPSHOT_SHA256),
        })

    def validate_replay(self, batch: QualifiedEvidenceBatch, *, snapshot: bytes) -> None:
        """Check policy and approved bytes, not record-to-snapshot derivation.

        Trusted adapters must separately reconcile each record to those bytes.
        No caller-provided policy, paths, network calls or persistent writes.
        """
        if type(batch) is not QualifiedEvidenceBatch or type(snapshot) is not bytes or not snapshot:
            raise ValueError("Invalid replay input")
        # Revalidate serialized fields even if a model was constructed unsafely.
        batch = QualifiedEvidenceBatch.model_validate(batch.model_dump())
        self.validate_policy(batch, digest=sha256(snapshot).hexdigest())

    def validate_policy(self, batch: QualifiedEvidenceBatch, *, digest: str) -> None:
        """Validate registered metadata; this alone does not prove source derivation."""
        if type(batch) is not QualifiedEvidenceBatch:
            raise ValueError("Invalid qualified batch")
        batch = QualifiedEvidenceBatch.model_validate(batch.model_dump())
        if batch.mode != "replay":
            raise ValueError("Live acquisition is not registered")
        for record in batch.records:
            provenance = record.provenance
            policy = self._policies.get(provenance.source_namespace)
            if policy is None:
                raise ValueError("Unregistered evidence source")
            if (record.case_id != policy.case_id or record.source_system != policy.source_system
                    or provenance.adapter_id != policy.adapter_id
                    or provenance.acquisition_kind != policy.acquisition_kind
                    or record.event_type not in policy.event_types):
                raise ValueError("Evidence source policy mismatch")
            if policy.native_types and dict(policy.native_types).get(record.source_event_id) != record.event_type:
                raise ValueError("Unapproved synthetic event identity")
            if not policy.native_types and not re.fullmatch(r"[1-9][0-9]{0,19}", record.source_event_id):
                raise ValueError("Invalid Windows native record identity")
            if digest != policy.snapshot_sha256 or provenance.snapshot_sha256 != digest:
                raise ValueError("Approved replay snapshot mismatch")
