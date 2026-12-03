"""Qualified replay projection and category propagation. No I/O or credentials."""
from safe_evidence import EvidenceBatch, QualifiedEvidenceBatch
from evidence_sources import SourceRegistry


def citation_id(record):
    namespace = record.provenance.source_namespace
    if namespace in {"lab.synthetic.identity", "lab.synthetic.sentinel"}:
        return record.source_event_id
    if namespace == "lab.windows.defender":
        return "DEF-5007-" + record.source_event_id
    if namespace == "lab.windows.powershell":
        return "PS-4104-" + record.source_event_id
    raise ValueError("Unsupported replay projection")


def validate_projection(legacy, qualified):
    """Bind v3 to v2 observations, with registered source policy.

    The authenticated producer verifies the actual pinned bytes. Consumers
    verify metadata and correspondence, not independent host attestation.
    """
    from evidence_adapters import FIXTURE_SHA256
    legacy = EvidenceBatch.model_validate(legacy.model_dump() if isinstance(legacy, EvidenceBatch) else legacy)
    qualified = QualifiedEvidenceBatch.model_validate(qualified.model_dump() if isinstance(qualified, QualifiedEvidenceBatch) else qualified)
    if (legacy.case_id != qualified.case_id or legacy.mode != qualified.mode
            or len(legacy.records) != len(qualified.records)):
        raise ValueError("Qualified replay projection mismatch")
    digests = {r.provenance.snapshot_sha256 for r in qualified.records}
    if len(digests) != 1:
        raise ValueError("Mixed replay snapshots")
    SourceRegistry(approved_fixture_sha256=FIXTURE_SHA256).validate_policy(
        qualified, digest=next(iter(digests)))
    by_id = {citation_id(r): r for r in qualified.records}
    if len(by_id) != len(qualified.records) or len({r.source_event_id for r in legacy.records}) != len(legacy.records):
        raise ValueError("Ambiguous replay citation")
    for old in legacy.records:
        record = by_id.get(old.source_event_id)
        if record is None or any(getattr(old, key) != getattr(record, key) for key in (
            "source_system", "event_type", "event_time", "details", "case_id", "mode"
        )):
            raise ValueError("Qualified replay projection mismatch")
    return qualified


def select_projection(legacy, qualified, selected_legacy):
    batch = validate_projection(legacy, qualified)
    selected_ids = {r["source_event_id"] for r in selected_legacy["records"]}
    view = batch.model_copy(update={"records": tuple(r for r in batch.records if citation_id(r) in selected_ids)})
    return validate_projection(selected_legacy, view).model_dump(mode="json")
