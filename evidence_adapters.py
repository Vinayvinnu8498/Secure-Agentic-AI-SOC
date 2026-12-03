"""Deterministic, read-only replay normalization; not graph admission."""
import json
from datetime import datetime, timezone
from hashlib import sha256

from evidence_sources import SourceRegistry, WINDOWS_SNAPSHOT_SHA256
from safe_evidence import QualifiedEvidenceBatch, QualifiedEvidenceRecord, EvidenceProvenance

FIXTURE_SHA256 = "5110507d15bcc9dd214033105e0979fd1c7d1575bc2de2b92c3b1ccc37f3bdeb"
MAX_SNAPSHOT_BYTES = 2_000_000
SYNTHETIC_SOURCES = {"identity-sim": "lab.synthetic.identity", "sentinel-sim": "lab.synthetic.sentinel"}
WINDOWS_SOURCES = {
    "Microsoft-Windows-Windows Defender/Operational": "lab.windows.defender",
    "Microsoft-Windows-PowerShell/Operational": "lab.windows.powershell",
}


def _approved_bytes(raw: bytes, digest: str) -> None:
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_SNAPSHOT_BYTES:
        raise ValueError("Invalid snapshot size or type")
    if sha256(raw).hexdigest() != digest:
        raise ValueError("Approved snapshot mismatch")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate snapshot field")
        result[key] = value
    return result


def _record(event, *, native_id, case_id, namespace, adapter, kind, digest, acquired, ingested):
    return QualifiedEvidenceRecord(
        source_system=event["source"], source_event_id=native_id,
        event_type=event["type"], event_time=event["time"], details=event["details"],
        case_id=case_id, mode="replay", ingested_at=ingested,
        provenance=EvidenceProvenance(source_namespace=namespace, adapter_id=adapter,
            acquisition_kind=kind, acquired_at=acquired, snapshot_sha256=digest),
    )


def derive_replay(case_id: str, snapshot: bytes, *, ingested_at: datetime) -> QualifiedEvidenceBatch:
    """Derive all records from pinned bytes. Caller supplies trusted ingestion clock.

    Synthetic acquisition time means time of fixture read, not event occurrence.
    Windows acquisition time is the recorded historical collection time.
    No file paths, arbitrary source registration, or caller-provided records.
    """
    if case_id == "CASE-001":
        _approved_bytes(snapshot, FIXTURE_SHA256)
        doc = json.loads(snapshot.decode("utf-8-sig"), object_pairs_hook=_unique_object)
        if not isinstance(doc, dict) or doc.get("case_id") != case_id:
            raise ValueError("Invalid synthetic case identity")
        events = doc.get("events")
        if not isinstance(events, list) or not 1 <= len(events) <= 200:
            raise ValueError("Invalid synthetic events")
        records = []
        for event in events:
            if not isinstance(event, dict) or set(event) != {"event_id", "source", "type", "time", "details"}:
                raise ValueError("Invalid synthetic event fields")
            if event["source"] not in SYNTHETIC_SOURCES or not isinstance(event["details"], str) or not event["details"].strip():
                raise ValueError("Invalid synthetic event content")
            records.append(_record(event, native_id=event["event_id"], case_id=case_id,
                namespace=SYNTHETIC_SOURCES[event["source"]], adapter="synthetic.fixture.v1",
                kind="synthetic_fixture", digest=FIXTURE_SHA256, acquired=ingested_at, ingested=ingested_at))
    elif case_id == "SOC-LAB-001":
        _approved_bytes(snapshot, WINDOWS_SNAPSHOT_SHA256)
        from SOC_LAB_001_prepare_evidence import build_prepared
        prepared = build_prepared(snapshot)
        manifest = prepared["manifest"]
        acquired = datetime.fromisoformat(manifest["collected_at_utc"].replace("Z", "+00:00"))
        events = prepared["evidence_case"]["events"]
        provenance = {p["event_id"]: p for p in manifest["provenance"]}
        if len(provenance) != len(events) or set(provenance) != {e["event_id"] for e in events}:
            raise ValueError("Windows provenance mismatch")
        records = []
        for event in events:
            p = provenance[event["event_id"]]
            if p["log"] != event["source"]:
                raise ValueError("Windows source mismatch")
            records.append(_record(event, native_id=str(p["record_id"]), case_id=case_id,
                namespace=WINDOWS_SOURCES[event["source"]], adapter="windows.snapshot.v1",
                kind="historical_snapshot", digest=WINDOWS_SNAPSHOT_SHA256, acquired=acquired, ingested=ingested_at))
    else:
        raise ValueError("Unregistered replay case")
    batch = QualifiedEvidenceBatch(contract_version="3.0", case_id=case_id, mode="replay", records=tuple(records))
    SourceRegistry(approved_fixture_sha256=FIXTURE_SHA256).validate_replay(batch, snapshot=snapshot)
    return batch


def reconcile_replay(batch: QualifiedEvidenceBatch, snapshot: bytes, *, ingested_at: datetime) -> None:
    """Reject changed, missing, additional or reordered records and provenance."""
    if type(batch) is not QualifiedEvidenceBatch:
        raise ValueError("Invalid replay batch")
    expected = derive_replay(batch.case_id, snapshot, ingested_at=ingested_at)
    if batch.model_dump() != expected.model_dump():
        raise ValueError("Replay record derivation mismatch")
