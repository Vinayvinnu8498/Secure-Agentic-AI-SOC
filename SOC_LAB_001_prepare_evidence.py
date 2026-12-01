
"""Prepare an observed Windows event metadata snapshot for SOC evidence validation.

Run from the Secure-Agentic-AI-SOC repository root using its virtualenv:
  .\\.venv\\Scripts\\python.exe SOC_LAB_001_prepare_evidence.py \
      lab_collections\\SOC-LAB-001-observed.json \
      lab_collections\\SOC-LAB-001-prepared.json

This prepares replay evidence from a captured real-log snapshot. It does not
fetch Windows logs, connect to Ollama, or start an investigation.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from safe_evidence import EvidenceBatch, EvidenceRecord, prepare_safe_evidence
from prompt_injection_gate import inspect_prompt_injection

DEFENDER_LOG = "Microsoft-Windows-Windows Defender/Operational"
POWERSHELL_LOG = "Microsoft-Windows-PowerShell/Operational"
MAX_EVENTS = 200


def parse_utc(value: object, label: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be an ISO-8601 timestamp")

    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{label} is not ISO-8601") from exc

    if dt.utcoffset() is None or dt.utcoffset().total_seconds() != 0:
        raise ValueError(f"{label} must be UTC with an explicit offset")

    return dt.astimezone(timezone.utc)


def iso_z(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def require_keys(data: object, keys: set[str], context: str) -> dict:
    if not isinstance(data, dict) or set(data) != keys:
        raise ValueError(f"{context} has missing or unexpected keys")

    return data


def build_prepared(raw: bytes) -> dict[str, Any]:
    source_sha256 = hashlib.sha256(raw).hexdigest()

    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Input must be valid UTF-8 JSON") from exc

    doc = require_keys(
        doc,
        {
            "case_id",
            "collection_type",
            "collected_at_utc",
            "assessment",
            "defender",
            "powershell_event_references",
            "known_gaps",
        },
        "Snapshot",
    )

    if (
        doc["case_id"] != "SOC-LAB-001"
        or doc["collection_type"] != "observed_event_metadata"
    ):
        raise ValueError("Unexpected case identity or collection type")

    if not isinstance(doc["assessment"], str) or not doc["assessment"].strip():
        raise ValueError("Missing source assessment")

    if (
        not isinstance(doc["known_gaps"], list)
        or not doc["known_gaps"]
        or not all(
            isinstance(s, str) and s.strip()
            for s in doc["known_gaps"]
        )
    ):
        raise ValueError("Missing known gaps")

    collected_at = parse_utc(
        doc["collected_at_utc"],
        "collected_at_utc",
    )

    defender = require_keys(
        doc["defender"],
        {
            "old_hash",
            "changed_setting",
            "source",
            "timestamp_utc",
            "event_id",
            "new_hash",
            "record_id",
        },
        "Defender record",
    )

    if (
        defender["source"] != DEFENDER_LOG
        or defender["event_id"] != 5007
        or type(defender["record_id"]) is not int
        or defender["record_id"] <= 0
    ):
        raise ValueError("Unsupported Defender log identity")

    if defender["changed_setting"] != "WdConfigHash":
        raise ValueError("Unexpected changed setting")

    for field in ("old_hash", "new_hash"):
        if (
            not isinstance(defender[field], str)
            or not re.fullmatch(r"0x[0-9A-Fa-f]{8}", defender[field])
        ):
            raise ValueError(f"Malformed {field}")

    if defender["old_hash"].lower() == defender["new_hash"].lower():
        raise ValueError("Hash is unchanged")

    defender_time = parse_utc(
        defender["timestamp_utc"],
        "Defender timestamp",
    )

    if defender_time > collected_at:
        raise ValueError("Defender event is newer than collection")

    references = doc["powershell_event_references"]

    if not isinstance(references, list) or not 1 <= len(references) <= MAX_EVENTS:
        raise ValueError("PowerShell reference count out of bounds")

    events = [{
        "event_id": f"DEF-5007-{defender['record_id']}",
        "time": iso_z(defender_time),
        "source": DEFENDER_LOG,
        "type": "defender_config_hash_changed",
        "details": (
            f"Windows Defender Event 5007 Record {defender['record_id']}: "
            f"CoreService WdConfigHash changed from {defender['old_hash']} "
            f"to {defender['new_hash']}. The changed protection setting "
            "and cause are not established by this metadata."
        ),
    }]

    provenance = [{
        "event_id": events[0]["event_id"],
        "event_id_in_windows_log": 5007,
        "record_id": defender["record_id"],
        "log": DEFENDER_LOG,
    }]

    seen = set()
    block_ids = set()
    max_distance_seconds = 0.0

    for idx, obj in enumerate(references):
        ref = require_keys(
            obj,
            {
                "record_id",
                "event_id",
                "timestamp_utc",
                "script_block_id",
            },
            f"PowerShell reference {idx}",
        )

        rid = ref["record_id"]
        block = ref["script_block_id"]

        if (
            type(rid) is not int
            or rid <= 0
            or rid in seen
            or ref["event_id"] != 4104
        ):
            raise ValueError("Invalid or duplicate PowerShell record identity")

        if (
            not isinstance(block, str)
            or not re.fullmatch(
                r"[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-"
                r"[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-"
                r"[a-fA-F0-9]{12}",
                block,
            )
        ):
            raise ValueError("Invalid PowerShell ScriptBlockId")

        t = parse_utc(
            ref["timestamp_utc"],
            f"PowerShell record {rid} timestamp",
        )

        if t > collected_at:
            raise ValueError("PowerShell event is newer than collection")

        delta = abs((defender_time - t).total_seconds())

        if delta > 300:
            raise ValueError(
                "PowerShell event is outside declared five-minute correlation window"
            )

        max_distance_seconds = max(max_distance_seconds, delta)

        seen.add(rid)
        block_ids.add(block)

        event_id = f"PS-4104-{rid}"

        events.append({
            "event_id": event_id,
            "time": iso_z(t),
            "source": POWERSHELL_LOG,
            "type": "powershell_scriptblock_logged",
            "details": (
                f"PowerShell Event 4104 Record {rid}: script-block logging record "
                f"for ScriptBlockId {block}; script content was not collected. "
                "No connection to the Defender configuration change is established."
            ),
        })

        provenance.append({
            "event_id": event_id,
            "event_id_in_windows_log": 4104,
            "record_id": rid,
            "script_block_id": block,
            "log": POWERSHELL_LOG,
        })

    if len(events) != len(provenance):
        raise ValueError("Provenance mapping mismatch")

    known_gaps = list(doc["known_gaps"])

    case = prepare_safe_evidence({
        "case_id": doc["case_id"],
        "scenario": (
            "Defender WdConfigHash change near PowerShell script-block "
            "logging; suspicious activity not established"
        ),
        "known_gaps": known_gaps,
        "events": events,
    })

    scan = inspect_prompt_injection(case)

    if scan["blocked"]:
        raise ValueError(
            "Potential prompt injection in evidence metadata; "
            "investigation must be reviewed"
        )

    # Evidence contract v2.0 binds the classification derived from
    # validated Windows event identities to every evidence record.
    # Historical observations remain replay evidence, not live telemetry.
    records = [
        EvidenceRecord(
            source_system=e["source"],
            mode="replay",
            source_event_id=e["event_id"],
            event_type=e["type"],
            event_time=e["time"],
            ingested_at=collected_at,
            case_id=case["case_id"],
            details=e["details"],
        )
        for e in case["events"]
    ]

    batch = EvidenceBatch(
        contract_version="2.0",
        case_id=doc["case_id"],
        mode="replay",
        records=records,
    )

    prepared = {
        "manifest": {
            "case_id": doc["case_id"],
            "source_snapshot_sha256": source_sha256,
            "source_collection_type": doc["collection_type"],
            "collected_at_utc": iso_z(collected_at),
            "source_assessment": doc["assessment"],
            "defender_record_count": 1,
            "powershell_record_count": len(references),
            "unique_powershell_script_blocks": len(block_ids),
            "maximum_proximity_seconds": round(max_distance_seconds, 3),
            "provenance": provenance,
            "limitations": [
                "Source log records were exported by the analyst; not independently re-queried here.",
                "This SHA-256 identifies the supplied snapshot bytes, not their Windows origin.",
                "Script text and process lineage are unavailable; causality is unproven.",
                "This is historical real-log metadata in replay mode, not live telemetry ingestion.",
            ],
        },
        "evidence_case": case,
        "validated_evidence": batch.model_dump(mode="json"),
    }

    return prepared


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(
            "Usage: python SOC_LAB_001_prepare_evidence.py INPUT.json OUTPUT.json"
        )

    src, dest = map(Path, sys.argv[1:])

    if src.resolve() == dest.resolve():
        raise SystemExit("Input and output must be different files")

    result = build_prepared(src.read_bytes())

    # Validate again before writing, catching contract mismatches.
    EvidenceBatch.model_validate(result["validated_evidence"])

    dest.parent.mkdir(parents=True, exist_ok=True)

    dest.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    m = result["manifest"]

    print(
        f"PASS: {m['defender_record_count']} Defender record, "
        f"{m['powershell_record_count']} PowerShell references, "
        f"{m['unique_powershell_script_blocks']} script blocks"
    )

    print("EvidenceBatch validated; mode=replay; no Ollama call made")
    print(f"Prepared evidence: {dest}")


if __name__ == "__main__":
    main()
