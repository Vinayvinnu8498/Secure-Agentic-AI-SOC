"""Measure the local rotating ledger using synthetic durable appends."""

import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import platform
import secrets
import sqlite3
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from audit_integrity import AuditIntegritySettings, append_integrity_event, verify_integrity
from segmented_audit_integrity import SEGMENT_EVENTS, VERSION, initialize_segmented_integrity


def measure(events, directory):
    with TemporaryDirectory(prefix="synthetic-audit-scaling-", dir=directory) as sandbox:
        location = Path(sandbox).resolve()
        settings = AuditIntegritySettings(location / "ledger.sqlite3", "synthetic-throughput",
                                          secrets.token_bytes(32), head_path=location / "authority.sqlite3",
                                          head_key=secrets.token_bytes(32))
        initialize_segmented_integrity(settings)
        per_event = []
        intervals = []
        start = interval_start = perf_counter()
        for number in range(1, events + 1):
            begin = perf_counter()
            append_integrity_event(settings, {"event_type": "tool_access_allowed", "outcome": "success",
                                              "actor_id": "synthetic-benchmark", "sample": number})
            finish = perf_counter()
            per_event.append(finish - begin)
            if number % SEGMENT_EVENTS == 0 or number == events:
                count = number - (intervals[-1]["last_sequence"] if intervals else 0)
                interval_elapsed = finish - interval_start
                intervals.append({"events": count, "last_sequence": number, "seconds": round(interval_elapsed, 6),
                                  "events_per_second": round(count / interval_elapsed, 2)})
                interval_start = finish
        elapsed = finish - start
        verify_start = perf_counter()
        verified = verify_integrity(settings)
        verify_elapsed = perf_counter() - verify_start
        expected_segments = math.ceil(events / SEGMENT_EVENTS)
        if verified["sequence"] != events or verified["segment"] != expected_segments:
            raise RuntimeError("Post-measurement sequence or segment mismatch")
        p95 = sorted(per_event)[math.ceil(0.95 * events) - 1]
        return {
            "schema_version": 1,
            "audit_version": VERSION,
            "completed_utc": datetime.now(timezone.utc).isoformat(),
            "scope": "single local writer, synthetic bounded events, one FULL rollback-journal commit per call",
            "python": platform.python_version(),
            "sqlite": sqlite3.sqlite_version,
            "platform": platform.system(),
            "segment_capacity": SEGMENT_EVENTS,
            "events": events,
            "verified_segments": expected_segments,
            "seconds": round(elapsed, 6),
            "events_per_second": round(events / elapsed, 2),
            "median_append_ms": round(median(per_event) * 1000, 3),
            "p95_append_ms": round(p95 * 1000, 3),
            "intervals": intervals,
            "full_verification_seconds": round(verify_elapsed, 6),
            "provider_calls": 0,
            "production_scale_validated": False,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=12289)
    parser.add_argument("--state-dir", type=Path, default=Path("logs"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.events <= 100000 or args.output.exists():
        parser.error("Use 1–100,000 events and a new output path")
    args.state_dir.mkdir(parents=True, exist_ok=True)
    result = measure(args.events, args.state_dir)
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
