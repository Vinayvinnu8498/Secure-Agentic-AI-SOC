"""Read-only stored-data leakage scanner (P3 carried item; requirement 10).

Scans SQLite databases (every table and column, including LangGraph checkpoint
blobs) and text artefacts (JSON, JSONL, logs) for credentials, encoded
secrets, e-mail addresses and IPv4 addresses that should never be stored in
the clear.

The report contains locations and counts only: never a value, a fragment or
a hash of a value. Databases are opened read-only (SQLite URI mode=ro).

Exit codes: 0 clean, 1 credential found (or personal identifiers with
--fail-on-personal), 2 usage or read error.
"""

import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys

from secret_detection import DETECTOR_VERSION, classify_for_storage


TEXT_SUFFIXES = {".json", ".jsonl", ".log", ".txt", ".csv", ".md"}
MAX_VALUE_BYTES = 4 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024 * 1024
PERSONAL = {"email_address", "ipv4_address"}


def _text(value):
    if isinstance(value, str):
        return value[:MAX_VALUE_BYTES]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value[:MAX_VALUE_BYTES]).decode("utf-8", errors="ignore")
    return None


def _is_sqlite(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def _quote(name):
    return '"' + name.replace('"', '""') + '"'


def scan_sqlite(path):
    findings = []
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    try:
        tables = [row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for table in tables:
            columns = [row[1] for row in connection.execute(f"PRAGMA table_info({_quote(table)})")]
            for column in columns:
                totals = {}
                for (value,) in connection.execute(f"SELECT {_quote(column)} FROM {_quote(table)}"):
                    text = _text(value)
                    if not text:
                        continue
                    for category, count in classify_for_storage(text).items():
                        totals[category] = totals.get(category, 0) + count
                findings.extend({"table": table, "column": column, "category": category, "count": count}
                                for category, count in sorted(totals.items()))
    finally:
        connection.close()
    return findings


def scan_text_file(path):
    if os.path.getsize(path) > MAX_FILE_BYTES:
        raise ValueError("File exceeds scan limit")
    totals = {}
    with open(path, "r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            for category, count in classify_for_storage(line).items():
                totals[category] = totals.get(category, 0) + count
    return [{"category": category, "count": count} for category, count in sorted(totals.items())]


def scan_raw_bytes(path):
    """Credential matches in the raw file and its WAL, including deleted-but-unzeroed pages."""
    total = 0
    chunk, overlap = 4 * 1024 * 1024, 8192
    for candidate in (Path(path), Path(str(path) + "-wal")):
        if not candidate.is_file():
            continue
        with open(candidate, "rb") as handle:
            tail = b""
            while True:
                block = handle.read(chunk)
                if not block:
                    break
                data = tail + block
                # Count only matches that end beyond the carried-over overlap.
                text = data.decode("latin-1")
                total += classify_for_storage(text).get("credential", 0)
                if tail:
                    total -= classify_for_storage(tail.decode("latin-1")).get("credential", 0)
                tail = data[-overlap:]
    return max(total, 0)


def _targets(paths):
    for raw in paths:
        path = Path(raw).expanduser()
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and (_is_sqlite(child) or child.suffix.lower() in TEXT_SUFFIXES):
                    yield child
        elif path.is_file():
            yield path


def scan(paths, *, raw_bytes=False):
    report = {"detector_version": DETECTOR_VERSION, "targets": [], "errors": [],
              "values_reported": False, "raw_bytes_checked": raw_bytes}
    for index, path in enumerate(_targets(paths)):
        label = f"target-{index:03d}{path.suffix.lower()}"
        try:
            kind = "sqlite" if _is_sqlite(path) else "text"
            findings = scan_sqlite(path) if kind == "sqlite" else scan_text_file(path)
        except (OSError, ValueError, sqlite3.Error) as exc:
            report["errors"].append({"target": label, "error": type(exc).__name__})
            continue
        entry = {"target": label, "name": path.name, "kind": kind, "findings": findings}
        if raw_bytes and kind == "sqlite":
            try:
                entry["raw_file_credential_matches"] = scan_raw_bytes(path)
            except OSError as exc:
                report["errors"].append({"target": label, "error": type(exc).__name__})
        report["targets"].append(entry)
    categories = {}
    for target in report["targets"]:
        for item in target["findings"]:
            categories[item["category"]] = categories.get(item["category"], 0) + item["count"]
    report["totals"] = dict(sorted(categories.items()))
    if raw_bytes:
        report["raw_file_credential_matches"] = sum(
            t.get("raw_file_credential_matches", 0) for t in report["targets"])
    return report


def exit_code(report, *, fail_on_personal=False):
    if report["errors"]:
        return 2
    totals = report["totals"]
    if (totals.get("credential") or report.get("raw_file_credential_matches")
            or (fail_on_personal and PERSONAL & set(totals))):
        return 1
    return 0


def default_paths():
    """Configured runtime stores, when set (never guesses private locations)."""
    names = ("SOC_STATE_DB_PATH", "SOC_REMEDIATION_DB_PATH", "SOC_MANAGED_REPORT_EXPORT_DB",
             "SOC_AUDIT_INTEGRITY_PATH")
    return [os.environ[name] for name in names if os.environ.get(name)]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only stored-data leakage scan (counts only).")
    parser.add_argument("paths", nargs="*", help="Files or directories to scan")
    parser.add_argument("--configured", action="store_true", help="Also scan configured runtime stores")
    parser.add_argument("--raw-bytes", action="store_true",
                        help="Also check raw database and WAL bytes for deleted-but-recoverable values")
    parser.add_argument("--fail-on-personal", action="store_true",
                        help="Exit 1 when e-mail or IPv4 addresses are stored in the clear")
    args = parser.parse_args(argv)
    paths = list(args.paths) + (default_paths() if args.configured else [])
    if not paths:
        parser.error("No scan targets")
    report = scan(paths, raw_bytes=args.raw_bytes)
    print(json.dumps(report, indent=2))
    return exit_code(report, fail_on_personal=args.fail_on_personal)


if __name__ == "__main__":
    sys.exit(main())
