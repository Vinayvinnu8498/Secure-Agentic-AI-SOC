"""Remove legacy investigation threads that stored credential-like values in the clear.

Dry run by default. With --apply it:
  1. takes an online SQLite backup to --backup-dir (which must be outside the
     repository), verifies it (integrity_check and identical row counts) and
     records its SHA-256;
  2. deletes, in one transaction, every checkpoint and pending write of the
     affected threads only (other threads and the owner table are untouched);
  3. zeroes freed pages (secure_delete), checkpoints the write-ahead log and
     optionally VACUUMs to reclaim space;
  4. re-scans the database and writes a counts-only receipt next to the backup.

Nothing is printed or written that contains a stored value. Stop the SOC API
and MCP servers first; a locked database is refused rather than waited on.

Exit codes: 0 clean after apply (or dry run completed), 1 credentials remain,
2 usage, lock or verification error.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

from secret_detection import DETECTOR_VERSION, classify_for_storage
import storage_privacy_scan


ROOT = Path(__file__).resolve().parent
THREAD_TABLES = ("checkpoints", "writes")


class CleanupError(RuntimeError):
    pass


def _value_text(value):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", errors="ignore")
    return value if isinstance(value, str) else None


def _tables(connection):
    return {row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}


def _columns(connection, table):
    return [row[1] for row in connection.execute(f'PRAGMA table_info("{table}")')]


def affected_threads(connection):
    threads, rows = set(), {}
    for table in THREAD_TABLES:
        if table not in _tables(connection) or "thread_id" not in _columns(connection, table):
            continue
        columns = [c for c in _columns(connection, table) if c != "thread_id"]
        count = 0
        select = ", ".join(f'"{c}"' for c in columns)
        for row in connection.execute(f'SELECT thread_id, {select} FROM "{table}"'):
            texts = [_value_text(value) for value in row[1:]]
            if any(text and classify_for_storage(text).get("credential") for text in texts):
                threads.add(row[0])
                count += 1
        rows[table] = count
    return threads, rows


def _row_counts(connection):
    return {table: connection.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            for table in sorted(_tables(connection))}


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _inside_repository(path):
    try:
        path.resolve().relative_to(ROOT)
        return True
    except ValueError:
        return False


def backup(database, backup_dir):
    backup_dir = Path(backup_dir).expanduser()
    if _inside_repository(backup_dir):
        raise CleanupError("Backup directory must be outside the repository")
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = backup_dir / f"{Path(database).stem}-{stamp}.sqlite3"
    source = sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True)
    copy = sqlite3.connect(target)
    try:
        source.backup(copy)
        if copy.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or _row_counts(copy) != _row_counts(source):
            raise CleanupError("Backup verification failed")
    finally:
        copy.close()
        source.close()
    return target, _sha256(target)


def cleanup(database, *, backup_dir=None, apply=False, vacuum=False):
    database = Path(database)
    if not storage_privacy_scan._is_sqlite(database):
        raise CleanupError("Not a SQLite database")
    reader = sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        threads, rows = affected_threads(reader)
        before = _row_counts(reader)
    finally:
        reader.close()
    report = {"detector_version": DETECTOR_VERSION, "applied": False, "values_reported": False,
              "affected_threads": len(threads), "affected_rows": rows, "rows_before": before,
              "size_mb_before": round(database.stat().st_size / 1048576, 1)}
    if not apply or not threads:
        return report
    if backup_dir is None:
        raise CleanupError("--backup-dir is required with --apply")
    backup_path, backup_digest = backup(database, backup_dir)
    receipt = Path(backup_path).with_suffix(".receipt.json")
    report.update({"backup_file": backup_path.name, "backup_sha256": backup_digest, "stage": "backup_verified",
                   "started_at": datetime.now(timezone.utc).isoformat()})

    def record(stage, **extra):
        report.update(stage=stage, **extra)
        receipt.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    # The receipt exists before anything is deleted and is updated at each
    # stage, so an interrupted run still leaves evidence of what happened.
    record("backup_verified")
    try:
        _apply(database, threads, report, record, vacuum=vacuum)
    except BaseException as exc:
        record("failed", failed_after=report["stage"], error=type(exc).__name__)
        raise
    report["receipt_file"] = receipt.name
    return report


def _apply(database, threads, report, record, *, vacuum):
    writer = sqlite3.connect(database, timeout=0, isolation_level=None)
    try:
        # Zero freed pages so deleted values are not recoverable from the file.
        writer.execute("PRAGMA secure_delete=ON")
        try:
            writer.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as exc:
            raise CleanupError("Database is in use; stop the SOC API and MCP servers first") from exc
        try:
            ordered = sorted(threads, key=str)
            for table in THREAD_TABLES:
                if table in _tables(writer) and "thread_id" in _columns(writer, table):
                    for start in range(0, len(ordered), 500):
                        chunk = ordered[start:start + 500]
                        writer.execute(f'DELETE FROM "{table}" WHERE thread_id IN ({",".join("?" * len(chunk))})',
                                       chunk)
            writer.execute("COMMIT")
        except Exception:
            writer.execute("ROLLBACK")
            raise
        record("deleted")
        if vacuum:
            writer.execute("VACUUM")
        # In WAL mode old pages stay in the main file until a checkpoint.
        busy, _, _ = writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if busy:
            raise CleanupError("Database is in use; checkpoint incomplete")
        after = _row_counts(writer)
    finally:
        writer.close()
    record("compacted", applied=True, rows_after=after, vacuumed=vacuum,
           size_mb_after=round(database.stat().st_size / 1048576, 1))
    rescan = storage_privacy_scan.scan([database], raw_bytes=True)
    record("verified", rescan_totals=rescan["totals"], rescan_errors=len(rescan["errors"]),
           rescan_raw_file_credential_matches=rescan["raw_file_credential_matches"],
           completed_at=datetime.now(timezone.utc).isoformat())


def main(argv=None):
    parser = argparse.ArgumentParser(description="Remove legacy threads with credential-like stored values.")
    parser.add_argument("database")
    parser.add_argument("--backup-dir", help="Verified backup location, outside the repository")
    parser.add_argument("--apply", action="store_true", help="Back up, then delete affected threads")
    parser.add_argument("--vacuum", action="store_true", help="Reclaim free space after deletion")
    args = parser.parse_args(argv)
    try:
        report = cleanup(args.database, backup_dir=args.backup_dir, apply=args.apply, vacuum=args.vacuum)
    except (CleanupError, sqlite3.Error, OSError) as exc:
        print(json.dumps({"error": str(exc) if isinstance(exc, CleanupError) else type(exc).__name__}))
        return 2
    print(json.dumps(report, indent=2))
    if report["applied"]:
        clean = (not report["rescan_totals"].get("credential") and not report["rescan_errors"]
                 and not report["rescan_raw_file_credential_matches"])
        return 0 if clean else 1
    if not args.apply and report["affected_threads"]:
        print("Dry run only. Re-run with --apply --backup-dir <folder outside the repo> [--vacuum].")
    return 0


if __name__ == "__main__":
    sys.exit(main())
