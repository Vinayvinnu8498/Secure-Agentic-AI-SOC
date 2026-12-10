"""Back up, verify and restore the SOC lab data, and run a restore drill.

The lab data is not in Git: investigation checkpoints, adaptive runs, the
remediation lab, managed exports, freshness/progress authorities and the audit
log. This tool copies all of it into one backup set with a manifest, verifies
it, and restores it into a NEW empty folder (never over live data).

  python backup_restore.py inventory
  python backup_restore.py backup  --to D:\\SOC-backups
  python backup_restore.py verify  D:\\SOC-backups\\soc-backup-<stamp>
  python backup_restore.py restore D:\\SOC-backups\\soc-backup-<stamp> --to D:\\SOC-restored
  python backup_restore.py drill   --to D:\\SOC-backups

`drill` = backup, verify, restore into a scratch folder, verify the restored
copy at application level (every LangGraph checkpoint thread loads, every
audit line parses), time it, and write a receipt. Prints labels and counts,
never record contents.

Restore everything from ONE backup set. Checkpoint freshness and progress
authorities deliberately flag state that is older than their own record, so a
state database from one set with an authority from another is a rollback.
Lease state (run_leases.sqlite3) is transient and is not backed up.
"""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import audit_log
from lab_remediation import default_lab_db_path
from persistent_state import state_database_path

ROOT = Path(__file__).resolve().parent
TOOL_VERSION = "soc-backup-1"
SKIP_SUFFIXES = {"-wal", "-shm", "-journal", ".pid", ".lock"}
SKIP_NAMES = {"run_leases.sqlite3"}
SQLITE_HEADER = b"SQLite format 3\x00"
CONFIGURED = ("SOC_MANAGED_REPORT_EXPORT_DB", "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_PATH")
UNSUPPORTED = ("SOC_AUDIT_INTEGRITY_PATH",)


class BackupError(RuntimeError):
    pass


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _is_sqlite(path):
    with open(path, "rb") as handle:
        return handle.read(16) == SQLITE_HEADER


def _inside(path, parent):
    try:
        Path(path).resolve().relative_to(Path(parent).resolve())
        return True
    except ValueError:
        return False


def _table_counts(connection):
    tables = [row[0] for row in connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    return {table: connection.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0] for table in tables}


def inventory():
    """[(label, path)] of every store to back up. Labels hide machine-specific paths."""
    for name in UNSUPPORTED:
        if os.environ.get(name):
            raise BackupError(f"{name} is configured: audit-integrity stores are not covered by this drill yet")
    state_dir = state_database_path().parent
    items = []
    for path in sorted(state_dir.rglob("*")):
        if (path.is_file() and path.name not in SKIP_NAMES
                and not any(path.name.endswith(suffix) for suffix in SKIP_SUFFIXES)):
            items.append(("state/" + path.relative_to(state_dir).as_posix(), path))
    remediation = default_lab_db_path()
    if remediation.is_file() and not _inside(remediation, state_dir):
        items.append(("remediation/" + remediation.name, remediation))
    for name in CONFIGURED:
        value = os.environ.get(name)
        if value and Path(value).is_file() and not _inside(value, state_dir):
            items.append((f"config/{name}", Path(value)))
            progress = Path(value + ".progress")
            if name == "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_PATH" and progress.is_file():
                items.append((f"config/{name}.progress", progress))
    audit = Path(audit_log.AUDIT_LOG_PATH)
    if audit.is_file() and not _inside(audit, state_dir):  # inside: already copied above
        items.append(("audit/audit.jsonl", audit))
    return items


def _copy_sqlite(source, target):
    src = sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)
    dst = sqlite3.connect(target)
    try:
        src.backup(dst)  # consistent snapshot, safe while the API is running
        # A copy of a WAL-mode database stays WAL-mode; make it one self-contained file.
        dst.execute("PRAGMA journal_mode=DELETE")
        counts = _table_counts(dst)
        if dst.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or counts != _table_counts(src):
            raise BackupError("SQLite copy did not verify")
    finally:
        dst.close()
        src.close()
    return counts


def _copy_file(source, target):
    shutil.copyfile(source, target)
    copied = target.stat().st_size
    # An append-only log may grow during the copy; the copy must be a prefix of it.
    with open(source, "rb") as live, open(target, "rb") as snap:
        if live.read(copied) != snap.read():
            raise BackupError("File copy did not verify")


def backup(destination):
    destination = Path(destination).expanduser().resolve()
    state_dir = state_database_path().parent
    if _inside(destination, ROOT) or _inside(destination, state_dir):
        raise BackupError("Backup folder must be outside the repository and the live state folder")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target_root = destination / f"soc-backup-{stamp}"
    target_root.mkdir(parents=True, exist_ok=False)
    entries = []
    for label, source in inventory():
        target = target_root / "data" / label
        target.parent.mkdir(parents=True, exist_ok=True)
        if _is_sqlite(source):
            entry = {"label": label, "kind": "sqlite", "tables": _copy_sqlite(source, target)}
        else:
            _copy_file(source, target)
            entry = {"label": label, "kind": "file"}
        entry.update(size=target.stat().st_size, sha256=_sha256(target))
        entries.append(entry)
    manifest = {"tool": TOOL_VERSION, "created_utc": stamp, "entries": entries}
    text = json.dumps(manifest, indent=2, sort_keys=True)
    (target_root / "manifest.json").write_text(text, encoding="utf-8")
    (target_root / "manifest.sha256").write_text(hashlib.sha256(text.encode()).hexdigest() + "\n", encoding="utf-8")
    return target_root


def _load_manifest(folder):
    folder = Path(folder)
    text = (folder / "manifest.json").read_text(encoding="utf-8")
    if hashlib.sha256(text.encode()).hexdigest() != (folder / "manifest.sha256").read_text(encoding="utf-8").strip():
        raise BackupError("Manifest was changed")
    manifest = json.loads(text)
    if manifest.get("tool") != TOOL_VERSION:
        raise BackupError("Unknown backup format")
    return manifest


def verify(folder, data_root=None):
    """Check every file against the manifest. Returns a list of problems (labels only)."""
    folder = Path(folder)
    manifest = _load_manifest(folder)
    data_root = Path(data_root) if data_root else folder / "data"
    problems = []
    for entry in manifest["entries"]:
        path = data_root / entry["label"]
        if not path.is_file():
            problems.append(f"missing: {entry['label']}")
            continue
        if path.stat().st_size != entry["size"] or _sha256(path) != entry["sha256"]:
            problems.append(f"changed: {entry['label']}")
            continue
        if entry["kind"] == "sqlite":
            # immutable: verification must never write side files into a backup.
            connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
            try:
                if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    problems.append(f"corrupt: {entry['label']}")
                elif _table_counts(connection) != entry["tables"]:
                    problems.append(f"row counts differ: {entry['label']}")
            finally:
                connection.close()
    expected = {entry["label"] for entry in manifest["entries"]}
    extra = {p.relative_to(data_root).as_posix() for p in data_root.rglob("*") if p.is_file()} - expected
    problems.extend(f"unexpected: {label}" for label in sorted(extra))
    return problems


def restore(folder, target):
    folder, target = Path(folder), Path(target).expanduser().resolve()
    state_dir = state_database_path().parent
    if _inside(target, ROOT) or _inside(target, state_dir) or _inside(state_dir, target):
        raise BackupError("Restore target must be a new folder outside the repository and the live state folder")
    if target.exists() and any(target.iterdir()):
        raise BackupError("Restore target must be empty: restore never overwrites data")
    problems = verify(folder)
    if problems:
        raise BackupError("Backup does not verify; nothing restored: " + "; ".join(problems[:5]))
    shutil.copytree(folder / "data", target, dirs_exist_ok=True)
    problems = verify(folder, data_root=target)
    if problems:
        raise BackupError("Restored copy does not verify: " + "; ".join(problems[:5]))
    return target


def application_checks(restored):
    """Open restored stores the way the platform does. Counts only."""
    from langgraph.checkpoint.sqlite import SqliteSaver

    report = {"checkpoint_databases": 0, "threads_loaded": 0, "threads_failed": 0,
              "audit_lines": 0, "audit_lines_unparseable": 0}
    for path in sorted(Path(restored).rglob("*")):
        if not path.is_file():
            continue
        if _is_sqlite(path):
            connection = sqlite3.connect(path, check_same_thread=False)
            try:
                tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not {"checkpoints", "writes"} <= tables:
                    continue
                report["checkpoint_databases"] += 1
                saver = SqliteSaver(connection)
                threads = [row[0] for row in connection.execute(
                    "SELECT DISTINCT thread_id FROM checkpoints ORDER BY thread_id")]
                for thread in threads:
                    try:
                        loaded = saver.get_tuple({"configurable": {"thread_id": thread, "checkpoint_ns": ""}})
                        if loaded is None:
                            # Only sub-graph namespaces for this thread; nothing at the root to load.
                            ok = connection.execute(
                                "SELECT 1 FROM checkpoints WHERE thread_id = ? AND checkpoint_ns = ''", (thread,)
                            ).fetchone() is None
                        else:
                            # Decoding garbage can still return a value; require a real checkpoint.
                            body = loaded.checkpoint
                            ok = (isinstance(body, dict) and isinstance(body.get("id"), str)
                                  and isinstance(body.get("channel_values"), dict))
                    except Exception:
                        ok = False
                    report["threads_loaded" if ok else "threads_failed"] += 1
            finally:
                connection.close()
        elif path.name == "audit.jsonl":
            with open(path, encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    report["audit_lines"] += 1
                    try:
                        json.loads(line)
                    except ValueError:
                        report["audit_lines_unparseable"] += 1
    return report


def drill(destination, *, keep_restore=False):
    started = time.monotonic()
    folder = backup(destination)
    backed_up = time.monotonic()
    problems = verify(folder)
    restored = folder.parent / (folder.name + "-drill-restore")
    restore(folder, restored)
    restored_at = time.monotonic()
    checks = application_checks(restored)
    finished = time.monotonic()
    manifest = _load_manifest(folder)
    passed = (not problems and checks["threads_failed"] == 0 and checks["audit_lines_unparseable"] == 0)
    receipt = {
        "tool": TOOL_VERSION,
        "backup_set": folder.name,
        "stores": len(manifest["entries"]),
        "sqlite_stores": sum(entry["kind"] == "sqlite" for entry in manifest["entries"]),
        "bytes": sum(entry["size"] for entry in manifest["entries"]),
        "backup_verified": not problems,
        "restored_copy_verified": True,
        "application_checks": checks,
        "seconds": {"backup": round(backed_up - started, 2), "restore": round(restored_at - backed_up, 2),
                    "checks": round(finished - restored_at, 2), "total": round(finished - started, 2)},
        "live_data_untouched": True,
        "result": "passed" if passed else "failed",
    }
    (folder / "drill-receipt.json").write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    if not keep_restore:
        shutil.rmtree(restored)
    return receipt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("inventory")
    for command in ("backup", "drill"):
        item = sub.add_parser(command)
        item.add_argument("--to", required=True)
        if command == "drill":
            item.add_argument("--keep-restore", action="store_true")
    check = sub.add_parser("verify")
    check.add_argument("folder")
    back = sub.add_parser("restore")
    back.add_argument("folder")
    back.add_argument("--to", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "inventory":
            for label, path in inventory():
                print(f"{label}: {path.stat().st_size} bytes")
        elif args.command == "backup":
            folder = backup(args.to)
            print(json.dumps({"backup_set": str(folder), "verify_problems": verify(folder)}, indent=2))
        elif args.command == "verify":
            problems = verify(args.folder)
            print(json.dumps({"verified": not problems, "problems": problems}, indent=2))
            return 0 if not problems else 1
        elif args.command == "restore":
            print(json.dumps({"restored_to": str(restore(args.folder, args.to))}, indent=2))
        elif args.command == "drill":
            receipt = drill(args.to, keep_restore=args.keep_restore)
            print(json.dumps(receipt, indent=2))
            return 0 if receipt["result"] == "passed" else 1
    except BackupError as error:
        print(json.dumps({"error": str(error)}))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
