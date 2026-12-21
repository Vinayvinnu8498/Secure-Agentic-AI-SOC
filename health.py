"""Readiness checks for operators and container health probes (P6 task 2).

/health stays a plain liveness signal ("the process answers"). readiness()
answers "can this instance do its job right now?":

  required  state_store     state folder writable; every SQLite store opens read-only
  required  audit_log       audit log folder (and file, if present) writable
  required  signing_secret  SOC_JWT_SECRET configured and at least 32 bytes
  required  disk_space      at least SOC_HEALTH_MIN_FREE_MB free (default 500) beside the state
  optional  local_model     Ollama answers on 127.0.0.1:11434 (the deterministic policy
                            makes no model call, so a missing model only degrades)
  optional  mcp_gateway     the MCP gateway accepts connections on 127.0.0.1:8766 (needed by
                            agent investigations; the API itself still answers without it)

The HTTP view returns check names and ok/failed only: no paths, sizes, versions
or error text. The command line adds a short local hint for each failure.

  python health.py          exit 0 ready, 1 degraded, 2 not ready
"""

import json
import os
import shutil
import sqlite3
import sys
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

import audit_log
from persistent_state import state_database_path

REQUIRED = ("state_store", "audit_log", "signing_secret", "disk_space")
OPTIONAL = ("local_model", "mcp_gateway")
OLLAMA_TAGS = "http://127.0.0.1:11434/api/tags"
MCP_ADDRESS = ("127.0.0.1", 8766)
SQLITE_HEADER = b"SQLite format 3\x00"
SKIP_SUFFIXES = ("-wal", "-shm", "-journal")
MAX_STORES = 64

HINTS = {
    "state_store": "The state folder is missing, read-only, or a store cannot be opened. "
                   "See docs\\P6_BACKUP_RESTORE.md before restoring anything.",
    "audit_log": "The audit log folder is not writable. Investigations fail closed without an audit log.",
    "signing_secret": "SOC_JWT_SECRET is missing or shorter than 32 bytes. "
                      "Run 'python scripts\\soc_secrets.py status'.",
    "disk_space": "Free disk space beside the state folder is below the minimum.",
    "mcp_gateway": "The MCP gateway is not running. Start it (README) or use docker compose, which starts both.",
    "local_model": "Ollama is not answering. Start it with 'ollama serve' (optional for the default policy).",
}


def _is_sqlite(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(16) == SQLITE_HEADER
    except OSError:
        return False


def check_state_store():
    folder = state_database_path().parent
    if not folder.is_dir() or not os.access(folder, os.W_OK):
        return False
    stores = [p for p in sorted(folder.rglob("*.sqlite3"))
              if p.is_file() and not p.name.endswith(SKIP_SUFFIXES)][:MAX_STORES]
    for path in stores:
        if not _is_sqlite(path):
            return False
        try:
            connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)
            try:
                connection.execute("PRAGMA schema_version").fetchone()
            finally:
                connection.close()
        except sqlite3.Error:
            return False
    return True


def check_audit_log():
    path = Path(audit_log.AUDIT_LOG_PATH)
    folder = path.parent
    if not folder.is_dir() or not os.access(folder, os.W_OK):
        return False
    return not path.exists() or (path.is_file() and os.access(path, os.W_OK))


def check_signing_secret(environ=None):
    secret = (environ if environ is not None else os.environ).get("SOC_JWT_SECRET") or ""
    return len(secret.encode("utf-8")) >= 32


def check_disk_space(environ=None):
    environ = environ if environ is not None else os.environ
    try:
        minimum = int(environ.get("SOC_HEALTH_MIN_FREE_MB", "500")) * 1024 * 1024
        return shutil.disk_usage(state_database_path().parent).free >= minimum
    except (OSError, ValueError):
        return False


def check_local_model(timeout=3.0):
    # 3 s, not 1.5 s: a CPU-only Ollama busy loading or running a model answered slowly enough that the page
    # flickered to "degraded" while the model was working (seen 2026-12-21). Optional check only.
    try:
        with urlopen(OLLAMA_TAGS, timeout=timeout) as response:  # noqa: S310 - fixed loopback URL
            return response.status == 200
    except (URLError, OSError, ValueError):
        return False


def check_mcp_gateway(timeout=1.0):
    import socket

    try:
        with socket.create_connection(MCP_ADDRESS, timeout=timeout):
            return True
    except OSError:
        return False


CHECKS = {
    "state_store": check_state_store,
    "audit_log": check_audit_log,
    "signing_secret": check_signing_secret,
    "disk_space": check_disk_space,
    "local_model": check_local_model,
    "mcp_gateway": check_mcp_gateway,
}


def readiness(checks=None):
    """{"status": ready|degraded|not_ready, "checks": {name: "ok"|"failed"}}. Never raises."""
    checks = checks or CHECKS
    results = {}
    for name in REQUIRED + OPTIONAL:
        try:
            results[name] = "ok" if checks[name]() else "failed"
        except Exception:  # a broken check is a failed check, never a crash or a leak
            results[name] = "failed"
    if any(results[name] == "failed" for name in REQUIRED):
        status = "not_ready"
    elif any(results[name] == "failed" for name in OPTIONAL):
        status = "degraded"
    else:
        status = "ready"
    return {"status": status, "checks": results}


EXIT_CODES = {"ready": 0, "degraded": 1, "not_ready": 2}


def main():
    import secret_store

    secret_store.load_into_environment()
    result = readiness()
    print(json.dumps(result, indent=2))
    for name, state in result["checks"].items():
        if state == "failed":
            print(f"HINT {name}: {HINTS[name]}")
    return EXIT_CODES[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
