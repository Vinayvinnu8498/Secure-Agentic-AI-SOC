"""Test-wide storage isolation.

Runs before any test module is imported, so import-time checkpointers
(soc_graph) and the default audit log point at a per-session temporary
directory instead of the operator's real lab state in %LOCALAPPDATA% and
the repository's logs/ folder. Individual tests may still redirect further
with monkeypatch.
"""

import atexit
import os
from pathlib import Path
import shutil
import tempfile


TEST_STORAGE_ROOT = Path(tempfile.mkdtemp(prefix="soc-test-storage-"))

# Unconditional: an operator's own settings must never route test writes
# into real stores.
os.environ["SOC_STATE_DB_PATH"] = str(TEST_STORAGE_ROOT / "state" / "investigations.sqlite3")
os.environ["SOC_REMEDIATION_DB_PATH"] = str(TEST_STORAGE_ROOT / "state" / "lab_remediation.sqlite3")
os.environ["LOCALAPPDATA"] = str(TEST_STORAGE_ROOT / "localappdata")
# Never read the operator's real credential store during tests.
os.environ["SOC_SECRET_STORE"] = "off"

import audit_log  # noqa: E402  (must follow the environment redirect)

audit_log.AUDIT_LOG_PATH = TEST_STORAGE_ROOT / "logs" / "audit.jsonl"
audit_log.AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
DEFAULT_TEST_AUDIT_LOG = audit_log.AUDIT_LOG_PATH

atexit.register(shutil.rmtree, TEST_STORAGE_ROOT, ignore_errors=True)


def pytest_runtest_logreport(report):
    """Append failing test IDs to SOC_TEST_FAILURE_LOG (if set) to catch intermittent failures."""
    target = os.environ.get("SOC_TEST_FAILURE_LOG")
    if target and report.failed:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(f"{report.nodeid} [{report.when}]\n")
