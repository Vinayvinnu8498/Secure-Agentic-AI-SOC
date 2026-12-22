"""Found in Jenkins build #3 (2026-12-22): 1,869 'unclosed database' warnings on Python 3.13.

`with sqlite3.connect(...) as db:` only commits or rolls back; it never closes the connection. Application code
must close explicitly (contextlib.closing). Python 3.12 does not warn, so this check is static and runs on both.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UNCLOSED = re.compile(r"^\s*with (?:sqlite3\.connect|self\._connect)\(.*\) as \w+\s*:", re.M)


def test_application_code_never_relies_on_with_connection_to_close():
    offenders = []
    for path in sorted(ROOT.glob("*.py")):
        for match in UNCLOSED.finditer(path.read_text(encoding="utf-8")):
            line = path.read_text(encoding="utf-8")[: match.start()].count("\n") + 1
            offenders.append(f"{path.name}:{line}")
    assert offenders == []
