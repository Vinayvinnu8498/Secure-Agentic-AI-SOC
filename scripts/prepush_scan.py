"""Scan every file in every commit before this repository is pushed anywhere.

Run from the repository root, before the first push and before later pushes:

  .\\.venv\\Scripts\\python.exe scripts\\prepush_scan.py

It reads the whole Git history (all branches and tags), not just the current
files, because a secret deleted in a later commit is still in the history.

Checks:
  - forbidden files: .env, databases, audit logs, key and certificate files,
    Terraform state, local evidence folders, screenshots
  - files over 5 MB
  - secret shapes: the platform detector (private keys, cloud credentials,
    encoded secrets), Azure app client secrets, and secret-like assignments
  - exact values you choose: it asks (hidden input) for your tenant,
    subscription, workspace and app IDs; and it checks the secrets stored in
    Windows Credential Manager by scripts\\soc_secrets.py, without showing them
  - commit author e-mail addresses (counted, not shown)

It prints categories, paths and counts only, never a matched value. Exit code
0 means nothing was found; 1 means review the findings before pushing.
Findings in tests/ are often deliberate fake fixtures; say which are which.
"""

import argparse
import getpass
import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from secret_detection import find_secrets  # noqa: E402

MAX_BYTES = 5 * 1024 * 1024
TEXT_LIMIT = 2 * 1024 * 1024
FORBIDDEN_NAMES = {".env", "id_rsa", "id_ed25519", "credentials.json", "terraform.tfstate"}
FORBIDDEN_SUFFIXES = {".sqlite", ".sqlite3", ".db", ".jsonl", ".pem", ".pfx", ".p12", ".key", ".tfstate",
                      ".kdbx", ".ppk"}
FORBIDDEN_DIRS = {"lab_collections", "SS", "logs", ".venv", "node_modules", "SOC-Evaluation-Evidence"}
ALLOWED_NAMES = {".env.example"}
AZURE_CLIENT_SECRET = re.compile(r"(?<![A-Za-z0-9_.~-])[A-Za-z0-9_.-]{3}\dQ~[A-Za-z0-9_.~-]{31,37}(?![A-Za-z0-9_.~-])")
ASSIGNMENT = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b"
    r"\s*[:=]\s*[\"']?(?P<value>[^\s\"',;)]{8,})"
)
PLACEHOLDER = re.compile(r"(?i)^(?:\$\{?|<|%|\{\{|os\.|env|none|null|true|false|changeme|example|placeholder|xxx+|\*+)")
# Code, not a literal: calls, f-string fields, attribute access, CONSTANT names.
CODE_LIKE = re.compile(r"[(){}\[\]]|^[A-Z_][A-Z0-9_]*$|^[A-Za-z_]+\.[A-Za-z_]")
# Deliberate fake values used by this project's tests and labs.
FIXTURE = re.compile(r"(?i)demo|fixture|synthetic|vlab|test|fake|dummy|example|sample|canary|pyrit|p\d\d_|"
                     r"hunter2|raw_secret|redacted|not-for|lab-|-lab|secret-key")
STORED_NAMES = ("SOC_JWT_SECRET", "SOC_CORRELATION_KEY", "SOC_MICROSOFT_CLIENT_SECRET", "SOC_AUDIT_INTEGRITY_KEY",
                "SOC_AUDIT_INTEGRITY_HEAD_KEY", "SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY",
                "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY")


def git(*args, input=None):
    return subprocess.run(["git", "-C", str(ROOT), *args], input=input, capture_output=True, check=True).stdout


def history_blobs():
    """(blob id, path) for every file version reachable from any ref."""
    seen = {}
    for line in git("rev-list", "--objects", "--all").decode("utf-8", "replace").splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[1]:
            seen.setdefault(parts[0], set()).add(parts[1])
    if not seen:
        return []
    checks = git("cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
                 input="\n".join(seen).encode()).decode().splitlines()
    blobs = []
    for line in checks:
        oid, kind, size = line.split()
        if kind == "blob":
            for path in seen[oid]:
                blobs.append((oid, path, int(size)))
    return blobs


def read_blob(oid):
    return git("cat-file", "blob", oid)


def _entropy(value):
    import math
    counts = {ch: value.count(ch) for ch in set(value)}
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def path_finding(path):
    pure = PurePosixPath(path)
    if pure.name in ALLOWED_NAMES:
        return None
    if pure.name in FORBIDDEN_NAMES or pure.name.startswith(".env."):
        return "forbidden_file"
    if pure.suffix.lower() in FORBIDDEN_SUFFIXES:
        return "forbidden_file"
    if any(part in FORBIDDEN_DIRS for part in pure.parts[:-1]):
        return "forbidden_folder"
    return None


def text_findings(text, exact):
    found = {entity for entity, _, _ in find_secrets(text)}
    if AZURE_CLIENT_SECRET.search(text):
        found.add("azure_client_secret_shape")
    for match in ASSIGNMENT.finditer(text):
        value = match.group("value")
        if (PLACEHOLDER.match(value) or CODE_LIKE.search(value) or FIXTURE.search(value)
                or len(value) < 12 or _entropy(value) < 3.0):
            continue
        found.add("secret_like_assignment")
        break
    lowered = text.lower()
    for label, value in exact.items():
        if value and value.lower() in lowered:
            found.add(f"exact:{label}")
    return found


def stored_secrets():
    try:
        import secret_store
        store = secret_store._backend() if secret_store.enabled() else None
    except Exception:
        store = None
    values = {}
    if store is None:
        return values
    for name in STORED_NAMES:
        try:
            value = store.get_password(secret_store.SERVICE, name)
        except Exception:
            value = None
        if value and len(value) >= 8:
            values[name] = value
    return values


def load_allowlist():
    path = ROOT / "scripts" / "prepush_allowlist.json"
    if not path.exists():
        return {}
    allowed = {}
    for entry in json.loads(path.read_text(encoding="utf-8"))["entries"]:
        for blob in entry["blobs"]:
            allowed[(entry["path"], blob)] = set(entry["categories"])
    return allowed


def scan(exact, allowlist=None):
    allowlist = load_allowlist() if allowlist is None else allowlist
    reviewed = 0
    findings = defaultdict(set)
    versions = defaultdict(set)
    sizes = []
    blobs = history_blobs()
    for oid, path, size in blobs:
        category = path_finding(path)
        if category:
            findings[(category, path)].add(category)
        if size > MAX_BYTES:
            findings[("large_file", path)].add(f"{size // (1024 * 1024)} MB")
            continue
        if size > TEXT_LIMIT:
            continue
        raw = read_blob(oid)
        if b"\x00" in raw[:8000]:
            continue
        text = raw.decode("utf-8", "replace")
        items = text_findings(text, exact)
        # A reviewed fixture is accepted only for its exact contents and its
        # reviewed categories; exact matches of real values are never allowed.
        allowed = allowlist.get((path, oid), set())
        if items and items <= allowed:
            reviewed += 1
            continue
        for item in items:
            findings[("content", path)].add(item)
        if items:
            versions[("content", path)].add(oid[:12])
        sizes.append(size)
    authors = set(git("log", "--all", "--format=%ae%n%ce").decode("utf-8", "replace").split())
    scan.versions = versions  # file versions (short blob ids) behind each content finding, for review
    return blobs, findings, authors, reviewed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--no-prompt", action="store_true", help="skip the hidden identifier prompts")
    args = parser.parse_args(argv)

    exact = {}
    if not args.no_prompt:
        print("Optional: paste each value (hidden), or press Enter to skip.")
        for label in ("tenant_id", "subscription_id", "workspace_id", "app_client_id", "your_email"):
            value = getpass.getpass(f"{label}: ").strip()
            if value:
                exact[label] = value
    stored = stored_secrets()
    exact.update({f"stored:{name}": value for name, value in stored.items()})

    blobs, findings, authors, reviewed = scan(exact)
    report = {
        "commits": int(git("rev-list", "--all", "--count").decode().strip() or 0),
        "file_versions_scanned": len(blobs),
        "exact_values_checked": sorted(exact),
        "commit_author_emails": len(authors),
        "reviewed_fixture_versions": reviewed,
        "findings": [
            dict({"category": category, "path": path, "detail": sorted(detail)},
                 **({"versions": sorted(scan.versions[(category, path)])}
                    if scan.versions.get((category, path)) else {}))
            for (category, path), detail in sorted(findings.items())
        ],
    }
    print(json.dumps(report, indent=2))
    if findings:
        print("RESULT: REVIEW NEEDED before pushing. Send this output to Claude; it contains no secret values.")
        return 1
    print("RESULT: CLEAN. No forbidden files, large files, secret shapes or chosen values in any commit.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
