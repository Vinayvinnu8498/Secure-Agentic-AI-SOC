"""Explain stored-data scanner findings without revealing any value.

For each finding the report states only: detector subtype, whether the exact
value also occurs in this repository's own test or evaluation material
(compared by SHA-256, in memory), the address or domain class, and how many
distinct values and conversation threads are affected. No value, fragment,
domain name or hash is printed.

Usage: python storage_findings_breakdown.py <sqlite database>
"""

from collections import Counter, defaultdict
import hashlib
import ipaddress
import json
from pathlib import Path
import sqlite3
import sys

from secret_detection import credential_matches, personal_matches, value_shape


ROOT = Path(__file__).resolve().parent
RESERVED_EMAIL = (".test", ".example", ".invalid", ".localhost", "example.com", "example.org", "example.net")
DEMO_EMAIL = ("contoso.com", "fabrikam.com", "northwindtraders.com", "wingtiptoys.com")
TEXT_SUFFIXES = {".py", ".json", ".jsonl", ".yaml", ".yml", ".mjs", ".md", ".txt"}


def _digest(value):
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()


def repository_material():
    """Hashes of credential-like strings already present in tests, evaluations and fixtures."""
    known = set()
    for folder in ("tests", "evaluations", "Data"):
        for path in (ROOT / folder).rglob("*"):
            if path.is_file() and path.suffix.lower() in TEXT_SUFFIXES and "node_modules" not in path.parts:
                text = path.read_text(encoding="utf-8", errors="ignore")
                known.update(_digest(value) for _, value in credential_matches(text))
                known.update(_digest(value) for _, value in personal_matches(text))
    return known


def _email_class(value):
    domain = value.rsplit("@", 1)[-1].lower()
    if domain.endswith(RESERVED_EMAIL):
        return "reserved_test_domain"
    if domain.endswith(DEMO_EMAIL):
        return "microsoft_demo_domain"
    return "other_domain"


def _ip_class(value):
    address = ipaddress.ip_address(value)
    documentation = any(address in ipaddress.ip_network(net)
                        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
    if documentation:
        return "documentation_range"
    if address.is_private:
        return "private_lan"
    if address.is_link_local or address.is_multicast or address.is_reserved or address.is_unspecified:
        return "special_use"
    return "public"


def breakdown(database):
    known = repository_material()
    uri = Path(database).resolve().as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    credentials = defaultdict(lambda: {"occurrences": 0, "distinct": set(), "in_repository_material": set(),
                                       "threads": set(), "shapes": Counter()})
    personal = defaultdict(lambda: {"occurrences": 0, "distinct": set(), "threads": set()})
    try:
        tables = [row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for table in tables:
            columns = [row[1] for row in connection.execute(f'PRAGMA table_info("{table}")')]
            thread_column = "thread_id" if "thread_id" in columns else None
            for column in columns:
                select = f'SELECT "{column}"' + (f', "{thread_column}"' if thread_column else ", NULL")
                for value, thread in connection.execute(f'{select} FROM "{table}"'):
                    if isinstance(value, (bytes, bytearray, memoryview)):
                        value = bytes(value).decode("utf-8", errors="ignore")
                    if not isinstance(value, str) or not value:
                        continue
                    for subtype, match in credential_matches(value):
                        item = credentials[subtype]
                        digest = _digest(match)
                        item["occurrences"] += 1
                        item["distinct"].add(digest)
                        item["threads"].add(thread)
                        item["shapes"][value_shape(subtype, match)] += 1
                        if digest in known:
                            item["in_repository_material"].add(digest)
                    for category, match in personal_matches(value):
                        label = (_email_class(match) if category == "email_address" else _ip_class(match))
                        item = personal[f"{category}:{label}"]
                        item["occurrences"] += 1
                        item["distinct"].add(_digest(match))
                        item["threads"].add(thread)
    finally:
        connection.close()
    return {
        "values_reported": False,
        "credentials": {name: {"occurrences": v["occurrences"], "distinct_values": len(v["distinct"]),
                               "distinct_also_in_repository_test_material": len(v["in_repository_material"]),
                               "threads_affected": len(v["threads"] - {None}),
                               "occurrences_by_value_shape": dict(sorted(v["shapes"].items()))}
                        for name, v in sorted(credentials.items())},
        "personal_identifiers": {name: {"occurrences": v["occurrences"], "distinct_values": len(v["distinct"]),
                                        "threads_affected": len(v["threads"] - {None})}
                                 for name, v in sorted(personal.items())},
    }


if __name__ == "__main__":
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_file():
        sys.exit("Usage: python storage_findings_breakdown.py <sqlite database>")
    print(json.dumps(breakdown(sys.argv[1]), indent=2))
