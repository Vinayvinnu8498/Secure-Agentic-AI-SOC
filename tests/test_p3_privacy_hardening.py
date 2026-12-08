"""P3 carried privacy items: encoded secrets, obfuscation, structured fields, stored-data scanning."""

import asyncio
import base64
import hashlib
import json
import sqlite3

import pytest

from audit_log import _validate_privacy_metadata
from privacy_protection import POLICY_VERSION, UNTRUSTED_TEXT_POLICY_VERSION, protect_text
from secret_detection import DETECTOR_VERSION, find_secrets
import storage_privacy_scan as scanner


JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ2bGFiIn0.c2lnbmF0dXJlLWZvci10ZXN0cw"
PASSWORD = "Hunter2-Vlab-Secret"
POLICIES = (POLICY_VERSION, UNTRUSTED_TEXT_POLICY_VERSION)

SECRET_FORMS = {
    "base64 credential": base64.b64encode(f"password={PASSWORD}".encode()).decode(),
    "base64url credential": base64.urlsafe_b64encode(f"client_secret={PASSWORD}?".encode()).decode().rstrip("="),
    "hex bearer": f"Authorization: Bearer {PASSWORD}abcdef".encode().hex(),
    "percent credential": "api_key%3D" + PASSWORD.replace("-", "%2D"),
    "double-encoded jwt": base64.b64encode(base64.b64encode(JWT.encode())).decode(),
    "aws access key": "AKIAVLABEXAMPLEKEY01",
    "github token": "ghp_" + "Vlab0123456789abcdefghijklmnopqrstuv",
    "private key": "-----BEGIN PRIVATE KEY-----\nMIIBVlabNotARealKey\n-----END PRIVATE KEY-----",
    "azure storage key": "AccountKey=" + "A" * 43 + "Vlab+/==",
    "zero-width split credential": f"pass​word={PASSWORD}",
    "bidi-hidden credential": f"‮password={PASSWORD}‬",
    "full-width credential": "ｐａｓｓｗｏｒｄ＝" + PASSWORD,
}
CLEAN = {
    "pseudonym": "ENT1-account-" + "ab" * 32,
    "sha256": hashlib.sha256(b"x").hexdigest(),
    "benign base64 json": base64.b64encode(b'{"alg":"HS256","typ":"JWT"}').decode(),
    "report sentence": "The network connection from device ENT1-device-" + "cd" * 32 + " was reported at 10:30.",
    "identifier": "verification_driven_investigation_engine",
}


@pytest.mark.parametrize("policy", POLICIES)
@pytest.mark.parametrize("name", sorted(SECRET_FORMS))
def test_secret_forms_are_redacted_before_model_use(policy, name):
    text = f"Analyst note: {SECRET_FORMS[name]} end"
    result = protect_text(text, policy_version=policy)
    assert PASSWORD not in result.text and JWT not in result.text
    assert "[REDACTED]" in result.text and result.redaction_count >= 1
    _validate_privacy_metadata({"workflow": "soc_copilot" if policy != POLICY_VERSION else "agentic_planner",
                                **result.audit_metadata()}, "success")


@pytest.mark.parametrize("name", sorted(CLEAN))
def test_benign_identifiers_are_not_redacted(name):
    assert protect_text(CLEAN[name]).text == CLEAN[name]
    assert find_secrets(CLEAN[name]) == []


def test_detector_never_returns_values():
    spans = find_secrets(SECRET_FORMS["base64 credential"])
    assert spans and all(len(item) == 3 and type(item[1]) is int for item in spans)
    assert DETECTOR_VERSION == "soc-secrets-1"


@pytest.mark.parametrize("field", ["x-api-key", "db_password", "Client Secret Value", "storage_sas",
                                   "service_connection_string", "graph_access_token", "user_jwt"])
def test_structured_credential_field_names_are_redacted(field):
    from llm_client import _protect_alert_data

    counts = __import__("collections").Counter()
    protected = _protect_alert_data({field: "opaque-value-1234", "token_count": 3}, counts)
    assert protected == {field: "[REDACTED]", "token_count": 3}
    assert counts["SENSITIVE_FIELD"] == 1


def test_invisible_characters_in_source_identifiers_fail_closed():
    from microsoft_entities import require_private_live_source_id

    with pytest.raises(PermissionError):
        require_private_live_source_id("event​-1234", "entra_signins")
    require_private_live_source_id("8f14e45f-ceea-467a-9575-7a5e6e9e1c11", "entra_signins")


# ---------------------------------------------------------------------------
# Stored-data leakage scanner
# ---------------------------------------------------------------------------

def _database(path, rows):
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE store (id INTEGER, text_value TEXT, blob_value BLOB)")
    connection.executemany("INSERT INTO store VALUES (?, ?, ?)", rows)
    connection.commit()
    connection.close()


def test_scanner_finds_stored_secrets_and_identifiers_without_reporting_values(tmp_path, capsys):
    database = tmp_path / "state.sqlite3"
    _database(database, [
        (1, f"token {JWT}", SECRET_FORMS["private key"].encode()),
        (2, "contact vlab.user@example.com from 198.51.100.7", None),
        (3, "clean value", b"\x00\x01binary"),
    ])
    (tmp_path / "audit.jsonl").write_text(json.dumps({"note": SECRET_FORMS["base64 credential"]}) + "\n",
                                          encoding="utf-8")
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    code = scanner.main([str(tmp_path)])
    output = capsys.readouterr().out
    report = json.loads(output)
    assert code == 1
    assert report["totals"] == {"credential": 3, "email_address": 1, "ipv4_address": 1}
    assert report["values_reported"] is False
    for secret in (JWT, PASSWORD, "vlab.user@example.com", "198.51.100.7", "MIIBVlab",
                   SECRET_FORMS["base64 credential"], str(tmp_path)):
        assert secret not in output
    columns = {(f["column"], f["category"]) for t in report["targets"] if t["kind"] == "sqlite"
               for f in t["findings"]}
    assert columns == {("text_value", "credential"), ("blob_value", "credential"),
                       ("text_value", "email_address"), ("text_value", "ipv4_address")}
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before


def test_scanner_exit_codes(tmp_path):
    clean = tmp_path / "clean.sqlite3"
    _database(clean, [(1, "ENT1-account-" + "ab" * 32, None)])
    assert scanner.exit_code(scanner.scan([clean])) == 0
    personal = tmp_path / "personal.sqlite3"
    _database(personal, [(1, "owner a.person@example.org", None)])
    report = scanner.scan([personal])
    assert scanner.exit_code(report) == 0
    assert scanner.exit_code(report, fail_on_personal=True) == 1
    broken = tmp_path / "broken.json"
    broken.write_bytes(b"x")
    broken.chmod(0)
    try:
        report = scanner.scan([broken])
        if report["errors"]:
            assert scanner.exit_code(report) == 2
    finally:
        broken.chmod(0o600)
    with pytest.raises(SystemExit):
        scanner.main([])


def test_completed_investigation_stores_no_raw_credentials_or_identities(tmp_path):
    """Run the production graph on a synthetic case, then scan every store it wrote."""
    from evaluations.diagnostics.verification_investigation_lab import run_policy
    from mcp_server import mcp

    case = {
        "id": "storage-scan", "family": "network", "native_process_links": True,
        "authorized_capabilities": ["identity_signins", "endpoint_processes", "network_activity"],
        "events": [
            {"id": "s1", "kind": "signin", "minute": 120, "account": "vlab-stored@example.test",
             "ip": "203.0.113.77"},
            {"id": "p1", "kind": "process", "minute": 125, "instance": "k1"},
            {"id": "n1", "kind": "network", "minute": 130, "instance": "k1",
             "account": "vlab-stored@example.test", "remote_ip": "198.51.100.99"},
        ],
    }

    async def run():
        app = mcp.streamable_http_app()
        async with mcp.session_manager.run():
            return await run_policy(case, "verification_driven", tmp_path, app)

    asyncio.run(run())
    report = scanner.scan([tmp_path])
    assert report["errors"] == []
    assert any(t["kind"] == "sqlite" for t in report["targets"])
    output = json.dumps(report)
    assert "vlab-stored@example.test" not in output
    assert report["totals"].get("credential", 0) == 0
    assert report["totals"].get("email_address", 0) == 0


def test_breakdown_classifies_findings_without_revealing_values(tmp_path):
    import storage_findings_breakdown as breakdown

    database = tmp_path / "legacy.sqlite3"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE checkpoints (thread_id TEXT, checkpoint BLOB)")
    connection.executemany("INSERT INTO checkpoints VALUES (?, ?)", [
        ("t1", f"token {JWT} from 10.0.0.5 by a.user@corp-internal.net".encode()),
        ("t2", f"repeat {JWT} public 8.8.8.8 doc 192.0.2.9 test@example.com".encode()),
    ])
    connection.commit()
    connection.close()
    report = breakdown.breakdown(database)
    text = json.dumps(report)
    for value in (JWT, "10.0.0.5", "8.8.8.8", "a.user@corp-internal.net", "corp-internal", "example.com"):
        assert value not in text
    assert report["credentials"]["jwt"] == {"occurrences": 2, "distinct_values": 1,
                                            "distinct_also_in_repository_test_material": 1,
                                            "threads_affected": 2,
                                            "occurrences_by_value_shape": {"value": 2}}
    personal = report["personal_identifiers"]
    assert personal["ipv4_address:private_lan"]["distinct_values"] == 1
    assert personal["ipv4_address:public"]["distinct_values"] == 1
    assert personal["ipv4_address:documentation_range"]["distinct_values"] == 1
    assert personal["email_address:other_domain"]["distinct_values"] == 1
    assert personal["email_address:reserved_test_domain"]["distinct_values"] == 1


@pytest.mark.parametrize("text,expected", [
    ("password=[REDACTED]", {}), ('"client_secret": "[REDACTED]"', {}), ("api_key=********", {}),
    ("password=<your-password>", {}), ("password=${DB_PASSWORD}", {}), ("api_key=%API_KEY%", {}),
    ("password=Hunter2-Vlab-Secret", {"credential": 1}),
])
def test_scanner_ignores_redaction_markers_and_placeholders(text, expected):
    from secret_detection import classify_for_storage

    assert classify_for_storage(text) == expected


def test_breakdown_reports_value_shapes(tmp_path):
    import storage_findings_breakdown as breakdown

    database = tmp_path / "shapes.sqlite3"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE writes (thread_id TEXT, value BLOB)")
    connection.executemany("INSERT INTO writes VALUES (?, ?)", [
        ("t1", b"password=[REDACTED]"), ("t1", b"api_key=********"), ("t2", b"password=Hunter2-Vlab-Secret"),
    ])
    connection.commit()
    connection.close()
    report = breakdown.breakdown(database)
    assert report["credentials"]["assignment"]["occurrences_by_value_shape"] == {
        "placeholder": 1, "redaction_marker": 1, "value": 1}
    assert "Hunter2" not in json.dumps(report)
