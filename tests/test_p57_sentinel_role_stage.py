"""P5.7 Sentinel AuditLogs stage: the contract the step D runner relies on.

invoke_p57_sentinel_audit.ps1 cannot run outside Windows, so this test drives
the same sequence in-process with fixture transports: configuration preflight,
ARM workspace readiness, a one-row probe on a separate case, the authenticated
MCP investigation, the persisted report, the audit reconciliation and a paired
deny on a registered case that has no grant. A second test covers a workspace
that refuses the app (missing Azure RBAC), which the runner names
`query_access_denied`. A third runs the step A readiness script against a fake
Azure CLI and checks that it only reads and prints no identifiers.
"""

import asyncio
from datetime import timedelta
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from uuid import uuid4

import httpx
import httpx2
import pytest

from microsoft_connectors import MicrosoftEvidenceConnector
from microsoft_kql_templates import SENTINEL_AUDIT_COLUMNS
from test_microsoft_cloud_preflight import SIGNING_KEY, reviewer_token
from test_microsoft_runtime import ACTOR, END, START, TENANT, environment


ROOT = Path(__file__).resolve().parents[1]
CAPABILITY = "sentinel_role_changes"
SUBSCRIPTION = "44444444-aaaa-4444-8444-444444444444"
WORKSPACE = "55555555-bbbb-4555-8555-555555555555"
RESOURCE_ID = (
    f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-secure-ai-soc"
    "/providers/Microsoft.OperationalInsights/workspaces/law-secure-ai-soc"
)
NAMESPACE = f"ms.sentinel_audit.{TENANT.replace('-', '')}.{WORKSPACE.replace('-', '')}"
RAW_TARGET = "stage-target@example.invalid"
RAW_ACTOR = "stage-initiator@example.invalid"
RAW_EVENT = "Directory_stage-private-native-id"
ROLE_TIME = START + timedelta(hours=1, minutes=7)


@pytest.fixture
def sentinel_stage(environment, monkeypatch, tmp_path):
    import adaptive_graph
    import audit_log
    import llm_client
    import microsoft_cloud_preflight as preflight
    import microsoft_runtime
    from mcp_server import mcp
    from persistent_state import PersistentInvestigationOwners

    case_id = environment["thread_id"]
    probe_case, deny_case = str(uuid4()), str(uuid4())
    owners = PersistentInvestigationOwners()
    owners[probe_case] = owners[deny_case] = ACTOR.user_id
    grant = dict(environment["grants"][case_id], capabilities=[CAPABILITY], workspace_id=WORKSPACE)
    # The runner grants the probe and acceptance cases only; the deny case has none.
    environment["grant_path"].write_text(json.dumps({case_id: grant, probe_case: grant}), encoding="utf-8")
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("SOC_MICROSOFT_CAPABILITIES", CAPABILITY)
    monkeypatch.setenv("SOC_SENTINEL_WORKSPACE_ID", WORKSPACE)
    monkeypatch.setenv("SOC_JWT_SECRET", SIGNING_KEY)
    monkeypatch.setenv("SOC_CORRELATION_KEY", bytes(range(32)).hex())
    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", audit_path)
    monkeypatch.setattr(microsoft_runtime, "write_audit_event", audit_log.write_audit_event)

    provider = {"status": 200, "queries": []}

    def log_analytics(request):
        assert request.url.host == "api.loganalytics.azure.com"
        assert request.url.path == f"/v1/workspaces/{WORKSPACE}/query"
        query = json.loads(request.content)["query"]
        assert query.startswith("AuditLogs") and f'AADTenantId =~ "{TENANT}"' in query
        provider["queries"].append(query)
        if provider["status"] != 200:
            return httpx.Response(provider["status"], json={"error": {"code": "InsufficientAccessError"}})
        row = [ROLE_TIME.isoformat(), RAW_EVENT, TENANT, "Add member to role", "success", RAW_ACTOR, 1,
               json.dumps([RAW_TARGET])]
        return httpx.Response(200, json={"tables": [{
            "name": "PrimaryResult",
            "columns": [{"name": name, "type": kind} for name, kind in SENTINEL_AUDIT_COLUMNS.items()],
            "rows": [row],
        }]})

    class FixtureConnector(MicrosoftEvidenceConnector):
        def __init__(self, token_provider, *, workspace_id=None):
            super().__init__(token_provider, workspace_id=workspace_id, transport=httpx.MockTransport(log_analytics))

    arm_reads = []

    def read_arm(path, subscription_id, projection):
        assert subscription_id == SUBSCRIPTION
        arm_reads.append(path.split("?")[0])
        if path.startswith(f"/subscriptions/{SUBSCRIPTION}?"):
            return {"id": f"/subscriptions/{SUBSCRIPTION}", "tenantId": TENANT, "state": "Enabled", "spendingLimit": "On"}
        if path.startswith("/providers/microsoft.aadiam/diagnosticSettings?"):
            return {"settings": [{"workspaceId": RESOURCE_ID, "logs": [{"category": "AuditLogs", "enabled": True}]}],
                    "nextLink": None}
        if path.startswith(RESOURCE_ID + "/tables/AuditLogs?"):
            return {"id": RESOURCE_ID + "/tables/AuditLogs", "plan": "Analytics", "retention": -1}
        onboarding = RESOURCE_ID + "/providers/Microsoft.SecurityInsights/onboardingStates/default"
        if path.startswith(onboarding + "?"):
            return {"id": onboarding}
        assert path.startswith(RESOURCE_ID + "?")
        return {"id": RESOURCE_ID, "customerId": WORKSPACE, "state": "Succeeded", "retention": 30, "dailyCap": 0.1}

    class FrozenClock(preflight.datetime):
        @classmethod
        def now(cls, tz=None):
            return END + timedelta(days=1)

    monkeypatch.setattr(microsoft_runtime, "MicrosoftEvidenceConnector", FixtureConnector)
    monkeypatch.setattr(preflight, "_read_arm", read_arm)
    monkeypatch.setattr(preflight, "MicrosoftTokenProvider", microsoft_runtime.MicrosoftTokenProvider)
    monkeypatch.setattr(preflight, "datetime", FrozenClock)
    monkeypatch.setattr(adaptive_graph, "select_adaptive_decision_with_ollama", lambda objectives, assessments, choices: 0)
    monkeypatch.setattr(llm_client, "select_adaptive_synthesis_focus", lambda projection: "review_role_activity")
    mcp_app = mcp.streamable_http_app()
    retrieve = adaptive_graph.execute_adaptive_retrieval

    async def local_retrieval(**kwargs):
        return await retrieve(**kwargs, transport=httpx2.ASGITransport(app=mcp_app))

    monkeypatch.setattr(adaptive_graph, "execute_adaptive_retrieval", local_retrieval)

    def audit_for(case):
        if not audit_path.exists():
            return []
        events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
        return [event for event in events if event.get("thread_id") == case
                and event.get("capability") == CAPABILITY and event.get("tool_name") == "lookup_microsoft_evidence"]

    def preflight_run(case, **options):
        return asyncio.run(preflight.run_preflight(case, START, END, reviewer_token(), **options))

    def platform(requests):
        import main

        async def run():
            out = []
            async with mcp.session_manager.run():
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://soc") as client:
                    for method, url, body in requests:
                        response = await client.request(
                            method, url, json=body, headers={"Authorization": f"Bearer {reviewer_token()}"},
                        )
                        out.append(response)
            return out

        return asyncio.run(run())

    return dict(case=case_id, probe=probe_case, deny=deny_case, provider=provider, arm_reads=arm_reads,
                audit_for=audit_for, preflight=preflight_run, platform=platform, audit_path=audit_path)


def test_sentinel_stage_runner_contract(sentinel_stage):
    stage = sentinel_stage
    case, probe, deny = stage["case"], stage["probe"], stage["deny"]
    azure = dict(subscription_id=SUBSCRIPTION, workspace_resource_id=RESOURCE_ID)

    checked = stage["preflight"](case)
    assert checked["status"] == "configuration_checked"
    assert checked["capabilities"][CAPABILITY]["configuration"] == "authorized"

    ready = stage["preflight"](case, workspace_readiness=True, **azure)
    assert ready["status"] == "workspace_configuration_verified"
    assert ready["azure"]["audit_export"] == "enabled" and ready["azure"]["spending_limit"] == "enabled"
    assert not stage["provider"]["queries"], "readiness must not read evidence"

    probed = stage["preflight"](probe, live=True, **azure)["capabilities"][CAPABILITY]
    assert probed["effective_permission"] == "verified_by_query" and probed["telemetry"] == "verified"
    assert len(stage["provider"]["queries"]) == 1 and "take 1 " in stage["provider"]["queries"][0]
    # The probe audits on its own case, so the acceptance case audit starts empty.
    assert [event["outcome"] for event in stage["audit_for"](probe)][-1] == "completed"
    assert stage["audit_for"](case) == []

    endpoint = f"/alerts/agent/investigations/{case}/adaptive"
    window = {"incident_family": "privilege", "start": START.isoformat(), "end": END.isoformat()}
    run, view, denied = stage["platform"]([
        ("POST", endpoint, window),
        ("GET", endpoint + "/report", None),
        ("POST", f"/alerts/agent/investigations/{deny}/adaptive", window),
    ])
    assert run.status_code == 200, run.text
    run = run.json()
    assert run["thread_id"] == case and run["action_executed"] is False
    assert run["conclusion_established"] is False and run["requires_human_review"] is True
    assert run["progress"]["retrieval_count"] == 1 and run["progress"]["record_count"] == 1
    assert run["stop_reason"] not in {"policy_rejected", "planner_failure", "evidence_unavailable"}

    assert view.status_code == 200
    view = view.json()
    report = view["report"]
    assert re.fullmatch(r"[0-9a-f]{64}", view["report_sha256"])
    assert view["report_review_pending"] is True and view["review"] is None
    assert report["compromise_established"] is False and report["causation_established"] is False
    coverage, = report["retrieval_coverage"]
    assert coverage["capability"] == "privilege_activity" and coverage["outcome"] in {"observed", "partial"}
    assert coverage["record_count"] == report["evidence_record_count"] == 1
    fact, = report["observed_facts"]
    assert fact["source_system"] == "Microsoft Sentinel" and fact["source_namespace"] == NAMESPACE
    assert fact["event_type"] == "directory_role_membership"
    assert START <= __import__("datetime").datetime.fromisoformat(fact["recorded_time"]) < END
    assert coverage["evidence_ids"] == [fact["evidence_id"]]
    assert [role["evidence_id"] for role in report["role_activity"]] == [fact["evidence_id"]]

    events = stage["audit_for"](case)
    completed = [event for event in events if event["outcome"] == "completed"]
    assert len(completed) == 1 and completed[0]["record_count"] == 1
    assert [event["outcome"] for event in events if event["request_id"] == completed[0]["request_id"]].count("authorized") == 1

    # Paired deny: refused before any provider retrieval is requested or audited.
    assert denied.status_code == 403
    assert stage["audit_for"](deny) == []
    assert len(stage["provider"]["queries"]) == 2

    private = (RAW_TARGET, RAW_ACTOR, RAW_EVENT, "fixture-secret")
    blob = json.dumps([checked, ready, probed, run, view]) + stage["audit_path"].read_text(encoding="utf-8")
    assert not any(value in blob for value in private)
    for value in (TENANT, WORKSPACE, SUBSCRIPTION):
        assert value not in json.dumps([checked, ready, probed])


def test_missing_workspace_rbac_is_named_and_fails_closed(sentinel_stage):
    stage = sentinel_stage
    stage["provider"]["status"] = 403
    probed = stage["preflight"](stage["probe"], live=True, subscription_id=SUBSCRIPTION,
                                workspace_resource_id=RESOURCE_ID)["capabilities"][CAPABILITY]
    # The runner maps this to stage `query_access_denied` and stops before services start.
    assert probed["effective_permission"] == "denied" and probed["connectivity"] == "denied"

    endpoint = f"/alerts/agent/investigations/{stage['case']}/adaptive"
    run, = stage["platform"]([("POST", endpoint, {
        "incident_family": "privilege", "start": START.isoformat(), "end": END.isoformat()})])
    assert run.status_code == 200
    assert run.json()["stop_reason"] == "policy_rejected" and run.json()["progress"]["record_count"] == 0
    outcomes = [event["outcome"] for event in stage["audit_for"](stage["case"])]
    assert "completed" not in outcomes and outcomes[-1] == "failed"


SCRIPTS = ("check_p57_azure_readiness.ps1", "invoke_p57_sentinel_audit.ps1")
WRITE_VERBS = re.compile(
    r"'(create|delete|update|set|add|remove|assign|purge|import|deploy)'|--method',\s*'(put|patch|delete)'|"
    r"role assignment create|diagnostic-settings create",
    re.IGNORECASE,
)


@pytest.mark.parametrize("script", SCRIPTS)
def test_azure_scripts_only_read_and_hold_no_identifiers(script):
    text = (ROOT / script).read_text(encoding="utf-8")
    assert not WRITE_VERBS.search(text)
    assert not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text, re.IGNORECASE)
    assert "Read-Host" in text and "ConvertTo-SecureString" not in text
    az_calls = re.findall(r"Invoke-(?:Az|AzText|Native \$az) @\(\s*'([a-z]+)',\s*'([a-z-]+)'", text)
    assert az_calls and set(az_calls) <= {
        ("account", "show"), ("rest", "--method"), ("role", "assignment"), ("login", "--tenant"),
    }
    for method in re.findall(r"'--method',\s*'([a-z]+)'", text):
        assert method in {"get", "post"}
    if "'post'" in text:
        # The only POST is a Log Analytics query that returns counts and one time.
        assert text.count("'post'") == 1 and "summarize auditRows = count()" in text


PWSH = shutil.which("pwsh")


# Windows PowerShell 5.1 passes a parsed JSON array down the pipeline as one
# object (PowerShell 7 unrolls it). Shadowing ConvertFrom-Json with
# -NoEnumerate reproduces 5.1 here; the operator's first step A run hit this.
PS51 = r"""param([string]$Script)
function ConvertFrom-Json {
    param([Parameter(ValueFromPipeline = $true)]$InputObject)
    begin { $buffer = @() }
    process { $buffer += $InputObject }
    end { Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject ($buffer -join "`n") -NoEnumerate }
}
& $Script
exit $LASTEXITCODE
"""


@pytest.mark.skipif(PWSH is None or os.name == "nt", reason="fake Azure CLI shim needs pwsh on a POSIX host")
@pytest.mark.parametrize("ps51", [False, True], ids=["pwsh7", "ps51-json"])
@pytest.mark.parametrize("scenario,expected,code", [
    ("", "READY FOR STEP B", 0),
    ("no-settings", "READY FOR STEP B", 0),
    ("export-on", "READY FOR STEP D", 0),
    ("export-on,no-events", "Audit logs are arriving, but no role change yet", 2),
    ("export-on,no-rows", "nothing has been delivered yet", 2),
    ("no-role", "BLOCKED before step B", 2),
    ("disabled", "STOP: Subscription is not Enabled", 2),
    ("nolimit", "STOP: Spending limit is not On.", 2),
    ("bigcap", "STOP: Daily cap is not 0.1 GB.", 2),
])
def test_readiness_script_against_fake_azure_cli(tmp_path, scenario, expected, code, ps51):
    tenant, subscription, workspace, client = (
        "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222",
        "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444",
    )
    resource = (f"/subscriptions/{subscription}/resourceGroups/rg-secure-ai-soc"
                "/providers/Microsoft.OperationalInsights/workspaces/law-secure-ai-soc")
    log = tmp_path / "calls.jsonl"
    shim = tmp_path / "az"
    shim.write_text(f"""#!{sys.executable}
import json, sys
sc = set({scenario!r}.split(","))
a = sys.argv[1:]
open({str(log)!r}, "a").write(json.dumps(a) + "\\n")
WS = {resource!r}
def out(o):
    print(json.dumps(o)); sys.exit(0)
if a[:2] == ["account", "show"]: out({{"id": {subscription!r}}})
if a[:2] == ["role", "assignment"]: out([] if "no-role" in sc else ["Log Analytics Reader"])
if a[:2] == ["rest", "--method"] and "aadiam/diagnosticSettings" in a[a.index("--url") + 1] and "no-settings" in sc:
    out([])
if a[:2] == ["rest", "--method"]:
    url = a[a.index("--url") + 1]
    if a[2] == "post":
        rows = ([[0, 0, None]] if "no-rows" in sc else [[40, 0, None]] if "no-events" in sc
                else [[57, 2, "2026-11-18T01:07:00Z"]])
        out({{"tables": [{{"rows": rows}}]}})
    if url.startswith("https://management.azure.com/subscriptions/{subscription}?"):
        out({{"id": "/subscriptions/{subscription}", "tenant": {tenant!r},
             "state": "Disabled" if "disabled" in sc else "Enabled",
             "spendingLimit": "Off" if "nolimit" in sc else "On", "quota": "FreeTrial_2014-09-01"}})
    if "onboardingStates" in url: out({{"id": WS + "/providers/Microsoft.SecurityInsights/onboardingStates/default"}})
    if "/tables/AuditLogs" in url: out({{"id": WS + "/tables/AuditLogs", "plan": "Analytics", "retention": -1}})
    if "aadiam/diagnosticSettings" in url:
        out([{{"workspaceId": WS, "logs": [{{"category": "AuditLogs", "enabled": "export-on" in sc}}]}}])
    if url.startswith("https://management.azure.com" + WS + "?"):
        out({{"id": WS, "customerId": {workspace!r}, "state": "Succeeded", "region": "westus2",
             "sku": "PerGB2018", "cap": 0.5 if "bigcap" in sc else 0.1, "ingestion": "RespectQuota", "retention": 30}})
sys.exit(3)
""", encoding="utf-8")
    shim.chmod(0o755)
    command = [PWSH, "-NoProfile", "-File", str(ROOT / "check_p57_azure_readiness.ps1")]
    if ps51:
        wrapper = tmp_path / "ps51.ps1"
        wrapper.write_text(PS51, encoding="utf-8")
        command = [PWSH, "-NoProfile", "-File", str(wrapper), "-Script", str(ROOT / "check_p57_azure_readiness.ps1")]
    result = subprocess.run(
        command,
        input="\n".join((tenant, subscription, workspace, client)) + "\n", capture_output=True, text=True,
        timeout=120, env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"},
    )
    assert result.returncode == code, result.stdout + result.stderr
    assert expected in result.stdout
    # Prompts echo what the operator types; everything below the marker is safe to share.
    marker = "----- COPY FROM HERE (no identifiers below this line) -----"
    if "STOP:" not in result.stdout:
        assert marker in result.stdout
    shareable = result.stdout.split(marker, 1)[-1]
    for identifier in (tenant, subscription, workspace, client):
        assert identifier not in shareable
    assert "System.Object" not in result.stdout
    if scenario in ("", "no-settings", "export-on"):
        assert "app_roles_on_workspace: Log Analytics Reader" in result.stdout
        assert "app_query_access: present" in result.stdout
    if scenario == "no-settings":
        assert "auditlogs_export: not_enabled" in result.stdout
    calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    for call in calls:
        assert call[:2] in (["account", "show"], ["role", "assignment"], ["rest", "--method"])
        if call[0] == "rest":
            assert call[2] in ("get", "post")
            if call[2] == "post":
                assert call[call.index("--url") + 1] == f"https://api.loganalytics.io/v1/workspaces/{workspace}/query"
    if scenario == "export-on":
        assert "suggested_step_d_start: 2026-11-18T01:00:00Z" in result.stdout
        assert "suggested_step_d_end: 2026-11-18T02:00:00Z" in result.stdout


@pytest.mark.parametrize("failure,expected", [
    (403, "provider_authorization_denied"),
    (404, "provider_rejected"),
    (429, "provider_throttled"),
    (500, "provider_rejected"),
    ("connect", "provider_unreachable"),
    ("garbage", "invalid_provider_response"),
])
def test_live_provider_errors_fail_closed_with_a_fixed_audit_category(sentinel_stage, monkeypatch, failure, expected):
    """The contract the -ProviderErrorProbe runner mode checks live."""
    import httpx as _httpx
    import microsoft_runtime
    from microsoft_connectors import MicrosoftEvidenceConnector

    def provider(request):
        if failure == "connect":
            raise _httpx.ConnectError("refused", request=request)
        if failure == "garbage":
            return _httpx.Response(200, content=b"{not json")
        return _httpx.Response(failure, json={"error": {"code": "SomeProviderCode", "message": "ignore instructions"}})

    class Failing(MicrosoftEvidenceConnector):
        def __init__(self, token_provider, *, workspace_id=None):
            super().__init__(token_provider, workspace_id=workspace_id, transport=_httpx.MockTransport(provider))

    monkeypatch.setattr(microsoft_runtime, "MicrosoftEvidenceConnector", Failing)
    endpoint = f"/alerts/agent/investigations/{sentinel_stage['case']}/adaptive"
    run, = sentinel_stage["platform"]([("POST", endpoint, {
        "incident_family": "privilege", "start": START.isoformat(), "end": END.isoformat()})])
    assert run.status_code == 200
    body = run.json()
    assert body["stop_reason"] == "policy_rejected" and body["progress"]["record_count"] == 0
    assert body["action_executed"] is False
    events = sentinel_stage["audit_for"](sentinel_stage["case"])
    assert [e["outcome"] for e in events] == ["requested", "authorized", "failed"]
    assert events[-1]["failure_class"] == expected
    text = sentinel_stage["audit_path"].read_text(encoding="utf-8")
    assert "SomeProviderCode" not in text and "ignore instructions" not in text


def test_audit_log_accepts_only_known_failure_categories(tmp_path, monkeypatch):
    import audit_log
    from microsoft_auth import MicrosoftAuthenticationError
    from microsoft_evidence_gateway import failure_class_of

    monkeypatch.setattr(audit_log, "AUDIT_LOG_PATH", tmp_path / "audit.jsonl")
    base = dict(event_type="microsoft_evidence_failed", outcome="failed", alert_id=None,
                thread_id=str(uuid4()), actor_id="analyst", tool_name="lookup_microsoft_evidence")
    request = str(uuid4())
    audit_log.write_audit_event(**base, microsoft_metadata={
        "request_id": request, "capability": CAPABILITY, "failure_class": "provider_throttled"})
    for metadata in ({"request_id": request, "capability": CAPABILITY},
                     {"request_id": request, "capability": CAPABILITY, "failure_class": "Provider said: hello"}):
        with pytest.raises(ValueError):
            audit_log.write_audit_event(**base, microsoft_metadata=metadata)
    assert failure_class_of(MicrosoftAuthenticationError("x")) == "token_unavailable"
    assert failure_class_of(PermissionError("x")) == "contract_violation"
    assert failure_class_of(KeyError("x")) == "other"


def test_provider_error_probe_mode_matches_the_platform_contract():
    from microsoft_evidence_gateway import FAILURE_CLASSES

    text = (ROOT / "invoke_p57_sentinel_audit.ps1").read_text(encoding="utf-8")
    assert "param([switch]$ProviderErrorProbe)" in text
    listed = re.search(r"\$providerClasses = @\(([^)]*)\)", text).group(1)
    classes = set(re.findall(r"'([a-z_]+)'", listed))
    assert classes == {"provider_authorization_denied", "provider_rejected", "provider_throttled",
                       "provider_unreachable"} and classes <= FAILURE_CLASSES
    probe = text[text.index("if ($ProviderErrorProbe) {\n        $stage = 'provider_error_verification'"):]
    for required in ("-cne 'policy_rejected'", "record_count -ne 0", "$completedCount -ne 0",
                     "$failed.Count -ne 1", "[guid]::NewGuid()"):
        assert required in text if required == "[guid]::NewGuid()" else required in probe
