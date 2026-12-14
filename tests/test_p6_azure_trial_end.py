"""P6 task 1: the end-of-trial check only reads and reports what is left in Azure and Entra ID."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "check_p6_azure_trial_end.ps1"
PWSH = shutil.which("pwsh")
MARKER = "----- COPY FROM HERE (no identifiers below this line) -----"
TENANT, SUBSCRIPTION, CLIENT = ("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222",
                                "44444444-4444-4444-8444-444444444444")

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


def test_script_only_reads_and_holds_no_identifiers():
    text = SCRIPT.read_text(encoding="utf-8")
    assert not re.search(r"'(create|delete|update|set|add|remove|assign|purge|import|deploy|reset)'", text, re.I)
    assert not re.search(r"--method',\s*'(put|patch|delete|post)'", text, re.I)
    assert not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text, re.I)
    calls = set(re.findall(r"Invoke-Az(?:List|Text)? @\(\s*'([a-z]+)',\s*'([a-z-]+)'", text))
    assert calls == {("account", "show"), ("rest", "--method"), ("ad", "app"), ("role", "assignment")}
    assert "'ad', 'app', 'list'" in text and "'role', 'assignment', 'list'" in text
    assert "passwordCredentials[].endDateTime" in text and "secretText" not in text


def test_guide_lists_every_item_the_check_reports():
    guide = (ROOT / "docs" / "P6_AZURE_TRIAL_END.md").read_text(encoding="utf-8")
    for item in ("soc-auditlogs-to-law", "Client secrets", "rg-secure-ai-soc", "App registrations",
                 "soc_secrets.py delete SOC_MICROSOFT_CLIENT_SECRET", "NEXT: CLEAN", "2027-01-04"):
        assert item in guide


def run(tmp_path, scenario, ps51):
    log = tmp_path / "calls.jsonl"
    shim = tmp_path / "az"
    shim.write_text(f"""#!{sys.executable}
import json, sys
sc = set({scenario!r}.split(","))
a = sys.argv[1:]
open({str(log)!r}, "a").write(json.dumps(a) + "\\n")
def out(o):
    print(json.dumps(o)); sys.exit(0)
def fail():
    sys.exit(1)
if a[:2] == ["account", "show"]: out({{"id": "x"}})
if a[:3] == ["ad", "app", "list"]:
    if "app-unreadable" in sc: fail()
    out([] if "clean" in sc else [{{"secrets": ["2027-06-01T00:00:00Z"], "certificates": 0}}])
if a[:3] == ["role", "assignment", "list"]: out([] if "clean" in sc else ["Log Analytics Reader"])
if a[:2] == ["rest", "--method"]:
    url = a[a.index("--url") + 1]
    if url.endswith("subscriptions/{SUBSCRIPTION}?api-version=2022-12-01"):
        out({{"state": "Disabled" if "disabled" in sc else "Enabled",
             "spendingLimit": "Off" if "nolimit" in sc else "On", "quota": "FreeTrial_2014-09-01"}})
    if "/resources?" in url:
        if "clean" in sc: fail()
        out(["Microsoft.OperationalInsights/workspaces", "Microsoft.OperationsManagement/solutions"])
    if "/resourcegroups/rg-secure-ai-soc?" in url:
        if "clean" in sc: fail()
        out({{"state": "Succeeded"}})
    if "aadiam/diagnosticSettings" in url: out([] if "clean" in sc else ["soc-auditlogs-to-law"])
fail()
""", encoding="utf-8")
    shim.chmod(0o755)
    command = [PWSH, "-NoProfile", "-File", str(SCRIPT)]
    if ps51:
        wrapper = tmp_path / "ps51.ps1"
        wrapper.write_text(PS51, encoding="utf-8")
        command = [PWSH, "-NoProfile", "-File", str(wrapper), "-Script", str(SCRIPT)]
    result = subprocess.run(command, input="\n".join((TENANT, SUBSCRIPTION, CLIENT)) + "\n", capture_output=True,
                            text=True, timeout=120,
                            env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"})
    calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    return result, calls


@pytest.mark.skipif(PWSH is None or os.name == "nt", reason="fake Azure CLI shim needs pwsh on a POSIX host")
@pytest.mark.parametrize("ps51", [False, True], ids=["pwsh7", "ps51-json"])
@pytest.mark.parametrize("scenario,code,expected,absent", [
    ("", 2, ["NEXT: NOT CLEAN YET", "app_client_secrets: 1", "latest_secret_expires: 2027-06-01",
             "entra_diagnostic_setting: present", "app_roles: Log Analytics Reader",
             "resources_left: microsoft.operationalinsights/workspaces, microsoft.operationsmanagement/solutions",
             "STILL THERE: SOC app registration still exists with 1 client secret(s)."], ["CLEAN."]),
    ("clean", 0, ["NEXT: CLEAN.", "resource_group: removed_or_not_readable", "entra_diagnostic_setting: removed",
                  "app_registration: removed", "app_roles: none"], ["STILL THERE"]),
    ("clean,disabled", 0, ["subscription: disabled", "NEXT: CLEAN."], ["STILL THERE"]),
    ("clean,app-unreadable", 2, ["app_registration: unverified", "COULD NOT CHECK: app registration",
                                 "some items could not be checked"], ["NEXT: CLEAN."]),
    ("nolimit", 2, ["STILL THERE: Spending limit is not On"], ["NEXT: CLEAN."]),
])
def test_trial_end_check_against_fake_azure_cli(tmp_path, scenario, code, expected, absent, ps51):
    result, calls = run(tmp_path, scenario, ps51)
    assert result.returncode == code, result.stdout + result.stderr
    assert MARKER in result.stdout
    shareable = result.stdout.split(MARKER, 1)[1]
    for text in expected:
        assert text in shareable, text
    for text in absent:
        assert text not in shareable, text
    for identifier in (TENANT, SUBSCRIPTION, CLIENT):
        assert identifier not in shareable
    assert "System.Object" not in result.stdout
    for call in calls:
        assert call[:2] in (["account", "show"], ["rest", "--method"], ["ad", "app"], ["role", "assignment"])
        if call[0] == "rest":
            assert call[2] == "get"
        if call[0] in ("ad", "role"):
            assert call[2] == "list"
