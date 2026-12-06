# P5.7 Microsoft cloud preflight

Run the preflight from the trusted local SOC host with an existing approved lab
tenant, application, investigation and case grant. Start with configuration
validation. Run the live probes only when Microsoft access and the evidence time
window are approved for that investigation. The probes use read-only requests.


## Staged Entra Free directory role audit

Use this route after the standalone Graph directory audit check has succeeded.
The script runs the preflight in configuration-only mode and lets the
authenticated MCP connector obtain the application token for the evidence
query. The lab enables only `entra_role_changes`. It uses the existing
`AuditLog.Read.All` consent and requires no Azure CLI session or Sentinel
workspace.

1. In the Microsoft Entra admin center, open **Entra ID > Monitoring & health >
   Audit logs**. Find an existing lab event in **RoleManagement** with activity
   **Add member to role** or **Remove member from role**. Use a narrow UTC
   interval containing the event, with an exclusive upper bound. Entra ID Free
   audit retention is seven days. A successful general audit sample may have
   a different category. [Microsoft Entra retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention)
2. From a trusted PowerShell session on the SOC host, check that local Ollama
   is running with the repository's `llama3.2:1b` model. If Ollama is stopped,
   run `ollama serve` in a separate local PowerShell window first.
   Ports 8765 and 8766 must be free for the isolated SOC services.

```powershell
Set-Location -LiteralPath 'C:\Users\vdommata1\Desktop\Secure-Agentic-AI-SOC'
ollama list
& .\invoke_p57_entra_audit.ps1
```

Enter the approved tenant ID, application client ID and case interval as
ISO 8601 UTC timestamps ending in `Z`. Enter the approved application secret
at the masked prompt. Run this as the trusted local lab administrator.
The script creates an isolated case, registers its owner in the existing
SQLite ownership store and issues a short-lived reviewer token for that
isolated instance. It stores the bounded case grant and evidence state in
the local lab directory and keeps credentials in process memory.

The grant scopes the case to the approved tenant, owner, capability,
selected interval and expiry. The adaptive `privilege` request uses the
ordinary FastAPI bearer token, internal MCP token and Streamable HTTP
gateway on loopback. The platform applies the existing role audit
normalizer, privacy and injection admission, and checkpoint validation.
The authenticated report GET reopens SQLite and validates the report
against persisted evidence and its provenance. A successful probe leaves
the report pending human review.

Interpret a matching report as a provider-reported role membership
operation with the reported result. Role scope, approval, effective
privilege and compromise require separate evidence. An empty result
establishes successful query access for the interval. Use a fresh case
for a different approved interval and use only existing events.

The runner emits a JSON receipt. `verified` requires admitted role evidence,
an authorized MCP audit event, and a matching report reloaded from SQLite.
`no_matching_role_activity` indicates an authorized empty result.
`retrieval_incomplete` indicates incomplete execution. Retained state is under
`$env:LOCALAPPDATA\SecureAgenticAISOC\p57-entra-audit\<case_id>`.

The staged live investigation passed with two admitted directory role-change
records and a reconciled persisted report pending human review.
[Sanitized acceptance receipt](P57_ENTRA_ROLE_ACCEPTANCE.json)

For the staged Entra Free AuditLogs capability `sentinel_role_changes` and
the verified existing Azure workspace, use the separate workspace runbook.
[Azure Sentinel readiness](P57_AZURE_SENTINEL_READINESS.md)

## Confirm the existing Microsoft configuration

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), switch to
   the approved directory. Open **Entra ID → App registrations → All
   applications**, then select the approved SOC application. On **Overview**,
   record **Directory (tenant) ID** and **Application (client) ID**. Use the
   existing approved application credential from your secret store. Obtain any
   required credential or consent through the application owner.
2. On the app registration, open **API permissions**. Confirm the required
   **Application** permissions in the table below and that consent is granted for
   the approved tenant. For a missing approved permission, the authorized
   administrator can use **Add a permission → Microsoft Graph → Application
   permissions**, select the exact permission, then use **Grant admin consent**.
   Limit permission assignments to the source operations approved for this app.
   The client-credentials flow uses the app's effective application consent.
   [Microsoft Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference)
3. In **Entra ID → Monitoring & health**, check **Sign-in logs** and **Audit
   logs** for eligible events in the case window using the approved operator
   account. Verify the existing sign-in reporting entitlement. The case query
   for directory audits requires a role membership addition or removal.
   [Entra sign-in API](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0),
   [Entra directory audit API](https://learn.microsoft.com/en-us/graph/api/directoryaudit-list?view=graph-rest-1.0)
4. In the [Microsoft Defender portal](https://security.microsoft.com), open
   **Hunting → Advanced hunting**. Check the schema for `EmailEvents`,
   `DeviceProcessEvents`, `DeviceFileEvents`, and `DeviceNetworkEvents` in the
   existing Defender for Office 365 and Defender for Endpoint deployment.
   The portal uses your operator identity. The live preflight separately tests
   Graph hunting with the SOC application. The email capability requires
   phishing matches, and the endpoint capabilities select supported individual
   events. [Graph advanced hunting API](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0)

| Configured capability | Microsoft Graph application permission |
| --- | --- |
| `entra_signins`, `entra_role_changes` | `AuditLog.Read.All` |
| `defender_email_events`, `defender_process_events`, `defender_file_events`, `defender_network_events` | `ThreatHunting.Read.All` |
| `defender_alerts` | `SecurityAlert.Read.All` |

## Confirm the existing Azure and Sentinel workspace

1. In the [Azure portal](https://portal.azure.com), use **Directories +
   subscriptions** to select the approved directory. Under **Subscriptions**,
   open the existing approved subscription. Copy its **Subscription ID** and
   check **Status**. The Azure CLI operator needs the
   `Microsoft.Resources/subscriptions/read` permission on the nominated
   subscription and the `Microsoft.OperationalInsights/workspaces/read`
   and `Microsoft.SecurityInsights/onboardingStates/read` permissions on the
   nominated workspace. Use an existing, authorized role that permits these
   reads. [Sentinel resource permissions](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/security)
2. Under **Log Analytics workspaces**, open the approved workspace. In
   **Overview** or **Properties**, find the **Workspace ID** GUID. Copy the
   full **Resource ID** from the resource's details or **JSON View** (`id`).
   Keep these as distinct values. The diagnostics compare
   the workspace `customerId` returned through ARM with the configured
   workspace GUID. Supported resource group names use ASCII letters, digits,
   underscores, hyphens, and periods.
   [Workspace metadata API](https://learn.microsoft.com/en-us/rest/api/loganalytics/workspaces/get)
3. In the Defender portal, confirm the approved workspace under
   **System → Settings → Microsoft Sentinel → Workspaces** if the workspace
   is connected to that portal. The ARM Sentinel onboarding check targets the
   workspace's `onboardingStates/default` resource. If `sentinel_signins` is in
   scope, check the existing Microsoft Entra ID data connector and verify the
   `SigninLogs` table is populated for the approved period. The case query
   reads `SigninLogs` through Log Analytics using the SOC application.
   [Microsoft Sentinel workspace navigation](https://learn.microsoft.com/en-us/unified-secops/microsoft-sentinel-onboard)
4. In the approved Log Analytics workspace, open **Access control (IAM) →
   Role assignments** and check the SOC service principal's existing log-query
   access. Use read access scoped to the approved workspace and, where
   supported, the `SigninLogs` table. Have the authorized Azure administrator
   confirm an existing table-scoped grant using the supported Azure Monitor
   Logs access model. The operator's ARM metadata reads use Azure CLI
   authentication, so the app needs only the Graph and workspace permissions
   used by its connectors.
   [Log Analytics API authentication](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api),
   [Log Analytics table-level access](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/manage-table-access)

## Run from PowerShell

Open a dedicated PowerShell session and load the same trusted runtime
configuration used by the case. Keep the existing `SOC_JWT_SECRET`,
`SOC_CORRELATION_KEY`, and `SOC_STATE_DB_PATH` settings for that instance.
Use the default state location only if that is where the case is registered.
Use the already approved `SOC_MICROSOFT_GRANTS_FILE`. Its case entry must
match the owner, configured tenant and workspace, approved operations,
requested window and expiry. Use a short-lived reviewer API token for the case
owner in the `security_analyst` or `incident_manager` role.

```powershell
Set-Location -LiteralPath 'C:\Users\vdommata1\Desktop\Secure-Agentic-AI-SOC'

$env:SOC_MICROSOFT_CONNECTORS_ENABLED = 'true'
$env:SOC_MICROSOFT_TENANT_ID = Read-Host 'Approved directory tenant ID'
$env:SOC_MICROSOFT_CLIENT_ID = Read-Host 'Approved application client ID'
$env:SOC_SENTINEL_WORKSPACE_ID = Read-Host 'Approved Log Analytics Workspace ID GUID'
$env:SOC_MICROSOFT_GRANTS_FILE = Read-Host 'Full path to approved local case grants JSON'
$env:SOC_MICROSOFT_CAPABILITIES = Read-Host 'Approved comma-separated connector capabilities'

$p57Subscription = Read-Host 'Approved Azure subscription ID'
$p57WorkspaceResource = Read-Host 'Approved Log Analytics workspace ARM resource ID'
$p57Case = Read-Host 'Existing authorized SOC case ID'
$p57Start = Read-Host 'Approved window start in ISO 8601 UTC, for example 2026-12-05T14:00:00Z'
$p57End = Read-Host 'Approved window end in ISO 8601 UTC, for example 2026-12-05T15:00:00Z'
$p57Scope = @(
    '--case-id', $p57Case
    '--start', $p57Start
    '--end', $p57End
    '--subscription-id', $p57Subscription
    '--workspace-resource-id', $p57WorkspaceResource
)

$p57Credential = Read-Host 'Existing approved application secret value' -AsSecureString
try {
    $env:SOC_MICROSOFT_CLIENT_SECRET = ([pscredential]::new('p57-app', $p57Credential)).GetNetworkCredential().Password
    .\.venv\Scripts\python.exe .\microsoft_cloud_preflight.py @p57Scope
    $LASTEXITCODE
} finally {
    Remove-Item -LiteralPath Env:\SOC_MICROSOFT_CLIENT_SECRET -ErrorAction SilentlyContinue
    $p57Credential.Dispose()
    Remove-Variable p57Credential
}
```

Use the exact capability names from the table for Graph operations. Include
`sentinel_signins` for the approved Log Analytics sign-in query. Provide the
reviewer token at the masked prompt. Keep the secret and token out of shell
arguments and source files. For staged checks without approved Azure metadata
scope, omit both ARM arguments from `$p57Scope`. A staged live run can verify
Graph operations. The Log Analytics query requires successful ARM verification
of both the nominated subscription tenant and the workspace identity. The
full readiness status stays incomplete in a staged run. Skip the Azure CLI
sign-in and subscription selection lines for a Graph-only staged run.

After configuration checks confirm the requested scope, sign in to Azure CLI
with the approved operator and explicitly request the live probes. Use a window
of at most 24 hours contained within the current grant. Enter the owner token
again if prompted.

```powershell
az login --tenant $env:SOC_MICROSOFT_TENANT_ID --only-show-errors --output none
if ($LASTEXITCODE -ne 0) { throw 'Azure CLI sign-in failed' }
az account set --subscription $p57Subscription --only-show-errors
if ($LASTEXITCODE -ne 0) { throw 'Azure CLI subscription selection failed' }

$p57Credential = Read-Host 'Existing approved application secret value' -AsSecureString
try {
    $env:SOC_MICROSOFT_CLIENT_SECRET = ([pscredential]::new('p57-app', $p57Credential)).GetNetworkCredential().Password
    .\.venv\Scripts\python.exe .\microsoft_cloud_preflight.py @p57Scope --live
    $LASTEXITCODE
} finally {
    Remove-Item -LiteralPath Env:\SOC_MICROSOFT_CLIENT_SECRET -ErrorAction SilentlyContinue
    $p57Credential.Dispose()
    Remove-Variable p57Credential
}
```

## Interpret the output

| Layer | What a positive result establishes |
| --- | --- |
| Configuration | The local connector is enabled for the operation and the signed owner token and active grant authorize the requested tenant, workspace and window. |
| ARM metadata | The Azure CLI operator verified the approved subscription, workspace and Sentinel onboarding resource. The returned tenant and workspace identity match the authorized SOC configuration. |
| Authenticated connectivity | A successful token exchange authenticates the app for an audience. An accepted fixed query separately verifies effective permission for that operation, including when the returned set is empty. Inspect the portal for the exact consented roles. |
| Live telemetry | At least one in-window row passed the normal evidence admission checks for that capability. Each live evidence probe is capped at one row. |

`empty` means an accepted query returned zero matching rows in the approved
window. `partial` indicates capped or incomplete coverage, which is expected
when the one-row probe returns a sample. Review the fixed filters, existing
connector health and retention before drawing conclusions from an empty
result. A denied, unavailable or rejected operation remains unverified.
Record the sanitized status, keeping provider rows, credentials and tokens
in their approved locations.

| Summary status | Exit code | Meaning |
| --- | ---: | --- |
| `configuration_checked` | 0 | Local configuration and scope checked. |
| `live_verified` | 0 | All three ARM checks verified and all seven required live probes admitted a row. An optional Defender alert probe may return zero rows. |
| `live_incomplete` | 1 | At least one live check remains outstanding. Per-operation results show which checks completed. |
| `blocked` | 2 | The preflight could not authorize or validate the local request. |
