# P5.7 Azure Log Analytics and Microsoft Sentinel readiness

> For the operator walkthrough, see [P57_AZURE_STEP_BY_STEP.md](P57_AZURE_STEP_BY_STEP.md).
> It wraps the blocks below in `check_p57_azure_readiness.ps1` (step A) and
> `invoke_p57_sentinel_audit.ps1` (step D), and adds a check of the SOC app's
> workspace role before any billed export.

This stage uses the existing Azure subscription, resource group
`rg-secure-ai-soc`, and workspace `law-secure-ai-soc` in `westus2`. The
expected daily ingestion cap is 0.1 GB. The `sentinel_role_changes`
capability queries existing Entra role membership events from the workspace's
`AuditLogs` Analytics table. Entra ID Free is eligible for directory audit
export. Microsoft requires Entra ID P1 or P2 to ingest `SigninLogs` through
the native Sentinel connector. The accepted Graph directory audit probe
establishes the Graph evidence path. Each Azure gate below requires its own
verification. [Microsoft Entra connector prerequisites](https://learn.microsoft.com/en-us/azure/sentinel/connect-azure-active-directory)

The live ARM metadata checks matched the subscription tenant to the Azure CLI
operator directory and verified the enabled subscription with spending limit
`On`, the named workspace in `westus2`
with provisioning state `Succeeded`, ingestion cap 0.1 GB and ingestion
status `RespectQuota`, the Sentinel onboarding resource, and the
`AuditLogs` Analytics table definition. The live tenant diagnostic settings
showed no enabled `AuditLogs` or `SignInLogs` export to this workspace.
Matching audit row availability remains unverified. The approved application
credential and case were unavailable in the verification session. The live
application query and authenticated investigation acceptance remain pending.

## Check the existing subscription and workspace

1. In the Azure portal, select the approved Entra directory. Open **Cost
   Management + Billing > Subscriptions**, select the existing Free Trial
   subscription, and inspect its **Overview** and current credit balance.
   Confirm that the subscription is active, credits remain, and spending
   protection is enabled. Leave the spending limit on. Pause if the
   subscription is disabled or billing protection is unverified. A subscription
   budget or alert provides notifications. A workspace daily cap can be
   exceeded during ingestion, and Azure can bill for the excess. The
   subscription spending limit is tied to the credit balance and some
   separately billed services fall outside it. [Azure spending limit](https://learn.microsoft.com/en-us/azure/cost-management-billing/manage/spending-limit),
   [Budget alerts](https://learn.microsoft.com/en-us/azure/cost-management-billing/costs/tutorial-acm-create-budgets),
   [Workspace daily cap](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/daily-cap)
2. Open **Log Analytics workspaces > law-secure-ai-soc** in
   `rg-secure-ai-soc`. Copy the **Workspace ID** GUID from **Overview** or
   **Properties**. In **Usage and estimated costs**, confirm the existing
   pricing tier and the 0.1 GB cap. In **Tables**, inspect the `AuditLogs`
   plan and Analytics retention. Use an existing **Analytics** table, whose
   interactive query price is included in the plan, and a sample inside that
   retention. Basic and Auxiliary queries can incur charges per GB scanned.
   [Workspace metadata](https://learn.microsoft.com/en-us/rest/api/loganalytics/workspaces/get?view=rest-loganalytics-2023-09-01),
   [Table plan pricing](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-platform-logs)
3. In the Microsoft Defender portal, check **System > Settings > Microsoft
   Sentinel > Workspaces** for the existing connection. If it is already
   connected, check the approved workspace under **Setup & configuration >
   Data management > Data & connectors > Connectors**. Inspect the existing
   Microsoft Entra ID connector in read-only mode. Log Analytics can query an
   existing `AuditLogs` table independently of the Sentinel onboarding status.
   Onboarding can start a time-limited trial, and ingestion, retention, and
   other features can generate charges. [Workspace navigation](https://learn.microsoft.com/en-us/unified-secops/microsoft-sentinel-onboard),
   [Data connector navigation](https://learn.microsoft.com/en-us/azure/sentinel/configure-data-connector),
   [Microsoft Sentinel billing](https://learn.microsoft.com/en-us/azure/sentinel/billing)
4. In the Entra admin center, open **Entra ID > Monitoring & health >
   Diagnostic settings**. Inspect whether an existing setting sends the
   **AuditLogs** category to the exact subscription and workspace above.
   If the export or Sentinel onboarding is absent, record that status.
   Creating either is outside this read-only stage and requires explicit
   cost authorization. If an export is later approved, the precise Entra
   configuration is **Diagnostic settings > Add diagnostic setting >
   AuditLogs > Send to Log Analytics workspace**, with the existing
   subscription and `law-secure-ai-soc` as the destination. Saving that
   setting starts ongoing export and can generate ingestion charges.
   [Microsoft Entra diagnostic settings](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-integrate-activity-logs-with-azure-monitor-logs)

## Verify the existing resources from PowerShell

Use an authorized Azure CLI operator session. These commands perform only
ARM metadata reads after sign-in, including a check of the current spending
limit. The operator needs subscription read access and read access to the
selected workspace, Sentinel onboarding state, and table metadata. Keep
that access separate from the SOC application's log-query identity.

```powershell
if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
    $p57AzureCli = Join-Path $env:ProgramFiles 'Microsoft SDKs\Azure\CLI2\wbin\az.cmd'
    if (-not (Test-Path -LiteralPath $p57AzureCli -PathType Leaf)) { throw 'Azure CLI is unavailable.' }
    $env:Path = "$(Split-Path -Parent $p57AzureCli);$env:Path"
}
$p57Tenant = ([guid](Read-Host 'Approved directory tenant ID')).ToString()
$p57Subscription = ([guid](Read-Host 'Existing Azure free subscription ID')).ToString()
az account show --subscription $p57Subscription --only-show-errors --output none 2>$null
if ($LASTEXITCODE -ne 0) {
    az login --tenant $p57Tenant --only-show-errors --output none
    if ($LASTEXITCODE -ne 0) { throw 'Azure operator sign-in failed.' }
}

function Get-P57ArmMetadata {
    param([string]$ResourcePath, [string]$ApiVersion, [string]$Projection)
    $response = az rest --method get --resource 'https://management.azure.com/' `
        --subscription $p57Subscription `
        --url "https://management.azure.com${ResourcePath}?api-version=${ApiVersion}" `
        --query $Projection --output json --only-show-errors 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Azure read unavailable at the requested scope.' }
    ($response | Out-String) | ConvertFrom-Json
}

$p57SubscriptionPath = "/subscriptions/$p57Subscription"
$p57SubscriptionState = Get-P57ArmMetadata $p57SubscriptionPath '2022-12-01' `
    '{id:id,tenant:tenantId,state:state,spendingLimit:subscriptionPolicies.spendingLimit}'
if ($p57SubscriptionState.id -ne $p57SubscriptionPath -or
    $p57SubscriptionState.tenant -ne $p57Tenant -or
    $p57SubscriptionState.state -ne 'Enabled' -or
    $p57SubscriptionState.spendingLimit -ne 'On') {
    throw 'Approved subscription, tenant or spending protection could not be verified.'
}
'Subscription, tenant and spending protection verified'
```

Run the next block for the named existing workspace. The exact ARM resource
path is built from the approved subscription and fixed workspace names.

```powershell
$p57WorkspaceId = ([guid](Read-Host 'Approved Log Analytics Workspace ID GUID')).ToString()
$p57WorkspaceResource = "$p57SubscriptionPath/resourceGroups/rg-secure-ai-soc/providers/Microsoft.OperationalInsights/workspaces/law-secure-ai-soc"
$p57Workspace = Get-P57ArmMetadata $p57WorkspaceResource '2023-09-01' `
    '{id:id,customerId:properties.customerId,state:properties.provisioningState,region:location,sku:properties.sku.name,dailyCapGb:properties.workspaceCapping.dailyQuotaGb,ingestionStatus:properties.workspaceCapping.dataIngestionStatus,retentionDays:properties.retentionInDays}'
if ($p57Workspace.id -ne $p57WorkspaceResource -or
    $p57Workspace.customerId -ne $p57WorkspaceId -or
    $p57Workspace.state -ne 'Succeeded' -or $p57Workspace.region -ne 'westus2' -or
    [decimal]$p57Workspace.dailyCapGb -ne [decimal]0.1 -or -not $p57Workspace.sku) {
    throw 'Approved workspace identity, state, region, pricing tier or daily cap could not be verified.'
}
'Workspace verified. SKU {0}. Daily cap {1} GB. Ingestion status {2}.' -f $p57Workspace.sku, $p57Workspace.dailyCapGb, $p57Workspace.ingestionStatus

$p57SentinelPath = "$p57WorkspaceResource/providers/Microsoft.SecurityInsights/onboardingStates/default"
try {
    $p57Sentinel = Get-P57ArmMetadata $p57SentinelPath '2025-09-01' '{id:id}'
    if ($p57Sentinel.id -ne $p57SentinelPath) { throw 'Unexpected Sentinel resource scope.' }
    'Existing Sentinel onboarding verified'
} catch {
    'Sentinel onboarding unverified. Check the existing workspace in the Defender portal.'
}

try {
    $p57Settings = Get-P57ArmMetadata '/providers/microsoft.aadiam/diagnosticSettings' '2017-04-01-preview' `
        'value[].properties.{workspaceId:workspaceId,logs:logs[].{category:category,enabled:enabled}}'
    $p57EnabledCategories = @($p57Settings | Where-Object { $_.workspaceId -ieq $p57WorkspaceResource } |
        ForEach-Object { $_.logs } | Where-Object { $_.enabled -eq $true } |
        ForEach-Object { $_.category })
    'AuditLogs export enabled for this workspace: {0}' -f ('AuditLogs' -in $p57EnabledCategories)
    'SignInLogs export enabled for this workspace: {0}' -f ('SignInLogs' -in $p57EnabledCategories)
} catch {
    'Entra export settings unverified. Check the existing settings in the Entra admin center.'
}

$p57TablePath = "$p57WorkspaceResource/tables/AuditLogs"
$p57Table = Get-P57ArmMetadata $p57TablePath '2022-10-01' `
    '{id:id,plan:properties.plan,analyticsRetentionDays:properties.retentionInDays}'
$p57RetentionDays = [int]$p57Table.analyticsRetentionDays
if ($p57RetentionDays -eq -1) { $p57RetentionDays = [int]$p57Workspace.retentionDays }
if ($p57Table.id -ne $p57TablePath -or $p57Table.plan -ne 'Analytics' -or
    $p57RetentionDays -lt 1) {
    throw 'Existing AuditLogs Analytics table and retention could not be verified.'
}
'Existing AuditLogs Analytics table metadata verified'
```

An ARM read failure leaves onboarding unverified. Table metadata establishes
the table definition and plan. The data-plane probe verifies the application's
query permission and matching sample availability.
[Subscription REST schema](https://learn.microsoft.com/en-us/rest/api/resources/subscriptions/get?view=rest-resources-2022-12-01),
[Sentinel onboarding state API](https://learn.microsoft.com/en-us/rest/api/securityinsights/sentinel-onboarding-states/get?view=rest-securityinsights-2025-09-01),
[Table metadata API](https://learn.microsoft.com/en-us/rest/api/loganalytics/tables/get?view=rest-loganalytics-2022-10-01),
[AuditLogs schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)

## Configuration-only workspace readiness

Use `--workspace-readiness` for a read-only dependency check before a separate
data-plane probe. The mode requires the existing local Microsoft connector
configuration, a signed case owner, and an active `sentinel_role_changes` grant
covering the nominated workspace and interval. It uses the operator's existing
Azure CLI session to verify the subscription tenant, workspace identity and
Sentinel scope before reading applicable source metadata. It does not obtain
Microsoft Graph or Log Analytics data-plane tokens or read evidence rows.

```powershell
.\.venv\Scripts\python.exe -m microsoft_cloud_preflight --workspace-readiness `
    --case-id $p57CaseId --start $p57Start --end $p57End `
    --subscription-id $p57Subscription --workspace-resource-id $p57WorkspaceResource
```

The check reports exact-destination `AuditLogs` export, the Analytics table
plan, whether the sample interval fits current retention, the subscription
spending limit, and whether a finite positive workspace daily cap exists. It
does not follow an unverified diagnostic settings page URL. A wrong export
destination, incomplete response, mismatched resource ID, or unknown plan
leaves the relevant check incomplete. The tool exposes fixed statuses and
omits identifiers, provider payloads, table rows and billing figures.
[Microsoft Entra diagnostic settings](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-diagnostic-settings)
[Log Analytics retention settings](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-retention-configure)

`workspace_configuration_verified` establishes configuration readiness only.
An explicit and separately authorized live case probe still has to establish
app query access and admit a matching record. The earlier live metadata check
found no enabled export for this workspace. This implementation's acceptance
uses fixtures and did not recheck the live tenant, change Azure configuration,
or provision resources. Approval for any export and ingestion costs remains a
separate dependency. The read-only check cannot establish billing exposure.

## Conditional data-plane probe

On the approved workspace, open **Access control (IAM) > Check access**.
Resolve the SOC app's service principal from **Entra ID > Enterprise
applications**, using its application ID to confirm the match. Verify its
existing effective log-query access scoped to this workspace and the
`AuditLogs` table. The documented table-scoped custom role pattern uses
`Microsoft.OperationalInsights/workspaces/read`,
`Microsoft.OperationalInsights/workspaces/query/read`, and
`Microsoft.OperationalInsights/workspaces/query/AuditLogs/read`.
Check inherited assignments as well. If the assignment is missing, ask the
authorized Azure administrator to review a workspace-scoped table-read
assignment before continuing. The application's Graph `AuditLog.Read.All`
consent covers Graph directory logs. The Log Analytics workspace uses Azure
RBAC for the query.
[Log Analytics workspace and table access](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/manage-access#custom-role-examples),
[Log Analytics API authentication](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api)

Use a fresh registered SOC case owned by the signed reviewer. Have the local
administrator add a short-lived grant to the approved grant file with
`owner_id` matching that case, `tenant_id` set to the directory ID,
`workspace_id` set to the workspace GUID, `capabilities` set to
`["sentinel_role_changes"]`, a narrow approved `start` and `end` inside
Analytics retention, and an `expires_at` after the planned probe. Use UTC
ISO 8601 timestamps and a window no longer than 24 hours. Choose an existing
role membership addition or removal in the approved interval. Load the existing
SOC state path, signing secret and correlation key for that case in a
dedicated PowerShell session. Proceed only after approval for the existing
sample window.

```powershell
Set-Location -LiteralPath 'C:\Users\vdommata1\Desktop\Secure-Agentic-AI-SOC'
$env:SOC_MICROSOFT_CONNECTORS_ENABLED = 'true'
$env:SOC_MICROSOFT_TENANT_ID = $p57Tenant
$env:SOC_MICROSOFT_CLIENT_ID = ([guid](Read-Host 'Approved application client ID')).ToString()
$env:SOC_SENTINEL_WORKSPACE_ID = $p57WorkspaceId
$env:SOC_MICROSOFT_CAPABILITIES = 'sentinel_role_changes'
$env:SOC_MICROSOFT_GRANTS_FILE = Read-Host 'Approved local grant file path'
$p57Case = Read-Host 'Fresh authorized AuditLogs-only case ID'
$p57Start = Read-Host 'Approved inclusive start in UTC ISO 8601 ending in Z'
$p57End = Read-Host 'Approved exclusive end in UTC ISO 8601 ending in Z'
$p57UtcPattern = '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$'
if ($p57Start -cnotmatch $p57UtcPattern -or $p57End -cnotmatch $p57UtcPattern) {
    throw 'Expected UTC ISO 8601 timestamps ending in Z.'
}
$p57StartTime = [DateTimeOffset]::Parse($p57Start, [Globalization.CultureInfo]::InvariantCulture)
$p57EndTime = [DateTimeOffset]::Parse($p57End, [Globalization.CultureInfo]::InvariantCulture)
$p57Now = [DateTimeOffset]::UtcNow
if ($p57StartTime -lt $p57Now.AddDays(-$p57RetentionDays) -or
    $p57EndTime -gt $p57Now -or $p57EndTime -le $p57StartTime -or
    ($p57EndTime - $p57StartTime).TotalHours -gt 24) {
    throw 'The approved window must be within Analytics retention and at most 24 hours.'
}
$p57Scope = @(
    '--case-id', $p57Case, '--start', $p57Start, '--end', $p57End,
    '--subscription-id', $p57Subscription, '--workspace-resource-id', $p57WorkspaceResource
)
$p57Credential = Read-Host 'Existing approved application secret value' -AsSecureString
try {
    $env:SOC_MICROSOFT_CLIENT_SECRET = ([pscredential]::new('p57-app', $p57Credential)).GetNetworkCredential().Password
    .\.venv\Scripts\python.exe .\microsoft_cloud_preflight.py @p57Scope
    if ($LASTEXITCODE -ne 0) { throw 'Local AuditLogs case configuration was blocked.' }
    if ((Read-Host 'Type PROBE to run the approved bounded AuditLogs query') -ceq 'PROBE') {
        .\.venv\Scripts\python.exe .\microsoft_cloud_preflight.py @p57Scope --live
    }
} finally {
    Remove-Item -LiteralPath Env:\SOC_MICROSOFT_CLIENT_SECRET -ErrorAction SilentlyContinue
    $p57Credential.Dispose()
    Remove-Variable p57Credential
}
```

Enter the case owner's reviewer token at the masked prompt. The live probe
queries at most one evidence row and prints sanitized status and counts.
In the receipt, inspect `azure.subscription`, `azure.workspace`,
`azure.sentinel_onboarding`, and `capabilities.sentinel_role_changes`. A
`verified` telemetry result means at least one row passed evidence admission.
An `empty` result confirms effective query access and leaves telemetry
availability open. The overall `live_incomplete` status and exit code 1
are expected for an audit-only case because other cloud capabilities are
outside this stage.

For platform acceptance, use the same authorized case window with the
trusted local SOC API on port 8765 and its authenticated MCP gateway. Both
services must use the case's approved state, signing and correlation keys,
grant file, and Microsoft configuration. Run from the repository while the
services are already running. Enter the existing case owner's reviewer JWT
at the masked prompt. The commands perform the adaptive investigation, then
reload the persisted report through the authenticated API and reconcile the
MCP authorization and completion audit events. The receipt emits counts
and check results.

```powershell
Add-Type -AssemblyName System.Net.Http
$p57Case = ([guid]$p57Case).ToString()
$p57Endpoint = "http://127.0.0.1:8765/alerts/agent/investigations/$p57Case/adaptive"
$p57RequestBody = @{ incident_family = 'privilege'; reasoning_policy = 'selective'; start = $p57Start; end = $p57End } |
    ConvertTo-Json -Compress
$p57Jwt = Read-Host 'Existing SOC case owner reviewer token' -AsSecureString
$p57Handler = [System.Net.Http.HttpClientHandler]::new()
$p57Handler.UseProxy = $false
$p57Handler.AllowAutoRedirect = $false
$p57Http = [System.Net.Http.HttpClient]::new($p57Handler)
$p57Http.Timeout = [TimeSpan]::FromMinutes(3)
$p57Body = [System.Net.Http.StringContent]::new($p57RequestBody, [Text.Encoding]::UTF8, 'application/json')
$p57Response = $null
try {
    $p57Http.DefaultRequestHeaders.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new(
        'Bearer', ([pscredential]::new('p57-owner', $p57Jwt)).GetNetworkCredential().Password
    )
    $p57Response = $p57Http.PostAsync($p57Endpoint, $p57Body).GetAwaiter().GetResult()
    if (-not $p57Response.IsSuccessStatusCode) { throw 'Adaptive investigation request failed.' }
    $p57Run = $p57Response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
    $p57Response.Dispose()
    $p57Response = $p57Http.GetAsync("$p57Endpoint/report").GetAwaiter().GetResult()
    if (-not $p57Response.IsSuccessStatusCode) { throw 'Persisted report request failed.' }
    $p57View = $p57Response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
} finally {
    if ($p57Response) { $p57Response.Dispose() }
    $p57Body.Dispose()
    $p57Http.Dispose()
    $p57Jwt.Dispose()
}

$p57Report = $p57View.report
$p57Facts = @($p57Report.observed_facts)
$p57Roles = @($p57Report.role_activity)
$p57Coverage = @($p57Report.retrieval_coverage)
$p57Count = $p57Report.evidence_record_count
$p57Namespace = 'ms.sentinel_audit.{0}.{1}' -f ([guid]$p57Tenant).ToString('N'), ([guid]$p57WorkspaceId).ToString('N')
if ($p57Run.thread_id -cne $p57Case -or $p57View.thread_id -cne $p57Case -or
    $p57Report.investigation_id -cne $p57Case -or $p57View.report_sha256 -cnotmatch '^[a-f0-9]{64}$' -or
    $p57Run.action_executed -ne $false -or $p57View.action_executed -ne $false -or
    $p57Report.causation_established -ne $false -or $p57Report.compromise_established -ne $false -or
    $p57View.report_review_pending -ne $true -or $null -ne $p57View.review -or
    $p57Count -lt 1 -or $p57Count -ne $p57Run.progress.record_count -or $p57Run.progress.retrieval_count -ne 1 -or
    $p57Coverage.Count -ne 1 -or $p57Coverage[0].capability -cne 'privilege_activity' -or
    $p57Coverage[0].outcome -cnotin @('observed', 'partial') -or $p57Coverage[0].record_count -ne $p57Count -or
    $p57Facts.Count -ne $p57Count -or $p57Roles.Count -ne $p57Count -or
    @($p57Coverage[0].evidence_ids).Count -ne $p57Count) {
    throw 'The run and persisted role report did not satisfy the evidence and review gates.'
}
foreach ($p57Fact in $p57Facts) {
    $p57ObservedAt = [DateTimeOffset]::Parse($p57Fact.recorded_time, [Globalization.CultureInfo]::InvariantCulture)
    if ($p57Fact.source_system -cne 'Microsoft Sentinel' -or $p57Fact.source_namespace -cne $p57Namespace -or
        $p57Fact.event_type -cne 'directory_role_membership' -or
        $p57ObservedAt -lt $p57StartTime -or $p57ObservedAt -ge $p57EndTime -or
        $p57Fact.evidence_id -cnotin $p57Coverage[0].evidence_ids -or
        @($p57Roles | Where-Object { $_.evidence_id -ceq $p57Fact.evidence_id }).Count -ne 1) {
        throw 'Persisted evidence provenance, window or citation did not reconcile.'
    }
}
$p57Audit = @(Get-Content -LiteralPath .\logs\audit.jsonl -Tail 2000 | ForEach-Object {
    try { $_ | ConvertFrom-Json -ErrorAction Stop } catch {}
} | Where-Object {
    $_.thread_id -ceq $p57Case -and $_.capability -ceq 'sentinel_role_changes' -and
    $_.tool_name -ceq 'lookup_microsoft_evidence'
})
$p57Completed = @($p57Audit | Where-Object { $_.outcome -ceq 'completed' })
if ($p57Completed.Count -ne 1 -or $p57Completed[0].record_count -ne $p57Count -or
    @($p57Audit | Where-Object {
        $_.outcome -ceq 'authorized' -and $_.request_id -ceq $p57Completed[0].request_id
    }).Count -ne 1) {
    throw 'Authenticated MCP audit did not reconcile.'
}
[ordered]@{
    status = 'verified'; record_count = $p57Count; truncated = [bool]$p57Coverage[0].truncated
    authenticated_mcp = $true; evidence_provenance = $true; persisted_report = $true
    grounded_citations = $true; review_pending = $true; action_executed = $false
} | ConvertTo-Json -Compress
```

A provider-reported membership operation supports its reported outcome.
Effective privilege, authorization of the change and compromise each
require separate evidence.
[SOC preflight runbook](P57_MICROSOFT_PREFLIGHT.md)
