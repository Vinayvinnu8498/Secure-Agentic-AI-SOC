# P5.7 step A: read-only check of the EXISTING Azure resources.
# Run from a trusted Windows lab operator session:
#   & .\check_p57_azure_readiness.ps1
# Re-run it after step B and step C to see when step D can start.
#
# It only reads. It creates, changes and deletes nothing, and it prints no
# tenant, subscription, workspace or application identifiers.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ResourceGroup = 'rg-secure-ai-soc'
$WorkspaceName = 'law-secure-ai-soc'
$ExpectedRegion = 'westus2'
$ExpectedDailyCapGb = [decimal]0.1
$RoleOperations = @('Add member to role', 'Remove member from role')
# Built-in roles whose read actions include Log Analytics workspace queries.
$QueryRoles = @(
    'Log Analytics Reader', 'Log Analytics Contributor', 'Reader', 'Contributor', 'Owner',
    'Monitoring Reader', 'Monitoring Contributor', 'Microsoft Sentinel Reader',
    'Microsoft Sentinel Responder', 'Microsoft Sentinel Contributor'
)
$BroadRoles = @('Owner', 'Contributor', 'Reader', 'Log Analytics Contributor', 'Monitoring Contributor', 'Microsoft Sentinel Contributor')

$results = [ordered]@{}
$stops = New-Object System.Collections.Generic.List[string]

function Read-ApprovedGuid([string]$Prompt) {
    $text = (Read-Host $Prompt).Trim()
    $value = [guid]::Empty
    if (-not [guid]::TryParse($text, [ref]$value) -or $value -eq [guid]::Empty) {
        throw "Not a valid ID: $Prompt"
    }
    return $value.ToString()
}

# Windows PowerShell 5.1 turns native stderr into terminating errors under
# 'Stop'. Native calls run under 'Continue' and are judged by exit code only.
function Invoke-AzText([string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & az @Arguments 2>$null
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) { return $null }
    return ($output | Out-String).Trim()
}

function Invoke-Az([string[]]$Arguments) {
    $text = Invoke-AzText $Arguments
    if (-not $text) { return $null }
    try { return ($text | ConvertFrom-Json) } catch { return $null }
}

# Returns @() for an empty JSON list and $null only when the call failed.
# Windows PowerShell 5.1 passes a parsed JSON array down the pipeline as ONE
# object, and a function returning an empty array returns $null; both are
# handled by unrolling through ForEach-Object and wrapping with the comma operator.
function Invoke-AzList([string[]]$Arguments) {
    $text = Invoke-AzText $Arguments
    if ($null -eq $text -or $text -eq '') { return $null }
    try { $parsed = $text | ConvertFrom-Json } catch { return $null }
    $items = @($parsed | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    return ,$items
}

# PowerShell 7 turns ISO strings in JSON into DateTime values; 5.1 keeps text.
function ConvertTo-UtcTime($Value) {
    if ($Value -is [DateTime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) { $Value = [DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc) }
        return [DateTimeOffset]::new($Value.ToUniversalTime())
    }
    return [DateTimeOffset]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal)
}

function Get-Arm([string]$Path, [string]$ApiVersion, [string]$Projection) {
    return Invoke-Az @(
        'rest', '--method', 'get', '--resource', 'https://management.azure.com/',
        '--subscription', $script:Subscription,
        '--url', "https://management.azure.com${Path}?api-version=${ApiVersion}",
        '--query', $Projection, '--output', 'json', '--only-show-errors'
    )
}

try {
    if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
        $cli = Join-Path $env:ProgramFiles 'Microsoft SDKs\Azure\CLI2\wbin\az.cmd'
        if (-not (Test-Path -LiteralPath $cli -PathType Leaf)) { throw 'Azure CLI is not installed.' }
        $env:Path = "$(Split-Path -Parent $cli);$env:Path"
    }

    'P5.7 step A: read-only Azure check. Nothing will be created or changed.'
    $Tenant = Read-ApprovedGuid 'Directory (tenant) ID'
    $script:Subscription = Read-ApprovedGuid 'Free Trial subscription ID'
    $WorkspaceId = Read-ApprovedGuid 'Log Analytics Workspace ID (from the workspace Overview page)'
    $ClientId = Read-ApprovedGuid 'SOC app Application (client) ID'

    if ($null -eq (Invoke-Az @('account', 'show', '--subscription', $script:Subscription, '--output', 'json', '--only-show-errors'))) {
        'Sign in to Azure in the browser window that opens...'
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & az login --tenant $Tenant --only-show-errors --output none 2>$null
        $loginCode = $LASTEXITCODE
        $ErrorActionPreference = $previous
        if ($loginCode -ne 0) { throw 'Azure sign-in failed.' }
    }

    # 1. Subscription, offer and spending protection.
    $subscriptionPath = "/subscriptions/$script:Subscription"
    $sub = Get-Arm $subscriptionPath '2022-12-01' '{id:id,tenant:tenantId,state:state,spendingLimit:subscriptionPolicies.spendingLimit,quota:subscriptionPolicies.quotaId}'
    if ($null -eq $sub -or $sub.id -ne $subscriptionPath -or $sub.tenant -ne $Tenant) {
        $results.subscription = 'not_found_or_wrong_directory'
        $stops.Add('Subscription could not be read in this directory.')
    } else {
        $results.subscription = "$($sub.state)".ToLowerInvariant()
        if ($sub.state -ne 'Enabled') { $stops.Add('Subscription is not Enabled (credit may be used up or expired).') }
        $results.spending_limit = if ($sub.spendingLimit -eq 'On') { 'on' } else { "$($sub.spendingLimit)".ToLowerInvariant() }
        if ($sub.spendingLimit -ne 'On') { $stops.Add('Spending limit is not On.') }
        $results.offer = if ("$($sub.quota)" -like 'FreeTrial*') { 'free_trial' } else { 'not_free_trial' }
    }

    # 2. Existing workspace.
    $workspaceResource = "$subscriptionPath/resourceGroups/$ResourceGroup/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName"
    $ws = $null
    if ($stops.Count -eq 0) {
        $ws = Get-Arm $workspaceResource '2023-09-01' '{id:id,customerId:properties.customerId,state:properties.provisioningState,region:location,sku:properties.sku.name,cap:properties.workspaceCapping.dailyQuotaGb,ingestion:properties.workspaceCapping.dataIngestionStatus,retention:properties.retentionInDays}'
    }
    if ($stops.Count -gt 0) {
        $results.workspace = 'not_checked'
    } elseif ($null -eq $ws -or $ws.id -ne $workspaceResource -or $ws.customerId -ne $WorkspaceId) {
        $results.workspace = 'not_found_or_id_mismatch'
        $stops.Add('Workspace law-secure-ai-soc was not found, or the Workspace ID does not match it.')
    } else {
        $results.workspace = "$($ws.state)".ToLowerInvariant()
        $results.region = $ws.region
        $results.pricing_tier = $ws.sku
        $results.daily_cap_gb = $ws.cap
        $results.ingestion_status = $ws.ingestion
        $results.retention_days = $ws.retention
        if ($ws.state -ne 'Succeeded') { $stops.Add('Workspace is not in Succeeded state.') }
        if ($ws.region -ne $ExpectedRegion) { $stops.Add('Workspace region is not westus2.') }
        if ($null -eq $ws.cap -or [decimal]$ws.cap -ne $ExpectedDailyCapGb) { $stops.Add('Daily cap is not 0.1 GB.') }
    }

    if ($stops.Count -eq 0) {
        # 3. Sentinel onboarding on the workspace.
        $sentinelPath = "$workspaceResource/providers/Microsoft.SecurityInsights/onboardingStates/default"
        $sentinel = Get-Arm $sentinelPath '2025-09-01' '{id:id}'
        $results.sentinel_onboarding = if ($sentinel -and $sentinel.id -eq $sentinelPath) { 'verified' } else { 'unverified' }

        # 4. Entra diagnostic export to THIS workspace.
        $settings = Invoke-AzList @(
            'rest', '--method', 'get', '--resource', 'https://management.azure.com/',
            '--subscription', $script:Subscription,
            '--url', 'https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview',
            '--query', 'value[].properties.{workspaceId:workspaceId,logs:logs[].{category:category,enabled:enabled}}',
            '--output', 'json', '--only-show-errors'
        )
        if ($null -eq $settings) {
            $results.auditlogs_export = 'unverified'
            $results.signinlogs_export = 'unverified'
        } else {
            $enabled = @($settings | Where-Object { "$($_.workspaceId)" -ieq $workspaceResource } |
                ForEach-Object { $_.logs } | ForEach-Object { $_ } |
                Where-Object { $_.enabled -eq $true } | ForEach-Object { "$($_.category)" })
            $results.auditlogs_export = if ('AuditLogs' -in $enabled) { 'enabled' } else { 'not_enabled' }
            $results.signinlogs_export = if ('SignInLogs' -in $enabled) { 'enabled' } else { 'not_enabled' }
        }

        # 5. AuditLogs table plan and retention.
        $tablePath = "$workspaceResource/tables/AuditLogs"
        $table = Get-Arm $tablePath '2022-10-01' '{id:id,plan:properties.plan,retention:properties.retentionInDays}'
        if ($table -and $table.id -eq $tablePath) {
            $results.auditlogs_table_plan = $table.plan
            if ($table.plan -ne 'Analytics') { $stops.Add('AuditLogs table is not on the Analytics plan.') }
        } else {
            $results.auditlogs_table_plan = 'unverified'
        }

        # 6. Does the SOC app have a role that can query this workspace?
        $roles = Invoke-AzList @(
            'role', 'assignment', 'list', '--assignee', $ClientId, '--scope', $workspaceResource,
            '--include-inherited', '--subscription', $script:Subscription,
            '--query', '[].roleDefinitionName', '--output', 'json', '--only-show-errors'
        )
        if ($null -eq $roles) {
            $results.app_query_access = 'unverified'
        } else {
            $names = @($roles | ForEach-Object { "$_" } | Where-Object { $_ } | Sort-Object -Unique)
            $granting = @($names | Where-Object { $_ -in $QueryRoles })
            $results.app_roles_on_workspace = if ($names.Count) { $names -join ', ' } else { 'none' }
            if ($granting.Count) {
                $results.app_query_access = 'present'
                if (@($granting | Where-Object { $_ -notin $BroadRoles }).Count -eq 0) {
                    $results.app_least_privilege = 'broader_than_needed'
                } else {
                    $results.app_least_privilege = 'ok'
                }
            } elseif ($names.Count) {
                $results.app_query_access = 'custom_role_check_in_portal'
            } else {
                $results.app_query_access = 'missing'
            }
        }

        # 7. Only when export is on: have role-change events actually arrived?
        #    Returns two counts and one time. No rows or identifiers are read.
        if ($results.auditlogs_export -eq 'enabled') {
            $operations = ($RoleOperations | ForEach-Object { '"' + $_ + '"' }) -join ', '
            $kql = "AuditLogs | where TimeGenerated > ago(7d) | where AADTenantId =~ `"$Tenant`" " +
                "| summarize auditRows = count(), roleEvents = countif(OperationName in ($operations)), " +
                "latestRole = maxif(ActivityDateTime, OperationName in ($operations))"
            $bodyFile = [IO.Path]::GetTempFileName()
            try {
                [IO.File]::WriteAllText($bodyFile, (@{ query = $kql } | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
                $answer = Invoke-Az @(
                    'rest', '--method', 'post', '--resource', 'https://api.loganalytics.io',
                    '--url', "https://api.loganalytics.io/v1/workspaces/$WorkspaceId/query",
                    '--headers', 'Content-Type=application/json', '--body', "@$bodyFile",
                    '--output', 'json', '--only-show-errors'
                )
            } finally {
                Remove-Item -LiteralPath $bodyFile -ErrorAction SilentlyContinue
            }
            $row = $null
            if ($answer -and $answer.tables) { $row = @($answer.tables)[0].rows | Select-Object -First 1 }
            if ($null -eq $row) {
                $results.ingested_role_events_7d = 'unverified'
            } else {
                $results.ingested_audit_rows_7d = [long]$row[0]
                $results.ingested_role_events_7d = [long]$row[1]
                if ([long]$row[1] -gt 0 -and $row[2]) {
                    $latest = ConvertTo-UtcTime $row[2]
                    $now = [DateTimeOffset]::UtcNow
                    $start = [DateTimeOffset]::new($latest.Year, $latest.Month, $latest.Day, $latest.Hour, 0, 0, [TimeSpan]::Zero)
                    $end = $start.AddHours(1)
                    if ($end -gt $now) { $end = [DateTimeOffset]::new($now.Year, $now.Month, $now.Day, $now.Hour, $now.Minute, 0, [TimeSpan]::Zero) }
                    if ($end -le $latest) { $end = $latest.AddMinutes(1) }
                    $results.latest_role_event_utc = $latest.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
                    $results.suggested_step_d_start = $start.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
                    $results.suggested_step_d_end = $end.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
                }
            }
        }
    }

    ''
    '----- COPY FROM HERE (no identifiers below this line) -----'
    foreach ($key in $results.Keys) { '{0}: {1}' -f $key, $results[$key] }
    ''
    if ($stops.Count) {
        foreach ($stop in $stops) { "STOP: $stop" }
        'NEXT: Do not continue. Send this output to Claude.'
        exit 2
    }
    if ($results.app_query_access -eq 'missing') {
        'NEXT: BLOCKED before step B. The SOC app has no role that can query the workspace.'
        '      Adding one is a permission change and needs your approval. Send this output to Claude.'
        exit 2
    }
    if ($results.app_query_access -ne 'present') {
        'NEXT: Check the SOC app role in the portal (guide section A3), then send this output to Claude.'
        exit 2
    }
    if ($results.auditlogs_export -eq 'not_enabled') {
        'NEXT: READY FOR STEP B. Step B starts billed ingestion and needs your explicit approval.'
        exit 0
    }
    if ($results.auditlogs_export -ne 'enabled') {
        'NEXT: Export status could not be read. Check it in the Entra admin center (guide section A2).'
        exit 2
    }
    if ($results.ingested_role_events_7d -is [long] -and $results.ingested_role_events_7d -gt 0) {
        'NEXT: READY FOR STEP D. Use the suggested start and end above.'
        exit 0
    }
    if ($results.ingested_audit_rows_7d -is [long] -and $results.ingested_audit_rows_7d -gt 0) {
        'NEXT: WAIT. Audit logs are arriving, but no role change yet. If your role change (step C) was made'
        '      before the first logs arrived, it was not exported: make a fresh one, then run this in 30-60 minutes.'
    } else {
        'NEXT: WAIT. Export is on but nothing has been delivered yet (a new export can take 1-2 hours).'
        '      Do not repeat step C yet. Run this again in 30-60 minutes.'
    }
    exit 2
} catch {
    "ERROR: $($_.Exception.Message)"
    'NEXT: Send this output to Claude.'
    exit 1
}
