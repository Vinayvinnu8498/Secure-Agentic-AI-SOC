# P5.7 step D: live Sentinel AuditLogs acceptance through the real platform.
# Run from a trusted Windows lab operator session, from the repository folder:
#   & .\invoke_p57_sentinel_audit.ps1
#
# Reads only. It changes no Azure or Entra configuration. It mirrors the
# accepted Entra runner (invoke_p57_entra_audit.ps1) and adds:
#   - ARM workspace readiness (existing workspace, export, table, spending limit)
#   - a bounded one-row query-access probe on a separate probe case
#   - the full authenticated MCP investigation on the acceptance case
#   - a paired deny: a registered case with no grant must be refused with no
#     provider retrieval audited.
#
# -ProviderErrorProbe: live provider-error evidence instead. Uses the real app
# credentials against a freshly generated workspace ID that cannot exist, so
# Microsoft returns a genuine error. Passes only if no evidence is admitted, the
# run stops as policy_rejected, and the audit shows exactly one provider
# failure category and no completed retrieval. Needs no Azure CLI sign-in.
#   & .\invoke_p57_sentinel_audit.ps1 -ProviderErrorProbe
[CmdletBinding()]
param([switch]$ProviderErrorProbe)

$ErrorActionPreference = 'Stop'
$stage = 'local_setup'
$diagnostics = $null
$apiProcess = $null
$mcpProcess = $null
$apiWorker = $null
$mcpWorker = $null
$apiPidFile = $null
$mcpPidFile = $null
$http = $null
$credential = $null
$reviewerToken = $null
$caseId = $null
$exitCode = 1
$locationPushed = $false
$capability = 'sentinel_role_changes'
$resourceGroup = 'rg-secure-ai-soc'
$workspaceName = 'law-secure-ai-soc'
$netstatPath = Join-Path $env:SystemRoot 'System32\netstat.exe'
$taskkillPath = Join-Path $env:SystemRoot 'System32\taskkill.exe'
$savedEnvironment = @{}
$environmentNames = @(
    'SOC_STATE_DB_PATH', 'SOC_MICROSOFT_GRANTS_FILE', 'SOC_MICROSOFT_CONNECTORS_ENABLED',
    'SOC_MICROSOFT_TENANT_ID', 'SOC_MICROSOFT_CLIENT_ID', 'SOC_MICROSOFT_CLIENT_SECRET',
    'SOC_MICROSOFT_CAPABILITIES', 'SOC_SENTINEL_WORKSPACE_ID', 'SOC_JWT_SECRET',
    'SOC_CORRELATION_KEY', 'SOC_PREFLIGHT_REVIEWER_TOKEN', 'NO_PROXY'
)

function Test-LoopbackPort([int]$Port) {
    $socket = [System.Net.Sockets.TcpClient]::new()
    try {
        $socket.Connect('127.0.0.1', $Port)
        return $true
    } catch [System.Net.Sockets.SocketException] {
        return $false
    } finally {
        $socket.Dispose()
    }
}

function Get-LabWorker([string]$PidFile) {
    if (-not $PidFile -or -not (Test-Path -LiteralPath $PidFile -PathType Leaf)) { return }
    $pidText = [IO.File]::ReadAllText($PidFile)
    if ($pidText -cnotmatch '^[1-9][0-9]{0,9}$') { return }
    $worker = Get-Process -Id ([int]$pidText) -ErrorAction SilentlyContinue
    if ($worker) {
        [void]$worker.Handle
        return $worker
    }
}

function Test-LabListener($Worker, [int]$Port) {
    if (-not $Worker -or $Worker.HasExited) { return $false }
    $pattern = '^\s*TCP\s+127\.0\.0\.1:{0}\s+0\.0\.0\.0:0\s+\S+\s+{1}\s*$' -f $Port, $Worker.Id
    return [bool](& $netstatPath -ano -p TCP 2>$null | Select-String -Pattern $pattern -Quiet)
}

function Wait-LoopbackService($Process, [string]$PidFile, [int]$Port) {
    $deadline = [DateTimeOffset]::UtcNow.AddSeconds(60)
    while ([DateTimeOffset]::UtcNow -lt $deadline) {
        $worker = Get-LabWorker $PidFile
        if (Test-LabListener $worker $Port) { return $worker }
        if ($Process.HasExited) { break }
        Start-Sleep -Milliseconds 250
    }
    throw 'Local service did not start.'
}

function ConvertFrom-ApprovedUtc([string]$Text) {
    if ($Text -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$') {
        throw 'Invalid UTC timestamp.'
    }
    return [DateTimeOffset]::Parse(
        $Text, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AdjustToUniversal
    )
}

# Native tools run under 'Continue' so Windows PowerShell 5.1 does not turn
# stderr text into a terminating error. Results are judged by exit code/JSON.
function Invoke-Native([string]$File, [string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $File @Arguments 2>$null
        return [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($output | Out-String).Trim() }
    } finally {
        $ErrorActionPreference = $previous
    }
}

function Invoke-Preflight([string[]]$Arguments) {
    $result = Invoke-Native $python (@('.\microsoft_cloud_preflight.py') + $Arguments)
    if (-not $result.Text) { throw 'Preflight produced no result.' }
    return ($result.Text | ConvertFrom-Json)
}

function Send-CaseRequest([string]$Method, [string]$Uri, [string]$Body) {
    $request = [System.Net.Http.HttpRequestMessage]::new(
        [System.Net.Http.HttpMethod]::new($Method), $Uri
    )
    try {
        $request.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $reviewerToken)
        if ($Body) {
            $request.Content = [System.Net.Http.StringContent]::new($Body, [Text.Encoding]::UTF8, 'application/json')
        }
        $response = $http.SendAsync($request).GetAwaiter().GetResult()
        try {
            return [pscustomobject]@{
                Status = [int]$response.StatusCode
                Text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            }
        } finally {
            $response.Dispose()
        }
    } finally {
        $request.Dispose()
    }
}

function Invoke-CaseApi([string]$Method, [string]$Uri, [string]$Body) {
    $response = Send-CaseRequest $Method $Uri $Body
    if ($response.Status -ne 200) { throw 'Case API request was rejected.' }
    return ($response.Text | ConvertFrom-Json)
}

function Get-CaseAudit([string]$Case) {
    $auditLog = Join-Path $PSScriptRoot 'logs\audit.jsonl'
    if (-not (Test-Path -LiteralPath $auditLog -PathType Leaf)) { return @() }
    return @(Get-Content -LiteralPath $auditLog -Tail 4000 | ForEach-Object {
        try { $_ | ConvertFrom-Json } catch { }
    } | Where-Object {
        $_.PSObject.Properties['capability'] -and $_.thread_id -ceq $Case -and
        $_.capability -ceq $capability -and $_.tool_name -ceq 'lookup_microsoft_evidence'
    })
}

try {
    foreach ($name in $environmentNames) {
        $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    }
    $python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Existing Python environment required.' }
    if ((Test-LoopbackPort 8765) -or (Test-LoopbackPort 8766)) {
        $stage = 'local_port_conflict'
        throw 'SOC ports must be free. Stop the SOC API and MCP windows first.'
    }
    if (-not (Test-LoopbackPort 11434)) {
        $stage = 'local_ollama_unavailable'
        throw 'Local Ollama is required.'
    }
    if (-not $ProviderErrorProbe) {
        if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
            $cli = Join-Path $env:ProgramFiles 'Microsoft SDKs\Azure\CLI2\wbin\az.cmd'
            if (-not (Test-Path -LiteralPath $cli -PathType Leaf)) {
                $stage = 'azure_cli_unavailable'
                throw 'Azure CLI is required for the read-only workspace checks.'
            }
            $env:Path = "$(Split-Path -Parent $cli);$env:Path"
        }
        $az = (Get-Command az).Source
    }
    Push-Location -LiteralPath $PSScriptRoot
    $locationPushed = $true

    $stage = 'authorized_scope'
    $tenant = [guid]::Parse((Read-Host 'Directory (tenant) ID').Trim())
    $client = [guid]::Parse((Read-Host 'SOC app Application (client) ID').Trim())
    if ($ProviderErrorProbe) {
        # A brand-new random ID: no workspace exists for it, in any tenant.
        $workspace = [guid]::NewGuid()
        $subscription = [guid]::NewGuid()
        $now = [DateTimeOffset]::UtcNow
        $end = [DateTimeOffset]::new($now.Year, $now.Month, $now.Day, $now.Hour, $now.Minute, 0, [TimeSpan]::Zero).AddMinutes(-1)
        $start = $end.AddHours(-1)
    } else {
        $subscription = [guid]::Parse((Read-Host 'Free Trial subscription ID').Trim())
        $workspace = [guid]::Parse((Read-Host 'Log Analytics Workspace ID').Trim())
        $start = ConvertFrom-ApprovedUtc (Read-Host 'UTC start from step A (suggested_step_d_start), e.g. 2026-12-10T18:00:00Z')
        $end = ConvertFrom-ApprovedUtc (Read-Host 'UTC end from step A (suggested_step_d_end), e.g. 2026-12-10T19:00:00Z')
    }
    if (@($tenant, $client, $subscription, $workspace) -contains [guid]::Empty) { throw 'Invalid scope.' }
    $now = [DateTimeOffset]::UtcNow
    if ($end -le $start -or ($end - $start).TotalHours -gt 24 -or $end -gt $now -or $start -lt $now.AddDays(-30)) {
        throw 'The window must end in the past, last at most 24 hours and start within the last 30 days.'
    }
    $startUtc = $start.UtcDateTime.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $endUtc = $end.UtcDateTime.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $workspaceResource = "/subscriptions/$subscription/resourceGroups/$resourceGroup/providers/Microsoft.OperationalInsights/workspaces/$workspaceName"
    if ((Read-Host 'Type AUTHORIZE to register local lab cases and run the read-only Sentinel audit') -cne 'AUTHORIZE') {
        throw 'Local operator authorization required.'
    }

    $stage = 'azure_sign_in'
    if (-not $ProviderErrorProbe -and (Invoke-Native $az @('account', 'show', '--subscription', "$subscription", '--output', 'none', '--only-show-errors')).Code -ne 0) {
        'Sign in to Azure in the browser window that opens...'
        if ((Invoke-Native $az @('login', '--tenant', "$tenant", '--output', 'none', '--only-show-errors')).Code -ne 0) {
            throw 'Azure operator sign-in failed.'
        }
    }

    $stage = 'case_registration'
    $caseId = [guid]::NewGuid().ToString()
    $probeCase = [guid]::NewGuid().ToString()
    $denyCase = [guid]::NewGuid().ToString()
    $owner = 'p57-lab-owner-' + $caseId.Replace('-', '').Substring(0, 12)
    $caseDirectory = Join-Path $env:LOCALAPPDATA "SecureAgenticAISOC\p57-sentinel-audit\$caseId"
    [void](New-Item -Path $caseDirectory -ItemType Directory)
    $env:SOC_STATE_DB_PATH = Join-Path $caseDirectory 'investigations.sqlite3'
    $env:SOC_MICROSOFT_GRANTS_FILE = Join-Path $caseDirectory 'grants.json'
    $env:SOC_MICROSOFT_TENANT_ID = $tenant.ToString()
    $env:SOC_MICROSOFT_CLIENT_ID = $client.ToString()
    $env:SOC_SENTINEL_WORKSPACE_ID = $workspace.ToString()
    $env:SOC_MICROSOFT_CAPABILITIES = $capability
    $env:SOC_MICROSOFT_CONNECTORS_ENABLED = 'true'
    Remove-Item Env:\SOC_MICROSOFT_CLIENT_SECRET, Env:\SOC_PREFLIGHT_REVIEWER_TOKEN -ErrorAction SilentlyContinue
    $env:NO_PROXY = '127.0.0.1,localhost'
    $env:SOC_JWT_SECRET = (& $python -c 'import secrets; print(secrets.token_urlsafe(48))' 2>$null)
    if ($LASTEXITCODE -ne 0 -or $env:SOC_JWT_SECRET -cnotmatch '^[A-Za-z0-9_-]{64}$') { throw 'Local key setup failed.' }
    $env:SOC_CORRELATION_KEY = (& $python -c 'import secrets; print(secrets.token_hex(32))' 2>$null)
    if ($LASTEXITCODE -ne 0 -or $env:SOC_CORRELATION_KEY -cnotmatch '^[0-9a-f]{64}$') { throw 'Local key setup failed.' }

    # Trusted operator step: the probe and acceptance cases get short-lived
    # grants for this workspace; the deny case is registered with no grant.
    $expires = [DateTimeOffset]::UtcNow.AddMinutes(30).UtcDateTime.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $grant = @{}
    foreach ($grantedCase in @($probeCase, $caseId)) {
        $grant[$grantedCase] = @{
            owner_id = $owner
            tenant_id = $tenant.ToString()
            workspace_id = $workspace.ToString()
            capabilities = @($capability)
            start = $startUtc
            end = $endUtc
            expires_at = $expires
        }
    }
    [IO.File]::WriteAllText(
        $env:SOC_MICROSOFT_GRANTS_FILE, ($grant | ConvertTo-Json -Depth 4),
        [Text.UTF8Encoding]::new($false)
    )
    $register = @'
import os
import sys
import time
import jwt
from auth import JWT_ALGORITHM, JWT_AUDIENCE, JWT_ISSUER
from persistent_state import PersistentInvestigationOwners

owner = sys.argv[1]
owners = PersistentInvestigationOwners()
for case_id in sys.argv[2:]:
    owners[case_id] = owner
now = int(time.time())
claims = {"sub": owner, "role": "security_analyst", "aud": JWT_AUDIENCE,
          "iss": JWT_ISSUER, "iat": now, "nbf": now, "exp": now + 1800}
print(jwt.encode(claims, os.environ["SOC_JWT_SECRET"], algorithm=JWT_ALGORITHM))
'@
    $reviewerToken = ($register | & $python - $owner $probeCase $caseId $denyCase 2>$null | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $reviewerToken -cnotmatch '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$') {
        throw 'Local case registration failed.'
    }
    $credential = Read-Host 'Existing approved SOC app client secret value' -AsSecureString
    $env:SOC_MICROSOFT_CLIENT_SECRET = ([pscredential]::new('p57-sentinel', $credential)).GetNetworkCredential().Password

    $scope = @('--start', $startUtc, '--end', $endUtc)
    $azureScope = @('--subscription-id', $subscription.ToString(), '--workspace-resource-id', $workspaceResource)
    $env:SOC_PREFLIGHT_REVIEWER_TOKEN = $reviewerToken
    try {
        $stage = 'configuration_preflight'
        $checked = Invoke-Preflight (@('--case-id', $caseId) + $scope)
        if ($checked.status -cne 'configuration_checked' -or
            $checked.capabilities.$capability.configuration -cne 'authorized') {
            $diagnostics = $checked.configuration
            throw 'Local Sentinel grant was blocked.'
        }

        if (-not $ProviderErrorProbe) {
        $stage = 'workspace_readiness'
        $ready = Invoke-Preflight (@('--case-id', $caseId) + $scope + $azureScope + @('--workspace-readiness'))
        if ($ready.status -cne 'workspace_configuration_verified') {
            $diagnostics = $ready.azure
            throw 'Existing workspace configuration did not verify.'
        }

        # One-row probe on its own case, so the acceptance case audit stays clean.
        $stage = 'query_access_probe'
        $probe = Invoke-Preflight (@('--case-id', $probeCase) + $scope + $azureScope + @('--live'))
        $probed = $probe.capabilities.$capability
        $diagnostics = [ordered]@{
            log_analytics = $probe.connectivity.log_analytics
            connectivity = $probed.connectivity
            effective_permission = $probed.effective_permission
            telemetry = $probed.telemetry
        }
        if ($probed.effective_permission -cne 'verified_by_query') {
            $stage = if ($probed.connectivity -ceq 'clock_skew') { 'clock_skew' } else { 'query_access_denied' }
            throw 'The SOC app could not query the workspace.'
        }
        if ($probed.telemetry -ceq 'empty') {
            $stage = 'no_matching_role_activity'
            throw 'Query access works, but no role change is in this window yet.'
        }
        if ($probed.telemetry -cne 'verified') { throw 'Probe evidence was not admitted.' }
        $diagnostics = $null
        }
    } finally {
        Remove-Item Env:\SOC_PREFLIGHT_REVIEWER_TOKEN -ErrorAction SilentlyContinue
    }

    $stage = 'local_services'
    # The Windows venv launcher can start a separate Python process. Record the
    # actual worker PID before Uvicorn starts and require it to own the listener.
    $mcpPidFile = Join-Path $caseDirectory 'p57-mcp.pid'
    $apiPidFile = Join-Path $caseDirectory 'p57-api.pid'
    $mcpCommand = "import os; from pathlib import Path; Path(os.environ['SOC_STATE_DB_PATH']).with_name('p57-mcp.pid').write_text(str(os.getpid()), encoding='ascii'); import uvicorn; uvicorn.run('mcp_server:mcp.streamable_http_app', factory=True, host='127.0.0.1', port=8766, access_log=False, log_level='critical')"
    $apiCommand = "import os; from pathlib import Path; Path(os.environ['SOC_STATE_DB_PATH']).with_name('p57-api.pid').write_text(str(os.getpid()), encoding='ascii'); import uvicorn; uvicorn.run('main:app', host='127.0.0.1', port=8765, access_log=False, log_level='critical')"
    $mcpProcess = Start-Process -FilePath $python -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -ArgumentList @(
        '-c', ('"{0}"' -f $mcpCommand)
    )
    $mcpWorker = Wait-LoopbackService $mcpProcess $mcpPidFile 8766
    $apiProcess = Start-Process -FilePath $python -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -ArgumentList @(
        '-c', ('"{0}"' -f $apiCommand)
    )
    $apiWorker = Wait-LoopbackService $apiProcess $apiPidFile 8765
    Add-Type -AssemblyName System.Net.Http
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $http = [System.Net.Http.HttpClient]::new($handler)
    $http.Timeout = [TimeSpan]::FromMinutes(3)

    $stage = 'adaptive_execution'
    $base = 'http://127.0.0.1:8765/alerts/agent/investigations'
    $endpoint = "$base/$caseId/adaptive"
    $body = @{incident_family='privilege'; start=$startUtc; end=$endUtc} | ConvertTo-Json -Compress
    if (-not (Test-LabListener $apiWorker 8765) -or -not (Test-LabListener $mcpWorker 8766)) {
        throw 'Local service ownership changed.'
    }
    $run = Invoke-CaseApi 'POST' $endpoint $body
    if ($run.thread_id -cne $caseId -or $run.action_executed -ne $false -or
        $run.conclusion_established -ne $false -or $run.requires_human_review -ne $true) {
        throw 'Invalid execution result.'
    }
    if ($ProviderErrorProbe) {
        $stage = 'provider_error_verification'
        $auditEvents = Get-CaseAudit $caseId
        $failed = @($auditEvents | Where-Object { $_.outcome -ceq 'failed' })
        $completedCount = @($auditEvents | Where-Object { $_.outcome -ceq 'completed' }).Count
        $providerClasses = @('provider_authorization_denied', 'provider_rejected', 'provider_throttled', 'provider_unreachable')
        $failureClass = $null
        if ($failed.Count -ge 1) { $failureClass = $failed[$failed.Count - 1].failure_class }
        $diagnostics = [ordered]@{
            stop_reason = $run.stop_reason; record_count = $run.progress.record_count
            failed_events = $failed.Count; completed_events = $completedCount; failure_class = $failureClass
        }
        if ($run.stop_reason -cne 'policy_rejected' -or $run.progress.record_count -ne 0 -or
            $run.progress.retrieval_count -ne 1 -or $completedCount -ne 0 -or $failed.Count -ne 1 -or
            $failureClass -cnotin $providerClasses) {
            throw 'The provider error was not handled as a closed failure.'
        }
        $receipt = [ordered]@{
            case_id = $caseId
            verification = 'live_provider_error_fail_closed'
            capability = $capability
            acquisition_kind = 'live_query'
            source_system = 'Microsoft Sentinel'
            target = 'nonexistent_workspace_random_id'
            failure_class = $failureClass
            stop_reason = $run.stop_reason
            records_admitted = 0
            completed_retrievals = 0
            failed_retrievals = 1
            authenticated_mcp = $true
            authorized_case_grant = $true
            human_review_pending = $true
            conclusion_established = $false
            action_executed = $false
        }
        $receiptJson = $receipt | ConvertTo-Json -Depth 4
        [IO.File]::WriteAllText((Join-Path $caseDirectory 'provider-error-receipt.json'), $receiptJson, [Text.UTF8Encoding]::new($false))
        $diagnostics = $null
        $stage = 'verified'
        $receiptJson
        $exitCode = 0
    } else {
    if ($run.progress.retrieval_count -ne 1 -or
        $run.stop_reason -cin @('policy_rejected', 'planner_failure', 'evidence_unavailable')) {
        $stage = 'retrieval_incomplete'
        $diagnostics = [ordered]@{ stop_reason = $run.stop_reason }
        throw 'Evidence was not retrieved.'
    }

    $stage = 'persisted_report_verification'
    # This authenticated route reopens SQLite and reconciles the grounded report.
    if (-not (Test-LabListener $apiWorker 8765)) { throw 'Local service ownership changed.' }
    $view = Invoke-CaseApi 'GET' "$endpoint/report" ''
    $report = $view.report
    if ($view.thread_id -cne $caseId -or $report.investigation_id -cne $caseId -or
        $view.report_sha256 -cnotmatch '^[0-9a-f]{64}$' -or $view.action_executed -ne $false -or
        $view.conclusion_established -ne $false -or $view.requires_human_review -ne $true -or
        $report.compromise_established -ne $false -or $report.causation_established -ne $false -or
        $report.evidence_record_count -ne $run.progress.record_count) {
        throw 'Persisted report did not reconcile.'
    }
    $coverage = @($report.retrieval_coverage)
    if ($coverage.Count -ne 1 -or $coverage[0].capability -cne 'privilege_activity' -or
        $coverage[0].record_count -ne $report.evidence_record_count) {
        throw 'Invalid role evidence coverage.'
    }
    if ($report.evidence_record_count -lt 1 -or $coverage[0].outcome -cnotin @('observed', 'partial') -or
        $view.report_review_pending -ne $true -or $null -ne $view.review) {
        throw 'The role investigation is not ready for human review.'
    }
    $namespace = 'ms.sentinel_audit.{0}.{1}' -f $tenant.ToString('N'), $workspace.ToString('N')
    $facts = @($report.observed_facts)
    $roles = @($report.role_activity)
    $citations = @($coverage[0].evidence_ids)
    if ($facts.Count -ne $report.evidence_record_count -or $roles.Count -ne $facts.Count -or
        $citations.Count -ne $facts.Count) {
        throw 'Role citation counts do not reconcile.'
    }
    foreach ($fact in $facts) {
        $recordedAt = [DateTimeOffset]::Parse($fact.recorded_time, [Globalization.CultureInfo]::InvariantCulture)
        if ($fact.event_type -cne 'directory_role_membership' -or $fact.source_system -cne 'Microsoft Sentinel' -or
            $fact.source_namespace -cne $namespace -or $recordedAt -lt $start -or $recordedAt -ge $end -or
            $fact.evidence_id -cnotin $citations -or
            @($roles | Where-Object { $_.evidence_id -ceq $fact.evidence_id }).Count -ne 1) {
            throw 'Role evidence provenance or citation failed.'
        }
    }

    $stage = 'mcp_audit_verification'
    $auditEvents = Get-CaseAudit $caseId
    $completed = @($auditEvents | Where-Object { $_.outcome -ceq 'completed' })
    if ($completed.Count -ne 1 -or $completed[0].record_count -ne $facts.Count -or
        @($auditEvents | Where-Object { $_.request_id -ceq $completed[0].request_id -and $_.outcome -ceq 'authorized' }).Count -ne 1) {
        throw 'Authenticated MCP retrieval audit did not reconcile.'
    }

    # Paired deny: same owner, registered case, no grant. The platform must
    # refuse before any provider retrieval is requested or audited.
    $stage = 'paired_deny_verification'
    $denied = Send-CaseRequest 'POST' "$base/$denyCase/adaptive" $body
    $denyAudit = Get-CaseAudit $denyCase
    if ($denied.Status -ne 403 -or $denyAudit.Count -ne 0) {
        $diagnostics = [ordered]@{ http_status = $denied.Status; audited_retrievals = $denyAudit.Count }
        throw 'The ungranted case was not refused cleanly.'
    }

    $receipt = [ordered]@{
        case_id = $caseId
        verification = 'local_read_only_artifact_reconciliation'
        capability = $capability
        acquisition_kind = 'live_query'
        source_system = 'Microsoft Sentinel'
        source_table = 'AuditLogs'
        event_type = 'directory_role_membership'
        adapter_id = "microsoft.$capability.v1"
        record_count = $facts.Count
        truncated = [bool]$coverage[0].truncated
        workspace_configuration_verified = $true
        query_access = 'verified_by_query'
        authorized_case_grant = $true
        authenticated_mcp = $true
        evidence_provenance = $true
        persisted_report = $true
        grounded_citations = $true
        paired_deny = [ordered]@{ ungranted_case_http_status = 403; audited_retrievals = 0 }
        human_review_pending = $true
        conclusion_established = $false
        action_executed = $false
    }
    $receiptJson = $receipt | ConvertTo-Json -Depth 4
    [IO.File]::WriteAllText((Join-Path $caseDirectory 'sentinel-acceptance-receipt.json'), $receiptJson, [Text.UTF8Encoding]::new($false))
    $stage = 'verified'
    $receiptJson
    $exitCode = 0
    }
} catch {
    [ordered]@{status=$stage; case_id=$caseId; verified=$false; diagnostics=$diagnostics} | ConvertTo-Json -Depth 4
} finally {
    if ($http) { $http.Dispose() }
    try {
        if (-not $apiWorker) { $apiWorker = Get-LabWorker $apiPidFile }
        if (-not $mcpWorker) { $mcpWorker = Get-LabWorker $mcpPidFile }
        foreach ($process in @($apiWorker, $mcpWorker)) {
            if ($process -and -not $process.HasExited) { Stop-Process -InputObject $process -ErrorAction SilentlyContinue }
        }
        foreach ($process in @($apiProcess, $mcpProcess)) {
            if ($process -and -not $process.HasExited) {
                try { & $taskkillPath /PID $process.Id /T /F 2>$null | Out-Null } catch { }
            }
        }
    } finally {
        if ($credential) { $credential.Dispose() }
        $reviewerToken = $null
        foreach ($name in $savedEnvironment.Keys) {
            [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name], 'Process')
        }
        if ($locationPushed) { Pop-Location }
    }
}
exit $exitCode
