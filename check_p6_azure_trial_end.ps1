# P6 task 1: read-only end-of-trial check.
# Lists what this project still has in Azure and Entra ID, so the owner can
# remove it before (or after) the Free Trial ends, and confirm nothing is left.
#   & .\check_p6_azure_trial_end.ps1
# Run it before the cleanup and again after it.
#
# It only reads. It creates, changes and deletes nothing, and it prints no
# tenant, subscription or application identifiers below the copy marker.
# Note: the app registration, its client secret and the Entra diagnostic
# setting live in Entra ID, not in the subscription. They do NOT disappear
# when the trial subscription is disabled; they must be removed by hand.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$ResourceGroup = 'rg-secure-ai-soc'
$DiagnosticSetting = 'soc-auditlogs-to-law'

$results = [ordered]@{}
$todo = New-Object System.Collections.Generic.List[string]
$unknown = New-Object System.Collections.Generic.List[string]

function Read-ApprovedGuid([string]$Prompt) {
    $text = (Read-Host $Prompt).Trim()
    $value = [guid]::Empty
    if (-not [guid]::TryParse($text, [ref]$value) -or $value -eq [guid]::Empty) {
        throw "Not a valid ID: $Prompt"
    }
    return $value.ToString()
}

# Native calls run under 'Continue' and are judged by exit code only
# (Windows PowerShell 5.1 turns native stderr into terminating errors).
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

# @() for an empty JSON list, $null only when the call failed (5.1-safe).
function Invoke-AzList([string[]]$Arguments) {
    $text = Invoke-AzText $Arguments
    if ($null -eq $text -or $text -eq '') { return $null }
    try { $parsed = $text | ConvertFrom-Json } catch { return $null }
    $items = @($parsed | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    return ,$items
}

# PowerShell 7 turns ISO strings in JSON into DateTime values; 5.1 keeps text.
function ConvertTo-UtcDay($Value) {
    if ($Value -is [DateTime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) { $Value = [DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc) }
        return $Value.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    }
    $parsed = [DateTimeOffset]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal)
    return $parsed.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
}

try {
    if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
        $cli = Join-Path $env:ProgramFiles 'Microsoft SDKs\Azure\CLI2\wbin\az.cmd'
        if (-not (Test-Path -LiteralPath $cli -PathType Leaf)) { throw 'Azure CLI is not installed.' }
        $env:Path = "$(Split-Path -Parent $cli);$env:Path"
    }

    'P6 end-of-trial check: read-only. Nothing will be created, changed or deleted.'
    $Tenant = Read-ApprovedGuid 'Directory (tenant) ID'
    $Subscription = Read-ApprovedGuid 'Free Trial subscription ID'
    $ClientId = Read-ApprovedGuid 'SOC app Application (client) ID'

    if ($null -eq (Invoke-Az @('account', 'show', '--output', 'json', '--only-show-errors'))) {
        'Sign in to Azure in the browser window that opens...'
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & az login --tenant $Tenant --allow-no-subscriptions --only-show-errors --output none 2>$null
        $loginCode = $LASTEXITCODE
        $ErrorActionPreference = $previous
        if ($loginCode -ne 0) { throw 'Azure sign-in failed.' }
    }

    # 1. Subscription state (a disabled trial can still be read).
    $sub = Invoke-Az @(
        'rest', '--method', 'get', '--resource', 'https://management.azure.com/',
        '--url', "https://management.azure.com/subscriptions/${Subscription}?api-version=2022-12-01",
        '--query', '{state:state,spendingLimit:subscriptionPolicies.spendingLimit,quota:subscriptionPolicies.quotaId}',
        '--output', 'json', '--only-show-errors'
    )
    if ($null -eq $sub) {
        $results.subscription = 'not_readable'
    } else {
        $results.subscription = "$($sub.state)".ToLowerInvariant()
        $results.spending_limit = "$($sub.spendingLimit)".ToLowerInvariant()
        $results.offer = if ("$($sub.quota)" -like 'FreeTrial*') { 'free_trial' } else { 'not_free_trial' }
        if ($sub.spendingLimit -ne 'On' -and $results.subscription -eq 'enabled') {
            $todo.Add('Spending limit is not On: charges are possible. Tell Claude before doing anything else.')
        }
    }

    # 2. Resources left in the project resource group.
    $resources = $null
    if ($null -ne $sub) {
        $resources = Invoke-AzList @(
            'rest', '--method', 'get', '--resource', 'https://management.azure.com/',
            '--url', "https://management.azure.com/subscriptions/${Subscription}/resourceGroups/${ResourceGroup}/resources?api-version=2021-04-01",
            '--query', 'value[].type', '--output', 'json', '--only-show-errors'
        )
        $group = Invoke-Az @(
            'rest', '--method', 'get', '--resource', 'https://management.azure.com/',
            '--url', "https://management.azure.com/subscriptions/${Subscription}/resourcegroups/${ResourceGroup}?api-version=2021-04-01",
            '--query', '{state:properties.provisioningState}', '--output', 'json', '--only-show-errors'
        )
    }
    if ($null -eq $sub) {
        $results.resource_group = 'not_checked'
        $unknown.Add('resource group')
    } elseif ($null -eq $group) {
        $results.resource_group = 'removed_or_not_readable'
    } else {
        $results.resource_group = 'present'
        $types = @($resources | ForEach-Object { "$_".ToLowerInvariant() } | Sort-Object -Unique)
        $results.resources_left = if ($types.Count) { $types -join ', ' } else { 'none' }
        $todo.Add("Resource group $ResourceGroup still exists (Log Analytics data and Sentinel).")
    }

    # 3. Entra diagnostic export (tenant level: survives the subscription).
    $settings = Invoke-AzList @(
        'rest', '--method', 'get', '--resource', 'https://management.azure.com/',
        '--url', 'https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview',
        '--query', 'value[].name', '--output', 'json', '--only-show-errors'
    )
    if ($null -eq $settings) {
        $results.entra_diagnostic_setting = 'unverified'
        $unknown.Add('Entra diagnostic setting')
    } elseif ($DiagnosticSetting -in @($settings | ForEach-Object { "$_" })) {
        $results.entra_diagnostic_setting = 'present'
        $todo.Add("Entra diagnostic setting $DiagnosticSetting still exports audit logs.")
    } else {
        $results.entra_diagnostic_setting = 'removed'
    }

    # 4. The SOC app registration and its credentials (tenant level).
    $apps = Invoke-AzList @(
        'ad', 'app', 'list', '--app-id', $ClientId,
        '--query', '[].{secrets:passwordCredentials[].endDateTime,certificates:length(keyCredentials)}',
        '--output', 'json', '--only-show-errors'
    )
    if ($null -eq $apps) {
        $results.app_registration = 'unverified'
        $unknown.Add('app registration')
    } elseif ($apps.Count -eq 0) {
        $results.app_registration = 'removed'
    } else {
        $results.app_registration = 'present'
        $secrets = @($apps[0].secrets | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        $results.app_client_secrets = $secrets.Count
        $results.app_certificates = $apps[0].certificates
        if ($secrets.Count) {
            $results.latest_secret_expires = ($secrets | ForEach-Object { ConvertTo-UtcDay $_ } |
                Sort-Object | Select-Object -Last 1)
        }
        $todo.Add('SOC app registration still exists' + $(if ($secrets.Count) { " with $($secrets.Count) client secret(s)." } else { '.' }))
    }

    # 5. Azure role assignments held by the app.
    $roles = Invoke-AzList @(
        'role', 'assignment', 'list', '--assignee', $ClientId, '--all',
        '--query', '[].roleDefinitionName', '--output', 'json', '--only-show-errors'
    )
    if ($null -eq $roles) {
        $results.app_roles = 'unverified'
        $unknown.Add('app roles')
    } elseif ($roles.Count -eq 0) {
        $results.app_roles = 'none'
    } else {
        $results.app_roles = (@($roles | ForEach-Object { "$_" } | Sort-Object -Unique) -join ', ')
        $todo.Add('The SOC app still holds Azure role(s).')
    }

    ''
    '----- COPY FROM HERE (no identifiers below this line) -----'
    foreach ($key in $results.Keys) { '{0}: {1}' -f $key, $results[$key] }
    ''
    foreach ($item in $todo) { "STILL THERE: $item" }
    foreach ($item in $unknown) { "COULD NOT CHECK: $item" }
    if ($todo.Count -eq 0 -and $unknown.Count -eq 0) {
        'NEXT: CLEAN. Nothing from this project is left in Azure or Entra ID.'
        '      Last step: remove the local copy of the client secret (guide step 6).'
        exit 0
    }
    if ($todo.Count -eq 0) {
        'NEXT: Nothing found, but some items could not be checked. Send this output to Claude.'
        exit 2
    }
    'NEXT: NOT CLEAN YET. Follow docs\P6_AZURE_TRIAL_END.md, then run this check again.'
    exit 2
} catch {
    "ERROR: $($_.Exception.Message)"
    'NEXT: Send this output to Claude.'
    exit 1
}
