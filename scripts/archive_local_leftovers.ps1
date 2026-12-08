<#
.SYNOPSIS
  Move untracked local leftovers (old apply_* patches, STEP*/P* READMEs,
  backups) out of the repository into a dated archive folder.

.DESCRIPTION
  Dry run by default: lists what would move. Use -Apply to move.
  Only files that Git reports as untracked AND match the patterns below are
  considered. Nothing is deleted. A SHA-256 manifest is written next to the
  archived files so every move can be reviewed and reversed.
#>
param(
  [switch]$Apply,
  [string]$ArchiveRoot = (Join-Path (Split-Path -Parent (Get-Location)) "SOC-archive")
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path ".git")) { throw "Run from the repository root" }

$patterns = @(
  '^apply_[A-Za-z0-9_]+\.py$',
  '^(STEP|P)[0-9A-Za-z_]*_README\.txt$',
  '\.bak$',
  '^evaluations/diagnostics/[A-Za-z0-9_]*partial_backup\.json$'
)

$untracked = @(git ls-files --others --exclude-standard)
$selected = $untracked | Where-Object { $path = $_; $patterns | Where-Object { $path -match $_ } }
if (-not $selected) { "No matching untracked leftovers."; return }

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$target = Join-Path $ArchiveRoot $stamp
"Matching untracked files ($(@($selected).Count)):"
$selected | ForEach-Object { "  $_" }
$skipped = $untracked | Where-Object { $_ -notin $selected }
if ($skipped) { "Untracked but NOT matched (left in place for your review):"; $skipped | ForEach-Object { "  $_" } }

if (-not $Apply) { "Dry run only. Re-run with -Apply to move to $target"; return }

New-Item -ItemType Directory -Force $target | Out-Null
$manifest = foreach ($file in $selected) {
  $hash = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
  $destination = Join-Path $target $file
  New-Item -ItemType Directory -Force (Split-Path -Parent $destination) | Out-Null
  Move-Item -LiteralPath $file -Destination $destination
  "$hash  $file"
}
$manifest | Out-File (Join-Path $target "MANIFEST.sha256") -Encoding utf8
"Moved $(@($selected).Count) files to $target (manifest written)."
