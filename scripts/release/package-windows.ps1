# Usage: pwsh -NoProfile -File scripts/release/package-windows.ps1 [-DryRun]
# Native attempts require Python 3.12.4+ for private staging directories.
[CmdletBinding()]
param([switch]$DryRun)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'resolve-packaging-python.ps1')
$python = Resolve-PackagingPython
$checker = Join-Path $PSScriptRoot 'check-packaging-config.py'
if ($DryRun) {
    & $python -B $checker --dry-run windows
} else {
    & $python -B $checker --package windows
}
exit $LASTEXITCODE
