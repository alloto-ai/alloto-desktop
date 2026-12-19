# Build and package the Windows per-user NSIS prototype payload with
# cargo-packager 0.11.8.
#
# Usage (PowerShell 7 on a Windows host):
#   pwsh -NoProfile -File scripts/release/package-windows.ps1 [-DryRun] [-SkipBuild]
#
# Produces, under target\packager\windows\:
#   alloto-desktop_<version>_x64-setup.exe      (on x64)
#   alloto-desktop_<version>_arm64-setup.exe    (on ARM64)
#
# The installer is per-user (no elevation) by way of
# packaging/windows/Packager.toml. This slice produces unsigned payloads only:
# no key is read, generated, or printed, and nothing is signed. The updater
# signing/keygen helper is a separate slice paired with the reviewed Ed25519
# wire contract. Nothing is uploaded or published here.

[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location -LiteralPath $repo

$config = 'packaging\windows\Packager.toml'
$outDir = 'target\packager\windows'

if (-not (Test-Path -LiteralPath $config)) {
    throw "missing packaging config: $config"
}
$configText = Get-Content -LiteralPath $config -Raw
$versionMatch = [regex]::Match($configText, '(?m)^\s*version\s*=\s*"([^"]+)"')
if (-not $versionMatch.Success) {
    throw "packaging config has no version: $config"
}
$version = $versionMatch.Groups[1].Value

$osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
$arch = switch ($osArch) {
    'Arm64' { 'arm64' }
    'X64' { 'x64' }
    default { throw "unsupported Windows architecture: $osArch" }
}
$installer = Join-Path $outDir "alloto-desktop_${version}_${arch}-setup.exe"

if ($DryRun) {
    Write-Host @"
Would run (no build, package, sign, upload, or publication):
  cargo build --locked --release -p alloto-desktop
  cargo packager --config $config --formats nsis
Expected artifact:
  $installer
Signing: out of scope for this slice (no key, no detached signature)
"@
    exit 0
}

if ($env:OS -ne 'Windows_NT') {
    throw 'package-windows.ps1 must run on Windows; use -DryRun elsewhere'
}

$toolVersion = (& cargo packager --version 2>$null) -join "`n"
if ($LASTEXITCODE -ne 0 -or $toolVersion -notmatch '(^|[^0-9.])0\.11\.8([^0-9.]|$)') {
    throw "cargo-packager 0.11.8 is required; found: $($toolVersion.Trim())"
}

if (-not $SkipBuild) {
    & cargo build --locked --release -p alloto-desktop
    if ($LASTEXITCODE -ne 0) {
        throw 'cargo build failed'
    }
}

& cargo packager --config $config --formats nsis
if ($LASTEXITCODE -ne 0) {
    throw 'cargo packager failed'
}

if (-not (Test-Path -LiteralPath $installer)) {
    throw "expected installer was not produced: $installer"
}

Write-Host ''
Write-Host "Artifacts in ${outDir}:"
$files = Get-ChildItem -LiteralPath $outDir -File
foreach ($file in $files) {
    $hash = Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256
    Write-Host ("{0}  {1}" -f $hash.Hash.ToLowerInvariant(), $file.FullName)
}
Write-Host 'ok    packaged unsigned Windows payload; nothing was signed, uploaded, or published'
