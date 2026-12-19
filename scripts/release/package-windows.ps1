# Build and package the Windows per-user NSIS prototype payload with
# cargo-packager 0.11.8.
#
# Usage (PowerShell 7 on a Windows host, Python 3.11+ on PATH):
#   pwsh -NoProfile -File scripts/release/package-windows.ps1 [-DryRun] [-SkipBuild]
#
# Produces, under target\packager\windows\:
#   alloto-desktop_<version>_x64-setup.exe      (on x64)
#   alloto-desktop_<version>_arm64-setup.exe    (on ARM64)
#
# The same scripts/release/check-packaging-config.py contract used on macOS is
# run here first, the actual release binary is checked by the D0 PE/manifest
# helper, and the expected installer is required (no silent omission).
#
# This slice produces unsigned payloads only. cargo-packager 0.11.8 binds
# CARGO_PACKAGER_SIGN_PRIVATE_KEY and CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD
# to its signing config (crates/packager/src/cli/mod.rs and
# crates/packager/src/cli/signer/sign.rs), so inherited values are refused and
# any unexpected .sig output is a hard failure. No key is read, generated, or
# printed. Nothing is uploaded or published here.

[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location -LiteralPath $repo

$config = 'packaging\windows\Packager.toml'
$pinned = '0.11.8'

function Assert-NoSigningEnvironment {
    # cargo-packager 0.11.8 reads both of these for its signing config.
    foreach ($name in @('CARGO_PACKAGER_SIGN_PRIVATE_KEY', 'CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD')) {
        if ($null -ne [Environment]::GetEnvironmentVariable($name)) {
            throw "refusing to package: $name is set; unset it (this prototype never signs)"
        }
    }
    if ($null -ne [Environment]::GetEnvironmentVariable('CARGO_BUILD_TARGET')) {
        throw 'refusing to package: CARGO_BUILD_TARGET is set; use the native target'
    }
}

if (-not (Test-Path -LiteralPath $config)) {
    throw "missing packaging config: $config"
}
$configText = Get-Content -LiteralPath $config -Raw
$versionMatch = [regex]::Match($configText, '(?m)^\s*version\s*=\s*"([^"]+)"')
if (-not $versionMatch.Success) {
    throw "packaging config has no version: $config"
}
$version = $versionMatch.Groups[1].Value

Assert-NoSigningEnvironment
$env:CARGO_TARGET_DIR = Join-Path $repo 'target'

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    throw 'Python 3.11+ is required to run scripts/release/check-packaging-config.py'
}
& python scripts/release/check-packaging-config.py
if ($LASTEXITCODE -ne 0) {
    throw 'packaging config contract failed'
}

$outDir = Join-Path $env:CARGO_TARGET_DIR 'packager\windows'
$exe = Join-Path $env:CARGO_TARGET_DIR 'release\alloto-desktop.exe'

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
  pwsh -NoProfile -File scripts/check-windows-manifest.ps1 $exe
  cargo packager --config $config --formats nsis
  Remove-Item $outDir -Recurse -Force (stale artifacts)
Expected artifact (required):
  $installer
Signing: out of scope for this slice (no key, no detached signature)
Env: inherited signing variables refused; CARGO_TARGET_DIR pinned to $env:CARGO_TARGET_DIR
"@
    exit 0
}

if ($env:OS -ne 'Windows_NT') {
    throw 'package-windows.ps1 must run on Windows; use -DryRun elsewhere'
}

$toolVersion = ''
$toolExit = 1
if (Get-Command cargo -ErrorAction SilentlyContinue) {
    $toolVersion = (& cargo packager --version 2>$null) -join "`n"
    $toolExit = $LASTEXITCODE
}
$normalized = ($toolVersion.Trim() -replace '\s+', ' ')
if ($toolExit -ne 0 -or $normalized -notmatch '^(cargo packager|cargo-packager|cargo-packager-cli) 0\.11\.8$') {
    throw "exactly cargo-packager 0.11.8 (no rc/beta/alpha) is required; found: $($toolVersion.Trim())"
}

if (-not $SkipBuild) {
    & cargo build --locked --release -p alloto-desktop
    if ($LASTEXITCODE -ne 0) {
        throw 'cargo build failed'
    }
}

if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    throw "expected release binary is missing: $exe"
}
& pwsh -NoProfile -File (Join-Path $repo 'scripts\check-windows-manifest.ps1') $exe
if ($LASTEXITCODE -ne 0) {
    throw 'D0 Windows PE/manifest check failed'
}

if (Test-Path -LiteralPath $outDir) {
    Remove-Item -LiteralPath $outDir -Recurse -Force
}

& cargo packager --config $config --formats nsis
if ($LASTEXITCODE -ne 0) {
    throw 'cargo packager failed'
}

if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
    throw "expected installer was not produced: $installer"
}

$signatures = Get-ChildItem -LiteralPath $outDir -Filter '*.sig' -File -Recurse -ErrorAction SilentlyContinue
if ($signatures) {
    throw "unexpected signature artifact under ${outDir}; this prototype must not sign"
}

$hash = Get-FileHash -LiteralPath $installer -Algorithm SHA256
Write-Host ''
Write-Host "Artifacts in ${outDir}:"
Write-Host ("{0}  {1}" -f $hash.Hash.ToLowerInvariant(), $installer)
Write-Host 'ok    packaged unsigned Windows payload; nothing was signed, uploaded, or published'
