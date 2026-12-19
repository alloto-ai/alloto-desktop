# Inert regression for the hosted Windows ARM failure where two python.exe
# candidates were found on PATH and both paths were used as one command
# (run 50442431842, job 155641654696).
#
# Nothing here builds, packages, signs, or reaches the network: the candidates
# are fake files that are only enumerated. The fixtures deliberately put two
# Application matches on PATH, prove the old `(Get-Command python).Path` shape
# is a two-element list, and then prove the resolver still returns exactly one
# existing executable path.

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    throw "FAIL: $Message"
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).ProviderPath
$resolver = Join-Path $repoRoot 'scripts/release/resolve-packaging-python.ps1'
if (-not (Test-Path -LiteralPath $resolver -PathType Leaf)) {
    Fail "missing $resolver"
}

$tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('alloto-python-candidates-' + [guid]::NewGuid().ToString('N'))
$first = Join-Path $tmpRoot 'first'
$second = Join-Path $tmpRoot 'second'
$pinned = Join-Path $tmpRoot 'pinned'
$empty = Join-Path $tmpRoot 'empty'

function New-Candidate([string]$Directory) {
    New-Item -ItemType Directory -Path $Directory -Force | Out-Null
    foreach ($name in @('python', 'python.exe')) {
        $file = Join-Path $Directory $name
        Set-Content -LiteralPath $file -Value 'fake interpreter, never executed' -NoNewline
        if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
            $mode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite -bor [System.IO.UnixFileMode]::UserExecute
            [System.IO.File]::SetUnixFileMode($file, $mode)
        }
    }
}

$originalPath = $env:PATH
$originalLocation = $env:pythonLocation

try {
    New-Candidate $first
    New-Candidate $second
    New-Item -ItemType Directory -Path $pinned -Force | Out-Null
    New-Item -ItemType Directory -Path $empty -Force | Out-Null
    $pinnedExe = Join-Path $pinned 'python.exe'
    Set-Content -LiteralPath $pinnedExe -Value 'pinned interpreter, never executed' -NoNewline

    . $resolver

    # 1. Two candidates on PATH, no pythonLocation: the shape that broke the run.
    Remove-Item Env:pythonLocation -ErrorAction SilentlyContinue
    $env:PATH = $first + [IO.Path]::PathSeparator + $second

    $candidates = @(Get-Command -Name python -CommandType Application -ErrorAction Stop)
    if ($candidates.Count -lt 2) {
        Fail "fixture did not reproduce multiple python candidates ($($candidates.Count) found)"
    }
    $naive = @($candidates | ForEach-Object { $_.Path })
    if ($naive.Count -lt 2 -or $naive[0] -eq $naive[1]) {
        Fail 'fixture candidates are not two distinct paths'
    }

    $resolved = Resolve-PackagingPython
    if ($resolved -isnot [string]) {
        Fail "resolver returned $($resolved.GetType().Name), not one executable path"
    }
    if ($resolved -ne $naive[0]) {
        Fail "resolver chose '$resolved', expected the first candidate '$($naive[0])'"
    }

    # 2. pythonLocation wins over PATH order.
    $env:pythonLocation = $pinned
    $pinnedResolved = Resolve-PackagingPython
    if ($pinnedResolved -ne $pinnedExe) {
        Fail "resolver chose '$pinnedResolved', expected the pinned '$pinnedExe'"
    }

    # 3. An unusable pythonLocation falls back to the single PATH match.
    $env:pythonLocation = $empty
    $env:PATH = $second
    $fallback = Resolve-PackagingPython
    if ($fallback -ne (Join-Path $second 'python.exe') -and $fallback -ne (Join-Path $second 'python')) {
        Fail "resolver chose '$fallback' instead of the only candidate in $second"
    }

    # 4. No interpreter at all fails closed instead of running something else.
    Remove-Item Env:pythonLocation -ErrorAction SilentlyContinue
    $env:PATH = $empty
    $threw = $false
    try {
        Resolve-PackagingPython | Out-Null
    } catch {
        $threw = $true
    }
    if (-not $threw) {
        Fail 'resolver accepted a PATH with no python application'
    }
} finally {
    $env:PATH = $originalPath
    if ($null -eq $originalLocation) {
        Remove-Item Env:pythonLocation -ErrorAction SilentlyContinue
    } else {
        $env:pythonLocation = $originalLocation
    }
    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output 'PASS: multiple python candidates resolve to one executable path'
