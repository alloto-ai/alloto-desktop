# Fail-closed Windows PE and inherited-manifest check for a built binary.
#
# Usage:
#   pwsh -NoProfile -File scripts/check-windows-manifest.ps1 <executable.exe>
#
# GPUI already embeds the application RT_MANIFEST (id 1) through
# gpui.rc/gpui.manifest.xml, so this script validates the manifest that is
# actually linked into the executable instead of adding one.
#
# It checks:
#   * the native PE machine with System.Reflection.Metadata PEReader, against
#     RuntimeInformation.OSArchitecture (x64 or arm64 only, must match);
#   * the embedded RT_MANIFEST id 1, extracted with the Windows SDK mt.exe,
#     parsed namespace-aware, declaring the Windows 10/11 supportedOS GUID and
#     requestedExecutionLevel=asInvoker.
#
# mt.exe is located only in installed Windows Kits 10 bin directories, checking
# numeric SDK versions newest first for each supported tool architecture.
# On ARM64 it prefers the native ARM64 tool and falls back to x64 under
# emulation; on x64 it never selects an ARM64 tool.
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Executable,

    [string]$Arch = ""
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-manifest-lib.ps1')

function Fail {
    param([string]$Message, [int]$Code = 1)
    [Console]::Error.WriteLine("FAIL: $Message")
    exit $Code
}

if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) {
    Fail "executable not found: $Executable" 2
}
$resolved = (Get-Item -LiteralPath $Executable).FullName

try {
    $expectedArchitecture = Get-ExpectedArchitecture -Override $Arch
} catch {
    Fail "$_" 2
}

try {
    $machine = Get-PeMachine -Path $resolved
} catch {
    Fail "cannot read the PE header of ${resolved}: $_" 1
}
if (-not (Test-MachineMatches -Machine $machine -Expected $expectedArchitecture)) {
    Fail "PE machine is $machine, expected native $expectedArchitecture" 1
}

try {
    $mtExe = Resolve-MtExe -OSArch (Get-ExpectedArchitecture)
} catch {
    Fail "$_" 2
}

$tempRoot = $null
$tempManifest = $null
$exitCode = 1
try {
    $tempRoot = [System.IO.Directory]::CreateTempSubdirectory('alloto-manifest-')
    $tempManifest = [System.IO.Path]::Combine($tempRoot.FullName, 'manifest.xml')

    $mtArguments = @("-inputresource:$resolved;#1", "-out:$tempManifest")
    & $mtExe @mtArguments
    if ($LASTEXITCODE -ne 0) {
        throw "mt.exe failed with exit code $LASTEXITCODE while extracting RT_MANIFEST id 1"
    }
    if (-not (Test-Path -LiteralPath $tempManifest -PathType Leaf)) {
        throw 'mt.exe produced no manifest file'
    }

    $xmlText = [System.IO.File]::ReadAllText($tempManifest)
    try {
        $result = Test-ManifestXml -XmlText $xmlText
    } catch {
        throw "embedded manifest is not safe, well-formed XML: $_"
    }
    if (-not $result.Ok) {
        throw ('embedded manifest failed: ' + ($result.Errors -join '; '))
    }

    Write-Host "checking $resolved"
    Write-Host "  PE machine: $machine (expected $expectedArchitecture)"
    Write-Host "  mt.exe: $mtExe"
    Write-Host "  manifest execution level: $($result.ExecutionLevel)"
    Write-Host "  Windows 10 supportedOS: $($result.Win10SupportedOS)"
    Write-Host 'PASS: native machine and the inherited Windows 10 manifest with asInvoker are present'
    $exitCode = 0
} catch {
    [Console]::Error.WriteLine("FAIL: $_")
    $exitCode = 1
} finally {
    if ($null -ne $tempManifest) {
        try { [System.IO.File]::Delete($tempManifest) } catch { Write-Warning "could not delete extracted manifest: $_" }
    }
    if ($null -ne $tempRoot) {
        try { $tempRoot.Delete($false) } catch { Write-Warning "could not remove manifest temp directory: $_" }
    }
}
exit $exitCode
