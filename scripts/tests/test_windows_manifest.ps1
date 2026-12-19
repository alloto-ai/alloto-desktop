# Tests for scripts/check-windows-manifest.ps1 helpers.
#
# Run on Windows CI:
#   pwsh -NoProfile -File scripts/tests/test_windows_manifest.ps1
#
# The manifest fixtures are inert XML strings. SDK lookup uses a temporary
# layout with stubbed root discovery and tool probes; no PE or SDK tool is run.
$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path (Join-Path $here '..') 'windows-manifest-lib.ps1')

$script:failures = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        Write-Host "ok - $Message"
    } else {
        Write-Host "not ok - $Message"
        $script:failures++
    }
}

function Assert-Throws {
    param([scriptblock]$Action, [string]$Message)
    $threw = $false
    try {
        & $Action | Out-Null
    } catch {
        $threw = $true
    }
    Assert-True $threw $Message
}

$win10 = '{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}'

$goodManifest = @"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="$win10" />
    </application>
  </compatibility>
</assembly>
"@

# Positive: the shape GPUI embeds.
$result = Test-ManifestXml -XmlText $goodManifest
Assert-True $result.Ok 'good manifest passes'
Assert-True $result.Win10SupportedOS 'Windows 10 GUID is detected'
Assert-True ($result.ExecutionLevel -eq 'asInvoker') 'asInvoker is detected'

# Negative: missing Windows 10 GUID.
$missingGuid = $goodManifest.Replace($win10, '{00000000-0000-0000-0000-000000000000}')
$result = Test-ManifestXml -XmlText $missingGuid
Assert-True (-not $result.Ok) 'missing Windows 10 GUID fails'

# Negative: elevation.
$administrator = $goodManifest.Replace('asInvoker', 'requireAdministrator')
$result = Test-ManifestXml -XmlText $administrator
Assert-True (-not $result.Ok) 'requireAdministrator fails'

# Namespace-aware: the same GUID text in a different namespace must not count.
$wrongNamespace = $goodManifest.Replace('urn:schemas-microsoft-com:compatibility.v1', 'urn:example.compatibility.v1')
$result = Test-ManifestXml -XmlText $wrongNamespace
Assert-True (-not $result.Ok) 'GUID outside the compatibility namespace fails'

# Correct namespaces are not enough: both declarations must be in schema locations.
$misplacedSupportedOS = $goodManifest.Replace('<application>', '<other>').Replace('</application>', '</other>')
$result = Test-ManifestXml -XmlText $misplacedSupportedOS
Assert-True (-not $result.Win10SupportedOS -and -not $result.Ok) 'supportedOS under the wrong compatibility child fails'

$nestedTrust = $goodManifest.Replace('<trustInfo ', '<other><trustInfo ').Replace('</trustInfo>', '</trustInfo></other>')
$result = Test-ManifestXml -XmlText $nestedTrust
Assert-True ($null -eq $result.ExecutionLevel -and -not $result.Ok) 'trustInfo below the wrong parent fails'

$wrongRoot = $goodManifest.Replace('urn:schemas-microsoft-com:asm.v1', 'urn:example:asm.v1')
$result = Test-ManifestXml -XmlText $wrongRoot
Assert-True (-not $result.Win10SupportedOS -and $null -eq $result.ExecutionLevel -and -not $result.Ok) 'assembly in the wrong namespace fails'

# Safe parsing: a DTD must be rejected.
$dtd = '<?xml version="1.0"?><!DOCTYPE assembly [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>' + $goodManifest
Assert-Throws { Test-ManifestXml -XmlText $dtd } 'DTD is rejected'

# Architecture names and matching.
Assert-True ((Normalize-Architecture -Value 'AMD64') -eq 'x64') 'AMD64 normalizes to x64'
Assert-True ((Normalize-Architecture -Value 'aarch64') -eq 'arm64') 'aarch64 normalizes to arm64'
Assert-Throws { Normalize-Architecture -Value 'sparc' } 'unknown architecture is rejected'
Assert-True (Test-MachineMatches -Machine 'Amd64' -Expected 'x64') 'Amd64 matches x64'
Assert-True (-not (Test-MachineMatches -Machine 'Arm64' -Expected 'x64')) 'Arm64 does not match x64'
Assert-True (Test-MachineMatches -Machine 'Arm64' -Expected 'arm64') 'Arm64 matches arm64'
Assert-Throws { Test-MachineMatches -Machine 'I386' -Expected 'x86' } 'x86 is not an accepted expectation'

# Tool selection: native ARM64 first, x64 fallback, never ARM64 on x64.
$arm64Candidates = @(Get-MtArchCandidates -OSArch 'arm64')
Assert-True ($arm64Candidates[0] -eq 'arm64') 'ARM64 OS prefers the arm64 mt.exe'
Assert-True ($arm64Candidates -contains 'x64') 'ARM64 OS allows the x64 fallback'
$x64Candidates = @(Get-MtArchCandidates -OSArch 'x64')
Assert-True ($x64Candidates -notcontains 'arm64') 'x64 OS never selects an arm64 mt.exe'

# The newest SDK has an unusable ARM64 tool. An older usable ARM64 tool must
# still win over a newer x64 tool, and the fallback must use numeric order.
$temp = [System.IO.Directory]::CreateTempSubdirectory('alloto-mt-test-')
try {
    function Get-InstalledSdkBinRoots { return $temp.FullName }
    function Test-MtExe {
        param([string]$Path, [string]$Architecture)
        return [System.IO.File]::Exists($Path) -and ([System.IO.File]::ReadAllText($Path) -eq $Architecture)
    }

    foreach ($dir in @('10.0.10.0\arm64', '10.0.9.0\arm64', '10.0.10.0\x64', '10.0.9.0\x64', 'preview\arm64')) {
        $toolDir = [System.IO.Directory]::CreateDirectory((Join-Path $temp.FullName $dir))
        $machine = if ($dir -eq '10.0.10.0\arm64') { 'x64' } else { $toolDir.Name }
        [System.IO.File]::WriteAllText((Join-Path $toolDir.FullName 'mt.exe'), $machine)
    }
    $olderArm = Join-Path $temp.FullName '10.0.9.0\arm64\mt.exe'
    $newerX64 = Join-Path $temp.FullName '10.0.10.0\x64\mt.exe'
    Assert-True ((Resolve-MtExe -OSArch 'arm64') -eq $olderArm) 'older usable ARM64 wins over newer x64'
    Assert-True ((Resolve-MtExe -OSArch 'x64') -eq $newerX64) 'x64 uses newest numeric x64 SDK even with usable ARM64 available'
    [System.IO.File]::Delete($olderArm)
    Assert-True ((Resolve-MtExe -OSArch 'arm64') -eq $newerX64) 'ARM64 falls back to newest numeric x64 SDK'
} finally {
    $temp.Delete($true)
}

if ($script:failures -ne 0) {
    [Console]::Error.WriteLine("$script:failures test(s) failed")
    exit 1
}
Write-Host 'all Windows manifest tests passed'
exit 0
