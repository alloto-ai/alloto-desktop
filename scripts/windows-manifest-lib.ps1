# Shared helpers for scripts/check-windows-manifest.ps1.
#
# Dot-source this file from the validator and from the tests. It only defines
# functions; nothing runs on import.

$script:Windows10SupportedOSGuid = '{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}'
$script:Asm1Namespace = 'urn:schemas-microsoft-com:asm.v1'
$script:Asm3Namespace = 'urn:schemas-microsoft-com:asm.v3'
$script:CompatNamespace = 'urn:schemas-microsoft-com:compatibility.v1'

function Normalize-Architecture {
    param([Parameter(Mandatory = $true)][string]$Value)
    switch ($Value.Trim().ToLowerInvariant()) {
        'x64' { return 'x64' }
        'amd64' { return 'x64' }
        'x86_64' { return 'x64' }
        'arm64' { return 'arm64' }
        'aarch64' { return 'arm64' }
        default { throw "unsupported architecture '$Value'; expected x64 or arm64" }
    }
}

function Get-ExpectedArchitecture {
    param([string]$Override = '')
    if (-not [string]::IsNullOrWhiteSpace($Override)) {
        $normalized = $Override.Trim().ToLowerInvariant()
        if ($normalized -ne 'auto' -and $normalized -ne 'native') {
            return Normalize-Architecture -Value $Override
        }
    }
    # Compare with the OS architecture, not the emulated process architecture.
    $osArchitecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    switch ($osArchitecture.ToString()) {
        'X64' { return 'x64' }
        'Arm64' { return 'arm64' }
        default {
            throw "host OS architecture '$osArchitecture' is not supported; only x64 and arm64 are"
        }
    }
}

function Test-MachineMatches {
    param(
        [Parameter(Mandatory = $true)] $Machine,
        [Parameter(Mandatory = $true)][string]$Expected
    )
    $actual = $Machine.ToString()
    switch ($Expected) {
        'x64' { return $actual -ieq 'Amd64' }
        'arm64' { return $actual -ieq 'Arm64' }
        default { throw "unsupported expected architecture '$Expected'" }
    }
}

function Get-PeMachine {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        Add-Type -AssemblyName System.Reflection.Metadata -ErrorAction Stop
    } catch {
        throw "System.Reflection.Metadata is unavailable; run with PowerShell 7 (pwsh)"
    }
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $reader = [System.Reflection.PortableExecutable.PEReader]::new($stream)
        try {
            return $reader.PEHeaders.CoffHeader.Machine
        } finally {
            $reader.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

function Get-MtArchCandidates {
    param([Parameter(Mandatory = $true)][ValidateSet('x64', 'arm64')][string]$OSArch)
    if ($OSArch -eq 'arm64') {
        # Native ARM64 first; x64 tools run under emulation on ARM64 Windows.
        return @('arm64', 'x64')
    }
    # Never select an ARM64 tool on an x64 host: it cannot run there.
    return @('x64')
}

function Get-InstalledSdkBinRoots {
    # Machine-wide registration only; don't expand process-controlled variables.
    foreach ($view in @('Registry64', 'Registry32')) {
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        try {
            $key = $hklm.OpenSubKey('SOFTWARE\Microsoft\Windows Kits\Installed Roots')
            if ($null -eq $key) { continue }
            try {
                $root = $key.GetValue('KitsRoot10', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($root -is [string] -and $root -match '^[a-zA-Z]:[\\/]') {
                    [System.IO.Path]::Combine($root, 'bin')
                }
            } finally {
                $key.Dispose()
            }
        } finally {
            $hklm.Dispose()
        }
    }
    foreach ($folder in @('ProgramFilesX86', 'ProgramFiles')) {
        $root = [Environment]::GetFolderPath($folder)
        if ($root) { [System.IO.Path]::Combine($root, 'Windows Kits', '10', 'bin') }
    }
}

function Test-MtExe {
    param([string]$Path, [string]$Architecture)
    if (-not [System.IO.File]::Exists($Path)) { return $false }
    try {
        if (-not (Test-MachineMatches -Machine (Get-PeMachine -Path $Path) -Expected $Architecture)) {
            return $false
        }
        # A matching header alone doesn't show that the installed tool can run.
        & $Path '-?' *> $null
        return $LASTEXITCODE -eq 0
    } catch {
        return $false
    }
}

function Resolve-MtExe {
    param([Parameter(Mandatory = $true)][ValidateSet('x64', 'arm64')][string]$OSArch)
    $roots = Get-InstalledSdkBinRoots | Sort-Object -Unique
    $versions = foreach ($root in $roots) {
        if (-not [System.IO.Directory]::Exists($root)) { continue }
        foreach ($dir in Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue) {
            $parsed = $null
            if ($dir.Name -match '^[0-9]+(\.[0-9]+){3}$' -and [System.Version]::TryParse($dir.Name, [ref]$parsed)) {
                [pscustomobject]@{ Path = $dir.FullName; Version = $parsed }
            }
        }
    }
    $versions = $versions | Sort-Object -Property Version -Descending
    # Exhaust native tools before trying x64 emulation on ARM64.
    foreach ($arch in Get-MtArchCandidates -OSArch $OSArch) {
        foreach ($version in $versions) {
            $candidate = [System.IO.Path]::Combine($version.Path, $arch, 'mt.exe')
            if (Test-MtExe -Path $candidate -Architecture $arch) { return $candidate }
        }
    }
    throw "no usable mt.exe for $OSArch was found in the installed Windows Kits 10 bin directories"
}

function Test-ManifestXml {
    param([Parameter(Mandatory = $true)][string]$XmlText)

    # Parse with DTDs prohibited and no resolver, so an embedded manifest cannot
    # pull in external entities or files.
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $stringReader = New-Object -TypeName System.IO.StringReader -ArgumentList $XmlText
    try {
        $reader = [System.Xml.XmlReader]::Create($stringReader, $settings)
        try {
            $document = New-Object System.Xml.XmlDocument
            $document.XmlResolver = $null
            $document.Load($reader)
        } finally {
            $reader.Dispose()
        }
    } finally {
        $stringReader.Dispose()
    }

    $namespaces = New-Object -TypeName System.Xml.XmlNamespaceManager -ArgumentList $document.NameTable
    $namespaces.AddNamespace('asm1', $script:Asm1Namespace)
    $namespaces.AddNamespace('asm3', $script:Asm3Namespace)
    $namespaces.AddNamespace('compat', $script:CompatNamespace)

    $win10SupportedOS = $false
    foreach ($node in $document.SelectNodes('/asm1:assembly/compat:compatibility/compat:application/compat:supportedOS', $namespaces)) {
        if (([string]$node.GetAttribute('Id')).Trim() -ieq $script:Windows10SupportedOSGuid) {
            $win10SupportedOS = $true
            break
        }
    }

    $errors = @()
    if (-not $win10SupportedOS) {
        $errors += "manifest does not declare the Windows 10 supportedOS GUID $script:Windows10SupportedOSGuid"
    }

    $executionLevel = $null
    $levelNodes = @($document.SelectNodes(
        '/asm1:assembly/asm3:trustInfo/asm3:security/asm3:requestedPrivileges/asm3:requestedExecutionLevel',
        $namespaces
    ))
    if ($levelNodes.Count -eq 0) {
        $errors += 'manifest has no requestedExecutionLevel'
    } else {
        $allAsInvoker = $true
        foreach ($node in $levelNodes) {
            $level = ([string]$node.GetAttribute('level')).Trim()
            if ($level -ine 'asInvoker') {
                $errors += "requestedExecutionLevel is '$level', required asInvoker"
                $allAsInvoker = $false
                break
            }
        }
        if ($allAsInvoker) { $executionLevel = 'asInvoker' }
    }

    return [pscustomobject]@{
        Win10SupportedOS = $win10SupportedOS
        ExecutionLevel = $executionLevel
        Errors = $errors
        Ok = ($errors.Count -eq 0)
    }
}
