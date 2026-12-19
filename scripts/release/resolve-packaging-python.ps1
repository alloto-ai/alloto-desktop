# Selects exactly one application interpreter for check-packaging-config.py.
#
# Get-Command reports every `python` application on PATH. On the hosted Windows
# ARM image that is more than one (3.12 and 3.13), so taking `.Path` from the
# result produced one space-joined string,
# 'C:\hostedtoolcache\windows\Python\3.12.10\arm64\python.exe
#  C:\hostedtoolcache\windows\Python\3.13.17\arm64\python.exe',
# which is not a command (run 50442431842, job 155641654696).
#
# Prefer the interpreter setup-python pins through pythonLocation when the
# environment provides it, otherwise take the first Application match. Aliases
# and functions are never accepted, the chosen path must be an existing file,
# and no usable interpreter fails closed.

function Resolve-PackagingPython {
    [CmdletBinding()]
    param([string]$Name = 'python')

    $location = $env:pythonLocation
    if (-not [string]::IsNullOrWhiteSpace($location)) {
        $pinned = Join-Path $location 'python.exe'
        if (Test-Path -LiteralPath $pinned -PathType Leaf) {
            return $pinned
        }
    }

    $candidates = @(Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue)
    foreach ($candidate in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($candidate.Path) -and
            (Test-Path -LiteralPath $candidate.Path -PathType Leaf)) {
            return $candidate.Path
        }
    }

    throw "no usable $Name application interpreter found; set pythonLocation to the directory that contains python.exe"
}
