# ARM-trial-only helper for the D0 screenshot job.
#
# Usage:
#   pwsh -NoProfile -File scripts/capture-probe-window.ps1 -ProcessId <pid> -OutputPath <png>
#
# Win32 discovery and PrintWindow run in this short-lived child process so an
# Add-Type or capture failure cannot take down the parent capture step. The
# parent enforces the timeout and falls back to CopyFromScreen if this process
# crashes, times out, or produces an image that the Rust validator rejects.
#
# It inspects only top-level windows owned by the given process. It does not
# read window titles or classes and reports only the captured dimensions.

param(
    [Parameter(Mandatory = $true)]
    [int]$ProcessId,

    [Parameter(Mandatory = $true)]
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public struct AllotoRect { public int Left, Top, Right, Bottom; }

public static class AllotoWin32 {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out AllotoRect rect);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdc, uint flags);
}
'@

$script:matches = [System.Collections.Generic.List[object]]::new()
$script:targetPid = $ProcessId
$callback = [AllotoWin32+EnumWindowsProc]{
    param([IntPtr]$hWnd, [IntPtr]$lParam)
    $owner = [uint32]0
    [void][AllotoWin32]::GetWindowThreadProcessId($hWnd, [ref]$owner)
    if ($owner -eq $script:targetPid) {
        $rect = [AllotoRect]::new()
        [void][AllotoWin32]::GetWindowRect($hWnd, [ref]$rect)
        $width = $rect.Right - $rect.Left
        $height = $rect.Bottom - $rect.Top
        if ($width -gt 0 -and $height -gt 0) {
            $script:matches.Add([pscustomobject]@{
                Handle = $hWnd
                Visible = [AllotoWin32]::IsWindowVisible($hWnd)
                Width = $width
                Height = $height
            })
        }
    }
    return $true
}
[void][AllotoWin32]::EnumWindows($callback, [IntPtr]::Zero)

$window = $script:matches |
    Sort-Object @{ Expression = { $_.Visible }; Descending = $true }, @{ Expression = { $_.Width * $_.Height }; Descending = $true } |
    Select-Object -First 1
if ($null -eq $window) {
    [Console]::Error.WriteLine("no top-level window found for pid $ProcessId")
    exit 1
}

$bitmap = [System.Drawing.Bitmap]::new($window.Width, $window.Height)
$graphics = [System.Drawing.Graphics]::FromImage($bitmap)
try {
    $hdc = $graphics.GetHdc()
    try {
        $ok = [AllotoWin32]::PrintWindow($window.Handle, $hdc, 2)
    } finally {
        $graphics.ReleaseHdc($hdc)
    }
    if (-not $ok) {
        throw "PrintWindow returned false for pid $ProcessId"
    }
    $bitmap.Save($OutputPath, [System.Drawing.Imaging.ImageFormat]::Png)
} catch {
    [Console]::Error.WriteLine("window capture failed: $_")
    exit 1
} finally {
    $graphics.Dispose()
    $bitmap.Dispose()
}

Write-Output "window_capture=$($window.Width)x$($window.Height)"
