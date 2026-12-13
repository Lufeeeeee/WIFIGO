# 枚举 WiFiGo.App 进程的顶层窗口（标题/可见性/矩形），输出到临时文件
$ErrorActionPreference = 'Stop'
Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public class WinEnum2 {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int max);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT r);
    public struct RECT { public int Left, Top, Right, Bottom; }
}
"@

$pids = @(Get-Process WiFiGo.App -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
$outFile = Join-Path $env:TEMP 'wifiwindows.txt'
if (Test-Path $outFile) { Remove-Item $outFile -Force }

$cb = [WinEnum2+EnumProc]{
    param($hWnd, $lParam)
    $pid2 = [uint32]0
    [WinEnum2]::GetWindowThreadProcessId($hWnd, [ref]$pid2) | Out-Null
    if ($pids -contains [int]$pid2) {
        $sb = New-Object System.Text.StringBuilder 512
        [WinEnum2]::GetWindowText($hWnd, $sb, 512) | Out-Null
        $r = New-Object WinEnum2+RECT
        [WinEnum2]::GetWindowRect($hWnd, [ref]$r) | Out-Null
        Add-Content -Path $outFile -Value ("{0}|title='{1}'|visible={2}|{3}x{4}@({5},{6})" -f $hWnd, $sb.ToString(), [WinEnum2]::IsWindowVisible($hWnd), ($r.Right - $r.Left), ($r.Bottom - $r.Top), $r.Left, $r.Top)
    }
    return $true
}
[WinEnum2]::EnumWindows($cb, [IntPtr]::Zero) | Out-Null
Write-Host ('PIDs: ' + ($pids -join ','))
if (Test-Path $outFile) { Get-Content $outFile } else { Write-Host 'NO_WINDOWS_FOUND' }