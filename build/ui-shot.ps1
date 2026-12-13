# 启动 UI 预览实例并截取主窗口（标题 WiFiGO 的主窗口）
$ErrorActionPreference = 'Stop'
$env:DOTNET_ROOT = 'C:\Users\admin\.dotnet'
$repo = 'C:\Users\admin\Desktop\wifiGO'
$exe = Join-Path $repo 'src\WiFiGo.App\bin\Release\net8.0-windows10.0.26100.0\WiFiGo.App.exe'
$outDir = Join-Path $repo 'artifacts\ui'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

Get-Process WiFiGo.App -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 500

Start-Process -FilePath $exe
Start-Sleep -Seconds 8

Add-Type @"
using System;
using System.Runtime.InteropServices;
public class Win32Find {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string cls, string title);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT r);
    public struct RECT { public int Left, Top, Right, Bottom; }
}
"@

$p = Get-Process WiFiGo.App -ErrorAction SilentlyContinue
if (-not $p) { Write-Host 'APP_EXITED'; exit 1 }
Write-Host ('PID: ' + $p.Id)

$h = $p.MainWindowHandle
if ($h -eq [IntPtr]::Zero) { $h = [Win32Find]::FindWindow($null, 'WiFiGO') }
if ($h -eq [IntPtr]::Zero) { Write-Host 'MAIN_WINDOW_NOT_FOUND'; exit 1 }
$r = New-Object Win32Find+RECT
[Win32Find]::GetWindowRect($h, [ref]$r) | Out-Null
$w = [int]($r.Right - $r.Left); $ht = [int]($r.Bottom - $r.Top)
Write-Host ("主窗口 {0}x{1} @({2},{3})" -f $w, $ht, $r.Left, $r.Top)

Add-Type -AssemblyName System.Drawing
$bmp = New-Object System.Drawing.Bitmap $w, $ht
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen([int]$r.Left, [int]$r.Top, 0, 0, (New-Object System.Drawing.Size $w, $ht))
$g.Dispose()
$png = Join-Path $outDir 'main.png'
$bmp.Save($png, [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()
Write-Host ("SAVED {0}" -f $png)