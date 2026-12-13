# WiFiGO 打包脚本（T107）：发布 App + Watchdog，附带 WinDivert 原生件与配置。
# 用法：pwsh build\publish.ps1 [-SkipTests]
# 产物：artifacts\win-x64\（自包含 win-x64，含 WiFiGo.App.exe / WiFiGo.Watchdog.exe /
#       WinDivert.dll + WinDivert64.sys（若仓库 native\ 提供）/ config\ 默认配置 / README）。
param(
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$output = Join-Path $repoRoot 'artifacts/win-x64'

$dotnet = 'C:\Users\admin\.dotnet\dotnet.exe'
if (-not (Test-Path $dotnet)) { $dotnet = 'dotnet' }   # 回退 PATH
$env:DOTNET_ROOT = 'C:\Users\admin\.dotnet'

Write-Host '== WiFiGO 打包 ==' -ForegroundColor Cyan

# ---- 0. 可选：先跑单测 ----
if (-not $SkipTests) {
    Write-Host '-- 运行单元测试 --'
    & $dotnet test (Join-Path $repoRoot 'tests/WiFiGo.UnitTests/WiFiGo.UnitTests.csproj') -c Release --nologo
    if ($LASTEXITCODE -ne 0) {
        Write-Host '单元测试失败，终止打包（可用 -SkipTests 跳过）。' -ForegroundColor Red
        exit $LASTEXITCODE
    }
}

# ---- 1. 清理并创建产物目录 ----
if (Test-Path $output) { Remove-Item $output -Recurse -Force }
New-Item -ItemType Directory -Path $output -Force | Out-Null

# ---- 2. 发布主程序（自包含 win-x64） ----
Write-Host '-- 发布 WiFiGo.App --'
& $dotnet publish (Join-Path $repoRoot 'src/WiFiGo.App/WiFiGo.App.csproj') `
    -c Release -r win-x64 --self-contained true -o $output
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# ---- 3. 发布 Watchdog（同一目录，崩溃恢复入口） ----
Write-Host '-- 发布 WiFiGo.Watchdog --'
& $dotnet publish (Join-Path $repoRoot 'src/WiFiGo.Watchdog/WiFiGo.Watchdog.csproj') `
    -c Release -r win-x64 --self-contained true -o $output
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# ---- 4. WinDivert 原生件（数据面必需；仓库 native\ 未提供时给出显著警告） ----
$nativeSrc = Join-Path $repoRoot 'native'
$needed = @('WinDivert.dll', 'WinDivert64.sys')
$missing = @()
foreach ($f in $needed) {
    $src = Join-Path $nativeSrc $f
    if (Test-Path $src) {
        Copy-Item $src (Join-Path $output $f) -Force
        # native\ 子目录留档
        New-Item -ItemType Directory -Path (Join-Path $output 'native') -Force | Out-Null
        Copy-Item $src (Join-Path $output "native/$f") -Force
        Write-Host "   已附带 $f"
    } else {
        $missing += $f
    }
}
if ($missing.Count -gt 0) {
    Write-Warning "缺少 WinDivert 原生件：$($missing -join ', ')。"
    Write-Warning '数据面（包改写）在补齐 native\WinDivert.dll + WinDivert64.sys 前不可用；'
    Write-Warning '下载：https://www.reqrypt.org/windivert.html（x64 版），放入仓库 native\ 后重跑本脚本。'
}

# ---- 5. 默认配置（首启向导/程序目录回退用） ----
$cfgDir = Join-Path $output 'config'
New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null
$repoSettings = Join-Path $repoRoot 'src/WiFiGo.App/config/settings.json'
$repoBlacklist = Join-Path $repoRoot 'src/WiFiGo.App/config/dns-blacklist.txt'
if (Test-Path $repoSettings) { Copy-Item $repoSettings $cfgDir -Force }
if (Test-Path $repoBlacklist) { Copy-Item $repoBlacklist $cfgDir -Force }

# ---- 6. 产物内 README ----
$readme = @"
WiFiGO —— 版本见 WiFiGo.App.dll 文件属性

启动：WiFiGo.App.exe（托盘常驻；首次运行读取 config\settings.json 并复制到 %LOCALAPPDATA%\WiFiGO\config\）
崩溃恢复：WiFiGo.App.exe --recover（Watchdog 自动调用，也可手动执行；退出码 0=全部还原 1=部分失败 2=无快照）
急停热键：Ctrl+Alt+Shift+X（可在 settings.json Safety.EmergencyHotkey 修改）

数据面前置条件：本目录须存在 WinDivert.dll 与 WinDivert64.sys（x64）。
缺失时程序可启动但数据面降级（E3001），仅 DNS/Captive/热点功能可用。

运行时数据根：%LOCALAPPDATA%\WiFiGO\
  config\settings.json · config\dns-blacklist.txt
  state\backup.json · state\last-recovery.json · state\metrics.json · state\clock.json · state\valve.log · state\heartbeat
  logs\ · crash\
"@
Set-Content -Path (Join-Path $output 'README.txt') -Value $readme -Encoding UTF8

# ---- 7. 清单 ----
Write-Host '-- 产物清单 --'
Get-ChildItem $output -File | Where-Object { $_.Name -match '^(WiFiGo|WinDivert|README)' } |
    ForEach-Object { '{0,-40} {1,10:N0} B' -f $_.Name, $_.Length }
$exeOk = (Test-Path (Join-Path $output 'WiFiGo.App.exe')) -and (Test-Path (Join-Path $output 'WiFiGo.Watchdog.exe'))
if (-not $exeOk) { Write-Host '错误：主程序或 Watchdog 未生成。' -ForegroundColor Red; exit 1 }
if ($missing.Count -eq 0) {
    Write-Host '打包完成（含 WinDivert 原生件）。' -ForegroundColor Green
} else {
    Write-Host '打包完成（缺 WinDivert 原生件——数据面不可用，见上方警告）。' -ForegroundColor Yellow
}