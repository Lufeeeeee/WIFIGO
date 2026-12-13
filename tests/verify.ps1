# WiFiGO 全量回归 + 验收脚本（T110）：A1~A20。
# 用法：
#   pwsh tests\verify.ps1              # 构建 + 全量单测 + A 码映射 + 运行时只读检查
#   pwsh tests\verify.ps1 -SkipBuild   # 跳过构建门（已构建过）
# 判定：
#   GREEN  = 有自动化证据（单测通过 / 运行时只读检查通过）
#   RED    = 构建或单测失败
#   MANUAL = 需真实环境抓包/长跑（脚本给出操作步骤）
#   SKIP   = 前置条件不满足（如应用未运行）
# 退出码：0 = 无 RED；1 = 有 RED。
param(
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Continue'
$repoRoot = Split-Path -Parent $PSScriptRoot
$dotnet = 'C:\Users\admin\.dotnet\dotnet.exe'
if (-not (Test-Path $dotnet)) { $dotnet = 'dotnet' }
$env:DOTNET_ROOT = 'C:\Users\admin\.dotnet'

$dataRoot = Join-Path $env:LOCALAPPDATA 'WiFiGO'
$stateDir = Join-Path $dataRoot 'state'

$results = @{}   # A码 → @{ Status; Evidence }
function Set-A($code, $status, $evidence) {
    $results[$code] = @{ Status = $status; Evidence = $evidence }
    Write-Host ("  [{0}] {1} — {2}" -f $status, $code, $evidence)
}

Write-Host '== WiFiGO 验收（T110 · A1~A20） ==' -ForegroundColor Cyan

# ============ 阶段 1：构建门 ============
$buildOk = $false
$warningCount = 0
if (-not $SkipBuild) {
    Write-Host '-- 阶段 1：构建（Release） --'
    $buildOut = & $dotnet build (Join-Path $repoRoot 'WiFiGo.sln') -c Release --nologo 2>&1 | Out-String
    $errLines = ($buildOut | Select-String -Pattern 'error CS').Count
    $warnLines = ($buildOut | Select-String -Pattern 'warning CS').Count
    $warningCount = $warnLines
    if ($buildOut -match '已成功生成' -and $errLines -eq 0) { $buildOk = $true }
    Write-Host ("  构建：{0}（错误 {1}，警告 {2}）" -f $(if ($buildOk) { '成功' } else { '失败' }), $errLines, $warnLines)
    if (-not $buildOk) {
        $buildOut | Select-String -Pattern 'error CS' | Select-Object -First 20 | ForEach-Object { Write-Host "  $_" }
    }
} else {
    Write-Host '-- 阶段 1：构建（跳过） --'
    $buildOk = $true
}

# ============ 阶段 2：全量单测 ============
$testOk = $false
$parsed = @()
Write-Host '-- 阶段 2：单元测试（全量） --'
$testOut = & $dotnet test (Join-Path $repoRoot 'tests/WiFiGo.UnitTests/WiFiGo.UnitTests.csproj') `
    -c Release --nologo --logger 'console;verbosity=detailed' 2>&1 | Out-String
# 控制台 logger 的结果词随系统区域本地化：英文 Passed/Failed，简中 已通过/已失败——两种都收
foreach ($m in [regex]::Matches($testOut, '(?m)^\s*(Passed|Failed|已通过|已失败)\s+([A-Za-z0-9_\.]+)')) {
    $outcome = if ($m.Groups[1].Value -in @('Passed', '已通过')) { 'Passed' } else { 'Failed' }
    $parsed += [pscustomobject]@{ Outcome = $outcome; Name = $m.Groups[2].Value }
}
$passedCount = ($parsed | Where-Object { $_.Outcome -eq 'Passed' }).Count
$failedCount = ($parsed | Where-Object { $_.Outcome -eq 'Failed' }).Count
# 汇总行判定：必须有汇总行且无失败才算全绿——
# 防止构建失败/崩溃导致「0 通过 0 失败」被误判为 PASS。
# 汇总行三种形态：xunit 英文 "Passed!"、xunit 简中 "已通过!"、dotnet test 简中 "测试运行成功。"
$summaryOk = ($testOut -match '已通过!' -or $testOut -match 'Passed!' -or $testOut -match '测试运行成功')
$testOk = $summaryOk -and ($failedCount -eq 0) -and ($passedCount -gt 0)
Write-Host ("  测试：通过 {0}，失败 {1}{2}" -f $passedCount, $failedCount, $(if ($testOk) { '' } else { '（异常，见下方输出）' }))
if (-not $SkipBuild -and -not $buildOk) { $testOk = $false }
if (-not $testOk) {
    Write-Host '  测试输出末尾 15 行：'
    ($testOut -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 15) | ForEach-Object { Write-Host "  $($_.TrimEnd())" }
}

# ============ 阶段 3：A 码映射（按测试类名子串） ============
Write-Host '-- 阶段 3：A1~A20 判据映射 --'

function Test-Covered([string[]]$classNames) {
    foreach ($cls in $classNames) {
        $hits = $parsed | Where-Object { $_.Name -like "*$cls*" }
        if ($hits) {
            $p = @($hits | Where-Object { $_.Outcome -eq 'Passed' }).Count
            $f = @($hits | Where-Object { $_.Outcome -eq 'Failed' }).Count
            if ($f -eq 0 -and $p -gt 0) { return $true }
            if ($f -gt 0) { return $false }
        }
    }
    return $null   # 未找到对应用例
}

# A1~A7、A11~A18、A20：单测映射
$map = @(
    @{ Code = 'A1';  Desc = 'TTL 唯一（出站 TTL 集合={128}）';        Classes = @('TtlNormalizer') },
    @{ Code = 'A2';  Desc = 'IPID 零化（DF=1 全为 0）';               Classes = @('IpIdNormalizer') },
    @{ Code = 'A3';  Desc = 'TS 斜率一致（单调/回拨/重启连续）';      Classes = @('TcpTimestamp', 'LifecycleKeeper') },
    @{ Code = 'A4';  Desc = 'SYN 选项一致（20B→模板，28B 不改）';     Classes = @('TcpOption') },
    @{ Code = 'A5';  Desc = 'UA 唯一（明文 HTTP）';                    Classes = @('HttpHeader') },
    @{ Code = 'A6';  Desc = '心跳域名零外发（黑名单本地拦截）';       Classes = @('DnsBroker', 'PolicyEngine') },
    @{ Code = 'A7';  Desc = '会话量级（自适应上限）';                  Classes = @('SessionShaper') },
    @{ Code = 'A9';  Desc = '回滚完整性（12 项还原一致）';            Classes = @('Backup') },
    @{ Code = 'A11'; Desc = 'JA3 指纹一致（ClientHello 重排）';       Classes = @('TlsHello', 'TlsFuse') },
    @{ Code = 'A12'; Desc = 'QUIC 零出站（UDP:443 丢弃）';            Classes = @('QuicPolicy') },
    @{ Code = 'A13'; Desc = '探测零响应（无 NAT SYN 丢弃）';          Classes = @('ProbeGuard') },
    @{ Code = 'A14'; Desc = '窗口/TOS 一致（window=65535，TOS=0）';   Classes = @('TcpWindow', 'TosNormalizer') },
    @{ Code = 'A15'; Desc = 'SNI 收敛（黑名单外发=0）';               Classes = @('SniPolicy') },
    @{ Code = 'A16'; Desc = '冷启动无阶跃（三阶段参数）';             Classes = @('ColdStart') },
    @{ Code = 'A17'; Desc = 'Bootstrap 静默（0-10s 会话=0）';         Classes = @('ColdStart', 'SessionShaper') },
    @{ Code = 'A18'; Desc = 'Captive 零上游（代答 302）';             Classes = @('Captive', 'DnsBroker') },
    @{ Code = 'A19'; Desc = '统一画像（透传/管线一致）';              Classes = @('Passthrough', 'PacketPipeline', 'Pipeline') },
    @{ Code = 'A20'; Desc = '生命周期连续（clock.json 续接）';        Classes = @('LifecycleKeeper', 'TcpTimestamp') }
)

foreach ($item in $map) {
    $covered = Test-Covered $item.Classes
    if ($covered -eq $true) {
        Set-A $item.Code 'GREEN' ("单测覆盖并通过（{0}）" -f ($item.Classes -join '/'))
    } elseif ($covered -eq $false) {
        Set-A $item.Code 'RED' ("对应用例失败（{0}）" -f ($item.Classes -join '/'))
    } else {
        Set-A $item.Code 'MANUAL' ("未找到自动用例（{0}）——需真实抓包验证" -f ($item.Classes -join '/'))
    }
}

# A8：IPv6 无暴露——运行时只读检查（应用运行过则查 LAN 适配器 v6 绑定状态）
$a8Done = $false
$lanAdapters = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceDescription -match 'Microsoft 网络共享适配器|Local Area Connection*|Wi-Fi Direct' -or $_.Name -match '本地连接|Local Area Connection' }
if ($lanAdapters) {
    $v6Exposed = $false
    foreach ($ad in $lanAdapters) {
        $bindings = Get-NetAdapterBinding -Name $ad.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
        if ($bindings -and $bindings.Enabled) { $v6Exposed = $true }
    }
    if (-not $v6Exposed) { Set-A 'A8' 'GREEN' 'LAN 适配器 ms_tcpip6 绑定已禁用（只读检查）'; $a8Done = $true }
    else { Set-A 'A8' 'MANUAL' '检测到 LAN 适配器仍启用 IPv6——若应用未运行属正常（启动后才会禁用）' }
} else {
    Set-A 'A8' 'SKIP' '未找到热点 LAN 适配器（应用未运行过）——启动热点后重跑本检查'
}
if (-not $a8Done) { } # A8 已在上面落定

# A9 运行时佐证：backup.json 存在且 12 字段可解析（只读，不执行还原）
$backupPath = Join-Path $stateDir 'backup.json'
if (Test-Path $backupPath) {
    try {
        $snap = Get-Content $backupPath -Raw | ConvertFrom-Json
        $fields = @('createdAt','defaultHopLimit','ipv6DisabledAdapters','teredoState','isatapState',
                    'wifiMacOriginal','wifiAdapterName','wifiPowerSaveOriginal','dnsServers','dnsAdapter',
                    'serviceStartTypes','icsPublicConnection','icsPrivateConnection')
        $missingF = @($fields | Where-Object { $snap.PSObject.Properties.Name -notcontains $_ })
        if ($missingF.Count -eq 0) {
            Set-A 'A9-runtime' 'GREEN' 'backup.json 12+ 字段齐全（只读校验；完整还原比对见 MANUAL A9）'
        } else {
            Set-A 'A9-runtime' 'MANUAL' ("backup.json 缺字段：{0}" -f ($missingF -join ','))
        }
    } catch {
        Set-A 'A9-runtime' 'MANUAL' 'backup.json 解析失败'
    }
} else {
    Set-A 'A9-runtime' 'SKIP' 'backup.json 不存在（应用尚未启动过）'
}

# A20 运行时佐证：clock.json 存在且可解析
$clockPath = Join-Path $stateDir 'clock.json'
if (Test-Path $clockPath) {
    try {
        $clk = Get-Content $clockPath -Raw | ConvertFrom-Json
        if ($clk.ts0 -ne $null -and $clk.epoch) { Set-A 'A20-runtime' 'GREEN' 'clock.json 存在且 ts0/epoch 齐全（重启续接由单测覆盖）' }
        else { Set-A 'A20-runtime' 'MANUAL' 'clock.json 字段不全' }
    } catch { Set-A 'A20-runtime' 'MANUAL' 'clock.json 解析失败' }
} else {
    Set-A 'A20-runtime' 'SKIP' 'clock.json 不存在（应用尚未运行）'
}

# A10：72h 稳定长跑——脚本无法自动判定，给出操作
Set-A 'A10' 'MANUAL' '72h 长跑：启动热点保持 72h，观察 crash\ 目录为空且 %LOCALAPPDATA%\WiFiGO\logs 内存/句柄无异常增长（任务管理器 WiFiGo.App.exe）'

# ============ 阶段 4：MANUAL 项操作提示 ============
Write-Host '-- 阶段 4：需真实环境的验收项（MANUAL） --'
$manualTips = @{
    'A1'  = '出站抓包 500 帧（Wireshark 过滤器 ip.src==192.168.137.x），断言 ip.ttl 集合={128}'
    'A2'  = '抓包过滤 (ip.flags.df==1)，断言 ip.id 100% 为 0（DF=0 序列/分片组由单测覆盖）'
    'A3'  = '20 条连接 TCP TSval 线性拟合，斜率标准差/均值 < 1%'
    'A4'  = '20 个 SYN 抓包，选项序列 100% 等于模板（模板须先用真实抓包校准 TcpOption.SynTemplate）'
    'A5'  = '明文 HTTP 200 请求抓包，唯一 User-Agent = 1'
    'A11' = '三设备（Win/Android/iOS）访问同一 HTTPS 站点，JA3 哈希完全相同'
    'A12' = '抓包 10 min，UDP 443 出站包数 = 0'
    'A13' = 'WAN 侧另一主机 nmap -Pn -p 1-1024 <LAN网关>，全端口 filtered、0 响应包'
    'A14' = 'SYN 抓包 50 个 window 全 65535；普通包 200 个 TOS 全 0'
    'A15' = '1000 条 TLS 连接，黑名单 SNI 外发数 = 0'
    'A16' = '热点开启后 60 s 内采样会话数：新建 SYN 峰值 ≤ 15/s，会话曲线斜率 < 30/s'
    'A17' = '抓包 T0~T0+10 s：WAN 侧新增流量包数 = 0（Portal 心跳除外）'
    'A18' = '三平台设备连入 10 min：检测域名在 WAN 侧出现次数 = 0；设备均显示已联网'
    'A19' = '热点关闭/开启两种状态各抓 500 帧：TTL、IPID、JA3 取值完全相同'
    'A20' = '关闭热点 5 min 后重开：TSval 曲线无跳变；JA3 与关闭前一致；clock.json 未重置'
    'A9'  = '启动热点→记录 12 项系统状态→强杀进程→--recover→脚本比对 12 项全等'
}
foreach ($code in ($results.Keys | Sort-Object)) {
    if ($results[$code].Status -eq 'MANUAL' -and $manualTips.ContainsKey($code)) {
        Write-Host ("  {0}：{1}" -f $code, $manualTips[$code])
    }
}

# ============ 汇总 ============
Write-Host ''
Write-Host '== 验收汇总 ==' -ForegroundColor Cyan
$red = @($results.Keys | Where-Object { $results[$_].Status -eq 'RED' })
$green = @($results.Keys | Where-Object { $results[$_].Status -eq 'GREEN' })
$manual = @($results.Keys | Where-Object { $results[$_].Status -eq 'MANUAL' })
$skip = @($results.Keys | Where-Object { $results[$_].Status -eq 'SKIP' })
Write-Host ("  构建：{0}（警告 {1}）  单测：通过 {2} / 失败 {3}" -f $(if ($buildOk) { 'GREEN' } else { 'RED' }), $warningCount, $passedCount, $failedCount)
Write-Host ("  GREEN {0} 项：{1}" -f $green.Count, ($green -join ', '))
if ($manual.Count) { Write-Host ("  MANUAL {0} 项：{1}" -f $manual.Count, ($manual -join ', ')) }
if ($skip.Count) { Write-Host ("  SKIP {0} 项：{1}" -f $skip.Count, ($skip -join ', ')) }
if ($red.Count) { Write-Host ("  RED {0} 项：{1}" -f $red.Count, ($red -join ', ')) -ForegroundColor Red }

if (-not $buildOk -or -not $testOk -or $red.Count -gt 0) {
    Write-Host '验收结果：FAIL' -ForegroundColor Red
    exit 1
}
Write-Host '验收结果：PASS（自动化部分全绿；MANUAL 项按上方步骤在真实环境补验）' -ForegroundColor Green
exit 0