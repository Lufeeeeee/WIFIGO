# WiFiGO

Windows 11 移动热点管理客户端（PRD v3.1 全量实现）：共享校园网连接的同时，对 Panabit RaaS 门户隐藏多终端共享特征——26 项检测面（D1~D26）全量覆盖，验收判据 A1~A20。

## 构建前置

| 项 | 要求 |
|---|---|
| SDK | .NET 8 SDK（8.0.4xx，`net8.0-windows10.0.26100.0`） |
| Windows SDK | 10.0.26100 targeting pack（`TetheringWiFiAuthenticationKind` / 6 GHz 需要；`SupportedOSPlatformVersion=19041` 保证旧系统可运行） |
| 平台 | x64（`PlatformTarget=x64`） |
| 自检 | `dotnet --list-sdks` 应列出 8.0.4xx；缺 Windows SDK 26100 时编译报错且提示不明显 |

SDK 装在用户目录时（如 `C:\Users\admin\.dotnet`），先设 `$env:DOTNET_ROOT` 或用完整路径调用 `dotnet.exe`。

## 构建 / 测试 / 运行

```powershell
dotnet build WiFiGo.sln -c Release
dotnet test  tests/WiFiGo.UnitTests -c Release
dotnet run   --project src/WiFiGo.App
```

发布（自包含 win-x64，含 Watchdog 与配置）：

```powershell
.\build\publish.ps1            # 产物：artifacts/win-x64\
.\build\publish.ps1 -SkipTests # 跳过单测门
```

全量验收（A1~A20 映射 + 运行时只读检查）：

```powershell
pwsh tests\verify.ps1
```

## 数据面前置条件：WinDivert 原生件

包改写数据面（TTL/IPID/TCP 选项/TLS/SNI/QUIC/端口策略/探测防御）依赖 WinDivert 2.2 内核驱动。仓库 `native\` 已附带官方 x64 原生件（WinDivert 2.2.2，来源 github.com/basil00/WinDivert v2.2.2，许可见 `native\LICENSE`）：

```
native\WinDivert.dll      用户态库（47 KB）
native\WinDivert64.sys    内核驱动（92 KB）
```

`build\publish.ps1` 会把二者复制进产物根目录（另留 `native\` 留档）。若替换为其他版本或文件缺失，程序照常启动，但数据面降级（E3001）：热点、DNS 代理、Captive 代答、NTP 代答、会话/流量整形仍可用，包级归一化不生效。首次启动数据面需要管理员权限加载内核驱动。

## 运行时数据根

`%LOCALAPPDATA%\WiFiGO\`

```
config\settings.json            首次运行从程序目录 config\ 复制；之后以数据根为准
config\dns-blacklist.txt        DNS/SNI 策略表（<action> <domain>，88 行默认表）
state\backup.json               还原点（12 项系统状态，启动时捕获）
state\last-recovery.json        --recover 结果（restored + errors）
state\metrics.json              运行指标（5 s 覆写，PRD 20.9.4）
state\clock.json                TCP TS 时钟持久化（跨重启连续，PRD 20.9.3）
state\valve.log                 安全阀触发记录
state\heartbeat                 心跳（2 s 写；Watchdog 6 s 判 stale）
logs\ · crash\                  日志与崩溃转储
```

## 关键交互

- **关窗**：三选确认——停止并退出 / 隐藏到托盘 / 取消。
- **托盘**：打开主窗口 / 停止并退出 / 仅退出（=隐藏到托盘）；状态点 绿=Running、黄=Degraded/冷启动/限速、红=Failed/安全阀。
- **急停热键**：`Ctrl+Alt+Shift+X`（`Safety.EmergencyHotkey` 可改）——安全阀熔断 + 立即停止。
- **崩溃恢复**：进程崩溃后 Watchdog 检测心跳 stale → `WiFiGo.App.exe --recover`（headless 12 项还原，退出码 0/1/2）→ 重启主程序。主动退出会先杀 Watchdog，不触发恢复。
- **单实例**：互斥体 `Local\WiFiGO.Desktop`。

## 项目结构

```
src\WiFiGo.Core          配置/日志/指标/错误码/状态机/时钟/预检/冲突扫描/备份还原/安全阀
src\WiFiGo.Hotspot       Tethering 主路径、WiFiDirect 备路径、ICS(COM)、BSSID/MAC 随机化、射频仿生
src\WiFiGo.PacketEngine  WinDivert 封装、PacketContext/Pipeline、NatTable、TokenBucket、校验和
src\WiFiGo.Features      14 个归一化/策略 stage（D1~D20 数据面）
src\WiFiGo.DnsProxy      DnsBroker（UDP+TCP、ECS 剥离、缓存、QPS）、PolicyEngine、Captive、NTP
src\WiFiGo.Shaping       SessionShaper（会话上限/自适应）、TrafficShaper（每设备限速）、ColdStartGovernor
src\WiFiGo.Probe         PictureCheck 画像自检（A1~A11 采样评分）
src\WiFiGo.App           组合根 Orchestrator、WPF 主窗/托盘/设置/诊断、--recover 入口
src\WiFiGo.Watchdog      心跳监测 + 崩溃恢复 + 重启
tests\WiFiGo.UnitTests   20.11 测试矩阵 + pcap 回放 harness
tests\verify.ps1         A1~A20 验收脚本
build\publish.ps1        打包（含 native 检查）
```

依赖方向严格单向：`App → {Core, Hotspot, Probe, PacketEngine, Features, DnsProxy, Shaping}`；Features 不引用 Probe（画像采样经 Orchestrator 旁路注入）。

实机验证步骤与架构细节见 [docs/architecture.md](docs/architecture.md)；需求与检测面模型见 [prd.md](prd.md)。