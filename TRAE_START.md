# 给 Trae AI 的启动指令（复制粘贴即可）

本仓库的完整需求在 `prd.md`。请严格按以下顺序执行，**不要一次性生成整个项目**。

---

## 第 0 步：先读，后写

1. 完整读 `prd.md`（16 章，894 行），重点看第 3、4、6、7、13 章。
2. 读 `config/dns-blacklist.txt` 了解策略表格式。
3. 输出 `docs/architecture.md`，内容包含：
   - 8 个 csproj 的依赖关系图
   - 数据面线程时序（文字版）
   - 首版实现范围（Phase 1：T01~T08、T14、T15、T19）
   - 你对 prd 中不确定点的疑问（如有，列出来即可，不要停下来等）

## 第 1 步：按任务表逐项实现

严格按 `prd.md` 第 13 章 `T01 → T20` 顺序推进。每完成一项：

- 产出可编译代码 + 对应单测
- 运行 `dotnet build` 与 `dotnet test`，全绿再进入下一项
- 在 `docs/progress.md` 追一行：`T0x 完成 · 变更文件 · 单测数`

## 第 2 步：Phase 1 交付底线

Phase 1 必须在**不加载 WinDivert 驱动**的情况下也能工作：

- 开热点（WinRT `NetworkOperatorTetheringManager`，失败回落 WiFiDirect + ICS）
- DNS 代理（`192.168.137.1:53`，黑名单 + ECS 剥离）
- IPv6 收敛（LAN 侧禁用 v6 绑定）
- 端口策略、会话统计
- 一键回滚（`state/backup.json` + `--recover`）

## 硬性技术约束（违反即返工）

| # | 约束 |
|---|---|
| 1 | TFM 必须 `net8.0-windows10.0.19041.0`，否则 WinRT 投影不可用 |
| 2 | 热点不得使用 `netsh wlan set hostednetwork`（本机驱动不支持 hosted network） |
| 3 | WinDivert P/Invoke 若自研，`Marshal.SizeOf<WINDIVERT_ADDRESS>()` 必须校验（x64 为 96）；优先用 NuGet `SharpDivert` |
| 4 | 数据面循环内禁止分配（`new`、LINQ、字符串拼接、闭包捕获） |
| 5 | 所有系统设置改动前必须写 `backup.json`，回滚幂等 |
| 6 | 数据面和 UI 分离：数据面线程不得触碰 WPF Dispatcher |
| 7 | 任何 WinRT 调用包 try/catch，异常必须映射到第 7.6 章错误码 |
| 8 | 不实现 TLS 解密、不装根证书、不修改系统信任库 |
| 9 | 不改动 WAN 网卡 IP/MAC（避免触发认证失效） |
| 10 | 每个 Feature 独立可开关，互不依赖 |
| 11 | **TLS ClientHello 归一（T26）默认 `whitelist` 模式**：只对白名单站点改写，且必须实现熔断（连续 3 次握手失败即加入 passthrough），宁可少改不可改坏 |
| 12 | **QUIC 阻断（T22）默认 `block`，但必须检测 `QUIC_NO_FALLBACK` 并自动放行该目标**，避免 App 完全不可用 |
| 13 | **主动探测防护（T24）禁止对探测源发起任何反制**，只做静默丢弃与本地记账 |
| 14 | 判定的权威依据是 `prd.md` 第 4 章 D1~D20 与第 11.1 节 A1~A15，**不要自行增加判定面** |
| 15 | **联网检测域名（captive/connectivitycheck/msftconnecttest/miui/hicloud 等）必须用 `captive` 动作，禁止 `block`**；黑洞化会让设备反复重试 |
| 16 | **冷启动 Bootstrap 阶段（T0~T0+10 s）必须关闭转发**，时长不得小于 5 s，不得为"启动更快"而跳过 |
| 17 | **BSSID 解耦只能改 Wi-Fi 网卡 MAC，绝不能碰 WAN 有线网卡** |
| 18 | 射频侧（D21）属能力边界外，代码与 UI 文案**不得承诺"射频侧不可见"**，只描述为"降低识别概率" |

## 目录结构（严格遵循 prd 13.1）

```
wifiGO/
├─ prd.md
├─ WiFiGo.sln
├─ config/{settings.json, settings.schema.json, dns-blacklist.txt}
├─ native/{WinDivert.dll, WinDivert64.sys, NOTICE.txt}
├─ src/
│  ├─ WiFiGo.App/           WPF
│  ├─ WiFiGo.Core/          配置/状态机/日志/备份
│  ├─ WiFiGo.Hotspot/       WinRT + ICS
│  ├─ WiFiGo.PacketEngine/  WinDivert 封装 + 管线
│  ├─ WiFiGo.Features/      D1~D12 归一模块
│  ├─ WiFiGo.DnsProxy/
│  ├─ WiFiGo.Shaping/
│  └─ WiFiGo.Probe/
├─ tests/{WiFiGo.UnitTests, fixtures}
├─ build/publish.ps1
└─ docs/architecture.md
```

## Phase 1 完成后必须能跑通的验收命令

```powershell
# 1. 编译与单测
dotnet build -c Release
dotnet test -c Release

# 2. 以管理员启动
.\src\WiFiGo.App\bin\Release\net8.0-windows10.0.19041.0\WiFiGo.App.exe

# 3. 验证热点
Get-NetIPAddress -InterfaceAlias "本地连接* 1" -AddressFamily IPv4   # 应为 192.168.137.1

# 4. 验证 DNS 收敛（在接入热点的手机上执行，或本机指定 192.168.137.1 解析）
nslookup courier.push.apple.com 192.168.137.1                        # 应返回 0.0.0.0

# 5. 验证回滚
.\WiFiGo.App.exe --recover
Get-NetIPv4Protocol | Select-Object DefaultHopLimit                   # 应为 128
```

## 提交纪律

- 一项任务一个 commit，信息前缀 `feat:` / `fix:` / `test:`
- 不提交 `native/*.dll`、`native/*.sys` 到 Git（用 `.gitignore` 排除，另附下载说明）
- 不生成 `.git` 目录下的任何推送操作
- 不写 TODO 占位实现；写不完就只交付能跑的 Phase 1
