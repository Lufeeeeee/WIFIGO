# WiFiGO — 单终端画像网络共享客户端

**产品需求文档（PRD）· v1.0**

| 项目 | 内容 |
|---|---|
| 产品代号 | WiFiGO |
| 交付对象 | Trae AI（按本文档第 13 章任务清单直接编码） |
| 目标平台 | Windows 11 (10.0.26300 及以上) / x64 |
| 主技术栈 | .NET 8 (WPF) + CsWinRT + WinDivert 2.2.2 + 自研 DNS 转发 |
| 数据面形态 | 内核态 WinDivert 旁路改写 + 用户态 NAT/热点/服务编排 |
| 文档定位 | 工程实现规格书，含 API 骨架、包处理伪码、配置 Schema、验收指标 |
| 版本 | 3.1（v3.1 新增第 21 章现阶段应用分析：TFM 差异、SSID 禁用词缺失、构建环境悖论、根因与破局路径） |

**修订记录**

| 版本 | 变更 | 影响章节 |
|---|---|---|
| 1.0 | 初版：D1~D12 判定面、FR-01~FR-13、T01~T20 | 全文 |
| 1.1 | 增补 D13~D20（TLS 指纹 / QUIC / H2 SETTINGS / TCP 窗口 / TOS / SNI / NTP / 主动探测）、FR-14~FR-19、7.7 TLS 改写规格、T21~T27、A11~A15 判据 | 4.1.2、6、7.7、11.1、13、14 |
| 1.2 | 增补 D21~D26（射频/SSID、BSSID 解耦、冷启动阶跃、Captive 探测、统一路径、生命周期）、FR-20~FR-25、5.4 生命周期时序、T28~T33、A16~A20、错误码 E2101/E4002/E6001；修订 DNS 策略：联网检测域名由 `block` 改为 `captive` | 4.1.3、5.4、6、7.6、11.1、13、14、config/dns-blacklist.txt |
| 1.3 | 新增第 17 章风险登记册（R1~R32，分 5 组、按 E/R/U 分类）。修正 6 个设计缺陷：Bootstrap 断网改限速、Captive 加认证态联动、补 fail-open 与看门狗、MAC 改双向验证、合成时钟单调保护、会话上限自适应 | 17、FR-21、FR-22、FR-23、FR-25、7.2 |
| 1.4 | 新增 FR-26 环境冲突预检（EDR/校园客户端/VPN 三类拒绝启动）、FR-27 自动安全阀（时长/流量/限速/急停）、FR-28 无痕运行；新增 R33~R40、17.9 四条路线对比、T34~T36；**修正 SSID 策略**（原"与学校同构"会触发 rogue AP 告警，改为禁止使用学校 SSID）；修正 ECH 对 JA3 无影响的判断 | 4.1.3、6、11.1、13、17 |
| **2.0** | **基于仓库实盘盘点**：新增第 18 章（18.1 基线快照、18.2 FR 逐项对照、18.3 八项 P0 偏差 D-1~D-8、18.4 代码级优化清单、18.5 增量路径 T38~T48、18.6 错误码重排、18.7 自测清单、18.8 下一轮指令）；按已发布代码重排 7.6 错误码，消除 E1001/E2002 语义冲突 | 7.6、18 |
| **2.1** | **第二轮实盘复核**：新增第 19 章。工程质量已修 11 项（单实例/托盘/关窗确认/DPI manifest/manager 缓存/diff 列表/取消令牌/异常分类/慢查询观测/README/architecture）；**防范检测能力仍 0/26**（grep 全仓无 WinDivert/Dns/TTL/Ja3 等标识）；SDK 仍缺失、项目骨架仍 2 个、`dns-blacklist.txt` 仍无人读 | 19 |
| **3.0** | **新增第 20 章完整实现规格**：20.1 项目骨架与 csproj 全文、20.2 Core 层（配置/日志/状态机/备份/预检/冲突/安全阀/生命周期）、20.3 PacketEngine（P/Invoke/解析/管线/fail-open）、20.4 Features 逐模块（D1~D26 类签名+算法+边界+测试）、20.5 DnsProxy（Broker/Cache/Policy/Captive/NTP）、20.6 Shaping、20.7 Probe、20.8 UI、20.9 数据契约、20.10 常量总表、20.11 测试矩阵、20.12 T49~T110 任务分解、20.13 开发 Checklist | 20 |
| **3.1** | **第三轮应用分析**：新增第 21 章。登记 TFM 由 19041 升为 26100 的差异（合理升级但需构建前置）、SSID 禁用词校验缺失（R-2，测试里把 "WiFiGO" 当合法值）、配置保存竞态（R-3）、**构建环境悖论（R-4：产物存在但本机无法重建）**；给出 8 阶段完成度矩阵（整体 4%，壳 55%）与 7 步破局路径 | 21 |

---

## 1. 背景与目标

### 1.1 背景

目标网络为校园网，接入侧部署 Panabit 系列流控/审计网关，认证入口为 Panabit RaaS 门户（`http://172.24.9.106/`，nginx/1.24.0，Yii2 后端，前端 `raas.js`）。该网关具备**多终端共享识别**能力：当同一账号下出现多个不同操作系统的终端流量特征时，网关会将账号标记为共享用户，触发限速、强制重认证或断网。

学生宿舍/教室场景中，常见诉求是：笔记本完成一次认证后，将网络通过本机 Wi-Fi 热点分发给手机、平板、第二台电脑使用，且**不被网关识别为多终端共享**。

现有可用工具（Windows 自带移动热点）会直接暴露多终端特征：TTL 混合、IPID 序列分裂、TCP 时间戳偏移差异、明文 UA 多样、各平台心跳域名并发出现、NAT 会话数突增。因此需要一个**在数据面做特征收敛**的客户端。

### 1.2 产品定义

WiFiGO 是一个 Windows 桌面客户端，工作于"认证主机 = 唯一出口终端"的模型下：

1. 由本机完成校园网认证（门户登录由人工完成，软件不介入认证流程）；
2. 软件开启 Wi-Fi 热点，建立**三层 NAT 转发**（非二层桥接）；
3. 软件在 WAN 侧（认证网卡）对**所有转发流量做终端特征收敛**，使全网出口流量呈现**单一终端画像**；
4. 软件对内网侧做设备准入、并发整形、广播抑制，使网关侧观测到的行为量级与单终端一致；
5. 软件提供一键启动 / 一键停止 / 一键回滚，任何异常可在 3 秒内恢复原始网络状态。

### 1.3 关键指标（产品级）

| 指标 | 目标值 |
|---|---|
| 出口终端画像一致度（见 11.1 判定法） | ≥ 95% |
| 支持同时在线内网终端数 | 1~4（默认上限 3） |
| 转发吞吐（千兆有线出口） | ≥ 300 Mbps，包处理延迟增量 p95 ≤ 0.8 ms |
| CPU 占用（50 Mbps 满载） | ≤ 6%（4 核基准） |
| 热点建立耗时 | ≤ 8 s |
| 异常恢复 / 回滚耗时 | ≤ 3 s |
| 连续运行稳定性 | 72 h 无内存增长 > 50 MB |

### 1.4 非目标

- 不实现门户账号的自动注册、自动登录、密码代填；
- 不实现 TLS 中间人解密（不安装根证书、不修改系统信任库）；
- v1.1 的 TLS ClientHello 归一化（D13）只重排**明文握手字段**（密码套件顺序、扩展顺序、曲线顺序），不涉及解密、不替换证书、不改动加密载荷，与上一条不冲突；
- 不修改网关侧任何配置，不向网关发起扫描或探测行为；
- 不提供跨网段代理、不以本机为跳板为外部用户提供出口。

---

## 2. 术语表

| 术语 | 含义 |
|---|---|
| WAN 侧 | 完成校园网认证的物理网卡（本机为「以太网 2」，索引 9） |
| LAN 侧 | 热点虚拟网卡（ICS 默认 `192.168.137.1/24`，接口名「本地连接* 1/2」） |
| 终端画像 | 网关从流量中聚合出的一组终端特征（TTL、IPID 行为、TS 时钟、UA、DNS 集合、会话量） |
| 特征收敛 | 将多终端产生的差异化信号统一为单终端取值的过程 |
| 归一化动作 | 针对某一判定面的具体包改写 / 策略动作 |
| 判定面 | 网关可用于区分终端的观测维度（见 4.1） |
| 会话 | 一条五元组（srcIP, srcPort, dstIP, dstPort, proto）连接 |
| 合成时钟 | 由软件生成的单调递增 TCP 时间戳序列，取代各终端真实时钟 |

---

## 3. 运行环境基线（实机采集，编码时按此假定）

```
主机：Windows 11 家庭版 中文版  Build 10.0.26300
CPU/内存：按 4 核 8G 基准
WAN 网卡：Realtek USB GbE（ifIndex 9，MAC 98:fc:84:e2:bd:f4）
WAN 地址：10.250.251.228/16，网关 10.250.255.254（回包 TTL=128）
认证门户：http://172.24.9.106/  （Panabit RaaS，回包 TTL=63 → 服务端 Linux）
DNS：114.114.114.114 / 8.8.8.8（当前手动设置，NXDOMAIN 正常返回，无劫持）
公网出口：220.249.172.238（福建福州联通）
Wi-Fi 网卡：RZ616 Wi-Fi 6E（MAC 4c:42:cf:88:50:d3，支持 802.11ax / WPA3 / 802.11w）
Wi-Fi Direct 虚拟适配器：已存在 2 个（「本地连接* 1」「本地连接* 2」）
Hosted Network（netsh wlan hostednetwork）：不支持 → 必须走 WinRT 路线
服务：icssvc=Stopped/Manual，SharedAccess=Stopped/Manual，WlanSvc=Running
防火墙：Domain=On，Private=Off，Public=Off
IPv4 DefaultHopLimit：128
HVCI / Device Guard：未启用（WinDivert 驱动可正常加载）
TCP 全局：Auto-Tuning=normal，ECN=disabled，RFC1323 Timestamps=allowed
工具链：.NET SDK ✓ / Python 3.13 ✓ / Node ✓ / MinGW gcc ✓ / git ✓
缺失（需随包分发或安装）：WinDivert 2.2.2、MSVC（可选）、Npcap（仅调试用）
```

**结论性约束（写进代码）：**

1. 热点只能通过 `Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager` 或 `Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisher` 实现，`netsh wlan set hostednetwork` 在本机必然失败，不得作为主路径。
2. 项目 TFM 必须为 `net8.0-windows10.0.19041.0`，否则无法直接调用 WinRT 投影。
3. WinDivert 驱动可加载，无需关闭 Secure Boot、无需测试签名。
4. ICS 固定网段 `192.168.137.1/24`，LAN 侧网关与 DNS 均指向该地址。

---

## 4. 判定面分析与收敛映射

> 本章是产品技术核心。Trae AI 实现时，**每个判定面对应一个独立的 Feature 模块**，模块之间通过统一的包处理管线串联。

### 4.1 判定面清单

| # | 判定面 | 网关典型观测信号 | 多终端暴露方式 | 收敛动作 | 实现模块 | Phase |
|---|---|---|---|---|---|---|
| D1 | IPv4 TTL | 同一源 IP 出站包 TTL 分布 | Win=128 / Android-Linux=64 / iOS=64 / macOS=64 / 打印设备=255，混合即判多机 | 出站统一改写为 `TTL_TARGET`（默认 128，与认证主机一致）；入站回程包统一改写为固定值避免内网侧暴露差异 | `TtlNormalizer` | 2 |
| D2 | IPv4 ID | IP 头的 Identification 序列 | Windows 为按目标递增/随机，Linux 多为 0 或 per-flow 递增，序列断裂即判多机 | 按"单机模式"重写：DF=1 时置 0；分片包保持同分片组一致；其余按 per-flow 单调递增 | `IpIdNormalizer` | 2 |
| D3 | TCP 时间戳 | `TSval` 递增速率（时钟偏移）与初值 | 各终端时钟偏移不同（ppm 差异）、TSval 初值随机，多终端并存时出现多条斜率 | 以合成时钟替换出站 `TSval`，入站 `TSecr` 同步换算；斜率统一为固定 ppm | `TcpTimestampNormalizer` | 3 |
| D4 | TCP 选项指纹 | SYN 中 MSS/WS/SACK/TS/NOP 顺序 | Windows/Android/iOS 选项顺序与窗口缩放差异明显 | 出站 SYN 重写为单一模板（见 6.5.3），并锁定该连接后续选项 | `TcpOptionNormalizer` | 2 |
| D5 | 明文 HTTP 头 | `User-Agent`、`Accept-Language`、`sec-ch-ua`、`Referer` | 同 IP 并发出现 Chrome-Win / Safari-iOS / Android-WebView 三套 UA | 80 端口出站请求头等长重写为统一 UA 模板；`Accept-Language` 固定 | `HttpHeaderNormalizer` | 3 |
| D6 | DNS 查询集合 | 查询域名集合、QPS、EDNS 参数 | 同一 IP 同时请求 apple/miui/hicloud/gstatic/msft 等平台专属域名 | 内网 DNS 全部由主机代理；命中「平台心跳域名表」的查询直接返回 NXDOMAIN 或 0.0.0.0；剥离 ECS；EDNS 参数统一 | `DnsBroker` | 1 |
| D7 | NAT 会话数 | 单 IP 并发会话总数、新建速率 | 4 台设备同时刷视频可达 800+ 会话、新建 SYN 速率突增 | 总并发上限（默认 300）、单设备上限（默认 100）、新建速率令牌桶、超限丢弃新 SYN（不 RST，避免暴露） | `SessionShaper` | 2 |
| D8 | 设备专属端口 | 5223(APNs)、5228/5230(GCM)、5222、1900(SSDP)、5353(mDNS) | 多设备各建一条长连，条数与在线设备数强相关 | 出站丢弃平台推送端口长连（配置化）；内网侧 mDNS/SSDP/LLMNR 广播不出 LAN | `PortPolicy` | 1 |
| D9 | IPv6 存在性 | 同 IP 的 v6 前缀、v6 流是否存在 | 部分终端走 v6、部分走 v4，形成双画像分裂 | 全局关闭热点侧 IPv6 RA 与转发；WAN 侧 v6 仅由主机自身使用（可配置为全关） | `Ipv6Controller` | 1 |
| D10 | 主动探测响应 | 网关对内网侧主机名的反查、对 80/443 的探测 | 主机名、HTTP Server 头、页面标题暴露设备类型 | 关闭 LAN 侧 SMB/NetBIOS/UPnP 主机名广播；不在 LAN 侧监听任何对外服务端口 | `LanHardening` | 1 |
| D11 | 流量形态 | 大流量并发、P2P 特征、多路视频 | 单终端不会同时开 6 路视频 + BT | 每设备下行/上行限速（默认 8/2 Mbps）；识别并阻断 BT/磁力特征端口 | `TrafficShaper` | 2 |
| D12 | 认证态一致性 | Portal 会话心跳、在线 IP-MAC 绑定 | 热点切换导致 MAC/IP 变化引发重认证 | 保持 WAN 侧 MAC/IP 稳定；热点启停不触碰 WAN 网卡配置 | `WanGuard` | 1 |

### 4.1.2 扩展判定面 D13~D20（v1.1 增补，HTTPS 时代的真正主战场）

> D1~D12 解决的是"网络层与明文层"的画像分裂。但现代流量 90% 以上是 TLS/QUIC 加密，**明文 UA 改写对 HTTPS 完全无效**。Panabit 2023 之后的版本具备 SSL 指纹与协议解析能力，因此必须补上下面 8 个判定面，否则前面 12 项做满分，仍会在 HTTPS 流量上暴露。

| # | 判定面 | 网关侧能力 | 多终端暴露方式 | 收敛动作 | 模块 | Phase | 风险 |
|---|---|---|---|---|---|---|---|
| D13 | TLS ClientHello 指纹（JA3/JA4） | 解析 ClientHello 明文字段，计算 JA3 = MD5(TLSVer,Ciphers,Exts,Curves,ECPf) | Win-Chrome、iOS-Safari、Android-WebView 的 JA3 **完全不同**，且同一 IP 下出现 3 个 JA3 即铁证 | 出站 ClientHello 就地改写：cipher suite 顺序、extension 顺序、`supported_groups`、`ALPN`、GREASE 值统一为单一模板；只改顺序不改集合，避免协商失败 | `TlsHelloNormalizer` | 3 | 高 |
| D14 | QUIC Initial 指纹 | 解析 QUIC Initial（明文可解）中的 ClientHello 与传输参数 | Chrome/Edge 默认走 HTTP/3，iOS App 大量走 QUIC，与 IPv4 流特征叠加形成双画像 | 首选：LAN 侧丢弃 UDP 443，强制回落 TCP（浏览器自动降级，用户无感）；备选：统一 QUIC 版本与传输参数 | `QuicPolicy` | 2 | 低 |
| D15 | HTTP/2 SETTINGS 指纹 | 解析 h2 SETTINGS 帧 | `MAX_CONCURRENT_STREAMS` / `INITIAL_WINDOW_SIZE` / `MAX_FRAME_SIZE` / `HEADER_TABLE_SIZE` 组合可作稳定指纹 | SETTINGS 帧参数改写为模板（长度固定，可原地改） | `H2SettingsNormalizer` | 4 | 中 |
| D16 | TCP 初始窗口与 keepalive 节奏 | SYN 的 window 字段、长连接保活包时刻 | Win=65535 / Linux=29200 / iOS=65535；各 OS keepalive 间隔差异大（Win 2h、Linux 7200s、iOS 更短），多设备保活时刻分散暴露设备数 | SYN 窗口值归一为模板值；keepalive 包统一改由主机节奏发出（抑制内网侧保活） | `TcpWindowNormalizer` | 2 | 中 |
| D17 | IP TOS / DSCP | 读取 IPv4 TOS、IPv6 Traffic Class | iOS 语音/视频打 EF(46)，部分 Android 打 AF41/AF31，Windows 默认 0；混合即暴露 | TOS 统一置 0；语音场景可配置保留 EF（避免影响通话质量） | `TosNormalizer` | 2 | 低 |
| D18 | SNI 集合 | 解析 TLS ClientHello 的 SNI 明文 | 同一 IP 出现 `icloud.com` + `miui.com` + `microsoft.com` + `googleapis.com` 的 SNI 组合 | 与 DNS 黑名单同源：命中平台心跳域名的 SNI 直接丢弃连接（发 RST 或静默丢弃）；SNI 集合做白名单收敛 | `SniPolicy` | 3 | 中 |
| D19 | NTP 同步行为 | UDP 123 SNTP 请求的源端口、间隔、首选服务器 | 多设备各自同步，请求打散在不同时刻、源端口随机，条数与设备数正相关 | LAN 侧切断 UDP 123 出站；由主机 NTP 服务代答（返回主机时间，偏差可接受） | `NtpPolicy` | 1 | 低 |
| D20 | 主动探测响应 | 网关向被怀疑 IP 发起 TCP SYN / ICMP / 明文 HTTP 探测 | 主机若响应（RST、ICMP unreachable、80 端口有响应），探测结果直接暴露"背后不止一台设备"或"该 IP 提供共享服务" | 对非预期入站 SYN **静默丢弃**（不发 RST）；不响应 ICMP timestamp / address mask；不监听任何 WAN 可达端口；对探测特征 IP 建立临时黑名单 | `ProbeGuard` | 2 | 中 |

**为什么 D13 必须做（决策依据）**

```
明文 HTTP 占比（2020 年代校园网实测）：< 8%
HTTPS / QUIC 占比：> 90%
→ 只做 UA 改写 = 控制 8% 的流量
→ 不做 TLS 指纹归一 = 剩下 92% 的流量仍在裸奔
```

**D13 的技术边界（必须提前告知实现者）**

1. **只能改顺序，不能改集合**。改 cipher suite 集合会导致服务器协商失败；只改排列顺序，绝大多数服务器仍能正常握手（RFC 允许客户端任意顺序）。
2. **长度必须不变**，否则会影响后续 TCP 序列号。做法：GREASE 值固定、extension 顺序重排、`supported_groups` 顺序重排——三者都不改变 ClientHello 总长。
3. **会话复用（Session Ticket / PSK）场景不重写**，因为 ClientHello 结构不同（含 `pre_shared_key` 扩展），强行改会破坏 0-RTT。
4. **必须有失败熔断**：同一目标域名连续 3 次握手失败，自动加入 `tls.passthroughDomains` 白名单，不再改写该域名。这是产品可用性底线，优先级高于画像一致度。
5. **JA4 比 JA3 更细**（含 ALPN 首值、扩展数量、签名算法），但改写动作一致，不需要单独模块。

### 4.1.3 热点存在性暴露面 D21~D26（v1.2 增补）

> D1~D20 解决"多终端画像分裂"。但还有一类风险与之独立：**热点这个行为本身**在开启瞬间、射频侧、生命周期上留下的痕迹。即使只有一台设备连入，热点开启动作仍可能被识别。本章专门处理这一层。

| # | 暴露面 | 观测方 | 暴露方式 | 收敛动作 | 模块 | Phase |
|---|---|---|---|---|---|---|
| D21 | 射频侧 Beacon / Probe Response | 校园无线探针、AP 扫描 | AP 必须周期广播 Beacon 才能被连接，探针扫到即知"此处多了一个 AP" | **无法消除**。只能降低概率：5 GHz 优先（探针常只扫 2.4 G）、SSID 命名仿生（模仿校园/运营商命名规则，不用 "WiFiGO" 这类识别度高的名字）、不设默认名 | `RadioStealth` | 2 |
| D22 | BSSID 与主机网卡 MAC 关联 | 网关 + 无线侧联合分析 | BSSID 由 Wi-Fi 网卡 MAC 派生，若校方已登记该 MAC，可直接关联到人 | 修改 Wi-Fi 网卡 `NetworkAddress`（随机 MAC），使 BSSID 与物理 MAC 解耦；**WAN 有线网卡 MAC 不动**（不动认证态） | `BssidRandomizer` | 2 |
| D23 | 热点启动瞬间的流量阶跃 | 网关会话计数 | 会话数从 5 跳到 80、新建 SYN 从 2/s 跳到 40/s，阶跃曲线是"开了共享"的最强单一特征 | 三阶段冷启动治理：Bootstrap(0–10 s) 只开热点不转发；Ramp(10–60 s) 限额转发的 30%；Steady(>60 s) 放开 | `ColdStartGovernor` | 1 |
| D24 | 设备连入后的 Captive 探测 | 网关 DNS 日志 | iOS 请求 `captive.apple.com`、Android 请求 `connectivitycheck.gstatic.com`、Windows 请求 `www.msftconnecttest.com`——**多设备同时请求这几个域名 = 设备数暴露**；若被黑洞则反复重试，形成周期性特征 | **本地代答**（不是黑洞）：DNS 解析到 `192.168.137.1`，本地 HTTP 返回各平台"已联网"标准响应，上游零查询、设备零重试 | `CaptiveResponder` | 1 |
| D25 | 主机自身画像与转发流量不一致 | 网关全量流量 | 若只归一化转发流量，同一 IP 会同时出现"被改写的流量"和"未改写的主机流量"两套特征，**比不归一化更可疑** | 归一化管线**不按源 IP 过滤**，主机自身流量与转发流量走同一条管线、同一套参数 | `UnifiedPath` | 1 |
| D26 | 热点生命周期的重置痕迹 | 网关长期观测 | 反复开关热点导致合成时钟重置、JA3 会话基线重置、DNS 缓存清空，形成"周期性重启"模式 | 时钟基线与计数器持久化到 `state/clock.json`，热点重启后恢复；热点开关不产生任何 WAN 侧可观测变化 | `LifecycleKeeper` | 2 |

**本章的三条现实约束（必须写进实现，不得回避）**

1. **SSID 无法隐藏**。Windows 的 `NetworkOperatorTetheringAccessPointConfiguration` 与 `WiFiDirectAdvertisementPublisher` 均无 `Hidden` 属性，MediaTek MT7922 在 Windows 下也没有公开的 hidden SSID 私有 OID。因此"隐藏 SSID"这条路走不通，**不要在设计里写它**，改为"命名仿生 + 5 GHz 优先"。
2. **发射功率无法调整**。Windows 无公开 API，`netsh wlan` 不支持，驱动私有 OID 未文档化。所以"降低功率缩小暴露半径"不可实现。
3. **D21 只能降低概率、不能消除**。射频侧是否被发现，取决于学校是否部署了无线探针以及探针的扫描策略——这不在本软件的可控范围内。产品文案必须如实说明这一点，不得承诺"射频侧不可见"。

**D21 的 SSID 命名规则（v1.4 修正，此前版本写反了）**

| 优先级 | SSID 形态 | 理由 |
|---|---|---|
| **首选** | 运营商风格：`CMCC-XXXX`、`ChinaNet-XXXX`、`CU_XXXX`、`ChinaUnicom-XXXX` | WIDS 一般不对运营商热点告警；且这类名字在宿舍区密度高，不引起注意 |
| 次选 | 纯随机 8~10 位十六进制 / 无意义英文 | 无识别性 |
| **明令禁止** | 学校 SSID 及其任何变体（如 `FZRJ-*`、`FZRJ-Student`、学校全称缩写） | **这是最危险的做法**：WIDS 的非法 AP 判定逻辑正是"发现一个 SSID 与本校相同、但 BSSID 不在授权列表的 AP"，会直接触发 rogue AP 告警并做三角定位。用学校名字等于主动报警 |
| 禁止 | `WiFiGO`、`MyHotspot`、`Free WiFi`、`iPhone`、`AndroidAP`、`DIRECT-xx` | 规则库高频命中词 |

> **反直觉但重要**：很多校园 WIDS 对"未知 SSID"不告警（宿舍区私人路由器太多，告警会淹没），真正会告警的是"**仿冒本校 SSID 的 AP**"。所以热点名字要"普通且不像学校"，不是"像学校"。

### 4.2 收敛动作的分级原则

| 级别 | 手段 | 生效范围 | 可逆性 |
|---|---|---|---|
| L0 | 系统设置（`Set-NetIPv4Protocol`、关闭 v6、DNS 指向） | 全机 | 完全可逆，记录原值 |
| L1 | 用户态服务（DNS 代理、会话统计、限速） | 热点侧 | 停止即恢复 |
| L2 | 内核旁路改写（WinDivert） | WAN 侧逐包 | 关闭句柄即失效，卸载驱动即恢复 |
| L3 | 协议层重写（TS、HTTP 重组） | 特定流 | 同上 |

**所有 L0 动作必须写入 `state/backup.json`，回滚时逐项还原。** 这是硬性验收项。

### 4.3 收敛后的目标画像（验收参照）

```
TTL:            出站恒定 128
IPID:           DF 置位时为 0，否则 per-flow 单调递增
TCP TS:         合成时钟，起点随机、斜率 1000 Hz ± 0 ppm
TCP 选项:       MSS=1460, NOP,NOP,TS, SACK_PERM, WS=8
明文 UA:        Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
Accept-Language: zh-CN,zh;q=0.9
DNS:            仅主机代理发出的查询；平台心跳域名 0 命中
并发会话:       ≤ 300 总 / ≤ 100 单设备
IPv6:           LAN 侧无 RA、无 v6 转发
```

---

## 5. 系统架构

### 5.1 分层视图

```
┌──────────────────────────────────────────────────────────────┐
│  WiFiGo.App (WPF)                                            │
│  仪表盘 / 设备列表 / 策略开关 / 日志 / 一键回滚               │
├──────────────────────────────────────────────────────────────┤
│  WiFiGo.Core                                                 │
│  配置加载 · 状态机 · 依赖编排 · 备份还原 · 日志与指标          │
├───────────────┬───────────────┬──────────────┬───────────────┤
│ WiFiGo.Hotspot│ WiFiGo.DnsProxy│ WiFiGo.Shaping│ WiFiGo.Probe │
│ WinRT Tether  │ UDP/TCP 53     │ 会话统计/限速 │ 环境自检       │
│ WiFiDirect    │ 缓存/策略      │ 设备准入      │ 画像自测       │
│ ICS COM       │ ECS 剥离       │ 并发令牌桶    │ 抓包比对       │
├───────────────┴───────────────┴──────────────┴───────────────┤
│  WiFiGo.PacketEngine                                         │
│  WinDivert 句柄管理 · 收发包循环 · 解析/改写 · 校验和重算       │
├──────────────────────────────────────────────────────────────┤
│  WiFiGo.Features（按 D1~D12 一一对应，可独立启停）             │
│  Ttl / IpId / TcpTimestamp / TcpOption / HttpHeader /         │
│  PortPolicy / Ipv6 / LanHardening / SessionShaper / Traffic   │
├──────────────────────────────────────────────────────────────┤
│  WinDivert 2.2.2 (WinDivert.dll + WinDivert64.sys, 官方签名)   │
└──────────────────────────────────────────────────────────────┘
```

### 5.2 进程与线程模型

| 组件 | 宿主 | 线程 | 说明 |
|---|---|---|---|
| WinDivert 收包循环 ×1 | PacketEngine | 1 个专用线程（单句柄双向，靠 `Outbound` 分流；如需分离可开 2 个句柄 2 线程） | `ThreadPriority.Highest`，禁用线程池 |
| DNS 代理 | DnsProxy | 1 个 UDP 循环 + 按需 TCP 线程 | 异步 `Socket.ReceiveFromAsync` |
| 会话统计 | Shaping | 1 个 500 ms 定时器 | 调用 `GetExtendedTcpTable`，无包级开销 |
| 热点守护 | Hotspot | 1 个 2 s 轮询 + WinRT 事件 | 断线自动重启热点 |
| UI | App | WPF Dispatcher | 只读快照，不阻塞数据面 |

**约束：** 数据面线程内禁止 `lock` 大对象、禁止 LINQ、禁止字符串格式化；日志走无锁环形缓冲（`Channel<T>` 无界 → 后台落盘）。

### 5.3 数据流

```
内网终端 → 热点(AP) → ICS NAT(192.168.137.1) → Windows 路由 → [WinDivert outbound 钩子]
   → TTL 归一 → IPID 归一 → TCP 选项/TS 归一 → HTTP 头归一 → 端口策略 → 会话整形
   → WinDivertSend → WAN 网卡 → 校园网关

校园网关 → WAN 网卡 → [WinDivert inbound 钩子] → TS/TSecr 反向换算 → TTL 归一(隐藏多层跳数)
   → WinDivertSend → Windows 栈 → ICS → 热点 → 内网终端
```

DNS 独立路径：

```
内网终端 → 192.168.137.1:53 → DnsBroker → 策略匹配
   ├─ 命中黑名单 → 返回 0.0.0.0 / NXDOMAIN（不发往上游）
   └─ 未命中 → 转发 223.5.5.5 / 119.29.29.29（剥离 ECS、统一 EDNS）→ 缓存 → 回包
```

---

### 5.4 热点生命周期时序（v1.2 新增，实现时严格按此对齐）

```
T-∞     用户完成校园网认证（人工，软件不介入）
          WAN: 10.250.251.228  网关: 10.250.255.254  认证态: 有效

T0      点击"开启"
          ├─ Preflight: 管理员? WAN 可达? Wi-Fi 可用? 80 端口空闲?
          ├─ 写 backup.json（含原 MAC、原 hoplimit、原 v6 绑定）
          └─ 状态: Bootstrap 开始

T0+0s   ┌ Bootstrap（0–10 s）────────────────────────────┐
        │ • 改 Wi-Fi 网卡 NetworkAddress（BSSID 解耦）      │
        │ • 启动 WinRT 热点（5 GHz）                        │
        │ • 启动 DnsBroker（192.168.137.1:53 + 127.0.0.1:53）│
        │ • 启动 CaptiveResponder（192.168.137.1:80）       │
        │ • 启动 NtpResponder（UDP 123 本地代答）           │
        │ • **转发关闭**：会话上限 0，新建 SYN 0            │
        └───────────────────────────────────────────────────┘

T0+10s  ┌ Ramp（10–60 s）───────────────────────────────┐
        │ • 打开 WinDivert 句柄，管线全量生效（含主机流量）│
        │ • 会话上限 80，新建 SYN 15/s，DNS 20 QPS          │
        │ • 设备连入 → DHCP 192.168.137.x → captive 代答     │
        │   → 设备显示"已联网"，**零上游查询**              │
        └───────────────────────────────────────────────────┘

T0+60s  ┌ Steady ───────────────────────────────────────┐
        │ • 会话上限 300，新建 SYN 60/s，DNS 300 QPS        │
        │ • 全部 D1~D26 归一化生效                          │
        │ • 画像自检开始每分钟采样一次                       │
        └───────────────────────────────────────────────────┘

持续运行  热点关闭/重开 → 不重置 clock.json、不重建 JA3 基线、不清 DNS 缓存
          设备全部离线 → 回退 Bootstrap（重新计时），避免空热点占用额度

T-0     用户点击"停止" / 进程异常退出
          ├─ 关闭 WinDivert 句柄（最先，阻断一切改写）
          ├─ 停止 DNS/HTTP/NTP 服务
          ├─ 停止热点 → 还原 Wi-Fi 网卡 MAC
          ├─ 还原 DefaultHopLimit / v6 绑定 / 隧道设置
          └─ 状态: Idle，写 last-recovery.json
```

**关键不变量（写进单测）**：

| 不变量 | 校验点 |
|---|---|
| T0 之前不修改任何系统设置 | Preflight 之后才写 backup |
| Bootstrap 期间 WAN 侧新增流量 = 0 | 抓包断言 |
| Ramp 期间新建 SYN ≤ 15/s | 令牌桶计数 |
| 热点开关不改变 WAN 的 IP / MAC / 路由 | 前后快照比对 |
| 任何阶段停止都能还原到 T-∞ 状态 | `--recover` 脚本比对 |

---

## 6. 功能需求

### FR-01 热点承载（Phase 1）

**描述**：一键开启/关闭 Wi-Fi 热点，SSID 与密码可配置，支持 WPA2/WPA3。

**主路径**：WinRT `NetworkOperatorTetheringManager`。

```csharp
using Windows.Networking.Connectivity;
using Windows.Networking.NetworkOperators;

public sealed class TetheringService
{
    private NetworkOperatorTetheringManager? _mgr;

    public async Task<TetheringCapability> InitAsync()
    {
        var profile = NetworkInformation.GetInternetConnectionProfile();
        if (profile is null) return TetheringCapability.NoInternetConnectionProfile;

        _mgr = NetworkOperatorTetheringManager.CreateFromConnectionProfile(profile);
        return _mgr.TetheringCapability;   // Enabled / DisabledByGroupPolicy / NoInternetConnectionProfile / ...
    }

    public async Task<bool> StartAsync(string ssid, string psk)
    {
        if (_mgr is null) return false;
        var cfg = new NetworkOperatorTetheringAccessPointConfiguration
        {
            Ssid = ssid,
            Passphrase = psk,
            Band = TetheringWiFiBand.Auto   // 4800/5000 可用时优先 5G
        };
        if (await _mgr.ConfigureAccessPointAsync(cfg) != NetworkOperatorTetheringOperationResultStatus.Success)
            return false;
        var r = await _mgr.StartTetheringAsync();
        return r.Status == NetworkOperatorTetheringOperationResultStatus.Success;
    }

    public async Task StopAsync()
    {
        if (_mgr is not null) await _mgr.StopTetheringAsync();
    }

    public uint ClientCount => _mgr?.ClientCount ?? 0;
    public bool IsOn => _mgr?.TetheringOperationalState == TetheringOperationalState.On;
}
```

**备路径 A**：`WiFiDirectAdvertisementPublisher`（自建 softAP）+ ICS COM 共享。

```csharp
var pub = new WiFiDirectAdvertisementPublisher();
pub.Advertisement.IsAutonomousGroupOwnerEnabled = true;
pub.Advertisement.LegacySettings.IsEnabled = true;
pub.Advertisement.LegacySettings.Ssid = ssid;
pub.Advertisement.LegacySettings.Passphrase = new PasswordCredential { Password = psk };
pub.Start();
// 随后通过 ICS COM 将该虚拟适配器设为 Private，WAN 设为 Public
```

**备路径 B**：`HNetCfg.HNetShare` COM 设置共享方向。

```csharp
var type = Type.GetTypeFromProgID("HNetCfg.HNetShare")!;
dynamic mgr = Activator.CreateInstance(type)!;
dynamic pubConn = FindConnection(mgr, "以太网 2");
dynamic privConn = FindConnection(mgr, "本地连接* 1");
pubConn.INetSharingConfigurationForINetConnection.EnableSharing(0);  // Public
privConn.INetSharingConfigurationForINetConnection.EnableSharing(1); // Private
```

**验收**：
- 冷启动到客户端可连接 ≤ 8 s；
- 热点关闭后 `icssvc`/`SharedAccess` 恢复为调用前状态；
- 备路径 A 失败时自动回落，失败原因写入日志，UI 给出可读提示。

---

### FR-02 NAT 与转发基线（Phase 1）

**描述**：保证三层 NAT 转发成立，且不产生二层暴露。

**规格**：
1. 检测 `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters` 下 ICS 配置是否指向正确适配器；
2. 确认 LAN 侧地址 `192.168.137.1/24`、启用 ICS DHCP（范围 192.168.137.2~254）；
3. **禁止**桥接模式（不启用任何 Wi-Fi 网卡与 WAN 的二层桥）；
4. 关闭 LAN 侧「文件和打印机共享」「网络发现」，删除 `LanmanServer` 在 LAN 网卡上的绑定（仅记录，不强制删服务）；
5. 写注册表 `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{LAN-GUID}`：`DisableIPSourceRouting=2`、`EnableICMPRedirect=0`。

**验收**：内网终端 `tracert 114.114.114.114` 第一跳为 192.168.137.1，且该跳不响应 ICMP 时间戳请求。

---

### FR-03 TTL 归一化（Phase 2，核心）

**描述**：WAN 侧出站包 IPv4 TTL / IPv6 HopLimit 统一改写。

**规格**：
- 出站：`TTL = TTL_TARGET`（默认 `128`，取自认证主机 `(Get-NetIPv4Protocol).DefaultHopLimit`）；
- 入站：`TTL = TTL_TARGET`（使内网终端看到的回包跳数稳定，避免内网侧旁路观测差异）；
- ICMP Time Exceeded 包不改写其内嵌原始包头 TTL（保持 `TTL_EMBEDDED_UNTOUCHED = true` 默认，避免触发路径 MTU 探测异常）；
- 支持"分设备覆盖"：`perDevice[mac].ttl` 为空时用全局值。

**处理伪码**：

```csharp
// WINDIVERT_IPHDR* ip;  WINDIVERT_IPV6HDR* ip6;
if (addr.Outbound)
{
    if (ip != null)      ip->TTL      = _cfg.TtlTarget;
    if (ip6 != null)     ip6->HopLimit = _cfg.TtlTarget6;  // 默认 64
}
else
{
    if (ip != null && !IsIcmpTimeExceeded(packet)) ip->TTL = _cfg.TtlTarget;
    if (ip6 != null && !IsIcmp6TimeExceeded(packet)) ip6->HopLimit = _cfg.TtlTarget6;
}
WinDivertHelperCalcChecksums(packet, len, ref addr, 0);
```

**验收**：抓包 500 帧出站，TTL 取值集合 = {128}，无其他值。

---

### FR-04 IPv4 ID 归一化（Phase 2）

**规格**：
- `DF=1` 且非分片：`Id = 0`；
- `DF=0` 或分片包：按 `(srcPort,dstPort,dstIP)` 维护 per-flow 计数器，`Id = counter & 0xFFFF`，同分片组 `(srcIP,dstIP,proto,Id)` 内一致；
- IPv6：不处理（v6 无 ID，除分片扩展头，按需跳过）。

**状态表**：`ConcurrentDictionary<FlowKey, ushort>`，30 s 空闲淘汰，容量上限 65536，超限走 LRU。

**验收**：连续 1000 个非分片出站包 `Id` 恒为 0（DF=1 场景）；BT/大包分片场景下同一分片组 ID 一致。

---

### FR-05 TCP 时间戳归一化（Phase 3）

**描述**：建立"合成时钟"，抹平各终端 TSval 时钟偏移差异。

**规格**：

| 项目 | 规则 |
|---|---|
| 合成起点 | `ts0 = Random(1, 2^31)，但同一次软件运行内所有连接共享同一时钟源` |
| 斜率 | 固定 `1000 Hz`（1 单位 / 1 ms），不随真实时钟漂移 |
| 出站改写 | `newTSval = synth(now)；delta = newTSval - oldTSval；写回 TSopt.TSval` |
| 入站改写 | `TSval` 为对端时间戳，**不改**；`TSecr` 需换算回终端原值：`newTSecr = TSrecv - delta` |
| 握手期 | 首个 SYN 的 TSval 作为 `conn.tsBase`，SYN-ACK 的 TSecr 需与之一致，否则按 `conn.tsBase` 反算 |
| 无 TS 连接 | 不插入 TS 选项（避免行为异常） |
| 校验和 | 改写后重算 TCP 头校验和 |

**伪码**：

```csharp
// 单例时钟
long SynthNow() => _ts0 + (long)((DateTime.UtcNow - _t0).TotalMilliseconds * 1.0);

// 出站
uint oldVal = tcpOpt.ParseTsVal(tcp);
uint newVal = (uint)(SynthNow() & 0xFFFFFFFF);
conn.Delta = unchecked((int)(newVal - oldVal));
tcpOpt.SetTsVal(tcp, newVal);

// 入站（TSecr 需回退 delta）
uint tsecr = tcpOpt.GetTsEcr(tcp);
tcpOpt.SetTsEcr(tcp, unchecked((uint)(tsecr - conn.Delta)));
```

**边界条件**：
- TS 值回绕按 `uint` 差值处理，不做有符号比较；
- 连接重建（RST/超时）后 `delta` 清零重算；
- 同一五元组复用（TIME_WAIT 后重连）以 SYN 为准重置。

**验收**：抓包统计同一 IP 全部连接的 TSval 斜率，标准差 < 1%（目标 0 ppm 漂移）。

---

### FR-06 TCP 选项归一化（Phase 2）

**描述**：出站 `SYN` 选项模板化。

**目标模板（12 字节，对应 Windows 11 + 默认参数）**：

```
MSS(1460) | NOP | WS(8) | NOP | NOP | SACK_PERM
```

**规格**：
- 仅改写 `SYN=1 && ACK=0` 的包；
- 若原包选项长度 ≠ 模板长度，采用"就地覆盖 + 剩余填 `NOP`"策略；长度不足以容纳模板时跳过改写并记 `OPT_TOO_SHORT` 计数器；
- 旧 `MSS` 值若 < 536 则保留原值（避免 PMTU 黑洞）；
- 连接建立后不再改写选项，仅记录。

**验收**：抓包出站 SYN 选项字节序列 100% 等于模板。

---

### FR-07 DNS 统一代理（Phase 1，核心）

**描述**：LAN 侧唯一 DNS 出口，统一查询特征。

**规格**：

1. 绑定 `192.168.137.1:53`（UDP + TCP）；
2. ICS DHCP 下发 `option 6 = 192.168.137.1`（`option 6` 由 ICS 自动填写为 LAN 网关，需校验实际下发值）；
3. 上游：`223.5.5.5`、`119.29.29.29`（可配置），失败轮转；
4. **ECS 剥离**：移除 `OPT` 中的 `EDNS Client Subnet (code 8)`；
5. **EDNS 统一**：`UDP payload size = 1232`，`DO=0`，版本 0；
6. **缓存**：按 `(qname,qtype)` 缓存，尊重 TTL，上限 8192 条，LRU 淘汰；负缓存 60 s；
7. **策略表**：`block`（返回 0.0.0.0 / NXDOMAIN）、`allow`、`passthrough`、`captive`（返回 `192.168.137.1`，由 FR-23 本地代答）；
8. **⚠ 高优先级修正（v1.2）**：`captive.apple.com`、`connectivitycheck.gstatic.com`、`www.msftconnecttest.com`、`connect.ncs.nokia.com`、`connect.rom.miui.com` 等联网检测域名**必须使用 `captive` 动作，禁止使用 `block`**。黑洞化会导致设备反复重试探测，形成的周期性流量特征比不处理更醒目，且设备侧会一直显示"无互联网连接"。详见 FR-23；
8. **查询日志**：`time, clientIP, qname, qtype, action, upstream, rtt`，落 `logs/dns-YYYYMMDD.log`；
9. **QPS 整形**：全局 ≤ 300 QPS，单设备 ≤ 60 QPS，超限直接 NXDOMAIN（不排队）；
10. **AAAA 策略**：LAN 侧 v6 关闭时，命中 `blockAAAA=true` 的域名返回空 AAAA（减少 v6 探测特征）。

**内置黑名单（默认启用，可在 UI 关闭）**：

```
# Apple 推送 / 激活
courier.push.apple.com
courier-push-apple.com.akadns.net
push-apple.com.akadns.net
# Google 推送 / 连通性
mtalk.google.com
mtalk4.google.com
# connectivitycheck.gstatic.com -> 必须用 captive 动作（FR-23），不要 block
# time.android.com              -> 归入 NTP 代答（FR-17）
# 小米 / 红米
api.miui.com
data.mistat.xiaomi.com
data.mistat.ranks.xiaomi.com
# 华为 / 荣耀
metrics1.data.hicloud.com
metrics2.data.hicloud.com
# OPPO / vivo
iobe.dc.oppomobile.com
sg-vivo.com
# 三星
dpu.samsung.com
# 微软连通性探测 -> 必须用 captive 动作（FR-23），不要 block
# owA.msftconnecttest.com
# www.msftconnecttest.com
# www.msftncsi.com
# 广告/统计类高频心跳（可选）
graph.facebook.com
app-measurement.com
```

**验收**：
- 从 LAN 内任意终端 `nslookup courier.push.apple.com 192.168.137.1` 返回 `0.0.0.0`；
- 上游查询包中不含 ECS 选项（抓包验证）；
- 缓存命中率 ≥ 60%（常规浏览场景）。

---

### FR-08 会话整形与并发上限（Phase 2）

**描述**：把 NAT 会话量压到单终端量级。

**规格**：

| 参数 | 默认 | 说明 |
|---|---|---|
| `maxTotalSessions` | 300 | 全网 NAT 会话上限 |
| `maxPerDeviceSessions` | 100 | 单设备上限 |
| `maxNewSynPerSec` | 60 | 全局新建速率（令牌桶，桶容量 120） |
| `maxNewSynPerSecPerDevice` | 25 | 单设备新建速率 |
| `perDeviceDownKbps` | 8192 | 单设备下行 |
| `perDeviceUpKbps` | 2048 | 单设备上行 |
| `blockP2P` | true | 阻断 BT/磁力/迅雷特征 |

**实现**：
1. 统计：每 500 ms 调用 `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` + `GetExtendedUdpTable`，按内网源 IP 聚合，与上次快照做差分得到新建速率；
2. 执行：WinDivert 侧对"新 SYN"计数，超限直接丢弃（**不发 RST**，避免暴露主动拒绝特征）；
3. 限速：`TrafficShaper` 用令牌桶在 WinDivert 侧对包做丢弃/延迟（不做精确整形，目标是把峰值削平）；
4. P2P 阻断：匹配特征端口集合 + DHT 报文特征，命中即丢弃并计数。

**验收**：4 台设备同时播放 1080p 视频 + 网页浏览，`Get-NetTCPConnection` 统计总会话数 ≤ 320（允许 6% 超调）。

---

### FR-09 IPv6 收敛（Phase 1）

**规格**：
- LAN 侧禁用 IPv6（`Disable-NetAdapterBinding -Name <LAN> -ComponentID ms_tcpip6`），记录原状态；
- WAN 侧提供三档：`keep`（不动）/`disable-on-lan`（默认）/`disable-all`（关闭 WAN v6 绑定）；
- 关闭 `Teredo`、`ISATAP`、`6to4` 隧道（`netsh interface teredo set state disabled` 等），记录原值；
- 关闭 `iphlpsvc` 的 6to4/ISATAP 自动配置（注册表 `DisabledComponents=0x20`，仅在 `disable-all` 档位使用）。

**验收**：LAN 终端 `ipconfig` 无全局 v6 地址；WAN 侧 v6 绑定状态与配置档位一致。

---

### FR-10 设备准入与在线管理（Phase 1）

**规格**：
- 热点 PSK 轮换（每 24 h 可选）；
- MAC 白名单（默认空 = 不限），`状态页` 显示在线设备（MAC、内网 IP、主机名、首末次活动、当前会话数、流量）；
- 设备指纹仅取 DHCP 请求中的 `option 55` 与主机名，**仅本地展示，不上传**；
- 新设备接入时可选弹窗确认（默认关闭，避免打断）；
- 设备可单独"暂停"（在 WinDivert 侧按内网 IP 丢弃）。

---

### FR-11 运行态自检与画像报告（Phase 2）

**描述**：把"是否已经收敛成单终端画像"变成可观测数字。

**自检项**：

| 检查 | 方法 | 通过条件 |
|---|---|---|
| TTL 集合 | 采样最近 200 个出站包 | 集合大小 = 1 |
| IPID 行为 | 采样最近 200 个 DF=1 包 | 全部为 0 |
| TS 斜率 | 采样最近 20 条连接的 TSval/t 拟合 | 斜率方差 < 1% |
| SYN 选项 | 最近 20 个 SYN | 100% 等于模板 |
| UA 多样性 | 最近 200 个明文 HTTP 请求 | 唯一 UA 数 = 1 |
| DNS 黑名单命中 | 最近 1000 条查询 | 命中且被本地拦截，上游 0 次 |
| 会话数 | 实时统计 | ≤ 上限 |
| IPv6 | 接口绑定检查 | LAN 无 v6 |

**输出**：状态页「画像得分」0~100，按上表加权；任一硬项失败即 < 60 并给出修复建议。

**实现要点**：自检用的采样数据**复用数据面已有的统计结构**，不额外开抓包，避免二次开销。

---

### FR-12 一键回滚（Phase 1，硬性）

**规格**：
- 启动时对以下对象做快照，写入 `state/backup.json`：

```json
{
  "createdAt": "2026-12-13T19:40:00+08:00",
  "ipv4": { "defaultHopLimit": 128 },
  "ipv6Bindings": [ { "adapter": "以太网 2", "component": "ms_tcpip6", "enabled": true } ],
  "teredo": "default",
  "ics": { "sharedPublic": null, "sharedPrivate": null },
  "dns": { "ethernet2": ["114.114.114.114","8.8.8.8"] },
  "services": { "icssvc": "Manual", "SharedAccess": "Manual" },
  "processes": []
}
```

- 停止流程顺序：关闭 WinDivert 句柄 → 停止 DNS 代理 → 停止热点 → 还原 IPv6/隧道/TTL → 停止 ICS 共享 → 释放服务；
- 回滚必须可在**崩溃后**执行（`--recover` 参数，读取 `backup.json` 强制还原）；
- 所有还原动作幂等，重复执行不报错；
- 全部还原完成写 `state/last-recovery.json`。

**验收**：kill -9 主进程后运行 `WiFiGo.exe --recover`，网络状态与启动前逐项一致（脚本比对）。

---

### FR-13 托盘与守护（Phase 4）

- 最小化到托盘，托盘图标三态（关闭/运行中/异常）；
- 守护进程可选（`--daemon`），热点断连 3 次自动重建；
- 退出确认弹窗仅在"运行中"出现；
- 不添加开机自启（用户手动开启，避免影响其他场景）。

---

### FR-14 TLS ClientHello 归一化（Phase 3，v1.1 新增，最高价值项）

**描述**：把 LAN 内所有终端的 TLS 握手特征统一为单一指纹模板，使 HTTPS 流量在网关侧呈现"同一客户端"。

**前置条件**：WinDivert 出站句柄能看到 TCP 载荷（默认可见，无需解密——ClientHello 是明文）。

**规格**：

1. **触发条件**：TCP 载荷首字节为 `0x16`（Handshake），紧随 `0x03 0x01~0x04`（TLS 版本），且握手类型为 `0x01`（ClientHello）；
2. **跳过条件**（任一命中即不改写）：
   - 含 `pre_shared_key` 扩展（会话复用）；
   - 含 `early_data` 扩展（0-RTT）；
   - 目标域名在 `tls.passthroughDomains`；
   - 该连接已因改写失败被熔断；
   - ClientHello 跨 TCP 分片（见"分片处理"）。
3. **改写范围（三处，均不改变长度）**：

| 字段 | 原状 | 改写 |
|---|---|---|
| cipher suites 顺序 | 各终端不同（Chrome 有自己的偏好序） | 按模板顺序重排，集合不变 |
| extensions 顺序 | 各终端不同 | 按模板顺序重排，集合不变 |
| `supported_groups` 顺序 | 各终端不同 | 按模板顺序重排 |
| GREASE 值 | Chrome 随机生成 | 固定为模板值 |

4. **长度不变性保证**：三处均为"重排 + 等值替换"，字节总数恒定，不触发 TCP 序列号调整；改写后 `WinDivertHelperCalcChecksums` 重算校验和；
5. **分片处理**：ClientHello 超过 MSS 被分片时，需缓存首片直到收齐或 200 ms 超时；超时则放弃改写（记 `TLS_FRAG_TIMEOUT`）；
6. **熔断**：维护 `domain → failCount`，同一 SNI 连续 3 次"改写后 5 s 内收到 RST/无响应"，加入 `passthroughDomains`，24 h 后自动解除；
7. **统计**：`tls.rewritten` / `tls.skipped` / `tls.failed` / `tls.fuseOpened` 四个计数器进画像报告。

**参考模板（Chrome 131 / Windows 11 实测顺序，实现时以实际抓包为准）**：

```
cipher suites (顺序):
  0x1301 0x1302 0x1303 0xc02b 0xc02f 0xc02c 0xc030 0xcca9 0xcca8
  0xc013 0xc014 0x009c 0x009d 0x002f 0x0035

extensions (顺序):
  0x0000 server_name      0x0017 extended_master_secret
  0x000d signature_algorithms  0x0010 application_layer_protocol_negotiation
  0x000b ec_point_formats      0x0023 session_ticket
  0x0012 signed_certificate_timestamp
  0x0005 status_request        0x002b supported_versions
  0x002d psk_key_exchange_modes
  0x0033 key_share             0x001b certificate_authorities
  0x000a supported_groups

supported_groups:
  0x11ec(X25519MLKEM768) 0x001d(X25519) 0x0017(secp256r1) 0x0018(secp384r1)

ALPN: h2, http/1.1
```

**验收**：
- 从 LAN 内 Windows / Android / iOS 三台设备访问同一站点，抓包导出 ClientHello 计算 JA3，**三者 JA3 必须完全相同**；
- 改写后站点访问成功率 ≥ 99%（对比改写前）；
- 熔断触发后该域名 0 次改写尝试；
- 单线程吞吐下降 < 5%。

---

### FR-15 QUIC 回落与协议收敛（Phase 2，v1.1 新增）

**描述**：切断 HTTP/3（QUIC）路径，让浏览器自动回落 TCP，避免 QUIC 指纹与 UDP 流特征暴露。

**规格**：
1. LAN 侧出站 `UDP dstPort == 443` 静默丢弃（不发 ICMP port unreachable，避免浏览器立刻感知而重试）；
2. 丢弃需**连续 2 秒**，浏览器 ALT-SVC 超时后自动回落 TCP；
3. 提供 `quicMode: block | normalize | allow` 三档，默认 `block`；
4. 记录 `quic.blocked` 计数，若某终端 100% 依赖 QUIC（无 TCP 回落）则记 `QUIC_NO_FALLBACK` 并在 UI 提示该设备可能异常；
5. `normalize` 档位仅在 Phase 4 实现（需重组 QUIC Initial），默认不开放。

**验收**：Chrome 访问 `https://www.google.com` 时，抓包无 UDP 443 出站，页面在 1.5 s 内正常加载。

---

### FR-16 SNI 策略（Phase 3，v1.1 新增）

**描述**：在 TLS 层执行与 DNS 层同源的域名策略。

**规格**：
1. 解析 ClientHello 的 `server_name` 扩展；
2. 命中 `dns-blacklist.txt` 中 `block` 的域名 → 对该 TCP 流注入 RST 并丢弃后续包（比静默丢弃更快让 App 放弃）；
3. 命中 `allow` → 放行且不进行 D13 改写（避免误伤）；
4. SNI 为空的连接（ECH / 无 SNI）→ 放行，计入 `sni.empty` 统计；
5. 与 D13 共用 ClientHello 解析结果，**不得二次解析**（性能要求）。

**验收**：LAN 内 iOS 设备访问 `courier.push.apple.com`，连接在 SYN-ACK 后 200 ms 内被断开，网关侧无该 SNI 记录。

---

### FR-17 NTP 代答（Phase 1，v1.1 新增）

**规格**：
1. LAN 侧出站 `UDP dstPort == 123` 截获，不转发；
2. 由本机生成 SNTP 响应（`LI=0, VN=4, Mode=4`，`stratum=2`，`refID` 用主机 IP，时间取本机时间）；
3. 响应延迟加 1~3 ms 随机抖动（避免所有设备在同一毫秒收到回包形成同步尖峰）；
4. 至少保证 iOS / Android 的系统时间同步不报错（偏差 < 1 s 即可满足系统要求）。

**验收**：LAN 内 Android 设备"自动设置时间"不报错；抓包无 UDP 123 出 WAN。

---

### FR-18 主动探测防护（Phase 2，v1.1 新增）

**描述**：网关可能对可疑 IP 发起反查探测，本模块保证"探测不到任何额外信息"。

**规格**：

| 探测类型 | 默认响应 |
|---|---|
| 入站 TCP SYN 到任意端口（非本机主动发起的连接） | 静默丢弃，**不发 RST、不发 ICMP** |
| 入站 ICMP Echo Request | 可选响应（默认丢弃；若网关要求 ping 可达则开启） |
| 入站 ICMP Timestamp / Address Mask | 丢弃 |
| 入站 UDP 到任意端口 | 丢弃（除已建立的 NAT 会话回包） |
| 入站明文 HTTP 到 80 | 丢弃（本机不监听 80） |

**实现要点**：
1. 在 WinDivert 入站侧维护"合法回包表"：只有五元组匹配已建立的 NAT 会话才放行；
2. 非匹配入站包：`DROP` 且**不更新任何状态**（避免被时序侧信道识别）；
3. 探测源 IP 加入 `probeSuspects`（1 h 过期），UI 可见但不主动反制。

**验收**：从 WAN 侧另一台机器对热点主机 IP 做 `nmap -Pn -p 1-1024`，结果为 `filtered`（全丢），且主机无任何出站响应包。

---

### FR-19 TCP 窗口与 TOS 归一（Phase 2，v1.1 新增）

**规格**：

| 字段 | 规则 |
|---|---|
| SYN 的 `window` | 统一改写为 `65535`（Windows 模板）；`WS` 因子统一为 8 |
| 非 SYN 包 window | 不改（由真实接收窗口决定，改了会破坏流控） |
| IPv4 `TOS` | 默认置 `0x00`；`tosPreserveEf=true` 时保留 `0xB8`（EF） |
| IPv6 `Traffic Class` | 同上，置 0 |
| TCP keepalive | LAN 侧长连接的保活包由主机统一节奏发出（间隔 60 s），内网原始 keepalive 丢弃 |

**验收**：抓包出站 SYN 的 window 字段 100% 为 65535；TOS 字段 100% 为 0（除 EF 白名单）。

---

### FR-20 射频与 SSID 策略（Phase 2，v1.2 新增）

**描述**：在"射频侧无法消除"的前提下，把热点的可识别度压到最低。

**规格**：

| 项目 | 实现 | 说明 |
|---|---|---|
| 频段 | `TetheringWiFiBand.FiveGigahertz`（配置可切 `Auto`/`TwoPointFourGigahertz`） | 5 GHz 优先：多数无线探针以 2.4 G 为主扫频段，且 5 G 覆盖半径小 |
| SSID 命名 | 按 4.1.3 命名规则生成，禁止品牌词 | UI 中提供"生成仿生名"按钮 |
| 加密 | 强制 WPA2-PSK(AES) 或 WPA3-SAE，**禁止开放网络** | 开放热点是最强特征 |
| WPS | 关闭（若驱动支持则下发，不支持则跳过并记录） | |
| 802.11k/v/r | 关闭（同上） | 漫游类扩展会额外产生管理帧 |
| SSID 隐藏 | **不支持，配置项不提供** | 见 4.1.3 约束 1 |
| 发射功率 | **不支持调整** | 见 4.1.3 约束 2 |

**代码骨架**：

```csharp
var cfg = new NetworkOperatorTetheringAccessPointConfiguration
{
    Ssid = _cfg.Hotspot.Ssid,
    Passphrase = _cfg.Hotspot.Passphrase,
    Band = _cfg.Hotspot.Band switch
    {
        "5g"  => TetheringWiFiBand.FiveGigahertz,
        "2.4g"=> TetheringWiFiBand.TwoPointFourGigahertz,
        _     => TetheringWiFiBand.Auto
    }
};
await _mgr.ConfigureAccessPointAsync(cfg);
```

**验收**：热点 SSID 不含禁用词；频段与配置一致（`netsh wlan show hostednetwork` 或系统设置页可见）；开放网络无法被配置。

---

### FR-21 BSSID 与物理 MAC 解耦（Phase 2，v1.2 新增）

**描述**：让热点的 BSSID 不再等于 Wi-Fi 网卡的出厂 MAC，切断"热点 → 本机身份"的关联链。

**实现路径**（Windows 唯一可行方式：改网卡 `NetworkAddress`）：

```csharp
// 1. 定位 Wi-Fi 网卡的 DriverKey
//    HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\<NNNN>
//    其中 <NNNN> 的 DriverDesc 匹配 Wi-Fi 网卡名

// 2. 备份原值
var original = (string?)key.GetValue("NetworkAddress", null);   // null = 使用出厂 MAC

// 3. 写入随机本地管理位 MAC（首字节 bit1=1, bit0=0）
string randomMac = $"{(0x02 | rng.Next(0x00, 0xFC)):X2}" +
                   string.Concat(Enumerable.Range(0, 5)
                       .Select(_ => rng.Next(0x00, 0x100).ToString("X2")));
key.SetValue("NetworkAddress", randomMac, RegistryValueKind.String);

// 4. 重载网卡生效
Restart-NetAdapter -Name $wifiAdapter   // 或 Disable/Enable-NetAdapter
```

**约束**：

1. **只改 Wi-Fi 网卡，绝不改 WAN 有线网卡**（`以太网 2`），否则触发校园网重新认证；
2. 随机 MAC 必须设置本地管理位（`0x02`）与单播位（`bit0=0`），避免与真实厂商前缀冲突；
3. 修改前必须写入 `state/backup.json` 的 `wifiMac` 字段；回滚时删除 `NetworkAddress` 键并重载网卡；
4. 若网卡驱动不支持 `NetworkAddress`（写入后 MAC 不变），跳过并记 `E2101`，不影响其他功能；
5. 每次启动随机生成，**同一次运行内保持不变**（BSSID 频繁变化反而异常）。
6. **驱动兼容性双向验证（v1.3 新增）**：写入前记录原 MAC → 写入 → 重载网卡 → 5 s 内读回。若读回值仍为出厂 MAC，判定驱动不支持，**立即恢复注册表并报 `E2101`**，不得让网卡停在异常状态。
7. **休眠唤醒处理（v1.3 新增）**：部分驱动在 `S3/S4` 唤醒后会重置 MAC。唤醒后只做"检测"，**不立即重载网卡**（会打断正在使用热点的设备）；若已复位，标记 `pendingReapply=true`，在下次热点开启时应用。UI 状态页显示该标记。
8. **DNS/多网卡注意**：改 MAC 会使该网卡上已保存的 Wi-Fi 配置（如需再连学校 Wi-Fi）需重新输入密码，属预期行为，UI 需提示。

**验收**：
- `Get-NetAdapter -Name <Wi-Fi> | Select MacAddress` 与出厂 MAC 不同；
- 在另一台设备上扫描热点，BSSID 等于新 MAC 或由新 MAC 派生；
- 回滚后 MAC 恢复出厂值。

---

### FR-22 冷启动治理（Phase 1，v1.2 新增，**这是"开热点被察觉"的主因**）

**描述**：热点开启后的前 60 秒是画像最脆弱的窗口——会话数、新建速率、DNS QPS 同时阶跃。本模块把这段曲线拉平。

**三阶段参数**：

| 阶段 | 时间窗 | 转发 | 会话上限 | 新建 SYN/s | DNS QPS | 说明 |
|---|---|---|---|---|---|---|
| `Bootstrap` | T0 ~ T0+10 s | 极低速 | 0 | 2/s | 3 | 只开热点与系统服务；转发限速到 32 KB/s（**不是断网**），见下方修正说明 |
| `Ramp` | T0+10 s ~ T0+60 s | 开放 | 80 | 15 | 20 | 逐步放开，模拟"单终端逐渐打开几个页面"的曲线 |
| `Steady` | T0+60 s 之后 | 开放 | 300 | 60 | 300 | 进入 4.1 D7 的正常参数 |

**状态迁移伪码**：

```csharp
enum StartupPhase { Bootstrap, Ramp, Steady }

void Tick(TimeSpan sinceStart)
{
    var next = sinceStart.TotalSeconds switch
    {
        < 10  => StartupPhase.Bootstrap,
        < 60  => StartupPhase.Ramp,
        _     => StartupPhase.Steady
    };
    if (next == _phase) return;
    _phase = next;
    _shaper.Apply(StartupProfile.For(next));   // 原子替换令牌桶与会话上限
    _log.Info("startup.phase", new { phase = next, elapsed = sinceStart.TotalSeconds });
}
```

**附加规则**：

1. `Bootstrap` 期间**限速而非断网**（v1.3 修正）。原因：完全断网会让 iOS/Android 判定"无互联网"，触发 Wi-Fi 主动断开重连、DHCP 重请求、ARP 重广播——这些行为在网关上比"慢速流量"更异常，且射频侧会多出一轮关联/解关联。正确做法是让设备"感觉网很慢"（32 KB/s，足够完成 TLS 握手与首屏 HTML，但图片/视频加载缓慢），设备不会重连，网关侧只见缓慢爬升的流量。
2. `Ramp` 期间若新建 SYN 超限，**丢弃而非排队**（排队会让后续出现补偿性突发）；
3. 任一阶段检测到"设备全部离线"，**回退到 `Bootstrap`** 并重新计时——避免"空热点"长期占用会话额度被识别为"挂着共享设备"；
4. 参数可在配置中覆盖，但 `Bootstrap` 时长不得小于 5 s（低于 5 s 时热点的系统初始化本身就会产生流量尖峰）。

**验收**：
- 抓包统计热点开启后 60 s 内新建 SYN 速率 ≤ 15/s；
- 网关侧会话数曲线为斜坡而非阶跃（用主机侧 `Get-NetTCPConnection` 采样，斜率 < 30 会话/秒）；
- 设备连入后首个页面在 Ramp 阶段可打开（允许 1~2 s 延迟）。

---

### FR-23 Captive 探测代答（Phase 1，v1.2 新增，**最容易被忽略的高危点**）

**描述**：设备连上热点后会立刻做联网检测。三台设备同时打三个平台的检测域名，等于向网关广播"我这里有 N 台设备"。本模块把它们全部在本地答掉。

**问题背景（为什么不能简单黑洞）**：

```
若 captive.apple.com → 0.0.0.0
  → iOS 判定"无网络"
  → 每 30 s 重试一次
  → 网关看到周期性 DNS 查询 + TCP SYN 重试
  → 比不处理更可疑，且设备上会一直显示"无互联网连接"
```

**正确做法：本地代答成"已联网"**。

**DNS 映射（由 DnsBroker 返回 `192.168.137.1`，动作类型 `captive`）**：

```
captive captive.apple.com
captive captive.g.aaplimg.com
captive connectivitycheck.gstatic.com
captive connectivitycheck.platform.hicloud.com
captive www.msftconnecttest.com
captive www.msftncsi.com
captive ncs.nokia.com
captive connect.rom.miui.com
```

**本地 HTTP 响应体（严格按各平台校验规则，一个字都不能差）**：

| 平台 | 请求 | 响应 |
|---|---|---|
| Apple | `GET /hotspot-detect.html` | `200`，`<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>` |
| Android | `GET /generate_204` | `204 No Content`，空 body |
| Windows | `GET /connecttest.txt` | `200`，`Microsoft Connect Test` |
| Windows | `GET /ncsi.txt` | `200`，`Microsoft NCSI` |
| 华为 | `GET /generate_204` | `204`，空 body |
| 小米 | `GET /generate_204` | `204`，空 body |

**实现规格**：

1. HTTP 服务只监听 `192.168.137.1:80`，**绝不在 WAN 侧监听**；
2. 按 `Host` 头分发响应体；未知 Host 返回 `204`；
3. 响应头带 `Cache-Control: no-store`，避免设备缓存后长期不探测（缓存会掩盖真实断网，但不影响本目标）；
4. 服务记录 `captive.hit` 计数，用于识别设备类型（仅本地展示）；
5. 若端口 80 被占用，改用 8080 并在 DNS 层做端口不可改——因此**启动前必须检测 80 端口占用**，占用则 `Bootstrap` 失败并报 `E4002`。
6. **认证态联动（v1.3 修正，必须实现）**：`CaptiveResponder` 必须感知 WAN 侧认证状态。
   - WAN 已认证 → 按上表返回"已联网"响应；
   - WAN **未认证/认证过期** → 对所有 captive 域名返回 `302 Found`，`Location: http://172.24.9.106/`，让设备照常弹出校园网登录页。
   - 判定方式：每 30 s 探测一次外网可达性（`HEAD http://www.baidu.com`，2 s 超时），或读取 Portal 会话状态文件。
   - **若不做这条，用户认证一过期就会陷入"设备显示已联网、但所有网页打不开、Portal 也不弹"的死锁。**
7. **Portal 域名强制白名单**：`172.24.9.106` 及学校自有域名永不被代答、不被改写、不被 DNS 劫持（见 FR-24 例外白名单）。

**验收**：
- 三台设备（iOS/Android/Windows）连上热点后，全部显示"已连接，可上网"；
- 抓包：以上域名在 WAN 侧出现次数 = 0；
- 设备不会周期性重试（观察 10 min，`captive.hit` 每设备 ≤ 2 次）。

---

### FR-24 统一处理路径（Phase 1，v1.2 新增）

**描述**：主机自身流量必须与转发流量走同一条归一化管线。

**问题**：WinDivert 挂在 WAN 网卡上时，主机自身流量与 ICS 转发流量都会经过该网卡。若管线里写了 `if (srcIp in 192.168.137.0/24)` 才处理，就会导致同一 IP 同时存在两套画像——这比完全不处理更容易被判定。

**规格**：

1. 管线**不做源地址过滤**，所有经过 WAN 网卡的包一律处理；
2. 主机的 DNS 也必须指向 `127.0.0.1:53`（由 `DnsBroker` 同时监听回环），禁止直连上游；
3. 主机的 NTP、主机的 TLS 握手同样被 D17/D19/D13 覆盖；
4. 例外白名单：校园网 Portal 自身的流量（`172.24.9.106`）**跳过所有改写**，避免认证页面异常。白名单写在 `unified.passthroughCidrs`。

**验收**：
- 关闭热点、仅主机上网时，抓包 TTL/IPID/JA3 与开启热点后**完全一致**；
- Portal 地址的流量未被改写（对比改写前后报文哈希）。

---

### FR-25 生命周期保持（Phase 2，v1.2 新增）

**描述**：热点开关、软件重启、崩溃恢复后，画像基线不重置。

**规格**：

```json
// state/clock.json
{
  "ts0": 1283746102,
  "epochUtc": "2026-12-13T11:40:00Z",
  "clockHz": 1000,
  "ipidCounters": { "10.250.251.228:50231->142.250.1.1:443": 4812 },
  "ja3Baseline": "6f2d8a...",
  "dnsCacheHint": 128,
  "updatedAt": "2026-12-13T12:10:33Z"
}
```

**规则**：

1. `ts0` 与 `epochUtc` 在**首次运行**时生成，之后永不重置（除非用户手动"重置基线"）；
2. 软件启动时读取 `clock.json`，按 `epochUtc` 推算当前 `TSval` 起点，保证跨重启连续；
3. `ipidCounters` 保留最近 1000 条活跃流，重启后继续递增；
4. 热点关闭再开启，**不触发**任何基线重置；
5. 崩溃后 `--recover` 也**不清空** `clock.json`；
6. 若 `clock.json` 与当前时间差 > 7 天（说明长期未用），允许重置并记日志。
7. **时钟跳变保护（v1.3 新增，必须实现）**：合成时钟**严格单调递增**。系统时间回拨（NTP 校时、时区变更、休眠恢复）时，时钟**冻结推进**（每包 +1，不再按真实时间增长），绝不倒退——TSval 倒退会被对端判定为序列异常并触发 RST。
8. **前跳钳制**：单次时间前进 > 60 s 时按 60 s 推进，避免 TSval 出现巨大跳变（巨大跳变本身就是新特征）。
9. 时钟状态每分钟落盘一次（`clock.json` 的 `ts0/epochUtc`），崩溃后最多丢失 1 min 的推进量，不影响单调性。

**验收**：关闭热点 → 等待 5 min → 重新开启 → 抓包，TSval 曲线与关闭前连续（无跳变），JA3 与关闭前一致。

---

### FR-26 环境冲突预检（Phase 1，v1.4 新增，**"把事情变大"的第一道闸**）

**描述**：多数事故不是被网关判定，而是**本机环境里有别的东西在告警或接管流量**。启动前必须把这些环境查清楚，命中高危项直接拒绝启动。

**检测清单与动作**：

| 类别 | 检测对象 | 为什么危险 | 动作 |
|---|---|---|---|
| **EDR / 终端管控** | 联软 UniAccess、奇安信天擎、深信服 EDR、Symantec SEP、CrowdStrike、Carbon Black、Windows Defender ATP | 驱动加载 + 改网卡 MAC + 改网络配置会**触发告警并上报管理员** | **拒绝启动** `E1102` |
| **校园网认证客户端** | 锐捷 Supplicant、Dr.COM、深信服 EasyConnect、H3C iNode | 这类客户端自带**热点检测**，会直接判定共享并上报 | **拒绝启动** `E1103` |
| **VPN / TUN 模式代理** | clash、v2ray、xray、sing-box、WireGuard、OpenVPN、TUN 适配器 | TUN 会接管路由，WinDivert 钩子位置错乱，**改写失效且流量特征外泄** | **拒绝启动** `E1101` |
| **系统代理 / 全局代理** | 系统 WinINET 代理已启用 | 流量绕过 WinDivert 直连代理端口 | 警告，建议关闭 |
| **虚拟网卡** | VMware / VirtualBox / Hyper-V / WSL 虚拟交换机 | 与 Wi-Fi Direct 虚拟适配器抢资源，热点开启失败 | 警告，可继续 |
| **多默认路由** | 同时有 2 个及以上网卡带默认路由（有线 + Wi-Fi） | 源地址选择混乱，部分流量从 Wi-Fi 出去 → 双画像 | 自动把次要网卡 metric 调高（记录原值） |
| **第三方防火墙** | 360、火绒、卡巴、Comodo 的 WFP 过滤驱动 | 与 WinDivert 抢同一钩子，可能蓝屏 | 警告 + 提示加白名单 |
| **域 / Intune 管理** | `dsregcmd /status`、`HKLM\SOFTWARE\Policies\Microsoft\Windows\Network Connections` | 策略可能禁用 ICS 或热点 | 检测到则报 `E2002` |
| **已知冲突驱动** | 特定版本的某些 VPN 驱动、抓包驱动（Npcap 旧版） | 蓝屏风险 | 降级模式（不加载 WinDivert） |

**代码骨架**：

```csharp
public sealed record Conflict(string Code, string Name, ConflictLevel Level, string Advice);

public IReadOnlyList<Conflict> Scan()
{
    var hits = new List<Conflict>();
    var procs = Process.GetProcesses().Select(p => p.ProcessName.ToLowerInvariant()).ToHashSet();
    var drivers = Directory.GetFiles(@"C:\Windows\System32\drivers", "*.sys")
                           .Select(Path.GetFileNameWithoutExtension).ToHashSet(StringComparer.OrdinalIgnoreCase);

    if (procs.Overlaps(new[]{"clash","v2ray","xray","sing-box","wireguard","openvpn"}))
        hits.Add(new("E1101","检测到代理/VPN 程序", ConflictLevel.Block, "请先完全退出代理与 VPN 后重试"));
    if (drivers.Overlaps(new[]{"UniAccessAgent","QAXEDR","SAVService","CSFalconService","cbk9"}))
        hits.Add(new("E1102","检测到终端管控软件", ConflictLevel.Block, "本机处于受管控状态，不建议在此环境运行"));
    if (procs.Overlaps(new[]{"8021x","drcom","easyconnect","inode"}))
        hits.Add(new("E1103","检测到校园网认证客户端", ConflictLevel.Block, "该客户端会主动检测共享，请退出后再试"));

    return hits;
}
```

**规则**：
1. `Block` 级命中 → **UI 只显示原因，不提供"仍要继续"按钮**（避免用户手滑）；
2. `Warn` 级命中 → 可继续，但写入 `logs/conflicts.log` 并在状态页常驻提示；
3. 允许通过 `config/allowlist.json` 手动放行 `Warn` 项，**但不允许放行 `Block` 项**；
4. 所有检测必须只读（不结束进程、不禁用服务、不改策略）。

**验收**：在本机开启 Clash TUN 后启动 → 被 `E1101` 拦截；关闭后正常启动。

---

### FR-27 自动安全阀（Phase 1，v1.4 新增，**控制"被发现之后"的后果规模**）

**描述**：R11~R14 无法消除，但可以把"后果"从"长期大流量共享"压成"短时小流量试用"。

**四道安全阀**：

| 安全阀 | 默认值 | 触发动作 | 设计依据 |
|---|---|---|---|
| **时长上限** | 120 min | 提前 5 min 倒计时提醒，到点自动停止 + 回滚 | 共享时长是网关加权的重要因子，短时使用权重低 |
| **流量预算** | 8 GB / 次 | 到点自动停止 | 大流量下载最容易触发人工审计 |
| **限速检测** | 连续 60 s 实测下行 < 基线 30% | **立即停止 + 回滚 + 明确提示"可能已被限速"** | 被限速是"已被判定"的最早信号，此时停手可避免后续判定累积 |
| **急停热键** | `Ctrl+Alt+Shift+X` | 立即断开热点、关闭转发、执行回滚 | 有人来查时 1 秒内恢复正常 |

**限速检测实现**：

```csharp
// 基线：开启热点后 Ramp 阶段结束时的 30 s 平均下行速率
// 监测：每 10 s 取一次 10 s 滑动平均
if (currentAvg < _baselineAvg * 0.3 && ++_slowStreak >= 6)   // 连续 60 s
{
    _log.Warn("valve.throttled", new { baseline = _baselineAvg, current = currentAvg });
    _safety.Trip(SafetyReason.LikelyThrottled);   // 停止 + 回滚
}
```

**规则**：
1. 任一安全阀触发后，UI 必须显示**触发了哪一条**及数值，不得静默退出；
2. 触发后 10 min 内不允许重新启动（防止"一停一起"形成周期性特征）；
3. 所有阈值可配置，但**不得关闭限速检测**（只能调阈值）；
4. 安全阀触发记录写入 `state/valve.log`，保留 7 天。

**验收**：手动把下行限速到 100 KB/s，60 s 内触发 `valve.throttled` 并完成回滚。

---

### FR-28 无痕运行与痕迹管理（Phase 1，v1.4 新增）

**描述**：降低本机留下的可检索痕迹，不做任何"清除系统日志"这类破坏性动作。

**规格**：

| 项目 | 默认 | 说明 |
|---|---|---|
| 应用日志 | 仅内存环形缓冲（5000 条），**不落盘** | 需排障时手动"导出日志" |
| DNS 查询日志 | 关闭 | 开启时保留 1 天 |
| `backup.json` | 停止后删除 | 运行中保留，用于崩溃恢复 |
| 崩溃转储 | 关闭 | |
| 注册表启动项 | **不创建** | 用户手动启动，不留自启痕迹 |
| 程序目录 | 支持 U 盘运行（绿色版） | 不写注册表、不写 `%APPDATA%` 以外位置（可配为"全部写程序目录"） |
| 系统事件日志 | **不修改** | 不做任何清理动作 |

**约束（硬性）**：
1. **禁止清理 Windows 事件日志、禁止清理防火墙日志、禁止修改系统审计策略**——这类动作本身会触发安全软件告警，风险远大于收益；
2. 所有痕迹管理只针对**本软件自己产生的文件**；
3. 卸载时提供"彻底删除本软件所有文件"选项，但不触碰系统级记录。

---

## 7. 技术规格

### 7.1 技术栈

| 层 | 选型 | 理由 |
|---|---|---|
| UI | WPF (.NET 8) | 无需 MSIX 打包即可调用 WinRT，依赖少 |
| 运行时 | .NET 8 Desktop Runtime（自包含发布，避免用户装 runtime） | 体积约 150 MB，可接受 |
| WinRT 互操作 | CsWinRT（TFM `net8.0-windows10.0.19041.0`） | 直接 `using Windows.Networking.NetworkOperators` |
| 数据面 | WinDivert 2.2.2 x64（官方签名 DLL + SYS） | 用户态可编程、校验和自动重算、无需自签驱动 |
| 日志 | Serilog（文件 + 环形内存） | 异步、结构化 |
| 配置 | System.Text.Json + JSON Schema 校验 | 无外部依赖 |
| 测试 | xUnit + 自建 `.pcap` 回放器 | 可离线验证包改写 |

### 7.2 WinDivert 集成规格

**随包文件**（放在 `native/`，构建时复制到输出目录）：

```
WinDivert.dll
WinDivert64.sys
WinDivert.lib（可选）
windivert.h（仅参考）
```

**打开句柄**：

```csharp
const int WINDIVERT_LAYER_NETWORK = 0;
const ulong WINDIVERT_FLAG_SNIFF   = 0x0001;
const ulong WINDIVERT_FLAG_DROP    = 0x0002;

// 一条 filter 同时覆盖双向，靠 addr.Outbound 分流
string filter = $"ifIdx == {wanIfIndex} and (ip or ipv6)";
IntPtr h = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, 0, 0);
if (h == INVALID_HANDLE_VALUE) throw new Win32Exception(Marshal.GetLastWin32Error());
```

**注意**：
- `priority = 0`；若需在系统其他过滤器之前处理，可设 `-1000`；
- 不设 `SNIFF` 标志（SNIFF 会跳过系统栈处理）；
- 必须设置 `WinDivertSetParam(h, WINDIVERT_PARAM_QUEUE_LEN, 8192)` 与 `WINDIVERT_PARAM_QUEUE_TIME, 2000`。

**故障安全（fail-open，v1.3 新增，硬性要求）**

1. **单包失败 = 原样放行**：`Process()` 抛异常时，捕获后直接 `WinDivertSend` 原始未修改的包，计数 `pipeline.exceptions++`，**绝不允许**因改写逻辑异常而丢包（丢包会导致用户断网，比被检测更严重）；
2. **进程崩溃 = 驱动自动放行**：WinDivert 句柄无主后驱动会 passthrough，但需保证不残留句柄——用 `SafeHandle` + `CriticalFinalizer`；
3. **看门狗**：`WiFiGo.App.exe` 启动一个独立的最小看门狗进程（同目录 `WiFiGo.Watchdog.exe`，无 UI），每 2 s 检查主进程心跳文件；主进程 6 s 无心跳 → 执行 `--recover` 并重启；
4. **队列溢出策略**：`WINDivERT_PARAM_QUEUE_LEN` 满时优先处理已入队的包，不做"读到就丢"；
5. **驱动加载失败 = 降级而非退出**：报 `E3001`，自动切降级模式（不加载驱动，仅执行 L0/L1 动作），主程序继续可用。

**收包循环**：

```csharp
var buf = new byte[65535];
var addr = new WINDIVERT_ADDRESS();
while (!_cts.IsCancellationRequested)
{
    if (!WinDivertRecv(h, buf, (uint)buf.Length, out uint recvLen, ref addr))
    {
        int err = Marshal.GetLastWin32Error();
        if (err == ERROR_NO_DATA) continue;
        _metrics.RecvErrors++;
        continue;
    }
    bool drop = _pipeline.Process(buf, recvLen, ref addr, out int newLen);
    if (drop) continue;                    // 丢弃：不调用 Send
    WinDivertSend(h, buf, (uint)newLen, out _, ref addr);
}
```

**管线设计**：

```csharp
public interface IPacketStage
{
    string Name { get; }
    bool Enabled { get; }
    /// <returns>false = 丢弃该包</returns>
    bool Process(PacketContext ctx);
}

public sealed class PacketContext
{
    public byte[] Buffer;
    public int Length;
    public WINDIVERT_ADDRESS Addr;
    public IPv4Header? V4; public IPv6Header? V6;
    public TcpHeader? Tcp; public UdpHeader? Udp; public IcmpHeader? Icmp;
    public bool Modified;
    public void MarkModified() => Modified = true;
}
```

**管线顺序（固定）**：

```
1. Parse          （只解析，不改）
2. PortPolicy     （丢弃优先，最省 CPU）
3. TtlNormalizer
4. IpIdNormalizer
5. TcpOptionNormalizer
6. TcpTimestampNormalizer
7. HttpHeaderNormalizer
8. SessionShaper  （计数 + 令牌桶）
9. Finalize       （若 Modified → WinDivertHelperCalcChecksums）
```

### 7.3 结构体与常量（WinDivert ABI）

**优先方案**：使用 NuGet `SharpDivert`（或官方 `windivert_dotnet`）绑定，避免手写位域出错。若必须自研 P/Invoke，按 2.2.x 的 `windivert.h` 严格对齐：

```c
/* WinDivert 2.2.x 头文件摘录（语义参照，不要在 C# 侧臆造字段顺序） */
typedef struct _WINDIVERT_ADDRESS {
    INT64  Timestamp;            /* 0  */
    UINT32 Layer:8, Event:8, Sniffed:1, Outbound:1, Loopback:1,
           Impostor:1, IPv6:1, IPChecksum:1, TCPChecksum:1,
           UDPChecksum:1, Reserved1:8;              /* 8  */
    UINT32 Reserved2;                              /* 12 */
    UINT32 IfIdx;                                  /* 16 */
    UINT32 SubIfIdx;                               /* 20 */
    UINT32 Direction:1, Reserved3:31;              /* 24 */
    union { WINDIVERT_DATA_NETWORK Network; WINDIVERT_DATA_FLOW Flow;
            WINDIVERT_DATA_SOCKET Socket; WINDIVERT_DATA_REFLECT Reflect;
            UINT8 Reserved[64]; };                 /* 32..95 */
} WINDIVERT_ADDRESS;   /* sizeof = 96 (x64) */
```

C# 侧对应写法（位域用 `uint` 承载，属性做位运算）：

```csharp
[StructLayout(LayoutKind.Sequential, Pack = 8, Size = 96)]
public struct WINDIVERT_ADDRESS
{
    public long Timestamp;      // 0
    public uint Flags1;         // 8
    public uint Reserved2;      // 12
    public uint IfIdx;          // 16
    public uint SubIfIdx;       // 20
    public uint DirectionFlags; // 24
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 64)]
    public byte[] Reserved64;   // 32..95

    // 位域访问器（对应 Flags1）
    public byte   Layer     => (byte)(Flags1 & 0xFF);
    public byte   Event     => (byte)((Flags1 >> 8) & 0xFF);
    public bool   Sniffed   => ((Flags1 >> 16) & 1) != 0;
    public bool   Outbound  => ((Flags1 >> 17) & 1) != 0;
    public bool   Loopback  => ((Flags1 >> 18) & 1) != 0;
    public bool   Impostor  => ((Flags1 >> 19) & 1) != 0;
    public bool   IsIPv6    => ((Flags1 >> 20) & 1) != 0;
    public bool   Direction => (DirectionFlags & 1) != 0;
}
```

> **强制要求**：写单测 `Assert.Equal(96, Marshal.SizeOf<WINDIVERT_ADDRESS>())`，并用 `WinDivertHelperParsePacket` 交叉验证字段偏移。若使用 `SharpDivert`，则直接删除本结构体，改用其 `WinDivertAddress` 类型。

**关键常量**：

```csharp
const int  IPPROTO_TCP = 6, IPPROTO_UDP = 17, IPPROTO_ICMP = 1;
const byte TCP_FIN=0x01, TCP_SYN=0x02, TCP_RST=0x04, TCP_PSH=0x08, TCP_ACK=0x10;
const ushort TCPOPT_EOL=0, TCPOPT_NOP=1, TCPOPT_MSS=2, TCPOPT_WS=3,
             TCPOPT_SACK_PERM=4, TCPOPT_SACK=5, TCPOPT_TIMESTAMP=8;
```

### 7.4 配置 Schema（`config/settings.json`）

```json
{
  "$schema": "./settings.schema.json",
  "version": 1,
  "hotspot": {
    "ssid": "WiFiGO",
    "passphrase": "WiFiGo#2026",
    "band": "auto",
    "maxClients": 3,
    "autoRestart": true
  },
  "wan": {
    "interfaceAlias": "以太网 2",
    "autoDetect": true,
    "keepMacStable": true
  },
  "features": {
    "ttl":         { "enabled": true,  "targetV4": 128, "targetV6": 64, "rewriteInbound": true },
    "ipid":        { "enabled": true,  "zeroWhenDf": true },
    "tcpTimestamp":{ "enabled": true,  "clockHz": 1000, "randomStart": true },
    "tcpOption":   { "enabled": true,  "mss": 1460, "windowScale": 8 },
    "httpHeader":  { "enabled": true,  "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "acceptLanguage": "zh-CN,zh;q=0.9" },
    "ipv6":        { "mode": "disable-on-lan" },
    "portPolicy":  { "enabled": true, "blockPorts": [5223, 5228, 5230, 1900, 5353], "blockP2P": true },
    "sessionShaper": { "enabled": true, "maxTotal": 300, "maxPerDevice": 100,
                       "synPerSec": 60, "synBurst": 120, "dropMode": "silent" }
  },
  "dns": {
    "listen": "192.168.137.1",
    "upstreams": ["223.5.5.5", "119.29.29.29"],
    "stripEcs": true,
    "ednsPayload": 1232,
    "cacheSize": 8192,
    "maxQps": 300,
    "maxQpsPerDevice": 60,
    "blacklistFile": "config/dns-blacklist.txt"
  },
  "logging": { "level": "Info", "keepDays": 14, "pcapSample": false },
  "safety": { "autoRecoverOnCrash": true, "confirmBeforeExit": true }
}
```

**加载规则**：
1. 启动读取 → Schema 校验 → 失败则用内置默认值并告警；
2. 所有字段必须带默认值（`missing → default`），禁止因缺字段抛异常；
3. 配置改动需重启数据面（UI 提供"应用并重启转发"按钮）。

### 7.5 状态机

```
[Idle]
  └─ Start() → [Preflight]      环境检查：管理员 / WAN 可达 / Wi-Fi 支持 / 驱动可加载
        ├─ 失败 → [Failed]（展示原因 + 建议）
        └─ 成功 → [Backup]      写 backup.json
              └─ [Tethering]    WinRT 开热点
                    └─ [Sharing] ICS 配置
                          └─ [DataPlane] 打开 WinDivert + 启动 DNS 代理 + 启动整形
                                └─ [Running]
                                      ├─ 自检失败×3 → [Degraded]（UI 告警，继续运行）
                                      └─ Stop() → [Stopping] → [Rollback] → [Idle]
```

**约束**：任何状态迁移失败，必须回退到上一个稳定状态并执行对应回滚动作；`Preflight` 之前不允许修改系统设置。

### 7.6 错误码

> **⚠ v2.0 重排**：本节曾与已发布代码冲突（代码中 `E1001`=无上游连接、`E2002`=Windows 返回失败）。现以**已发布代码语义为准**重排，原 `E1002/E1003/E1004` 改为 `E1011/E1012/E1013`，原 `E2002`（ICS 失败）改为 `E2010`。**完整权威表见 18.6，本节为速查。**

| 码 | 模块 | 含义 | UI 建议 |
|---|---|---|---|
| E1001 | Hotspot | 无可用的上游 Internet 连接 | 检查网线/认证（**已发布语义，勿改**） |
| E1010 | Preflight | 非管理员权限 | 以管理员身份重新启动 |
| E1011 | Preflight | WAN 网卡无 IPv4 地址 | 检查网线/认证 |
| E1012 | Preflight | 认证未完成（网关可达但无外网） | 先完成校园网登录 |
| E1013 | Preflight | Wi-Fi 网卡不支持 AP 模式 | 更换网卡 |
| E1101 | Preflight | 检测到 VPN / TUN 代理 | 完全退出代理后重试 |
| E1102 | Preflight | 检测到终端管控软件 | 不在受控环境运行 |
| E1103 | Preflight | 检测到校园网认证客户端 | 退出客户端后重试 |
| E2001 | Hotspot | 系统不允许开启热点（能力非 Enabled） | 检查 Windows 热点设置（**已发布语义**） |
| E2002 | Hotspot | Windows 返回热点操作失败 | 检查 Windows 热点设置（**已发布语义**） |
| E2003 | Hotspot | WinRT 接口调用异常（HRESULT 透出） | 记录 HRESULT（**已发布语义**） |
| E2004 | Hotspot | 无法打开系统热点设置页 | 手动打开设置（**已发布语义**） |
| E2010 | Hotspot | ICS / 共享服务启动失败 | 检查服务权限（**原 E2002 语义，已改号**） |
| E2101 | Hotspot | Wi-Fi 网卡不支持 NetworkAddress | 跳过 BSSID 解耦，其余功能不受影响 |
| E3001 | PacketEngine | WinDivert 驱动加载失败 | 关闭安全软件后重试 |
| E3002 | PacketEngine | 句柄打开失败（过滤语法/权限） | 检查网卡索引 |
| E4001 | DnsProxy | 53 端口被占用 | 提示占用进程 |
| E4002 | DnsProxy | 80/53 端口被占用 | 列出占用进程，提示关闭后重试 |
| E5001 | Rollback | 备份文件缺失 | 执行手动还原向导 |
| E6001 | Config | SSID 命中禁用词（品牌词/默认名） | 阻止启动并要求改名 |
| E9001 | 通用 | 未捕获异常 | 写崩溃日志 + 自动 recover |

---

### 7.7 TLS ClientHello 改写规格（D13 实现细则）

**字节布局（RFC 8446 ClientHello）**：

```
Offset  Field
0x00    ContentType = 0x16
0x01    LegacyVersion = 0x0301
0x03    length (2B)
0x05    HandshakeType = 0x01
0x06    Handshake length (3B)
0x09    client_version (2B)
0x0B    random (32B)
0x2B    session_id_len (1B) + session_id (0..32B)
0x??    cipher_suites_len (2B) + cipher_suites (2B × n)
0x??    compression_methods_len (1B) + methods
0x??    extensions_len (2B) + extensions[]
        每扩展: type(2B) + len(2B) + data
```

**改写算法（零拷贝，只在原缓冲区重排）**：

```csharp
// 输入：整包 buffer、TCP 载荷偏移 payloadOff、载荷长 payloadLen
// 前置：payloadLen >= 5 且 buffer[payloadOff + 5] == 0x01

bool TryRewriteClientHello(Span<byte> tls)
{
    // 1. 定位各段
    int p = 9 + 2 + 32;                       // 跳过 version + random
    int sidLen = tls[p++]; p += sidLen;
    int csOff = p, csLen = (tls[p] << 8) | tls[p + 1]; p += 2;
    int csCount = csLen / 2;
    p += csLen;
    int compLen = tls[p++]; p += compLen;
    int extOff = p + 2, extLen = (tls[p] << 8) | tls[p + 1];

    // 2. 跳过条件
    if (HasExtension(tls[extOff..(extOff + extLen)], 0x0029) ||   // pre_shared_key
        HasExtension(tls[extOff..(extOff + extLen)], 0x002a))     // early_data
        return false;

    // 3. 重排 cipher suites：按模板序，只允许模板中存在的项，其余按原序追加尾部
    ReorderCipherSuites(tls.Slice(csOff + 2, csLen), TplCiphers);

    // 4. 重排 extensions：解析出 (type,len,data) 列表，按模板序拼接回原区域
    ReorderExtensions(tls.Slice(extOff, extLen), TplExtensions);

    // 5. 重排 supported_groups（扩展 0x000a 内部）
    ReorderSupportedGroups(tls.Slice(extOff, extLen));

    // 6. GREASE 值等值替换
    ReplaceGrease(tls.Slice(extOff, extLen), TplGrease);

    return true;   // 长度未变，无需调整 seq/ack
}
```

**三条实现铁律**：

1. **长度不变**：禁止增删任何扩展或密码套件。若模板项在原 Hello 中不存在（例如原客户端没有 `compressed_certificate`），直接跳过该模板项，不得插入。
2. **不碰加密部分**：只改 ClientHello 明文，`key_share` 内容、`signature_algorithms` 内容不动（只动扩展顺序）。
3. **失败即回退**：任何解析越界 → 整包原样放行并 `tls.parseError++`，绝不允许"半改写"（半改写会导致握手必败）。

**性能预算**：单 ClientHello 解析 + 重排 ≤ 8 μs；用 `Span<byte>` + 预分配临时缓冲，禁止 LINQ。

**测试方法**：

```powershell
# 抓取三台设备的 ClientHello，用 ja3 计算哈希比对
tshark -r capture.pcap -Y "tls.handshake.type==1" -T fields -e tls.handshake.ja3
# 期望：三台设备输出同一个哈希
```

---

## 8. 非功能需求

| 类别 | 要求 |
|---|---|
| 性能 | 单核 1 Gbps 线速下丢包率 < 0.1%；50 Mbps 时 CPU < 6% |
| 内存 | 稳态 < 180 MB；24 h 增长 < 30 MB |
| 启动 | 冷启动到 Running < 12 s（不含用户登录门户） |
| 兼容 | Win11 22H2 及以上；不依赖 MSVC 运行库 |
| 权限 | 仅需管理员（驱动加载 + 网卡配置），不需要 SYSTEM 服务 |
| 安全 | 不改 TLS、不装根证书、不上传任何数据；日志脱敏（不含明文密码/完整 URL） |
| 可观测 | 结构化日志 + 指标快照（每 5 s 一次写入 `state/metrics.json`） |
| 可恢复 | 任意阶段崩溃后 `--recover` 可还原 |
| 打包 | `dotnet publish -r win-x64 --self-contained`，输出单文件夹，附 `install.ps1` |

---

## 9. UI 规格

### 9.1 主窗口（约 900×620，深色主题）

```
┌─ WiFiGO ──────────────────────────────── [—][□][×] ┐
│  状态徽标：● 转发中        画像得分 92 / 100        │
│ ┌─ 热点 ────────────────┐ ┌─ 出口 ──────────────┐ │
│ │ SSID  WiFiGO          │ │ 网卡  以太网 2      │ │
│ │ 密码  ••••••••  [复制]│ │ IP    10.250.251.228│ │
│ │ 在线  2 / 3           │ │ 网关  10.250.255.254│ │
│ │ [ 开启热点 ]          │ │ 状态  已认证        │ │
│ └───────────────────────┘ └─────────────────────┘ │
│ ┌─ 收敛模块 ─────────────────────────────────────┐ │
│ │ [x] TTL 归一   [x] IPID 归一   [x] TCP 时间戳  │ │
│ │ [x] TCP 选项   [x] HTTP 头     [x] DNS 代理    │ │
│ │ [x] IPv6 收敛  [x] 端口策略    [x] 会话整形    │ │
│ └────────────────────────────────────────────────┘ │
│ ┌─ 在线设备 ─────────────────────────────────────┐ │
│ │ MAC              内网IP        会话  下行  操作 │ │
│ │ 3c:5a:b4:11:22:33 192.168.137.2  42  1.2M  [暂停]│ │
│ └────────────────────────────────────────────────┘ │
│  [ 自检 ]  [ 打开日志 ]  [ 一键回滚 ]  [ 退出 ]     │
└────────────────────────────────────────────────────┘
```

### 9.2 交互约束

- 模块开关**运行时生效**（无需重启转发），但需二次确认；
- 「一键回滚」在任何状态可用，执行前二次确认；
- 所有失败提示必须包含：错误码、可读原因、一条可执行建议；
- 不做弹窗广告、不做联网检查更新。

---

## 10. 数据与日志

```
%LOCALAPPDATA%\WiFiGO\
├─ config\settings.json
├─ config\dns-blacklist.txt
├─ state\backup.json
├─ state\last-recovery.json
├─ state\metrics.json
├─ logs\app-20261213.log
├─ logs\dns-20261213.log
├─ logs\pipeline-20261213.log     # 仅 Debug 级
└─ crash\
```

**日志规范**：每行一条 JSON，字段 `ts, level, module, event, detail, traceId`。禁止记录完整 URL 查询串、密码、Cookie。

---

## 11. 验收标准

### 11.1 判定方法（"单终端画像"客观化）

以"是否被网关判定为共享"为最终标准，但工程上必须用可复现的本地判据先行验证：

| # | 判据 | 方法 | 阈值 |
|---|---|---|---|
| A1 | TTL 唯一 | 出站抓包 500 帧 | 取值集合 = {128} |
| A2 | IPID 零化 | DF=1 包 500 帧 | 100% 为 0 |
| A3 | TS 斜率一致 | 20 条连接线性拟合 | 斜率标准差/均值 < 1% |
| A4 | SYN 选项一致 | 20 个 SYN | 100% 等于模板 |
| A5 | UA 唯一 | 明文 HTTP 200 请求 | 唯一 UA = 1 |
| A6 | 心跳域名零外发 | 1000 条 DNS 查询 | 黑名单命中 100% 本地拦截 |
| A7 | 会话量级 | 4 设备并发 10 min | 总会话 ≤ 320 |
| A8 | v6 无暴露 | LAN `ipconfig` | 无全局 v6 |
| A9 | 回滚完整性 | 脚本比对 12 项 | 全等 |
| A10 | 72 h 稳定 | 长跑 | 无崩溃、内存增长 < 50 MB |
| **A11** | **JA3 指纹一致** | 三设备（Win/Android/iOS）访问同一 HTTPS 站点抓包 | 三者 JA3 哈希完全相同 |
| **A12** | **QUIC 零出站** | 抓包 10 min | UDP 443 出站包数 = 0 |
| **A13** | **探测零响应** | WAN 侧另一主机 `nmap -Pn -p 1-1024` | 全端口 filtered，主机 0 个响应包 |
| **A14** | **窗口/TOS 一致** | SYN 抓包 50 个 + 普通包 200 个 | window 全为 65535；TOS 全为 0 |
| **A15** | **SNI 收敛** | 1000 条 TLS 连接 | 黑名单 SNI 外发数 = 0 |
| **A16** | **冷启动无阶跃** | 热点开启后 60 s 内采样会话数 | 新建 SYN 峰值 ≤ 15/s，会话曲线斜率 < 30/秒 |
| **A17** | **Bootstrap 静默** | 抓包 T0~T0+10 s | WAN 侧新增流量包数 = 0（Portal 心跳除外） |
| **A18** | **Captive 零上游** | 三平台设备连入后 10 min 抓包 | 检测域名在 WAN 侧出现次数 = 0；设备均显示已联网 |
| **A19** | **统一画像** | 热点关闭 / 开启两种状态各抓 500 帧 | TTL、IPID、JA3 三项取值完全相同 |
| **A20** | **生命周期连续** | 关闭热点 5 min 后重开 | TSval 曲线无跳变；JA3 与关闭前一致；clock.json 未重置 |

### 11.2 功能验收清单

- [ ] 冷启动到 Running ≤ 12 s，界面无假死
- [ ] 热点客户端可正常 DHCP 获取 192.168.137.x
- [ ] 网页、视频、IM、游戏四类流量全部可用
- [ ] 逐模块开关均能独立生效与失效（不互相污染）
- [ ] 一键回滚后 `ipconfig /all`、`route print`、服务状态与启动前一致
- [ ] kill 进程后 `--recover` 成功
- [ ] 错误码覆盖所有失败分支，无未捕获异常

---

## 12. 测试方案

### 12.1 单元测试

| 用例 | 输入 | 期望 |
|---|---|---|
| `TtlNormalizer` | 构造 IPv4 包 TTL=64 | 输出 TTL=128，checksum 正确 |
| `IpIdNormalizer` | DF=1，Id=0x1234 | 输出 Id=0 |
| `IpIdNormalizer` | 分片组 3 片 | 三片 Id 相同且递增 |
| `TcpOptionNormalizer` | SYN 选项 4 字节 | 补齐为模板，长度正确 |
| `TcpTimestampNormalizer` | TSval=1000，synth=50000 | delta=49000，回程 TSecr 正确回退 |
| `DnsBroker` | 命中黑名单 | 返回 0.0.0.0，上游 0 次调用 |
| `DnsBroker` | 含 ECS 的查询 | 上游包内无 ECS |
| `WINDIVERT_ADDRESS` | `Marshal.SizeOf` | == 96（x64，2.2.x）；若用 `SharpDivert` 则改为校验其 `WinDivertAddress` 的 Layer/Outbound 解析 |

### 12.2 回放测试

用 `tests/fixtures/*.pcap`（预先采集的 Windows/Android/iOS 混合流量）输入 `PcapReplay`，断言输出包满足 4.3 目标画像。

### 12.3 现场联调

1. 单设备场景：仅本机上网，跑 30 min，画像得分应 100；
2. 双设备（Win + Android）：跑 30 min，得分 ≥ 95；
3. 四设备混合（Win + Android + iOS + Linux）：跑 30 min，得分 ≥ 90；
4. 压力：4 设备并发下载 + 视频，观察网关侧是否出现限速/重认证提示；
5. 异常：断网、网关重启、热点客户端掉线，各场景恢复 < 10 s。

---

## 13. 给 Trae AI 的任务清单

> 按顺序执行。每完成一项，产出可编译代码 + 对应单测。**不要跳步**，不要一次性生成全部文件。

| ID | 任务 | 产出文件 | 完成定义（DoD） |
|---|---|---|---|
| T01 | 解决方案骨架 | `WiFiGo.sln`、`src/WiFiGo.App`、`src/WiFiGo.Core` | `dotnet build` 通过；TFM 为 `net8.0-windows10.0.19041.0` |
| T02 | 配置模型 + Schema + 加载器 | `Core/Config/*.cs`、`config/settings.json`、`settings.schema.json` | 缺字段走默认值；单测覆盖 3 种错误配置 |
| T03 | 日志与指标 | `Core/Diagnostics/*.cs` | 异步落盘，QPS 5k 不阻塞 |
| T04 | 状态机 + 备份还原 | `Core/StateMachine.cs`、`Core/BackupService.cs` | 单测覆盖每个迁移的成功/失败分支 |
| T05 | Preflight 环境检查 | `Core/Preflight.cs` | 覆盖 E1001~E1004 |
| T06 | 热点服务（WinRT） | `Hotspot/TetheringService.cs` | 实机可开热点，返回 ClientCount |
| T07 | 热点备路径（WiFiDirect + ICS COM） | `Hotspot/WiFiDirectAp.cs`、`Hotspot/IcsSharing.cs` | 主路径失败可回落 |
| T08 | WinDivert P/Invoke 封装 | `PacketEngine/WinDivertInterop.cs` | `Marshal.SizeOf` 单测通过；能打开句柄收包 |
| T09 | 包解析/序列化 + 管线 | `PacketEngine/PacketContext.cs`、`Pipeline.cs` | 回放 1000 帧无异常 |
| T10 | TTL 归一 | `Features/TtlNormalizer.cs` | A1 通过 |
| T11 | IPID 归一 | `Features/IpIdNormalizer.cs` | A2 通过 |
| T12 | TCP 选项归一 | `Features/TcpOptionNormalizer.cs` | A4 通过 |
| T13 | TCP 时间戳归一 | `Features/TcpTimestampNormalizer.cs` | A3 通过 |
| T14 | 端口策略 + IPv6 收敛 + LAN 加固 | `Features/PortPolicy.cs`、`Ipv6Controller.cs`、`LanHardening.cs` | A8 通过 |
| T15 | DNS 代理 | `DnsProxy/DnsBroker.cs`、`DnsCache.cs`、`PolicyEngine.cs` | A6 通过 |
| T16 | 会话整形 | `Shaping/SessionShaper.cs`、`TokenBucket.cs` | A7 通过 |
| T17 | HTTP 头归一 | `Features/HttpHeaderNormalizer.cs` | A5 通过（等长替换实现） |
| T18 | 自检与画像评分 | `Probe/PictureCheck.cs` | 输出 0~100 分，UI 展示 |
| T19 | WPF 界面 | `App/Views/*.xaml`、`ViewModels/*.cs` | 第 9 章布局还原 |
| T20 | 打包与安装脚本 | `build/publish.ps1`、`install.ps1` | 单文件夹自包含产物，双击可运行 |
| T21 | NTP 代答 | `Features/NtpResponder.cs` | LAN 无 UDP 123 出站，设备时间同步成功 |
| T22 | QUIC 回落策略 | `Features/QuicPolicy.cs` | Chrome 自动回落 TCP，页面正常加载 |
| T23 | TCP 窗口 / TOS 归一 | `Features/TcpWindowNormalizer.cs`、`TosNormalizer.cs` | SYN window 恒为 65535，TOS 恒为 0 |
| T24 | 主动探测防护 | `Features/ProbeGuard.cs` | WAN 侧 nmap 全 filtered |
| T25 | SNI 策略 | `Features/SniPolicy.cs` | 黑名单 SNI 连接被断开，WAN 无该 SNI |
| T26 | TLS ClientHello 归一 + 熔断 | `Features/TlsHelloNormalizer.cs`、`TlsFuse.cs` | 三设备 JA3 完全一致；熔断生效 |
| T27 | HTTP/2 SETTINGS 归一 | `Features/H2SettingsNormalizer.cs` | SETTINGS 参数三设备一致 |
| **T28** | 射频与 SSID 策略 | `Hotspot/RadioStealth.cs` | SSID 无禁用词；频段与配置一致；开放网络不可配置 |
| **T29** | BSSID 解耦 | `Hotspot/BssidRandomizer.cs` | Wi-Fi 网卡 MAC 被替换且本地管理位正确；回滚恢复出厂值；WAN MAC 未变 |
| **T30** | 冷启动治理 | `Shaping/ColdStartGovernor.cs` | Bootstrap 期间 WAN 零新增流量；Ramp 期间 SYN ≤ 15/s |
| **T31** | Captive 代答 | `DnsProxy/CaptiveResponder.cs` | 三平台设备均显示已联网；WAN 侧检测域名 0 次 |
| **T32** | 统一处理路径 | `PacketEngine/UnifiedPath.cs`、`DnsProxy/LoopbackListener.cs` | 热点开关前后主机流量画像完全一致；Portal 流量未被改写 |
| **T33** | 生命周期保持 | `Core/LifecycleKeeper.cs` | 热点重开后 TSval 曲线连续、JA3 不变 |
| **T34** | 环境冲突预检 | `Core/ConflictScanner.cs` | Clash/EDR/校园客户端三者均能被拦截并报对应错误码 |
| **T35** | 自动安全阀 | `Core/SafetyValve.cs` | 时长/流量/限速三条阈值均能触发停止与回滚 |
| **T36** | 无痕运行 | `Core/TracePolicy.cs` | 默认不落盘；停止后 `backup.json` 被删除；不建自启项 |

### 13.1 目录结构（严格遵循）

```
wifiGO/
├─ prd.md
├─ WiFiGo.sln
├─ Directory.Build.props
├─ config/
│  ├─ settings.json
│  ├─ settings.schema.json
│  └─ dns-blacklist.txt
├─ native/
│  ├─ WinDivert.dll
│  ├─ WinDivert64.sys
│  └─ NOTICE.txt
├─ src/
│  ├─ WiFiGo.App/            (WPF, 引用 Core)
│  ├─ WiFiGo.Core/           (配置/状态机/日志/备份)
│  ├─ WiFiGo.Hotspot/        (WinRT + ICS)
│  ├─ WiFiGo.PacketEngine/   (WinDivert 封装 + 管线)
│  ├─ WiFiGo.Features/       (D1~D12 归一模块)
│  ├─ WiFiGo.DnsProxy/
│  ├─ WiFiGo.Shaping/
│  └─ WiFiGo.Probe/
├─ tests/
│  ├─ WiFiGo.UnitTests/
│  └─ fixtures/*.pcap
├─ build/publish.ps1
└─ docs/architecture.md
```

### 13.2 编码规范

1. 所有 `WinDivert*` 调用集中在一个类，外部只见 `IPacketEngine` 接口；
2. 数据面代码零分配：`PacketContext` 复用，禁止在循环内 `new byte[]`；
3. 所有 Feature 实现 `IPacketStage`，构造参数只有 `IConfig` 与 `IMetrics`；
4. 不用 `async void`（事件处理器除外）；
5. 所有 P/Invoke 用 `LibraryImport`（源生成），并标注 `SetLastError = true`；
6. 每个 Feature 必须有对应单测，覆盖率 ≥ 80%；
7. 中文注释可，标识符英文；提交信息用 `feat:`/`fix:` 前缀。

### 13.3 分阶段交付

| 阶段 | 包含任务 | 可交付状态 |
|---|---|---|
| Phase 1 | T01~T08, T14, T15, T19, T21, **T30, T31, T32, T34, T35, T36** | 可开热点 + 冷启动平滑 + Captive 代答 + 统一路径 + DNS/NTP 收敛 + v6 收敛 + **环境预检 + 安全阀 + 无痕运行** + 回滚（**无驱动也能跑**） |
| Phase 2 | T09~T12, T16, T22, T23, T24, **T28, T29, T33** | 驱动级 TTL/IPID/选项/窗口/TOS/会话整形 + QUIC 回落 + 探测防护 + 射频/SSID + BSSID 解耦 + 生命周期保持 |
| Phase 3 | T13, T17, T25, T26 | 时间戳 + HTTP 头 + SNI + **TLS 指纹归一（HTTPS 主战场）** |
| Phase 4 | T18, T20, T27 | 自检评分 + H2 指纹 + 打包 |

> **优先级说明 v1.2**：
> - 若只能做三个模块 → **D1(TTL) + D6(DNS) + D13(TLS 指纹)**，覆盖流量侧绝大多数权重。
> - 若只能做三个"开热点不被发现"的动作 → **D23(冷启动) + D24(Captive 代答) + D25(统一路径)**，这三项都不需要驱动，Phase 1 即可交付，且能消除"开热点瞬间被察觉"的主因。
> - **D21(射频侧) 不在能力边界内**，只能降低概率，不得作为承诺项写进产品文案。

> **关键：Phase 1 必须能独立发布**。WinDivert 加载失败的机器上，Phase 1 功能仍应工作（降级模式），这是产品可用性底线。

---

## 14. 风险与降级矩阵

| 风险 | 触发条件 | 影响 | 处置 |
|---|---|---|---|
| WinDivert 驱动被安全软件拦截 | 第三方杀软 | 数据面不可用 | 提示加白名单；自动切降级模式 |
| 网关启用更强识别（如主动探测） | 网关策略升级 | 收敛失效 | 降低在线设备数、缩短热点开启时长、关闭 HTTP 头归一 |
| 热点开启后 WAN 掉认证 | ICS 改动触发重认证 | 断网 | `WanGuard` 保护：不改 WAN IP/MAC，不触碰认证会话 |
| DNS 代理被终端自行指定上游（终端硬编码 8.8.8.8） | 部分 App | 心跳域名泄漏 | 用 WinDivert 拦截 LAN 侧非 137.1 的 53 端口出站并重定向 |
| 终端使用 DoH/DoT | 浏览器/系统 | DNS 特征不可控 | 端口策略拦截 853，DoH（443 上的已知域名）由黑名单处理 |
| TS 改写导致个别连接重置 | 中间设备校验严格 | 少数站点不可用 | 提供"时间戳归一"单模块开关，出问题可即时关闭 |
| 大流量下丢包 | 会话整形过严 | 体验下降 | 令牌桶参数可调；UI 提供"宽松/标准/严格"预设 |
| **TLS 改写导致握手失败** | 服务器严格校验套件顺序、或 ClientHello 结构特殊 | 部分站点打不开 | 熔断（连续 3 次失败即入白名单）、`tls.mode=whitelist` 默认只改白名单站点、UI 一键关闭 D13 |
| **QUIC 阻断导致个别 App 卡顿** | App 无 TCP 回落 | 体验下降 | `quicMode` 提供 `allow` 档；检测到 `QUIC_NO_FALLBACK` 时自动放行该目标 |
| **ECH 普及** | 浏览器启用 Encrypted Client Hello | 仅 SNI 策略失效；**JA3 手指仍有效**（ECH 只加密内层 ClientHello） | ECH 流量放行并计入 `sni.empty`；D13 不停用 |
| **JA4 替代 JA3** | 网关升级判别算法 | 指纹维度更细（含 ALPN/扩展计数） | 本方案改的是原始字段而非哈希，JA4 场景下同样生效，无需额外开发 |
| **射频侧被校园无线探针发现** | 学校部署 Wi-Fi 探针/无线 IDS | 与流量侧无关，**软件无法消除** | 仅能降低概率：5 GHz、SSID 命名仿生、BSSID 解耦；产品文案如实说明，不作为承诺项 |
| **SSID 无法隐藏** | Windows 无 hidden SSID 公开 API | 热点必然广播 SSID | 用命名仿生替代；UI 不提供该选项，避免用户误解 |
| **网卡驱动不认 NetworkAddress** | 部分 USB / 虚拟 Wi-Fi 网卡 | BSSID 无法与物理 MAC 解耦 | 记 `E2101` 跳过该模块，不阻塞其他功能 |
| **80 端口被占用** | 其他软件占用 80 | Captive 代答失效 → 设备反复探测 | Preflight 预检，占用则阻止进入 Bootstrap 并提示 |
| **Bootstrap 时长设得过短** | 用户把参数调到 < 5 s | 热点系统初始化本身产生流量尖峰 | 硬下限 5 s，配置层拒绝更小值 |

**降级模式定义**：不加载 WinDivert，仅执行 L0/L1 动作（TTL 默认值、DNS 代理、IPv6 收敛、端口策略、会话统计与告警）。UI 明确标注"降级运行"。

---

## 15. 附录

### 15.1 统一 UA 模板

```
Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
```

配套头（等长替换用，长度须与模板对齐）：

```
Accept-Language: zh-CN,zh;q=0.9
sec-ch-ua: "Chromium";v="131", "Not_A Brand";v="24"
sec-ch-ua-platform: "Windows"
```

### 15.2 常用命令速查（自检/调试用）

```powershell
# 查看热点网段与在线终端
Get-NetIPAddress -InterfaceAlias "本地连接* 1" -AddressFamily IPv4
Get-NetNeighbor -InterfaceAlias "本地连接* 1"

# 会话数统计
(Get-NetTCPConnection | Where-Object LocalAddress -like "10.250.*").Count
(Get-NetUDPEndpoint | Where-Object LocalAddress -like "10.250.*").Count

# 抓包验证 TTL（需 Npcap + Wireshark，仅调试环境）
# 过滤：ip.src == 10.250.251.228 && tcp
# 统计：Statistics → Flow Graph，或 tshark -r x.pcap -T fields -e ip.ttl | sort | uniq -c

# 还原网络栈（手动兜底）
netsh interface teredo set state default
netsh interface isatap set state default
Set-NetIPv4Protocol -DefaultHopLimit 128
Enable-NetAdapterBinding -Name "以太网 2" -ComponentID ms_tcpip6
```

### 15.3 端口策略默认表

| 端口 | 协议 | 归属 | 默认动作 |
|---|---|---|---|
| 5223 | TCP | Apple 推送 | 丢弃 |
| 5228/5230 | TCP | Google 推送 | 丢弃 |
| 1900 | UDP | SSDP | LAN 内不透传 |
| 5353 | UDP | mDNS | LAN 内不透传 |
| 5355 | UDP | LLMNR | LAN 内不透传 |
| 853 | TCP/UDP | DoT | 丢弃 |
| 6881-6999 | TCP/UDP | BT | 丢弃 |
| 53 | UDP/TCP | DNS（非 137.1） | 重定向至 137.1 |

### 15.4 术语与实现对应速查

| 文档说法 | 代码标识 |
|---|---|
| 特征收敛 | `IPacketStage.Process` |
| 合成时钟 | `SyntheticClock` |
| 画像得分 | `PictureScore` |
| 单终端画像 | `SingleTerminalProfile` |
| 降级模式 | `DegradeMode.Level0` |

---

## 16. 交付确认单

Trae AI 开始编码前，先输出一份 `docs/architecture.md`，包含：
1. 项目依赖图（8 个 csproj 的引用关系）；
2. 数据面线程时序图（文字版即可）；
3. 首版要实现的阶段范围（建议 Phase 1）；
4. 对本文档中任一不确定点的疑问清单（如有）。

确认后再进入 T01。

---

## 17. 风险登记册与残余风险评估（v1.3）

> 本章回答一个问题：这套方案还剩多少风险，哪些能消掉，哪些消不掉。
> **结论先行**：登记 40 项风险 —— 可消除 22 项（E）、可降低 9 项（R，残余 P1~P3）、**不可消除 9 项（U，归为 3 类 + 2 项硬限制）**。
> v1.4 的关键变化：把"**环境冲突**"（R33~R40）从"事后故障"变成"**启动前拦截**"——EDR、校园认证客户端、VPN 这三类环境一旦命中就拒绝启动，这比任何流量收敛都重要，因为它们会让事情**立刻**变大，而不是慢慢被发现。

### 17.1 分级与可消除性定义

| 等级 | 含义 |
|---|---|
| P0 | 致命：账号被封停 / 断网 / 纪律处理 |
| P1 | 严重：功能失效、设备异常、被网关判定为共享 |
| P2 | 中等：体验下降、个别站点/应用异常 |
| P3 | 轻微：可忽略或可自愈 |

| 可消除性 | 含义 |
|---|---|
| **E** | 可消除：设计上已解决，验收项可证明 |
| **R** | 可降低：只能压低概率或缩小影响面，无法归零 |
| **U** | 不可消除：由外部条件决定，技术方案无能为力 |

### 17.2 A 组 · 检测暴露风险

| ID | 风险 | 触发条件 | 后果 | 等级 | 性 | 缓解措施 | 残余 |
|---|---|---|---|---|---|---|---|
| R1 | 网关升级判定算法，D1~D20 失效 | 校方更新 Panabit 版本 | 共享被发现 | P1 | R | 模块化设计，新增判定面只需加一个 `IPacketStage`；保留"最保守参数"预设 | 中 |
| R2 | 网关改用 JA4 / 行为聚类 | 同上 | 指纹归一不足 | P1 | R | 改的是原始字段不是哈希，JA4 场景同样生效；行为聚类由 D7/D11 收口 | 低 |
| R3 | ECH 使 SNI 不可见 | 浏览器启用 Encrypted Client Hello | 仅 D18（SNI 策略）失效；**D13（JA3）不受影响**——ECH 加密的是内层 ClientHello，外层明文字段（cipher suites、extensions 顺序、curves）完全不变，JA3/JA4 照常可算 | P2 | R | ECH 流量放行并计数；D13 继续生效；UI 显示 SNI 策略覆盖率 | 低 |
| R4 | 网关主动探测（端口扫描/HTTP 探测） | 网关对可疑 IP 反查 | 暴露背后有设备 | P1 | E | D20 `ProbeGuard`：非匹配入站全静默丢弃 | 极低 |
| R5 | 射频侧被校园无线探针发现 | 学校部署 Wi-Fi 探针/无线 IDS | **与流量无关，直接暴露热点存在** | P1 | **U** | 5 GHz + SSID 命名仿生 + BSSID 解耦；**无法消除** | **高** |
| R6 | 热点启动瞬间流量阶跃 | 热点刚开、设备集中连入 | 会话曲线阶跃 | P1 | E | D23 三阶段冷启动 | 极低 |
| R7 | Captive 探测集中出现 | 多设备连入后同时探测 | 设备数暴露 | P1 | E | D24 本地代答 | 极低 |
| R8 | 设备反复重连造成 DHCP/ARP 突发 | Bootstrap 若断网 → 设备重连 | 比阶跃更异常 | P1 | E | **v1.3 已修正**：Bootstrap 改为限速而非断网 | 极低 |
| R9 | 合成时钟与真实时钟偏差过大被识别 | 长时间运行后时钟漂移 | 新特征 | P2 | R | 固定 1000 Hz；漂移量与真实设备同量级 | 低 |
| R10 | IPv6 泄漏 | LAN 侧 v6 未彻底关闭 | 双画像 | P1 | E | D9 + `Disable-NetAdapterBinding` | 极低 |

### 17.3 B 组 · 账号与后果风险（**技术不可消除**）

| ID | 风险 | 触发条件 | 后果 | 等级 | 性 | 说明 |
|---|---|---|---|---|---|---|
| R11 | 账号被限速 | 被判定共享 | 网速下降 | P0 | **U** | 检测成功即有后果，软件无法阻止网关侧动作 |
| R12 | 账号被强制下线 / 临时封禁 | 同上，多次触发 | 断网 | P0 | **U** | 只能靠降低触发概率 |
| R13 | 被要求到网络中心说明 | 同上，情节较重 | 非技术后果 | P0 | **U** | |
| R14 | 多人共用同一账号 | 学号账号共享 | 关联处罚 | P0 | **U** | |

> **实操建议（把 P0 概率压到最低的非代码手段）**：在线设备 ≤ 2 台、单次共享 ≤ 2 h、共享期间不跑 P2P/大文件下载、不在上课时段开热点、热点关闭时确保 `--recover` 干净退出。

### 17.4 C 组 · 设备与系统风险

| ID | 风险 | 触发条件 | 后果 | 等级 | 性 | 缓解措施 | 残余 |
|---|---|---|---|---|---|---|---|
| R15 | WinDivert 驱动导致蓝屏 | 与杀软/其他过滤驱动冲突 | 系统崩溃 | P1 | R | 版本锁定 2.2.2；Preflight 检测已知冲突驱动；提供"降级模式"不加载驱动 | 低 |
| R16 | 杀软/EDR 拦截驱动加载并上报 | 装了企业级 EDR | 被管理员发现 | P1 | R | Preflight 检测已知 EDR 进程，命中则**拒绝启动**并提示，不强行加载 | 低 |
| R17 | 学校统一管理电脑禁用 ICS | 域策略 / Intune | 热点开不了 | P1 | E | Preflight 读 `HKLM\SOFTWARE\Policies\Microsoft\Windows\Network Connections` 检测，命中报 `E2002` | 极低 |
| R18 | 改 Wi-Fi 网卡 MAC 导致网卡异常 | 驱动不支持 NetworkAddress | 网卡失效 | P1 | E | FR-21 双向验证 + 立即回滚 + `E2101` | 极低 |
| R19 | MT7922 AP 模式不稳定频繁掉线 | 5 GHz 兼容性 | 设备反复重连 → 更暴露 | P1 | R | 看门狗检测掉线；连续 3 次掉线自动切 2.4 GHz；记录稳定性日志 | 中 |
| R20 | 热点与学校 Wi-Fi 不能同时使用 | 单网卡 station + AP 互斥 | 功能受限 | P2 | U | 硬件限制，UI 明确说明"本机需有线接入" | 高（功能） |
| R21 | 休眠唤醒后热点失效 | S3/S4 恢复 | 设备断网 | P1 | E | 唤醒事件重建热点；MAC 复位延后处理（FR-21 规则 7） | 低 |
| R22 | 全局 DefaultHopLimit 影响其他网络 | 改了全局值 | 家里/其他 Wi-Fi 行为变化 | P3 | E | 回滚还原；或改用 WinDivert 逐包改写（不动全局值） | 极低 |
| **R33** | **VPN / TUN 代理接管流量** | 机器上开着 Clash/v2ray/WireGuard TUN | WinDivert 钩子错位，改写全部失效且流量特征外泄 | P1 | **E** | FR-26 `E1101` 拒绝启动 | 极低 |
| **R34** | **EDR 检测到驱动加载/改 MAC 并上报** | 装了联软、奇安信、深信服、CrowdStrike | 管理员直接收到告警，事情立刻变大 | P0 | **E** | FR-26 `E1102` 拒绝启动，不强行运行 | 极低 |
| **R35** | **校园网认证客户端自带热点检测** | 装了锐捷/Dr.COM/EasyConnect/iNode | 客户端本地判定共享并上报，与流量无关 | P0 | **E** | FR-26 `E1103` 拒绝启动 | 极低 |
| **R36** | **多默认路由导致双画像** | 有线 + Wi-Fi 同时在线 | 部分流量从另一网卡出去，形成两个源 IP 画像 | P1 | **E** | FR-26 自动调高次要网卡 metric（记录原值） | 极低 |
| **R37** | 虚拟网卡与 Wi-Fi Direct 抢资源 | VMware/Hyper-V 虚拟交换机 | 热点开启失败 | P2 | R | FR-26 警告；失败时提示关闭 Hyper-V 虚拟交换机 | 低 |
| **R38** | 第三方防火墙与 WinDivert 抢钩子 | 360/火绒/卡巴的 WFP 驱动 | 蓝屏或改写失效 | P1 | R | FR-26 警告 + 加白指引；提供降级模式 | 中 |
| **R39** | 网卡省电休眠导致热点掉线 | 电源管理允许关闭设备 | 设备反复重连 → 射频动作变多 | P1 | **E** | 启动时设置"不允许关闭此设备以节约电源"（记录原值，回滚还原） | 极低 |
| **R40** | 系统代理已启用，明文流量不经 WinDivert | WinINET 代理 | 明文流量不经管线 | P2 | R | FR-26 检测系统代理并警告 | 低 |

### 17.5 D 组 · 功能正确性风险

| ID | 风险 | 触发条件 | 后果 | 等级 | 性 | 缓解措施 | 残余 |
|---|---|---|---|---|---|---|---|
| R23 | Captive 代答劫持校园 Portal | 认证过期 | 设备显示已联网但打不开网页，Portal 不弹 | P1 | E | **v1.3 已修正**：FR-23 规则 6，未认证时返回 302 到 Portal | 极低 |
| R24 | 80 端口被占用 | 其他软件 | Captive 代答失效 | P2 | E | Preflight 预检 + `E4002` | 极低 |
| R25 | DNS 代理单点故障 | 进程崩溃 | 全网 DNS 挂 | P1 | E | 看门狗 + 上游 fallback + 崩溃后 3 s 内重启 | 低 |
| R26 | 会话上限误伤正常浏览 | 浏览器多标签 | 网页加载失败 | P2 | R | 自适应：连续 10 s 触顶则临时提升 20%，硬上限 450 | 低 |
| R27 | TLS 重排导致站点打不开 | 服务器严格校验 | 个别站点不可用 | P2 | E | 熔断 + `passthroughDomains` + 默认白名单模式 | 低 |
| R28 | UA 改写导致网银/教务异常 | 站点校验 UA | 功能异常 | P2 | E | 白名单；提供"仅改写指定域名"模式 | 低 |
| R29 | QUIC 阻断导致 App 卡顿 | 无 TCP 回落 | 体验下降 | P2 | E | 检测 `QUIC_NO_FALLBACK` 自动放行 | 低 |
| R30 | 数据面崩溃导致主机断网 | 驱动/句柄异常 | 用户断网 | P1 | E | fail-open + 看门狗（7.2 故障安全） | 极低 |

### 17.6 E 组 · 环境与合规风险（**技术不可消除**）

| ID | 风险 | 说明 | 等级 | 性 |
|---|---|---|---|---|
| R31 | 校园网使用协议通常禁止账号共享 | 属协议条款问题，与软件无关 | P0 | **U** |
| R32 | 学校部署上网行为审计，日志留存 ≥ 6 个月 | 即使当下未触发，行为仍被记录 | P0 | **U** |

### 17.7 v1.3 修正的 6 个设计缺陷（在评估中发现并已改）

| # | 原设计 | 缺陷 | 修正 |
|---|---|---|---|
| 1 | Bootstrap 完全断网 10 s | 设备判定"无互联网"→ Wi-Fi 重连 + DHCP 重请求 + ARP 重广播，比慢速流量更异常 | 改为限速 32 KB/s |
| 2 | Captive 代答无条件返回"已联网" | 认证过期时设备永久卡在"已联网但打不开"，Portal 不弹 | 加认证态联动，未认证返回 302 |
| 3 | 无 fail-open | 改写异常即丢包 → 用户断网 | 单包异常原样放行 + 看门狗 |
| 4 | 改 MAC 无兼容性验证 | 驱动不支持时网卡可能停摆 | 写入-读回双向验证 + 立即回滚 |
| 5 | 合成时钟按真实时间推进 | 时间回拨 → TSval 倒退 → 对端 RST | 严格单调 + 回拨冻结 + 前跳钳制 |
| 6 | 会话上限固定 300 | 多标签浏览误伤 | 自适应放宽，硬上限 450 |

### 17.8 残余风险结论

| 风险类别 | 处理前 | 处理后 | 可归零 |
|---|---|---|---|
| 流量侧被判定共享（D1~D20） | 高 | 极低 | 否（概率问题） |
| 热点开启动作被察觉（D21~D26） | 高 | 低 | 否（射频侧 U） |
| 设备/系统故障 | 中 | 低 | 可做到"故障即恢复" |
| 功能破坏（打不开网页/上不了网） | 中 | 极低 | 是 |
| 账号后果（限速/封禁/约谈） | — | — | **否（R11~R14，U）** |
| 校规与审计 | — | — | **否（R31~R32，U）** |
| **环境冲突（EDR / 校园客户端 / VPN）** | 高 | **极低** | **是（FR-26 拒绝启动）** |
| **被发现后的后果规模** | 大（长期大流量） | 中（≤2 h / ≤8 GB / 限速即停） | 否（FR-27 缩小，不能归零） |

**最终判断**：

1. **代码层面已无"明显易被检测"的漏洞**。16 项可消除风险全部有对应验收项（A1~A20），6 个设计缺陷已修正。若严格按本 PRD 实现并通过全部验收，流量侧被判定为多终端共享的概率会降到很低。
2. **射频侧（R5）无法归零**。只要开热点就会广播，学校若有无线探针就能扫到。这是物理层的必然，不是实现问题。
3. **账号后果与校规（R11~R14、R31~R32）本质上不是技术风险**，而是"如果被判定"之后的处置问题。软件能做的是降低触发概率、保证可即时回滚、不在本机留下明显痕迹（`backup.json` 与日志默认 14 天滚动删除，可配置为 1 天）。
4. 所以准确的说法是：**技术风险已消除到工程上可接受的水平；剩下的是概率与后果，不是"零风险"，也不存在"零风险"的方案。**

### 17.9 四条实现路线的风险对比（回答"有没有办法真正解决"）

如果目标是"**彻底消除风险**"，那答案不在软件优化里，而在**换实现路线**。四条路线对比如下：

| 路线 | 做法 | 被网关判定 | 射频暴露 | 与个人身份关联 | 成本 | 技术难度 |
|---|---|---|---|---|---|---|
| **A. 本机热点 + 流量收敛**（本 PRD） | 本机认证 + 开热点 + WinDivert 归一化 | 低（概率） | **有**（热点必广播） | **强**（认证账号 = 你） | 0 | 中 |
| **B. 独立路由器 + 旁路认证** | 一台 OpenWrt 路由器做 Portal 认证客户端，本机与手机都挂在它后面 | 低（与 A 同原理） | **可控**（路由器可只跑有线，或真正隐藏 SSID） | **中**（路由器 MAC 与账号绑定） | 100~300 元 | 中高（需写 Portal 认证脚本） |
| **C. 独立 4G/5G CPE** | 完全不使用校园网，用流量卡做上游 | **零** | 无 | **无** | 流量费 | 低 |
| **D. 反过来：手机开热点给电脑** | 手机 4G 共享 | 零（不走校园网） | 有（手机热点） | 无 | 流量费 | 零 |

**结论**：

- **想彻底零风险 → 只有路线 C 或 D**（不用校园网）。技术上没有"用校园网又不被检测"的零风险方案，因为射频侧暴露和账号绑定这两件事是结构性的。
- **想保留校园网、把风险压到最低 → 路线 B 优于路线 A**。理由：
  1. 风险与个人主机解耦（查到你电脑上什么都没有）；
  2. 射频可控（路由器可关闭无线，或使用支持真正 hidden SSID 的固件——这是 Windows 做不到的）；
  3. 路由器可以 7×24 稳定运行，不用管休眠、网卡掉线、Windows 更新；
  4. 本 PRD 的 D1~D20 归一化逻辑可以原样移植到 OpenWrt（用 `nftables` 的 `mangle` 改 TTL、用 `tc` 做整形、用 `dnsmasq` 做 DNS 策略），代码量比 Windows 少一半。
- **路线 A 的价值**：零成本、立即可用、可随时回滚。它适合"临时用一下"，不适合长期挂着。

**给本产品的定位建议**：WiFiGO 应当明确为**路线 A 的短期方案**，并在 UI 首次启动时提示"长期使用建议改用独立路由器方案"，把路线 C/D 作为"零风险"选项告知用户。这样产品不需要承诺"绝对不被发现"这种做不到的事。

---

## 18. 实现基线对齐（v2.0，基于仓库现状盘点）

> 本章不是需求，是**现状快照 + 差异清单 + 增量路径**。写作时仓库已存在可编译、可发布的代码，本章用于把 PRD 与实际代码对齐，避免后续按 PRD 重复造已经有的东西，也避免把"没实现"误认为"已实现"。

### 18.1 代码基线快照（2026-12-13 实盘）

| 项目 | 文件 | 行数 | 状态 |
|---|---|---|---|
| `WiFiGo.App` | `App.xaml` / `App.xaml.cs` | 11 | WPF 外壳 |
| | `MainWindow.xaml` | 约 210 | 状态面板 UI |
| | `MainWindow.xaml.cs` | 169 | 5 s 轮询 + 开/停/刷新/打开设置 |
| `WiFiGo.Hotspot` | `TetheringService.cs` | 125 | `ReadStatus` + `SetEnabledAsync` |
| 构建 | `Directory.Build.props` | — | TFM `net8.0-windows10.0.19041.0`，x64，Nullable 开 |
| | `build/publish.ps1` | — | 自包含发布到 `artifacts/win-x64` |
| 产物 | `artifacts/win-x64/WiFiGo.App.exe` | 151 KB | 已生成，含 CsWinRT 投影 |
| 文档 | `docs/architecture.md` | 19 行 | 首版架构说明 |
| 配置 | `config/dns-blacklist.txt` | 88 行 | **已存在但无任何代码读取** |
| 构建环境 | `dotnet --list-sdks` | — | **本机无 .NET SDK**（`C:\Program Files\dotnet` 下只有 host/shared，无 sdk 目录）；`~\.dotnet` 残留 `8.0.428` sentinel，说明构建发生在 19:45 前后，之后 SDK 不可用 |
| 实测 | `artifacts/win-x64/WiFiGo.App.exe` | — | **可运行**：进程正常启动，窗口标题 `WiFiGO`，5 s 后仍在运行（已手动结束） |

**实盘结论：完成度约 5%，且"可运行但不可重建"。** 已实现的是"能开热点、能看谁连着"，PRD 中用于收敛画像的 **D1~D26 一个都没实现**。更要紧的是：当前机器装不回构建环境，任何代码改动都无法编译验证——这一条必须最先解决。

### 18.2 FR 实现对照表

图例：✅ 已实现 · 🟡 部分实现 · ⬜ 未开始

| FR | 内容 | 状态 | 证据 / 差距 |
|---|---|---|---|
| FR-01 | 热点承载（WinRT 主路径） | 🟡 | `SetEnabledAsync` 已用 `NetworkOperatorTetheringManager`；**备路径 A/B（WiFiDirect + ICS COM）未实现**，`TetheringCapability` 失败时只报错不回落 |
| FR-02 | NAT 与转发基线 | ⬜ | 完全依赖 Windows ICS 默认行为；未做 `DisableIPSourceRouting`、未关闭 LAN 侧共享与发现 |
| FR-03 | TTL 归一 | ⬜ | 无 `PacketEngine` |
| FR-04 | IPID 归一 | ⬜ | 同上 |
| FR-05 | TCP 时间戳归一 | ⬜ | 同上 |
| FR-06 | TCP 选项归一 | ⬜ | 同上 |
| FR-07 | DNS 统一代理 | ⬜ | `dns-blacklist.txt` 存在但无 `DnsBroker` 代码，DNS 仍由 ICS/系统转发 |
| FR-08 | 会话整形 | ⬜ | 无 |
| FR-09 | IPv6 收敛 | ⬜ | 无 |
| FR-10 | 设备准入与在线管理 | 🟡 | 只读展示 `GetTetheringClients()`；**无 PSK 轮换、无 MAC 白名单、无设备暂停** |
| FR-11 | 自检与画像报告 | ⬜ | 无 |
| FR-12 | 一键回滚 | ⬜ | **无 `backup.json`、无 `--recover`**；退出窗口后热点继续运行，无人还原任何状态 |
| FR-13 | 托盘与守护 | ⬜ | 无托盘、无看门狗 |
| FR-14 | TLS ClientHello 归一 | ⬜ | 无 |
| FR-15 | QUIC 回落 | ⬜ | 无 |
| FR-16 | SNI 策略 | ⬜ | 无 |
| FR-17 | NTP 代答 | ⬜ | 无 |
| FR-18 | 主动探测防护 | ⬜ | 无 |
| FR-19 | TCP 窗口/TOS 归一 | ⬜ | 无 |
| FR-20 | 射频与 SSID 策略 | 🟡 | 仅能通过"打开系统设置"让用户手改；**无 SSID 禁用词校验、无频段强制** |
| FR-21 | BSSID 解耦 | ⬜ | 无 |
| FR-22 | 冷启动治理 | ⬜ | 无；当前点"开启"后转发立刻全速，阶跃特征完整暴露 |
| FR-23 | Captive 代答 | ⬜ | 无；三台设备连入会同时向网关请求三个平台的检测域名 |
| FR-24 | 统一处理路径 | ⬜ | 无 |
| FR-25 | 生命周期保持 | ⬜ | 无 |
| FR-26 | 环境冲突预检 | ⬜ | 仅检查"有没有上游连接"，**不检查 EDR / 校园客户端 / VPN / 多网卡** |
| FR-27 | 自动安全阀 | ⬜ | 无时长、无流量、无限速检测、无急停 |
| FR-28 | 无痕运行 | ⬜ | 无日志基础设施，行为上"无痕"但也没有任何可诊断信息 |

### 18.3 必须修正的偏差（P0，先改这些再往下加功能）

| # | 偏差 | 影响 | 修正 |
|---|---|---|---|
| **D-1** | **错误码表与代码冲突**：代码中 `E1001`=无上游连接，但 PRD 7.6 中 `E1001`=非管理员；代码 `E2002`=Windows 返回失败，PRD `E2002`=ICS 失败 | 用户看到错误码会查到错误含义 | **以代码现状为准重排 PRD 7.6**（见 18.6），已发布语义不改 |
| **D-2** | `docs/architecture.md` 声称"覆盖 FR-01、FR-02、FR-10" | FR-02 与 FR-10 实际只做了观察，未做任何基线加固与准入控制 | 改为"覆盖 FR-01 主路径、FR-10 只读观察；FR-02 未实现" |
| **D-3** | `README.md` 写"热点由 Windows 管理" | 与产品定位冲突（产品要接管转发），会使后续贡献者按"壳"的方向理解 | 改为"Windows 负责 AP 与 DHCP；WiFiGO 负责转发特征收敛（Phase 2+）" |
| **D-4** | 关闭窗口后热点继续运行 | 与 FR-12/FR-13 冲突：没人还原 TTL/MAC/DNS，用户以为关了其实没关 | 关闭窗口时弹确认（"停止热点并还原？/仅退出界面"），并在托盘常驻 |
| **D-5** | `config/dns-blacklist.txt` 无人读取 | 配置文件是摆设 | `DnsBroker` 落地前，UI 至少显示"DNS 策略：未生效" |
| **D-6** | 项目结构只有 2 个 csproj | 与 13.1 不符，后续功能无处安放 | 按 13.1 补齐 6 个空项目（先建壳，不加代码） |
| **D-7** | 无 `app.manifest` | 无 DPI 感知、无执行级别声明、Win11 高 DPI 下 UI 可能模糊 | 加 manifest：`PerMonitorV2` + `asInvoker`（热点不需要管理员） |
| **D-8** | 无单实例锁 | 双开会导致两个进程同时操作同一个 WinRT tethering manager | 加 `Mutex` 单实例 |
| **D-9** | **构建环境缺失**：本机 `dotnet --list-sdks` 为空，无 SDK 目录，`dotnet build` 报 `No .NET SDKs were found` | **改任何代码都无法编译验证**；当前只有 19:45 生成的产物可用 | **最高优先**：安装 .NET 8 SDK（`8.0.4xx`）或 `winget install Microsoft.DotNet.SDK.8`，装完先跑一次 `dotnet build` 确认基线可重建 |

### 18.4 代码级优化清单（对现有 3 个文件的直接改进）

| 文件 | 问题 | 优化 |
|---|---|---|
| `TetheringService.cs` | 每次 `ReadStatus()` 都 `CreateFromConnectionProfile` 新建 manager | 按 `NetworkAdapterId` 缓存 manager 实例，profile 变化时才重建 |
| | `GetTetheringClients()` 的 `MacAddress` 在 Win11 上**经常为 null** | 增加 fallback：用 `Get-NetNeighbor`（或 `iphlpapi` 的 `GetIpNetTable2`）按 IP 反查 MAC；仍取不到则显示"—"并标记 `macUnavailable` |
| | `HostNames` 可能为空（Windows 不保证提供） | 同上，用 ARP 表补 IP，主机名留空即可 |
| | `FormatException` 把所有异常都映射为 `E2003` | 区分 `UnauthorizedAccessException`（→权限）、`COMException`（→HRESULT 原样）、`TimeoutException` |
| | `ReadStatus` 内部直接 `catch` 并返回 status | 保留，但需增加 `Stopwatch` 记录耗时，超过 800 ms 记 `slow` 告警 |
| `MainWindow.xaml.cs` | 每 5 s 把 `Clients` 新数组赋给 `ItemsSource` | 用 `ObservableCollection` + 按 MAC 做 diff 更新，避免列表闪烁、选中丢失 |
| | 窗口关闭后 `DispatcherTimer` 已停，但 `Task.Run` 中的 WinRT 调用无法取消 | 加 `CancellationTokenSource`，`Closed` 时取消 |
| | 无日志 | 接 `Core` 的环形缓冲日志（FR-28），至少记录开/停/异常三类事件 |
| `WiFiGo.App.csproj` | 无 `ApplicationManifest`、无版本信息 | 补 `app.manifest`、`AssemblyVersion`、`FileVersion`、`Product` |
| 全部 | 无 `WiFiGo.sln` 启动项目配置 | 设置 `WiFiGo.App` 为启动项目，`dotnet run` 免指定 |

### 18.5 从当前状态到 Phase 1 的最小增量路径（T38~T48）

> 原则：**每一步都必须可编译、可运行、可回滚**。不要在没做 Preflight 和回滚的情况下先做包改写。

| ID | 任务 | 依赖 | 产出 | 完成标志 |
|---|---|---|---|---|
| T38 | 补齐项目骨架（6 个空 csproj + 引用关系） | — | `Core`/`PacketEngine`/`Features`/`DnsProxy`/`Shaping`/`Probe` | `dotnet build` 通过，sln 有 8 个项目 |
| T39 | 修 D-1~D-8 八项偏差 | T38 | 错误码表、manifest、单实例、README/architecture 修正 | 18.3 全部勾掉 |
| T40 | 配置加载（`settings.json` + Schema） | T38 | `Core/Config` | 缺字段走默认值，单测通过 |
| T41 | 环形日志（内存态，不落盘） | T38 | `Core/Diagnostics` | 5k 条/秒不阻塞 |
| T42 | Preflight + ConflictScanner | T39,T40 | `Core/Preflight`、`Core/ConflictScanner` | E1101/E1102/E1103 三项实测拦截 |
| T43 | 备份与回滚（`backup.json` + `--recover`） | T40 | `Core/BackupService` | 强杀进程后 `--recover` 还原 12 项 |
| T44 | 状态机（Idle→Preflight→Backup→Tethering→Sharing→Running） | T42,T43 | `Core/StateMachine` | 每个迁移的失败分支有单测 |
| T45 | DnsBroker + CaptiveResponder + NtpResponder | T40,T41 | `DnsProxy/*` | `nslookup` 黑名单返回 0.0.0.0；三平台设备显示已联网 |
| T46 | IPv6 收敛 + LAN 加固 | T43 | `Features/Ipv6Controller`、`LanHardening` | LAN 终端无全局 v6 |
| T47 | ColdStartGovernor + SafetyValve | T44,T45 | `Shaping/ColdStartGovernor`、`Core/SafetyValve` | 开启后 60 s 内 SYN ≤ 15/s；限速检测能触发 |
| T48 | 托盘 + 退出确认 + 看门狗 | T44 | `App/Tray`、`WiFiGo.Watchdog` | 关窗弹确认；强杀后 6 s 内自动恢复 |

**Phase 1 完成定义（DoD）**：在**不加载 WinDivert**的前提下，T38~T48 全部完成，且 A16（冷启动无阶跃）、A17（Bootstrap 静默）、A18（Captive 零上游）、A20（生命周期连续）通过。

### 18.6 错误码重新编号（以已发布代码为准）

> 原则：**已发布的语义不改**，PRD 中冲突的项改号。下表为唯一权威版本，代码改动只允许新增，不允许改变已用编号的含义。

| 编号 | 模块 | 含义 | 首次出现 |
|---|---|---|---|
| `E1001` | Hotspot | 无可用的上游 Internet 连接 | 代码（已发布） |
| `E1010` | Preflight | 非管理员权限（Phase 1 起需要，因要改网卡/DNS） | v2.0 新增 |
| `E1011` | Preflight | WAN 网卡无 IPv4 地址 | v2.0 新增 |
| `E1012` | Preflight | 已连网但无法访问外网（认证未完成） | v2.0 新增 |
| `E1013` | Preflight | Wi-Fi 网卡不支持 AP 模式 | v2.0 新增 |
| `E1101` | Preflight | 检测到 VPN / TUN 代理，拒绝启动 | v1.4（FR-26） |
| `E1102` | Preflight | 检测到终端管控软件（EDR），拒绝启动 | v1.4（FR-26） |
| `E1103` | Preflight | 检测到校园网认证客户端，拒绝启动 | v1.4（FR-26） |
| `E2001` | Hotspot | 系统不允许开启热点（`TetheringCapability` 非 Enabled） | 代码（已发布） |
| `E2002` | Hotspot | Windows 返回热点操作失败（含 `TetheringOperationStatus`） | 代码（已发布） |
| `E2003` | Hotspot | WinRT 接口调用异常（HRESULT 原样透出） | 代码（已发布） |
| `E2004` | Hotspot | 无法打开系统热点设置页 | 代码（已发布） |
| `E2010` | Hotspot | ICS / 共享服务启动失败（原 E2002 语义，**已改号**） | v2.0 改号 |
| `E2101` | Hotspot | Wi-Fi 网卡不支持 `NetworkAddress`，BSSID 无法解耦 | v1.3（FR-21） |
| `E3001` | PacketEngine | WinDivert 驱动加载失败 | v1.0 |
| `E3002` | PacketEngine | WinDivert 句柄打开失败 | v1.0 |
| `E4001` | DnsProxy | 53 端口绑定失败 | v1.0 |
| `E4002` | DnsProxy | 80/53 端口被占用（原表重复定义，**已合并**） | v1.0 |
| `E5001` | Rollback | 备份文件缺失或损坏 | v1.0 |
| `E6001` | Config | SSID 命中禁用词 | v1.2 |
| `E9001` | 通用 | 未捕获异常 | v1.0 |

### 18.7 自测清单与实测结果（2026-12-13 19:45 实盘执行）

| # | 检查 | 命令 | 实测结果 |
|---|---|---|---|
| 1 | 构建环境 | `dotnet --list-sdks` | ❌ **空**（只有 runtime，无 SDK）→ Docker/CI 日志 `No .NET SDKs were found` |
| 2 | 构建 | `dotnet build WiFiGo.sln -c Release` | ❌ 失败：无 SDK |
| 3 | 发布产物存在 | `Get-ChildItem artifacts\win-x64\WiFiGo.App.exe` | ✅ 151,552 字节，自包含 |
| 4 | 产物可启动 | `Start-Process artifacts\win-x64\WiFiGo.App.exe` | ✅ 进程存活，窗口标题 `WiFiGO` |
| 5 | 热点能力 | `netsh wlan show drivers` | ✅ `Hosted network supported: No`（符合 PRD 第 3 章判断：必须走 WinRT） |
| 6 | 上游连接识别 | 窗口内查看 | 预期显示「以太网 2 / 10.250.251.228 / 10.250.255.254」 |
| 7 | DNS 策略生效 | `nslookup courier.push.apple.com` | ❌ **不生效**：`config/dns-blacklist.txt` 无代码读取 |
| 8 | 回滚 | `WiFiGo.App.exe --recover` | ❌ **不支持**：无参数解析、无 `backup.json` |

**已知正常现象（不要当 bug 修）**：

- 关闭窗口后热点继续运行（D-4，待改）；
- 三台设备连入后网关可观测到 3 个平台的 captive 探测（FR-23 未实现）；
- 程序不请求管理员权限（当前确实不需要，Phase 1 起需要）。

### 18.8 给 Trae AI 的下一轮指令

```
第 0 步（阻塞项）：确认 dotnet --list-sdks 非空。为空则先装 .NET 8 SDK，跑通 dotnet build WiFiGo.sln -c Release 再继续。

第 1 步：按 prd.md 18.5 节 T38~T48 顺序执行，每步单独提交。
第 2 步：先做 T38（补 6 个空项目骨架）和 T39（修 18.3 的 D-1~D-9），不要跳。
第 3 步：T39 完成后停下来，把 18.7 自测清单跑一遍并贴出结果，再继续 T40。

禁止事项：
1. 禁止在 T43（回滚）完成之前写任何包改写代码；
2. 禁止声称"已实现 FR-02 / FR-10"除非 18.2 对应行的差距全部消除；
3. 禁止新增错误码时复用 18.6 已占用编号；
4. 禁止改动已发布错误码 E1001 / E2001 / E2002 / E2003 / E2004 的语义。
```

---

## 19. 第二轮修复验收（2026-12-13 19:58 实盘复核）

### 19.1 结论

| 维度 | 上轮（19:45） | 本轮（19:58） | 判定 |
|---|---|---|---|
| **防范检测功能（D1~D26）** | 0 / 26 | **0 / 26** | ❌ **一项都没做** |
| 工程质量（壳） | 3 项可用 | **11 项可用** | ✅ 明显改善 |
| 可构建性 | 无 SDK | **仍无 SDK** | ❌ 无法编译验证 |
| 配置生效 | `dns-blacklist.txt` 无人读 | **仍无人读** | ❌ |

**一句话**：这轮修的是**工程问题**（工程质量、UI 健壮性），不是**防检测能力**。产品目前仍是一个"能开热点、能看设备"的管理器，`MainWindow.xaml` 里那句静态文案 **「DNS 由 Windows 管理」** 就是当前真实能力的准确描述。

### 19.2 已修复（有证据）

| 编号 | 上轮问题 | 本轮证据 |
|---|---|---|
| D-3 | README 定位写"热点由 Windows 管理" | `README.md` 已重写，说明托盘、关闭确认、隐藏到托盘的语义 |
| D-4 | 关闭窗口后热点继续跑且无提示 | `MainWindow.ConfirmWindowClose` 实现三选一确认（停止并退出 / 隐藏到托盘 / 取消） |
| D-7 | 无 `app.manifest` | 新增 `app.manifest`：`PerMonitorV2` + `asInvoker`，版本 0.2.0.0 |
| D-8 | 无单实例锁 | `App.xaml.cs` 用 `Local\WiFiGO.Desktop` Mutex |
| 18.4-1 | 每次 ReadStatus 重建 manager | `TetheringService.GetManager` 按 `(AdapterId, ProfileName)` 缓存 |
| 18.4-3 | 异常全映射为 E2003 | `FormatException` 区分 `UnauthorizedAccessException` / `TimeoutException` |
| 18.4-5 | 无慢查询观测 | `ReadStatus` 加 `Stopwatch`，> 800 ms 写 `Trace` 警告 |
| 18.4-6 | 每 5 s 重建列表导致闪烁 | `ObservableCollection` + `UpdateDevices` 按 MAC diff，`Move`/`Insert`/`RemoveAt` |
| 18.4-7 | 关窗后后台调用无法取消 | `CancellationTokenSource _windowLifetime` + `WaitAsync` |
| 新增 | 无托盘 | `HotspotTray.cs`（`NotifyIcon` + 双击恢复） |
| D-2 | `architecture.md` 覆盖声明不实 | 已改为"转发与共享基线使用 Windows 默认配置"，不再声称覆盖 FR-02 |

### 19.3 未修复（阻塞或影响目标）

| 编号 | 问题 | 现场证据 | 严重度 |
|---|---|---|---|
| **D-9** | **无 .NET SDK** | `--list-sdks` 空；`C:\Program Files\dotnet` 仅 host/shared/swidtag；`dotnet build` 报 `No .NET SDKs were found` | **P0 阻塞** |
| **D-6** | 项目骨架仍 2 个 csproj | `src/` 下只有 `WiFiGo.App`、`WiFiGo.Hotspot`；无 `Core`/`PacketEngine`/`Features`/`DnsProxy`/`Shaping`/`Probe` | P0 |
| **D-5** | `config/dns-blacklist.txt` 仍无代码读取 | 全仓 `.cs` 中无 `Dns`、`blacklist`、`nameserver` 等标识 | P0 |
| — | `native/` 不存在 | 无 WinDivert.dll / WinDivert64.sys | P1 |
| — | `tests/` 不存在 | 无任何单测项目 | P1 |
| — | 无 `config/settings.json` | 只有黑名单文件，无可调参数 | P1 |

### 19.4 防检测能力逐项复核（grep 实测）

对 `src/**/*.cs` 搜索以下关键字，**全部 0 匹配**：

```
WinDivert | DnsBroker | Captive | Preflight | Conflict | SafetyValve
ColdStart | Backup | --recover | TimeToLive | TTL | IPv6 | IpId | Ja3 | SNI
```

| 能力组 | 对应需求 | 实现 |
|---|---|---|
| 网络层特征（TTL/IPID/TS/选项/窗口/TOS） | D1~D4、D16、D17、FR-03~FR-06、FR-19 | **0** |
| 应用层特征（UA/SNI/TLS 指纹/H2/QUIC） | D5、D13~D15、D18、FR-14~FR-16、FR-27 | **0** |
| DNS 与联网探测（Broker/Captive/NTP） | D6、D19、D24、FR-07、FR-17、FR-23 | **0** |
| 会话与流量整形 | D7、D11、FR-08、FR-27 | **0** |
| 冷启动与生命周期 | D23、D26、FR-22、FR-25 | **0** |
| 射频与身份（SSID/BSSID） | D21、D22、FR-20、FR-21 | **0** |
| 环境预检与回滚 | FR-12、FR-26、FR-28 | **0**（仅"有没有上游连接"一项检查） |
| 主动探测防护 | D20、FR-18 | **0** |

**当前程序对网关而言，与 Windows 自带移动热点完全等价。** 三台设备连入后，网关看到的是：三个不同 TTL、三条 IPID 序列、三个 TLS 指纹、三组平台心跳域名、会话数阶跃——与直接用系统热点无任何区别。

### 19.5 前后端能力对照（给用户看的一句话版）

| 你以为已经有的 | 实际状态 |
|---|---|
| DNS 收敛 | ❌ 由 Windows ICS 转发，策略文件没人读 |
| TTL/IPID 归一 | ❌ 不存在 |
| TLS 指纹归一 | ❌ 不存在 |
| 冷启动平滑 | ❌ 点"开启"即全速转发 |
| Captive 代答 | ❌ 三台设备会向网关请求三个平台的检测域名 |
| 一键回滚 | ❌ 无 `backup.json`、无 `--recover` |
| 环境预检 | ❌ 不检查 EDR/校园客户端/VPN |
| 安全阀 | ❌ 无时长/流量/限速限制 |
| 热点开关、设备列表、托盘、单实例、关闭确认 | ✅ 都有，做得不错 |

### 19.6 下一步（顺序不可调）

```
第 0 步【阻塞】装 SDK，跑通 dotnet build
        winget install Microsoft.DotNet.SDK.8
        dotnet --list-sdks && dotnet build WiFiGo.sln -c Release

第 1 步  T38  补 6 个空项目（不改行为，只建骨架）
第 2 步  T40  配置加载 + T41 环形日志
第 3 步  T42  Preflight/ConflictScanner  ← 第一个有实际防护价值的功能
第 4 步  T43  备份与回滚（backup.json + --recover）  ← 没有它不要往下走
第 5 步  T45  DnsBroker + CaptiveResponder + NtpResponder  ← 第一个真正收敛画像的功能
第 6 步  T46  IPv6 收敛
第 7 步  T47  ColdStartGovernor + SafetyValve
第 8 步  T48  托盘整合 + 看门狗
────────── 以上为 Phase 1（不加载驱动），完成后画像收敛约 40% ──────────
第 9 步  T49~T56  PacketEngine + D1~D4/D16/D17（需 native/WinDivert）
第 10 步 T57~T60  TLS/SNI/QUIC/H2（Phase 3）
```

**阶段收益预估**：

| 阶段 | 完成内容 | 对"被判定共享"的影响 |
|---|---|---|
| 当前 | 只有热点 | 与系统热点等价，**风险最高** |
| Phase 1 | DNS/Captive/NTP + IPv6 + 冷启动 + 安全阀 + 回滚 | 消除 D6/D19/D23/D24/D9 五类信号，**约 40%** |
| Phase 2 | TTL/IPID/选项/窗口/TOS + 会话整形 + QUIC 回落 | 消除 D1~D4/D7/D14/D16/D17，**累计约 75%** |
| Phase 3 | TLS 指纹 + SNI + HTTP 头 | 消除 D5/D13/D18，**累计约 95%** |

---

## 20. 完整实现规格（v3.0 · 可直接照着写代码）

> 第 1~19 章是"要做什么"，本章是"怎么写"。每个模块给出：类签名、算法步骤、常量、边界条件、测试点。
> **阅读顺序**：20.1 → 20.2 → 20.3 → 20.4（按 D 编号）→ 20.5 → 20.6 → 20.7 → 20.8。
> **实现纪律**：任何模块不得跳过 20.11 的测试点；任何 PR 必须通过 20.13 的 checklist。

### 20.1 解决方案与项目骨架

#### 20.1.1 项目清单（9 个 + 1 个测试）

| # | 项目 | 类型 | 依赖 | 职责 |
|---|---|---|---|---|
| 1 | `WiFiGo.App` | WinExe / WPF | Core, Hotspot, Probe | 窗口、托盘、命令、状态渲染 |
| 2 | `WiFiGo.Core` | Library | — | 配置、日志、状态机、备份、预检、安全阀 |
| 3 | `WiFiGo.Hotspot` | Library | Core | WinRT 热点、Wi-FiDirect 备路径、ICS COM |
| 4 | `WiFiGo.PacketEngine` | Library | Core | WinDivert 互操作、解析、管线 |
| 5 | `WiFiGo.Features` | Library | Core, PacketEngine | D1~D26 全部归一化模块 |
| 6 | `WiFiGo.DnsProxy` | Library | Core | DNS 转发、缓存、策略、Captive、NTP |
| 7 | `WiFiGo.Shaping` | Library | Core, PacketEngine | 会话整形、冷启动、令牌桶 |
| 8 | `WiFiGo.Probe` | Library | Core, Hotspot, DnsProxy, Shaping | 画像自检、评分 |
| 9 | `WiFiGo.Watchdog` | WinExe | — | 独立进程，心跳监测与恢复 |
| 10 | `WiFiGo.UnitTests` | xUnit | 全部 | 单测 + pcap 回放 |

**依赖方向严格单向**：`App → {Core, Hotspot, Probe}`，`Probe → {Core, Hotspot, DnsProxy, Shaping}`，`Features/Shaping/DnsProxy → {Core, PacketEngine}`，`PacketEngine → Core`，`Core → 无`。**禁止反向引用**。

#### 20.1.2 各项目 csproj 全文

`Directory.Build.props`（已存在，保持不变）：

```xml
<Project>
  <PropertyGroup>
    <TargetFramework>net8.0-windows10.0.19041.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <PlatformTarget>x64</PlatformTarget>
    <LangVersion>latest</LangVersion>
    <TreatWarningsAsErrors>false</TreatWarningsAsErrors>
    <InvariantGlobalization>false</InvariantGlobalization>
  </PropertyGroup>
</Project>
```

`src/WiFiGo.Core/WiFiGo.Core.csproj`：

```xml
<Project Sdk="Microsoft.NET.Sdk" />
```

`src/WiFiGo.PacketEngine/WiFiGo.PacketEngine.csproj`：

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="../WiFiGo.Core/WiFiGo.Core.csproj" />
  </ItemGroup>
  <ItemGroup>
    <None Include="../../native/WinDivert.dll" CopyToOutputDirectory="PreserveNewest" />
    <None Include="../../native/WinDivert64.sys" CopyToOutputDirectory="PreserveNewest" />
  </ItemGroup>
</Project>
```

`src/WiFiGo.Features/WiFiGo.Features.csproj`：

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="../WiFiGo.Core/WiFiGo.Core.csproj" />
    <ProjectReference Include="../WiFiGo.PacketEngine/WiFiGo.PacketEngine.csproj" />
  </ItemGroup>
</Project>
```

`src/WiFiGo.DnsProxy/WiFiGo.DnsProxy.csproj`：

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <ProjectReference Include="../WiFiGo.Core/WiFiGo.Core.csproj" />
  </ItemGroup>
</Project>
```

`src/WiFiGo.Shaping/WiFiGo.Shaping.csproj`：

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <ProjectReference Include="../WiFiGo.Core/WiFiGo.Core.csproj" />
    <ProjectReference Include="../WiFiGo.PacketEngine/WiFiGo.PacketEngine.csproj" />
  </ItemGroup>
</Project>
```

`src/WiFiGo.Probe/WiFiGo.Probe.csproj`：

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <ProjectReference Include="../WiFiGo.Core/WiFiGo.Core.csproj" />
    <ProjectReference Include="../WiFiGo.Hotspot/WiFiGo.Hotspot.csproj" />
    <ProjectReference Include="../WiFiGo.DnsProxy/WiFiGo.DnsProxy.csproj" />
    <ProjectReference Include="../WiFiGo.Shaping/WiFiGo.Shaping.csproj" />
  </ItemGroup>
</Project>
```

`src/WiFiGo.Watchdog/WiFiGo.Watchdog.csproj`：

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>WinExe</OutputType>
    <UseWindowsForms>false</UseWindowsForms>
  </PropertyGroup>
</Project>
```

`tests/WiFiGo.UnitTests/WiFiGo.UnitTests.csproj`：

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <IsPackable>false</IsPackable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.11.1" />
    <PackageReference Include="xunit" Version="2.9.2" />
    <PackageReference Include="xunit.runner.visualstudio" Version="2.8.2" />
  </ItemGroup>
  <ItemGroup>
    <ProjectReference Include="../../src/WiFiGo.Core/WiFiGo.Core.csproj" />
    <ProjectReference Include="../../src/WiFiGo.PacketEngine/WiFiGo.PacketEngine.csproj" />
    <ProjectReference Include="../../src/WiFiGo.Features/WiFiGo.Features.csproj" />
    <ProjectReference Include="../../src/WiFiGo.DnsProxy/WiFiGo.DnsProxy.csproj" />
    <ProjectReference Include="../../src/WiFiGo.Shaping/WiFiGo.Shaping.csproj" />
  </ItemGroup>
</Project>
```

#### 20.1.3 完整目录树（精确到文件）

```
wifiGO/
├─ prd.md
├─ WiFiGo.sln
├─ Directory.Build.props
├─ config/
│  ├─ settings.json
│  ├─ settings.schema.json
│  ├─ dns-blacklist.txt
│  └─ allowlist.json
├─ native/
│  ├─ WinDivert.dll
│  ├─ WinDivert64.sys
│  └─ NOTICE.txt
├─ src/
│  ├─ WiFiGo.App/
│  │  ├─ WiFiGo.App.csproj
│  │  ├─ app.manifest
│  │  ├─ App.xaml / App.xaml.cs
│  │  ├─ MainWindow.xaml / MainWindow.xaml.cs
│  │  ├─ HotspotTray.cs
│  │  ├─ ViewModels/
│  │  │  ├─ MainViewModel.cs
│  │  │  ├─ DeviceItemViewModel.cs
│  │  │  └─ FeatureToggleViewModel.cs
│  │  └─ Converters/
│  │     ├─ BoolToVisibilityConverter.cs
│  │     └─ ScoreToBrushConverter.cs
│  ├─ WiFiGo.Core/
│  │  ├─ WiFiGo.Core.csproj
│  │  ├─ Config/
│  │  │  ├─ Settings.cs
│  │  │  ├─ SettingsLoader.cs
│  │  │  └─ Defaults.cs
│  │  ├─ Diagnostics/
│  │  │  ├─ RingLog.cs
│  │  │  ├─ Metrics.cs
│  │  │  └─ TracePolicy.cs
│  │  ├─ State/
│  │  │  ├─ AppState.cs
│  │  │  ├─ StateMachine.cs
│  │  │  └─ LifecycleKeeper.cs
│  │  ├─ Safety/
│  │  │  ├─ BackupService.cs
│  │  │  ├─ Preflight.cs
│  │  │  ├─ ConflictScanner.cs
│  │  │  └─ SafetyValve.cs
│  │  └─ Errors/
│  │     ├─ ErrorCode.cs
│  │     └─ UserFacingError.cs
│  ├─ WiFiGo.Hotspot/
│  │  ├─ WiFiGo.Hotspot.csproj
│  │  ├─ TetheringService.cs
│  │  ├─ WiFiDirectAp.cs
│  │  ├─ IcsSharing.cs
│  │  ├─ BssidRandomizer.cs
│  │  ├─ RadioStealth.cs
│  │  └─ HotspotStatus.cs
│  ├─ WiFiGo.PacketEngine/
│  │  ├─ WiFiGo.PacketEngine.csproj
│  │  ├─ WinDivertInterop.cs
│  │  ├─ WinDivertAddress.cs
│  │  ├─ PacketContext.cs
│  │  ├─ PacketParser.cs
│  │  ├─ PacketPipeline.cs
│  │  ├─ PacketEngineHost.cs
│  │  └─ ChecksumHelper.cs
│  ├─ WiFiGo.Features/
│  │  ├─ WiFiGo.Features.csproj
│  │  ├─ TtlNormalizer.cs
│  │  ├─ IpIdNormalizer.cs
│  │  ├─ TcpTimestampNormalizer.cs
│  │  ├─ TcpOptionNormalizer.cs
│  │  ├─ TcpWindowNormalizer.cs
│  │  ├─ TosNormalizer.cs
│  │  ├─ HttpHeaderNormalizer.cs
│  │  ├─ TlsHelloNormalizer.cs
│  │  ├─ SniPolicy.cs
│  │  ├─ H2SettingsNormalizer.cs
│  │  ├─ QuicPolicy.cs
│  │  ├─ PortPolicy.cs
│  │  ├─ ProbeGuard.cs
│  │  └─ TlsFuse.cs
│  ├─ WiFiGo.DnsProxy/
│  │  ├─ WiFiGo.DnsProxy.csproj
│  │  ├─ DnsMessage.cs
│  │  ├─ DnsCache.cs
│  │  ├─ PolicyEngine.cs
│  │  ├─ DnsBroker.cs
│  │  ├─ CaptiveResponder.cs
│  │  └─ NtpResponder.cs
│  ├─ WiFiGo.Shaping/
│  │  ├─ WiFiGo.Shaping.csproj
│  │  ├─ TokenBucket.cs
│  │  ├─ SessionShaper.cs
│  │  ├─ ColdStartGovernor.cs
│  │  └─ TrafficShaper.cs
│  ├─ WiFiGo.Probe/
│  │  ├─ WiFiGo.Probe.csproj
│  │  ├─ PictureCheck.cs
│  │  └─ ScoreWeights.cs
│  └─ WiFiGo.Watchdog/
│     ├─ WiFiGo.Watchdog.csproj
│     └─ Program.cs
├─ tests/
│  └─ WiFiGo.UnitTests/
│     ├─ WiFiGo.UnitTests.csproj
│     ├─ TtlNormalizerTests.cs
│     ├─ IpIdNormalizerTests.cs
│     ├─ TcpTimestampTests.cs
│     ├─ TcpOptionTests.cs
│     ├─ TlsHelloTests.cs
│     ├─ DnsBrokerTests.cs
│     ├─ CaptiveTests.cs
│     ├─ TokenBucketTests.cs
│     ├─ ConfigTests.cs
│     ├─ BackupTests.cs
│     └─ fixtures/*.pcap
├─ build/publish.ps1
└─ docs/architecture.md
```

---

### 20.2 Core 层

#### 20.2.1 配置模型

```csharp
namespace WiFiGo.Core.Config;

public sealed class Settings
{
    public int Version { get; set; } = 1;
    public HotspotSettings Hotspot { get; set; } = new();
    public WanSettings Wan { get; set; } = new();
    public FeatureSettings Features { get; set; } = new();
    public DnsSettings Dns { get; set; } = new();
    public ShapingSettings Shaping { get; set; } = new();
    public SafetySettings Safety { get; set; } = new();
    public LoggingSettings Logging { get; set; } = new();
}

public sealed class HotspotSettings
{
    public string Ssid { get; set; } = "ChinaNet-8F3A";
    public string Passphrase { get; set; } = "WiFiGo#2026";
    public string Band { get; set; } = "5g";          // 5g | 2.4g | auto
    public int MaxClients { get; set; } = 3;
    public bool AutoRestart { get; set; } = true;
    public bool ReapplyMacOnStart { get; set; } = true;
}

public sealed class WanSettings
{
    public string InterfaceAlias { get; set; } = "";
    public bool AutoDetect { get; set; } = true;
    public bool KeepMacStable { get; set; } = true;
    public string[] PassthroughCidrs { get; set; } = ["172.24.9.106/32"];
}

public sealed class FeatureSettings
{
    public TtlFeature Ttl { get; set; } = new();
    public IpIdFeature IpId { get; set; } = new();
    public TcpTsFeature TcpTimestamp { get; set; } = new();
    public TcpOptionFeature TcpOption { get; set; } = new();
    public TcpWindowFeature TcpWindow { get; set; } = new();
    public TosFeature Tos { get; set; } = new();
    public HttpHeaderFeature HttpHeader { get; set; } = new();
    public TlsFeature Tls { get; set; } = new();
    public SniFeature Sni { get; set; } = new();
    public H2Feature H2 { get; set; } = new();
    public QuicFeature Quic { get; set; } = new();
    public PortPolicyFeature PortPolicy { get; set; } = new();
    public ProbeGuardFeature ProbeGuard { get; set; } = new();
    public Ipv6Feature Ipv6 { get; set; } = new();
}

public sealed class TtlFeature
{
    public bool Enabled { get; set; } = true;
    public byte TargetV4 { get; set; } = 128;
    public byte TargetV6 { get; set; } = 64;
    public bool RewriteInbound { get; set; } = true;
    public bool PreserveIcmpEmbedded { get; set; } = true;
}

public sealed class IpIdFeature
{
    public bool Enabled { get; set; } = true;
    public bool ZeroWhenDf { get; set; } = true;
}

public sealed class TcpTsFeature
{
    public bool Enabled { get; set; } = true;
    public int ClockHz { get; set; } = 1000;
    public bool RandomStart { get; set; } = true;
    public int MaxForwardJumpMs { get; set; } = 60000;
}

public sealed class TcpOptionFeature
{
    public bool Enabled { get; set; } = true;
    public ushort Mss { get; set; } = 1460;
    public byte WindowScale { get; set; } = 8;
    public byte[]? SynTemplate { get; set; }      // null = 用内置 20 字节模板
}

public sealed class TcpWindowFeature
{
    public bool Enabled { get; set; } = true;
    public ushort SynWindow { get; set; } = 65535;
}

public sealed class TosFeature
{
    public bool Enabled { get; set; } = true;
    public bool PreserveEf { get; set; } = true;
}

public sealed class HttpHeaderFeature
{
    public bool Enabled { get; set; } = true;
    public string UserAgent { get; set; } =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    public string AcceptLanguage { get; set; } = "zh-CN,zh;q=0.9";
    public int MaxPacketInspect { get; set; } = 1400;
}

public sealed class TlsFeature
{
    public bool Enabled { get; set; } = true;
    public string Mode { get; set; } = "whitelist";   // off | whitelist | all
    public string[] WhitelistDomains { get; set; } = [];
    public string[] PassthroughDomains { get; set; } = [];
    public int FuseThreshold { get; set; } = 3;
    public int FuseMinutes { get; set; } = 1440;
}

public sealed class SniFeature
{
    public bool Enabled { get; set; } = true;
    public bool UseDnsBlacklist { get; set; } = true;
}

public sealed class H2Feature
{
    public bool Enabled { get; set; } = false;
    public uint InitialWindowSize { get; set; } = 6291456;
    public uint MaxConcurrentStreams { get; set; } = 1000;
    public uint MaxFrameSize { get; set; } = 16384;
}

public sealed class QuicFeature
{
    public bool Enabled { get; set; } = true;
    public string Mode { get; set; } = "block";       // block | allow
}

public sealed class PortPolicyFeature
{
    public bool Enabled { get; set; } = true;
    public int[] BlockPorts { get; set; } = [5223, 5228, 5230];
    public bool BlockP2P { get; set; } = true;
    public bool BlockDot { get; set; } = true;        // 853
}

public sealed class ProbeGuardFeature
{
    public bool Enabled { get; set; } = true;
    public bool RespondIcmpEcho { get; set; } = false;
}

public sealed class Ipv6Feature
{
    public bool Enabled { get; set; } = true;
    public string Mode { get; set; } = "disable-on-lan";  // keep | disable-on-lan | disable-all
}

public sealed class DnsSettings
{
    public string Listen { get; set; } = "192.168.137.1";
    public bool ListenLoopback { get; set; } = true;
    public string[] Upstreams { get; set; } = ["223.5.5.5", "119.29.29.29"];
    public bool StripEcs { get; set; } = true;
    public ushort EdnsPayload { get; set; } = 1232;
    public int CacheSize { get; set; } = 8192;
    public int MaxQps { get; set; } = 300;
    public int MaxQpsPerDevice { get; set; } = 60;
    public string BlacklistFile { get; set; } = "config/dns-blacklist.txt";
    public int CaptivePort { get; set; } = 80;
}

public sealed class ShapingSettings
{
    public int MaxTotalSessions { get; set; } = 300;
    public int HardMaxSessions { get; set; } = 450;
    public int MaxPerDeviceSessions { get; set; } = 100;
    public int SynPerSec { get; set; } = 60;
    public int SynBurst { get; set; } = 120;
    public int PerDeviceDownKbps { get; set; } = 8192;
    public int PerDeviceUpKbps { get; set; } = 2048;
    public bool AdaptiveSessions { get; set; } = true;
}

public sealed class SafetySettings
{
    public int MaxRuntimeMinutes { get; set; } = 120;
    public int MaxTransferMb { get; set; } = 8192;
    public bool ThrottleDetect { get; set; } = true;
    public int ThrottleThresholdPercent { get; set; } = 30;
    public bool AutoRecoverOnCrash { get; set; } = true;
    public bool ConfirmBeforeExit { get; set; } = true;
    public string EmergencyHotkey { get; set; } = "Ctrl+Alt+Shift+X";
}

public sealed class LoggingSettings
{
    public string Level { get; set; } = "Info";
    public bool PersistToDisk { get; set; } = false;
    public int KeepDays { get; set; } = 14;
    public int RingCapacity { get; set; } = 5000;
}
```

**`SettingsLoader` 规则（必须实现）**：

```csharp
public static class SettingsLoader
{
    /// 1. 文件不存在 → 返回 Defaults.Instance，并写一份到磁盘
    /// 2. JSON 解析失败 → 返回 Defaults.Instance，记录 E6002
    /// 3. Schema 校验失败 → 逐字段修正为默认值，记录被修正的字段路径
    /// 4. 任何情况下都不抛异常给调用方
    public static (Settings Settings, IReadOnlyList<string> Warnings) Load(string path);
    public static void Save(Settings settings, string path);
}
```

**校验规则（Schema 之外的手写校验）**：

| 字段 | 规则 | 违反时 |
|---|---|---|
| `Hotspot.Ssid` | 1~32 字节；不含禁用词 | 拒绝启动 `E6001` |
| `Hotspot.Passphrase` | 8~63 字符 | 强制改为默认值 |
| `Features.Ttl.TargetV4` | 1~255，且 ≠ 0 | 回退 128 |
| `Safety.MaxRuntimeMinutes` | ≥ 5 | 回退 120 |
| `Dns.CaptivePort` | 80 或 8080 | 回退 80 |
| `Shaping.MaxTotalSessions` | 50~450 | 回退 300 |

**SSID 禁用词表（`Defaults.ForbiddenSsidTokens`）**：

```csharp
public static readonly string[] ForbiddenSsidTokens =
[
    "wifi", "hotspot", "free", "ipad", "iphone", "android", "direct",
    "fzrj", "fzrj-student", "fzrj-lib"   // ← 学校标识，禁止使用（见 4.1.3）
];
```

#### 20.2.2 日志

```csharp
namespace WiFiGo.Core.Diagnostics;

public sealed record LogEntry(DateTimeOffset Ts, string Level, string Module, string Event, string Detail);

public sealed class RingLog
{
    private readonly LogEntry[] _buffer;
    private int _head;
    private int _count;
    private readonly object _gate = new();

    public RingLog(int capacity = 5000);

    /// 写入不得阻塞调用线程：内部只做数组赋值 + Interlocked
    public void Write(string level, string module, string evt, string detail = "");

    public IReadOnlyList<LogEntry> Snapshot(int max = 500);
    public void Dump(string path);      // 用户手动"导出日志"时调用
}
```

**约束**：
1. 数据面线程调用 `Write` 必须是 O(1) 且无锁等待——用工号取模覆盖旧项，不做队列；
2. `Detail` 禁止包含完整 URL、Cookie、密码；URL 只保留 host；
3. `PersistToDisk=false` 时**不创建任何日志文件**；
4. 崩溃时把 ring buffer 写到 `%TEMP%\WiFiGO-crash-<pid>.log`（仅此一次）。

#### 20.2.3 指标

```csharp
public sealed class Metrics
{
    // 计数器（Interlocked 自增）
    public long PacketsIn, PacketsOut, PacketsDropped, PacketsRewritten;
    public long TtlRewrites, IpIdRewrites, TsRewrites, SynRewrites, HttpRewrites;
    public long TlsRewrites, TlsSkips, TlsFails, TlsFuseOpened;
    public long DnsQueries, DnsBlocked, DnsCaptive, DnsCacheHits;
    public long CaptiveHits, NtpAnswered, QuicBlocked;
    public long SessionsRejected, SynRejected;
    public long PipelineExceptions, RecvErrors, SendErrors;

    // 瞬时值（每 5 s 刷新）
    public int CurrentSessions, CurrentClients;
    public double DownstreamKbps, UpstreamKbps;
    public string StartupPhase = "Idle";

    public string ToJson();     // 写入 state/metrics.json
}
```

#### 20.2.4 状态机

```csharp
public enum AppState
{
    Idle, Preflight, Backup, Tethering, Sharing, DataPlane,
    Running, Degraded, Stopping, Rollback, Failed
}

public sealed class StateMachine
{
    public AppState Current { get; private set; }
    public event Action<AppState, AppState>? Transitioned;

    /// 每个迁移都返回 Task<TransitionResult>，失败必须回滚到上一个稳定态
    public Task<TransitionResult> StartAsync(CancellationToken ct);
    public Task<TransitionResult> StopAsync(CancellationToken ct);
    public void Degrade(string reason);
}

public sealed record TransitionResult(bool Ok, AppState FinalState, string? ErrorCode, string? Message);
```

**迁移表（唯一权威）**：

| From | Action | To | 失败时 |
|---|---|---|---|
| Idle | `StartAsync` | Preflight | → Failed |
| Preflight | 预检通过 | Backup | → Failed(E1xxx) |
| Backup | 快照写入成功 | Tethering | → Failed(E5002) |
| Tethering | 热点 On | Sharing | → Rollback(E2001) |
| Sharing | ICS 配置成功 | DataPlane | → Rollback(E2010) |
| DataPlane | 驱动/服务就绪 | Running | → Degraded（降级模式） |
| Running | `StopAsync` | Stopping | — |
| Degraded | `StopAsync` | Stopping | — |
| Stopping | 全部关闭 | Rollback | — |
| Rollback | 还原完成 | Idle | → Failed(E5001) |

#### 20.2.5 备份与回滚

```csharp
public sealed class BackupService
{
    public sealed record Snapshot
    {
        public DateTimeOffset CreatedAt { get; init; }
        public int? DefaultHopLimit { get; init; }
        public string[] Ipv6DisabledAdapters { get; init; } = [];
        public string? TeredoState { get; init; }
        public string? IsatapState { get; init; }
        public string? WifiMacOriginal { get; init; }
        public string? WifiAdapterName { get; init; }
        public uint? WifiPowerSaveOriginal { get; init; }
        public string[] DnsServers { get; init; } = [];
        public string? DnsAdapter { get; init; }
        public Dictionary<string, string> ServiceStartTypes { get; init; } = new();
        public string? IcsPublicConnection { get; init; }
        public string? IcsPrivateConnection { get; init; }
    }

    public Task<Snapshot> CaptureAsync(CancellationToken ct);
    public Task SaveAsync(Snapshot snapshot, string path);        // state/backup.json
    public Task<Snapshot?> LoadAsync(string path);
    public Task RestoreAsync(Snapshot snapshot, CancellationToken ct);   // 幂等
    public Task DeleteAsync(string path);
}
```

**`RestoreAsync` 的 12 个还原项（必须全部实现且幂等）**：

1. `Set-NetIPv4Protocol -DefaultHopLimit <原值>`
2. `IPv6DisabledAdapters` 中每个适配器 `Enable-NetAdapterBinding -ComponentID ms_tcpip6`
3. `netsh interface teredo set state <原值>`
4. `netsh interface isatap set state <原值>`
5. Wi-Fi 网卡 `NetworkAddress` 注册表删除（恢复出厂 MAC）
6. Wi-Fi 网卡电源管理 `PnPCapabilities` 原值
7. DNS 服务器列表还原（`Set-DnsClientServerAddress`）
8. 各服务 `StartType` 还原（`Set-Service -StartupType`）
9. ICS 共享关系还原（COM `DisableSharing`）
10. 停止热点（`SetEnabledAsync(false)`）
11. 关闭 WinDivert 句柄
12. 删除 `state/backup.json`

**每条还原必须先判断"当前值是否已等于目标值"，相等则跳过**（幂等性的实现方式）。

#### 20.2.6 Preflight

```csharp
public sealed record PreflightResult(bool Ok, IReadOnlyList<PreflightItem> Items);
public sealed record PreflightItem(string Code, bool Passed, string Message, bool Blocking);

public sealed class Preflight
{
    public Task<PreflightResult> RunAsync(CancellationToken ct);
}
```

| 检查 | 方法 | 失败码 | 阻塞 |
|---|---|---|---|
| 管理员权限 | `WindowsIdentity.GetCurrent()` 含 `Administrators` | E1010 | 是 |
| WAN 有 IPv4 | `NetworkInterface` 首选单播地址 | E1011 | 是 |
| 外网可达 | `HEAD http://www.baidu.com` 2 s 超时 | E1012 | 是 |
| Wi-Fi 支持 AP | `NetworkOperatorTetheringManager.GetTetheringCapabilityFromConnectionProfile` | E1013 | 是 |
| 53 端口空闲 | `Socket.Bind` 试绑定 | E4001 | 是（DNS 必需） |
| 80 端口空闲 | 同上 | E4002 | 是（Captive 必需） |
| 环境冲突 | `ConflictScanner.Scan()` | E1101/E1102/E1103 | 是（Block 级） |
| 已有备份残留 | `state/backup.json` 存在 | — | 否（提示上次未正常退出） |

#### 20.2.7 ConflictScanner

```csharp
public enum ConflictLevel { Info, Warn, Block }
public sealed record Conflict(string Code, string Name, ConflictLevel Level, string Advice);

public sealed class ConflictScanner
{
    public IReadOnlyList<Conflict> Scan();

    // 进程名（小写）
    private static readonly string[] VpnProcs = ["clash","clash-verge","v2ray","xray","sing-box","wireguard","openvpn","shadowsocks","trojan"];
    private static readonly string[] CampusProcs = ["8021x","ruijie","drcom","easyconnect","inode","srun"];
    private static readonly string[] EdrProcs = ["uniaccessagent","qaxedr","sangforws","savservice","csfalconservice","cbk9","zhudongfangyu"];
    // 驱动名（不含 .sys）
    private static readonly string[] EdrDrivers = ["UniAccessAgent","QAXEDR","SAVService","csagent","cbk9"];
}
```

**规则**：
- `Block` 命中 → 返回失败，UI 显示原因 + `Advice`，**不提供绕过按钮**；
- `Warn` 命中 → 继续，但写日志 + 状态页常驻黄条；
- 只读检测：不结束进程、不禁用服务。

#### 20.2.8 SafetyValve

```csharp
public enum SafetyReason { None, MaxRuntime, MaxTransfer, LikelyThrottled, ManualEmergency, ConfigInvalid }

public sealed class SafetyValve
{
    public event Action<SafetyReason, string>? Tripped;

    public void Arm(Settings settings);
    public void Tick(TimeSpan uptime, long bytesTransferred, double currentKbps, double baselineKbps);
    public void EmergencyStop();          // 热键
    public void Disarm();
}
```

**判定逻辑（必须精确实现）**：

```csharp
// 1. 时长
if (uptime >= TimeSpan.FromMinutes(_maxRuntimeMinutes)) Trip(MaxRuntime);

// 2. 流量
if (bytesTransferred >= _maxTransferBytes) Trip(MaxTransfer);

// 3. 限速检测（连续 6 个 10 s 窗口低于基线 30%）
var ratio = baselineKbps > 0 ? currentKbps / baselineKbps : 1;
if (_throttleDetect && ratio < _threshold)
{
    if (++_slowWindows >= 6) Trip(LikelyThrottled);
}
else _slowWindows = 0;
```

**基线定义**：`Ramp` 阶段结束（T0+60 s）时刻的最近 30 s 平均下行速率。基线 < 100 kbps 时不启用限速检测（避免误判）。

**触发后行为**：`Tripped` 事件 → `StateMachine.StopAsync()` → 10 min 内拒绝再次启动（`_cooldownUntil`）。

#### 20.2.9 TracePolicy

```csharp
public sealed class TracePolicy
{
    public bool PersistLogs { get; init; }            // 默认 false
    public bool PersistDnsLog { get; init; }          // 默认 false
    public bool DeleteBackupOnCleanStop { get; init; } // 默认 true
    public bool CreateStartupEntry { get; init; }      // 恒为 false

    /// 硬性禁止的能力（实现层不得提供）
    // - 清除 Windows 事件日志
    // - 修改审计策略
    // - 删除系统防火墙日志
    public static readonly string[] ForbiddenOperations = ["wevtutil cl", "auditpol /clear", "netsh advfirewall set allprofiles logging"];
}
```

#### 20.2.10 生命周期与看门狗

```csharp
// Core/State/LifecycleKeeper.cs
public sealed class LifecycleKeeper
{
    public sealed record ClockState(uint Ts0, DateTimeOffset EpochUtc, int ClockHz);
    public ClockState Load(string path, int clockHz);       // 不存在则生成
    public void Save(string path, ClockState state);        // 每分钟一次
    public uint NextTimestamp();                             // 单调、回拨冻结、前跳钳制
}
```

```csharp
// WiFiGo.Watchdog/Program.cs
// 心跳协议：主进程每分钟写 %LOCALAPPDATA%\WiFiGO\state\heartbeat（内容 = Unix ms）
// 看门狗每 2 s 检查：文件 mtime 超过 6 s → 执行 WiFiGo.App.exe --recover，然后重启主进程
// 看门狗自身不加载驱动、不改网络设置，只做进程管理
```

---

### 20.3 PacketEngine

#### 20.3.1 WinDivert 互操作（完整 P/Invoke）

```csharp
internal static partial class WinDivertInterop
{
    private const string Dll = "WinDivert.dll";

    public const int LAYER_NETWORK = 0;
    public const int LAYER_FLOW = 1;
    public const int LAYER_SOCKET = 2;
    public const int LAYER_REFLECT = 3;

    public const ulong FLAG_SNIFF = 0x0001;
    public const ulong FLAG_DROP  = 0x0002;

    public const int PARAM_QUEUE_LEN  = 1;
    public const int PARAM_QUEUE_TIME = 2;
    public const int PARAM_QUEUE_SIZE = 3;

    public static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);

    [LibraryImport(Dll, SetLastError = true)]
    public static partial IntPtr WinDivertOpen(
        [MarshalAs(UnmanagedType.LPStr)] string filter, int layer, short priority, ulong flags);

    [LibraryImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool WinDivertRecv(
        IntPtr handle, byte[] packet, uint packetLen, out uint recvLen, ref WinDivertAddress addr);

    [LibraryImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool WinDivertSend(
        IntPtr handle, byte[] packet, uint packetLen, out uint sendLen, ref WinDivertAddress addr);

    [LibraryImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool WinDivertSetParam(IntPtr handle, int param, ulong value);

    [LibraryImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool WinDivertShutdown(IntPtr handle, int how);

    [LibraryImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool WinDivertClose(IntPtr handle);

    [LibraryImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool WinDivertHelperCalcChecksums(
        byte[] packet, uint packetLen, ref WinDivertAddress addr, ulong flags);
}
```

**句柄管理（必须用 SafeHandle）**：

```csharp
internal sealed class WinDivertHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public WinDivertHandle() : base(true) { }
    protected override bool ReleaseHandle() => WinDivertInterop.WinDivertClose(handle);
}
```

**打开与参数**：

```csharp
var handle = WinDivertInterop.WinDivertOpen(filter, LAYER_NETWORK, 0, 0);
if (handle == IntPtr.Zero || handle == WinDivertInterop.INVALID_HANDLE_VALUE)
    throw new Win32Exception(Marshal.GetLastWin32Error(), "E3002");

WinDivertInterop.WinDivertSetParam(handle, PARAM_QUEUE_LEN, 8192);
WinDivertInterop.WinDivertSetParam(handle, PARAM_QUEUE_TIME, 2000);
```

**过滤表达式**：

```
outbound: "outbound and ifIdx == {wanIfIndex} and (ip or ipv6)"
inbound:  "inbound  and ifIdx == {wanIfIndex} and (ip or ipv6)"
```

> 两条句柄分别打开（出站改写、入站改写各一条），避免单句柄双向分流时的 `Outbound` 位域解析依赖。

#### 20.3.2 WinDivertAddress（96 字节，见 7.3）

必须通过 `Marshal.SizeOf<WinDivertAddress>() == 96` 单测。若改用 NuGet `SharpDivert`，删除本类并替换为对方类型。

#### 20.3.3 包解析（偏移表）

```csharp
public sealed class PacketParser
{
    // IPv4
    public const int IPV4_MIN = 20;
    public const int OFF_VER_IHL = 0, OFF_TOS = 1, OFF_TOTAL_LEN = 2, OFF_ID = 4,
                     OFF_FLAGS_FRAG = 6, OFF_TTL = 8, OFF_PROTO = 9, OFF_CHECKSUM = 10,
                     OFF_SRC = 12, OFF_DST = 16;

    // IPv6
    public const int IPV6_MIN = 40;
    public const int OFF6_TC = 0, OFF6_PAYLOAD_LEN = 4, OFF6_NEXTHDR = 6, OFF6_HOPLIMIT = 7,
                     OFF6_SRC = 8, OFF6_DST = 24;

    // TCP
    public const int TCP_MIN = 20;
    public const int OFF_TCP_SPORT = 0, OFF_TCP_DPORT = 2, OFF_TCP_SEQ = 4,
                     OFF_TCP_ACK = 8, OFF_TCP_DATAOFF = 12, OFF_TCP_FLAGS = 13,
                     OFF_TCP_WINDOW = 14, OFF_TCP_CHECKSUM = 16, OFF_TCP_URG = 18;

    // UDP
    public const int UDP_MIN = 8;

    /// 解析结果写入 ctx；失败返回 false（调用方原样放行）
    public static bool Parse(byte[] buf, int len, ref PacketContext ctx);
}
```

**解析规则**：
1. IPv4 `IHL < 5` → 解析失败；
2. IP 总长 > 实际长度 → 按实际长度处理（截断包）；
3. `proto == 6` → 解析 TCP，`dataOffset < 5` → 失败；
4. `proto == 17` → 解析 UDP；
5. `proto == 1/58` → 解析 ICMP，仅用于 ProbeGuard 判断；
6. 分片包（`fragOffset != 0`）→ 标记 `ctx.IsFragment = true`，仅做 TTL/IPID 处理，不解析 L4。

#### 20.3.4 PacketContext（零分配）

```csharp
public sealed class PacketContext
{
    public byte[] Buffer = new byte[65535];
    public int Length;
    public WinDivertAddress Addr;

    public int PayloadOffset;
    public int PayloadLength;
    public bool IsIPv4, IsIPv6, IsTcp, IsUdp, IsIcmp, IsFragment;
    public bool Modified;
    public bool Drop;

    // 偏移（相对 Buffer 起点）
    public int IpOffset, IpHeaderLength, L4Offset;
    public byte Proto, Ttl;
    public ushort SrcPort, DstPort;
    public uint SrcIp, DstIp;
    public bool TcpSyn, TcpAck, TcpRst, TcpFin;

    public void MarkModified() => Modified = true;
    public void MarkDrop() => Drop = true;
    public void Reset();                    // 每包复用前调用，只重置标量字段
}
```

#### 20.3.5 管线

```csharp
public interface IPacketStage
{
    string Name { get; }
    bool Enabled { get; }
    /// <returns>false = 丢弃</returns>
    bool Process(PacketContext ctx);
}

public sealed class PacketPipeline
{
    private readonly IPacketStage[] _stages;   // 构造时按固定顺序装配

    public bool Run(PacketContext ctx)
    {
        foreach (var stage in _stages)
        {
            if (!stage.Enabled) continue;
            if (!stage.Process(ctx)) { ctx.Drop = true; return false; }
        }
        return true;
    }
}
```

**固定顺序（不得调整）**：

```
1 PortPolicy → 2 ProbeGuard(入站) → 3 TosNormalizer → 4 TtlNormalizer
→ 5 IpIdNormalizer → 6 TcpWindowNormalizer → 7 TcpOptionNormalizer
→ 8 TcpTimestampNormalizer → 9 QuicPolicy → 10 SniPolicy
→ 11 TlsHelloNormalizer → 12 H2SettingsNormalizer → 13 HttpHeaderNormalizer
→ 14 SessionShaper → (Finalize: 若 Modified 则 CalcChecksums)
```

#### 20.3.6 收包循环与故障安全

```csharp
public sealed class PacketEngineHost : IAsyncDisposable
{
    public Task StartAsync(int wanIfIndex, CancellationToken ct);
    public Task StopAsync();

    private void ReceiveLoop(WinDivertHandle handle)
    {
        while (!_cts.IsCancellationRequested)
        {
            if (!WinDivertInterop.WinDivertRecv(handle, _ctx.Buffer, (uint)_ctx.Buffer.Length,
                    out var len, ref _ctx.Addr))
            {
                var err = Marshal.GetLastWin32Error();
                if (err == 232 /*ERROR_NO_DATA*/) continue;
                _metrics.RecvErrors++;
                Thread.Sleep(1);
                continue;
            }

            _ctx.Reset();
            _ctx.Length = (int)len;

            try
            {
                if (!PacketParser.Parse(_ctx.Buffer, _ctx.Length, ref _ctx))
                {
                    SendUnchanged(handle);          // 解析失败 → 原样放行
                    continue;
                }
                if (!_pipeline.Run(_ctx))
                {
                    _metrics.PacketsDropped++;
                    continue;                        // 丢弃：不 Send
                }
                if (_ctx.Modified)
                    WinDivertInterop.WinDivertHelperCalcChecksums(_ctx.Buffer, (uint)_ctx.Length, ref _ctx.Addr, 0);
                SendUnchanged(handle);
            }
            catch (Exception ex)
            {
                _metrics.PipelineExceptions++;
                _log.Write("Error", "Pipeline", "exception", ex.GetType().Name);
                SendUnchanged(handle);               // fail-open
            }
        }
    }
}
```

**硬性要求**：
1. 收包循环内**禁止任何分配**（无 `new`、无 LINQ、无字符串拼接、无闭包）；
2. 任何异常 → 原样放行，不许吞包；
3. `SendUnchanged` 失败连续 100 次 → 判定引擎失效，触发 `Degraded`；
4. `StartAsync` 前必须 `Preflight` 通过；
5. 停止顺序：`WinDivertShutdown` → `WinDivertClose` → 等待线程退出（≤ 2 s）。

---

### 20.4 Features 层（D1~D26 逐个实现规格）

> 每个 Feature 实现 `IPacketStage`，构造参数只有 `Settings` 与 `Metrics`。
> **共同约束**：`Process` 内零分配；任何越界/异常必须 return true（原样放行）而不是丢包。

#### 20.4.1 TtlNormalizer（D1）

```csharp
public sealed class TtlNormalizer : IPacketStage
{
    private readonly byte _targetV4, _targetV6;
    private readonly bool _rewriteInbound, _preserveIcmp;
    public string Name => "Ttl";
    public bool Enabled { get; }

    public bool Process(PacketContext ctx)
    {
        if (!ctx.IsIPv4 && !ctx.IsIPv6) return true;
        if (!ctx.Addr.Outbound && !_rewriteInbound) return true;
        if (ctx.IsIcmp && _preserveIcmp && IsIcmpTimeExceeded(ctx)) return true;

        if (ctx.IsIPv4)
        {
            var off = ctx.IpOffset + PacketParser.OFF_TTL;
            if (ctx.Buffer[off] == _targetV4) return true;
            ctx.Buffer[off] = _targetV4;
        }
        else
        {
            var off = ctx.IpOffset + PacketParser.OFF6_HOPLIMIT;
            if (ctx.Buffer[off] == _targetV6) return true;
            ctx.Buffer[off] = _targetV6;
        }
        ctx.MarkModified();
        _metrics.TtlRewrites++;
        return true;
    }
}
```

| 项 | 规则 |
|---|---|
| 出站 | 一律改写为 `TargetV4`/`TargetV6` |
| 入站 | `RewriteInbound=true` 时也改写（让内网终端看到稳定跳数） |
| ICMP Time Exceeded | 不改写内嵌原始包头（`PreserveIcmpEmbedded`） |
| 值已等于目标 | 直接 return true，不计 `Modified`（省一次校验和重算） |

**测试点**：TTL=64 → 128；已是 128 → 不标脏；ICMP TE 不改；IPv6 HopLimit。

#### 20.4.2 IpIdNormalizer（D2）

```csharp
public sealed class IpIdNormalizer : IPacketStage
{
    private readonly ConcurrentDictionary<FlowKey, ushort> _counters = new();

    public bool Process(PacketContext ctx)
    {
        if (!ctx.IsIPv4) return true;
        var flagsFrag = PacketParser.ReadUInt16BE(ctx.Buffer, ctx.IpOffset + PacketParser.OFF_FLAGS_FRAG);
        var df = (flagsFrag & 0x4000) != 0;
        var fragOff = flagsFrag & 0x1FFF;

        ushort newId = (df && fragOff == 0) ? (ushort)0 : NextCounter(ctx);
        var cur = PacketParser.ReadUInt16BE(ctx.Buffer, ctx.IpOffset + PacketParser.OFF_ID);
        if (cur == newId) return true;

        PacketParser.WriteUInt16BE(ctx.Buffer, ctx.IpOffset + PacketParser.OFF_ID, newId);
        ctx.MarkModified();
        _metrics.IpIdRewrites++;
        return true;
    }

    private ushort NextCounter(PacketContext ctx)
    {
        // 分片包的 key 必须用 (srcIp,dstIp,proto)，否则同一分片组 ID 会不一致
        var key = ctx.IsFragment
            ? FlowKey.ByEndpoints(ctx.SrcIp, ctx.DstIp, ctx.Proto)
            : new FlowKey(ctx.DstIp, ctx.SrcPort, ctx.DstPort, ctx.Proto);
        return _counters.AddOrUpdate(key, 1, (_, old) => unchecked((ushort)(old + 1)));
    }
}
```

| 项 | 规则 |
|---|---|
| DF=1 且非分片 | `Id = 0` |
| DF=0 或分片 | per-flow 递增；同一分片组必须同 ID |
| IPv6 | 不处理 |
| 淘汰 | 30 s 无访问删除；容量满时清最旧 1/4 |

**测试点**：DF=1 → 0；DF=0 连续 3 包 → 1/2/3；分片 3 片 → 同 ID；IPv6 → 未改。

#### 20.4.3 TcpTimestampNormalizer（D3）

```csharp
public sealed class TcpTimestampNormalizer : IPacketStage
{
    private readonly LifecycleKeeper _clock;
    private readonly ConcurrentDictionary<FlowKey, int> _delta = new();

    public bool Process(PacketContext ctx)
    {
        if (!ctx.IsTcp) return true;
        if (!TcpOptions.TryFind(ctx, TcpOptions.KindTimestamp, out var optOffset, out var optLen)) return true;
        if (optLen != 10) return true;

        var key = new FlowKey(ctx.DstIp, ctx.SrcPort, ctx.DstPort, ctx.Proto);

        if (ctx.Addr.Outbound)
        {
            if (ctx.TcpSyn && !ctx.TcpAck) _delta.TryRemove(key, out _);   // 新连接，重置 delta
            var oldVal = PacketParser.ReadUInt32BE(ctx.Buffer, optOffset + 2);
            var newVal = _clock.NextTimestamp();
            _delta[key] = unchecked((int)(newVal - oldVal));
            PacketParser.WriteUInt32BE(ctx.Buffer, optOffset + 2, newVal);
            ctx.MarkModified();
            _metrics.TsRewrites++;
        }
        else
        {
            if (!_delta.TryGetValue(key, out var delta)) return true;
            var oldEcr = PacketParser.ReadUInt32BE(ctx.Buffer, optOffset + 6);
            var newEcr = unchecked((uint)(oldEcr - delta));
            if (newEcr == oldEcr) return true;
            PacketParser.WriteUInt32BE(ctx.Buffer, optOffset + 6, newEcr);
            ctx.MarkModified();
        }
        return true;
    }
}
```

**`LifecycleKeeper.NextTimestamp` 精确语义**（单调性是硬要求）：

```csharp
public uint NextTimestamp()
{
    var now = DateTimeOffset.UtcNow;
    if (now < _lastWallClock) { _frozen = true; }

    if (_frozen)
    {
        _frozenTs = unchecked(_frozenTs + 1);
        return _frozenTs;                       // 回拨期间冻结推进，绝不倒退
    }

    var elapsedMs = (now - _epoch).TotalMilliseconds;
    var jump = elapsedMs - _lastElapsedMs;
    if (jump > _maxForwardJumpMs) elapsedMs = _lastElapsedMs + _maxForwardJumpMs;   // 前跳钳制
    _lastElapsedMs = elapsedMs;

    _frozenTs = unchecked((uint)(_ts0 + (long)elapsedMs));
    _lastWallClock = now;
    return _frozenTs;
}
```

| 项 | 规则 |
|---|---|
| 起点 `ts0` | 首次运行随机 `1..2^31`，持久化 `clock.json` |
| 斜率 | 1 单位 / ms |
| 回拨 | 冻结，每包 +1 |
| 前跳 | 单次 > `MaxForwardJumpMs`（默认 60 s）按 60 s 推进 |
| 连接重建 | SYN 到达时删除旧 delta |

**测试点**：出站单调；入站 TSecr 回退正确；模拟回拨 5 s → 不倒退；跨重启连续。

#### 20.4.4 TcpOptionNormalizer（D4）

```csharp
public sealed class TcpOptionNormalizer : IPacketStage
{
    // 默认 20 字节模板（长度必须为 4 的倍数）
    private static readonly byte[] DefaultSynTemplate =
    [
        0x02, 0x04, 0x05, 0xB4,                              // MSS = 1460
        0x01,                                                // NOP
        0x03, 0x03, 0x08,                                    // Window Scale = 8
        0x04, 0x02,                                          // SACK permitted
        0x08, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00   // Timestamp 占位
    ];                                                       // 合计 20 字节

    public bool Process(PacketContext ctx)
    {
        if (!ctx.IsTcp || !ctx.TcpSyn || ctx.TcpAck) return true;        // 仅纯 SYN
        var dataOff = (ctx.Buffer[ctx.L4Offset + PacketParser.OFF_TCP_DATAOFF] >> 4) * 4;
        var optLen = dataOff - 20;
        if (optLen != _template.Length) return true;                     // 长度不同 → 放弃（绝不改长度）

        var optStart = ctx.L4Offset + 20;
        var mssOk = PacketParser.ReadUInt16BE(ctx.Buffer, optStart + 2) >= 536;   // MSS 下限保护
        var changed = false;
        for (var i = 0; i < optLen; i++)
        {
            if (!mssOk && i >= 2 && i < 4) continue;                     // 保留原 MSS
            if (ctx.Buffer[optStart + i] == _template[i]) continue;
            ctx.Buffer[optStart + i] = _template[i];
            changed = true;
        }
        if (changed) { ctx.MarkModified(); _metrics.SynRewrites++; }
        return true;
    }
}
```

> **铁律：不得改变 TCP 头长度。** 选项长度变化会同时改变 `dataOffset` 与 IP 总长，可能触发重新分段，风险远大于收益。原选项长度 ≠ 模板长度时**直接放弃**。

> **模板必须校准**：上面 20 字节是常见组合（MSS 4 + NOP 1 + WS 3 + SACK 2 + TS 10）。实现前请在目标机器抓一个真实 SYN（`pktmon` 或 Wireshark），把 20 字节原样存进 `settings.Features.TcpOption.SynTemplate`，**不要把这串当唯一真相**。

**测试点**：20 字节选项 → 改写为模板；28 字节 → 跳过；非 SYN → 跳过；MSS < 536 → 保留原值。

#### 20.4.5 TcpWindowNormalizer（D16）

```csharp
public bool Process(PacketContext ctx)
{
    if (!ctx.IsTcp || !ctx.TcpSyn || ctx.TcpAck) return true;
    var off = ctx.L4Offset + PacketParser.OFF_TCP_WINDOW;
    if (PacketParser.ReadUInt16BE(ctx.Buffer, off) == _synWindow) return true;
    PacketParser.WriteUInt16BE(ctx.Buffer, off, _synWindow);
    ctx.MarkModified();
    return true;
}
```

只改 SYN 的 window（默认 65535）。**后续包的 window 不改**，改了会破坏真实流控。

#### 20.4.6 TosNormalizer（D17）

```csharp
public bool Process(PacketContext ctx)
{
    if (ctx.IsIPv4)
    {
        var off = ctx.IpOffset + PacketParser.OFF_TOS;
        var tos = ctx.Buffer[off];
        if (tos == 0) return true;
        if (_preserveEf && (tos & 0xFC) == 0xB8) return true;      // EF(46) 保留
        ctx.Buffer[off] = 0;
        ctx.MarkModified();
    }
    else if (ctx.IsIPv6)
    {
        // Traffic Class 跨第 1 字节高 4 位与第 2 字节高 4 位；Flow Label 必须保留
        var b1 = ctx.Buffer[ctx.IpOffset];
        var b2 = ctx.Buffer[ctx.IpOffset + 1];
        var tc = (byte)(((b1 & 0x0F) << 4) | (b2 >> 4));
        if (tc == 0) return true;
        if (_preserveEf && (tc & 0xFC) == 0xB8) return true;
        ctx.Buffer[ctx.IpOffset] = (byte)((b1 & 0xF0) | 0x00);     // 清低 4 位
        ctx.Buffer[ctx.IpOffset + 1] = (byte)((b2 & 0x0F) | 0x00); // TC 低 4 位清零
        ctx.MarkModified();
    }
    return true;
}
```

#### 20.4.7 HttpHeaderNormalizer（D5）

```csharp
public bool Process(PacketContext ctx)
{
    if (!ctx.Addr.Outbound || !ctx.IsTcp || ctx.DstPort != 80) return true;
    if (ctx.PayloadLength < 16) return true;

    var span = ctx.Buffer.AsSpan(ctx.PayloadOffset, ctx.PayloadLength);
    if (!LooksLikeHttpRequest(span)) return true;        // GET/POST/HEAD/PUT/DELETE/OPTIONS/PATCH + 空格

    var changed = RewriteHeaderInPlace(span, "User-Agent"u8, _userAgent);
    changed |= RewriteHeaderInPlace(span, "Accept-Language"u8, _acceptLanguage);
    if (changed) { ctx.MarkModified(); _metrics.HttpRewrites++; }
    return true;
}

// 等长替换规则：
//   新值 < 旧值 → 尾部补 0x20（HTTP 允许 OWS）
//   新值 = 旧值 → 直接覆盖
//   新值 > 旧值 → 返回 false，不改（绝不允许改变包长）
private static bool RewriteHeaderInPlace(Span<byte> payload, ReadOnlySpan<byte> name, string value);
```

| 项 | 规则 |
|---|---|
| 触发 | 出站 && `DstPort==80` && 载荷以 HTTP 方法 + 空格开头 |
| 替换 | 仅 `User-Agent`、`Accept-Language` |
| 长度 | **严格等长**，短补空格，长则放弃 |
| 不完整 | 载荷内无 `\r\n\r\n` → 跳过，不缓存跨包 |
| HTTPS | 不处理 |

**测试点**：短 UA → 补空格且响应正常；长 UA → 不改；畸形双 UA → 只改第一个；HTTPS → 不匹配。

#### 20.4.8 TlsHelloNormalizer + TlsFuse（D13）

**定位 ClientHello（只算偏移，不复制）**：

```csharp
internal static bool TryLocateClientHello(PacketContext ctx, out int start, out int len)
{
    start = len = 0;
    if (!ctx.IsTcp || ctx.DstPort != 443 || ctx.PayloadLength < 6) return false;
    var p = ctx.PayloadOffset;
    if (ctx.Buffer[p] != 0x16) return false;                  // ContentType = Handshake
    if (ctx.Buffer[p + 1] != 0x03) return false;              // TLS
    if (ctx.Buffer[p + 5] != 0x01) return false;              // HandshakeType = ClientHello
    var recLen = PacketParser.ReadUInt16BE(ctx.Buffer, p + 3);
    if (p + 5 + recLen > ctx.PayloadOffset + ctx.PayloadLength) return false;   // 跨包，放弃
    start = p + 5;
    len = recLen;
    return true;
}
```

**重排（长度不变）**：

```csharp
public bool Process(PacketContext ctx)
{
    if (!TryLocateClientHello(ctx, out var hs, out var hsLen)) return true;

    var sni = ExtractSni(ctx.Buffer.AsSpan(hs, hsLen));
    if (_policy.Resolve(sni) == PolicyAction.Block) return true;   // 交给 SniPolicy 处理

    if (_mode == "off") return true;
    if (_mode == "whitelist" && !_whitelist.Contains(sni)) return true;
    if (_fuse.IsOpen(sni)) { _metrics.TlsSkips++; return true; }

    var tls = ctx.Buffer.AsSpan(hs, hsLen);
    if (HasExtension(tls, 0x0029) || HasExtension(tls, 0x002a)) return true;  // PSK / early_data

    if (!TryRewrite(tls, out var error)) { _metrics.TlsSkips++; return true; }

    ctx.MarkModified();
    _metrics.TlsRewrites++;
    return true;
}
```

**`TryRewrite` 步骤（必须严格按顺序）**：

```
1. p = 2(version) + 32(random) = 34
2. sidLen = tls[p]; p += 1 + sidLen    （sidLen>32 → false）
3. csLen = BE16(tls, p); csStart = p+2; p = csStart + csLen   （csLen 必须为偶数）
4. compLen = tls[p]; p += 1 + compLen
5. extLen = BE16(tls, p); extStart = p+2; 校验 extStart+extLen <= tls.Length
6. 解析 extensions → 记 (type, rel, len) 到栈上 Span<int>（上限 32 项）
7. 生成模板顺序的索引序列（模板缺失的按原序追加末尾）
8. 用 ≤1440 字节栈缓冲做一次置换写回 extStart
9. 对 supported_groups(0x000a) 内部同样重排
10. 校验：写回后 extLen 不变、总长不变
```

**关键约束**：

| 项 | 规则 |
|---|---|
| 长度 | **必须不变**（重排后逐字节校验 `len` 相等） |
| 集合 | 只重排顺序，**不得增删** cipher/extension |
| 会话复用 | 存在 `pre_shared_key`(0x0029) 或 `early_data`(0x002a) → 跳过 |
| 跨包 | ClientHello 跨 TCP 段 → 跳过（不缓存） |
| 半失败 | 任何一步校验失败 → **整包不改**（绝不做部分改写） |

**TlsFuse（熔断）**：

```csharp
public sealed class TlsFuse
{
    public bool IsOpen(string? sni);
    public void RecordFailure(string? sni);        // 连续 3 次 → 熔断 FuseMinutes(24h)
    public void RecordSuccess(string? sni);        // 清零
    public IReadOnlyList<(string Sni, DateTimeOffset Until)> Opened { get; }
}
```

**失败判定**：改写后 5 s 内该流收到 RST，或 10 s 内无任何后续包 → 计一次失败。

#### 20.4.9 SniPolicy（D18）

```csharp
public bool Process(PacketContext ctx)
{
    if (!ctx.Addr.Outbound) return true;
    if (!TryLocateClientHello(ctx, out var hs, out var hsLen)) return true;

    var sni = ExtractSni(ctx.Buffer.AsSpan(hs, hsLen));
    if (sni is null) { _metrics.Increment("sni.empty"); return true; }

    switch (_policy.Resolve(sni))
    {
        case PolicyAction.Block:
            ctx.MarkDrop();
            _metrics.Increment("sni.blocked");
            return false;
        case PolicyAction.Allow:
            ctx.MarkNoTlsRewrite();          // allow 域名跳过 D13，避免误伤
            return true;
        default:
            return true;
    }
}
```

| 项 | 规则 |
|---|---|
| 数据源 | 复用 20.4.8 的解析结果（**禁止二次解析**） |
| 黑名单 | 复用 `dns-blacklist.txt` 的 `block` 项 |
| `allow` | 放行 + 跳过 TLS 重排 |
| ECH / 无 SNI | 放行 + 计数 |

> **实现顺序注意**：`SniPolicy` 必须在 `TlsHelloNormalizer` **之前**执行（管线顺序 10 → 11），这样 `allow`/`block` 判定先于改写。

#### 20.4.10 H2SettingsNormalizer（D15，默认关闭）

```csharp
// HTTP/2 帧头：Length(3B) Type(1B) Flags(1B) R(1b)+StreamId(31b)
// TYPE=0x04 为 SETTINGS，payload = N × (id:2B, value:4B)
public bool Process(PacketContext ctx)
{
    if (!ctx.IsTcp || ctx.DstPort != 443 || ctx.PayloadLength < 15) return true;
    var p = ctx.PayloadOffset;
    if (ctx.Buffer[p + 3] != 0x04) return true;

    var items = (ctx.PayloadLength - 9) / 6;
    for (var i = 0; i < items; i++)
    {
        var idOff = p + 9 + i * 6;
        var id = PacketParser.ReadUInt16BE(ctx.Buffer, idOff);
        uint v = id switch
        {
            0x2 => _initialWindowSize,
            0x3 => _maxConcurrentStreams,
            0x5 => _maxFrameSize,
            _ => uint.MaxValue
        };
        if (v == uint.MaxValue) continue;
        PacketParser.WriteUInt32BE(ctx.Buffer, idOff + 2, v);
        ctx.MarkModified();
    }
    return true;
}
```

> **现实提示**：TLS 内的 h2 帧不可见，本模块只对明文 `h2c` 有效（校园网几乎不用）。**默认 `Enabled=false`**，不要在这上面花时间；保留代码是为了以后有 TLS 终止能力时可用。

#### 20.4.11 QuicPolicy（D14）

```csharp
public bool Process(PacketContext ctx)
{
    if (!ctx.IsUdp || ctx.DstPort != 443) return true;
    if (_mode != "block") return true;
    ctx.MarkDrop();
    _metrics.QuicBlocked++;
    return false;                    // 静默丢弃，不发 ICMP
}
```

| 项 | 规则 |
|---|---|
| 行为 | 静默丢弃（不发 ICMP unreachable，避免浏览器立刻感知） |
| 回落 | 浏览器 ALT-SVC 超时后自动走 TCP（通常 1~2 s） |
| 例外 | `Quic.NoFallbackHosts` 放行 |
| 观测 | 若某内网 IP 完全无 TCP 443 出现 → 记 `QUIC_NO_FALLBACK`，UI 提示该设备可能异常 |

#### 20.4.12 PortPolicy（D8）

```csharp
public bool Process(PacketContext ctx)
{
    if (!ctx.Addr.Outbound) return true;
    if (ContainsPort(_blockPorts, ctx.DstPort)) { ctx.MarkDrop(); return false; }
    if (_blockP2P && IsP2PPort(ctx.DstPort)) { ctx.MarkDrop(); return false; }
    if (_blockDoT && ctx.DstPort == 853) { ctx.MarkDrop(); return false; }
    return true;
}

private static bool ContainsPort(int[] ports, ushort port) =>
    Array.BinarySearch(ports, (int)port) >= 0;      // 构造时已 Array.Sort，热路径用二分
```

#### 20.4.13 ProbeGuard（D20）

```csharp
public bool Process(PacketContext ctx)
{
    if (ctx.Addr.Outbound) return true;                    // 只处理入站

    if (ctx.IsIcmp)
    {
        if (ctx.IsIcmpEchoRequest) return _respondIcmpEcho;    // 默认 false → 丢弃
        if (ctx.IsIcmpTimestamp || ctx.IsIcmpAddressMask) return false;   // 一律丢弃
        return true;
    }

    if (ctx.IsTcp && ctx.TcpSyn && !ctx.TcpAck)
        return _natTable.HasInboundExpectation(ctx);       // 未预期 → 视为探测，丢弃

    return true;
}
```

**NatTable 语义**：

```csharp
// SessionShaper 在出站 SYN 时登记 (dstIp, dstPort, srcPort, proto)
// ProbeGuard 在入站 SYN 时查询；未命中 = 探测
public bool HasInboundExpectation(PacketContext ctx);
// 30 s 空闲淘汰；容量 65536
```

#### 20.4.14 UnifiedPath（D25）

**这不是一个 Feature，而是一条装配约束**：

```csharp
// PacketEngineHost 装配管线时，禁止按源地址过滤
// ❌ 错误：if (ctx.SrcIp is in 192.168.137.0/24) pipeline.Run(ctx);
// ✅ 正确：pipeline.Run(ctx);   // 主机流量与被转发流量同一条路
//
// 唯一例外：settings.Wan.PassthroughCidrs（默认 172.24.9.106/32）
// 在管线最前面判断，命中则整包放行、不做任何改写
```

```csharp
public sealed class PassthroughStage : IPacketStage
{
    public bool Process(PacketContext ctx)
    {
        if (_cidrs.Contains(ctx.DstIp) || _cidrs.Contains(ctx.SrcIp))
            ctx.MarkPassthrough();       // 后续 stage 全部 return true
        return true;
    }
}
```

**测试点**：关闭热点仅主机上网 vs 开启热点 → TTL/IPID/JA3 采样完全一致；以 `172.24.9.106` 为目标的包未被改动（逐字节比对）。

---

### 20.5 DnsProxy 层

#### 20.5.1 DnsMessage（最小 DNS 编解码）

```csharp
public sealed class DnsMessage
{
    public ushort Id;
    public ushort Flags;                 // QR/Opcode/AA/TC/RD/RA/RCODE
    public string QName = "";
    public ushort QType, QClass;

    public static bool TryParse(ReadOnlySpan<byte> packet, out DnsMessage msg, out int questionEndOffset, out int answerCount);
    public static byte[] BuildResponse(DnsMessage query, ReadOnlySpan<byte> answerRdata, uint ttl, byte rcode);
    public static byte[] BuildSyntheticA(DnsMessage query, uint ipv4, uint ttl);      // 用于 block → 0.0.0.0
    public static byte[] BuildNxDomain(DnsMessage query, uint soaTtl);
    public static byte[] BuildEmptyAAAA(DnsMessage query, uint ttl);
}
```

**解析规则**：
- 只支持标准查询（`Opcode==0`），其他原样转发；
- `QType` 支持 A(1)、AAAA(28)、CNAME(5)、其他原样转发；
- 支持压缩指针（`0xC0`）解析 QName；
- 解析失败 → 原样转发（不构造响应）。

#### 20.5.2 DnsCache

```csharp
public sealed class DnsCache
{
    private readonly ConcurrentDictionary<(string Name, ushort Type), Entry> _map = new();

    public bool TryGet(string name, ushort type, out ReadOnlyMemory<byte> response);
    public void Put(string name, ushort type, ReadOnlyMemory<byte> response, TimeSpan ttl);
    public int Count { get; }
    public void Clear();

    private sealed record Entry(ReadOnlyMemory<byte> Response, DateTimeOffset ExpireAt);
}
```

| 项 | 规则 |
|---|---|
| 容量 | 8192 条，超出按 LRU 淘汰 1/4 |
| 负缓存 | NXDOMAIN 缓存 60 s |
| TTL | 取响应中最小的 RR TTL；0 则不缓存 |
| 过期 | `TryGet` 时惰性删除 |

#### 20.5.3 PolicyEngine

```csharp
public enum PolicyAction { Passthrough, Allow, Block, Captive, BlockAaaa }

public sealed class PolicyEngine
{
    public void Load(string blacklistPath);          // 解析 dns-blacklist.txt
    public PolicyAction Resolve(string name);        // 最长后缀匹配，allow 优先于 block

    // 规则格式（每行）：
    //   block <domain>
    //   allow <domain>
    //   captive <domain>
    //   blockAAAA <domain>
    //   # 注释
    // 通配：*.example.com 匹配 example.com 与其所有子域
}
```

**匹配算法**：把规则按域名反转（`com.apple.push.courier`）存入有序结构，对查询名逐级截断查表，`allow` 命中即返回。O(标签数)。

#### 20.5.4 DnsBroker

```csharp
public sealed class DnsBroker : IAsyncDisposable
{
    public Task StartAsync(CancellationToken ct);      // 绑定 192.168.137.1:53 + 127.0.0.1:53
    public Task StopAsync();

    public long Queries, Blocked, Captive, CacheHits, Forwarded;
}
```

**UDP 处理流程**：

```
1. 收包 → TryParse（失败 → 原样转发）
2. 每设备 QPS 限制（> MaxQpsPerDevice → 返回 REFUSED）
3. PolicyEngine.Resolve
   ├─ Block    → BuildSyntheticA(query, 0.0.0.0) 或 BuildNxDomain  → 回包，结束
   ├─ BlockAaaa→ 若 QType==AAAA → BuildEmptyAAAA → 回包，结束
   ├─ Captive  → BuildSyntheticA(query, 192.168.137.1) → 回包，计数 captive，结束
   └─ Passthrough/Allow → 继续
4. DnsCache.TryGet → 命中则改写 Id 后回包，结束
5. 转发上游（StripEcs、EDNS payload=1232、DO=0），超时 2 s，失败轮转下一个
6. 回包 → 写缓存 → 回给客户端
```

**TCP 53**：同样实现（长度前缀 2 字节），仅用于大响应。

**ECS 剥离**：OPT RR（type 41）中 Option Code 8 的项直接删除，重算 OPT 长度与 RDLength。

#### 20.5.5 CaptiveResponder（D24）

```csharp
public sealed class CaptiveResponder : IAsyncDisposable
{
    public Task StartAsync(CancellationToken ct);       // HttpListener 或 Kestrel 绑定 192.168.137.1:80
    public Task StopAsync();
    public bool IsAuthenticated { get; set; }           // 由认证探测更新
    public long Hits;
}
```

**响应表（一个字都不能差）**：

| Host / Path | 状态码 | Body |
|---|---|---|
| `captive.apple.com` `/hotspot-detect.html` | 200 | `<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>` |
| `connectivitycheck.gstatic.com` `/generate_204` | 204 | 空 |
| `connectivitycheck.platform.hicloud.com` `/generate_204` | 204 | 空 |
| `connect.rom.miui.com` `/generate_204` | 204 | 空 |
| `www.msftconnecttest.com` `/connecttest.txt` | 200 | `Microsoft Connect Test` |
| `www.msftncsi.com` `/ncsi.txt` | 200 | `Microsoft NCSI` |
| `ncs.nokia.com` 任意 | 200 | 空 |
| 其他 | 204 | 空 |

**未认证分支（关键）**：

```csharp
if (!IsAuthenticated)
{
    response.StatusCode = 302;
    response.Headers["Location"] = "http://172.24.9.106/";
}
```

**认证探测**：每 30 s `HEAD http://www.baidu.com`，2 s 超时；成功 → `IsAuthenticated=true`。

**约束**：只在 `192.168.137.1:80` 监听；**绝不在 WAN 侧监听**；端口占用则 Preflight 失败 `E4002`。

#### 20.5.6 NtpResponder（D19）

```csharp
public sealed class NtpResponder : IDisposable
{
    public void Start();      // 绑定 192.168.137.1:123（UDP）
    public void Stop();
    public long Answered;
}
```

**响应构造**：

```
48 字节 SNTP 包：
  byte0  = 0x24        LI=0, VN=4, Mode=4(server)
  byte1  = 0x02        Stratum=2
  byte2  = 0x06        Poll=6
  byte3  = 0xEC        Precision=-20
  bytes4..7   Root Delay = 0
  bytes8..11  Root Dispersion = 0
  bytes12..15 Reference ID = 主机 IP
  bytes16..23 Reference Timestamp
  bytes24..31 Origin Timestamp = 客户端 Transmit Timestamp（回显）
  bytes32..39 Receive Timestamp = now
  bytes40..47 Transmit Timestamp = now + 随机 1~3 ms
```

**抖动**：发送前加 1~3 ms 随机延迟，避免多设备在同一毫秒收到回包形成同步尖峰。

---

### 20.6 Shaping 层

#### 20.6.1 TokenBucket

```csharp
public sealed class TokenBucket
{
    private double _tokens;
    private long _lastTicks;

    public TokenBucket(double ratePerSec, double burst);
    public bool TryTake(double amount = 1);     // 非阻塞，O(1)
    public double Rate { get; }
}
```

#### 20.6.2 SessionShaper

```csharp
public sealed class SessionShaper : IPacketStage
{
    public bool Process(PacketContext ctx)
    {
        if (!ctx.IsTcp) return true;

        if (ctx.TcpSyn && !ctx.TcpAck)                 // 新建连接
        {
            if (!_globalSyn.TryTake()) { _metrics.SynRejected++; return false; }
            if (!_deviceSyn.TryGetValue(ctx.SrcIp, out var b) || !b.TryTake())
            { _metrics.SynRejected++; return false; }

            _natTable.Register(ctx);                   // 供 ProbeGuard 使用
        }
        return true;
    }

    public void Tick();      // 每 500 ms：刷新会话数快照、设备表、自适应上限
}
```

**统计来源**：每 500 ms 调 `GetExtendedTcpTable` / `GetExtendedUdpTable`（`iphlpapi.dll`），按内网源 IP 聚合。

**自适应（`AdaptiveSessions=true`）**：连续 10 s 触顶 → 上限 ×1.2（不超过 `HardMaxSessions=450`）。

#### 20.6.3 ColdStartGovernor

```csharp
public enum StartupPhase { Idle, Bootstrap, Ramp, Steady }

public sealed class ColdStartGovernor
{
    public StartupPhase Phase { get; private set; }
    public event Action<StartupPhase>? PhaseChanged;

    public void Begin();          // T0，进入 Bootstrap
    public void Tick();           // 每 1 s 调用
    public void OnAllClientsGone(); // 回退到 Bootstrap 并重新计时

    public int MaxSessions { get; }      // Bootstrap 0 / Ramp 80 / Steady 300
    public int SynPerSec  { get; }       // Bootstrap 2 / Ramp 15 / Steady 60
    public int DnsQps     { get; }       // Bootstrap 3 / Ramp 20 / Steady 300
    public int DownstreamKbpsCap { get; }// Bootstrap 32 / Ramp 2048 / Steady 无限
}
```

| 阶段 | 时间窗 | 会话上限 | SYN/s | DNS QPS | 下行限速 |
|---|---|---|---|---|---|
| Bootstrap | 0–10 s | 0 | 2 | 3 | 32 KB/s |
| Ramp | 10–60 s | 80 | 15 | 20 | 2 MB/s |
| Steady | >60 s | 300 | 60 | 300 | 无限 |

**注意**：Bootstrap 是**限速不是断网**（见 FR-22 修正说明）。

#### 20.6.4 TrafficShaper

```csharp
public sealed class TrafficShaper : IPacketStage
{
    // 每设备令牌桶（下行），超限丢包（不排队，避免补偿性突发）
    public bool Process(PacketContext ctx);
    public void SetDeviceLimit(uint ip, int kbps);
}
```

---

### 20.7 Probe 层

#### 20.7.1 PictureCheck（画像自检）

```csharp
public sealed record CheckItem(string Id, string Name, bool Passed, string Detail);
public sealed record PictureReport(int Score, IReadOnlyList<CheckItem> Items);

public sealed class PictureCheck
{
    public PictureReport Run();
}
```

| 检查项 | 数据来源 | 通过条件 | 权重 |
|---|---|---|---|
| A1 TTL 唯一 | 最近 200 出站包 TTL 采样 | 集合大小 = 1 | 15 |
| A2 IPID 零化 | 最近 200 个 DF=1 包 | 全为 0 | 10 |
| A3 TS 斜率 | 最近 20 条连接 TSval/t 拟合 | 方差 < 1% | 10 |
| A4 SYN 选项 | 最近 20 个 SYN | 100% 等于模板 | 10 |
| A5 UA 唯一 | 最近 200 个明文 HTTP | 唯一 UA = 1 | 10 |
| A6 DNS 黑名单零外发 | 最近 1000 条查询 | 上游 0 次 | 15 |
| A7 会话数 | 实时 | ≤ 上限 | 10 |
| A8 IPv6 无暴露 | 接口绑定 | LAN 无 v6 | 10 |
| A11 JA3 一致 | 最近 20 个 ClientHello | 唯一 JA3 = 1 | 10 |

**评分**：加权和；任一硬项（A1/A6/A8）失败 → `Score = min(Score, 59)` 并在 UI 标红。

---

### 20.8 UI 层

#### 20.8.1 MainViewModel

```csharp
public sealed partial class MainViewModel : ObservableObject
{
    // ---- 状态 ----
    public AppState State { get; private set; }
    public string StateText { get; private set; }          // 见 20.8.3
    public int PictureScore { get; private set; }          // 0~100
    public StartupPhase Phase { get; private set; }

    // ---- 热点 ----
    public string Ssid { get; private set; }
    public uint ClientCount { get; private set; }
    public uint MaxClients { get; private set; }
    public ObservableCollection<DeviceItemViewModel> Devices { get; }

    // ---- 出口 ----
    public string WanAdapter { get; private set; }
    public string WanIp { get; private set; }
    public string WanGateway { get; private set; }
    public string ConnectivityText { get; private set; }

    // ---- 模块开关 ----
    public ObservableCollection<FeatureToggleViewModel> Features { get; }

    // ---- 安全阀 ----
    public int RuntimeMinutes { get; private set; }
    public int RuntimeLimitMinutes { get; private set; }
    public long TransferredMb { get; private set; }
    public long TransferLimitMb { get; private set; }
    public double CurrentKbps { get; private set; }

    // ---- 命令 ----
    public IAsyncRelayCommand StartCommand { get; }
    public IAsyncRelayCommand StopCommand { get; }
    public IAsyncRelayCommand RefreshCommand { get; }
    public IAsyncRelayCommand RollbackCommand { get; }
    public IAsyncRelayCommand SelfCheckCommand { get; }
    public IAsyncRelayCommand ExportLogCommand { get; }
    public IRelayCommand OpenSettingsCommand { get; }

    // ---- 反馈 ----
    public string? Feedback { get; private set; }          // 错误码 + 文案
    public bool IsBusy { get; private set; }
}
```

#### 20.8.2 绑定表

| UI 元素 | 绑定 | 说明 |
|---|---|---|
| 状态徽标 | `StateText` + `State`→颜色转换器 | Running 绿 / Degraded 黄 / Failed 红 |
| 画像得分 | `PictureScore` | <60 红，60~85 黄，>85 绿 |
| 热点 SSID | `Ssid` | 只读（改 SSID 走系统设置或首启向导） |
| 在线数 | `ClientCount / MaxClients` | |
| 设备列表 | `Devices` | `ItemsControl` + 虚拟化 |
| 模块开关 | `Features` | `CheckBox` 双向绑定，改动即生效 |
| 运行时长 | `RuntimeMinutes / RuntimeLimitMinutes` | 进度条 + 倒计时 |
| 流量 | `TransferredMb / TransferLimitMb` | 进度条 |
| 实时速率 | `CurrentKbps` | |
| 反馈区 | `Feedback` | 首行错误码，次行建议 |

#### 20.8.3 状态文案（唯一权威）

| AppState | 文案 |
|---|---|
| Idle | 未启动 |
| Preflight | 正在检查运行环境… |
| Backup | 正在保存还原点… |
| Tethering | Windows 正在开启热点… |
| Sharing | 正在配置网络共享… |
| DataPlane | 正在启动转发引擎… |
| Running | 转发中 |
| Degraded | 降级运行（驱动不可用，仅部分功能生效） |
| Stopping | 正在停止… |
| Rollback | 正在还原网络设置… |
| Failed | 启动失败 |

**托盘**：运行中绿点、降级黄点、失败红点；菜单固定三项：打开主窗口 / 停止并退出 / 仅退出。

---

### 20.9 数据契约（完整文件格式）

#### 20.9.1 `config/settings.json`

```json
{
  "version": 1,
  "hotspot": { "ssid": "ChinaNet-8F3A", "passphrase": "WiFiGo#2026", "band": "5g",
               "maxClients": 3, "autoRestart": true, "reapplyMacOnStart": true },
  "wan": { "interfaceAlias": "", "autoDetect": true, "keepMacStable": true,
           "passthroughCidrs": ["172.24.9.106/32"] },
  "features": {
    "ttl": { "enabled": true, "targetV4": 128, "targetV6": 64, "rewriteInbound": true, "preserveIcmpEmbedded": true },
    "ipId": { "enabled": true, "zeroWhenDf": true },
    "tcpTimestamp": { "enabled": true, "clockHz": 1000, "randomStart": true, "maxForwardJumpMs": 60000 },
    "tcpOption": { "enabled": true, "mss": 1460, "windowScale": 8, "synTemplate": null },
    "tcpWindow": { "enabled": true, "synWindow": 65535 },
    "tos": { "enabled": true, "preserveEf": true },
    "httpHeader": { "enabled": true,
      "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "acceptLanguage": "zh-CN,zh;q=0.9", "maxPacketInspect": 1400 },
    "tls": { "enabled": true, "mode": "whitelist", "whitelistDomains": [], "passthroughDomains": [], "fuseThreshold": 3, "fuseMinutes": 1440 },
    "sni": { "enabled": true, "useDnsBlacklist": true },
    "h2": { "enabled": false, "initialWindowSize": 6291456, "maxConcurrentStreams": 1000, "maxFrameSize": 16384 },
    "quic": { "enabled": true, "mode": "block" },
    "portPolicy": { "enabled": true, "blockPorts": [5223, 5228, 5230], "blockP2P": true, "blockDot": true },
    "probeGuard": { "enabled": true, "respondIcmpEcho": false },
    "ipv6": { "enabled": true, "mode": "disable-on-lan" }
  },
  "dns": { "listen": "192.168.137.1", "listenLoopback": true,
           "upstreams": ["223.5.5.5", "119.29.29.29"], "stripEcs": true,
           "ednsPayload": 1232, "cacheSize": 8192, "maxQps": 300, "maxQpsPerDevice": 60,
           "blacklistFile": "config/dns-blacklist.txt", "captivePort": 80 },
  "shaping": { "maxTotalSessions": 300, "hardMaxSessions": 450, "maxPerDeviceSessions": 100,
               "synPerSec": 60, "synBurst": 120, "perDeviceDownKbps": 8192,
               "perDeviceUpKbps": 2048, "adaptiveSessions": true },
  "safety": { "maxRuntimeMinutes": 120, "maxTransferMb": 8192, "throttleDetect": true,
              "throttleThresholdPercent": 30, "autoRecoverOnCrash": true,
              "confirmBeforeExit": true, "emergencyHotkey": "Ctrl+Alt+Shift+X" },
  "logging": { "level": "Info", "persistToDisk": false, "keepDays": 14, "ringCapacity": 5000 }
}
```

#### 20.9.2 `state/backup.json`

```json
{
  "createdAt": "2026-12-13T19:58:00+08:00",
  "defaultHopLimit": 128,
  "ipv6DisabledAdapters": ["以太网 2"],
  "teredoState": "default",
  "isatapState": "default",
  "wifiMacOriginal": null,
  "wifiAdapterName": "WLAN",
  "wifiPowerSaveOriginal": 0,
  "dnsAdapter": "以太网 2",
  "dnsServers": ["114.114.114.114", "8.8.8.8"],
  "serviceStartTypes": { "icssvc": "Manual", "SharedAccess": "Manual" },
  "icsPublicConnection": null,
  "icsPrivateConnection": null
}
```

#### 20.9.3 `state/clock.json`

```json
{ "ts0": 1283746102, "epochUtc": "2026-12-13T11:40:00Z", "clockHz": 1000,
  "lastTs": 1283800102, "savedAt": "2026-12-13T12:10:33Z" }
```

#### 20.9.4 `state/metrics.json`（每 5 s 覆盖）

```json
{ "ts": "2026-12-13T12:10:33Z", "state": "Running", "phase": "Steady",
  "sessions": 142, "clients": 2, "downKbps": 3840, "upKbps": 512,
  "packets": { "in": 192301, "out": 188772, "dropped": 41, "rewritten": 151233 },
  "dns": { "queries": 4821, "blocked": 812, "captive": 6, "cacheHits": 3210 },
  "tls": { "rewritten": 1024, "skipped": 18, "failed": 2, "fuseOpen": 0 } }
```

#### 20.9.5 `state/valve.log`

```
2026-12-13T12:10:33Z	tripped	MaxRuntime	uptime=120m
2026-12-13T12:10:33Z	cooldown	10m
```

---

### 20.10 常量总表

#### 20.10.1 端口

| 端口 | 协议 | 用途 | 处理 |
|---|---|---|---|
| 53 | UDP/TCP | DNS | DnsBroker 监听；其他指向 53 的转发重定向 |
| 80 | TCP | Captive + 明文 HTTP | CaptiveResponder 监听 192.168.137.1 |
| 123 | UDP | NTP | NtpResponder 代答 |
| 443 | TCP | TLS | TlsHelloNormalizer / SniPolicy |
| 443 | UDP | QUIC | QuicPolicy 丢弃 |
| 853 | TCP/UDP | DoT | PortPolicy 丢弃 |
| 5223 | TCP | APNs | PortPolicy 丢弃 |
| 5228/5230 | TCP | FCM | PortPolicy 丢弃 |
| 6881-6999 | TCP/UDP | BT | PortPolicy 丢弃 |
| 1900/5353/5355 | UDP | SSDP/mDNS/LLMNR | LAN 侧不透传 |

#### 20.10.2 关键默认值

| 项 | 值 | 出处 |
|---|---|---|
| TTL 目标（v4/v6） | 128 / 64 | FR-03 |
| SYN 窗口 | 65535 | FR-19 |
| MSS / WS | 1460 / 8 | FR-06 |
| 合成时钟 | 1000 Hz | FR-05 |
| 会话上限（总/单设备/硬） | 300 / 100 / 450 | FR-08 |
| SYN 速率（稳态/爬坡/引导） | 60 / 15 / 2 | FR-22 |
| DNS QPS（总/单设备） | 300 / 60 | FR-07 |
| 单设备带宽 | 8 / 2 Mbps | FR-08 |
| 安全阀（时长/流量） | 120 min / 8 GB | FR-27 |
| Bootstrap / Ramp 窗口 | 10 s / 50 s | FR-22 |
| 熔断阈值 | 3 次 / 1440 min | FR-14 |
| ICS 网段 | 192.168.137.1/24 | FR-02 |

#### 20.10.3 协议常量

```csharp
public static class IpHdr   { public const int MinV4 = 20, MinV6 = 40; }
public static class TcpHdr  { public const int Min = 20;
    public const byte FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20; }
public static class TcpOpt  { public const byte EOL=0, NOP=1, MSS=2, WS=3, SACK_PERM=4, SACK=5, TS=8; }
public static class TlsHs   { public const byte ClientHello=0x01, ServerHello=0x02; }
public static class DnsRr   { public const ushort A=1, NS=2, CNAME=5, SOA=6, AAAA=28, OPT=41; }
public static class H2Frame { public const byte SETTINGS=0x04; }
public static class ErrWin  { public const int ERROR_INVALID_HANDLE=6, ERROR_ACCESS_DENIED=5, ERROR_NO_DATA=232; }
```

---

### 20.11 测试矩阵

| 模块 | 用例 | 输入 | 期望 |
|---|---|---|---|
| TtlNormalizer | 基本 | TTL=64 出站 | 128，Modified=true |
| | 幂等 | TTL=128 | Modified=false |
| | ICMP TE | Time Exceeded | 内嵌 TTL 不变 |
| IpIdNormalizer | DF=1 | Id=0x1234 | 0 |
| | DF=0 序列 | 连续 3 包 | 1/2/3 |
| | 分片组 | 3 片 | 同 Id |
| TcpTimestamp | 出站 | TSval=1000 | 单调增长 |
| | 入站 | TSecr | 等于原值 |
| | 回拨 | 系统时间 -5 s | 不倒退 |
| | 重启 | 读 clock.json | 连续 |
| TcpOption | 20 字节 | SYN | 等于模板 |
| | 28 字节 | SYN | 不改 |
| TcpWindow | SYN | window=29200 | 65535 |
| Tos | IPv4 EF | TOS=0xB8 | 保留 |
| | IPv4 BE | TOS=0x10 | 0 |
| HttpHeader | 短 UA | 20 字节 | 补空格 |
| | 长 UA | 200 字节 | 不改 |
| TlsHello | 三设备 | 不同 ClientHello | JA3 一致 |
| | 长度 | 改写后 | 总长不变 |
| | PSK | 含 0x0029 | 跳过 |
| | 熔断 | 连续 3 失败 | 0 次改写 |
| SniPolicy | 黑名单 | courier.push.apple.com | 丢弃 |
| | allow | baidu.com | 放行 + 跳过 TLS 改写 |
| Quic | 出站 | UDP:443 | 丢弃 |
| PortPolicy | 5223 | 出站 | 丢弃 |
| | 443 TCP | 出站 | 放行 |
| ProbeGuard | 外部 SYN | 无 NAT 记录 | 丢弃 |
| | 回包 | 有记录 | 放行 |
| DnsBroker | block | courier.push.apple.com | 0.0.0.0 |
| | captive | captive.apple.com | 192.168.137.1 |
| | ECS | 上游包 | 无 option 8 |
| | 缓存 | 重复查询 | 上游 1 次 |
| Captive | 未认证 | 任意 captive 域名 | 302 → 172.24.9.106 |
| | 已认证 | 同上 | 200 标准响应 |
| TokenBucket | 速率 | 100/s 突发 10 | 第 11 次失败 |
| ColdStart | 阶段 | T0+5 / 30 / 90 s | Bootstrap / Ramp / Steady |
| SafetyValve | 时长 | 120 min | Tripped(MaxRuntime) |
| | 限速 | 连续 60 s <30% | Tripped(LikelyThrottled) |
| Backup | 还原 | 强杀后 --recover | 12 项逐项相等 |
| ConflictScanner | VPN | clash.exe | E1101 Block |
| Config | 缺字段 | 空 JSON | 默认值 |
| | 非法 SSID | "WiFiGO" | E6001 |

**回放测试**：`tests/fixtures/*.pcap` 覆盖三种终端混合流量，断言改写后满足 4.3 目标画像。

---

### 20.12 任务分解（T49~T110）

#### 阶段 A · 骨架与基础设施

| ID | 任务 | 产出 | DoD |
|---|---|---|---|
| T49 | 建 6 个空项目 + 引用 + sln | 8 个 csproj | `dotnet build` 通过 |
| T50 | Settings + Loader + 默认值 | `Core/Config/*` | 缺字段走默认；非法 SSID 拒绝 |
| T51 | RingLog + Metrics + TracePolicy | `Core/Diagnostics/*` | 5k/s 不阻塞；默认不落盘 |
| T52 | ErrorCode + UserFacingError | `Core/Errors/*` | 与 18.6 编号一致 |
| T53 | StateMachine | `Core/State/*` | 10 个迁移的成功/失败分支单测 |
| T54 | LifecycleKeeper | `Core/State/LifecycleKeeper.cs` | 单调、回拨冻结、跨重启连续 |

#### 阶段 B · 安全与回滚

| ID | 任务 | 产出 | DoD |
|---|---|---|---|
| T55 | Preflight | `Core/Safety/Preflight.cs` | 8 项检查，E1010~E4002 |
| T56 | ConflictScanner | `Core/Safety/ConflictScanner.cs` | E1101/E1102/E1103 实测拦截 |
| T57 | BackupService（捕获） | `Core/Safety/BackupService.cs` | backup.json 12 字段齐全 |
| T58 | BackupService（还原 + --recover） | 同上 | 强杀后 12 项还原一致 |
| T59 | SafetyValve | `Core/Safety/SafetyValve.cs` | 时长/流量/限速三阈值触发 |

#### 阶段 C · 数据面骨架

| ID | 任务 | 产出 | DoD |
|---|---|---|---|
| T60 | WinDivertInterop + SafeHandle | `PacketEngine/WinDivertInterop.cs` | `Marshal.SizeOf==96` 单测 |
| T61 | WinDivertAddress / PacketParser | `PacketEngine/PacketParser.cs` | 回放 1000 帧无异常 |
| T62 | PacketContext + PacketPipeline | 同上 | 零分配断言 |
| T63 | PacketEngineHost（收包 + fail-open） | 同上 | 异常包原样放行 |
| T64 | ChecksumHelper | `PacketEngine/ChecksumHelper.cs` | 与 WinDivert 结果一致 |

#### 阶段 D · 归一化 Features

| ID | 任务 | 对应 | DoD |
|---|---|---|---|
| T65 | TtlNormalizer | D1 | A1 |
| T66 | IpIdNormalizer | D2 | A2 |
| T67 | TcpTimestampNormalizer | D3 | A3 |
| T68 | TcpOptionNormalizer | D4 | A4 |
| T69 | TcpWindowNormalizer | D16 | A14 |
| T70 | TosNormalizer | D17 | A14 |
| T71 | HttpHeaderNormalizer | D5 | A5 |
| T72 | TlsHelloNormalizer（解析 + 重排） | D13 | A11 |
| T73 | TlsFuse | D13 | 熔断生效 |
| T74 | SniPolicy | D18 | A15 |
| T75 | QuicPolicy | D14 | A12 |
| T76 | PortPolicy | D8 | 端口表生效 |
| T77 | ProbeGuard + NatTable | D20 | A13 |
| T78 | H2SettingsNormalizer（默认关） | D15 | 代码存在、不启用 |

#### 阶段 E · DNS 与服务

| ID | 任务 | 产出 | DoD |
|---|---|---|---|
| T79 | DnsMessage 编解码 | `DnsProxy/DnsMessage.cs` | 解析/构造往返一致 |
| T80 | DnsCache | `DnsProxy/DnsCache.cs` | 命中率 ≥60% |
| T81 | PolicyEngine + 黑名单加载 | `DnsProxy/PolicyEngine.cs` | 最长后缀匹配 |
| T82 | DnsBroker（UDP+TCP+ECS 剥离） | `DnsProxy/DnsBroker.cs` | A6 |
| T83 | CaptiveResponder（含认证联动） | `DnsProxy/CaptiveResponder.cs` | A18 |
| T84 | NtpResponder | `DnsProxy/NtpResponder.cs` | 无 UDP 123 出站 |
| T85 | 回环监听（主机 DNS 走 Broker） | 同上 | A19 一半 |

#### 阶段 F · 整形与自检

| ID | 任务 | 产出 | DoD |
|---|---|---|---|
| T86 | TokenBucket | `Shaping/TokenBucket.cs` | 速率精度 ±5% |
| T87 | SessionShaper + 自适应 | `Shaping/SessionShaper.cs` | A7 |
| T88 | ColdStartGovernor | `Shaping/ColdStartGovernor.cs` | A16/A17 |
| T89 | TrafficShaper | `Shaping/TrafficShaper.cs` | 每设备限速生效 |
| T90 | PictureCheck + 评分 | `Probe/PictureCheck.cs` | A1~A11 可测 |
| T91 | 自检 UI 集成 | App | 得分实时刷新 |

#### 阶段 G · 热点增强

| ID | 任务 | 产出 | DoD |
|---|---|---|---|
| T92 | WiFiDirectAp 备路径 | `Hotspot/WiFiDirectAp.cs` | 主路径失败可回落 |
| T93 | IcsSharing（COM） | `Hotspot/IcsSharing.cs` | 共享方向正确 |
| T94 | BssidRandomizer | `Hotspot/BssidRandomizer.cs` | 双向验证 + 回滚 |
| T95 | RadioStealth（SSID 校验 + 频段） | `Hotspot/RadioStealth.cs` | 禁用词拦截 |
| T96 | 网卡省电禁用 + 唤醒恢复 | 同上 | 无掉线 |

#### 阶段 H · 应用层与交付

| ID | 任务 | 产出 | DoD |
|---|---|---|---|
| T97 | MainViewModel 重构 | `App/ViewModels/*` | 绑定表全覆盖 |
| T98 | 模块开关面板 | XAML | 运行时生效 |
| T99 | 安全阀 UI | XAML | 进度条 + 倒计时 |
| T100 | 急停热键 | App | 1 s 内停 |
| T101 | 托盘三态 | App | 颜色随状态 |
| T102 | 退出确认 + 回滚联动 | App | D-4 关闭路径 |
| T103 | Watchdog + 心跳 | `WiFiGo.Watchdog` | 强杀后 6 s 恢复 |
| T104 | 单测：Parser/Pipeline | tests | 覆盖 20.11 前半 |
| T105 | 单测：Features | tests | 覆盖 20.11 后半 |
| T106 | pcap 回放器 | tests | 三终端混合流量 |
| T107 | 打包脚本（含 native） | `build/publish.ps1` | 产物含 WinDivert |
| T108 | 首启向导 | App | 3 步内完成 |
| T109 | 日志导出 | App | 一键导出 |
| T110 | 全量回归 + 验收脚本 | `tests/verify.ps1` | A1~A20 全绿 |

**依赖约束**：T57/T58（备份回滚）必须先于任何 T65+ Feature；T60 必须先于 T63；T64 必须先于所有改写类 Feature 的验收。

---

### 20.13 开发 Checklist（每个 PR 逐项确认）

**代码**

- [ ] 数据面路径零分配（无 `new`、LINQ、字符串拼接、闭包捕获）
- [ ] 所有 P/Invoke 用 `LibraryImport` 且 `SetLastError=true`
- [ ] 可能抛异常的路径都有 catch，catch 内 return true（原样放行）
- [ ] 新增配置项有默认值，写进 `settings.json` 与 Schema
- [ ] 新增错误码未复用 18.6 已占用编号
- [ ] 未修改已发布错误码语义（E1001/E2001/E2002/E2003/E2004）
- [ ] 未改变 TCP 头长度、IP 总长、TLS 记录长度
- [ ] 未按源 IP 过滤（UnifiedPath 约束）

**测试**

- [ ] 20.11 对应用例全部实现且通过
- [ ] 新增 Feature 有独立单测，覆盖率 ≥ 80%
- [ ] 回放测试不退化

**运行**

- [ ] `dotnet build -c Release` 零警告（或已记录例外）
- [ ] `dotnet test` 全绿
- [ ] 手动跑：开启 → 5 min → 停止 → 回滚，网络状态与启动前一致

**安全边界**

- [ ] 未新增清除系统日志 / 修改审计策略的代码
- [ ] 未在 WAN 侧监听任何端口
- [ ] 未改动 WAN 网卡 IP/MAC
- [ ] 未提供"忽略 Block 级冲突"的入口

---

---

## 21. 现阶段应用分析（第三轮 · 2026-12-13 20:15 实盘）

### 21.1 概览

| 项 | 数值 |
|---|---|
| 项目数 | **3**（App / Hotspot / UnitTests）—— 距 PRD 20.1 要求的 9+1 还差 7 个 |
| 源文件 | 11 个 C#/XAML（约 950 行 C# + 350 行 XAML） |
| 测试 | 1 个测试类、5 个方法、约 20 个用例 |
| 产物 | `artifacts/win-x64`，`WiFiGo.App.dll` 44 KB（上轮 20.5 KB）、`WiFiGo.Hotspot.dll` 26.6 KB（上轮 16.9 KB） |
| 构建时间 | **20:11:57 成功**；但 20:15 本机 `dotnet build` 报 `No .NET SDKs were found` |
| 实测运行 | ✅ 进程启动正常，窗口标题 `WiFiGO` |
| 防范检测能力 | ❌ **仍为 0 / 26**（全仓 grep `WinDivert|DnsBroker|Captive|Preflight|Backup|TTL|Ja3|SNI` 零匹配） |

**一句话**：这一轮把"热点配置界面"做完整了，工程质量继续提升；**但离产品目标仍是 0 距离**。

### 21.2 本轮新增与评价

| 新增 | 文件 | 评价 |
|---|---|---|
| 热点配置窗口（SSID / 密码 / 频段 / 加密方式） | `HotspotSettingsWindow.xaml(.cs)` | ✅ 完整且专业：先探测 `SupportedBands`/`SupportedAuthentication` 再渲染选项，不会让用户选到不支持的值 |
| 配置校验 | `HotspotConfiguration.cs` | ✅ 长度 + ASCII + 首尾空格；单测覆盖 0/1/32/33 与 7/8/63/64 边界 |
| 配置读写 | `TetheringService.ReadConfigurationAsync / ConfigureAsync` | ✅ 写入后**回读校验**（`verified`），不信任 API 返回值 |
| 版本兼容 | `HasBand()` / `HasAuthenticationApi()` | ✅ 用 `ApiInformation.IsPropertyPresent` + 版本判断，正确做法 |
| 诊断报告 | `DiagnosticsWindow.xaml(.cs)` | ✅ 只读、可复制、**不落盘**（符合 FR-28 无痕要求） |
| 状态确认 | `MainWindow._pendingState` | ✅ 解决"点了开启但 Windows 未确认"的中间态，比上一轮可靠 |
| 操作记录 | `_recentOperations`（容量 12） | ✅ 便于排障，且只在内存 |

**做得好的两个细节**：

1. 单测里专门断言 `Assert.DoesNotContain(password, error)` —— 错误信息不回显明文密码。
2. `ConfigureAsync` 要求"先停止热点再改配置"，且写入后回读比对 —— 避免了 Windows 静默忽略配置的坑。

### 21.3 必须处理的技术风险

#### R-1 · TFM 与 PRD 不一致（需拍板）

| 项 | 现状 | PRD 记载 |
|---|---|---|
| TargetFramework | `net8.0-windows10.0.26100.0` | `net8.0-windows10.0.19041.0`（3 章、20.1.2） |
| SupportedOSPlatformVersion | `10.0.19041.0` | 未定义 |

**评价**：这是**合理升级**——`TetheringWiFiAuthenticationKind` 与 6 GHz 频段需要 26100 SDK；而 `SupportedOSPlatformVersion=19041` 保证旧系统仍可运行，配合 `HasAuthenticationApi()` 运行时判断，处理正确。

**但有代价**：构建机必须同时具备 `.NET 8 SDK 8.0.4xx` **和** `Windows SDK 10.0.26100` targeting pack。缺任何一个，编译直接失败，而且报错信息不会明确指出是这个原因。

**决策**：保留 26100，把构建前置条件写进 README 与 20.1.2（本 PRD 已在本章登记差异）；不要退回 19041，否则配置加密方式的功能要砍掉。

#### R-2 · SSID 缺禁用词校验（PRD 明确要求，当前未实现）

当前 `HotspotConfigurationRules.Validate` 只检查：1–32 字符、可打印 ASCII、首尾无空格。

**缺失**：`Defaults.ForbiddenSsidTokens` 那组词（`wifi`/`hotspot`/`free`/`iphone`/`android`/`direct`/`fzrj`…）。

更要注意：**测试用例里把 `"WiFiGO"` 当作合法 SSID 使用**（`RejectsUnsupportedCharacters` 的多个 InlineData），说明"WiFiGO 是合法值"这个假设已经写进测试基线。而 PRD 4.1.3 明令禁止这个名字——它是最容易被规则命中的命名。

**影响**：用户可以设成极显眼的 SSID，直接抬高射频侧被注意的概率（R5）。

**修正**：

```csharp
// 在 Validate 中加入
var lowered = name.ToLowerInvariant();
if (ForgottenSsidTokens.Any(t => lowered.Contains(t)))
    return "网络名称不能包含设备或项目品牌词，请换一个普通名称。";
```

同时把测试里的 `"WiFiGO"` 换成 `"Home Lab"` 之类的合法值。

#### R-3 · 配置保存的状态竞态（小问题，可清理）

`ConfigureAsync` 在第 196 行与第 224 行两次检查 `TetheringOperationalState != Off`，但第二次检查发生在**已修改 `configuration` 对象之后**（第 214–222 行）。若状态在这期间被外部改变，会返回"热点状态已变更"，但内存中的 `configuration` 已被改动——虽然 `ConfigureAccessPointAsync` 未调用、不会真正落盘，语义上仍不够干净。

**修正**：把状态检查移到修改前一次性完成，或用 `SemaphoreSlim` 包住整个"检查-修改-提交"流程。

#### R-4 · 构建环境悖论（**最影响进度的一条**）

```
20:11:57  artifacts/win-x64/WiFiGo.App.dll 生成成功（44 KB）
20:12:42  obj/Release/net8.0-windows10.0.26100.0 缓存更新
20:15:00  本机 dotnet build → No .NET SDKs were found
```

产物是真的、能跑；但**本机无法复现构建**。这意味着：

- 改一行代码都没法在本地验证；
- 任何"编译通过"的结论都来自外部环境，不可自证；
- 一旦外部环境消失，整个工程变成只能读、不能动的状态。

**这是当前最高优先级问题，比任何功能都重要。**

### 21.4 完成度矩阵（对照 20.12 的 8 个阶段）

| 阶段 | 内容 | 任务数 | 完成 | 完成度 |
|---|---|---|---|---|
| A | 骨架/配置/日志/状态机/时钟 | T49~T54 | 1.5（配置校验≈T50 的一小部分） | ~25% |
| B | 预检/冲突/备份/回滚/安全阀 | T55~T59 | **0** | 0% |
| C | WinDivert 封装/解析/管线 | T60~T64 | **0** | 0% |
| D | 14 个归一化 Feature | T65~T78 | **0** | 0% |
| E | DNS/Captive/NTP | T79~T85 | **0** | 0% |
| F | 整形/自检 | T86~T91 | **0** | 0% |
| G | 热点增强 | T92~T96 | **1**（T95 的一半：频段可选） | ~15% |
| H | UI/看门狗/测试/打包 | T97~T110 | 2（T101 托盘、T108 部分） | ~15% |

**整体**：需求层完成度约 **4%**；但"壳"层（不在 PRD 核心路径上的部分）完成度约 **55%**——这就是投入产出错位的根源。

### 21.5 根因分析：为什么防检测一直是 0

三轮下来，时间线很清楚：

```
19:42  初版壳（2 项目）
19:53  托盘 / 单实例 / 关窗确认
20:07  DPI manifest / TFM 升级
20:10  配置窗口 / 诊断 / 单测
20:11  构建产物
```

**每一轮都在给壳加功能，没有一轮碰数据面。** 原因不是能力问题，是**环境问题**：

> 数据面（WinDivert、DNS、包改写）必须编译验证才能写。本机没有 SDK → 写不了数据面 → 只能继续做 UI。

这形成闭环：**越缺 SDK，越只能做壳；壳越完整，离"防检测"越远。**

### 21.6 破局路径（按此顺序，不要跳）

| 步 | 动作 | 耗时 | 解锁什么 |
|---|---|---|---|
| **1** | 装 `.NET 8 SDK`（8.0.4xx）+ 确认 Windows SDK 26100 | 5~10 min | **一切** |
| 2 | 验证 `dotnet build` + `dotnet test` 全绿 | 2 min | 可自证 |
| 3 | 补 SSID 禁用词（R-2）+ 清理 R-3 | 30 min | 消除一个真实风险 |
| 4 | T49 建 6 个空项目 | 20 min | 后续代码有地方放 |
| 5 | T55 Preflight + T57/T58 备份回滚 | 1~2 天 | **第一个有实际防护价值的功能** |
| 6 | T79~T85 DNS/Captive/NTP | 2~3 天 | **第一个真正收敛画像的功能（约 40%）** |
| 7 | T60~T64 + T65~T78 数据面 | 5~7 天 | 累计约 75% |

**关键判断**：第 5、6 步都不需要 WinDivert 驱动，**只要 SDK 到位，在当前环境就能做完**。也就是说，Phase 1（约 40% 收敛效果）的瓶颈只有一个——SDK。

### 21.7 代码级改进清单（针对现有文件，可直接改）

| 文件 | 问题 | 改进 |
|---|---|---|
| `HotspotConfiguration.cs` | 无禁用词校验 | 加 `ForbiddenSsidTokens`（见 R-2） |
| `HotspotConfigurationRulesTests.cs` | 把 `"WiFiGO"` 当合法值 | 改为 `"Home Lab"`，并新增禁用词用例 |
| `TetheringService.ConfigureAsync` | 状态检查两次、修改在检查之间 | 检查前移或加锁（见 R-3） |
| `TetheringService.ReadStatusCore` | `MacAddress` 为空时只显示"—" | 用 `GetIpNetTable2`/`Get-NetNeighbor` 按 IP 反查补 MAC（PRD 18.4 已提，仍未做） |
| `MainWindow.Render` | 每 5 s 重建 `AddressText.Text` 等字符串 | 值未变时跳过赋值，减少 UI 重排 |
| `DiagnosticsWindow` | 报告无时间戳格式统一 | 统一 `yyyy-MM-dd HH:mm:ss zzz` |
| `WiFiGo.App.csproj` | `Version=0.2.0` 与 manifest `0.2.0.0` 手写两处 | 用 `Directory.Build.props` 统一或 `<Version>` 单一来源 |
| `README.md` | 未写构建前置条件（SDK + Windows SDK 26100） | 补一段"构建前置"，含 `dotnet --list-sdks` 自检命令 |
| `docs/architecture.md` | 未反映 TFM 26100 与配置窗口 | 更新 |

---

*文档结束 · WiFiGO PRD v3.1*
