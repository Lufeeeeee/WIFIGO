namespace WiFiGo.Probe;

/// 单个检测面（D1~D26）的评分权重配置。
/// Hard=true 表示画像硬项（失败直接压分并标红）。
public sealed record DetectionFace(int Id, string Name, string Module, double Weight, bool Hard);

/// 画像自检项（A1~A15）权重（PRD 20.7.1 表）。
public sealed record CheckItemWeight(string Id, string Name, double Weight, bool Hard);

/// 评分权重总表（PRD 20.7.1 / 4.1.1~4.1.3）。
///
/// D1~D26 权重来源说明（偏差记录）：
/// PRD 4.1.1/4.1.2/4.1.3 只给出 Phase 与「风险」列，未给数值权重。本表按以下映射：
/// - 风险=高 → 5.0（D13）
/// - 风险=中 → 3.5（D15/D16/D18/D20）
/// - 风险=低 → 2.0（D14/D17/D19）
/// - 无风险列（4.1.1 D1~D12 / 4.1.3 D21~D26）→ 基础 2.5，并按 PRD 正文特别标注调整：
///   D6（DNS 集合，画像分裂核心）与 D23（流量阶跃，"最强单一特征"）→ 4.0；
///   D21（射频 Beacon，PRD 明示"无法消除"）→ 1.0。
public static class ScoreWeights
{
    /// D1~D26 检测面权重表。
    public static readonly DetectionFace[] Faces =
    [
        new(1,  "IPv4 TTL",                "TtlNormalizer",        2.5, false),
        new(2,  "IPv4 ID",                 "IpIdNormalizer",       2.5, false),
        new(3,  "TCP 时间戳",              "TcpTimestampNormalizer", 3.0, false),
        new(4,  "TCP 选项指纹",            "TcpOptionNormalizer",  2.5, false),
        new(5,  "明文 HTTP 头",            "HttpHeaderNormalizer", 3.0, false),
        new(6,  "DNS 查询集合",            "DnsBroker",            4.0, true),   // 硬项：画像分裂核心
        new(7,  "NAT 会话数",              "SessionShaper",        3.0, false),
        new(8,  "设备专属端口",            "PortPolicy",           2.0, false),
        new(9,  "IPv6 存在性",             "Ipv6Controller",       2.5, false),
        new(10, "主动探测响应",            "LanHardening",         2.0, false),
        new(11, "流量形态",                "TrafficShaper",        3.0, false),
        new(12, "认证态一致性",            "WanGuard",             2.5, false),
        new(13, "TLS ClientHello 指纹",    "TlsHelloNormalizer",   5.0, true),   // 风险=高
        new(14, "QUIC Initial 指纹",       "QuicPolicy",           2.0, false),  // 风险=低
        new(15, "HTTP/2 SETTINGS 指纹",    "H2SettingsNormalizer", 3.5, false),  // 风险=中
        new(16, "TCP 窗口与 keepalive",    "TcpWindowNormalizer",  3.5, false),  // 风险=中
        new(17, "IP TOS / DSCP",           "TosNormalizer",        2.0, false),  // 风险=低
        new(18, "SNI 集合",                "SniPolicy",            3.5, false),  // 风险=中
        new(19, "NTP 同步行为",            "NtpPolicy",            2.0, false),  // 风险=低
        new(20, "主动探测响应",            "ProbeGuard",           3.5, false),  // 风险=中
        new(21, "射频 Beacon/Probe",       "RadioStealth",         1.0, false),  // PRD：无法消除
        new(22, "BSSID-MAC 关联",          "BssidRandomizer",      2.5, false),
        new(23, "冷启动流量阶跃",          "ColdStartGovernor",    4.0, true),   // "最强单一特征"
        new(24, "Captive 探测",            "CaptiveResponder",     3.5, false),
        new(25, "主机画像不一致",          "UnifiedPath",          3.0, false),
        new(26, "生命周期重置痕迹",        "LifecycleKeeper",      2.5, false),
    ];

    /// 画像自检项权重（PRD 20.7.1 表；A9/A10 未列入 PRD 检查表，故缺席）。
    public static readonly CheckItemWeight[] CheckItems =
    [
        new("A1",  "TTL 唯一",            15, true),
        new("A2",  "IPID 零化",           10, false),
        new("A3",  "TS 斜率",             10, false),
        new("A4",  "SYN 选项",            10, false),
        new("A5",  "UA 唯一",             10, false),
        new("A6",  "DNS 黑名单零外发",    15, true),
        new("A7",  "会话数",              10, false),
        new("A8",  "IPv6 无暴露",         10, true),
        new("A11", "JA3 一致",            10, false),
    ];

    /// 自检项权重总和（PRD 表合计 = 100）。
    public static double CheckItemsTotalWeight => CheckItems.Sum(w => w.Weight);

    /// 检测面权重总和。
    public static double FacesTotalWeight => Faces.Sum(f => f.Weight);

    /// 取某检测面权重（id 越界返回 0）。
    public static double GetFaceWeight(int id)
    {
        foreach (var f in Faces)
            if (f.Id == id) return f.Weight;
        return 0;
    }

    /// 取某自检项权重（未知 id 返回 0）。
    public static double GetItemWeight(string id)
    {
        foreach (var w in CheckItems)
            if (string.Equals(w.Id, id, StringComparison.Ordinal)) return w.Weight;
        return 0;
    }

    /// 风险加权评分：exposed 为 true 的检测面按权重累加为风险分。
    /// 返回 [0, 100] 归一化风险分（越大越危险）。
    public static double ComputeRiskScore(IEnumerable<int> exposedFaceIds)
    {
        var total = FacesTotalWeight;
        if (total <= 0) return 0;
        double risk = 0;
        foreach (var id in exposedFaceIds) risk += GetFaceWeight(id);
        return Math.Min(100.0, risk / total * 100.0);
    }
}