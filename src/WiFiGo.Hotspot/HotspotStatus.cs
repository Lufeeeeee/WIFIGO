using WiFiGo.Core.Errors;
using Windows.Networking.NetworkOperators;

namespace WiFiGo.Hotspot;

/// <summary>
/// 热点运行阶段（PRD 20.2.4 状态机，见 prd.md 2895–2906 行）。
/// UI 与状态机共用；阶段迁移失败目标见 PRD 表（Failed / Rollback / Degraded）。
/// </summary>
public enum HotspotRunPhase
{
    /// 空闲（未启动）。
    Idle,
    /// 预检（E1xxx 失败 → Failed）。
    Preflight,
    /// 快照备份（state/backup.json；失败 → Failed E5002 语义）。
    Backup,
    /// 热点开启中（失败 → Rollback E2001）。
    Tethering,
    /// ICS 共享配置中（失败 → Rollback E2010）。
    Sharing,
    /// 数据面就绪（WinDivert / DNS；失败 → Degraded 降级模式）。
    DataPlane,
    /// 正常运行。
    Running,
    /// 降级运行（数据面失败，转发放行 fail-open）。
    Degraded,
    /// 停止中。
    Stopping,
    /// 回滚中（还原 12 项；失败 → Failed E5001）。
    Rollback,
    /// 失败终态。
    Failed
}

/// <summary>热点承载路径。</summary>
public enum HotspotActivePath
{
    /// 未运行。
    None,
    /// 主路径：NetworkOperatorTetheringManager（TetheringService）。
    TetheringPrimary,
    /// 备路径 A：WiFiDirect 软 AP + ICS COM（WiFiDirectAp / IcsSharing）。
    WiFiDirectFallback
}

/// <summary>
/// 热点运行时状态模型（供 UI / 状态机消费）。
///
/// 与 <see cref="TetheringService"/> 中的 <see cref="HotspotStatus"/>（WinRT 即时快照，
/// 单次 ReadStatus 的原始数据）的分工：本记录是**跨模块聚合态**——在主路径快照之上叠加
/// 备路径状态、BSSID 解耦状态（<see cref="BssidRandomizer"/>）、ICS 状态（<see cref="IcsSharing"/>）
/// 与错误码，由状态机在每次迁移 / 定时刷新时构造，UI 只绑定本模型。
/// </summary>
public sealed record HotspotRuntimeStatus
{
    /// 当前阶段。
    public required HotspotRunPhase Phase { get; init; }

    /// 当前承载路径。
    public required HotspotActivePath ActivePath { get; init; }

    /// 热点是否在跑（Running / Degraded 视为在跑）。
    public bool IsRunning => Phase is HotspotRunPhase.Running or HotspotRunPhase.Degraded;

    /// SSID（仿生名；来源：主路径 GetCurrentAccessPointConfiguration 或备路径 LegacySettings）。
    public string Ssid { get; init; } = "—";

    /// 频段（主路径可读到；备路径为 null）。
    public TetheringWiFiBand? Band { get; init; }

    /// 连接设备数。
    public uint ClientCount { get; init; }

    /// 最大连接数（HotspotSettings.MaxClients 或系统 MaxClientCount）。
    public uint MaxClientCount { get; init; }

    /// 连接设备列表。
    public IReadOnlyList<HotspotClient> Clients { get; init; } = [];

    /// WAN 适配器名（以太网 2 等；只读展示，绝不修改其 MAC / IP——PRD WanGuard）。
    public string? WanAdapterName { get; init; }

    /// LAN 侧网关（ICS 默认 192.168.137.1）。
    public string? LanGateway { get; init; }

    /// BSSID 解耦是否生效（BssidRandomizer.State == Applied）。
    public bool BssidDecoupled { get; init; }

    /// 当前生效的随机 MAC（解耦时非 null；UI 状态页展示）。
    public string? BssidRandomMac { get; init; }

    /// 休眠唤醒后 MAC 被复位、等待下次热点开启时重放（FR-21 约束 7；UI 需显示）。
    public bool PendingMacReapply { get; init; }

    /// 最近一次错误码（null = 无）。E2101（MAC 不支持）属"跳过"语义，不算致命。
    public ErrorCode? LastErrorCode { get; init; }

    /// 最近一次错误的用户可读文案（与 LastErrorCode 配对）。
    public string? LastErrorText { get; init; }

    /// 本快照构造时间（本地）。
    public DateTimeOffset UpdatedAt { get; init; } = DateTimeOffset.Now;

    /// <summary>
    /// 从主路径即时快照（<see cref="TetheringService.ReadStatus"/> 返回的 HotspotStatus）构造运行时状态。
    /// 仅搬运主路径可见字段；备路径 / MAC 解耦 / ICS 字段由状态机另行叠加。
    /// Detail 非空且以 E 开头时解析为 LastErrorCode。
    /// </summary>
    public static HotspotRuntimeStatus FromTethering(HotspotStatus tethering, HotspotActivePath? activePath = null)
    {
        ArgumentNullException.ThrowIfNull(tethering);

        var running = tethering.State == TetheringOperationalState.On;
        return new HotspotRuntimeStatus
        {
            Phase = running ? HotspotRunPhase.Running : HotspotRunPhase.Idle,
            ActivePath = activePath ?? (running ? HotspotActivePath.TetheringPrimary : HotspotActivePath.None),
            Ssid = string.IsNullOrWhiteSpace(tethering.NetworkName) ? "—" : tethering.NetworkName,
            // 主路径即时快照不携带频段；状态机可从配置补（HotspotSettings.Band → RadioStealth.ResolveBand）。
            Band = null,
            ClientCount = tethering.ClientCount,
            MaxClientCount = tethering.MaxClientCount,
            Clients = tethering.Clients,
            // 注意：快照中的 AdapterName/IPv4/Gateway 是上游（WAN）侧信息，LAN 网关（192.168.137.1）
            // 由状态机从 IcsSharing.ReadSnapshot 叠加，这里不冒充。
            WanAdapterName = tethering.AdapterName,
            LastErrorText = tethering.Detail,
            LastErrorCode = ParseErrorCode(tethering.Detail),
            UpdatedAt = DateTimeOffset.Now
        };
    }

    /// <summary>从文案解析错误码（"E2101 · ..." → 2101；无 E 前缀返回 null）。</summary>
    public static ErrorCode? ParseErrorCode(string? detail)
    {
        if (string.IsNullOrWhiteSpace(detail))
        {
            return null;
        }

        var span = detail.AsSpan();
        if (span.Length < 2 || span[0] != 'E')
        {
            return null;
        }

        var end = 1;
        while (end < span.Length && char.IsDigit(span[end]))
        {
            end++;
        }

        if (end == 1 || !int.TryParse(span.Slice(1, end - 1), out var number))
        {
            return null;
        }

        return (ErrorCode)number;
    }

    /// <summary>
    /// 以当前阶段迁移生成新快照（record with 语义的语义化包装；状态机迁移表见 PRD 20.2.4）。
    /// </summary>
    public HotspotRuntimeStatus TransitionTo(HotspotRunPhase phase, HotspotActivePath? path = null) => this with
    {
        Phase = phase,
        ActivePath = path ?? ActivePath,
        UpdatedAt = DateTimeOffset.Now
    };

    /// <summary>UI 单行摘要（调试窗口 / 托盘提示用）。</summary>
    public string Describe()
    {
        var state = IsRunning ? "运行中" : Phase.ToString();
        var path = ActivePath switch
        {
            HotspotActivePath.TetheringPrimary => "主路径",
            HotspotActivePath.WiFiDirectFallback => "备路径(WiFi Direct)",
            _ => "无"
        };
        var mac = BssidDecoupled
            ? $"BSSID 已解耦{(PendingMacReapply ? "（唤醒复位，待重放）" : string.Empty)}"
            : "BSSID 未解耦";
        var error = LastErrorText is null ? string.Empty : $"｜{LastErrorText}";
        return $"WiFiGO · {state}｜{path}｜{Ssid}｜设备 {ClientCount}/{MaxClientCount}｜{mac}{error}";
    }
}
