using WiFiGo.Core.Config;

namespace WiFiGo.Core.Diagnostics;

/// 跟踪策略（PRD 20.2.9）。控制哪些事件被记录、日志是否落盘、采样率与脱敏。
///
/// 硬性禁止的能力（实现层不得提供，PRD 20.2.9）：
/// - 清除 Windows 事件日志
/// - 修改审计策略
/// - 删除系统防火墙日志
public sealed class TracePolicy
{
    /// 日志是否持久化到磁盘。默认 false（无痕运行）。
    public bool PersistLogs { get; init; } = false;

    /// DNS 查询日志是否持久化。默认 false。
    public bool PersistDnsLog { get; init; } = false;

    /// 正常停止时是否删除 state/backup.json。默认 true。
    public bool DeleteBackupOnCleanStop { get; init; } = true;

    /// 是否创建"启动条目"痕迹。恒为 false（private init：外部无法赋值）。
    public bool CreateStartupEntry { get; private init; } = false;

    /// 包事件采样率（0~100，默认 100 = 全采样）。仅影响跟踪记录，不影响转发。
    public int PacketSamplePercent { get; init; } = 100;

    /// 事件跟踪开关（默认全开）。键为事件类别，如 "tls"、"dns"、"syn"。
    public IReadOnlyDictionary<string, bool> TraceCategories { get; init; }
        = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

    /// 硬性禁止的操作清单（PRD 20.2.9 原文）。
    public static readonly string[] ForbiddenOperations =
    [
        "wevtutil cl",
        "auditpol /clear",
        "netsh advfirewall set allprofiles logging"
    ];

    private long _sampleCounter;

    /// 从配置生成策略。PersistLogs 直接映射 Logging.PersistToDisk。
    public static TracePolicy FromSettings(Settings settings) => new()
    {
        PersistLogs = settings.Logging.PersistToDisk,
        PacketSamplePercent = 100
    };

    /// 判断一段命令文本是否命中禁止操作（子串匹配，忽略大小写）。
    /// 调用方在执行任何 shell 命令前应拒绝命中项。
    public static bool IsForbiddenOperation(string command)
    {
        if (string.IsNullOrWhiteSpace(command)) return false;
        foreach (var op in ForbiddenOperations)
            if (command.Contains(op, StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }

    /// 某事件类别是否被跟踪。未显式配置的类别默认跟踪。
    public bool TraceEvent(string category) =>
        TraceCategories.TryGetValue(category, out var enabled) ? enabled : true;

    /// 包跟踪采样：按 PacketSamplePercent 概率放行（内部计数器实现，线程安全，无分配）。
    public bool ShouldSamplePacket()
    {
        var pct = PacketSamplePercent;
        if (pct >= 100) return true;
        if (pct <= 0) return false;
        var n = Interlocked.Increment(ref _sampleCounter);
        // 每 100 个包中放行 pct 个（用计数器取模，避免每包随机数分配）
        return (n % 100) < pct;
    }

    /// 脱敏入口：统一走 RingLog 的脱敏规则（URL 只留 host，敏感赋值打码）。
    public static string Sanitize(string? detail) => RingLog.SanitizeDetail(detail);
}
