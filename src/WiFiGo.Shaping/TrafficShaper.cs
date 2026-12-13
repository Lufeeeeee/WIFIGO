using System.Collections.Concurrent;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;

namespace WiFiGo.Shaping;

/// 流量整形主体（PRD 20.6.4 / D11）。
///
/// - 每设备令牌桶：下行 + 上行（PRD 20.6.4 只列下行桶，任务要求上下行都限速，故补上行）。
/// - 超限丢包（不排队，避免补偿性突发）。
/// - 组合 ColdStartGovernor：订阅 PhaseChanged，全局下行桶速率跟随阶段
///   （Bootstrap 32 KB/s → Ramp 2 MB/s → Steady 无限）。
public sealed class TrafficShaper : IPacketStage
{
    // 无限速率（Steady 阶段 / 未配置限速）用大数，避免令牌累加溢出
    private const double UnlimitedRate = 1_000_000_000d;

    private readonly ShapingSettings _settings;
    private readonly Metrics? _metrics;
    private readonly ColdStartGovernor? _governor;
    private readonly TokenBucket? _globalDown;

    private readonly ConcurrentDictionary<uint, DeviceBuckets> _devices = new();

    // 构造期创建一次的工厂委托（闭包缓存于字段，GetOrAdd 热路径零委托分配）
    private readonly Func<uint, DeviceBuckets> _deviceFactory;

    public TrafficShaper(
        ShapingSettings settings,
        Metrics? metrics = null,
        ColdStartGovernor? governor = null)
    {
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _metrics = metrics;
        _governor = governor;

        if (governor != null)
        {
            _globalDown = new TokenBucket(governor.DownstreamBytesPerSec, BurstFor(governor.DownstreamBytesPerSec));
            governor.PhaseChanged += OnPhaseChanged;
        }

        var defDown = KbpsToBytesPerSec(_settings.PerDeviceDownKbps);
        var defUp = KbpsToBytesPerSec(_settings.PerDeviceUpKbps);
        _deviceFactory = _ => new DeviceBuckets(defDown, defUp);
    }

    public string Name => "TrafficShaper";
    public bool Enabled => true;

    /// 设置单设备限速（kbps，下行=该值、上行=min(该值, 4×默认上行)，0 = 恢复默认）。
    public void SetDeviceLimit(uint ip, int kbps)
    {
        var downRate = kbps > 0 ? KbpsToBytesPerSec(kbps) : KbpsToBytesPerSec(_settings.PerDeviceDownKbps);
        var upRate = kbps > 0
            ? Math.Min(KbpsToBytesPerSec(kbps), KbpsToBytesPerSec(_settings.PerDeviceUpKbps) * 4)
            : KbpsToBytesPerSec(_settings.PerDeviceUpKbps);

        var b = _devices.GetOrAdd(ip, _deviceFactory);
        b.Down.SetRate(downRate);
        b.Up.SetRate(upRate);
    }

    /// 移除设备桶（设备下线时调用，防表膨胀）。
    public void RemoveDevice(uint ip) => _devices.TryRemove(ip, out _);

    public bool Process(PacketContext ctx)
    {
        // IPv6 地址未展开到 uint（PacketParser 限制），暂不做 v6 整形
        if (ctx.IsIPv6) return true;
        if (ctx.Length <= 0) return true;

        var outbound = ctx.Addr.Outbound;
        var deviceIp = outbound ? ctx.SrcIp : ctx.DstIp;
        if (deviceIp == 0) return true;

        var bytes = (double)ctx.Length;
        var b = _devices.GetOrAdd(deviceIp, _deviceFactory);

        if (outbound)
        {
            // 上行：单设备桶
            if (!b.Up.TryTake(bytes)) return Drop(ctx);
            return true;
        }

        // 下行：单设备桶 + 冷启动全局桶（如有 governor）
        if (!b.Down.TryTake(bytes)) return Drop(ctx);
        if (_globalDown != null && !_globalDown.TryTake(bytes)) return Drop(ctx);
        return true;
    }

    private bool Drop(PacketContext ctx)
    {
        ctx.MarkDrop();
        _metrics?.IncDropped();
        return false;
    }

    private void OnPhaseChanged(StartupPhase phase)
    {
        if (_globalDown == null) return;
        var rate = phase == StartupPhase.Steady
            ? UnlimitedRate
            : _governor!.DownstreamBytesPerSec;
        _globalDown.SetRate(rate);
    }

    /// kbps → 字节/秒（1 kbps = 1000 bit/s = 125 B/s）。
    private static double KbpsToBytesPerSec(int kbps) => kbps * 125.0;

    /// 突发容量：约 100 ms 流量 + 一个 MTU，保证单包不被误杀。
    private static double BurstFor(double ratePerSec) =>
        ratePerSec >= UnlimitedRate ? 4 * 1024 * 1024 : ratePerSec * 0.1 + 1500;

    private sealed class DeviceBuckets
    {
        public readonly TokenBucket Down;
        public readonly TokenBucket Up;

        public DeviceBuckets(double downRate, double upRate)
        {
            Down = new TokenBucket(downRate, BurstFor(downRate));
            Up = new TokenBucket(upRate, BurstFor(upRate));
        }
    }
}