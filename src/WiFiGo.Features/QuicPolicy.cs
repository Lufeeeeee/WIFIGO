using System.Collections.Concurrent;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D14：QUIC 策略（PRD 20.4.11 / FR-15）。
/// LAN 侧出站 UDP dstPort==443 静默丢弃（不发 ICMP unreachable，避免浏览器立刻感知），
/// 浏览器 ALT-SVC 超时后自动回落 TCP。mode：block | allow（normalize 为 Phase 4，未实现）。
///
/// 观测：若某内网 IP 被阻断 QUIC 后长期（>120 s）无 TCP 443 出站 →
/// 记 quic.noFallback（限频：同 IP 每 300 s 至多一次），供 UI 提示设备异常。
public sealed class QuicPolicy : IPacketStage
{
    private const ushort QuicPort = 443;
    private static readonly long NoFallbackWindowTicks = TimeSpan.FromSeconds(120).Ticks;
    private static readonly long NoFallbackReportIntervalTicks = TimeSpan.FromSeconds(300).Ticks;

    private readonly Settings _settings;
    private readonly Metrics _metrics;
    private readonly string _mode;

    // srcIp → 最近一次被阻断的 QUIC 出站 ticks。
    private readonly ConcurrentDictionary<uint, long> _lastQuicBlocked = new();
    // srcIp → 最近一次 TCP 443 出站 ticks。
    private readonly ConcurrentDictionary<uint, long> _lastTcp443 = new();
    // srcIp → 上次 quic.noFallback 上报 ticks（限频）。
    private readonly ConcurrentDictionary<uint, long> _lastNoFallbackReport = new();

    public QuicPolicy(Settings settings, Metrics metrics)
    {
        _settings = settings;
        _metrics = metrics;
        _mode = settings.Features.Quic.Mode ?? "allow";
    }

    public string Name => "Quic";
    public bool Enabled => _settings.Features.Quic.Enabled;

    public bool Process(PacketContext ctx)
    {
        try
        {
            if (!ctx.Addr.Outbound) return true;
            if (ctx.DstPort != QuicPort) return true;

            var now = DateTime.UtcNow.Ticks;

            // TCP 443 观测（no-fallback 检测的数据源）。
            if (ctx.IsTcp)
            {
                _lastTcp443[ctx.SrcIp] = now;
                return true;
            }

            if (!ctx.IsUdp) return true;
            if (_mode != "block") return true;

            // 静默丢弃，不发 ICMP（PRD 20.4.11）。
            _lastQuicBlocked[ctx.SrcIp] = now;
            _metrics.IncQuicBlocked();

            // no-fallback 观测：该 IP 近期无 TCP 443 → 限频上报。
            if (!_lastTcp443.TryGetValue(ctx.SrcIp, out var tcp443) ||
                now - tcp443 > NoFallbackWindowTicks)
            {
                if (!_lastNoFallbackReport.TryGetValue(ctx.SrcIp, out var lastReport) ||
                    now - lastReport > NoFallbackReportIntervalTicks)
                {
                    _lastNoFallbackReport[ctx.SrcIp] = now;
                    _metrics.Increment("quic.noFallback");
                }
            }

            ctx.MarkDrop();
            return false;
        }
        catch
        {
            return true;                               // 异常 → 原样放行（铁律）
        }
    }
}
