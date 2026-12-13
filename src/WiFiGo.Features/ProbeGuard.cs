using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D20：探测防护（PRD 20.4.13）。
/// 只处理入站：
///   ICMP Echo Request → RespondIcmpEcho（默认 false → 丢弃，隐藏主机）；
///   ICMP Timestamp(13) / AddressMask(17) → 一律丢弃；
///   入站纯 SYN 且 NatTable 无出站期望 → 视为端口扫描/探测，丢弃。
/// NatTable 由 PacketEngineHost 装配时注入（与 SessionShaper 共享同一实例）。
public sealed class ProbeGuard : IPacketStage
{
    private readonly Settings _settings;
    private readonly Metrics _metrics;
    private readonly NatTable _natTable;
    private readonly bool _respondIcmpEcho;

    public ProbeGuard(Settings settings, Metrics metrics, NatTable natTable)
    {
        _settings = settings;
        _metrics = metrics;
        _natTable = natTable;
        _respondIcmpEcho = settings.Features.ProbeGuard.RespondIcmpEcho;
    }

    public string Name => "Probe";
    public bool Enabled => _settings.Features.ProbeGuard.Enabled;

    public bool Process(PacketContext ctx)
    {
        try
        {
            if (ctx.Addr.Outbound) return true;                    // 只处理入站

            if (ctx.IsIcmp)
            {
                if (PacketParser.IsIcmpEchoRequest(ctx)) return _respondIcmpEcho;
                if (PacketParser.IsIcmpTimestamp(ctx) || PacketParser.IsIcmpAddressMask(ctx))
                {
                    ctx.MarkDrop();
                    _metrics.IncProbeBlocked();
                    return false;                                  // 一律丢弃
                }
                return true;
            }

            if (ctx.IsTcp && ctx.TcpSyn && !ctx.TcpAck)
            {
                // 未预期入站 SYN → 视为探测，丢弃。
                if (_natTable.HasInboundExpectation(ctx)) return true;
                ctx.MarkDrop();
                _metrics.IncProbeBlocked();
                return false;
            }

            return true;
        }
        catch
        {
            return true;                                           // 异常 → 原样放行（铁律）
        }
    }
}
