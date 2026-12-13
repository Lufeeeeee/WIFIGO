using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D8：端口策略（PRD 20.4.12）。
/// 出站方向阻断配置端口 / 常见 P2P 端口 / DoT(853)。静默丢弃，不发 ICMP。
/// 热路径用二分查找（构造时已排序），零分配。
public sealed class PortPolicy : IPacketStage
{
    // 常见 P2P 端口（PRD 未枚举，取通行集合）：
    // eD2k 4662；BitTorrent 6881-6889 + 6699；Gnutella 6346-6347。
    private static readonly int[] P2PPorts =
    [
        4662,
        6346, 6347,
        6699,
        6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889,
    ];

    private const ushort DotPort = 853;                // DNS over TLS

    private readonly Settings _settings;
    private readonly Metrics _metrics;
    private readonly int[] _blockPorts;
    private readonly bool _blockP2P;
    private readonly bool _blockDot;

    public PortPolicy(Settings settings, Metrics metrics)
    {
        _settings = settings;
        _metrics = metrics;
        var pp = settings.Features.PortPolicy;
        _blockPorts = [.. (pp.BlockPorts ?? [])];
        Array.Sort(_blockPorts);
        _blockP2P = pp.BlockP2P;
        _blockDot = pp.BlockDot;
    }

    public string Name => "Port";
    public bool Enabled => _settings.Features.PortPolicy.Enabled;

    public bool Process(PacketContext ctx)
    {
        try
        {
            if (!ctx.Addr.Outbound) return true;
            if (!ctx.IsTcp && !ctx.IsUdp) return true;    // 端口语义仅对 TCP/UDP 有效

            if (ContainsPort(_blockPorts, ctx.DstPort))
            {
                ctx.MarkDrop();
                _metrics.Increment("port.blocked");
                return false;
            }
            if (_blockP2P && IsP2PPort(ctx.DstPort))
            {
                ctx.MarkDrop();
                _metrics.Increment("port.blocked.p2p");
                return false;
            }
            if (_blockDot && ctx.DstPort == DotPort)
            {
                ctx.MarkDrop();
                _metrics.Increment("port.blocked.dot");
                return false;
            }
            return true;
        }
        catch
        {
            return true;                                   // 异常 → 原样放行（铁律）
        }
    }

    private static bool ContainsPort(int[] ports, ushort port) =>
        Array.BinarySearch(ports, (int)port) >= 0;        // 构造时已 Array.Sort，热路径用二分

    private static bool IsP2PPort(ushort port) =>
        Array.BinarySearch(P2PPorts, (int)port) >= 0;
}
