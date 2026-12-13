using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D1：TTL/HopLimit 归一化（PRD 20.4.1）。
/// 出站一律改写为目标值；入站按 RewriteInbound 决定是否改写；
/// ICMP Time Exceeded 在 PreserveIcmpEmbedded 下整包跳过（不改外层也不动内嵌原始包头）。
/// 分片包：TTL 在 IPv4 固定头内（OFF_TTL=8），与是否分片无关，直接改写即可。
public sealed class TtlNormalizer : IPacketStage
{
    private readonly byte _targetV4, _targetV6;
    private readonly bool _rewriteInbound, _preserveIcmp;
    private readonly Metrics _metrics;

    public TtlNormalizer(Settings settings, Metrics metrics)
    {
        var f = settings.Features.Ttl;
        Enabled = f.Enabled;
        _targetV4 = f.TargetV4;
        _targetV6 = f.TargetV6;
        _rewriteInbound = f.RewriteInbound;
        _preserveIcmp = f.PreserveIcmpEmbedded;
        _metrics = metrics;
    }

    public string Name => "Ttl";
    public bool Enabled { get; }

    public bool Process(PacketContext ctx)
    {
        try
        {
            if (!ctx.IsIPv4 && !ctx.IsIPv6) return true;
            if (!ctx.Addr.Outbound && !_rewriteInbound) return true;
            if (ctx.IsIcmp && _preserveIcmp && PacketParser.IsIcmpTimeExceeded(ctx)) return true;

            if (ctx.IsIPv4)
            {
                var off = ctx.IpOffset + PacketParser.OFF_TTL;
                if (off < 0 || off >= ctx.Length) return true;
                if (ctx.Buffer[off] == _targetV4) return true;   // 已等于目标：不标脏，省一次校验和重算
                ctx.Buffer[off] = _targetV4;
            }
            else
            {
                var off = ctx.IpOffset + PacketParser.OFF6_HOPLIMIT;
                if (off < 0 || off >= ctx.Length) return true;
                if (ctx.Buffer[off] == _targetV6) return true;
                ctx.Buffer[off] = _targetV6;
            }
            ctx.MarkModified();
            _metrics.IncTtl();
            return true;
        }
        catch
        {
            return true;   // 铁律：任何异常原样放行，绝不吞包
        }
    }
}
