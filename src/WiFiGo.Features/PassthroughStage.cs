using System.Net;
using System.Net.Sockets;
using WiFiGo.Core.Config;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D25 UnifiedPath（PRD 20.4.14 / 20.3.5 管线位 0）：
/// 源或目的地址命中透传 CIDR（默认 172.24.9.106/32，校园 Portal）→
/// 整包标记 Passthrough，管线跳过其后全部改写阶段（Portal 流量必须保持原生指纹，
/// 任何归一化都会造成「同一主机两种画像」的分裂特征）。
///
/// 铁律：管线不做源地址过滤（D25），本阶段只标记、从不丢包、从不改写。
/// IPv6 地址未展开到 uint（PacketParser 限制），仅匹配 IPv4。
public sealed class PassthroughStage : IPacketStage
{
    private readonly (uint Network, uint Mask)[] _cidrs;

    public PassthroughStage(Settings settings)
    {
        var list = new List<(uint, uint)>();
        foreach (var cidr in settings.Wan.PassthroughCidrs)
        {
            if (!string.IsNullOrWhiteSpace(cidr) && TryParseCidr(cidr, out var net, out var mask))
                list.Add((net, mask));
        }
        _cidrs = list.ToArray();
    }

    public string Name => "Passthrough";
    public bool Enabled => _cidrs.Length > 0;

    public bool Process(PacketContext ctx)
    {
        if (!ctx.IsIPv4) return true;
        foreach (var (network, mask) in _cidrs)
        {
            if ((ctx.SrcIp & mask) == network || (ctx.DstIp & mask) == network)
            {
                ctx.MarkPassthrough();
                break;
            }
        }
        return true;   // 只标记，从不丢弃
    }

    private static bool TryParseCidr(string cidr, out uint network, out uint mask)
    {
        network = 0;
        mask = 0;
        var slash = cidr.IndexOf('/');
        if (slash <= 0 || slash >= cidr.Length - 1) return false;
        if (!IPAddress.TryParse(cidr[..slash], out var ip)) return false;
        if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
        if (!int.TryParse(cidr[(slash + 1)..], out var prefix) || prefix < 0 || prefix > 32) return false;
        var b = ip.GetAddressBytes();
        var addr = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
        mask = prefix == 0 ? 0u : unchecked((uint)(0xFFFFFFFFu << (32 - prefix)));
        network = addr & mask;
        return true;
    }
}