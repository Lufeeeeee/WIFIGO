using WiFiGo.Core.Config;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D6（PRD 编号 D17）：TOS/DSCP 归一化（PRD 20.4.6）。
/// IPv4：TOS 字节非零则清零；PreserveEf 时 EF(46) 保留。
/// IPv6：Traffic Class 跨字节 0 低 4 位与字节 1 高 4 位；只清 TC，
///       Version（字节 0 高 4 位）与 Flow Label（字节 1 低 4 位 + 字节 2/3）必须保留。
public sealed class TosNormalizer : IPacketStage
{
    private readonly bool _preserveEf;

    // 构造签名与 PRD 20.4 统一：(Settings, Metrics)。本模块无计数器，metrics 不存字段。
    public TosNormalizer(Settings settings, WiFiGo.Core.Diagnostics.Metrics metrics)
    {
        var f = settings.Features.Tos;
        Enabled = f.Enabled;
        _preserveEf = f.PreserveEf;
    }

    public string Name => "Tos";
    public bool Enabled { get; }

    public bool Process(PacketContext ctx)
    {
        try
        {
            if (ctx.IsIPv4)
            {
                var off = ctx.IpOffset + PacketParser.OFF_TOS;
                if (off < 0 || off >= ctx.Length) return true;
                var tos = ctx.Buffer[off];
                if (tos == 0) return true;
                if (_preserveEf && (tos & 0xFC) == 0xB8) return true;   // EF(46) 保留
                ctx.Buffer[off] = 0;
                ctx.MarkModified();
            }
            else if (ctx.IsIPv6)
            {
                if (ctx.IpOffset + 2 > ctx.Length) return true;
                // Traffic Class = 字节0低4位(高半) + 字节1高4位(低半)；Flow Label 必须保留
                var b1 = ctx.Buffer[ctx.IpOffset];
                var b2 = ctx.Buffer[ctx.IpOffset + 1];
                var tc = (byte)(((b1 & 0x0F) << 4) | (b2 >> 4));
                if (tc == 0) return true;
                if (_preserveEf && (tc & 0xFC) == 0xB8) return true;    // EF(46) 保留
                ctx.Buffer[ctx.IpOffset] = (byte)(b1 & 0xF0);           // 清 TC 高 4 位（保留 Version）
                ctx.Buffer[ctx.IpOffset + 1] = (byte)(b2 & 0x0F);      // 清 TC 低 4 位（保留 Flow Label 高半）
                ctx.MarkModified();
            }
            return true;
        }
        catch
        {
            return true;   // 铁律：异常原样放行
        }
    }
}
