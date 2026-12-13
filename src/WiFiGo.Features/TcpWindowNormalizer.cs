using WiFiGo.Core.Config;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D5（PRD 编号 D16）：TCP 窗口归一化（PRD 20.4.5）。
/// 只改纯 SYN 包的 window 字段（默认 65535），统一终端指纹。
/// 后续包的 window 不改——改了会破坏真实流控。
public sealed class TcpWindowNormalizer : IPacketStage
{
    private readonly ushort _synWindow;

    // 构造签名与 PRD 20.4 统一：(Settings, Metrics)。本模块无计数器，metrics 不存字段。
    public TcpWindowNormalizer(Settings settings, WiFiGo.Core.Diagnostics.Metrics metrics)
    {
        var f = settings.Features.TcpWindow;
        Enabled = f.Enabled;
        _synWindow = f.SynWindow;
    }

    public string Name => "TcpWindow";
    public bool Enabled { get; }

    public bool Process(PacketContext ctx)
    {
        try
        {
            if (!ctx.IsTcp || !ctx.TcpSyn || ctx.TcpAck) return true;   // 仅纯 SYN
            if (ctx.L4Offset + PacketParser.OFF_TCP_WINDOW + 2 > ctx.Length) return true;

            var off = ctx.L4Offset + PacketParser.OFF_TCP_WINDOW;
            if (PacketParser.ReadUInt16BE(ctx.Buffer, off) == _synWindow) return true;

            PacketParser.WriteUInt16BE(ctx.Buffer, off, _synWindow);
            ctx.MarkModified();
            return true;
        }
        catch
        {
            return true;   // 铁律：异常原样放行
        }
    }
}
