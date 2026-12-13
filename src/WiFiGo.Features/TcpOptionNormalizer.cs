using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D4：TCP SYN 选项归一化（PRD 20.4.4）。
/// 铁律：不得改变 TCP 头长度。仅当原选项区长度 == 模板长度时逐字节替换；
/// 长度不同直接放弃（改长度会同时改变 dataOffset 与 IP 总长，触发重分段风险）。
/// 默认 20 字节模板：MSS(4) + NOP(1) + WS(3) + SACK(2) + TS(10)；
/// Settings.TcpOption.SynTemplate 非空时用配置模板（应在目标机抓真实 SYN 校准）。
public sealed class TcpOptionNormalizer : IPacketStage
{
    private readonly byte[] _template;
    private readonly Metrics _metrics;

    public TcpOptionNormalizer(Settings settings, Metrics metrics)
    {
        var f = settings.Features.TcpOption;
        Enabled = f.Enabled;
        _metrics = metrics;

        var t = f.SynTemplate;
        if (t is null || t.Length < 4 || t.Length > 240 || (t.Length & 1) != 0)
        {
            // 内置 20 字节模板（常见组合，长度 4 的倍数）
            var mss = f.Mss;      // 默认 1460 = 0x05B4
            var ws = f.WindowScale;  // 默认 8
            t =
            [
                0x02, 0x04, (byte)(mss >> 8), (byte)mss,               // MSS
                0x01,                                                 // NOP
                0x03, 0x03, ws,                                       // Window Scale
                0x04, 0x02,                                           // SACK permitted
                0x08, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00  // Timestamp（值由 D3 填充）
            ];
        }
        _template = t;
    }

    public string Name => "TcpOpt";
    public bool Enabled { get; }

    /// 当前生效的 SYN 选项模板（供画像自检 SetSynTemplate 使用，PRD 20.7.1 A4）。
    public byte[] SynTemplate => _template;

    public bool Process(PacketContext ctx)
    {
        try
        {
            if (!ctx.IsTcp || !ctx.TcpSyn || ctx.TcpAck) return true;        // 仅纯 SYN
            if (ctx.L4Offset + PacketParser.TCP_MIN > ctx.Length) return true;

            var dataOff = (ctx.Buffer[ctx.L4Offset + PacketParser.OFF_TCP_DATAOFF] >> 4) * 4;
            var optLen = dataOff - 20;
            if (optLen <= 0 || optLen != _template.Length) return true;      // 长度不同 → 放弃（绝不改长度）

            var optStart = ctx.L4Offset + 20;
            if (optStart + optLen > ctx.Length) return true;

            // MSS 下限保护：原 MSS < 536 时保留原值（模板 MSS 区不覆盖）
            var mssOk = optLen >= 4 && PacketParser.ReadUInt16BE(ctx.Buffer, optStart + 2) >= 536;

            var changed = false;
            for (var i = 0; i < optLen; i++)
            {
                if (!mssOk && i >= 2 && i < 4) continue;                     // 保留原 MSS
                if (ctx.Buffer[optStart + i] == _template[i]) continue;
                ctx.Buffer[optStart + i] = _template[i];
                changed = true;
            }
            if (changed)
            {
                ctx.MarkModified();
                _metrics.IncSyn();
            }
            return true;
        }
        catch
        {
            return true;   // 铁律：异常原样放行
        }
    }
}
