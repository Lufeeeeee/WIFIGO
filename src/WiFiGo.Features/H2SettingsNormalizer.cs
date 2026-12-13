using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D15：HTTP/2 SETTINGS 帧归一化（PRD 20.4.10）。默认关闭。
/// TLS 内的 h2 帧不可见，本模块只对明文 h2c 有效（校园网几乎不用）；
/// 保留代码是为了以后有 TLS 终止能力时可用。
///
/// 帧头：Length(3B) Type(1B) Flags(1B) R(1b)+StreamId(31b)；TYPE=0x04 为 SETTINGS，
/// payload = N × (id:2B, value:4B)。只改 value，帧长与帧数不变。
public sealed class H2SettingsNormalizer : IPacketStage
{
    private const byte FrameTypeSettings = 0x04;

    private readonly Settings _settings;
    private readonly uint _initialWindowSize;
    private readonly uint _maxConcurrentStreams;
    private readonly uint _maxFrameSize;

    public H2SettingsNormalizer(Settings settings, Metrics metrics)
    {
        _settings = settings;
        var h2 = settings.Features.H2;
        _initialWindowSize = h2.InitialWindowSize;
        _maxConcurrentStreams = h2.MaxConcurrentStreams;
        _maxFrameSize = h2.MaxFrameSize;
    }

    public string Name => "H2";
    public bool Enabled => _settings.Features.H2.Enabled;

    public bool Process(PacketContext ctx)
    {
        try
        {
            if (!ctx.IsTcp || ctx.DstPort != 443) return true;

            // PacketParser 的 PayloadOffset 是 L4 段起点（含 TCP 头）；
            // h2 帧起点 = L4Offset + dataOffset*4。
            var dataOff = (ctx.Buffer[ctx.L4Offset + PacketParser.OFF_TCP_DATAOFF] >> 4) * 4;
            var p = ctx.L4Offset + dataOff;
            var payloadLen = ctx.PayloadLength - dataOff;
            if (payloadLen < 15) return true;
            if (ctx.Buffer[p + 3] != FrameTypeSettings) return true;

            // 安全护栏：帧头声明的长度裁剪到本包可用载荷内，
            // 避免误改同一 TCP 段中后续帧 / 数据的字节。
            var frameLen = (ctx.Buffer[p] << 16) | (ctx.Buffer[p + 1] << 8) | ctx.Buffer[p + 2];
            var avail = payloadLen - 9;
            if (frameLen > avail) frameLen = avail;

            var items = frameLen / 6;
            var changed = false;
            for (var i = 0; i < items; i++)
            {
                var idOff = p + 9 + i * 6;
                var id = PacketParser.ReadUInt16BE(ctx.Buffer, idOff);
                uint v = id switch
                {
                    0x2 => _initialWindowSize,        // SETTINGS_INITIAL_WINDOW_SIZE
                    0x3 => _maxConcurrentStreams,     // SETTINGS_MAX_CONCURRENT_STREAMS
                    0x5 => _maxFrameSize,             // SETTINGS_MAX_FRAME_SIZE
                    _ => uint.MaxValue,               // 其余（含 0x1/0x4/0x6）不动
                };
                if (v == uint.MaxValue) continue;
                if (PacketParser.ReadUInt32BE(ctx.Buffer, idOff + 2) == v) continue;
                PacketParser.WriteUInt32BE(ctx.Buffer, idOff + 2, v);
                changed = true;
            }
            if (changed) ctx.MarkModified();
            return true;
        }
        catch
        {
            return true;                               // 异常 → 原样放行（铁律）
        }
    }
}
