using System.Collections.Concurrent;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Core.State;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D3：TCP timestamp 归一化（PRD 20.4.3）。
/// 出站：TSval 用 LifecycleKeeper 合成时钟（单调、回拨冻结、前跳钳制），
///       并记录 delta = newVal - oldVal；SYN 到达时删除旧 delta（连接重建重置）。
/// 入站：TSecr 按同连接 delta 回退（oldEcr - delta），保持 PAWS 窗口内相关性，
///       使入站时间戳看似源自被改写的出站流。
public sealed class TcpTimestampNormalizer : IPacketStage
{
    private readonly LifecycleKeeper _clock;
    private readonly ConcurrentDictionary<FlowKey, int> _delta = new();
    private readonly Metrics _metrics;

    public TcpTimestampNormalizer(Settings settings, Metrics metrics)
        : this(settings, metrics, null)
    {
    }

    /// clock 为 null 时按 Settings.TcpTimestamp 自建；宿主可注入已持久化的实例（clock.json 跨重启连续）。
    public TcpTimestampNormalizer(Settings settings, Metrics metrics, LifecycleKeeper? clock)
    {
        var f = settings.Features.TcpTimestamp;
        Enabled = f.Enabled;
        _clock = clock ?? new LifecycleKeeper(f.ClockHz, f.RandomStart, f.MaxForwardJumpMs);
        _metrics = metrics;
    }

    public string Name => "TcpTs";
    public bool Enabled { get; }

    public bool Process(PacketContext ctx)
    {
        try
        {
            if (!ctx.IsTcp) return true;
            if (!TcpOptions.TryFind(ctx, TcpOptions.KindTimestamp, out var optOffset, out var optLen)) return true;
            if (optLen != 10) return true;                              // TS 选项必须完整 10 字节
            if (optOffset + 10 > ctx.Length) return true;

            // 对称流键：同一连接两个方向必须得到同一个 key，否则入站查不到出站存的 delta。
            // 出站 (DstIp=服务端, SrcPort=客户端口, DstPort=服务端口)
            // 入站取 (SrcIp=服务端, DstPort=客户端口, SrcPort=服务端口) → 与出站同构。
            var key = ctx.Addr.Outbound
                ? new FlowKey(ctx.DstIp, ctx.SrcPort, ctx.DstPort, ctx.Proto)
                : new FlowKey(ctx.SrcIp, ctx.DstPort, ctx.SrcPort, ctx.Proto);

            if (ctx.Addr.Outbound)
            {
                if (ctx.TcpSyn && !ctx.TcpAck) _delta.TryRemove(key, out _);   // 新连接，重置 delta

                var oldVal = PacketParser.ReadUInt32BE(ctx.Buffer, optOffset + 2);   // TSval
                var newVal = _clock.NextTimestamp();
                if (newVal == oldVal) return true;                                  // 无需改写
                _delta[key] = unchecked((int)(newVal - oldVal));

                PacketParser.WriteUInt32BE(ctx.Buffer, optOffset + 2, newVal);
                ctx.MarkModified();
                _metrics.IncTs();
            }
            else
            {
                if (!_delta.TryGetValue(key, out var delta)) return true;           // 无出站基线，不动

                var oldEcr = PacketParser.ReadUInt32BE(ctx.Buffer, optOffset + 6);  // TSecr
                var newEcr = unchecked((uint)(oldEcr - delta));
                if (newEcr == oldEcr) return true;

                PacketParser.WriteUInt32BE(ctx.Buffer, optOffset + 6, newEcr);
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
