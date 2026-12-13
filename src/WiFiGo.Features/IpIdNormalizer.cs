using System.Collections.Concurrent;
using System.Threading;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D2：IPv4 IP ID 归一化（PRD 20.4.2）。
/// DF=1 且非分片 → Id=0；DF=0 或分片 → per-flow 递增（同一分片组用端点键保证同 ID）。
/// IPv6 无 ID 字段，不处理。
/// 淘汰：30 s 无访问删除；容量满（65536）时清最旧 1/4。
public sealed class IpIdNormalizer : IPacketStage
{
    private const int Capacity = 65536;
    private const long IdleMs = 30_000;

    private readonly ConcurrentDictionary<FlowKey, Entry> _counters = new();
    private readonly bool _zeroWhenDf;
    private readonly Metrics _metrics;
    private long _lastCleanup;
    private readonly object _cleanupLock = new();

    private struct Entry
    {
        public ushort Value;
        public long LastTick;
    }

    public IpIdNormalizer(Settings settings, Metrics metrics)
    {
        var f = settings.Features.IpId;
        Enabled = f.Enabled;
        _zeroWhenDf = f.ZeroWhenDf;
        _metrics = metrics;
    }

    public string Name => "IpId";
    public bool Enabled { get; }

    public bool Process(PacketContext ctx)
    {
        try
        {
            if (!ctx.IsIPv4) return true;

            var flagsOff = ctx.IpOffset + PacketParser.OFF_FLAGS_FRAG;
            var idOff = ctx.IpOffset + PacketParser.OFF_ID;
            if (flagsOff + 2 > ctx.Length || idOff + 2 > ctx.Length) return true;

            var flagsFrag = PacketParser.ReadUInt16BE(ctx.Buffer, flagsOff);
            var df = (flagsFrag & 0x4000) != 0;
            var fragOff = flagsFrag & 0x1FFF;

            // DF=1 且非分片 → 0（受 ZeroWhenDf 开关控制，默认 true）
            ushort newId = (df && fragOff == 0 && _zeroWhenDf) ? (ushort)0 : NextCounter(ctx);

            var cur = PacketParser.ReadUInt16BE(ctx.Buffer, idOff);
            if (cur == newId) return true;   // 已等于目标值，不标脏

            PacketParser.WriteUInt16BE(ctx.Buffer, idOff, newId);
            ctx.MarkModified();
            _metrics.IncIpId();
            return true;
        }
        catch
        {
            return true;   // 铁律：异常原样放行
        }
    }

    private ushort NextCounter(PacketContext ctx)
    {
        MaybeCleanup(Environment.TickCount64);

        // 分片包的 key 必须用 (srcIp,dstIp,proto)，否则同一分片组 ID 会不一致
        var key = ctx.IsFragment
            ? FlowKey.ByEndpoints(ctx.SrcIp, ctx.DstIp, ctx.Proto)
            : new FlowKey(ctx.DstIp, ctx.SrcPort, ctx.DstPort, ctx.Proto);

        // 修复：同一分片组的各片必须共享同一 ID（否则接收端无法重组，
        // 与上方注释及 PRD 20.11 测试矩阵「分片组 3 片 同 Id」矛盾）。
        // 分片命中时不递增，只刷新活动时间戳。
        if (ctx.IsFragment)
            return _counters.AddOrUpdate(key,
                    static _ => new Entry { Value = 1, LastTick = Environment.TickCount64 },
                    static (_, old) => new Entry { Value = old.Value, LastTick = Environment.TickCount64 })
                .Value;

        return _counters.AddOrUpdate(key,
                static _ => new Entry { Value = 1, LastTick = Environment.TickCount64 },
                static (_, old) => new Entry { Value = unchecked((ushort)(old.Value + 1)), LastTick = Environment.TickCount64 })
            .Value;
    }

    /// 冷路径维护（每 30 s 至多一次）：空闲淘汰 + 容量满清最旧 1/4。
    private void MaybeCleanup(long now)
    {
        if (now - Interlocked.Read(ref _lastCleanup) < IdleMs && _counters.Count < Capacity) return;

        lock (_cleanupLock)
        {
            now = Environment.TickCount64;
            if (now - Volatile.Read(ref _lastCleanup) < IdleMs && _counters.Count < Capacity) return;

            foreach (var kv in _counters)
                if (now - kv.Value.LastTick > IdleMs)
                    _counters.TryRemove(kv.Key, out _);

            if (_counters.Count >= Capacity)
            {
                // 仍然满 → 清最旧 1/4（冷路径，允许一次性分配）
                var arr = _counters.ToArray();
                Array.Sort(arr, static (a, b) => a.Value.LastTick.CompareTo(b.Value.LastTick));
                var n = Math.Max(1, arr.Length / 4);
                for (var i = 0; i < n && i < arr.Length; i++)
                    _counters.TryRemove(arr[i].Key, out _);
            }

            Volatile.Write(ref _lastCleanup, now);
        }
    }
}
