using System.Collections.Concurrent;

namespace WiFiGo.PacketEngine;

/// NAT 期望表（PRD 20.4.13 ProbeGuard / 20.6.2 SessionShaper 共用）。
/// 出站 SYN 登记 (serverIp, serverPort, clientPort)；入站 SYN 查表，未命中 = 探测。
public sealed class NatTable
{
    private const int Capacity = 65536;
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(30);

    private readonly ConcurrentDictionary<FlowKey, long> _map = new();
    private long _lastSweepTicks;

    /// 出站 SYN 登记期望。
    public void Register(PacketContext ctx)
    {
        // 出站：client=SrcIp:SrcPort → server=DstIp:DstPort
        // 存储键用 (serverIp, serverPort, clientPort)，便于入站反查
        var key = new FlowKey(ctx.DstIp, ctx.DstPort, ctx.SrcPort, ctx.Proto);
        _map[key] = DateTime.UtcNow.Ticks;
        MaybeSweep();
    }

    /// 入站 SYN 查询：是否存在对应出站期望。
    public bool HasInboundExpectation(PacketContext ctx)
    {
        // 入站：server=SrcIp:SrcPort → client=DstIp:DstPort
        var key = new FlowKey(ctx.SrcIp, ctx.SrcPort, ctx.DstPort, ctx.Proto);
        return _map.TryGetValue(key, out _);
    }

    public void Clear() => _map.Clear();

    public int Count => _map.Count;

    private void MaybeSweep()
    {
        var now = DateTime.UtcNow.Ticks;
        var last = Interlocked.Read(ref _lastSweepTicks);
        if (now - last < TimeSpan.FromSeconds(10).Ticks) return;
        Interlocked.Exchange(ref _lastSweepTicks, now);

        if (_map.Count < Capacity) return;

        var cutoff = now - IdleTimeout.Ticks;
        foreach (var kv in _map)
            if (kv.Value < cutoff)
                _map.TryRemove(kv.Key, out _);
    }
}