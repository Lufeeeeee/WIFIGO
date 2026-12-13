using System.Collections.Concurrent;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D13 配套：TLS 熔断器（PRD 20.4.8 / FR-14 第 6 条）。
/// 同一 SNI 连续 FuseThreshold 次改写失败 → 熔断 FuseMinutes（默认 24 h），
/// 熔断期间该域名停止 TLS 改写、原样放行。熔断优先级高于 profile 一致性（铁律）。
///
/// 失败判定（PRD）：改写后 5 s 内该流收到 RST，或 10 s 内无任何后续包。
/// 实现：OnRewrite 登记 pending 流（10 s 生命周期），Observe 对同流后续包判定：
///   RST → RecordFailure；其他包 → RecordSuccess；10 s 无包 → 惰性清扫记 Failure。
/// 半开探测：熔断到期后状态转 HalfOpen，放行下一次改写作为探测；
///   探测成功 → RecordSuccess 关闭熔断；探测失败 → 重新熔断。
public sealed class TlsFuse
{
    private static readonly long PendingTimeoutTicks = TimeSpan.FromSeconds(10).Ticks;
    private static readonly long SweepIntervalTicks = TimeSpan.FromSeconds(1).Ticks;

    private readonly int _threshold;
    private readonly long _fuseTicks;

    // SNI（区分空 SNI，键 ""）→ 熔断状态。仅握手路径访问，量小，用锁保护状态机。
    private readonly object _gate = new();
    private readonly Dictionary<string, Entry> _bySni = new(StringComparer.Ordinal);
    private Snapshot _snapshot = Snapshot.Empty;

    // 已改写流：FlowKey(serverIp, serverPort, clientPort, tcp) → (登记 ticks, SNI)。
    private readonly ConcurrentDictionary<FlowKey, PendingFlow> _pending = new();
    private long _lastSweepTicks;

    private struct Entry
    {
        public int FailCount;
        public long OpenedUntilTicks;   // Open 状态的有效截止
        public bool HalfOpen;           // 到期后允许一次探测
    }

    private readonly struct PendingFlow
    {
        public readonly long Ticks;
        public readonly string? Sni;
        public PendingFlow(long ticks, string? sni) { Ticks = ticks; Sni = sni; }
    }

    /// 快照：供热路径 IsOpen(span) 零分配扫描与 UI Opened 读取。
    private sealed class Snapshot
    {
        public static readonly Snapshot Empty = new([], [], []);
        public readonly string[] Snis;
        public readonly long[] UntilTicks;
        public readonly bool[] HalfOpen;
        public Snapshot(string[] snis, long[] until, bool[] halfOpen)
        {
            Snis = snis; UntilTicks = until; HalfOpen = halfOpen;
        }
    }

    public TlsFuse(int threshold, int fuseMinutes)
    {
        _threshold = threshold > 0 ? threshold : 3;
        _fuseTicks = TimeSpan.FromMinutes(fuseMinutes > 0 ? fuseMinutes : 1440).Ticks;
    }

    /// PRD 签名：按 SNI 查询熔断状态。
    public bool IsOpen(string? sni)
    {
        var snap = Volatile.Read(ref _snapshot);
        if (snap.Snis.Length == 0) return false;
        var key = sni ?? "";
        var now = DateTime.UtcNow.Ticks;
        var changed = false;
        for (var i = 0; i < snap.Snis.Length; i++)
        {
            if (!SniEquals(snap.Snis[i], key)) continue;
            if (snap.HalfOpen[i]) return false;                       // 半开：放行探测
            if (snap.UntilTicks[i] > now) return true;                // 熔断中
            changed = true;                                           // 到期 → 转 HalfOpen
        }
        if (changed) EnterHalfOpenExpired();
        return false;
    }

    /// 失败总次数（metrics.json tls.failed，PRD 20.9.4）。
    private long _failTotal;
    public long FailureCount => Interlocked.Read(ref _failTotal);

    /// 当前处于熔断中的 SNI 数（半开探测不计；metrics.json tls.fuseOpen）。
    public int OpenCount
    {
        get
        {
            var snap = Volatile.Read(ref _snapshot);
            var now = DateTime.UtcNow.Ticks;
            var n = 0;
            for (var i = 0; i < snap.Snis.Length; i++)
                if (!snap.HalfOpen[i] && snap.UntilTicks[i] > now) n++;
            return n;
        }
    }

    /// 热路径零分配版本：扫描快照（开启项极少，线性扫描）。
    public bool IsOpen(ReadOnlySpan<byte> sni)
    {
        var snap = Volatile.Read(ref _snapshot);
        if (snap.Snis.Length == 0) return false;

        var now = DateTime.UtcNow.Ticks;
        var changed = false;
        for (var i = 0; i < snap.Snis.Length; i++)
        {
            if (!SniEquals(snap.Snis[i], sni)) continue;
            if (snap.HalfOpen[i]) return false;                       // 半开：放行探测
            if (snap.UntilTicks[i] > now) return true;                // 熔断中
            changed = true;                                           // 到期 → 转 HalfOpen
        }
        if (changed) EnterHalfOpenExpired();
        return false;
    }

    /// 记录一次失败：连续 _threshold 次 → 熔断 _fuseTicks。
    public void RecordFailure(string? sni)
    {
        Interlocked.Increment(ref _failTotal);
        var key = sni ?? "";
        lock (_gate)
        {
            if (!_bySni.TryGetValue(key, out var e))
            {
                e = default;
                _bySni[key] = e;
            }
            if (e.HalfOpen)
            {
                // 半开探测失败 → 立即重新熔断。
                e.HalfOpen = false;
                e.OpenedUntilTicks = DateTime.UtcNow.Ticks + _fuseTicks;
            }
            else
            {
                e.FailCount++;
                if (e.FailCount >= _threshold)
                {
                    e.FailCount = 0;
                    e.OpenedUntilTicks = DateTime.UtcNow.Ticks + _fuseTicks;
                }
            }
            _bySni[key] = e;
            RebuildSnapshot();
        }
    }

    /// 记录一次成功：清零失败计数；若处于熔断/半开 → 关闭熔断。
    public void RecordSuccess(string? sni)
    {
        var key = sni ?? "";
        lock (_gate)
        {
            if (!_bySni.TryGetValue(key, out var e)) return;
            _bySni.Remove(key);
            RebuildSnapshot();
        }
    }

    /// UI / 测试：当前开启（含 HalfOpen）的熔断列表。
    public IReadOnlyList<(string Sni, DateTimeOffset Until)> Opened
    {
        get
        {
            var snap = Volatile.Read(ref _snapshot);
            var now = DateTime.UtcNow;
            var list = new List<(string, DateTimeOffset)>(snap.Snis.Length);
            for (var i = 0; i < snap.Snis.Length; i++)
            {
                var until = snap.HalfOpen[i]
                    ? now // HalfOpen 已到期，展示为当前时刻
                    : new DateTime(snap.UntilTicks[i], DateTimeKind.Utc);
                list.Add((snap.Snis[i], until));
            }
            return list;
        }
    }

    /// TlsHelloNormalizer 改写成功后调用：登记待观测流。
    public void OnRewrite(PacketContext ctx, string? sni)
    {
        // 出站方向：server = DstIp:DstPort，client = SrcPort。
        // 入站/后续出站包在 Observe 中用同一键反查（server 端点不变）。
        var key = new FlowKey(ctx.DstIp, ctx.DstPort, ctx.SrcPort, ctx.Proto);
        _pending[key] = new PendingFlow(DateTime.UtcNow.Ticks, sni);
    }

    /// 每包调用（TlsHelloNormalizer.Process 开头）：
    /// 匹配 pending 流 → RST 记失败 / 其他包记成功；超过 10 s 无包 → 清扫记失败。
    public void Observe(PacketContext ctx)
    {
        if (_pending.IsEmpty) return;

        var now = DateTime.UtcNow.Ticks;

        // 惰性清扫（≤1 次/秒）：10 s 无后续包 → 失败。
        var last = Interlocked.Read(ref _lastSweepTicks);
        if (now - last >= SweepIntervalTicks)
        {
            Interlocked.Exchange(ref _lastSweepTicks, now);
            foreach (var kv in _pending)
                if (now - kv.Value.Ticks >= PendingTimeoutTicks)
                {
                    if (_pending.TryRemove(kv.Key, out var stale))
                        RecordFailure(stale.Sni);
                }
        }

        if (!ctx.IsTcp) return;

        // 统一键：server 端点 + client 端口（与 OnRewrite 一致，双向同键）。
        uint serverIp; ushort serverPort, clientPort;
        if (ctx.Addr.Outbound)
        {
            serverIp = ctx.DstIp; serverPort = ctx.DstPort; clientPort = ctx.SrcPort;
        }
        else
        {
            serverIp = ctx.SrcIp; serverPort = ctx.SrcPort; clientPort = ctx.DstPort;
        }
        var key = new FlowKey(serverIp, serverPort, clientPort, ctx.Proto);
        if (!_pending.TryGetValue(key, out var flow)) return;

        if (ctx.TcpRst)
        {
            if (_pending.TryRemove(key, out _)) RecordFailure(flow.Sni);
        }
        else
        {
            // 流上出现任何非 RST 后续包 → 视为握手续流成功。
            if (_pending.TryRemove(key, out _)) RecordSuccess(flow.Sni);
        }
    }

    public int PendingCount => _pending.Count;

    private void EnterHalfOpenExpired()
    {
        lock (_gate)
        {
            var now = DateTime.UtcNow.Ticks;
            var changed = false;
            foreach (var kv in _bySni)
            {
                if (!kv.Value.HalfOpen && kv.Value.OpenedUntilTicks <= now)
                {
                    var e = kv.Value;
                    e.HalfOpen = true;
                    _bySni[kv.Key] = e;
                    changed = true;
                }
            }
            if (changed) RebuildSnapshot();
        }
    }

    private void RebuildSnapshot()
    {
        var now = DateTime.UtcNow.Ticks;
        var snis = new List<string>(_bySni.Count);
        var until = new List<long>(_bySni.Count);
        var half = new List<bool>(_bySni.Count);
        foreach (var kv in _bySni)
        {
            // 已过期且未转 HalfOpen 的直接丢弃。
            if (!kv.Value.HalfOpen && kv.Value.OpenedUntilTicks <= now) continue;
            snis.Add(kv.Key);
            until.Add(kv.Value.OpenedUntilTicks);
            half.Add(kv.Value.HalfOpen);
        }
        Volatile.Write(ref _snapshot,
            new Snapshot(snis.ToArray(), until.ToArray(), half.ToArray()));
    }

    /// ASCII 大小写不敏感比较（string × byte span）。
    private static bool SniEquals(string a, ReadOnlySpan<byte> b)
    {
        if (a.Length != b.Length) return false;
        for (var i = 0; i < a.Length; i++)
        {
            var ca = a[i];
            var cb = b[i];
            if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
            if (cb >= (byte)'A' && cb <= (byte)'Z') cb += 32;
            if (ca != (char)cb) return false;
        }
        return true;
    }

    /// ASCII 大小写不敏感比较（string × string）。
    private static bool SniEquals(string a, string b)
    {
        if (a.Length != b.Length) return false;
        for (var i = 0; i < a.Length; i++)
        {
            var ca = a[i];
            var cb = b[i];
            if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
            if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
            if (ca != cb) return false;
        }
        return true;
    }
}
