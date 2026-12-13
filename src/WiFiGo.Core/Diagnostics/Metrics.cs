using System.Collections.Concurrent;

namespace WiFiGo.Core.Diagnostics;

/// 运行时指标（PRD 20.2.3 / 20.9.4）。线程安全，零锁热路径用 Interlocked。
public sealed class Metrics
{
    // 包计数
    private long _packetsIn;
    private long _packetsOut;
    private long _packetsDropped;
    private long _packetsRewritten;

    // 归一化改写计数
    private long _ttlRewrites;
    private long _ipIdRewrites;
    private long _tsRewrites;
    private long _synRewrites;
    private long _httpRewrites;
    private long _tlsRewrites;
    private long _tlsSkips;
    private long _sniBlocked;
    private long _quicBlocked;
    private long _probeBlocked;

    // DNS 计数
    private long _dnsQueries;
    private long _dnsBlocked;
    private long _dnsCaptive;
    private long _dnsCacheHits;
    private long _dnsForwarded;

    // 会话 / 设备
    private int _sessions;
    private int _clients;
    private double _downKbps;
    private double _upKbps;

    // 字节计数（安全阀流量阈值 / metrics.json 用；Interlocked.Add 热路径安全）
    private long _bytesIn;
    private long _bytesOut;

    // 通用计数（自定义键）
    private readonly ConcurrentDictionary<string, long> _custom = new();

    public long PacketsIn => Interlocked.Read(ref _packetsIn);
    public long PacketsOut => Interlocked.Read(ref _packetsOut);
    public long PacketsDropped => Interlocked.Read(ref _packetsDropped);
    public long PacketsRewritten => Interlocked.Read(ref _packetsRewritten);
    public long TtlRewrites => Interlocked.Read(ref _ttlRewrites);
    public long IpIdRewrites => Interlocked.Read(ref _ipIdRewrites);
    public long TsRewrites => Interlocked.Read(ref _tsRewrites);
    public long SynRewrites => Interlocked.Read(ref _synRewrites);
    public long HttpRewrites => Interlocked.Read(ref _httpRewrites);
    public long TlsRewrites => Interlocked.Read(ref _tlsRewrites);
    public long TlsSkips => Interlocked.Read(ref _tlsSkips);
    public long SniBlocked => Interlocked.Read(ref _sniBlocked);
    public long QuicBlocked => Interlocked.Read(ref _quicBlocked);
    public long ProbeBlocked => Interlocked.Read(ref _probeBlocked);
    public long DnsQueries => Interlocked.Read(ref _dnsQueries);
    public long DnsBlocked => Interlocked.Read(ref _dnsBlocked);
    public long DnsCaptive => Interlocked.Read(ref _dnsCaptive);
    public long DnsCacheHits => Interlocked.Read(ref _dnsCacheHits);
    public long DnsForwarded => Interlocked.Read(ref _dnsForwarded);
    public int Sessions => Volatile.Read(ref _sessions);
    public int Clients => Volatile.Read(ref _clients);
    public double DownKbps => Volatile.Read(ref _downKbps);
    public double UpKbps => Volatile.Read(ref _upKbps);

    public void IncPacketIn() => Interlocked.Increment(ref _packetsIn);
    public void IncPacketOut() => Interlocked.Increment(ref _packetsOut);
    public void IncDropped() => Interlocked.Increment(ref _packetsDropped);
    public void IncRewritten() => Interlocked.Increment(ref _packetsRewritten);
    public void IncTtl() => Interlocked.Increment(ref _ttlRewrites);
    public void IncIpId() => Interlocked.Increment(ref _ipIdRewrites);
    public void IncTs() => Interlocked.Increment(ref _tsRewrites);
    public void IncSyn() => Interlocked.Increment(ref _synRewrites);
    public void IncHttp() => Interlocked.Increment(ref _httpRewrites);
    public void IncTls() => Interlocked.Increment(ref _tlsRewrites);
    public void IncTlsSkip() => Interlocked.Increment(ref _tlsSkips);
    public void IncSniBlocked() => Interlocked.Increment(ref _sniBlocked);
    public void IncQuicBlocked() => Interlocked.Increment(ref _quicBlocked);
    public void IncProbeBlocked() => Interlocked.Increment(ref _probeBlocked);
    public void IncDnsQueries() => Interlocked.Increment(ref _dnsQueries);
    public void IncDnsBlocked() => Interlocked.Increment(ref _dnsBlocked);
    public void IncDnsCaptive() => Interlocked.Increment(ref _dnsCaptive);
    public void IncDnsCacheHit() => Interlocked.Increment(ref _dnsCacheHits);
    public void IncDnsForwarded() => Interlocked.Increment(ref _dnsForwarded);

    public void SetSessions(int v) => Volatile.Write(ref _sessions, v);
    public void SetClients(int v) => Volatile.Write(ref _clients, v);
    public void SetRates(double down, double up)
    {
        Volatile.Write(ref _downKbps, down);
        Volatile.Write(ref _upKbps, up);
    }

    public long BytesIn => Interlocked.Read(ref _bytesIn);
    public long BytesOut => Interlocked.Read(ref _bytesOut);
    public long TotalBytes => BytesIn + BytesOut;
    public void AddBytesIn(long delta) => Interlocked.Add(ref _bytesIn, delta);
    public void AddBytesOut(long delta) => Interlocked.Add(ref _bytesOut, delta);

    /// metrics.json 快照（PRD 20.9.4，每 5 s 覆写）。
    /// tlsFailed / fuseOpen 由装配层从 TlsFuse 观测值传入（Core 不依赖 Features）。
    public string ToJson(string state, string phase, long tlsFailed = 0, int fuseOpen = 0)
    {
        var ts = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'");
        var sb = new System.Text.StringBuilder(512);
        sb.Append('{')
          .Append("\"ts\":\"").Append(ts).Append("\",")
          .Append("\"state\":\"").Append(state).Append("\",")
          .Append("\"phase\":\"").Append(phase).Append("\",")
          .Append("\"sessions\":").Append(Sessions).Append(',')
          .Append("\"clients\":").Append(Clients).Append(',')
          .Append("\"downKbps\":").Append(DownKbps.ToString("F1", System.Globalization.CultureInfo.InvariantCulture)).Append(',')
          .Append("\"upKbps\":").Append(UpKbps.ToString("F1", System.Globalization.CultureInfo.InvariantCulture)).Append(',')
          .Append("\"packets\":{\"in\":").Append(PacketsIn)
          .Append(",\"out\":").Append(PacketsOut)
          .Append(",\"dropped\":").Append(PacketsDropped)
          .Append(",\"rewritten\":").Append(PacketsRewritten).Append("},")
          .Append("\"dns\":{\"queries\":").Append(DnsQueries)
          .Append(",\"blocked\":").Append(DnsBlocked)
          .Append(",\"captive\":").Append(DnsCaptive)
          .Append(",\"cacheHits\":").Append(DnsCacheHits).Append("},")
          .Append("\"tls\":{\"rewritten\":").Append(TlsRewrites)
          .Append(",\"skipped\":").Append(TlsSkips)
          .Append(",\"failed\":").Append(tlsFailed)
          .Append(",\"fuseOpen\":").Append(fuseOpen != 0 ? 1 : 0).Append('}')
          .Append('}');
        return sb.ToString();
    }

    /// 自定义计数（键不存在时从 0 开始）。
    public void Increment(string key, long amount = 1) =>
        _custom.AddOrUpdate(key, amount, (_, old) => old + amount);

    public long Get(string key) => _custom.TryGetValue(key, out var v) ? v : 0;

    public IReadOnlyDictionary<string, long> Snapshot() =>
        _custom.ToDictionary(kv => kv.Key, kv => kv.Value);

    public void Reset()
    {
        Interlocked.Exchange(ref _packetsIn, 0);
        Interlocked.Exchange(ref _packetsOut, 0);
        Interlocked.Exchange(ref _packetsDropped, 0);
        Interlocked.Exchange(ref _packetsRewritten, 0);
        _custom.Clear();
    }
}