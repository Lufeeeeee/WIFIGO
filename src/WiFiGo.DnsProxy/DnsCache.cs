using System.Collections.Concurrent;

namespace WiFiGo.DnsProxy;

/// <summary>
/// DNS 缓存（PRD 20.5.2）。
/// 容量默认 8192，超出按 LRU 淘汰 1/4；NXDOMAIN 负缓存 60 s；
/// TryGet 惰性删除过期项；命中/未命中由调用方计数。
/// </summary>
public sealed class DnsCache
{
    /// <summary>负缓存（NXDOMAIN）时长。</summary>
    public static readonly TimeSpan NegativeTtl = TimeSpan.FromSeconds(60);

    private readonly ConcurrentDictionary<(string Name, ushort Type), Entry> _map = new();
    private readonly object _evictLock = new();
    private readonly int _capacity;

    public DnsCache(int capacity = 8192)
    {
        _capacity = capacity > 0 ? capacity : 8192;
    }

    /// <summary>当前条目数（含未惰性清理的过期项）。</summary>
    public int Count => _map.Count;

    /// <summary>
    /// 查缓存。命中且未过期 → true 并返回缓存的完整响应字节；
    /// 过期 → 惰性删除并返回 false。
    /// </summary>
    public bool TryGet(string name, ushort type, out ReadOnlyMemory<byte> response)
    {
        response = default;
        if (string.IsNullOrEmpty(name)) return false;

        var key = (name, type);
        if (!_map.TryGetValue(key, out Entry? entry)) return false;

        if (DateTimeOffset.UtcNow >= entry.ExpireAt)
        {
            // 惰性删除：仅当仍是同一实例时移除，避免误删并发 Put 的新条目
            _map.TryRemove(key, out _);
            return false;
        }

        entry.Touch();
        response = entry.Response;
        return true;
    }

    /// <summary>
    /// 写缓存。ttl ≤ 0 时：若响应为 NXDOMAIN 仍按负缓存 60 s 存入，否则不缓存。
    /// NXDOMAIN 响应的 ttl 一律钳制为 <see cref="NegativeTtl"/>。
    /// </summary>
    public void Put(string name, ushort type, ReadOnlyMemory<byte> response, TimeSpan ttl)
    {
        if (string.IsNullOrEmpty(name) || response.IsEmpty) return;

        bool isNx = IsNxDomain(response.Span);
        if (ttl <= TimeSpan.Zero)
        {
            if (!isNx) return;    // TTL=0 且非 NXDOMAIN → 不缓存
            ttl = NegativeTtl;
        }
        else if (isNx)
        {
            ttl = NegativeTtl;    // 负缓存固定 60 s
        }

        var entry = new Entry(response, DateTimeOffset.UtcNow.Add(ttl));
        _map[(name, type)] = entry;

        if (_map.Count > _capacity) EvictLruQuarter();
    }

    public void Clear() => _map.Clear();

    /// <summary>
    /// 提取响应报文中所有 RR 的最小 TTL（PRD「取响应中最小的 RR TTL」）。
    /// 适用于响应/查询混合场景；仅遍历 answer/authority/additional 三段。
    /// 返回 0 表示无记录或解析失败（调用方据此不缓存）。
    /// </summary>
    public static uint ExtractMinTtl(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 12) return 0;

        // RCODE != 0 时不取 TTL（负缓存走固定时长）
        byte rcode = (byte)(packet[3] & 0x0F);
        if (rcode != DnsMessage.RcodeNoError) return 0;

        // TC=1 截断响应不缓存
        if ((packet[2] & 0x02) != 0) return 0;

        ushort qd = ReadU16(packet, 4);
        ushort an = ReadU16(packet, 6);
        ushort ns = ReadU16(packet, 8);
        ushort ar = ReadU16(packet, 10);
        if (qd != 1) return 0;

        int off = 12;
        off = DnsMessage.SkipName(packet, off);
        if (off < 0) return 0;
        off += 4; // QTYPE + QCLASS
        if (off < 0 || off > packet.Length) return 0;

        uint minTtl = uint.MaxValue;
        int sections = an + ns + ar;
        for (int i = 0; i < sections; i++)
        {
            off = DnsMessage.SkipName(packet, off);
            if (off < 0 || off + 10 > packet.Length) break;

            ushort type = ReadU16(packet, off);
            ushort rdLen = ReadU16(packet, off + 8);

            // OPT（type 41）的 TTL 字段是 EDNS flags，不是真实 TTL，跳过
            if (type != DnsMessage.TypeOpt)
            {
                uint ttl = (uint)((packet[off + 4] << 24) | (packet[off + 5] << 16) |
                                  (packet[off + 6] << 8) | packet[off + 7]);
                if (ttl < minTtl) minTtl = ttl;
            }

            off += 10 + rdLen;
            if (off < 0 || off > packet.Length) break;
        }

        return minTtl == uint.MaxValue ? 0 : minTtl;
    }

    private static bool IsNxDomain(ReadOnlySpan<byte> response)
        => response.Length >= 4 && (response[3] & 0x0F) == DnsMessage.RcodeNxDomain;

    /// <summary>LRU 淘汰：按 LastAccess 升序淘汰最旧的 1/4 条目。</summary>
    private void EvictLruQuarter()
    {
        lock (_evictLock)
        {
            if (_map.Count <= _capacity) return;

            int toRemove = Math.Max(1, _map.Count / 4);
            foreach (var kv in _map.OrderBy(p => p.Value.LastAccessUtc).Take(toRemove))
            {
                // 仅移除仍指向该实例的键
                if (_map.TryGetValue(kv.Key, out Entry? cur) && ReferenceEquals(cur, kv.Value))
                    _map.TryRemove(kv.Key, out _);
            }
        }
    }

    private static ushort ReadU16(ReadOnlySpan<byte> b, int offset)
        => (ushort)((b[offset] << 8) | b[offset + 1]);

    private sealed class Entry
    {
        private long _lastAccessTicks;

        public Entry(ReadOnlyMemory<byte> response, DateTimeOffset expireAt)
        {
            Response = response;
            ExpireAt = expireAt;
            _lastAccessTicks = DateTime.UtcNow.Ticks;
        }

        public ReadOnlyMemory<byte> Response { get; }
        public DateTimeOffset ExpireAt { get; }

        public DateTime LastAccessUtc => new(Interlocked.Read(ref _lastAccessTicks), DateTimeKind.Utc);

        public void Touch() => Interlocked.Exchange(ref _lastAccessTicks, DateTime.UtcNow.Ticks);
    }
}