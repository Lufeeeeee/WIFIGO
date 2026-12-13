using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D13：TLS ClientHello 归一化（PRD 20.4.8 / FR-14）。
/// 只重排 cipher suite / extension / supported_groups 顺序，长度严格不变。
/// 任何解析失败 / 越界 / 异常 → 原样放行（return true），绝不丢包。
public sealed class TlsHelloNormalizer : IPacketStage
{
    // 模板顺序（PRD FR-14 参考模板，Chrome 131 / Windows 11 实测顺序）。
    private static readonly ushort[] CipherTemplate =
    [
        0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030,
        0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
    ];

    private static readonly ushort[] ExtTemplate =
    [
        0x0000, 0x0017, 0x000D, 0x0010, 0x000B, 0x0023, 0x0012,
        0x0005, 0x002B, 0x002D, 0x0033, 0x001B, 0x000A,
    ];

    private static readonly ushort[] GroupTemplate = [0x11EC, 0x001D, 0x0017, 0x0018];

    private const ushort ExtPsk = 0x0029;
    private const ushort ExtEarlyData = 0x002A;
    private const ushort ExtSupportedGroups = 0x000A;

    // 栈缓冲上限（PRD：置换写回 ≤1440 字节）。
    private const int ExtBufCap = 1440;
    private const int CipherBufCap = 512;   // 256 项 × 2B
    private const int GroupBufCap = 256;    // 128 项 × 2B
    private const int MaxExtensions = 32;   // PRD：扩展解析上限 32 项

    private readonly Settings _settings;
    private readonly Metrics _metrics;
    private readonly string _mode;
    private readonly string[] _whitelist;
    private readonly string[] _passthrough;
    private readonly TlsFuse _fuse;

    public TlsHelloNormalizer(Settings settings, Metrics metrics)
    {
        _settings = settings;
        _metrics = metrics;
        var tls = settings.Features.Tls;
        _mode = tls.Mode ?? "off";
        _whitelist = tls.WhitelistDomains ?? [];
        _passthrough = tls.PassthroughDomains ?? [];
        _fuse = new TlsFuse(tls.FuseThreshold, tls.FuseMinutes);
    }

    /// 熔断器（供 UI / 装配层读取开启状态与观测）。
    public TlsFuse Fuse => _fuse;

    public string Name => "Tls";
    public bool Enabled => _settings.Features.Tls.Enabled && _mode != "off";

    public bool Process(PacketContext ctx)
    {
        try
        {
            // 熔断观测：跟踪已改写流的 RST / 后续包 / 10 s 超时（PRD 20.4.8 失败判定）。
            _fuse.Observe(ctx);

            if (ctx.NoTlsRewrite) return true;                 // SniPolicy allow 命中（管线 10 → 11）
            if (!ctx.IsTcp || ctx.DstPort != 443) return true;
            if (!TlsHelper.TryLocateClientHello(ctx, out var hs, out var hsLen)) return true;

            var tls = ctx.Buffer.AsSpan(hs, hsLen);

            // 会话复用 / 0-RTT：跳过（PRD 跳过条件）。
            if (TlsHelper.HasExtension(tls, ExtPsk) || TlsHelper.HasExtension(tls, ExtEarlyData))
                return true;

            // SNI（可能为 null：ECH / 无 SNI）。
            ReadOnlySpan<byte> sni = default;
            var hasSni = TlsHelper.TryExtractSni(tls, out var sniOff, out var sniLen);
            if (hasSni) sni = tls.Slice(sniOff, sniLen);

            if (MatchesAny(sni, _passthrough)) return true;
            if (_mode == "whitelist")
            {
                if (!hasSni || !MatchesAny(sni, _whitelist)) return true;
            }

            if (_fuse.IsOpen(sni))
            {
                _metrics.IncTlsSkip();
                return true;
            }

            if (!TryRewrite(tls, out _))
            {
                _metrics.IncTlsSkip();
                return true;                                    // 半失败 → 整包不改
            }

            ctx.MarkModified();
            _metrics.IncTls();

            // 登记熔断观测（字符串分配只发生在实际改写时，每连接至多一次）。
            _fuse.OnRewrite(ctx, hasSni ? System.Text.Encoding.UTF8.GetString(sni) : null);
            return true;
        }
        catch
        {
            return true;                                        // 异常 → 原样放行（铁律）
        }
    }

    /// 三处重排：cipher suites / extensions / supported_groups，长度严格不变。
    /// 任何一步失败 → 整包不改（写回前全部在栈缓冲完成）。
    private static bool TryRewrite(Span<byte> tls, out int errCode)
    {
        errCode = 0;

        // 握手消息 = 1B type + 3B length + body；body 从偏移 4 开始。
        if (tls.Length < 4 + 2 + 32 + 1 + 2 + 2) { errCode = 1; return false; }

        var p = 4 + 2 + 32;                                     // handshake 头 + version + random

        // session id
        var sidLen = tls[p];
        if (sidLen > 32) { errCode = 1; return false; }
        p += 1 + sidLen;
        if (p + 2 > tls.Length) { errCode = 1; return false; }

        // cipher suites（每项 2 字节，csLen 必须为偶数）
        var csLen = (ushort)((tls[p] << 8) | tls[p + 1]);
        if ((csLen & 1) != 0) { errCode = 1; return false; }
        var csStart = p + 2;
        p = csStart + csLen;
        if (p + 1 > tls.Length) { errCode = 1; return false; }

        // compression methods
        var compLen = tls[p];
        p += 1 + compLen;
        if (p + 2 > tls.Length) { errCode = 1; return false; }

        // extensions
        var extLen = (ushort)((tls[p] << 8) | tls[p + 1]);
        var extStart = p + 2;
        if (extStart + extLen > tls.Length) { errCode = 1; return false; }

        // ---- 1) cipher suites 重排（定长 2B 项）----
        if (csLen > 0 && !RewriteUniformUnits(tls.Slice(csStart, csLen), CipherTemplate, CipherBufCap, out errCode))
            return false;

        // ---- 2) extensions 解析（上限 32 项）----
        Span<ushort> extTypes = stackalloc ushort[MaxExtensions];
        Span<int> extOffsets = stackalloc int[MaxExtensions];
        Span<ushort> extLens = stackalloc ushort[MaxExtensions];
        var extCount = 0;
        {
            var q = extStart;
            var end = extStart + extLen;
            while (q < end)
            {
                if (q + 4 > end) { errCode = 1; return false; }
                if (extCount >= MaxExtensions) { errCode = 4; return false; }
                var type = (ushort)((tls[q] << 8) | tls[q + 1]);
                var len = (ushort)((tls[q + 2] << 8) | tls[q + 3]);
                q += 4;
                if (q + len > end) { errCode = 1; return false; }
                extTypes[extCount] = type;
                extOffsets[extCount] = q;
                extLens[extCount] = len;
                extCount++;
                q += len;
            }
        }
        if (extCount == 0) { errCode = 4; return false; }
        if (extLen > ExtBufCap) { errCode = 2; return false; }

        // ---- 3) supported_groups(0x000a) 内部重排 ----
        // 必须在 extensions 整体置换之前做：置换后 extOffsets 全部失效。
        for (var i = 0; i < extCount; i++)
        {
            if (extTypes[i] != ExtSupportedGroups) continue;
            var payloadOff = extOffsets[i];
            var payloadLen = extLens[i];
            if (payloadLen < 2) { errCode = 1; return false; }
            // payload = listLen(2B) + N × 2B；只重排列表项，列表头不动。
            var listLen = (ushort)((tls[payloadOff] << 8) | tls[payloadOff + 1]);
            if (listLen + 2 != payloadLen || (listLen & 1) != 0) { errCode = 1; return false; }
            if (listLen > 0 && !RewriteUniformUnits(tls.Slice(payloadOff + 2, listLen), GroupTemplate, GroupBufCap, out errCode))
                return false;
            break;
        }

        // ---- 4) extensions 按模板顺序置换（变长项，最后写回）----
        if (!PermuteExtensions(tls, extTypes, extOffsets, extLens, extCount,
                extStart, extLen, ExtTemplate, out errCode))
            return false;

        // ---- 5) 校验：extLen 不变、总长不变 ----
        var checkLen = (ushort)((tls[p] << 8) | tls[p + 1]);
        if (checkLen != extLen || extStart + extLen > tls.Length) { errCode = 3; return false; }
        return true;
    }

    /// 定长 2B 项重排（cipher suites / supported_groups）：
    /// 模板顺序优先，模板未命中的项按原序追加末尾；集合不变、长度不变。
    private static bool RewriteUniformUnits(Span<byte> units, ushort[] template, int bufCap, out int errCode)
    {
        errCode = 0;
        var count = units.Length >> 1;
        if (count == 0) return true;
        if (units.Length > bufCap) { errCode = 2; return false; }

        Span<ushort> values = stackalloc ushort[count];
        for (var i = 0; i < count; i++)
            values[i] = (ushort)((units[i * 2] << 8) | units[i * 2 + 1]);

        Span<int> order = stackalloc int[count];
        var n = BuildOrder(values, count, template, order);

        Span<byte> tmp = stackalloc byte[count * 2];
        for (var i = 0; i < n; i++)
        {
            tmp[i * 2] = (byte)(values[order[i]] >> 8);
            tmp[i * 2 + 1] = (byte)values[order[i]];
        }
        tmp.CopyTo(units);
        return true;
    }

    /// 变长项（extensions）置换：按模板顺序把各项字节拷入栈缓冲，再整体写回 extStart。
    /// 写回长度 = 各项长度之和 = extLen，总长不变。
    private static bool PermuteExtensions(
        Span<byte> tls, Span<ushort> types, Span<int> offsets, Span<ushort> lens, int count,
        int extStart, int extLen, ushort[] template, out int errCode)
    {
        errCode = 0;
        Span<int> order = stackalloc int[count];
        var n = BuildOrder(types, count, template, order);
        if (n != count) { errCode = 3; return false; }        // 置换必须覆盖全部项

        // offsets/lens 指向扩展数据区（不含 4B type/len 头）；
        // 置换必须整项搬移（头 + 数据），否则 type/len 与数据错位。
        var total = 4 * count;
        for (var i = 0; i < count; i++) total += lens[i];
        if (total != extLen || total > ExtBufCap) { errCode = 3; return false; }

        Span<byte> tmp = stackalloc byte[total];
        var w = 0;
        for (var i = 0; i < n; i++)
        {
            var idx = order[i];
            tls.Slice(offsets[idx] - 4, lens[idx] + 4).CopyTo(tmp.Slice(w));
            w += lens[idx] + 4;
        }
        tmp.CopyTo(tls.Slice(extStart, total));
        return true;
    }

    /// 模板顺序索引序列：模板命中的按模板序在前，未命中的按原序追加末尾。
    private static int BuildOrder(Span<ushort> values, int count, ushort[] template, Span<int> order)
    {
        Span<bool> used = stackalloc bool[count];
        var n = 0;
        for (var t = 0; t < template.Length; t++)
        {
            for (var i = 0; i < count; i++)
            {
                if (used[i] || values[i] != template[t]) continue;
                used[i] = true;
                order[n++] = i;
                break;
            }
        }
        for (var i = 0; i < count; i++)
            if (!used[i]) order[n++] = i;
        return n;
    }

    private static bool MatchesAny(ReadOnlySpan<byte> sni, string[] domains)
    {
        if (sni.Length == 0) return false;
        for (var i = 0; i < domains.Length; i++)
            if (DomainEquals(sni, domains[i])) return true;
        return false;
    }

    private static bool DomainEquals(ReadOnlySpan<byte> sni, string domain)
    {
        if (domain.Length != sni.Length) return false;
        for (var i = 0; i < domain.Length; i++)
        {
            var a = sni[i];
            var b = (byte)domain[i];
            if (a >= 'A' && a <= 'Z') a |= 0x20;
            if (b >= 'A' && b <= 'Z') b |= 0x20;
            if (a != b) return false;
        }
        return true;
    }
}

/// TLS ClientHello 共享解析助手（PRD 20.4.8 / 20.4.9 复用，禁止二次解析）。
/// 所有方法零分配；入参 hs 为握手消息 span（1B type + 3B length + body），
/// 即 TlsHelper.TryLocateClientHello 输出的 [start, start+len)。
public static class TlsHelper
{
    private const byte HandshakeTypeClientHello = 0x01;
    private const ushort ExtServerName = 0x0000;

    /// 定位 ClientHello（只算偏移，不复制）。失败 → 调用方原样放行。
    /// 注意：PacketParser 的 PayloadOffset 是 L4 段起点（含 TCP 头），
    /// TLS 记录起点 = L4Offset + dataOffset*4（TCP 载荷处）。
    public static bool TryLocateClientHello(PacketContext ctx, out int start, out int len)
    {
        start = len = 0;
        if (!ctx.IsTcp || ctx.DstPort != 443) return false;
        var dataOff = (ctx.Buffer[ctx.L4Offset + PacketParser.OFF_TCP_DATAOFF] >> 4) * 4;
        var p = ctx.L4Offset + dataOff;                           // TLS 记录 = TCP 载荷起点
        var l4End = ctx.L4Offset + ctx.PayloadLength;             // PayloadLength 含 TCP 头
        if (p + 5 > l4End) return false;
        if (ctx.Buffer[p] != 0x16) return false;                  // ContentType = Handshake
        if (ctx.Buffer[p + 1] != 0x03) return false;              // TLS
        if (ctx.Buffer[p + 5] != HandshakeTypeClientHello) return false; // HandshakeType = ClientHello
        var recLen = PacketParser.ReadUInt16BE(ctx.Buffer, p + 3);
        if (p + 5 + recLen > l4End) return false;                 // 跨包，放弃
        start = p + 5;
        len = recLen;
        return len >= 4;
    }

    /// 提取 SNI（server_name 扩展内第一个 host_name 条目）。
    /// offset/length 相对 hs span。无 SNI / ECH → false。
    public static bool TryExtractSni(ReadOnlySpan<byte> hs, out int offset, out int length)
    {
        offset = length = 0;
        if (!TryParseExtensions(hs, out var q, out var end)) return false;
        while (q < end)
        {
            if (q + 4 > end) return false;
            var type = (ushort)((hs[q] << 8) | hs[q + 1]);
            var len = (ushort)((hs[q + 2] << 8) | hs[q + 3]);
            q += 4;
            if (q + len > end) return false;
            if (type == ExtServerName && len >= 5)
            {
                // payload = server_name_list(2B) + N × (type:1B, len:2B, name)
                var payloadEnd = q + len;
                var r = q + 2;                                  // 跳过 list 长度头
                while (r + 3 <= payloadEnd)
                {
                    var nameType = hs[r];
                    var nameLen = (ushort)((hs[r + 1] << 8) | hs[r + 2]);
                    r += 3;
                    if (nameType == 0x00 && r + nameLen <= payloadEnd)
                    {
                        offset = r;
                        length = nameLen;
                        return true;
                    }
                    r += nameLen;
                }
            }
            q += len;
        }
        return false;
    }

    /// 是否包含指定扩展类型。
    public static bool HasExtension(ReadOnlySpan<byte> hs, ushort extType)
    {
        if (!TryParseExtensions(hs, out var q, out var end)) return false;
        while (q < end)
        {
            if (q + 4 > end) return false;
            var type = (ushort)((hs[q] << 8) | hs[q + 1]);
            var len = (ushort)((hs[q + 2] << 8) | hs[q + 3]);
            q += 4;
            if (q + len > end) return false;
            if (type == extType) return true;
            q += len;
        }
        return false;
    }

    /// 解析 ClientHello 头部到扩展列表起点。返回 (扩展区起点, 扩展区终点)，均相对 hs。
    private static bool TryParseExtensions(ReadOnlySpan<byte> hs, out int extStart, out int extEnd)
    {
        extStart = extEnd = 0;
        // 握手头 4B + version 2B + random 32B + sidLen 1B + csLen 2B + compLen 1B + extLen 2B
        if (hs.Length < 4 + 2 + 32 + 1 + 2 + 1 + 2) return false;
        if (hs[0] != HandshakeTypeClientHello) return false;

        var p = 4 + 2 + 32;
        var sidLen = hs[p];
        if (sidLen > 32) return false;
        p += 1 + sidLen;
        if (p + 2 > hs.Length) return false;
        var csLen = (ushort)((hs[p] << 8) | hs[p + 1]);
        if ((csLen & 1) != 0 || p + 2 + csLen > hs.Length) return false;
        p = p + 2 + csLen;
        if (p + 1 > hs.Length) return false;
        var compLen = hs[p];
        p += 1 + compLen;
        if (p + 2 > hs.Length) return false;
        var extLen = (ushort)((hs[p] << 8) | hs[p + 1]);
        extStart = p + 2;
        if (extStart + extLen > hs.Length) return false;
        extEnd = extStart + extLen;
        return true;
    }
}
