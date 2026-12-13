using System.Text;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D7（PRD 编号 D5）：明文 HTTP 头归一化（PRD 20.4.7）。
/// 触发：出站 && TCP && DstPort==80 && 载荷以 HTTP 方法 + 空格开头。
/// 仅替换 User-Agent / Accept-Language，严格等长：
///   新值 < 旧值 → 尾部补 0x20（HTTP 允许 OWS）；
///   新值 = 旧值 → 直接覆盖；
///   新值 > 旧值 → 该头放弃（绝不允许改变包长，Content-Length / 分块编码因此永远有效）。
/// 载荷内无 \r\n\r\n（头不完整）→ 跳过，不缓存跨包。HTTPS（443）不处理。
public sealed class HttpHeaderNormalizer : IPacketStage
{
    private readonly byte[] _userAgent;
    private readonly byte[] _acceptLanguage;
    private readonly int _maxInspect;
    private readonly Metrics _metrics;

    public HttpHeaderNormalizer(Settings settings, Metrics metrics)
    {
        var f = settings.Features.HttpHeader;
        Enabled = f.Enabled;
        _userAgent = Encoding.UTF8.GetBytes(f.UserAgent ?? string.Empty);
        _acceptLanguage = Encoding.UTF8.GetBytes(f.AcceptLanguage ?? string.Empty);
        _maxInspect = f.MaxPacketInspect > 0 ? f.MaxPacketInspect : 1400;
        _metrics = metrics;
    }

    public string Name => "HttpHeader";
    public bool Enabled { get; }

    public bool Process(PacketContext ctx)
    {
        try
        {
            if (!ctx.Addr.Outbound || !ctx.IsTcp || ctx.DstPort != 80) return true;

            // PacketParser 的 PayloadOffset 是 L4 段起点（含 TCP 头）；
            // HTTP 报文起点 = L4Offset + dataOffset*4。
            var dataOff = (ctx.Buffer[ctx.L4Offset + PacketParser.OFF_TCP_DATAOFF] >> 4) * 4;
            var payloadStart = ctx.L4Offset + dataOff;
            var payloadLen = ctx.PayloadLength - dataOff;
            if (payloadLen < 16) return true;

            var scanLen = Math.Min(payloadLen, _maxInspect);
            if (payloadStart + scanLen > ctx.Length) scanLen = ctx.Length - payloadStart;
            if (scanLen < 16) return true;

            var span = ctx.Buffer.AsSpan(payloadStart, scanLen);      // 切片，零分配
            if (!LooksLikeHttpRequest(span)) return true;                // 非 HTTP 请求行 → 跳过

            var changed = false;
            changed |= RewriteHeaderInPlace(span, "User-Agent"u8, _userAgent);
            changed |= RewriteHeaderInPlace(span, "Accept-Language"u8, _acceptLanguage);
            if (changed)
            {
                ctx.MarkModified();
                _metrics.IncHttp();
            }
            return true;
        }
        catch
        {
            return true;   // 铁律：异常原样放行
        }
    }

    // ---- HTTP 请求行判定：方法 + 空格 ----
    private static bool LooksLikeHttpRequest(ReadOnlySpan<byte> s)
    {
        if (s.Length < 5) return false;
        return
            Method(s, "GET"u8) || Method(s, "PUT"u8) ||
            Method(s, "POST"u8) || Method(s, "HEAD"u8) ||
            Method(s, "PATCH"u8) || Method(s, "TRACE"u8) ||
            Method(s, "DELETE"u8) || Method(s, "OPTIONS"u8) || Method(s, "CONNECT"u8);
    }

    private static bool Method(ReadOnlySpan<byte> s, ReadOnlySpan<byte> m) =>
        s.Length > m.Length
        && s.Slice(0, m.Length).SequenceEqual(m)
        && s[m.Length] == 0x20;

    // ---- 头部块结束：返回 "\r\n\r\n" 中首个 \r 的位置；-1 = 头不完整 ----
    private static int FindHeaderEnd(ReadOnlySpan<byte> s)
    {
        for (var i = 0; i + 3 < s.Length; i++)
            if (s[i] == '\r' && s[i + 1] == '\n' && s[i + 2] == '\r' && s[i + 3] == '\n')
                return i;
        return -1;
    }

    // ---- 等长替换单个头（只改第一个匹配，畸形双头时第二个不动）----
    private static bool RewriteHeaderInPlace(Span<byte> payload, ReadOnlySpan<byte> name, byte[] value)
    {
        var headerEnd = FindHeaderEnd(payload);
        if (headerEnd < 0) return false;   // 头不完整 → 跳过（不缓存跨包）

        var pos = 0;
        while (pos < headerEnd)
        {
            var atLineStart = pos == 0 || payload[pos - 1] == (byte)'\n';
            if (atLineStart
                && pos + name.Length < headerEnd
                && MatchesNameIgnoreCase(payload.Slice(pos, name.Length), name)
                && payload[pos + name.Length] == (byte)':')
            {
                var vStart = pos + name.Length + 1;
                while (vStart < headerEnd && (payload[vStart] == 0x20 || payload[vStart] == 0x09)) vStart++;
                if (vStart >= headerEnd) return false;

                var vEnd = vStart;
                while (vEnd < headerEnd && payload[vEnd] != (byte)'\r') vEnd++;
                var oldLen = vEnd - vStart;

                if (value.Length > oldLen) return false;   // 新值更长 → 放弃，绝不改包长

                // 新值写入载荷（Span.CopyTo 目标在参数侧，零分配）
                ((Span<byte>)value).CopyTo(payload.Slice(vStart, value.Length));
                for (var i = vStart + value.Length; i < vStart + oldLen; i++)
                    payload[i] = 0x20;                     // 短补 OWS 空格
                return true;
            }
            pos++;
        }
        return false;
    }

    private static bool MatchesNameIgnoreCase(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (a.Length != b.Length) return false;
        for (var i = 0; i < a.Length; i++)
        {
            var x = a[i];
            var y = b[i];
            if (x >= (byte)'a' && x <= (byte)'z') x -= 32;
            if (y >= (byte)'a' && y <= (byte)'z') y -= 32;
            if (x != y) return false;
        }
        return true;
    }
}
