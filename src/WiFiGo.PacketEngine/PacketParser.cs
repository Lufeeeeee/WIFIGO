namespace WiFiGo.PacketEngine;

/// 包解析（PRD 20.3.3）。偏移表 + Parse。解析失败返回 false，调用方原样放行。
public sealed class PacketParser
{
    // IPv4
    public const int IPV4_MIN = 20;
    public const int OFF_VER_IHL = 0, OFF_TOS = 1, OFF_TOTAL_LEN = 2, OFF_ID = 4,
                     OFF_FLAGS_FRAG = 6, OFF_TTL = 8, OFF_PROTO = 9, OFF_CHECKSUM = 10,
                     OFF_SRC = 12, OFF_DST = 16;

    // IPv6
    public const int IPV6_MIN = 40;
    public const int OFF6_TC = 0, OFF6_PAYLOAD_LEN = 4, OFF6_NEXTHDR = 6, OFF6_HOPLIMIT = 7,
                     OFF6_SRC = 8, OFF6_DST = 24;

    // TCP
    public const int TCP_MIN = 20;
    public const int OFF_TCP_SPORT = 0, OFF_TCP_DPORT = 2, OFF_TCP_SEQ = 4,
                     OFF_TCP_ACK = 8, OFF_TCP_DATAOFF = 12, OFF_TCP_FLAGS = 13,
                     OFF_TCP_WINDOW = 14, OFF_TCP_CHECKSUM = 16, OFF_TCP_URG = 18;

    // UDP
    public const int UDP_MIN = 8;

    // 协议号
    public const byte IPPROTO_ICMP = 1, IPPROTO_TCP = 6, IPPROTO_UDP = 17, IPPROTO_ICMPV6 = 58;

    /// 解析结果写入 ctx；失败返回 false（调用方原样放行）。
    public static bool Parse(byte[] buf, int len, ref PacketContext ctx)
    {
        if (len < 1) return false;
        var first = buf[0];
        var version = first >> 4;

        if (version == 4)
        {
            if (len < IPV4_MIN) return false;
            var ihl = (first & 0x0F) * 4;
            if (ihl < IPV4_MIN) return false;                    // IHL < 5 → 失败

            ctx.IsIPv4 = true;
            ctx.IpOffset = 0;
            ctx.IpHeaderLength = ihl;
            ctx.Ttl = buf[ihl - 12];                             // OFF_TTL = 8 → buf[0+8]
            ctx.Proto = buf[OFF_PROTO];
            ctx.SrcIp = ReadUInt32BE(buf, OFF_SRC);
            ctx.DstIp = ReadUInt32BE(buf, OFF_DST);

            var totalLen = ReadUInt16BE(buf, OFF_TOTAL_LEN);
            var payloadOff = ihl;
            var payloadLen = totalLen > 0 ? Math.Min(totalLen, len) - ihl : len - ihl;
            if (payloadLen < 0) return false;

            var flagsFrag = ReadUInt16BE(buf, OFF_FLAGS_FRAG);
            var fragOffset = flagsFrag & 0x1FFF;
            var mf = (flagsFrag & 0x2000) != 0;

            if (fragOffset != 0 || mf)
            {
                // 分片包：仅做 TTL/IPID 处理，不解析 L4
                ctx.IsFragment = true;
                ctx.PayloadOffset = payloadOff;
                ctx.PayloadLength = payloadLen;
                return true;
            }

            ctx.PayloadOffset = payloadOff;
            ctx.PayloadLength = payloadLen;
            return ParseL4(buf, len, ref ctx);
        }
        else if (version == 6)
        {
            if (len < IPV6_MIN) return false;

            ctx.IsIPv6 = true;
            ctx.IpOffset = 0;
            ctx.IpHeaderLength = IPV6_MIN;
            ctx.Ttl = buf[OFF6_HOPLIMIT];
            ctx.SrcIp = 0;   // IPv6 地址不展开到 uint（超出 32 位），按需要扩展
            ctx.DstIp = 0;

            var payloadLenField = ReadUInt16BE(buf, OFF6_PAYLOAD_LEN);
            // 简化：IPv6 无扩展头时 nextHeader 在 OFF6_NEXTHDR
            var nextHdr = buf[OFF6_NEXTHDR];
            ctx.Proto = nextHdr;
            ctx.PayloadOffset = IPV6_MIN;
            ctx.PayloadLength = Math.Min(payloadLenField, len - IPV6_MIN);
            if (ctx.PayloadLength < 0) return false;

            // IPv6 分片/扩展头处理从简：本实现聚焦 IPv4 数据面
            return true;
        }

        return false;
    }

    private static bool ParseL4(byte[] buf, int len, ref PacketContext ctx)
    {
        var l4 = ctx.PayloadOffset;
        switch (ctx.Proto)
        {
            case IPPROTO_TCP:
                if (ctx.PayloadLength < TCP_MIN) return false;
                var dataOffByte = buf[l4 + OFF_TCP_DATAOFF];
                var dataOff = dataOffByte >> 4;
                if (dataOff < 5) return false;                   // dataOffset < 5 → 失败

                ctx.IsTcp = true;
                ctx.L4Offset = l4;
                ctx.SrcPort = ReadUInt16BE(buf, l4 + OFF_TCP_SPORT);
                ctx.DstPort = ReadUInt16BE(buf, l4 + OFF_TCP_DPORT);

                var flags = buf[l4 + OFF_TCP_FLAGS];
                ctx.TcpFin = (flags & 0x01) != 0;
                ctx.TcpSyn = (flags & 0x02) != 0;
                ctx.TcpRst = (flags & 0x04) != 0;
                ctx.TcpAck = (flags & 0x10) != 0;
                return true;

            case IPPROTO_UDP:
                if (ctx.PayloadLength < UDP_MIN) return false;
                ctx.IsUdp = true;
                ctx.L4Offset = l4;
                ctx.SrcPort = ReadUInt16BE(buf, l4 + 0);
                ctx.DstPort = ReadUInt16BE(buf, l4 + 2);
                return true;

            case IPPROTO_ICMP:
            case IPPROTO_ICMPV6:
                ctx.IsIcmp = true;
                ctx.L4Offset = l4;
                return true;

            default:
                // 未知协议：不解析 L4，但包本身有效
                return true;
        }
    }

    // ---- 大端读写助手（Features 层复用）----
    public static ushort ReadUInt16BE(byte[] buf, int offset) =>
        (ushort)((buf[offset] << 8) | buf[offset + 1]);

    public static void WriteUInt16BE(byte[] buf, int offset, ushort value)
    {
        buf[offset] = (byte)(value >> 8);
        buf[offset + 1] = (byte)value;
    }

    public static uint ReadUInt32BE(byte[] buf, int offset) =>
        ((uint)buf[offset] << 24) | ((uint)buf[offset + 1] << 16) |
        ((uint)buf[offset + 2] << 8) | buf[offset + 3];

    public static void WriteUInt32BE(byte[] buf, int offset, uint value)
    {
        buf[offset] = (byte)(value >> 24);
        buf[offset + 1] = (byte)(value >> 16);
        buf[offset + 2] = (byte)(value >> 8);
        buf[offset + 3] = (byte)value;
    }

    // ---- ICMP 类型判断（ProbeGuard 用）----
    public static bool IsIcmpEchoRequest(PacketContext ctx) =>
        ctx.IsIcmp && ctx.PayloadLength >= 4 && ctx.Buffer[ctx.L4Offset] == 8;

    public static bool IsIcmpTimeExceeded(PacketContext ctx) =>
        ctx.IsIcmp && ctx.PayloadLength >= 4 && ctx.Buffer[ctx.L4Offset] == 11;

    public static bool IsIcmpTimestamp(PacketContext ctx) =>
        ctx.IsIcmp && ctx.PayloadLength >= 4 && ctx.Buffer[ctx.L4Offset] == 13;

    public static bool IsIcmpAddressMask(PacketContext ctx) =>
        ctx.IsIcmp && ctx.PayloadLength >= 4 && ctx.Buffer[ctx.L4Offset] == 17;
}