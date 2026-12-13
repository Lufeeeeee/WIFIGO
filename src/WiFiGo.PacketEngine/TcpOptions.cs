namespace WiFiGo.PacketEngine;

/// TCP 选项常量与扫描（PRD 20.4.3 / 20.4.4 复用）。
public static class TcpOptions
{
    public const byte KindEOL = 0;
    public const byte KindNOP = 1;
    public const byte KindMSS = 2;
    public const byte KindWindowScale = 3;
    public const byte KindSACKPermitted = 4;
    public const byte KindSACK = 5;
    public const byte KindTimestamp = 8;

    /// 在 TCP 选项中查找指定 kind。返回选项起始偏移（相对 Buffer）与长度。
    public static bool TryFind(PacketContext ctx, byte kind, out int optOffset, out int optLen)
    {
        optOffset = 0;
        optLen = 0;
        if (!ctx.IsTcp) return false;

        var dataOffByte = ctx.Buffer[ctx.L4Offset + PacketParser.OFF_TCP_DATAOFF];
        var dataOff = dataOffByte >> 4;
        if (dataOff < 5) return false;

        var end = ctx.L4Offset + dataOff * 4;
        var p = ctx.L4Offset + 20;
        while (p < end)
        {
            var k = ctx.Buffer[p];
            if (k == KindEOL) return false;
            if (k == KindNOP) { p++; continue; }
            if (p + 1 >= end) return false;
            var len = ctx.Buffer[p + 1];
            if (len < 2 || p + len > end) return false;
            if (k == kind)
            {
                optOffset = p;
                optLen = len;
                return true;
            }
            p += len;
        }
        return false;
    }
}

/// 流键（PRD 20.4.2 IpIdNormalizer 复用）。用于按流计数 / 查表。
public readonly struct FlowKey : IEquatable<FlowKey>
{
    public readonly uint IpA;
    public readonly ushort PortA;
    public readonly ushort PortB;
    public readonly byte Proto;

    public FlowKey(uint ipA, ushort portA, ushort portB, byte proto)
    {
        IpA = ipA; PortA = portA; PortB = portB; Proto = proto;
    }

    /// 分片包用端点键（不含端口）。
    public static FlowKey ByEndpoints(uint srcIp, uint dstIp, byte proto) =>
        new(srcIp ^ dstIp, 0, 0, proto);

    public bool Equals(FlowKey other) =>
        IpA == other.IpA && PortA == other.PortA && PortB == other.PortB && Proto == other.Proto;

    public override bool Equals(object? obj) => obj is FlowKey k && Equals(k);

    public override int GetHashCode()
    {
        unchecked
        {
            var h = (int)IpA;
            h = h * 397 ^ PortA;
            h = h * 397 ^ PortB;
            h = h * 397 ^ Proto;
            return h;
        }
    }
}