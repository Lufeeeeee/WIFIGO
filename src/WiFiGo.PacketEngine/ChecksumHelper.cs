namespace WiFiGo.PacketEngine;

/// 校验和计算（PRD 20.3.6 改写后重算）。
/// 提供：IPv4 头校验和全量计算、TCP/UDP 伪头校验和（v4/v6）、
/// RFC 1624 增量更新、以及针对 PacketContext 的原地重算助手。
/// 所有多字节字段按网络字节序（大端）处理。
public static class ChecksumHelper
{
    // ---- IPv4 头校验和 ----

    /// 全量计算 IPv4 头校验和（buf[ipOff .. ipOff+headerLen)）。
    public static ushort IpV4HeaderChecksum(byte[] buf, int ipOff, int headerLen)
    {
        uint sum = 0;
        int end = ipOff + headerLen;
        int i = ipOff;
        for (; i + 1 < end; i += 2)
            sum += (uint)((buf[i] << 8) | buf[i + 1]);
        if (i < end)
            sum += (uint)(buf[i] << 8);
        return Finish(sum);
    }

    /// 原地重算并写回 IPv4 头校验和（先清零字段再算）。
    public static void RecalcIpV4Checksum(PacketContext ctx)
    {
        if (!ctx.IsIPv4 || ctx.IpHeaderLength < PacketParser.IPV4_MIN) return;

        var sumOff = ctx.IpOffset + PacketParser.OFF_CHECKSUM;
        PacketParser.WriteUInt16BE(ctx.Buffer, sumOff, 0);

        var sum = IpV4HeaderChecksum(ctx.Buffer, ctx.IpOffset, ctx.IpHeaderLength);
        PacketParser.WriteUInt16BE(ctx.Buffer, sumOff, sum);
        ctx.MarkModified();
    }

    // ---- TCP / UDP 校验和（含伪头，IPv4 / IPv6）----

    /// 计算 L4 校验和。ctx 须已由 PacketParser 解析（IsTcp/IsUdp、L4Offset、PayloadLength、Proto、SrcIp/DstIp）。
    /// 返回 0 表示协议不支持（ICMP/未知）。UDP v4 结果为 0 时调用方应写 0xFFFF。
    public static ushort L4Checksum(PacketContext ctx)
    {
        if (!ctx.IsTcp && !ctx.IsUdp) return 0;

        int l4Len = ctx.PayloadLength;
        if (l4Len <= 0) l4Len = 0;

        uint sum = ctx.IsIPv6 ? PseudoSumV6(ctx, l4Len) : PseudoSumV4(ctx, l4Len);

        // L4 本体
        int end = ctx.L4Offset + l4Len;
        int i = ctx.L4Offset;
        for (; i + 1 < end; i += 2)
            sum += (uint)((ctx.Buffer[i] << 8) | ctx.Buffer[i + 1]);
        if (i < end)
            sum += (uint)(ctx.Buffer[i] << 8);

        return Finish(sum);
    }

    /// IPv4 伪头和：src(4) + dst(4) + 零 + proto + TCP/UDP 长度。
    private static uint PseudoSumV4(PacketContext ctx, int l4Len)
    {
        uint sum = 0;
        sum += (uint)ctx.SrcIp;   // 网络序 uint，按 16 位字求和与字节序无关（对称）
        sum += (uint)ctx.DstIp;
        sum += (uint)ctx.Proto;
        sum += (uint)l4Len;
        return sum;
    }

    /// IPv6 伪头和：16B src + 16B dst + 4B 长度 + 3 零字节 + next header。
    private static uint PseudoSumV6(PacketContext ctx, int l4Len)
    {
        uint sum = 0;
        var srcOff = ctx.IpOffset + PacketParser.OFF6_SRC;   // 8
        var dstOff = ctx.IpOffset + PacketParser.OFF6_DST;   // 24

        for (int i = 0; i < 16; i += 2)
        {
            sum += (uint)((ctx.Buffer[srcOff + i] << 8) | ctx.Buffer[srcOff + i + 1]);
            sum += (uint)((ctx.Buffer[dstOff + i] << 8) | ctx.Buffer[dstOff + i + 1]);
        }
        sum += (uint)l4Len;
        sum += (uint)ctx.Proto;
        return sum;
    }

    /// 原地重算并写回 TCP/UDP 校验和。UDP v4 计算结果为 0 时写 0xFFFF（0 表示无校验和）。
    public static void RecalcL4Checksum(PacketContext ctx)
    {
        if (!ctx.IsTcp && !ctx.IsUdp) return;

        var sumOff = ctx.IsTcp
            ? ctx.L4Offset + PacketParser.OFF_TCP_CHECKSUM
            : ctx.L4Offset + 6;                              // UDP checksum @ +6
        PacketParser.WriteUInt16BE(ctx.Buffer, sumOff, 0);

        var sum = L4Checksum(ctx);
        if (sum == 0 && !ctx.IsTcp && ctx.IsIPv4) sum = 0xFFFF;

        PacketParser.WriteUInt16BE(ctx.Buffer, sumOff, sum);
        ctx.MarkModified();
    }

    // ---- RFC 1624 增量更新 ----

    /// 增量更新校验和：HC' = ~(~HC + ~oldVal + newVal)（RFC 1624 §2.2）。
    public static ushort Incremental(ushort checksum, ushort oldValue, ushort newValue)
    {
        uint sum = (uint)(~checksum & 0xFFFF) + (uint)(~oldValue & 0xFFFF) + newValue;
        sum = (sum >> 16) + (sum & 0xFFFF);
        if (sum > 0xFFFF) sum = (sum >> 16) + (sum & 0xFFFF);
        return (ushort)(~sum & 0xFFFF);
    }

    /// 增量更新并写回 buf 中的校验和字段（字段原位读旧值、写新值）。
    /// 适用于只改动 L4 头内单个 16 位字（如 TCP 窗口、选项内字）的场景。
    public static void IncrementalApply(byte[] buf, int checksumOffset, ushort oldValue, ushort newValue)
    {
        var hc = PacketParser.ReadUInt16BE(buf, checksumOffset);
        PacketParser.WriteUInt16BE(buf, checksumOffset, Incremental(hc, oldValue, newValue));
    }

    /// 32 位字增量更新（如 IPv6 地址改动影响伪头）：拆成两个 16 位字依次增量。
    public static void IncrementalApply32(byte[] buf, int checksumOffset, uint oldValue, uint newValue)
    {
        var hc = PacketParser.ReadUInt16BE(buf, checksumOffset);
        hc = Incremental(hc, (ushort)(oldValue >> 16), (ushort)(newValue >> 16));
        hc = Incremental(hc, (ushort)oldValue, (ushort)newValue);
        PacketParser.WriteUInt16BE(buf, checksumOffset, hc);
    }

    // ---- 折叠助手 ----

    private static ushort Finish(uint sum)
    {
        while (sum >> 16 != 0)
            sum = (sum >> 16) + (sum & 0xFFFF);
        return (ushort)(~sum & 0xFFFF);
    }
}