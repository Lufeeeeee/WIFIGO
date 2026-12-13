using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Core.State;
using WiFiGo.Features;
using WiFiGo.PacketEngine;

namespace WiFiGo.UnitTests;

/// 合成报文回放装置（PRD 20.11 回放测试矩阵的测试替身）。
///
/// 偏差说明：PRD 提到以 tests/fixtures/*.pcap 文件做回放，但单元测试环境不携带
/// 外部二进制夹具，故改用代码构造合成报文——完全可控、可精确构造边界报文
/// （指定 TTL/TOS/DF/分片/选项/载荷），且与 PacketParser 的解析契约一一对应。
///
/// 提供：
///   - IPv4/IPv6 TCP、IPv4 UDP、IPv4 ICMP、IPv4 分片构造器
///   - TLS ClientHello 构造器（SNI / cipher suites / 扩展可控）
///   - PacketContext 解析（含出站标志位）
///   - PRD 20.3.5 标准管线装配
public static class PcapReplayHarness
{
    /// 客户端 10.0.0.100
    public const uint ClientIp = 0x0A000064;
    /// 服务器 10.0.0.2
    public const uint ServerIp = 0x0A000002;
    /// 校园 Portal 172.24.9.106（Wan.PassthroughCidrs 默认命中地址）
    public const uint PortalIp = 0xAC18096A;

    // ------------------------------------------------------------------
    // IPv4 TCP
    // ------------------------------------------------------------------

    public static byte[] BuildIpv4Tcp(
        uint srcIp = ClientIp, uint dstIp = ServerIp,
        ushort sport = 51000, ushort dport = 443,
        byte ttl = 64, byte tos = 0, ushort id = 0x1234, bool df = true,
        byte tcpFlags = 0x02, byte[]? tcpOptions = null, byte[]? payload = null)
    {
        tcpOptions ??= [];
        payload ??= [];
        if (tcpOptions.Length % 4 != 0)
            throw new ArgumentException("TCP 选项长度必须为 4 的倍数", nameof(tcpOptions));

        int tcpHeaderLen = 20 + tcpOptions.Length;
        int totalLen = 20 + tcpHeaderLen + payload.Length;
        var pkt = new byte[totalLen];

        pkt[0] = 0x45;   // 版本 4，IHL 5
        pkt[1] = tos;
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_TOTAL_LEN, (ushort)totalLen);
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_ID, id);
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_FLAGS_FRAG, df ? (ushort)0x4000 : (ushort)0);
        pkt[PacketParser.OFF_TTL] = ttl;
        pkt[PacketParser.OFF_PROTO] = PacketParser.IPPROTO_TCP;
        PacketParser.WriteUInt32BE(pkt, PacketParser.OFF_SRC, srcIp);
        PacketParser.WriteUInt32BE(pkt, PacketParser.OFF_DST, dstIp);

        WriteTcpHeader(pkt, 20, sport, dport, tcpFlags, tcpOptions);
        if (payload.Length > 0)
            Array.Copy(payload, 0, pkt, 20 + tcpHeaderLen, payload.Length);
        return pkt;
    }

    // ------------------------------------------------------------------
    // IPv4 UDP
    // ------------------------------------------------------------------

    public static byte[] BuildIpv4Udp(
        uint srcIp = ClientIp, uint dstIp = ServerIp,
        ushort sport = 51000, ushort dport = 443,
        byte ttl = 64, byte tos = 0, ushort id = 0x1234, bool df = true,
        byte[]? payload = null)
    {
        payload ??= [];
        int totalLen = 20 + 8 + payload.Length;
        var pkt = new byte[totalLen];

        pkt[0] = 0x45;
        pkt[1] = tos;
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_TOTAL_LEN, (ushort)totalLen);
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_ID, id);
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_FLAGS_FRAG, df ? (ushort)0x4000 : (ushort)0);
        pkt[PacketParser.OFF_TTL] = ttl;
        pkt[PacketParser.OFF_PROTO] = PacketParser.IPPROTO_UDP;
        PacketParser.WriteUInt32BE(pkt, PacketParser.OFF_SRC, srcIp);
        PacketParser.WriteUInt32BE(pkt, PacketParser.OFF_DST, dstIp);

        // UDP 头：sport/dport/length（checksum 0 = 主机层重算）
        PacketParser.WriteUInt16BE(pkt, 20, sport);
        PacketParser.WriteUInt16BE(pkt, 22, dport);
        PacketParser.WriteUInt16BE(pkt, 24, (ushort)(8 + payload.Length));
        if (payload.Length > 0)
            Array.Copy(payload, 0, pkt, 28, payload.Length);
        return pkt;
    }

    // ------------------------------------------------------------------
    // IPv4 ICMP（头部 8 字节：type/code/cksum/id/seq）
    // ------------------------------------------------------------------

    public static byte[] BuildIpv4Icmp(
        uint srcIp = ClientIp, uint dstIp = ServerIp,
        byte type = 8, byte code = 0, byte ttl = 64,
        ushort id = 0x1234, byte[]? payload = null)
    {
        payload ??= [];
        int totalLen = 20 + 8 + payload.Length;
        var pkt = new byte[totalLen];

        pkt[0] = 0x45;
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_TOTAL_LEN, (ushort)totalLen);
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_ID, id);
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_FLAGS_FRAG, 0x4000);
        pkt[PacketParser.OFF_TTL] = ttl;
        pkt[PacketParser.OFF_PROTO] = PacketParser.IPPROTO_ICMP;
        PacketParser.WriteUInt32BE(pkt, PacketParser.OFF_SRC, srcIp);
        PacketParser.WriteUInt32BE(pkt, PacketParser.OFF_DST, dstIp);

        pkt[20] = type;
        pkt[21] = code;
        // checksum / id / seq = 0（测试不校验 ICMP 校验和）
        if (payload.Length > 0)
            Array.Copy(payload, 0, pkt, 28, payload.Length);
        return pkt;
    }

    // ------------------------------------------------------------------
    // IPv4 分片（MF / Fragment Offset 可控；不构造 L4，模拟中间分片）
    // ------------------------------------------------------------------

    public static byte[] BuildIpv4Fragment(
        uint srcIp = ClientIp, uint dstIp = ServerIp,
        ushort id = 0x1234, ushort flagsFrag = 0x2000,
        byte proto = PacketParser.IPPROTO_TCP, byte ttl = 64,
        byte[]? payload = null)
    {
        payload ??= [];
        int totalLen = 20 + payload.Length;
        var pkt = new byte[totalLen];

        pkt[0] = 0x45;
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_TOTAL_LEN, (ushort)totalLen);
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_ID, id);
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_FLAGS_FRAG, flagsFrag);   // 0x2000=MF
        pkt[PacketParser.OFF_TTL] = ttl;
        pkt[PacketParser.OFF_PROTO] = proto;
        PacketParser.WriteUInt32BE(pkt, PacketParser.OFF_SRC, srcIp);
        PacketParser.WriteUInt32BE(pkt, PacketParser.OFF_DST, dstIp);
        if (payload.Length > 0)
            Array.Copy(payload, 0, pkt, 20, payload.Length);
        return pkt;
    }

    // ------------------------------------------------------------------
    // IPv6 TCP（PacketParser 对 IPv6 不解析 L4，仅用于 TTL / TOS 阶段测试）
    // ------------------------------------------------------------------

    public static byte[] BuildIpv6Tcp(
        uint[] srcIp, uint[] dstIp,
        ushort sport = 1234, ushort dport = 443,
        byte hopLimit = 64, byte trafficClass = 0,
        byte tcpFlags = 0x02, byte[]? tcpOptions = null)
    {
        tcpOptions ??= [];
        if (tcpOptions.Length % 4 != 0)
            throw new ArgumentException("TCP 选项长度必须为 4 的倍数", nameof(tcpOptions));

        int tcpHeaderLen = 20 + tcpOptions.Length;
        var pkt = new byte[40 + tcpHeaderLen];

        pkt[0] = (byte)(0x60 | (trafficClass >> 4));            // 版本 6 + TC 高 4 位
        pkt[1] = (byte)((trafficClass & 0x0F) << 4);            // TC 低 4 位 + Flow Label 高 4 位
        PacketParser.WriteUInt16BE(pkt, 4, (ushort)tcpHeaderLen);   // Payload Length
        pkt[6] = PacketParser.IPPROTO_TCP;                          // Next Header
        pkt[7] = hopLimit;
        WriteIpV6Address(pkt, 8, srcIp);
        WriteIpV6Address(pkt, 24, dstIp);

        WriteTcpHeader(pkt, 40, sport, dport, tcpFlags, tcpOptions);
        return pkt;
    }

    private static void WriteIpV6Address(byte[] pkt, int off, uint[] ip)
    {
        for (var i = 0; i < 4; i++)
            PacketParser.WriteUInt32BE(pkt, off + i * 4, i < ip.Length ? ip[i] : 0u);
    }

    // ------------------------------------------------------------------
    // TCP 头公共写入
    // ------------------------------------------------------------------

    private static void WriteTcpHeader(byte[] pkt, int l4, ushort sport, ushort dport, byte flags, byte[] options)
    {
        PacketParser.WriteUInt16BE(pkt, l4 + PacketParser.OFF_TCP_SPORT, sport);
        PacketParser.WriteUInt16BE(pkt, l4 + PacketParser.OFF_TCP_DPORT, dport);
        PacketParser.WriteUInt32BE(pkt, l4 + 4, 0x01020304);         // seq
        PacketParser.WriteUInt32BE(pkt, l4 + 8, 0x05060708);         // ack
        pkt[l4 + PacketParser.OFF_TCP_DATAOFF] = (byte)((5 + options.Length / 4) << 4);
        pkt[l4 + PacketParser.OFF_TCP_FLAGS] = flags;
        PacketParser.WriteUInt16BE(pkt, l4 + PacketParser.OFF_TCP_WINDOW, 8192);
        // checksum / urgent = 0（主机层重算）
        if (options.Length > 0)
            Array.Copy(options, 0, pkt, l4 + 20, options.Length);
    }

    // ------------------------------------------------------------------
    // 常用 TCP 选项模板
    // ------------------------------------------------------------------

    /// 20 字节 SYN 选项：MSS(4) + NOP(1) + WS(3) + SACKOK(2) + TS(10)。
    /// dataOffset = 10（40 字节 TCP 头）。
    public static byte[] SynOptions20(ushort mss = 1400, byte ws = 6, uint tsval = 0x11223344, uint tsecr = 0)
    {
        var o = new byte[20];
        o[0] = 0x02; o[1] = 0x04;
        PacketParser.WriteUInt16BE(o, 2, mss);
        o[4] = 0x01;                                   // NOP
        o[5] = 0x03; o[6] = 0x03; o[7] = ws;           // Window Scale
        o[8] = 0x04; o[9] = 0x02;                      // SACK permitted
        o[10] = 0x08; o[11] = 0x0A;                    // Timestamp
        PacketParser.WriteUInt32BE(o, 12, tsval);
        PacketParser.WriteUInt32BE(o, 16, tsecr);
        return o;
    }

    /// 28 字节选项（dataOffset = 12）：20 字节模板 + 8 字节 NOP 填充。
    public static byte[] SynOptions28(ushort mss = 1400, byte ws = 6)
    {
        var o = SynOptions20(mss, ws);
        var padded = new byte[28];
        Array.Copy(o, padded, 20);
        for (var i = 20; i < 28; i++) padded[i] = 0x01;   // NOP 填充
        return padded;
    }

    // ------------------------------------------------------------------
    // TLS ClientHello
    // ------------------------------------------------------------------

    /// 构造完整 TLS 记录：0x16 0x03 0x01 + 记录长度 + 握手消息（0x01 + 3B 长度 + body）。
    /// body = 版本(2) + random(32) + sidLen(0) + csLen(2) + suites + comp(2) + extLen(2) + exts。
    public static byte[] BuildClientHelloRecord(
        string? sni = "example.com",
        ushort[]? cipherSuites = null,
        (ushort Type, byte[] Data)?[] extraExtensions = null)
    {
        cipherSuites ??= [0x1301, 0x1302, 0xC02F, 0xC02B];
        extraExtensions ??= [];

        // 扩展列表：SNI（可选）+ 额外扩展
        var exts = new List<(ushort Type, byte[] Data)>();
        if (!string.IsNullOrEmpty(sni))
            exts.Add((0x0000, BuildSniExtensionData(sni)));
        if (extraExtensions is not null)
            foreach (var e in extraExtensions)
                if (e is not null) exts.Add(e.Value);

        using var body = new MemoryStream();
        body.Write(new byte[] { 0x03, 0x03 }, 0, 2);                    // client_version TLS 1.2
        body.Write(new byte[32], 0, 32);                                // random
        body.WriteByte(0);                                              // session_id 长度 0
        int csBytes = cipherSuites.Length * 2;
        body.WriteByte((byte)(csBytes >> 8));
        body.WriteByte((byte)csBytes);
        foreach (var cs in cipherSuites)
        {
            body.WriteByte((byte)(cs >> 8));
            body.WriteByte((byte)cs);
        }
        body.WriteByte(1);                                              // compression 方法数 1
        body.WriteByte(0);                                              // null compression
        int extLen = 0;
        foreach (var (_, d) in exts) extLen += 4 + d.Length;
        body.WriteByte((byte)(extLen >> 8));
        body.WriteByte((byte)extLen);
        foreach (var (t, d) in exts)
        {
            body.WriteByte((byte)(t >> 8));
            body.WriteByte((byte)t);
            body.WriteByte((byte)(d.Length >> 8));
            body.WriteByte((byte)d.Length);
            body.Write(d, 0, d.Length);
        }
        var bodyBytes = body.ToArray();

        // 握手消息：type 0x01 + 3 字节长度
        using var hs = new MemoryStream();
        hs.WriteByte(0x01);
        hs.WriteByte((byte)(bodyBytes.Length >> 16));
        hs.WriteByte((byte)(bodyBytes.Length >> 8));
        hs.WriteByte((byte)bodyBytes.Length);
        hs.Write(bodyBytes, 0, bodyBytes.Length);
        var hsBytes = hs.ToArray();

        // TLS 记录层
        var rec = new byte[5 + hsBytes.Length];
        rec[0] = 0x16;                              // handshake
        rec[1] = 0x03; rec[2] = 0x01;               // legacy record version TLS 1.0
        rec[3] = (byte)(hsBytes.Length >> 8);
        rec[4] = (byte)hsBytes.Length;
        Array.Copy(hsBytes, 0, rec, 5, hsBytes.Length);
        return rec;
    }

    /// SNI 扩展数据（不含扩展头）：listLen(2) + [type(1)=0 + len(2) + name]。
    private static byte[] BuildSniExtensionData(string host)
    {
        var nameBytes = System.Text.Encoding.ASCII.GetBytes(host);
        var entryLen = 3 + nameBytes.Length;
        var data = new byte[2 + entryLen];
        data[0] = (byte)(entryLen >> 8);
        data[1] = (byte)entryLen;
        data[2] = 0x00;                             // server_name
        data[3] = (byte)(nameBytes.Length >> 8);
        data[4] = (byte)nameBytes.Length;
        Array.Copy(nameBytes, 0, data, 5, nameBytes.Length);
        return data;
    }

    /// 把 ClientHello 装进「客户端 → 服务器 443」的 IPv4 TCP 包。
    public static byte[] BuildTlsClientHelloPacket(
        string? sni = "example.com",
        ushort sport = 51000, uint dstIp = ServerIp,
        ushort[]? cipherSuites = null,
        (ushort Type, byte[] Data)?[] extraExtensions = null)
        => BuildIpv4Tcp(dport: 443, sport: sport, dstIp: dstIp,
            payload: BuildClientHelloRecord(sni, cipherSuites, extraExtensions));

    // ------------------------------------------------------------------
    // PacketContext
    // ------------------------------------------------------------------

    /// 解析合成包为 PacketContext。outbound=true 时置 WinDivert 出站标志。
    /// 与真实数据面一致：先把包拷入 ctx.Buffer 再解析（各 stage 原地改写 ctx.Buffer）。
    public static PacketContext ParseCtx(byte[] pkt, bool outbound = true)
    {
        var ctx = new PacketContext();
        Array.Copy(pkt, ctx.Buffer, pkt.Length);
        ctx.Length = pkt.Length;
        if (!PacketParser.Parse(pkt, pkt.Length, ref ctx))
            throw new ArgumentException("合成包构造错误：PacketParser.Parse 失败");
        if (outbound)
            ctx.Addr.Flags1 |= 1u << 17;
        return ctx;
    }

    // ------------------------------------------------------------------
    // 标准管线（PRD 20.3.5 装配顺序：透传 → 探测防护 → 策略丢弃 → TLS → 改写）
    // ------------------------------------------------------------------

    public static PacketPipeline BuildStandardPipeline(Settings settings, Metrics metrics, NatTable nat)
    {
        return new PacketPipeline(
        [
            new PassthroughStage(settings),
            new ProbeGuard(settings, metrics, nat),
            new QuicPolicy(settings, metrics),
            new PortPolicy(settings, metrics),
            new SniPolicy(settings, metrics),
            new TlsHelloNormalizer(settings, metrics),
            new TtlNormalizer(settings, metrics),
            new IpIdNormalizer(settings, metrics),
            new TcpOptionNormalizer(settings, metrics),      // 模板 TS=0，由 D3 随后填充
            new TcpTimestampNormalizer(settings, metrics),
            new TcpWindowNormalizer(settings, metrics),
            new TosNormalizer(settings, metrics),
            new HttpHeaderNormalizer(settings, metrics),
        ]);
    }
}