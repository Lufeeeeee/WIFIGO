using System.Runtime.InteropServices;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;
using Xunit;

namespace WiFiGo.UnitTests;

/// 已定契约层测试（PRD 20.11 矩阵中不依赖未定实现的部分）。
public sealed class PacketEngineContractTests
{
    // ---- WinDivertAddress 96 字节（PRD 7.3 / 20.3.2 强制单测）----
    [Fact]
    public void WinDivertAddress_Is96Bytes()
    {
        Assert.Equal(96, Marshal.SizeOf<WinDivertAddress>());
    }

    [Fact]
    public void WinDivertAddress_DefaultCtor_Reserved64Allocated()
    {
        var addr = new WinDivertAddress();
        Assert.NotNull(addr.Reserved64);
        Assert.Equal(64, addr.Reserved64.Length);
    }

    // ---- 构造最小 IPv4+TCP(SYN) 包 ----
    private static byte[] BuildIpv4TcpSyn(
        uint srcIp, uint dstIp, ushort srcPort, ushort dstPort,
        byte ttl = 64, byte proto = PacketParser.IPPROTO_TCP,
        ushort flagsFrag = 0x4000 /*DF*/, bool syn = true)
    {
        var pkt = new byte[40];
        pkt[0] = 0x45;                                  // version 4, IHL 5
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_TOTAL_LEN, 40);
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_FLAGS_FRAG, flagsFrag);
        pkt[PacketParser.OFF_TTL] = ttl;
        pkt[PacketParser.OFF_PROTO] = proto;
        PacketParser.WriteUInt32BE(pkt, PacketParser.OFF_SRC, srcIp);
        PacketParser.WriteUInt32BE(pkt, PacketParser.OFF_DST, dstIp);

        var l4 = 20;
        PacketParser.WriteUInt16BE(pkt, l4 + PacketParser.OFF_TCP_SPORT, srcPort);
        PacketParser.WriteUInt16BE(pkt, l4 + PacketParser.OFF_TCP_DPORT, dstPort);
        pkt[l4 + PacketParser.OFF_TCP_DATAOFF] = 0x50; // dataOffset 5
        pkt[l4 + PacketParser.OFF_TCP_FLAGS] = syn ? (byte)0x02 : (byte)0x10;
        return pkt;
    }

    [Fact]
    public void Parse_Ipv4TcpSyn_PopulatesContext()
    {
        var pkt = BuildIpv4TcpSyn(0x0A000001, 0x0A000002, 1234, 80);
        var ctx = new PacketContext();
        var ok = PacketParser.Parse(pkt, pkt.Length, ref ctx);

        Assert.True(ok);
        Assert.True(ctx.IsIPv4);
        Assert.True(ctx.IsTcp);
        Assert.Equal(20, ctx.IpHeaderLength);
        Assert.Equal(20, ctx.L4Offset);
        Assert.Equal(6, ctx.Proto);
        Assert.Equal(64, ctx.Ttl);
        Assert.Equal(1234, ctx.SrcPort);
        Assert.Equal(80, ctx.DstPort);
        Assert.True(ctx.TcpSyn);
        Assert.False(ctx.TcpAck);
        Assert.False(ctx.IsFragment);
    }

    [Fact]
    public void Parse_TooShort_ReturnsFalse()
    {
        var ctx = new PacketContext();
        Assert.False(PacketParser.Parse(new byte[10], 10, ref ctx));
    }

    [Fact]
    public void Parse_BadIhl_ReturnsFalse()
    {
        var pkt = BuildIpv4TcpSyn(0x0A000001, 0x0A000002, 1, 2);
        pkt[0] = 0x44;                                  // IHL 4 < 5 → 非法
        var ctx = new PacketContext();
        Assert.False(PacketParser.Parse(pkt, pkt.Length, ref ctx));
    }

    [Fact]
    public void Parse_IpFragment_SetsFragmentFlag()
    {
        var pkt = BuildIpv4TcpSyn(0x0A000001, 0x0A000002, 1, 2, flagsFrag: 0x2001 /*MF + offset 1*/);
        var ctx = new PacketContext();
        var ok = PacketParser.Parse(pkt, pkt.Length, ref ctx);
        Assert.True(ok);
        Assert.True(ctx.IsFragment);
        Assert.False(ctx.IsTcp);                         // 分片不解析 L4
    }

    // ---- TcpOptions.TryFind ----
    [Fact]
    public void TcpOptions_TryFind_FindsTimestamp()
    {
        // 构造带 20 字节选项的 SYN：MSS(4)+NOP(1)+WS(3)+SACK(2)+TS(10)
        var pkt = new byte[60];
        pkt[0] = 0x45;
        PacketParser.WriteUInt16BE(pkt, PacketParser.OFF_TOTAL_LEN, 60);
        pkt[PacketParser.OFF_PROTO] = 6;
        var l4 = 20;
        pkt[l4 + PacketParser.OFF_TCP_DATAOFF] = 0xA0; // dataOffset 10 → TCP 头 40 字节，选项 20 字节
        pkt[l4 + PacketParser.OFF_TCP_FLAGS] = 0x02;

        var opt = l4 + 20;
        pkt[opt] = 0x02; pkt[opt + 1] = 0x04; PacketParser.WriteUInt16BE(pkt, opt + 2, 1460);   // MSS
        pkt[opt + 4] = 0x01;                                                                                  // NOP
        pkt[opt + 5] = 0x03; pkt[opt + 6] = 0x03; pkt[opt + 7] = 8;                                         // WS
        pkt[opt + 8] = 0x04; pkt[opt + 9] = 0x02;                                                            // SACK permitted
        pkt[opt + 10] = 0x08; pkt[opt + 11] = 0x0A;                                                           // TS (len 10)

        var ctx = new PacketContext();
        Array.Copy(pkt, ctx.Buffer, pkt.Length);     // TryFind 原地扫 ctx.Buffer
        ctx.Length = pkt.Length;
        Assert.True(PacketParser.Parse(pkt, pkt.Length, ref ctx));
        Assert.True(ctx.IsTcp);

        Assert.True(TcpOptions.TryFind(ctx, TcpOptions.KindTimestamp, out var off, out var len));
        Assert.Equal(10, len);
        Assert.Equal(opt + 10, off);
    }

    // ---- FlowKey ----
    [Fact]
    public void FlowKey_Equality_AndHash()
    {
        var a = new FlowKey(1, 2, 3, 6);
        var b = new FlowKey(1, 2, 3, 6);
        var c = new FlowKey(1, 2, 4, 6);
        Assert.Equal(a, b);
        Assert.Equal(a.GetHashCode(), b.GetHashCode());
        Assert.NotEqual(a, c);

        var dict = new Dictionary<FlowKey, int> { [a] = 42 };
        Assert.Equal(42, dict[b]);
    }

    [Fact]
    public void FlowKey_ByEndpoints_IgnoresPorts()
    {
        var k1 = FlowKey.ByEndpoints(0x01020304, 0x0A000001, 6);
        var k2 = FlowKey.ByEndpoints(0x01020304, 0x0A000001, 17);
        Assert.NotEqual(k1, k2);                         // proto 不同
        var k3 = FlowKey.ByEndpoints(0x01020304, 0x0A000001, 6);
        Assert.Equal(k1, k3);
    }

    // ---- NatTable ----
    [Fact]
    public void NatTable_RegisterThenInbound_HasExpectation()
    {
        var table = new NatTable();
        var outbound = MakeCtx(0x0A000001, 0x5555, 0x08080808, 443, 6, syn: true);
        table.Register(outbound);

        // 入站：server=0x08080808:443 → client=0x0A000001:0x5555
        var inbound = MakeCtx(0x08080808, 443, 0x0A000001, 0x5555, 6, syn: true, ack: true);
        Assert.True(table.HasInboundExpectation(inbound));
    }

    [Fact]
    public void NatTable_NoRegistration_NoExpectation()
    {
        var table = new NatTable();
        var inbound = MakeCtx(0x08080808, 443, 0x0A000001, 5555, 6, syn: true);
        Assert.False(table.HasInboundExpectation(inbound));
    }

    private static PacketContext MakeCtx(uint srcIp, ushort srcPort, uint dstIp, ushort dstPort,
        byte proto, bool syn = false, bool ack = false)
    {
        var ctx = new PacketContext();
        ctx.IsIPv4 = true;
        ctx.Proto = proto;
        ctx.SrcIp = srcIp;
        ctx.DstIp = dstIp;
        ctx.SrcPort = srcPort;
        ctx.DstPort = dstPort;
        ctx.TcpSyn = syn;
        ctx.TcpAck = ack;
        return ctx;
    }

    // ---- Metrics ----
    [Fact]
    public void Metrics_CountersIncrement()
    {
        var m = new Metrics();
        m.IncTtl(); m.IncTtl(); m.IncSyn();
        Assert.Equal(2, m.TtlRewrites);
        Assert.Equal(1, m.SynRewrites);
        m.SetSessions(5);
        Assert.Equal(5, m.Sessions);
        m.Increment("custom");
        m.Increment("custom", 4);
        Assert.Equal(5, m.Get("custom"));
    }

    // ---- Defaults SSID 校验（R-2）----
    [Theory]
    [InlineData("WiFiGO")]
    [InlineData("MyHotspot")]
    [InlineData("FZRJ-Student")]
    public void ValidateSsid_RejectsForbiddenTokens(string ssid)
    {
        Assert.NotNull(Defaults.ValidateSsid(ssid));
    }

    [Theory]
    [InlineData("Campus Lab")]
    [InlineData("Room 305")]
    public void ValidateSsid_AcceptsBionic(string ssid)
    {
        Assert.Null(Defaults.ValidateSsid(ssid));
    }

    [Fact]
    public void ValidatePassphrase_EmptyOrNull()
    {
        Assert.Null(Defaults.ValidatePassphrase(""));              // 留空 = 沿用当前
        Assert.Null(Defaults.ValidatePassphrase("a safe pass!"));  // 合法
        Assert.NotNull(Defaults.ValidatePassphrase("short"));     // < 8
    }
}