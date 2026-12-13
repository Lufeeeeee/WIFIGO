using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Features;
using WiFiGo.PacketEngine;
using Xunit;

namespace WiFiGo.UnitTests;

/// D13 TLS ClientHello 归一化（PRD 20.4.8 / FR-14）：只重排、长度严格不变、
/// 白名单/直通跳过、PSK/0-RTT 跳过、熔断开启后跳过。
public sealed class TlsHelloNormalizerTests
{
    // 模板顺序（Chrome 131 参考）：cipher 0x1301,0x1302,...；扩展 0x0000 最前
    private static readonly ushort[] CipherTemplate =
    [
        0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030,
        0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
    ];

    /// 握手消息起点 = TCP 载荷起点（L4Offset + dataOffset*4）+ 5（TLS 记录头）。
    /// 注意：PacketParser 的 PayloadOffset 是 L4 段起点（含 TCP 头），不是 TLS 记录起点。
    private static int HsStart(PacketContext ctx)
    {
        var dataOff = (ctx.Buffer[ctx.L4Offset + PacketParser.OFF_TCP_DATAOFF] >> 4) * 4;
        return ctx.L4Offset + dataOff + 5;
    }

    /// cipher suites 区起点：记录头(5) + 握手头(4) + 版本(2) + random(32) + sidLen(1) + csLen(2)
    private static int CipherStart(PacketContext ctx) => HsStart(ctx) + 4 + 2 + 32 + 1 + 2;

    private static ushort[] ReadSuites(PacketContext ctx, int count)
    {
        var start = CipherStart(ctx);
        var suites = new ushort[count];
        for (var i = 0; i < count; i++)
            suites[i] = PacketParser.ReadUInt16BE(ctx.Buffer, start + i * 2);
        return suites;
    }

    private static Settings ModeAll()
    {
        var s = new Settings();
        s.Features.Tls.Mode = "all";
        return s;
    }

    [Fact]
    public void ModeAll_CipherSuitesReordered_LengthUnchanged()
    {
        var stage = new TlsHelloNormalizer(ModeAll(), new Metrics());

        // 故意乱序：C02F 在前；模板序应把 1301/1302 排前、C02F 排后
        var pkt = PcapReplayHarness.BuildTlsClientHelloPacket(
            "example.com", cipherSuites: [0xC02F, 0x1301, 0x1302]);
        var ctx = PcapReplayHarness.ParseCtx(pkt);
        var lenBefore = ctx.Length;

        Assert.True(stage.Process(ctx));
        Assert.True(ctx.Modified);
        Assert.Equal(lenBefore, ctx.Length);                 // 长度严格不变

        var suites = ReadSuites(ctx, 3);
        Assert.Equal([0x1301, 0x1302, 0xC02F], suites);     // 模板顺序

        // SNI 仍可提取且不变
        Assert.True(TlsHelper.TryLocateClientHello(ctx, out var hs, out var hsLen));
        Assert.True(TlsHelper.TryExtractSni(ctx.Buffer.AsSpan(hs, hsLen), out var sniOff, out var sniLen));
        Assert.Equal("example.com", System.Text.Encoding.ASCII.GetString(ctx.Buffer, hs + sniOff, sniLen));
    }

    [Fact]
    public void ModeAll_ExtensionPermutation_SniIntact()
    {
        var stage = new TlsHelloNormalizer(ModeAll(), new Metrics());

        // 扩展乱序：supported_groups(0x0A) 在前、server_name(0x00) 在后、signature_algorithms(0x0D)
        var groupsData = new byte[] { 0x00, 0x04, 0x00, 0x1D, 0x11, 0xEC };   // listLen 4: 0x001D, 0x11EC
        var sigData = new byte[] { 0x00, 0x04, 0x00, 0x01, 0x04, 0x03 };
        var pkt = PcapReplayHarness.BuildTlsClientHelloPacket("www.example.com",
            cipherSuites: [0x1301],
            extraExtensions: [(0x000A, groupsData), (0x000D, sigData)]);
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(stage.Process(ctx));
        Assert.True(ctx.Modified);

        // 重排后扩展类型集合不变、SNI 仍可提取
        Assert.True(TlsHelper.TryLocateClientHello(ctx, out var hs, out var hsLen));
        var tls = ctx.Buffer.AsSpan(hs, hsLen);
        Assert.True(TlsHelper.HasExtension(tls, 0x0000));
        Assert.True(TlsHelper.HasExtension(tls, 0x000A));
        Assert.True(TlsHelper.HasExtension(tls, 0x000D));
        Assert.True(TlsHelper.TryExtractSni(tls, out var sniOff, out var sniLen));
        Assert.Equal("www.example.com", System.Text.Encoding.ASCII.GetString(ctx.Buffer, hs + sniOff, sniLen));

        // supported_groups 内部按模板重排：0x11EC 在 0x001D 前
        Assert.True(TlsHelper.HasExtension(tls, 0x000A));
        // 找到 groups 扩展数据：模板序 [0x11EC, 0x001D]（0x0017/0x0018 不在集合中）
        var bytes = ctx.Buffer.AsSpan(hs, hsLen).ToArray();
        var found = false;
        for (var i = 0; i + 4 <= bytes.Length; i++)
        {
            // 扩展头 00 0A 00 06（type=0x0A，len=6）；数据 = listLen(2) + 两个 group
            if (bytes[i] == 0x00 && bytes[i + 1] == 0x0A && bytes[i + 2] == 0x00 && bytes[i + 3] == 0x06)
            {
                var first = PacketParser.ReadUInt16BE(bytes, i + 6);
                var second = PacketParser.ReadUInt16BE(bytes, i + 8);
                Assert.Equal(0x11EC, first);
                Assert.Equal(0x001D, second);
                found = true;
                break;
            }
        }
        Assert.True(found);
    }

    [Fact]
    public void WhitelistMode_NonWhitelisted_Skipped()
    {
        var settings = new Settings();                       // 默认 Mode="whitelist"，白名单为空
        settings.Features.Tls.WhitelistDomains = ["baidu.com"];
        var stage = new TlsHelloNormalizer(settings, new Metrics());

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("other.com"));
        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void WhitelistMode_Whitelisted_Rewritten()
    {
        var settings = new Settings();
        settings.Features.Tls.WhitelistDomains = ["baidu.com"];
        var stage = new TlsHelloNormalizer(settings, new Metrics());

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildTlsClientHelloPacket("BAIDU.COM"));   // 大小写不敏感
        Assert.True(stage.Process(ctx));
        Assert.True(ctx.Modified);
    }

    [Fact]
    public void PassthroughDomains_Skipped()
    {
        var settings = ModeAll();
        settings.Features.Tls.PassthroughDomains = ["evil.com"];
        var stage = new TlsHelloNormalizer(settings, new Metrics());

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("evil.com"));
        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void PskExtension_Skipped()
    {
        // PRD 20.11：PSK 0x0029 skip（会话复用）
        var stage = new TlsHelloNormalizer(ModeAll(), new Metrics());
        var pskData = new byte[] { 0x00, 0x02, 0x00, 0x00 };   // binders len 0（占位）
        var pkt = PcapReplayHarness.BuildTlsClientHelloPacket("example.com",
            extraExtensions: [(0x0029, pskData)]);
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void NoTlsRewriteFlag_Skipped()
    {
        // SniPolicy allow 命中 → MarkNoTlsRewrite → TLS 阶段跳过
        var stage = new TlsHelloNormalizer(ModeAll(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("baidu.com"));
        ctx.MarkNoTlsRewrite();

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void NonTls443_Skipped()
    {
        var stage = new TlsHelloNormalizer(ModeAll(), new Metrics());

        var udp = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Udp(dport: 443));
        Assert.True(stage.Process(udp));
        Assert.False(udp.Modified);

        var tcp80 = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: PcapReplayHarness.BuildClientHelloRecord("example.com")));
        Assert.True(stage.Process(tcp80));
        Assert.False(tcp80.Modified);
    }

    [Fact]
    public void Fuse_OpensAfterThresholdFailures_ThenSkips()
    {
        var settings = ModeAll();
        settings.Features.Tls.FuseThreshold = 2;
        var metrics = new Metrics();
        var stage = new TlsHelloNormalizer(settings, metrics);

        // 1) 首次改写成功 → pending 登记
        var ch1 = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("fuse.example", sport: 60000));
        Assert.True(stage.Process(ch1));
        Assert.True(ch1.Modified);

        // 2) 同流 RST → 失败 #1
        var rst1 = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(sport: 60000, dport: 443, tcpFlags: 0x04));
        Assert.True(stage.Process(rst1));

        // 3) 再次改写 + RST → 失败 #2 = 阈值 → 熔断开启
        var ch2 = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("fuse.example", sport: 60000));
        Assert.True(stage.Process(ch2));
        var rst2 = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(sport: 60000, dport: 443, tcpFlags: 0x04));
        Assert.True(stage.Process(rst2));

        // 4) 熔断开启 → 跳过改写
        var ch3 = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("fuse.example", sport: 60000));
        Assert.True(stage.Process(ch3));
        Assert.False(ch3.Modified);
        Assert.Equal(1, metrics.TlsSkips);

        // 5) 其他 SNI 不受影响（熔断按 SNI 粒度）
        var ch4 = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("other.example", sport: 61000));
        Assert.True(stage.Process(ch4));
        Assert.True(ch4.Modified);
    }

    [Fact]
    public void Fuse_SuccessClearsFailure()
    {
        // RecordSuccess 清除失败计数：RST 后跟成功观测 → 不累积
        var settings = ModeAll();
        settings.Features.Tls.FuseThreshold = 2;
        var stage = new TlsHelloNormalizer(settings, new Metrics());

        var ch = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("fuse2.example", sport: 62000));
        Assert.True(stage.Process(ch));

        // RST → 失败 #1
        var rst = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(sport: 62000, dport: 443, tcpFlags: 0x04));
        Assert.True(stage.Process(rst));

        // 重新改写（pending 重登记）
        var ch2 = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("fuse2.example", sport: 62000));
        Assert.True(stage.Process(ch2));

        // 非 RST 后续包 → 成功观测 → 失败计数清零
        var data = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(sport: 62000, dport: 443, tcpFlags: 0x10));
        Assert.True(stage.Process(data));

        // 再一轮 RST 只累积到 #1，未达阈值 → 仍改写
        var rst2 = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(sport: 62000, dport: 443, tcpFlags: 0x04));
        Assert.True(stage.Process(rst2));
        var ch3 = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("fuse2.example", sport: 62000));
        Assert.True(stage.Process(ch3));
        Assert.True(ch3.Modified);
    }

    [Fact]
    public void MalformedHello_PassedThroughUnchanged()
    {
        // 铁律：解析失败 → 原样放行
        var stage = new TlsHelloNormalizer(ModeAll(), new Metrics());
        // 载荷以 0x16 0x03 开头但记录长度越界
        var bad = new byte[16];
        bad[0] = 0x16; bad[1] = 0x03; bad[2] = 0x01;
        bad[3] = 0xFF; bad[4] = 0xFF;
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: 443, payload: bad));

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }
}