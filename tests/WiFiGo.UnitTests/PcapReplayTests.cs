using System.Text;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Features;
using WiFiGo.PacketEngine;
using Xunit;

namespace WiFiGo.UnitTests;

/// 端到端管线回放（PRD 20.11 测试矩阵）：
/// 用 PcapReplayHarness 合成报文跑 PRD 20.3.5 标准管线，验证
/// 「正常 HTTPS 存活改写 / UDP:443 丢弃 / 透传命中绕过全部改写」等核心场景。
///
/// 偏差说明：PRD 原文以 tests/fixtures/*.pcap 二进制夹具回放；单元测试环境
/// 不携带外部夹具，改用代码构造合成报文（见 PcapReplayHarness 头注释）。
public sealed class PcapReplayTests : IDisposable
{
    private readonly List<string> _tempFiles = [];

    public void Dispose()
    {
        foreach (var f in _tempFiles)
            try { File.Delete(f); } catch { /* 忽略 */ }
    }

    // ------------------------------------------------------------------
    // 1) 正常 HTTPS SYN 全管线存活 + 各阶段改写生效
    // ------------------------------------------------------------------

    [Fact]
    public void NormalHttpsSyn_SurvivesPipeline_WithAllRewrites()
    {
        // PRD 20.11：正常 HTTPS 连接 → 改写后存活（不被丢弃）
        var settings = new Settings();
        var metrics = new Metrics();
        var pipeline = PcapReplayHarness.BuildStandardPipeline(settings, metrics, new NatTable());

        var pkt = PcapReplayHarness.BuildIpv4Tcp(
            ttl: 64, tos: 0x10, id: 0x1234, df: true, dport: 443,
            tcpFlags: 0x02, tcpOptions: PcapReplayHarness.SynOptions20(1400, 6, 0x11223344));
        var ctx = PcapReplayHarness.ParseCtx(pkt);
        var lenBefore = ctx.Length;

        Assert.True(pipeline.Run(ctx));
        Assert.False(ctx.Drop);
        Assert.True(ctx.Modified);
        Assert.Equal(lenBefore, ctx.Length);                    // 长度不变

        // D1：TTL 64 → 128
        Assert.Equal(128, ctx.Buffer[ctx.IpOffset + PacketParser.OFF_TTL]);

        // D2：DF 包 IPID 归零
        Assert.Equal(0, PacketParser.ReadUInt16BE(ctx.Buffer, ctx.IpOffset + PacketParser.OFF_ID));

        // D12：TOS 0x10（非 EF）→ 清零
        Assert.Equal(0, ctx.Buffer[ctx.IpOffset + PacketParser.OFF_TOS]);

        // D4：SYN 窗口 8192 → 65535
        Assert.Equal(65535, PacketParser.ReadUInt16BE(ctx.Buffer, ctx.L4Offset + PacketParser.OFF_TCP_WINDOW));

        // D3：SYN 选项替换为模板（MSS 1460 / WS 8 / TS 由时钟填充）
        var optStart = ctx.L4Offset + 20;
        Assert.Equal(0x0204, PacketParser.ReadUInt16BE(ctx.Buffer, optStart));            // MSS kind/len
        Assert.Equal(1460, PacketParser.ReadUInt16BE(ctx.Buffer, optStart + 2));          // MSS 1460
        Assert.Equal(0x01030308u, PacketParser.ReadUInt32BE(ctx.Buffer, optStart + 4));   // NOP+WS(8)
        // TS 选项存在且 TSval 已被合成时钟填充（≠ 原值 0x11223344）
        // 模板布局：TS kind/len @ +10/+11，TSval @ +12，TSecr @ +16
        Assert.Equal(0x080A, PacketParser.ReadUInt16BE(ctx.Buffer, optStart + 10));
        var tsval = PacketParser.ReadUInt32BE(ctx.Buffer, optStart + 12);
        Assert.NotEqual(0x11223344u, tsval);

        // 结构字段不变：dataOffset / TotalLen
        Assert.Equal(10, ctx.Buffer[ctx.L4Offset + PacketParser.OFF_TCP_DATAOFF] >> 4);
        Assert.Equal(lenBefore, PacketParser.ReadUInt16BE(ctx.Buffer, ctx.IpOffset + PacketParser.OFF_TOTAL_LEN));

        // 指标：TTL / IPID / TS / SYN 选项各 1 次（窗口改写不计指标）
        Assert.Equal(1, metrics.TtlRewrites);
        Assert.Equal(1, metrics.IpIdRewrites);
        Assert.Equal(1, metrics.TsRewrites);
        Assert.Equal(1, metrics.SynRewrites);

        // 改写后校验和可重算（PRD 20.3.6）：IP 头 + TCP 伪头校验和验证通过
        ChecksumHelper.RecalcIpV4Checksum(ctx);
        var sumOff = ctx.IpOffset + PacketParser.OFF_CHECKSUM;
        var storedIpCksum = PacketParser.ReadUInt16BE(ctx.Buffer, sumOff);
        Assert.NotEqual((ushort)0, storedIpCksum);
        PacketParser.WriteUInt16BE(ctx.Buffer, sumOff, 0);
        Assert.Equal(storedIpCksum,
            ChecksumHelper.IpV4HeaderChecksum(ctx.Buffer, ctx.IpOffset, ctx.IpHeaderLength));

        ChecksumHelper.RecalcL4Checksum(ctx);
        Assert.Equal((ushort)0, ChecksumHelper.L4Checksum(ctx));  // TCP 校验和验证 = 0
    }

    // ------------------------------------------------------------------
    // 2) UDP:443（QUIC）静默丢弃
    // ------------------------------------------------------------------

    [Fact]
    public void Udp443_DroppedByPipeline()
    {
        // PRD 20.11：UDP:443 → 丢弃
        var metrics = new Metrics();
        var pipeline = PcapReplayHarness.BuildStandardPipeline(new Settings(), metrics, new NatTable());

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Udp(dport: 443));

        Assert.False(pipeline.Run(ctx));
        Assert.True(ctx.Drop);
        Assert.Equal(1, metrics.QuicBlocked);
    }

    [Fact]
    public void Udp443_ModeAllow_PassesPipeline()
    {
        var settings = new Settings();
        settings.Features.Quic.Mode = "allow";
        var pipeline = PcapReplayHarness.BuildStandardPipeline(settings, new Metrics(), new NatTable());

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Udp(dport: 443));
        Assert.True(pipeline.Run(ctx));
        Assert.False(ctx.Drop);
    }

    // ------------------------------------------------------------------
    // 3) 透传命中 → 绕过全部改写
    // ------------------------------------------------------------------

    [Fact]
    public void PassthroughHit_BypassesAllRewrites()
    {
        // PRD 20.11：透传命中 → 原生指纹整包放行
        var metrics = new Metrics();
        var pipeline = PcapReplayHarness.BuildStandardPipeline(new Settings(), metrics, new NatTable());

        var pkt = PcapReplayHarness.BuildIpv4Tcp(
            dstIp: PcapReplayHarness.PortalIp,
            ttl: 64, tos: 0x10, id: 0x1234, df: true, dport: 443,
            tcpFlags: 0x02, tcpOptions: PcapReplayHarness.SynOptions20(1400, 6, 0x11223344));
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(pipeline.Run(ctx));
        Assert.True(ctx.Passthrough);
        Assert.False(ctx.Drop);
        Assert.False(ctx.Modified);

        // 全部特征保持原样
        Assert.Equal(64, ctx.Buffer[ctx.IpOffset + PacketParser.OFF_TTL]);
        Assert.Equal(0x10, ctx.Buffer[ctx.IpOffset + PacketParser.OFF_TOS]);
        Assert.Equal(0x1234, PacketParser.ReadUInt16BE(ctx.Buffer, ctx.IpOffset + PacketParser.OFF_ID));
        Assert.Equal(8192, PacketParser.ReadUInt16BE(ctx.Buffer, ctx.L4Offset + PacketParser.OFF_TCP_WINDOW));
        Assert.Equal(0x11223344u,
            PacketParser.ReadUInt32BE(ctx.Buffer, ctx.L4Offset + 32));                    // TSval 原值
        Assert.Equal(0, metrics.TtlRewrites + metrics.IpIdRewrites + metrics.TsRewrites);
    }

    [Fact]
    public void PassthroughMiss_RewritesApplied()
    {
        var pipeline = PcapReplayHarness.BuildStandardPipeline(
            new Settings(), new Metrics(), new NatTable());

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dstIp: PcapReplayHarness.ServerIp, ttl: 64));

        Assert.True(pipeline.Run(ctx));
        Assert.False(ctx.Passthrough);
        Assert.Equal(128, ctx.Buffer[ctx.IpOffset + PacketParser.OFF_TTL]);
    }

    // ------------------------------------------------------------------
    // 4) TLS ClientHello 全管线：长度不变 + SNI 保留 + 套件重排
    // ------------------------------------------------------------------

    [Fact]
    public void TlsClientHello_RewrittenInPipeline_LengthUnchanged()
    {
        var settings = new Settings();
        settings.Features.Tls.Mode = "all";
        var metrics = new Metrics();
        var pipeline = PcapReplayHarness.BuildStandardPipeline(settings, metrics, new NatTable());

        // 套件乱序：C02F 在 1301 前 → 重排后 1301 在前
        var pkt = PcapReplayHarness.BuildTlsClientHelloPacket(
            "www.example.com", cipherSuites: [0xC02F, 0x1301]);
        var ctx = PcapReplayHarness.ParseCtx(pkt);
        var lenBefore = ctx.Length;

        Assert.True(pipeline.Run(ctx));
        Assert.False(ctx.Drop);
        Assert.True(ctx.Modified);
        Assert.Equal(lenBefore, ctx.Length);

        // SNI 仍可提取
        Assert.True(TlsHelper.TryLocateClientHello(ctx, out var hs, out var hsLen));
        Assert.True(TlsHelper.TryExtractSni(ctx.Buffer.AsSpan(hs, hsLen), out var sniOff, out var sniLen));
        Assert.Equal("www.example.com", Encoding.ASCII.GetString(ctx.Buffer, hs + sniOff, sniLen));

        // 套件重排：cipher 区起点 = hs + 4 + 2 + 32 + 1 + 2
        var csOff = hs + 41;
        Assert.Equal(0x1301, PacketParser.ReadUInt16BE(ctx.Buffer, csOff));
        Assert.Equal(0xC02F, PacketParser.ReadUInt16BE(ctx.Buffer, csOff + 2));

        Assert.Equal(1, metrics.TlsRewrites);
    }

    // ------------------------------------------------------------------
    // 5) SNI 黑名单 → 管线丢弃
    // ------------------------------------------------------------------

    [Fact]
    public void SniBlacklistBlock_DroppedInPipeline()
    {
        var blPath = Path.Combine(Path.GetTempPath(), $"wifiGO-e2e-sni-{Guid.NewGuid():N}.txt");
        _tempFiles.Add(blPath);
        File.WriteAllText(blPath, "block courier.push.apple.com\n");

        var settings = new Settings();
        settings.Dns.BlacklistFile = blPath;
        var metrics = new Metrics();
        var pipeline = PcapReplayHarness.BuildStandardPipeline(settings, metrics, new NatTable());

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildTlsClientHelloPacket("courier.push.apple.com"));

        Assert.False(pipeline.Run(ctx));
        Assert.True(ctx.Drop);
        Assert.Equal(1, metrics.SniBlocked);
    }

    // ------------------------------------------------------------------
    // 6) 端口策略 → 管线丢弃
    // ------------------------------------------------------------------

    [Fact]
    public void BlockedPort_DroppedInPipeline()
    {
        var metrics = new Metrics();
        var pipeline = PcapReplayHarness.BuildStandardPipeline(new Settings(), metrics, new NatTable());

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: 5223));

        Assert.False(pipeline.Run(ctx));
        Assert.True(ctx.Drop);
        Assert.Equal(1, metrics.Get("port.blocked"));
    }

    // ------------------------------------------------------------------
    // 7) 明文 HTTP 头改写（全管线）
    // ------------------------------------------------------------------

    [Fact]
    public void HttpUserAgent_RewrittenInPipeline()
    {
        var settings = new Settings();
        settings.Features.HttpHeader.UserAgent = "Chrome/131";     // 10 字节
        var metrics = new Metrics();
        var pipeline = PcapReplayHarness.BuildStandardPipeline(settings, metrics, new NatTable());

        var payload = Encoding.ASCII.GetBytes(
            "GET /index.html HTTP/1.1\r\nHost: www.example.com\r\n" +
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\r\n");
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: payload));
        var lenBefore = ctx.Length;

        Assert.True(pipeline.Run(ctx));
        Assert.False(ctx.Drop);
        Assert.True(ctx.Modified);
        Assert.Equal(lenBefore, ctx.Length);

        // TCP 载荷起点 = L4Offset + dataOffset*4（PayloadOffset 是 L4 段起点，含 TCP 头）
        var dataOff = (ctx.Buffer[ctx.L4Offset + PacketParser.OFF_TCP_DATAOFF] >> 4) * 4;
        var text = Encoding.ASCII.GetString(ctx.Buffer, ctx.L4Offset + dataOff, ctx.Length - (ctx.L4Offset + dataOff));
        Assert.Contains("User-Agent: Chrome/131", text);
        Assert.Equal(1, metrics.HttpRewrites);
    }

    // ------------------------------------------------------------------
    // 8) IPv6 端到端：Hop Limit 改写
    // ------------------------------------------------------------------

    [Fact]
    public void Ipv6HopLimit_RewrittenTo64()
    {
        var metrics = new Metrics();
        var pipeline = PcapReplayHarness.BuildStandardPipeline(new Settings(), metrics, new NatTable());

        var pkt = PcapReplayHarness.BuildIpv6Tcp(
            srcIp: [0x20010DB8u, 0x1u, 0u, 0x100u],
            dstIp: [0x20010DB8u, 0x2u, 0u, 0x200u],
            hopLimit: 32);
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(pipeline.Run(ctx));
        Assert.False(ctx.Drop);
        Assert.Equal(64, ctx.Buffer[ctx.IpOffset + PacketParser.OFF6_HOPLIMIT]);   // 32 → 64
        Assert.Equal(1, metrics.TtlRewrites);
    }

    // ------------------------------------------------------------------
    // 9) 探测包：入站无 NAT 期望 SYN → 管线丢弃
    // ------------------------------------------------------------------

    [Fact]
    public void InboundProbeSyn_DroppedByProbeGuard()
    {
        var metrics = new Metrics();
        var pipeline = PcapReplayHarness.BuildStandardPipeline(new Settings(), metrics, new NatTable());

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(
                srcIp: PcapReplayHarness.ServerIp, dstIp: PcapReplayHarness.ClientIp,
                sport: 443, dport: 51000, tcpFlags: 0x02),
            outbound: false);

        Assert.False(pipeline.Run(ctx));
        Assert.True(ctx.Drop);
        Assert.Equal(1, metrics.ProbeBlocked);
    }
}