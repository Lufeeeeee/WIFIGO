using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Features;
using WiFiGo.PacketEngine;
using Xunit;

namespace WiFiGo.UnitTests;

/// D25 UnifiedPath（PRD 20.4.14）：源/目命中透传 CIDR（默认 172.24.9.106/32）→ 标记 Passthrough。
/// 本阶段只标记、从不丢包、从不改写。
public sealed class PassthroughStageTests
{
    [Fact]
    public void DstPortal_Marked()
    {
        var stage = new PassthroughStage(new Settings());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dstIp: PcapReplayHarness.PortalIp));

        Assert.True(stage.Process(ctx));
        Assert.True(ctx.Passthrough);
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void SrcPortal_Marked()
    {
        var stage = new PassthroughStage(new Settings());
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(srcIp: PcapReplayHarness.PortalIp, dstIp: PcapReplayHarness.ClientIp));

        Assert.True(stage.Process(ctx));
        Assert.True(ctx.Passthrough);
    }

    [Fact]
    public void NonPortal_NotMarked()
    {
        var stage = new PassthroughStage(new Settings());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp());

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Passthrough);
    }

    [Fact]
    public void CustomCidr_Applied()
    {
        var settings = new Settings();
        settings.Wan.PassthroughCidrs = ["192.168.50.0/24"];
        var stage = new PassthroughStage(settings);

        var hit = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dstIp: 0xC0A83201));    // 192.168.50.1
        var miss = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dstIp: 0xC0A83301));    // 192.168.51.1

        Assert.True(stage.Process(hit));
        Assert.True(hit.Passthrough);
        Assert.True(stage.Process(miss));
        Assert.False(miss.Passthrough);
    }

    [Fact]
    public void EmptyCidr_Disabled()
    {
        var settings = new Settings();
        settings.Wan.PassthroughCidrs = [];
        var stage = new PassthroughStage(settings);
        Assert.False(stage.Enabled);

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dstIp: PcapReplayHarness.PortalIp));
        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Passthrough);
    }

    [Fact]
    public void MalformedCidr_Ignored()
    {
        var settings = new Settings();
        settings.Wan.PassthroughCidrs = ["not-a-cidr", "10.0.0.0/99", ""];
        var stage = new PassthroughStage(settings);
        Assert.False(stage.Enabled);
    }

    [Fact]
    public void Pipeline_PassthroughHit_SkipsAllRewrites()
    {
        // 端到端：Portal 流量整包原生指纹——TTL/IPID/TOS 全部不动
        var settings = new Settings();
        var metrics = new Metrics();
        var pipeline = PcapReplayHarness.BuildStandardPipeline(settings, metrics, new WiFiGo.PacketEngine.NatTable());

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dstIp: PcapReplayHarness.PortalIp, ttl: 64, tos: 0x10, id: 0x1234));

        Assert.True(pipeline.Run(ctx));
        Assert.True(ctx.Passthrough);
        Assert.False(ctx.Drop);
        Assert.False(ctx.Modified);
        Assert.Equal(64, ctx.Buffer[ctx.IpOffset + PacketParser.OFF_TTL]);
        Assert.Equal(0x10, ctx.Buffer[ctx.IpOffset + PacketParser.OFF_TOS]);
        Assert.Equal(0x1234, PacketParser.ReadUInt16BE(ctx.Buffer, ctx.IpOffset + PacketParser.OFF_ID));
    }
}