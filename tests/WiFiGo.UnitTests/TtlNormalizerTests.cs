using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Features;
using WiFiGo.PacketEngine;
using Xunit;

namespace WiFiGo.UnitTests;

/// D1 TTL/HopLimit 归一化（PRD 20.4.1）。
public sealed class TtlNormalizerTests
{
    private static byte TtlOf(PacketContext ctx) => ctx.Buffer[ctx.IpOffset + PacketParser.OFF_TTL];

    [Fact]
    public void Ipv4_Outbound_Ttl64_RewrittenTo128()
    {
        var settings = new Settings();
        var metrics = new Metrics();
        var stage = new TtlNormalizer(settings, metrics);

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(ttl: 64));
        Assert.True(stage.Process(ctx));
        Assert.Equal(128, TtlOf(ctx));
        Assert.True(ctx.Modified);
        Assert.Equal(1, metrics.TtlRewrites);
    }

    [Fact]
    public void Ipv4_AlreadyTarget_UnchangedAndNotDirty()
    {
        var metrics = new Metrics();
        var stage = new TtlNormalizer(new Settings(), metrics);

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(ttl: 128));
        Assert.True(stage.Process(ctx));
        Assert.Equal(128, TtlOf(ctx));
        Assert.False(ctx.Modified);                 // 已等于目标：不标脏
        Assert.Equal(0, metrics.TtlRewrites);
    }

    [Fact]
    public void Ipv4_CustomTarget_Applied()
    {
        var settings = new Settings();
        settings.Features.Ttl.TargetV4 = 32;
        var stage = new TtlNormalizer(settings, new Metrics());

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(ttl: 64));
        Assert.True(stage.Process(ctx));
        Assert.Equal(32, TtlOf(ctx));
    }

    [Fact]
    public void Disabled_Unchanged()
    {
        var settings = new Settings();
        settings.Features.Ttl.Enabled = false;
        var stage = new TtlNormalizer(settings, new Metrics());
        Assert.False(stage.Enabled);

        // Enabled 门控在 PacketPipeline.Run 内（stage 自身不检查），故用单阶段管线验证
        var pipeline = new PacketPipeline([stage]);
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(ttl: 64));
        Assert.True(pipeline.Run(ctx));
        Assert.Equal(64, TtlOf(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void Ipv6_HopLimit_RewrittenToTargetV6()
    {
        var stage = new TtlNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv6Tcp(
            [0x20010DB8, 0, 0, 1], [0x20010DB8, 0, 0, 2], hopLimit: 1);
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(stage.Process(ctx));
        Assert.Equal(64, ctx.Buffer[ctx.IpOffset + PacketParser.OFF6_HOPLIMIT]);
        Assert.True(ctx.Modified);
    }

    [Fact]
    public void IcmpTimeExceeded_PreservedByDefault()
    {
        // PreserveIcmpEmbedded 默认 true → TE 整包跳过（外层 TTL 不动）
        var stage = new TtlNormalizer(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Icmp(type: 11, ttl: 64, payload: new byte[8]));

        Assert.True(stage.Process(ctx));
        Assert.Equal(64, TtlOf(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void IcmpTimeExceeded_Rewritten_WhenPreserveDisabled()
    {
        var settings = new Settings();
        settings.Features.Ttl.PreserveIcmpEmbedded = false;
        var stage = new TtlNormalizer(settings, new Metrics());

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Icmp(type: 11, ttl: 64, payload: new byte[8]));
        Assert.True(stage.Process(ctx));
        Assert.Equal(128, TtlOf(ctx));
    }

    [Fact]
    public void IcmpNonTe_Rewritten()
    {
        // TE 豁免只针对 type 11；Echo Request 照常改写
        var stage = new TtlNormalizer(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Icmp(type: 8, ttl: 64, payload: new byte[8]));

        Assert.True(stage.Process(ctx));
        Assert.Equal(128, TtlOf(ctx));
    }
}