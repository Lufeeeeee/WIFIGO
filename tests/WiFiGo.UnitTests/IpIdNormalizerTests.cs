using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Features;
using WiFiGo.PacketEngine;
using Xunit;

namespace WiFiGo.UnitTests;

/// D2 IPv4 IP ID 归一化（PRD 20.4.2 / 20.11 矩阵：DF=1→0；DF=0 递增；分片组同 Id）。
public sealed class IpIdNormalizerTests
{
    private static ushort IdOf(PacketContext ctx) =>
        PacketParser.ReadUInt16BE(ctx.Buffer, ctx.IpOffset + PacketParser.OFF_ID);

    [Fact]
    public void DfSet_IdZeroed()
    {
        var metrics = new Metrics();
        var stage = new IpIdNormalizer(new Settings(), metrics);

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(df: true, id: 0x1234));
        Assert.True(stage.Process(ctx));
        Assert.Equal(0, IdOf(ctx));
        Assert.True(ctx.Modified);
        Assert.Equal(1, metrics.IpIdRewrites);
    }

    [Fact]
    public void DfNotSet_SequentialPerFlow()
    {
        var stage = new IpIdNormalizer(new Settings(), new Metrics());

        for (uint expected = 1; expected <= 3; expected++)
        {
            var ctx = PcapReplayHarness.ParseCtx(
                PcapReplayHarness.BuildIpv4Tcp(df: false, id: 0x1234, sport: 51000, dport: 443));
            Assert.True(stage.Process(ctx));
            Assert.Equal(expected, IdOf(ctx));
        }
    }

    [Fact]
    public void DifferentFlows_IndependentCounters()
    {
        var stage = new IpIdNormalizer(new Settings(), new Metrics());

        var a1 = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(df: false, dport: 443, sport: 51000));
        Assert.True(stage.Process(a1));
        Assert.Equal(1, IdOf(a1));

        var b1 = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(df: false, dport: 80, sport: 52000));
        Assert.True(stage.Process(b1));
        Assert.Equal(1, IdOf(b1));                    // 独立流 → 独立计数

        var a2 = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(df: false, dport: 443, sport: 51000));
        Assert.True(stage.Process(a2));
        Assert.Equal(2, IdOf(a2));
    }

    [Fact]
    public void FragmentGroup_SameId()
    {
        // PRD 20.11：分片组 3 片 同 Id。MF/offset 三种形态，端点相同。
        var stage = new IpIdNormalizer(new Settings(), new Metrics());

        var f1 = PcapReplayHarness.BuildIpv4Fragment(id: 0x1234, flagsFrag: 0x2000, payload: new byte[100]); // MF=1, off=0
        var f2 = PcapReplayHarness.BuildIpv4Fragment(id: 0x1234, flagsFrag: 0x2008, payload: new byte[100]); // MF=1, off=1
        var f3 = PcapReplayHarness.BuildIpv4Fragment(id: 0x1234, flagsFrag: 0x0008, payload: new byte[100]); // MF=0, off=1

        ushort? id = null;
        foreach (var f in new[] { f1, f2, f3 })
        {
            var ctx = PcapReplayHarness.ParseCtx(f);
            Assert.True(ctx.IsFragment);
            Assert.True(stage.Process(ctx));
            id ??= IdOf(ctx);
            Assert.Equal(id, IdOf(ctx));              // 三片必须同 Id
        }
        Assert.Equal((ushort)1, id);                  // 首片计数值 1
    }

    [Fact]
    public void DifferentFragmentGroups_DifferentIds()
    {
        var stage = new IpIdNormalizer(new Settings(), new Metrics());

        var g1 = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Fragment(srcIp: 0x0A000064, dstIp: 0x0A000002, flagsFrag: 0x2000, payload: new byte[100]));
        var g2 = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Fragment(srcIp: 0x0A000065, dstIp: 0x0A000002, flagsFrag: 0x2000, payload: new byte[100]));

        Assert.True(stage.Process(g1));
        Assert.True(stage.Process(g2));
        Assert.Equal(1, IdOf(g1));
        Assert.Equal(1, IdOf(g2));                    // 不同端点 → 独立端点键
    }

    [Fact]
    public void ZeroWhenDfDisabled_DfPacketsUseCounter()
    {
        var settings = new Settings();
        settings.Features.IpId.ZeroWhenDf = false;
        var stage = new IpIdNormalizer(settings, new Metrics());

        var ctx1 = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(df: true, id: 0x1234));
        Assert.True(stage.Process(ctx1));
        Assert.Equal(1, IdOf(ctx1));                  // DF 不再清零，走 per-flow 计数

        var ctx2 = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(df: true, id: 0x1234));
        Assert.True(stage.Process(ctx2));
        Assert.Equal(2, IdOf(ctx2));
    }

    [Fact]
    public void Disabled_Unchanged()
    {
        var settings = new Settings();
        settings.Features.IpId.Enabled = false;
        var stage = new IpIdNormalizer(settings, new Metrics());
        Assert.False(stage.Enabled);

        // Enabled 门控在 PacketPipeline.Run 内（stage 自身不检查），故用单阶段管线验证
        var pipeline = new PacketPipeline([stage]);
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(df: true, id: 0x1234));
        Assert.True(pipeline.Run(ctx));
        Assert.Equal(0x1234, IdOf(ctx));
        Assert.False(ctx.Modified);
    }
}