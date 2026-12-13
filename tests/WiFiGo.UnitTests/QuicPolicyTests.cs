using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Features;
using Xunit;

namespace WiFiGo.UnitTests;

/// QUIC 策略（PRD 20.4.11 / 20.11）：出站 UDP:443 静默丢弃；TCP:443 仅观测。
public sealed class QuicPolicyTests
{
    [Fact]
    public void OutboundUdp443_Blocked()
    {
        // 默认 Mode="block"
        var metrics = new Metrics();
        var stage = new QuicPolicy(new Settings(), metrics);

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Udp(dport: 443));
        Assert.False(stage.Process(ctx));
        Assert.True(ctx.Drop);
        Assert.Equal(1, metrics.QuicBlocked);
    }

    [Fact]
    public void InboundUdp443_Passes()
    {
        var stage = new QuicPolicy(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Udp(dport: 443), outbound: false);

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void Tcp443_Passes()
    {
        var stage = new QuicPolicy(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: 443));

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void UdpOtherPort_Passes()
    {
        var stage = new QuicPolicy(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Udp(dport: 80));

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void ModeAllow_Udp443Passes()
    {
        var settings = new Settings();
        settings.Features.Quic.Mode = "allow";
        var stage = new QuicPolicy(settings, new Metrics());

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Udp(dport: 443));
        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void Disabled_PipelineSkips()
    {
        var settings = new Settings();
        settings.Features.Quic.Enabled = false;
        var stage = new QuicPolicy(settings, new Metrics());
        Assert.False(stage.Enabled);

        var pipeline = new WiFiGo.PacketEngine.PacketPipeline([stage]);
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Udp(dport: 443));
        Assert.True(pipeline.Run(ctx));
        Assert.False(ctx.Drop);
    }
}