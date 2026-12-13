using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Features;
using Xunit;

namespace WiFiGo.UnitTests;

/// 端口策略（PRD 20.4.12 / 20.11）：Apple 推送端口 5223/5228/5230、P2P、DoT 853 出站阻断。
public sealed class PortPolicyTests
{
    [Theory]
    [InlineData(5223)]
    [InlineData(5228)]
    [InlineData(5230)]
    public void BlockedConfiguredPorts_Dropped(int port)
    {
        // 默认 BlockPorts = [5223, 5228, 5230]
        var metrics = new Metrics();
        var stage = new PortPolicy(new Settings(), metrics);

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: (ushort)port));
        Assert.False(stage.Process(ctx));
        Assert.True(ctx.Drop);
    }

    [Fact]
    public void UdpBlockedPort_Dropped()
    {
        // 端口语义对 TCP/UDP 都生效
        var stage = new PortPolicy(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Udp(dport: 5223));
        Assert.False(stage.Process(ctx));
        Assert.True(ctx.Drop);
    }

    [Fact]
    public void NormalPorts_Pass()
    {
        var stage = new PortPolicy(new Settings(), new Metrics());

        foreach (var port in new ushort[] { 80, 443, 53, 8080 })
        {
            var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: port));
            Assert.True(stage.Process(ctx));
            Assert.False(ctx.Drop);
        }
    }

    [Fact]
    public void P2PPort_Dropped()
    {
        var stage = new PortPolicy(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: 6881));

        Assert.False(stage.Process(ctx));
        Assert.True(ctx.Drop);
    }

    [Fact]
    public void DotPort853_Dropped()
    {
        var stage = new PortPolicy(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: 853));

        Assert.False(stage.Process(ctx));
        Assert.True(ctx.Drop);
    }

    [Fact]
    public void Inbound_BlockedPort_Passes()
    {
        // 只阻断出站
        var stage = new PortPolicy(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: 5223), outbound: false);

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void P2PDisabled_Passes()
    {
        var settings = new Settings();
        settings.Features.PortPolicy.BlockP2P = false;
        settings.Features.PortPolicy.BlockDot = false;
        var stage = new PortPolicy(settings, new Metrics());

        var p2p = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: 6881));
        var dot = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: 853));
        Assert.True(stage.Process(p2p));
        Assert.True(stage.Process(dot));
    }

    [Fact]
    public void CustomBlockPorts_Applied()
    {
        var settings = new Settings();
        settings.Features.PortPolicy.BlockPorts = [9000];
        var stage = new PortPolicy(settings, new Metrics());

        var blocked = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: 9000));
        var allowed = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: 5223));   // 默认集合被替换
        Assert.False(stage.Process(blocked));
        Assert.True(stage.Process(allowed));
    }
}