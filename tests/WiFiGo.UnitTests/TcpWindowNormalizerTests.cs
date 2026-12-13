using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Features;
using WiFiGo.PacketEngine;
using Xunit;

namespace WiFiGo.UnitTests;

/// D5 TCP 窗口归一化（PRD 20.4.5）：仅纯 SYN 包 window 统一为配置值。
public sealed class TcpWindowNormalizerTests
{
    private static ushort WindowOf(PacketContext ctx) =>
        PacketParser.ReadUInt16BE(ctx.Buffer, ctx.L4Offset + PacketParser.OFF_TCP_WINDOW);

    [Fact]
    public void PureSyn_Window8192_RewrittenTo65535()
    {
        // PRD 20.11：SYN 29200→65535（构造器默认 window=8192，同理验证）
        var stage = new TcpWindowNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x02);
        var ctx = PcapReplayHarness.ParseCtx(pkt);
        Assert.Equal(8192, WindowOf(ctx));

        Assert.True(stage.Process(ctx));
        Assert.Equal(65535, WindowOf(ctx));
        Assert.True(ctx.Modified);
    }

    [Fact]
    public void PureSyn_Window29200_RewrittenTo65535()
    {
        var stage = new TcpWindowNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x02);
        var ctx = PcapReplayHarness.ParseCtx(pkt);
        PacketParser.WriteUInt16BE(ctx.Buffer, ctx.L4Offset + PacketParser.OFF_TCP_WINDOW, 29200);

        Assert.True(stage.Process(ctx));
        Assert.Equal(65535, WindowOf(ctx));
    }

    [Fact]
    public void AckOnly_Unchanged()
    {
        var stage = new TcpWindowNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x10);   // 纯 ACK
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(stage.Process(ctx));
        Assert.Equal(8192, WindowOf(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void SynAck_Unchanged()
    {
        var stage = new TcpWindowNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x12);   // SYN+ACK
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(stage.Process(ctx));
        Assert.Equal(8192, WindowOf(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void CustomSynWindow_Applied()
    {
        var settings = new Settings();
        settings.Features.TcpWindow.SynWindow = 14600;
        var stage = new TcpWindowNormalizer(settings, new Metrics());

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x02));
        Assert.True(stage.Process(ctx));
        Assert.Equal(14600, WindowOf(ctx));
    }

    [Fact]
    public void AlreadyTarget_Unchanged()
    {
        var stage = new TcpWindowNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x02);
        var ctx = PcapReplayHarness.ParseCtx(pkt);
        PacketParser.WriteUInt16BE(ctx.Buffer, ctx.L4Offset + PacketParser.OFF_TCP_WINDOW, 65535);

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }
}