using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Core.State;
using WiFiGo.Features;
using WiFiGo.PacketEngine;
using Xunit;

namespace WiFiGo.UnitTests;

/// D20 探测防护（PRD 20.4.13）：只处理入站——
/// 无 NAT 期望的纯 SYN 丢弃；ICMP Timestamp/AddressMask 一律丢弃；
/// Echo Request 默认丢弃（RespondIcmpEcho=false）。
public sealed class ProbeGuardTests
{
    private static (ProbeGuard Stage, NatTable Nat) Make(Settings? settings = null, Metrics? metrics = null)
    {
        var nat = new NatTable();
        return (new ProbeGuard(settings ?? new Settings(), metrics ?? new Metrics(), nat), nat);
    }

    [Fact]
    public void InboundSyn_NoNatExpectation_Dropped()
    {
        // PRD 20.11：SYN w/o NAT drop
        var (stage, _) = Make();
        var metrics = new Metrics();
        stage = new ProbeGuard(new Settings(), metrics, new NatTable());

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(
                srcIp: PcapReplayHarness.ServerIp, dstIp: PcapReplayHarness.ClientIp,
                sport: 443, dport: 51000, tcpFlags: 0x02),
            outbound: false);

        Assert.False(stage.Process(ctx));
        Assert.True(ctx.Drop);
        Assert.Equal(1, metrics.ProbeBlocked);
    }

    [Fact]
    public void InboundSyn_WithNatExpectation_Passes()
    {
        var (stage, nat) = Make();

        // 出站 SYN 先登记 NAT 期望
        var outSyn = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 443, tcpFlags: 0x02));
        nat.Register(outSyn);

        // 入站 SYN+ACK（同一四元组反向）→ 有期望 → 放行
        var inCtx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(
                srcIp: PcapReplayHarness.ServerIp, dstIp: PcapReplayHarness.ClientIp,
                sport: 443, dport: 51000, tcpFlags: 0x12),
            outbound: false);

        Assert.True(stage.Process(inCtx));
        Assert.False(inCtx.Drop);
    }

    [Fact]
    public void OutboundSyn_Passes()
    {
        var (stage, _) = Make();
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x02));

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void InboundSynAck_NoNat_Passes()
    {
        // 纯 SYN 才视为探测；SYN+ACK 不丢（即使无 NAT 期望——由 SessionShaper 处理）
        var (stage, _) = Make();
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(
                srcIp: PcapReplayHarness.ServerIp, dstIp: PcapReplayHarness.ClientIp,
                sport: 443, dport: 51000, tcpFlags: 0x12),
            outbound: false);

        Assert.True(stage.Process(ctx));
    }

    [Fact]
    public void InboundIcmpEcho_DroppedByDefault()
    {
        var (stage, _) = Make();
        var metrics = new Metrics();
        stage = new ProbeGuard(new Settings(), metrics, new NatTable());

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Icmp(
                srcIp: PcapReplayHarness.ServerIp, dstIp: PcapReplayHarness.ClientIp,
                type: 8, payload: new byte[8]),
            outbound: false);

        Assert.False(stage.Process(ctx));
    }

    [Fact]
    public void InboundIcmpEcho_Allowed_WhenConfigured()
    {
        var settings = new Settings();
        settings.Features.ProbeGuard.RespondIcmpEcho = true;
        var (stage, _) = Make(settings);

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Icmp(
                srcIp: PcapReplayHarness.ServerIp, dstIp: PcapReplayHarness.ClientIp,
                type: 8, payload: new byte[8]),
            outbound: false);

        Assert.True(stage.Process(ctx));
    }

    [Theory]
    [InlineData(13)]   // Timestamp
    [InlineData(17)]   // Address Mask
    public void InboundIcmpProbeTypes_AlwaysDropped(byte type)
    {
        var (stage, metrics) = Make();
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Icmp(
                srcIp: PcapReplayHarness.ServerIp, dstIp: PcapReplayHarness.ClientIp,
                type: type, payload: new byte[8]),
            outbound: false);

        Assert.False(stage.Process(ctx));
        Assert.True(ctx.Drop);
    }

    [Fact]
    public void InboundIcmpTimeExceeded_Passes()
    {
        // TE（type 11）不属于探测类型 → 放行
        var (stage, _) = Make();
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Icmp(
                srcIp: PcapReplayHarness.ServerIp, dstIp: PcapReplayHarness.ClientIp,
                type: 11, payload: new byte[8]),
            outbound: false);

        Assert.True(stage.Process(ctx));
    }

    [Fact]
    public void OutboundIcmp_Passes()
    {
        var (stage, _) = Make();
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Icmp(type: 8));

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void Disabled_PipelineSkips()
    {
        var settings = new Settings();
        settings.Features.ProbeGuard.Enabled = false;
        var (stage, _) = Make(settings);
        Assert.False(stage.Enabled);

        var pipeline = new PacketPipeline([stage]);
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(
                srcIp: PcapReplayHarness.ServerIp, dstIp: PcapReplayHarness.ClientIp,
                sport: 443, dport: 51000, tcpFlags: 0x02),
            outbound: false);
        Assert.True(pipeline.Run(ctx));
    }
}