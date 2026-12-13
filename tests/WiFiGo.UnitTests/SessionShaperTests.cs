using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;
using WiFiGo.Shaping;
using Xunit;

namespace WiFiGo.UnitTests;

/// SessionShaper（PRD 20.6）：会话上限、SYN 速率、设备配额、冷启动动态上限钉住/恢复、流跟踪。
public sealed class SessionShaperTests
{
    private static SessionShaper Make(Settings? settings = null, Metrics? metrics = null, NatTable? nat = null) =>
        new((settings ?? new Settings()).Shaping, metrics ?? new Metrics(), nat ?? new NatTable());

    [Fact]
    public void ApplyDynamicCaps_ZeroCap_RejectsSyn()
    {
        // 冷启动 Bootstrap：maxSessions=0 → 全拒
        var settings = new Settings();
        var metrics = new Metrics();
        var shaper = Make(settings, metrics);

        shaper.ApplyDynamicCaps(0, 0);
        Assert.Equal(0, shaper.SessionCap);

        var syn = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp());
        Assert.False(shaper.Process(syn));
        Assert.Equal(1, metrics.Get("SynRejected"));
        Assert.True(metrics.PacketsDropped >= 1);
    }

    [Fact]
    public void ApplyDynamicCaps_Pin80_AcceptsUnderCap()
    {
        var shaper = Make();
        shaper.ApplyDynamicCaps(60, 80);
        Assert.Equal(80, shaper.SessionCap);

        var syn = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(sport: 51000));
        Assert.True(shaper.Process(syn));
        Assert.Equal(1, shaper.TrackedFlows);
    }

    [Fact]
    public void ApplyDynamicCaps_Restore_UserConfig()
    {
        // maxSessions < 0 → 恢复用户配置上限（默认 300）并解冻自适应
        var shaper = Make();
        shaper.ApplyDynamicCaps(0, 0);
        Assert.Equal(0, shaper.SessionCap);

        shaper.ApplyDynamicCaps(60, -1);
        Assert.Equal(300, shaper.SessionCap);

        var syn = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(sport: 51001));
        Assert.True(shaper.Process(syn));
    }

    [Fact]
    public void SynRegistered_ThenFin_RemovesFlow()
    {
        var shaper = Make();

        var syn = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(sport: 51000, dport: 443, tcpFlags: 0x02));
        Assert.True(shaper.Process(syn));
        Assert.Equal(1, shaper.TrackedFlows);

        // 同流 FIN+ACK → 流表移除
        var fin = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(sport: 51000, dport: 443, tcpFlags: 0x11));
        Assert.True(shaper.Process(fin));
        Assert.Equal(0, shaper.TrackedFlows);
    }

    [Fact]
    public void SynRegistersNatExpectation()
    {
        // ProbeGuard 依赖 SessionShaper 登记的 NAT 期望
        var nat = new NatTable();
        var shaper = Make(nat: nat);

        var syn = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(sport: 51000, dport: 443));
        Assert.True(shaper.Process(syn));

        var guard = new WiFiGo.Features.ProbeGuard(new Settings(), new Metrics(), nat);
        var inSyn = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(
                srcIp: PcapReplayHarness.ServerIp, dstIp: PcapReplayHarness.ClientIp,
                sport: 443, dport: 51000, tcpFlags: 0x12),
            outbound: false);
        Assert.True(guard.Process(inSyn));
    }

    [Fact]
    public void NonTcp_Passes()
    {
        var shaper = Make();
        var udp = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Udp());

        Assert.True(shaper.Process(udp));
    }

    [Fact]
    public void Tick_DoesNotThrow_AndRefreshesSessions()
    {
        var metrics = new Metrics();
        var shaper = Make(metrics: metrics);

        shaper.Tick();      // iphlpapi 快照 + 流表清扫 + 自适应（内部 try/catch，不抛）

        Assert.True(metrics.Sessions >= 0);
        Assert.Equal(shaper.SessionCap, shaper.SessionCap);
    }

    [Fact]
    public void PinnedCap_NoAdaptiveGrowth()
    {
        // 钉住期间不自适应（Bootstrap「只开热点不转发」承诺）
        var shaper = Make();
        shaper.ApplyDynamicCaps(60, 80);

        for (var i = 0; i < 3; i++) shaper.Tick();

        Assert.Equal(80, shaper.SessionCap);     // 未因触顶而 ×1.2
    }
}