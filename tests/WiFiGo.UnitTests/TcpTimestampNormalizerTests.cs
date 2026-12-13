using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Core.State;
using WiFiGo.Features;
using WiFiGo.PacketEngine;
using Xunit;

namespace WiFiGo.UnitTests;

/// D3 TCP Timestamp 归一化（PRD 20.4.3）：单调、对称 delta、重启连续性、前跳钳制。
public sealed class TcpTimestampNormalizerTests
{
    // TS 选项在 20 字节选项区中的位置：kind/len 在 +10/+11，TSval 在 +12，TSecr 在 +16
    private static int TsOptOffset(PacketContext ctx) => ctx.L4Offset + 20 + 10;

    private static byte[] SynWithTs(uint tsval, uint tsecr = 0) => PcapReplayHarness.SynOptions20(
        mss: 1460, ws: 8, tsval: tsval, tsecr: tsecr);

    [Fact]
    public void Outbound_Syn_TsvalRewrittenToClock()
    {
        var clock = new LifecycleKeeper(1000, false, 60000, persistedTs0: 100_000, persistedEpoch: DateTimeOffset.UtcNow);
        var stage = new TcpTimestampNormalizer(new Settings(), new Metrics(), clock);

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x02, tcpOptions: SynWithTs(1000)));
        Assert.True(stage.Process(ctx));

        var newTs = PacketParser.ReadUInt32BE(ctx.Buffer, TsOptOffset(ctx) + 2);
        Assert.NotEqual(1000u, newTs);
        Assert.True(newTs >= 100_000);           // 时钟值 ≥ ts0
    }

    [Fact]
    public void Outbound_MonotonicAcrossPackets()
    {
        var clock = new LifecycleKeeper(1000, false, 60000, persistedTs0: 100_000, persistedEpoch: DateTimeOffset.UtcNow);
        var stage = new TcpTimestampNormalizer(new Settings(), new Metrics(), clock);

        var ctx1 = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x02, tcpOptions: SynWithTs(1000)));
        Assert.True(stage.Process(ctx1));
        var ts1 = PacketParser.ReadUInt32BE(ctx1.Buffer, TsOptOffset(ctx1) + 2);

        Thread.Sleep(10);

        var ctx2 = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x02, tcpOptions: SynWithTs(2000)));
        Assert.True(stage.Process(ctx2));
        var ts2 = PacketParser.ReadUInt32BE(ctx2.Buffer, TsOptOffset(ctx2) + 2);

        Assert.True(ts2 > ts1);                  // 严格单调
    }

    [Fact]
    public void Inbound_TSecrAdjustedByDelta()
    {
        var clock = new LifecycleKeeper(1000, false, 60000, persistedTs0: 100_000, persistedEpoch: DateTimeOffset.UtcNow);
        var stage = new TcpTimestampNormalizer(new Settings(), new Metrics(), clock);

        // 出站 SYN：TSval 1000 → 时钟值，delta = 新值 - 1000
        var outCtx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x02, tcpOptions: SynWithTs(1000)));
        Assert.True(stage.Process(outCtx));
        var newTs = PacketParser.ReadUInt32BE(outCtx.Buffer, TsOptOffset(outCtx) + 2);
        var delta = unchecked((uint)(newTs - 1000));

        // 入站同流（源/目、端口对称反转）：TSecr 5000 → 5000 - delta
        var inPkt = PcapReplayHarness.BuildIpv4Tcp(
            srcIp: PcapReplayHarness.ServerIp, dstIp: PcapReplayHarness.ClientIp,
            sport: 443, dport: 51000, tcpFlags: 0x10,
            tcpOptions: PcapReplayHarness.SynOptions20(mss: 1460, ws: 8, tsval: 0, tsecr: 5000));
        var inCtx = PcapReplayHarness.ParseCtx(inPkt, outbound: false);

        Assert.True(stage.Process(inCtx));
        var ecr = PacketParser.ReadUInt32BE(inCtx.Buffer, TsOptOffset(inCtx) + 6);
        Assert.Equal(unchecked(5000u - delta), ecr);
        Assert.True(inCtx.Modified);
    }

    [Fact]
    public void Inbound_NoBaseline_Unchanged()
    {
        // 无出站基线 → 不调整 TSecr
        var stage = new TcpTimestampNormalizer(new Settings(), new Metrics());
        var inPkt = PcapReplayHarness.BuildIpv4Tcp(
            srcIp: PcapReplayHarness.ServerIp, dstIp: PcapReplayHarness.ClientIp,
            sport: 443, dport: 51000, tcpFlags: 0x10,
            tcpOptions: PcapReplayHarness.SynOptions20(mss: 1460, ws: 8, tsval: 0, tsecr: 5000));
        var inCtx = PcapReplayHarness.ParseCtx(inPkt, outbound: false);

        Assert.True(stage.Process(inCtx));
        Assert.Equal(5000u, PacketParser.ReadUInt32BE(inCtx.Buffer, TsOptOffset(inCtx) + 6));
        Assert.False(inCtx.Modified);
    }

    [Fact]
    public void LifecycleKeeper_MonotonicAcrossCalls()
    {
        var keeper = new LifecycleKeeper(1000, false, 60000);
        uint prev = 0;
        // 单调不回退（同一毫秒内 elapsed 不变 → 允许相等；跨毫秒必须严格前进）
        for (var i = 0; i < 100; i++)
        {
            var t = keeper.NextTimestamp();
            Assert.True(t >= prev);
            prev = t;
        }

        Thread.Sleep(5);                          // 跨过时钟 tick
        var t2 = keeper.NextTimestamp();
        Assert.True(t2 > prev);                   // 时钟前进 → 严格递增
    }

    [Fact]
    public void LifecycleKeeper_ForwardJumpClamped()
    {
        // epoch 在 1 小时前、maxForwardJump=1000ms → 首次取值钳制为 ts0 + 1000
        var epoch = DateTimeOffset.UtcNow.AddSeconds(-3600);
        var keeper = new LifecycleKeeper(1000, false, 1000, persistedTs0: 5000, persistedEpoch: epoch);

        Assert.Equal(6000u, keeper.NextTimestamp());
    }

    [Fact]
    public void LifecycleKeeper_RestartContinuity()
    {
        // PRD 20.11：restart continuity —— 持久化 ts0/epoch 重建后不回退
        var epoch = DateTimeOffset.UtcNow.AddSeconds(-5);
        var k1 = new LifecycleKeeper(1000, false, 60000, persistedTs0: 7777, persistedEpoch: epoch);
        var t1 = k1.NextTimestamp();
        var (ts0, snapEpoch, lastTs) = k1.Snapshot();
        Assert.Equal(7777u, ts0);
        Assert.Equal(t1, lastTs);

        var k2 = new LifecycleKeeper(1000, false, 60000, persistedTs0: ts0, persistedEpoch: snapEpoch);
        var t2 = k2.NextTimestamp();
        Assert.True(t2 >= lastTs);
    }

    [Fact]
    public void LifecycleKeeper_WallClockRollback_FrozenAndIncrement()
    {
        // 墙钟回拨（epoch 在未来）→ 冻结并逐次 +1
        var futureEpoch = DateTimeOffset.UtcNow.AddSeconds(60);
        var keeper = new LifecycleKeeper(1000, false, 60000, persistedTs0: 10_000, persistedEpoch: futureEpoch);

        var t1 = keeper.NextTimestamp();
        var t2 = keeper.NextTimestamp();
        Assert.Equal(t1 + 1, t2);
    }
}