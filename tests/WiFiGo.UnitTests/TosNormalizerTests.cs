using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Features;
using WiFiGo.PacketEngine;
using Xunit;

namespace WiFiGo.UnitTests;

/// D6 TOS/DSCP 归一化（PRD 20.4.6）：非零 TOS 清零；PreserveEf 时 EF(0xB8) 保留；
/// IPv6 只清 Traffic Class，Version / Flow Label 必须保留。
public sealed class TosNormalizerTests
{
    [Fact]
    public void Ipv4_NonZeroTos_Zeroed()
    {
        // PRD 20.11：BE 0x10 → 0
        var stage = new TosNormalizer(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(tos: 0x10));

        Assert.True(stage.Process(ctx));
        Assert.Equal(0, ctx.Buffer[ctx.IpOffset + PacketParser.OFF_TOS]);
        Assert.True(ctx.Modified);
    }

    [Fact]
    public void Ipv4_ZeroTos_Unchanged()
    {
        var stage = new TosNormalizer(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(tos: 0));

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void Ipv4_EfPreserved_ByDefault()
    {
        // PRD 20.11：EF 0xB8 preserve
        var stage = new TosNormalizer(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(tos: 0xB8));

        Assert.True(stage.Process(ctx));
        Assert.Equal(0xB8, ctx.Buffer[ctx.IpOffset + PacketParser.OFF_TOS]);
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void Ipv4_EfZeroed_WhenPreserveDisabled()
    {
        var settings = new Settings();
        settings.Features.Tos.PreserveEf = false;
        var stage = new TosNormalizer(settings, new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(tos: 0xB8));

        Assert.True(stage.Process(ctx));
        Assert.Equal(0, ctx.Buffer[ctx.IpOffset + PacketParser.OFF_TOS]);
    }

    [Fact]
    public void Ipv6_EfTrafficClass_Preserved()
    {
        // TC=0xB8、FlowLabel=0：字节0 = 0x6B（版本6 + TC高4位 B），字节1 = 0x80（TC低4位 8 + FlowLabel 高4位 0）
        var stage = new TosNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv6Tcp(
            [0x20010DB8, 0, 0, 1], [0x20010DB8, 0, 0, 2], trafficClass: 0xB8);
        var ctx = PcapReplayHarness.ParseCtx(pkt);
        Assert.Equal(0x6B, ctx.Buffer[0]);
        Assert.Equal(0x80, ctx.Buffer[1]);

        Assert.True(stage.Process(ctx));
        Assert.Equal(0x6B, ctx.Buffer[0]);
        Assert.Equal(0x80, ctx.Buffer[1]);
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void Ipv6_NonEfTrafficClass_Cleared_VersionAndFlowLabelKept()
    {
        // TC=0x10、FlowLabel=0xF0000（字节1 低 4 位 = F）：字节0 = 0x61，字节1 = 0x0F
        var stage = new TosNormalizer(new Settings(), new Metrics());
        // FlowLabel 高 4 位写入字节1 低半：手工构造（harness 的 trafficClass 只占 TC）
        var pkt = PcapReplayHarness.BuildIpv6Tcp(
            [0x20010DB8, 0, 0, 1], [0x20010DB8, 0, 0, 2], trafficClass: 0x10);
        pkt[1] |= 0x0F;                              // FlowLabel 高 4 位 = F
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(stage.Process(ctx));
        Assert.Equal(0x60, ctx.Buffer[0]);   // Version 6 保留，TC 高 4 位清零
        Assert.Equal(0x0F, ctx.Buffer[1]);   // FlowLabel 高 4 位保留，TC 低 4 位清零
        Assert.True(ctx.Modified);
    }

    [Fact]
    public void Ipv6_ZeroTrafficClass_Unchanged()
    {
        var stage = new TosNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv6Tcp(
            [0x20010DB8, 0, 0, 1], [0x20010DB8, 0, 0, 2], trafficClass: 0);
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }
}