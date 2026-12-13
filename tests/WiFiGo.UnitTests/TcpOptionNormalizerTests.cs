using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Features;
using WiFiGo.PacketEngine;
using Xunit;

namespace WiFiGo.UnitTests;

/// D4 TCP SYN 选项归一化（PRD 20.4.4）：仅纯 SYN、等长替换、绝不改 TCP 头长度。
public sealed class TcpOptionNormalizerTests
{
    // 内置 20 字节模板：MSS(1460) + NOP + WS(8) + SACKOK + TS(全 0，值由 D3 填充)
    private static readonly byte[] ExpectedTemplate =
    [
        0x02, 0x04, 0x05, 0xB4,
        0x01,
        0x03, 0x03, 0x08,
        0x04, 0x02,
        0x08, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    private static byte[] OptionsOf(PacketContext ctx) =>
        ctx.Buffer.AsSpan(ctx.L4Offset + 20, (ctx.Buffer[ctx.L4Offset + PacketParser.OFF_TCP_DATAOFF] >> 4) * 4 - 20).ToArray();

    [Fact]
    public void Syn_20ByteOptions_ReplacedWithTemplate()
    {
        var metrics = new Metrics();
        var stage = new TcpOptionNormalizer(new Settings(), metrics);

        // 与原模板不同的 20 字节选项（MSS 1400 / WS 6 / TSval 非零）
        var pkt = PcapReplayHarness.BuildIpv4Tcp(dport: 443, tcpFlags: 0x02,
            tcpOptions: PcapReplayHarness.SynOptions20(mss: 1400, ws: 6, tsval: 0x11223344));
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(stage.Process(ctx));
        Assert.Equal(ExpectedTemplate, OptionsOf(ctx));
        Assert.True(ctx.Modified);
        Assert.Equal(1, metrics.SynRewrites);
    }

    [Fact]
    public void Syn_28ByteOptions_Unchanged()
    {
        // 长度不同 → 放弃（改长度会同时改变 dataOffset 与 IP 总长）
        var stage = new TcpOptionNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv4Tcp(dport: 443, tcpFlags: 0x02,
            tcpOptions: PcapReplayHarness.SynOptions28());
        var ctx = PcapReplayHarness.ParseCtx(pkt);
        var before = OptionsOf(ctx);

        Assert.True(stage.Process(ctx));
        Assert.Equal(before, OptionsOf(ctx));
        Assert.False(ctx.Modified);
        // dataOffset 不变（铁律：不得改变 TCP 头长度）
        Assert.Equal(12, ctx.Buffer[ctx.L4Offset + PacketParser.OFF_TCP_DATAOFF] >> 4);
    }

    [Fact]
    public void SynAck_Unchanged()
    {
        var stage = new TcpOptionNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x12,   // SYN+ACK
            tcpOptions: PcapReplayHarness.SynOptions20());
        var ctx = PcapReplayHarness.ParseCtx(pkt);
        var before = OptionsOf(ctx);

        Assert.True(stage.Process(ctx));
        Assert.Equal(before, OptionsOf(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void NonSyn_Unchanged()
    {
        var stage = new TcpOptionNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x10,   // 纯 ACK
            tcpOptions: PcapReplayHarness.SynOptions20());
        var ctx = PcapReplayHarness.ParseCtx(pkt);
        var before = OptionsOf(ctx);

        Assert.True(stage.Process(ctx));
        Assert.Equal(before, OptionsOf(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void NoOptions_Unchanged()
    {
        var stage = new TcpOptionNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x02);   // 无选项（dataOffset 5）
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void LowMss_OriginalValuePreserved()
    {
        // MSS 下限保护：原 MSS 512 < 536 → 保留原值，其余按模板
        var stage = new TcpOptionNormalizer(new Settings(), new Metrics());
        var pkt = PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x02,
            tcpOptions: PcapReplayHarness.SynOptions20(mss: 512, ws: 6, tsval: 0x11223344));
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(stage.Process(ctx));
        var opts = OptionsOf(ctx);
        Assert.Equal(0x0200, PacketParser.ReadUInt16BE(opts, 2));   // MSS 仍为 512（< 536 下限保护）
        Assert.Equal(0x01, opts[4]);                                 // NOP 保持
        Assert.Equal(8, opts[7]);                                    // WS 按模板覆盖为 8
        Assert.Equal(0x08, opts[10]);                                // TS 保持模板结构
        Assert.True(ctx.Modified);
    }

    [Fact]
    public void CustomTemplate_Applied()
    {
        var settings = new Settings();
        // 自定义 8 字节模板：MSS(1460) + NOP + WS(4)
        settings.Features.TcpOption.SynTemplate = [0x02, 0x04, 0x05, 0xB4, 0x01, 0x03, 0x03, 0x04];
        var stage = new TcpOptionNormalizer(settings, new Metrics());

        var opts = new byte[8];
        opts[0] = 0x02; opts[1] = 0x04; PacketParser.WriteUInt16BE(opts, 2, 1400);
        opts[4] = 0x01; opts[5] = 0x03; opts[6] = 0x03; opts[7] = 6;
        var pkt = PcapReplayHarness.BuildIpv4Tcp(tcpFlags: 0x02, tcpOptions: opts);
        var ctx = PcapReplayHarness.ParseCtx(pkt);

        Assert.True(stage.Process(ctx));
        Assert.Equal([0x02, 0x04, 0x05, 0xB4, 0x01, 0x03, 0x03, 0x04], OptionsOf(ctx));
        Assert.Equal(7, ctx.Buffer[ctx.L4Offset + PacketParser.OFF_TCP_DATAOFF] >> 4);   // 长度未变
    }

    [Fact]
    public void NullTemplate_UsesBuiltin20()
    {
        var settings = new Settings();
        settings.Features.TcpOption.SynTemplate = null;
        var stage = new TcpOptionNormalizer(settings, new Metrics());

        Assert.Equal(20, stage.SynTemplate.Length);
        Assert.Equal(ExpectedTemplate, stage.SynTemplate);
    }
}