using System.Text;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Features;
using Xunit;

namespace WiFiGo.UnitTests;

/// D7 明文 HTTP 头归一化（PRD 20.4.7）：仅出站 TCP:80、严格等长替换 User-Agent / Accept-Language。
/// 新值 < 旧值 → 补 0x20；= 旧值 → 覆盖；> 旧值 → 放弃；无 \r\n\r\n → 跳过；443 不处理。
public sealed class HttpHeaderNormalizerTests
{
    private static byte[] HttpPayload(string ua, string acceptLanguage = "en-US,en;q=0.9") =>
        Encoding.ASCII.GetBytes(
            $"GET /index.html HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: {ua}\r\nAccept-Language: {acceptLanguage}\r\n\r\n");

    // TCP 载荷起点 = L4Offset + dataOffset*4（PayloadOffset 是 L4 段起点，含 TCP 头）
    private static string PayloadOf(WiFiGo.PacketEngine.PacketContext ctx)
    {
        var dataOff = (ctx.Buffer[ctx.L4Offset + WiFiGo.PacketEngine.PacketParser.OFF_TCP_DATAOFF] >> 4) * 4;
        var start = ctx.L4Offset + dataOff;
        return Encoding.ASCII.GetString(ctx.Buffer, start, ctx.Length - start);
    }

    [Fact]
    public void ShortOldUa_ReplacedAndPadded()
    {
        var settings = new Settings();
        settings.Features.HttpHeader.UserAgent = "Chrome/131";                 // 10 字节
        var metrics = new Metrics();
        var stage = new HttpHeaderNormalizer(settings, metrics);

        var ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";                  // 41 字节 > 10
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: HttpPayload(ua)));

        Assert.True(stage.Process(ctx));
        var payload = PayloadOf(ctx);
        Assert.Contains("User-Agent: Chrome/131", payload);
        // 等长：UA 值区 = 新值(10) + (41-10) 个空格
        Assert.Contains("Chrome/131" + new string(' ', 31) + "\r\n", payload);
        Assert.True(ctx.Modified);
        Assert.Equal(1, metrics.HttpRewrites);
    }

    [Fact]
    public void LongNewUa_Abandoned()
    {
        // 默认 UA（约 110 字节）> 旧值（11 字节）→ UA 放弃，绝不改包长
        var stage = new HttpHeaderNormalizer(new Settings(), new Metrics());
        var ua = "short-agent";                                                // 11 字节
        var payload = HttpPayload(ua);
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: payload));

        Assert.True(stage.Process(ctx));
        var after = PayloadOf(ctx);
        Assert.Contains("User-Agent: short-agent\r\n", after);    // UA 行保持原样
        Assert.Equal(payload.Length, after.Length);               // 包长不变
        // 注：Accept-Language 新旧等长（14 字节）→ 允许被覆盖，故 Modified 可为 true
    }

    [Fact]
    public void EqualLengthUa_Overwritten()
    {
        var settings = new Settings();
        settings.Features.HttpHeader.UserAgent = "AAAA";
        var stage = new HttpHeaderNormalizer(settings, new Metrics());

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: HttpPayload("BBBB")));
        Assert.True(stage.Process(ctx));
        Assert.Contains("User-Agent: AAAA\r\n", PayloadOf(ctx));
    }

    [Fact]
    public void DoubleUserAgent_OnlyFirstRewritten()
    {
        // PRD 20.11：畸形双 UA → 只改第一个
        var settings = new Settings();
        settings.Features.HttpHeader.UserAgent = "XXXXXX";
        var stage = new HttpHeaderNormalizer(settings, new Metrics());

        var payloadBytes = Encoding.ASCII.GetBytes(
            "GET / HTTP/1.1\r\nHost: h\r\nUser-Agent: YYYYYY\r\nUser-Agent: YYYYYY\r\n\r\n");
        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: payloadBytes));

        Assert.True(stage.Process(ctx));
        var payload = PayloadOf(ctx);
        Assert.Contains("User-Agent: XXXXXX\r\n", payload);                    // 第一个已改
        Assert.Contains("User-Agent: YYYYYY\r\n", payload);                    // 第二个不动
    }

    [Fact]
    public void AcceptLanguage_Replaced()
    {
        var settings = new Settings();
        settings.Features.HttpHeader.AcceptLanguage = "zh-CN";                 // 5 字节
        var stage = new HttpHeaderNormalizer(settings, new Metrics());

        // 旧值 "en-US,en"（8 字节）≥ 5 → 替换 + 补 3 空格
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: HttpPayload("agent", "en-US,en")));
        Assert.True(stage.Process(ctx));
        Assert.Contains("Accept-Language: zh-CN   \r\n", PayloadOf(ctx));
    }

    [Fact]
    public void Port443_Skipped()
    {
        var stage = new HttpHeaderNormalizer(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 443, payload: HttpPayload("agent")));

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void Inbound_Skipped()
    {
        var stage = new HttpHeaderNormalizer(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: HttpPayload("agent")), outbound: false);

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void IncompleteHeader_Skipped()
    {
        // 载荷无 \r\n\r\n（头不完整）→ 跳过，不缓存跨包
        var stage = new HttpHeaderNormalizer(new Settings(), new Metrics());
        var partial = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nUser-Agent: YYYYYYYYYYYYYYYY\r\nHost: h");
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: partial));

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void NonHttpPayload_Skipped()
    {
        var stage = new HttpHeaderNormalizer(new Settings(), new Metrics());
        var junk = Encoding.ASCII.GetBytes("JUNK DATA JUNK DATA JUNK DATA JUNK\r\n\r\n");
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: junk));

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void ShortPayload_Skipped()
    {
        // PayloadLength < 16 → 跳过
        var stage = new HttpHeaderNormalizer(new Settings(), new Metrics());
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: Encoding.ASCII.GetBytes("GET /")));

        Assert.True(stage.Process(ctx));
        Assert.False(ctx.Modified);
    }

    [Fact]
    public void CaseInsensitiveHeaderName_Matched()
    {
        var settings = new Settings();
        settings.Features.HttpHeader.UserAgent = "ZZZZZZ";
        var stage = new HttpHeaderNormalizer(settings, new Metrics());

        var payloadBytes = Encoding.ASCII.GetBytes(
            "GET / HTTP/1.1\r\nHOST: h\r\nuser-agent: WWWWWW\r\n\r\n");   // 小写头名
        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: payloadBytes));

        Assert.True(stage.Process(ctx));
        Assert.Contains("user-agent: ZZZZZZ\r\n", PayloadOf(ctx));
    }
}