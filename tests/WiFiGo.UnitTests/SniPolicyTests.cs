using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Features;
using Xunit;

namespace WiFiGo.UnitTests;

/// SNI 策略（PRD 20.4.9 / 20.5.x）：黑名单 block → 丢弃；allow/captive → NoTlsRewrite；
/// 通配符 *.domain 匹配 apex 与子域；规则文件缺失 → 全放行。
public sealed class SniPolicyTests : IDisposable
{
    private readonly List<string> _tempFiles = [];

    public void Dispose()
    {
        foreach (var f in _tempFiles)
            try { File.Delete(f); } catch { /* 忽略 */ }
    }

    private string WriteBlacklist(params string[] lines)
    {
        var path = Path.Combine(Path.GetTempPath(), $"wifiGO-sni-{Guid.NewGuid():N}.txt");
        File.WriteAllLines(path, lines);
        _tempFiles.Add(path);
        return path;
    }

    private static SniPolicy MakePolicy(string blacklistContent, Settings? settings = null)
    {
        settings ??= new Settings();
        settings.Dns.BlacklistFile = blacklistContent;
        return new SniPolicy(settings, new Metrics());
    }

    [Fact]
    public void BlockListed_Sni_Dropped()
    {
        var path = WriteBlacklist("block courier.push.apple.com");
        var metrics = new Metrics();
        var settings = new Settings();
        settings.Dns.BlacklistFile = path;
        var policy = new SniPolicy(settings, metrics);

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("courier.push.apple.com"));
        Assert.False(policy.Process(ctx));
        Assert.True(ctx.Drop);
        Assert.Equal(1, metrics.SniBlocked);
    }

    [Fact]
    public void Allowed_Sni_NoTlsRewrite()
    {
        var path = WriteBlacklist("allow baidu.com");
        var policy = MakePolicy(path);

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("baidu.com"));
        Assert.True(policy.Process(ctx));
        Assert.True(ctx.NoTlsRewrite);
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void CaptiveAction_TreatedAsAllow()
    {
        // captive 行按 allow 处理（portal 域名不改写）
        var path = WriteBlacklist("captive captive.apple.com");
        var policy = MakePolicy(path);

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("captive.apple.com"));
        Assert.True(policy.Process(ctx));
        Assert.True(ctx.NoTlsRewrite);
    }

    [Fact]
    public void Wildcard_MatchesApexAndSubdomains()
    {
        var path = WriteBlacklist("block *.tracking.example.com");
        var policy = MakePolicy(path);

        var sub = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("cdn.tracking.example.com"));
        Assert.False(policy.Process(sub));                    // 子域命中

        var apex = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("tracking.example.com"));
        Assert.False(policy.Process(apex));                   // apex 也命中（实现注释明确包含）

        var unrelated = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("tracking.example.org"));
        Assert.True(policy.Process(unrelated));               // 不同域放行
        Assert.False(unrelated.NoTlsRewrite);
    }

    [Fact]
    public void AllowBeatsBlock_SameDomain()
    {
        // allow 优先：同一域名同时出现 block 与 allow → 放行（NoTlsRewrite）
        var path = WriteBlacklist("block baidu.com", "allow baidu.com");
        var policy = MakePolicy(path);

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("baidu.com"));
        Assert.True(policy.Process(ctx));
        Assert.True(ctx.NoTlsRewrite);
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void CommentsAndBlankLines_Ignored()
    {
        var path = WriteBlacklist("# 注释行", "", "   ", "block bad.example.com");
        var policy = MakePolicy(path);

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("bad.example.com"));
        Assert.False(policy.Process(ctx));
    }

    [Fact]
    public void Inbound_Skipped()
    {
        var path = WriteBlacklist("block courier.push.apple.com");
        var policy = MakePolicy(path);

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildTlsClientHelloPacket("courier.push.apple.com"), outbound: false);
        Assert.True(policy.Process(ctx));
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void NonPort443_Skipped()
    {
        var path = WriteBlacklist("block courier.push.apple.com");
        var policy = MakePolicy(path);

        var ctx = PcapReplayHarness.ParseCtx(
            PcapReplayHarness.BuildIpv4Tcp(dport: 80, payload: PcapReplayHarness.BuildClientHelloRecord("courier.push.apple.com")));
        Assert.True(policy.Process(ctx));
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void MissingFile_AllPass()
    {
        var settings = new Settings();
        settings.Dns.BlacklistFile = Path.Combine(Path.GetTempPath(), $"wifiGO-missing-{Guid.NewGuid():N}.txt");
        var policy = new SniPolicy(settings, new Metrics());

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("anything.example.com"));
        Assert.True(policy.Process(ctx));
        Assert.False(ctx.Drop);
    }

    [Fact]
    public void NoSni_Passes()
    {
        // 无 SNI（ECH 等）→ 放行 + sni.empty 计数
        var metrics = new Metrics();
        var settings = new Settings();
        settings.Dns.BlacklistFile = WriteBlacklist("block courier.push.apple.com");
        var policy = new SniPolicy(settings, metrics);

        var ctx = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket(sni: null));
        Assert.True(policy.Process(ctx));
        Assert.False(ctx.Drop);
        Assert.Equal(1, metrics.Get("sni.empty"));
    }

    [Fact]
    public void Reload_PicksUpNewRules()
    {
        var path = WriteBlacklist("allow baidu.com");
        var settings = new Settings();
        settings.Dns.BlacklistFile = path;
        var policy = new SniPolicy(settings, new Metrics());

        var before = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("evil.example.com"));
        Assert.True(policy.Process(before));                       // 初始无规则 → 放行

        File.AppendAllText(path, "\nblock evil.example.com\n");
        policy.Reload();

        var after = PcapReplayHarness.ParseCtx(PcapReplayHarness.BuildTlsClientHelloPacket("evil.example.com"));
        Assert.False(policy.Process(after));                       // 重载后命中
    }
}