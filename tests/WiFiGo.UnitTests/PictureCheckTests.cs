using WiFiGo.Probe;
using Xunit;

namespace WiFiGo.UnitTests;

/// 画像自检（PRD 20.7.1）：A1–A8 + A11 九项；硬项（A1/A6/A8）失败 → Score ≤ 59；
/// 0 采样项默认判过。
public sealed class PictureCheckTests
{
    private static CheckItem Item(PictureReport report, string id) =>
        report.Items.First(i => i.Id == id);

    [Fact]
    public void NoSamples_AllDefaultPass_Score100()
    {
        var report = new PictureCheck().Run();

        Assert.Equal(9, report.Items.Count);
        Assert.All(report.Items, i => Assert.True(i.Passed, $"{i.Id} 应默认通过：{i.Detail}"));
        Assert.Equal(100, report.Score);
    }

    [Fact]
    public void A1_TtlMixed_FailsHard_CapsScore59()
    {
        // PRD 20.11：A1 TTL 不一致 → 硬项失败
        var check = new PictureCheck();
        check.RecordTtl(64);
        check.RecordTtl(64);
        check.RecordTtl(65);

        var report = check.Run();

        Assert.False(Item(report, "A1").Passed);
        Assert.True(report.Score <= 59);
    }

    [Fact]
    public void A1_TtlUniform_Passes()
    {
        var check = new PictureCheck();
        for (var i = 0; i < 10; i++) check.RecordTtl(128);

        var report = check.Run();
        Assert.True(Item(report, "A1").Passed);
    }

    [Fact]
    public void A2_IpidNonZero_Fails()
    {
        var check = new PictureCheck();
        check.RecordIpidDf(0);
        check.RecordIpidDf(0x1234);      // DF 包 IPID 非 0

        var report = check.Run();
        Assert.False(Item(report, "A2").Passed);
    }

    [Fact]
    public void A2_IpidAllZero_Passes()
    {
        var check = new PictureCheck();
        for (var i = 0; i < 5; i++) check.RecordIpidDf(0);

        Assert.True(Item(check.Run(), "A2").Passed);
    }

    [Fact]
    public void A3_TsSlopeStable_Passes_UnstableFails()
    {
        var stable = new PictureCheck();
        for (var i = 0; i < 5; i++) stable.RecordTsSlope(1000.0);        // 恒定斜率
        Assert.True(Item(stable.Run(), "A3").Passed);

        var unstable = new PictureCheck();
        unstable.RecordTsSlope(1000);
        unstable.RecordTsSlope(2000);
        unstable.RecordTsSlope(100);
        unstable.RecordTsSlope(5000);
        Assert.False(Item(unstable.Run(), "A3").Passed);                 // 相对方差 > 1%
    }

    [Fact]
    public void A4_SynOptions_MatchesTemplate()
    {
        var template = new byte[] { 0x02, 0x04, 0x05, 0xB4 };
        var check = new PictureCheck();
        check.SetSynTemplate(template);
        check.RecordSynOptions(template);
        check.RecordSynOptions(template);

        var report = check.Run();
        Assert.True(Item(report, "A4").Passed);

        // 偏离模板 → 失败
        var deviant = new PictureCheck();
        deviant.SetSynTemplate(template);
        deviant.RecordSynOptions(template);
        deviant.RecordSynOptions([0x01, 0x01, 0x02, 0x03]);
        Assert.False(Item(deviant.Run(), "A4").Passed);
    }

    [Fact]
    public void A5_UaMixed_Fails()
    {
        var check = new PictureCheck();
        check.RecordUserAgent("Chrome/131");
        check.RecordUserAgent("Firefox/120");

        Assert.False(Item(check.Run(), "A5").Passed);
    }

    [Fact]
    public void A6_DnsBlacklistForwarded_FailsHard()
    {
        // PRD 20.11：A6 黑名单外发 → 硬项失败
        var check = new PictureCheck();
        check.RecordDnsUpstreamBlacklist(false);
        check.RecordDnsUpstreamBlacklist(true);      // 黑名单域名被转发上游

        var report = check.Run();
        Assert.False(Item(report, "A6").Passed);
        Assert.True(report.Score <= 59);
    }

    [Fact]
    public void A7_SessionOverLimit_Fails()
    {
        var check = new PictureCheck();
        check.SetSessionCount(400, 300);

        Assert.False(Item(check.Run(), "A7").Passed);
    }

    [Fact]
    public void A7_SessionWithinLimit_Passes()
    {
        var check = new PictureCheck();
        check.SetSessionCount(100, 300);

        Assert.True(Item(check.Run(), "A7").Passed);
    }

    [Fact]
    public void A8_Ipv6Exposed_FailsHard()
    {
        // PRD 20.11：A8 LAN 侧 IPv6 暴露 → 硬项失败
        var check = new PictureCheck();
        check.SetIpv6Exposure(true);

        var report = check.Run();
        Assert.False(Item(report, "A8").Passed);
        Assert.True(report.Score <= 59);
    }

    [Fact]
    public void A11_Ja3Mixed_Fails()
    {
        var check = new PictureCheck();
        check.RecordJa3("e7d705a379271cc0a569dbf082977393");
        check.RecordJa3("d87f8f54554051a55cd16f3a243585ca");

        Assert.False(Item(check.Run(), "A11").Passed);
    }

    [Fact]
    public void HardFailure_CapsEvenWithAllOtherItemsPassing()
    {
        // 仅 A6 失败、其余全过 → Score 被钳到 ≤ 59
        var check = new PictureCheck();
        check.RecordTtl(128);
        check.RecordDnsUpstreamBlacklist(true);
        check.SetIpv6Exposure(false);
        check.SetSessionCount(10, 300);

        var report = check.Run();
        Assert.True(report.Score <= 59);
        Assert.True(Item(report, "A1").Passed);
        Assert.True(Item(report, "A8").Passed);
    }

    [Fact]
    public void Run_IsRepeatable()
    {
        var check = new PictureCheck();
        check.RecordTtl(64);
        check.RecordUserAgent("Chrome/131");

        var r1 = check.Run();
        var r2 = check.Run();
        Assert.Equal(r1.Score, r2.Score);
        Assert.Equal(r1.Items.Count, r2.Items.Count);
    }
}