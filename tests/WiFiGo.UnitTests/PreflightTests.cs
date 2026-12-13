using WiFiGo.Core.Config;
using WiFiGo.Core.Safety;
using Xunit;

namespace WiFiGo.UnitTests;

/// 启动前检查（PRD 20.2.6）：检查表 E1010–E1013 / E4001 / E4002 + 冲突项 + 备份残留。
///
/// 环境相关性说明：管理员权限、WAN IPv4、外网可达、Wi-Fi AP 能力、端口占用
/// 均取决于测试机实际状态，本测试只验证「不抛异常 + 结构完整 + 不变量成立」，
/// 不断言具体通过/失败。外网检查含 2 s HTTP 超时，整体用 20 s CTS 兜底。
public sealed class PreflightTests : IDisposable
{
    private readonly List<string> _tempDirs = [];

    public void Dispose()
    {
        foreach (var d in _tempDirs)
            try { if (Directory.Exists(d)) Directory.Delete(d, true); } catch { /* 忽略 */ }
    }

    private static PreflightResult RunPreflight(string? stateDir = null, Settings? settings = null)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        return new Preflight(stateDir, settings).RunAsync(cts.Token).GetAwaiter().GetResult();
    }

    [Fact]
    public void RunAsync_Completes_WithAllChecklistCodes()
    {
        var result = RunPreflight();

        Assert.NotNull(result.Items);
        var codes = result.Items.Select(i => i.Code).ToHashSet();

        // 检查表全量覆盖（PRD 20.2.6）
        Assert.Contains("E1010", codes);    // 管理员权限
        Assert.Contains("E1011", codes);    // WAN IPv4
        Assert.Contains("E1012", codes);    // 外网可达
        Assert.Contains("E1013", codes);    // Wi-Fi AP 能力
        Assert.Contains("E4001", codes);    // 53 端口
        Assert.Contains("E4002", codes);    // Captive 端口
    }

    [Fact]
    public void Ok_ConsistentWithBlockingItems()
    {
        var result = RunPreflight();

        // Ok = 所有 Blocking 项均通过
        Assert.Equal(result.Items.All(i => i.Passed || !i.Blocking), result.Ok);
    }

    [Fact]
    public void AllItems_HaveCodeAndMessage()
    {
        var result = RunPreflight();

        foreach (var item in result.Items)
        {
            Assert.False(string.IsNullOrWhiteSpace(item.Code));
            Assert.False(string.IsNullOrWhiteSpace(item.Message));
        }
    }

    [Fact]
    public void BackupResidue_InfoItemPresent()
    {
        // stateDir 内有 backup.json → INFO-BACKUP 提示项（非阻塞）
        var dir = Path.Combine(Path.GetTempPath(), $"wifiGO-preflight-{Guid.NewGuid():N}");
        _tempDirs.Add(dir);
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "backup.json"), "{}");

        var result = RunPreflight(dir);

        var info = result.Items.FirstOrDefault(i => i.Code == "INFO-BACKUP");
        Assert.NotNull(info);
        Assert.True(info!.Passed);
        Assert.False(info.Blocking);
    }

    [Fact]
    public void NoBackupResidue_NoInfoItem()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"wifiGO-preflight-{Guid.NewGuid():N}");
        _tempDirs.Add(dir);
        Directory.CreateDirectory(dir);

        var result = RunPreflight(dir);

        Assert.DoesNotContain(result.Items, i => i.Code == "INFO-BACKUP");
    }

    [Fact]
    public void CaptivePortFollowsSettings()
    {
        // settings.Dns.CaptivePort=8080 → E4002 检查 8080 端口
        var settings = new Settings();
        settings.Dns.CaptivePort = 8080;

        var result = RunPreflight(settings: settings);

        var e4002 = result.Items.First(i => i.Code == "E4002");
        Assert.Contains("8080", e4002.Message);
    }
}