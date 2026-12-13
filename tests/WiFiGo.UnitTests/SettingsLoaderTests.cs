using WiFiGo.Core.Config;
using Xunit;

namespace WiFiGo.UnitTests;

/// 配置加载（PRD 20.2.1）：缺失生成默认、损坏回退、逐字段校验修正、Save/Load 往返。
/// 铁律：任何情况下不向调用方抛异常。
public sealed class SettingsLoaderTests : IDisposable
{
    private readonly List<string> _tempFiles = [];

    public void Dispose()
    {
        foreach (var f in _tempFiles)
            try { File.Delete(f); } catch { /* 忽略 */ }
    }

    private string TempPath(string name = "settings") =>
        Path.Combine(Path.GetTempPath(), $"wifiGO-cfg-{Guid.NewGuid():N}-{name}.json");

    [Fact]
    public void MissingFile_GeneratesDefaults_E6000()
    {
        var path = TempPath();
        _tempFiles.Add(path);

        var (settings, warnings) = SettingsLoader.Load(path);

        Assert.Contains(warnings, w => w.Contains("E6000"));
        Assert.True(File.Exists(path));                            // 默认配置已写盘
        Assert.Equal("ChinaNet-8F3A", settings.Hotspot.Ssid);      // 默认值
    }

    [Fact]
    public void CorruptJson_FallsBackToDefaults_E6002()
    {
        var path = TempPath();
        _tempFiles.Add(path);
        File.WriteAllText(path, "{ this is not json !!!");

        var (settings, warnings) = SettingsLoader.Load(path);

        Assert.Contains(warnings, w => w.Contains("E6002"));
        Assert.Equal("ChinaNet-8F3A", settings.Hotspot.Ssid);
    }

    [Fact]
    public void EmptyJson_AllDefaults()
    {
        var path = TempPath();
        _tempFiles.Add(path);
        File.WriteAllText(path, "{}");

        var (settings, warnings) = SettingsLoader.Load(path);

        Assert.Empty(warnings);
        Assert.Equal(128, settings.Features.Ttl.TargetV4);
        Assert.Equal(64, settings.Features.Ttl.TargetV6);
        Assert.Equal(300, settings.Shaping.MaxTotalSessions);
        Assert.Equal(120, settings.Safety.MaxRuntimeMinutes);
        Assert.Equal(80, settings.Dns.CaptivePort);
    }

    [Fact]
    public void ForbiddenSsid_FallsBackToDefault_E6001()
    {
        // PRD 20.2.1：SSID 含禁用词（wifi/hotspot/free/...）→ E6001 + 默认 SSID
        var path = TempPath();
        _tempFiles.Add(path);
        File.WriteAllText(path, """{"Hotspot":{"Ssid":"MyWiFiNet","Passphrase":"WiFiGo#2026"}}""");

        var (settings, warnings) = SettingsLoader.Load(path);

        Assert.Contains(warnings, w => w.Contains("E6001") && w.Contains("SSID"));
        Assert.Equal("ChinaNet-8F3A", settings.Hotspot.Ssid);
    }

    [Fact]
    public void TooShortPassphrase_FallsBack_E6001()
    {
        var path = TempPath();
        _tempFiles.Add(path);
        File.WriteAllText(path, """{"Hotspot":{"Ssid":"CampusNet-01","Passphrase":"short"}}""");

        var (settings, warnings) = SettingsLoader.Load(path);

        Assert.Contains(warnings, w => w.Contains("E6001") && w.Contains("密码"));
        Assert.Equal("WiFiGo#2026", settings.Hotspot.Passphrase);
        Assert.Equal("CampusNet-01", settings.Hotspot.Ssid);        // 合法 SSID 保留
    }

    [Fact]
    public void Clamps_Applied()
    {
        var path = TempPath();
        _tempFiles.Add(path);
        File.WriteAllText(path, """
            {
              "Features": { "Ttl": { "TargetV4": 0 } },
              "Safety": { "MaxRuntimeMinutes": 1 },
              "Dns": { "CaptivePort": 9999 },
              "Shaping": { "MaxTotalSessions": 1000 }
            }
            """);

        var (settings, warnings) = SettingsLoader.Load(path);

        Assert.Equal(128, settings.Features.Ttl.TargetV4);          // 0 → 128
        Assert.Equal(120, settings.Safety.MaxRuntimeMinutes);       // 1 → 120
        Assert.Equal(80, settings.Dns.CaptivePort);                 // 9999 → 80
        Assert.Equal(300, settings.Shaping.MaxTotalSessions);       // 1000 → 300
        Assert.Equal(4, warnings.Count(w => w.StartsWith("E6001") is false && w.Contains("已回退")));
    }

    [Fact]
    public void SaveLoad_Roundtrip()
    {
        var path = TempPath();
        _tempFiles.Add(path);

        var original = new Settings();
        original.Hotspot.Ssid = "CampusNet-01";
        original.Hotspot.Passphrase = "Campus#2026";
        original.Hotspot.MaxClients = 5;
        original.Features.Ttl.TargetV4 = 64;
        original.Features.Tls.Mode = "all";
        original.Dns.MaxQps = 500;
        original.Shaping.MaxTotalSessions = 400;

        SettingsLoader.Save(original, path);
        var (loaded, warnings) = SettingsLoader.Load(path);

        Assert.Empty(warnings);
        Assert.Equal("CampusNet-01", loaded.Hotspot.Ssid);
        Assert.Equal("Campus#2026", loaded.Hotspot.Passphrase);
        Assert.Equal(5, loaded.Hotspot.MaxClients);
        Assert.Equal(64, loaded.Features.Ttl.TargetV4);
        Assert.Equal("all", loaded.Features.Tls.Mode);
        Assert.Equal(500, loaded.Dns.MaxQps);
        Assert.Equal(400, loaded.Shaping.MaxTotalSessions);
    }

    [Fact]
    public void CommentsAndTrailingCommas_Tolerated()
    {
        // JsonSerializerOptions：跳过注释 + 允许尾逗号
        var path = TempPath();
        _tempFiles.Add(path);
        File.WriteAllText(path, """
            {
              // 注释行
              "Hotspot": {
                "Ssid": "CampusNet-01",
                "MaxClients": 7,
              },
            }
            """);

        var (settings, warnings) = SettingsLoader.Load(path);

        Assert.Empty(warnings);
        Assert.Equal("CampusNet-01", settings.Hotspot.Ssid);
        Assert.Equal(7, settings.Hotspot.MaxClients);
    }
}