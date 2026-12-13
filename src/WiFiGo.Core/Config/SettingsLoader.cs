using System.Text.Json;
using System.Text.Json.Serialization;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Core.Errors;

namespace WiFiGo.Core.Config;

/// 配置加载器（PRD 20.2.1）。任何情况下都不抛异常给调用方。
public static class SettingsLoader
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        WriteIndented = true
    };

    /// 加载配置。
    /// 1. 文件不存在 → 返回默认值并写一份到磁盘
    /// 2. JSON 解析失败 → 返回默认值，记录 E6002
    /// 3. 字段非法 → 逐字段修正为默认值，记录被修正的字段路径
    public static (Settings Settings, IReadOnlyList<string> Warnings) Load(string path)
    {
        var warnings = new List<string>();
        Settings settings;

        try
        {
            if (!File.Exists(path))
            {
                settings = new Settings();
                try { Save(settings, path); } catch { /* 写盘失败不阻塞 */ }
                warnings.Add("E6000 · 配置文件不存在，已生成默认配置。");
                return (settings, warnings);
            }

            var json = File.ReadAllText(path);
            settings = JsonSerializer.Deserialize<Settings>(json, Options) ?? new Settings();
        }
        catch (JsonException)
        {
            warnings.Add("E6002 · 配置文件 JSON 解析失败，已回退默认配置。");
            settings = new Settings();
            return (settings, warnings);
        }
        catch (IOException)
        {
            warnings.Add("E6002 · 配置文件读取失败，已回退默认配置。");
            settings = new Settings();
            return (settings, warnings);
        }

        // 手写校验：逐字段修正
        ValidateAndFix(settings, warnings);
        return (settings, warnings);
    }

    public static void Save(Settings settings, string path)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var json = JsonSerializer.Serialize(settings, Options);
        File.WriteAllText(path, json);
    }

    private static void ValidateAndFix(Settings s, List<string> warnings)
    {
        // Hotspot.Ssid：1~32 字节 + 禁用词 → 违反回退默认
        if (Defaults.ValidateSsid(s.Hotspot.Ssid) is { } ssidError)
        {
            warnings.Add($"E6001 · SSID 非法（{ssidError}），已回退默认「{Defaults.Instance.Hotspot.Ssid}」。");
            s.Hotspot.Ssid = Defaults.Instance.Hotspot.Ssid;
        }

        // Hotspot.Passphrase：8~63 → 违反强制默认
        if (Defaults.ValidatePassphrase(s.Hotspot.Passphrase) is { } passError)
        {
            warnings.Add($"E6001 · 密码非法（{passError}），已回退默认密码。");
            s.Hotspot.Passphrase = Defaults.Instance.Hotspot.Passphrase;
        }

        // Features.Ttl.TargetV4：1~255 且 ≠ 0 → 回退 128
        if (s.Features.Ttl.TargetV4 == 0)
        {
            warnings.Add("Ttl.TargetV4 为 0，已回退 128。");
            s.Features.Ttl.TargetV4 = 128;
        }

        // Safety.MaxRuntimeMinutes：≥ 5 → 回退 120
        if (s.Safety.MaxRuntimeMinutes < 5)
        {
            warnings.Add("Safety.MaxRuntimeMinutes < 5，已回退 120。");
            s.Safety.MaxRuntimeMinutes = 120;
        }

        // Dns.CaptivePort：80 或 8080 → 回退 80
        if (s.Dns.CaptivePort is not (80 or 8080))
        {
            warnings.Add("Dns.CaptivePort 非 80/8080，已回退 80。");
            s.Dns.CaptivePort = 80;
        }

        // Shaping.MaxTotalSessions：50~450 → 回退 300
        if (s.Shaping.MaxTotalSessions is < 50 or > 450)
        {
            warnings.Add("Shaping.MaxTotalSessions 超出 50~450，已回退 300。");
            s.Shaping.MaxTotalSessions = 300;
        }
    }
}