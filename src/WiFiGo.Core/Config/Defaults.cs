namespace WiFiGo.Core.Config;

/// 默认值与 SSID 禁用词表（PRD 20.2.1）。
public static class Defaults
{
    public static Settings Instance { get; } = new();

    /// SSID 禁用词表（PRD 4.1.3 / 20.2.1）。命中任一词（不区分大小写）即拒绝。
    public static readonly string[] ForbiddenSsidTokens =
    [
        "wifi", "hotspot", "free", "ipad", "iphone", "android", "direct",
        "fzrj", "fzrj-student", "fzrj-lib"   // 学校标识，禁止使用
    ];

    /// 校验 SSID：长度 + 可打印 ASCII + 首尾空格 + 禁用词。返回 null 表示合法。
    public static string? ValidateSsid(string ssid)
    {
        if (string.IsNullOrEmpty(ssid) || ssid.Length is < 1 or > 32)
            return "网络名称须为 1–32 个字符。";
        if (ssid[0] == ' ' || ssid[^1] == ' ')
            return "网络名称首尾不能有空格。";
        foreach (var c in ssid)
            if (c < ' ' || c > '~')
                return "网络名称须使用可打印 ASCII 字符。";

        var lowered = ssid.ToLowerInvariant();
        foreach (var token in ForbiddenSsidTokens)
            if (lowered.Contains(token, StringComparison.Ordinal))
                return $"网络名称不能包含敏感词「{token}」，请换一个普通名称。";

        return null;
    }

    /// 校验密码：空（沿用当前）或 8–63 可打印 ASCII。返回 null 表示合法。
    public static string? ValidatePassphrase(string passphrase)
    {
        if (passphrase.Length == 0) return null;   // 留空 = 沿用当前密码
        if (passphrase.Length is < 8 or > 63)
            return "新密码须为 8–63 个字符。";
        if (passphrase[0] == ' ' || passphrase[^1] == ' ')
            return "新密码首尾不能有空格。";
        foreach (var c in passphrase)
            if (c < ' ' || c > '~')
                return "新密码须使用可打印 ASCII 字符。";
        return null;
    }
}