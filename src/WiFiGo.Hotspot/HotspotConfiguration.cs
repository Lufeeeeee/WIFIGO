using Windows.Networking.NetworkOperators;
using WiFiGo.Core.Config;

namespace WiFiGo.Hotspot;

public sealed record HotspotConfiguration(
    string NetworkName,
    TetheringWiFiBand Band,
    TetheringWiFiAuthenticationKind? Authentication,
    IReadOnlyList<TetheringWiFiBand> SupportedBands,
    IReadOnlyList<TetheringWiFiAuthenticationKind> SupportedAuthentication);

public static class HotspotConfigurationRules
{
    /// 校验热点名称与密码。长度/字符集/禁用词统一委托 Defaults（PRD 20.2.1 / R-2 修复）。
    /// 返回 null 表示合法；否则返回面向用户的错误文案。
    public static string? Validate(string name, string newPassword)
    {
        var nameError = Defaults.ValidateSsid(name);
        if (nameError != null)
            return nameError;

        return Defaults.ValidatePassphrase(newPassword);
    }
}
