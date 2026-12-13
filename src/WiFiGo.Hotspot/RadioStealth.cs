using System.Diagnostics;
using WiFiGo.Core.Config;
using Windows.Networking.NetworkOperators;

namespace WiFiGo.Hotspot;

/// <summary>
/// 射频与 SSID 隐蔽策略（PRD D21 / FR-20 / T95，见 prd.md 4.1.3、854–887 行）。
///
/// 职责：
/// 1. SSID 命名仿生——拦截禁用词（品牌词 / 学校变体 FZRJ-* / 高识别度默认名），
///    推荐运营商风格名（CMCC-XXXX / ChinaNet-XXXX / CU_XXXX / ChinaUnicom-XXXX）
///    或纯随机十六进制名；
/// 2. 频段策略——5 GHz 优先（多数无线探针以 2.4 GHz 为主扫频段），配置可切 Auto / 2.4g；
/// 3. 加密底线——禁止开放网络（FR-20：开放热点是最强特征），密码强制 8–63 位可打印 ASCII。
///
/// 现实约束（PRD 4.1.3，不得回避）：
/// - SSID 无法隐藏（WinRT 无 Hidden 属性），只能"命名仿生 + 5 GHz 优先"降低概率；
/// - 发射功率无法调整（无公开 API）；
/// - WPS / 802.11k/v/r 无公开关闭 API，驱动支持与否不可控——本模块只记录不承诺；
/// - D21 只能降低概率、不能消除，产品文案不得承诺"射频侧不可见"。
/// </summary>
public static class RadioStealth
{
    /// 运营商风格前缀（PRD 4.1.3 D21 首选形态）。WIDS 一般不对运营商热点告警，
    /// 且宿舍区密度高、不引起注意。
    public static readonly string[] CarrierPrefixes = ["CMCC", "ChinaNet", "CU", "ChinaUnicom"];

    /// 次选形态：纯随机十六进制（无识别性）。
    private const string HexDigits = "0123456789ABCDEF";

    /// 频段配置键（与 <see cref="HotspotSettings.Band"/> 取值一致）。
    public const string BandFiveG = "5g";
    public const string BandTwoFourG = "2.4g";
    public const string BandAuto = "auto";

    /// <summary>
    /// 校验 SSID：长度 / 可打印 ASCII / 首尾空格 / 禁用词。
    /// 禁用词表委托给 <see cref="Defaults.ForbiddenSsidTokens"/>（含 wifi、hotspot、free、
    /// iphone、android、direct 及学校标识 fzrj / fzrj-student / fzrj-lib，
    /// 不区分大小写子串匹配，可拦截 FZRJ-任意变体与 FZRJ-Student 等学校 SSID 变体）。
    /// 命中禁用词返回 E6001 语义的用户提示；合法返回 null。
    /// </summary>
    public static string? ValidateSsid(string ssid) => Defaults.ValidateSsid(ssid);

    /// <summary>
    /// 校验完整热点配置（FR-20 验收门）：SSID 禁用词 + 禁止开放网络 + 密码强度 + 频段合法。
    /// 返回 null 表示可以启动；否则返回用户可读的阻止原因（调用方据此阻止启动，E6001 语义）。
    /// </summary>
    public static string? ValidateConfiguration(HotspotSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        // 1) SSID：禁用词 / 长度 / 字符集（PRD 4.1.3 命名规则）。
        if (Defaults.ValidateSsid(settings.Ssid) is { } ssidError)
        {
            return ssidError;
        }

        // 2) 禁止开放网络（FR-20：开放热点是最强特征，必须强制加密）。
        if (string.IsNullOrEmpty(settings.Passphrase))
        {
            return "热点必须设置密码（禁止开放网络，FR-20）。开放热点是最强的可识别特征。";
        }

        // 3) 密码：8–63 位可打印 ASCII，首尾无空格（WPA2-PSK 要求；WPA3-SAE 同样适用）。
        if (settings.Passphrase.Length is < 8 or > 63)
        {
            return "热点密码须为 8–63 个字符。";
        }

        if (settings.Passphrase[0] == ' ' || settings.Passphrase[^1] == ' ')
        {
            return "热点密码首尾不能有空格。";
        }

        foreach (var character in settings.Passphrase)
        {
            if (character < ' ' || character > '~')
            {
                return "热点密码须使用可打印 ASCII 字符。";
            }
        }

        // 4) 频段：只接受 5g / 2.4g / auto（大小写不敏感）。
        if (!IsKnownBand(settings.Band))
        {
            return "频段配置非法：只支持 5g（默认，优先）、2.4g 或 auto。";
        }

        return null;
    }

    /// <summary>频段配置键是否合法（5g / 2.4g / auto，大小写不敏感）。</summary>
    public static bool IsKnownBand(string? band) =>
        band?.ToLowerInvariant() is BandFiveG or BandTwoFourG or BandAuto;

    /// <summary>
    /// 把配置中的频段字符串映射为 WinRT 频段（PRD FR-20 代码骨架）：
    /// "5g" → FiveGigahertz（优先）；"2.4g" → TwoPointFourGigahertz；其余 → Auto。
    /// 实际下发前调用方仍须用 IsBandSupportedAsync 验证驱动能力（TetheringService.ConfigureAsync 已做）。
    /// </summary>
    public static TetheringWiFiBand ResolveBand(string? configuredBand) =>
        configuredBand?.ToLowerInvariant() switch
        {
            BandFiveG => TetheringWiFiBand.FiveGigahertz,
            BandTwoFourG => TetheringWiFiBand.TwoPointFourGigahertz,
            _ => TetheringWiFiBand.Auto
        };

    /// <summary>频段 → 配置键（反方向，供 UI 回显 / 序列化）。</summary>
    public static string BandToConfigKey(TetheringWiFiBand band) => band switch
    {
        TetheringWiFiBand.FiveGigahertz => BandFiveG,
        TetheringWiFiBand.TwoPointFourGigahertz => BandTwoFourG,
        _ => BandAuto
    };

    /// <summary>频段的用户可读描述（UI 状态页用）。</summary>
    public static string DescribeBand(TetheringWiFiBand band) => band switch
    {
        TetheringWiFiBand.FiveGigahertz => "5 GHz（优先，探针扫描概率低）",
        TetheringWiFiBand.TwoPointFourGigahertz => "2.4 GHz",
        TetheringWiFiBand.SixGigahertz => "6 GHz",
        _ => "自动（系统选择）"
    };

    /// <summary>
    /// 生成仿生 SSID（UI"生成仿生名"按钮，FR-20）：
    /// 约 70% 概率运营商风格（前缀 + 分隔符 + 4 位十六进制），30% 概率纯随机 8–10 位十六进制。
    /// 每个候选都过 <see cref="ValidateSsid"/>（禁用词拦截），最多重试 12 次；
    /// 全部失败则退化为 10 位随机十六进制（必然合法）。
    /// 刻意避开学校 SSID 变体：学校名字会触发 WIDS 非法 AP 判定（rogue AP 告警 + 三角定位），
    /// 热点名字要"普通且不像学校"（PRD 4.1.3 反直觉结论）。
    /// </summary>
    public static string RecommendSsid()
    {
        for (var attempt = 0; attempt < 12; attempt++)
        {
            var candidate = Random.Shared.Next(0, 10) < 7
                ? GenerateCarrierStyleName()
                : GenerateRandomHexName(Random.Shared.Next(8, 11));
            if (Defaults.ValidateSsid(candidate) is null)
            {
                Trace.TraceInformation("WiFiGO: RadioStealth recommended SSID {0} (attempt {1}).", candidate, attempt + 1);
                return candidate;
            }
        }

        var fallback = GenerateRandomHexName(10);
        Trace.TraceWarning("WiFiGO: RadioStealth SSID candidates exhausted, using hex fallback {0}.", fallback);
        return fallback;
    }

    /// 运营商风格名：前缀 + "-" 或 "_" + 4 位十六进制（如 CMCC-8F3A、CU_1D02）。
    private static string GenerateCarrierStyleName()
    {
        var prefix = CarrierPrefixes[Random.Shared.Next(CarrierPrefixes.Length)];
        var separator = prefix == "CU" ? "_" : (Random.Shared.Next(2) == 0 ? "-" : "_");
        var suffix = new string[4];
        for (var i = 0; i < suffix.Length; i++)
        {
            suffix[i] = HexDigits[Random.Shared.Next(HexDigits.Length)].ToString();
        }

        return prefix + separator + string.Concat(suffix);
    }

    /// 纯随机十六进制名（长度 8–10）。
    private static string GenerateRandomHexName(int length)
    {
        var characters = new char[length];
        for (var i = 0; i < length; i++)
        {
            characters[i] = HexDigits[Random.Shared.Next(HexDigits.Length)];
        }

        return new string(characters);
    }
}
