using WiFiGo.Hotspot;
using Xunit;

namespace WiFiGo.UnitTests;

public sealed class HotspotConfigurationRulesTests
{
    [Theory]
    [InlineData(1, 0)]
    [InlineData(32, 8)]
    [InlineData(32, 63)]
    public void AcceptsSupportedBoundaryLengths(int nameLength, int passwordLength)
    {
        Assert.Null(HotspotConfigurationRules.Validate(
            new string('N', nameLength), new string('P', passwordLength)));
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(33, 0)]
    [InlineData(1, 7)]
    [InlineData(1, 64)]
    public void RejectsInvalidLengths(int nameLength, int passwordLength)
    {
        Assert.NotNull(HotspotConfigurationRules.Validate(
            new string('N', nameLength), new string('P', passwordLength)));
    }

    [Theory]
    [InlineData(" WiFiGO", "")]
    [InlineData("WiFiGO ", "")]
    [InlineData("WiFi\nGO", "")]
    [InlineData("我的热点", "")]
    [InlineData("WiFiGO", " password")]
    [InlineData("WiFiGO", "password ")]
    [InlineData("WiFiGO", "pass\tword")]
    [InlineData("WiFiGO", "passwordé")]
    public void RejectsUnsupportedCharacters(string name, string password)
    {
        var error = HotspotConfigurationRules.Validate(name, password);

        Assert.NotNull(error);
        if (password.Length > 0)
        {
            Assert.DoesNotContain(password, error);
        }
    }

    [Fact]
    public void AcceptsInteriorSpacesAndPunctuation()
    {
        Assert.Null(HotspotConfigurationRules.Validate("Home Lab #2", "a safe pass!"));
    }

    // R-2 修复：命中禁用词（不区分大小写子串）的 SSID 必须被拒，即便密码合法。
    [Theory]
    [InlineData("WiFiGO")]          // 含 "wifi"
    [InlineData("MyHotspot")]       // 含 "hotspot"
    [InlineData("FZRJ-Student")]    // 含学校标识 "fzrj" / "fzrj-student"
    [InlineData("free wifi")]       // 含 "free" 与 "wifi"
    [InlineData("iPadShare")]       // 含 "ipad"
    public void RejectsForbiddenSsidTokens(string ssid)
    {
        Assert.NotNull(HotspotConfigurationRules.Validate(ssid, "a safe pass!"));
    }

    // 普通仿生名称（不含禁用词）应被接受。
    [Theory]
    [InlineData("Campus Lab")]
    [InlineData("Library 2F")]
    [InlineData("Room 305")]
    public void AcceptsBionicSsidWithoutForbiddenTokens(string ssid)
    {
        Assert.Null(HotspotConfigurationRules.Validate(ssid, "a safe pass!"));
    }
}
