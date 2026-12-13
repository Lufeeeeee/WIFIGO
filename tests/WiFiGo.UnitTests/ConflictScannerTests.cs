using WiFiGo.Core.Safety;
using Xunit;

namespace WiFiGo.UnitTests;

/// 环境冲突扫描（PRD 20.2.7 / FR-26）：只读检测、不抛异常、结果结构一致。
/// 环境相关命中（VPN/EDR/虚拟网卡等）依赖测试机实际状态，测试只验证结构与不变量。
public sealed class ConflictScannerTests
{
    private static readonly HashSet<string> KnownCodes =
        ["E1101", "E1102", "E1103", "W-PROXY", "W-VNET", "W-MROUTE", "W-FW", "W-ICS"];

    [Fact]
    public void Scan_DoesNotThrow_ReturnsStructurallyValidConflicts()
    {
        var scanner = new ConflictScanner();
        var hits = scanner.Scan();

        Assert.NotNull(hits);
        foreach (var hit in hits)
        {
            Assert.False(string.IsNullOrWhiteSpace(hit.Code));
            Assert.False(string.IsNullOrWhiteSpace(hit.Name));
            Assert.False(string.IsNullOrWhiteSpace(hit.Advice));
            Assert.Contains(hit.Code, KnownCodes);
            Assert.True(Enum.IsDefined(hit.Level));
        }
    }

    [Fact]
    public void Scan_BlockLevelOnlyForKnownBlockCodes()
    {
        var hits = new ConflictScanner().Scan();

        // Block 级只允许 E1101/E1102/E1103（PRD 20.2.7：Block → 拒绝启动且无绕过按钮）
        foreach (var hit in hits.Where(h => h.Level == ConflictLevel.Block))
            Assert.Contains(hit.Code, new[] { "E1101", "E1102", "E1103" });
    }

    [Fact]
    public void Scan_IsStableAcrossCalls()
    {
        // 同一环境短时间内两次扫描 → 命中码集合一致（只读检测，无副作用）
        var scanner = new ConflictScanner();
        var first = scanner.Scan().Select(c => c.Code).OrderBy(c => c).ToArray();
        var second = scanner.Scan().Select(c => c.Code).OrderBy(c => c).ToArray();

        Assert.Equal(first, second);
    }

    [Fact]
    public void ConflictRecord_EqualityByValue()
    {
        var a = new Conflict("E1101", "代理", ConflictLevel.Block, "退出代理");
        var b = new Conflict("E1101", "代理", ConflictLevel.Block, "退出代理");
        Assert.Equal(a, b);
        Assert.NotEqual(a, a with { Level = ConflictLevel.Warn });
    }
}