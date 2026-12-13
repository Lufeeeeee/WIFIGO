using WiFiGo.Core.Config;
using WiFiGo.Core.Safety;
using Xunit;

namespace WiFiGo.UnitTests;

/// 安全阀（PRD 20.9 / FR-25）：运行时长 / 累计流量 / 疑似限速三判定 + 急停 + 冷却 + 幂等。
public sealed class SafetyValveTests
{
    private static SafetyValve Armed(Settings? settings = null)
    {
        var valve = new SafetyValve();
        valve.Arm(settings ?? new Settings());
        return valve;
    }

    [Fact]
    public void NotArmed_TickDoesNothing()
    {
        var valve = new SafetyValve();
        Assert.False(valve.IsArmed);

        var tripped = 0;
        valve.Tripped += (_, _) => tripped++;

        // 远超上限的输入，但未武装 → 不触发
        valve.Tick(TimeSpan.FromHours(10), 100L * 1024 * 1024 * 1024, 1, 1000);
        Assert.Equal(0, tripped);
        Assert.Equal(SafetyReason.None, valve.ActiveReason);
    }

    [Fact]
    public void MaxRuntime_Trips()
    {
        var valve = Armed();
        SafetyReason? reason = null;
        string? detail = null;
        valve.Tripped += (r, d) => { reason = r; detail = d; };

        // 默认 MaxRuntimeMinutes=120
        valve.Tick(TimeSpan.FromMinutes(120), 0, 1000, 1000);

        Assert.Equal(SafetyReason.MaxRuntime, reason);
        Assert.Equal(SafetyReason.MaxRuntime, valve.ActiveReason);
        Assert.Contains("运行时长", detail);
        Assert.False(valve.IsArmed);
    }

    [Fact]
    public void TripIsIdempotent_EventFiresOnce()
    {
        var valve = Armed();
        var count = 0;
        valve.Tripped += (_, _) => count++;

        valve.Tick(TimeSpan.FromMinutes(120), 0, 1000, 1000);
        valve.Tick(TimeSpan.FromHours(5), 0, 1000, 1000);     // 再次触发条件
        valve.EmergencyStop();                                 // 急停也不重复触发

        Assert.Equal(1, count);
        Assert.Equal(SafetyReason.MaxRuntime, valve.ActiveReason);
    }

    [Fact]
    public void MaxTransfer_Trips()
    {
        var valve = Armed();
        SafetyReason? reason = null;
        valve.Tripped += (r, _) => reason = r;

        // 默认 MaxTransferMb=8192
        valve.Tick(TimeSpan.Zero, 8192L * 1024 * 1024, 1000, 1000);

        Assert.Equal(SafetyReason.MaxTransfer, reason);
    }

    [Fact]
    public void LikelyThrottled_AfterSixSlowWindows()
    {
        var valve = Armed();
        SafetyReason? reason = null;
        valve.Tripped += (r, _) => reason = r;

        // ThrottleThresholdPercent 默认 30%；基线 1000 kbps，当前 100 kbps → ratio 10% < 30%
        for (var i = 0; i < 5; i++)
            valve.Tick(TimeSpan.Zero, 0, 100, 1000);
        Assert.Null(reason);                       // 5 个慢窗口不够

        valve.Tick(TimeSpan.Zero, 0, 100, 1000);   // 第 6 个
        Assert.Equal(SafetyReason.LikelyThrottled, reason);
    }

    [Fact]
    public void GoodWindow_ResetsSlowStreak()
    {
        var valve = Armed();
        SafetyReason? reason = null;
        valve.Tripped += (r, _) => reason = r;

        for (var i = 0; i < 5; i++)
            valve.Tick(TimeSpan.Zero, 0, 100, 1000);   // 5 个慢窗口
        valve.Tick(TimeSpan.Zero, 0, 900, 1000);       // 好窗口 → 计数清零
        for (var i = 0; i < 5; i++)
            valve.Tick(TimeSpan.Zero, 0, 100, 1000);   // 重新累计 5 个

        Assert.Null(reason);                           // 未达连续 6 个
    }

    [Fact]
    public void LowBaseline_ThrottleDetectDisabled()
    {
        var valve = Armed();
        SafetyReason? reason = null;
        valve.Tripped += (r, _) => reason = r;

        // 基线 < 100 kbps → 不启用限速检测
        for (var i = 0; i < 20; i++)
            valve.Tick(TimeSpan.Zero, 0, 1, 50);

        Assert.Null(reason);
    }

    [Fact]
    public void Cooldown_SetAfterTrip()
    {
        var valve = Armed();
        var before = DateTimeOffset.Now;

        valve.Tick(TimeSpan.FromHours(5), 0, 1000, 1000);

        Assert.True(valve.InCooldown);
        Assert.True(valve.CooldownUntil >= before.AddMinutes(9));
        Assert.True(valve.CooldownUntil <= DateTimeOffset.Now.AddMinutes(11));
    }

    [Fact]
    public void Arm_ClampsExtremeConfig()
    {
        // MaxRuntimeMinutes=1 → 钳制 ≥5；MaxTransferMb=0 → 钳制 ≥1
        var settings = new Settings();
        settings.Safety.MaxRuntimeMinutes = 1;
        settings.Safety.MaxTransferMb = 0;
        var valve = Armed(settings);

        // 4 分钟 < 5 分钟钳制值 → 不触发
        SafetyReason? reason = null;
        valve.Tripped += (r, _) => reason = r;
        valve.Tick(TimeSpan.FromMinutes(4), 0, 1000, 1000);
        Assert.Null(reason);

        // 5 分钟 → 触发
        valve.Tick(TimeSpan.FromMinutes(5), 0, 1000, 1000);
        Assert.Equal(SafetyReason.MaxRuntime, reason);
    }

    [Fact]
    public void Arm_ClampsTransferToOneMb()
    {
        var settings = new Settings();
        settings.Safety.MaxTransferMb = 0;
        settings.Safety.MaxRuntimeMinutes = 120;
        var valve = Armed(settings);

        SafetyReason? reason = null;
        valve.Tripped += (r, _) => reason = r;

        valve.Tick(TimeSpan.Zero, 1024 * 1024 - 1, 1000, 1000);   // 差 1 字节 → 不触发
        Assert.Null(reason);
        valve.Tick(TimeSpan.Zero, 1024 * 1024, 1000, 1000);       // 恰好 1 MB → 触发
        Assert.Equal(SafetyReason.MaxTransfer, reason);
    }

    [Fact]
    public void EmergencyStop_TripsImmediately_Idempotent()
    {
        var valve = Armed();
        var count = 0;
        SafetyReason? reason = null;
        valve.Tripped += (r, _) => { count++; reason = r; };

        valve.EmergencyStop();
        Assert.Equal(1, count);
        Assert.Equal(SafetyReason.ManualEmergency, reason);

        valve.EmergencyStop();      // 幂等
        Assert.Equal(1, count);
    }

    [Fact]
    public void NotifyConfigInvalid_Trips()
    {
        var valve = Armed();
        SafetyReason? reason = null;
        valve.Tripped += (r, _) => reason = r;

        valve.NotifyConfigInvalid("SSID 非法");
        Assert.Equal(SafetyReason.ConfigInvalid, reason);
    }

    [Fact]
    public void Disarm_ClearsState()
    {
        var valve = Armed();
        valve.Tick(TimeSpan.FromHours(5), 0, 1000, 1000);
        Assert.False(valve.IsArmed);

        valve.Disarm();
        Assert.False(valve.IsArmed);
        Assert.Equal(SafetyReason.None, valve.ActiveReason);
        Assert.Equal("", valve.TripDetail);
    }
}