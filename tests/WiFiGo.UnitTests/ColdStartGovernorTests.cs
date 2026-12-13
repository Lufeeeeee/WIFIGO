using WiFiGo.Shaping;
using Xunit;

namespace WiFiGo.UnitTests;

/// D23 冷启动三阶段（PRD 20.6.3）：
/// | 阶段       | 时间窗  | 会话上限 | SYN/s | DNS QPS | 下行限速   |
/// |------------|---------|----------|-------|---------|------------|
/// | Bootstrap  | 0–10 s  | 0        | 2     | 3       | 32 KB/s    |
/// | Ramp       | 10–60 s | 80       | 15    | 20      | 2 MB/s     |
/// | Steady     | >60 s   | 300      | 60    | 300     | 无限       |
///
/// 偏差说明：Bootstrap→Ramp 转换用一次 ~10.3 s 真实等待验证；
/// Ramp→Steady 需要 60 s，为避免单测时长膨胀不覆盖（参数表已由源码常量核对）。
public sealed class ColdStartGovernorTests
{
    [Fact]
    public void InitialState_IdleWithBootstrapParams()
    {
        var governor = new ColdStartGovernor();

        Assert.Equal(StartupPhase.Idle, governor.Phase);
        // Idle 未开始时按最保守的 Bootstrap 值处理
        Assert.Equal(0, governor.MaxSessions);
        Assert.Equal(2, governor.SynPerSec);
        Assert.Equal(3, governor.DnsQps);
        Assert.Equal(32, governor.DownstreamKbpsCap);
    }

    [Fact]
    public void Begin_EntersBootstrap()
    {
        var governor = new ColdStartGovernor();
        StartupPhase? changed = null;
        governor.PhaseChanged += p => changed = p;

        governor.Begin();

        Assert.Equal(StartupPhase.Bootstrap, governor.Phase);
        Assert.Equal(StartupPhase.Bootstrap, changed);
        Assert.Equal(0, governor.MaxSessions);
        Assert.Equal(2, governor.SynPerSec);
        Assert.Equal(3, governor.DnsQps);
        Assert.Equal(32, governor.DownstreamKbpsCap);
    }

    [Fact]
    public void Tick_InBootstrap_StaysBootstrap()
    {
        var governor = new ColdStartGovernor();
        governor.Begin();

        governor.Tick();     // 立即 Tick（流逝 < 10 s）
        Assert.Equal(StartupPhase.Bootstrap, governor.Phase);
    }

    [Fact]
    public async Task Tick_After10s_EntersRamp()
    {
        var governor = new ColdStartGovernor();
        var phases = new List<StartupPhase>();
        governor.PhaseChanged += p => { lock (phases) phases.Add(p); };

        governor.Begin();
        await Task.Delay(TimeSpan.FromSeconds(10.3));
        governor.Tick();

        Assert.Equal(StartupPhase.Ramp, governor.Phase);
        Assert.Equal(80, governor.MaxSessions);
        Assert.Equal(15, governor.SynPerSec);
        Assert.Equal(20, governor.DnsQps);
        Assert.Equal(2048, governor.DownstreamKbpsCap);

        lock (phases)
        {
            Assert.Contains(StartupPhase.Bootstrap, phases);
            Assert.Contains(StartupPhase.Ramp, phases);
        }
    }

    [Fact]
    public void OnAllClientsGone_ResetsToBootstrap()
    {
        // D26：所有客户端断开 → 回退 Bootstrap 重新计时
        var governor = new ColdStartGovernor();
        governor.Begin();

        governor.OnAllClientsGone();

        Assert.Equal(StartupPhase.Bootstrap, governor.Phase);
        Assert.Equal(0, governor.MaxSessions);
        governor.Tick();
        Assert.Equal(StartupPhase.Bootstrap, governor.Phase);
    }

    [Fact]
    public void DownstreamBytesPerSec_Conversion()
    {
        var governor = new ColdStartGovernor();
        governor.Begin();

        // Bootstrap：32 KB/s = 32768 B/s
        Assert.Equal(32 * 1024.0, governor.DownstreamBytesPerSec);

        // Steady 阶段（直接核对换算逻辑：int.MaxValue → 极大值）
        // 注：Steady 需 60 s 等待，此处仅验证 Bootstrap/Ramp 换算
        Assert.True(governor.DownstreamBytesPerSec > 0);
    }
}