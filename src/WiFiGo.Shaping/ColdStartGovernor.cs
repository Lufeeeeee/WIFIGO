using System.Diagnostics;

namespace WiFiGo.Shaping;

/// 冷启动阶段（PRD 20.6.3 / D23）。
public enum StartupPhase
{
    Idle,
    Bootstrap,
    Ramp,
    Steady
}

/// 冷启动三阶段速率治理（PRD 20.6.3，D23 流量阶跃收敛）。
///
/// | 阶段       | 时间窗  | 会话上限 | SYN/s | DNS QPS | 下行限速   |
/// |------------|---------|----------|-------|---------|------------|
/// | Bootstrap  | 0–10 s  | 0        | 2     | 3       | 32 KB/s    |
/// | Ramp       | 10–60 s | 80       | 15    | 20      | 2 MB/s     |
/// | Steady     | >60 s   | 300      | 60    | 300     | 无限       |
///
/// 注意：Bootstrap 是限速不是断网（FR-22 修正说明）。
/// DownstreamKbpsCap 按 PRD 表格取值，单位为 KB/s（32 / 2048 / int.MaxValue=无限）；
/// TrafficShaper 消费时按 KB/s → 字节/秒 换算。
public sealed class ColdStartGovernor
{
    // PRD 20.6.3 固定参数表
    private const int BootstrapMs = 10_000;
    private const int RampMs = 60_000;

    private readonly object _sync = new();
    private long _beginTicks;
    private StartupPhase _phase = StartupPhase.Idle;

    public ColdStartGovernor()
    {
        _beginTicks = Stopwatch.GetTimestamp();
    }

    public StartupPhase Phase
    {
        get { lock (_sync) return _phase; }
    }

    /// 阶段变更事件（订阅方需自行线程安全）。
    public event Action<StartupPhase>? PhaseChanged;

    /// T0：进入 Bootstrap 并开始计时。
    public void Begin()
    {
        lock (_sync)
        {
            _beginTicks = Stopwatch.GetTimestamp();
            SetPhaseLocked(StartupPhase.Bootstrap);
        }
    }

    /// 每 1 s 调用：按流逝时间推进 Bootstrap → Ramp → Steady。
    public void Tick()
    {
        lock (_sync)
        {
            if (_phase == StartupPhase.Idle) return;

            var elapsedMs = (Stopwatch.GetTimestamp() - _beginTicks) * 1000.0 / Stopwatch.Frequency;

            if (_phase == StartupPhase.Bootstrap && elapsedMs >= BootstrapMs)
                SetPhaseLocked(StartupPhase.Ramp);
            else if (_phase == StartupPhase.Ramp && elapsedMs >= RampMs)
                SetPhaseLocked(StartupPhase.Steady);
        }
    }

    /// 所有客户端断开：回退到 Bootstrap 并重新计时（D26：重启后重新走冷启动曲线）。
    public void OnAllClientsGone() => Begin();

    // ---- 阶段参数（PRD 20.6.3 表）----

    /// 会话上限。Idle 未开始时按最保守的 Bootstrap 值处理。
    public int MaxSessions => Phase switch
    {
        StartupPhase.Ramp => 80,
        StartupPhase.Steady => 300,
        _ => 0,   // Idle / Bootstrap
    };

    /// 每秒新建 SYN 上限。
    public int SynPerSec => Phase switch
    {
        StartupPhase.Ramp => 15,
        StartupPhase.Steady => 60,
        _ => 2,   // Idle / Bootstrap
    };

    /// DNS QPS 上限。
    public int DnsQps => Phase switch
    {
        StartupPhase.Ramp => 20,
        StartupPhase.Steady => 300,
        _ => 3,   // Idle / Bootstrap
    };

    /// 下行限速（KB/s）。int.MaxValue = 无限（Steady）。
    public int DownstreamKbpsCap => Phase switch
    {
        StartupPhase.Ramp => 2048,
        StartupPhase.Steady => int.MaxValue,
        _ => 32,   // Idle / Bootstrap
    };

    /// 下行限速换算为字节/秒（无限时返回极大值，供令牌桶 SetRate 使用）。
    public double DownstreamBytesPerSec
    {
        get
        {
            var cap = DownstreamKbpsCap;
            return cap == int.MaxValue ? double.MaxValue / 4 : cap * 1024.0;
        }
    }

    private void SetPhaseLocked(StartupPhase next)
    {
        if (_phase == next) return;
        _phase = next;
        PhaseChanged?.Invoke(next);
    }
}