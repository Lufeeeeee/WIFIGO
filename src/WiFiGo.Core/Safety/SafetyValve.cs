using WiFiGo.Core.Config;

namespace WiFiGo.Core.Safety;

/// 安全阀触发原因（PRD 20.2.8）。
public enum SafetyReason { None, MaxRuntime, MaxTransfer, LikelyThrottled, ManualEmergency, ConfigInvalid }

/// 安全阀（PRD 20.2.8 / FR-27）。熔断：达到时长/流量上限、疑似被限速、手动急停时触发。
///
/// 判定逻辑（PRD 原文，精确实现）：
/// 1. uptime ≥ MaxRuntimeMinutes → Trip(MaxRuntime)
/// 2. bytesTransferred ≥ MaxTransferMb×1MB → Trip(MaxTransfer)
/// 3. 限速检测：连续 6 个 10 s 窗口 currentKbps/baselineKbps < 阈值（默认 30%）→ Trip(LikelyThrottled)；
///    任一窗口回到阈值之上则清零。基线 < 100 kbps 时不启用限速检测（避免误判）。
///
/// 触发后行为：Tripped 事件 → 上层调用 StateMachine.StopAsync() → 10 min 内拒绝再次启动（_cooldownUntil）。
public sealed class SafetyValve
{
    private const int ThrottleWindowCount = 6;      // 连续 6 个窗口
    private const double ThrottleBaselineFloorKbps = 100;   // 基线低于此值不启用检测
    private static readonly TimeSpan Cooldown = TimeSpan.FromMinutes(10);

    private readonly object _gate = new();

    private int _maxRuntimeMinutes = 120;
    private long _maxTransferBytes = 8192L * 1024 * 1024;
    private bool _throttleDetect = true;
    private double _threshold = 0.30;

    private bool _armed;
    private int _slowWindows;
    private SafetyReason _activeReason = SafetyReason.None;
    private DateTimeOffset _cooldownUntil = DateTimeOffset.MinValue;
    private string _tripDetail = "";

    /// 触发事件（reason, detail）。上层订阅后执行 StopAsync 与冷却逻辑。
    public event Action<SafetyReason, string>? Tripped;

    /// 当前是否处于武装状态（Arm 之后、Trip/Disarm 之前）。
    public bool IsArmed
    {
        get { lock (_gate) return _armed; }
    }

    /// 最近一次触发原因（None = 未触发或已解除）。
    public SafetyReason ActiveReason
    {
        get { lock (_gate) return _activeReason; }
    }

    /// 触发详情文案。
    public string TripDetail
    {
        get { lock (_gate) return _tripDetail; }
    }

    /// 冷却截止时间（触发后 10 min 内拒绝再次启动）。
    public DateTimeOffset CooldownUntil
    {
        get { lock (_gate) return _cooldownUntil; }
    }

    /// 是否仍在冷却期内。
    public bool InCooldown
    {
        get { lock (_gate) return DateTimeOffset.Now < _cooldownUntil; }
    }

    /// 武装安全阀。每次 Arm 重置窗口计数；冷却期由 InCooldown 单独判定（Arm 不清除冷却）。
    public void Arm(Settings settings)
    {
        lock (_gate)
        {
            _maxRuntimeMinutes = Math.Max(5, settings.Safety.MaxRuntimeMinutes);
            _maxTransferBytes = Math.Max(1, settings.Safety.MaxTransferMb) * 1024L * 1024L;
            _throttleDetect = settings.Safety.ThrottleDetect;
            _threshold = Math.Clamp(settings.Safety.ThrottleThresholdPercent, 1, 100) / 100.0;
            _slowWindows = 0;
            _armed = true;
        }
    }

    /// 每个采样窗口（10 s）调用一次。uptime/流量/限速三判定，命中即 Trip（幂等，只触发一次）。
    public void Tick(TimeSpan uptime, long bytesTransferred, double currentKbps, double baselineKbps)
    {
        SafetyReason? trip = null;
        string detail = "";

        lock (_gate)
        {
            if (!_armed) return;

            // 1. 时长
            if (uptime >= TimeSpan.FromMinutes(_maxRuntimeMinutes))
            {
                trip = SafetyReason.MaxRuntime;
                detail = $"运行时长已达上限 {_maxRuntimeMinutes} 分钟，自动停止以缩小暴露窗口。";
            }

            // 2. 流量
            if (trip is null && bytesTransferred >= _maxTransferBytes)
            {
                trip = SafetyReason.MaxTransfer;
                detail = $"累计流量已达上限 {_maxTransferBytes / (1024 * 1024)} MB，自动停止。";
            }

            // 3. 限速检测（连续 6 个 10 s 窗口低于基线阈值）
            if (trip is null && _throttleDetect)
            {
                if (baselineKbps < ThrottleBaselineFloorKbps)
                {
                    _slowWindows = 0;   // 基线过低（<100 kbps）不启用限速检测，避免误判
                }
                else
                {
                    var ratio = baselineKbps > 0 ? currentKbps / baselineKbps : 1;
                    if (ratio < _threshold)
                    {
                        if (++_slowWindows >= ThrottleWindowCount)
                        {
                            trip = SafetyReason.LikelyThrottled;
                            detail = $"连续 {ThrottleWindowCount} 个窗口下行速率低于基线 {Pct(_threshold)}，疑似被网关限速。";
                        }
                    }
                    else
                    {
                        _slowWindows = 0;
                    }
                }
            }
        }

        if (trip is { } reason)
            FireTrip(reason, detail);
    }

    /// 急停（热键 Safety.EmergencyHotkey）。
    public void EmergencyStop() => FireTrip(SafetyReason.ManualEmergency, "用户触发紧急停止。");

    /// 配置非法触发的熔断（由上层在配置校验失败时调用；SafetyReason.ConfigInvalid）。
    public void NotifyConfigInvalid(string reason) => FireTrip(SafetyReason.ConfigInvalid, reason);

    /// 解除武装：清除窗口计数与触发状态（不清除冷却期）。
    public void Disarm()
    {
        lock (_gate)
        {
            _armed = false;
            _slowWindows = 0;
            _activeReason = SafetyReason.None;
            _tripDetail = "";
        }
    }

    private void FireTrip(SafetyReason reason, string detail)
    {
        lock (_gate)
        {
            if (!_armed) return;    // 幂等：只触发一次
            _armed = false;
            _activeReason = reason;
            _tripDetail = detail;
            _cooldownUntil = DateTimeOffset.Now.Add(Cooldown);
        }
        Tripped?.Invoke(reason, detail);
    }

    private static string Pct(double ratio) => $"{ratio * 100:0}%";
}
