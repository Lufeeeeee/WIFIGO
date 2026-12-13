using System.Diagnostics;

namespace WiFiGo.Shaping;

/// 令牌桶限速器（PRD 20.6.1）。
/// 线程安全（lock，热路径零堆分配）；TryTake 为 O(1) 非阻塞。
/// 计时用 Stopwatch.GetTimestamp（单调时钟，无 GC 压力）。
public sealed class TokenBucket
{
    private readonly object _sync = new();
    private double _tokens;
    private long _lastTicks;
    private readonly double _tickPerSec;   // Stopwatch.Frequency
    private double _ratePerSec;
    private readonly double _burst;

    public TokenBucket(double ratePerSec, double burst)
    {
        _ratePerSec = ratePerSec > 0 ? ratePerSec : 0;
        _burst = burst > 0 ? burst : 1;
        _tokens = _burst;
        _lastTicks = Stopwatch.GetTimestamp();
        _tickPerSec = Stopwatch.Frequency;
    }

    /// 每秒补充速率（字节/秒 或 个/秒，由调用方约定单位）。
    public double Rate => Volatile.Read(ref _ratePerSec);

    /// 桶容量（突发上限）。
    public double Burst => _burst;

    /// 动态调速率（冷启动阶段切换 / 限速变更时用）。
    public void SetRate(double ratePerSec)
    {
        lock (_sync)
        {
            _ratePerSec = ratePerSec > 0 ? ratePerSec : 0;
        }
    }

    /// 非阻塞取 amount 个令牌；不足返回 false（丢弃语义，不排队）。
    public bool TryTake(double amount = 1)
    {
        if (amount <= 0) return true;

        lock (_sync)
        {
            var now = Stopwatch.GetTimestamp();
            var elapsed = now - _lastTicks;
            if (elapsed > 0)
            {
                _lastTicks = now;
                _tokens = Math.Min(_burst, _tokens + _ratePerSec * elapsed / _tickPerSec);
            }

            if (_tokens >= amount)
            {
                _tokens -= amount;
                return true;
            }
            return false;
        }
    }

    /// 当前可用令牌数（观测用，不在热路径）。
    public double Available => Volatile.Read(ref _tokens);
}