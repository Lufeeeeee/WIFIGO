namespace WiFiGo.Core.State;

/// 合成时钟（PRD 20.4.3 / 20.2.10）。为 TCP timestamp 提供单调、回拨冻结、跨重启连续的时间基。
/// 铁律：单调性是硬要求，绝不倒退。
public sealed class LifecycleKeeper
{
    private readonly int _maxForwardJumpMs;
    private readonly uint _ts0;
    private readonly DateTimeOffset _epoch;

    private long _lastElapsedMs;
    private DateTimeOffset _lastWallClock;
    private uint _frozenTs;
    private bool _frozen;
    private readonly object _lock = new();

    public LifecycleKeeper(int clockHz, bool randomStart, int maxForwardJumpMs,
                           uint? persistedTs0 = null, DateTimeOffset? persistedEpoch = null)
    {
        _maxForwardJumpMs = maxForwardJumpMs;
        _epoch = persistedEpoch ?? DateTimeOffset.UtcNow;
        _ts0 = persistedTs0 ?? (randomStart ? (uint)Random.Shared.Next(1, int.MaxValue) : 1u);
        _lastWallClock = _epoch;
        _frozenTs = _ts0;
    }

    /// 下一个时间戳。单调递增；系统时间回拨期间冻结推进；前跳钳制。
    public uint NextTimestamp()
    {
        lock (_lock)
        {
            var now = DateTimeOffset.UtcNow;
            if (now < _lastWallClock) _frozen = true;

            if (_frozen)
            {
                _frozenTs = unchecked(_frozenTs + 1);
                return _frozenTs;                       // 回拨期间冻结推进，绝不倒退
            }

            var elapsedMs = (long)(now - _epoch).TotalMilliseconds;
            var jump = elapsedMs - _lastElapsedMs;
            if (jump > _maxForwardJumpMs) elapsedMs = _lastElapsedMs + _maxForwardJumpMs;   // 前跳钳制
            _lastElapsedMs = elapsedMs;

            _frozenTs = unchecked((uint)(_ts0 + elapsedMs));
            _lastWallClock = now;
            return _frozenTs;
        }
    }

    /// 持久化快照（写 state/clock.json）。
    public (uint Ts0, DateTimeOffset Epoch, uint LastTs) Snapshot()
    {
        lock (_lock) return (_ts0, _epoch, _frozenTs);
    }
}