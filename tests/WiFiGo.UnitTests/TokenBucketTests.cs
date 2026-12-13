using WiFiGo.Shaping;
using Xunit;

namespace WiFiGo.UnitTests;

/// 令牌桶（限流基础设施）：速率 / 突发 / 补充 / SetRate。
public sealed class TokenBucketTests
{
    [Fact]
    public void Rate100_Burst10_EleventhTakesFail()
    {
        // PRD 20.11：100/s burst 10 → 第 11 次失败
        var bucket = new TokenBucket(ratePerSec: 100, burst: 10);

        for (var i = 0; i < 10; i++)
            Assert.True(bucket.TryTake(), $"第 {i + 1} 次取令牌应成功");

        Assert.False(bucket.TryTake());          // 第 11 次失败
    }

    [Fact]
    public void Refill_OverTime()
    {
        var bucket = new TokenBucket(ratePerSec: 1000, burst: 1);

        Assert.True(bucket.TryTake());
        Assert.False(bucket.TryTake());          // 立即再取失败

        Thread.Sleep(20);                        // 1000/s → 20ms 约补 20 个（上限 burst=1）
        Assert.True(bucket.TryTake());
    }

    [Fact]
    public void SetRateZero_NoRefill()
    {
        var bucket = new TokenBucket(ratePerSec: 1000, burst: 5);

        for (var i = 0; i < 5; i++)
            Assert.True(bucket.TryTake());      // 取空桶
        Assert.False(bucket.TryTake());

        bucket.SetRate(0);                       // 停止补充
        Thread.Sleep(50);
        Assert.False(bucket.TryTake());          // 速率 0 → 永不回补
    }

    [Fact]
    public void AmountExceedingBurst_Fails()
    {
        var bucket = new TokenBucket(ratePerSec: 100, burst: 10);

        Assert.False(bucket.TryTake(11));        // 超过桶容量
        Assert.True(bucket.TryTake(10));         // 恰好等于容量
    }

    [Fact]
    public void ZeroOrNegativeAmount_Succeeds()
    {
        var bucket = new TokenBucket(ratePerSec: 100, burst: 10);

        Assert.True(bucket.TryTake(0));
        Assert.True(bucket.TryTake(-1));
    }

    [Fact]
    public void RateAndBurstProperties()
    {
        var bucket = new TokenBucket(ratePerSec: 100, burst: 10);
        Assert.Equal(100, bucket.Rate);
        Assert.Equal(10, bucket.Burst);

        bucket.SetRate(50);
        Assert.Equal(50, bucket.Rate);
    }
}