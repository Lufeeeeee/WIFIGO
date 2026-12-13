namespace WiFiGo.PacketEngine;

/// 管线阶段接口（PRD 20.3.5）。Process 返回 false = 丢弃。
public interface IPacketStage
{
    string Name { get; }
    bool Enabled { get; }
    bool Process(PacketContext ctx);
}

/// 包管线（PRD 20.3.5）。构造时按固定顺序装配，Run 依次执行。
public sealed class PacketPipeline
{
    // volatile 数组引用：ReplaceStages 热替换 stage 数组时无锁安全——
    // 在途包沿用旧数组引用跑完，新包用新数组（模块开关双向即生效，PRD 20.8.2）。
    private volatile IPacketStage[] _stages;

    public PacketPipeline(IEnumerable<IPacketStage> stages) =>
        _stages = stages.ToArray();

    public IReadOnlyList<IPacketStage> Stages => _stages;

    /// 热替换管线阶段（编排层在功能开关切换后调用；不中断数据面）。
    public void ReplaceStages(IEnumerable<IPacketStage> stages) =>
        _stages = stages.ToArray();

    public bool Run(PacketContext ctx)
    {
        // UnifiedPath：透传 CIDR 命中 → 所有 stage 跳过（PRD 20.4.14）
        if (ctx.Passthrough) return true;

        foreach (var stage in _stages)
        {
            // UnifiedPath（PRD 20.4.14）：管线中途命中透传 CIDR（PassthroughStage 置位）→ 跳过全部后续改写
            if (ctx.Passthrough) break;
            if (!stage.Enabled) continue;
            if (!stage.Process(ctx))
            {
                ctx.Drop = true;
                return false;
            }
        }
        return true;
    }
}