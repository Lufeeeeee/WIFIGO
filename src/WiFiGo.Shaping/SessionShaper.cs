using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Collections.Concurrent;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;

namespace WiFiGo.Shaping;

/// 会话整形（PRD 20.6.2 / D7）。
///
/// - 新建连接（TCP SYN 且非 ACK）：全局 SYN 令牌桶 + 单设备 SYN 令牌桶 + 会话上限检查，
///   超限丢弃新 SYN（不发 RST，避免暴露）；通过则登记 NatTable 供 ProbeGuard 使用。
/// - 流跟踪：以 (serverIp, serverPort, clientPort, proto) 为键（与 NatTable 同构，
///   出站/入站两个方向映射到同一键），FIN/RST 移除，空闲超时清扫。
/// - Tick（每 500 ms）：GetExtendedTcpTable / GetExtendedUdpTable 刷新会话总数快照、
///   按流表聚合单设备会话数、自适应上限（AdaptiveSessions=true 时连续 10 s 触顶 → ×1.2，
///   不超过 HardMaxSessions）。
public sealed class SessionShaper : IPacketStage
{
    private static readonly long FlowIdleTimeoutTicks = 120 * Stopwatch.Frequency; // 流空闲 120 s 清扫
    private const int AdaptiveStreakTicks = 20;   // 20 × 500 ms = 10 s 连续触顶
    private static readonly long DeviceBucketIdleTicks = 300 * Stopwatch.Frequency;

    private readonly ShapingSettings _settings;
    private readonly Metrics _metrics;
    private readonly NatTable _natTable;

    private readonly TokenBucket _globalSyn;
    private readonly ConcurrentDictionary<uint, DeviceSyn> _deviceSyn = new();
    private readonly ConcurrentDictionary<FlowKey, FlowInfo> _flows = new();
    private readonly ConcurrentDictionary<uint, int> _deviceSessions = new();

    private int _sessionCap;
    private int _overCapStreak;
    private long _lastTickTicks;
    private volatile bool _dynCapPinned;

    // 构造期创建一次的工厂委托（闭包缓存于字段，GetOrAdd 热路径零委托分配）
    private readonly Func<uint, DeviceSyn> _deviceSynFactory;

    public SessionShaper(ShapingSettings settings, Metrics metrics, NatTable natTable)
    {
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _metrics = metrics ?? throw new ArgumentNullException(nameof(metrics));
        _natTable = natTable ?? throw new ArgumentNullException(nameof(natTable));

        var synRate = settings.SynPerSec > 0 ? settings.SynPerSec : 60;
        var synBurst = settings.SynBurst > 0 ? settings.SynBurst : 120;
        _globalSyn = new TokenBucket(synRate, synBurst);
        _deviceSynFactory = _ => new DeviceSyn(synRate, synBurst);
        _sessionCap = settings.MaxTotalSessions > 0 ? settings.MaxTotalSessions : 300;
    }

    public string Name => "SessionShaper";
    public bool Enabled => true;

    /// 当前会话上限（自适应后）。
    public int SessionCap => Volatile.Read(ref _sessionCap);

    /// 冷启动阶段参数注入（PRD 20.6.3；编排层在 Governor.PhaseChanged 时调用）。
    /// synPerSec>0：同步全局与设备级 SYN 桶速率；maxSessions>=0：钉住会话上限并冻结自适应
    /// （0 = Bootstrap 全拒，新连接一律 RejectSyn）；maxSessions<0：恢复用户配置上限并解冻自适应。
    public void ApplyDynamicCaps(int synPerSec, int maxSessions)
    {
        if (synPerSec > 0)
        {
            _globalSyn.SetRate(synPerSec);
            foreach (var d in _deviceSyn.Values) d.Bucket.SetRate(synPerSec);
        }

        if (maxSessions >= 0)
        {
            _dynCapPinned = true;
            Volatile.Write(ref _sessionCap, maxSessions);
            _overCapStreak = 0;
        }
        else if (maxSessions < 0)
        {
            _dynCapPinned = false;
            Volatile.Write(ref _sessionCap, _settings.MaxTotalSessions > 0 ? _settings.MaxTotalSessions : 300);
            _overCapStreak = 0;
        }
    }

    /// 跟踪中的流数（观测用）。
    public int TrackedFlows => _flows.Count;

    public bool Process(PacketContext ctx)
    {
        if (!ctx.IsTcp) return true;

        var now = Stopwatch.GetTimestamp();
        var flowKey = FlowOf(ctx);

        if (ctx.TcpSyn && !ctx.TcpAck)
        {
            // 新建连接（出站 SYN）
            if (_metrics.Sessions >= Volatile.Read(ref _sessionCap))
            {
                RejectSyn();
                return false;
            }

            if (!_globalSyn.TryTake()) { RejectSyn(); return false; }

            var dev = ctx.SrcIp;
            if (_deviceSessions.TryGetValue(dev, out var devCount) &&
                devCount >= _settings.MaxPerDeviceSessions)
            {
                RejectSyn();
                return false;
            }

            var b = _deviceSyn.GetOrAdd(dev, _deviceSynFactory);
            b.LastSeen = now;
            if (!b.Bucket.TryTake()) { RejectSyn(); return false; }

            _flows[flowKey] = new FlowInfo(dev, now);
            _natTable.Register(ctx);                   // 供 ProbeGuard 使用
            return true;
        }

        if (ctx.TcpRst || ctx.TcpFin)
        {
            _flows.TryRemove(flowKey, out _);
            return true;
        }

        // 已有流：刷新活跃时间
        if (_flows.TryGetValue(flowKey, out var info))
        {
            info.LastSeen = now;
            _flows[flowKey] = info;
        }
        return true;
    }

    /// 每 500 ms 调用：刷新会话数快照、设备表、自适应上限。
    public void Tick()
    {
        var now = Stopwatch.GetTimestamp();
        _lastTickTicks = now;

        // 1) OS 表会话总数（GetExtendedTcpTable / GetExtendedUdpTable）
        int osSessions;
        try
        {
            osSessions = NativeIpHelper.CountSessions();
        }
        catch
        {
            osSessions = _metrics.Sessions;   // iphlpapi 失败时沿用上次快照
        }

        // 2) 流表清扫 + 按设备聚合会话数
        SweepFlows(now);

        // 3) 自适应上限（AdaptiveSessions=true：连续 10 s 触顶 → ×1.2，封顶 HardMaxSessions；
        //    冷启动钉住期间不自适应，保证 Bootstrap「只开热点不转发」承诺，PRD 20.6.3/D23）
        var cap = Volatile.Read(ref _sessionCap);
        if (osSessions >= cap)
        {
            if (++_overCapStreak >= AdaptiveStreakTicks && _settings.AdaptiveSessions && !_dynCapPinned)
            {
                _overCapStreak = 0;
                var hardMax = _settings.HardMaxSessions > 0 ? _settings.HardMaxSessions : 450;
                var next = (int)Math.Ceiling(cap * 1.2);
                if (next > hardMax) next = hardMax;
                if (next != cap)
                {
                    Volatile.Write(ref _sessionCap, next);
                    cap = next;
                    _metrics.Increment("SessionCapAdapt");
                }
            }
        }
        else
        {
            _overCapStreak = 0;
        }

        // 4) 指标快照
        _metrics.SetSessions(osSessions);
    }

    private void RejectSyn()
    {
        _metrics.Increment("SynRejected");
        _metrics.IncDropped();
    }

    /// 双向映射到 (serverIp, serverPort, clientPort, proto)：
    /// 出站 client→server 取 (DstIp, DstPort, SrcPort)；入站 server→client 取 (SrcIp, SrcPort, DstPort)。
    private static FlowKey FlowOf(PacketContext ctx) => ctx.Addr.Outbound
        ? new FlowKey(ctx.DstIp, ctx.DstPort, ctx.SrcPort, ctx.Proto)
        : new FlowKey(ctx.SrcIp, ctx.SrcPort, ctx.DstPort, ctx.Proto);

    private void SweepFlows(long now)
    {
        var cutoff = now - FlowIdleTimeoutTicks;
        var perDevice = new Dictionary<uint, int>();

        foreach (var kv in _flows)
        {
            if (kv.Value.LastSeen < cutoff)
            {
                _flows.TryRemove(kv.Key, out _);
                continue;
            }
            perDevice.TryGetValue(kv.Value.DeviceIp, out var n);
            perDevice[kv.Value.DeviceIp] = n + 1;
        }

        foreach (var kv in perDevice) _deviceSessions[kv.Key] = kv.Value;

        // 清理不再出现的设备键
        foreach (var key in _deviceSessions.Keys)
            if (!perDevice.ContainsKey(key)) _deviceSessions.TryRemove(key, out _);

        // 清理长时间不活跃的 per-device SYN 桶
        foreach (var key in _deviceSyn.Keys)
        {
            var b = _deviceSyn[key];
            if (now - b.LastSeen > DeviceBucketIdleTicks) _deviceSyn.TryRemove(key, out _);
        }
    }

    private sealed class DeviceSyn
    {
        // 单设备 SYN 速率：与全局同参数（全局桶负责聚合收敛）
        public readonly TokenBucket Bucket;
        public long LastSeen;

        public DeviceSyn(double ratePerSec, double burst) => Bucket = new TokenBucket(ratePerSec, burst);
    }

    private struct FlowInfo
    {
        public uint DeviceIp;
        public long LastSeen;

        public FlowInfo(uint deviceIp, long lastSeen)
        {
            DeviceIp = deviceIp;
            LastSeen = lastSeen;
        }
    }
}

/// iphlpapi 会话统计（PRD 20.6.2 统计来源）。
/// MIB_TCP{4,6}TABLE_OWNER_PID / MIB_UDPTABLE_OWNER_PID 行遍历，排除 LISTEN 态。
internal static class NativeIpHelper
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int UDP_TABLE_OWNER_PID = 1;
    private const int MIB_TCP_STATE_LISTEN = 10;
    private const int ERROR_INSUFFICIENT_BUFFER = 122;

    // 行大小（字节）
    private const int TcpRowV4 = 24;   // State(0) LocalAddr(4) LocalPort(8) RemoteAddr(12) RemotePort(16) Pid(20)
    private const int TcpRowV6 = 56;   // State(0) LocalAddr(4..19) ScopeId(20) LocalPort(24) RemoteAddr(28..43) RemoteScopeId(44) RemotePort(48) Pid(52)
    private const int UdpRowV4 = 16;
    private const int UdpRowV6 = 32;

    private static IntPtr _buf;
    private static int _bufCap;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen,
        [MarshalAs(UnmanagedType.Bool)] bool sort, int ipVersion, int tableClass, int reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetExtendedUdpTable(IntPtr pTcpTable, ref int dwOutBufLen,
        [MarshalAs(UnmanagedType.Bool)] bool sort, int ipVersion, int tableClass, int reserved);

    /// 当前 TCP+UDP 会话总数（排除 LISTEN）。失败抛异常，由调用方降级。
    public static int CountSessions()
    {
        int total = 0;
        total += CountTcp(AF_INET, TcpRowV4);
        total += CountTcp(AF_INET6, TcpRowV6);
        total += CountUdp(AF_INET, UdpRowV4);
        total += CountUdp(AF_INET6, UdpRowV6);
        return total;
    }

    private static int CountTcp(int af, int rowSize)
    {
        // 探测所需缓冲尺寸：pTcpTable=0 时 API 返回 ERROR_INSUFFICIENT_BUFFER 并回写尺寸。
        // （lambda 无法实现带 ref 参数的委托签名，故直接内联探测。）
        int size = 0;
        int probe = GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
        if (probe != 0 && probe != ERROR_INSUFFICIENT_BUFFER) return 0;
        if (size <= 0) return 0;
        EnsureCapacity(size);

        int ret;
        while ((ret = GetExtendedTcpTable(_buf, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0)) != 0)
        {
            if (ret != ERROR_INSUFFICIENT_BUFFER) return 0;
            EnsureCapacity(size);
        }

        var count = Marshal.ReadInt32(_buf);            // dwNumEntries
        var rows = IntPtr.Add(_buf, 4);
        int n = 0;
        for (int i = 0; i < count; i++)
        {
            var row = IntPtr.Add(rows, i * rowSize);
            var state = Marshal.ReadInt32(row);          // State @ 0
            if (state != MIB_TCP_STATE_LISTEN) n++;
        }
        return n;
    }

    private static int CountUdp(int af, int rowSize)
    {
        int size = 0;
        int probe = GetExtendedUdpTable(IntPtr.Zero, ref size, false, af, UDP_TABLE_OWNER_PID, 0);
        if (probe != 0 && probe != ERROR_INSUFFICIENT_BUFFER) return 0;
        if (size <= 0) return 0;
        EnsureCapacity(size);

        int ret;
        while ((ret = GetExtendedUdpTable(_buf, ref size, false, af, UDP_TABLE_OWNER_PID, 0)) != 0)
        {
            if (ret != ERROR_INSUFFICIENT_BUFFER) return 0;
            EnsureCapacity(size);
        }

        var count = Marshal.ReadInt32(_buf);
        _ = rowSize;   // UDP 行全部计数（无状态可过滤）
        return count;
    }

    private static void EnsureCapacity(int size)
    {
        if (_bufCap >= size) return;
        if (_buf != IntPtr.Zero) Marshal.FreeHGlobal(_buf);
        _buf = Marshal.AllocHGlobal(size);
        _bufCap = size;
    }
}