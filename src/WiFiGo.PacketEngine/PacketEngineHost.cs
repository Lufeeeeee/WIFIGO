using System.Runtime.InteropServices;
using WiFiGo.Core.Diagnostics;

namespace WiFiGo.PacketEngine;

/// 收包循环主体（PRD 20.3.6）。出站/入站各一条 WinDivert 句柄，
/// 循环 Recv → Parse → Pipeline.Run → （Modified 则 CalcChecksums）→ Send 或 Drop。
///
/// 硬性要求（PRD 20.3.6）：
/// 1. 收包循环内禁止任何分配（无 new、无 LINQ、无字符串拼接、无闭包；异常路径除外）；
/// 2. 任何异常 → 原样放行（fail-open），不许吞包；解析失败同样原样放行；
/// 3. SendUnchanged 连续失败 100 次 → 判定引擎失效，触发 Degraded 事件（每次启动至多一次）；
/// 4. StartAsync 前必须 Preflight 通过（注入的 Preflight 委托返回 false 即拒绝启动）；
/// 5. 停止顺序：WinDivertShutdown → WinDivertClose → 等待线程退出（≤ 2 s）。
public sealed class PacketEngineHost : IAsyncDisposable
{
    private const int QueueLen = 8192;       // PARAM_QUEUE_LEN
    private const int QueueTimeMs = 2000;    // PARAM_QUEUE_TIME
    private const int SendFailThreshold = 100;
    private const int StopJoinMs = 2000;

    private readonly PacketPipeline _pipeline;
    private readonly Metrics _metrics;

    // 每线程独占的包上下文（构造期分配，循环内复用，零分配）
    private readonly PacketContext _outCtx = new();
    private readonly PacketContext _inCtx = new();

    private readonly object _sync = new();
    private CancellationTokenSource? _cts;
    private Thread? _outThread;
    private Thread? _inThread;
    private WinDivertHandle? _outHandle;
    private WinDivertHandle? _inHandle;

    private int _sendFailStreak;
    private int _degradedFired;
    private bool _running;

    /// 引擎失效事件（连续 Send 失败达阈值时触发，每次启动至多一次）。参数为原因。
    public event Action<string>? Degraded;

    /// 可选日志钩子：(level, category, message, detail)。仅错误路径调用。
    public Action<string, string, string, string>? Log { get; set; }

    /// 可选 Preflight 钩子：返回 false 时 StartAsync 拒绝启动（PRD 硬性要求 4）。
    public Func<bool>? Preflight { get; set; }

    /// 可选旁路采样钩子（PRD 20.7.1 画像采样）：管线成功且未丢弃后、重算校验和前调用。
    /// 委托实现必须零分配、不抛异常（异常由收包循环 fail-open 兜底）。
    public Action<PacketContext>? PostSample { get; set; }

    public bool IsRunning => Volatile.Read(ref _running);

    public PacketEngineHost(PacketPipeline pipeline, Metrics? metrics = null)
    {
        _pipeline = pipeline ?? throw new ArgumentNullException(nameof(pipeline));
        _metrics = metrics ?? new Metrics();
    }

    /// 启动引擎。Preflight 未通过 → 抛 InvalidOperationException；
    /// 驱动不可用 → 抛 WinDivertUnavailableException。
    public Task StartAsync(int wanIfIndex, CancellationToken ct = default)
    {
        lock (_sync)
        {
            if (_running) throw new InvalidOperationException("引擎已在运行");

            if (Preflight != null && !Preflight())
                throw new InvalidOperationException("Preflight 未通过，拒绝启动转发引擎");

            _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            _sendFailStreak = 0;
            Volatile.Write(ref _degradedFired, 0);

            try
            {
                _outHandle = OpenHandle("outbound", wanIfIndex);
                _inHandle = OpenHandle("inbound", wanIfIndex);
            }
            catch
            {
                CloseHandles();
                _cts.Dispose();
                _cts = null;
                throw;
            }

            _outThread = new Thread(() => ReceiveLoop(_outHandle!, _outCtx))
            { IsBackground = true, Name = "wifigo-recv-out" };
            _inThread = new Thread(() => ReceiveLoop(_inHandle!, _inCtx))
            { IsBackground = true, Name = "wifigo-recv-in" };

            _outThread.Start();
            _inThread.Start();
            Volatile.Write(ref _running, true);
            return Task.CompletedTask;
        }
    }

    /// 停止引擎：Shutdown → Close → 等线程退出（≤ 2 s）。幂等。
    public async Task StopAsync()
    {
        WinDivertHandle? outHandle, inHandle;
        Thread? outThread, inThread;
        CancellationTokenSource? cts;

        lock (_sync)
        {
            if (!Volatile.Read(ref _running) && _outHandle == null && _inHandle == null) return;

            cts = _cts;
            outHandle = _outHandle;
            inHandle = _inHandle;
            outThread = _outThread;
            inThread = _inThread;
            _cts = null;
            _outHandle = null;
            _inHandle = null;
            _outThread = null;
            _inThread = null;
            Volatile.Write(ref _running, false);
        }

        try { cts?.Cancel(); } catch { /* 已取消 */ }

        // ① WinDivertShutdown：解除 Recv 阻塞
        ShutdownHandle(outHandle);
        ShutdownHandle(inHandle);

        // ② WinDivertClose：释放驱动句柄（Shutdown 后 Recv/Send 立即报错，循环随 cts 退出）
        CloseNative(outHandle);
        CloseNative(inHandle);

        // ③ 等待线程退出 ≤ 2 s
        await Task.Run(() =>
        {
            outThread?.Join(StopJoinMs);
            inThread?.Join(StopJoinMs);
        }).ConfigureAwait(false);

        // SafeHandle 内部句柄已手动关闭，置无效避免二次 ReleaseHandle
        outHandle?.SetHandleAsInvalid();
        inHandle?.SetHandleAsInvalid();
        outHandle?.Dispose();
        inHandle?.Dispose();
        cts?.Dispose();
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);

    // ---- 句柄管理 ----

    private static WinDivertHandle OpenHandle(string direction, int wanIfIndex)
    {
        // 过滤表达式：方向 + WAN 接口 + 仅 IP/IPv6（PRD 20.3.6）
        var filter = direction == "outbound"
            ? $"outbound and ifIdx=={wanIfIndex} and (ip or ipv6)"
            : $"inbound and ifIdx=={wanIfIndex} and (ip or ipv6)";

        var raw = WinDivertInterop.WinDivertOpen(filter, WinDivertInterop.LAYER_NETWORK, 0, 0);
        if (raw == IntPtr.Zero || raw == WinDivertInterop.INVALID_HANDLE_VALUE)
        {
            var err = Marshal.GetLastWin32Error();
            throw new WinDivertUnavailableException(
                $"WinDivertOpen({direction}, ifIdx={wanIfIndex}) 失败，Win32Error={err}");
        }

        var handle = new WinDivertHandle(raw);
        WinDivertInterop.WinDivertSetParam(raw, WinDivertInterop.PARAM_QUEUE_LEN, QueueLen);
        WinDivertInterop.WinDivertSetParam(raw, WinDivertInterop.PARAM_QUEUE_TIME, QueueTimeMs);
        return handle;
    }

    private static void ShutdownHandle(WinDivertHandle? handle)
    {
        if (handle == null || handle.IsInvalid) return;
        try { WinDivertInterop.WinDivertShutdown(handle.DangerousGetHandle(), WinDivertInterop.SHUTDOWN_BOTH); }
        catch { /* 句柄竞态忽略 */ }
    }

    private static void CloseNative(WinDivertHandle? handle)
    {
        if (handle == null || handle.IsInvalid) return;
        try { WinDivertInterop.WinDivertClose(handle.DangerousGetHandle()); }
        catch { /* 句柄竞态忽略 */ }
    }

    private void CloseHandles()
    {
        CloseNative(_outHandle);
        CloseNative(_inHandle);
        _outHandle?.SetHandleAsInvalid();
        _inHandle?.SetHandleAsInvalid();
        _outHandle?.Dispose();
        _inHandle?.Dispose();
        _outHandle = null;
        _inHandle = null;
    }

    // ---- 收包循环（PRD 20.3.6，热路径零分配）----

    private void ReceiveLoop(WinDivertHandle handle, PacketContext ctx)
    {
        var cts = _cts;
        if (cts == null) return;
        var raw = handle.DangerousGetHandle();

        while (!cts.IsCancellationRequested)
        {
            if (!WinDivertInterop.WinDivertRecv(raw, ctx.Buffer, (uint)ctx.Buffer.Length,
                    out var len, ref ctx.Addr))
            {
                var err = Marshal.GetLastWin32Error();
                if (err == 232 /*ERROR_NO_DATA*/) continue;
                _metrics.Increment("RecvErrors");
                Thread.Sleep(1);
                continue;
            }

            _metrics.IncPacketIn();
            // 字节计数（安全阀流量阈值）：出站环 = WAN 上行，入站环 = WAN 下行
            if (ctx.Addr.Outbound) _metrics.AddBytesOut(len); else _metrics.AddBytesIn(len);
            ctx.Reset();
            ctx.Length = (int)len;

            try
            {
                if (!PacketParser.Parse(ctx.Buffer, ctx.Length, ref ctx))
                {
                    SendUnchanged(handle, raw, ctx);   // 解析失败 → 原样放行
                    continue;
                }
                if (!_pipeline.Run(ctx) || ctx.Drop)
                {
                    _metrics.IncDropped();
                    continue;                          // 丢弃：不 Send
                }
                PostSample?.Invoke(ctx);               // 画像旁路采样（20.7.1）
                if (ctx.Modified)
                    WinDivertInterop.WinDivertHelperCalcChecksums(ctx.Buffer, (uint)ctx.Length, ref ctx.Addr, 0);
                SendUnchanged(handle, raw, ctx);
            }
            catch (Exception ex)
            {
                _metrics.Increment("PipelineExceptions");
                Log?.Invoke("Error", "Pipeline", "exception", ex.GetType().Name);
                SendUnchanged(handle, raw, ctx);       // fail-open：原样放行
            }
        }
    }

    /// 原样发回。成功重置失败连击；失败累计，连续 100 次触发 Degraded（硬性要求 3）。
    private void SendUnchanged(WinDivertHandle handle, IntPtr raw, PacketContext ctx)
    {
        bool ok;
        try
        {
            ok = WinDivertInterop.WinDivertSend(raw, ctx.Buffer, (uint)ctx.Length,
                out _, ref ctx.Addr);
        }
        catch
        {
            ok = false;
        }

        if (ok)
        {
            Volatile.Write(ref _sendFailStreak, 0);
            _metrics.IncPacketOut();
        }
        else
        {
            var streak = Interlocked.Increment(ref _sendFailStreak);
            if (streak >= SendFailThreshold &&
                Interlocked.Exchange(ref _degradedFired, 1) == 0)
            {
                Log?.Invoke("Error", "Engine", "degraded",
                    $"SendUnchanged 连续失败 {streak} 次，判定引擎失效");
                Degraded?.Invoke($"SendUnchanged 连续失败 {streak} 次");
            }
        }
    }
}