using WiFiGo.Core.Safety;

namespace WiFiGo.Core.State;

/// 一次状态迁移的结果（PRD 20.2.4）。
public sealed record TransitionResult(bool Ok, AppState FinalState, string? ErrorCode, string? Message);

/// 状态机（PRD 20.2.4）。迁移表为唯一权威：
///
/// | From       | Action             | To        | 失败时                    |
/// |------------|--------------------|-----------|---------------------------|
/// | Idle       | StartAsync         | Preflight | → Failed                  |
/// | Preflight  | 预检通过            | Backup    | → Failed(E1xxx)           |
/// | Backup     | 快照写入成功        | Tethering | → Failed(E5002)           |
/// | Tethering  | 热点 On             | Sharing   | → Rollback(E2001)         |
/// | Sharing    | ICS 配置成功        | DataPlane | → Rollback(E2010)         |
/// | DataPlane  | 驱动/服务就绪       | Running   | → Degraded（降级模式）     |
/// | Running    | StopAsync          | Stopping  | —                         |
/// | Degraded   | StopAsync          | Stopping  | —                         |
/// | Stopping   | 全部关闭            | Rollback  | —                         |
/// | Rollback   | 还原完成            | Idle      | → Failed(E5001)           |
///
/// 各阶段的具体动作通过可注入的 Step 委托提供（热点/ICS/数据面编排在其他程序集，
/// 由上层 orchestrator 装配）；未注入时使用 Core 内的默认实现或安全空操作。
public sealed class StateMachine
{
    private readonly object _gate = new();
    private readonly SemaphoreSlim _sem = new(1, 1);
    private AppState _current = AppState.Idle;

    public AppState Current
    {
        get { lock (_gate) return _current; }
    }

    public event Action<AppState, AppState>? Transitioned;

    /// 最近一次 Degrade 的原因（仅诊断用）。
    public string? LastDegradeReason { get; private set; }

    // ---- 阶段动作注入点（返回 null/true 表示成功，字符串为错误码） ----

    /// 预检步骤。默认：运行 Core/Safety/Preflight 的全套检查。
    public Func<CancellationToken, Task<PreflightResult>>? PreflightStep { get; set; }

    /// 备份步骤。默认：BackupService 捕获快照并写入 state/backup.json。
    public Func<CancellationToken, Task<bool>>? BackupStep { get; set; }

    /// 热点开启步骤（TetheringService.SetEnabledAsync(true)）。
    public Func<CancellationToken, Task<string?>>? TetheringStep { get; set; }

    /// ICS/共享配置步骤。
    public Func<CancellationToken, Task<string?>>? SharingStep { get; set; }

    /// 数据面（WinDivert）启动步骤。失败 → Degraded，不算启动失败。
    public Func<CancellationToken, Task<string?>>? DataPlaneStep { get; set; }

    /// 停止步骤（关句柄 → DNS → 热点 → ICS → 服务）。失败不阻塞回滚，仅记录。
    public Func<CancellationToken, Task<string?>>? StopStep { get; set; }

    /// 回滚步骤（BackupService.RestoreAsync）。失败 → Failed(E5001)。
    public Func<CancellationToken, Task<string?>>? RollbackStep { get; set; }

    /// 启动流程。只允许从 Idle 进入；失败按迁移表落到 Failed/Rollback/Degraded。
    public async Task<TransitionResult> StartAsync(CancellationToken ct)
    {
        await _sem.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var cur = Current;
            if (cur != AppState.Idle)
                return new TransitionResult(false, cur, "E9000", $"当前状态（{cur}）不允许启动。");

            // 1. Preflight
            SetState(AppState.Preflight);
            PreflightResult pre;
            try
            {
                pre = PreflightStep is not null
                    ? await PreflightStep(ct).ConfigureAwait(false)
                    : await new Preflight().RunAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                pre = new PreflightResult(false, [new PreflightItem("E9000", false, ex.Message, true)]);
            }

            if (!pre.Ok)
            {
                var bad = FirstBlockingFailure(pre);
                SetState(AppState.Failed);
                return new TransitionResult(false, AppState.Failed,
                    bad?.Code ?? "E1000", bad?.Message ?? "预检失败。");
            }

            // 2. Backup
            SetState(AppState.Backup);
            bool backupOk;
            try
            {
                backupOk = BackupStep is not null
                    ? await BackupStep(ct).ConfigureAwait(false)
                    : await DefaultBackupAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { throw; }
            catch { backupOk = false; }

            if (!backupOk)
            {
                SetState(AppState.Failed);
                return new TransitionResult(false, AppState.Failed, "E5002", "还原点快照写入失败，启动中止。");
            }

            // 3. Tethering（失败 → Rollback(E2001)）
            SetState(AppState.Tethering);
            var err = await SafeStepAsync(TetheringStep, "E2001", ct).ConfigureAwait(false);
            if (err is not null)
                return await RollbackAfterFailureAsync(err, ct).ConfigureAwait(false);

            // 4. Sharing（失败 → Rollback(E2010)）
            SetState(AppState.Sharing);
            err = await SafeStepAsync(SharingStep, "E2010", ct).ConfigureAwait(false);
            if (err is not null)
                return await RollbackAfterFailureAsync(err, ct).ConfigureAwait(false);

            // 5. DataPlane（失败 → Degraded，降级模式，不算失败）
            SetState(AppState.DataPlane);
            err = await SafeStepAsync(DataPlaneStep, null, ct).ConfigureAwait(false);
            if (err is not null)
            {
                SetState(AppState.Degraded);
                LastDegradeReason = err;
                return new TransitionResult(true, AppState.Degraded, err,
                    "数据面不可用，已降级运行（仅热点转发，特征收敛不生效）。");
            }

            SetState(AppState.Running);
            return new TransitionResult(true, AppState.Running, null, null);
        }
        finally
        {
            _sem.Release();
        }
    }

    /// 停止流程：Running/Degraded → Stopping → Rollback → Idle。
    /// 回滚失败 → Failed(E5001)。停止步骤的非致命错误随结果透出，但不阻塞回滚。
    public async Task<TransitionResult> StopAsync(CancellationToken ct)
    {
        await _sem.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var cur = Current;
            if (cur is AppState.Idle or AppState.Failed)
                return new TransitionResult(true, cur, null, null);
            if (cur is AppState.Stopping or AppState.Rollback)
                return new TransitionResult(false, cur, "E9000", "正在停止/还原中，请稍候。");
            if (cur is not (AppState.Running or AppState.Degraded))
                return new TransitionResult(false, cur, "E9000", $"当前状态（{cur}）不允许停止。");

            SetState(AppState.Stopping);
            var stopErr = await SafeStepAsync(StopStep, null, ct).ConfigureAwait(false);

            SetState(AppState.Rollback);
            var rollbackErr = await SafeStepAsync(RollbackStep, null, ct).ConfigureAwait(false);
            if (rollbackErr is not null)
            {
                SetState(AppState.Failed);
                return new TransitionResult(false, AppState.Failed, "E5001",
                    $"网络设置回滚失败（{rollbackErr}），请手动检查。");
            }

            SetState(AppState.Idle);
            LastDegradeReason = null;
            return stopErr is null
                ? new TransitionResult(true, AppState.Idle, null, null)
                : new TransitionResult(true, AppState.Idle, stopErr, "停止过程中出现非致命错误，网络设置已还原。");
        }
        finally
        {
            _sem.Release();
        }
    }

    /// 降级：仅 Running → Degraded。其他状态忽略（数据面尚未就绪时由 StartAsync 内部处理）。
    public void Degrade(string reason)
    {
        AppState prev;
        lock (_gate)
        {
            if (_current != AppState.Running) return;
            prev = _current;
            _current = AppState.Degraded;
        }
        LastDegradeReason = reason;
        Transitioned?.Invoke(prev, AppState.Degraded);
    }

    // ---- 内部 ----

    private async Task<TransitionResult> RollbackAfterFailureAsync(string errorCode, CancellationToken ct)
    {
        SetState(AppState.Rollback);
        var rollbackErr = await SafeStepAsync(RollbackStep, null, ct).ConfigureAwait(false);
        if (rollbackErr is not null)
        {
            SetState(AppState.Failed);
            return new TransitionResult(false, AppState.Failed, "E5001",
                $"启动失败（{errorCode}）且回滚失败（{rollbackErr}），请手动检查网络设置。");
        }
        SetState(AppState.Idle);
        return new TransitionResult(false, AppState.Idle, errorCode,
            "启动失败，已回滚到初始状态。");
    }

    private static async Task<string?> SafeStepAsync(
        Func<CancellationToken, Task<string?>>? step, string? defaultErrorCode, CancellationToken ct)
    {
        if (step is null) return null;
        try
        {
            return await step(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            return defaultErrorCode is not null ? defaultErrorCode : ex.Message;
        }
    }

    private static PreflightItem? FirstBlockingFailure(PreflightResult pre)
    {
        foreach (var item in pre.Items)
            if (!item.Passed && item.Blocking)
                return item;
        return null;
    }

    private static async Task<bool> DefaultBackupAsync(CancellationToken ct)
    {
        try
        {
            var svc = new BackupService();
            var snapshot = await svc.CaptureAsync(ct).ConfigureAwait(false);
            await svc.SaveAsync(snapshot, svc.BackupFilePath).ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void SetState(AppState next)
    {
        AppState prev;
        lock (_gate)
        {
            prev = _current;
            if (prev == next) return;
            _current = next;
        }
        Transitioned?.Invoke(prev, next);
    }
}
