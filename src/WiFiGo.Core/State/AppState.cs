namespace WiFiGo.Core.State;

/// 应用状态（PRD 20.8.3，唯一权威文案）。
public enum AppState
{
    Idle,
    Preflight,
    Backup,
    Tethering,
    Sharing,
    DataPlane,
    Running,
    Degraded,
    Stopping,
    Rollback,
    Failed
}

public static class AppStateText
{
    public static string Text(AppState state) => state switch
    {
        AppState.Idle => "未启动",
        AppState.Preflight => "正在检查运行环境…",
        AppState.Backup => "正在保存还原点…",
        AppState.Tethering => "Windows 正在开启热点…",
        AppState.Sharing => "正在配置网络共享…",
        AppState.DataPlane => "正在启动转发引擎…",
        AppState.Running => "转发中",
        AppState.Degraded => "降级运行（驱动不可用，仅部分功能生效）",
        AppState.Stopping => "正在停止…",
        AppState.Rollback => "正在还原网络设置…",
        AppState.Failed => "启动失败",
        _ => "未知状态"
    };
}