using System.Diagnostics;

namespace WiFiGo.Watchdog;

/// 守护进程（PRD 20.2.10 / D26 崩溃自愈协议）：
///
/// 协议（权威取自 PRD 1250 行「6 s 超时」与 3074 行；3073 行「每分钟写」与之自相矛盾，
/// 取自洽组合：**主进程每 2 s 写心跳**，看门狗每 2 s 轮询，mtime 超过 6 s → 判定主进程失活）：
/// 1. 心跳文件 = %LOCALAPPDATA%\WiFiGO\state\heartbeat（内容 = Unix ms，主进程写）；
/// 2. 心跳 mtime 超过 6 s 未更新 → 先运行 `WiFiGo.App.exe --recover`（还原网络设置，
///    超时 30 s 强杀），再重新启动主进程；
/// 3. 主进程「有意退出」（停止并退出 / 仅退出）时会主动杀死看门狗进程，因此本循环
///    无需区分崩溃与正常退出；看门狗存活即代表主进程应为存活状态。
internal static class Program
{
    private const int TimeoutSeconds = 6;
    private const int PollSeconds = 2;
    private const int RecoverTimeoutSeconds = 30;
    private const int RestartGraceSeconds = 20;   // 重启后宽限：等主进程完成启动并写下首次心跳

    private static int Main(string[] args)
    {
        if (args.Contains("--help") || args.Contains("-h"))
        {
            Console.WriteLine("WiFiGO Watchdog — 主进程失活守护（心跳 2 s 写 / 6 s 超时 / --recover 后重启）");
            return 0;
        }

        var dataRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WiFiGO");
        var heartbeatPath = Path.Combine(dataRoot, "state", "heartbeat");
        var appPath = Path.Combine(AppContext.BaseDirectory, "WiFiGo.App.exe");

        Console.WriteLine($"[watchdog] heartbeat={heartbeatPath}");
        Console.WriteLine($"[watchdog] app={appPath}");

        // 启动时若心跳文件不存在或已过期，以当前时间为基线（主进程可能尚未启动/刚被清理），
        // 避免看门狗一启动就立刻拉起第二个实例。
        DateTime? lastSeen = File.Exists(heartbeatPath) ? File.GetLastWriteTimeUtc(heartbeatPath) : null;
        DateTime lastRestartUtc = DateTime.UtcNow;   // 上次重启时刻（启动宽限期基线）

        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            Environment.Exit(0);
        };

        while (true)
        {
            Thread.Sleep(TimeSpan.FromSeconds(PollSeconds));
            try
            {
                if (!File.Exists(heartbeatPath))
                {
                    // 主进程未启动或已清理心跳 → 等待，不动作
                    lastSeen = null;
                    continue;
                }

                var current = File.GetLastWriteTimeUtc(heartbeatPath);
                if (lastSeen == null || current > lastSeen) lastSeen = current;

                var age = DateTime.UtcNow - current;
                var sinceRestart = DateTime.UtcNow - lastRestartUtc;
                if (age.TotalSeconds > TimeoutSeconds
                    && sinceRestart.TotalSeconds > RestartGraceSeconds
                    && File.Exists(appPath))
                {
                    Console.WriteLine($"[watchdog] 心跳超时（{age.TotalSeconds:F1}s）→ --recover 后重启主进程");
                    // 防堆积：主进程可能仍存活但已失活（如卡在模态弹窗/死锁），
                    // 先清理残留实例再恢复重启，否则每轮轮询都会叠加一个新实例。
                    foreach (var existing in Process.GetProcessesByName("WiFiGo.App"))
                    {
                        try { existing.Kill(); } catch { /* 已退出 */ }
                    }
                    lastRestartUtc = DateTime.UtcNow;
                    RunRecover(appPath);
                    StartApp(appPath);
                    lastSeen = File.Exists(heartbeatPath) ? File.GetLastWriteTimeUtc(heartbeatPath) : DateTime.UtcNow;
                }
            }
            catch
            {
                // 看门狗自身任何异常都不允许退出（守护职责优先）
            }
        }
    }

    /// 运行 `App --recover`（还原网络设置），最长等待 30 s，超时强杀。
    private static void RunRecover(string appPath)
    {
        try
        {
            var psi = new ProcessStartInfo(appPath, "--recover")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var p = Process.Start(psi);
            if (p == null) return;
            if (!p.WaitForExit(TimeSpan.FromSeconds(RecoverTimeoutSeconds)))
            {
                try { p.Kill(entireProcessTree: true); } catch { /* 已退出 */ }
            }
        }
        catch
        {
            // recover 失败也要继续重启主进程（带病运行优于失联）
        }
    }

    private static void StartApp(string appPath)
    {
        try
        {
            Process.Start(new ProcessStartInfo(appPath) { UseShellExecute = true });
        }
        catch
        {
            // 启动失败 → 下轮轮询重试
        }
    }
}