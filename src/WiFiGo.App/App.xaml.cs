using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Threading;

namespace WiFiGo.App;

/// 应用入口（PRD 20.8 / 3072-3075 行）：
/// 1. `--recover`：Watchdog 崩溃恢复入口——headless 执行 12 项还原后按结果退出（0/1/2）。
/// 2. 常规启动：单实例互斥 → 崩溃钩子（E9001）→ 装配 Orchestrator → 主窗口 → 急停热键 → Watchdog。
/// 3. 主动退出：停热点 → 杀 Watchdog（防误重启）→ 释放 → Shutdown。
/// 4. 崩溃：写 crash dump + 日志 → 退出但保留 Watchdog（心跳 stale → --recover → 重启）。
public partial class App : Application
{
    private Mutex? _instance;
    private Orchestrator? _orchestrator;
    private Process? _watchdog;
    private static bool _exiting;

    // ---- 急停热键（PRD：Safety.EmergencyHotkey，默认 Ctrl+Alt+Shift+X） ----
    private const int HotkeyId = 0xAB01;
    private const int WmHotkey = 0x0312;
    private IntPtr _hotkeyHwnd;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool UnregisterHotKey(IntPtr hWnd, int id);

    /// 全局编排器（UI/ViewModel 消费；--recover 路径保持 null）。
    public static Orchestrator? Host { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // ---- --recover：headless 崩溃恢复（无窗口/托盘/热键/Watchdog） ----
        foreach (var arg in e.Args)
        {
            if (string.Equals(arg, "--recover", StringComparison.OrdinalIgnoreCase))
            {
                var code = Orchestrator.RecoverAsync().GetAwaiter().GetResult();
                Shutdown(code);
                return;
            }
        }

        // ---- 单实例（第二实例提示后退出） ----
        _instance = new Mutex(false, @"Local\WiFiGO.Desktop", out var firstInstance);
        if (!firstInstance)
        {
            MessageBox.Show("WiFiGO 已在运行（请查看系统托盘）。", "WiFiGO",
                MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }

        // ---- 崩溃钩子（PRD 18.6 E9001） ----
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

        try
        {
            _orchestrator = new Orchestrator();
            Host = _orchestrator;
        }
        catch (Exception ex)
        {
            MessageBox.Show($"WiFiGO 初始化失败：{ex.Message}", "WiFiGO",
                MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }

        var window = new MainWindow(_orchestrator);
        MainWindow = window;
        window.Show();

        RegisterEmergencyHotkey(window);
        StartWatchdog();
    }

    /// 主动退出（托盘「停止并退出」/ 关窗三选「停止并退出」/ 急停后确认退出）：
    /// 停热点 → 杀 Watchdog（主动退出不触发崩溃恢复重启）→ 释放编排器 → Shutdown。
    public async Task ShutdownAndExitAsync()
    {
        if (_exiting) return;
        _exiting = true;
        try
        {
            if (_orchestrator is not null)
                await _orchestrator.StopAsync();
        }
        catch { /* 尽力而为 */ }

        KillWatchdog();
        if (_orchestrator is not null)
        {
            try { await _orchestrator.DisposeAsync(); } catch { }
        }
        UnregisterHotkeySafely();
        Shutdown(0);
    }

    // ================= 崩溃钩子 =================

    private void OnDispatcherUnhandledException(object? sender, DispatcherUnhandledExceptionEventArgs e)
    {
        HandleCrash(e.Exception);
        e.Handled = true;
        // 崩溃语义：不杀 Watchdog——进程退出后心跳 stale，Watchdog 执行 --recover 并重启。
        UnregisterHotkeySafely();
        Shutdown(1);
    }

    private void OnDomainUnhandledException(object? sender, UnhandledExceptionEventArgs e)
    {
        HandleCrash(e.ExceptionObject as Exception);
        // 非托管级致命错误：进程即将终止，Watchdog 兜底。
    }

    private void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        // 后台任务异常：记录但不终止进程。
        try
        {
            _orchestrator?.Log.Error("Crash", $"E9001 · 未观察任务异常：{e.Exception.GetType().Name}: {e.Exception.Message}");
        }
        catch { }
        e.SetObserved();
    }

    private void HandleCrash(Exception? ex)
    {
        try
        {
            var log = _orchestrator?.Log;
            if (log is null) return;
            log.Error("Crash", $"E9001 · 未处理异常：{ex?.GetType().Name}: {ex?.Message}");
            if (_orchestrator is not null)
            {
                try
                {
                    log.Dump(Path.Combine(_orchestrator.LogsDir, $"crash-{DateTime.Now:yyyyMMdd-HHmmss}.log"));
                }
                catch { }
            }
            try { log.WriteCrashDump(Environment.ProcessId); } catch { }
        }
        catch { /* dump 失败也要退出 */ }
    }

    // ================= Watchdog =================

    private void StartWatchdog()
    {
        try
        {
            if (_orchestrator is null || !_orchestrator.Settings.Safety.AutoRecoverOnCrash) return;
            var wdPath = Path.Combine(AppContext.BaseDirectory, "WiFiGo.Watchdog.exe");
            if (!File.Exists(wdPath)) return;
            if (Process.GetProcessesByName("WiFiGo.Watchdog").Length > 0) return; // 已有实例，不重复拉起

            var psi = new ProcessStartInfo(wdPath)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = AppContext.BaseDirectory,
            };
            _watchdog = Process.Start(psi);
            _orchestrator.Log.Info("Watchdog", $"Watchdog 已启动（PID={_watchdog?.Id}）。");
        }
        catch
        {
            // Watchdog 尽力而为：拉起失败不影响主程序。
        }
    }

    private void KillWatchdog()
    {
        try
        {
            if (_watchdog is { HasExited: false })
                _watchdog.Kill();
        }
        catch { }
        _watchdog = null;
    }

    // ================= 急停热键 =================

    private void RegisterEmergencyHotkey(Window window)
    {
        try
        {
            var helper = new WindowInteropHelper(window);
            _hotkeyHwnd = helper.Handle; // 强制创建 HWND
            var source = HwndSource.FromHwnd(_hotkeyHwnd);
            source?.AddHook(HotkeyHook);

            var spec = _orchestrator?.Settings.Safety.EmergencyHotkey ?? "Ctrl+Alt+Shift+X";
            if (!TryParseHotkey(spec, out uint mods, out uint vk))
            {
                mods = ModControl | ModAlt | ModShift;
                vk = (uint)KeyInterop.VirtualKeyFromKey(Key.X);
            }
            if (!RegisterHotKey(_hotkeyHwnd, HotkeyId, mods, vk))
            {
                _orchestrator?.Log.Warning("Hotkey", $"急停热键注册失败（{spec}）：可能与其他程序冲突。");
            }
            else
            {
                _orchestrator?.Log.Info("Hotkey", $"急停热键已注册：{spec}");
            }
        }
        catch
        {
            // 热键失败不影响主功能。
        }
    }

    private const uint ModAlt = 0x1;
    private const uint ModControl = 0x2;
    private const uint ModShift = 0x4;
    private const uint ModWin = 0x8;

    private static bool TryParseHotkey(string spec, out uint mods, out uint vk)
    {
        mods = 0;
        vk = 0;
        try
        {
            var parts = spec.Split('+', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) return false;

            for (int i = 0; i < parts.Length - 1; i++)
            {
                switch (parts[i].ToLowerInvariant())
                {
                    case "ctrl": case "control": mods |= ModControl; break;
                    case "alt": mods |= ModAlt; break;
                    case "shift": mods |= ModShift; break;
                    case "win": case "meta": mods |= ModWin; break;
                    default: return false;
                }
            }

            var key = parts[^1];
            if (key.Length == 1)
            {
                var c = char.ToUpperInvariant(key[0]);
                if (c is >= 'A' and <= 'Z' or >= '0' and <= '9')
                {
                    vk = c; // ASCII VK 与字符码一致
                    return mods != 0;
                }
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    private IntPtr HotkeyHook(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WmHotkey && wParam.ToInt32() == HotkeyId)
        {
            handled = true;
            _orchestrator?.RequestEmergencyStop();
        }
        return IntPtr.Zero;
    }

    private void UnregisterHotkeySafely()
    {
        try
        {
            if (_hotkeyHwnd != IntPtr.Zero)
                UnregisterHotKey(_hotkeyHwnd, HotkeyId);
        }
        catch { }
    }

    // ================= 退出 =================

    protected override void OnExit(ExitEventArgs e)
    {
        // 主动退出路径已杀 Watchdog；崩溃退出路径保留 Watchdog（由其 --recover 重启）。
        UnregisterHotkeySafely();
        _instance?.Dispose();
        base.OnExit(e);
    }
}