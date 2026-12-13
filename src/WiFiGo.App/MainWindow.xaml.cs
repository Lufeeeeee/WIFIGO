using System.Diagnostics;
using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using WiFiGo.App.ViewModels;

namespace WiFiGo.App;

/// 主窗口（PRD 20.8）：绑定 MainViewModel；托盘常驻；关窗三选确认（D-4）。
/// 构造签名固定为 MainWindow(Orchestrator)——App.xaml.cs 组合根依赖此签名。
public partial class MainWindow : Window
{
    private readonly Orchestrator _orch;
    private readonly MainViewModel _vm;
    private readonly HotspotTray _tray;
    private readonly DispatcherTimer _refreshTimer;
    private bool _allowClose;
    private bool _closeInProgress;

    public MainWindow(Orchestrator orch)
    {
        InitializeComponent();
        _orch = orch;
        _vm = new MainViewModel(orch);
        DataContext = _vm;

        _vm.OpenSettingsRequested = OpenSettingsWindow;
        _vm.OpenDiagnosticsRequested = OpenDiagnosticsWindow;

        _tray = new HotspotTray(ShowFromTray, HideToTray, () => { _ = ShutdownAndExit(); });

        _refreshTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _refreshTimer.Tick += async (_, _) => await RefreshUiAsync();

        Loaded += OnLoaded;
        Closing += OnClosing;
        Closed += OnClosed;
    }

    // ================= 生命周期 =================

    private async void OnLoaded(object? sender, RoutedEventArgs e)
    {
        await RefreshUiAsync();
        _refreshTimer.Start();

        // 首次运行向导（PRD 20.8.1「改 SSID 走首启向导」）：
        // settings.json 由编排器刚生成（写入时间晚于进程启动）→ 视为首次运行，引导确认配置。
        try
        {
            var procStart = Process.GetCurrentProcess().StartTime;
            var file = new FileInfo(_orch.SettingsPath);
            // 仅当 settings.json 的写入时间与进程启动时间相差 <5s（刚生成）才算首次运行；
            // 旧文件差值为负数，须取绝对值，否则每次重启都会误弹向导。
            if (file.Exists && (file.LastWriteTimeUtc - procStart.ToUniversalTime()).Duration() < TimeSpan.FromSeconds(5))
            {
                var hint = new ConfirmWindow(
                    "首次运行",
                    $"检测到你首次运行 WiFiGO，已生成默认配置（{_orch.SettingsPath}）。\n" +
                    "建议先确认热点名称、密码与 WAN 设置，再启动热点。",
                    primaryText: "打开设置", secondaryText: "稍后再说") { Owner = this };
                hint.ShowDialog();
                if (hint.Result == ConfirmCloseResult.StopAndExit) OpenSettingsWindow();
            }
        }
        catch { /* 引导失败不影响主流程 */ }
    }

    private void OnClosed(object? sender, EventArgs e)
    {
        _refreshTimer.Stop();
        _vm.Detach();
        _tray.Dispose();
    }

    /// 关窗三选确认（D-4 / 19.2）：停止并退出 / 隐藏到托盘 / 取消。
    private async void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_allowClose) return;
        e.Cancel = true;
        if (_closeInProgress) return;

        _closeInProgress = true;
        try
        {
            // 让当前 Closing 事件先结束，再弹对话框（避免重入）。
            await Dispatcher.Yield();
            await Dispatcher.Yield();

            var running = _orch.IsRunning;
            var dialog = new ConfirmWindow(
                "关闭 WiFiGO",
                running
                    ? "热点正在运行，转发与网络还原项（TTL/MAC/DNS/共享）尚未撤销。\n请选择如何处理："
                    : "热点当前未运行。WiFiGO 将常驻系统托盘，可随时打开。",
                primaryText: running ? "停止热点并退出" : "退出程序",
                secondaryText: "隐藏到托盘") { Owner = this };
            dialog.ShowDialog();

            switch (dialog.Result)
            {
                case ConfirmCloseResult.StopAndExit:
                    await ShutdownAndExit();
                    break;
                case ConfirmCloseResult.HideToTray:
                    Hide();
                    break;
                case ConfirmCloseResult.Cancel:
                default:
                    break;
            }
        }
        finally
        {
            _closeInProgress = false;
        }
    }

    // ================= 托盘 =================

    private void ShowFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    private void HideToTray()
    {
        // 「仅退出」= 隐藏到托盘常驻（热点与编排器保持运行；托盘菜单可停止并退出）。
        Hide();
    }

    private async Task ShutdownAndExit()
    {
        _allowClose = true;
        try { Close(); } catch { /* 关窗流程可能已取消 */ }
        var app = Application.Current as App;
        if (app is not null) await app.ShutdownAndExitAsync();
        else Application.Current?.Shutdown(0);
    }

    // ================= 子窗口 =================

    private void OpenSettingsWindow()
    {
        var win = new HotspotSettingsWindow(_orch) { Owner = this };
        if (win.ShowDialog() == true) _vm.ReloadFeatures();
    }

    private void OpenDiagnosticsWindow()
    {
        new DiagnosticsWindow(_orch) { Owner = this }.ShowDialog();
    }

    // ================= 刷新 =================

    private async Task RefreshUiAsync()
    {
        await _vm.RefreshAsync();
        _tray.UpdateState(_vm.TrayDot, _vm.TrayTooltip);
        _tray.SetWindowVisible(IsVisible);
    }
}
