using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Documents;
using System.Windows.Threading;
using WiFiGo.Core.Diagnostics;

namespace WiFiGo.App;

/// 连接诊断窗（PRD 20.2.2 环形日志 / 20.9.4 metrics.json / 18.6 崩溃现场）：
/// RingLog 实时查看（1 s 轮询快照）、指标摘要、导出日志、crash 目录列表。
public partial class DiagnosticsWindow : Window
{
    private readonly Orchestrator _orch;
    private readonly DispatcherTimer _timer;
    private readonly ObservableCollection<LogEntry> _logs = [];

    public DiagnosticsWindow(Orchestrator orch)
    {
        InitializeComponent();
        _orch = orch;
        LogList.ItemsSource = _logs;

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => RefreshLogs();
        Loaded += (_, _) =>
        {
            RefreshLogs();
            RefreshMetrics();
            RefreshCrashList();
            _timer.Start();
        };
        Closed += (_, _) => _timer.Stop();
    }

    // ================= 实时日志 =================

    private void RefreshLogs()
    {
        var snapshot = _orch.Log.Snapshot(500);   // 最新在前
        _logs.Clear();
        for (var i = snapshot.Count - 1; i >= 0; i--) _logs.Add(snapshot[i]);   // 旧→新显示
        LogCountText.Text = $"环形缓冲 {snapshot.Count} / {_orch.Log.Capacity} 条（显示最近 {Math.Min(snapshot.Count, 500)} 条）";

        if (AutoScrollCheck.IsChecked == true && LogScroll.ExtentHeight > 0)
        {
            LogScroll.ScrollToVerticalOffset(LogScroll.ExtentHeight);
        }
    }

    // ================= 指标 =================

    private void RefreshMetrics()
    {
        var m = _orch.Metrics;
        var sb = new StringBuilder();
        sb.AppendLine("—— 实时指标（内存态）——");
        sb.AppendLine($"会话 {m.Sessions}｜客户端 {m.Clients}｜下行 {m.DownKbps:F1} Kbps｜上行 {m.UpKbps:F1} Kbps");
        sb.AppendLine($"包：入 {m.PacketsIn} / 出 {m.PacketsOut} / 丢弃 {m.PacketsDropped} / 改写 {m.PacketsRewritten}");
        sb.AppendLine($"改写：TTL {m.TtlRewrites}｜IPID {m.IpIdRewrites}｜TS {m.TsRewrites}｜SYN {m.SynRewrites}｜HTTP {m.HttpRewrites}");
        sb.AppendLine($"TLS：改写 {m.TlsRewrites} / 跳过 {m.TlsSkips}｜SNI 拦截 {m.SniBlocked}｜QUIC 拦截 {m.QuicBlocked}｜探测拦截 {m.ProbeBlocked}");
        sb.AppendLine($"DNS：查询 {m.DnsQueries} / 拦截 {m.DnsBlocked} / Captive {m.DnsCaptive} / 缓存命中 {m.DnsCacheHits} / 转发 {m.DnsForwarded}");
        sb.AppendLine($"字节：入 {m.BytesIn / (1024.0 * 1024):F1} MB / 出 {m.BytesOut / (1024.0 * 1024):F1} MB");
        sb.AppendLine();
        sb.AppendLine($"—— metrics.json（{_orch.MetricsPath}）——");
        try
        {
            sb.AppendLine(File.Exists(_orch.MetricsPath)
                ? File.ReadAllText(_orch.MetricsPath)
                : "（尚未生成：启动热点后每 5 s 写入）");
        }
        catch (Exception ex)
        {
            sb.AppendLine($"（读取失败：{ex.Message}）");
        }
        MetricsText.Text = sb.ToString();
    }

    // ================= 导出日志 =================

    private async void ExportLog(object sender, RoutedEventArgs e)
    {
        try
        {
            var path = await Task.Run(_orch.ExportLog);
            FeedbackText.Text = $"日志已导出：{path}";
        }
        catch (Exception ex)
        {
            FeedbackText.Text = $"导出失败：{ex.Message}";
        }
    }

    // ================= 崩溃目录 =================

    private void RefreshCrash(object sender, RoutedEventArgs e) => RefreshCrashList();

    private void RefreshCrashList()
    {
        CrashList.Items.Clear();
        CrashDirText.Text = _orch.CrashDir;
        try
        {
            if (Directory.Exists(_orch.CrashDir))
            {
                foreach (var file in Directory.GetFiles(_orch.CrashDir).OrderByDescending(File.GetLastWriteTime))
                    CrashList.Items.Add(new CrashItem(file));
            }
            if (CrashList.Items.Count == 0)
                CrashList.Items.Add(new CrashItem(null));   // 占位：无崩溃记录
        }
        catch (Exception ex)
        {
            CrashList.Items.Add(new CrashItem(null) { Display = $"（读取失败：{ex.Message}）" });
        }
    }

    private void OpenCrashFile(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (CrashList.SelectedItem is CrashItem { Path: { } path } && File.Exists(path))
        {
            try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); }
            catch (Exception ex) { FeedbackText.Text = $"打开失败：{ex.Message}"; }
        }
    }

    private sealed class CrashItem(string? path)
    {
        public string? Path { get; } = path;
        public string Display { get; set; } = path is null
            ? "（无崩溃记录）"
            : $"{System.IO.Path.GetFileName(path)}  ·  {new FileInfo(path).Length / 1024.0:F1} KB  ·  {File.GetLastWriteTime(path):yyyy-MM-dd HH:mm:ss}";
        public override string ToString() => Display;
    }

    // ================= 复制 =================

    private void Copy(object sender, RoutedEventArgs e)
    {
        try
        {
            string text = LogList.ItemsSource is ObservableCollection<LogEntry>
                ? string.Join('\n', _logs.Select(l =>
                    $"{l.Ts.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture)} [{l.Level}] {l.Module} | {l.Event} | {l.Detail}"))
                : MetricsText.Text;
            Clipboard.SetText(text);
            FeedbackText.Text = "已复制当前页内容。";
        }
        catch (ExternalException)
        {
            FeedbackText.Text = "剪贴板暂时不可用，请重试。";
        }
    }

    private void Close(object sender, RoutedEventArgs e) => Close();
}
