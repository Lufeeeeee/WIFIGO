using System.Net;
using System.Text.Json;
using System.Windows;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;

namespace WiFiGo.App;

/// 设置窗（PRD 20.2.1 配置全树）：编辑副本，保存时校验 → SettingsLoader.Save 落盘
/// → 运行中调用 Orchestrator.ApplyFeatureToggles 热替换管线。取消 = 放弃副本。
public partial class HotspotSettingsWindow : Window
{
    private readonly Orchestrator _orch;
    private readonly Settings _clone;
    private bool _saving;

    public HotspotSettingsWindow(Orchestrator orch, bool firstRun = false)
    {
        InitializeComponent();
        _orch = orch;
        _clone = Clone(orch.Settings);
        DataContext = _clone;
        PathText.Text = _orch.SettingsPath;
        if (firstRun) { FirstRunBannerWrap.Visibility = Visibility.Visible; FirstRunBanner.Visibility = Visibility.Visible; }

        // 组合框选项（字符串枚举）。
        BandInput.ItemsSource = new[] { "5g", "2.4g", "auto" };
        BandInput.SelectedItem = _clone.Hotspot.Band;
        TlsModeInput.ItemsSource = new[] { "off", "whitelist", "all" };
        TlsModeInput.SelectedItem = _clone.Features.Tls.Mode;
        QuicModeInput.ItemsSource = new[] { "block", "allow" };
        QuicModeInput.SelectedItem = _clone.Features.Quic.Mode;
        Ipv6ModeInput.ItemsSource = new[] { "keep", "disable-on-lan", "disable-all" };
        Ipv6ModeInput.SelectedItem = _clone.Features.Ipv6.Mode;
        CaptivePortInput.ItemsSource = new[] { "80", "8080" };
        CaptivePortInput.SelectedItem = _clone.Dns.CaptivePort.ToString();
        LogLevelInput.ItemsSource = new[] { "Debug", "Info", "Warning", "Error" };
        LogLevelInput.SelectedItem = _clone.Logging.Level;

        // 数组字段（多行文本编辑）。
        PassthroughCidrsText.Text = string.Join('\n', _clone.Wan.PassthroughCidrs);
        UpstreamsText.Text = string.Join('\n', _clone.Dns.Upstreams);
        BlockPortsText.Text = string.Join('\n', _clone.Features.PortPolicy.BlockPorts);
    }

    protected override void OnClosing(System.ComponentModel.CancelEventArgs e)
    {
        base.OnClosing(e);
        e.Cancel |= _saving;
    }

    // ================= 保存 =================

    private void Save(object sender, RoutedEventArgs e)
    {
        if (_saving) return;

        // 组合框回写。
        if (BandInput.SelectedItem is string band) _clone.Hotspot.Band = band;
        if (TlsModeInput.SelectedItem is string tlsMode) _clone.Features.Tls.Mode = tlsMode;
        if (QuicModeInput.SelectedItem is string quicMode) _clone.Features.Quic.Mode = quicMode;
        if (Ipv6ModeInput.SelectedItem is string ipv6Mode) _clone.Features.Ipv6.Mode = ipv6Mode;
        if (CaptivePortInput.SelectedItem is string captive && int.TryParse(captive, out var cp))
            _clone.Dns.CaptivePort = cp;
        if (LogLevelInput.SelectedItem is string level) _clone.Logging.Level = level;

        // 数组字段解析。
        _clone.Wan.PassthroughCidrs = SplitLines(PassthroughCidrsText.Text);
        _clone.Dns.Upstreams = SplitLines(UpstreamsText.Text);
        var portsText = SplitLines(BlockPortsText.Text);
        var ports = new List<int>();
        foreach (var p in portsText)
        {
            if (!int.TryParse(p, out var port) || port is < 1 or > 65535)
            {
                ShowError($"E6001 · 阻断端口「{p}」非法（须为 1–65535 的整数）。");
                return;
            }
            ports.Add(port);
        }
        _clone.Features.PortPolicy.BlockPorts = [.. ports];

        // 校验（错误文案对齐 PRD 7.6 / SettingsLoader.ValidateAndFix 规则）。
        if (Validate() is { } error)
        {
            ShowError(error);
            return;
        }

        _saving = true;
        SaveButton.IsEnabled = false;
        try
        {
            // 1. 落盘（唯一配置入口）。
            SettingsLoader.Save(_clone, _orch.SettingsPath);

            // 2. 同步到运行中的 Settings 实例（各服务持有同一引用）。
            ApplyToLive(_clone, _orch.Settings);

            // 3. 运行中 → 管线热替换（改动即生效，不中断数据面）。
            if (_orch.IsRunning) _orch.ApplyFeatureToggles();

            _orch.Log.Info("Config", $"设置已保存：{_orch.SettingsPath}");
            DialogResult = true;
        }
        catch (Exception ex)
        {
            ShowError($"保存失败：{ex.Message}");
        }
        finally
        {
            _saving = false;
            SaveButton.IsEnabled = true;
        }
    }

    private void Cancel(object sender, RoutedEventArgs e) => DialogResult = false;

    private void ShowError(string message)
    {
        FeedbackText.Text = message;
        FeedbackText.Visibility = Visibility.Visible;
        FeedbackWrap.Visibility = Visibility.Visible;
    }

    /// 校验；返回 null = 通过。规则与 PRD 7.6「UI 建议」及 SettingsLoader 修正规则一致。
    private string? Validate()
    {
        if (Defaults.ValidateSsid(_clone.Hotspot.Ssid) is { } ssidError)
            return $"E6001 · {ssidError}";

        var pass = _clone.Hotspot.Passphrase;
        if (pass.Length is < 8 or > 63)
            return "E6001 · 密码须为 8–63 个字符。";
        if (pass[0] == ' ' || pass[^1] == ' ')
            return "E6001 · 密码首尾不能有空格。";
        foreach (var c in pass)
            if (c < ' ' || c > '~')
                return "E6001 · 密码须使用可打印 ASCII 字符。";

        if (_clone.Hotspot.Band is not ("5g" or "2.4g" or "auto"))
            return "E6001 · 频段须为 5g / 2.4g / auto。";

        if (_clone.Hotspot.MaxClients is < 1 or > 32)
            return "E6001 · 最大连接数须在 1–32 之间。";

        if (_clone.Features.Ttl.TargetV4 is 0 or > 255)
            return "E6001 · TTL 目标值（IPv4）须在 1–255 之间（0 会被修正为 128）。";

        if (_clone.Safety.MaxRuntimeMinutes < 5)
            return "E6001 · 最长运行时长不得小于 5 分钟。";

        if (_clone.Safety.MaxTransferMb < 1)
            return "E6001 · 流量上限不得小于 1 MB。";

        if (_clone.Safety.ThrottleThresholdPercent is < 1 or > 100)
            return "E6001 · 限速阈值须在 1–100% 之间。";

        if (_clone.Dns.CaptivePort is not (80 or 8080))
            return "E6001 · Captive 端口仅支持 80 / 8080。";

        if (_clone.Shaping.MaxTotalSessions is < 50 or > 450)
            return "E6001 · 会话上限须在 50–450 之间。";

        if (!string.IsNullOrWhiteSpace(_clone.Dns.Listen) && !IPAddress.TryParse(_clone.Dns.Listen, out _))
            return "E6001 · DNS 监听地址须为合法 IPv4。";

        foreach (var upstream in _clone.Dns.Upstreams)
            if (!IPAddress.TryParse(upstream, out _))
                return $"E6001 · 上游 DNS「{upstream}」不是合法 IP。";

        if (string.IsNullOrWhiteSpace(_clone.Dns.BlacklistFile))
            return "E6001 · 黑名单文件路径不能为空。";

        if (string.IsNullOrWhiteSpace(_clone.Safety.EmergencyHotkey))
            return "E6001 · 急停热键不能为空（如 Ctrl+Alt+Shift+X）。";

        if (_clone.Logging.Level is not ("Debug" or "Info" or "Warning" or "Error"))
            return "E6001 · 日志级别须为 Debug / Info / Warning / Error。";

        return null;
    }

    // ================= 工具 =================

    private static string[] SplitLines(string text) =>
        text.Split(new[] { '\n', '\r', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// 深拷贝（JSON 往返；Settings 均为可序列化 POCO）。
    private static Settings Clone(Settings source)
    {
        var json = JsonSerializer.Serialize(source);
        return JsonSerializer.Deserialize<Settings>(json) ?? new Settings();
    }

    /// 副本 → 运行中实例（逐字段回写，保持引用不变）。
    private static void ApplyToLive(Settings from, Settings to)
    {
        to.Version = from.Version;

        to.Hotspot.Ssid = from.Hotspot.Ssid;
        to.Hotspot.Passphrase = from.Hotspot.Passphrase;
        to.Hotspot.Band = from.Hotspot.Band;
        to.Hotspot.MaxClients = from.Hotspot.MaxClients;
        to.Hotspot.AutoRestart = from.Hotspot.AutoRestart;
        to.Hotspot.ReapplyMacOnStart = from.Hotspot.ReapplyMacOnStart;

        to.Wan.InterfaceAlias = from.Wan.InterfaceAlias;
        to.Wan.AutoDetect = from.Wan.AutoDetect;
        to.Wan.KeepMacStable = from.Wan.KeepMacStable;
        to.Wan.PassthroughCidrs = from.Wan.PassthroughCidrs;

        var (ft, fi, fts, fto, ftw, fto2, fh, ftls, fs, fh2, fq, fp, fpg, fi6) =
            (from.Features.Ttl, from.Features.IpId, from.Features.TcpTimestamp, from.Features.TcpOption,
             from.Features.TcpWindow, from.Features.Tos, from.Features.HttpHeader, from.Features.Tls,
             from.Features.Sni, from.Features.H2, from.Features.Quic, from.Features.PortPolicy,
             from.Features.ProbeGuard, from.Features.Ipv6);

        to.Features.Ttl.TargetV4 = ft.TargetV4;
        to.Features.Ttl.TargetV6 = ft.TargetV6;
        to.Features.Ttl.Enabled = ft.Enabled;
        to.Features.Ttl.RewriteInbound = ft.RewriteInbound;
        to.Features.Ttl.PreserveIcmpEmbedded = ft.PreserveIcmpEmbedded;

        to.Features.IpId.Enabled = fi.Enabled;
        to.Features.IpId.ZeroWhenDf = fi.ZeroWhenDf;

        to.Features.TcpTimestamp.Enabled = fts.Enabled;
        to.Features.TcpTimestamp.ClockHz = fts.ClockHz;
        to.Features.TcpTimestamp.RandomStart = fts.RandomStart;
        to.Features.TcpTimestamp.MaxForwardJumpMs = fts.MaxForwardJumpMs;

        to.Features.TcpOption.Enabled = fto.Enabled;
        to.Features.TcpOption.Mss = fto.Mss;
        to.Features.TcpOption.WindowScale = fto.WindowScale;

        to.Features.TcpWindow.Enabled = ftw.Enabled;
        to.Features.TcpWindow.SynWindow = ftw.SynWindow;

        to.Features.Tos.Enabled = fto2.Enabled;
        to.Features.Tos.PreserveEf = fto2.PreserveEf;

        to.Features.HttpHeader.Enabled = fh.Enabled;
        to.Features.HttpHeader.UserAgent = fh.UserAgent;
        to.Features.HttpHeader.AcceptLanguage = fh.AcceptLanguage;
        to.Features.HttpHeader.MaxPacketInspect = fh.MaxPacketInspect;

        to.Features.Tls.Enabled = ftls.Enabled;
        to.Features.Tls.Mode = ftls.Mode;
        to.Features.Tls.WhitelistDomains = ftls.WhitelistDomains;
        to.Features.Tls.PassthroughDomains = ftls.PassthroughDomains;
        to.Features.Tls.FuseThreshold = ftls.FuseThreshold;
        to.Features.Tls.FuseMinutes = ftls.FuseMinutes;

        to.Features.Sni.Enabled = fs.Enabled;
        to.Features.Sni.UseDnsBlacklist = fs.UseDnsBlacklist;

        to.Features.H2.Enabled = fh2.Enabled;
        to.Features.H2.InitialWindowSize = fh2.InitialWindowSize;
        to.Features.H2.MaxConcurrentStreams = fh2.MaxConcurrentStreams;
        to.Features.H2.MaxFrameSize = fh2.MaxFrameSize;

        to.Features.Quic.Enabled = fq.Enabled;
        to.Features.Quic.Mode = fq.Mode;

        to.Features.PortPolicy.Enabled = fp.Enabled;
        to.Features.PortPolicy.BlockPorts = fp.BlockPorts;
        to.Features.PortPolicy.BlockP2P = fp.BlockP2P;
        to.Features.PortPolicy.BlockDot = fp.BlockDot;

        to.Features.ProbeGuard.Enabled = fpg.Enabled;
        to.Features.ProbeGuard.RespondIcmpEcho = fpg.RespondIcmpEcho;

        to.Features.Ipv6.Enabled = fi6.Enabled;
        to.Features.Ipv6.Mode = fi6.Mode;

        to.Dns.Listen = from.Dns.Listen;
        to.Dns.ListenLoopback = from.Dns.ListenLoopback;
        to.Dns.Upstreams = from.Dns.Upstreams;
        to.Dns.StripEcs = from.Dns.StripEcs;
        to.Dns.EdnsPayload = from.Dns.EdnsPayload;
        to.Dns.CacheSize = from.Dns.CacheSize;
        to.Dns.MaxQps = from.Dns.MaxQps;
        to.Dns.MaxQpsPerDevice = from.Dns.MaxQpsPerDevice;
        // BlacklistFile 由编排器归一化为绝对路径，不在设置窗覆盖。
        to.Dns.CaptivePort = from.Dns.CaptivePort;

        to.Shaping.MaxTotalSessions = from.Shaping.MaxTotalSessions;
        to.Shaping.HardMaxSessions = from.Shaping.HardMaxSessions;
        to.Shaping.MaxPerDeviceSessions = from.Shaping.MaxPerDeviceSessions;
        to.Shaping.SynPerSec = from.Shaping.SynPerSec;
        to.Shaping.SynBurst = from.Shaping.SynBurst;
        to.Shaping.PerDeviceDownKbps = from.Shaping.PerDeviceDownKbps;
        to.Shaping.PerDeviceUpKbps = from.Shaping.PerDeviceUpKbps;
        to.Shaping.AdaptiveSessions = from.Shaping.AdaptiveSessions;

        to.Safety.MaxRuntimeMinutes = from.Safety.MaxRuntimeMinutes;
        to.Safety.MaxTransferMb = from.Safety.MaxTransferMb;
        to.Safety.ThrottleDetect = from.Safety.ThrottleDetect;
        to.Safety.ThrottleThresholdPercent = from.Safety.ThrottleThresholdPercent;
        to.Safety.AutoRecoverOnCrash = from.Safety.AutoRecoverOnCrash;
        to.Safety.ConfirmBeforeExit = from.Safety.ConfirmBeforeExit;
        to.Safety.EmergencyHotkey = from.Safety.EmergencyHotkey;

        to.Logging.Level = from.Logging.Level;
        to.Logging.PersistToDisk = from.Logging.PersistToDisk;
        to.Logging.KeepDays = from.Logging.KeepDays;
        to.Logging.RingCapacity = from.Logging.RingCapacity;
    }
}
