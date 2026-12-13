using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Windows.Data;
using System.Windows.Markup;
using System.Windows.Media;
using WiFiGo.Core.Errors;
using WiFiGo.Core.Safety;
using WiFiGo.Core.State;
using WiFiGo.Hotspot;
using WiFiGo.Probe;
using WiFiGo.Shaping;
using Windows.Networking.NetworkOperators;

namespace WiFiGo.App.ViewModels;

// ==================== 值转换器（PRD 20.8.2：状态徽标 / 画像得分配色） ====================

/// 状态徽标颜色：Running 绿 / Degraded 黄 / Failed 红；过渡态黄、空闲灰。
public sealed class AppStateToBrushConverter : IValueConverter
{
    private static readonly Brush Green = Frozen("#12B886");
    private static readonly Brush Yellow = Frozen("#F59F00");
    private static readonly Brush Red = Frozen("#E5484D");
    private static readonly Brush Gray = Frozen("#98A2B3");

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var state = value is AppState s ? s : AppState.Idle;
        return state switch
        {
            AppState.Running => Green,
            AppState.Degraded or AppState.Preflight or AppState.Backup
                or AppState.Tethering or AppState.Sharing or AppState.DataPlane
                or AppState.Stopping or AppState.Rollback => Yellow,
            AppState.Failed => Red,
            _ => Gray,
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex)!);
        brush.Freeze();
        return brush;
    }
}

/// 画像得分配色（PRD 20.8.2）：<60 红，60~85 黄，>85 绿。
public sealed class ScoreToBrushConverter : IValueConverter
{
    private static readonly Brush Green = Frozen("#12B886");
    private static readonly Brush Yellow = Frozen("#F59F00");
    private static readonly Brush Red = Frozen("#E5484D");

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var score = value is int i ? i : 0;
        return score < 60 ? Red : score <= 85 ? Yellow : Green;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex)!);
        brush.Freeze();
        return brush;
    }
}

/// 画像检查项通过/失败配色。
public sealed class BoolToPassBrushConverter : IValueConverter
{
    private static readonly Brush Green = Frozen("#12B886");
    private static readonly Brush Red = Frozen("#E5484D");

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is true ? Green : Red;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();

    private static Brush Frozen(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex)!);
        brush.Freeze();
        return brush;
    }
}

// ==================== 功能开关项（PRD 20.8.2：CheckBox 双向绑定，改动即生效） ====================

public sealed class FeatureToggleItem : ObservableObject
{
    private readonly Func<bool> _get;
    private readonly Action<bool> _set;
    private readonly Action<bool>? _onApplied;
    private bool _isChecked;
    private bool _suppress;

    public string Header { get; }

    public bool IsChecked
    {
        get => _isChecked;
        set
        {
            if (_suppress || !SetProperty(ref _isChecked, value)) return;
            _set(value);
            _onApplied?.Invoke(value);   // 运行中 → ApplyFeatureToggles（改动即生效）
        }
    }

    public FeatureToggleItem(string header, Func<bool> get, Action<bool> set, Action<bool>? onApplied = null)
    {
        Header = header;
        _get = get;
        _set = set;
        _onApplied = onApplied;
        _isChecked = get();
    }

    /// 设置窗保存后静默刷新显示值（不触发热替换）。
    public void Reload()
    {
        _suppress = true;
        try { _isChecked = _get(); OnPropertyChanged(nameof(IsChecked)); }
        finally { _suppress = false; }
    }
}

// ==================== 主面板 ViewModel（PRD 20.8.1 / 20.8.2 / 20.8.3） ====================

public sealed class MainViewModel : ObservableObject
{
    private readonly Orchestrator _orch;
    private DateTime? _runningSince;
    private bool _refreshing;
    private bool _detached;

    public MainViewModel(Orchestrator orch)
    {
        _orch = orch;

        // ---- 订阅编排器三事件 + 状态机/安全阀/冷启动阶段（事件可能来自后台线程 → marshal 到 UI） ----
        orch.FeedbackChanged += OnFeedbackChanged;
        orch.StatusUpdated += OnStatusUpdated;
        orch.PictureUpdated += OnPictureUpdated;
        orch.Machine.Transitioned += OnTransitioned;
        orch.Valve.Tripped += OnValveTripped;
        orch.Governor.PhaseChanged += OnPhaseChanged;

        // ---- 命令 ----
        StartCommand = new AsyncRelayCommand(StartAsync, () => !IsBusy && CanStart);
        StopCommand = new AsyncRelayCommand(StopAsync, () => !IsBusy && CanStop);
        RollbackCommand = new AsyncRelayCommand(RollbackAsync, () => !IsBusy);
        EmergencyStopCommand = new RelayCommand(EmergencyStop, () => _orch.IsRunning || IsBusy);
        RefreshCommand = new AsyncRelayCommand(() => RefreshAsync());
        SelfCheckCommand = new AsyncRelayCommand(SelfCheckAsync);
        ExportLogCommand = new AsyncRelayCommand(ExportLogAsync);
        OpenSettingsCommand = new RelayCommand(() => OpenSettingsRequested?.Invoke());
        OpenDiagnosticsCommand = new RelayCommand(() => OpenDiagnosticsRequested?.Invoke());

        BuildFeatures();

        // ---- 初始快照 ----
        State = orch.Machine.Current;
        StateText = AppStateText.Text(State);
        Phase = orch.Governor.Phase;
        PhaseText = PhaseTextCore(Phase);
        Ssid = orch.Settings.Hotspot.Ssid;
        BandText = BandTextCore(orch.Settings.Hotspot.Band);
        Feedback = orch.Feedback;
        ApplyErrorSuggestion(Feedback);
        RefreshSafetyNumbers();
    }

    /// 宿主窗口回调（打开设置窗 / 诊断窗）。
    public Action? OpenSettingsRequested { get; set; }
    public Action? OpenDiagnosticsRequested { get; set; }

    // ---------------- 状态（PRD 20.8.1） ----------------

    private AppState _state = AppState.Idle;
    public AppState State { get => _state; private set { if (SetProperty(ref _state, value)) { OnPropertyChanged(nameof(CanStart)); OnPropertyChanged(nameof(CanStop)); } } }

    private string _stateText = "未启动";
    public string StateText { get => _stateText; private set => SetProperty(ref _stateText, value); }

    private StartupPhase _phase = StartupPhase.Idle;
    public StartupPhase Phase { get => _phase; private set => SetProperty(ref _phase, value); }

    private string _phaseText = "待机";
    public string PhaseText { get => _phaseText; private set => SetProperty(ref _phaseText, value); }

    private bool _isBusy;
    public bool IsBusy { get => _isBusy; private set { if (SetProperty(ref _isBusy, value)) { (StartCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged(); (StopCommand as AsyncRelayCommand)?.RaiseCanExecuteChanged(); } } }

    private bool CanStart => State is AppState.Idle or AppState.Failed;
    private bool CanStop => State is AppState.Running or AppState.Degraded;

    // ---------------- 热点（PRD 20.8.2） ----------------

    private string _ssid = "—";
    public string Ssid { get => _ssid; private set => SetProperty(ref _ssid, value); }

    private string _bandText = "—";
    public string BandText { get => _bandText; private set => SetProperty(ref _bandText, value); }

    private string _clientCountText = "0 / —";
    public string ClientCountText { get => _clientCountText; private set => SetProperty(ref _clientCountText, value); }

    private string _activePathText = "无";
    public string ActivePathText { get => _activePathText; private set => SetProperty(ref _activePathText, value); }

    private string _bssidText = "BSSID 未解耦";
    public string BssidText { get => _bssidText; private set => SetProperty(ref _bssidText, value); }

    public ObservableCollection<HotspotClient> Devices { get; } = [];

    // ---------------- 出口（WAN） ----------------

    private string _wanAdapter = "—";
    public string WanAdapter { get => _wanAdapter; private set => SetProperty(ref _wanAdapter, value); }

    private string _wanIp = "—";
    public string WanIp { get => _wanIp; private set => SetProperty(ref _wanIp, value); }

    private string _wanGateway = "—";
    public string WanGateway { get => _wanGateway; private set => SetProperty(ref _wanGateway, value); }

    private string _lanGateway = "—";
    public string LanGateway { get => _lanGateway; private set => SetProperty(ref _lanGateway, value); }

    private string _connectivityText = "—";
    public string ConnectivityText { get => _connectivityText; private set => SetProperty(ref _connectivityText, value); }

    // ---------------- 画像（PRD 20.7.1 / 20.8.2） ----------------

    private int _pictureScore;
    public int PictureScore { get => _pictureScore; private set => SetProperty(ref _pictureScore, value); }

    private string _pictureText = "尚未检测";
    public string PictureText { get => _pictureText; private set => SetProperty(ref _pictureText, value); }

    public ObservableCollection<CheckItem> PictureItems { get; } = [];

    // ---------------- 安全阀（PRD 20.8.2：时长/流量进度条 + 速率） ----------------

    private double _runtimeProgress;
    public double RuntimeProgress { get => _runtimeProgress; private set => SetProperty(ref _runtimeProgress, value); }

    private int _runtimeMinutes;
    public int RuntimeMinutes { get => _runtimeMinutes; private set => SetProperty(ref _runtimeMinutes, value); }

    private int _runtimeLimitMinutes = 120;
    public int RuntimeLimitMinutes { get => _runtimeLimitMinutes; private set => SetProperty(ref _runtimeLimitMinutes, value); }

    private double _transferProgress;
    public double TransferProgress { get => _transferProgress; private set => SetProperty(ref _transferProgress, value); }

    private long _transferredMb;
    public long TransferredMb { get => _transferredMb; private set => SetProperty(ref _transferredMb, value); }

    private long _transferLimitMb = 8192;
    public long TransferLimitMb { get => _transferLimitMb; private set => SetProperty(ref _transferLimitMb, value); }

    private double _currentKbps;
    public double CurrentKbps { get => _currentKbps; private set => SetProperty(ref _currentKbps, value); }

    private string _valveText = "";
    public string ValveText { get => _valveText; private set => SetProperty(ref _valveText, value); }

    // ---------------- 反馈（PRD 20.8.2：首行错误码，次行建议） ----------------

    private string? _feedback;
    public string? Feedback { get => _feedback; private set => SetProperty(ref _feedback, value); }

    private string _errorSuggestion = "";
    public string ErrorSuggestion { get => _errorSuggestion; private set => SetProperty(ref _errorSuggestion, value); }

    /// 托盘状态点颜色源（绿/黄/红/灰），宿主窗口轮询读取。
    public TrayDot TrayDot
    {
        get
        {
            if (State is AppState.Failed) return TrayDot.Red;
            if (_orch.Valve.ActiveReason is not SafetyReason.None) return TrayDot.Red;
            if (State is AppState.Degraded) return TrayDot.Yellow;
            if (Phase is StartupPhase.Bootstrap or StartupPhase.Ramp) return TrayDot.Yellow;
            if (State is AppState.Running) return TrayDot.Green;
            if (State is AppState.Idle) return TrayDot.Gray;
            return TrayDot.Yellow;   // 过渡态
        }
    }

    public string TrayTooltip => _orch.IsRunning || State != AppState.Idle
        ? $"WiFiGO · {StateText}｜设备 {ClientCountText}"
        : "WiFiGO · 未启动";

    // ---------------- 模块开关（PRD 20.8.2） ----------------

    public ObservableCollection<FeatureToggleItem> Features { get; } = [];

    private void BuildFeatures()
    {
        var f = _orch.Settings.Features;
        void Toggle(string header, Func<bool> get, Action<bool> set)
            => Features.Add(new FeatureToggleItem(header, get, set, _ =>
            {
                if (_orch.IsRunning) _orch.ApplyFeatureToggles();   // 改动即生效（不中断数据面）
            }));

        Toggle("TTL 归一化", () => f.Ttl.Enabled, v => f.Ttl.Enabled = v);
        Toggle("IPID 零化", () => f.IpId.Enabled, v => f.IpId.Enabled = v);
        Toggle("TS 时钟", () => f.TcpTimestamp.Enabled, v => f.TcpTimestamp.Enabled = v);
        Toggle("TCP 选项", () => f.TcpOption.Enabled, v => f.TcpOption.Enabled = v);
        Toggle("TCP 窗口", () => f.TcpWindow.Enabled, v => f.TcpWindow.Enabled = v);
        Toggle("TOS 归一化", () => f.Tos.Enabled, v => f.Tos.Enabled = v);
        Toggle("HTTP 头", () => f.HttpHeader.Enabled, v => f.HttpHeader.Enabled = v);
        Toggle("TLS 指纹", () => f.Tls.Enabled, v => f.Tls.Enabled = v);
        Toggle("SNI 策略", () => f.Sni.Enabled, v => f.Sni.Enabled = v);
        Toggle("H2 指纹", () => f.H2.Enabled, v => f.H2.Enabled = v);
        Toggle("QUIC 策略", () => f.Quic.Enabled, v => f.Quic.Enabled = v);
        Toggle("端口策略", () => f.PortPolicy.Enabled, v => f.PortPolicy.Enabled = v);
        Toggle("探测防御", () => f.ProbeGuard.Enabled, v => f.ProbeGuard.Enabled = v);
        Toggle("IPv6 治理", () => f.Ipv6.Enabled, v => f.Ipv6.Enabled = v);
    }

    /// 设置窗保存后刷新开关显示（值可能已在设置窗改动）。
    public void ReloadFeatures()
    {
        foreach (var item in Features) item.Reload();
    }

    // ---------------- 命令 ----------------

    public AsyncRelayCommand StartCommand { get; }
    public AsyncRelayCommand StopCommand { get; }
    public AsyncRelayCommand RollbackCommand { get; }
    public RelayCommand EmergencyStopCommand { get; }
    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand SelfCheckCommand { get; }
    public AsyncRelayCommand ExportLogCommand { get; }
    public RelayCommand OpenSettingsCommand { get; }
    public RelayCommand OpenDiagnosticsCommand { get; }

    private async Task StartAsync()
    {
        IsBusy = true;
        try
        {
            var result = await _orch.StartAsync();
            if (result.Ok)
            {
                // 启动完成后自动跑一次画像自检（PRD 20.7）。
                await Task.Run(_orch.SelfCheck);
            }
            await RefreshAsync();
        }
        finally { IsBusy = false; }
    }

    private async Task StopAsync()
    {
        IsBusy = true;
        try
        {
            await _orch.StopAsync();
            await RefreshAsync();
        }
        finally { IsBusy = false; }
    }

    private async Task RollbackAsync()
    {
        IsBusy = true;
        try
        {
            await _orch.RollbackOnlyAsync();
            // 反馈由 Orchestrator.FeedbackChanged 事件统一回填。
        }
        finally { IsBusy = false; }
    }

    private void EmergencyStop()
    {
        // 热键同路径：安全阀立即熔断 + 异步停止（Orchestrator 内部处理）。
        _orch.RequestEmergencyStop();
    }

    public async Task SelfCheckAsync()
    {
        await Task.Run(_orch.SelfCheck);
    }

    private async Task ExportLogAsync()
    {
        var path = await Task.Run(_orch.ExportLog);
        Feedback = $"日志已导出：{path}";
        ErrorSuggestion = "";
    }

    /// 2 s 轮询刷新（宿主 DispatcherTimer 调用）：聚合状态快照 + WinRT 即时状态 + 安全阀数字。
    public async Task RefreshAsync()
    {
        if (_refreshing || _detached) return;
        _refreshing = true;
        try
        {
            var snapshot = await Task.Run(() =>
            {
                HotspotRuntimeStatus? status = null;
                try { status = _orch.BuildStatus(); } catch { }

                Windows.Networking.Connectivity.NetworkConnectivityLevel connectivity = default;
                string? detail = null;
                bool hasRaw = false;
                try
                {
                    var raw = _orch.Tethering.ReadStatus();
                    connectivity = raw.Connectivity;
                    detail = raw.Detail;
                    hasRaw = true;
                }
                catch { }

                WanInfo? wan = _orch.Wan;
                if (wan is null && _orch.Machine.Current is AppState.Idle or AppState.Failed)
                {
                    try { wan = WanResolver.Resolve(_orch.Settings.Wan); } catch { }
                }

                return (status, connectivity, detail, hasRaw, wan);
            });

            ApplyStatus(snapshot.status);
            ApplyWan(snapshot.wan);
            ApplyConnectivity(snapshot.hasRaw ? snapshot.connectivity : (Windows.Networking.Connectivity.NetworkConnectivityLevel?)null, snapshot.detail);
            RefreshSafetyNumbers();
            OnPropertyChanged(nameof(TrayDot));
            OnPropertyChanged(nameof(TrayTooltip));
        }
        finally { _refreshing = false; }
    }

    // ---------------- 事件处理（后台线程 → UI marshal） ----------------

    private void OnFeedbackChanged(string? text) => Ui(() =>
    {
        Feedback = text;
        ApplyErrorSuggestion(text);
    });

    private void OnStatusUpdated(HotspotRuntimeStatus status) => Ui(() =>
    {
        ApplyStatus(status);
        OnPropertyChanged(nameof(TrayDot));
    });

    private void OnPictureUpdated(PictureReport report) => Ui(() =>
    {
        PictureScore = report.Score;
        PictureText = report.Score < 60 ? $"画像风险偏高（{report.Score} 分）"
            : report.Score <= 85 ? $"画像中等（{report.Score} 分）"
            : $"画像良好（{report.Score} 分）";
        PictureItems.Clear();
        foreach (var item in report.Items) PictureItems.Add(item);
    });

    private void OnTransitioned(AppState from, AppState to) => Ui(() =>
    {
        State = to;
        StateText = AppStateText.Text(to);
        // 运行计时（安全阀时长条的数据源；Orchestrator 内部 _runningSince 不对外暴露）。
        if (to is AppState.Running or AppState.Degraded) _runningSince ??= DateTime.UtcNow;
        else if (to is AppState.Idle or AppState.Failed) _runningSince = null;
        OnPropertyChanged(nameof(TrayDot));
        OnPropertyChanged(nameof(TrayTooltip));
    });

    private void OnValveTripped(SafetyReason reason, string detail) => Ui(() =>
    {
        ValveText = $"安全阀已触发（{ReasonText(reason)}）：{detail}";
        OnPropertyChanged(nameof(TrayDot));
    });

    private void OnPhaseChanged(StartupPhase phase) => Ui(() =>
    {
        Phase = phase;
        PhaseText = PhaseTextCore(phase);
        OnPropertyChanged(nameof(TrayDot));
    });

    /// UI 线程 marshal：事件可能来自 Timer/后台线程。
    private void Ui(Action action)
    {
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess()) action();
        else dispatcher.BeginInvoke(action);
    }

    // ---------------- 快照应用 ----------------

    private void ApplyStatus(HotspotRuntimeStatus? status)
    {
        if (status is null) return;

        Ssid = status.Ssid;
        BandText = status.Band is { } band ? BandTextCore(band) : BandTextCore(_orch.Settings.Hotspot.Band);
        ClientCountText = status.MaxClientCount > 0
            ? $"{status.ClientCount} / {status.MaxClientCount}"
            : $"{status.ClientCount} 台";
        ActivePathText = status.ActivePath switch
        {
            HotspotActivePath.TetheringPrimary => "主路径（Windows 热点）",
            HotspotActivePath.WiFiDirectFallback => "备路径（Wi-Fi Direct 软 AP）",
            _ => "无",
        };

        // BSSID 解耦状态（FR-21）。
        BssidText = status.PendingMacReapply ? "BSSID 已解耦（唤醒复位，待重放）"
            : status.BssidDecoupled ? $"BSSID 已解耦（随机 MAC {status.BssidRandomMac}）"
            : "BSSID 未解耦";

        LanGateway = status.LanGateway ?? "—";
        if (status.WanAdapterName is { } wanName) WanAdapter = wanName;

        UpdateDevices(status.Clients);
    }

    private void ApplyWan(WanInfo? wan)
    {
        if (wan is null)
        {
            if (_orch.Machine.Current is AppState.Idle or AppState.Failed)
            {
                WanAdapter = "—（未找到默认路由）";
                WanIp = "—";
                WanGateway = "—";
            }
            return;
        }
        WanAdapter = $"{wan.Name}（IfIndex {wan.IfIndex}）";
        WanIp = string.IsNullOrEmpty(wan.IPv4) ? "—" : wan.IPv4;
        WanGateway = string.IsNullOrEmpty(wan.Gateway) ? "—" : wan.Gateway;
    }

    private void ApplyConnectivity(Windows.Networking.Connectivity.NetworkConnectivityLevel? connectivity, string? detail)
    {
        ConnectivityText = connectivity switch
        {
            Windows.Networking.Connectivity.NetworkConnectivityLevel.InternetAccess => "可访问互联网",
            Windows.Networking.Connectivity.NetworkConnectivityLevel.ConstrainedInternetAccess => "互联网访问受限",
            Windows.Networking.Connectivity.NetworkConnectivityLevel.LocalAccess => "仅本地网络可用",
            Windows.Networking.Connectivity.NetworkConnectivityLevel.None => "无网络连接",
            _ => "连接状态不可用",
        };
        // 即时快照 Detail 里的错误码也纳入反馈（非空且未 running 时透出）。
        if (detail is { Length: > 0 } && !detail.StartsWith('E'))
        {
            // Detail 非错误码格式：仅诊断窗展示，不打扰主反馈区。
        }
    }

    private void RefreshSafetyNumbers()
    {
        var safety = _orch.Settings.Safety;
        RuntimeLimitMinutes = safety.MaxRuntimeMinutes;
        TransferLimitMb = safety.MaxTransferMb;

        RuntimeMinutes = _runningSince is { } since
            ? Math.Max(0, (int)(DateTime.UtcNow - since).TotalMinutes)
            : 0;
        RuntimeProgress = RuntimeLimitMinutes > 0
            ? Math.Min(100, RuntimeMinutes * 100.0 / RuntimeLimitMinutes)
            : 0;

        TransferredMb = _orch.Metrics.TotalBytes / (1024 * 1024);
        TransferProgress = TransferLimitMb > 0
            ? Math.Min(100, (double)TransferredMb * 100.0 / TransferLimitMb)
            : 0;

        CurrentKbps = _orch.Metrics.DownKbps + _orch.Metrics.UpKbps;

        // 冷却提示（PRD 20.2.8：触发后 10 min 内拒绝启动）。
        if (ValveText.Length == 0 || _orch.Valve.ActiveReason is SafetyReason.None)
        {
            if (_orch.Valve.InCooldown && _orch.Valve.CooldownUntil > DateTimeOffset.Now)
            {
                var remain = _orch.Valve.CooldownUntil - DateTimeOffset.Now;
                ValveText = $"安全阀冷却中，{Math.Ceiling(remain.TotalMinutes):0} 分钟后可再次启动。";
            }
            else if (_orch.Valve.ActiveReason is SafetyReason.None)
            {
                ValveText = "";
            }
        }
    }

    // ---------------- 设备列表（按 MAC/地址 diff，避免闪烁——PRD 18.4） ----------------

    private void UpdateDevices(IReadOnlyList<HotspotClient> clients)
    {
        for (var target = 0; target < clients.Count; target++)
        {
            var client = clients[target];
            var existing = target;
            while (existing < Devices.Count && !IsSameDevice(Devices[existing], client)) existing++;

            if (existing == Devices.Count) { Devices.Insert(target, client); continue; }
            if (existing != target) Devices.Move(existing, target);
            if (Devices[target] != client) Devices[target] = client;
        }
        while (Devices.Count > clients.Count) Devices.RemoveAt(Devices.Count - 1);
    }

    private static bool IsSameDevice(HotspotClient current, HotspotClient next)
    {
        if (current.MacAddress != "—" && next.MacAddress != "—")
            return string.Equals(current.MacAddress, next.MacAddress, StringComparison.OrdinalIgnoreCase);
        return current == next || (current.Address != "—" && current.Address == next.Address);
    }

    // ---------------- 文案 ----------------

    private void ApplyErrorSuggestion(string? feedback)
    {
        // 首行错误码 + 次行建议（PRD 18.6 / 7.6 权威文案表）。
        var match = feedback is null ? null : Regex.Match(feedback, @"^E\d{4}");
        if (match is { Success: true } && Enum.TryParse<ErrorCode>(match.Value, out var code))
            ErrorSuggestion = UserFacingError.Text(code);
        else
            ErrorSuggestion = "";
    }

    private static string PhaseTextCore(StartupPhase phase) => phase switch
    {
        StartupPhase.Idle => "待机",
        StartupPhase.Bootstrap => "冷启动 · Bootstrap（严格限速，10 s）",
        StartupPhase.Ramp => "冷启动 · Ramp（速率爬升，60 s）",
        StartupPhase.Steady => "稳定期（用户配置生效）",
        _ => phase.ToString(),
    };

    private static string BandTextCore(string band) => band switch
    {
        "5g" => "5 GHz",
        "2.4g" => "2.4 GHz",
        "auto" => "自动频段",
        _ => band,
    };

    private static string BandTextCore(TetheringWiFiBand band) => band switch
    {
        TetheringWiFiBand.TwoPointFourGigahertz => "2.4 GHz",
        TetheringWiFiBand.FiveGigahertz => "5 GHz",
        TetheringWiFiBand.SixGigahertz => "6 GHz",
        TetheringWiFiBand.Auto => "自动频段",
        _ => band.ToString(),
    };

    private static string ReasonText(SafetyReason reason) => reason switch
    {
        SafetyReason.MaxRuntime => "运行时长上限",
        SafetyReason.MaxTransfer => "流量上限",
        SafetyReason.LikelyThrottled => "疑似被限速",
        SafetyReason.ManualEmergency => "手动急停",
        SafetyReason.ConfigInvalid => "配置非法",
        _ => reason.ToString(),
    };

    /// 窗口关闭时调用：退订全部事件。
    public void Detach()
    {
        if (_detached) return;
        _detached = true;
        _orch.FeedbackChanged -= OnFeedbackChanged;
        _orch.StatusUpdated -= OnStatusUpdated;
        _orch.PictureUpdated -= OnPictureUpdated;
        _orch.Machine.Transitioned -= OnTransitioned;
        _orch.Valve.Tripped -= OnValveTripped;
        _orch.Governor.PhaseChanged -= OnPhaseChanged;
    }
}

public enum TrayDot { Gray, Green, Yellow, Red }

/// 集合计数 → 可见性（空列表显示占位文案）。
public sealed class CountToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var count = value is int i ? i : 0;
        var whenEmpty = parameter as string ?? "Empty";
        var result = whenEmpty == "VisibleWhenEmpty"
            ? (count == 0 ? System.Windows.Visibility.Visible : System.Windows.Visibility.Collapsed)
            : (count == 0 ? System.Windows.Visibility.Collapsed : System.Windows.Visibility.Visible);
        return result;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}

/// 非空字符串 → Visible（空/null → Collapsed），用于反馈条与提示文案。
public sealed class NonEmptyStringToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => string.IsNullOrWhiteSpace(value as string)
            ? System.Windows.Visibility.Collapsed
            : System.Windows.Visibility.Visible;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
