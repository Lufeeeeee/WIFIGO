using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Windows.Networking.Connectivity;
using Windows.Networking.NetworkOperators;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.Core.Errors;
using WiFiGo.Core.Safety;
using WiFiGo.Core.State;
using WiFiGo.DnsProxy;
using WiFiGo.Features;
using WiFiGo.Hotspot;
using WiFiGo.PacketEngine;
using WiFiGo.Probe;
using WiFiGo.Shaping;

namespace WiFiGo.App;

/// 组合根（PRD 20.2 / 20.3）：装配 Core/Hotspot/DnsProxy/Shaping/Features/PacketEngine/Probe
/// 七个模块，驱动 StateMachine 完成启动/停止/回滚，维护心跳、指标落盘、安全阀、
/// 冷启动治理、画像采样与状态聚合。UI（MainWindow/MainViewModel）只消费本类。
///
/// 数据面铁律：热路径零分配；异常 fail-open；本类所有公开方法不抛异常。
public sealed class Orchestrator : IAsyncDisposable
{
    // ================= 路径（PRD 1596 行：运行时数据根 %LOCALAPPDATA%\WiFiGO） =================

    public string DataRoot { get; }
    public string ConfigDir { get; }
    public string StateDir { get; }
    public string LogsDir { get; }
    public string CrashDir { get; }
    public string SettingsPath { get; }
    public string HeartbeatPath { get; }
    public string MetricsPath { get; }
    public string ClockPath { get; }
    public string ValveLogPath { get; }
    public string LastRecoveryPath { get; }
    public string BackupPath { get; }

    // ================= 核心服务 =================

    public Settings Settings { get; }
    public RingLog Log { get; }
    public Metrics Metrics { get; } = new();
    public StateMachine Machine { get; } = new();
    public SafetyValve Valve { get; } = new();
    public LifecycleKeeper Clock { get; }
    public NatTable Nat { get; } = new();

    public TetheringService Tethering { get; } = new();
    public IcsSharing Ics { get; } = new();
    public BssidRandomizer MacRandomizer { get; } = new();
    public WiFiDirectAp FallbackAp { get; } = new();
    public Preflight Preflight { get; }
    public BackupService Backup { get; }
    public ColdStartGovernor Governor { get; } = new();
    public TrafficShaper Traffic { get; }
    public SessionShaper SessionShaperRef { get; private set; }
    public DnsBroker Dns { get; }
    public CaptiveResponder Captive { get; }
    public NtpResponder Ntp { get; }
    public PictureCheck Picture { get; } = new();
    public PacketPipeline Pipeline { get; }
    public PacketEngineHost Engine { get; }

    // 管线阶段（重建开关时替换）
    private PassthroughStage _passthrough = null!;
    private PortPolicy _portPolicy = null!;
    private ProbeGuard _probeGuard = null!;
    private TosNormalizer _tos = null!;
    private TtlNormalizer _ttl = null!;
    private IpIdNormalizer _ipId = null!;
    private TcpWindowNormalizer _tcpWindow = null!;
    private TcpOptionNormalizer _tcpOpt = null!;
    private TcpTimestampNormalizer _tcpTs = null!;
    private QuicPolicy _quic = null!;
    private SniPolicy _sni = null!;
    private TlsHelloNormalizer _tls = null!;
    private H2SettingsNormalizer _h2 = null!;
    private HttpHeaderNormalizer _http = null!;

    public Ipv6Controller Ipv6 { get; } = new();
    public LanHardening LanHardening { get; } = new();

    // ================= 运行态 =================

    public WanInfo? Wan { get; private set; }
    public HotspotActivePath ActivePath { get; private set; } = HotspotActivePath.None;
    public string? Feedback { get; private set; }

    /// 用户可读反馈变更（UI 状态条绑定）。
    public event Action<string?>? FeedbackChanged;
    /// 聚合状态快照变更（UI 主面板绑定，PRD 20.8.2）。
    public event Action<HotspotRuntimeStatus>? StatusUpdated;
    /// 画像报告变更（UI 画像面板绑定）。
    public event Action<PictureReport>? PictureUpdated;

    public bool IsRunning => Machine.Current is AppState.Running or AppState.Degraded;

    // ---- 内部状态 ----
    private readonly SemaphoreSlim _runGate = new(1, 1);
    private Timer? _heartbeatTimer;
    private Timer? _metricsTimer;
    private Timer? _clockTimer;
    private Timer? _shaperTimer;
    private Timer? _governorTimer;
    private Timer? _valveTimer;
    private DateTime? _runningSince;
    private long _lastValveBytes;
    private double _lastValveKbps;
    private double _baselineKbps;
    private string? _icsLanAdapter;
    private bool _preflightOk;
    private bool _hadClients;
    private int _autoRestartInFlight;

    // ================= 构造 =================

    public Orchestrator()
    {
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        DataRoot = Path.Combine(localApp, "WiFiGO");
        ConfigDir = Path.Combine(DataRoot, "config");
        StateDir = Path.Combine(DataRoot, "state");
        LogsDir = Path.Combine(DataRoot, "logs");
        CrashDir = Path.Combine(DataRoot, "crash");
        Directory.CreateDirectory(ConfigDir);
        Directory.CreateDirectory(StateDir);
        Directory.CreateDirectory(LogsDir);
        Directory.CreateDirectory(CrashDir);

        HeartbeatPath = Path.Combine(StateDir, "heartbeat");
        MetricsPath = Path.Combine(StateDir, "metrics.json");
        ClockPath = Path.Combine(StateDir, "clock.json");
        ValveLogPath = Path.Combine(StateDir, "valve.log");
        LastRecoveryPath = Path.Combine(StateDir, "last-recovery.json");
        BackupPath = Path.Combine(StateDir, "backup.json");

        // settings.json：优先数据根，其次程序目录（首次运行分发），都没有 → 默认值并落盘到数据根。
        var appBase = AppContext.BaseDirectory;
        var dataSettings = Path.Combine(ConfigDir, "settings.json");
        var appSettings = Path.Combine(appBase, "config", "settings.json");
        SettingsPath = File.Exists(dataSettings) ? dataSettings
            : File.Exists(appSettings) ? appSettings
            : dataSettings;
        var (settings, warnings) = SettingsLoader.Load(SettingsPath);
        Settings = settings;
        foreach (var w in warnings) Log0($"[config] {w}");
        if (!File.Exists(dataSettings))
        {
            try { SettingsLoader.Save(Settings, dataSettings); } catch { /* 只读目录等：用内存默认值继续 */ }
        }

        // 黑名单路径归一化为绝对路径（SniPolicy / DnsBroker 都按它解析）。
        Settings.Dns.BlacklistFile = ResolveBlacklist(appBase, ConfigDir);

        Log = new RingLog(Settings.Logging.RingCapacity, Settings.Logging.Level);
        Log.Info("Startup", $"WiFiGO 启动。数据根 {DataRoot}");

        // 时钟持久化（PRD 20.9.3 clock.json）：读取上次 Ts0/Epoch，LifecycleKeeper 续接。
        var tsFeature = Settings.Features.TcpTimestamp;
        (uint? ts0, DateTimeOffset? epoch) = LoadClock(tsFeature.ClockHz);
        Clock = new LifecycleKeeper(tsFeature.ClockHz, tsFeature.RandomStart, tsFeature.MaxForwardJumpMs, ts0, epoch);

        Preflight = new Preflight(StateDir, Settings);
        Backup = new BackupService(BackupPath);
        Backup.StopHotspotHook = async () =>
        {
            // 还原项 10：停止热点（幂等——StopStep 可能已停）。
            try
            {
                if (ActivePath == HotspotActivePath.WiFiDirectFallback && FallbackAp.IsRunning)
                    await FallbackAp.StopAsync();
                else
                    await Tethering.SetEnabledAsync(false);
            }
            catch { /* 还原尽力而为 */ }
            return null;
        };
        Backup.CloseDataPlaneHook = () =>
        {
            // 还原项 11：关闭 WinDivert 句柄（幂等）。
            try { Engine!.StopAsync().GetAwaiter().GetResult(); } catch { }
        };

        // ----  shaping（TrafficShaper 内置 ColdStartGovernor 全局下行桶） ----
        Traffic = new TrafficShaper(Settings.Shaping, Metrics, Governor);
        SessionShaperRef = new SessionShaper(Settings.Shaping, Metrics, Nat);

        // ---- DNS / Captive / NTP ----
        Dns = new DnsBroker(Settings.Dns, Metrics);
        Captive = new CaptiveResponder(Settings.Dns, Settings.Dns.Listen);
        Ntp = new NtpResponder(Settings.Dns.Listen);

        // ---- 数据面管线（PRD 20.3.5 固定顺序）----
        BuildPipelineStages();
        Pipeline = new PacketPipeline(_stageList);
        Engine = new PacketEngineHost(Pipeline, Metrics);
        Engine.Log = (level, module, message, detail) => Log.Write(level, module, message, RingLog.SanitizeDetail(detail));
        Engine.Degraded += reason =>
        {
            Log.Warning("DataPlane", $"数据面降级：{reason}");
            Machine.Degrade(reason);
            SetFeedback($"数据面不可用，已降级运行（{reason}）");
        };
        Engine.PostSample = OnPostSample;

        // ---- 状态机接线 ----
        Machine.Transitioned += OnTransitioned;
        Machine.PreflightStep = RunPreflightAsync;
        Machine.BackupStep = RunBackupAsync;
        Machine.TetheringStep = RunTetheringAsync;
        Machine.SharingStep = RunSharingAsync;
        Machine.DataPlaneStep = RunDataPlaneAsync;
        Machine.StopStep = RunStopAsync;
        Machine.RollbackStep = RunRollbackAsync;

        // ---- 安全阀 ----
        Valve.Tripped += OnValveTripped;

        // ---- 心跳（进程存活即写，2 s 一次；Watchdog 6 s 判 stale，PRD 3072-3075 行）----
        WriteHeartbeat();
        _heartbeatTimer = new Timer(_ => WriteHeartbeat(), null, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(2));

        // ---- 指标落盘（5 s，PRD 20.9.4）----
        _metricsTimer = new Timer(_ => WriteMetrics(), null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));

        // ---- 时钟落盘（60 s，PRD 20.9.3）----
        _clockTimer = new Timer(_ => SaveClock(), null, TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(60));

        // ---- 冷启动治理（1 s Tick + 阶段参数注入）----
        Governor.PhaseChanged += OnGovernorPhaseChanged;
        _governorTimer = new Timer(_ => { try { Governor.Tick(); } catch { } }, null,
            TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));

        // ---- 会话整形（500 ms Tick，SessionShaper 内部刷新 OS 会话表）----
        _shaperTimer = new Timer(_ =>
        {
            try { SessionShaperRef.Tick(); } catch { }
        }, null, TimeSpan.FromMilliseconds(500), TimeSpan.FromMilliseconds(500));

        // ---- 安全阀采样（10 s 窗口，PRD 20.2.8）----
        _valveTimer = new Timer(_ => ValveTick(), null,
            TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(10));

        Log.Info("Startup", "编排器装配完成。");
    }

    private List<IPacketStage> _stageList = [];

    private void BuildPipelineStages()
    {
        var f = Settings.Features;
        _passthrough = new PassthroughStage(Settings);          // 0 透传（D25 统一路径）
        _portPolicy = new PortPolicy(Settings, Metrics);        // 1 端口策略
        _probeGuard = new ProbeGuard(Settings, Metrics, Nat); // 2 探测防御（入站）
        _tos = new TosNormalizer(Settings, Metrics);            // 3
        _ttl = new TtlNormalizer(Settings, Metrics);            // 4
        _ipId = new IpIdNormalizer(Settings, Metrics);          // 5
        _tcpWindow = new TcpWindowNormalizer(Settings, Metrics); // 6
        _tcpOpt = new TcpOptionNormalizer(Settings, Metrics);   // 7 D4（先于 D3）
        _tcpTs = new TcpTimestampNormalizer(Settings, Metrics, Clock); // 8 D3
        _quic = new QuicPolicy(Settings, Metrics);              // 9
        _sni = new SniPolicy(Settings, Metrics);                // 10（先于 TLS 改写）
        _tls = new TlsHelloNormalizer(Settings, Metrics);       // 11
        _h2 = new H2SettingsNormalizer(Settings, Metrics);      // 12
        _http = new HttpHeaderNormalizer(Settings, Metrics);    // 13

        _stageList =
        [
            _passthrough, _portPolicy, _probeGuard,
            _tos, _ttl, _ipId, _tcpWindow, _tcpOpt, _tcpTs,
            _quic, _sni, _tls, _h2, _http,
            SessionShaperRef, Traffic,   // 14 会话整形 → 15 流量整形（末位）
        ];
    }

    // ================= 公开 API =================

    /// 启动（UI「启动热点」按钮）。冷却期内拒绝（PRD 20.2.8）。
    public async Task<TransitionResult> StartAsync(CancellationToken ct = default)
    {
        await _runGate.WaitAsync(ct);
        try
        {
            if (Valve.InCooldown)
            {
                var remain = (Valve.CooldownUntil - DateTimeOffset.Now).TotalMinutes;
                var msg = $"安全阀冷却中，{remain:0.#} 分钟后可再次启动。";
                SetFeedback(msg);
                return new TransitionResult(false, Machine.Current, "E9000", msg);
            }

            Wan = WanResolver.Resolve(Settings.Wan);
            if (Wan is null)
            {
                SetFeedback("E1011 · 未找到 WAN 适配器（默认路由）。请检查网络连接或在设置中指定 InterfaceAlias。");
                return new TransitionResult(false, Machine.Current, "E1011", "WAN 解析失败。");
            }
            Log.Info("Startup", $"WAN = {Wan.Name} IfIndex={Wan.IfIndex} IPv4={Wan.IPv4} GW={Wan.Gateway}");

            Metrics.Reset();
            _lastValveBytes = 0;
            _baselineKbps = 0;
            _hadClients = false;

            var result = await Machine.StartAsync(ct);
            if (result.Ok)
            {
                _runningSince = DateTime.UtcNow;
                Governor.Begin();
                Valve.Arm(Settings);
                SetFeedback(null);
                Log.Info("Startup", $"启动完成：{result.FinalState}");
            }
            else
            {
                SetFeedback($"{result.ErrorCode} · {result.Message}");
                Log.Error("Startup", $"启动失败 {result.ErrorCode}：{result.Message}");
            }
            return result;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            Log.Error("Startup", $"启动异常：{ex.Message}");
            SetFeedback($"E9000 · 启动异常：{ex.Message}");
            return new TransitionResult(false, Machine.Current, "E9000", ex.Message);
        }
        finally
        {
            _runGate.Release();
        }
    }

    /// 停止（UI「停止热点」/急停/安全阀共用）。
    public async Task<TransitionResult> StopAsync(CancellationToken ct = default)
    {
        await _runGate.WaitAsync(ct);
        try
        {
            var result = await Machine.StopAsync(ct);
            if (result.Ok)
            {
                SetFeedback(result.Message);
                Log.Info("Shutdown", $"停止完成：{result.FinalState}");
            }
            else
            {
                SetFeedback($"{result.ErrorCode} · {result.Message}");
                Log.Error("Shutdown", $"停止失败 {result.ErrorCode}：{result.Message}");
            }
            return result;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            Log.Error("Shutdown", $"停止异常：{ex.Message}");
            return new TransitionResult(false, Machine.Current, "E9000", ex.Message);
        }
        finally
        {
            _runGate.Release();
        }
    }

    /// 手动回滚（UI「回滚」按钮，PRD 20.8.1 RollbackCommand）：从 backup.json 还原 12 项，
    /// 不触碰热点运行状态。无还原点 → E5001；部分失败 → Ok=true 并透出明细（尽力而为）。
    public async Task<TransitionResult> RollbackOnlyAsync(CancellationToken ct = default)
    {
        await _runGate.WaitAsync(ct);
        try
        {
            try
            {
                var snap = await Backup.LoadAsync(BackupPath);
                if (snap is null)
                {
                    var msg = "无还原点（backup.json 不存在），无法回滚。";
                    SetFeedback($"E5001 · {msg}");
                    return new TransitionResult(false, Machine.Current, "E5001", msg);
                }

                await Backup.RestoreAsync(snap, ct, BackupPath);
                var errors = Backup.LastRestoreErrors;
                foreach (var e in errors) Log.Warning("Rollback", $"还原项失败：{e}");
                WriteLastRecovery(errors.Count == 0, errors);

                if (errors.Count > 0)
                {
                    var msg = $"回滚完成，{errors.Count} 项失败：{string.Join("；", errors.Take(3))}" +
                              (errors.Count > 3 ? "…" : "");
                    SetFeedback(msg);
                    Log.Warning("Rollback", msg);
                    return new TransitionResult(true, Machine.Current, null, msg);
                }

                SetFeedback("回滚完成：12 项已还原到启动前状态。");
                Log.Info("Rollback", "手动回滚完成（12 项全等）。");
                return new TransitionResult(true, Machine.Current, null, "回滚完成。");
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                Log.Error("Rollback", $"手动回滚异常：{ex.Message}");
                WriteLastRecovery(false, [ex.Message]);
                SetFeedback($"E5001 · 回滚异常：{ex.Message}");
                return new TransitionResult(false, Machine.Current, "E5001", ex.Message);
            }
        }
        finally
        {
            _runGate.Release();
        }
    }

    /// 紧急停止（热键 Ctrl+Alt+Shift+X / 托盘急停）。安全阀立即熔断 + 异步停止。
    public void RequestEmergencyStop()
    {
        Log.Warning("Safety", "触发紧急停止。");
        Valve.EmergencyStop();   // Tripped → OnValveTripped → 停止流程
        if (!IsRunning) _ = Task.Run(() => StopSafeAsync());
    }

    private async Task StopSafeAsync()
    {
        try { await StopAsync(); } catch { /* 尽力而为 */ }
    }

    /// 功能开关切换后热替换管线阶段（PRD 20.8.2「双向即生效」，不中断数据面）。
    /// SessionShaper / TrafficShaper 实例复用（保留令牌桶与 OS 会话表状态）；
    /// 其余 stage 按当前 Settings 重建；Pipeline.ReplaceStages 无锁热替换，在途包沿用旧数组。
    public void ApplyFeatureToggles()
    {
        try
        {
            BuildPipelineStages();
            Pipeline.ReplaceStages(_stageList);
            Log.Info("Config", "功能开关已应用（管线热替换）。");
            SetFeedback("设置已生效。");
        }
        catch (Exception ex)
        {
            Log.Error("Config", $"功能开关应用失败：{ex.Message}");
        }
    }

    /// 画像自检（UI「画像检测」按钮 / 启动完成后自动跑一次）。
    public PictureReport SelfCheck()
    {
        try
        {
            Picture.SetSynTemplate(_tcpOpt.SynTemplate);
            Picture.RecordUserAgent(Settings.Features.HttpHeader.UserAgent);
            Picture.RecordDnsUpstreamBlacklist(false); // 黑名单默认阻断；采样后由 Run 评估
            Picture.SetSessionCount(Metrics.Sessions, Settings.Shaping.MaxTotalSessions);
            Picture.SetIpv6Exposure(LanHasIpv6());
            var report = Picture.Run();
            PictureUpdated?.Invoke(report);
            return report;
        }
        catch (Exception ex)
        {
            Log.Warning("Probe", $"画像自检异常：{ex.Message}");
            return new PictureReport(0, [new CheckItem("A0", "画像自检", false, ex.Message)]);
        }
    }

    /// LAN 侧是否存在 IPv6 地址（A8 采样输入）。
    private bool LanHasIpv6()
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                    if (ua.Address.AddressFamily == AddressFamily.InterNetworkV6 && !IPAddress.IsLoopback(ua.Address))
                        return true;
            }
        }
        catch { }
        return false;
    }

    /// 导出日志（UI「导出日志」）：RingLog 快照落盘，返回文件路径。
    public string ExportLog()
    {
        var path = Path.Combine(LogsDir, $"export-{DateTime.Now:yyyyMMdd-HHmmss}.log");
        Log.Dump(path);
        Log.Info("Diagnostics", $"日志已导出：{path}");
        return path;
    }

    /// 状态聚合快照（UI 轮询/事件双通道）。
    public HotspotRuntimeStatus BuildStatus()
    {
        HotspotRuntimeStatus status;
        try
        {
            var t = Tethering.ReadStatus();
            status = HotspotRuntimeStatus.FromTethering(t, ActivePath);
        }
        catch
        {
            status = new HotspotRuntimeStatus { Phase = MapPhase(Machine.Current), ActivePath = ActivePath };
        }

        status = status with
        {
            Phase = MapPhase(Machine.Current),
            ActivePath = ActivePath,
            WanAdapterName = Wan?.Name,
            LanGateway = IcsSharing.IcsScopeAddress,
            BssidDecoupled = MacRandomizer.State == BssidRandomizer.Outcome.Applied,
            BssidRandomMac = MacRandomizer.AppliedRandomMac,
            PendingMacReapply = MacRandomizer.PendingReapply,
            MaxClientCount = status.MaxClientCount == 0 ? (uint)Settings.Hotspot.MaxClients : status.MaxClientCount,
            UpdatedAt = DateTimeOffset.Now,
        };
        return status;
    }

    private static HotspotRunPhase MapPhase(AppState s) => s switch
    {
        AppState.Idle => HotspotRunPhase.Idle,
        AppState.Preflight => HotspotRunPhase.Preflight,
        AppState.Backup => HotspotRunPhase.Backup,
        AppState.Tethering => HotspotRunPhase.Tethering,
        AppState.Sharing => HotspotRunPhase.Sharing,
        AppState.DataPlane => HotspotRunPhase.DataPlane,
        AppState.Running => HotspotRunPhase.Running,
        AppState.Degraded => HotspotRunPhase.Degraded,
        AppState.Stopping => HotspotRunPhase.Stopping,
        AppState.Rollback => HotspotRunPhase.Rollback,
        AppState.Failed => HotspotRunPhase.Failed,
        _ => HotspotRunPhase.Idle,
    };

    // ================= 状态机步骤 =================

    private async Task<PreflightResult> RunPreflightAsync(CancellationToken ct)
    {
        var result = await Preflight.RunAsync(ct);
        _preflightOk = result.Ok;
        foreach (var item in result.Items)
        {
            if (item.Passed) continue;
            if (item.Blocking) Log.Error("Preflight", $"{item.Code} · {item.Message}");
            else Log.Warning("Preflight", $"{item.Code} · {item.Message}");
        }
        return result;
    }

    private async Task<bool> RunBackupAsync(CancellationToken ct)
    {
        try
        {
            var snapshot = await Backup.CaptureAsync(ct);
            await Backup.SaveAsync(snapshot, BackupPath);
            Log.Info("Backup", $"还原点已写入 {BackupPath}");
            return true;
        }
        catch (Exception ex)
        {
            Log.Error("Backup", $"还原点写入失败：{ex.Message}");
            return false;
        }
    }

    private async Task<string?> RunTetheringAsync(CancellationToken ct)
    {
        var hs = Settings.Hotspot;

        // 0. 配置合法性（仿生名规则）
        var invalid = RadioStealth.ValidateConfiguration(hs);
        if (invalid is not null) return $"E2001 · {invalid}";

        // 1. 唤醒复位重放（FR-21 约束 7）
        if (hs.ReapplyMacOnStart && MacRandomizer.PendingReapply)
        {
            var reapply = await MacRandomizer.ReapplyPendingAsync(ct);
            Log.Info("Tethering", $"MAC 重放：{reapply.Outcome} {reapply.Detail}");
        }

        // 2. BSSID 解耦（D22）：WAN 为无线时跳过——校园认证态绑定在该 MAC 上，动了就断网且暴露新 MAC。
        var wanIsWireless = false;
        if (Wan is not null)
        {
            try
            {
                var wanNic = NetworkInterface.GetAllNetworkInterfaces()
                    .FirstOrDefault(n => string.Equals(n.Name, Wan.Name, StringComparison.OrdinalIgnoreCase));
                wanIsWireless = wanNic?.NetworkInterfaceType == NetworkInterfaceType.Wireless80211;
            }
            catch { }
        }

        if (wanIsWireless)
        {
            Log.Warning("Tethering", "WAN 为无线网卡：跳过 BSSID/MAC 随机化（保护校园认证态）。");
        }
        else if (MacRandomizer.State != BssidRandomizer.Outcome.Applied)
        {
            var apply = await MacRandomizer.ApplyAsync(ct);
            if (apply.Outcome == BssidRandomizer.Outcome.Failed)
            {
                // E2101（MAC 不支持）属「跳过」语义，不算致命；其他失败继续但记录。
                Log.Warning("Tethering", $"MAC 随机化未生效：{apply.Code} {apply.Detail}");
            }
            else
            {
                Log.Info("Tethering", $"MAC 随机化：{apply.Outcome} {apply.Detail}");
            }
        }

        // 3. 热点配置（SSID/频段/密码）——仅在 Off 或配置不一致时改写（ConfigureAsync 要求 Off）。
        var band = RadioStealth.ResolveBand(hs.Band);
        var state = SafeReadState();
        HotspotConfiguration? config = null;
        try { config = await Tethering.ReadConfigurationAsync(); } catch { }

        var needConfigure = config is null ||
            !string.Equals(config.NetworkName, hs.Ssid, StringComparison.Ordinal) ||
            config.Band != band;

        if (needConfigure)
        {
            if (state == TetheringOperationalState.On)
            {
                var offErr = await Tethering.SetEnabledAsync(false);
                if (offErr is not null) return $"E2001 · 关闭旧热点失败：{offErr}";
                state = TetheringOperationalState.Off;
                await Task.Delay(500, ct);
            }
            var cfgErr = await Tethering.ConfigureAsync(hs.Ssid, hs.Passphrase, band, null);
            if (cfgErr is not null) return $"E2001 · 热点配置失败：{cfgErr}";
            Log.Info("Tethering", $"热点配置完成：{hs.Ssid} / {hs.Band}");
        }

        // 4. 开启热点：主路径 Tethering，失败落 WiFiDirect 备路径。
        if (state != TetheringOperationalState.On)
        {
            var err = await Tethering.SetEnabledAsync(true);
            if (err is null)
            {
                ActivePath = HotspotActivePath.TetheringPrimary;
                Log.Info("Tethering", "主路径热点已开启。");
                return null;
            }

            Log.Warning("Tethering", $"主路径开启失败（{err}），尝试 WiFiDirect 备路径。");
            ActivePath = HotspotActivePath.None;
            if (!await WiFiDirectAp.IsSupportedAsync())
                return $"E2001 · 主路径失败（{err}）且备路径不可用（WiFi Direct 不支持）。";

            var start = await FallbackAp.StartAsync(hs.Ssid, hs.Passphrase, ct);
            if (!start.Success)
                return $"E2001 · 主备路径均失败：主={err}；备={start.Detail}";

            ActivePath = HotspotActivePath.WiFiDirectFallback;
            Log.Info("Tethering", "备路径（WiFiDirect 软 AP）已开启。");
            return null;
        }

        ActivePath = HotspotActivePath.TetheringPrimary;
        return null;
    }

    private TetheringOperationalState SafeReadState()
    {
        try { return Tethering.ReadStatus().State; }
        catch { return TetheringOperationalState.Off; }
    }

    private async Task<string?> RunSharingAsync(CancellationToken ct)
    {
        // 1. 解析 LAN 适配器（持有 192.168.137.1 的虚拟网卡）。
        _icsLanAdapter = await ResolveLanAdapterAsync(ct);

        // 2. ICS 共享方向（LAN=Private / WAN=Public）。
        //    主路径下 Windows 热点自带 ICS，找不到 LAN 或已共享 → 跳过不致命；
        //    备路径（WiFiDirect）ICS 是转发必需 → 失败上抛 E2010。
        var isFallback = ActivePath == HotspotActivePath.WiFiDirectFallback;
        if (_icsLanAdapter is not null && Wan is not null)
        {
            try
            {
                var conns = await Ics.ReadConnectionsAsync(ct);
                var lan = conns.FirstOrDefault(c => string.Equals(c.Name, _icsLanAdapter, StringComparison.OrdinalIgnoreCase));
                if (lan is { SharingEnabled: true, SharingConnected: true })
                {
                    Log.Info("Sharing", $"ICS 已共享（{_icsLanAdapter}），跳过。");
                }
                else
                {
                    var r = await Ics.EnableSharingAsync(_icsLanAdapter, Wan.Name, ct);
                    if (r.IsOk) Log.Info("Sharing", r.Detail);
                    else if (isFallback) return $"E2010 · {r.Detail}";
                    else Log.Warning("Sharing", $"主路径 ICS 配置未生效（{r.Status}）：{r.Detail}");
                }
            }
            catch (Exception ex)
            {
                if (isFallback) return $"E2010 · ICS 配置异常：{ex.Message}";
                Log.Warning("Sharing", $"ICS 配置异常（主路径忽略）：{ex.Message}");
            }
        }
        else if (isFallback)
        {
            return "E2010 · 未找到 LAN（热点虚拟适配器），备路径无法建立共享。";
        }

        // 3. IPv6 治理（D9）：LAN 侧禁 ms_tcpip6 + Teredo/ISATAP 关闭；禁用清单并回 backup.json。
        if (Wan is not null)
        {
            var ipv6 = await Ipv6.ApplyAsync(_icsLanAdapter ?? "", Wan.Name, Settings, ct);
            if (!ipv6.Ok)
            {
                Log.Warning("Ipv6", $"IPv6 治理未完全生效：{ipv6.Error}");
            }
            else if (ipv6.DisabledAdapters.Length > 0)
            {
                await MergeIpv6IntoBackupAsync(ipv6.DisabledAdapters);
                Log.Info("Ipv6", $"LAN/WAN IPv6 已按 {Settings.Features.Ipv6.Mode} 档禁用：{string.Join(", ", ipv6.DisabledAdapters)}");
            }
        }

        // 4. LAN 加固（D10）：SMB/NetBIOS/UPnP 入站与广播抑制（ICS 固定网段 192.168.137.0/24）。
        var p = IcsSharing.IcsScopeAddress.Split('.');
        await LanHardening.ApplyAsync($"{p[0]}.{p[1]}.{p[2]}.0/24", ct);

        return null;
    }

    private async Task MergeIpv6IntoBackupAsync(string[] disabledAdapters)
    {
        try
        {
            var snap = await Backup.LoadAsync(BackupPath);
            if (snap is null) return;
            var merged = snap.Ipv6DisabledAdapters
                .Concat(disabledAdapters)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            await Backup.SaveAsync(snap with { Ipv6DisabledAdapters = merged }, BackupPath);
        }
        catch (Exception ex)
        {
            Log.Warning("Ipv6", $"backup.json IPv6 清单合并失败：{ex.Message}");
        }
    }

    private async Task<string?> ResolveLanAdapterAsync(CancellationToken ct)
    {
        // 主路径：热点 On 后虚拟适配器带 192.168.137.1，最多等 6 s。
        for (int i = 0; i < 6; i++)
        {
            var name = FindLanAdapterByScope();
            if (name is not null) return name;
            await Task.Delay(1000, ct);
        }
        // 备路径：WFD 虚拟适配器可能尚未取得 IP，按名称启发式匹配。
        return FindLanAdapterByNameHeuristic();
    }

    private static string? FindLanAdapterByScope()
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork &&
                        ua.Address.ToString() == IcsSharing.IcsScopeAddress)
                        return nic.Name;
            }
        }
        catch { }
        return null;
    }

    private static string? FindLanAdapterByNameHeuristic()
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType != NetworkInterfaceType.Ethernet) continue;
                var n = nic.Name;
                if (n.Contains("Wi-Fi Direct", StringComparison.OrdinalIgnoreCase) ||
                    n.Contains("Local Area Connection", StringComparison.OrdinalIgnoreCase) ||
                    n.Contains("本地连接", StringComparison.OrdinalIgnoreCase))
                    return nic.Name;
            }
        }
        catch { }
        return null;
    }

    private async Task<string?> RunDataPlaneAsync(CancellationToken ct)
    {
        try
        {
            await Dns.StartAsync(ct);
            Log.Info("DataPlane", $"DNS 代理已启动：{Settings.Dns.Listen}:53");
        }
        catch (Exception ex)
        {
            Log.Error("DataPlane", $"DNS 启动失败：{ex.Message}");
            // DNS 失败不降级数据面整体——热点仍可用（客户端走系统 DNS），但黑名单失效。
        }

        try
        {
            await Captive.StartAsync(ct);
            Ntp.Start();
            Log.Info("DataPlane", $"Captive:{Settings.Dns.CaptivePort} / Ntp:123 已启动");
        }
        catch (Exception ex)
        {
            Log.Warning("DataPlane", $"Captive/NTP 启动失败：{ex.Message}");
        }

        if (Wan is null) return "E3001";
        try
        {
            await Engine.StartAsync(Wan.IfIndex, ct);
            Log.Info("DataPlane", $"WinDivert 数据面已启动：ifIdx={Wan.IfIndex}");
            return null;
        }
        catch (WinDivertUnavailableException ex)
        {
            Log.Error("DataPlane", $"WinDivert 不可用：{ex.Message}");
            return "E3001";
        }
        catch (Exception ex)
        {
            Log.Error("DataPlane", $"数据面启动失败：{ex.Message}");
            return "E3001";
        }
    }

    private async Task<string?> RunStopAsync(CancellationToken ct)
    {
        string? firstError = null;
        void Record(string? err) { if (err is not null && firstError is null) firstError = err; }

        // 1. 数据面（引擎 → DNS → Captive/NTP → NAT 表）
        try { await Engine.StopAsync(); } catch (Exception ex) { Record(ex.Message); }
        try { await Dns.StopAsync(); } catch (Exception ex) { Record(ex.Message); }
        try { await Captive.StopAsync(); } catch (Exception ex) { Record(ex.Message); }
        try { Ntp.Stop(); } catch (Exception ex) { Record(ex.Message); }
        Nat.Clear();

        // 2. 热点停止（主/备路径）
        try
        {
            if (ActivePath == HotspotActivePath.WiFiDirectFallback && FallbackAp.IsRunning)
                await FallbackAp.StopAsync();
            else
                await Tethering.SetEnabledAsync(false);
        }
        catch (Exception ex) { Record(ex.Message); }
        ActivePath = HotspotActivePath.None;

        // 3. ICS 共享关闭
        if (_icsLanAdapter is not null)
        {
            try { await Ics.DisableSharingAsync(_icsLanAdapter, ct); }
            catch (Exception ex) { Log.Warning("Stop", $"ICS 关闭异常：{ex.Message}"); }
            _icsLanAdapter = null;
        }

        // 4. MAC 回滚（还原出厂 MAC）
        try
        {
            var rb = await MacRandomizer.RollbackAsync(ct);
            if (rb.Outcome == BssidRandomizer.Outcome.Failed)
                Log.Warning("Stop", $"MAC 回滚失败：{rb.Detail}");
        }
        catch (Exception ex) { Log.Warning("Stop", $"MAC 回滚异常：{ex.Message}"); }

        // 5. LAN 加固撤销（我们加的 netsh 规则，停止即撤）
        try { await LanHardening.RevertAsync(ct); } catch { }

        // 6. 安全阀解除 + 运行态清理
        Valve.Disarm();
        _runningSince = null;
        _hadClients = false;
        StopRunTimers();

        Log.Info("Stop", "停止流程完成。");
        return firstError;
    }

    private async Task<string?> RunRollbackAsync(CancellationToken ct)
    {
        try
        {
            var snap = await Backup.LoadAsync(BackupPath);
            if (snap is null)
            {
                WriteLastRecovery(false, ["backup.json 缺失或损坏"]);
                return "E5001";
            }

            await Backup.RestoreAsync(snap, ct, BackupPath);
            var errors = Backup.LastRestoreErrors;
            foreach (var e in errors) Log.Warning("Rollback", $"还原项失败：{e}");
            WriteLastRecovery(errors.Count == 0, errors);

            if (errors.Count > 0)
            {
                // 部分失败：尽力而为，记录后不算回滚失败（UI 透出明细）。
                Log.Warning("Rollback", $"回滚完成但有 {errors.Count} 项失败（详见 last-recovery.json）。");
            }
            else
            {
                Log.Info("Rollback", "12 项还原全部完成。");
            }
            return null;
        }
        catch (Exception ex)
        {
            Log.Error("Rollback", $"回滚异常：{ex.Message}");
            WriteLastRecovery(false, [ex.Message]);
            return "E5001";
        }
    }

    private void WriteLastRecovery(bool restored, IReadOnlyList<string> errors)
    {
        try
        {
            var json = JsonSerializer.Serialize(new
            {
                ts = DateTimeOffset.UtcNow.ToString("O"),
                restored,
                errors,
            }, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(LastRecoveryPath, json);
        }
        catch { }
    }

    // ================= 事件 =================

    private void OnTransitioned(AppState from, AppState to)
    {
        Log.Info("State", $"{from} → {to}");
        // 进入运行态 → 启动 2 s 状态刷新环（客户端列表 / 自动重启 / D26 冷启动重置）。
        if (to is AppState.Running or AppState.Degraded) StartRunTimers();
        PublishStatus();
    }

    private void OnValveTripped(SafetyReason reason, string detail)
    {
        var uptimeMin = _runningSince is { } since
            ? (int)(DateTime.UtcNow - since).TotalMinutes
            : 0;
        try
        {
            var line = $"{DateTime.UtcNow:yyyy-MM-ddTHH:mm:ssZ}\ttripped\t{reason}\tuptime={uptimeMin}m";
            File.AppendAllText(ValveLogPath, line + Environment.NewLine);
        }
        catch { }
        Log.Error("Safety", $"安全阀触发（{reason}）：{detail}");
        SetFeedback($"{detail}（安全阀：{reason}）");
        _ = Task.Run(async () =>
        {
            try { await StopAsync(); } catch { }
        });
    }

    private void OnGovernorPhaseChanged(StartupPhase phase)
    {
        // 冷启动阶段参数注入（PRD 20.6.3）：
        // Bootstrap：SYN 2/s、会话 0（只开热点不转发）、DNS 3 QPS；
        // Ramp：SYN 15/s、会话 80、DNS 20 QPS；Steady：恢复用户配置。
        try
        {
            switch (phase)
            {
                case StartupPhase.Bootstrap:
                    SessionShaperRef.ApplyDynamicCaps(2, 0);
                    break;
                case StartupPhase.Ramp:
                    SessionShaperRef.ApplyDynamicCaps(15, 80);
                    break;
                case StartupPhase.Steady:
                    SessionShaperRef.ApplyDynamicCaps(0, -1);   // SYN 速率保持构造值；会话上限恢复用户配置
                    break;
            }
            Log.Info("Governor", $"冷启动阶段：{phase}");
        }
        catch (Exception ex)
        {
            Log.Warning("Governor", $"阶段参数注入失败：{ex.Message}");
        }
    }

    // ================= 定时任务 =================

    private void WriteHeartbeat()
    {
        try
        {
            var ms = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            File.WriteAllText(HeartbeatPath, ms.ToString(CultureInfo.InvariantCulture));
        }
        catch { /* 心跳写失败不抛——Watchdog 侧以 mtime 判定 */ }
    }

    private void WriteMetrics()
    {
        try
        {
            var state = Machine.Current;
            var json = Metrics.ToJson(
                AppStateText.Text(state),
                AppStateText.Text(state),
                _tls.Fuse.FailureCount,
                _tls.Fuse.OpenCount);
            File.WriteAllText(MetricsPath, json);
        }
        catch { }
    }

    private void ValveTick()
    {
        try
        {
            if (!IsRunning || _runningSince is not { } since) return;

            var totalBytes = Metrics.TotalBytes;
            var deltaBytes = totalBytes - _lastValveBytes;
            _lastValveBytes = totalBytes;
            var currentKbps = deltaBytes / 10.0 / 1000.0;   // 10 s 窗口 → kbps
            _lastValveKbps = currentKbps;

            // 基线 = 历史峰值（冷启动期速率低 → 基线自然低于 100 kbps 阈值，限速检测不误触发）。
            if (currentKbps > _baselineKbps) _baselineKbps = currentKbps;

            Valve.Tick(DateTime.UtcNow - since, totalBytes, currentKbps, _baselineKbps);
        }
        catch { }
    }

    private void PublishStatus()
    {
        try
        {
            var status = BuildStatus();
            StatusUpdated?.Invoke(status);
            Metrics.SetClients((int)status.ClientCount);
        }
        catch { }
    }

    /// 运行期状态刷新（2 s 轮询：客户端列表 / 自动重启 / D26 冷启动重置 / 画像会话数）。
    /// 幂等：已在跑则直接返回；停止后由循环退出或 StopRunTimers 取消。
    private volatile bool _runLoopActive;

    private void StartRunTimers()
    {
        if (_runLoopActive) return;
        _runLoopActive = true;
        var ct = _runCts.Token;
        _ = Task.Run(async () =>
        {
            try
            {
                while (!ct.IsCancellationRequested && IsRunning)
                {
                    try
                    {
                        var st = Tethering.ReadStatus();
                        Metrics.SetClients((int)st.ClientCount);

                        // D26：所有客户端断开 → 重新走冷启动曲线。
                        if (st.ClientCount > 0) _hadClients = true;
                        else if (_hadClients)
                        {
                            _hadClients = false;
                            Governor.OnAllClientsGone();
                            Log.Info("Governor", "所有客户端断开，冷启动曲线重置（D26）。");
                        }

                        // 自动重启（FR-21）：热点意外熄灭且 AutoRestart=true → 重开一次。
                        if (st.State != TetheringOperationalState.On && Settings.Hotspot.AutoRestart &&
                            Interlocked.CompareExchange(ref _autoRestartInFlight, 1, 0) == 0)
                        {
                            Log.Warning("Tethering", "检测到热点意外熄灭，尝试自动重启。");
                            _ = Task.Run(async () =>
                            {
                                try
                                {
                                    string? err;
                                    if (ActivePath == HotspotActivePath.WiFiDirectFallback && FallbackAp.IsRunning)
                                    {
                                        err = null; // 备路径在跑，无需动作
                                    }
                                    else if (ActivePath == HotspotActivePath.WiFiDirectFallback)
                                    {
                                        var sr = await FallbackAp.StartAsync(Settings.Hotspot.Ssid, Settings.Hotspot.Passphrase, default);
                                        err = sr.Success ? null : sr.Detail;
                                    }
                                    else
                                    {
                                        err = await Tethering.SetEnabledAsync(true);
                                    }

                                    if (err is null) Log.Info("Tethering", "自动重启成功。");
                                    else Log.Error("Tethering", $"自动重启失败：{err}");
                                }
                                catch (Exception ex) { Log.Error("Tethering", $"自动重启异常：{ex.Message}"); }
                                finally { Interlocked.Exchange(ref _autoRestartInFlight, 0); }
                            });
                        }

                        // 画像 A7：实时会话数注入。
                        Picture.SetSessionCount(Metrics.Sessions, Settings.Shaping.MaxTotalSessions);

                        PublishStatus();
                    }
                    catch { /* 单次刷新失败忽略 */ }

                    try { await Task.Delay(2000, ct); } catch { break; }
                }
            }
            finally
            {
                _runLoopActive = false;
            }
        });
    }

    private CancellationTokenSource _runCts = new();

    private void StopRunTimers()
    {
        try
        {
            _runCts.Cancel();
            _runCts.Dispose();
        }
        catch { }
        _runCts = new CancellationTokenSource();
    }

    // ================= 画像旁路采样（PostSample hook，零分配热路径） =================

    private void OnPostSample(PacketContext ctx)
    {
        // 只采样出站 IPv4（入站为服务器侧特征，不进本机画像）。
        if (!ctx.Addr.Outbound || ctx.Passthrough || !ctx.IsIPv4) return;
        try
        {
            Picture.RecordTtl(ctx.Ttl);

            int ipHdr = ctx.IpOffset;
            // IP 头 flags+fragment @ ipHdr+6（大端）：DF = bit14（0x4000）。
            int flagsFrag = (ctx.Buffer[ipHdr + 6] << 8) | ctx.Buffer[ipHdr + 7];
            if ((flagsFrag & 0x4000) != 0)
            {
                ushort ipid = (ushort)((ctx.Buffer[ipHdr + 4] << 8) | ctx.Buffer[ipHdr + 5]);
                Picture.RecordIpidDf(ipid);
            }

            if (ctx.IsTcp && ctx.TcpSyn && !ctx.TcpAck)
            {
                int dataOffset = ctx.Buffer[ctx.L4Offset + 12] >> 4;
                int optLen = dataOffset * 4 - 20;
                if (optLen > 0 && ctx.L4Offset + 20 + optLen <= ctx.Length)
                    Picture.RecordSynOptions(new ReadOnlySpan<byte>(ctx.Buffer, ctx.L4Offset + 20, optLen));
            }
        }
        catch { /* 采样失败不影响数据面 */ }
    }

    // ================= 时钟持久化（PRD 20.9.3） =================

    private (uint? Ts0, DateTimeOffset? Epoch) LoadClock(int clockHz)
    {
        try
        {
            if (!File.Exists(ClockPath)) return (null, null);
            using var doc = JsonDocument.Parse(File.ReadAllText(ClockPath));
            var root = doc.RootElement;
            uint? ts0 = root.TryGetProperty("ts0", out var t) && t.ValueKind == JsonValueKind.Number
                ? t.GetUInt32() : null;
            DateTimeOffset? epoch = root.TryGetProperty("epoch", out var e) && e.ValueKind == JsonValueKind.String
                && DateTimeOffset.TryParse(e.GetString(), CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind, out var parsed) ? parsed : null;

            // clockHz 变更 → 旧时钟作废，重新随机起点。
            if (root.TryGetProperty("clockHz", out var h) && h.ValueKind == JsonValueKind.Number && h.GetInt32() != clockHz)
                return (null, null);

            return (ts0, epoch);
        }
        catch { return (null, null); }
    }

    private void SaveClock()
    {
        try
        {
            var snap = Clock.Snapshot();
            var json = JsonSerializer.Serialize(new
            {
                clockHz = Settings.Features.TcpTimestamp.ClockHz,
                ts0 = snap.Ts0,
                epoch = snap.Epoch.ToString("O"),
                lastTs = snap.LastTs,
            });
            File.WriteAllText(ClockPath, json);
        }
        catch { }
    }

    // ================= --recover（Watchdog 崩溃恢复入口，headless） =================

    /// Watchdog 以 `WiFiGo.App.exe --recover` 调用：加载 backup.json → 12 项还原 → 写 last-recovery.json。
    /// 返回进程退出码（0=全部还原，1=部分失败，2=无快照）。
    public static async Task<int> RecoverAsync()
    {
        var stateDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WiFiGO", "state");
        var backupPath = Path.Combine(stateDir, "backup.json");
        var lastRecoveryPath = Path.Combine(stateDir, "last-recovery.json");

        try
        {
            Directory.CreateDirectory(stateDir);
            var svc = new BackupService(backupPath);
            var snap = await svc.LoadAsync(backupPath);
            if (snap is null)
            {
                WriteRecoveryFile(lastRecoveryPath, false, ["backup.json 缺失或损坏"]);
                return 2;
            }

            await svc.RestoreAsync(snap, CancellationToken.None, backupPath);
            var errors = svc.LastRestoreErrors;
            foreach (var e in errors) Console.Error.WriteLine($"[recover] 还原项失败：{e}");
            WriteRecoveryFile(lastRecoveryPath, errors.Count == 0, errors);
            return errors.Count == 0 ? 0 : 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[recover] 异常：{ex.Message}");
            WriteRecoveryFile(lastRecoveryPath, false, [ex.Message]);
            return 1;
        }
    }

    private static void WriteRecoveryFile(string path, bool restored, IReadOnlyList<string> errors)
    {
        try
        {
            var json = JsonSerializer.Serialize(new
            {
                ts = DateTimeOffset.UtcNow.ToString("O"),
                restored,
                errors,
            }, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(path, json);
        }
        catch { }
    }

    // ================= 杂项 =================

    private void SetFeedback(string? text)
    {
        Feedback = text;
        FeedbackChanged?.Invoke(text);
    }

    private static void Log0(string message) => Debug.WriteLine(message);

    private static string ResolveBlacklist(string appBase, string configDir)
    {
        var configured = "config/dns-blacklist.txt";
        foreach (var root in new[] { appBase, configDir, Environment.CurrentDirectory })
        {
            var candidate = Path.Combine(root, configured);
            if (File.Exists(candidate)) return candidate;
        }
        // 数据根下也找一遍（用户可能把黑名单放在 %LOCALAPPDATA%\WiFiGO\config）。
        var dataCandidate = Path.Combine(configDir, "dns-blacklist.txt");
        return File.Exists(dataCandidate) ? dataCandidate : Path.Combine(appBase, configured);
    }

    public async ValueTask DisposeAsync()
    {
        try { _heartbeatTimer?.Dispose(); } catch { }
        try { _metricsTimer?.Dispose(); } catch { }
        try { _clockTimer?.Dispose(); } catch { }
        try { _shaperTimer?.Dispose(); } catch { }
        try { _governorTimer?.Dispose(); } catch { }
        try { _valveTimer?.Dispose(); } catch { }
        StopRunTimers();
        try { await Engine.StopAsync(); } catch { }
        try { await Dns.StopAsync(); } catch { }
        try { await Captive.StopAsync(); } catch { }
        try { Ntp.Stop(); } catch { }
        Log.Info("Shutdown", "编排器已释放。");
    }
}