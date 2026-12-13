using System.Diagnostics;
using Windows.Devices.Radios;
using Windows.Devices.WiFiDirect;
using Windows.Security.Credentials;
using Windows.Foundation;
using WiFiGo.Core.Errors;

namespace WiFiGo.Hotspot;

/// <summary>
/// 热点备路径：WiFi Direct 软 AP（PRD T07 / T92 / FR-01 备路径 A，见 prd.md 396–422、1694 行）。
///
/// 主路径（NetworkOperatorTetheringManager，<see cref="TetheringService"/>）失败时回落到本模块：
/// WiFiDirectAdvertisementPublisher + LegacySettings 自建 softAP，随后由
/// <see cref="IcsSharing"/> 把虚拟适配器设为 Private、WAN 设为 Public 完成共享方向。
///
/// 设计约束：
/// - 优雅降级：任何 WinRT 异常（无 Wi-Fi 无线电、驱动不支持 P2P、策略禁用）都转为
///   <see cref="Outcome"/> + 可读 Detail，绝不抛异常阻塞主流程；
/// - SSID 使用 <see cref="RadioStealth"/> 的仿生名（WiFi Direct 默认 DIRECT-xx 是
///   PRD 4.1.3 明令禁止的高识别度名字，LegacySettings.Ssid 覆盖之）；
/// - 冷启动到客户端可连接 ≤ 8 s（FR-01 验收）：Start 后最多等 8 s 的 StatusChanged→Started；
/// - 与主路径同样受 D21 约束：无 Hidden 属性、不可隐藏 SSID。
/// </summary>
public sealed class WiFiDirectAp : IDisposable
{
    /// E2003 语义：WinRT 接口调用异常（HRESULT 透出，PRD 18.6 已发布语义）。
    public static readonly ErrorCode CodeE2003 = ErrorCode.E2003;

    /// 备路径启动等待上限（FR-01 验收：冷启动到客户端可连接 ≤ 8 s）。
    public static readonly TimeSpan StartupTimeout = TimeSpan.FromSeconds(8);

    public enum Outcome
    {
        /// 未尝试。
        Idle,
        /// 软 AP 已启动（Status=Started），等待 ICS 配置共享方向。
        Started,
        /// 停止完成。
        Stopped,
        /// 跳过（无线电缺失 / 类型不可用 / 已在运行）。
        Skipped,
        /// 失败（超时 / WinRT 异常 / 驱动错误），Detail 含 HRESULT 或原因。
        Failed
    }

    public sealed record StartResult(Outcome Outcome, string? Detail)
    {
        public bool Success => Outcome == Outcome.Started;
    }

    private WiFiDirectAdvertisementPublisher? _publisher;
    private readonly object _gate = new();

    /// 当前 WinRT 状态（未创建 Publisher 时为 null）。
    public WiFiDirectAdvertisementPublisherStatus? CurrentStatus
    {
        get
        {
            lock (_gate)
            {
                return _publisher?.Status;
            }
        }
    }

    /// 当前是否处于 Started 状态。
    public bool IsRunning => CurrentStatus == WiFiDirectAdvertisementPublisherStatus.Started;

    /// 最近一次操作的错误码（null = 无错误）；失败路径统一 E2003 语义（HRESULT 透出）。
    public ErrorCode? LastErrorCode { get; private set; }

    /// 最近一次操作的详情（日志 / UI 可读提示）。
    public string? LastDetail { get; private set; }

    /// <summary>
    /// 静态能力探测（UI 可在启动前调用，避免无谓回落）：
    /// 1. WinRT 类型 WiFiDirectAdvertisementPublisher 存在；
    /// 2. 存在未禁用的 Wi-Fi 无线电（Windows.Devices.Radios）。
    /// 探测本身不抛异常。
    /// </summary>
    public static async Task<bool> IsSupportedAsync()
    {
        try
        {
            if (!ApiInformationAvailable())
            {
                return false;
            }

            var radios = await Radio.GetRadiosAsync().AsTask().ConfigureAwait(false);
            return radios.Any(radio => radio.Kind == RadioKind.WiFi && radio.State != RadioState.Disabled);
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: WiFiDirectAp capability probe failed: {0}", error.Message);
            return false;
        }
    }

    private static bool ApiInformationAvailable()
    {
        try
        {
            return Windows.Foundation.Metadata.ApiInformation.IsTypePresent(
                "Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisher");
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// 启动软 AP（备路径 A）。SSID 必须已通过 <see cref="RadioStealth.ValidateSsid"/>
    /// （调用方责任：这里只拦截空值与超长）；密码 8–63 位（禁止开放网络）。
    /// 流程：创建 Publisher → LegacySettings(IsEnabled/Ssid/Passphrase) →
    /// IsAutonomousGroupOwnerEnabled → 订阅 StatusChanged → Start → 等 Started（≤8 s）。
    /// </summary>
    public async Task<StartResult> StartAsync(string ssid, string passphrase, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            if (_publisher is { Status: not WiFiDirectAdvertisementPublisherStatus.Stopped and not WiFiDirectAdvertisementPublisherStatus.Aborted })
            {
                return Finish(Outcome.Started, "软 AP 已在运行（幂等）。");
            }
        }

        if (string.IsNullOrWhiteSpace(ssid) || ssid.Length > 32)
        {
            return Finish(Outcome.Skipped, "SSID 为空或超过 32 字符，拒绝启动软 AP。");
        }

        if (passphrase.Length is < 8 or > 63)
        {
            return Finish(Outcome.Skipped, "密码须为 8–63 个字符（禁止开放网络）。");
        }

        try
        {
            if (!ApiInformationAvailable())
            {
                return Finish(Outcome.Skipped, "当前系统无 WiFiDirectAdvertisementPublisher 类型，跳过备路径。");
            }

            var publisher = new WiFiDirectAdvertisementPublisher();
            var advertisement = publisher.Advertisement;

            // 自主组所有者：无人请求时也维持 GO 角色，软 AP 才能持续广播。
            advertisement.IsAutonomousGroupOwnerEnabled = true;

            // LegacySettings：用仿生 SSID + WPA2-PSK 覆盖默认 DIRECT-xx（PRD 4.1.3 禁止 DIRECT-*）。
            advertisement.LegacySettings.IsEnabled = true;
            advertisement.LegacySettings.Ssid = ssid;
            advertisement.LegacySettings.Passphrase = new PasswordCredential { Password = passphrase };

            var gate = new TaskCompletionSource<WiFiDirectAdvertisementPublisherStatus>(TaskCreationOptions.RunContinuationsAsynchronously);
            TypedEventHandler<WiFiDirectAdvertisementPublisher, WiFiDirectAdvertisementPublisherStatusChangedEventArgs> handler = (_, statusArgs) =>
            {
                // StatusChanged 的 args 是对象；直接读 publisher.Status 更可靠。
                gate.TrySetResult(publisher.Status);
            };
            publisher.StatusChanged += handler;

            lock (_gate)
            {
                _publisher = publisher;
            }

            publisher.Start();

            var started = await Task.WhenAny(gate.Task, Task.Delay(StartupTimeout, cancellationToken)).ConfigureAwait(false);
            if (started != gate.Task)
            {
                await StopCoreAsync().ConfigureAwait(false);
                return Finish(Outcome.Failed,
                    $"软 AP 启动超时（>{StartupTimeout.TotalSeconds:0} s），已停止并回落。当前无线电可能不支持 P2P softAP。");
            }

            var status = await gate.Task.ConfigureAwait(false);
            if (status != WiFiDirectAdvertisementPublisherStatus.Started)
            {
                var detail = status == WiFiDirectAdvertisementPublisherStatus.Aborted
                    ? "WiFi Direct 进入 Aborted 状态（驱动不支持或被策略禁用）。"
                    : $"WiFi Direct 状态为 {status}，未达 Started。";
                await StopCoreAsync().ConfigureAwait(false);
                return Finish(Outcome.Failed, detail);
            }

            Trace.TraceInformation("WiFiGO: WiFiDirectAp started with SSID {0} (legacy settings).", ssid);
            return Finish(Outcome.Started, $"软 AP 已启动（SSID：{ssid}）。下一步：IcsSharing 配置共享方向。");
        }
        catch (Exception error)
        {
            await StopCoreAsync().ConfigureAwait(false);
            var hresult = error.HResult;
            Trace.TraceWarning("WiFiGO: WiFiDirectAp start failed: 0x{0:X8} {1}", hresult, error.Message);
            return Finish(Outcome.Failed,
                $"E2003 · WiFi Direct 软 AP 启动失败（0x{hresult:X8}）：{error.Message}");
        }
    }

    /// <summary>停止软 AP 并释放资源。幂等；异常只记日志。</summary>
    public async Task StopAsync()
    {
        await StopCoreAsync().ConfigureAwait(false);
        LastErrorCode = null;
        LastDetail = "软 AP 已停止。";
    }

    private async Task StopCoreAsync()
    {
        WiFiDirectAdvertisementPublisher? publisher;
        lock (_gate)
        {
            publisher = _publisher;
            _publisher = null;
        }

        if (publisher is null)
        {
            return;
        }

        try
        {
            if (publisher.Status is WiFiDirectAdvertisementPublisherStatus.Started)
            {
                publisher.Stop();
                // 给 Stop 一点收敛时间（200 ms，不阻塞主流程）。
                await Task.Delay(200).ConfigureAwait(false);
            }
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: WiFiDirectAp stop failed: 0x{0:X8} {1}", error.HResult, error.Message);
        }
        finally
        {
            // WinRT 投影类型不实现 IDisposable；RCW 由 COM 引用计数 + GC 回收，无需显式释放。
        }
    }

    private StartResult Finish(Outcome outcome, string detail)
    {
        LastDetail = detail;
        LastErrorCode = outcome == Outcome.Failed ? CodeE2003 : null;
        Trace.TraceInformation("WiFiGO: WiFiDirectAp outcome={0} detail={1}", outcome, detail);
        return new StartResult(outcome, detail);
    }

    public void Dispose()
    {
        // 同步释放路径：进程退出 / 状态机回滚时调用。Stop 是异步的，这里只尽力停。
        try
        {
            lock (_gate)
            {
                _publisher?.Stop();
                _publisher = null;
            }
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: WiFiDirectAp dispose failed: {0}", error.Message);
        }
    }
}
