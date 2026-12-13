using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Windows.Foundation.Metadata;
using Windows.Networking.Connectivity;
using Windows.Networking.NetworkOperators;

namespace WiFiGo.Hotspot;

public sealed record HotspotClient(string Name, string Address, string MacAddress);

public sealed record HotspotStatus(
    string ProfileName,
    string AdapterName,
    string IPv4,
    string Gateway,
    NetworkConnectivityLevel Connectivity,
    TetheringCapability? Capability,
    TetheringOperationalState State,
    string NetworkName,
    uint ClientCount,
    uint MaxClientCount,
    IReadOnlyList<HotspotClient> Clients,
    string? Detail);

public sealed class TetheringService
{
    private NetworkOperatorTetheringManager? _manager;
    private (Guid? AdapterId, string ProfileName) _managerProfile;
    // R-3 修复：串行化 ConfigureAsync，避免并发配置交错改写同一配置对象。
    private readonly SemaphoreSlim _configureGate = new(1, 1);

    public HotspotStatus ReadStatus()
    {
        var started = Stopwatch.GetTimestamp();
        try
        {
            return ReadStatusCore();
        }
        finally
        {
            var elapsed = Stopwatch.GetElapsedTime(started);
            if (elapsed > TimeSpan.FromMilliseconds(800))
            {
                Trace.TraceWarning("WiFiGO: reading hotspot status took {0:F0} ms.", elapsed.TotalMilliseconds);
            }
        }
    }

    private HotspotStatus ReadStatusCore()
    {
        var profile = NetworkInformation.GetInternetConnectionProfile();
        var adapterId = profile?.NetworkAdapter?.NetworkAdapterId;
        var adapter = adapterId is null ? null : NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(
            candidate => Guid.TryParse(candidate.Id, out var id) && id == adapterId);
        var properties = adapter?.GetIPProperties();
        var address = properties?.UnicastAddresses.FirstOrDefault(
            item => item.Address.AddressFamily == AddressFamily.InterNetwork)?.Address;
        var gateway = properties?.GatewayAddresses.FirstOrDefault(
            item => item.Address.AddressFamily == AddressFamily.InterNetwork)?.Address;
        var status = new HotspotStatus(
            profile?.ProfileName ?? "—", adapter?.Name ?? "—", address?.ToString() ?? "—",
            gateway?.ToString() ?? "—", profile?.GetNetworkConnectivityLevel() ?? NetworkConnectivityLevel.None,
            null, TetheringOperationalState.Unknown,
            "—", 0, 0, [], profile is null
                ? "E1001 · Windows 当前没有可用于共享的上游连接。请先连接网络。"
                : null);

        try
        {
            if (profile is not null)
            {
                status = status with
                {
                    Capability = NetworkOperatorTetheringManager.GetTetheringCapabilityFromConnectionProfile(profile)
                };
            }
            var manager = profile is null ? _manager : GetManager(profile);
            if (manager is null)
            {
                return status;
            }

            var state = manager.TetheringOperationalState;
            status = status with { State = state };
            if (state == TetheringOperationalState.On)
            {
                status = status with { ClientCount = manager.ClientCount };
            }

            status = status with
            {
                NetworkName = manager.GetCurrentAccessPointConfiguration().Ssid,
                MaxClientCount = manager.MaxClientCount
            };
            if (state == TetheringOperationalState.On)
            {
                status = status with
                {
                    Clients = manager.GetTetheringClients().Select(ReadClient).ToArray()
                };
            }

            return status;
        }
        catch (Exception error)
        {
            return status with { Detail = FormatException(error) };
        }
    }

    public async Task<string?> SetEnabledAsync(bool enabled)
    {
        var profile = NetworkInformation.GetInternetConnectionProfile();
        if (profile is null && (enabled || _manager is null))
        {
            return "E1001 · 上游连接不可用。请重新连接网络，或在 Windows 设置中操作热点。";
        }

        if (enabled && profile is not null)
        {
            var capability = NetworkOperatorTetheringManager.GetTetheringCapabilityFromConnectionProfile(profile);
            if (capability != TetheringCapability.Enabled)
            {
                return $"E2001 · Windows 当前无法开启热点（{capability}）。请在 Windows 设置中检查移动热点。";
            }
        }

        var manager = profile is null ? _manager! : GetManager(profile);
        var target = enabled ? TetheringOperationalState.On : TetheringOperationalState.Off;
        if (manager.TetheringOperationalState == target)
        {
            return null;
        }

        var result = enabled ? await manager.StartTetheringAsync() : await manager.StopTetheringAsync();
        if (result.Status == TetheringOperationStatus.Success || manager.TetheringOperationalState == target)
        {
            return null;
        }

        var message = string.IsNullOrWhiteSpace(result.AdditionalErrorMessage)
            ? string.Empty
            : $" {result.AdditionalErrorMessage}";
        return $"E2002 · Windows 返回 {result.Status}。{message} 请在 Windows 设置中检查移动热点。";
    }

    public async Task<HotspotConfiguration?> ReadConfigurationAsync()
    {
        var profile = NetworkInformation.GetInternetConnectionProfile();
        if (profile is null)
        {
            return null;
        }

        var configuration = GetManager(profile).GetCurrentAccessPointConfiguration();
        var bands = new List<TetheringWiFiBand>();
        foreach (var band in Enum.GetValues<TetheringWiFiBand>())
        {
            if (band == configuration.Band || (HasBand(band) && await configuration.IsBandSupportedAsync(band)))
            {
                bands.Add(band);
            }
        }

        var authentication = new List<TetheringWiFiAuthenticationKind>();
        TetheringWiFiAuthenticationKind? currentAuthentication = null;
        if (HasAuthenticationApi())
        {
            currentAuthentication = configuration.AuthenticationKind;
            foreach (var kind in Enum.GetValues<TetheringWiFiAuthenticationKind>())
            {
                if (kind == currentAuthentication || await configuration.IsAuthenticationKindSupportedAsync(kind))
                {
                    authentication.Add(kind);
                }
            }
        }

        return new(configuration.Ssid, configuration.Band, currentAuthentication, bands, authentication);
    }

    public async Task<string?> ConfigureAsync(string name, string newPassword, TetheringWiFiBand band,
        TetheringWiFiAuthenticationKind? authentication)
    {
        if (HotspotConfigurationRules.Validate(name, newPassword) is { } invalid)
        {
            return invalid;
        }

        // R-3 修复：串行化配置操作，防止并发 ConfigureAsync 交错。
        await _configureGate.WaitAsync();
        try
        {
            var profile = NetworkInformation.GetInternetConnectionProfile();
            if (profile is null)
            {
                return "E1001 · 上游连接不可用。请连接网络后重新打开热点配置。";
            }

            var manager = GetManager(profile);
            if (manager.TetheringOperationalState != TetheringOperationalState.Off)
            {
                return "请先停止移动热点，确认关闭后再保存配置。";
            }

            var configuration = manager.GetCurrentAccessPointConfiguration();
            if (band != configuration.Band && (!HasBand(band) || !await configuration.IsBandSupportedAsync(band)))
            {
                return "当前 Wi-Fi 适配器不支持所选频段。请选择其他频段。";
            }

            if (authentication is { } kind)
            {
                if (!HasAuthenticationApi() || (kind != configuration.AuthenticationKind
                    && !await configuration.IsAuthenticationKindSupportedAsync(kind)))
                {
                    return "当前 Windows 或 Wi-Fi 适配器不支持所选加密方式。";
                }
                configuration.AuthenticationKind = kind;
            }

            configuration.Ssid = name;
            configuration.Band = band;
            if (newPassword.Length > 0)
            {
                configuration.Passphrase = newPassword;
            }

            // R-3 修复：经历多次 await 后、提交前再次确认状态，缩小 check-then-act 竞态窗口。
            if (manager.TetheringOperationalState != TetheringOperationalState.Off)
            {
                return "热点状态已变更。请关闭热点后重新保存。";
            }

            try
            {
                await manager.ConfigureAccessPointAsync(configuration);
            }
            catch (Exception error)
            {
                // R-3 修复：提交阶段状态可能已被外部改变（用户在 Windows 设置中开启热点），
                // 此处捕获并映射为面向用户的错误，而非让异常逃逸到 UI。
                return FormatException(error);
            }

            var applied = manager.GetCurrentAccessPointConfiguration();
            var verified = string.Equals(applied.Ssid, name, StringComparison.Ordinal) && applied.Band == band
                && (authentication is null || authentication == applied.AuthenticationKind)
                && (newPassword.Length == 0 || string.Equals(applied.Passphrase, newPassword, StringComparison.Ordinal));
            return verified ? null : "Windows 返回的配置与提交值不同。请重新打开热点配置检查当前值。";
        }
        finally
        {
            _configureGate.Release();
        }
    }

    private static bool HasBand(TetheringWiFiBand band) =>
        Enum.IsDefined(band) && (band != TetheringWiFiBand.SixGigahertz
            || ApiInformation.IsEnumNamedValuePresent(typeof(TetheringWiFiBand).FullName!, nameof(TetheringWiFiBand.SixGigahertz)));

    private static bool HasAuthenticationApi() =>
        OperatingSystem.IsWindowsVersionAtLeast(10, 0, 26100)
        && ApiInformation.IsPropertyPresent(typeof(NetworkOperatorTetheringAccessPointConfiguration).FullName!, "AuthenticationKind");

    private NetworkOperatorTetheringManager GetManager(ConnectionProfile profile)
    {
        var key = (profile.NetworkAdapter?.NetworkAdapterId, profile.ProfileName);
        if (_manager is null || _managerProfile != key)
        {
            _manager = NetworkOperatorTetheringManager.CreateFromConnectionProfile(profile);
            _managerProfile = key;
        }
        return _manager;
    }

    private static HotspotClient ReadClient(NetworkOperatorTetheringClient client)
    {
        var names = client.HostNames;
        return new(
            names?.FirstOrDefault(name => name.Type == Windows.Networking.HostNameType.DomainName)?.DisplayName ?? "—",
            names?.FirstOrDefault(name => name.Type == Windows.Networking.HostNameType.Ipv4)?.DisplayName ?? "—",
            string.IsNullOrWhiteSpace(client.MacAddress) ? "—" : client.MacAddress);
    }

    public static string FormatException(Exception error) => error switch
    {
        UnauthorizedAccessException => $"E2003 · Windows 拒绝访问热点接口（0x{error.HResult:X8}）。请检查系统热点设置和设备管理策略。",
        TimeoutException => $"E2003 · Windows 热点接口超时（0x{error.HResult:X8}）。请稍后刷新热点状态。",
        _ => $"E2003 · Windows 热点接口调用失败（0x{error.HResult:X8}）。请打开 Windows 设置查看热点状态。"
    };
}
