using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace WiFiGo.Core.Safety;

/// 配置/热点备份与回滚（PRD 20.2.5）。
///
/// RestoreAsync 的 12 个还原项全部实现且幂等——每条还原先判断"当前值是否已等于目标值"，
/// 相等则跳过：
///  1. DefaultHopLimit（Set-NetIPv4Protocol）
///  2. IPv6DisabledAdapters 逐个 Enable-NetAdapterBinding ms_tcpip6
///  3. Teredo 状态（netsh interface teredo set state）
///  4. ISATAP 状态（netsh interface isatap set state）
///  5. Wi-Fi 网卡 NetworkAddress 注册表删除（恢复出厂 MAC）
///  6. Wi-Fi 网卡 PnPCapabilities 原值
///  7. DNS 服务器列表（Set-DnsClientServerAddress）
///  8. 各服务 StartType（Set-Service -StartupType）
///  9. ICS 共享关系（COM HNetCfg.HSHaringManager / DisableSharing）
/// 10. 停止热点（StopHotspotHook，由上层注入 TetheringService.SetEnabledAsync(false)）
/// 11. 关闭 WinDivert 句柄（CloseDataPlaneHook，由上层注入）
/// 12. 删除 state/backup.json
///
/// 所有系统命令通过 powershell.exe -NoProfile -NonInteractive 执行，只改快照中记录的对象。
public sealed class BackupService
{
    /// 快照模型（PRD 20.2.5；JSON 契约见 PRD 20.9.2 state/backup.json）。
    public sealed record Snapshot
    {
        [JsonPropertyName("createdAt")]
        public DateTimeOffset CreatedAt { get; init; }

        [JsonPropertyName("defaultHopLimit")]
        public int? DefaultHopLimit { get; init; }

        [JsonPropertyName("ipv6DisabledAdapters")]
        public string[] Ipv6DisabledAdapters { get; init; } = [];

        [JsonPropertyName("teredoState")]
        public string? TeredoState { get; init; }

        [JsonPropertyName("isatapState")]
        public string? IsatapState { get; init; }

        [JsonPropertyName("wifiMacOriginal")]
        public string? WifiMacOriginal { get; init; }

        [JsonPropertyName("wifiAdapterName")]
        public string? WifiAdapterName { get; init; }

        [JsonPropertyName("wifiPowerSaveOriginal")]
        public uint? WifiPowerSaveOriginal { get; init; }

        [JsonPropertyName("dnsServers")]
        public string[] DnsServers { get; init; } = [];

        [JsonPropertyName("dnsAdapter")]
        public string? DnsAdapter { get; init; }

        [JsonPropertyName("serviceStartTypes")]
        public Dictionary<string, string> ServiceStartTypes { get; init; } = new();

        [JsonPropertyName("icsPublicConnection")]
        public string? IcsPublicConnection { get; init; }

        [JsonPropertyName("icsPrivateConnection")]
        public string? IcsPrivateConnection { get; init; }
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never
    };

    private static readonly string[] ManagedServices = ["icssvc", "SharedAccess"];

    /// 还原项 10：停止热点。返回 null 表示成功，字符串为错误信息。由上层注入。
    public Func<Task<string?>>? StopHotspotHook { get; set; }

    /// 还原项 11：关闭 WinDivert 句柄。由上层注入。
    public Action? CloseDataPlaneHook { get; set; }

    /// 默认备份文件路径：%LOCALAPPDATA%\WiFiGO\state\backup.json。
    public string BackupFilePath { get; }

    /// 最近一次 RestoreAsync 的失败项（空 = 全部成功或跳过）。
    public IReadOnlyList<string> LastRestoreErrors { get; private set; } = [];

    public BackupService(string? backupFilePath = null)
    {
        BackupFilePath = backupFilePath
            ?? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "WiFiGO", "state", "backup.json");
    }

    // ================= 捕获 =================

    /// 捕获当前系统状态快照。任何单项捕获失败不抛异常，对应字段留空（还原时跳过）。
    public async Task<Snapshot> CaptureAsync(CancellationToken ct)
    {
        var snapshot = new SnapshotBuilder { CreatedAt = DateTimeOffset.Now };

        // 1. DefaultHopLimit + Wi-Fi 适配器信息
        string? wifiName = null;
        var info = await RunPsAsync(CaptureInfoScript, ct).ConfigureAwait(false);
        if (info is not null)
        {
            snapshot.DefaultHopLimit = ParseInt(FindValue(info, "HL"));
            wifiName = FindValue(info, "WIFI");
            snapshot.WifiAdapterName = string.IsNullOrEmpty(wifiName) ? null : wifiName;
        }

        if (!string.IsNullOrEmpty(wifiName))
        {
            // 5/6. NetworkAddress 与 PnPCapabilities 原值（注册表）
            var macInfo = await RunPsAsync(
                CaptureWifiRegistryScript(wifiName!), ct).ConfigureAwait(false);
            if (macInfo is not null)
            {
                var mac = FindValue(macInfo, "MAC");
                snapshot.WifiMacOriginal = string.IsNullOrEmpty(mac) ? null : mac;
                var pnp = ParseUInt(FindValue(macInfo, "PNP"));
                snapshot.WifiPowerSaveOriginal = pnp;   // null = 注册表无该值（系统默认）
            }
        }

        // 2. IPv6 绑定被禁用的适配器
        var v6 = await RunPsAsync(CaptureIpv6DisabledScript, ct).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(v6))
        {
            snapshot.Ipv6DisabledAdapters = v6
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        }

        // 3/4. Teredo / ISATAP
        var tunnels = await RunPsAsync(CaptureTunnelScript, ct).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(tunnels))
        {
            snapshot.TeredoState = ParseTunnelState(tunnels, "TEREDO");
            snapshot.IsatapState = ParseTunnelState(tunnels, "ISATAP");
        }

        // 7. WAN 适配器与其 DNS 服务器
        var dns = await RunPsAsync(CaptureDnsScript, ct).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(dns))
        {
            var adapter = FindValue(dns, "DNSADAPTER");
            snapshot.DnsAdapter = string.IsNullOrEmpty(adapter) ? null : adapter;
            var servers = FindValue(dns, "DNSSERVERS");
            snapshot.DnsServers = string.IsNullOrEmpty(servers)
                ? []
                : servers.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        }

        // 8. 受管服务 StartType
        var svcs = await RunPsAsync(CaptureServicesScript, ct).ConfigureAwait(false);
        var startTypes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrEmpty(svcs))
        {
            foreach (var line in svcs.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var eq = line.IndexOf('=');
                if (eq <= 0) continue;
                var name = line[..eq];
                var type = line[(eq + 1)..];
                var semi = type.IndexOf(';');
                if (semi >= 0) type = type[..semi];
                if (!string.IsNullOrEmpty(name) && !string.IsNullOrEmpty(type))
                    startTypes[name] = NormalizeStartType(type);
            }
        }
        snapshot.ServiceStartTypes = startTypes;

        // 9. ICS 当前共享关系（COM 读取失败 → null，还原时按快照值尽力而为）
        var ics = await RunPsAsync(CaptureIcsScript, ct).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(ics) && !ics.Contains("ICSERR", StringComparison.Ordinal))
        {
            var pub = FindValue(ics, "ICSPUB");
            var prv = FindValue(ics, "ICSPRV");
            snapshot.IcsPublicConnection = string.IsNullOrEmpty(pub) ? null : pub;
            snapshot.IcsPrivateConnection = string.IsNullOrEmpty(prv) ? null : prv;
        }

        return snapshot.Build();
    }

    // ================= 持久化 =================

    public async Task SaveAsync(Snapshot snapshot, string path)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var json = JsonSerializer.Serialize(snapshot, JsonOptions);
        await File.WriteAllTextAsync(path, json, Encoding.UTF8).ConfigureAwait(false);
    }

    public async Task<Snapshot?> LoadAsync(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            var json = await File.ReadAllTextAsync(path).ConfigureAwait(false);
            return JsonSerializer.Deserialize<Snapshot>(json, JsonOptions);
        }
        catch
        {
            return null;   // 备份缺失或损坏 → E5001 语义，由调用方处理
        }
    }

    public Task DeleteAsync(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // 删除失败不抛（幂等）
        }
        return Task.CompletedTask;
    }

    // ================= 还原（12 项，幂等） =================

    /// 按 PRD 顺序还原。每项先比对当前值与目标值，相等则跳过。
    /// backupPath 为还原项 12 的目标（默认 BackupFilePath）。
    public async Task RestoreAsync(Snapshot snapshot, CancellationToken ct, string? backupPath = null)
    {
        var errors = new List<string>();

        // 1. DefaultHopLimit
        if (snapshot.DefaultHopLimit is int hop)
        {
            var script = $@"
$ErrorActionPreference='SilentlyContinue'
$cur = (Get-NetIPv4Protocol).DefaultHopLimit
if ($cur -ne {hop}) {{ Set-NetIPv4Protocol -DefaultHopLimit {hop} | Out-Null }}
if ((Get-NetIPv4Protocol).DefaultHopLimit -ne {hop}) {{ 'ERR' }} else {{ 'OK' }}";
            await RunPsCheckedAsync("DefaultHopLimit", script, ct, errors).ConfigureAwait(false);
        }

        // 2. IPv6 绑定逐个恢复
        foreach (var adapter in snapshot.Ipv6DisabledAdapters)
        {
            if (string.IsNullOrWhiteSpace(adapter)) continue;
            var name = EscapePs(adapter);
            var script = $@"
$ErrorActionPreference='SilentlyContinue'
$b = Get-NetAdapterBinding -Name '{name}' -ComponentID ms_tcpip6
if ($b -and -not $b.Enabled) {{ Enable-NetAdapterBinding -Name '{name}' -ComponentID ms_tcpip6 | Out-Null }}
$b2 = Get-NetAdapterBinding -Name '{name}' -ComponentID ms_tcpip6
if ($b2 -and -not $b2.Enabled) {{ 'ERR' }} else {{ 'OK' }}";
            await RunPsCheckedAsync($"IPv6Binding:{adapter}", script, ct, errors).ConfigureAwait(false);
        }

        // 3. Teredo
        if (!string.IsNullOrEmpty(snapshot.TeredoState))
        {
            var state = EscapePs(snapshot.TeredoState);
            var script = $@"
$cur = netsh interface teredo show state | Select-String -Pattern ':\s*(\S+)\s*$' | Select-Object -First 1
if ($cur -and $cur.Matches[0].Groups[1].Value -ieq '{state}') {{ 'OK' }}
else {{ netsh interface teredo set state {state} | Out-Null; 'DONE' }}";
            await RunPsCheckedAsync("Teredo", script, ct, errors).ConfigureAwait(false);
        }

        // 4. ISATAP
        if (!string.IsNullOrEmpty(snapshot.IsatapState))
        {
            var state = EscapePs(snapshot.IsatapState);
            var script = $@"
$cur = netsh interface isatap show state | Select-String -Pattern ':\s*(\S+)\s*$' | Select-Object -First 1
if ($cur -and $cur.Matches[0].Groups[1].Value -ieq '{state}') {{ 'OK' }}
else {{ netsh interface isatap set state {state} | Out-Null; 'DONE' }}";
            await RunPsCheckedAsync("Isatap", script, ct, errors).ConfigureAwait(false);
        }

        // 5/6. Wi-Fi 网卡：NetworkAddress 删除 + PnPCapabilities 还原
        if (!string.IsNullOrEmpty(snapshot.WifiAdapterName))
        {
            var name = EscapePs(snapshot.WifiAdapterName);
            // 幂等：当前无 NetworkAddress（出厂 MAC）则跳过；有则删除恢复出厂。
            // 快照无原值时同样删除（启动前一定先捕获过原值，缺失即视为需要清理）。
            var macScript = $@"
$ErrorActionPreference='SilentlyContinue'
$desc = (Get-NetAdapter -Name '{name}').InterfaceDescription
$key = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{{4d36e972-e325-11ce-bfc1-08002be10318}}' |
    Where-Object {{ (Get-ItemProperty $_.PSPath).DriverDesc -eq $desc }} | Select-Object -First 1
if ($key) {{
    $cur = (Get-ItemProperty $key.PSPath).NetworkAddress
    if ($cur) {{ Remove-ItemProperty -Path $key.PSPath -Name NetworkAddress }}
}}
'OK'";
            await RunPsCheckedAsync("WifiMac", macScript, ct, errors).ConfigureAwait(false);

            var pnpScript = snapshot.WifiPowerSaveOriginal is uint pnp
                ? $@"
$ErrorActionPreference='SilentlyContinue'
$desc = (Get-NetAdapter -Name '{name}').InterfaceDescription
$key = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{{4d36e972-e325-11ce-bfc1-08002be10318}}' |
    Where-Object {{ (Get-ItemProperty $_.PSPath).DriverDesc -eq $desc }} | Select-Object -First 1
if ($key) {{
    $cur = (Get-ItemProperty $key.PSPath).PnPCapabilities
    if ($cur -ne {pnp}) {{ Set-ItemProperty -Path $key.PSPath -Name PnPCapabilities -Value {pnp} -Type DWord }}
}}
'OK'"
                : $@"
$ErrorActionPreference='SilentlyContinue'
$desc = (Get-NetAdapter -Name '{name}').InterfaceDescription
$key = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{{4d36e972-e325-11ce-bfc1-08002be10318}}' |
    Where-Object {{ (Get-ItemProperty $_.PSPath).DriverDesc -eq $desc }} | Select-Object -First 1
if ($key) {{
    $cur = (Get-ItemProperty $key.PSPath).PnPCapabilities
    if ($cur) {{ Remove-ItemProperty -Path $key.PSPath -Name PnPCapabilities }}
}}
'OK'";
            await RunPsCheckedAsync("WifiPowerSave", pnpScript, ct, errors).ConfigureAwait(false);
        }

        // 7. DNS 服务器列表
        if (!string.IsNullOrEmpty(snapshot.DnsAdapter) && snapshot.DnsServers.Length > 0)
        {
            var adapter = EscapePs(snapshot.DnsAdapter!);
            var list = string.Join(",", snapshot.DnsServers.Select(s => $"'{EscapePs(s)}'"));
            var script = $@"
$ErrorActionPreference='SilentlyContinue'
$cur = (Get-DnsClientServerAddress -InterfaceAlias '{adapter}' -AddressFamily IPv4).ServerAddresses
$target = @({list})
$same = ($cur.Count -eq $target.Count)
if ($same) {{ for ($i=0; $i -lt $cur.Count; $i++) {{ if ($cur[$i] -ine $target[$i]) {{ $same = $false; break }} }} }}
if (-not $same) {{ Set-DnsClientServerAddress -InterfaceAlias '{adapter}' -ServerAddresses $target | Out-Null }}
'OK'";
            await RunPsCheckedAsync("DnsServers", script, ct, errors).ConfigureAwait(false);
        }

        // 8. 服务 StartType
        foreach (var (name, type) in snapshot.ServiceStartTypes)
        {
            if (string.IsNullOrEmpty(name)) continue;
            var svcName = EscapePs(name);
            var startType = EscapePs(NormalizeStartType(type));
            var script = $@"
$ErrorActionPreference='SilentlyContinue'
$cur = (Get-CimInstance Win32_Service -Filter ""Name='{svcName}'"").StartMode
if ($cur -ne '{startType}') {{ Set-Service -Name '{svcName}' -StartupType {startType} }}
'OK'";
            await RunPsCheckedAsync($"Service:{name}", script, ct, errors).ConfigureAwait(false);
        }

        // 9. ICS 共享关系（COM）
        var pub = snapshot.IcsPublicConnection ?? "";
        var prv = snapshot.IcsPrivateConnection ?? "";
        var icsScript = $@"
$ErrorActionPreference='SilentlyContinue'
try {{
    $m = New-Object -ComObject HNetCfg.HSHaringManager
    $curPub = ''; $curPrv = ''
    try {{ $curPub = [string]$m.SharedPublicConnection }} catch {{}}
    try {{ $curPrv = [string]$m.SharedPrivateConnection }} catch {{}}
    if (($curPub -ne '{EscapePs(pub)}') -or ($curPrv -ne '{EscapePs(prv)}')) {{
        if ('{EscapePs(pub)}' -eq '' -and '{EscapePs(prv)}' -eq '') {{
            try {{ $m.DisableSharing() }} catch {{ $m.SharedPublicConnection = ''; $m.SharedPrivateConnection = '' }}
        }} else {{
            if ('{EscapePs(pub)}' -ne '') {{ $m.SharedPublicConnection = '{EscapePs(pub)}' }}
            if ('{EscapePs(prv)}' -ne '') {{ $m.SharedPrivateConnection = '{EscapePs(prv)}' }}
        }}
    }}
    'OK'
}} catch {{ 'ERR' }}";
        await RunPsCheckedAsync("IcsSharing", icsScript, ct, errors).ConfigureAwait(false);

        // 10. 停止热点（钩子）
        if (StopHotspotHook is not null)
        {
            try
            {
                var hookErr = await StopHotspotHook().ConfigureAwait(false);
                if (!string.IsNullOrEmpty(hookErr))
                    errors.Add($"StopHotspot: {hookErr}");
            }
            catch (Exception ex)
            {
                errors.Add($"StopHotspot: {ex.Message}");
            }
        }

        // 11. 关闭 WinDivert 句柄（钩子）
        try
        {
            CloseDataPlaneHook?.Invoke();
        }
        catch (Exception ex)
        {
            errors.Add($"CloseDataPlane: {ex.Message}");
        }

        // 12. 删除备份文件
        try
        {
            var target = backupPath ?? BackupFilePath;
            if (File.Exists(target)) File.Delete(target);
        }
        catch (Exception ex)
        {
            errors.Add($"DeleteBackup: {ex.Message}");
        }

        LastRestoreErrors = errors;
    }

    // ================= PowerShell 基础设施 =================

    private async Task<string?> RunPsCheckedAsync(string item, string script, CancellationToken ct, List<string> errors)
    {
        try
        {
            var output = await RunPsAsync(script, ct).ConfigureAwait(false);
            if (output is null)
            {
                errors.Add($"{item}: 命令执行失败");
                return null;
            }
            if (output.Contains("ERR", StringComparison.Ordinal))
                errors.Add($"{item}: 还原后校验不一致");
            return output;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            errors.Add($"{item}: {ex.Message}");
            return null;
        }
    }

    private static async Task<string?> RunPsAsync(string script, CancellationToken ct)
    {
        try
        {
            var fullScript = "$ErrorActionPreference='SilentlyContinue'\n[Console]::OutputEncoding=[System.Text.Encoding]::UTF8\n" + script;
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8
            };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-NonInteractive");
            psi.ArgumentList.Add("-ExecutionPolicy");
            psi.ArgumentList.Add("Bypass");
            psi.ArgumentList.Add("-Command");
            psi.ArgumentList.Add(fullScript);

            using var process = new Process { StartInfo = psi };
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(30));

            process.Start();
            var stdoutTask = process.StandardOutput.ReadToEndAsync(timeoutCts.Token);
            var stderrTask = process.StandardError.ReadToEndAsync(timeoutCts.Token);
            var stdout = await stdoutTask.ConfigureAwait(false);
            await stderrTask.ConfigureAwait(false);   // 排空 stderr，避免缓冲区满死锁
            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            return stdout;
        }
        catch
        {
            return null;
        }
    }

    private static string EscapePs(string value) => value.Replace("'", "''", StringComparison.Ordinal);

    private static string? FindValue(string output, string key)
    {
        foreach (var line in output.Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.StartsWith(key + "=", StringComparison.Ordinal))
                return trimmed[(key.Length + 1)..].Trim();
        }
        return null;
    }

    private static int? ParseInt(string? value) =>
        int.TryParse(value, out var v) ? v : null;

    private static uint? ParseUInt(string? value) =>
        uint.TryParse(value, out var v) ? v : null;

    private static string? ParseTunnelState(string output, string section)
    {
        var start = output.IndexOf(section + "-START", StringComparison.Ordinal);
        var end = output.IndexOf(section + "-END", StringComparison.Ordinal);
        if (start < 0 || end < 0 || end <= start) return null;
        var body = output[(start + section.Length + "-START".Length)..end];
        var match = Regex.Match(body, @":\s*([A-Za-z0-9_\-\.]+)\s*$", RegexOptions.Multiline);
        return match.Success ? match.Groups[1].Value.ToLowerInvariant() : null;
    }

    private static string NormalizeStartType(string type) => type switch
    {
        "Auto" => "Automatic",
        "Manual" => "Manual",
        "Disabled" => "Disabled",
        _ => type
    };

    private sealed class SnapshotBuilder
    {
        private Snapshot _snapshot = new();

        public DateTimeOffset CreatedAt
        {
            set { _snapshot = _snapshot with { CreatedAt = value }; }
        }

        public int? DefaultHopLimit
        {
            set { _snapshot = _snapshot with { DefaultHopLimit = value }; }
        }

        public string[] Ipv6DisabledAdapters
        {
            set { _snapshot = _snapshot with { Ipv6DisabledAdapters = value }; }
        }

        public string? TeredoState
        {
            set { _snapshot = _snapshot with { TeredoState = value }; }
        }

        public string? IsatapState
        {
            set { _snapshot = _snapshot with { IsatapState = value }; }
        }

        public string? WifiMacOriginal
        {
            set { _snapshot = _snapshot with { WifiMacOriginal = value }; }
        }

        public string? WifiAdapterName
        {
            set { _snapshot = _snapshot with { WifiAdapterName = value }; }
        }

        public uint? WifiPowerSaveOriginal
        {
            set { _snapshot = _snapshot with { WifiPowerSaveOriginal = value }; }
        }

        public string[] DnsServers
        {
            set { _snapshot = _snapshot with { DnsServers = value }; }
        }

        public string? DnsAdapter
        {
            set { _snapshot = _snapshot with { DnsAdapter = value }; }
        }

        public Dictionary<string, string> ServiceStartTypes
        {
            set { _snapshot = _snapshot with { ServiceStartTypes = value }; }
        }

        public string? IcsPublicConnection
        {
            set { _snapshot = _snapshot with { IcsPublicConnection = value }; }
        }

        public string? IcsPrivateConnection
        {
            set { _snapshot = _snapshot with { IcsPrivateConnection = value }; }
        }

        public Snapshot Build() => _snapshot;
    }

    // ================= 捕获脚本 =================

    private const string CaptureInfoScript = @"
$hl = (Get-NetIPv4Protocol).DefaultHopLimit
'HL=' + $hl
$w = Get-CimInstance Win32_NetworkAdapter |
    Where-Object { $_.PhysicalAdapter -and $_.AdapterType -match '802\.11' -and $_.NetConnectionID } |
    Select-Object -First 1
if ($w) { 'WIFI=' + $w.NetConnectionID } else { 'WIFI=' }
";

    private static string CaptureWifiRegistryScript(string adapterName)
    {
        var name = EscapePs(adapterName);
        return $@"
$desc = (Get-NetAdapter -Name '{name}' -ErrorAction SilentlyContinue).InterfaceDescription
if ($desc) {{
    $key = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{{4d36e972-e325-11ce-bfc1-08002be10318}}' |
        Where-Object {{ (Get-ItemProperty $_.PSPath).DriverDesc -eq $desc }} | Select-Object -First 1
    if ($key) {{
        $p = Get-ItemProperty $key.PSPath
        'MAC=' + $p.NetworkAddress
        'PNP=' + $p.PnPCapabilities
    }}
}}
";
    }

    private const string CaptureIpv6DisabledScript = @"
(Get-NetAdapterBinding -ComponentID ms_tcpip6 | Where-Object { -not $_.Enabled }).Name
";

    private const string CaptureTunnelScript = @"
'TEREDO-START'
netsh interface teredo show state
'TEREDO-END'
'ISATAP-START'
netsh interface isatap show state
'ISATAP-END'
";

    private const string CaptureDnsScript = @"
$wan = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Sort-Object { $_.RouteMetric } | Select-Object -First 1 -ExpandProperty InterfaceAlias
'DNSADAPTER=' + $wan
$servers = (Get-DnsClientServerAddress -InterfaceAlias $wan -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
'DNSSERVERS=' + ($servers -join ',')
";

    private static string CaptureServicesScript
    {
        get
        {
            var names = string.Join(",", ManagedServices.Select(s => $"'{s}'"));
            return $@"
Get-CimInstance Win32_Service | Where-Object {{ $_.Name -in @({names}) }} |
    ForEach-Object {{ $_.Name + '=' + $_.StartMode + ';' + $_.State }}
";
        }
    }

    private const string CaptureIcsScript = @"
try {
    $m = New-Object -ComObject HNetCfg.HSHaringManager
    $pub = ''; $prv = ''
    try { $pub = [string]$m.SharedPublicConnection } catch {}
    try { $prv = [string]$m.SharedPrivateConnection } catch {}
    'ICSPUB=' + $pub
    'ICSPRV=' + $prv
} catch { 'ICSERR' }
";
}
