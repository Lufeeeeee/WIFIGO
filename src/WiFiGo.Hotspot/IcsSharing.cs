using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using WiFiGo.Core.Errors;

namespace WiFiGo.Hotspot;

/// <summary>ICS 共享操作状态。</summary>
public enum IcsStatus
{
    Ok,
    /// 目标适配器不存在（名称不匹配）。
    NotFound,
    /// 访问被拒绝（权限 / 域策略）。
    AccessDenied,
    /// COM 组件不可用（HNetCfg.HNetShare 未注册 / 被禁用）。
    Unavailable,
    /// 执行超时。
    Timeout,
    Unknown
}

/// <summary>ICS 操作结果。</summary>
/// <param name="Status">状态。</param>
/// <param name="Detail">用户可读详情（日志 + UI 提示）。</param>
public sealed record IcsResult(IcsStatus Status, string Detail)
{
    public bool IsOk => Status == IcsStatus.Ok;
}

/// <summary>单个网络连接的共享状态（COM 枚举结果）。</summary>
public sealed record IcsConnectionInfo(string Name, bool SharingEnabled, bool SharingConnected);

/// <summary>ICS 现状快照（供 BackupService / 状态机消费，PRD 20.2.5 还原项 9 的前置数据）。</summary>
public sealed record IcsSnapshot(
    string? ScopeAddress,
    string? ServiceStartType,
    bool ServiceRunning,
    bool PolicyBlocked)
{
    /// LAN 侧 ICS 固定网段（PRD FR-02 / 4369 行：192.168.137.1/24）。
    public bool ScopeIsDefault => string.Equals(ScopeAddress, IcsSharing.IcsScopeAddress, StringComparison.OrdinalIgnoreCase);
}

/// <summary>
/// ICS（Internet Connection Sharing）共享方向配置（PRD T07 / T93 / FR-01 备路径 B，
/// 见 prd.md 408–422、1454、2948 行）。
///
/// 职责：把"热点虚拟适配器（本地连接* N）"设为 Private（共享侧）、WAN 有线网卡设为 Public，
/// 使 ICS NAT 方向正确（内网终端 → 192.168.137.1 → WAN）；回滚时 DisableSharing 还原。
///
/// 实现说明（为什么是 PowerShell 封装 COM 而不是纯 P/Invoke）：
/// - HNetCfg.HNetShare 的接口（IHNetShare / INetSharingConfigurationForINetConnection /
///   INetConnection）没有公开的 SDK 头文件与稳定 GUID 文档，纯 ComImport 需要凭记忆拼 GUID，
///   一旦拼错运行时才炸，违反"优雅降级"要求；
/// - PowerShell 原生支持 COM 枚举（foreach EnumEveryConnection）与 IDispatch 属性适配
///   （$cfg.SharingEnabled / EnableSharing(n) / DisableSharing()），是微软 KB 脚本的标准做法；
/// - 进程内路径全部保留：服务状态用 P/Invoke（advapi32 QueryServiceStatus），
///   ICS 网段 / 服务启动类型 / 策略检测用 Microsoft.Win32.Registry——
///   PowerShell 只承担"共享方向配置 + 连接枚举"两件必须走 COM 的事。
///
/// 错误码：共享服务启动失败 → E2010（PRD 18.6：ICS / 共享服务启动失败，检查服务权限）。
/// 所有公开方法不抛异常：超时 / 权限 / COM 缺失都映射为 <see cref="IcsStatus"/> + 详情。
/// </summary>
public sealed class IcsSharing
{
    /// E2010 · ICS / 共享服务启动失败（PRD 18.6，原 E2002 语义已改号）。
    public static readonly ErrorCode CodeE2010 = ErrorCode.E2010;

    /// ICS 服务名（icssvc 的宿主服务）。
    public const string SharedAccessServiceName = "SharedAccess";

    /// ICS 固定 LAN 网段（PRD FR-02）。
    public const string IcsScopeAddress = "192.168.137.1";

    private const string SharedAccessParametersPath = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters";
    private const string SharedAccessServicePath = @"SYSTEM\CurrentControlSet\Services\SharedAccess";
    private const string NetworkConnectionsPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\Network Connections";
    private static readonly TimeSpan ScriptTimeout = TimeSpan.FromSeconds(20);

    // ---------- P/Invoke：服务状态查询（进程内，不起子进程） ----------

    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const uint ServiceRunning = 0x0004;

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeServiceStatus
    {
        public uint DwServiceType;
        public uint DwCurrentState;
        public uint DwControlsAccepted;
        public uint DwWin32ExitCode;
        public uint DwServiceSpecificExitCode;
        public uint DwCheckPoint;
        public uint DwWaitHint;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenService(IntPtr scmHandle, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(IntPtr serviceHandle, ref NativeServiceStatus status);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    // ---------- 公开 API ----------

    /// <summary>
    /// 配置共享方向（备路径 A/B 共用）：LAN（热点虚拟适配器，如"本地连接* 12"）→ Private，
    /// WAN（如"以太网 2"）→ Public；并确保 SharedAccess 服务在运行。
    /// 名称按 COM 枚举到的连接 Name 精确匹配；找不到记 NotFound，不抛异常。
    /// </summary>
    public Task<IcsResult> EnableSharingAsync(string lanAdapterName, string wanAdapterName,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(lanAdapterName);
        ArgumentException.ThrowIfNullOrWhiteSpace(wanAdapterName);

        var script = BuildScript($@"
$s = New-Object -ComObject HNetCfg.HNetShare
$lan = $null; $wan = $null
foreach ($c in $s.EnumEveryConnection) {{
    if ($c.Name -eq {Quote(lanAdapterName)}) {{ $lan = $c }}
    if ($c.Name -eq {Quote(wanAdapterName)}) {{ $wan = $c }}
}}
if (-not $lan) {{ Write-Output 'ERR|LAN_NOT_FOUND'; exit 2 }}
if (-not $wan) {{ Write-Output 'ERR|WAN_NOT_FOUND'; exit 3 }}
$lanCfg = $lan.INetSharingConfigurationForINetConnection
$wanCfg = $wan.INetSharingConfigurationForINetConnection
$lanCfg.EnableSharing(1)   # Private：共享侧（热点虚拟适配器）
$wanCfg.EnableSharing(0)   # Public：上游侧（WAN 有线）
$svc = Get-Service -Name {Quote(SharedAccessServiceName)} -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Running') {{ Start-Service -Name {Quote(SharedAccessServiceName)} }}
Write-Output 'OK|ENABLED'
");
        return RunAsync(script, cancellationToken, "共享方向配置");
    }

    /// <summary>
    /// 关闭指定适配器的共享（回滚用，PRD 20.2.5 还原项 9：COM DisableSharing）。幂等：
    /// 未共享时直接返回 Ok。不触碰服务状态（服务还原由 BackupService 负责）。
    /// </summary>
    public Task<IcsResult> DisableSharingAsync(string lanAdapterName, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(lanAdapterName);

        var script = BuildScript($@"
$s = New-Object -ComObject HNetCfg.HNetShare
$lan = $null
foreach ($c in $s.EnumEveryConnection) {{
    if ($c.Name -eq {Quote(lanAdapterName)}) {{ $lan = $c }}
}}
if (-not $lan) {{ Write-Output 'ERR|LAN_NOT_FOUND'; exit 2 }}
$cfg = $lan.INetSharingConfigurationForINetConnection
if ($cfg.SharingEnabled) {{ $cfg.DisableSharing() }}
Write-Output 'OK|DISABLED'
");
        return RunAsync(script, cancellationToken, "共享关闭");
    }

    /// <summary>
    /// 枚举全部连接及其共享状态（COM EnumEveryConnection）。
    /// 失败（超时 / COM 缺失）返回空列表——调用方以 <see cref="ReadSnapshot"/> 与日志为准。
    /// </summary>
    public async Task<IReadOnlyList<IcsConnectionInfo>> ReadConnectionsAsync(CancellationToken cancellationToken = default)
    {
        var script = BuildScript(@"
$s = New-Object -ComObject HNetCfg.HNetShare
foreach ($c in $s.EnumEveryConnection) {
    try {
        $cfg = $c.INetSharingConfigurationForINetConnection
        Write-Output ('CONN|' + $c.Name + '|' + $cfg.SharingEnabled + '|' + $cfg.SharingConnected)
    } catch {
        Write-Output ('CONNERR|' + $c.Name)
    }
}
");
        try
        {
            var run = await RunPsAsync(script, cancellationToken).ConfigureAwait(false);
            var connections = new List<IcsConnectionInfo>();
            foreach (var rawLine in run.Stdout.Split('\n'))
            {
                var line = rawLine.Trim();
                if (!line.StartsWith("CONN|", StringComparison.Ordinal))
                {
                    continue;
                }

                var parts = line.Split('|');
                if (parts.Length >= 4
                    && bool.TryParse(parts[2], out var enabled)
                    && bool.TryParse(parts[3], out var connected))
                {
                    connections.Add(new IcsConnectionInfo(parts[1], enabled, connected));
                }
            }

            return connections;
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: IcsSharing enumerate connections failed: {0}", error.Message);
            return [];
        }
    }

    /// <summary>
    /// 进程内快照：ICS 网段（SharedAccess\Parameters\ScopeAddress，归一化点分格式）、
    /// 服务启动类型（Start 注册表值）、服务是否运行（P/Invoke）、是否被域策略限制（PRD R17）。
    /// 不抛异常；任何读取失败以 null/false 呈现。
    /// </summary>
    public IcsSnapshot ReadSnapshot()
    {
        string? scopeAddress = null;
        string? startType = null;
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
            using var parameters = baseKey.OpenSubKey(SharedAccessParametersPath);
            var rawScope = parameters?.GetValue("ScopeAddress") as string;
            if (!string.IsNullOrWhiteSpace(rawScope))
            {
                // ICS 以 "192,168,137,1" 逗号格式存储，归一化为点分。
                scopeAddress = rawScope.Replace(',', '.');
            }

            using var serviceKey = baseKey.OpenSubKey(SharedAccessServicePath);
            startType = serviceKey?.GetValue("Start") is int start && start > 0
                ? start switch
                {
                    0 => "Boot",
                    1 => "System",
                    2 => "Automatic",
                    3 => "Manual",
                    4 => "Disabled",
                    _ => start.ToString()
                }
                : null;
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: IcsSharing registry snapshot failed: {0}", error.Message);
        }

        return new IcsSnapshot(scopeAddress, startType, IsServiceRunning(), IsBlockedByPolicy());
    }

    /// <summary>
    /// 域 / Intune 策略检测（PRD R17 / 1937 行）：学校统一管理的电脑可能禁用 ICS。
    /// 检测 HKLM\SOFTWARE\Policies\Microsoft\Windows\Network Connections——键存在即视为
    /// "可能被策略限制"（具体值语义微软未完整公开，Preflight 据此提示而非阻断）。
    /// </summary>
    public static bool IsBlockedByPolicy()
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
            using var policyKey = baseKey.OpenSubKey(NetworkConnectionsPolicyPath);
            return policyKey is not null;
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: IcsSharing policy probe failed: {0}", error.Message);
            return false;
        }
    }

    /// <summary>SharedAccess（icssvc 宿主）服务是否在运行。P/Invoke，进程内，失败返回 false。</summary>
    public static bool IsServiceRunning()
    {
        IntPtr scm = IntPtr.Zero;
        IntPtr service = IntPtr.Zero;
        try
        {
            scm = OpenSCManager(null, null, ScManagerConnect);
            if (scm == IntPtr.Zero)
            {
                return false;
            }

            service = OpenService(scm, SharedAccessServiceName, ServiceQueryStatus);
            if (service == IntPtr.Zero)
            {
                return false;
            }

            var status = new NativeServiceStatus();
            return QueryServiceStatus(service, ref status) && status.DwCurrentState == ServiceRunning;
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: IcsSharing service query failed: {0}", error.Message);
            return false;
        }
        finally
        {
            if (service != IntPtr.Zero)
            {
                CloseHandle(service);
            }

            if (scm != IntPtr.Zero)
            {
                CloseHandle(scm);
            }
        }
    }

    // ---------- 内部：PowerShell 执行与解析 ----------

    private static async Task<IcsResult> RunAsync(string script, CancellationToken cancellationToken, string operation)
    {
        try
        {
            var run = await RunPsAsync(script, cancellationToken).ConfigureAwait(false);
            if (run.TimedOut)
            {
                Trace.TraceWarning("WiFiGO: IcsSharing {0} timed out.", operation);
                return new IcsResult(IcsStatus.Timeout,
                    $"E2010 · ICS {operation}超时（>{ScriptTimeout.TotalSeconds:0} s）。请检查 SharedAccess 服务权限。");
            }

            var result = Parse(run.Stdout, run.ExitCode);
            if (!result.IsOk)
            {
                Trace.TraceWarning("WiFiGO: IcsSharing {0} failed: {1} (exit {2})", operation, result.Detail, run.ExitCode);
            }

            return result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw; // 调用方主动取消，按约定向外传（状态机 Stopping 路径）。
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: IcsSharing {0} failed: {1}", operation, error.Message);
            return new IcsResult(IcsStatus.Unavailable,
                $"E2010 · ICS {operation}失败：{error.Message}。请检查 SharedAccess 服务权限。");
        }
    }

    private static IcsResult Parse(string stdout, int exitCode)
    {
        foreach (var rawLine in stdout.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.StartsWith("OK|", StringComparison.Ordinal))
            {
                var detail = line.Substring(3);
                return new IcsResult(IcsStatus.Ok, detail == "ENABLED"
                    ? "共享方向已配置：LAN=Private，WAN=Public。"
                    : $"共享操作完成（{detail}）。");
            }

            if (line.StartsWith("ERR|", StringComparison.Ordinal))
            {
                var message = line.Substring(4);
                return message switch
                {
                    "LAN_NOT_FOUND" => new IcsResult(IcsStatus.NotFound,
                        "未找到 LAN（热点虚拟适配器）连接。请先开启热点使虚拟适配器出现，或用 ReadConnectionsAsync 核对名称。"),
                    "WAN_NOT_FOUND" => new IcsResult(IcsStatus.NotFound,
                        "未找到 WAN 连接。请确认 WAN 适配器名称（设置.网络与共享中心 → 更改适配器设置）。"),
                    _ => new IcsResult(Classify(message), $"E2010 · ICS 操作失败：{message}。请检查 SharedAccess 服务权限。")
                };
            }
        }

        if (exitCode != 0)
        {
            return new IcsResult(IcsStatus.Unknown,
                $"E2010 · ICS 操作失败（退出码 {exitCode}）。请检查 SharedAccess 服务权限。");
        }

        return new IcsResult(IcsStatus.Unavailable,
            "E2010 · HNetCfg.HNetShare COM 组件不可用或输出为空。请确认系统组件完整（域策略可能禁用）。");
    }

    private static IcsStatus Classify(string message)
    {
        if (message.Contains("NOT_FOUND", StringComparison.Ordinal))
        {
            return IcsStatus.NotFound;
        }

        if (message.Contains("拒绝访问", StringComparison.Ordinal)
            || message.Contains("denied", StringComparison.OrdinalIgnoreCase)
            || message.Contains("0x80070005", StringComparison.OrdinalIgnoreCase)
            || message.Contains("E_ACCESSDENIED", StringComparison.OrdinalIgnoreCase))
        {
            return IcsStatus.AccessDenied;
        }

        if (message.Contains("COM 类工厂", StringComparison.Ordinal)
            || message.Contains("检索 COM", StringComparison.Ordinal)
            || message.Contains("class factory", StringComparison.OrdinalIgnoreCase)
            || message.Contains("not registered", StringComparison.OrdinalIgnoreCase)
            || message.Contains("0x80040154", StringComparison.OrdinalIgnoreCase))
        {
            return IcsStatus.Unavailable;
        }

        return IcsStatus.Unknown;
    }

    private static string BuildScript(string body) =>
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n" +
        "$ErrorActionPreference = 'Stop'\n" +
        "try {\n" + body.Trim() + "\n} catch {\n" +
        "    Write-Output ('ERR|' + $_.Exception.Message)\n" +
        "    exit 1\n" +
        "}\n";

    /// PowerShell 单引号字面量转义。
    private static string Quote(string value) => "'" + value.Replace("'", "''") + "'";

    private sealed record PsRun(bool TimedOut, string Stdout, int ExitCode);

    private static async Task<PsRun> RunPsAsync(string script, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo("powershell.exe",
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script}\"")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        using var process = new Process { StartInfo = startInfo };
        process.Start();

        var stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(ScriptTimeout);
        try
        {
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch
            {
                // 已退出或无权杀，忽略。
            }

            return new PsRun(true, string.Empty, -1);
        }

        var stdout = await stdoutTask.ConfigureAwait(false);
        _ = await stderrTask.ConfigureAwait(false); // 读完防止子进程阻塞，内容仅日志用。
        return new PsRun(false, stdout, process.ExitCode);
    }
}
