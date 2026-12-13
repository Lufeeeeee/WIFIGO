using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Principal;
using Windows.Networking.Connectivity;
using Windows.Networking.NetworkOperators;

namespace WiFiGo.Core.Safety;

/// 单项预检结果（PRD 20.2.6）。
public sealed record PreflightItem(string Code, bool Passed, string Message, bool Blocking);

/// 预检结果集（PRD 20.2.6）。Ok = 所有 Blocking 项均通过。
public sealed record PreflightResult(bool Ok, IReadOnlyList<PreflightItem> Items);

/// 启动前检查（PRD 20.2.6）。检查表：
///
/// | 检查            | 方法                                          | 失败码        | 阻塞 |
/// |-----------------|-----------------------------------------------|---------------|------|
/// | 管理员权限       | WindowsIdentity + Administrators 角色          | E1010         | 是   |
/// | WAN 有 IPv4     | NetworkInterface 首选单播地址                  | E1011         | 是   |
/// | 外网可达        | HEAD http://www.baidu.com，2 s 超时            | E1012         | 是   |
/// | Wi-Fi 支持 AP   | NetworkOperatorTetheringManager 能力枚举       | E1013         | 是   |
/// | 53 端口空闲     | Socket.Bind 试绑定                             | E4001         | 是   |
/// | 80 端口空闲     | 同上（Captive 端口，跟随 Dns.CaptivePort）      | E4002         | 是   |
/// | 环境冲突        | ConflictScanner.Scan()                         | E1101~E1103   | 是（Block 级） |
/// | 已有备份残留    | state/backup.json 存在                         | —             | 否   |
public sealed class Preflight
{
    private readonly string _stateDir;
    private readonly int _captivePort;

    /// stateDir 用于"备份残留"检查，默认 %LOCALAPPDATA%\WiFiGO\state。
    /// settings 非空时 Captive 端口跟随 Dns.CaptivePort（默认 80）。
    public Preflight(string? stateDir = null, Config.Settings? settings = null)
    {
        _stateDir = stateDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WiFiGO", "state");
        _captivePort = settings?.Dns.CaptivePort is int p and (80 or 8080) ? p : 80;
    }

    public async Task<PreflightResult> RunAsync(CancellationToken ct)
    {
        var items = new List<PreflightItem>();

        items.Add(CheckAdmin());
        items.Add(CheckWanIpv4());
        items.Add(await CheckInternetAsync(ct).ConfigureAwait(false));
        items.Add(CheckWifiApCapability());
        items.Add(CheckPortFree(53, "E4001", "DNS 端口（53）被占用，无法启动本地 DNS 服务。"));
        items.Add(CheckPortFree(_captivePort, "E4002",
            $"Captive 端口（{_captivePort}）被占用，无法启动 Captive 门户。"));

        // 环境冲突：Block 级 → 阻塞项；Warn 级 → 非阻塞提示
        try
        {
            var scanner = new ConflictScanner();
            foreach (var conflict in scanner.Scan())
            {
                items.Add(new PreflightItem(
                    conflict.Code,
                    conflict.Level != ConflictLevel.Block,
                    $"{conflict.Name}：{conflict.Advice}",
                    conflict.Level == ConflictLevel.Block));
            }
        }
        catch (Exception ex)
        {
            items.Add(new PreflightItem("E1100", false, $"冲突扫描失败：{ex.Message}", true));
        }

        // 备份残留：非阻塞，仅提示上次未正常退出
        try
        {
            var backupPath = Path.Combine(_stateDir, "backup.json");
            if (File.Exists(backupPath))
            {
                items.Add(new PreflightItem("INFO-BACKUP", true,
                    "检测到上次备份残留（state/backup.json），上次可能未正常退出。启动后将覆盖。", false));
            }
        }
        catch { /* 检查失败不阻塞 */ }

        var ok = items.All(i => i.Passed || !i.Blocking);
        return new PreflightResult(ok, items);
    }

    // ---- 各检查项 ----

    private static PreflightItem CheckAdmin()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            var isAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator);
            return new PreflightItem("E1010", isAdmin,
                isAdmin ? "管理员权限正常。" : "需要管理员权限（驱动加载、网卡与 DNS 配置）。请以管理员身份重新启动。",
                true);
        }
        catch (Exception ex)
        {
            return new PreflightItem("E1010", false, $"无法判定管理员权限：{ex.Message}", true);
        }
    }

    private static PreflightItem CheckWanIpv4()
    {
        try
        {
            var hasIpv4 = NetworkInterface.GetAllNetworkInterfaces().Any(ni =>
                ni.OperationalStatus == OperationalStatus.Up &&
                ni.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                ni.GetIPProperties().UnicastAddresses.Any(a =>
                    a.Address.AddressFamily == AddressFamily.InterNetwork &&
                    !IPAddress.IsLoopback(a.Address)));
            return new PreflightItem("E1011", hasIpv4,
                hasIpv4 ? "WAN 侧存在 IPv4 地址。" : "WAN 网卡没有 IPv4 地址。请检查网线/校园网认证。",
                true);
        }
        catch (Exception ex)
        {
            return new PreflightItem("E1011", false, $"枚举网络接口失败：{ex.Message}", true);
        }
    }

    private static async Task<PreflightItem> CheckInternetAsync(CancellationToken ct)
    {
        try
        {
            using var handler = new SocketsHttpHandler
            {
                ConnectTimeout = TimeSpan.FromSeconds(2),
                AutomaticDecompression = System.Net.DecompressionMethods.None
            };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(2) };
            using var request = new HttpRequestMessage(HttpMethod.Head, "http://www.baidu.com");
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(2));
            await http.SendAsync(request, cts.Token).ConfigureAwait(false);
            // 收到任何 HTTP 响应即视为可达（校园网关拦截/重定向也算网络通）
            return new PreflightItem("E1012", true, "外网可达。", true);
        }
        catch
        {
            return new PreflightItem("E1012", false,
                "已连网但无法访问外网（认证未完成或网关拦截）。请先完成校园网登录。", true);
        }
    }

    private static PreflightItem CheckWifiApCapability()
    {
        try
        {
            var profile = NetworkInformation.GetInternetConnectionProfile();
            if (profile is null)
            {
                return new PreflightItem("E1013", false,
                    "没有可用的上游连接，无法判定 Wi-Fi AP 能力。请先连接网络。", true);
            }

            var capability = NetworkOperatorTetheringManager
                .GetTetheringCapabilityFromConnectionProfile(profile);
            var supported = capability == TetheringCapability.Enabled;
            return new PreflightItem("E1013", supported,
                supported
                    ? "Wi-Fi 网卡支持移动热点。"
                    : $"Wi-Fi 网卡不支持 AP 模式（能力：{capability}）。请更换网卡或在 Windows 设置中检查移动热点。",
                true);
        }
        catch (Exception ex)
        {
            return new PreflightItem("E1013", false, $"Wi-Fi AP 能力检查失败：{ex.Message}", true);
        }
    }

    private static PreflightItem CheckPortFree(int port, string code, string failMessage)
    {
        // IPv4 与 IPv6 分别试绑定；任一失败即视为被占用。
        foreach (var family in new[] { AddressFamily.InterNetwork, AddressFamily.InterNetworkV6 })
        {
            try
            {
                using var socket = new Socket(family, SocketType.Stream, ProtocolType.Tcp);
                if (family == AddressFamily.InterNetworkV6)
                {
                    socket.DualMode = false;   // 避免双栈模式下与 IPv4 试绑定互相误报
                    socket.Bind(new IPEndPoint(IPAddress.IPv6Any, port));
                }
                else
                {
                    socket.Bind(new IPEndPoint(IPAddress.Any, port));
                }
            }
            catch (SocketException)
            {
                return new PreflightItem(code, false, failMessage, true);
            }
            catch { /* 其他异常（如协议不可用）不判占用 */ }
        }
        return new PreflightItem(code, true, $"端口 {port} 空闲。", true);
    }
}
