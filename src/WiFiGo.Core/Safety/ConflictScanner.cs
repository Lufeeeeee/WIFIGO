using System.Diagnostics;
using System.Net.NetworkInformation;
using Microsoft.Win32;

namespace WiFiGo.Core.Safety;

/// 冲突级别（PRD 20.2.7）。Block 命中 → 拒绝启动且 UI 不提供绕过按钮；Warn 命中 → 可继续但常驻提示。
public enum ConflictLevel { Info, Warn, Block }

/// 一条冲突记录（PRD 20.2.7）。
public sealed record Conflict(string Code, string Name, ConflictLevel Level, string Advice);

/// 环境冲突扫描（PRD 20.2.7 / FR-26）。
/// 铁律：所有检测必须只读——不结束进程、不禁用服务、不改策略。
public sealed class ConflictScanner
{
    // 进程名（小写）——PRD 20.2.7 原文清单
    private static readonly string[] VpnProcs =
    [
        "clash", "clash-verge", "v2ray", "xray", "sing-box", "wireguard",
        "openvpn", "shadowsocks", "trojan"
    ];

    private static readonly string[] CampusProcs =
    [
        "8021x", "ruijie", "drcom", "easyconnect", "inode", "srun"
    ];

    private static readonly string[] EdrProcs =
    [
        "uniaccessagent", "qaxedr", "sangforws", "savservice",
        "csfalconservice", "cbk9", "zhudongfangyu"
    ];

    // 驱动名（不含 .sys）——PRD 20.2.7 原文清单
    private static readonly string[] EdrDrivers =
    [
        "UniAccessAgent", "QAXEDR", "SAVService", "csagent", "cbk9"
    ];

    // 第三方防火墙/安全软件驱动与进程（FR-26：警告 + 提示加白名单，只读检测）
    private static readonly string[] FirewallProcs =
    [
        "360tray", "360sd", "usysdiag", "hipstray", "huorong", "cmdagent", "cfwseed"
    ];

    private static readonly string[] FirewallDrivers =
    [
        "360netmon", "sysdiag", "usysdrv", "hrfwdrv", "cmdmgmt", "cfwmseng",
        "knhswitch", "klif", "kl2", "eamgr"
    ];

    // 虚拟网卡关键字（FR-26：与 Wi-Fi Direct 虚拟适配器抢资源 → 警告）
    private static readonly string[] VirtualAdapterTokens =
    [
        "vmware", "virtualbox", "hyper-v", "vethernet", "wsl", "npcap", "tap-windows", "wintun"
    ];

    /// 扫描当前环境，返回全部命中的冲突。只读，无副作用。
    public IReadOnlyList<Conflict> Scan()
    {
        var hits = new List<Conflict>();

        HashSet<string> procs;
        try
        {
            procs = Process.GetProcesses()
                .Select(p => { try { return p.ProcessName.ToLowerInvariant(); } catch { return ""; } })
                .Where(n => n.Length > 0)
                .ToHashSet(StringComparer.Ordinal);
        }
        catch
        {
            procs = new HashSet<string>(StringComparer.Ordinal);
        }

        // E1101：VPN / TUN 模式代理（Block）
        if (VpnProcs.Any(procs.Contains))
        {
            hits.Add(new Conflict("E1101", "检测到代理/VPN 程序", ConflictLevel.Block,
                "TUN 会接管路由，导致改写失效且流量特征外泄。请先完全退出代理与 VPN 后重试。"));
        }

        // TUN 虚拟网卡（FR-26：WireGuard/TUN 适配器在运行 → Block）
        try
        {
            var tunUp = NetworkInterface.GetAllNetworkInterfaces().Any(ni =>
                ni.OperationalStatus == OperationalStatus.Up &&
                ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel &&
                (ni.Description.Contains("WireGuard", StringComparison.OrdinalIgnoreCase)
                 || ni.Description.Contains("TUN", StringComparison.OrdinalIgnoreCase)
                 || ni.Description.Contains("TAP", StringComparison.OrdinalIgnoreCase)
                 || ni.Name.Contains("Wintun", StringComparison.OrdinalIgnoreCase)));
            if (tunUp)
            {
                hits.Add(new Conflict("E1101", "检测到 TUN/TAP 虚拟网卡在运行", ConflictLevel.Block,
                    "虚拟网卡会接管路由。请断开 WireGuard/OpenVPN 等 TUN 连接后重试。"));
            }
        }
        catch { /* 只读检测失败不阻塞扫描 */ }

        // E1102：EDR / 终端管控（Block）——进程或驱动任一命中
        var driverNames = ReadDriverNames();
        if (EdrProcs.Any(procs.Contains)
            || driverNames.Count > 0 && EdrDrivers.Any(d => driverNames.Contains(d, StringComparer.OrdinalIgnoreCase)))
        {
            hits.Add(new Conflict("E1102", "检测到终端管控软件", ConflictLevel.Block,
                "本机处于受管控状态，驱动加载与改 MAC 会触发告警并上报管理员。不建议在此环境运行。"));
        }

        // E1103：校园网认证客户端（Block）
        if (CampusProcs.Any(procs.Contains))
        {
            hits.Add(new Conflict("E1103", "检测到校园网认证客户端", ConflictLevel.Block,
                "该客户端会主动检测共享并上报。请退出客户端后再试。"));
        }

        // W-PROXY：系统 WinINET 代理已启用（FR-26：警告）
        if (IsSystemProxyEnabled())
        {
            hits.Add(new Conflict("W-PROXY", "系统代理已启用", ConflictLevel.Warn,
                "流量会绕过转发引擎直连代理端口。建议在 设置 → 网络 → 代理 中关闭。"));
        }

        // W-VNET：虚拟网卡（FR-26：警告，可继续）
        try
        {
            var virtualHit = NetworkInterface.GetAllNetworkInterfaces().Where(ni =>
                    ni.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .Any(ni => VirtualAdapterTokens.Any(token =>
                    ni.Description.Contains(token, StringComparison.OrdinalIgnoreCase)
                    || ni.Name.Contains(token, StringComparison.OrdinalIgnoreCase)));
            if (virtualHit)
            {
                hits.Add(new Conflict("W-VNET", "检测到虚拟网卡", ConflictLevel.Warn,
                    "虚拟适配器可能与热点抢占资源导致开启失败。若热点开启失败，请检查虚拟机/WSL 网络。"));
            }
        }
        catch { }

        // W-MROUTE：多默认路由（FR-26：有线 + Wi-Fi 同时有默认路由 → 双画像风险）
        try
        {
            var defaultRouteCount = NetworkInterface.GetAllNetworkInterfaces().Count(ni =>
                ni.OperationalStatus == OperationalStatus.Up &&
                ni.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                ni.GetIPProperties().GatewayAddresses.Count > 0);
            if (defaultRouteCount >= 2)
            {
                hits.Add(new Conflict("W-MROUTE", "检测到多个默认路由", ConflictLevel.Warn,
                    "部分流量可能从错误网卡出去造成双画像。建议只保留一个上游连接。"));
            }
        }
        catch { }

        // W-FW：第三方防火墙/杀软（FR-26：警告 + 提示加白名单）
        if (FirewallProcs.Any(procs.Contains)
            || driverNames.Count > 0 && FirewallDrivers.Any(d => driverNames.Contains(d, StringComparer.OrdinalIgnoreCase)))
        {
            hits.Add(new Conflict("W-FW", "检测到第三方防火墙/安全软件", ConflictLevel.Warn,
                "可能与转发驱动争抢钩子。若驱动加载失败，请把本程序加入其白名单。"));
        }

        // W-ICS：Windows 热点/ICS 已在共享网络（冲突：其他热点）
        if (IsIcsOrHotspotRunning())
        {
            hits.Add(new Conflict("W-ICS", "检测到 Windows 移动热点/共享正在运行", ConflictLevel.Warn,
                "其他热点/共享软件与本程序冲突。请关闭系统移动热点后由本程序接管。"));
        }

        return hits;
    }

    // ---- 只读检测辅助 ----

    private static HashSet<string> ReadDriverNames()
    {
        try
        {
            return Directory.GetFiles(@"C:\Windows\System32\drivers", "*.sys")
                .Select(Path.GetFileNameWithoutExtension)
               .Where(n => n is not null)
                .Select(n => n!)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            return [];
        }
    }

    private static bool IsSystemProxyEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            var enabled = key?.GetValue("ProxyEnable");
            return enabled is int v && v != 0;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsIcsOrHotspotRunning()
    {
        // Wi-Fi Direct 虚拟适配器在运行 = 系统移动热点已开启（只读检测）
        try
        {
            var virtualApUp = NetworkInterface.GetAllNetworkInterfaces().Any(ni =>
                ni.OperationalStatus == OperationalStatus.Up &&
                ni.Description.Contains("Wi-Fi Direct Virtual Adapter", StringComparison.OrdinalIgnoreCase));
            if (virtualApUp) return true;
        }
        catch { }

        try
        {
            var profile = Windows.Networking.Connectivity.NetworkInformation.GetInternetConnectionProfile();
            if (profile is not null)
            {
                var manager = Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager
                    .CreateFromConnectionProfile(profile);
                return manager.TetheringOperationalState
                    == Windows.Networking.NetworkOperators.TetheringOperationalState.On;
            }
        }
        catch { /* WinRT 不可用 → 视为未运行 */ }

        return false;
    }
}
