using System.Diagnostics;

namespace WiFiGo.Features;

/// D10 主动探测响应（PRD 检测面表 D10）：
/// 网关/邻近主机对 LAN 侧的 SMB(139/445)、NetBIOS(137/138)、UPnP-SSDP(1900) 探测与
/// 主机名广播反查 → 用 Windows 防火墙命名规则封死：
/// - 入站：LAN 子网 → 本机 的 TCP 139,445 / UDP 137,138 / UDP 1900 全部 block（block 优先于任何 allow）；
/// - 出站：主机发出的 UDP 137/138/1900（NetBIOS 名注册、SSDP 通告等主机名广播）全部 block。
///
/// 生命周期自管理：ApplyAsync 按固定名建规则，RevertAsync 按同名删除——幂等，
/// 不进入 BackupService 十二项（防火墙规则不属于系统参数快照范畴）。
/// 「不在 LAN 侧监听任何对外服务端口」：除 PRD 设计的 DNS(53)/Captive(80)/NTP(123) 外，
/// 本应用不在 192.168.137.1 上绑定任何其它端口（见 DnsProxy/NtpResponder/CaptiveResponder）。
public sealed class LanHardening
{
    private const string Prefix = "WiFiGO-LanHardening";

    private static readonly (string Name, string Args)[] Rules =
    [
        ("InSmb",  "add name=\"WiFiGO-LanHardening-InSmb\" dir=in action=block protocol=TCP localport=139,445"),
        ("InNbl",  "add name=\"WiFiGO-LanHardening-InNbl\" dir=in action=block protocol=UDP localport=137,138"),
        ("InSsdp", "add name=\"WiFiGO-LanHardening-InSsdp\" dir=in action=block protocol=UDP localport=1900"),
        ("OutNbl", "add name=\"WiFiGO-LanHardening-OutNbl\" dir=out action=block protocol=UDP remoteport=137,138"),
        ("OutSsdp","add name=\"WiFiGO-LanHardening-OutSsdp\" dir=out action=block protocol=UDP remoteport=1900"),
    ];

    /// 建规则。lanSubnet 形如 "192.168.137.0/24"（入站规则限定来源为该子网；为空则不限来源）。
    public async Task ApplyAsync(string? lanSubnet, CancellationToken ct)
    {
        foreach (var (_, args) in Rules)
        {
            var full = args;
            if (!string.IsNullOrWhiteSpace(lanSubnet) && args.Contains("dir=in"))
                full += $" remoteip={lanSubnet}";
            await RunNetshAsync($"firewall {full}", ct);
        }
    }

    /// 删规则（幂等：规则不存在时 netsh 返回非零，忽略）。
    public async Task RevertAsync(CancellationToken ct)
    {
        foreach (var (name, _) in Rules)
            await RunNetshAsync($"firewall delete rule name=\"{Prefix}-{name}\"", ct);
    }

    private static async Task RunNetshAsync(string args, CancellationToken ct)
    {
        try
        {
            var psi = new ProcessStartInfo("netsh.exe", args)
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = Process.Start(psi);
            if (p == null) return;
            _ = await p.StandardOutput.ReadToEndAsync(ct).ConfigureAwait(false);
            _ = await p.StandardError.ReadToEndAsync(ct).ConfigureAwait(false);
            await p.WaitForExitAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { throw; }
        catch { /* 防火墙操作失败不阻塞启动（D10 为加固项，非关键路径） */ }
    }
}