using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using WiFiGo.Core.Config;

namespace WiFiGo.App;

/// WAN 适配器解析结果。
/// IfIndex 即 WinDivert 过滤表达式 `ifIdx==N` 所需的接口索引（PRD 20.3.6）。
public sealed record WanInfo(string Name, int IfIndex, string IPv4, string Gateway, PhysicalAddress Mac);

/// WAN 适配器解析（WanGuard，PRD 20.3.6 / 20.4.14）：
/// - Settings.Wan.InterfaceAlias 非空 → 按 Name/Description 精确匹配，找不到即失败（预检 E1011 兜底）；
/// - 否则自动探测：OperationalStatus.Up + 有 IPv4 默认路由 + 排除 ICS 内网段 192.168.137.0/24 与环回；
/// - IfIndex 经 iphlpapi.GetAdaptersAddresses 遍历按 FriendlyName 匹配。
///
/// IP_ADAPTER_ADDRESSES_LH x64 布局（经 mingw-w64 iptypes.h + 本机运行时探针双重验证）：
///   union{ ULONG Length@0; IF_INDEX IfIndex@4 } / Next(指针)@8 / FriendlyName(PWCHAR)@72 / …
public static class WanResolver
{
    private const int ERROR_INSUFFICIENT_BUFFER = 111;
    private const int OffAaaLength = 0;
    private const int OffAaaIfIndex = 4;
    private const int OffAaaNext = 8;
    private const int OffAaaFriendlyName = 72;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetAdaptersAddresses(uint family, uint flags, IntPtr reserved, IntPtr adapterInfo, ref uint outSize);

    public static WanInfo? Resolve(WanSettings wan)
    {
        NetworkInterface? chosen;
        try
        {
            var nics = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up)
                .Where(n => n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .Where(n => n.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
                .ToList();

            if (!string.IsNullOrWhiteSpace(wan.InterfaceAlias))
            {
                chosen = nics.FirstOrDefault(n =>
                    string.Equals(n.Name, wan.InterfaceAlias, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(n.Description, wan.InterfaceAlias, StringComparison.OrdinalIgnoreCase));
            }
            else
            {
                chosen = null;
                foreach (var n in nics)
                {
                    var props = n.GetIPProperties();
                    var hasDefaultRoute = props.GatewayAddresses.Any(g =>
                        g.Address.AddressFamily == AddressFamily.InterNetwork);
                    if (!hasDefaultRoute) continue;
                    var v4 = props.UnicastAddresses.FirstOrDefault(a =>
                        a.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a.Address));
                    if (v4 == null) continue;
                    var b = v4.Address.GetAddressBytes();
                    if (b.Length == 4 && b[0] == 192 && b[1] == 168 && b[2] == 137) continue; // ICS LAN 侧
                    chosen = n;
                    break;
                }
            }
        }
        catch
        {
            return null;
        }

        if (chosen == null) return null;

        var ipProps = chosen.GetIPProperties();
        var gateway = ipProps.GatewayAddresses.FirstOrDefault(g =>
            g.Address.AddressFamily == AddressFamily.InterNetwork)?.Address;
        var ipv4 = ipProps.UnicastAddresses.FirstOrDefault(a =>
            a.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a.Address));

        var ifIndex = GetIfIndexByName(chosen.Name);
        if (ifIndex <= 0) return null;

        var info = new WanInfo(chosen.Name, ifIndex,
            ipv4?.Address.ToString() ?? "", gateway?.ToString() ?? "",
            chosen.GetPhysicalAddress());
        return info;
    }

    /// 按 FriendlyName（与 NetworkInterface.Name 一致）查 IfIndex；失败返回 -1。
    public static int GetIfIndexByName(string name)
    {
        IntPtr buf = IntPtr.Zero;
        try
        {
            uint size = 30000;
            buf = Marshal.AllocHGlobal((int)size);
            int ret;
            while ((ret = GetAdaptersAddresses(0, 0, IntPtr.Zero, buf, ref size)) != 0)
            {
                if (ret != ERROR_INSUFFICIENT_BUFFER) return -1;
                Marshal.FreeHGlobal(buf);
                buf = Marshal.AllocHGlobal((int)size);
            }

            IntPtr cur = buf;
            while (cur != IntPtr.Zero)
            {
                var fnPtr = Marshal.ReadIntPtr(cur, OffAaaFriendlyName);
                if (fnPtr != IntPtr.Zero)
                {
                    var fn = Marshal.PtrToStringUni(fnPtr);
                    if (string.Equals(fn, name, StringComparison.OrdinalIgnoreCase))
                        return Marshal.ReadInt32(cur, OffAaaIfIndex);
                }
                if (Marshal.ReadInt32(cur, OffAaaLength) <= 0) break;
                cur = Marshal.ReadIntPtr(cur, OffAaaNext);
            }
        }
        catch
        {
            return -1;
        }
        finally
        {
            if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
        }
        return -1;
    }
}