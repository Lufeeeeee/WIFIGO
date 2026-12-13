using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using WiFiGo.Core.Errors;

namespace WiFiGo.Hotspot;

/// <summary>
/// BSSID 与物理 MAC 解耦（PRD D22 / FR-21 / T94，见 prd.md 179、891–929 行）。
///
/// 原理：Windows 下唯一可行方式是修改 Wi-Fi 网卡驱动键下的 NetworkAddress 值
/// （HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-...}\NNNN），
/// 写入随机"本地管理位 + 单播位"MAC 并重载网卡，使热点 BSSID 不再等于出厂 MAC。
///
/// 硬约束（全部实现，不得回避）：
/// 1. 只改 Wi-Fi 网卡，绝不改 WAN 有线网卡（否则触发校园网重新认证）；
/// 2. 随机 MAC 首字节 bit1=1（本地管理）、bit0=0（单播），避开真实厂商前缀；
/// 3. 修改前暴露原值快照（<see cref="MacBackup"/>），供 BackupService 写入
///    state/backup.json 的 wifiMac / wifiAdapterName 字段；回滚时删除 NetworkAddress 键；
/// 4. 驱动不支持 NetworkAddress（写入后 MAC 不变）→ 立即恢复注册表并报 E2101，跳过、不阻塞其他功能；
/// 5. 每次启动随机生成，同一次运行内保持不变（BSSID 频繁变化反而异常）；
/// 6. 双向验证：注册表写入 → 读回确认 → 重载网卡 → 5 s 内轮询实际 MAC；
/// 7. 休眠唤醒后只检测、不重载网卡（会打断正在使用热点的设备）；已复位则置
///    <see cref="PendingReapply"/>，下次热点开启时由调用方决定重放（UI 状态页显示该标记）；
/// 8. 改 MAC 会使该网卡已保存的 Wi-Fi 配置需重新输入密码，属预期行为（<see cref="WarningText"/>）。
/// </summary>
public sealed class BssidRandomizer
{
    /// 网络类设备注册表 GUID（PRD FR-21 实现路径）。
    public const string NetworkClassGuid = "{4d36e972-e325-11ce-bfc1-08002be10318}";

    private const string ClassPath = @"SYSTEM\CurrentControlSet\Control\Class\";
    private const string NetworkAddressValue = "NetworkAddress";

    /// <summary>
    /// E2101 · Wi-Fi 网卡不支持 NetworkAddress → 跳过 BSSID 解耦，其余功能不受影响。
    /// </summary>
    public static readonly ErrorCode CodeE2101 = ErrorCode.E2101;

    /// UI 提示（FR-21 约束 8）：改 MAC 的副作用。
    public const string WarningText =
        "注意：修改 Wi-Fi 网卡 MAC 后，该网卡上已保存的 Wi-Fi 配置（如需再连学校 Wi-Fi）需要重新输入密码，属预期行为。";

    public enum Outcome
    {
        /// 未执行（无备份可回滚等）。
        Idle,
        /// 已应用随机 MAC 并验证。
        Applied,
        /// 跳过（驱动不支持 / 无适配器 / 无权限），已记错误码。
        Skipped,
        /// 已回滚恢复出厂值。
        RolledBack,
        /// 失败（注册表异常等），已尽量恢复。
        Failed
    }

    /// <summary>修改前快照：供 BackupService 持久化到 state/backup.json（wifiMac / wifiAdapterName）。</summary>
    public sealed record MacBackup(
        string AdapterName,
        string NicId,
        string DriverSubKey,
        string? OriginalNetworkAddress,
        string FactoryMac,
        string AppliedRandomMac)
    {
        /// 映射为 BackupService.Snapshot 的字段键值（WifiMacOriginal / WifiAdapterName）。
        public IReadOnlyDictionary<string, string> ToBackupFields() => new Dictionary<string, string>
        {
            ["WifiMacOriginal"] = OriginalNetworkAddress ?? FactoryMac,
            ["WifiAdapterName"] = AdapterName
        };
    }

    public sealed record WifiNic(string Id, string Name, string Description);

    public sealed record ApplyResult(Outcome Outcome, ErrorCode? Code, string Detail);

    public sealed record RollbackResult(Outcome Outcome, ErrorCode? Code, string Detail);

    private readonly object _gate = new();
    private Outcome _state = Outcome.Idle;
    private string? _appliedMac;
    private MacBackup? _backup;

    /// 当前状态。
    public Outcome State { get { lock (_gate) { return _state; } } }

    /// 本次运行已应用的随机 MAC；同一次运行内保持不变（FR-21 约束 5）。null = 未应用。
    public string? AppliedRandomMac { get { lock (_gate) { return _appliedMac; } } }

    private int _pendingReapplyFlag;

    /// 休眠唤醒后检测到 MAC 被驱动复位（FR-21 约束 7）：只标记，不重载网卡。UI 状态页应显示。
    /// 用 Volatile 字段而非自动属性，保证多线程（状态机线程 / 唤醒检测回调）读写一致。
    public bool PendingReapply
    {
        get => Volatile.Read(ref _pendingReapplyFlag) != 0;
        private set => Volatile.Write(ref _pendingReapplyFlag, value ? 1 : 0);
    }

    /// 修改前备份（应用成功后非 null；回滚后保留供 UI 展示"已恢复"）。
    public MacBackup? Backup { get { lock (_gate) { return _backup; } } }

    /// <summary>
    /// 生成随机 MAC：首字节 = 0x02 | (0..0x3F &lt;&lt; 1)，保证 bit1=1（本地管理）、bit0=0（单播）；
    /// 其余 5 字节全随机。返回 12 位大写十六进制（无分隔符，与 NetworkAddress 常见格式一致）。
    /// </summary>
    public static string GenerateRandomMac()
    {
        var first = (byte)(0x02 | (Random.Shared.Next(0x00, 0x40) << 1));
        var span = new string[6];
        span[0] = first.ToString("X2");
        for (var i = 1; i < 6; i++)
        {
            span[i] = Random.Shared.Next(0x00, 0x100).ToString("X2");
        }

        return string.Concat(span);
    }

    /// <summary>
    /// 枚举本机 Wi-Fi 物理网卡（InterfaceType=Wireless80211，排除虚拟适配器——
    /// 如 "Microsoft Wi-Fi Direct Virtual Adapter"，其 MAC 派生自主网卡，不属于本模块目标）。
    /// 绝不返回有线网卡（FR-21 约束 1：WAN 有线 MAC 不动）。
    /// </summary>
    public static IReadOnlyList<WifiNic> FindWifiNics()
    {
        try
        {
            var typeMap = BuildMacIfTypeMap();
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(nic => IsWireless80211(nic, typeMap)
                    && nic.Id is { Length: > 0 }
                    && !IsVirtualAdapter(nic))
                .Select(nic => new WifiNic(nic.Id, nic.Name, nic.Description))
                .ToArray();
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: BssidRandomizer enumerate NICs failed: {0}", error.Message);
            return [];
        }
    }

    // ---- .NET 8 的 NetworkInterface 没有 InterfaceType 属性：
    //      用 iphlpapi.GetAdaptersAddresses 的 IF_TYPE 判定 802.11（71），按 MAC 匹配。 ----
    private const int IfTypeIeee80211 = 71;
    private const int ERROR_INSUFFICIENT_BUFFER = 111;

    // IP_ADAPTER_ADDRESSES_LH x64 真实布局（经 mingw-w64 iptypes.h + 运行时探针双重验证）：
    //   union{ ULONGLONG Alignment; struct{ ULONG Length@0; IF_INDEX IfIndex@4; } }@0
    //   Next@8（指针）/ AdapterName(PCHAR)@16 / FirstUnicast@24 / FirstAnycast@32 /
    //   FirstMulticast@40 / FirstDnsServer@48 / DnsSuffix@56 / Description@64 /
    //   FriendlyName(PWCHAR)@72 / PhysicalAddress[8]@80 / PhysicalAddressLength@88 /
    //   Flags@92 / Mtu@96 / IfType@100 / OperStatus@104 / Ipv6IfIndex@108 /
    //   ZoneIndices[16]@112 / FirstPrefix@176 / …（结构总长 448）
    private const int OffAaaLength = 0;
    private const int OffAaaIfIndex = 4;
    private const int OffAaaNext = 8;
    private const int OffAaaFriendlyName = 72;
    private const int OffAaaPhysicalAddress = 80;
    private const int OffAaaPhysicalAddressLength = 88;
    private const int OffAaaType = 100;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetAdaptersAddresses(uint family, uint flags, IntPtr reserved, IntPtr adapterInfo, ref uint outSize);

    /// MAC（12 位大写 hex）→ IF_TYPE。失败返回空表（调用方判为"非 Wi-Fi"，安全侧：绝不误改有线）。
    private static Dictionary<string, int> BuildMacIfTypeMap()
    {
        var map = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        uint size = 15000;
        IntPtr buf = Marshal.AllocHGlobal((int)size);
        try
        {
            int ret;
            while ((ret = GetAdaptersAddresses(0, 0, IntPtr.Zero, buf, ref size)) != 0)
            {
                if (ret != ERROR_INSUFFICIENT_BUFFER) return map;
                Marshal.FreeHGlobal(buf);
                buf = Marshal.AllocHGlobal((int)size);
            }

            IntPtr cur = buf;
            while (cur != IntPtr.Zero)
            {
                int len = Marshal.ReadInt32(cur, OffAaaLength);
                int physLen = Marshal.ReadInt32(cur, OffAaaPhysicalAddressLength);
                if (physLen == 6)
                {
                    var mac = new byte[6];
                    Marshal.Copy(IntPtr.Add(cur, OffAaaPhysicalAddress), mac, 0, 6);
                    map[Convert.ToHexString(mac)] = Marshal.ReadInt32(cur, OffAaaType);
                }
                if (len <= 0) break;
                cur = Marshal.ReadIntPtr(cur, OffAaaNext);
            }
        }
        catch
        {
            map.Clear();
        }
        finally
        {
            if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
        }
        return map;
    }

    private static bool IsWireless80211(NetworkInterface nic, Dictionary<string, int> typeMap)
    {
        try
        {
            var mac = nic.GetPhysicalAddress();
            if (mac is null) return false;
            // PhysicalAddress.ToString() → "AA-BB-CC-DD-EE-FF"；去掉分隔符得 12 位大写 hex。
            var hex = mac.ToString().Replace("-", "");
            return hex.Length == 12
                && typeMap.TryGetValue(hex, out var ifType)
                && ifType == IfTypeIeee80211;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsVirtualAdapter(NetworkInterface nic)
    {
        var text = (nic.Name + " " + nic.Description).ToLowerInvariant();
        return text.Contains("virtual") || text.Contains("direct virtual")
            || text.Contains("wan miniport") || text.Contains("loopback");
    }

    /// <summary>
    /// 应用随机 MAC（热点开启前调用；热点运行中不要调用——重载网卡会打断设备）。
    /// 全流程 try/catch，任何异常都不向外抛：
    /// 找不到 Wi-Fi 网卡 / 驱动键 → Skipped；无管理员权限 → Skipped；
    /// 驱动不支持（重载后 MAC 仍为出厂值）→ 恢复注册表 + Skipped(E2101)。
    /// 同一次运行内重复调用返回首次应用的 MAC（FR-21 约束 5）。
    /// </summary>
    public Task<ApplyResult> ApplyAsync(CancellationToken cancellationToken = default) =>
        Task.Run(() => ApplyCore(cancellationToken), cancellationToken);

    /// <summary>回滚：删除 NetworkAddress 键（恢复出厂 MAC）并重载网卡（尽力而为）。幂等。</summary>
    public Task<RollbackResult> RollbackAsync(CancellationToken cancellationToken = default) =>
        Task.Run(() => RollbackCore(cancellationToken), cancellationToken);

    /// <summary>
    /// 休眠唤醒后检测（FR-21 约束 7）：比较实际生效 MAC 与已应用随机 MAC。
    /// 只检测、不重载网卡（重载会打断正在使用热点的设备）。若已复位，置 PendingReapply=true，
    /// 由调用方在下次热点开启时调用 <see cref="ReapplyPendingAsync"/>。
    /// </summary>
    public void DetectResumeReset()
    {
        string? appliedMac;
        string nicId;
        lock (_gate)
        {
            if (_state != Outcome.Applied || _appliedMac is null || _backup is null)
            {
                return;
            }

            appliedMac = _appliedMac;
            nicId = _backup.NicId;
        }

        try
        {
            var current = ReadEffectiveMac(nicId);
            if (current is not null && !string.Equals(current, appliedMac, StringComparison.OrdinalIgnoreCase))
            {
                PendingReapply = true;
                Trace.TraceWarning(
                    "WiFiGO: BssidRandomizer resume detected MAC reset ({0} -> {1}); pendingReapply=true, adapter NOT reloaded.",
                    appliedMac, current);
            }
            else if (current is not null)
            {
                PendingReapply = false;
            }
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: BssidRandomizer resume detection failed: {0}", error.Message);
        }
    }

    /// <summary>
    /// 重放挂起的 MAC（唤醒复位后、下次热点开启时调用）。仅当 <see cref="PendingReapply"/> 为真时写注册表；
    /// 不强制重载网卡（热点可能正在使用），值随下次网卡重置生效。
    /// </summary>
    public Task<ApplyResult> ReapplyPendingAsync(CancellationToken cancellationToken = default) =>
        Task.Run(() =>
        {
            if (!PendingReapply)
            {
                return new ApplyResult(Outcome.Idle, null, "无挂起的 MAC 重放需求。");
            }

            MacBackup? backup;
            string? appliedMac;
            lock (_gate)
            {
                backup = _backup;
                appliedMac = _appliedMac;
            }

            if (backup is null || appliedMac is null)
            {
                PendingReapply = false;
                return new ApplyResult(Outcome.Idle, null, "无备份，跳过重放。");
            }

            try
            {
                using var key = OpenDriverKeyWritable(backup.DriverSubKey);
                if (key is null)
                {
                    return new ApplyResult(Outcome.Skipped, null,
                        "无管理员权限或未找到驱动键，MAC 重放跳过（不影响其他功能）。");
                }

                key.SetValue(NetworkAddressValue, appliedMac, RegistryValueKind.String);
                var verified = string.Equals(
                    key.GetValue(NetworkAddressValue) as string, appliedMac, StringComparison.OrdinalIgnoreCase);
                if (!verified)
                {
                    return new ApplyResult(Outcome.Failed, null, "MAC 重放写入后读回不一致。");
                }

                PendingReapply = false;
                return new ApplyResult(Outcome.Applied, null,
                    $"已重放随机 MAC {appliedMac}（唤醒复位恢复），随网卡下次重置生效。");
            }
            catch (Exception error)
            {
                Trace.TraceWarning("WiFiGO: BssidRandomizer reapply failed: {0}", error.Message);
                return new ApplyResult(Outcome.Failed, null, $"MAC 重放失败：{error.Message}");
            }
        }, cancellationToken);

    private ApplyResult ApplyCore(CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            // FR-21 约束 5：同一次运行内保持不变。
            if (_state == Outcome.Applied && _appliedMac is not null)
            {
                return new ApplyResult(Outcome.Applied, null,
                    $"本次运行已应用随机 MAC {_appliedMac}，保持不变。");
            }
        }

        // 1) 定位 Wi-Fi 网卡与其驱动键。
        var nics = FindWifiNics();
        if (nics.Count == 0)
        {
            return new ApplyResult(Outcome.Skipped, null,
                "未找到 Wi-Fi 物理网卡，跳过 BSSID 解耦（不影响其他功能）。");
        }

        var target = nics
            .Select(nic => (Nic: nic, SubKey: FindDriverSubKey(nic)))
            .FirstOrDefault(pair => pair.SubKey is not null);
        if (target.SubKey is null)
        {
            return new ApplyResult(Outcome.Skipped, null,
                "Wi-Fi 网卡未匹配到注册表驱动键，跳过 BSSID 解耦（不影响其他功能）。");
        }

        var subKey = target.SubKey;
        var nicId = target.Nic.Id;
        var factoryMac = ReadEffectiveMac(nicId) ?? target.Nic.Id;

        // 2) 读原值（null = 使用出厂 MAC）并备份。
        string? originalNetworkAddress;
        try
        {
            using var readOnly = OpenDriverKeyReadable(subKey);
            originalNetworkAddress = readOnly?.GetValue(NetworkAddressValue) as string;
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: BssidRandomizer read original NetworkAddress failed: {0}", error.Message);
            originalNetworkAddress = null;
        }

        // 3) 生成随机 MAC（每次启动随机；同一次运行内复用）。
        string randomMac;
        lock (_gate)
        {
            randomMac = _appliedMac ?? GenerateRandomMac();
        }

        // 4) 写入注册表 + 读回确认（双向验证第一段）。
        try
        {
            using var writable = OpenDriverKeyWritable(subKey);
            if (writable is null)
            {
                return new ApplyResult(Outcome.Skipped, null,
                    "无管理员权限写入驱动键，跳过 BSSID 解耦。请以管理员运行，或接受出厂 MAC。");
            }

            writable.SetValue(NetworkAddressValue, randomMac, RegistryValueKind.String);
            var readBack = writable.GetValue(NetworkAddressValue) as string;
            if (!string.Equals(readBack, randomMac, StringComparison.OrdinalIgnoreCase))
            {
                // 写入即失败：恢复原值，不留异常状态。
                RestoreOriginal(subKey, originalNetworkAddress);
                return new ApplyResult(Outcome.Failed, null,
                    $"NetworkAddress 写入后读回不一致（写入 {randomMac}，读回 {readBack ?? "null"}），已恢复原值。");
            }
        }
        catch (UnauthorizedAccessException)
        {
            return new ApplyResult(Outcome.Skipped, null,
                "注册表访问被拒绝（需要管理员权限），跳过 BSSID 解耦（不影响其他功能）。");
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: BssidRandomizer write failed: {0}", error.Message);
            return new ApplyResult(Outcome.Failed, null, $"写入 NetworkAddress 失败：{error.Message}");
        }

        // 5) 重载网卡使 MAC 生效（尽力而为；失败不阻塞——值在下次重置后生效）。
        var reloaded = TryReloadAdapter(target.Nic.Name);
        Trace.TraceInformation("WiFiGO: BssidRandomizer wrote NetworkAddress={0} to {1}\\{2} (reload={3}).",
            randomMac, ClassPath, subKey, reloaded);

        // 6) 5 s 内轮询实际 MAC 验证（双向验证第二段）。
        //    仅在允许重载且确实重载过时做"生效判定"；否则只确认注册表值。
        var effective = PollEffectiveMac(nicId, factoryMac, cancellationToken);
        if (reloaded && effective is not null
            && string.Equals(effective, factoryMac, StringComparison.OrdinalIgnoreCase))
        {
            // 驱动不支持 NetworkAddress（FR-21 约束 4/6）：立即恢复注册表并报 E2101。
            RestoreOriginal(subKey, originalNetworkAddress);
            Trace.TraceWarning(
                "WiFiGO: BssidRandomizer driver does not honor NetworkAddress (MAC still {0}); registry restored, E2101.",
                effective);
            lock (_gate)
            {
                _state = Outcome.Skipped;
                _appliedMac = null;
                _backup = null;
            }

            return new ApplyResult(Outcome.Skipped, CodeE2101,
                "E2101 · Wi-Fi 网卡驱动不支持 NetworkAddress，已跳过 BSSID 解耦并恢复原状，其余功能不受影响。");
        }

        // 7) 成功：记录备份（供 BackupService 写 state/backup.json）与状态。
        var backup = new MacBackup(
            target.Nic.Name, nicId, subKey, originalNetworkAddress, factoryMac, randomMac);
        lock (_gate)
        {
            _state = Outcome.Applied;
            _appliedMac = randomMac;
            _backup = backup;
        }

        PendingReapply = false;
        var detail = reloaded
            ? $"已应用随机 MAC {randomMac} 并重载网卡 {target.Nic.Name}，BSSID 与物理 MAC 已解耦。"
            : $"已写入随机 MAC {randomMac}；网卡重载未执行（权限或忙），值将在下次网卡重置/重启后生效。";
        return new ApplyResult(Outcome.Applied, null, detail);
    }

    private RollbackResult RollbackCore(CancellationToken cancellationToken)
    {
        MacBackup? backup;
        lock (_gate)
        {
            backup = _backup;
            if (backup is null)
            {
                return new RollbackResult(Outcome.Idle, null, "无 MAC 备份，无需回滚。");
            }

            if (_state == Outcome.RolledBack)
            {
                return new RollbackResult(Outcome.RolledBack, null, "已回滚（幂等）。");
            }
        }

        try
        {
            // 删除 NetworkAddress 键值 → 恢复出厂 MAC（FR-21 约束 3 / 还原项 5）。
            using var key = OpenDriverKeyWritable(backup.DriverSubKey);
            if (key is null)
            {
                return new RollbackResult(Outcome.Failed, null,
                    "无管理员权限，无法删除 NetworkAddress；请以管理员运行后重试。");
            }

            if (key.GetValueNames().Contains(NetworkAddressValue))
            {
                key.DeleteValue(NetworkAddressValue);
            }

            TryReloadAdapter(backup.AdapterName);
            var effective = PollEffectiveMac(backup.NicId, null, cancellationToken, timeoutMs: 5000);

            lock (_gate)
            {
                _state = Outcome.RolledBack;
                _appliedMac = null;
            }

            PendingReapply = false;
            var restored = effective is null
                ? "注册表已恢复（网卡未重载成功，重启后生效）。"
                : $"实际 MAC 现为 {effective}（出厂 {backup.FactoryMac}）。";
            return new RollbackResult(Outcome.RolledBack, null, $"已回滚 Wi-Fi MAC 解耦：{restored}");
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: BssidRandomizer rollback failed: {0}", error.Message);
            lock (_gate)
            {
                _state = Outcome.Failed;
            }

            return new RollbackResult(Outcome.Failed, null, $"回滚失败：{error.Message}");
        }
    }

    /// 打开驱动键（只读）。找不到返回 null。
    private static RegistryKey? OpenDriverKeyReadable(string subKey)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
            return baseKey.OpenSubKey(ClassPath + NetworkClassGuid + "\\" + subKey, writable: false);
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: open driver key (read) failed: {0}", error.Message);
            return null;
        }
    }

    /// 打开驱动键（可写）。无权限返回 null（调用方记 Skipped，不抛异常）。
    private static RegistryKey? OpenDriverKeyWritable(string subKey)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
            return baseKey.OpenSubKey(ClassPath + NetworkClassGuid + "\\" + subKey, writable: true);
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: open driver key (write) failed: {0}", error.Message);
            return null;
        }
    }

    /// 恢复原值：原值为 null 时删除 NetworkAddress 键，否则写回原值。
    private static void RestoreOriginal(string subKey, string? originalNetworkAddress)
    {
        try
        {
            using var key = OpenDriverKeyWritable(subKey);
            if (key is null)
            {
                Trace.TraceError("WiFiGO: cannot restore NetworkAddress (no writable key) for {0}.", subKey);
                return;
            }

            if (originalNetworkAddress is null)
            {
                if (key.GetValueNames().Contains(NetworkAddressValue))
                {
                    key.DeleteValue(NetworkAddressValue);
                }
            }
            else
            {
                key.SetValue(NetworkAddressValue, originalNetworkAddress, RegistryValueKind.String);
            }

            Trace.TraceInformation("WiFiGO: BssidRandomizer restored original NetworkAddress ({0}).",
                originalNetworkAddress ?? "<deleted, factory MAC>");
        }
        catch (Exception error)
        {
            Trace.TraceError("WiFiGO: restore original NetworkAddress failed: {0}", error.Message);
        }
    }

    /// <summary>
    /// 在驱动键下定位网卡：优先 NetCfgInstanceId 与 NIC.Id（GUID）精确匹配；
    /// 退而求其次用 DriverDesc 与网卡名/描述互含匹配。找不到返回 null。
    /// </summary>
    private static string? FindDriverSubKey(WifiNic nic)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
            using var classKey = baseKey.OpenSubKey(ClassPath + NetworkClassGuid);
            if (classKey is null)
            {
                return null;
            }

            string? descriptionMatch = null;
            foreach (var subName in classKey.GetSubKeyNames())
            {
                using var subKey = classKey.OpenSubKey(subName);
                if (subKey is null)
                {
                    continue;
                }

                var instanceId = subKey.GetValue("NetCfgInstanceId") as string;
                if (!string.IsNullOrEmpty(instanceId)
                    && string.Equals(instanceId.Trim('{', '}'), nic.Id.Trim('{', '}'), StringComparison.OrdinalIgnoreCase))
                {
                    return subName;
                }

                var driverDesc = subKey.GetValue("DriverDesc") as string;
                if (descriptionMatch is null && !string.IsNullOrEmpty(driverDesc)
                    && (driverDesc.Contains(nic.Name, StringComparison.OrdinalIgnoreCase)
                        || nic.Description.Contains(driverDesc, StringComparison.OrdinalIgnoreCase)))
                {
                    descriptionMatch = subName;
                }
            }

            return descriptionMatch;
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: BssidRandomizer FindDriverSubKey failed: {0}", error.Message);
            return null;
        }
    }

    /// 读取网卡当前实际生效 MAC（12 位大写十六进制）。重枚举 NIC 避免陈旧缓存。
    private static string? ReadEffectiveMac(string nicId)
    {
        try
        {
            var nic = NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(candidate => string.Equals(candidate.Id, nicId, StringComparison.OrdinalIgnoreCase));
            var mac = nic?.GetPhysicalAddress();
            if (mac is null) return null;
            // 12 位大写十六进制（无分隔符），与 NetworkAddress 注册表值格式一致。
            var hex = mac.ToString().Replace("-", "");
            return hex.Length == 12 ? hex : null;
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: read effective MAC failed: {0}", error.Message);
            return null;
        }
    }

    /// 5 s 内轮询实际 MAC，直到不等于 expectedMac（生效）或超时。expectedMac 为 null 时只等 NIC 重新出现。
    private static string? PollEffectiveMac(string nicId, string? expectedMac, CancellationToken cancellationToken,
        int timeoutMs = 5000)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        string? last = null;
        while (Environment.TickCount64 < deadline && !cancellationToken.IsCancellationRequested)
        {
            last = ReadEffectiveMac(nicId);
            if (last is not null && (expectedMac is null
                || !string.Equals(last, expectedMac, StringComparison.OrdinalIgnoreCase)))
            {
                return last;
            }

            Thread.Sleep(500);
        }

        return last;
    }

    /// 重载网卡（Disable→Enable，netsh 封装，需管理员）。失败只记日志、返回 false，不抛异常。
    private static bool TryReloadAdapter(string adapterName)
    {
        try
        {
            if (!RunNetsh($"interface set interface name=\"{adapterName}\" admin=disabled"))
            {
                return false;
            }

            Thread.Sleep(1500);
            if (!RunNetsh($"interface set interface name=\"{adapterName}\" admin=enabled"))
            {
                return false;
            }

            Thread.Sleep(1000);
            return true;
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: BssidRandomizer adapter reload failed: {0}", error.Message);
            return false;
        }
    }

    private static bool RunNetsh(string arguments)
    {
        try
        {
            var startInfo = new ProcessStartInfo("netsh", arguments)
            {
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            using var process = Process.Start(startInfo);
            if (process is null)
            {
                return false;
            }

            if (!process.WaitForExit(10000))
            {
                try { process.Kill(entireProcessTree: true); } catch { /* 忽略 */ }
                return false;
            }

            return process.ExitCode == 0;
        }
        catch (Exception error)
        {
            Trace.TraceWarning("WiFiGO: netsh failed: {0}", error.Message);
            return false;
        }
    }
}
