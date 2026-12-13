using System.Diagnostics;
using WiFiGo.Core.Config;

namespace WiFiGo.Features;

/// D9 IPv6 收敛（FR-09 / PRD T46，A8 验收：LAN 终端无全局 v6）：
/// - LAN 侧：禁用热点 LAN 适配器的 ms_tcpip6 绑定；
/// - WAN 侧三档：keep（全不动）/ disable-on-lan（默认，仅 LAN）/ disable-all（LAN + WAN 绑定都关）；
/// - 隧道：Teredo / ISATAP 经 netsh 置 disabled（6to4 无对应记录字段，跳过）。
///
/// 回滚覆盖（PRD 20.2.5 十二项，硬验收）：
/// - 绑定禁用 → 装配层把 DisabledAdapters 并入 backup.json 的 ipv6DisabledAdapters，
///   还原项 2 逐个 Enable-NetAdapterBinding ms_tcpip6；
/// - 隧道原值 → BackupService 在启动前已捕获（还原项 3/4，幂等）。
///
/// 说明：FR-09 的 DisabledComponents=0x20 注册表（仅 disable-all 档）不在十二项回滚契约内，
/// 为保证「任何改动可回滚」的硬约束，不实施该项。
public sealed class Ipv6Controller
{
    /// 应用结果。DisabledAdapters = 实际禁用 v6 绑定的适配器名（并入备份）。
    public sealed record Result(bool Ok, string? Error, string[] DisabledAdapters);

    /// 在热点 LAN 适配器就绪后调用（SharingStep 末尾）。失败不阻塞启动（记录错误由装配层降级提示）。
    public async Task<Result> ApplyAsync(string lanAdapterName, string? wanAdapterName, Settings settings, CancellationToken ct)
    {
        var f = settings.Features.Ipv6;
        var disabled = new List<string>();
        var errors = new List<string>();

        if (!f.Enabled || string.Equals(f.Mode, "keep", StringComparison.OrdinalIgnoreCase))
            return new Result(true, null, []);

        // 1. LAN 侧绑定
        if (!string.IsNullOrWhiteSpace(lanAdapterName))
        {
            var ok = await RunPsAsync(
                $"Disable-NetAdapterBinding -Name '{Escape(lanAdapterName)}' -ComponentID ms_tcpip6 -ErrorAction Stop",
                ct, errors);
            if (ok) disabled.Add(lanAdapterName);
        }

        // 2. WAN 侧绑定（仅 disable-all 档）
        if (string.Equals(f.Mode, "disable-all", StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(wanAdapterName))
        {
            var ok = await RunPsAsync(
                $"Disable-NetAdapterBinding -Name '{Escape(wanAdapterName!)}' -ComponentID ms_tcpip6 -ErrorAction Stop",
                ct, errors);
            if (ok) disabled.Add(wanAdapterName!);
        }

        // 3. 隧道：Teredo / ISATAP 关闭（原值已由 BackupService 捕获）
        await RunPsAsync("netsh interface teredo set state disabled | Out-Null", ct, errors);
        await RunPsAsync("netsh interface isatap set state disabled | Out-Null", ct, errors);

        return new Result(errors.Count == 0,
            errors.Count > 0 ? string.Join("; ", errors) : null,
            disabled.ToArray());
    }

    private static async Task<bool> RunPsAsync(string psCommand, CancellationToken ct, List<string> errors)
    {
        try
        {
            var psi = new ProcessStartInfo("powershell.exe",
                $"-NoProfile -NonInteractive -Command \"{EscapePs(psCommand)}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = Process.Start(psi);
            if (p == null) { errors.Add("powershell 启动失败"); return false; }
            var stderr = await p.StandardError.ReadToEndAsync(ct).ConfigureAwait(false);
            await p.WaitForExitAsync(ct).ConfigureAwait(false);
            if (p.ExitCode != 0)
            {
                var msg = string.IsNullOrWhiteSpace(stderr) ? $"ExitCode={p.ExitCode}" : stderr.Trim();
                errors.Add(msg.Length > 200 ? msg[..200] : msg);
                return false;
            }
            return true;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            errors.Add(ex.Message);
            return false;
        }
    }

    private static string Escape(string s) => s.Replace("'", "''");
    private static string EscapePs(string s) => s.Replace("\"", "\\\"");
}