using WiFiGo.Core.Safety;
using Xunit;

namespace WiFiGo.UnitTests;

/// 备份/还原服务（PRD 20.9 / FR-24）：Save/Load 往返、缺失/损坏容错、Restore 幂等 + 钩子。
public sealed class BackupServiceTests : IDisposable
{
    private readonly List<string> _tempFiles = [];

    public void Dispose()
    {
        foreach (var f in _tempFiles)
            try { if (File.Exists(f)) File.Delete(f); } catch { /* 忽略 */ }
    }

    private string TempPath(string ext = ".json") =>
        Path.Combine(Path.GetTempPath(), $"wifiGO-backup-{Guid.NewGuid():N}{ext}");

    private static BackupService.Snapshot FullSnapshot() => new()
    {
        CreatedAt = DateTimeOffset.Now,
        DefaultHopLimit = 64,
        Ipv6DisabledAdapters = ["Ethernet", "Wi-Fi"],
        TeredoState = "disabled",
        IsatapState = "disabled",
        WifiMacOriginal = "AA-BB-CC-DD-EE-FF",
        WifiAdapterName = "Wi-Fi",
        WifiPowerSaveOriginal = 1,
        DnsServers = ["223.5.5.5", "119.29.29.29"],
        DnsAdapter = "WLAN",
        IcsPublicConnection = "Ethernet",
        IcsPrivateConnection = "Wi-Fi",
    };

    [Fact]
    public async Task SaveLoad_Roundtrip()
    {
        var path = TempPath();
        _tempFiles.Add(path);
        var svc = new BackupService();
        var snapshot = FullSnapshot();
        snapshot.ServiceStartTypes["wuauserv"] = "Manual";

        await svc.SaveAsync(snapshot, path);
        Assert.True(File.Exists(path));

        var loaded = await svc.LoadAsync(path);
        Assert.NotNull(loaded);
        Assert.Equal(snapshot.CreatedAt.ToUnixTimeMilliseconds(), loaded!.CreatedAt.ToUnixTimeMilliseconds());
        Assert.Equal(64, loaded.DefaultHopLimit);
        Assert.Equal(["Ethernet", "Wi-Fi"], loaded.Ipv6DisabledAdapters);
        Assert.Equal("disabled", loaded.TeredoState);
        Assert.Equal("disabled", loaded.IsatapState);
        Assert.Equal("AA-BB-CC-DD-EE-FF", loaded.WifiMacOriginal);
        Assert.Equal("Wi-Fi", loaded.WifiAdapterName);
        Assert.Equal(1u, loaded.WifiPowerSaveOriginal);
        Assert.Equal(["223.5.5.5", "119.29.29.29"], loaded.DnsServers);
        Assert.Equal("WLAN", loaded.DnsAdapter);
        Assert.Equal("Ethernet", loaded.IcsPublicConnection);
        Assert.Equal("Wi-Fi", loaded.IcsPrivateConnection);
        Assert.Equal("Manual", loaded.ServiceStartTypes["wuauserv"]);
    }

    [Fact]
    public async Task Load_MissingFile_ReturnsNull()
    {
        var path = TempPath();
        _tempFiles.Add(path);
        var svc = new BackupService();

        Assert.Null(await svc.LoadAsync(path));
    }

    [Fact]
    public async Task Load_CorruptJson_ReturnsNull()
    {
        var path = TempPath();
        _tempFiles.Add(path);
        await File.WriteAllTextAsync(path, "{ this is not json !!!");

        var svc = new BackupService();
        Assert.Null(await svc.LoadAsync(path));
    }

    [Fact]
    public async Task Delete_RemovesFile()
    {
        var path = TempPath();
        _tempFiles.Add(path);
        var svc = new BackupService();
        await svc.SaveAsync(new BackupService.Snapshot(), path);
        Assert.True(File.Exists(path));

        await svc.DeleteAsync(path);
        Assert.False(File.Exists(path));

        await svc.DeleteAsync(path);      // 幂等：不存在也不抛
    }

    [Fact]
    public async Task Restore_EmptySnapshot_HooksAndBackupDeleted()
    {
        var path = TempPath();
        _tempFiles.Add(path);
        var svc = new BackupService();
        await svc.SaveAsync(new BackupService.Snapshot(), path);

        var stopCalls = 0;
        var closeCalls = 0;
        svc.StopHotspotHook = () => { stopCalls++; return Task.FromResult<string?>(null); };
        svc.CloseDataPlaneHook = () => closeCalls++;

        var snapshot = new BackupService.Snapshot();   // 空快照：1-9 项全部跳过

        await svc.RestoreAsync(snapshot, CancellationToken.None, backupPath: path);
        Assert.Equal(1, stopCalls);
        Assert.Equal(1, closeCalls);
        Assert.False(File.Exists(path));               // 备份文件删除

        // 钩子错误不进 LastRestoreErrors
        Assert.DoesNotContain(svc.LastRestoreErrors, e => e.Contains("StopHotspot"));
        Assert.DoesNotContain(svc.LastRestoreErrors, e => e.Contains("CloseDataPlane"));
        Assert.DoesNotContain(svc.LastRestoreErrors, e => e.Contains("DeleteBackup"));

        // 幂等：再跑一次 → 钩子再次执行、无异常
        await svc.RestoreAsync(snapshot, CancellationToken.None, backupPath: path);
        Assert.Equal(2, stopCalls);
        Assert.Equal(2, closeCalls);
        Assert.False(File.Exists(path));
    }

    [Fact]
    public async Task Restore_HookFailure_RecordedNotThrown()
    {
        var path = TempPath();
        _tempFiles.Add(path);
        var svc = new BackupService();
        await svc.SaveAsync(new BackupService.Snapshot(), path);

        svc.StopHotspotHook = () => throw new InvalidOperationException("模拟停止热点失败");

        // 钩子异常被捕获记录，不向上抛
        await svc.RestoreAsync(new BackupService.Snapshot(), CancellationToken.None, backupPath: path);

        Assert.Contains(svc.LastRestoreErrors, e => e.Contains("StopHotspot"));
        Assert.False(File.Exists(path));               // 后续步骤继续执行
    }

    [Fact]
    public void Constructor_DefaultPath_IsStateBackup()
    {
        var svc = new BackupService();
        Assert.False(string.IsNullOrWhiteSpace(svc.BackupFilePath));
        Assert.Contains("backup", svc.BackupFilePath, StringComparison.OrdinalIgnoreCase);
    }
}