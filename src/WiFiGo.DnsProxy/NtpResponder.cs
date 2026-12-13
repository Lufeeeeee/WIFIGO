using System.Net;
using System.Net.Sockets;

namespace WiFiGo.DnsProxy;

/// <summary>
/// NTP 本地应答（PRD 20.5.6 / D19）。
/// 绑定 192.168.137.1:123（UDP），对客户端 NTP 请求直接构造 48 字节 SNTP 应答，
/// 避免客户端外发 NTP 查询形成 WAN 侧周期性特征。
/// 发送前加 1~3 ms 随机抖动，避免多设备同毫秒收包形成同步尖峰。
/// </summary>
public sealed class NtpResponder : IDisposable
{
    private const int UdpPort = 123;
    private const int NtpPacketSize = 48;
    private static readonly DateTime NtpEpoch = new(1900, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private readonly IPAddress _bindIp;
    private readonly byte[] _referenceId = new byte[4];
    private UdpClient? _udp;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private long _answered;
    private int _disposed;

    /// <summary>累计应答数。</summary>
    public long Answered => Interlocked.Read(ref _answered);

    /// <summary>是否正在监听。</summary>
    public bool IsRunning => Volatile.Read(ref _udp) != null;

    /// <summary>
    /// 记录绑定地址（仅解析校验，不绑定 socket）。
    /// 与 DnsBroker/CaptiveResponder 同构：192.168.137.1 只在 ICS/热点启用后存在，
    /// 构造期绑定必然 10049，故绑定推迟到 <see cref="Start"/>（ICS 就绪后由编排器调用）。
    /// </summary>
    /// <param name="bindAddress">监听地址，默认 192.168.137.1（绝不绑 WAN 侧）。</param>
    public NtpResponder(string bindAddress = "192.168.137.1")
    {
        if (!IPAddress.TryParse(bindAddress, out IPAddress? ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            ip = IPAddress.Parse("192.168.137.1");
        _bindIp = ip;

        // Reference ID = 主机 IP（4 字节）
        byte[] addrBytes = ip.GetAddressBytes();
        Array.Copy(addrBytes, _referenceId, Math.Min(4, addrBytes.Length));
    }

    /// <summary>
    /// 绑定 <c>bindAddress:123/UDP</c> 并启动接收循环（幂等；Stop 后可再次 Start）。
    /// 端口被占用 / 地址不可用（热点未启用）时抛异常，由上层处理（E4002 语义）。
    /// </summary>
    public void Start()
    {
        if (Volatile.Read(ref _disposed) != 0) return;  // 已 Dispose：终态
        if (Volatile.Read(ref _udp) != null) return;    // 已启动：幂等

        CancellationTokenSource cts = new();
        UdpClient udp;
        try
        {
            udp = new UdpClient(new IPEndPoint(_bindIp, UdpPort));
        }
        catch
        {
            cts.Dispose();
            throw;
        }

        _cts = cts;
        _udp = udp;
        _loop = Task.Run(() => ReceiveLoopAsync(udp, cts.Token), CancellationToken.None);
    }

    /// <summary>停止接收循环并释放 socket（可重启：字段复位，Start 可再次调用）。</summary>
    public void Stop()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _cts, null);
        UdpClient? udp = Interlocked.Exchange(ref _udp, null);
        Task? loop = Interlocked.Exchange(ref _loop, null);
        if (cts == null && udp == null) return;

        try { cts?.Cancel(); } catch (ObjectDisposedException) { }
        try { udp?.Dispose(); } catch { /* 忽略 */ }
        try { loop?.Wait(TimeSpan.FromSeconds(2)); } catch { /* 忽略 */ }
        try { cts?.Dispose(); } catch { /* 忽略 */ }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Stop();
    }

    // ------------------------------------------------------------------
    // 接收循环
    // ------------------------------------------------------------------

    private async Task ReceiveLoopAsync(UdpClient udp, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult result;
            try
            {
                result = await udp.ReceiveAsync();
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { break; }

            try
            {
                await AnswerAsync(udp, result.Buffer, result.RemoteEndPoint, ct);
            }
            catch (OperationCanceledException) { break; }
            catch { /* 单包异常不终止循环 */ }
        }
    }

    private async Task AnswerAsync(UdpClient udp, byte[] request, IPEndPoint remote, CancellationToken ct)
    {
        // 校验：至少 48 字节，Mode == 3（client）
        if (request.Length < NtpPacketSize) return;
        if ((request[0] & 0x07) != 3) return;

        byte[] response = BuildResponse(request);

        // 抖动：发送前随机延迟 1~3 ms（PRD 20.5.6）
        int jitterMs = Random.Shared.Next(1, 4);
        await Task.Delay(jitterMs, ct);

        await udp.SendAsync(response, response.Length, remote);
        Interlocked.Increment(ref _answered);
    }

    // ------------------------------------------------------------------
    // 响应构造（PRD 20.5.6 字节布局）
    // ------------------------------------------------------------------

    private byte[] BuildResponse(byte[] request)
    {
        byte[] resp = new byte[NtpPacketSize];

        resp[0] = 0x24;        // LI=0, VN=4, Mode=4(server)
        resp[1] = 0x02;        // Stratum=2
        resp[2] = 0x06;        // Poll=6
        resp[3] = 0xEC;        // Precision=-2^20
        // bytes 4..11 Root Delay / Root Dispersion = 0
        Array.Copy(_referenceId, 0, resp, 12, 4);   // bytes 12..15 Reference ID = 主机 IP

        // Reference Timestamp = now
        WriteTimestamp(resp, 16, DateTimeOffset.UtcNow);

        // Origin Timestamp = 回显客户端 Transmit Timestamp（请求 bytes 40..47）
        Array.Copy(request, 40, resp, 24, 8);

        // Receive Timestamp = now
        WriteTimestamp(resp, 32, DateTimeOffset.UtcNow);

        // Transmit Timestamp = now + 随机 1~3 ms
        WriteTimestamp(resp, 40, DateTimeOffset.UtcNow.AddMilliseconds(Random.Shared.Next(1, 4)));

        return resp;
    }

    /// <summary>写入 NTP 64 位时间戳（1900 纪元，32.32 定点）到 offset。</summary>
    private static void WriteTimestamp(byte[] buffer, int offset, DateTimeOffset time)
    {
        long ticks = (time.UtcTicks - NtpEpoch.Ticks);          // 100ns ticks since 1900
        if (ticks < 0) ticks = 0;

        uint seconds = (uint)(ticks / TimeSpan.TicksPerSecond);
        uint fracTicks = (uint)(ticks % TimeSpan.TicksPerSecond);
        // 100ns → 2^32 归一化：frac * 4294967296 / 10000000
        ulong fraction = (ulong)fracTicks * 0x1_0000_0000UL / TimeSpan.TicksPerSecond;

        buffer[offset + 0] = (byte)(seconds >> 24);
        buffer[offset + 1] = (byte)(seconds >> 16);
        buffer[offset + 2] = (byte)(seconds >> 8);
        buffer[offset + 3] = (byte)seconds;
        buffer[offset + 4] = (byte)(fraction >> 24);
        buffer[offset + 5] = (byte)(fraction >> 16);
        buffer[offset + 6] = (byte)(fraction >> 8);
        buffer[offset + 7] = (byte)fraction;
    }
}