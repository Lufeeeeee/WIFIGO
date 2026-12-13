using System.Net;
using System.Net.Sockets;
using System.Text;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.DnsProxy;
using Xunit;

namespace WiFiGo.UnitTests;

/// DnsBroker（PRD 20.5.1 / 20.5.2）：黑名单 → 0.0.0.0 / captive → 192.168.137.1、
/// ECS 剥离、缓存、每设备 QPS REFUSED、TCP 传输、启动/停止幂等。
///
/// 测试绑定约束：不绑 192.168.137.1（需要管理员/热点网卡），改绑 127.0.0.1:53；
/// 上游指向 127.0.0.2:53 的进程内假上游（回环地址，无需管理员、无需真实网络）。
public sealed class DnsBrokerTests : IDisposable
{
    private readonly List<string> _tempFiles = [];

    public void Dispose()
    {
        foreach (var f in _tempFiles)
            try { File.Delete(f); } catch { /* 忽略 */ }
    }

    // ------------------------------------------------------------------
    // 辅助
    // ------------------------------------------------------------------

    private static void WriteU16(Stream s, ushort v)
    {
        s.WriteByte((byte)(v >> 8));
        s.WriteByte((byte)v);
    }

    private static void WriteU32(Stream s, uint v)
    {
        s.WriteByte((byte)(v >> 24));
        s.WriteByte((byte)(v >> 16));
        s.WriteByte((byte)(v >> 8));
        s.WriteByte((byte)v);
    }

    private static ushort ReadU16(byte[] b, int off) => (ushort)((b[off] << 8) | b[off + 1]);

    private static uint ReadU32(byte[] b, int off) =>
        (uint)(b[off] << 24 | b[off + 1] << 16 | b[off + 2] << 8 | b[off + 3]);

    private static void WriteName(Stream s, string domain)
    {
        foreach (var label in domain.Split('.'))
        {
            s.WriteByte((byte)label.Length);
            s.Write(Encoding.ASCII.GetBytes(label), 0, label.Length);
        }
        s.WriteByte(0);
    }

    /// 构造 DNS 查询（RD=1，可选携带 ECS OPT RR：type 41 / class 1232 / DO=1 / option code 8）。
    private static byte[] BuildQuery(ushort id, string domain, ushort type = 1, bool withEcs = false)
    {
        using var ms = new MemoryStream();
        WriteU16(ms, id);
        WriteU16(ms, 0x0100);                                          // RD=1
        WriteU16(ms, 1);                                               // QDCOUNT
        WriteU16(ms, 0); WriteU16(ms, 0);                              // NSCOUNT / ARCOUNT
        WriteU16(ms, withEcs ? (ushort)1 : (ushort)0);
        WriteName(ms, domain);
        WriteU16(ms, type);
        WriteU16(ms, 1);                                               // QCLASS IN
        if (withEcs)
        {
            ms.WriteByte(0);                                           // OPT：根名称
            WriteU16(ms, 41);                                          // type OPT
            WriteU16(ms, 1232);                                        // class = EDNS payload size
            WriteU32(ms, 0x8000);                                      // TTL：DO 位置 1
            WriteU16(ms, 12);                                          // RDLENGTH
            WriteU16(ms, 8);                                           // option code = ECS
            WriteU16(ms, 8);                                           // option length
            ms.Write(new byte[] { 0, 1, 10, 0, 0, 1, 0, 0 }, 0, 8);    // family/source/scope/pad
        }
        return ms.ToArray();
    }

    private static async Task<byte[]> QueryAsync(ushort id, string domain, ushort type = 1, bool withEcs = false)
    {
        var query = BuildQuery(id, domain, type, withEcs);
        using var client = new UdpClient();
        await client.SendAsync(query, query.Length, "127.0.0.1", 53);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var result = await client.ReceiveAsync(timeout.Token);
        return result.Buffer;
    }

    private static byte RcodeOf(byte[] resp) => (byte)(resp[3] & 0x0F);
    private static ushort AnCountOf(byte[] resp) => ReadU16(resp, 6);

    private async Task<(DnsBroker Broker, Metrics Metrics)> StartBrokerAsync(
        string blacklistContent, Action<Settings>? tweak = null)
    {
        var settings = new Settings();
        settings.Dns.Listen = "127.0.0.1";
        settings.Dns.ListenLoopback = false;
        settings.Dns.Upstreams = ["127.0.0.2"];

        var blPath = Path.Combine(Path.GetTempPath(), $"wifiGO-dns-bl-{Guid.NewGuid():N}.txt");
        File.WriteAllText(blPath, blacklistContent);
        _tempFiles.Add(blPath);
        settings.Dns.BlacklistFile = blPath;

        tweak?.Invoke(settings);

        var metrics = new Metrics();
        var broker = new DnsBroker(settings.Dns, metrics);
        await broker.StartAsync(CancellationToken.None);
        return (broker, metrics);
    }

    /// 进程内假上游（127.0.0.2:53）：收到查询即回 NOERROR + 固定 A 记录，并计数。
    private sealed class FakeUpstream : IDisposable
    {
        private readonly UdpClient _udp;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        private int _received;
        private volatile byte[]? _lastReceived;

        public FakeUpstream()
        {
            _udp = new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 53));
            _loop = Task.Run(async () =>
            {
                while (!_cts.IsCancellationRequested)
                {
                    UdpReceiveResult r;
                    try { r = await _udp.ReceiveAsync(_cts.Token); }
                    catch { break; }
                    Interlocked.Increment(ref _received);
                    _lastReceived = r.Buffer;
                    if (DnsMessage.TryParse(r.Buffer, out var msg, out _, out _))
                    {
                        var resp = DnsMessage.BuildResponse(msg, [93, 184, 216, 34], 300, 0);
                        try { await _udp.SendAsync(resp, resp.Length, r.RemoteEndPoint); }
                        catch { /* 忽略 */ }
                    }
                }
            });
        }

        public int ReceivedCount => Volatile.Read(ref _received);
        public byte[]? LastReceived => _lastReceived;

        public void Dispose()
        {
            _cts.Cancel();
            _udp.Dispose();
            try { _loop.Wait(1000); } catch { /* 忽略 */ }
            _cts.Dispose();
        }
    }

    // ------------------------------------------------------------------
    // 用例
    // ------------------------------------------------------------------

    [Fact]
    public async Task Lifecycle_DoubleStartThrows_StopIdempotent()
    {
        var (broker, _) = await StartBrokerAsync("block bad.example.com");

        // 重复启动 → InvalidOperationException
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => broker.StartAsync(CancellationToken.None));

        await broker.StopAsync();
        await broker.StopAsync();                       // 幂等：二次停止不抛

        // 停止后可重新启动
        await broker.StartAsync(CancellationToken.None);
        var resp = await QueryAsync(0x5555, "bad.example.com");
        Assert.Equal(0x5555, ReadU16(resp, 0));
        await broker.StopAsync();
    }

    [Fact]
    public async Task BlockedDomain_Answer0000()
    {
        // PRD 20.11：block → 0.0.0.0
        var (broker, metrics) = await StartBrokerAsync("block courier.push.apple.com");
        try
        {
            var resp = await QueryAsync(0x4242, "courier.push.apple.com");

            Assert.Equal(0x4242, ReadU16(resp, 0));     // id 回显
            Assert.Equal(0, RcodeOf(resp));             // NOERROR
            Assert.Equal(1, AnCountOf(resp));
            Assert.Equal([0, 0, 0, 0], resp[^4..]);     // rdata = 0.0.0.0（答案在报文尾部）
            Assert.Equal(1, metrics.DnsBlocked);
        }
        finally
        {
            await broker.StopAsync();
        }
    }

    [Fact]
    public async Task CaptiveDomain_Answer192_168_137_1()
    {
        // PRD 20.11：captive → 192.168.137.1
        var (broker, metrics) = await StartBrokerAsync("captive captive.apple.com");
        try
        {
            var resp = await QueryAsync(0x4343, "captive.apple.com");

            Assert.Equal(0, RcodeOf(resp));
            Assert.Equal(1, AnCountOf(resp));
            Assert.Equal([0xC0, 0xA8, 0x89, 0x01], resp[^4..]);
            Assert.Equal(1, metrics.DnsCaptive);
        }
        finally
        {
            await broker.StopAsync();
        }
    }

    [Fact]
    public async Task BlockedAaaa_NodataNoAnswer()
    {
        // 阻断域名的 AAAA 查询 → NODATA（无答案 RR）
        var (broker, _) = await StartBrokerAsync("block courier.push.apple.com");
        try
        {
            var resp = await QueryAsync(0x4444, "courier.push.apple.com", type: 28);

            Assert.Equal(0, RcodeOf(resp));
            Assert.Equal(0, AnCountOf(resp));
        }
        finally
        {
            await broker.StopAsync();
        }
    }

    [Fact]
    public async Task CacheHit_UpstreamCountedOnce_EcsStripped()
    {
        using var upstream = new FakeUpstream();
        var (broker, metrics) = await StartBrokerAsync("");
        try
        {
            // 两次相同查询 → 上游只收到 1 次，第 2 次走缓存
            var r1 = await QueryAsync(0x1111, "cached.example.com", withEcs: true);
            var r2 = await QueryAsync(0x2222, "cached.example.com", withEcs: true);

            Assert.Equal(0, RcodeOf(r1));
            Assert.Equal(0, RcodeOf(r2));
            Assert.Equal(1, upstream.ReceivedCount);
            Assert.Equal(1, metrics.DnsForwarded);
            Assert.Equal(1, metrics.DnsCacheHits);

            // 检查转发给上游的报文：ECS 剥离 + DO 清零
            var forwarded = upstream.LastReceived!;
            Assert.NotNull(forwarded);
            Assert.Equal(1, ReadU16(forwarded, 10));               // ARCOUNT = 1（OPT 保留）

            var off = DnsMessage.SkipName(forwarded, 12);
            Assert.True(off > 0);
            off += 4;                                              // QTYPE + QCLASS
            Assert.Equal(0, forwarded[off]);                       // OPT 根名称
            Assert.Equal(41, ReadU16(forwarded, off + 1));         // type OPT
            Assert.Equal(1232, ReadU16(forwarded, off + 3));       // class = payload size
            Assert.Equal(0u, ReadU32(forwarded, off + 5) & 0x8000_0000);   // DO 位清零
            Assert.Equal(0, ReadU16(forwarded, off + 9));          // RDLENGTH = 0（ECS 已剥离）
        }
        finally
        {
            await broker.StopAsync();
        }
    }

    [Fact]
    public async Task PerDeviceQps_ThirdQueryRefused()
    {
        using var upstream = new FakeUpstream();
        var (broker, _) = await StartBrokerAsync("", s => s.Dns.MaxQpsPerDevice = 2);
        try
        {
            var r1 = await QueryAsync(1, "qps.example.com");
            var r2 = await QueryAsync(2, "qps.example.com");
            var r3 = await QueryAsync(3, "qps.example.com");

            Assert.Equal(0, RcodeOf(r1));
            Assert.Equal(0, RcodeOf(r2));     // 缓存命中仍计数
            Assert.Equal(5, RcodeOf(r3));     // 第 3 次 → REFUSED
        }
        finally
        {
            await broker.StopAsync();
        }
    }

    [Fact]
    public async Task TcpTransport_LengthPrefixed()
    {
        // TCP:53 走 2 字节长度前缀
        var (broker, _) = await StartBrokerAsync("block tcp.example.com");
        try
        {
            var query = BuildQuery(0x7777, "tcp.example.com");
            using var tcp = new TcpClient();
            await tcp.ConnectAsync("127.0.0.1", 53);
            var stream = tcp.GetStream();

            var framed = new byte[2 + query.Length];
            framed[0] = (byte)(query.Length >> 8);
            framed[1] = (byte)query.Length;
            Array.Copy(query, 0, framed, 2, query.Length);
            await stream.WriteAsync(framed);

            var lenBuf = new byte[2];
            await ReadExactlyAsync(stream, lenBuf);
            var resp = new byte[ReadU16(lenBuf, 0)];
            await ReadExactlyAsync(stream, resp);

            Assert.Equal(0x7777, ReadU16(resp, 0));
            Assert.Equal(0, RcodeOf(resp));
            Assert.Equal([0, 0, 0, 0], resp[^4..]);
        }
        finally
        {
            await broker.StopAsync();
        }
    }

    private static async Task ReadExactlyAsync(NetworkStream stream, byte[] buffer)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(read));
            Assert.True(n > 0, "TCP 连接在对端响应前关闭");
            read += n;
        }
    }
}