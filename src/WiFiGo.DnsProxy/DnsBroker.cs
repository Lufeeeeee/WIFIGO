using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;

namespace WiFiGo.DnsProxy;

/// <summary>
/// DNS 代理主体（PRD 20.5.4）。
/// 监听热点客户端 DNS（UDP 53 + TCP 53），流程：
/// 收包 → TryParse（失败原样转发）→ 每设备 QPS 限制（超限 REFUSED）
/// → PolicyEngine（Block/BlockAaaa/Captive 本地应答）→ 缓存 → 转发上游
/// （StripEcs、EDNS payload、DO=0，超时 2 s 轮转下一个）→ 回填缓存 → 回客户端。
/// 任何单包异常都不会终止监听循环。
/// </summary>
public sealed class DnsBroker : IAsyncDisposable
{
    private const int DnsPort = 53;
    private static readonly TimeSpan ForwardTimeout = TimeSpan.FromSeconds(2);
    private const uint SyntheticTtl = 60;   // 本地合成应答 TTL（PRD 未指定，取 60 s）

    private readonly DnsSettings _settings;
    private readonly Metrics? _metrics;
    private readonly PolicyEngine _policy;
    private readonly DnsCache _cache;

    private readonly List<IPEndPoint> _upstreamEndpoints = [];
    private readonly List<UdpClient> _udpClients = [];
    private readonly List<TcpListener> _tcpListeners = [];
    private readonly List<Task> _loopTasks = [];
    private readonly ConcurrentDictionary<string, QpsWindow> _qps = new(StringComparer.Ordinal);

    private CancellationTokenSource? _cts;
    private long _rrCounter;
    private readonly uint _captiveIpv4;

    // 本地计数（PRD 公共属性）
    private long _queries;
    private long _blocked;
    private long _captive;
    private long _cacheHits;
    private long _forwarded;

    public long Queries => Interlocked.Read(ref _queries);
    public long Blocked => Interlocked.Read(ref _blocked);
    public long Captive => Interlocked.Read(ref _captive);
    public long CacheHits => Interlocked.Read(ref _cacheHits);
    public long Forwarded => Interlocked.Read(ref _forwarded);

    /// <summary>底层缓存实例（诊断/清空用）。</summary>
    public DnsCache Cache => _cache;

    /// <summary>策略引擎实例。</summary>
    public PolicyEngine Policy => _policy;

    public DnsBroker(
        DnsSettings settings,
        Metrics? metrics = null,
        PolicyEngine? policy = null,
        DnsCache? cache = null)
    {
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _metrics = metrics;
        _policy = policy ?? new PolicyEngine();
        _cache = cache ?? new DnsCache(_settings.CacheSize);

        // 黑名单：文件存在则自动加载（重复 Load 为原子替换，幂等）
        if (!string.IsNullOrEmpty(_settings.BlacklistFile) && File.Exists(_settings.BlacklistFile))
            _policy.Load(_settings.BlacklistFile);

        foreach (string up in _settings.Upstreams)
        {
            if (IPAddress.TryParse(up.Trim(), out IPAddress? ip))
                _upstreamEndpoints.Add(new IPEndPoint(ip, DnsPort));
        }

        _captiveIpv4 = Ipv4ToUInt(IPAddress.Parse("192.168.137.1"));
    }

    /// <summary>
    /// 绑定并启动监听：settings.Listen（默认 192.168.137.1）:53 +（ListenLoopback 时）127.0.0.1:53。
    /// UDP 与 TCP 同时监听。端口被占用时抛 SocketException，由上层 Preflight 处理（E4002）。
    /// </summary>
    public Task StartAsync(CancellationToken ct)
    {
        if (_cts != null) throw new InvalidOperationException("DnsBroker 已启动，禁止重复 StartAsync。");

        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        CancellationToken token = _cts.Token;

        IPAddress listenIp = IPAddress.TryParse(_settings.Listen, out IPAddress? ip)
            ? ip
            : IPAddress.Parse("192.168.137.1");

        var bindEndpoints = new List<IPEndPoint> { new(listenIp, DnsPort) };
        if (_settings.ListenLoopback)
            bindEndpoints.Add(new IPEndPoint(IPAddress.Loopback, DnsPort));

        foreach (IPEndPoint ep in bindEndpoints)
        {
            UdpClient udp = new(ep);
            _udpClients.Add(udp);
            _loopTasks.Add(Task.Run(() => UdpLoopAsync(udp, token), CancellationToken.None));

            TcpListener tcp = new(ep);
            tcp.Start();
            _tcpListeners.Add(tcp);
            _loopTasks.Add(Task.Run(() => TcpLoopAsync(tcp, token), CancellationToken.None));
        }

        return Task.CompletedTask;
    }

    /// <summary>停止全部监听与在途转发。</summary>
    public async Task StopAsync()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _cts, null);
        if (cts == null) return;

        try { cts.Cancel(); } catch (ObjectDisposedException) { }

        foreach (TcpListener tcp in _tcpListeners)
        {
            try { tcp.Stop(); } catch { /* 忽略 */ }
        }
        foreach (UdpClient udp in _udpClients)
        {
            try { udp.Dispose(); } catch { /* 忽略 */ }
        }

        if (_loopTasks.Count > 0)
        {
            Task[] tasks = _loopTasks.ToArray();
            _loopTasks.Clear();
            try { await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(3)); }
            catch { /* 超时/异常均忽略：进程退出路径 */ }
        }

        cts.Dispose();
    }

    public async ValueTask DisposeAsync() => await StopAsync();

    // ------------------------------------------------------------------
    // UDP / TCP 监听循环
    // ------------------------------------------------------------------

    private async Task UdpLoopAsync(UdpClient udp, CancellationToken ct)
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
                byte[]? response = await HandleMessageAsync(result.Buffer, result.RemoteEndPoint, ct);
                if (response != null && response.Length > 0)
                    await udp.SendAsync(response, response.Length, result.RemoteEndPoint);
            }
            catch (OperationCanceledException) { break; }
            catch { /* 单包异常不终止循环 */ }
        }
    }

    private async Task TcpLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync();
            }
            catch (Exception) { break; }   // Stop() → listener 关闭

            _ = Task.Run(() => ServeTcpAsync(client, ct), CancellationToken.None);
        }
    }

    /// <summary>TCP 53：2 字节长度前缀（PRD 20.5.4「仅用于大响应」）。</summary>
    private async Task ServeTcpAsync(TcpClient client, CancellationToken ct)
    {
        try
        {
            using (client)
            {
                await using NetworkStream stream = client.GetStream();

                var lenBuf = await ReadExactAsync(stream, 2, ct);
                if (lenBuf is null) return;
                int len = (lenBuf[0] << 8) | lenBuf[1];
                if (len is <= 0 or > 65535) return;

                var msgBuf = await ReadExactAsync(stream, len, ct);
                if (msgBuf is null) return;

                EndPoint remote = client.Client.RemoteEndPoint!;
                byte[]? response = await HandleMessageAsync(msgBuf, remote, ct);
                if (response == null || response.Length == 0) return;

                byte[] header = new byte[2];
                header[0] = (byte)(response.Length >> 8);
                header[1] = (byte)response.Length;
                await stream.WriteAsync(header.AsMemory(), ct);
                await stream.WriteAsync(response.AsMemory(), ct);
            }
        }
        catch { /* 连接级异常静默 */ }
    }

    private static async Task<byte[]?> ReadExactAsync(NetworkStream stream, int count, CancellationToken ct)
    {
        var buffer = new byte[count];
        int read = 0;
        while (read < count)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(read, count - read), ct);
            if (n <= 0) return null;
            read += n;
        }
        return buffer;
    }

    // ------------------------------------------------------------------
    // 核心处理流水线
    // ------------------------------------------------------------------

    private async Task<byte[]?> HandleMessageAsync(byte[] packet, EndPoint clientEp, CancellationToken ct)
    {
        Interlocked.Increment(ref _queries);
        _metrics?.IncDnsQueries();

        // 1. 解析（失败 → 原样转发）
        if (!DnsMessage.TryParse(packet, out DnsMessage msg, out _, out _))
        {
            byte[]? fwd = await ForwardAsync(NormalizeQuery(packet) ?? packet, ct);
            return fwd;
        }

        // 2. QPS 限制：每设备 + 全局，超限 → REFUSED
        string deviceKey = GetDeviceKey(clientEp);
        if (!TryEnterQps(deviceKey, _settings.MaxQpsPerDevice) ||
            !TryEnterQps("*", _settings.MaxQps))
        {
            return DnsMessage.BuildRcodeResponse(msg, DnsMessage.RcodeRefused);
        }

        // 3. 策略
        PolicyAction action = _policy.Resolve(msg.QName);
        switch (action)
        {
            case PolicyAction.Block:
                Interlocked.Increment(ref _blocked);
                _metrics?.IncDnsBlocked();
                return DnsMessage.BuildSyntheticA(msg, 0, SyntheticTtl);

            case PolicyAction.BlockAaaa:
                if (msg.QType == DnsMessage.TypeAaaa)
                {
                    Interlocked.Increment(ref _blocked);
                    _metrics?.IncDnsBlocked();
                    return DnsMessage.BuildEmptyAAAA(msg, 0);
                }
                break;   // A / 其他类型正常解析

            case PolicyAction.Captive:
                Interlocked.Increment(ref _captive);
                _metrics?.IncDnsCaptive();
                return DnsMessage.BuildSyntheticA(msg, _captiveIpv4, SyntheticTtl);
            // Passthrough / Allow → 继续
        }

        // 4. 缓存
        string cacheName = msg.QName.ToLowerInvariant();
        if (_cache.TryGet(cacheName, msg.QType, out ReadOnlyMemory<byte> cached) && !cached.IsEmpty)
        {
            Interlocked.Increment(ref _cacheHits);
            _metrics?.IncDnsCacheHit();
            byte[] response = cached.ToArray();
            RewriteId(response, msg.Id);
            return response;
        }

        // 5. 转发上游（StripEcs、EDNS payload、DO=0；超时 2 s 轮转）
        byte[]? upstreamResponse = await ForwardAsync(NormalizeQuery(packet) ?? packet, ct);
        if (upstreamResponse == null)
            return DnsMessage.BuildRcodeResponse(msg, DnsMessage.RcodeServerFail);

        Interlocked.Increment(ref _forwarded);
        _metrics?.IncDnsForwarded();

        // 6. 回填缓存 → 回客户端
        TryCache(msg, cacheName, upstreamResponse);
        return upstreamResponse;
    }

    /// <summary>改写响应头 ID 为当前查询 ID（缓存命中路径）。</summary>
    private static void RewriteId(byte[] response, ushort id)
    {
        if (response.Length < 2) return;
        response[0] = (byte)(id >> 8);
        response[1] = (byte)id;
    }

    /// <summary>缓存回填：仅 NOERROR/NXDOMAIN、非截断、minTtl&gt;0（NXDOMAIN 走 60 s 负缓存）。</summary>
    private void TryCache(DnsMessage msg, string name, byte[] response)
    {
        if (response.Length < 12) return;

        byte rcode = (byte)(response[3] & 0x0F);
        if (rcode != DnsMessage.RcodeNoError && rcode != DnsMessage.RcodeNxDomain) return;
        if ((response[2] & 0x02) != 0) return;   // TC=1 不缓存

        uint minTtl = DnsCache.ExtractMinTtl(response);
        _cache.Put(name, msg.QType, response, TimeSpan.FromSeconds(minTtl));
    }

    // ------------------------------------------------------------------
    // 上游转发
    // ------------------------------------------------------------------

    private async Task<byte[]?> ForwardAsync(byte[] query, CancellationToken ct)
    {
        int count = _upstreamEndpoints.Count;
        if (count == 0) return null;

        int start = (int)(Interlocked.Increment(ref _rrCounter) & 0x7FFFFFFF);
        for (int i = 0; i < count; i++)
        {
            IPEndPoint endpoint = _upstreamEndpoints[(start + i) % count];
            byte[]? response = await ForwardOnceAsync(endpoint, query, ct);
            if (response != null) return response;
        }
        return null;
    }

    private static async Task<byte[]?> ForwardOnceAsync(IPEndPoint endpoint, byte[] query, CancellationToken ct)
    {
        UdpClient? udp = null;
        try
        {
            udp = new UdpClient(endpoint.AddressFamily);
            udp.Connect(endpoint);
            await udp.SendAsync(query, query.Length);

            Task<UdpReceiveResult> receiveTask = udp.ReceiveAsync();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(ForwardTimeout);

            Task completed = await Task.WhenAny(receiveTask, Task.Delay(Timeout.InfiniteTimeSpan, timeoutCts.Token));
            ct.ThrowIfCancellationRequested();

            if (completed != receiveTask)
            {
                _ = ObserveAsync(receiveTask);   // 观察超时后悬挂的接收任务
                return null;                     // 超时 → 轮转下一个上游
            }

            UdpReceiveResult result = await receiveTask;
            return result.Buffer.Length > 0 ? result.Buffer : null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch { return null; }   // SocketException / 超时取消 / Dispose 竞态 → 轮转
        finally
        {
            if (udp != null)
            {
                try { udp.Dispose(); } catch { /* 忽略 */ }
            }
        }
    }

    private static async Task ObserveAsync(Task task)
    {
        try { await task; } catch { /* 观察丢弃 */ }
    }

    // ------------------------------------------------------------------
    // ECS 剥离 / EDNS 归一化
    // ------------------------------------------------------------------

    /// <summary>
    /// 归一化转发报文（PRD 20.5.4）：
    /// - StripEcs=true 时删除 OPT（type 41）中 Option Code 8（ECS），重算 RDLENGTH；
    /// - OPT class 字段改为 settings.EdnsPayload（默认 1232）；
    /// - 清除 OPT flags 中 DO 位（bit 15）；
    /// - 查询无 OPT 时追加一条空 OPT（class=payload、flags=0）。
    /// 解析失败返回 null（调用方转发原报文）。
    /// </summary>
    private byte[]? NormalizeQuery(byte[] packet)
    {
        if (packet.Length < 12) return null;

        ushort anCount = ReadU16(packet, 6);
        ushort nsCount = ReadU16(packet, 8);
        ushort arCount = ReadU16(packet, 10);

        int off = 12;
        off = DnsMessage.SkipName(packet, off);
        if (off < 0) return null;
        off += 4;   // QTYPE + QCLASS
        if (off > packet.Length) return null;

        // 跳过 answer + authority 段
        int skipRecords = anCount + nsCount;
        for (int i = 0; i < skipRecords; i++)
        {
            off = DnsMessage.SkipName(packet, off);
            if (off < 0 || off + 10 > packet.Length) return null;
            ushort rdLen = ReadU16(packet, off + 8);
            off += 10 + rdLen;
            if (off > packet.Length) return null;
        }

        // additional 段定位 OPT
        int optOffset = -1;
        int scan = off;
        int remaining = arCount;
        while (remaining-- > 0 && scan < packet.Length)
        {
            int nameStart = scan;
            scan = DnsMessage.SkipName(packet, scan);
            if (scan < 0 || scan + 10 > packet.Length) return null;
            ushort type = ReadU16(packet, scan);
            if (type == DnsMessage.TypeOpt) { optOffset = nameStart; break; }
            ushort rdLen = ReadU16(packet, scan + 8);
            scan += 10 + rdLen;
        }

        using MemoryStream ms = new(packet.Length + 24);
        ms.Write(packet, 0, off);   // header + question + answer + authority 原样
        int newArCount = arCount;

        if (optOffset >= 0)
        {
            // OPT 之前的 additional 记录原样拷贝
            if (optOffset > off) ms.Write(packet, off, optOffset - off);

            int afterName = DnsMessage.SkipName(packet, optOffset);
            if (afterName < 0 || afterName + 10 > packet.Length) return null;

            uint optTtl = ReadU32(packet, afterName + 4);
            ushort optRdLen = ReadU16(packet, afterName + 8);
            int dataStart = afterName + 10;
            if (dataStart + optRdLen > packet.Length) return null;

            // 收集保留的 option（StripEcs 时剔除 code 8）
            List<byte[]> options = [];
            int p = dataStart;
            int dataEnd = dataStart + optRdLen;
            while (p + 4 <= dataEnd)
            {
                ushort code = ReadU16(packet, p);
                ushort len = ReadU16(packet, p + 2);
                if (p + 4 + len > dataEnd) break;
                if (!(_settings.StripEcs && code == 8))
                {
                    byte[] copy = new byte[4 + len];
                    Array.Copy(packet, p, copy, 0, copy.Length);
                    options.Add(copy);
                }
                p += 4 + len;
            }

            int rdLenNew = 0;
            foreach (byte[] o in options) rdLenNew += o.Length;

            // OPT RR：名称原样、type 41、class=payload、TTL 清 DO 位
            ms.Write(packet, optOffset, afterName - optOffset);
            WriteU16(ms, DnsMessage.TypeOpt);
            WriteU16(ms, _settings.EdnsPayload);
            WriteU32(ms, optTtl & 0xFFFF7FFF);   // DO = bit 15，清零
            WriteU16(ms, (ushort)rdLenNew);
            foreach (byte[] o in options) ms.Write(o);

            // OPT 之后的记录（罕见）原样拷贝
            int afterOpt = dataStart + optRdLen;
            if (afterOpt < packet.Length) ms.Write(packet, afterOpt, packet.Length - afterOpt);
        }
        else
        {
            // 无 OPT：原样拷贝 additional 段，追加空 OPT
            ms.Write(packet, off, packet.Length - off);
            ms.WriteByte(0);                       // 根域名
            WriteU16(ms, DnsMessage.TypeOpt);
            WriteU16(ms, _settings.EdnsPayload);
            WriteU32(ms, 0);                        // flags：DO=0
            WriteU16(ms, 0);                        // rdlength=0
            newArCount += 1;
        }

        byte[] result = ms.ToArray();
        WriteU16At(result, 10, (ushort)newArCount);
        return result;
    }

    // ------------------------------------------------------------------
    // QPS 限制（每设备 1 s 固定窗口 + 全局）
    // ------------------------------------------------------------------

    private bool TryEnterQps(string key, int max)
    {
        if (max <= 0) return true;

        long nowSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        QpsWindow window = _qps.GetOrAdd(key, _ => new QpsWindow());

        if (Interlocked.Read(ref window.WindowSec) != nowSec)
        {
            lock (window)
            {
                if (Interlocked.Read(ref window.WindowSec) != nowSec)
                {
                    Interlocked.Exchange(ref window.WindowSec, nowSec);
                    Interlocked.Exchange(ref window.Count, 0);
                }
            }
        }

        if (Interlocked.Increment(ref window.Count) > max)
        {
            PruneQps(nowSec);
            return false;
        }
        return true;
    }

    private void PruneQps(long nowSec)
    {
        if (_qps.Count < 4096) return;
        foreach (KeyValuePair<string, QpsWindow> kv in _qps)
        {
            var window = kv.Value;
            if (Interlocked.Read(ref window.WindowSec) < nowSec - 10)
                _qps.TryRemove(kv.Key, out _);
        }
    }

    private static string GetDeviceKey(EndPoint ep)
    {
        if (ep is IPEndPoint ipEp) return ipEp.Address.ToString();
        return ep.ToString() ?? string.Empty;
    }

    private sealed class QpsWindow
    {
        public long WindowSec;
        public long Count;
    }

    // ------------------------------------------------------------------
    // 工具
    // ------------------------------------------------------------------

    private static ushort ReadU16(ReadOnlySpan<byte> b, int offset)
        => (ushort)((b[offset] << 8) | b[offset + 1]);

    private static uint ReadU32(ReadOnlySpan<byte> b, int offset)
        => (uint)((b[offset] << 24) | (b[offset + 1] << 16) | (b[offset + 2] << 8) | b[offset + 3]);

    private static void WriteU16(MemoryStream ms, ushort v)
    {
        ms.WriteByte((byte)(v >> 8));
        ms.WriteByte((byte)v);
    }

    private static void WriteU32(MemoryStream ms, uint v)
    {
        ms.WriteByte((byte)(v >> 24));
        ms.WriteByte((byte)(v >> 16));
        ms.WriteByte((byte)(v >> 8));
        ms.WriteByte((byte)v);
    }

    private static void WriteU16At(byte[] buffer, int offset, ushort v)
    {
        buffer[offset] = (byte)(v >> 8);
        buffer[offset + 1] = (byte)v;
    }

    private static uint Ipv4ToUInt(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }
}