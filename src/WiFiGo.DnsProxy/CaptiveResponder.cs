using System.Net;
using WiFiGo.Core.Config;

namespace WiFiGo.DnsProxy;

/// <summary>
/// Captive portal 本地代答（PRD 20.5.5 / D24 / FR-23）。
/// 在 192.168.137.1:80 监听 HTTP，对系统联网检测域名按响应表代答，
/// 避免客户端触发真实 portal 检测流量外泄到 WAN。
/// 未认证时一律 302 → http://172.24.9.106/（校园网认证门户）。
/// 认证探测：每 30 s HEAD http://www.baidu.com（2 s 超时）。
/// 约束：只绑定热点网关地址，绝不监听 WAN 侧；端口占用由上层 Preflight 报 E4002。
/// </summary>
public sealed class CaptiveResponder : IAsyncDisposable
{
    /// <summary>未认证重定向目标（校园网认证门户，PRD 20.5.5 响应表）。</summary>
    public const string PortalRedirectUrl = "http://172.24.9.106/";

    private static readonly HttpClient ProbeClient = CreateProbeClient();
    private static readonly TimeSpan ProbeInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(2);
    private const int AuthFailStreakToReset = 2;   // 连续失败 2 次才翻转为未认证（防抖）

    private readonly int _port;
    private readonly string _bindAddress;
    private HttpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _probeLoop;
    private long _hits;
    private int _authFailStreak;

    public CaptiveResponder(DnsSettings? settings = null, string bindAddress = "192.168.137.1")
    {
        _port = settings?.CaptivePort is > 0 and < 65536 ? settings.CaptivePort : 80;
        _bindAddress = bindAddress;
    }

    /// <summary>由认证探测循环更新；外部也可置位（如认证回调）。</summary>
    public bool IsAuthenticated { get; set; }

    /// <summary>累计代答请求数。</summary>
    public long Hits => Interlocked.Read(ref _hits);

    /// <summary>
    /// 启动 HttpListener（前缀 http://192.168.137.1:&lt;port&gt;/）并启动认证探测循环。
    /// 端口被占用 / URL ACL 缺失时抛异常，由上层 Preflight 处理（E4002）。
    /// </summary>
    public Task StartAsync(CancellationToken ct)
    {
        if (_listener != null) throw new InvalidOperationException("CaptiveResponder 已启动。");

        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        CancellationToken token = _cts.Token;

        _listener = new HttpListener();
        _listener.Prefixes.Add($"http://{_bindAddress}:{_port}/");
        _listener.Start();   // 占用/权限问题在此抛出

        _probeLoop = Task.Run(() => ProbeLoopAsync(token), CancellationToken.None);
        _ = Task.Run(() => AcceptLoopAsync(token), CancellationToken.None);

        return Task.CompletedTask;
    }

    /// <summary>停止监听与探测循环。</summary>
    public async Task StopAsync()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _cts, null);
        if (cts == null) return;

        try { cts.Cancel(); } catch (ObjectDisposedException) { }

        HttpListener? listener = Interlocked.Exchange(ref _listener, null);
        try { listener?.Stop(); } catch { /* 忽略 */ }
        try { listener?.Close(); } catch { /* 忽略 */ }

        if (_probeLoop != null)
        {
            try { await _probeLoop.WaitAsync(TimeSpan.FromSeconds(3)); }
            catch { /* 探测循环取消异常忽略 */ }
            _probeLoop = null;
        }

        cts.Dispose();
    }

    public async ValueTask DisposeAsync() => await StopAsync();

    // ------------------------------------------------------------------
    // HTTP 处理
    // ------------------------------------------------------------------

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        HttpListener? listener = _listener;
        if (listener == null) return;

        while (!ct.IsCancellationRequested)
        {
            HttpListenerContext context;
            try
            {
                context = await listener.GetContextAsync();
            }
            catch (Exception) { break; }   // Stop/Close → 退出循环

            _ = Task.Run(() => HandleContext(context), CancellationToken.None);
        }
    }

    private void HandleContext(HttpListenerContext context)
    {
        try
        {
            Interlocked.Increment(ref _hits);

            // 未认证分支（PRD 20.5.5 关键路径）：一律 302 到认证门户
            if (!IsAuthenticated)
            {
                context.Response.StatusCode = 302;
                context.Response.Headers["Location"] = PortalRedirectUrl;
                context.Response.Close();
                return;
            }

            string host = ExtractHost(context);
            string path = context.Request.Url?.AbsolutePath ?? "/";

            (int status, string? body, string contentType) = BuildResponse(host, path);

            context.Response.StatusCode = status;
            if (status == 204 || body == null)
            {
                context.Response.ContentLength64 = 0;
                context.Response.Close();
                return;
            }

            context.Response.ContentType = contentType;
            byte[] bytes = System.Text.Encoding.UTF8.GetBytes(body);
            context.Response.ContentLength64 = bytes.Length;
            context.Response.OutputStream.Write(bytes, 0, bytes.Length);
            context.Response.Close();
        }
        catch
        {
            try { context.Response.Abort(); } catch { /* 忽略 */ }
        }
    }

    /// <summary>PRD 20.5.5 响应表（一个字都不能差）。</summary>
    private static (int Status, string? Body, string ContentType) BuildResponse(string host, string path)
    {
        switch (host)
        {
            case "captive.apple.com":
                if (path.Equals("/hotspot-detect.html", StringComparison.OrdinalIgnoreCase))
                    return (200, "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>", "text/html");
                return (204, null, "");

            case "connectivitycheck.gstatic.com":
                if (path.Equals("/generate_204", StringComparison.OrdinalIgnoreCase))
                    return (204, null, "");
                return (204, null, "");

            case "connectivitycheck.platform.hicloud.com":
                if (path.Equals("/generate_204", StringComparison.OrdinalIgnoreCase))
                    return (204, null, "");
                return (204, null, "");

            case "connect.rom.miui.com":
                if (path.Equals("/generate_204", StringComparison.OrdinalIgnoreCase))
                    return (204, null, "");
                return (204, null, "");

            case "www.msftconnecttest.com":
                if (path.Equals("/connecttest.txt", StringComparison.OrdinalIgnoreCase))
                    return (200, "Microsoft Connect Test", "text/plain");
                return (204, null, "");

            case "www.msftncsi.com":
                if (path.Equals("/ncsi.txt", StringComparison.OrdinalIgnoreCase))
                    return (200, "Microsoft NCSI", "text/plain");
                return (204, null, "");

            case "ncs.nokia.com":
                return (200, "", "text/plain");   // 任意路径 → 200 空

            default:
                return (204, null, "");            // 其他 → 204 空
        }
    }

    /// <summary>从 Host 头（或 URL）提取小写主机名（去端口）。</summary>
    private static string ExtractHost(HttpListenerContext context)
    {
        string? host = context.Request.Headers["Host"];
        if (string.IsNullOrEmpty(host))
            host = context.Request.Url?.Host;
        if (string.IsNullOrEmpty(host)) return "";

        host = host!.ToLowerInvariant();
        int colon = host.IndexOf(':');
        return colon >= 0 ? host[..colon] : host;
    }

    // ------------------------------------------------------------------
    // 认证探测（每 30 s HEAD http://www.baidu.com，2 s 超时）
    // ------------------------------------------------------------------

    private async Task ProbeLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await ProbeOnceAsync();

            try { await Task.Delay(ProbeInterval, ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task ProbeOnceAsync()
    {
        try
        {
            using HttpRequestMessage request = new(HttpMethod.Head, "http://www.baidu.com");
            using CancellationTokenSource timeout = new(ProbeTimeout);
            using HttpResponseMessage response =
                await ProbeClient.SendAsync(request, timeout.Token);
            _ = response.StatusCode;   // HEAD 任意状态码均视为「可达 → 已认证」

            _authFailStreak = 0;
            IsAuthenticated = true;
        }
        catch
        {
            if (++_authFailStreak >= AuthFailStreakToReset)
                IsAuthenticated = false;
        }
    }

    private static HttpClient CreateProbeClient()
    {
        HttpClient client = new()
        {
            Timeout = Timeout.InfiniteTimeSpan,   // 单次探测超时由 CTS 控制
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
        return client;
    }
}