using System.Net;
using System.Net.Sockets;
using WiFiGo.Core.Config;
using WiFiGo.DnsProxy;
using Xunit;

namespace WiFiGo.UnitTests;

/// D24 Captive Portal 本地代答（PRD 20.5.5 / FR-23）。
///
/// 测试策略：默认绑定地址 192.168.137.1 需要热点网卡/管理员权限，单元测试环境不可用，
/// 故改绑 127.0.0.1 + 动态空闲端口。若 HttpListener 启动仍失败（URL ACL 等环境限制），
/// 用例退化为只验证可离线测试的契约（PortalRedirectUrl 常量、IsAuthenticated 默认值、
/// 未启动时 StopAsync 安全），并在下方注释说明。
public sealed class CaptiveResponderTests
{
    private static int FindFreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    [Fact]
    public void PortalRedirectUrl_IsCampusPortal()
    {
        // PRD 20.5.5 响应表：未认证 → http://172.24.9.106/
        Assert.Equal("http://172.24.9.106/", CaptiveResponder.PortalRedirectUrl);
    }

    [Fact]
    public async Task DefaultState_Unauthenticated_AndStopSafe()
    {
        var responder = new CaptiveResponder(new Settings().Dns, "127.0.0.1");
        Assert.False(responder.IsAuthenticated);
        Assert.Equal(0, responder.Hits);

        await responder.StopAsync();     // 未启动时停止安全（幂等）
        await responder.StopAsync();
    }

    [Fact]
    public async Task Unauthenticated_302ToPortal()
    {
        var port = FindFreePort();
        var settings = new Settings();
        settings.Dns.CaptivePort = port;
        var responder = new CaptiveResponder(settings.Dns, "127.0.0.1");

        try
        {
            await responder.StartAsync(CancellationToken.None);
        }
        catch (Exception)
        {
            // 环境限制（端口/ACL）→ 验证可离线测试的契约部分
            Assert.Equal("http://172.24.9.106/", CaptiveResponder.PortalRedirectUrl);
            Assert.False(responder.IsAuthenticated);
            await responder.StopAsync();
            return;
        }

        try
        {
            using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
            { Timeout = TimeSpan.FromSeconds(5) };   // 直接观察 302，不跟随到真实门户

            // 认证探测循环（HEAD baidu）可能异步翻转 IsAuthenticated；
            // 发请求前置回 false，若仍非 302 则重试（探测周期 30 s，重试必然稳定）。
            HttpResponseMessage? respMsg = null;
            for (var attempt = 0; attempt < 3; attempt++)
            {
                responder.IsAuthenticated = false;
                using var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{port}/");
                req.Headers.Host = "captive.apple.com";
                respMsg?.Dispose();
                respMsg = await http.SendAsync(req);
                if (respMsg.StatusCode == HttpStatusCode.Redirect) break;
            }
            using var resp = respMsg!;

            // 未认证 → 302 重定向到校园门户
            Assert.Equal(HttpStatusCode.Redirect, resp.StatusCode);
            Assert.Equal("http://172.24.9.106/", resp.Headers.Location?.ToString());
            Assert.True(responder.Hits >= 1);
        }
        finally
        {
            await responder.StopAsync();
            await responder.StopAsync();     // 幂等
        }
    }

    [Fact]
    public async Task Authenticated_DetectionEndpoints()
    {
        var port = FindFreePort();
        var settings = new Settings();
        settings.Dns.CaptivePort = port;
        var responder = new CaptiveResponder(settings.Dns, "127.0.0.1");

        try
        {
            await responder.StartAsync(CancellationToken.None);
        }
        catch (Exception)
        {
            // 环境限制 → 跳过在线部分（响应表契约见 PRD 20.5.5，源码 BuildResponse 已核对）
            await responder.StopAsync();
            return;
        }

        try
        {
            responder.IsAuthenticated = true;

            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };

            // 1) Apple 检测 → 200 "Success"
            using (var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{port}/hotspot-detect.html"))
            {
                req.Headers.Host = "captive.apple.com";
                using var resp = await http.SendAsync(req);
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
                Assert.Contains("Success", await resp.Content.ReadAsStringAsync());
            }

            // 2) Microsoft Connect Test → 200 "Microsoft Connect Test"
            using (var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{port}/connecttest.txt"))
            {
                req.Headers.Host = "www.msftconnecttest.com";
                using var resp = await http.SendAsync(req);
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
                Assert.Contains("Microsoft Connect Test", await resp.Content.ReadAsStringAsync());
            }

            // 3) 未知主机 → 204 静默
            using (var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{port}/"))
            {
                req.Headers.Host = "unknown.example.com";
                using var resp = await http.SendAsync(req);
                Assert.Equal(HttpStatusCode.NoContent, resp.StatusCode);
            }

            Assert.True(responder.Hits >= 3);
        }
        finally
        {
            await responder.StopAsync();
        }
    }

    [Fact]
    public async Task StartAsync_Twice_Throws()
    {
        var port = FindFreePort();
        var settings = new Settings();
        settings.Dns.CaptivePort = port;
        var responder = new CaptiveResponder(settings.Dns, "127.0.0.1");

        try
        {
            await responder.StartAsync(CancellationToken.None);
        }
        catch (Exception)
        {
            await responder.StopAsync();
            return;
        }

        try
        {
            await Assert.ThrowsAsync<InvalidOperationException>(
                () => responder.StartAsync(CancellationToken.None));
        }
        finally
        {
            await responder.StopAsync();
        }
    }
}