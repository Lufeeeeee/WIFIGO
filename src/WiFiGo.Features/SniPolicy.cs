using WiFiGo.Core.Config;
using WiFiGo.Core.Diagnostics;
using WiFiGo.PacketEngine;

namespace WiFiGo.Features;

/// D18：SNI 策略（PRD 20.4.9 / FR-16）。
/// 与 DNS 层同源策略：dns-blacklist.txt 的 block 项 → 丢弃该 TLS 连接；
/// allow / captive 项 → 放行并标记 NoTlsRewrite（跳过 D13 改写，避免误伤）；
/// 无 SNI（ECH）→ 放行 + 计数 sni.empty。
///
/// 实现顺序：管线中必须在 TlsHelloNormalizer 之前（10 → 11）。
/// 复用 TlsHelper 解析结果，不二次解析结构；热路径匹配零分配
/// （规则在构造/Reload 时预编译为反转标签数组，匹配为逐标签字节比较）。
public sealed class SniPolicy : IPacketStage
{
    private const int MaxLabels = 32;

    private readonly Settings _settings;
    private readonly Metrics _metrics;
    private readonly string _blacklistPath;

    private Rule[] _blockRules = [];
    private Rule[] _allowRules = [];

    private sealed class Rule
    {
        /// 域名标签反转（labels[0] = TLD），已小写化。
        public byte[][] LabelsReversed = [];
        /// 通配（*.example.com）：匹配 example.com 及其所有子域。
        public bool Wildcard;
    }

    public SniPolicy(Settings settings, Metrics metrics)
    {
        _settings = settings;
        _metrics = metrics;
        _blacklistPath = settings.Dns.BlacklistFile ?? "config/dns-blacklist.txt";
        LoadRules();
    }

    public string Name => "Sni";
    public bool Enabled => _settings.Features.Sni.Enabled;

    /// 黑名单热重载（配置变更 / 文件更新后调用）。
    public void Reload() => LoadRules();

    public bool Process(PacketContext ctx)
    {
        try
        {
            if (!ctx.Addr.Outbound) return true;
            if (!ctx.IsTcp || ctx.DstPort != 443) return true;
            if (!TlsHelper.TryLocateClientHello(ctx, out var hs, out var hsLen)) return true;

            var tls = ctx.Buffer.AsSpan(hs, hsLen);
            if (!TlsHelper.TryExtractSni(tls, out var sniOff, out var sniLen))
            {
                _metrics.Increment("sni.empty");                 // ECH / 无 SNI → 放行 + 计数
                return true;
            }
            var sni = tls.Slice(sniOff, sniLen);

            // 收集 SNI 标签（自末级向顶级，零分配）。
            Span<int> labelStart = stackalloc int[MaxLabels];
            Span<int> labelLen = stackalloc int[MaxLabels];
            var labelCount = SplitLabels(sni, labelStart, labelLen);
            if (labelCount < 0) return true;                     // 标签数超限 → 放行（不处理）

            // allow 优先于 block（PRD 20.5.3 匹配语义）。
            if (Matches(sni, labelStart, labelLen, labelCount, _allowRules))
            {
                ctx.MarkNoTlsRewrite();                          // 放行 + 跳过 D13 改写
                return true;
            }

            if (Matches(sni, labelStart, labelLen, labelCount, _blockRules))
            {
                _metrics.IncSniBlocked();
                ctx.MarkDrop();
                return false;                                    // 静默丢弃（PRD 20.4.9）
            }

            return true;
        }
        catch
        {
            return true;                                         // 异常 → 原样放行（铁律）
        }
    }

    // ---- 规则加载（冷路径，可分配）----

    private void LoadRules()
    {
        try
        {
            var path = ResolvePath(_blacklistPath);
            if (path is null) { _blockRules = []; _allowRules = []; return; }

            var block = new List<Rule>();
            var allow = new List<Rule>();
            foreach (var raw in File.ReadLines(path))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                var sp = line.IndexOf(' ');
                if (sp <= 0) continue;
                var action = line[..sp].ToLowerInvariant();
                var domain = line[(sp + 1)..].Trim().ToLowerInvariant();
                if (domain.Length == 0) continue;

                switch (action)
                {
                    case "block":
                        block.Add(BuildRule(domain));
                        break;
                    case "allow":
                        allow.Add(BuildRule(domain));
                        break;
                    case "captive":
                        // captive 域名由网关本地代答（解析到 192.168.137.1），
                        // SNI 层必须放行且不改写，否则破坏联网检测。
                        allow.Add(BuildRule(domain));
                        break;
                    // blockAAAA：A 记录正常解析，SNI 层不干预（passthrough）。
                }
            }
            _blockRules = [.. block];
            _allowRules = [.. allow];
        }
        catch
        {
            _blockRules = [];
            _allowRules = [];
        }
    }

    private static Rule BuildRule(string domain)
    {
        var parts = domain.Split('.');
        // 通配：*.example.com 匹配 example.com 及其所有子域。
        var w = parts.Length > 0 && parts[0] == "*";
        if (w) parts = parts[1..];
        if (parts.Length == 0) return new Rule();
        var labels = new byte[parts.Length][];
        for (var i = 0; i < parts.Length; i++)
            labels[i] = System.Text.Encoding.UTF8.GetBytes(parts[parts.Length - 1 - i]); // 反转
        return new Rule { LabelsReversed = labels, Wildcard = w };
    }

    private static string? ResolvePath(string configured)
    {
        if (File.Exists(configured)) return configured;
        var alt = Path.Combine(AppContext.BaseDirectory, configured);
        return File.Exists(alt) ? alt : null;
    }

    // ---- 热路径匹配（零分配）----

    /// 把 SNI 按 '.' 切分，自末级标签起存入 (start,len)。标签数超限返回 -1。
    private static int SplitLabels(ReadOnlySpan<byte> sni, Span<int> starts, Span<int> lens)
    {
        var count = 0;
        var pos = sni.Length;
        while (pos > 0)
        {
            if (count >= MaxLabels) return -1;
            var end = pos;
            var start = end;
            while (start > 0 && sni[start - 1] != (byte)'.' ) start--;
            if (start == end) return -1;                         // 空标签（如 "a..b"）
            starts[count] = start;
            lens[count] = end - start;
            count++;
            pos = start - 1;
        }
        return count;
    }

    private static bool Matches(
        ReadOnlySpan<byte> sni, Span<int> starts, Span<int> lens, int labelCount, Rule[] rules)
    {
        for (var r = 0; r < rules.Length; r++)
        {
            var rule = rules[r];
            var k = rule.LabelsReversed.Length;
            if (k == 0 || k > labelCount) continue;
            // 通配规则匹配后缀（子域任意深度）；精确规则要求标签数相等。
            if (!rule.Wildcard && k != labelCount) continue;

            var ok = true;
            for (var i = 0; i < k; i++)
            {
                // SplitLabels 与 LabelsReversed 同为「末级在前」序：starts[i] ↔ LabelsReversed[i]。
                if (!LabelEquals(sni.Slice(starts[i], lens[i]), rule.LabelsReversed[i]))
                {
                    ok = false;
                    break;
                }
            }
            if (ok) return true;
        }
        return false;
    }

    private static bool LabelEquals(ReadOnlySpan<byte> a, byte[] b)
    {
        if (a.Length != b.Length) return false;
        for (var i = 0; i < a.Length; i++)
        {
            var ca = a[i];
            var cb = b[i];
            if (ca >= (byte)'A' && ca <= (byte)'Z') ca += 32;
            if (ca != cb) return false;
        }
        return true;
    }
}
