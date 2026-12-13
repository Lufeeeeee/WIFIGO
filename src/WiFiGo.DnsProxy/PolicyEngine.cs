namespace WiFiGo.DnsProxy;

/// <summary>域名策略动作（PRD 20.5.3）。</summary>
public enum PolicyAction
{
    /// <summary>无规则命中：正常走缓存/上游。</summary>
    Passthrough,
    /// <summary>白名单：强制放行（优先于 block）。</summary>
    Allow,
    /// <summary>拦截：A→0.0.0.0 / AAAA→空 / 其他→NXDOMAIN。</summary>
    Block,
    /// <summary>联网检测代答：A→192.168.137.1。</summary>
    Captive,
    /// <summary>仅 AAAA 返回空，A 正常解析。</summary>
    BlockAaaa,
}

/// <summary>
/// 策略引擎（PRD 20.5.3）：解析 dns-blacklist.txt，最长后缀匹配，allow 优先于 block。
/// 规则按域名反转存储（courier.push.apple.com → com.apple.push.courier），
/// 查询名逐级截断查表，O(标签数)。通配 *.example.com 匹配 example.com 及其所有子域。
/// 线程安全：Load 后只读；Load 与 Resolve 之间用锁互斥。
/// </summary>
public sealed class PolicyEngine
{
    // 反转域名 → 动作（精确规则）
    private readonly Dictionary<string, PolicyAction> _exact = new(StringComparer.Ordinal);
    // 反转域名 → 动作（通配规则 *.x.com 去掉 "*." 后反转）
    private readonly Dictionary<string, PolicyAction> _wildcard = new(StringComparer.Ordinal);
    private readonly object _lock = new();
    private volatile bool _loaded;

    /// <summary>已加载规则数（诊断用）。</summary>
    public int RuleCount { get { lock (_lock) return _exact.Count + _wildcard.Count; } }

    /// <summary>
    /// 加载黑名单文件。每行格式：`&lt;action&gt; &lt;domain&gt;`，action ∈ {block, allow, captive, blockAAAA}，
    /// `#` 开头为注释，空行跳过。文件不存在时静默跳过（全 Passthrough）。
    /// 重复调用 → 重新加载（原子替换内部表）。
    /// </summary>
    public void Load(string blacklistPath)
    {
        var exact = new Dictionary<string, PolicyAction>(StringComparer.Ordinal);
        var wildcard = new Dictionary<string, PolicyAction>(StringComparer.Ordinal);

        if (!string.IsNullOrEmpty(blacklistPath) && File.Exists(blacklistPath))
        {
            foreach (string rawLine in File.ReadLines(blacklistPath))
            {
                string line = rawLine.Trim();
                if (line.Length == 0 || line[0] == '#') continue;

                // 分割为 action + domain（空白分隔）
                string[] parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) continue;

                PolicyAction action = parts[0].ToLowerInvariant() switch
                {
                    "block" => PolicyAction.Block,
                    "allow" => PolicyAction.Allow,
                    "captive" => PolicyAction.Captive,
                    "blockaaaa" => PolicyAction.BlockAaaa,
                    _ => PolicyAction.Passthrough,   // 未知动作 → 忽略该行
                };
                if (action == PolicyAction.Passthrough) continue;

                string domain = NormalizeDomain(parts[1]);
                if (domain.Length == 0) continue;

                if (domain.StartsWith("*.", StringComparison.Ordinal))
                {
                    string bare = domain[2..];
                    if (bare.Length == 0) continue;
                    wildcard[Reverse(bare)] = action;
                }
                else
                {
                    exact[Reverse(domain)] = action;
                }
            }
        }

        lock (_lock)
        {
            _exact.Clear();
            foreach (var kv in exact) _exact[kv.Key] = kv.Value;
            _wildcard.Clear();
            foreach (var kv in wildcard) _wildcard[kv.Key] = kv.Value;
            _loaded = true;
        }
    }

    /// <summary>
    /// 解析查询名 → 策略动作。规则：
    /// 1) 域名归一化（小写、去尾点、去空白）；
    /// 2) 反转后逐级截断（最长后缀）查表，后匹配（更长后缀）覆盖先匹配；
    /// 3) 任意层级命中 Allow → 直接返回 Allow（allow 优先于 block）。
    /// 无命中 → Passthrough。
    /// </summary>
    public PolicyAction Resolve(string name)
    {
        string domain = NormalizeDomain(name);
        if (domain.Length == 0) return PolicyAction.Passthrough;

        string[] labels = domain.Split('.');
        int n = labels.Length;

        // 反转：rev[0] = TLD 侧
        string[] rev = new string[n];
        for (int i = 0; i < n; i++) rev[i] = labels[n - 1 - i];

        PolicyAction longest = PolicyAction.Passthrough;
        bool allowHit = false;

        lock (_lock)
        {
            if (!_loaded) return PolicyAction.Passthrough;

            // 逐级截断：key = 反转前 k 个标签 = 原域名长度 k 的后缀
            var sb = new System.Text.StringBuilder(64);
            for (int k = 1; k <= n; k++)
            {
                if (k > 1) sb.Append('.');
                sb.Append(rev[k - 1]);
                string key = sb.ToString();

                if (_exact.TryGetValue(key, out PolicyAction exactAction))
                {
                    longest = exactAction;
                    if (exactAction == PolicyAction.Allow) allowHit = true;
                }

                // 通配规则：*.example.com 存为 com.example，
                // 匹配「以 example.com 结尾或等于 example.com」的所有名字，
                // 即当前截断 key 以某通配规则键为前缀（按标签边界）。
                if (_wildcard.Count > 0)
                {
                    for (int j = 1; j <= k; j++)
                    {
                        string prefix = j == k ? key : JoinFirst(rev, j);
                        if (_wildcard.TryGetValue(prefix, out PolicyAction wildAction))
                        {
                            longest = wildAction;
                            if (wildAction == PolicyAction.Allow) allowHit = true;
                        }
                    }
                }
            }
        }

        return allowHit ? PolicyAction.Allow : longest;
    }

    /// <summary>归一化：小写、去空白、去尾点。</summary>
    private static string NormalizeDomain(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "";
        string s = name.Trim().ToLowerInvariant();
        while (s.Length > 0 && s[^1] == '.') s = s[..^1];
        return s;
    }

    /// <summary>域名反转（点分 → 反转点分）：courier.push.apple.com → com.apple.push.courier。</summary>
    private static string Reverse(string domain)
    {
        string[] labels = domain.Split('.');
        return string.Join('.', labels.Reverse());
    }

    /// <summary>拼接反转标签数组的前 count 个（点分）。</summary>
    private static string JoinFirst(string[] labels, int count)
    {
        var sb = new System.Text.StringBuilder(64);
        for (int i = 0; i < count; i++)
        {
            if (i > 0) sb.Append('.');
            sb.Append(labels[i]);
        }
        return sb.ToString();
    }
}