namespace WiFiGo.Probe;

/// 画像自检单项结果（PRD 20.7.1）。
public sealed record CheckItem(string Id, string Name, bool Passed, string Detail);

/// 画像自检报告（PRD 20.7.1）。Score 为 0~100 加权分。
public sealed record PictureReport(int Score, IReadOnlyList<CheckItem> Items);

/// 画像自检（PRD 20.7.1）：评估当前网络画像被网关检测的风险。
///
/// 数据来源为各探测/归一化阶段回写的特征采样（Record* API）：
/// 特征探测包由 ProbeGuard / 归一化模块在数据面旁路调用 Record* 采样，
/// Run() 汇总评分。线程安全：Record* 与 Run 共用一把锁。
///
/// 评分规则（PRD 20.7.1）：
/// - 各项按 ScoreWeights.CheckItems 权重加权和（合计 100）；
/// - 任一硬项（A1/A6/A8）失败 → Score = min(Score, 59)，UI 标红；
/// - 采样不足（0 条）的项默认判过并在 Detail 标注样本数（避免冷启动全红）。
public sealed class PictureCheck
{
    private const int TtlSamples = 200;
    private const int IpidSamples = 200;
    private const int TsSamples = 20;
    private const int SynSamples = 20;
    private const int SynOptionMaxLen = 40;
    private const int UaSamples = 200;
    private const int DnsSamples = 1000;
    private const int Ja3Samples = 20;

    private readonly object _sync = new();

    // A1 TTL 环
    private readonly byte[] _ttlRing = new byte[TtlSamples];
    private int _ttlCount;
    private int _ttlHead;

    // A2 IPID 环（DF=1 包）
    private readonly ushort[] _ipidRing = new ushort[IpidSamples];
    private int _ipidCount;
    private int _ipidHead;

    // A3 TS 斜率环（每连接拟合斜率）
    private readonly double[] _tsRing = new double[TsSamples];
    private int _tsCount;
    private int _tsHead;

    // A4 SYN 选项环
    private readonly byte[,] _synRing = new byte[SynSamples, SynOptionMaxLen];
    private readonly int[] _synLens = new int[SynSamples];
    private int _synCount;
    private int _synHead;
    private byte[]? _synTemplate;

    // A5 UA 环
    private readonly string?[] _uaRing = new string?[UaSamples];
    private int _uaCount;
    private int _uaHead;

    // A6 DNS 黑名单外发环（true = 黑名单域名被转发到上游）
    private readonly bool[] _dnsRing = new bool[DnsSamples];
    private int _dnsCount;
    private int _dnsHead;

    // A7 会话数（外部注入实时值）
    private int _sessionCurrent = -1;
    private int _sessionLimit = -1;

    // A8 LAN 侧 IPv6 暴露（外部注入）
    private bool _lanHasIpv6 = true;
    private bool _ipv6Known;

    // A11 JA3 环
    private readonly string?[] _ja3Ring = new string?[Ja3Samples];
    private int _ja3Count;
    private int _ja3Head;

    // ---- 采样回写 API（数据面/探测模块调用）----

    /// A1：记录出站包 TTL。
    public void RecordTtl(byte ttl)
    {
        lock (_sync)
        {
            _ttlRing[_ttlHead] = ttl;
            _ttlHead = (_ttlHead + 1) % TtlSamples;
            if (_ttlCount < TtlSamples) _ttlCount++;
        }
    }

    /// A2：记录 DF=1 包的 IPID。
    public void RecordIpidDf(ushort ipid)
    {
        lock (_sync)
        {
            _ipidRing[_ipidHead] = ipid;
            _ipidHead = (_ipidHead + 1) % IpidSamples;
            if (_ipidCount < IpidSamples) _ipidCount++;
        }
    }

    /// A3：记录一条连接的 TSval/t 拟合斜率（ppm）。
    public void RecordTsSlope(double slope)
    {
        lock (_sync)
        {
            _tsRing[_tsHead] = slope;
            _tsHead = (_tsHead + 1) % TsSamples;
            if (_tsCount < TsSamples) _tsCount++;
        }
    }

    /// A4：记录一个 SYN 的选项字节序列。
    public void RecordSynOptions(ReadOnlySpan<byte> options)
    {
        lock (_sync)
        {
            var len = Math.Min(options.Length, SynOptionMaxLen);
            for (int i = 0; i < len; i++) _synRing[_synHead, i] = options[i];
            _synLens[_synHead] = len;
            _synHead = (_synHead + 1) % SynSamples;
            if (_synCount < SynSamples) _synCount++;
        }
    }

    /// A4：设定 SYN 选项模板（不设定则用最早采样为模板）。
    public void SetSynTemplate(byte[] template)
    {
        lock (_sync) _synTemplate = template;
    }

    /// A5：记录明文 HTTP User-Agent。
    public void RecordUserAgent(string ua)
    {
        lock (_sync)
        {
            _uaRing[_uaHead] = ua;
            _uaHead = (_uaHead + 1) % UaSamples;
            if (_uaCount < UaSamples) _uaCount++;
        }
    }

    /// A6：记录一条 DNS 查询是否将黑名单域名转发到了上游。
    public void RecordDnsUpstreamBlacklist(bool forwardedToUpstream)
    {
        lock (_sync)
        {
            _dnsRing[_dnsHead] = forwardedToUpstream;
            _dnsHead = (_dnsHead + 1) % DnsSamples;
            if (_dnsCount < DnsSamples) _dnsCount++;
        }
    }

    /// A7：注入实时会话数与上限。
    public void SetSessionCount(int current, int limit)
    {
        lock (_sync) { _sessionCurrent = current; _sessionLimit = limit; }
    }

    /// A8：注入 LAN 侧 IPv6 暴露状态。
    public void SetIpv6Exposure(bool lanHasIpv6)
    {
        lock (_sync) { _lanHasIpv6 = lanHasIpv6; _ipv6Known = true; }
    }

    /// A11：记录一个 ClientHello 的 JA3。
    public void RecordJa3(string ja3)
    {
        lock (_sync)
        {
            _ja3Ring[_ja3Head] = ja3;
            _ja3Head = (_ja3Head + 1) % Ja3Samples;
            if (_ja3Count < Ja3Samples) _ja3Count++;
        }
    }

    // ---- 汇总评分 ----

    public PictureReport Run()
    {
        lock (_sync)
        {
            var items = new List<CheckItem>(9);

            items.Add(CheckA1());
            items.Add(CheckA2());
            items.Add(CheckA3());
            items.Add(CheckA4());
            items.Add(CheckA5());
            items.Add(CheckA6());
            items.Add(CheckA7());
            items.Add(CheckA8());
            items.Add(CheckA11());

            int score = 0;
            bool hardFailed = false;
            foreach (var item in items)
            {
                var w = ScoreWeights.GetItemWeight(item.Id);
                if (item.Passed) score += (int)w;
                else if (IsHard(item.Id)) hardFailed = true;
            }
            if (hardFailed) score = Math.Min(score, 59);

            return new PictureReport(score, items);
        }
    }

    private static bool IsHard(string id) => id is "A1" or "A6" or "A8";

    private CheckItem CheckA1()
    {
        if (_ttlCount == 0)
            return new("A1", "TTL 唯一", true, "采样不足 (0/200)，默认通过");

        // 环形缓冲去重计数
        var distinct = new HashSet<byte>();
        for (int i = 0; i < _ttlCount; i++) distinct.Add(_ttlRing[i]);

        var passed = distinct.Count == 1;
        return new("A1", "TTL 唯一", passed,
            passed
                ? $"TTL 唯一（{_ttlCount} 样本，值={_ttlRing[0]}）"
                : $"出现 {distinct.Count} 种 TTL（{_ttlCount} 样本）");
    }

    private CheckItem CheckA2()
    {
        if (_ipidCount == 0)
            return new("A2", "IPID 零化", true, "采样不足 (0/200)，默认通过");

        int nonzero = 0;
        for (int i = 0; i < _ipidCount; i++)
            if (_ipidRing[i] != 0) nonzero++;

        var passed = nonzero == 0;
        return new("A2", "IPID 零化", passed,
            passed
                ? $"DF 包 IPID 全 0（{_ipidCount} 样本）"
                : $"{nonzero}/{_ipidCount} 个 DF 包 IPID 非 0");
    }

    private CheckItem CheckA3()
    {
        if (_tsCount < 2)
            return new("A3", "TS 斜率", true, $"采样不足 ({_tsCount}/20)，默认通过");

        double sum = 0;
        for (int i = 0; i < _tsCount; i++) sum += _tsRing[i];
        var mean = sum / _tsCount;

        if (Math.Abs(mean) < 1e-9)
            return new("A3", "TS 斜率", false, "斜率均值≈0，无法计算方差");

        double varSum = 0;
        for (int i = 0; i < _tsCount; i++)
        {
            var d = _tsRing[i] - mean;
            varSum += d * d;
        }
        var std = Math.Sqrt(varSum / _tsCount);
        var relVar = std / Math.Abs(mean);           // 变异系数
        var passed = relVar < 0.01;                  // 方差 < 1%

        return new("A3", "TS 斜率", passed,
            $"斜率均值={mean:F3}，相对方差={relVar:P2}（阈值 1%）");
    }

    private CheckItem CheckA4()
    {
        if (_synCount == 0)
            return new("A4", "SYN 选项", true, "采样不足 (0/20)，默认通过");

        // 模板：注入模板优先，否则取环中最早一条
        byte[] template;
        int templateLen;
        if (_synTemplate != null && _synTemplate.Length > 0)
        {
            template = _synTemplate;
            templateLen = Math.Min(template.Length, SynOptionMaxLen);
        }
        else
        {
            // 最早一条 = (head - count + capacity) % capacity
            var first = (_synHead - _synCount + SynSamples) % SynSamples;
            templateLen = _synLens[first];
            template = new byte[SynOptionMaxLen];
            for (int i = 0; i < templateLen; i++) template[i] = _synRing[first, i];
        }

        int mismatch = 0;
        for (int i = 0; i < _synCount; i++)
        {
            if (_synLens[i] != templateLen) { mismatch++; continue; }
            bool eq = true;
            for (int j = 0; j < templateLen; j++)
                if (_synRing[i, j] != template[j]) { eq = false; break; }
            if (!eq) mismatch++;
        }

        var passed = mismatch == 0;
        return new("A4", "SYN 选项", passed,
            passed
                ? $"SYN 选项 100% 匹配模板（{_synCount} 样本）"
                : $"{mismatch}/{_synCount} 个 SYN 选项偏离模板");
    }

    private CheckItem CheckA5()
    {
        if (_uaCount == 0)
            return new("A5", "UA 唯一", true, "采样不足 (0/200)，默认通过");

        var distinct = new HashSet<string>();
        for (int i = 0; i < _uaCount; i++)
        {
            var ua = _uaRing[i];
            if (ua != null) distinct.Add(ua);
        }

        var passed = distinct.Count <= 1;
        return new("A5", "UA 唯一", passed,
            passed
                ? $"UA 唯一（{_uaCount} 样本）"
                : $"出现 {distinct.Count} 种 UA（{_uaCount} 样本）");
    }

    private CheckItem CheckA6()
    {
        if (_dnsCount == 0)
            return new("A6", "DNS 黑名单零外发", true, "采样不足 (0/1000)，默认通过");

        int hits = 0;
        for (int i = 0; i < _dnsCount; i++)
            if (_dnsRing[i]) hits++;

        var passed = hits == 0;
        return new("A6", "DNS 黑名单零外发", passed,
            passed
                ? $"黑名单域名上游 0 次（{_dnsCount} 查询）"
                : $"黑名单域名外发上游 {hits} 次（{_dnsCount} 查询）");
    }

    private CheckItem CheckA7()
    {
        if (_sessionLimit <= 0 || _sessionCurrent < 0)
            return new("A7", "会话数", true, "未注入实时会话数，默认通过");

        var passed = _sessionCurrent <= _sessionLimit;
        return new("A7", "会话数", passed,
            $"当前 {_sessionCurrent} / 上限 {_sessionLimit}");
    }

    private CheckItem CheckA8()
    {
        if (!_ipv6Known)
            return new("A8", "IPv6 无暴露", true, "未注入 IPv6 状态，默认通过");

        var passed = !_lanHasIpv6;
        return new("A8", "IPv6 无暴露", passed,
            passed ? "LAN 侧无 IPv6" : "LAN 侧存在 IPv6 暴露");
    }

    private CheckItem CheckA11()
    {
        if (_ja3Count == 0)
            return new("A11", "JA3 一致", true, "采样不足 (0/20)，默认通过");

        var distinct = new HashSet<string>();
        for (int i = 0; i < _ja3Count; i++)
        {
            var j = _ja3Ring[i];
            if (j != null) distinct.Add(j);
        }

        var passed = distinct.Count <= 1;
        return new("A11", "JA3 一致", passed,
            passed
                ? $"JA3 唯一（{_ja3Count} 样本）"
                : $"出现 {distinct.Count} 种 JA3（{_ja3Count} 样本）");
    }
}