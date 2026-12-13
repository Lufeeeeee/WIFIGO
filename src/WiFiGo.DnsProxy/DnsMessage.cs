using System.Text;

namespace WiFiGo.DnsProxy;

/// <summary>
/// 最小 DNS 报文编解码（PRD 20.5.1）。
/// 只处理标准查询（Opcode==0）、单问题段；支持压缩指针安全解析（跳转计数上限，防环）。
/// 解析失败一律返回 false，由调用方原样转发，绝不抛出。
/// </summary>
public sealed class DnsMessage
{
    // 记录类型常量
    public const ushort TypeA = 1;
    public const ushort TypeCname = 5;
    public const ushort TypeSoa = 6;
    public const ushort TypeAaaa = 28;
    public const ushort TypeOpt = 41;

    // RCODE 常量
    public const byte RcodeNoError = 0;
    public const byte RcodeServerFail = 2;
    public const byte RcodeNxDomain = 3;
    public const byte RcodeRefused = 5;

    // Flags 位
    private const ushort FlagQr = 0x8000;
    private const ushort FlagOpcodeMask = 0x7800;
    private const ushort FlagRd = 0x0100;
    private const ushort FlagRa = 0x0080;
    private const ushort FlagRcodeMask = 0x000F;

    private const int MaxLabels = 128;      // 防标签炸弹
    private const int MaxNameLength = 253;  // RFC 1035 名称上限
    private const int MaxJumps = 16;        // 压缩指针跳转上限（防环）

    public ushort Id;
    public ushort Flags;                 // QR/Opcode/AA/TC/RD/RA/RCODE
    public string QName = "";
    public ushort QType, QClass;

    /// <summary>
    /// 尝试解析 DNS 查询报文。仅接受：长度足够、Opcode==0、QDCOUNT==1、
    /// 问题名可安全解析（支持压缩指针，跳转有上限）。
    /// </summary>
    /// <param name="packet">完整报文（TCP 需已去掉 2 字节长度前缀）。</param>
    /// <param name="msg">解析出的消息（失败时为 null）。</param>
    /// <param name="questionEndOffset">问题段 QNAME 结束偏移。</param>
    /// <param name="answerCount">头部 ANCOUNT 值。</param>
    public static bool TryParse(
        ReadOnlySpan<byte> packet,
        out DnsMessage msg,
        out int questionEndOffset,
        out int answerCount)
    {
        msg = null!;
        questionEndOffset = 0;
        answerCount = 0;

        if (packet.Length < 12) return false;

        var m = new DnsMessage
        {
            Id = ReadU16(packet, 0),
            Flags = ReadU16(packet, 2),
        };

        if ((m.Flags & FlagOpcodeMask) != 0) return false;   // 仅标准查询

        ushort qdCount = ReadU16(packet, 4);
        answerCount = ReadU16(packet, 6);
        if (qdCount != 1) return false;

        // PRD 20.5.1：QName 支持压缩指针（0xC0）。指针必然终止域名，
        // 因此若首字节为指针，QNAME 占 2 字节，QType/QClass 紧随其后。
        int off = 12;
        if (!TryReadName(packet, off, out string? qname, out int endOffset, allowPointers: true))
            return false;

        int nameEnd = (packet[off] & 0xC0) == 0xC0 ? off + 2 : endOffset;
        if (nameEnd + 4 > packet.Length) return false;
        m.QName = qname ?? "";
        m.QType = ReadU16(packet, nameEnd);
        m.QClass = ReadU16(packet, nameEnd + 2);
        questionEndOffset = nameEnd;

        msg = m;
        return true;
    }

    /// <summary>跳过（不构造字符串）一个域名，支持压缩指针。返回新偏移；失败返回 -1。</summary>
    public static int SkipName(ReadOnlySpan<byte> packet, int offset)
    {
        if (offset < 0 || offset >= packet.Length) return -1;
        int jumps = 0;
        int cur = offset;
        while (true)
        {
            if (cur < 0 || cur >= packet.Length) return -1;
            byte b = packet[cur];
            if ((b & 0xC0) == 0xC0)
            {
                if (cur + 1 >= packet.Length) return -1;
                if (++jumps > MaxJumps) return -1;
                cur = ((b & 0x3F) << 8) | packet[cur + 1];
                continue;
            }
            if ((b & 0xC0) != 0) return -1;   // 0x40–0xBF 保留，非法
            if (b == 0) { cur++; break; }
            if (b > 63) return -1;
            cur += 1 + b;
            if (cur > packet.Length) return -1;
        }
        return cur;
    }

    /// <summary>构造响应：单条答案 RR（名称用压缩指针 0xC00C 指回问题名）。</summary>
    /// <param name="rcode">0=NOERROR, 2=SERVFAIL, 3=NXDOMAIN, 5=REFUSED。</param>
    public static byte[] BuildResponse(DnsMessage query, ReadOnlySpan<byte> answerRdata, uint ttl, byte rcode)
    {
        ArgumentNullException.ThrowIfNull(query);

        ushort flags = (ushort)(FlagQr | FlagRa | (query.Flags & FlagRd) | rcode);

        using var ms = new MemoryStream(64);
        WriteHeader(ms, query.Id, flags, qd: 1, an: 1, ns: 0, ar: 0);
        WriteQuestion(ms, query);

        ms.WriteByte(0xC0);
        ms.WriteByte(0x0C);
        WriteU16(ms, query.QType);
        WriteU16(ms, query.QClass);
        WriteU32(ms, ttl);
        WriteU16(ms, (ushort)answerRdata.Length);
        ms.Write(answerRdata);
        return ms.ToArray();
    }

    /// <summary>
    /// 合成应答（block → 0.0.0.0；captive → 192.168.137.1）。
    /// QType==A    → A 记录（rdata = ipv4 大端 4 字节）。
    /// QType==AAAA → 空应答 NODATA（PRD 黑名单注释「AAAA 返回空」）。
    /// 其他类型     → NXDOMAIN。
    /// </summary>
    public static byte[] BuildSyntheticA(DnsMessage query, uint ipv4, uint ttl)
    {
        ArgumentNullException.ThrowIfNull(query);

        switch (query.QType)
        {
            case TypeA:
                Span<byte> rdata = stackalloc byte[4];
                rdata[0] = (byte)(ipv4 >> 24);
                rdata[1] = (byte)(ipv4 >> 16);
                rdata[2] = (byte)(ipv4 >> 8);
                rdata[3] = (byte)ipv4;
                return BuildResponse(query, rdata, ttl, RcodeNoError);
            case TypeAaaa:
                return BuildEmptyAAAA(query, ttl);
            default:
                return BuildNxDomain(query, 60);
        }
    }

    /// <summary>
    /// AAAA 空应答（NODATA）：QR=1、RCODE=0、ANCOUNT=0，仅回问题段。
    /// 偏差说明：NODATA 不携带任何 RR，PRD 签名中的 ttl 参数保留但不参与编码。
    /// </summary>
    public static byte[] BuildEmptyAAAA(DnsMessage query, uint ttl)
    {
        _ = ttl;
        return BuildRcodeResponse(query, RcodeNoError);
    }

    /// <summary>
    /// NXDOMAIN 应答，权威段带一条最小 SOA（TTL=soaTtl）。
    /// MNAME/RNAME 用本地占位域名 localhost. / ns.localhost.（合成应答不依赖外部数据）。
    /// </summary>
    public static byte[] BuildNxDomain(DnsMessage query, uint soaTtl)
    {
        ArgumentNullException.ThrowIfNull(query);

        ushort flags = (ushort)(FlagQr | (query.Flags & FlagRd) | RcodeNxDomain);

        using var ms = new MemoryStream(128);
        WriteHeader(ms, query.Id, flags, qd: 1, an: 0, ns: 1, ar: 0);
        WriteQuestion(ms, query);

        byte[] mname = EncodeName("localhost");
        byte[] rname = EncodeName("ns.localhost");
        int rdLen = mname.Length + rname.Length + 4 * 4 + 2; // 5 个 32 位字段 + minimum

        ms.WriteByte(0xC0);
        ms.WriteByte(0x0C);
        WriteU16(ms, TypeSoa);
        WriteU16(ms, 1);                   // CLASS IN
        WriteU32(ms, soaTtl);
        WriteU16(ms, (ushort)rdLen);
        ms.Write(mname);
        ms.Write(rname);
        WriteU32(ms, 1);                   // serial
        WriteU32(ms, 3600);                // refresh
        WriteU32(ms, 600);                 // retry
        WriteU32(ms, 604800);              // expire
        WriteU32(ms, soaTtl);              // minimum

        return ms.ToArray();
    }

    /// <summary>纯 RCODE 应答（无记录），用于 REFUSED / SERVFAIL / NODATA。附加辅助方法。</summary>
    public static byte[] BuildRcodeResponse(DnsMessage query, byte rcode)
    {
        ArgumentNullException.ThrowIfNull(query);
        ushort flags = (ushort)(FlagQr | (query.Flags & FlagRd) | rcode);

        using var ms = new MemoryStream(64);
        WriteHeader(ms, query.Id, flags, qd: 1, an: 0, ns: 0, ar: 0);
        WriteQuestion(ms, query);
        return ms.ToArray();
    }

    // ------------------------------------------------------------------
    // 内部工具
    // ------------------------------------------------------------------

    /// <summary>安全读取域名：边界校验 + 跳转上限 + 标签数/长度上限。失败返回 false。</summary>
    private static bool TryReadName(
        ReadOnlySpan<byte> packet,
        int startOffset,
        out string? name,
        out int endOffset,
        bool allowPointers = true)
    {
        name = null;
        endOffset = 0;
        int cur = startOffset;
        int jumps = 0;
        int labelCount = 0;
        var sb = new StringBuilder(64);

        while (true)
        {
            if (cur < 0 || cur >= packet.Length) return false;
            byte b = packet[cur];

            if ((b & 0xC0) == 0xC0)
            {
                if (!allowPointers) return false;
                if (cur + 1 >= packet.Length) return false;
                if (++jumps > MaxJumps) return false;
                int target = ((b & 0x3F) << 8) | packet[cur + 1];
                if (target < 0 || target >= packet.Length) return false;
                if (target == cur) return false;    // 自环
                cur = target;
                continue;
            }

            if ((b & 0xC0) != 0) return false;      // 0x40–0xBF 保留
            if (b == 0)
            {
                cur++;
                if (endOffset == 0) endOffset = cur;
                break;
            }

            if (b > 63) return false;
            if (++labelCount > MaxLabels) return false;

            cur++;
            if (cur + b > packet.Length) return false;
            if (sb.Length > MaxNameLength) return false;
            if (sb.Length > 0) sb.Append('.');
            // DNS 名称按 ASCII/UTF-8 直读；非 ASCII 字节原样保留（本地策略匹配用）
            sb.Append(Encoding.UTF8.GetString(packet.Slice(cur, b)));
            cur += b;
        }

        name = sb.ToString();
        endOffset = endOffset == 0 ? cur : endOffset;
        return true;
    }

    /// <summary>把点分域名编码为 DNS 线格式标签序列（含结尾 0 字节）。</summary>
    private static byte[] EncodeName(string domain)
    {
        var bytes = new List<byte>(domain.Length + 2);
        foreach (string rawLabel in domain.Split('.'))
        {
            if (rawLabel.Length == 0) continue;
            string label = rawLabel.Length > 63 ? rawLabel[..63] : rawLabel;
            byte[] labelBytes = Encoding.ASCII.GetBytes(label);
            bytes.Add((byte)labelBytes.Length);
            bytes.AddRange(labelBytes);
        }
        bytes.Add(0);
        return bytes.ToArray();
    }

    private static void WriteQuestion(MemoryStream ms, DnsMessage query)
    {
        byte[] nameBytes = EncodeName(query.QName);
        ms.Write(nameBytes);
        WriteU16(ms, query.QType);
        WriteU16(ms, query.QClass);
    }

    private static void WriteHeader(MemoryStream ms, ushort id, ushort flags, int qd, int an, int ns, int ar)
    {
        WriteU16(ms, id);
        WriteU16(ms, flags);
        WriteU16(ms, (ushort)qd);
        WriteU16(ms, (ushort)an);
        WriteU16(ms, (ushort)ns);
        WriteU16(ms, (ushort)ar);
    }

    private static ushort ReadU16(ReadOnlySpan<byte> b, int offset)
        => (ushort)((b[offset] << 8) | b[offset + 1]);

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
}