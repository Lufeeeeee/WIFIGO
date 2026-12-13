namespace WiFiGo.PacketEngine;

/// 包上下文（PRD 20.3.4，零分配复用）。每包处理前调用 Reset()。
public sealed class PacketContext
{
    public byte[] Buffer = new byte[65535];
    public int Length;
    public WinDivertAddress Addr;

    public int PayloadOffset;
    public int PayloadLength;
    public bool IsIPv4, IsIPv6, IsTcp, IsUdp, IsIcmp, IsFragment;
    public bool Modified;
    public bool Drop;
    public bool Passthrough;      // UnifiedPath：命中透传 CIDR 时跳过所有改写

    // 偏移（相对 Buffer 起点）
    public int IpOffset, IpHeaderLength, L4Offset;
    public byte Proto, Ttl;
    public ushort SrcPort, DstPort;
    public uint SrcIp, DstIp;
    public bool TcpSyn, TcpAck, TcpRst, TcpFin;

    // TLS 改写协调（SniPolicy 在 TlsHelloNormalizer 之前运行）
    public bool NoTlsRewrite;

    public void MarkModified() => Modified = true;
    public void MarkDrop() => Drop = true;
    public void MarkPassthrough() => Passthrough = true;
    public void MarkNoTlsRewrite() => NoTlsRewrite = true;

    /// 每包复用前调用，只重置标量字段（不重置 Buffer / Addr 数组）。
    public void Reset()
    {
        Length = 0;
        PayloadOffset = 0;
        PayloadLength = 0;
        IsIPv4 = IsIPv6 = IsTcp = IsUdp = IsIcmp = IsFragment = false;
        Modified = Drop = Passthrough = NoTlsRewrite = false;
        IpOffset = IpHeaderLength = L4Offset = 0;
        Proto = 0;
        Ttl = 0;
        SrcPort = DstPort = 0;
        SrcIp = DstIp = 0;
        TcpSyn = TcpAck = TcpRst = TcpFin = false;
    }
}