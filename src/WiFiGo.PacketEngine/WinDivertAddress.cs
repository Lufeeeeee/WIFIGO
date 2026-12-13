using System.Runtime.InteropServices;

namespace WiFiGo.PacketEngine;

/// WinDivert 地址结构（PRD 7.3 / 20.3.2，x64 = 96 字节）。
/// 位域用 uint 承载，属性做位运算。禁止臆造字段顺序。
[StructLayout(LayoutKind.Sequential, Pack = 8, Size = 96)]
public struct WinDivertAddress
{
    public long Timestamp;       // 0
    public uint Flags1;          // 8  （Layer/Event/各标志位）
    public uint Reserved2;       // 12
    public uint IfIdx;           // 16
    public uint SubIfIdx;        // 20
    public uint DirectionFlags;  // 24
    public uint ReservedPad;     // 28 （对齐填充：PRD 7.3 C 布局 Reserved64 起于偏移 32，此处补齐至 96 字节）

    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 64)]
    public byte[] Reserved64;    // 32..95

    public WinDivertAddress()
    {
        Timestamp = 0;
        Flags1 = 0;
        Reserved2 = 0;
        IfIdx = 0;
        SubIfIdx = 0;
        DirectionFlags = 0;
        ReservedPad = 0;
        Reserved64 = new byte[64];
    }

    // ---- 位域访问器（对应 Flags1，PRD 7.3）----
    public byte Layer => (byte)(Flags1 & 0xFF);
    public byte Event => (byte)((Flags1 >> 8) & 0xFF);
    public bool Sniffed => ((Flags1 >> 16) & 1) != 0;
    public bool Outbound => ((Flags1 >> 17) & 1) != 0;
    public bool Loopback => ((Flags1 >> 18) & 1) != 0;
    public bool Impostor => ((Flags1 >> 19) & 1) != 0;
    public bool IsIPv6 => ((Flags1 >> 20) & 1) != 0;
    public bool Direction => (DirectionFlags & 1) != 0;
}