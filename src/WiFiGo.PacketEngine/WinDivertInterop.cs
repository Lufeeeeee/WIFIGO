using System.Runtime.InteropServices;

namespace WiFiGo.PacketEngine;

/// WinDivert 2.2.x P/Invoke（PRD 20.3.1）。
/// 注：WinDivertAddress 含 ByValArray 字段，LibraryImport 源生成器不支持其封送（SYSLIB1051），
/// 故含 ref WinDivertAddress 的函数改用 DllImport（运行时封送，支持 ByValArray）。
internal static class WinDivertInterop
{
    private const string Dll = "WinDivert.dll";

    public const int LAYER_NETWORK = 0;
    public const int LAYER_FLOW = 1;
    public const int LAYER_SOCKET = 2;
    public const int LAYER_REFLECT = 3;

    public const ulong FLAG_SNIFF = 0x0001;
    public const ulong FLAG_DROP = 0x0002;

    public const int PARAM_QUEUE_LEN = 1;
    public const int PARAM_QUEUE_TIME = 2;
    public const int PARAM_QUEUE_SIZE = 3;

    public const int SHUTDOWN_READ = 0;
    public const int SHUTDOWN_WRITE = 1;
    public const int SHUTDOWN_BOTH = 2;

    public static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);

    [DllImport(Dll, SetLastError = true)]
    public static extern IntPtr WinDivertOpen(
        [MarshalAs(UnmanagedType.LPStr)] string filter, int layer, short priority, ulong flags);

    [DllImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertRecv(
        IntPtr handle, byte[] packet, uint packetLen, out uint recvLen, ref WinDivertAddress addr);

    [DllImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertSend(
        IntPtr handle, byte[] packet, uint packetLen, out uint sendLen, ref WinDivertAddress addr);

    [DllImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertSetParam(IntPtr handle, int param, ulong value);

    [DllImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertShutdown(IntPtr handle, int how);

    [DllImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertClose(IntPtr handle);

    [DllImport(Dll, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WinDivertHelperCalcChecksums(
        byte[] packet, uint packetLen, ref WinDivertAddress addr, ulong flags);
}

/// WinDivert 句柄（SafeHandle，PRD 20.3.1）。0 与 -1 均视为无效。
internal sealed class WinDivertHandle : SafeHandle
{
    private static readonly IntPtr InvalidHandle = new(-1);

    public WinDivertHandle() : base(IntPtr.Zero, ownsHandle: true) { }

    /// 用已打开的原始句柄接管（WinDivertOpen 成功后移交所有权）。
    public WinDivertHandle(IntPtr preexistingHandle) : base(preexistingHandle, ownsHandle: true) { }

    public override bool IsInvalid => handle == IntPtr.Zero || handle == InvalidHandle;

    protected override bool ReleaseHandle() => WinDivertInterop.WinDivertClose(handle);
}

/// 数据面异常（驱动缺失 / 打开失败）。
public sealed class WinDivertUnavailableException : Exception
{
    public WinDivertUnavailableException(string message) : base(message) { }
}