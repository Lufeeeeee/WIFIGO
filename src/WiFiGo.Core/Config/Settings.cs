namespace WiFiGo.Core.Config;

/// 全局配置模型（PRD 20.2.1）。所有字段都有默认值，JSON 缺字段时走默认。
public sealed class Settings
{
    public int Version { get; set; } = 1;
    public HotspotSettings Hotspot { get; set; } = new();
    public WanSettings Wan { get; set; } = new();
    public FeatureSettings Features { get; set; } = new();
    public DnsSettings Dns { get; set; } = new();
    public ShapingSettings Shaping { get; set; } = new();
    public SafetySettings Safety { get; set; } = new();
    public LoggingSettings Logging { get; set; } = new();
}

public sealed class HotspotSettings
{
    public string Ssid { get; set; } = "ChinaNet-8F3A";
    public string Passphrase { get; set; } = "WiFiGo#2026";
    public string Band { get; set; } = "5g";          // 5g | 2.4g | auto
    public int MaxClients { get; set; } = 3;
    public bool AutoRestart { get; set; } = true;
    public bool ReapplyMacOnStart { get; set; } = true;
}

public sealed class WanSettings
{
    public string InterfaceAlias { get; set; } = "";
    public bool AutoDetect { get; set; } = true;
    public bool KeepMacStable { get; set; } = true;
    public string[] PassthroughCidrs { get; set; } = ["172.24.9.106/32"];
}

public sealed class FeatureSettings
{
    public TtlFeature Ttl { get; set; } = new();
    public IpIdFeature IpId { get; set; } = new();
    public TcpTsFeature TcpTimestamp { get; set; } = new();
    public TcpOptionFeature TcpOption { get; set; } = new();
    public TcpWindowFeature TcpWindow { get; set; } = new();
    public TosFeature Tos { get; set; } = new();
    public HttpHeaderFeature HttpHeader { get; set; } = new();
    public TlsFeature Tls { get; set; } = new();
    public SniFeature Sni { get; set; } = new();
    public H2Feature H2 { get; set; } = new();
    public QuicFeature Quic { get; set; } = new();
    public PortPolicyFeature PortPolicy { get; set; } = new();
    public ProbeGuardFeature ProbeGuard { get; set; } = new();
    public Ipv6Feature Ipv6 { get; set; } = new();
}

public sealed class TtlFeature
{
    public bool Enabled { get; set; } = true;
    public byte TargetV4 { get; set; } = 128;
    public byte TargetV6 { get; set; } = 64;
    public bool RewriteInbound { get; set; } = true;
    public bool PreserveIcmpEmbedded { get; set; } = true;
}

public sealed class IpIdFeature
{
    public bool Enabled { get; set; } = true;
    public bool ZeroWhenDf { get; set; } = true;
}

public sealed class TcpTsFeature
{
    public bool Enabled { get; set; } = true;
    public int ClockHz { get; set; } = 1000;
    public bool RandomStart { get; set; } = true;
    public int MaxForwardJumpMs { get; set; } = 60000;
}

public sealed class TcpOptionFeature
{
    public bool Enabled { get; set; } = true;
    public ushort Mss { get; set; } = 1460;
    public byte WindowScale { get; set; } = 8;
    public byte[]? SynTemplate { get; set; }      // null = 用内置 20 字节模板
}

public sealed class TcpWindowFeature
{
    public bool Enabled { get; set; } = true;
    public ushort SynWindow { get; set; } = 65535;
}

public sealed class TosFeature
{
    public bool Enabled { get; set; } = true;
    public bool PreserveEf { get; set; } = true;
}

public sealed class HttpHeaderFeature
{
    public bool Enabled { get; set; } = true;
    public string UserAgent { get; set; } =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    public string AcceptLanguage { get; set; } = "zh-CN,zh;q=0.9";
    public int MaxPacketInspect { get; set; } = 1400;
}

public sealed class TlsFeature
{
    public bool Enabled { get; set; } = true;
    public string Mode { get; set; } = "whitelist";   // off | whitelist | all
    public string[] WhitelistDomains { get; set; } = [];
    public string[] PassthroughDomains { get; set; } = [];
    public int FuseThreshold { get; set; } = 3;
    public int FuseMinutes { get; set; } = 1440;
}

public sealed class SniFeature
{
    public bool Enabled { get; set; } = true;
    public bool UseDnsBlacklist { get; set; } = true;
}

public sealed class H2Feature
{
    public bool Enabled { get; set; } = false;
    public uint InitialWindowSize { get; set; } = 6291456;
    public uint MaxConcurrentStreams { get; set; } = 1000;
    public uint MaxFrameSize { get; set; } = 16384;
}

public sealed class QuicFeature
{
    public bool Enabled { get; set; } = true;
    public string Mode { get; set; } = "block";       // block | allow
}

public sealed class PortPolicyFeature
{
    public bool Enabled { get; set; } = true;
    public int[] BlockPorts { get; set; } = [5223, 5228, 5230];
    public bool BlockP2P { get; set; } = true;
    public bool BlockDot { get; set; } = true;        // 853
}

public sealed class ProbeGuardFeature
{
    public bool Enabled { get; set; } = true;
    public bool RespondIcmpEcho { get; set; } = false;
}

public sealed class Ipv6Feature
{
    public bool Enabled { get; set; } = true;
    public string Mode { get; set; } = "disable-on-lan";  // keep | disable-on-lan | disable-all
}

public sealed class DnsSettings
{
    public string Listen { get; set; } = "192.168.137.1";
    public bool ListenLoopback { get; set; } = true;
    public string[] Upstreams { get; set; } = ["223.5.5.5", "119.29.29.29"];
    public bool StripEcs { get; set; } = true;
    public ushort EdnsPayload { get; set; } = 1232;
    public int CacheSize { get; set; } = 8192;
    public int MaxQps { get; set; } = 300;
    public int MaxQpsPerDevice { get; set; } = 60;
    public string BlacklistFile { get; set; } = "config/dns-blacklist.txt";
    public int CaptivePort { get; set; } = 80;
}

public sealed class ShapingSettings
{
    public int MaxTotalSessions { get; set; } = 300;
    public int HardMaxSessions { get; set; } = 450;
    public int MaxPerDeviceSessions { get; set; } = 100;
    public int SynPerSec { get; set; } = 60;
    public int SynBurst { get; set; } = 120;
    public int PerDeviceDownKbps { get; set; } = 8192;
    public int PerDeviceUpKbps { get; set; } = 2048;
    public bool AdaptiveSessions { get; set; } = true;
}

public sealed class SafetySettings
{
    public int MaxRuntimeMinutes { get; set; } = 120;
    public int MaxTransferMb { get; set; } = 8192;
    public bool ThrottleDetect { get; set; } = true;
    public int ThrottleThresholdPercent { get; set; } = 30;
    public bool AutoRecoverOnCrash { get; set; } = true;
    public bool ConfirmBeforeExit { get; set; } = true;
    public string EmergencyHotkey { get; set; } = "Ctrl+Alt+Shift+X";
}

public sealed class LoggingSettings
{
    public string Level { get; set; } = "Info";
    public bool PersistToDisk { get; set; } = false;
    public int KeepDays { get; set; } = 14;
    public int RingCapacity { get; set; } = 5000;
}