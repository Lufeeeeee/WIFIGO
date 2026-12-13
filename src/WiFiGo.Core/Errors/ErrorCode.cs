namespace WiFiGo.Core.Errors;

/// 错误码（PRD 18.6 权威表 + 7.6 速查，见 prd.md 1436–1462、2134–2160 行）。
/// 原则：编号唯一，语义不可变更；已发布编号（E1001/E2001/E2002/E2003/E2004）语义保持，
/// 只允许新增。E1010=非管理员（WinDivert 驱动缺失是 E3001，勿混淆）。
public enum ErrorCode
{
    // 通用
    None = 0,
    E9001 = 9001,   // 通用：未捕获异常（写崩溃日志 + 自动 recover）

    // E1xxx 环境 / 预检
    E1001 = 1001,   // Hotspot：无可用的上游 Internet 连接（已发布语义）
    E1010 = 1010,   // Preflight：非管理员权限
    E1011 = 1011,   // Preflight：WAN 网卡无 IPv4 地址
    E1012 = 1012,   // Preflight：已连网但无法访问外网（认证未完成）
    E1013 = 1013,   // Preflight：Wi-Fi 网卡不支持 AP 模式
    E1101 = 1101,   // Preflight：检测到 VPN / TUN 代理，拒绝启动
    E1102 = 1102,   // Preflight：检测到终端管控软件（EDR），拒绝启动
    E1103 = 1103,   // Preflight：检测到校园网认证客户端，拒绝启动

    // E2xxx 热点
    E2001 = 2001,   // Hotspot：系统不允许开启热点（TetheringCapability 非 Enabled）
    E2002 = 2002,   // Hotspot：Windows 返回热点操作失败（含 TetheringOperationStatus）
    E2003 = 2003,   // Hotspot：WinRT 接口调用异常（HRESULT 原样透出）
    E2004 = 2004,   // Hotspot：无法打开系统热点设置页
    E2010 = 2010,   // Hotspot：ICS / 共享服务启动失败（原 E2002 语义，已改号）
    E2101 = 2101,   // Hotspot：Wi-Fi 网卡不支持 NetworkAddress，BSSID 无法解耦

    // E3xxx PacketEngine
    E3001 = 3001,   // PacketEngine：WinDivert 驱动加载失败
    E3002 = 3002,   // PacketEngine：WinDivert 句柄打开失败（过滤语法/权限）

    // E4xxx 端口 / 资源
    E4001 = 4001,   // DnsProxy：53 端口绑定失败（被占用）
    E4002 = 4002,   // DnsProxy：80/53 端口被占用（原表重复定义，已合并）

    // E5xxx 回滚 / 快照
    E5001 = 5001,   // Rollback：备份文件缺失或损坏
    E5002 = 5002,   // 状态机：还原点快照写入失败（启动中止）

    // E6xxx 配置
    E6000 = 6000,   // Config：配置文件不存在（已生成默认）
    E6001 = 6001,   // Config：配置字段非法（已修正）/ SSID 命中禁用词
    E6002 = 6002,   // Config：配置 JSON 解析失败（已回退）

    // E7xxx 运行时
    E7001 = 7001,   // 运行时：安全阀触发
    E7002 = 7002,   // 运行时：数据面异常（fail-open）
    E7003 = 7003    // Rollback：回滚失败
}

/// 错误码 → 用户可读文案（PRD 7.6「UI 建议」列，见 prd.md 1440–1462 行）。
public static class UserFacingError
{
    public static string Text(ErrorCode code) => code switch
    {
        ErrorCode.E1001 => "E1001 · 无可用的上游 Internet 连接。请检查网线/认证。",
        ErrorCode.E1010 => "E1010 · 非管理员权限。请以管理员身份重新启动（修改网卡/DNS 需要管理员权限）。",
        ErrorCode.E1011 => "E1011 · WAN 网卡无 IPv4 地址。请检查网线/认证。",
        ErrorCode.E1012 => "E1012 · 已连网但无法访问外网（认证未完成）。请先完成校园网登录。",
        ErrorCode.E1013 => "E1013 · Wi-Fi 网卡不支持 AP 模式。请更换网卡。",
        ErrorCode.E1101 => "E1101 · 检测到 VPN / TUN 代理正在运行，与热点转发冲突。请完全退出代理后重试。",
        ErrorCode.E1102 => "E1102 · 检测到终端管控软件（EDR）。请勿在受控环境运行。",
        ErrorCode.E1103 => "E1103 · 检测到校园网认证客户端正在运行。请退出客户端后重试。",
        ErrorCode.E2001 => "E2001 · 系统不允许开启热点（能力非 Enabled）。请检查 Windows 热点设置。",
        ErrorCode.E2002 => "E2002 · Windows 返回热点操作失败。请检查 Windows 热点设置。",
        ErrorCode.E2003 => "E2003 · Windows 热点接口调用失败。请打开 Windows 设置查看热点状态（HRESULT 已记录）。",
        ErrorCode.E2004 => "E2004 · 无法打开系统热点设置页。请手动打开设置。",
        ErrorCode.E2010 => "E2010 · ICS / 共享服务启动失败。请检查服务权限。",
        ErrorCode.E2101 => "E2101 · Wi-Fi 网卡驱动不支持 NetworkAddress，已跳过 BSSID 解耦并恢复原状，其余功能不受影响。",
        ErrorCode.E3001 => "E3001 · WinDivert 驱动加载失败。请关闭安全软件后重试（或确认 native/WinDivert.dll 与 WinDivert64.sys 已就位）。",
        ErrorCode.E3002 => "E3002 · WinDivert 句柄打开失败。请检查网卡索引/过滤语法。",
        ErrorCode.E4001 => "E4001 · 53 端口绑定失败（被占用）。请提示占用进程。",
        ErrorCode.E4002 => "E4002 · 80/53 端口被占用。请列出占用进程，关闭后重试。",
        ErrorCode.E5001 => "E5001 · 备份文件缺失或损坏。请执行手动还原向导。",
        ErrorCode.E5002 => "E5002 · 还原点快照写入失败，启动中止。",
        ErrorCode.E6000 => "E6000 · 配置文件不存在，已生成默认配置。",
        ErrorCode.E6001 => "E6001 · 配置字段非法，已修正为默认值。",
        ErrorCode.E6002 => "E6002 · 配置文件解析失败，已回退默认配置。",
        ErrorCode.E7001 => "E7001 · 安全阀触发，已停止转发。",
        ErrorCode.E7002 => "E7002 · 数据面异常，已放行（fail-open）。",
        ErrorCode.E7003 => "E7003 · 网络设置回滚失败，请手动检查。",
        ErrorCode.E9001 => "E9001 · 未捕获异常。已写崩溃日志，将自动 recover。",
        _ => $"未知错误（{(int)code}）。"
    };
}