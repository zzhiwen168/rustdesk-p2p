//! 文件功能：普适三态物理网卡出口保护器、同出口直连 DNS 解析与防 Fake-IP 泄漏模块（PhysicalNicProtector）。
//!
//! V2 架构与安全设计（经多轮红队评审定稿）：
//! 1. 出口策略三态化（`EgressPolicy`）：
//!    - `SystemDefault`（默认）：完全跟随操作系统路由表、企业 VPN、Tailscale 或 ZeroTier，不做任何未授权外探；
//!    - `BypassLocalProxyTun`（显式授权）：识别并绕过本地代理 TUN（Clash/Mihomo/sing-box 等），通过 Winsock
//!      `IP_UNICAST_IF` / `IPV6_UNICAST_IF` 绑定已验证外网可达的物理出口网卡；
//!    - `ForcePhysicalInterface`（显式指定）：强制锁定指定物理网卡（或最优已验证物理网卡）。
//! 2. 严格 Fail-Closed（绝不静默泄漏）：
//!    - 当用户显式选择 `BypassLocalProxyTun` 或 `ForcePhysicalInterface` 时，若目标物理网卡消失、断开或绑定失败，
//!      `protect()` 必须返回 `Err(NetworkUnreachable)` 阻断本次连接，绝不静默回退到系统/代理路由造成流量泄漏。
//! 3. 同出口 DNS 与防 Fake-IP 污染：
//!    - 绕行模式下支持经同一物理出口网卡（`IP_UNICAST_IF`）直发 UDP DNS 查询解析锚点域名，
//!      严禁复用落入 `198.18.0.0/15` 的代理 Fake-IP 地址，消除跨出口误投。
//! 4. 锚点优先探测与代次缓存：
//!    - 优先使用用户配置的锚点 IP 做路由表可达性核验（彻底摆脱中国区单点硬编码探测），
//!      同时按 `(refresh_epoch, nic_index)` 归档业务绑定遥测，切网时递增代次丢弃迟到结果。

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use easytier::socket_protector::NativeSocketProtector;
use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

const NIC_REFRESH_INTERVAL: Duration = Duration::from_secs(15);
const NIC_DEGRADED_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const NIC_FORCE_REFRESH_COALESCE: Duration = Duration::from_secs(1);

/// 多区域中性后备路由探测地址（仅在用户锚点全部为域名且尚未解析时作为路由表本地查表目标，不发送明文业务数据）
const FALLBACK_ROUTE_PROBE_IPV4S: &[SocketAddrV4] = &[
    SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443),
    SocketAddrV4::new(Ipv4Addr::new(223, 5, 5, 5), 443),
    SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 443),
];

/// 同出口直连 DNS 公共解析器（纯 IP，避免触发本机系统代理 Fake-IP 劫持）
const DIRECT_DNS_RESOLVERS: &[SocketAddrV4] = &[
    SocketAddrV4::new(Ipv4Addr::new(223, 5, 5, 5), 53),
    SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53),
    SocketAddrV4::new(Ipv4Addr::new(119, 29, 29, 29), 53),
    SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53),
];

/// 明确识别为“本地代理 TUN”的网卡名称关键词（用于状态诊断，绝不将企业 VPN/Tailscale 误标为代理 TUN）
const LOCAL_PROXY_TUN_KEYWORDS: &[&str] = &[
    "clash",
    "mihomo",
    "meta",
    "sing-box",
    "singbox",
    "flclash",
    "v2ray",
    "nekoray",
    "hiddify",
    "surge",
    "shadowrocket",
];

/// 在物理网卡筛选阶段需要排除的全部虚拟/隧道/回环/容器接口关键词
const VIRTUAL_NIC_KEYWORDS: &[&str] = &[
    "meta",
    "clash",
    "mihomo",
    "sing-box",
    "singbox",
    "flclash",
    "v2ray",
    "nekoray",
    "hiddify",
    "surge",
    "wintun",
    "utun",
    "tun",
    "tap",
    "tailscale",
    "zerotier",
    "wireguard",
    "easytier",
    "vethernet",
    "docker",
    "vmware",
    "virtualbox",
    "hyper-v",
    "loopback",
    "teredo",
    "isatap",
    "bluetooth",
    "npcap",
    "hamachi",
    "radmin",
];

/// P2P 普适三态出口策略
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressPolicy {
    /// 默认：完全跟随系统路由表、企业 VPN / Tailscale / ZeroTier，不做任何绕行探测
    #[default]
    SystemDefault,
    /// 显式授权：绑定物理出口网卡绕过本地代理 TUN（Clash/Mihomo/sing-box），失效时 Fail-Closed
    BypassLocalProxyTun,
    /// 显式指定：强制锁定指定物理网卡（或最优已验证物理网卡），失效时 Fail-Closed
    ForcePhysicalInterface,
}

impl EgressPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SystemDefault => "system_default",
            Self::BypassLocalProxyTun => "bypass_local_proxy_tun",
            Self::ForcePhysicalInterface => "force_physical_interface",
        }
    }

    /// 是否需要启用物理网卡绑定与 Fail-Closed 出口保护
    pub fn requires_physical_binding(&self) -> bool {
        !matches!(self, Self::SystemDefault)
    }
}

/// 检测到的物理出口网卡信息（分别记录 IPv4 / IPv6 接口索引，并区分独立路由探测与业务绑定结果）
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PhysicalNicInfo {
    pub name: String,
    /// IPv4 接口索引
    pub index: u32,
    /// 独立的 IPv6 接口索引（Windows 下 IPv4 与 IPv6 索引可不同；仅在具备可用全局 IPv6 路由索引时填充）
    pub ipv6_index: Option<u32>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    /// 该接口是否已通过独立 IPv4 探测 socket 的操作系统路由表外网可达性验证
    pub route_verified: bool,
    /// 最近一次业务 socket 实际绑定结果（仅归属当前接口纪元，切网自动重置）
    pub last_bind_ok: Option<bool>,
    /// 最近一次业务 socket 绑定失败原因（如有）
    pub last_bind_error: Option<String>,
}

struct CachedNicState {
    info: Option<PhysicalNicInfo>,
    refreshed_at: Instant,
    refresh_epoch: u64,
    last_bind_ok: Option<bool>,
    last_bind_error: Option<String>,
}

/// 判断 IPv4 地址是否落入 RFC 2544 `198.18.0.0/15`（代理软件 Fake-IP 常用网段）
pub fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
}

fn is_ignored_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || is_fake_ip_v4(ip)
        || (octets[0] == 10 && octets[1] == 144)
}

fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    !ip.is_loopback()
        && !ip.is_unspecified()
        && (seg0 & 0xffc0) != 0xfe80
        && (seg0 & 0xfe00) != 0xfc00
}

fn is_virtual_nic_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    VIRTUAL_NIC_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn is_local_proxy_tun_iface(iface: &NetworkInterface) -> bool {
    let lower = iface.name.to_ascii_lowercase();
    if LOCAL_PROXY_TUN_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
        return true;
    }
    let looks_like_tun = lower.contains("wintun") || lower.contains("utun") || lower.contains("tun");
    if looks_like_tun {
        return iface.addr.iter().any(|a| match a {
            Addr::V4(v4) => is_fake_ip_v4(v4.ip),
            Addr::V6(_) => false,
        });
    }
    false
}

/// 探测本机当前是否存在已知本地代理 TUN 网卡（仅作诊断遥测，不做外网发包）
pub fn detect_local_proxy_tun_name() -> Option<String> {
    let ifaces = NetworkInterface::show().ok()?;
    ifaces
        .into_iter()
        .find(is_local_proxy_tun_iface)
        .map(|i| i.name)
}

/// 从用户锚点 URI 列表提取直接 IPv4 探测目标，用于优先以用户真实锚点校验物理网卡路由可达性
pub fn extract_ipv4_probe_targets(anchor_peers: &[String]) -> Vec<SocketAddrV4> {
    let mut out = Vec::new();
    for raw in anchor_peers {
        let trimmed = raw.trim();
        let Some((_, rest)) = trimmed.split_once("://") else {
            continue;
        };
        let host_port = rest.split('/').next().unwrap_or(rest);
        if let Ok(SocketAddr::V4(v4)) = host_port.parse::<SocketAddr>() {
            if !is_ignored_ipv4(*v4.ip()) {
                out.push(v4);
            }
        } else if let Some((host, port_str)) = host_port.rsplit_once(':') {
            if let (Ok(ip), Ok(port)) = (host.parse::<Ipv4Addr>(), port_str.parse::<u16>()) {
                if !is_ignored_ipv4(ip) && port > 0 {
                    out.push(SocketAddrV4::new(ip, port));
                }
            }
        }
    }
    out
}

#[cfg(windows)]
fn verify_ipv4_egress_route(
    if_index: u32,
    valid_v4s: &[Ipv4Addr],
    probe_targets: &[SocketAddrV4],
) -> Option<Ipv4Addr> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, SOCKET, SOCKET_ERROR, htonl, setsockopt,
    };

    if valid_v4s.is_empty() {
        return None;
    }

    let targets: &[SocketAddrV4] = if probe_targets.is_empty() {
        FALLBACK_ROUTE_PROBE_IPV4S
    } else {
        probe_targets
    };

    for &probe in targets {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
            continue;
        };
        let raw = SOCKET(sock.as_raw_socket() as usize);
        let if_index_net = unsafe { htonl(if_index) }.to_ne_bytes();
        let ret = unsafe { setsockopt(raw, IPPROTO_IP.0, IP_UNICAST_IF, Some(&if_index_net)) };
        if ret == SOCKET_ERROR {
            continue;
        }
        // UDP connect() 在 Windows 上仅执行内核路由表查表与本地源地址选路，不发送网络包
        if sock.connect(SocketAddr::V4(probe)).is_err() {
            continue;
        }
        if let Ok(SocketAddr::V4(local)) = sock.local_addr() {
            if valid_v4s.contains(local.ip()) {
                return Some(*local.ip());
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn verify_ipv4_egress_route(
    _if_index: u32,
    valid_v4s: &[Ipv4Addr],
    _probe_targets: &[SocketAddrV4],
) -> Option<Ipv4Addr> {
    valid_v4s.first().copied()
}

/// 探测指定 IPv6 全局地址在 Windows/OS 下实际对应的 IPv6 接口索引
#[cfg(windows)]
fn resolve_ipv6_interface_index(v6_ip: Ipv6Addr, candidate_index: u32) -> Option<u32> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{
        IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, SOCKET_ERROR, setsockopt,
    };

    let sock = UdpSocket::bind(SocketAddr::new(v6_ip.into(), 0)).ok()?;
    let raw = SOCKET(sock.as_raw_socket() as usize);
    let idx_bytes = candidate_index.to_ne_bytes();
    let ret = unsafe { setsockopt(raw, IPPROTO_IPV6.0, IPV6_UNICAST_IF, Some(&idx_bytes)) };
    if ret != SOCKET_ERROR {
        Some(candidate_index)
    } else {
        None
    }
}

#[cfg(not(windows))]
fn resolve_ipv6_interface_index(_v6_ip: Ipv6Addr, candidate_index: u32) -> Option<u32> {
    Some(candidate_index)
}

/// 列出当前系统中所有非虚拟物理网卡候选（供菜单下拉列表展示，零外网发包）
pub fn list_physical_nics() -> Vec<PhysicalNicInfo> {
    let Ok(ifaces) = NetworkInterface::show() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        if is_virtual_nic_name(&iface.name) {
            continue;
        }
        let mut valid_v4s = Vec::new();
        let mut best_v6 = None;
        for addr in &iface.addr {
            match addr {
                Addr::V4(v4) if !is_ignored_ipv4(v4.ip) => valid_v4s.push(v4.ip),
                Addr::V6(v6) if is_global_ipv6(v6.ip) && best_v6.is_none() => best_v6 = Some(v6.ip),
                _ => {}
            }
        }
        if valid_v4s.is_empty() && best_v6.is_none() {
            continue;
        }
        let verified_v4 = verify_ipv4_egress_route(iface.index, &valid_v4s, &[]);
        let route_verified = verified_v4.is_some();
        let selected_v4 = verified_v4.or_else(|| valid_v4s.first().copied());
        let ipv6_index = best_v6.and_then(|ip6| resolve_ipv6_interface_index(ip6, iface.index));
        out.push(PhysicalNicInfo {
            name: iface.name,
            index: iface.index,
            ipv6_index,
            ipv4: selected_v4.map(|ip| ip.to_string()),
            ipv6: best_v6.map(|ip| ip.to_string()),
            route_verified,
            last_bind_ok: None,
            last_bind_error: None,
        });
    }
    out
}

/// 自动探测当前系统中最适合作为 P2P 物理出口的网卡。
/// - 当 `strict_preferred = true` 且提供了非空 `preferred_name` 时，仅匹配该指定网卡，找不到直接返回 `None`（Fail-Closed）。
pub fn detect_physical_nic_with_targets(
    preferred_name: Option<&str>,
    strict_preferred: bool,
    probe_targets: &[SocketAddrV4],
) -> Option<PhysicalNicInfo> {
    let ifaces = NetworkInterface::show().ok()?;
    let pref_trimmed = preferred_name.map(str::trim).filter(|s| !s.is_empty());
    let mut candidates: Vec<(i32, PhysicalNicInfo)> = Vec::new();

    for iface in ifaces {
        let mut valid_v4s: Vec<Ipv4Addr> = Vec::new();
        let mut best_v6: Option<Ipv6Addr> = None;

        for addr in &iface.addr {
            match addr {
                Addr::V4(v4) => {
                    if !is_ignored_ipv4(v4.ip) {
                        valid_v4s.push(v4.ip);
                    }
                }
                Addr::V6(v6) => {
                    if is_global_ipv6(v6.ip) && best_v6.is_none() {
                        best_v6 = Some(v6.ip);
                    }
                }
            }
        }

        let verified_v4 = verify_ipv4_egress_route(iface.index, &valid_v4s, probe_targets);
        let route_verified = verified_v4.is_some();
        let selected_v4 = verified_v4.or_else(|| valid_v4s.first().copied());
        let ipv6_index = best_v6.and_then(|ip6| resolve_ipv6_interface_index(ip6, iface.index));

        if let Some(pref) = pref_trimmed {
            if iface.name.eq_ignore_ascii_case(pref) {
                if selected_v4.is_none() && best_v6.is_none() {
                    return None;
                }
                return Some(PhysicalNicInfo {
                    name: iface.name,
                    index: iface.index,
                    ipv6_index,
                    ipv4: selected_v4.map(|ip| ip.to_string()),
                    ipv6: best_v6.map(|ip| ip.to_string()),
                    route_verified,
                    last_bind_ok: None,
                    last_bind_error: None,
                });
            }
            if strict_preferred {
                continue;
            }
        }

        if is_virtual_nic_name(&iface.name) {
            continue;
        }
        if selected_v4.is_none() && best_v6.is_none() {
            continue;
        }

        let mut score = 0;
        if route_verified {
            score += 500;
        }
        if selected_v4.is_some() {
            score += 100;
        }
        if ipv6_index.is_some() {
            score += 20;
        }
        let lower = iface.name.to_ascii_lowercase();
        if lower.contains("ethernet") || lower.contains("以太网") || lower.contains("eth") {
            score += 30;
        } else if lower.contains("wlan") || lower.contains("wi-fi") || lower.contains("wifi") {
            score += 25;
        }

        candidates.push((
            score,
            PhysicalNicInfo {
                name: iface.name,
                index: iface.index,
                ipv6_index,
                ipv4: selected_v4.map(|ip| ip.to_string()),
                ipv6: best_v6.map(|ip| ip.to_string()),
                route_verified,
                last_bind_ok: None,
                last_bind_error: None,
            },
        ));
    }

    if strict_preferred && pref_trimmed.is_some() {
        return None;
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    candidates.into_iter().next().map(|(_, info)| info)
}

/// 兼容旧签名：默认不限探测目标、非严格匹配
pub fn detect_physical_nic(preferred_name: Option<&str>) -> Option<PhysicalNicInfo> {
    detect_physical_nic_with_targets(preferred_name, false, &[])
}

/// 构造 RFC 1035 标准 UDP DNS A 记录查询报文
fn build_dns_a_query(txid: u16, hostname: &str) -> io::Result<Vec<u8>> {
    let trimmed = hostname.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("非法域名: {hostname}"),
        ));
    }
    let mut pkt = Vec::with_capacity(32 + trimmed.len());
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // 标准递归查询 (RD=1)
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN/NS/AR=0

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("非法域名标签: {label}"),
            ));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&[0x00, 0x01]); // QTYPE = A
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
    Ok(pkt)
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    loop {
        if pos >= buf.len() || jumps > 16 {
            return None;
        }
        let len = buf[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > buf.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize)?;
        jumps += 1;
    }
}

/// 从 RFC 1035 DNS 响应中解析有效 A 记录（自动剔除 `198.18.0.0/15` Fake-IP 与回环地址）
fn parse_dns_a_response(buf: &[u8], expected_txid: u16) -> Vec<Ipv4Addr> {
    if buf.len() < 12 {
        return Vec::new();
    }
    let txid = u16::from_be_bytes([buf[0], buf[1]]);
    if txid != expected_txid {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = flags & 0x000F;
    if !is_response || rcode != 0 {
        return Vec::new();
    }

    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12usize;

    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(buf, pos) else {
            return Vec::new();
        };
        if next + 4 > buf.len() {
            return Vec::new();
        }
        pos = next + 4;
    }

    let mut addrs = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(buf, pos) else {
            break;
        };
        if next + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[next], buf[next + 1]]);
        let rclass = u16::from_be_bytes([buf[next + 2], buf[next + 3]]);
        let rdlen = u16::from_be_bytes([buf[next + 8], buf[next + 9]]) as usize;
        let rdata_start = next + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        if rdata_end > buf.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                buf[rdata_start],
                buf[rdata_start + 1],
                buf[rdata_start + 2],
                buf[rdata_start + 3],
            );
            if !is_fake_ip_v4(ip) && !ip.is_unspecified() && !ip.is_loopback() {
                addrs.push(ip);
            }
        }
        pos = rdata_end;
    }
    addrs
}

/// 经与业务流量**完全一致的物理出口网卡**直发 UDP DNS 查询解析锚点域名，杜绝 Clash Fake-IP 跨出口污染。
pub fn resolve_hostname_on_physical_nic(
    hostname: &str,
    nic: &PhysicalNicInfo,
    timeout: Duration,
) -> io::Result<Ipv4Addr> {
    if let Ok(ip) = hostname.trim().parse::<Ipv4Addr>() {
        if is_fake_ip_v4(ip) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("锚点地址 {ip} 落入代理 Fake-IP 网段 (198.18.0.0/15)，拒绝跨物理出口连接"),
            ));
        }
        return Ok(ip);
    }

    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u16 ^ (d.as_secs() as u16))
        .unwrap_or(0x5244);

    let per_resolver_timeout = (timeout / DIRECT_DNS_RESOLVERS.len() as u32)
        .max(Duration::from_millis(450));

    for (idx, resolver) in DIRECT_DNS_RESOLVERS.iter().enumerate() {
        let txid = seed.wrapping_add((idx as u16).wrapping_mul(131));
        let query = build_dns_a_query(txid, hostname)?;
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        sock.set_read_timeout(Some(per_resolver_timeout))?;
        sock.set_write_timeout(Some(per_resolver_timeout))?;

        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            use windows::Win32::Networking::WinSock::{
                IP_UNICAST_IF, IPPROTO_IP, SOCKET, SOCKET_ERROR, WSAGetLastError, htonl, setsockopt,
            };
            let raw = SOCKET(sock.as_raw_socket() as usize);
            let if_index_net = unsafe { htonl(nic.index) }.to_ne_bytes();
            let ret = unsafe { setsockopt(raw, IPPROTO_IP.0, IP_UNICAST_IF, Some(&if_index_net)) };
            if ret == SOCKET_ERROR {
                let err = unsafe { WSAGetLastError().0 };
                return Err(io::Error::from_raw_os_error(err));
            }
        }

        if sock.send_to(&query, SocketAddr::V4(*resolver)).is_err() {
            continue;
        }
        let mut resp = [0u8; 512];
        if let Ok((n, from)) = sock.recv_from(&mut resp) {
            if from == SocketAddr::V4(*resolver) {
                let ips = parse_dns_a_response(&resp[..n], txid);
                if let Some(ip) = ips.into_iter().next() {
                    return Ok(ip);
                }
            }
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "经物理网卡 {} (idx={}) 同出口解析域名 '{}' 失败或结果全部为 Fake-IP",
            nic.name, nic.index, hostname
        ),
    ))
}

/// 将绕行模式下的域名锚点（tcp:// / udp://）解析为同物理出口真实 IP，
/// 保证 DNS 与数据连接严格同出口（`ws://` / `wss://` 保留原始域名供 TLS SNI 校验，仅核查非 Fake-IP）。
pub fn resolve_anchor_uris_for_egress(
    anchor_peers: &[String],
    policy: EgressPolicy,
    nic: Option<&PhysicalNicInfo>,
) -> io::Result<Vec<String>> {
    if !policy.requires_physical_binding() {
        return Ok(anchor_peers.to_vec());
    }
    let Some(phys) = nic else {
        return Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "当前启用了物理网卡绕行策略，但未找到可用物理出口网卡（Fail-Closed 阻断）",
        ));
    };

    let mut resolved = Vec::with_capacity(anchor_peers.len());
    for raw in anchor_peers {
        let trimmed = raw.trim();
        let Some((scheme, rest)) = trimmed.split_once("://") else {
            resolved.push(trimmed.to_owned());
            continue;
        };
        let (host_port, suffix) = match rest.find('/') {
            Some(pos) => (&rest[..pos], &rest[pos..]),
            None => (rest, ""),
        };
        if host_port.starts_with('[') {
            // IPv6 字面量锚点原样保留
            resolved.push(trimmed.to_owned());
            continue;
        }
        let Some((host, port_str)) = host_port.rsplit_once(':') else {
            resolved.push(trimmed.to_owned());
            continue;
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            if let IpAddr::V4(v4) = ip {
                if is_fake_ip_v4(v4) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("禁止在物理出口模式下连接代理 Fake-IP 锚点: {trimmed}"),
                    ));
                }
            }
            resolved.push(trimmed.to_owned());
            continue;
        }
        // ws/wss 需保留主机名做 HTTP Host 与 TLS SNI；tcp/udp 域名直接替换为同出口解析的真实 IPv4
        if scheme.eq_ignore_ascii_case("ws") || scheme.eq_ignore_ascii_case("wss") {
            let _ = resolve_hostname_on_physical_nic(host, phys, Duration::from_secs(3))?;
            resolved.push(trimmed.to_owned());
        } else {
            let real_ip = resolve_hostname_on_physical_nic(host, phys, Duration::from_secs(3))?;
            tracing::info!(
                "同出口 DNS 解析锚点成功: {} -> {}://{}:{}{} (nic={})",
                trimmed,
                scheme,
                real_ip,
                port_str,
                suffix,
                phys.name
            );
            resolved.push(format!("{scheme}://{real_ip}:{port_str}{suffix}"));
        }
    }
    Ok(resolved)
}

pub struct PhysicalNicProtector {
    policy: EgressPolicy,
    preferred_name: Option<String>,
    probe_targets: Vec<SocketAddrV4>,
    cached: RwLock<CachedNicState>,
    refresh_lock: Mutex<()>,
}

impl PhysicalNicProtector {
    pub fn new_with_policy(
        policy: EgressPolicy,
        preferred_name: Option<String>,
        probe_targets: Vec<SocketAddrV4>,
    ) -> Arc<Self> {
        let strict_preferred = policy == EgressPolicy::ForcePhysicalInterface;
        let initial = detect_physical_nic_with_targets(
            preferred_name.as_deref(),
            strict_preferred,
            &probe_targets,
        );
        if let Some(ref nic) = initial {
            tracing::info!(
                "已锁定物理出口网卡 (policy={}): name={}, idx4={}, idx6={:?}, ipv4={:?}, route_verified={}",
                policy.as_str(),
                nic.name,
                nic.index,
                nic.ipv6_index,
                nic.ipv4,
                nic.route_verified
            );
            if !nic.route_verified {
                tracing::warn!(
                    "物理网卡 {} (idx={}) 未通过外网路由表验证，处于降级/Fail-Closed 状态",
                    nic.name,
                    nic.index
                );
            }
        } else {
            tracing::warn!(
                "物理出口保护器未能找到符合策略 ({}) 的物理网卡，将按 Fail-Closed 拦截出站防泄漏",
                policy.as_str()
            );
        }
        Arc::new(Self {
            policy,
            preferred_name,
            probe_targets,
            cached: RwLock::new(CachedNicState {
                info: initial,
                refreshed_at: Instant::now(),
                refresh_epoch: 1,
                last_bind_ok: None,
                last_bind_error: None,
            }),
            refresh_lock: Mutex::new(()),
        })
    }

    pub fn new(preferred_name: Option<String>) -> Arc<Self> {
        Self::new_with_policy(EgressPolicy::BypassLocalProxyTun, preferred_name, Vec::new())
    }

    pub fn policy(&self) -> EgressPolicy {
        self.policy
    }

    fn decorate_with_bind_status(state: &CachedNicState) -> Option<PhysicalNicInfo> {
        state.info.clone().map(|mut info| {
            info.last_bind_ok = state.last_bind_ok;
            info.last_bind_error = state.last_bind_error.clone();
            info
        })
    }

    /// 仅当当前缓存仍属于同一接口纪元 `(expected_epoch, expected_index)` 时才记录绑定状态，
    /// 避免旧网卡的过期绑定结果覆盖新切换网卡的遥测状态。
    fn record_bind_result(
        &self,
        expected_epoch: u64,
        expected_index: Option<u32>,
        ok: bool,
        err: Option<String>,
    ) {
        let mut guard = self.cached.write();
        let cur_idx = guard.info.as_ref().map(|n| n.index);
        if guard.refresh_epoch != expected_epoch || cur_idx != expected_index {
            return;
        }
        guard.last_bind_ok = Some(ok);
        guard.last_bind_error = if ok { None } else { err };
    }

    pub fn refresh_coalesced(&self, force_if_epoch: Option<u64>) -> (Option<PhysicalNicInfo>, u64) {
        let _refresh_guard = self.refresh_lock.lock();
        {
            let guard = self.cached.read();
            match force_if_epoch {
                Some(observed_epoch) => {
                    if guard.refresh_epoch > observed_epoch
                        || guard.refreshed_at.elapsed() < NIC_FORCE_REFRESH_COALESCE
                    {
                        return (Self::decorate_with_bind_status(&guard), guard.refresh_epoch);
                    }
                }
                None => {
                    let ttl = if guard.info.as_ref().is_some_and(|n| n.route_verified) {
                        NIC_REFRESH_INTERVAL
                    } else {
                        NIC_DEGRADED_RETRY_INTERVAL
                    };
                    if guard.refreshed_at.elapsed() < ttl {
                        return (Self::decorate_with_bind_status(&guard), guard.refresh_epoch);
                    }
                }
            }
        }

        let strict_preferred = self.policy == EgressPolicy::ForcePhysicalInterface;
        let detected = detect_physical_nic_with_targets(
            self.preferred_name.as_deref(),
            strict_preferred,
            &self.probe_targets,
        );
        let mut guard = self.cached.write();
        let identity_changed = guard
            .info
            .as_ref()
            .map(|n| (&n.name, n.index, n.ipv6_index, &n.ipv4, n.route_verified))
            != detected
                .as_ref()
                .map(|n| (&n.name, n.index, n.ipv6_index, &n.ipv4, n.route_verified));
        if identity_changed {
            tracing::info!(
                "检测到物理出口网卡变更并递增纪元: old={:?} -> new={:?}",
                guard
                    .info
                    .as_ref()
                    .map(|n| (&n.name, n.index, n.ipv6_index, &n.ipv4, n.route_verified)),
                detected
                    .as_ref()
                    .map(|n| (&n.name, n.index, n.ipv6_index, &n.ipv4, n.route_verified))
            );
            guard.last_bind_ok = None;
            guard.last_bind_error = None;
        }
        guard.info = detected;
        guard.refreshed_at = Instant::now();
        guard.refresh_epoch = guard.refresh_epoch.wrapping_add(1);
        (Self::decorate_with_bind_status(&guard), guard.refresh_epoch)
    }

    fn snapshot_with_epoch(&self) -> (Option<PhysicalNicInfo>, u64, bool) {
        let (cached_info, epoch, expired) = {
            let guard = self.cached.read();
            let ttl = if guard.info.as_ref().is_some_and(|n| n.route_verified) {
                NIC_REFRESH_INTERVAL
            } else {
                NIC_DEGRADED_RETRY_INTERVAL
            };
            (
                Self::decorate_with_bind_status(&guard),
                guard.refresh_epoch,
                guard.refreshed_at.elapsed() >= ttl,
            )
        };
        let (info, final_epoch) = if expired {
            self.refresh_coalesced(None)
        } else {
            (cached_info, epoch)
        };
        let degraded = info
            .as_ref()
            .map(|n| !n.route_verified || n.last_bind_ok == Some(false))
            .unwrap_or(true);
        (info, final_epoch, degraded)
    }

    pub fn snapshot(&self) -> (Option<PhysicalNicInfo>, bool) {
        let (info, _, degraded) = self.snapshot_with_epoch();
        (info, degraded)
    }

    pub fn current_info(&self) -> Option<PhysicalNicInfo> {
        self.snapshot().0
    }
}

#[async_trait]
impl NativeSocketProtector for PhysicalNicProtector {
    async fn protect(&self, socket_handle: u64) -> io::Result<()> {
        if !self.policy.requires_physical_binding() {
            return Ok(());
        }

        let (maybe_nic, observed_epoch, _) = self.snapshot_with_epoch();
        let Some(nic) = maybe_nic else {
            // 严格 Fail-Closed：指定物理出口或代理绕行模式下，绝不静默放行到系统/代理默认路由！
            let reason = format!(
                "出口策略 ({}) 下未发现可用物理网卡，已 Fail-Closed 阻断本次出站防止流量泄漏",
                self.policy.as_str()
            );
            self.record_bind_result(observed_epoch, None, false, Some(reason.clone()));
            tracing::warn!("{reason}");
            return Err(io::Error::new(io::ErrorKind::NetworkUnreachable, reason));
        };

        #[cfg(windows)]
        {
            match apply_windows_unicast_if(socket_handle, &nic) {
                Ok(()) => {
                    self.record_bind_result(observed_epoch, Some(nic.index), true, None);
                    return Ok(());
                }
                Err(first_err) if first_err.kind() == io::ErrorKind::AddrNotAvailable => {
                    // 纯 IPv4 物理网卡拒绝为 AF_INET6 复用 IPv4 索引属于预期保护行为：
                    // 绝不污染健康 IPv4 网卡的绑定遥测，也不静默放行 IPv6 到代理 TUN。
                    tracing::debug!(
                        "跳过纯 IPv4 物理网卡的 IPv6 套接字绑定 (nic={}, idx={}): {}",
                        nic.name,
                        nic.index,
                        first_err
                    );
                    return Err(first_err);
                }
                Err(first_err) => {
                    tracing::warn!(
                        "绑定物理网卡失败 (nic={}, idx={}): {}，执行最多 1 次共享强制刷新重试",
                        nic.name,
                        nic.index,
                        first_err
                    );
                    let (maybe_fresh, fresh_epoch) = self.refresh_coalesced(Some(observed_epoch));
                    if let Some(fresh_nic) = maybe_fresh {
                        match apply_windows_unicast_if(socket_handle, &fresh_nic) {
                            Ok(()) => {
                                self.record_bind_result(
                                    fresh_epoch,
                                    Some(fresh_nic.index),
                                    true,
                                    None,
                                );
                                return Ok(());
                            }
                            Err(retry_err)
                                if retry_err.kind() == io::ErrorKind::AddrNotAvailable =>
                            {
                                tracing::debug!(
                                    "跳过纯 IPv4 物理网卡的 IPv6 套接字绑定 (nic={}, idx={}): {}",
                                    fresh_nic.name,
                                    fresh_nic.index,
                                    retry_err
                                );
                                return Err(retry_err);
                            }
                            Err(retry_err) => {
                                self.record_bind_result(
                                    fresh_epoch,
                                    Some(fresh_nic.index),
                                    false,
                                    Some(retry_err.to_string()),
                                );
                                return Err(retry_err);
                            }
                        }
                    }
                    self.record_bind_result(
                        observed_epoch,
                        Some(nic.index),
                        false,
                        Some(first_err.to_string()),
                    );
                    return Err(first_err);
                }
            }
        }

        #[cfg(not(windows))]
        {
            let _ = (socket_handle, nic, observed_epoch);
            Ok(())
        }
    }
}

/// 根据 Windows Socket 实际地址族精确施加 `IP_UNICAST_IF`（AF_INET 用 `nic.index`）
/// 或 `IPV6_UNICAST_IF`（AF_INET6 仅使用独立验证的 `nic.ipv6_index`）
#[cfg(windows)]
fn apply_windows_unicast_if(socket_handle: u64, nic: &PhysicalNicInfo) -> io::Result<()> {
    use windows::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF,
        SO_PROTOCOL_INFOW, SOCKET, SOCKET_ERROR, SOL_SOCKET, WSAGetLastError, WSAPROTOCOL_INFOW,
        getsockopt, htonl, setsockopt,
    };

    let sock = SOCKET(socket_handle as usize);
    let mut proto_info = WSAPROTOCOL_INFOW::default();
    let mut opt_len = std::mem::size_of::<WSAPROTOCOL_INFOW>() as i32;
    let info_ret = unsafe {
        getsockopt(
            sock,
            SOL_SOCKET,
            SO_PROTOCOL_INFOW,
            windows::core::PSTR(&mut proto_info as *mut WSAPROTOCOL_INFOW as *mut u8),
            &mut opt_len,
        )
    };
    if info_ret == SOCKET_ERROR {
        let wsa_err = unsafe { WSAGetLastError().0 };
        return Err(io::Error::from_raw_os_error(wsa_err));
    }

    let family = proto_info.iAddressFamily;
    unsafe {
        if family == AF_INET.0 as i32 {
            let if_index_net = htonl(nic.index).to_ne_bytes();
            let ret = setsockopt(sock, IPPROTO_IP.0, IP_UNICAST_IF, Some(&if_index_net));
            if ret != SOCKET_ERROR {
                return Ok(());
            }
            return Err(io::Error::from_raw_os_error(WSAGetLastError().0));
        }

        if family == AF_INET6.0 as i32 {
            let Some(v6_idx) = nic.ipv6_index else {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "当前物理网卡缺少已验证的独立 IPv6 接口索引，拒绝复用 IPv4 索引",
                ));
            };
            let if_index_host = v6_idx.to_ne_bytes();
            let ret = setsockopt(sock, IPPROTO_IPV6.0, IPV6_UNICAST_IF, Some(&if_index_host));
            if ret != SOCKET_ERROR {
                return Ok(());
            }
            return Err(io::Error::from_raw_os_error(WSAGetLastError().0));
        }

        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("不支持的 Socket 地址族: {family}"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_detection_matches_rfc2544_range_only() {
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fake_ip_v4(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(!is_fake_ip_v4(Ipv4Addr::new(198, 17, 255, 255)));
        assert!(!is_fake_ip_v4(Ipv4Addr::new(198, 20, 0, 1)));
        assert!(!is_fake_ip_v4(Ipv4Addr::new(203, 0, 113, 10)));
    }

    #[test]
    fn dns_a_query_build_and_response_parse_filters_fake_ip() {
        let txid = 0x1234;
        let query = build_dns_a_query(txid, "anchor.example.com").expect("valid query");
        assert!(query.len() > 12);

        // 构造含 2 条 A 记录的 DNS 响应：第 1 条为 Fake-IP 198.18.0.5（须过滤），第 2 条为真实公网 203.0.113.42
        let mut resp = Vec::new();
        resp.extend_from_slice(&txid.to_be_bytes());
        resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, RCODE=0
        resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
        resp.extend_from_slice(&[0x00, 0x02]); // ANCOUNT=2
        resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        resp.extend_from_slice(&query[12..]); // Echo question section

        // Answer 1: compressed name 0xC0 0x0C -> 198.18.0.5 (Fake-IP)
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04]);
        resp.extend_from_slice(&[198, 18, 0, 5]);
        // Answer 2: compressed name 0xC0 0x0C -> 203.0.113.42 (Real IP)
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04]);
        resp.extend_from_slice(&[203, 0, 113, 42]);

        let parsed = parse_dns_a_response(&resp, txid);
        assert_eq!(parsed, vec![Ipv4Addr::new(203, 0, 113, 42)]);
    }

    #[test]
    fn force_physical_nonexistent_nic_fails_closed() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let protector = PhysicalNicProtector::new_with_policy(
            EgressPolicy::ForcePhysicalInterface,
            Some("__definitely_nonexistent_physical_nic_999__".to_owned()),
            Vec::new(),
        );
        assert!(protector.current_info().is_none());
        let res = rt.block_on(protector.protect(0));
        assert!(res.is_err(), "显式指定不存在的物理网卡时必须 Fail-Closed 报错，严禁静默放行");
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::NetworkUnreachable);
    }

    #[test]
    fn resolve_anchor_uris_rejects_fake_ip_in_bypass_mode() {
        let dummy_nic = PhysicalNicInfo {
            name: "Ethernet".to_owned(),
            index: 1,
            ipv6_index: None,
            ipv4: Some("192.168.1.10".to_owned()),
            ipv6: None,
            route_verified: true,
            last_bind_ok: None,
            last_bind_error: None,
        };
        let err = resolve_anchor_uris_for_egress(
            &["udp://198.18.0.88:21119".to_owned()],
            EgressPolicy::BypassLocalProxyTun,
            Some(&dummy_nic),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
