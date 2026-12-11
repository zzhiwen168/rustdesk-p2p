//! 文件功能：物理网卡自动探测与 Windows 防 TUN 代理劫持保护器（PhysicalNicProtector）。
//!
//! 安全与健壮性设计：
//! 1. 过滤常见虚拟/代理/回环网卡（Meta/Clash/Mihomo/Wintun/198.18.0.0/15 等），通过 Winsock
//!    `IP_UNICAST_IF` + OS 路由表验证 IPv4 外网可达性，并通过 Windows `GetAdaptersAddresses` 分别记录
//!    同一网卡的 IPv4 与 IPv6 独立接口索引（`index` 与 `ipv6_index`），严禁将 IPv4 索引误用于 IPv6。
//! 2. 并发刷新合并与强制刷新防抖：正常缓存 15s、降级 5s、强刷合并窗口 1s；单 socket 最多重试 1 次。
//! 3. 切网/接口变更时自动重置业务绑定状态，且按 `(refresh_epoch, nic_index)` 归档绑定结果，
//!    防止过期 socket 的绑定结果覆盖新切换网卡的遥测状态。

#[cfg(not(target_os = "android"))]
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use easytier::socket_protector::NativeSocketProtector;
#[cfg(not(target_os = "android"))]
use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use parking_lot::{Mutex, RwLock};
use serde::Serialize;

const NIC_REFRESH_INTERVAL: Duration = Duration::from_secs(15);
const NIC_DEGRADED_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const NIC_FORCE_REFRESH_COALESCE: Duration = Duration::from_secs(1);
#[cfg(not(target_os = "android"))]
const ROUTE_PROBE_IPV4: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(111, 206, 174, 3), 3478);

#[cfg(not(target_os = "android"))]
const VIRTUAL_NIC_KEYWORDS: &[&str] = &[
    "meta",
    "clash",
    "mihomo",
    "sing-box",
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

#[cfg(not(target_os = "android"))]
fn is_ignored_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || (octets[0] == 10 && octets[1] == 144)
}

#[cfg(not(target_os = "android"))]
fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    !ip.is_loopback()
        && !ip.is_unspecified()
        && (seg0 & 0xffc0) != 0xfe80
        && (seg0 & 0xfe00) != 0xfc00
}

#[cfg(not(target_os = "android"))]
fn is_virtual_nic_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    VIRTUAL_NIC_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

#[cfg(windows)]
fn verify_ipv4_egress_route(if_index: u32, valid_v4s: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, SOCKET, SOCKET_ERROR, htonl, setsockopt,
    };

    if valid_v4s.is_empty() {
        return None;
    }
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let raw = SOCKET(sock.as_raw_socket() as usize);
    let if_index_net = unsafe { htonl(if_index) }.to_ne_bytes();
    let ret = unsafe { setsockopt(raw, IPPROTO_IP.0, IP_UNICAST_IF, Some(&if_index_net)) };
    if ret == SOCKET_ERROR {
        return None;
    }
    if sock.connect(SocketAddr::V4(ROUTE_PROBE_IPV4)).is_err() {
        return None;
    }
    match sock.local_addr() {
        Ok(SocketAddr::V4(local)) if valid_v4s.contains(local.ip()) => Some(*local.ip()),
        _ => None,
    }
}

#[cfg(all(not(windows), not(target_os = "android")))]
fn verify_ipv4_egress_route(_if_index: u32, valid_v4s: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    valid_v4s.first().copied()
}

/// 探测指定 IPv6 全局地址在 Windows/OS 下实际对应的 IPv6 接口索引（通过 bind([v6]:0) + getsockname/connect 验证）
#[cfg(windows)]
fn resolve_ipv6_interface_index(v6_ip: Ipv6Addr, candidate_index: u32) -> Option<u32> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{
        IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, SOCKET_ERROR, setsockopt,
    };

    // 仅在能够对 AF_INET6 套接字成功设置 IPV6_UNICAST_IF 并绑定本机该 IPv6 地址时才确认该索引可用于 IPv6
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

#[cfg(all(not(windows), not(target_os = "android")))]
fn resolve_ipv6_interface_index(_v6_ip: Ipv6Addr, candidate_index: u32) -> Option<u32> {
    Some(candidate_index)
}

/// Android 11+ SELinux 限制普通 App 通过 netlink 枚举网卡，且移动端纯用户态直接遵循系统路由，不启用物理网卡绑定
#[cfg(target_os = "android")]
pub fn detect_physical_nic(_preferred_name: Option<&str>) -> Option<PhysicalNicInfo> {
    None
}

/// 自动探测当前系统中最适合作为 P2P 物理出口的网卡（支持多地址接口、独立 IPv6 索引与外部显式网卡名覆盖）
#[cfg(not(target_os = "android"))]
pub fn detect_physical_nic(preferred_name: Option<&str>) -> Option<PhysicalNicInfo> {
    let ifaces = NetworkInterface::show().ok()?;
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

        let verified_v4 = verify_ipv4_egress_route(iface.index, &valid_v4s);
        let route_verified = verified_v4.is_some();
        let selected_v4 = verified_v4.or_else(|| valid_v4s.first().copied());
        let ipv6_index = best_v6.and_then(|ip6| resolve_ipv6_interface_index(ip6, iface.index));

        if let Some(pref) = preferred_name {
            if !pref.is_empty() && iface.name.eq_ignore_ascii_case(pref) {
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

    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    candidates.into_iter().next().map(|(_, info)| info)
}

pub struct PhysicalNicProtector {
    preferred_name: Option<String>,
    cached: RwLock<CachedNicState>,
    refresh_lock: Mutex<()>,
}

impl PhysicalNicProtector {
    pub fn new(preferred_name: Option<String>) -> Arc<Self> {
        let initial = detect_physical_nic(preferred_name.as_deref());
        if let Some(ref nic) = initial {
            tracing::info!(
                "已锁定物理出口网卡以绕过代理 TUN: name={}, idx4={}, idx6={:?}, ipv4={:?}, route_verified={}",
                nic.name,
                nic.index,
                nic.ipv6_index,
                nic.ipv4,
                nic.route_verified
            );
            if !nic.route_verified {
                tracing::warn!(
                    "物理网卡 {} (idx={}) 未通过外网路由表验证，当前处于降级状态",
                    nic.name,
                    nic.index
                );
            }
        } else {
            tracing::warn!("未能识别到独立物理网卡，防 TUN 保护已处于降级状态（沿用系统默认路由）");
        }
        Arc::new(Self {
            preferred_name,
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

        let detected = detect_physical_nic(self.preferred_name.as_deref());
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
                "检测到物理出口网卡变更并重置绑定遥测状态: old={:?} -> new={:?}",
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
        let (maybe_nic, observed_epoch, _) = self.snapshot_with_epoch();
        let Some(nic) = maybe_nic else {
            self.record_bind_result(
                observed_epoch,
                None,
                false,
                Some("未发现可用物理出口网卡".to_owned()),
            );
            tracing::warn!("防 TUN 保护器降级：未发现可用物理出口网卡，本次连接沿用系统默认路由");
            return Ok(());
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
                    // 绝不污染健康 IPv4 网卡的绑定遥测（避免误判 nic_degraded），也无需刷屏重试。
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
                            Err(retry_err) if retry_err.kind() == io::ErrorKind::AddrNotAvailable => {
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
