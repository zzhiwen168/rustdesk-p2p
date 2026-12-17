//! 文件功能：RustDesk 嵌入式 EasyTier No-TUN P2P 引擎核心实现（P2pEngine）。
//!
//! 关键工程与安全契约：
//! 1. 路由唯一性校验（涵盖一次性与常驻模式）：拨号前按独立 `peer_id` 核验目标虚拟 IP 与 `rd-<peer_id>`
//!    恰好存在唯一归属者，拒绝虚拟 IP 碰撞或重复同名节点误路由；上层始终完整保留 RustDesk 原生加密与认证。
//! 2. 严格有界停机（`stop(&self) -> Result<()>`）：从入口即计算 5 秒统一截止时间，不等待任何长阻塞锁，
//!    先原子撤销任务接纳资格并触发取消标记，将包括入站/常驻转发子任务在内的全部任务统一中止并有界回收；
//!    实例删除超时或失败时返回 `Err` 供 FFI 层上报，避免静默误报成功。
//! 3. 可取消的 `run_sync_timeout`：等待超时时立即 `abort()` 悬挂异步任务，区分超时与通道断开。
//! 4. 一次性回环隧道在发布端口前及收到连接后双重校验绝对截止时间，过期立即关闭端口与流句柄。
//! 5. 引擎级并发配额统一约束所有一次性与常驻隧道；`Runtime` 析构在异步线程中自动转交独立同步线程释放。

use std::{
    collections::{HashMap, HashSet},
    fmt,
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
        mpsc::RecvTimeoutError,
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow};
use easytier::{
    common::config::{ConfigFileControl, ConfigLoader, TomlConfigLoader},
    instance::factory::{
        NativeInstanceManager, NativeProcessManagement, native_instance_manager_with_runtime,
        native_process_management,
    },
    socket_protector::set_native_socket_protector,
};
use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf, copy_bidirectional_with_sizes},
    net::{TcpListener, TcpStream},
    runtime::{Builder, Handle, Runtime},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
};
use uuid::Uuid;

use crate::physical_nic::{
    EgressPolicy, PhysicalNicInfo, PhysicalNicProtector, detect_local_proxy_tun_name,
    extract_ipv4_probe_targets, resolve_anchor_uris_for_egress,
};

/// P2P 虚拟网络内 RustDesk 服务监听的固定逻辑端口
pub const VIRTUAL_RUSTDESK_PORT: u16 = 21118;

const MAX_HOST_CONCURRENT_CONNS: usize = 64;
const MAX_CLIENT_CONCURRENT_CONNS: usize = 32;
const MAX_PERSISTENT_LISTENERS: usize = 8;
const ONE_SHOT_ACCEPT_TTL: Duration = Duration::from_secs(5);
const STATUS_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const ENGINE_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const MIN_NETWORK_SECRET_LEN: usize = 12;
const REVOKED_DEMO_SECRET: &str = "rd_anchor_2026_sec";

/// 受控端桥接初始化状态机常量（配合 Condvar 无长阻塞锁串行化，停机可 0ms 立即唤醒取消）
const HOST_IDLE: u8 = 0;
const HOST_BINDING: u8 = 1;
const HOST_READY: u8 = 2;

const DEFAULT_DATAPLANE_TCP_BUFFER_BYTES: usize = 256 * 1024;
const MIN_DATAPLANE_TCP_BUFFER_BYTES: usize = 128 * 1024;
const MAX_DATAPLANE_TCP_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_COPY_BUFFER_BYTES: usize = 32 * 1024;
const MIN_COPY_BUFFER_BYTES: usize = 16 * 1024;
const MAX_COPY_BUFFER_BYTES: usize = 512 * 1024;
const DEFAULT_MULTI_THREAD_COUNT: u32 = 4;

/// 默认多区域直连公网 IP STUN 列表（国内低延迟节点优先，海外节点兜底，移除国内直连不可达节点并避开 Fake-IP 污染）
pub const DEFAULT_DIRECT_STUN_SERVERS: &[&str] = &[
    "111.206.174.3:3478",
    "106.12.71.140:3478",
    "120.132.47.26:3478",
    "162.159.207.0:3478",
];

fn default_protocol_udp() -> String {
    "udp".to_owned()
}

fn default_dataplane_tcp_buffer_bytes() -> usize {
    DEFAULT_DATAPLANE_TCP_BUFFER_BYTES
}

fn default_copy_buffer_bytes() -> usize {
    DEFAULT_COPY_BUFFER_BYTES
}

fn default_multi_thread_count() -> u32 {
    DEFAULT_MULTI_THREAD_COUNT
}

/// P2P 引擎启动配置（手动脱敏 Debug，严禁泄漏密钥；向后兼容旧版 JSON 字段）
#[derive(Clone, Serialize, Deserialize)]
pub struct P2pConfig {
    pub local_id: String,
    pub anchor_peers: Vec<String>,
    pub network_name: String,
    pub network_secret: String,
    #[serde(default, alias = "physical_nic_name")]
    pub preferred_physical_nic: Option<String>,
    /// V2 普适三态出口策略（未显式设置时：若旧字段 `bypass_tun_proxy=true` 则映射为 `BypassLocalProxyTun`，否则默认 `SystemDefault`）
    #[serde(default)]
    pub egress_policy: Option<EgressPolicy>,
    /// 兼容旧版配置字段（默认 false，仅在未指定 `egress_policy` 时生效）
    #[serde(default)]
    pub bypass_tun_proxy: bool,
    #[serde(default)]
    pub enable_kcp_proxy: bool,
    #[serde(default)]
    pub enable_quic_proxy: bool,
    /// 底层默认隧道协议（默认 `"udp"` 以避免 TCP-over-TCP 熔断，锚点与直连均可自动保底 TCP）
    #[serde(default = "default_protocol_udp")]
    pub default_protocol: String,
    /// 实验性 UDP Reed-Solomon 前向纠错（默认 false；仅在非拥塞随机无线丢包链路下由用户显式开启）
    #[serde(default)]
    pub enable_udp_fec: bool,
    /// `SmoltcpPlane` 单流 TCP 收发窗口大小（字节，默认 256 KiB，支持 128 KiB ~ 4 MiB）
    #[serde(default = "default_dataplane_tcp_buffer_bytes")]
    pub dataplane_tcp_buffer_bytes: usize,
    /// 流转发读写拷贝块大小（字节，默认 32 KiB，支持 16 KiB ~ 512 KiB）
    #[serde(default = "default_copy_buffer_bytes")]
    pub copy_buffer_bytes: usize,
    /// EasyTier 内部多线程工作数（默认 4，范围 1..=8）
    #[serde(default = "default_multi_thread_count")]
    pub multi_thread_count: u32,
    #[serde(default)]
    pub stun_servers: Vec<String>,
}

impl P2pConfig {
    /// 解析生效的三态出口策略（显式 `egress_policy` 优先，其次兼容旧版 `bypass_tun_proxy`）
    pub fn effective_egress_policy(&self) -> EgressPolicy {
        if let Some(policy) = self.egress_policy {
            policy
        } else if self.bypass_tun_proxy {
            EgressPolicy::BypassLocalProxyTun
        } else {
            EgressPolicy::SystemDefault
        }
    }

    pub fn effective_dataplane_tcp_buffer_bytes(&self) -> usize {
        self.dataplane_tcp_buffer_bytes
            .clamp(MIN_DATAPLANE_TCP_BUFFER_BYTES, MAX_DATAPLANE_TCP_BUFFER_BYTES)
    }

    pub fn effective_copy_buffer_bytes(&self) -> usize {
        self.copy_buffer_bytes
            .clamp(MIN_COPY_BUFFER_BYTES, MAX_COPY_BUFFER_BYTES)
    }

    pub fn effective_multi_thread_count(&self) -> u32 {
        self.multi_thread_count.clamp(1, 8)
    }
}

impl fmt::Debug for P2pConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P2pConfig")
            .field("local_id", &self.local_id)
            .field("anchor_peers", &self.anchor_peers)
            .field("network_name", &self.network_name)
            .field("network_secret", &"[REDACTED]")
            .field("preferred_physical_nic", &self.preferred_physical_nic)
            .field("egress_policy", &self.effective_egress_policy())
            .field("default_protocol", &self.default_protocol)
            .field("enable_udp_fec", &self.enable_udp_fec)
            .field(
                "dataplane_tcp_buffer_bytes",
                &self.effective_dataplane_tcp_buffer_bytes(),
            )
            .field("copy_buffer_bytes", &self.effective_copy_buffer_bytes())
            .field("multi_thread_count", &self.effective_multi_thread_count())
            .field("enable_kcp_proxy", &self.enable_kcp_proxy)
            .field("enable_quic_proxy", &self.enable_quic_proxy)
            .field("stun_servers", &self.stun_servers)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerLinkStatus {
    pub peer_id: u32,
    pub hostname: String,
    pub virtual_ip: String,
    pub cost: i32,
    pub is_p2p_direct: bool,
    pub tunnel_protos: Vec<String>,
    pub latency_ms: f64,
    pub loss_rate: f64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineStatus {
    pub running: bool,
    pub local_id: String,
    pub local_virtual_ip: String,
    pub egress_policy: String,
    pub proxy_tun_detected: Option<String>,
    pub default_protocol: String,
    pub enable_udp_fec: bool,
    pub dataplane_tcp_buffer_bytes: usize,
    pub physical_nic: Option<PhysicalNicInfo>,
    pub nic_degraded: bool,
    pub udp_nat_type: String,
    pub public_ipv4: Option<String>,
    pub peers: Vec<PeerLinkStatus>,
    pub raw_error: Option<String>,
}

/// 将任意 RustDesk 设备 ID 确定性映射为 `10.144.x.y` 虚拟 IPv4（仅作覆盖网路由，不作身份认证）
pub fn rustdesk_id_to_virtual_ip(rustdesk_id: &str) -> Ipv4Addr {
    let normalized = rustdesk_id.trim();
    let mut hasher = Sha256::new();
    hasher.update(b"rustdesk-p2p-v1:");
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();

    let b3 = (digest[0] % 254) + 1;
    let b4 = (digest[1] % 253) + 2;
    Ipv4Addr::new(10, 144, b3, b4)
}

fn toml_quote(raw: &str) -> Result<String> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(anyhow!("配置字段包含非法控制字符"));
    }
    serde_json::to_string(raw).context("序列化 TOML 字符串字段失败")
}

fn validate_anchor_uri(uri: &str) -> Result<()> {
    let trimmed = uri.trim();
    let allowed = ["tcp://", "udp://", "quic://", "wg://", "ws://", "wss://"];
    if !allowed.iter().any(|p| trimmed.starts_with(p)) {
        return Err(anyhow!("不支持的锚点协议地址: {trimmed}"));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(anyhow!("锚点地址包含非法空白或控制字符: {trimmed}"));
    }
    Ok(())
}

struct NoopMutationHooks;

#[async_trait::async_trait]
impl easytier_core::management::InstanceMutationHooks for NoopMutationHooks {
    async fn post_remove_network_instances(&self, _instance_ids: &[Uuid]) -> Result<(), String> {
        Ok(())
    }
}

/// 统一受单把短锁保护的任务注册表（原子化接纳判断、任务派生与句柄留存，停机关闭接纳后绝不派生新任务）
struct TaskRegistry {
    accepting: bool,
    handles: Vec<JoinHandle<()>>,
}

impl TaskRegistry {
    fn spawn_if_active<F>(
        &mut self,
        rt: &Handle,
        fut: F,
    ) -> Result<tokio::task::AbortHandle>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.handles.retain(|h| !h.is_finished());
        if !self.accepting {
            return Err(anyhow!("P2P 引擎已停止或正在停止，拒绝派生新任务"));
        }
        let handle = rt.spawn(fut);
        let abort_handle = handle.abort_handle();
        self.handles.push(handle);
        Ok(abort_handle)
    }

    fn close_and_abort_all(&mut self) -> usize {
        self.accepting = false;
        for h in &self.handles {
            h.abort();
        }
        self.handles.retain(|h| !h.is_finished());
        self.handles.len()
    }

    fn poll_remaining(&mut self) -> usize {
        self.handles.retain(|h| !h.is_finished());
        self.handles.len()
    }
}

/// 受控端虚拟端口 21118 已绑定的具体目标模式（防止不同目标端口静默复用旧桥接）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostBridgeTarget {
    ForwardPort(u16),
    Benchmark,
}

/// 持久化停机状态机：跨重试保留实例删除与 Runtime 退出的真实完成确认通道
struct ShutdownState {
    instance_deleted: bool,
    delete_rx: Option<std::sync::mpsc::Receiver<Result<()>>>,
    rt_shutdown_done: bool,
    rt_shutdown_rx: Option<std::sync::mpsc::Receiver<()>>,
}

impl ShutdownState {
    fn new() -> Self {
        Self {
            instance_deleted: false,
            delete_rx: None,
            rt_shutdown_done: false,
            rt_shutdown_rx: None,
        }
    }
}

/// 启动专用线程优雅关闭 Tokio Runtime（仅在所有工作线程真实退出后发送确认信号）
fn spawn_runtime_shutdown_notifier(rt: Runtime) -> std::sync::mpsc::Receiver<()> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let _ = std::thread::Builder::new()
        .name("rustdesk-p2p-rt-shutdown".to_owned())
        .spawn(move || {
            drop(rt);
            let _ = tx.send(());
        });
    rx
}

fn safe_drop_runtime(rt: Runtime) {
    let rx = spawn_runtime_shutdown_notifier(rt);
    let _ = rx.recv_timeout(Duration::from_secs(2));
}

/// 独立路由校验函数：统计覆盖网中所有占用 `expected_vip` 或同名 `rd-<peer_id>` 的去重 `peer_id`，
/// 仅当恰好存在唯一合法 `peer_id` 且路由信息完整时允许拨号（一次性与常驻模式共用）。
async fn verify_unique_peer_route_async(
    manager: &Arc<NativeInstanceManager>,
    instance_id: &Uuid,
    peer_id_trimmed: &str,
    expected_vip: Ipv4Addr,
) -> Result<()> {
    let infos = tokio::time::timeout(STATUS_QUERY_TIMEOUT, manager.collect_network_infos())
        .await
        .map_err(|_| anyhow!("查询覆盖网路由表超时"))?
        .map_err(|e| anyhow!("读取覆盖网路由表失败: {e}"))?;
    let info = infos
        .get(instance_id)
        .ok_or_else(|| anyhow!("P2P 实例尚未就绪，触发原生回落"))?;
    let val = serde_json::to_value(info).context("序列化覆盖网状态失败")?;
    let pairs = val
        .get("peer_route_pairs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("覆盖网路由表为空，触发原生回落"))?;

    let target_vip_str = expected_vip.to_string();
    let expected_hostname = format!("rd-{peer_id_trimmed}");
    let mut matched_peer_ids: HashSet<u32> = HashSet::new();
    let mut conflicting_entries: Vec<String> = Vec::new();

    for pair in pairs {
        let route = pair.get("route");
        let pid = route
            .and_then(|r| r.get("peer_id"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let hostname = route
            .and_then(|r| r.get("hostname"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let vip = extract_route_ipv4(route).unwrap_or_default();

        if vip == target_vip_str || hostname == expected_hostname {
            if pid == 0 {
                conflicting_entries.push(format!("invalid_peer_id(host={hostname},vip={vip})"));
            } else if vip == target_vip_str && hostname == expected_hostname {
                matched_peer_ids.insert(pid);
            } else {
                conflicting_entries.push(format!("peer_id={pid}(host={hostname},vip={vip})"));
            }
        }
    }

    if !conflicting_entries.is_empty() {
        return Err(anyhow!(
            "目标路由归属冲突（期望 {} -> {}，冲突项={:?}），拒绝误路由并触发回落",
            expected_hostname,
            target_vip_str,
            conflicting_entries
        ));
    }
    if matched_peer_ids.len() > 1 {
        return Err(anyhow!(
            "检测到多个不同 peer_id ({:?}) 同时声明 {} ({})，拒绝误路由并触发回落",
            matched_peer_ids,
            expected_hostname,
            target_vip_str
        ));
    }
    if matched_peer_ids.is_empty() {
        return Err(anyhow!(
            "覆盖网路由表中未找到目标节点 {} ({})，触发原生回落",
            expected_hostname,
            target_vip_str
        ));
    }
    Ok(())
}

/// 零回环数据平面流注册表：供认证命名管道或同进程直连直接读写 `DataPlaneTcpStream`，彻底消除 `127.0.0.1` 裸端口暴露。
struct ActiveDirectStream {
    reader: Arc<tokio::sync::Mutex<ReadHalf<easytier_core::gateway::DataPlaneTcpStream>>>,
    writer: Arc<tokio::sync::Mutex<WriteHalf<easytier_core::gateway::DataPlaneTcpStream>>>,
    closed: Arc<AtomicBool>,
    cancel_notify: Arc<tokio::sync::Notify>,
    _permit: OwnedSemaphorePermit,
}

impl ActiveDirectStream {
    fn signal_close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel_notify.notify_waiters();
    }
}

struct StreamRegistry {
    accepting: bool,
    next_id: AtomicU64,
    streams: HashMap<u64, Arc<ActiveDirectStream>>,
}

impl StreamRegistry {
    fn new() -> Self {
        Self {
            accepting: true,
            next_id: AtomicU64::new(1),
            streams: HashMap::new(),
        }
    }

    fn insert(
        &mut self,
        stream: easytier_core::gateway::DataPlaneTcpStream,
        permit: OwnedSemaphorePermit,
    ) -> Result<u64> {
        if !self.accepting {
            return Err(anyhow!("P2P 引擎正在停止，拒绝登记新数据流"));
        }
        let (r, w) = tokio::io::split(stream);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.streams.insert(
            id,
            Arc::new(ActiveDirectStream {
                reader: Arc::new(tokio::sync::Mutex::new(r)),
                writer: Arc::new(tokio::sync::Mutex::new(w)),
                closed: Arc::new(AtomicBool::new(false)),
                cancel_notify: Arc::new(tokio::sync::Notify::new()),
                _permit: permit,
            }),
        );
        Ok(id)
    }

    fn get(&self, id: u64) -> Option<Arc<ActiveDirectStream>> {
        if !self.accepting {
            return None;
        }
        self.streams.get(&id).cloned()
    }

    fn remove(&mut self, id: u64) -> Option<Arc<ActiveDirectStream>> {
        let removed = self.streams.remove(&id);
        if let Some(ref s) = removed {
            s.signal_close();
        }
        removed
    }

    fn close_all(&mut self) -> usize {
        self.accepting = false;
        let count = self.streams.len();
        for s in self.streams.values() {
            s.signal_close();
        }
        self.streams.clear();
        count
    }
}

/// 嵌入式 P2P 引擎运行时句柄
pub struct P2pEngine {
    runtime: Mutex<Option<Runtime>>,
    runtime_handle: Handle,
    manager: Arc<NativeInstanceManager>,
    process_management: NativeProcessManagement,
    protector: Option<Arc<PhysicalNicProtector>>,
    config: P2pConfig,
    egress_policy: EgressPolicy,
    copy_buffer_bytes: usize,
    dataplane_tcp_buffer_bytes: usize,
    instance_name: String,
    instance_id: Uuid,
    running: Arc<AtomicBool>,
    stopped_cleanly: AtomicBool,
    stop_lock: Mutex<()>,
    shutdown_state: Mutex<ShutdownState>,
    host_bridge_state: AtomicU8,
    host_bridge_target: Mutex<Option<HostBridgeTarget>>,
    host_bridge_cv: (Mutex<()>, Condvar),
    task_registry: Arc<Mutex<TaskRegistry>>,
    stream_registry: Arc<Mutex<StreamRegistry>>,
    client_tunnel_quota: Arc<Semaphore>,
    persistent_listener_quota: Arc<Semaphore>,
    local_virtual_ip: Ipv4Addr,
}

impl P2pEngine {
    /// 可取消的同步等待异步执行桥接：在 `task_registry` 单一临界区内原子执行接纳判断、任务派生与句柄登记，
    /// 超时立即通过 `AbortHandle` 取消，并由停机流程完整追踪退出确认。
    fn run_sync_timeout<F, T>(&self, timeout: Duration, fut: F) -> Result<T>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let abort_handle = self.task_registry.lock().spawn_if_active(
            &self.runtime_handle,
            async move {
                let res = fut.await;
                let _ = tx.send(res);
            },
        )?;

        match rx.recv_timeout(timeout) {
            Ok(v) => Ok(v),
            Err(RecvTimeoutError::Timeout) => {
                abort_handle.abort();
                Err(anyhow!(
                    "等待 P2P 内部异步操作超时（{}ms，已取消任务）",
                    timeout.as_millis()
                ))
            }
            Err(RecvTimeoutError::Disconnected) => {
                abort_handle.abort();
                Err(anyhow!("P2P 内部异步任务已中止或运行时已关闭"))
            }
        }
    }

    fn ensure_accepting(&self) -> Result<()> {
        if !self.running.load(Ordering::Acquire) || !self.task_registry.lock().accepting {
            return Err(anyhow!("P2P 引擎已停止"));
        }
        Ok(())
    }

    /// 启动嵌入式 EasyTier No-TUN P2P 引擎
    pub fn start(config: P2pConfig) -> Result<Self> {
        let local_id = config.local_id.trim();
        if local_id.is_empty() || local_id.len() > 64 {
            return Err(anyhow!("local_id 不能为空且长度不得超过 64 字符"));
        }
        if config.anchor_peers.is_empty() {
            return Err(anyhow!("anchor_peers 不能为空，至少需要一个自建锚点节点地址"));
        }
        for uri in &config.anchor_peers {
            validate_anchor_uri(uri)?;
        }
        let net_name = config.network_name.trim();
        let net_secret = config.network_secret.trim();
        if net_name.is_empty() || net_name.len() > 64 {
            return Err(anyhow!("network_name 不能为空且长度不得超过 64 字符"));
        }
        if net_secret.len() < MIN_NETWORK_SECRET_LEN {
            return Err(anyhow!(
                "network_secret 长度不足（至少 {MIN_NETWORK_SECRET_LEN} 字符，建议使用 48 位随机十六进制密钥），拒绝启动"
            ));
        }
        if net_secret == REVOKED_DEMO_SECRET {
            return Err(anyhow!(
                "检测到已撤销的公开示例密钥，请配置你的专属高熵随机 network_secret"
            ));
        }
        if config.enable_kcp_proxy || config.enable_quic_proxy {
            return Err(anyhow!(
                "嵌入式纯用户态内核已编译期禁用 KCP/QUIC 网关代理（防止劫持虚拟端口 21118 或隐式代理本机回环），请将 enable_kcp_proxy 与 enable_quic_proxy 保持为 false"
            ));
        }

        let default_proto = config.default_protocol.trim().to_ascii_lowercase();
        if default_proto != "udp" && default_proto != "tcp" {
            return Err(anyhow!(
                "不支持的 default_protocol: {}（仅允许 udp 或 tcp）",
                config.default_protocol
            ));
        }

        let egress_policy = config.effective_egress_policy();
        let probe_targets = extract_ipv4_probe_targets(&config.anchor_peers);
        let protector = if egress_policy.requires_physical_binding() {
            let p = PhysicalNicProtector::new_with_policy(
                egress_policy,
                config.preferred_physical_nic.clone(),
                probe_targets,
            );
            set_native_socket_protector(Some(p.clone()));
            Some(p)
        } else {
            set_native_socket_protector(None);
            None
        };

        let initial_nic = protector.as_ref().and_then(|p| p.current_info());
        // 同出口 DNS 解析与防 Fake-IP 校验：若启用了物理网卡绕行但找不到可用物理网卡，直接 Fail-Closed 报错不启动
        let resolved_anchors = match resolve_anchor_uris_for_egress(
            &config.anchor_peers,
            egress_policy,
            initial_nic.as_ref(),
        ) {
            Ok(a) => a,
            Err(e) => {
                set_native_socket_protector(None);
                return Err(anyhow!("出口策略 ({}) 初始化失败: {e}", egress_policy.as_str()));
            }
        };

        let dataplane_tcp_buf =
            easytier_core::gateway::set_dataplane_tcp_buffer_size(config.effective_dataplane_tcp_buffer_bytes());
        let copy_buf_bytes = config.effective_copy_buffer_bytes();

        let runtime = Builder::new_multi_thread()
            .worker_threads(config.effective_multi_thread_count().max(4) as usize)
            .thread_name("rustdesk-p2p")
            .enable_all()
            .build()
            .context("创建 P2P Tokio 运行时失败")?;
        let runtime_handle = runtime.handle().clone();

        let manager = Arc::new(native_instance_manager_with_runtime(
            runtime_handle.clone(),
        ));
        let process_management =
            native_process_management(manager.clone(), Arc::new(NoopMutationHooks));

        let local_virtual_ip = rustdesk_id_to_virtual_ip(local_id);
        let instance_name = format!("rd-p2p-{local_id}");
        let hostname = format!("rd-{local_id}");

        let has_phys_nic = initial_nic.is_some();
        let has_verified_ipv6 = initial_nic.as_ref().is_some_and(|n| n.ipv6_index.is_some());
        let toml_str = match Self::build_easytier_toml(
            &config,
            &resolved_anchors,
            &instance_name,
            &hostname,
            local_virtual_ip,
            egress_policy,
            has_phys_nic,
            has_verified_ipv6,
        ) {
            Ok(s) => s,
            Err(e) => {
                safe_drop_runtime(runtime);
                set_native_socket_protector(None);
                return Err(e);
            }
        };

        let toml_cfg = match TomlConfigLoader::new_from_str(&toml_str) {
            Ok(c) => c,
            Err(e) => {
                safe_drop_runtime(runtime);
                set_native_socket_protector(None);
                return Err(anyhow!("解析 EasyTier TOML 配置失败: {e}"));
            }
        };
        let instance_id = toml_cfg.get_id();

        let pm = process_management.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let start_handle = runtime_handle.spawn(async move {
            let res = pm
                .run_owned_network_instance(toml_cfg, ConfigFileControl::STATIC_CONFIG)
                .await;
            let _ = tx.send(res);
        });
        let start_res = match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(res) => res,
            Err(_) => {
                start_handle.abort();
                safe_drop_runtime(runtime);
                set_native_socket_protector(None);
                return Err(anyhow!("启动 EasyTier 实例超时（10s）"));
            }
        };
        if let Err(e) = start_res {
            safe_drop_runtime(runtime);
            set_native_socket_protector(None);
            return Err(anyhow!("启动 EasyTier 实例失败: {e}"));
        }

        tracing::info!(
            "RustDesk 嵌入式 P2P 引擎启动成功: id={}, virtual_ip={}, network={}, egress={}, proto={}, tcp_buf={}KiB, fec={}, instance_id={}",
            local_id,
            local_virtual_ip,
            net_name,
            egress_policy.as_str(),
            default_proto,
            dataplane_tcp_buf / 1024,
            config.enable_udp_fec,
            instance_id
        );

        Ok(Self {
            runtime: Mutex::new(Some(runtime)),
            runtime_handle,
            manager,
            process_management,
            protector,
            config,
            egress_policy,
            copy_buffer_bytes: copy_buf_bytes,
            dataplane_tcp_buffer_bytes: dataplane_tcp_buf,
            instance_name,
            instance_id,
            running: Arc::new(AtomicBool::new(true)),
            stopped_cleanly: AtomicBool::new(false),
            stop_lock: Mutex::new(()),
            shutdown_state: Mutex::new(ShutdownState::new()),
            host_bridge_state: AtomicU8::new(HOST_IDLE),
            host_bridge_target: Mutex::new(None),
            host_bridge_cv: (Mutex::new(()), Condvar::new()),
            task_registry: Arc::new(Mutex::new(TaskRegistry {
                accepting: true,
                handles: Vec::new(),
            })),
            stream_registry: Arc::new(Mutex::new(StreamRegistry::new())),
            client_tunnel_quota: Arc::new(Semaphore::new(MAX_CLIENT_CONCURRENT_CONNS)),
            persistent_listener_quota: Arc::new(Semaphore::new(MAX_PERSISTENT_LISTENERS)),
            local_virtual_ip,
        })
    }

    fn build_easytier_toml(
        config: &P2pConfig,
        effective_anchors: &[String],
        instance_name: &str,
        hostname: &str,
        virtual_ip: Ipv4Addr,
        egress_policy: EgressPolicy,
        has_phys_nic: bool,
        has_verified_ipv6: bool,
    ) -> Result<String> {
        let mut peers_block = String::new();
        for uri in effective_anchors {
            let q = toml_quote(uri.trim())?;
            peers_block.push_str(&format!("[[peer]]\nuri = {q}\n"));
        }

        let mut stun_quoted = Vec::new();
        if config.stun_servers.is_empty() {
            for s in DEFAULT_DIRECT_STUN_SERVERS {
                stun_quoted.push(toml_quote(s)?);
            }
        } else {
            for s in &config.stun_servers {
                stun_quoted.push(toml_quote(s.trim())?);
            }
        }

        let phys_binding = egress_policy.requires_physical_binding();
        let use_easytier_bind_device = !(phys_binding && has_phys_nic);
        // 物理绑定模式下仅在物理网卡具备已验证全局 IPv6 索引时开启 IPv6 监听，避免 [::]:0 报错或绕行泄露
        let enable_ipv6 = if phys_binding && has_phys_nic {
            has_verified_ipv6
        } else {
            true
        };

        let q_inst = toml_quote(instance_name)?;
        let q_host = toml_quote(hostname)?;
        let q_net_name = toml_quote(config.network_name.trim())?;
        let q_net_secret = toml_quote(config.network_secret.trim())?;
        let q_proto = toml_quote(config.default_protocol.trim())?;
        let mt_count = config.effective_multi_thread_count();

        Ok(format!(
            r#"instance_name = {q_inst}
hostname = {q_host}
ipv4 = "{virtual_ip}/16"
dhcp = false
listeners = [
    "udp://0.0.0.0:0",
    "tcp://0.0.0.0:0",
]
stun_servers = [{stun}]

[network_identity]
network_name = {q_net_name}
network_secret = {q_net_secret}

{peers}
[flags]
default_protocol = {q_proto}
no_tun = true
use_smoltcp = true
bind_device = {bind_dev}
enable_ipv6 = {enable_ipv6}
enable_kcp_proxy = {kcp}
enable_quic_proxy = {quic}
disable_kcp_input = {disable_kcp}
disable_quic_input = {disable_quic}
disable_udp_hole_punching = false
disable_sym_hole_punching = false
disable_tcp_hole_punching = false
disable_upnp = false
latency_first = true
multi_thread = true
multi_thread_count = {mt_count}
enable_encryption = true
enable_udp_fec = {udp_fec}
"#,
            stun = stun_quoted.join(", "),
            peers = peers_block,
            bind_dev = use_easytier_bind_device,
            enable_ipv6 = enable_ipv6,
            kcp = config.enable_kcp_proxy,
            quic = config.enable_quic_proxy,
            disable_kcp = !config.enable_kcp_proxy,
            disable_quic = !config.enable_quic_proxy,
            udp_fec = config.enable_udp_fec,
        ))
    }

    pub fn local_virtual_ip(&self) -> Ipv4Addr {
        self.local_virtual_ip
    }

    /// 获取当前受控端绑定权：仅对完全相同的 `requested` 目标返回幂等成功；
    /// 若已绑定到不同端口或模式，明确返回重绑冲突错误（拒绝静默转发至旧端口）。
    fn acquire_host_binding_slot(&self, requested: HostBridgeTarget) -> Result<bool> {
        let (lock, cv) = &self.host_bridge_cv;
        let mut guard = lock.lock();
        loop {
            if !self.running.load(Ordering::Acquire) {
                return Err(anyhow!("P2P 引擎已停止"));
            }
            match self.host_bridge_state.load(Ordering::Acquire) {
                HOST_READY => {
                    let current_target = *self.host_bridge_target.lock();
                    if current_target == Some(requested) {
                        return Ok(true);
                    }
                    return Err(anyhow!(
                        "受控端虚拟 21118 已绑定至 {:?}，不能静默切换为 {:?}，请先停止引擎后再重新绑定",
                        current_target,
                        requested
                    ));
                }
                HOST_IDLE => {
                    self.host_bridge_state.store(HOST_BINDING, Ordering::Release);
                    return Ok(false);
                }
                _ => {
                    cv.wait_for(&mut guard, Duration::from_millis(100));
                }
            }
        }
    }

    fn finish_host_binding_slot(&self, bound_target: Option<HostBridgeTarget>) {
        let (lock, cv) = &self.host_bridge_cv;
        let _guard = lock.lock();
        *self.host_bridge_target.lock() = bound_target;
        self.host_bridge_state.store(
            if bound_target.is_some() {
                HOST_READY
            } else {
                HOST_IDLE
            },
            Ordering::Release,
        );
        cv.notify_all();
    }

    fn bind_data_plane_tcp_with_retry(
        &self,
        local_port: u16,
        total_timeout: Duration,
    ) -> Result<easytier_core::gateway::DataPlaneTcpListener> {
        let manager = self.manager.clone();
        let inst_id = self.instance_id;
        let running = self.running.clone();
        self.run_sync_timeout(total_timeout + Duration::from_millis(500), async move {
            let deadline = tokio::time::Instant::now() + total_timeout;
            loop {
                if !running.load(Ordering::Acquire) {
                    return Err(anyhow!("P2P 引擎已停止，取消端口绑定"));
                }
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(anyhow!(
                        "等待 EasyTier data-plane 运行时就绪并绑定端口 {local_port} 超时"
                    ));
                }
                match manager
                    .data_plane_tcp_bind(&inst_id, local_port, remaining.min(Duration::from_secs(2)))
                    .await
                {
                    Ok(listener) => return Ok(listener),
                    Err(e) => {
                        let msg = e.to_string();
                        let is_warming_up = msg.contains("data-plane runtime is not running")
                            || msg.contains("not found");
                        if !is_warming_up || !running.load(Ordering::Acquire) {
                            return Err(e);
                        }
                        tokio::time::sleep(Duration::from_millis(60)).await;
                    }
                }
            }
        })?
    }

    async fn connect_data_plane_with_retry(
        manager: &Arc<NativeInstanceManager>,
        inst_id: &Uuid,
        dst_vaddr: SocketAddr,
        total_timeout: Duration,
    ) -> Result<easytier_core::gateway::DataPlaneTcpStream> {
        let deadline = tokio::time::Instant::now() + total_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!("连接对端 P2P 虚拟地址 {dst_vaddr} 超时"));
            }
            match manager
                .data_plane_tcp_connect(inst_id, dst_vaddr, remaining)
                .await
            {
                Ok(s) => return Ok(s),
                Err(e)
                    if e.to_string()
                        .contains("data-plane runtime is not running") =>
                {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// 受控端模式：在虚拟端口 `VIRTUAL_RUSTDESK_PORT (21118)` 启动用户态监听，
    /// 并将所有入站主/子任务均纳入 `task_registry` 供停机统一回收。
    pub fn start_host_bridge(&self, local_rustdesk_port: u16) -> Result<()> {
        if local_rustdesk_port == 0 {
            return Err(anyhow!("local_rustdesk_port 不能为 0"));
        }
        self.ensure_accepting()?;

        let requested = HostBridgeTarget::ForwardPort(local_rustdesk_port);
        if self.acquire_host_binding_slot(requested)? {
            return Ok(());
        }

        let bind_res = self
            .bind_data_plane_tcp_with_retry(VIRTUAL_RUSTDESK_PORT, Duration::from_secs(15))
            .context("在 EasyTier 用户态协议栈绑定虚拟监听端口 21118 失败");
        let mut listener = match bind_res {
            Ok(l) => l,
            Err(e) => {
                self.finish_host_binding_slot(None);
                return Err(e);
            }
        };

        let target_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_rustdesk_port));
        let conn_limiter = Arc::new(Semaphore::new(MAX_HOST_CONCURRENT_CONNS));
        let running = self.running.clone();
        let registry = self.task_registry.clone();
        let rt_handle_child = self.runtime_handle.clone();
        let copy_buf = self.copy_buffer_bytes;

        let spawn_res = self.task_registry.lock().spawn_if_active(
            &self.runtime_handle,
            async move {
                while running.load(Ordering::Acquire) {
                    match listener.accept().await {
                        Ok((mut dp_stream, peer_vaddr)) => {
                            let Ok(permit) = conn_limiter.clone().try_acquire_owned() else {
                                tracing::warn!(
                                    "受控端并发连接达到上限({})，拒绝来自 {} 的入站连接",
                                    MAX_HOST_CONCURRENT_CONNS,
                                    peer_vaddr
                                );
                                continue;
                            };
                            tracing::info!("收到来自虚拟地址 {} 的 P2P 入站远控连接", peer_vaddr);
                            let _ = registry.lock().spawn_if_active(&rt_handle_child, async move {
                                let _permit = permit;
                                match TcpStream::connect(target_addr).await {
                                    Ok(mut local_stream) => {
                                        let _ = local_stream.set_nodelay(true);
                                        if let Err(e) = copy_bidirectional_with_sizes(
                                            &mut dp_stream,
                                            &mut local_stream,
                                            copy_buf,
                                            copy_buf,
                                        )
                                        .await
                                        {
                                            tracing::debug!(
                                                "受控端桥接会话结束 ({}): {}",
                                                peer_vaddr,
                                                e
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!(
                                            "受控端连接本机 RustDesk 服务 {} 失败: {}",
                                            target_addr,
                                            e
                                        );
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            if !running.load(Ordering::Acquire) {
                                break;
                            }
                            tracing::warn!("受控端虚拟监听 accept 异常: {}", e);
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                }
            },
        );

        if let Err(e) = spawn_res {
            self.finish_host_binding_slot(None);
            return Err(e);
        }
        self.finish_host_binding_slot(Some(requested));
        tracing::info!(
            "受控端 P2P 虚拟桥接已就绪: virtual {}:{} -> local {}",
            self.local_virtual_ip,
            VIRTUAL_RUSTDESK_PORT,
            target_addr
        );
        Ok(())
    }

    /// 受控端内置吞吐/延迟压测服务端（用于独立基准测试）
    pub fn start_echo_benchmark_server(&self) -> Result<()> {
        self.ensure_accepting()?;
        let requested = HostBridgeTarget::Benchmark;
        if self.acquire_host_binding_slot(requested)? {
            return Ok(());
        }

        let mut listener = match self
            .bind_data_plane_tcp_with_retry(VIRTUAL_RUSTDESK_PORT, Duration::from_secs(15))
            .context("绑定压测虚拟监听端口 21118 失败")
        {
            Ok(l) => l,
            Err(e) => {
                self.finish_host_binding_slot(None);
                return Err(e);
            }
        };

        let conn_limiter = Arc::new(Semaphore::new(MAX_HOST_CONCURRENT_CONNS));
        let running = self.running.clone();
        let registry = self.task_registry.clone();
        let rt_handle_child = self.runtime_handle.clone();

        let spawn_res = self.task_registry.lock().spawn_if_active(
            &self.runtime_handle,
            async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                while running.load(Ordering::Acquire) {
                    match listener.accept().await {
                        Ok((mut stream, peer_vaddr)) => {
                            let Ok(permit) = conn_limiter.clone().try_acquire_owned() else {
                                continue;
                            };
                            tracing::info!("压测服务端接受来自 {} 的连接", peer_vaddr);
                            let _ = registry.lock().spawn_if_active(&rt_handle_child, async move {
                                let _permit = permit;
                                let mut buf = vec![0u8; 64 * 1024];
                                let mut mode = [0u8; 1];
                                if tokio::time::timeout(
                                    Duration::from_secs(5),
                                    stream.read_exact(&mut mode),
                                )
                                .await
                                .is_err()
                                {
                                    return;
                                }
                                if mode[0] == b'P' {
                                    while let Ok(Ok(n)) = tokio::time::timeout(
                                        Duration::from_secs(10),
                                        stream.read(&mut buf),
                                    )
                                    .await
                                    {
                                        if n == 0 {
                                            break;
                                        }
                                        if stream.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                } else {
                                    let mut total: u64 = 0;
                                    while let Ok(Ok(n)) = tokio::time::timeout(
                                        Duration::from_secs(10),
                                        stream.read(&mut buf),
                                    )
                                    .await
                                    {
                                        if n == 0 {
                                            break;
                                        }
                                        total += n as u64;
                                    }
                                    let _ = stream.write_all(&total.to_le_bytes()).await;
                                    let _ = stream.flush().await;
                                    tracing::info!(
                                        "压测灌包结束 ({}), 服务端确认接收 {} 字节",
                                        peer_vaddr,
                                        total
                                    );
                                }
                            });
                        }
                        Err(e) => {
                            if !running.load(Ordering::Acquire) {
                                break;
                            }
                            tracing::warn!("压测服务端 accept 异常: {}", e);
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                }
            },
        );

        if let Err(e) = spawn_res {
            self.finish_host_binding_slot(None);
            return Err(e);
        }
        self.finish_host_binding_slot(Some(requested));
        tracing::info!(
            "内置 P2P 压测服务端已监听: virtual {}:{}",
            self.local_virtual_ip,
            VIRTUAL_RUSTDESK_PORT
        );
        Ok(())
    }

    /// 控制端模式：在本地 127.0.0.1 开启 TCP 入口（一次性与常驻模式均严格校验目标路由唯一性与并发配额）。
    pub fn open_client_tunnel(
        &self,
        peer_rustdesk_id: &str,
        bind_port: u16,
        one_shot: bool,
    ) -> Result<u16> {
        self.ensure_accepting()?;
        let peer_id_trimmed = peer_rustdesk_id.trim().to_owned();
        if peer_id_trimmed.is_empty() || peer_id_trimmed.len() > 64 {
            return Err(anyhow!("目标 peer_rustdesk_id 非法"));
        }
        let peer_vip = rustdesk_id_to_virtual_ip(&peer_id_trimmed);
        let dst_vaddr = SocketAddr::V4(SocketAddrV4::new(peer_vip, VIRTUAL_RUSTDESK_PORT));
        let manager = self.manager.clone();
        let inst_id = self.instance_id;
        let running = self.running.clone();
        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, bind_port));

        if one_shot {
            let tunnel_permit = self
                .client_tunnel_quota
                .clone()
                .try_acquire_owned()
                .map_err(|_| anyhow!("控制端并发隧道配额已满({})", MAX_CLIENT_CONCURRENT_CONNS))?;

            let pid_for_check = peer_id_trimmed.clone();
            let (listener, actual_port, mut preconnected_dp, accept_deadline) =
                self.run_sync_timeout(Duration::from_secs(6), async move {
                    // 1. 拨号前按去重 peer_id 核验目标虚拟 IP 唯一归属
                    verify_unique_peer_route_async(&manager, &inst_id, &pid_for_check, peer_vip)
                        .await?;

                    // 2. 端到端预建链至远端虚拟端口 21118（4 秒有界超时，确保远端未监听时快速触发原生回落）
                    let dp_stream = Self::connect_data_plane_with_retry(
                        &manager,
                        &inst_id,
                        dst_vaddr,
                        Duration::from_secs(4),
                    )
                    .await
                    .with_context(|| format!("远端 P2P 服务 {} 不可达，触发原生回落", dst_vaddr))?;

                    let listener = TcpListener::bind(bind_addr)
                        .await
                        .with_context(|| format!("绑定本地客户端桥接端口 {} 失败", bind_addr))?;
                    let actual_port = listener.local_addr()?.port();
                    let accept_deadline = tokio::time::Instant::now() + ONE_SHOT_ACCEPT_TTL;
                    Ok::<_, anyhow::Error>((listener, actual_port, dp_stream, accept_deadline))
                })??;

            // 发布端口前校验绝对截止时间，避免调度延迟导致返回已过期端口
            if tokio::time::Instant::now() >= accept_deadline {
                return Err(anyhow!("一次性回环监听在发布前已超过 TTL 截止时间"));
            }

            let copy_buf = self.copy_buffer_bytes;
            self.task_registry.lock().spawn_if_active(
                &self.runtime_handle,
                async move {
                    let _permit = tunnel_permit;
                    match tokio::time::timeout_at(accept_deadline, listener.accept()).await {
                        Ok(Ok((mut local_stream, _))) => {
                            drop(listener);
                            if tokio::time::Instant::now() >= accept_deadline {
                                tracing::warn!("控制端一次性回环接入已过截止时间，丢弃连接");
                                return;
                            }
                            let _ = local_stream.set_nodelay(true);
                            if let Err(e) = copy_bidirectional_with_sizes(
                                &mut local_stream,
                                &mut preconnected_dp,
                                copy_buf,
                                copy_buf,
                            )
                            .await
                            {
                                tracing::debug!("控制端一次性 P2P 桥接会话结束 ({}): {}", dst_vaddr, e);
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::warn!("控制端一次性回环监听异常 ({}): {}", dst_vaddr, e);
                        }
                        Err(_) => {
                            tracing::warn!(
                                "控制端一次性回环端口 127.0.0.1:{} 超过 {}s 未被接入，已自动释放",
                                actual_port,
                                ONE_SHOT_ACCEPT_TTL.as_secs()
                            );
                        }
                    }
                },
            )?;
            tracing::info!(
                "控制端一次性 P2P 隧道已端到端预建链: 127.0.0.1:{} -> peer={} ({}, TTL={}s)",
                actual_port,
                peer_id_trimmed,
                dst_vaddr,
                ONE_SHOT_ACCEPT_TTL.as_secs()
            );
            return Ok(actual_port);
        }

        // 长驻桥接模式（伴侣版）：受常驻监听上限与共享并发连接配额约束，且每次新连接均执行路由唯一性核验
        let listener_permit = self
            .persistent_listener_quota
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow!("常驻桥接监听数量已达上限({})", MAX_PERSISTENT_LISTENERS))?;

        let (listener, actual_port) = self.run_sync_timeout(Duration::from_secs(5), async move {
            let listener = TcpListener::bind(bind_addr)
                .await
                .with_context(|| format!("绑定本地客户端桥接端口 {} 失败", bind_addr))?;
            let actual_port = listener.local_addr()?.port();
            Ok::<_, anyhow::Error>((listener, actual_port))
        })??;

        let conn_quota = self.client_tunnel_quota.clone();
        let registry = self.task_registry.clone();
        let rt_handle_child = self.runtime_handle.clone();
        let target_id_for_loop = peer_id_trimmed.clone();
        let copy_buf = self.copy_buffer_bytes;
        self.task_registry.lock().spawn_if_active(
            &self.runtime_handle,
            async move {
                let _listener_permit = listener_permit;
                while running.load(Ordering::Acquire) {
                    match listener.accept().await {
                        Ok((mut local_stream, _)) => {
                            let Ok(permit) = conn_quota.clone().try_acquire_owned() else {
                                tracing::warn!(
                                    "控制端并发连接达到上限({})，拒绝新连接",
                                    MAX_CLIENT_CONCURRENT_CONNS
                                );
                                continue;
                            };
                            let _ = local_stream.set_nodelay(true);
                            let mgr = manager.clone();
                            let pid_check = target_id_for_loop.clone();
                            let _ = registry.lock().spawn_if_active(&rt_handle_child, async move {
                                let _permit = permit;
                                if let Err(e) = verify_unique_peer_route_async(
                                    &mgr, &inst_id, &pid_check, peer_vip,
                                )
                                .await
                                {
                                    tracing::warn!("常驻桥接拒绝拨号 ({}): {}", dst_vaddr, e);
                                    return;
                                }
                                match Self::connect_data_plane_with_retry(
                                    &mgr,
                                    &inst_id,
                                    dst_vaddr,
                                    Duration::from_secs(10),
                                )
                                .await
                                {
                                    Ok(mut dp_stream) => {
                                        tracing::info!("P2P 用户态数据平面已连通 {}", dst_vaddr);
                                        if let Err(e) = copy_bidirectional_with_sizes(
                                            &mut local_stream,
                                            &mut dp_stream,
                                            copy_buf,
                                            copy_buf,
                                        )
                                        .await
                                        {
                                            tracing::debug!(
                                                "控制端 P2P 桥接会话结束 ({}): {}",
                                                dst_vaddr,
                                                e
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!(
                                            "连接对端 P2P 虚拟地址 {} 失败: {}",
                                            dst_vaddr,
                                            e
                                        );
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!("控制端本地桥接监听异常: {}", e);
                            break;
                        }
                    }
                }
            },
        )?;
        tracing::info!(
            "控制端常驻 P2P 隧道入口已开启: 127.0.0.1:{} -> peer={} ({})",
            actual_port,
            peer_id_trimmed,
            dst_vaddr
        );
        Ok(actual_port)
    }

    /// V2 零回环数据流打开接口：严格校验路由唯一性并直接建立至目标虚拟 21118 的 `DataPlaneTcpStream`，
    /// 返回进程内受控流句柄 ID（不监听任何 `127.0.0.1` 裸端口，彻底杜绝同机进程抢连劫持）。
    pub fn open_client_stream(&self, peer_rustdesk_id: &str, timeout: Duration) -> Result<u64> {
        self.ensure_accepting()?;
        let peer_id_trimmed = peer_rustdesk_id.trim().to_owned();
        if peer_id_trimmed.is_empty() || peer_id_trimmed.len() > 64 {
            return Err(anyhow!("目标 peer_rustdesk_id 非法"));
        }
        let permit = self
            .client_tunnel_quota
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow!("控制端并发数据流配额已满({})", MAX_CLIENT_CONCURRENT_CONNS))?;

        let peer_vip = rustdesk_id_to_virtual_ip(&peer_id_trimmed);
        let dst_vaddr = SocketAddr::V4(SocketAddrV4::new(peer_vip, VIRTUAL_RUSTDESK_PORT));
        let manager = self.manager.clone();
        let inst_id = self.instance_id;
        let dial_timeout = timeout.clamp(Duration::from_millis(500), Duration::from_secs(15));
        let pid_check = peer_id_trimmed.clone();

        let dp_stream = self.run_sync_timeout(dial_timeout + Duration::from_secs(2), async move {
            verify_unique_peer_route_async(&manager, &inst_id, &pid_check, peer_vip).await?;
            Self::connect_data_plane_with_retry(&manager, &inst_id, dst_vaddr, dial_timeout)
                .await
                .with_context(|| format!("远端 P2P 服务 {} 不可达", dst_vaddr))
        })??;

        let stream_id = self.stream_registry.lock().insert(dp_stream, permit)?;
        tracing::info!(
            "已建立零回环 P2P 直接数据流: stream_id={}, peer={} ({})",
            stream_id,
            peer_id_trimmed,
            dst_vaddr
        );
        Ok(stream_id)
    }

    /// 零分配热路径：直接从零回环数据流读取字节到调用方 `dst` 切片；
    /// 成功返回 `Ok(Some(n))`（`n == 0` 表示 EOF），超时返回 `Ok(None)`，流关闭/引擎停机时瞬时唤醒返回。
    pub fn stream_read_into(
        &self,
        stream_id: u64,
        dst: &mut [u8],
        timeout: Duration,
    ) -> Result<Option<usize>> {
        self.ensure_accepting()?;
        if dst.is_empty() {
            return Ok(Some(0));
        }
        let handle = self
            .stream_registry
            .lock()
            .get(stream_id)
            .ok_or_else(|| anyhow!("无效或已关闭的 P2P 数据流句柄: {stream_id}"))?;
        if handle.closed.load(Ordering::Acquire) {
            return Ok(Some(0));
        }
        let capped = dst.len().min(MAX_COPY_BUFFER_BYTES);
        let target = &mut dst[..capped];
        let wait_dur = timeout.clamp(Duration::from_millis(10), Duration::from_secs(30));

        if tokio::runtime::Handle::try_current().is_err() {
            if !self.running.load(Ordering::Acquire) {
                return Ok(Some(0));
            }
            let reader = handle.reader.clone();
            let closed = handle.closed.clone();
            let cancel_notify = handle.cancel_notify.clone();
            let running = self.running.clone();
            return self.runtime_handle.block_on(async move {
                let mut guard = {
                    let notified = cancel_notify.notified();
                    tokio::pin!(notified);
                    let _ = notified.as_mut().enable();
                    if closed.load(Ordering::Acquire) || !running.load(Ordering::Acquire) {
                        return Ok(Some(0));
                    }
                    tokio::select! {
                        biased;
                        _ = &mut notified => return Ok(Some(0)),
                        g = reader.lock() => g,
                    }
                };
                let notified = cancel_notify.notified();
                tokio::pin!(notified);
                let _ = notified.as_mut().enable();
                if closed.load(Ordering::Acquire) || !running.load(Ordering::Acquire) {
                    return Ok(Some(0));
                }
                tokio::select! {
                    biased;
                    _ = &mut notified => Ok(Some(0)),
                    res = tokio::time::timeout(wait_dur, guard.read(target)) => match res {
                        Ok(Ok(n)) => Ok(Some(n)),
                        Ok(Err(e)) => Err(anyhow!("读取 P2P 数据流失败: {e}")),
                        Err(_) => Ok(None),
                    }
                }
            });
        }

        // 若调用方位于本 DLL 同一个 Tokio 异步工作线程中（例如单元测试），回退至任务桥接避免嵌套 block_on panic
        let reader = handle.reader.clone();
        let closed = handle.closed.clone();
        let cancel_notify = handle.cancel_notify.clone();
        let running = self.running.clone();
        let bytes_opt = self.run_sync_timeout(wait_dur + Duration::from_millis(500), async move {
            let mut guard = {
                let notified = cancel_notify.notified();
                tokio::pin!(notified);
                let _ = notified.as_mut().enable();
                if closed.load(Ordering::Acquire) || !running.load(Ordering::Acquire) {
                    return Ok(Some(Vec::new()));
                }
                tokio::select! {
                    biased;
                    _ = &mut notified => return Ok(Some(Vec::new())),
                    g = reader.lock() => g,
                }
            };
            let notified = cancel_notify.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            if closed.load(Ordering::Acquire) || !running.load(Ordering::Acquire) {
                return Ok(Some(Vec::new()));
            }
            let mut buf = vec![0u8; capped];
            tokio::select! {
                biased;
                _ = &mut notified => Ok(Some(Vec::new())),
                res = tokio::time::timeout(wait_dur, guard.read(&mut buf)) => match res {
                    Ok(Ok(n)) => {
                        buf.truncate(n);
                        Ok(Some(buf))
                    }
                    Ok(Err(e)) => Err(anyhow!("读取 P2P 数据流失败: {e}")),
                    Err(_) => Ok(None),
                }
            }
        })??;
        match bytes_opt {
            Some(bytes) => {
                let n = bytes.len().min(target.len());
                target[..n].copy_from_slice(&bytes[..n]);
                Ok(Some(n))
            }
            None => Ok(None),
        }
    }

    /// 从零回环数据流读取最多 `max_len` 字节；超时返回 `Ok(None)`，EOF 返回 `Ok(Some(Vec::new()))`。
    pub fn stream_read(
        &self,
        stream_id: u64,
        max_len: usize,
        timeout: Duration,
    ) -> Result<Option<Vec<u8>>> {
        if max_len == 0 {
            self.ensure_accepting()?;
            return Ok(Some(Vec::new()));
        }
        let mut buf = vec![0u8; max_len.min(MAX_COPY_BUFFER_BYTES)];
        match self.stream_read_into(stream_id, &mut buf, timeout)? {
            Some(n) => {
                buf.truncate(n);
                Ok(Some(buf))
            }
            None => Ok(None),
        }
    }

    /// 零分配热路径：向零回环数据流直接写入调用方切片；超时返回 `Ok(None)`，成功返回实际写入字节数 `Ok(Some(n))`。
    pub fn stream_write(
        &self,
        stream_id: u64,
        data: &[u8],
        timeout: Duration,
    ) -> Result<Option<usize>> {
        self.ensure_accepting()?;
        if data.is_empty() {
            return Ok(Some(0));
        }
        let handle = self
            .stream_registry
            .lock()
            .get(stream_id)
            .ok_or_else(|| anyhow!("无效或已关闭的 P2P 数据流句柄: {stream_id}"))?;
        if handle.closed.load(Ordering::Acquire) {
            return Err(anyhow!("P2P 数据流句柄已关闭: {stream_id}"));
        }
        let src = &data[..data.len().min(MAX_COPY_BUFFER_BYTES)];
        let wait_dur = timeout.clamp(Duration::from_millis(10), Duration::from_secs(30));

        if tokio::runtime::Handle::try_current().is_err() {
            if !self.running.load(Ordering::Acquire) {
                return Err(anyhow!("P2P 引擎已停止"));
            }
            let writer = handle.writer.clone();
            let closed = handle.closed.clone();
            let cancel_notify = handle.cancel_notify.clone();
            let running = self.running.clone();
            return self.runtime_handle.block_on(async move {
                let mut guard = {
                    let notified = cancel_notify.notified();
                    tokio::pin!(notified);
                    let _ = notified.as_mut().enable();
                    if closed.load(Ordering::Acquire) || !running.load(Ordering::Acquire) {
                        return Err(anyhow!("P2P 数据流已关闭"));
                    }
                    tokio::select! {
                        biased;
                        _ = &mut notified => return Err(anyhow!("P2P 数据流已关闭")),
                        g = writer.lock() => g,
                    }
                };
                let notified = cancel_notify.notified();
                tokio::pin!(notified);
                let _ = notified.as_mut().enable();
                if closed.load(Ordering::Acquire) || !running.load(Ordering::Acquire) {
                    return Err(anyhow!("P2P 数据流已关闭"));
                }
                tokio::select! {
                    biased;
                    _ = &mut notified => Err(anyhow!("P2P 数据流已关闭")),
                    res = tokio::time::timeout(wait_dur, guard.write(src)) => match res {
                        Ok(Ok(n)) => Ok(Some(n)),
                        Ok(Err(e)) => Err(anyhow!("写入 P2P 数据流失败: {e}")),
                        Err(_) => Ok(None),
                    }
                }
            });
        }

        let payload = src.to_vec();
        let writer = handle.writer.clone();
        let closed = handle.closed.clone();
        let cancel_notify = handle.cancel_notify.clone();
        let running = self.running.clone();
        self.run_sync_timeout(wait_dur + Duration::from_millis(500), async move {
            let mut guard = {
                let notified = cancel_notify.notified();
                tokio::pin!(notified);
                let _ = notified.as_mut().enable();
                if closed.load(Ordering::Acquire) || !running.load(Ordering::Acquire) {
                    return Err(anyhow!("P2P 数据流已关闭"));
                }
                tokio::select! {
                    biased;
                    _ = &mut notified => return Err(anyhow!("P2P 数据流已关闭")),
                    g = writer.lock() => g,
                }
            };
            let notified = cancel_notify.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            if closed.load(Ordering::Acquire) || !running.load(Ordering::Acquire) {
                return Err(anyhow!("P2P 数据流已关闭"));
            }
            tokio::select! {
                biased;
                _ = &mut notified => Err(anyhow!("P2P 数据流已关闭")),
                res = tokio::time::timeout(wait_dur, guard.write(&payload)) => match res {
                    Ok(Ok(n)) => Ok(Some(n)),
                    Ok(Err(e)) => Err(anyhow!("写入 P2P 数据流失败: {e}")),
                    Err(_) => Ok(None),
                }
            }
        })?
    }

    /// 优雅半关闭写方向（发送 FIN）并唤醒阻塞中的读写调用
    pub fn stream_shutdown(&self, stream_id: u64) -> Result<()> {
        let Some(handle) = self.stream_registry.lock().get(stream_id) else {
            return Ok(());
        };
        handle.signal_close();
        let writer = handle.writer.clone();
        self.run_sync_timeout(Duration::from_secs(2), async move {
            let mut guard = writer.lock().await;
            let _ = tokio::time::timeout(Duration::from_secs(1), guard.shutdown()).await;
        })?;
        Ok(())
    }

    /// 关闭并释放零回环数据流句柄及其并发配额
    pub fn stream_close(&self, stream_id: u64) {
        let _ = self.stream_registry.lock().remove(stream_id);
    }

    /// 在控制端直接对目标节点执行带全链路超时的 RTT 与接收端字节确认吞吐压测
    pub fn run_benchmark(&self, peer_rustdesk_id: &str, duration_secs: u64) -> Result<(f64, f64)> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        self.ensure_accepting()?;
        let peer_id_trimmed = peer_rustdesk_id.trim().to_owned();
        let peer_vip = rustdesk_id_to_virtual_ip(&peer_id_trimmed);
        let dst_vaddr = SocketAddr::V4(SocketAddrV4::new(peer_vip, VIRTUAL_RUSTDESK_PORT));
        let manager = self.manager.clone();
        let inst_id = self.instance_id;
        let total_budget = Duration::from_secs(duration_secs.saturating_add(35));

        self.run_sync_timeout(total_budget, async move {
            verify_unique_peer_route_async(&manager, &inst_id, &peer_id_trimmed, peer_vip).await?;

            let mut ping_stream = Self::connect_data_plane_with_retry(
                &manager,
                &inst_id,
                dst_vaddr,
                Duration::from_secs(12),
            )
            .await
            .context("压测 Ping 连接对端失败")?;
            tokio::time::timeout(Duration::from_secs(3), ping_stream.write_all(b"P"))
                .await
                .context("压测 Ping 发送模式头超时")??;

            let mut rtts = Vec::with_capacity(10);
            let payload = [0xABu8; 64];
            let mut resp = [0u8; 64];
            for idx in 0..10 {
                let t0 = Instant::now();
                tokio::time::timeout(Duration::from_secs(3), async {
                    ping_stream.write_all(&payload).await?;
                    ping_stream.read_exact(&mut resp).await?;
                    Ok::<(), std::io::Error>(())
                })
                .await
                .with_context(|| format!("压测第 {} 次 Ping RTT 超时", idx + 1))??;
                rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            drop(ping_stream);
            let avg_rtt_ms = rtts.iter().sum::<f64>() / rtts.len() as f64;

            let mut bw_stream = Self::connect_data_plane_with_retry(
                &manager,
                &inst_id,
                dst_vaddr,
                Duration::from_secs(12),
            )
            .await
            .context("压测吞吐连接对端失败")?;
            tokio::time::timeout(Duration::from_secs(3), bw_stream.write_all(b"B"))
                .await
                .context("压测灌包发送模式头超时")??;

            let chunk = vec![0x55u8; 32 * 1024];
            let start = Instant::now();
            let bw_deadline = tokio::time::Instant::now() + Duration::from_secs(duration_secs);
            loop {
                if tokio::time::Instant::now() >= bw_deadline {
                    break;
                }
                match tokio::time::timeout_at(bw_deadline, bw_stream.write_all(&chunk)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(e).context("压测灌包写入失败"),
                    Err(_) => break,
                }
            }
            tokio::time::timeout(Duration::from_secs(5), bw_stream.shutdown())
                .await
                .context("压测发送端 shutdown 超时")??;

            let mut ack_buf = [0u8; 8];
            tokio::time::timeout(Duration::from_secs(10), bw_stream.read_exact(&mut ack_buf))
                .await
                .context("等待压测接收端确认总字节数超时")?
                .context("读取压测接收端确认字节数失败")?;
            let confirmed_bytes = u64::from_le_bytes(ack_buf);
            if confirmed_bytes == 0 {
                return Err(anyhow!("压测接收端确认字节数为 0，链路无效"));
            }
            let elapsed = start.elapsed().as_secs_f64().max(0.001);
            let mbps = (confirmed_bytes as f64 * 8.0) / (elapsed * 1_000_000.0);
            Ok((avg_rtt_ms, mbps))
        })?
    }

    /// 采集当前引擎实时遥测状态（单次一致物理网卡快照 + 2 秒同步截止时间）
    pub fn collect_status(&self) -> EngineStatus {
        let (nic, nic_degraded) = self
            .protector
            .as_ref()
            .map(|p| p.snapshot())
            .unwrap_or((None, false));
        let mut status = EngineStatus {
            running: self.running.load(Ordering::Acquire),
            local_id: self.config.local_id.clone(),
            local_virtual_ip: self.local_virtual_ip.to_string(),
            egress_policy: self.egress_policy.as_str().to_owned(),
            proxy_tun_detected: detect_local_proxy_tun_name(),
            default_protocol: self.config.default_protocol.clone(),
            enable_udp_fec: self.config.enable_udp_fec,
            dataplane_tcp_buffer_bytes: self.dataplane_tcp_buffer_bytes,
            physical_nic: nic,
            nic_degraded,
            udp_nat_type: "Detecting".to_owned(),
            public_ipv4: None,
            peers: Vec::new(),
            raw_error: None,
        };

        let mgr = self.manager.clone();
        let infos =
            match self.run_sync_timeout(STATUS_QUERY_TIMEOUT, async move {
                mgr.collect_network_infos().await
            }) {
                Ok(Ok(m)) => m,
                Ok(Err(e)) => {
                    status.raw_error = Some(e.to_string());
                    return status;
                }
                Err(e) => {
                    status.raw_error = Some(e.to_string());
                    return status;
                }
            };

        let Some(info) = infos.get(&self.instance_id) else {
            status.raw_error = Some("实例尚未就绪".to_owned());
            return status;
        };

        let Ok(val) = serde_json::to_value(info) else {
            return status;
        };

        if let Some(my_node) = val.get("my_node_info") {
            if let Some(stun) = my_node.get("stun_info") {
                if let Some(nat) = stun.get("udp_nat_type") {
                    status.udp_nat_type = format_nat_type(nat);
                }
                if let Some(ips) = stun.get("public_ip").and_then(|v| v.as_array()) {
                    if let Some(first) = ips.first().and_then(|v| v.as_str()) {
                        status.public_ipv4 = Some(first.to_owned());
                    }
                }
            }
        }

        if let Some(pairs) = val.get("peer_route_pairs").and_then(|v| v.as_array()) {
            for pair in pairs {
                let route = pair.get("route");
                let peer = pair.get("peer");

                let peer_id = route
                    .and_then(|r| r.get("peer_id"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;
                let hostname = route
                    .and_then(|r| r.get("hostname"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let cost = route
                    .and_then(|r| r.get("cost"))
                    .and_then(|v| v.as_i64())
                    .unwrap_or(99) as i32;
                let virtual_ip = extract_route_ipv4(route).unwrap_or_default();

                let mut tunnel_protos = Vec::new();
                let mut best_lat_us: Option<u64> = None;
                let mut best_loss: f64 = 0.0;
                let mut rx_bytes: u64 = 0;
                let mut tx_bytes: u64 = 0;

                if let Some(conns) = peer.and_then(|p| p.get("conns")).and_then(|v| v.as_array()) {
                    for c in conns {
                        if let Some(proto) = c
                            .get("tunnel")
                            .and_then(|t| t.get("tunnel_type"))
                            .and_then(|v| v.as_str())
                        {
                            if !tunnel_protos.iter().any(|p| p == proto) {
                                tunnel_protos.push(proto.to_owned());
                            }
                        }
                        if let Some(stats) = c.get("stats") {
                            if let Some(lat) = stats.get("latency_us").and_then(|v| v.as_u64()) {
                                if lat > 0 {
                                    best_lat_us = Some(match best_lat_us {
                                        Some(prev) => prev.min(lat),
                                        None => lat,
                                    });
                                }
                            }
                            rx_bytes += stats.get("rx_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                            tx_bytes += stats.get("tx_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                        }
                        if let Some(loss) = c.get("loss_rate").and_then(|v| v.as_f64()) {
                            best_loss = loss;
                        }
                    }
                }

                let latency_ms = if let Some(us) = best_lat_us {
                    us as f64 / 1000.0
                } else {
                    route
                        .and_then(|r| r.get("path_latency"))
                        .and_then(|v| v.as_i64())
                        .map(|v| v as f64)
                        .unwrap_or(0.0)
                };

                let is_p2p_direct = cost == 1 && !tunnel_protos.is_empty();
                status.peers.push(PeerLinkStatus {
                    peer_id,
                    hostname,
                    virtual_ip,
                    cost,
                    is_p2p_direct,
                    tunnel_protos,
                    latency_ms,
                    loss_rate: best_loss,
                    rx_bytes,
                    tx_bytes,
                });
            }
        }

        status
    }

    /// 查询指定 RustDesk ID 对应的对端状态：`Ok(0)`=离线/冲突，`Ok(1)`=中继在线，`Ok(2)`=P2P 直连；
    /// 若遥测查询超时或内部出错，返回 `Err` 供 FFI 按 `-1` + `LAST_ERROR` 明确上报，绝不伪装为“对端离线”。
    pub fn peer_connection_state(&self, peer_rustdesk_id: &str) -> Result<i32> {
        let target_vip = rustdesk_id_to_virtual_ip(peer_rustdesk_id).to_string();
        let target_host = format!("rd-{}", peer_rustdesk_id.trim());
        let status = self.collect_status();
        if let Some(raw_err) = status.raw_error {
            return Err(anyhow!("查询覆盖网对端状态失败: {raw_err}"));
        }
        let mut matched_ids: HashSet<u32> = HashSet::new();
        let mut direct_flag = false;

        for p in status.peers {
            if p.virtual_ip == target_vip || p.hostname == target_host {
                if p.peer_id == 0 || p.virtual_ip != target_vip || p.hostname != target_host {
                    return Ok(0);
                }
                matched_ids.insert(p.peer_id);
                direct_flag = direct_flag || p.is_p2p_direct;
            }
        }
        if matched_ids.len() == 1 {
            Ok(if direct_flag { 2 } else { 1 })
        } else {
            Ok(0)
        }
    }

    /// 在指定绝对截止时间 `deadline` 内严格有界优雅停止，并仅在全部阶段获得真实退出确认后返回 `Ok(())`：
    /// 1. 同一临界区关闭接纳并中止全部已登记任务，等待所有句柄确认退出（超时保留句柄供重试）；
    /// 2. 发起单次实例卸载任务并持久化其完成通道，超时保留通道供重试继续等待同一次卸载；
    /// 3. 将 Tokio Runtime 移交专用关闭线程并等待其真实退出确认信号，超时保留确认通道返回 `Err`，
    ///    只有全部工作线程确认退出后才置 `stopped_cleanly = true` 并允许调用方清空引擎槽位。
    pub fn stop_until(&self, deadline: Instant) -> Result<()> {
        if self.stopped_cleanly.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(_stop_guard) = self.stop_lock.try_lock_until(deadline) else {
            return Err(anyhow!("等待进行中的 P2P 引擎停机操作超时，可重试"));
        };
        if self.stopped_cleanly.load(Ordering::Acquire) {
            return Ok(());
        }

        // 1. 立即撤销接纳、唤醒等待中的 host 绑定、清空全部零回环直连流，并对全部任务发出中止请求（句柄保留至确认退出）
        self.running.store(false, Ordering::SeqCst);
        self.finish_host_binding_slot(None);
        let closed_streams = self.stream_registry.lock().close_all();
        if closed_streams > 0 {
            tracing::info!("停机已关闭 {} 条活跃零回环 P2P 数据流", closed_streams);
        }
        self.task_registry.lock().close_and_abort_all();

        loop {
            let remaining_tasks = self.task_registry.lock().poll_remaining();
            if remaining_tasks == 0 {
                break;
            }
            let remaining_budget = deadline.saturating_duration_since(Instant::now());
            if remaining_budget.is_zero() {
                return Err(anyhow!(
                    "停止 P2P 引擎超时：仍有 {} 个后台任务尚未确认退出（已保留句柄，可重试停机）",
                    remaining_tasks
                ));
            }
            std::thread::sleep(remaining_budget.min(Duration::from_millis(10)));
        }

        // 2. 卸载 EasyTier 实例（保留单次卸载通道，超时不丢弃，重试继续等待同一次卸载结果）
        let mut st = self.shutdown_state.lock();
        if !st.instance_deleted {
            if st.delete_rx.is_none() {
                let pm = self.process_management.clone();
                let inst_name = self.instance_name.clone();
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                self.runtime_handle.spawn(async move {
                    let res = pm
                        .delete_owned_network_instances_by_name(vec![inst_name])
                        .await
                        .map(|_| ())
                        .map_err(|e| anyhow!("卸载 EasyTier 实例失败: {e}"));
                    let _ = tx.send(res);
                });
                st.delete_rx = Some(rx);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!("停止 P2P 引擎超时：等待 EasyTier 实例卸载达到截止时间（可重试）"));
            }
            let recv_res = st
                .delete_rx
                .as_ref()
                .expect("delete_rx initialized")
                .recv_timeout(remaining);
            match recv_res {
                Ok(Ok(())) => {
                    st.instance_deleted = true;
                    st.delete_rx = None;
                }
                Ok(Err(e)) => {
                    st.delete_rx = None;
                    return Err(e);
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err(anyhow!(
                        "停止 P2P 引擎超时：EasyTier 实例卸载尚未确认完成（已保留状态，可重试）"
                    ));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    st.delete_rx = None;
                    return Err(anyhow!("卸载 EasyTier 实例任务异常断开（可重试）"));
                }
            }
        }

        set_native_socket_protector(None);

        // 3. 在剩余预算内等待 Tokio Runtime 工作线程真实退出确认（未收到确认绝不返回成功）
        if !st.rt_shutdown_done {
            if st.rt_shutdown_rx.is_none() {
                if let Some(rt) = self.runtime.lock().take() {
                    st.rt_shutdown_rx = Some(spawn_runtime_shutdown_notifier(rt));
                } else {
                    st.rt_shutdown_done = true;
                }
            }
            if let Some(ref rx) = st.rt_shutdown_rx {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(anyhow!(
                        "停止 P2P 引擎超时：等待内部 Runtime 退出确认达到截止时间（已保留状态，可重试）"
                    ));
                }
                match rx.recv_timeout(remaining) {
                    Ok(()) => {
                        st.rt_shutdown_done = true;
                        st.rt_shutdown_rx = None;
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        return Err(anyhow!(
                            "停止 P2P 引擎超时：内部 Runtime 尚未确认退出（已保留状态，可重试）"
                        ));
                    }
                    Err(RecvTimeoutError::Disconnected) => {
                        st.rt_shutdown_rx = None;
                        return Err(anyhow!("内部 Runtime 关闭监视线程异常退出"));
                    }
                }
            }
        }

        self.stopped_cleanly.store(true, Ordering::Release);
        Ok(())
    }

    /// 默认 5 秒有界优雅停止
    pub fn stop(&self) -> Result<()> {
        self.stop_until(Instant::now() + ENGINE_STOP_TIMEOUT)
    }
}

impl Drop for P2pEngine {
    fn drop(&mut self) {
        let dl = Instant::now() + Duration::from_secs(2);
        let _ = self.stop_until(dl);
        if let Some(rt) = self.runtime.lock().take() {
            safe_drop_runtime(rt);
        }
    }
}

fn format_nat_type(v: &serde_json::Value) -> String {
    if let Some(s) = v.as_str() {
        return s.to_owned();
    }
    match v.as_i64().unwrap_or(0) {
        0 => "Unknown".to_owned(),
        1 => "OpenInternet".to_owned(),
        2 => "NoPat".to_owned(),
        3 => "FullCone".to_owned(),
        4 => "Restricted".to_owned(),
        5 => "PortRestricted".to_owned(),
        6 => "Symmetric".to_owned(),
        7 => "SymUdpFirewall".to_owned(),
        8 => "SymmetricEasyInc".to_owned(),
        9 => "SymmetricEasyDec".to_owned(),
        other => format!("NatType({other})"),
    }
}

fn extract_route_ipv4(route: Option<&serde_json::Value>) -> Option<String> {
    let ipv4_addr = route?.get("ipv4_addr")?;
    if let Some(s) = ipv4_addr.as_str() {
        return Some(s.split('/').next().unwrap_or(s).to_owned());
    }
    let addr_num = ipv4_addr.get("address")?.get("addr")?.as_u64()? as u32;
    Some(Ipv4Addr::from(addr_num).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_virtual_ip_mapping_is_stable_and_in_range() {
        let ip1 = rustdesk_id_to_virtual_ip("100000001");
        let ip2 = rustdesk_id_to_virtual_ip(" 100000001 ");
        let ip3 = rustdesk_id_to_virtual_ip("100000002");
        assert_eq!(ip1, ip2);
        assert_ne!(ip1, ip3);
        assert_eq!(ip1.octets()[0], 10);
        assert_eq!(ip1.octets()[1], 144);
        assert!(ip1.octets()[2] >= 1 && ip1.octets()[2] <= 254);
        assert!(ip1.octets()[3] >= 2 && ip1.octets()[3] <= 254);
    }

    fn sample_cfg(secret: &str) -> P2pConfig {
        P2pConfig {
            local_id: "100000001".to_owned(),
            anchor_peers: vec!["tcp://203.0.113.10:21119".to_owned()],
            network_name: "rd-test".to_owned(),
            network_secret: secret.to_owned(),
            preferred_physical_nic: None,
            egress_policy: Some(EgressPolicy::SystemDefault),
            bypass_tun_proxy: false,
            enable_kcp_proxy: false,
            enable_quic_proxy: false,
            default_protocol: "udp".to_owned(),
            enable_udp_fec: false,
            dataplane_tcp_buffer_bytes: DEFAULT_DATAPLANE_TCP_BUFFER_BYTES,
            copy_buffer_bytes: DEFAULT_COPY_BUFFER_BYTES,
            multi_thread_count: DEFAULT_MULTI_THREAD_COUNT,
            stun_servers: vec![],
        }
    }

    #[test]
    fn debug_redacts_network_secret() {
        let cfg = sample_cfg("super-sensitive-secret-value-123456");
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super-sensitive-secret-value-123456"));
        assert!(rendered.contains("REDACTED"));
    }

    #[test]
    fn rejects_control_chars_and_invalid_anchor_uri() {
        assert!(toml_quote("normal-value").is_ok());
        assert!(toml_quote("bad\nline").is_err());
        assert!(validate_anchor_uri("tcp://203.0.113.10:21119").is_ok());
        assert!(validate_anchor_uri("udp://203.0.113.10:21119").is_ok());
        assert!(validate_anchor_uri("wss://anchor.example.com:443/p2p").is_ok());
        assert!(validate_anchor_uri("http://203.0.113.10:80").is_err());
        assert!(validate_anchor_uri("tcp://203.0.113.10:21119\ninjected").is_err());
    }

    #[test]
    fn start_rejects_weak_revoked_and_proxy_enabled_configs() {
        let mut c1 = sample_cfg("short");
        assert!(P2pEngine::start(c1.clone()).is_err());

        c1.network_secret = REVOKED_DEMO_SECRET.to_owned();
        assert!(P2pEngine::start(c1.clone()).is_err());

        c1.network_secret = "0123456789abcdef01234567".to_owned();
        c1.enable_kcp_proxy = true;
        assert!(P2pEngine::start(c1.clone()).is_err());

        c1.enable_kcp_proxy = false;
        c1.default_protocol = "icmp".to_owned();
        assert!(P2pEngine::start(c1).is_err());
    }

    #[test]
    fn egress_policy_defaults_to_system_default_and_honors_legacy_flag() {
        let v2_default: P2pConfig = serde_json::from_value(serde_json::json!({
            "local_id": "100000001",
            "anchor_peers": ["udp://203.0.113.10:21119"],
            "network_name": "rd-test",
            "network_secret": "0123456789abcdef"
        }))
        .unwrap();
        assert_eq!(v2_default.effective_egress_policy(), EgressPolicy::SystemDefault);
        assert_eq!(v2_default.default_protocol, "udp");
        assert!(!v2_default.enable_udp_fec);
        assert_eq!(v2_default.effective_dataplane_tcp_buffer_bytes(), 256 * 1024);
        assert_eq!(v2_default.effective_copy_buffer_bytes(), 32 * 1024);
        assert_eq!(DEFAULT_DIRECT_STUN_SERVERS.first(), Some(&"111.206.174.3:3478"));
        assert!(!DEFAULT_DIRECT_STUN_SERVERS.iter().any(|s| s.starts_with("74.125.250.129:")));

        let legacy_bypass: P2pConfig = serde_json::from_value(serde_json::json!({
            "local_id": "100000001",
            "anchor_peers": ["tcp://203.0.113.10:21119"],
            "network_name": "rd-test",
            "network_secret": "0123456789abcdef",
            "bypass_tun_proxy": true
        }))
        .unwrap();
        assert_eq!(
            legacy_bypass.effective_egress_policy(),
            EgressPolicy::BypassLocalProxyTun
        );
    }

    #[test]
    fn dataplane_tcp_buffer_setter_clamps_to_safe_bounds() {
        let low = easytier_core::gateway::set_dataplane_tcp_buffer_size(4096);
        assert_eq!(low, MIN_DATAPLANE_TCP_BUFFER_BYTES);
        let high = easytier_core::gateway::set_dataplane_tcp_buffer_size(64 * 1024 * 1024);
        assert_eq!(high, MAX_DATAPLANE_TCP_BUFFER_BYTES);
        let one_mib = easytier_core::gateway::set_dataplane_tcp_buffer_size(1024 * 1024);
        assert_eq!(one_mib, 1024 * 1024);
        assert_eq!(easytier_core::gateway::dataplane_tcp_buffer_size(), 1024 * 1024);
    }

    #[test]
    fn task_registry_atomic_admission_and_retained_handles_until_exit() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let mut reg = TaskRegistry {
            accepting: true,
            handles: Vec::new(),
        };
        let gate = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gate_bg = gate.clone();

        let _ = reg
            .spawn_if_active(rt.handle(), async move {
                let _ = tokio::task::spawn_blocking(move || {
                    while !gate_bg.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                })
                .await;
            })
            .expect("活跃期应允许原子派生并登记任务");

        // 关闭接纳后必须拒绝任何新任务派生
        let _ = reg.close_and_abort_all();
        assert!(reg.spawn_if_active(rt.handle(), async {}).is_err());

        // 放行并确认最终归零退出
        gate.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(2);
        while reg.poll_remaining() > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(reg.poll_remaining(), 0);

        // 验证 Runtime 关闭确认通道在阻塞任务未退出前绝不误报完成，放行后重试必收到真实退出确认
        let block_rt = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let block_rt_bg = block_rt.clone();
        rt.spawn_blocking(move || {
            while !block_rt_bg.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let rx = spawn_runtime_shutdown_notifier(rt);
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(60)),
            Err(RecvTimeoutError::Timeout)
        ));
        block_rt.store(true, Ordering::Release);
        assert!(rx.recv_timeout(Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn build_toml_disables_ipv6_when_physical_nic_lacks_verified_ipv6() {
        let mut cfg = sample_cfg("0123456789abcdef01234567");
        cfg.local_id = "100000002".to_owned();
        cfg.egress_policy = Some(EgressPolicy::BypassLocalProxyTun);
        let toml_v4_only = P2pEngine::build_easytier_toml(
            &cfg,
            &cfg.anchor_peers,
            "rd-p2p-100000002",
            "rd-100000002",
            Ipv4Addr::new(10, 144, 1, 2),
            EgressPolicy::BypassLocalProxyTun,
            true,
            false,
        )
        .unwrap();
        assert!(toml_v4_only.contains("enable_ipv6 = false"));
        assert!(toml_v4_only.contains("default_protocol = \"udp\""));
        assert!(toml_v4_only.contains("enable_udp_fec = false"));
        let parsed_v4 = TomlConfigLoader::new_from_str(&toml_v4_only).unwrap();
        assert!(!parsed_v4.get_flags().enable_ipv6);
        assert_eq!(parsed_v4.get_flags().default_protocol, "udp");
        assert!(!parsed_v4.get_flags().enable_udp_fec);

        let toml_dual = P2pEngine::build_easytier_toml(
            &cfg,
            &cfg.anchor_peers,
            "rd-p2p-100000002",
            "rd-100000002",
            Ipv4Addr::new(10, 144, 1, 2),
            EgressPolicy::BypassLocalProxyTun,
            true,
            true,
        )
        .unwrap();
        assert!(toml_dual.contains("enable_ipv6 = true"));
        let parsed_dual = TomlConfigLoader::new_from_str(&toml_dual).unwrap();
        assert!(parsed_dual.get_flags().enable_ipv6);
    }

    #[test]
    fn smoltcp_1mib_buffer_advertises_tcp_window_scaling_in_syn() {
        use smoltcp::{
            iface::{Config as IfaceConfig, Interface, SocketSet},
            phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken},
            socket::tcp,
            time::Instant as SmolInstant,
            wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv4Packet, TcpPacket, TcpRepr},
        };

        struct CaptureDevice {
            emitted: Vec<Vec<u8>>,
        }
        struct DummyRx;
        impl RxToken for DummyRx {
            fn consume<R, F>(self, _f: F) -> R
            where
                F: FnOnce(&[u8]) -> R,
            {
                unreachable!()
            }
        }
        struct CaptureTx<'a>(&'a mut Vec<Vec<u8>>);
        impl<'a> TxToken for CaptureTx<'a> {
            fn consume<R, F>(self, len: usize, f: F) -> R
            where
                F: FnOnce(&mut [u8]) -> R,
            {
                let mut buf = vec![0u8; len];
                let res = f(&mut buf);
                self.0.push(buf);
                res
            }
        }
        impl Device for CaptureDevice {
            type RxToken<'a> = DummyRx where Self: 'a;
            type TxToken<'a> = CaptureTx<'a> where Self: 'a;
            fn receive(
                &mut self,
                _timestamp: SmolInstant,
            ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
                None
            }
            fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
                Some(CaptureTx(&mut self.emitted))
            }
            fn capabilities(&self) -> DeviceCapabilities {
                let mut caps = DeviceCapabilities::default();
                caps.medium = Medium::Ip;
                caps.max_transmission_unit = 1284;
                caps
            }
        }

        let default_buf = easytier_core::gateway::set_dataplane_tcp_buffer_size(
            DEFAULT_DATAPLANE_TCP_BUFFER_BYTES,
        );
        assert_eq!(default_buf, 256 * 1024);

        let buf_size = easytier_core::gateway::set_dataplane_tcp_buffer_size(1024 * 1024);
        assert_eq!(buf_size, 1024 * 1024);

        let mut device = CaptureDevice {
            emitted: Vec::new(),
        };
        let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        iface_cfg.random_seed = 42;
        let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::ZERO);
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 144, 0, 1)), 16))
                .unwrap();
        });

        let mut sockets = SocketSet::new(vec![]);
        let mut client = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; buf_size]),
            tcp::SocketBuffer::new(vec![0u8; buf_size]),
        );
        client
            .connect(
                iface.context(),
                (Ipv4Address::new(10, 144, 0, 2), 21118),
                40000,
            )
            .unwrap();
        let handle = sockets.add(client);

        iface.poll_egress(SmolInstant::ZERO, &mut device, &mut sockets);
        assert!(
            !device.emitted.is_empty(),
            "smoltcp 1 MiB TCP socket 应发出 SYN 报文"
        );
        let ip = Ipv4Packet::new_checked(&device.emitted[0]).expect("valid IPv4 packet");
        let tcp_pkt = TcpPacket::new_checked(ip.payload()).expect("valid TCP packet");
        assert!(tcp_pkt.syn(), "首包必须为 TCP SYN");
        let repr = TcpRepr::parse(
            &tcp_pkt,
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr()),
            &ChecksumCapabilities::ignored(),
        )
        .expect("valid TcpRepr");
        let scale = repr
            .window_scale
            .expect("SYN 必须携带 TCP Window Scale 选项以突破 64 KiB 窗口上限");
        assert!(
            scale >= 4,
            "1 MiB 接收缓冲要求 window_scale >= 4，实际={scale}"
        );
        assert_eq!(sockets.get::<tcp::Socket>(handle).recv_capacity(), buf_size);
    }
}
