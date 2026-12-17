//! 文件功能：RustDesk V2 嵌入式 P2P 双双向认证本地 Named Pipe（管理配置管道 + 普通会话数据/状态管道）、
//! 零回环控制端数据流适配器，以及按需 UAC 提权内原生配置管理对话框（`--p2p-admin-dialog`）。
//!
//! 安全架构与防线：
//! 1. 两条管道全部启用 `PIPE_REJECT_REMOTE_CLIENTS`（纯本地命名管道），拒绝一切 SMB 远程访问。
//! 2. 管理配置管道（`\\.\pipe\RustDesk\p2p_admin`）：
//!    - SDDL `O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)`：内核级仅放行 LocalSystem 与 Administrators；
//!    - 服务端二次校验 `GetNamedPipeClientProcessId` -> 提权管理员令牌 + 规范化可执行文件路径与本进程一致；
//!    - 客户端双向校验管道 Owner 必为 `LocalSystem (S-1-5-18)` 且 DACL 无非管理员写/建实例权限（防管道抢占）。
//! 3. 普通会话数据/状态管道（`\\.\pipe\RustDesk\p2p_data`）：
//!    - 仅允许读取脱敏诊断、物理网卡列表、`peer_state` 查询与零回环 `dial` 字节流切换，**绝不返回或修改任何密钥**；
//!    - 服务端校验对端 PID 位于当前活动控制台会话（或 SYSTEM）且为同一 `RustDesk.exe`；客户端同样双向验证 SYSTEM 身份。
//! 4. 按需提权管理窗口（`--p2p-admin-dialog`）：
//!    - 非提权 GUI 仅通过 `ShellExecuteW("runas", current_exe, "--p2p-admin-dialog")` 拉起，不通过 CLI 传递任何配置或密钥；
//!    - 全部修改预览、二次确认及新密钥输入均在提权进程（高完整性 UIPI 隔离）内完成，杜绝 confused-deputy 注入。

use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex as StdMutex,
    },
    task::{Context, Poll},
    time::Duration,
};

use hbb_common::{
    log, serde_json,
    tcp::FramedStream,
    tokio::{
        self,
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
        sync::mpsc,
    },
    Stream,
};
use serde_derive::{Deserialize, Serialize};

use crate::{
    p2p_bridge::{self, LocalP2pStreamHandle},
    p2p_config::{
        self, EgressPolicy, P2pProfile, P2pProfileUpsert, P2pProfilesStore, RoutingSecurityMode,
    },
    p2p_updater::{self, P2pUpdateSettingsInput},
};

/// 当前经由服务/本地零回环数据管道活跃传输中的 P2P 隧道计数（供空闲自动更新精准避开活跃出站会话）
static ACTIVE_P2P_TUNNELS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn active_p2p_tunnels() -> usize {
    ACTIVE_P2P_TUNNELS.load(Ordering::Acquire)
}

struct ActiveTunnelGuard;
impl ActiveTunnelGuard {
    fn acquire() -> Self {
        ACTIVE_P2P_TUNNELS.fetch_add(1, Ordering::AcqRel);
        Self
    }
}
impl Drop for ActiveTunnelGuard {
    fn drop(&mut self) {
        ACTIVE_P2P_TUNNELS.fetch_sub(1, Ordering::AcqRel);
    }
}

const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;
const STREAM_CHUNK_BYTES: usize = 32 * 1024;
const STREAM_IO_TIMEOUT_MS: u32 = 1500;
const PIPE_IO_TIMEOUT: Duration = Duration::from_secs(6);

#[cfg(target_os = "windows")]
pub const ADMIN_PIPE_NAME: &str = r"\\.\pipe\RustDesk\p2p_admin";
#[cfg(target_os = "windows")]
pub const DATA_PIPE_NAME: &str = r"\\.\pipe\RustDesk\p2p_data";

/// 将任意 `AsyncRead + AsyncWrite + Unpin + Send + 'static` 异步流安全封装为 `Sync`（满足 `FramedStream::from` 的
/// `TcpStreamTrait + Send + Sync + 'static` 约束；`FramedStream` 始终以独占 `&mut self` 轮询，无锁竞争）。
struct SyncIoStream<T>(StdMutex<T>);

impl<T: AsyncRead + Unpin> AsyncRead for SyncIoStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut guard = self.get_mut().0.lock().unwrap_or_else(|e| e.into_inner());
        Pin::new(&mut *guard).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for SyncIoStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut guard = self.get_mut().0.lock().unwrap_or_else(|e| e.into_inner());
        Pin::new(&mut *guard).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut guard = self.get_mut().0.lock().unwrap_or_else(|e| e.into_inner());
        Pin::new(&mut *guard).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut guard = self.get_mut().0.lock().unwrap_or_else(|e| e.into_inner());
        Pin::new(&mut *guard).poll_shutdown(cx)
    }
}

fn validate_peer_id_for_ipc(peer_id: &str) -> Result<String, String> {
    let trimmed = peer_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("无效的远端设备 ID".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// 供 `client.rs` 使用的 Peer 状态查询结果
#[derive(Debug, Clone)]
pub struct P2pPeerQueryResult {
    pub service_available: bool,
    pub peer_state: i32,
    pub is_warm: bool,
    pub routing_mode: RoutingSecurityMode,
}

/// 管理管道请求枚举
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum AdminRequest {
    GetDashboard,
    UpsertProfile {
        profile: P2pProfileUpsert,
        #[serde(default)]
        enabled: Option<bool>,
    },
    DeleteProfile {
        id: String,
    },
    SetEnabledAndActive {
        enabled: Option<bool>,
        active_profile_id: Option<Option<String>>,
    },
    ReloadNow,
    UpdateSetSettings {
        settings: P2pUpdateSettingsInput,
    },
    UpdateApplyNow {
        #[serde(default)]
        force_retry: bool,
    },
}

/// 管理管道响应
#[derive(Debug, Serialize, Deserialize)]
struct AdminResponse {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    dashboard_json: Option<String>,
}

/// 普通会话数据/状态管道首个控制帧请求
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum DataRequest {
    Dashboard,
    PeerState { peer_id: String },
    Dial { peer_id: String },
    GetUpdateState,
    UpdateCheck,
    UpdateDownload,
    UpdateApplySigned {
        #[serde(default)]
        force_retry: bool,
    },
}

/// 普通会话数据/状态管道控制帧响应
#[derive(Debug, Serialize, Deserialize)]
struct DataResponse {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    dashboard_json: Option<String>,
    #[serde(default)]
    peer_state: i32,
    #[serde(default)]
    is_warm: bool,
    #[serde(default)]
    routing_mode: Option<String>,
}

async fn write_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, payload: &[u8]) -> Result<(), String> {
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err("IPC 载荷超过长度上限".to_owned());
    }
    let len = (payload.len() as u32).to_le_bytes();
    writer
        .write_all(&len)
        .await
        .map_err(|e| format!("写入 IPC 帧长度失败: {e}"))?;
    writer
        .write_all(payload)
        .await
        .map_err(|e| format!("写入 IPC 帧体失败: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("刷出 IPC 帧失败: {e}"))?;
    Ok(())
}

async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("读取 IPC 帧长度失败: {e}"))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(format!("非法 IPC 帧长度: {}", len));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("读取 IPC 帧体失败: {e}"))?;
    Ok(buf)
}

/// 在服务端（或便携版进程内）把一条 `LocalP2pStreamHandle` 全双工桥接到任意异步流（零 127.0.0.1 回环）：
/// - 本地 EOF 半关闭时限时排空已入队的待发送字节，杜绝丢弃尾包；
/// - 双向阻塞线程均支持可唤醒取消（`try_send` 轮询 + `cancel` 原子标志 + `Notify`），杜绝反压阻塞或对端空闲导致的句柄滞留。
async fn pump_local_handle_with_async_io<S>(
    handle: LocalP2pStreamHandle,
    io_stream: S,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let raw = handle.raw_handle();
    let handle_arc = Arc::new(handle);
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_notify = Arc::new(tokio::sync::Notify::new());
    let (mut io_read, mut io_write) = tokio::io::split(io_stream);

    // Pipe/Duplex -> EasyTier Stream 写通道（上限 4 * 32 KiB = 128 KiB，避免额外缓冲膨胀）
    let (tx_to_p2p, mut rx_to_p2p) = mpsc::channel::<Vec<u8>>(4);
    // EasyTier Stream -> Pipe/Duplex 读通道
    let (tx_from_p2p, mut rx_from_p2p) = mpsc::channel::<Vec<u8>>(4);

    let h_write = handle_arc.clone();
    let cancel_w = cancel.clone();
    let notify_w = cancel_notify.clone();
    let p2p_writer = tokio::task::spawn_blocking(move || {
        let _keep_alive = h_write;
        const MAX_CONSECUTIVE_WRITE_TIMEOUTS: u32 = 20;
        while let Some(chunk) = rx_to_p2p.blocking_recv() {
            if cancel_w.load(Ordering::Acquire) {
                break;
            }
            let mut offset = 0usize;
            let mut timeout_streak = 0u32;
            while offset < chunk.len() {
                if cancel_w.load(Ordering::Acquire) {
                    return;
                }
                let n = LocalP2pStreamHandle::write_blocking(
                    raw,
                    &chunk[offset..],
                    STREAM_IO_TIMEOUT_MS,
                );
                if n > 0 {
                    offset += n as usize;
                    timeout_streak = 0;
                } else if n == -1 {
                    timeout_streak += 1;
                    if timeout_streak >= MAX_CONSECUTIVE_WRITE_TIMEOUTS {
                        cancel_w.store(true, Ordering::Release);
                        notify_w.notify_waiters();
                        LocalP2pStreamHandle::shutdown_handle(raw);
                        return;
                    }
                } else {
                    cancel_w.store(true, Ordering::Release);
                    notify_w.notify_waiters();
                    return;
                }
            }
        }
    });

    let h_read = handle_arc.clone();
    let cancel_r = cancel.clone();
    let p2p_reader = tokio::task::spawn_blocking(move || {
        let _keep_alive = h_read;
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        while !cancel_r.load(Ordering::Acquire) {
            let n = LocalP2pStreamHandle::read_blocking(raw, &mut buf, STREAM_IO_TIMEOUT_MS);
            if n > 0 {
                let mut pending = buf[..n as usize].to_vec();
                // 使用 try_send + 取消标志短轮询替代无限 blocking_send，避免反压阻塞导致线程与句柄永久滞留
                loop {
                    if cancel_r.load(Ordering::Acquire) {
                        return;
                    }
                    match tx_from_p2p.try_send(pending) {
                        Ok(()) => break,
                        Err(mpsc::error::TrySendError::Closed(_)) => return,
                        Err(mpsc::error::TrySendError::Full(returned)) => {
                            pending = returned;
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                }
            } else if n == -1 {
                if cancel_r.load(Ordering::Acquire) || tx_from_p2p.is_closed() {
                    break;
                }
            } else {
                break;
            }
        }
    });

    let cancel_i2p = cancel.clone();
    let notify_i2p = cancel_notify.clone();
    let mut io_to_p2p = tokio::spawn(async move {
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut clean_eof = false;
        loop {
            if cancel_i2p.load(Ordering::Acquire) {
                break;
            }
            let read_res = tokio::select! {
                biased;
                _ = notify_i2p.notified() => break,
                res = io_read.read(&mut buf) => res,
            };
            match read_res {
                Ok(0) => {
                    clean_eof = true;
                    break;
                }
                Ok(n) => {
                    let send_res = tokio::select! {
                        biased;
                        _ = notify_i2p.notified() => break,
                        res = tx_to_p2p.send(buf[..n].to_vec()) => res,
                    };
                    if send_res.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        // 关闭发送端，让 p2p_writer 自然把已入队待发数据全部刷出
        drop(tx_to_p2p);
        clean_eof
    });

    let cancel_p2i = cancel.clone();
    let notify_p2i = cancel_notify.clone();
    let mut p2p_to_io = tokio::spawn(async move {
        let mut clean_eof = false;
        loop {
            if cancel_p2i.load(Ordering::Acquire) {
                break;
            }
            let recv_res = tokio::select! {
                biased;
                _ = notify_p2i.notified() => break,
                res = rx_from_p2p.recv() => res,
            };
            match recv_res {
                Some(chunk) => {
                    let write_res = tokio::select! {
                        biased;
                        _ = notify_p2i.notified() => break,
                        res = io_write.write_all(&chunk) => res,
                    };
                    if write_res.is_err() {
                        break;
                    }
                }
                None => {
                    clean_eof = true;
                    break;
                }
            }
        }
        let _ = io_write.shutdown().await;
        drop(rx_from_p2p);
        clean_eof
    });

    const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
    let mut p2p_writer = p2p_writer;
    let mut p2p_reader = p2p_reader;
    let mut p2p_writer_done = false;
    let mut p2p_reader_done = false;

    tokio::select! {
        res = &mut io_to_p2p => {
            let clean_eof = res.unwrap_or(false);
            if clean_eof && !cancel.load(Ordering::Acquire) {
                // 本地端正常半关闭：先限时排空已入队数据到 P2P 流，再限时等待反向尾包回流
                if tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut p2p_writer).await.is_ok() {
                    p2p_writer_done = true;
                }
                let _ = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut p2p_to_io).await;
            }
        }
        res = &mut p2p_to_io => {
            let clean_eof = res.unwrap_or(false);
            if clean_eof && !cancel.load(Ordering::Acquire) {
                // 对端正常关闭读方向：限时等待本地剩余数据送完并排空写队列
                let _ = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut io_to_p2p).await;
                if tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut p2p_writer).await.is_ok() {
                    p2p_writer_done = true;
                }
            }
        }
        _ = &mut p2p_reader => {
            // 对端 P2P 读线程先结束（EOF/断连）：即使此时下游 io_write.write_all 反压阻塞，
            // 也立即触发限时排空截止，彻底杜绝双向空闲+反压导致的永久滞留。
            p2p_reader_done = true;
            if !cancel.load(Ordering::Acquire) {
                let _ = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut p2p_to_io).await;
                let _ = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut io_to_p2p).await;
                if tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut p2p_writer).await.is_ok() {
                    p2p_writer_done = true;
                }
            }
        }
    }

    // 统一唤醒并回收双向异步任务与阻塞线程；按完成标记防 JoinHandle 二次轮询 panic
    cancel.store(true, Ordering::Release);
    cancel_notify.notify_waiters();
    LocalP2pStreamHandle::shutdown_handle(raw);
    if !io_to_p2p.is_finished() {
        io_to_p2p.abort();
    }
    if !p2p_to_io.is_finished() {
        p2p_to_io.abort();
    }
    if !p2p_writer_done {
        let _ = tokio::time::timeout(Duration::from_secs(3), p2p_writer).await;
    }
    if !p2p_reader_done {
        let _ = tokio::time::timeout(Duration::from_secs(3), p2p_reader).await;
    }
    drop(handle_arc);
}

#[cfg(target_os = "windows")]
mod win_pipes {
    use super::*;
    use std::{
        ffi::c_void,
        fs::OpenOptions,
        io,
        os::windows::{
            ffi::OsStrExt,
            fs::OpenOptionsExt,
            io::{AsRawHandle, IntoRawHandle},
        },
    };
    use hbb_common::tokio::net::windows::named_pipe::{
        NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use windows::{
        core::PWSTR,
        Win32::{
            Foundation::{LocalFree, ERROR_PIPE_BUSY, HANDLE, HLOCAL},
            Security::{
                Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT},
                GetAce, IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
                ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION,
                OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
            },
            Storage::FileSystem::{
                FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
            },
            System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
        },
    };

    const CLIENT_ACCESS: u32 = FILE_GENERIC_READ.0 | FILE_WRITE_DATA.0;
    const SYSTEM_SID: &str = "S-1-5-18";
    const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0;
    const SDDL_REVISION_1: u32 = 1;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    // 仅放行 SYSTEM + Administrators 的管理管道 SDDL
    const ADMIN_PIPE_SDDL: &str = "O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)";
    // 数据/状态管道 SDDL：SYSTEM/BA 全权，Authenticated Users 仅数据读写 + READ_CONTROL（不含 FILE_CREATE_PIPE_INSTANCE）
    const DATA_PIPE_SDDL: &str = "O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12008b;;;AU)";

    #[repr(C)]
    struct SecurityAttributesRaw {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct SidAndAttributesRaw {
        sid: *mut c_void,
        attributes: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn ProcessIdToSessionId(process_id: u32, session_id: *mut u32) -> i32;
        fn WTSGetActiveConsoleSessionId() -> u32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    struct LocalAllocGuard(*mut c_void);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.0)));
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn create_secured_pipe_server(
        pipe_name: &str,
        sddl: &str,
        first_instance: bool,
    ) -> io::Result<NamedPipeServer> {
        let wide_sddl = to_wide_nul(sddl);
        let mut sd: *mut c_void = std::ptr::null_mut();
        let mut sd_size: u32 = 0;
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut sd_size,
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _sd_guard = LocalAllocGuard(sd);
        let mut sa = SecurityAttributesRaw {
            n_length: std::mem::size_of::<SecurityAttributesRaw>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .in_buffer_size(STREAM_CHUNK_BYTES as u32)
            .out_buffer_size(STREAM_CHUNK_BYTES as u32);
        unsafe { opts.create_with_security_attributes_raw(pipe_name, &mut sa as *mut _ as *mut c_void) }
    }

    fn peer_pid_of_server(server: &NamedPipeServer) -> Option<u32> {
        let raw = server.as_raw_handle();
        if raw.is_null() {
            return None;
        }
        let mut pid = 0u32;
        let ok = unsafe { GetNamedPipeClientProcessId(HANDLE(raw), &mut pid) }.is_ok();
        if ok && pid != 0 {
            Some(pid)
        } else {
            None
        }
    }

    fn process_is_system(pid: u32) -> bool {
        unsafe {
            let proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if proc_h.is_null() {
                return false;
            }
            let mut token: *mut c_void = std::ptr::null_mut();
            let ok = OpenProcessToken(proc_h, TOKEN_QUERY, &mut token);
            CloseHandle(proc_h);
            if ok == 0 || token.is_null() {
                return false;
            }
            let mut aligned_buf = [0usize; 64];
            let mut need: u32 = 0;
            let got = GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                aligned_buf.as_mut_ptr() as *mut c_void,
                (aligned_buf.len() * std::mem::size_of::<usize>()) as u32,
                &mut need,
            );
            CloseHandle(token);
            if got == 0 || (need as usize) < std::mem::size_of::<SidAndAttributesRaw>() {
                return false;
            }
            let user = &*(aligned_buf.as_ptr() as *const SidAndAttributesRaw);
            !user.sid.is_null() && IsWellKnownSid(PSID(user.sid), WinLocalSystemSid).as_bool()
        }
    }

    fn verify_admin_pipe_peer(server: &NamedPipeServer) -> Result<u32, String> {
        let pid = peer_pid_of_server(server).ok_or_else(|| "无法获取管理管道对端 PID".to_owned())?;
        crate::ipc::ensure_peer_executable_matches_current_by_pid_opt(Some(pid), "_p2p_admin")
            .map_err(|e| format!("管理管道拒绝非本程序客户端 (pid={pid}): {e}"))?;
        let is_sys = process_is_system(pid);
        let is_elev = crate::platform::windows::is_elevated(Some(pid)).unwrap_or(false);
        if !is_sys && !is_elev {
            return Err(format!("管理管道拒绝未提权客户端 (pid={pid})"));
        }
        Ok(pid)
    }

    fn is_trusted_system_updater_pid(pid: u32) -> bool {
        if !process_is_system(pid) {
            return false;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn QueryFullProcessImageNameW(
                h_process: *mut c_void,
                dw_flags: u32,
                lp_exe_name: *mut u16,
                lpdw_size: *mut u32,
            ) -> i32;
        }
        let proc_h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_h.is_null() {
            return false;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(proc_h, 0, buf.as_mut_ptr(), &mut len) };
        unsafe {
            CloseHandle(proc_h);
        }
        if ok == 0 || len == 0 {
            return false;
        }
        let actual = String::from_utf16_lossy(&buf[..len as usize]);
        let expected_base = std::env::var_os("ProgramData")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
        let expected = expected_base
            .join("RustDesk-P2P-Updater")
            .join("runner")
            .join("RustDeskP2PUpdater.exe");
        actual.eq_ignore_ascii_case(&expected.to_string_lossy())
    }

    fn verify_data_pipe_peer(server: &NamedPipeServer) -> Result<(u32, bool), String> {
        let pid = peer_pid_of_server(server).ok_or_else(|| "无法获取数据管道对端 PID".to_owned())?;
        if crate::ipc::ensure_peer_executable_matches_current_by_pid_opt(Some(pid), "_p2p_data")
            .is_err()
        {
            if is_trusted_system_updater_pid(pid) {
                return Ok((pid, true));
            }
            return Err(format!("数据管道拒绝非本程序客户端 (pid={pid})"));
        }
        if process_is_system(pid) {
            return Ok((pid, false));
        }
        let mut peer_session = 0u32;
        let got_sess = unsafe { ProcessIdToSessionId(pid, &mut peer_session) } != 0;
        let active_session = unsafe { WTSGetActiveConsoleSessionId() };
        if !got_sess || active_session == u32::MAX || peer_session != active_session {
            return Err(format!(
                "数据管道拒绝非当前活动控制台会话客户端 (pid={pid}, peer_session={peer_session}, active_session={active_session})"
            ));
        }
        Ok((pid, false))
    }

    fn sid_to_string(sid: PSID) -> Result<String, String> {
        let mut pwstr = PWSTR::null();
        unsafe { ConvertSidToStringSidW(sid, &mut pwstr) }
            .map_err(|e| format!("ConvertSidToStringSidW 失败: {e}"))?;
        let _guard = LocalAllocGuard(pwstr.0.cast());
        unsafe { pwstr.to_string() }.map_err(|e| format!("解析 SID 字符串失败: {e}"))
    }

    /// 客户端双向认证服务端：确认管道由 LocalSystem 拥有且 DACL 不允许非管理员创建新实例或改权
    fn verify_pipe_server_is_system(pipe: HANDLE) -> Result<(), String> {
        let mut server_pid = 0u32;
        unsafe { GetNamedPipeServerProcessId(pipe, &mut server_pid) }
            .map_err(|e| format!("获取管道服务端 PID 失败: {e}"))?;
        if server_pid == 0 {
            return Err("管道服务端 PID 为空".to_owned());
        }

        let mut owner = PSID::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            GetSecurityInfo(
                pipe,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                Some(&mut dacl),
                None,
                Some(&mut sd),
            )
            .ok()
            .map_err(|e| format!("读取管道服务端安全描述符失败: {e}"))?;
        }
        let _sd_guard = LocalAllocGuard(sd.0);
        if owner.0.is_null() || dacl.is_null() {
            return Err("管道服务端缺少 Owner 或受限 DACL".to_owned());
        }
        let owner_str = sid_to_string(owner)?;
        if owner_str != SYSTEM_SID {
            return Err(format!(
                "管道服务端 Owner 不是 LocalSystem（实际={}），疑似管道抢占攻击，拒绝连接",
                owner_str
            ));
        }
        let ace_count = unsafe { (*dacl).AceCount };
        for idx in 0..ace_count {
            let mut ace_ptr = std::ptr::null_mut();
            unsafe { GetAce(dacl, idx.into(), &mut ace_ptr) }
                .map_err(|e| format!("读取管道 DACL ACE 失败: {e}"))?;
            let header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE_U8
                || usize::from(header.AceSize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>()
            {
                return Err("管道服务端包含不可信的 ACE 类型".to_owned());
            }
            let ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
            let sid = PSID(std::ptr::addr_of!(ace.SidStart) as *mut c_void);
            let trusted = unsafe {
                IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
                    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid).as_bool()
            };
            if !trusted && (ace.Mask & !CLIENT_ACCESS) != 0 {
                return Err(format!(
                    "管道服务端 DACL 向非管理员主体授予了越权掩码 (0x{:08x})，拒绝连接",
                    ace.Mask
                ));
            }
        }
        Ok(())
    }

    pub async fn connect_verified_service_pipe(pipe_name: &str) -> Result<NamedPipeClient, String> {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let file = loop {
            match OpenOptions::new()
                .access_mode(CLIENT_ACCESS)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OVERLAPPED.0)
                .security_qos_flags(SECURITY_IDENTIFICATION.0)
                .open(pipe_name)
            {
                Ok(f) => break f,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(format!("连接系统服务管道 {} 超时（实例繁忙）", pipe_name));
                    }
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
                Err(e) => {
                    return Err(format!(
                        "无法连接 RustDesk 系统服务 P2P 管道 {}（服务可能未运行）: {}",
                        pipe_name, e
                    ));
                }
            }
        };

        verify_pipe_server_is_system(HANDLE(file.as_raw_handle()))?;
        unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }
            .map_err(|e| format!("注册异步 NamedPipeClient 失败: {e}"))
    }

    async fn handle_admin_connection(mut server: NamedPipeServer) {
        if let Err(err) = verify_admin_pipe_peer(&server) {
            log::warn!("{}", err);
            return;
        }
        let req_bytes = match tokio::time::timeout(PIPE_IO_TIMEOUT, read_frame(&mut server)).await {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                log::warn!("管理管道读取请求失败: {}", e);
                return;
            }
            Err(_) => {
                log::warn!("管理管道读取请求超时");
                return;
            }
        };
        let req: AdminRequest = match serde_json::from_slice(&req_bytes) {
            Ok(r) => r,
            Err(e) => {
                let resp = AdminResponse {
                    ok: false,
                    error: Some(format!("管理请求 JSON 无效: {e}")),
                    dashboard_json: None,
                };
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ = write_frame(&mut server, &bytes).await;
                }
                return;
            }
        };

        let resp = tokio::task::spawn_blocking(move || process_admin_request_blocking(req))
            .await
            .unwrap_or_else(|e| AdminResponse {
                ok: false,
                error: Some(format!("管理任务执行异常: {e}")),
                dashboard_json: None,
            });

        if let Ok(bytes) = serde_json::to_vec(&resp) {
            let _ = tokio::time::timeout(PIPE_IO_TIMEOUT, write_frame(&mut server, &bytes)).await;
        }
    }

    fn process_admin_request_blocking(req: AdminRequest) -> AdminResponse {
        let cfg_dir = match p2p_config::p2p_config_dir() {
            Ok(d) => d,
            Err(e) => {
                return AdminResponse {
                    ok: false,
                    error: Some(e),
                    dashboard_json: None,
                };
            }
        };
        let sys_only = p2p_bridge::is_service_owner_mode();

        match req {
            AdminRequest::GetDashboard => AdminResponse {
                ok: true,
                error: None,
                dashboard_json: Some(p2p_bridge::build_local_dashboard_json()),
            },
            AdminRequest::UpsertProfile { profile, enabled } => {
                match p2p_config::upsert_profile_with_enabled_in(
                    &cfg_dir,
                    profile,
                    enabled,
                    sys_only,
                ) {
                    Ok(_) => {
                        p2p_bridge::notify_config_changed();
                        let reload_err = p2p_bridge::reload_host_bridge_now().err();
                        let err = reload_err.or_else(p2p_bridge::last_reload_error);
                        AdminResponse {
                            ok: err.is_none(),
                            error: err,
                            dashboard_json: Some(p2p_bridge::build_local_dashboard_json()),
                        }
                    }
                    Err(e) => AdminResponse {
                        ok: false,
                        error: Some(e),
                        dashboard_json: Some(p2p_bridge::build_local_dashboard_json()),
                    },
                }
            }
            AdminRequest::DeleteProfile { id } => {
                match p2p_config::delete_profile_in(&cfg_dir, &id, sys_only) {
                    Ok(_) => {
                        p2p_bridge::notify_config_changed();
                        let reload_err = p2p_bridge::reload_host_bridge_now().err();
                        let err = reload_err.or_else(p2p_bridge::last_reload_error);
                        AdminResponse {
                            ok: err.is_none(),
                            error: err,
                            dashboard_json: Some(p2p_bridge::build_local_dashboard_json()),
                        }
                    }
                    Err(e) => AdminResponse {
                        ok: false,
                        error: Some(e),
                        dashboard_json: Some(p2p_bridge::build_local_dashboard_json()),
                    },
                }
            }
            AdminRequest::SetEnabledAndActive {
                enabled,
                active_profile_id,
            } => {
                match p2p_config::set_active_and_enabled_in(
                    &cfg_dir,
                    enabled,
                    active_profile_id,
                    sys_only,
                ) {
                    Ok(_) => {
                        p2p_bridge::notify_config_changed();
                        let reload_err = p2p_bridge::reload_host_bridge_now().err();
                        let err = reload_err.or_else(p2p_bridge::last_reload_error);
                        AdminResponse {
                            ok: err.is_none(),
                            error: err,
                            dashboard_json: Some(p2p_bridge::build_local_dashboard_json()),
                        }
                    }
                    Err(e) => AdminResponse {
                        ok: false,
                        error: Some(e),
                        dashboard_json: Some(p2p_bridge::build_local_dashboard_json()),
                    },
                }
            }
            AdminRequest::ReloadNow => {
                p2p_bridge::notify_config_changed();
                let reload_err = p2p_bridge::reload_host_bridge_now().err();
                let err = reload_err.or_else(p2p_bridge::last_reload_error);
                AdminResponse {
                    ok: err.is_none(),
                    error: err,
                    dashboard_json: Some(p2p_bridge::build_local_dashboard_json()),
                }
            }
            AdminRequest::UpdateSetSettings { settings } => {
                match p2p_updater::apply_update_settings(settings, sys_only) {
                    Ok(snap) => AdminResponse {
                        ok: true,
                        error: None,
                        dashboard_json: serde_json::to_string(&snap).ok(),
                    },
                    Err(e) => AdminResponse {
                        ok: false,
                        error: Some(e),
                        dashboard_json: Some(p2p_updater::get_local_update_state_json()),
                    },
                }
            }
            AdminRequest::UpdateApplyNow { force_retry } => {
                match p2p_updater::trigger_apply_staged_update(force_retry) {
                    Ok(snap) => AdminResponse {
                        ok: true,
                        error: None,
                        dashboard_json: serde_json::to_string(&snap).ok(),
                    },
                    Err(e) => AdminResponse {
                        ok: false,
                        error: Some(e),
                        dashboard_json: Some(p2p_updater::get_local_update_state_json()),
                    },
                }
            }
        }
    }

    async fn handle_data_connection(mut server: NamedPipeServer) {
        let (_peer_pid, updater_probe_only) = match verify_data_pipe_peer(&server) {
            Ok(v) => v,
            Err(err) => {
                log::warn!("{}", err);
                return;
            }
        };
        let req_bytes = match tokio::time::timeout(PIPE_IO_TIMEOUT, read_frame(&mut server)).await {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => {
                log::debug!("数据管道读取控制帧失败: {}", e);
                return;
            }
            Err(_) => {
                log::debug!("数据管道读取控制帧超时");
                return;
            }
        };
        let req: DataRequest = match serde_json::from_slice(&req_bytes) {
            Ok(r) => r,
            Err(e) => {
                let resp = DataResponse {
                    ok: false,
                    error: Some(format!("数据管道请求 JSON 无效: {e}")),
                    dashboard_json: None,
                    peer_state: 0,
                    is_warm: false,
                    routing_mode: None,
                };
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ = write_frame(&mut server, &bytes).await;
                }
                return;
            }
        };

        if updater_probe_only && !matches!(req, DataRequest::GetUpdateState) {
            let resp = DataResponse {
                ok: false,
                error: Some("独立更新助手仅允许执行只读健康状态探测".to_owned()),
                dashboard_json: None,
                peer_state: 0,
                is_warm: false,
                routing_mode: None,
            };
            if let Ok(bytes) = serde_json::to_vec(&resp) {
                let _ = write_frame(&mut server, &bytes).await;
            }
            return;
        }

        match req {
            DataRequest::Dashboard => {
                let json = tokio::task::spawn_blocking(p2p_bridge::build_local_dashboard_json)
                    .await
                    .unwrap_or_else(|_| "{}".to_owned());
                let resp = DataResponse {
                    ok: true,
                    error: None,
                    dashboard_json: Some(json),
                    peer_state: 0,
                    is_warm: p2p_bridge::is_warm_local(),
                    routing_mode: Some(p2p_bridge::active_routing_mode_local().as_str().to_owned()),
                };
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ =
                        tokio::time::timeout(PIPE_IO_TIMEOUT, write_frame(&mut server, &bytes))
                            .await;
                }
            }
            DataRequest::PeerState { peer_id } => {
                let (state, warm, mode) = tokio::task::spawn_blocking(move || {
                    (
                        p2p_bridge::peer_state_local(&peer_id),
                        p2p_bridge::is_warm_local(),
                        p2p_bridge::active_routing_mode_local(),
                    )
                })
                .await
                .unwrap_or((0, false, RoutingSecurityMode::SmartHybrid));
                let resp = DataResponse {
                    ok: true,
                    error: None,
                    dashboard_json: None,
                    peer_state: state,
                    is_warm: warm,
                    routing_mode: Some(mode.as_str().to_owned()),
                };
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ =
                        tokio::time::timeout(PIPE_IO_TIMEOUT, write_frame(&mut server, &bytes))
                            .await;
                }
            }
            DataRequest::Dial { peer_id } => {
                let dial_peer = match validate_peer_id_for_ipc(&peer_id) {
                    Ok(p) => p,
                    Err(err) => {
                        let resp = DataResponse {
                            ok: false,
                            error: Some(err),
                            dashboard_json: None,
                            peer_state: 0,
                            is_warm: false,
                            routing_mode: None,
                        };
                        if let Ok(bytes) = serde_json::to_vec(&resp) {
                            let _ = write_frame(&mut server, &bytes).await;
                        }
                        return;
                    }
                };
                let open_res = tokio::task::spawn_blocking(move || {
                    let state = p2p_bridge::peer_state_local(&dial_peer);
                    let handle = LocalP2pStreamHandle::open(&dial_peer)?;
                    Ok::<(LocalP2pStreamHandle, i32), String>((handle, state))
                })
                .await;

                match open_res {
                    Ok(Ok((handle, state))) => {
                        let resp = DataResponse {
                            ok: true,
                            error: None,
                            dashboard_json: None,
                            peer_state: state,
                            is_warm: p2p_bridge::is_warm_local(),
                            routing_mode: Some(
                                p2p_bridge::active_routing_mode_local().as_str().to_owned(),
                            ),
                        };
                        let Ok(bytes) = serde_json::to_vec(&resp) else {
                            return;
                        };
                        if write_frame(&mut server, &bytes).await.is_err() {
                            return;
                        }
                        // 控制帧应答完毕后，本条 NamedPipeServer 原地切换为全双工零回环原始字节流
                        let _tunnel_guard = ActiveTunnelGuard::acquire();
                        pump_local_handle_with_async_io(handle, server).await;
                    }
                    Ok(Err(err)) => {
                        let resp = DataResponse {
                            ok: false,
                            error: Some(err),
                            dashboard_json: None,
                            peer_state: 0,
                            is_warm: false,
                            routing_mode: None,
                        };
                        if let Ok(bytes) = serde_json::to_vec(&resp) {
                            let _ = write_frame(&mut server, &bytes).await;
                        }
                    }
                    Err(e) => {
                        let resp = DataResponse {
                            ok: false,
                            error: Some(format!("打开零回环流任务异常: {e}")),
                            dashboard_json: None,
                            peer_state: 0,
                            is_warm: false,
                            routing_mode: None,
                        };
                        if let Ok(bytes) = serde_json::to_vec(&resp) {
                            let _ = write_frame(&mut server, &bytes).await;
                        }
                    }
                }
            }
            DataRequest::GetUpdateState => {
                let json = tokio::task::spawn_blocking(p2p_updater::get_local_update_state_json)
                    .await
                    .unwrap_or_else(|_| "{}".to_owned());
                let resp = DataResponse {
                    ok: true,
                    error: None,
                    dashboard_json: Some(json),
                    peer_state: 0,
                    is_warm: false,
                    routing_mode: None,
                };
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ =
                        tokio::time::timeout(PIPE_IO_TIMEOUT, write_frame(&mut server, &bytes))
                            .await;
                }
            }
            DataRequest::UpdateCheck => {
                let res = tokio::task::spawn_blocking(p2p_updater::check_for_updates_now).await;
                let resp = match res {
                    Ok(Ok(snap)) => DataResponse {
                        ok: true,
                        error: None,
                        dashboard_json: serde_json::to_string(&snap).ok(),
                        peer_state: 0,
                        is_warm: false,
                        routing_mode: None,
                    },
                    Ok(Err(e)) => DataResponse {
                        ok: false,
                        error: Some(e),
                        dashboard_json: Some(p2p_updater::get_local_update_state_json()),
                        peer_state: 0,
                        is_warm: false,
                        routing_mode: None,
                    },
                    Err(e) => DataResponse {
                        ok: false,
                        error: Some(format!("检查更新任务异常: {e}")),
                        dashboard_json: None,
                        peer_state: 0,
                        is_warm: false,
                        routing_mode: None,
                    },
                };
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ =
                        tokio::time::timeout(PIPE_IO_TIMEOUT, write_frame(&mut server, &bytes))
                            .await;
                }
            }
            DataRequest::UpdateDownload => {
                let snap = p2p_updater::spawn_download_latest_update_async();
                let resp = DataResponse {
                    ok: true,
                    error: None,
                    dashboard_json: serde_json::to_string(&snap).ok(),
                    peer_state: 0,
                    is_warm: false,
                    routing_mode: None,
                };
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ =
                        tokio::time::timeout(PIPE_IO_TIMEOUT, write_frame(&mut server, &bytes))
                            .await;
                }
            }
            DataRequest::UpdateApplySigned { force_retry } => {
                let res = tokio::task::spawn_blocking(move || {
                    p2p_updater::trigger_apply_staged_update(force_retry)
                })
                .await;
                let resp = match res {
                    Ok(Ok(snap)) => DataResponse {
                        ok: true,
                        error: None,
                        dashboard_json: serde_json::to_string(&snap).ok(),
                        peer_state: 0,
                        is_warm: false,
                        routing_mode: None,
                    },
                    Ok(Err(e)) => DataResponse {
                        ok: false,
                        error: Some(e),
                        dashboard_json: Some(p2p_updater::get_local_update_state_json()),
                        peer_state: 0,
                        is_warm: false,
                        routing_mode: None,
                    },
                    Err(e) => DataResponse {
                        ok: false,
                        error: Some(format!("触发更新任务异常: {e}")),
                        dashboard_json: None,
                        peer_state: 0,
                        is_warm: false,
                        routing_mode: None,
                    },
                };
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ =
                        tokio::time::timeout(PIPE_IO_TIMEOUT, write_frame(&mut server, &bytes))
                            .await;
                }
            }
        }
    }

    /// 在系统服务进程内并行启动两条本地命名管道服务端（管理管道 + 会话数据/状态管道）与自动更新守护
    pub fn spawn_service_pipe_servers() {
        if !p2p_bridge::is_service_owner_mode() {
            return;
        }
        tokio::spawn(async move {
            run_pipe_accept_loop(ADMIN_PIPE_NAME, ADMIN_PIPE_SDDL, true).await;
        });
        tokio::spawn(async move {
            run_pipe_accept_loop(DATA_PIPE_NAME, DATA_PIPE_SDDL, false).await;
        });
        p2p_updater::spawn_background_update_watcher();
        log::info!(
            "已启动系统服务 P2P 双认证命名管道与无痛自更新守护: admin={}, data={}",
            ADMIN_PIPE_NAME,
            DATA_PIPE_NAME
        );
    }

    async fn run_pipe_accept_loop(pipe_name: &'static str, sddl: &'static str, is_admin: bool) {
        let mut server = loop {
            match create_secured_pipe_server(pipe_name, sddl, true) {
                Ok(s) => break s,
                Err(e) => {
                    log::error!("创建命名管道 {} 失败，3 秒后重试: {}", pipe_name, e);
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
        };

        loop {
            if let Err(e) = server.connect().await {
                log::warn!("命名管道 {} 等待连接异常: {}", pipe_name, e);
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            let connected = server;
            server = loop {
                match create_secured_pipe_server(pipe_name, sddl, false) {
                    Ok(next) => break next,
                    Err(e) => {
                        log::error!("补充命名管道实例 {} 失败: {}", pipe_name, e);
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            };
            tokio::spawn(async move {
                if is_admin {
                    handle_admin_connection(connected).await;
                } else {
                    handle_data_connection(connected).await;
                }
            });
        }
    }

    pub async fn send_admin_request(req: &AdminRequest) -> Result<AdminResponse, String> {
        let mut client = connect_verified_service_pipe(ADMIN_PIPE_NAME).await?;
        let req_bytes = serde_json::to_vec(req).map_err(|e| format!("序列化管理请求失败: {e}"))?;
        tokio::time::timeout(PIPE_IO_TIMEOUT, write_frame(&mut client, &req_bytes))
            .await
            .map_err(|_| "写入管理管道超时".to_owned())??;
        let resp_bytes = tokio::time::timeout(PIPE_IO_TIMEOUT, read_frame(&mut client))
            .await
            .map_err(|_| "读取管理管道响应超时".to_owned())??;
        serde_json::from_slice(&resp_bytes).map_err(|e| format!("解析管理管道响应失败: {e}"))
    }

    pub async fn query_service_dashboard_json() -> Result<String, String> {
        let mut client = connect_verified_service_pipe(DATA_PIPE_NAME).await?;
        let req_bytes =
            serde_json::to_vec(&DataRequest::Dashboard).map_err(|e| e.to_string())?;
        tokio::time::timeout(PIPE_IO_TIMEOUT, write_frame(&mut client, &req_bytes))
            .await
            .map_err(|_| "请求系统服务状态超时".to_owned())??;
        let resp_bytes = tokio::time::timeout(PIPE_IO_TIMEOUT, read_frame(&mut client))
            .await
            .map_err(|_| "等待系统服务状态超时".to_owned())??;
        let resp: DataResponse =
            serde_json::from_slice(&resp_bytes).map_err(|e| format!("解析状态响应失败: {e}"))?;
        if !resp.ok {
            return Err(resp.error.unwrap_or_else(|| "系统服务返回失败".to_owned()));
        }
        Ok(resp.dashboard_json.unwrap_or_else(|| "{}".to_owned()))
    }

    pub async fn send_data_update_request(
        req: &DataRequest,
        read_timeout: Duration,
    ) -> Result<(bool, Option<String>, Option<String>), String> {
        let mut client = connect_verified_service_pipe(DATA_PIPE_NAME).await?;
        let req_bytes = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        tokio::time::timeout(PIPE_IO_TIMEOUT, write_frame(&mut client, &req_bytes))
            .await
            .map_err(|_| "写入更新状态管道超时".to_owned())??;
        let resp_bytes = tokio::time::timeout(read_timeout, read_frame(&mut client))
            .await
            .map_err(|_| "等待系统服务更新响应超时".to_owned())??;
        let resp: DataResponse =
            serde_json::from_slice(&resp_bytes).map_err(|e| format!("解析更新响应失败: {e}"))?;
        Ok((resp.ok, resp.error, resp.dashboard_json))
    }

    pub async fn query_service_peer_state(peer_id: &str) -> Result<P2pPeerQueryResult, String> {
        let mut client = connect_verified_service_pipe(DATA_PIPE_NAME).await?;
        let req_bytes = serde_json::to_vec(&DataRequest::PeerState {
            peer_id: peer_id.trim().to_owned(),
        })
        .map_err(|e| e.to_string())?;
        tokio::time::timeout(PIPE_IO_TIMEOUT, write_frame(&mut client, &req_bytes))
            .await
            .map_err(|_| "查询 peer 状态超时".to_owned())??;
        let resp_bytes = tokio::time::timeout(PIPE_IO_TIMEOUT, read_frame(&mut client))
            .await
            .map_err(|_| "读取 peer 状态响应超时".to_owned())??;
        let resp: DataResponse =
            serde_json::from_slice(&resp_bytes).map_err(|e| format!("解析 peer 状态失败: {e}"))?;
        if !resp.ok {
            return Err(resp.error.unwrap_or_else(|| "查询 peer 状态失败".to_owned()));
        }
        let mode = resp
            .routing_mode
            .as_deref()
            .map(RoutingSecurityMode::from_str_lossy)
            .unwrap_or(RoutingSecurityMode::SmartHybrid);
        Ok(P2pPeerQueryResult {
            service_available: true,
            peer_state: resp.peer_state,
            is_warm: resp.is_warm,
            routing_mode: mode,
        })
    }

    /// 经由双向认证的会话数据管道直接拨号至对端虚拟 21118（零 127.0.0.1 回环端口！）
    pub async fn dial_peer_via_service_pipe(peer_id: &str) -> Result<(Stream, i32), String> {
        let mut client = connect_verified_service_pipe(DATA_PIPE_NAME).await?;
        let req_bytes = serde_json::to_vec(&DataRequest::Dial {
            peer_id: peer_id.trim().to_owned(),
        })
        .map_err(|e| e.to_string())?;
        tokio::time::timeout(PIPE_IO_TIMEOUT, write_frame(&mut client, &req_bytes))
            .await
            .map_err(|_| "发起 P2P 零回环拨号超时".to_owned())??;
        let resp_bytes = tokio::time::timeout(Duration::from_secs(10), read_frame(&mut client))
            .await
            .map_err(|_| "等待 P2P 零回环拨号建立超时".to_owned())??;
        let resp: DataResponse =
            serde_json::from_slice(&resp_bytes).map_err(|e| format!("解析拨号响应失败: {e}"))?;
        if !resp.ok {
            return Err(resp
                .error
                .unwrap_or_else(|| "系统服务 P2P 零回环拨号失败".to_owned()));
        }
        // 命名管道已原地切换为全双工原始字节流，直接零拷贝包装成 FramedStream
        let virtual_addr = SocketAddr::from(([10, 144, 0, 1], 21118));
        Ok((
            Stream::Tcp(FramedStream::from(
                SyncIoStream(StdMutex::new(client)),
                virtual_addr,
            )),
            resp.peer_state,
        ))
    }
}

/// 启动服务侧双命名管道监听（仅 Windows 安装版系统服务生效）
pub fn start_service_pipes_if_needed() {
    #[cfg(target_os = "windows")]
    win_pipes::spawn_service_pipe_servers();
}

/// 统一获取 P2P 仪表盘 JSON（供 Flutter UI 调用，严格遵守单一服务引擎原则，绝不泄露密钥）
pub fn get_dashboard_json_sync() -> String {
    if p2p_bridge::is_service_managed_gui_mode() {
        #[cfg(target_os = "windows")]
        {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            if let Ok(rt) = rt {
                match rt.block_on(win_pipes::query_service_dashboard_json()) {
                    Ok(json) => return json,
                    Err(err) => {
                        return serde_json::json!({
                            "mode": "service_installed",
                            "service_connected": false,
                            "service_error": err,
                            "has_dll": p2p_bridge::has_embedded_p2p_dll(),
                            "abi_version": 2,
                            "enabled": false,
                            "active_profile_id": null,
                            "profiles": [],
                            "engine_status": { "running": false, "peers": [] },
                            "physical_nics": [],
                            "routing_mode": "smart_hybrid",
                            "video_quality_preset": p2p_config::VideoQualityPreset::current().as_str(),
                            "last_reload_error": err,
                        })
                        .to_string();
                    }
                }
            }
        }
    }
    p2p_bridge::build_local_dashboard_json()
}

/// 异步查询对端 P2P 可达状态与路由模式（安装版严格走服务管道，便携版走进程内引擎）
pub async fn query_peer_state(peer_id: &str) -> P2pPeerQueryResult {
    if p2p_bridge::is_service_managed_gui_mode() {
        #[cfg(target_os = "windows")]
        {
            match win_pipes::query_service_peer_state(peer_id).await {
                Ok(res) => return res,
                Err(err) => {
                    log::warn!("安装版 GUI 查询系统服务 P2P 状态失败（绝不静默接管）: {}", err);
                    return P2pPeerQueryResult {
                        service_available: false,
                        peer_state: 0,
                        is_warm: false,
                        routing_mode: RoutingSecurityMode::SmartHybrid,
                    };
                }
            }
        }
    }

    let peer_owned = peer_id.trim().to_owned();
    tokio::task::spawn_blocking(move || {
        let started = p2p_bridge::ensure_started_local(false);
        if !started {
            return P2pPeerQueryResult {
                service_available: true,
                peer_state: 0,
                is_warm: false,
                routing_mode: p2p_bridge::active_routing_mode_local(),
            };
        }
        P2pPeerQueryResult {
            service_available: true,
            peer_state: p2p_bridge::peer_state_local(&peer_owned),
            is_warm: p2p_bridge::is_warm_local(),
            routing_mode: p2p_bridge::active_routing_mode_local(),
        }
    })
    .await
    .unwrap_or(P2pPeerQueryResult {
        service_available: false,
        peer_state: 0,
        is_warm: false,
        routing_mode: RoutingSecurityMode::SmartHybrid,
    })
}

/// 统一零回环拨号接口：
/// - Windows 安装版 GUI：走双向认证 Session Data Named Pipe，直接返回零回环 `Stream`（服务停止则直接报错不接管）；
/// - 便携版或同进程：走 `LocalP2pStreamHandle` + `tokio::io::duplex` 内存流，同样零 `127.0.0.1` 回环端口！
pub async fn dial_peer_zero_loopback(peer_id: &str) -> Result<(Stream, i32), String> {
    if p2p_bridge::is_service_managed_gui_mode() {
        #[cfg(target_os = "windows")]
        {
            return win_pipes::dial_peer_via_service_pipe(peer_id).await;
        }
    }

    let peer_owned = peer_id.trim().to_owned();
    let (handle, state) = tokio::task::spawn_blocking(move || {
        if !p2p_bridge::ensure_started_local(false) {
            return Err("便携版嵌入式 P2P 引擎未启用或未配置有效档案".to_owned());
        }
        let state = p2p_bridge::peer_state_local(&peer_owned);
        let handle = LocalP2pStreamHandle::open(&peer_owned)?;
        Ok::<(LocalP2pStreamHandle, i32), String>((handle, state))
    })
    .await
    .map_err(|e| format!("拨号任务异常: {e}"))??;

    let (app_side, pump_side) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let _tunnel_guard = ActiveTunnelGuard::acquire();
        pump_local_handle_with_async_io(handle, pump_side).await;
    });
    let virtual_addr = SocketAddr::from(([10, 144, 0, 1], 21118));
    Ok((
        Stream::Tcp(FramedStream::from(
            SyncIoStream(StdMutex::new(app_side)),
            virtual_addr,
        )),
        state,
    ))
}

/// 便携版直接保存/删除/切换配置档案（安装版 GUI 调用会明确拒绝并提示使用 UAC 管理窗口）
pub fn portable_apply_action_json(action_json: &str) -> Result<String, String> {
    if p2p_bridge::is_service_managed_gui_mode() {
        return Err("安装版配置受系统服务与管理员保护，请点击“管理员配置管理”通过 UAC 授权窗口修改".to_owned());
    }
    let req: AdminRequest =
        serde_json::from_str(action_json).map_err(|e| format!("配置动作 JSON 无效: {e}"))?;
    let cfg_dir = p2p_config::p2p_config_dir()?;
    match req {
        AdminRequest::GetDashboard => Ok(p2p_bridge::build_local_dashboard_json()),
        AdminRequest::UpsertProfile { profile, enabled } => {
            p2p_config::upsert_profile_with_enabled_in(&cfg_dir, profile, enabled, false)?;
            p2p_bridge::notify_config_changed();
            let _ = p2p_bridge::sync_or_reload_local_engine(None);
            if let Some(err) = p2p_bridge::last_reload_error() {
                return Err(err);
            }
            Ok(p2p_bridge::build_local_dashboard_json())
        }
        AdminRequest::DeleteProfile { id } => {
            p2p_config::delete_profile_in(&cfg_dir, &id, false)?;
            p2p_bridge::notify_config_changed();
            let _ = p2p_bridge::sync_or_reload_local_engine(None);
            if let Some(err) = p2p_bridge::last_reload_error() {
                return Err(err);
            }
            Ok(p2p_bridge::build_local_dashboard_json())
        }
        AdminRequest::SetEnabledAndActive {
            enabled,
            active_profile_id,
        } => {
            p2p_config::set_active_and_enabled_in(&cfg_dir, enabled, active_profile_id, false)?;
            p2p_bridge::notify_config_changed();
            let _ = p2p_bridge::sync_or_reload_local_engine(None);
            if let Some(err) = p2p_bridge::last_reload_error() {
                return Err(err);
            }
            Ok(p2p_bridge::build_local_dashboard_json())
        }
        AdminRequest::ReloadNow => {
            p2p_bridge::notify_config_changed();
            let _ = p2p_bridge::sync_or_reload_local_engine(None);
            if let Some(err) = p2p_bridge::last_reload_error() {
                return Err(err);
            }
            Ok(p2p_bridge::build_local_dashboard_json())
        }
        AdminRequest::UpdateSetSettings { settings } => {
            let snap = p2p_updater::apply_update_settings(settings, false)?;
            serde_json::to_string(&snap).map_err(|e| e.to_string())
        }
        AdminRequest::UpdateApplyNow { force_retry } => {
            let snap = p2p_updater::trigger_apply_staged_update(force_retry)?;
            serde_json::to_string(&snap).map_err(|e| e.to_string())
        }
    }
}

/// 供独立更新助手在升级后做真健康探测：通过 Data Pipe 询问新版服务当前版本号与健康状态
pub fn query_service_update_state_json_sync() -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("初始化运行时失败: {e}"))?;
        let (ok, err, json) = rt.block_on(win_pipes::send_data_update_request(
            &DataRequest::GetUpdateState,
            PIPE_IO_TIMEOUT,
        ))?;
        if ok {
            Ok(json.unwrap_or_else(|| "{}".to_owned()))
        } else {
            Err(err.unwrap_or_else(|| "服务查询更新状态失败".to_owned()))
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(p2p_updater::get_local_update_state_json())
    }
}

/// 供 Flutter UI 轮询最新更新状态 JSON（安装版走服务管道，便携版读本进程）
pub fn get_update_state_json_sync() -> String {
    if p2p_bridge::is_service_managed_gui_mode() {
        #[cfg(target_os = "windows")]
        if let Ok(json) = query_service_update_state_json_sync() {
            return json;
        }
    }
    p2p_updater::get_local_update_state_json()
}

/// 立即执行检查更新（返回最新状态 JSON）
pub fn check_update_now_sync() -> String {
    if p2p_bridge::is_service_managed_gui_mode() {
        #[cfg(target_os = "windows")]
        {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                match rt.block_on(win_pipes::send_data_update_request(
                    &DataRequest::UpdateCheck,
                    Duration::from_secs(40),
                )) {
                    Ok((true, _, Some(json))) => return json,
                    Ok((false, err, Some(json))) => {
                        if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&json) {
                            if let Some(e) = err {
                                v["last_error"] = serde_json::json!(e);
                            }
                            return v.to_string();
                        }
                    }
                    Ok((_, err, None)) => {
                        return serde_json::json!({
                            "stage": "error",
                            "last_error": err.unwrap_or_else(|| "检查更新失败".to_owned()),
                            "current_version": p2p_updater::CURRENT_P2P_VERSION,
                        })
                        .to_string();
                    }
                    Err(e) => {
                        return serde_json::json!({
                            "stage": "error",
                            "last_error": format!("连接系统服务检查更新失败: {}", e),
                            "current_version": p2p_updater::CURRENT_P2P_VERSION,
                        })
                        .to_string();
                    }
                }
            }
        }
    }
    match p2p_updater::check_for_updates_now() {
        Ok(snap) => serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_owned()),
        Err(_) => p2p_updater::get_local_update_state_json(),
    }
}

/// 触发后台下载并校验最新更新包（立即返回，由 UI 定时轮询下载进度）
pub fn download_update_now_sync() -> String {
    if p2p_bridge::is_service_managed_gui_mode() {
        #[cfg(target_os = "windows")]
        {
            match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => match rt.block_on(win_pipes::send_data_update_request(
                    &DataRequest::UpdateDownload,
                    PIPE_IO_TIMEOUT,
                )) {
                    Ok((true, _, Some(json))) => return json,
                    Ok((false, err, Some(json))) => {
                        if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&json) {
                            v["stage"] = serde_json::json!("error");
                            v["last_error"] = serde_json::json!(
                                err.unwrap_or_else(|| "系统服务发起下载失败".to_owned())
                            );
                            return v.to_string();
                        }
                        return serde_json::json!({
                            "stage": "error",
                            "last_error": err.unwrap_or_else(|| "系统服务发起下载失败".to_owned()),
                            "current_version": p2p_updater::CURRENT_P2P_VERSION,
                        })
                        .to_string();
                    }
                    Ok((_, err, None)) => {
                        return serde_json::json!({
                            "stage": "error",
                            "last_error": err.unwrap_or_else(|| "系统服务未返回下载状态".to_owned()),
                            "current_version": p2p_updater::CURRENT_P2P_VERSION,
                        })
                        .to_string();
                    }
                    Err(e) => {
                        return serde_json::json!({
                            "stage": "error",
                            "last_error": format!("连接系统服务发起下载失败: {}", e),
                            "current_version": p2p_updater::CURRENT_P2P_VERSION,
                        })
                        .to_string();
                    }
                },
                Err(e) => {
                    return serde_json::json!({
                        "stage": "error",
                        "last_error": format!("初始化下载请求运行时失败: {}", e),
                        "current_version": p2p_updater::CURRENT_P2P_VERSION,
                    })
                    .to_string();
                }
            }
        }
    }
    let snap = p2p_updater::spawn_download_latest_update_async();
    serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_owned())
}

/// 触发立即无痛安装：
/// - 安装版且已内置 Ed25519 公钥并验签通过：经服务管道由 LocalSystem 零弹窗启动独立 RustDeskP2PUpdater.exe + 自动回滚看门狗；
/// - 安装版且尚未配置 Ed25519 公钥的冷启动过渡期：本地校验官方 SHA-256 后经显式 UAC 管理员提权确认静默安装（严禁 LocalSystem 无签执行）；
/// - 便携版：拉起独立更新助手执行纯 Rust tar.zst 校验替换并重启。
pub fn apply_update_now_sync(force_retry: bool) -> String {
    if p2p_bridge::is_service_managed_gui_mode() {
        #[cfg(target_os = "windows")]
        {
            if p2p_updater::embedded_ed25519_pubkey().is_some() {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    match rt.block_on(win_pipes::send_data_update_request(
                        &DataRequest::UpdateApplySigned { force_retry },
                        Duration::from_secs(15),
                    )) {
                        Ok((true, _, json)) => {
                            return serde_json::json!({
                                "ok": true,
                                "message": "已启动无痛静默更新与防失联看门狗，预计 10–20 秒后服务自动恢复。",
                                "state": json.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()),
                            })
                            .to_string();
                        }
                        Ok((false, err, json)) => {
                            return serde_json::json!({
                                "ok": false,
                                "error": err.unwrap_or_else(|| "启动无痛更新失败".to_owned()),
                                "state": json.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()),
                            })
                            .to_string();
                        }
                        Err(e) => {
                            return serde_json::json!({ "ok": false, "error": e }).to_string();
                        }
                    }
                }
            } else {
                // 冷启动过渡期：从系统服务管道读取真实已校验的官方 SHA-256 暂存包，由用户 UAC 显式确认启动静默安装
                let state_json = match query_service_update_state_json_sync() {
                    Ok(j) => j,
                    Err(e) => {
                        return serde_json::json!({
                            "ok": false,
                            "error": format!("连接系统服务读取更新包状态失败: {}", e)
                        })
                        .to_string();
                    }
                };
                let snap: p2p_updater::P2pUpdateStateSnapshot =
                    match serde_json::from_str(&state_json) {
                        Ok(s) => s,
                        Err(e) => {
                            return serde_json::json!({
                                "ok": false,
                                "error": format!("解析服务更新状态失败: {}", e)
                            })
                            .to_string();
                        }
                    };
                if snap.stage == "downloading" {
                    return serde_json::json!({
                        "ok": false,
                        "error": "更新包正在后台下载中，请等待下载进度达到 100% 后再点击安装"
                    })
                    .to_string();
                }
                if snap.stage != "ready_to_install" || snap.staged_file_path.is_none() {
                    return serde_json::json!({
                        "ok": false,
                        "error": "请先点击「后台下载」并等待官方 SHA-256 校验完成后，再执行 UAC 静默更新"
                    })
                    .to_string();
                }
                return match p2p_updater::launch_uac_manual_verified_installer_from_snapshot(&snap) {
                    Ok(msg) => serde_json::json!({ "ok": true, "message": msg }).to_string(),
                    Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
                };
            }
        }
    }
    match p2p_updater::trigger_apply_staged_update(force_retry) {
        Ok(snap) => serde_json::json!({
            "ok": true,
            "message": "已启动便携版独立更新助手，即将自动替换并重启新版。",
            "state": snap,
        })
        .to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

/// 保存更新设置（安装版走双向认证 Admin Pipe；若当前 GUI 非管理员则自动经一次性 UAC 提权子命令保存）
pub fn save_update_settings_sync(settings_json: &str) -> String {
    let settings: P2pUpdateSettingsInput = match serde_json::from_str(settings_json) {
        Ok(s) => s,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "error": format!("更新设置 JSON 无效: {e}")
            })
            .to_string();
        }
    };
    if let Some(ref m) = settings.custom_mirror_base_url {
        if let Err(e) = p2p_updater::validate_custom_mirror_url(m) {
            return serde_json::json!({ "ok": false, "error": e }).to_string();
        }
        if !m.trim().is_empty() && p2p_updater::embedded_ed25519_pubkey().is_none() {
            return serde_json::json!({
                "ok": false,
                "error": "安全门禁：当前构建尚未内置 Ed25519 验签公钥，禁止启用自定义镜像源；请先在仓库配置 UPDATE_ED25519_PUBLIC_KEY 重新构建。"
            })
            .to_string();
        }
    }
    if settings.auto_install_on_idle && p2p_updater::embedded_ed25519_pubkey().is_none() {
        return serde_json::json!({
            "ok": false,
            "error": "安全门禁：空闲自动静默升级必须依赖内置 Ed25519 签名验证，当前构建尚未配置公钥。"
        })
        .to_string();
    }

    if p2p_bridge::is_service_managed_gui_mode() {
        #[cfg(target_os = "windows")]
        {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                if let Ok(resp) = rt.block_on(win_pipes::send_admin_request(
                    &AdminRequest::UpdateSetSettings {
                        settings: settings.clone(),
                    },
                )) {
                    if resp.ok {
                        return serde_json::json!({
                            "ok": true,
                            "state": resp.dashboard_json.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()),
                        })
                        .to_string();
                    }
                    return serde_json::json!({
                        "ok": false,
                        "error": resp.error.unwrap_or_else(|| "保存更新设置失败".to_owned())
                    })
                    .to_string();
                }
            }
            let mirror_arg = settings
                .custom_mirror_base_url
                .as_deref()
                .map(str::trim)
                .unwrap_or("");
            let cli_args = format!(
                "--p2p-save-update-settings --auto-check {} --auto-idle {} --mirror \"{}\"",
                if settings.auto_check_enabled { 1 } else { 0 },
                if settings.auto_install_on_idle { 1 } else { 0 },
                mirror_arg.replace('"', "")
            );
            let expected_mirror = settings
                .custom_mirror_base_url
                .as_deref()
                .and_then(|s| p2p_updater::validate_custom_mirror_url(s).ok().flatten());
            return match crate::platform::windows::elevate(&cli_args) {
                Ok(true) => {
                    // elevate() 底层异步返回，轮询系统服务最多 5 秒确认新策略已真正落盘生效，避免竞态与吞错
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    while std::time::Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(200));
                        if let Ok(raw) = query_service_update_state_json_sync() {
                            if let Ok(snap) =
                                serde_json::from_str::<p2p_updater::P2pUpdateStateSnapshot>(&raw)
                            {
                                if snap.auto_check_enabled == settings.auto_check_enabled
                                    && snap.auto_install_on_idle == settings.auto_install_on_idle
                                    && snap.custom_mirror_base_url == expected_mirror
                                {
                                    return serde_json::json!({
                                        "ok": true,
                                        "state": snap,
                                    })
                                    .to_string();
                                }
                            }
                        }
                    }
                    serde_json::json!({
                        "ok": false,
                        "error": "提权进程已启动，但在 5 秒内未检测到系统服务应用新更新策略，请确认 RustDesk 系统服务运行正常后重试"
                    })
                    .to_string()
                }
                Ok(false) => serde_json::json!({
                    "ok": false,
                    "error": "已取消管理员 UAC 授权，更新设置未修改"
                })
                .to_string(),
                Err(e) => serde_json::json!({
                    "ok": false,
                    "error": format!("拉起管理员 UAC 保存更新设置失败: {e}")
                })
                .to_string(),
            };
        }
    }

    match p2p_updater::apply_update_settings(settings, false) {
        Ok(snap) => serde_json::json!({ "ok": true, "state": snap }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e }).to_string(),
    }
}

/// 提权一次性子命令入口：`RustDesk.exe --p2p-save-update-settings ...`
#[cfg(target_os = "windows")]
pub fn run_elevated_save_update_settings_cli(args: &[String]) {
    let mut auto_check = true;
    let mut auto_idle = false;
    let mut mirror: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--auto-check" if i + 1 < args.len() => {
                auto_check = args[i + 1] != "0";
                i += 2;
            }
            "--auto-idle" if i + 1 < args.len() => {
                auto_idle = args[i + 1] == "1";
                i += 2;
            }
            "--mirror" if i + 1 < args.len() => {
                let v = args[i + 1].trim();
                mirror = if v.is_empty() { None } else { Some(v.to_owned()) };
                i += 2;
            }
            _ => i += 1,
        }
    }
    let settings = P2pUpdateSettingsInput {
        auto_check_enabled: auto_check,
        auto_install_on_idle: auto_idle,
        custom_mirror_base_url: mirror,
    };
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
        if let Err(err) = rt.block_on(win_pipes::send_admin_request(&AdminRequest::UpdateSetSettings {
            settings,
        })) {
            log::error!("提权保存 P2P 更新设置失败: {}", err);
        }
    }
}

/// 从普通桌面 GUI 按需发起 UAC 提权，打开受高完整性保护的 P2P 管理员配置对话框（零命令行密钥传递）
pub fn launch_uac_admin_dialog() -> Result<bool, String> {
    #[cfg(target_os = "windows")]
    {
        crate::platform::windows::elevate("--p2p-admin-dialog")
            .map_err(|e| format!("拉起 UAC 管理员配置窗口失败: {e}"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("当前操作系统不需要 Windows UAC 提权配置窗口".to_owned())
    }
}

/// 入口函数：`RustDesk.exe --p2p-admin-dialog` 在 UAC 提权上下文内运行原生配置与密钥管理对话框
pub fn run_p2p_admin_dialog() {
    #[cfg(target_os = "windows")]
    win_admin_dialog::run_dialog();
}

#[cfg(target_os = "windows")]
mod win_admin_dialog {
    use super::*;
    use std::cell::RefCell;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use winapi::shared::minwindef::{HMODULE, LPARAM, LRESULT, UINT, WPARAM};
    use winapi::shared::windef::{HBRUSH, HFONT, HWND};
    use winapi::um::winuser::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, EnableWindow,
        GetMessageW, GetWindowTextLengthW, GetWindowTextW, MessageBoxW, PostQuitMessage,
        RegisterClassW, SendMessageW, SetWindowTextW, ShowWindow, TranslateMessage,
        BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BST_CHECKED, BST_UNCHECKED, BS_AUTOCHECKBOX,
        BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CB_ADDSTRING, CB_GETCURSEL, CB_RESETCONTENT,
        CB_SETCURSEL, CBN_SELCHANGE, CBS_DROPDOWNLIST, COLOR_BTNFACE, ES_AUTOHSCROLL,
        ES_PASSWORD, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, MB_OK, MB_YESNO,
        MSG, SW_SHOW, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_SETFONT, WNDCLASSW,
        WS_BORDER, WS_CAPTION, WS_CHILD, WS_EX_CLIENTEDGE, WS_OVERLAPPED, WS_SYSMENU,
        WS_TABSTOP, WS_VISIBLE, WS_VSCROLL, IDYES,
    };

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> HMODULE;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateFontW(
            c_height: i32,
            c_width: i32,
            c_escapement: i32,
            c_orientation: i32,
            c_weight: i32,
            b_italic: u32,
            b_underline: u32,
            b_strike_out: u32,
            i_char_set: u32,
            i_out_precision: u32,
            i_clip_precision: u32,
            i_quality: u32,
            i_pitch_and_family: u32,
            psz_face_name: *const u16,
        ) -> HFONT;
        fn DeleteObject(ho: *mut std::ffi::c_void) -> i32;
    }

    const ID_CHK_ENABLED: i32 = 101;
    const ID_CMB_PROFILES: i32 = 102;
    const ID_BTN_NEW: i32 = 103;
    const ID_BTN_DELETE: i32 = 104;
    const ID_EDT_NAME: i32 = 105;
    const ID_EDT_ANCHORS: i32 = 106;
    const ID_EDT_NETNAME: i32 = 107;
    const ID_EDT_SECRET: i32 = 108;
    const ID_CMB_PROTO: i32 = 109;
    const ID_CMB_EGRESS: i32 = 110;
    const ID_CMB_NIC: i32 = 111;
    const ID_CMB_ROUTING: i32 = 112;
    const ID_CMB_TCPBUF: i32 = 113;
    const ID_BTN_SAVE: i32 = 114;
    const ID_BTN_CANCEL: i32 = 115;

    const PROTOS: &[&str] = &["udp", "tcp", "ws", "wss"];
    const TCP_BUF_CHOICES: &[(u32, &str)] = &[
        (256, "256 KiB（推荐默认：低延迟防缓冲膨胀）"),
        (128, "128 KiB（极致低延迟 / 热点弱网）"),
        (512, "512 KiB（大带宽平衡）"),
        (1024, "1024 KiB（1 MiB 高延迟光纤专用）"),
        (2048, "2048 KiB（2 MiB 跨区高延迟大带宽）"),
    ];

    struct DialogState {
        store: P2pProfilesStore,
        nics: Vec<String>,
        editing_id: Option<String>,
        chk_enabled: HWND,
        cmb_profiles: HWND,
        edt_name: HWND,
        edt_anchors: HWND,
        edt_netname: HWND,
        edt_secret: HWND,
        cmb_proto: HWND,
        cmb_egress: HWND,
        cmb_nic: HWND,
        cmb_routing: HWND,
        cmb_tcpbuf: HWND,
        lbl_hint: HWND,
        rt: tokio::runtime::Runtime,
    }

    thread_local! {
        static DLG_STATE: RefCell<Option<DialogState>> = RefCell::new(None);
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn msg_box(hwnd: HWND, title: &str, text: &str, flags: u32) -> i32 {
        let wt = wide(title);
        let wm = wide(text);
        unsafe { MessageBoxW(hwnd, wm.as_ptr(), wt.as_ptr(), flags) }
    }

    fn get_text(hwnd: HWND) -> String {
        unsafe {
            let len = GetWindowTextLengthW(hwnd);
            if len <= 0 {
                return String::new();
            }
            let mut buf = vec![0u16; (len as usize) + 1];
            let got = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if got <= 0 {
                return String::new();
            }
            String::from_utf16_lossy(&buf[..got as usize])
        }
    }

    fn set_text(hwnd: HWND, text: &str) {
        let w = wide(text);
        unsafe {
            SetWindowTextW(hwnd, w.as_ptr());
        }
    }

    fn combo_add(hwnd: HWND, text: &str) {
        let w = wide(text);
        unsafe {
            SendMessageW(hwnd, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
        }
    }

    fn combo_cur_sel(hwnd: HWND) -> isize {
        unsafe { SendMessageW(hwnd, CB_GETCURSEL, 0, 0) }
    }

    fn combo_set_sel(hwnd: HWND, idx: isize) {
        unsafe {
            SendMessageW(hwnd, CB_SETCURSEL, idx as WPARAM, 0);
        }
    }

    fn parse_dashboard_into(json: &str) -> (P2pProfilesStore, Vec<String>) {
        let val: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
        let enabled = val.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
        let active_profile_id = val
            .get("active_profile_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_owned());
        let profiles: Vec<P2pProfile> = val
            .get("profiles")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let mut nics: Vec<String> = val
            .get("physical_nics")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.get("name").and_then(|n| n.as_str()).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        nics.sort();
        nics.dedup();
        (
            P2pProfilesStore {
                schema_version: 2,
                enabled,
                active_profile_id,
                profiles,
            },
            nics,
        )
    }

    fn populate_form_from_profile(st: &mut DialogState, profile: Option<&P2pProfile>) {
        if let Some(p) = profile {
            st.editing_id = Some(p.id.clone());
            set_text(st.edt_name, &p.name);
            set_text(st.edt_anchors, &p.anchors.join(", "));
            set_text(st.edt_netname, &p.network_name);
            set_text(st.edt_secret, "");
            let p_idx = PROTOS
                .iter()
                .position(|x| x.eq_ignore_ascii_case(&p.default_protocol))
                .unwrap_or(0);
            combo_set_sel(st.cmb_proto, p_idx as isize);
            let e_idx = match p.egress_policy {
                EgressPolicy::SystemDefault => 0,
                EgressPolicy::BypassLocalProxyTun => 1,
                EgressPolicy::ForcePhysicalInterface => 2,
            };
            combo_set_sel(st.cmb_egress, e_idx);
            let n_idx = p
                .physical_nic_name
                .as_deref()
                .and_then(|want| st.nics.iter().position(|n| n.eq_ignore_ascii_case(want)))
                .map(|i| (i + 1) as isize)
                .unwrap_or(0);
            combo_set_sel(st.cmb_nic, n_idx);
            unsafe {
                EnableWindow(st.cmb_nic, if e_idx == 2 { 1 } else { 0 });
            }
            let r_idx = match p.routing_mode {
                RoutingSecurityMode::SmartHybrid => 0,
                RoutingSecurityMode::StrictOverlay => 1,
            };
            combo_set_sel(st.cmb_routing, r_idx);
            let b_idx = TCP_BUF_CHOICES
                .iter()
                .position(|(kib, _)| *kib == p.dataplane_tcp_buffer_kib)
                .unwrap_or(0);
            combo_set_sel(st.cmb_tcpbuf, b_idx as isize);
            let warn = if p.legacy_migrated_warning {
                " [提示：由旧版明文迁移，建议尽快填写新密钥完成轮换]"
            } else {
                ""
            };
            set_text(
                st.lbl_hint,
                &format!(
                    "当前密钥已加密保护（指纹 {}），留空则保留原密钥{}",
                    p.secret_fingerprint, warn
                ),
            );
        } else {
            st.editing_id = None;
            set_text(st.edt_name, "自建节点");
            set_text(st.edt_anchors, "tcp://your-vps:21119");
            set_text(st.edt_netname, "");
            set_text(st.edt_secret, "");
            combo_set_sel(st.cmb_proto, 0);
            combo_set_sel(st.cmb_egress, 0);
            combo_set_sel(st.cmb_nic, 0);
            unsafe {
                EnableWindow(st.cmb_nic, 0);
            }
            combo_set_sel(st.cmb_routing, 0);
            combo_set_sel(st.cmb_tcpbuf, 0);
            set_text(st.lbl_hint, "新建档案必须输入至少 12 位高熵私有网络密钥（推荐 48 位随机十六进制）");
        }
    }

    fn reload_profile_combo(st: &mut DialogState) {
        unsafe {
            SendMessageW(st.cmb_profiles, CB_RESETCONTENT, 0, 0);
            SendMessageW(
                st.chk_enabled,
                BM_SETCHECK,
                if st.store.enabled {
                    BST_CHECKED as WPARAM
                } else {
                    BST_UNCHECKED as WPARAM
                },
                0,
            );
        }
        let mut active_idx: isize = -1;
        for (i, p) in st.store.profiles.iter().enumerate() {
            let active_tag = if st.store.active_profile_id.as_deref() == Some(p.id.as_str()) {
                " [当前生效]"
            } else {
                ""
            };
            combo_add(st.cmb_profiles, &format!("{}{}", p.name, active_tag));
            if st.store.active_profile_id.as_deref() == Some(p.id.as_str()) {
                active_idx = i as isize;
            }
        }
        if active_idx < 0 && !st.store.profiles.is_empty() {
            active_idx = 0;
        }
        if active_idx >= 0 {
            combo_set_sel(st.cmb_profiles, active_idx);
            let p = st.store.profiles.get(active_idx as usize).cloned();
            populate_form_from_profile(st, p.as_ref());
        } else {
            populate_form_from_profile(st, None);
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: UINT,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_COMMAND => {
                let id = (wparam & 0xFFFF) as i32;
                let code = ((wparam >> 16) & 0xFFFF) as u16;
                if id == ID_BTN_CANCEL && code == BN_CLICKED {
                    DestroyWindow(hwnd);
                    return 0;
                }
                if id == ID_CMB_PROFILES && code == CBN_SELCHANGE {
                    DLG_STATE.with(|cell| {
                        if let Some(st) = cell.borrow_mut().as_mut() {
                            let idx = combo_cur_sel(st.cmb_profiles);
                            if idx >= 0 {
                                let p = st.store.profiles.get(idx as usize).cloned();
                                populate_form_from_profile(st, p.as_ref());
                            }
                        }
                    });
                    return 0;
                }
                if id == ID_CMB_EGRESS && code == CBN_SELCHANGE {
                    DLG_STATE.with(|cell| {
                        if let Some(st) = cell.borrow_mut().as_mut() {
                            let idx = combo_cur_sel(st.cmb_egress);
                            EnableWindow(st.cmb_nic, if idx == 2 { 1 } else { 0 });
                        }
                    });
                    return 0;
                }
                if id == ID_BTN_NEW && code == BN_CLICKED {
                    DLG_STATE.with(|cell| {
                        if let Some(st) = cell.borrow_mut().as_mut() {
                            combo_set_sel(st.cmb_profiles, -1);
                            populate_form_from_profile(st, None);
                        }
                    });
                    return 0;
                }
                if id == ID_BTN_DELETE && code == BN_CLICKED {
                    DLG_STATE.with(|cell| {
                        if let Some(st) = cell.borrow_mut().as_mut() {
                            let Some(del_id) = st.editing_id.clone() else {
                                msg_box(hwnd, "提示", "当前处于新建模式，无已保存档案可删除。", MB_OK | MB_ICONINFORMATION);
                                return;
                            };
                            let confirm = msg_box(
                                hwnd,
                                "确认删除配置档案",
                                "确定删除当前选中的 P2P 配置档案及其对应的 DPAPI 加密密钥？\n删除后系统服务将立即执行断链重连热重载。",
                                MB_YESNO | MB_ICONQUESTION,
                            );
                            if confirm != IDYES {
                                return;
                            }
                            let res = st.rt.block_on(win_pipes::send_admin_request(
                                &AdminRequest::DeleteProfile { id: del_id },
                            ));
                            match res {
                                Ok(r) if r.ok => {
                                    if let Some(j) = r.dashboard_json {
                                        let (store, _) = parse_dashboard_into(&j);
                                        st.store = store;
                                        reload_profile_combo(st);
                                    }
                                    msg_box(hwnd, "完成", "配置档案已安全删除并完成热重载。", MB_OK | MB_ICONINFORMATION);
                                }
                                Ok(r) => {
                                    msg_box(
                                        hwnd,
                                        "操作失败",
                                        &r.error.unwrap_or_else(|| "删除失败".to_owned()),
                                        MB_OK | MB_ICONERROR,
                                    );
                                }
                                Err(e) => {
                                    msg_box(hwnd, "通信失败", &e, MB_OK | MB_ICONERROR);
                                }
                            }
                        }
                    });
                    return 0;
                }
                if id == ID_BTN_SAVE && code == BN_CLICKED {
                    let mut close_after = false;
                    DLG_STATE.with(|cell| {
                        if let Some(st) = cell.borrow_mut().as_mut() {
                            let enabled = SendMessageW(st.chk_enabled, BM_GETCHECK, 0, 0) as usize
                                == (BST_CHECKED as usize);
                            let name = get_text(st.edt_name).trim().to_owned();
                            let anchors_raw = get_text(st.edt_anchors);
                            let anchors: Vec<String> = anchors_raw
                                .split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .collect();
                            let netname = get_text(st.edt_netname).trim().to_owned();
                            let secret = get_text(st.edt_secret).trim().to_owned();

                            // 若用户关闭了总开关且未填档案字段，仅保存开关状态
                            if !enabled && name.is_empty() && netname.is_empty() {
                                let res = st.rt.block_on(win_pipes::send_admin_request(
                                    &AdminRequest::SetEnabledAndActive {
                                        enabled: Some(false),
                                        active_profile_id: None,
                                    },
                                ));
                                match res {
                                    Ok(r) if r.ok => {
                                        msg_box(hwnd, "已保存", "已关闭嵌入式 P2P 加速网络并停止服务引擎。", MB_OK | MB_ICONINFORMATION);
                                        close_after = true;
                                    }
                                    Ok(r) => {
                                        msg_box(hwnd, "保存失败", &r.error.unwrap_or_else(|| "未知错误".to_owned()), MB_OK | MB_ICONERROR);
                                    }
                                    Err(e) => {
                                        msg_box(hwnd, "通信失败", &e, MB_OK | MB_ICONERROR);
                                    }
                                }
                                return;
                            }

                            let proto_idx = combo_cur_sel(st.cmb_proto).max(0) as usize;
                            let proto = PROTOS.get(proto_idx).copied().unwrap_or("udp").to_owned();
                            let egress = match combo_cur_sel(st.cmb_egress) {
                                1 => EgressPolicy::BypassLocalProxyTun,
                                2 => EgressPolicy::ForcePhysicalInterface,
                                _ => EgressPolicy::SystemDefault,
                            };
                            let nic_idx = combo_cur_sel(st.cmb_nic);
                            let physical_nic_name = if egress == EgressPolicy::ForcePhysicalInterface
                                && nic_idx > 0
                            {
                                st.nics.get((nic_idx - 1) as usize).cloned()
                            } else {
                                None
                            };
                            let routing_mode = if combo_cur_sel(st.cmb_routing) == 1 {
                                RoutingSecurityMode::StrictOverlay
                            } else {
                                RoutingSecurityMode::SmartHybrid
                            };
                            let buf_idx = combo_cur_sel(st.cmb_tcpbuf).max(0) as usize;
                            let tcp_kib = TCP_BUF_CHOICES
                                .get(buf_idx)
                                .map(|(k, _)| *k)
                                .unwrap_or(256);

                            let upsert = P2pProfileUpsert {
                                id: st.editing_id.clone(),
                                name: name.clone(),
                                anchors: anchors.clone(),
                                network_name: netname.clone(),
                                default_protocol: proto.clone(),
                                egress_policy: egress,
                                physical_nic_name: physical_nic_name.clone(),
                                routing_mode,
                                dataplane_tcp_buffer_kib: tcp_kib,
                                enable_udp_fec: false,
                                new_secret: if secret.is_empty() {
                                    None
                                } else {
                                    Some(secret.clone())
                                },
                                set_active: true,
                            };

                            let existing_has_secret = st
                                .editing_id
                                .as_deref()
                                .and_then(|eid| st.store.profiles.iter().find(|p| p.id == eid))
                                .map(|p| p.secret_configured)
                                .unwrap_or(false);
                            if let Err(err) = p2p_config::validate_upsert(&upsert, existing_has_secret) {
                                msg_box(hwnd, "参数校验未通过", &err, MB_OK | MB_ICONERROR);
                                return;
                            }

                            let confirm_text = format!(
                                "请在管理员安全上下文中确认以下变更：\n\n\
                                 • 启用 P2P 加速：{}\n\
                                 • 档案名称：{}\n\
                                 • 锚点地址：{}\n\
                                 • 私有网络名称：{}\n\
                                 • 密钥状态：{}\n\
                                 • 出口策略：{}\n\
                                 • 路由模式：{}\n\
                                 • TCP 窗口：{} KiB\n\n\
                                 点击“是”将使用 LocalSystem DPAPI 加密落盘，并执行 5 秒有界断链重连热重载（当前进行中的 P2P 隧道会短暂断开）。",
                                if enabled { "开启" } else { "关闭" },
                                name,
                                anchors.join(", "),
                                netname,
                                if secret.is_empty() { "保持现有加密密钥不变" } else { "将写入/轮换新密钥（DPAPI 加密保护）" },
                                egress.as_engine_str(),
                                routing_mode.as_str(),
                                tcp_kib
                            );
                            if msg_box(hwnd, "确认应用 P2P 配置并热重载", &confirm_text, MB_YESNO | MB_ICONQUESTION)
                                != IDYES
                            {
                                return;
                            }

                            let res = st.rt.block_on(win_pipes::send_admin_request(
                                &AdminRequest::UpsertProfile {
                                    profile: upsert,
                                    enabled: Some(enabled),
                                },
                            ));
                            match res {
                                Ok(r) if r.ok => {
                                    msg_box(
                                        hwnd,
                                        "热重载成功",
                                        "P2P 加密配置已由系统服务安全落盘，并完成热重载生效（无需重装或重启软件）。",
                                        MB_OK | MB_ICONINFORMATION,
                                    );
                                    close_after = true;
                                }
                                Ok(r) => {
                                    msg_box(
                                        hwnd,
                                        "保存或热重载警告",
                                        &r.error.unwrap_or_else(|| "热重载失败，请检查配置与锚点连通性".to_owned()),
                                        MB_OK | MB_ICONERROR,
                                    );
                                }
                                Err(e) => {
                                    msg_box(hwnd, "通信失败", &e, MB_OK | MB_ICONERROR);
                                }
                            }
                        }
                    });
                    if close_after {
                        DestroyWindow(hwnd);
                    }
                    return 0;
                }
                0
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn run_dialog() {
        let elevated = crate::platform::windows::is_elevated(None).unwrap_or(false);
        if !elevated {
            msg_box(
                std::ptr::null_mut(),
                "需要管理员权限",
                "修改已安装版 RustDesk P2P 服务配置需要管理员 UAC 授权。",
                MB_OK | MB_ICONERROR,
            );
            return;
        }

        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };

        let init_resp = rt.block_on(win_pipes::send_admin_request(&AdminRequest::GetDashboard));
        let (store, nics) = match init_resp {
            Ok(r) if r.ok => {
                parse_dashboard_into(r.dashboard_json.as_deref().unwrap_or("{}"))
            }
            Ok(r) => {
                msg_box(
                    std::ptr::null_mut(),
                    "连接系统服务失败",
                    &r.error.unwrap_or_else(|| "无法读取系统服务 P2P 配置".to_owned()),
                    MB_OK | MB_ICONERROR,
                );
                return;
            }
            Err(e) => {
                msg_box(
                    std::ptr::null_mut(),
                    "连接系统服务失败",
                    &format!(
                        "无法通过双向认证管理员管道连接 RustDesk 系统服务：\n{}\n\n请确认 RustDesk 系统服务正在运行。",
                        e
                    ),
                    MB_OK | MB_ICONERROR,
                );
                return;
            }
        };

        unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            let cls_name = wide("RustDeskP2pAdminDialogClass");
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: (COLOR_BTNFACE + 1) as HBRUSH,
                lpszMenuName: std::ptr::null(),
                lpszClassName: cls_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let title = wide("RustDesk P2P 加速网络管理（管理员安全模式）");
            let hwnd = CreateWindowExW(
                0,
                cls_name.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
                220,
                140,
                640,
                575,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinst,
                std::ptr::null_mut(),
            );
            if hwnd.is_null() {
                return;
            }

            let font: HFONT = CreateFontW(
                -14,
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                1,
                0,
                0,
                0,
                0,
                wide("Microsoft YaHei UI").as_ptr(),
            );

            let make_ctrl = |cls: &str, text: &str, ex: u32, style: u32, x: i32, y: i32, w: i32, h: i32, id: i32| -> HWND {
                let c = wide(cls);
                let t = wide(text);
                let child = CreateWindowExW(
                    ex,
                    c.as_ptr(),
                    t.as_ptr(),
                    WS_CHILD | WS_VISIBLE | style,
                    x,
                    y,
                    w,
                    h,
                    hwnd,
                    id as winapi::shared::windef::HMENU,
                    hinst,
                    std::ptr::null_mut(),
                );
                if !font.is_null() {
                    SendMessageW(child, WM_SETFONT, font as WPARAM, 1);
                }
                child
            };

            let mut y = 16;
            let chk_enabled = make_ctrl(
                "BUTTON",
                "启用嵌入式 P2P 加速网络（由 SYSTEM 系统服务统一托管，保存后 5 秒有界热重载）",
                0,
                BS_AUTOCHECKBOX | WS_TABSTOP,
                20,
                y,
                590,
                24,
                ID_CHK_ENABLED,
            );
            y += 34;

            make_ctrl("STATIC", "配置档案：", 0, 0, 20, y + 3, 95, 22, 0);
            let cmb_profiles = make_ctrl(
                "COMBOBOX",
                "",
                0,
                CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP,
                120,
                y,
                310,
                180,
                ID_CMB_PROFILES,
            );
            make_ctrl("BUTTON", "新建档案", 0, BS_PUSHBUTTON | WS_TABSTOP, 440, y, 80, 25, ID_BTN_NEW);
            make_ctrl("BUTTON", "删除档案", 0, BS_PUSHBUTTON | WS_TABSTOP, 530, y, 80, 25, ID_BTN_DELETE);
            y += 38;

            make_ctrl("STATIC", "档案名称：", 0, 0, 20, y + 3, 95, 22, 0);
            let edt_name = make_ctrl("EDIT", "", WS_EX_CLIENTEDGE, ES_AUTOHSCROLL | WS_TABSTOP, 120, y, 490, 25, ID_EDT_NAME);
            y += 36;

            make_ctrl("STATIC", "锚点地址：", 0, 0, 20, y + 3, 95, 22, 0);
            let edt_anchors = make_ctrl("EDIT", "", WS_EX_CLIENTEDGE, ES_AUTOHSCROLL | WS_TABSTOP, 120, y, 490, 25, ID_EDT_ANCHORS);
            y += 36;

            make_ctrl("STATIC", "网络名称：", 0, 0, 20, y + 3, 95, 22, 0);
            let edt_netname = make_ctrl("EDIT", "", WS_EX_CLIENTEDGE, ES_AUTOHSCROLL | WS_TABSTOP, 120, y, 490, 25, ID_EDT_NETNAME);
            y += 36;

            make_ctrl("STATIC", "新网络密钥：", 0, 0, 20, y + 3, 95, 22, 0);
            let edt_secret = make_ctrl(
                "EDIT",
                "",
                WS_EX_CLIENTEDGE,
                ES_AUTOHSCROLL | ES_PASSWORD | WS_TABSTOP,
                120,
                y,
                490,
                25,
                ID_EDT_SECRET,
            );
            y += 28;
            let lbl_hint = make_ctrl("STATIC", "", 0, 0, 120, y, 490, 22, 0);
            y += 30;

            make_ctrl("STATIC", "传输协议：", 0, 0, 20, y + 3, 95, 22, 0);
            let cmb_proto = make_ctrl("COMBOBOX", "", 0, CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, 120, y, 180, 140, ID_CMB_PROTO);
            for p in PROTOS {
                combo_add(cmb_proto, p);
            }
            make_ctrl("STATIC", "TCP 窗口：", 0, 0, 320, y + 3, 80, 22, 0);
            let cmb_tcpbuf = make_ctrl("COMBOBOX", "", 0, CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, 405, y, 205, 140, ID_CMB_TCPBUF);
            for (_, label) in TCP_BUF_CHOICES {
                combo_add(cmb_tcpbuf, label);
            }
            y += 38;

            make_ctrl("STATIC", "出口策略：", 0, 0, 20, y + 3, 95, 22, 0);
            let cmb_egress = make_ctrl("COMBOBOX", "", 0, CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, 120, y, 490, 140, ID_CMB_EGRESS);
            combo_add(cmb_egress, "遵循系统路由（推荐：通用兼容企业 VPN / Tailscale / ZeroTier）");
            combo_add(cmb_egress, "仅绕过本机代理 TUN（Clash / Mihomo / sing-box，同出口 DNS 防 Fake-IP）");
            combo_add(cmb_egress, "强制指定物理网卡（网卡断开时 Fail-Closed 阻断）");
            y += 38;

            make_ctrl("STATIC", "指定网卡：", 0, 0, 20, y + 3, 95, 22, 0);
            let cmb_nic = make_ctrl("COMBOBOX", "", 0, CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, 120, y, 490, 160, ID_CMB_NIC);
            combo_add(cmb_nic, "（仅在“强制指定物理网卡”模式下需选择）");
            for nic in &nics {
                combo_add(cmb_nic, nic);
            }
            y += 38;

            make_ctrl("STATIC", "路由模式：", 0, 0, 20, y + 3, 95, 22, 0);
            let cmb_routing = make_ctrl("COMBOBOX", "", 0, CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, 120, y, 490, 140, ID_CMB_ROUTING);
            combo_add(cmb_routing, "智能融合（推荐：LAN/IPv6/原生直连优先，EasyTier 并行兜底）");
            combo_add(cmb_routing, "强制隧道（StrictOverlay：仅允许 EasyTier-P2P 双层加密，禁止回落）");
            y += 50;

            make_ctrl("STATIC", "", 0, WS_BORDER, 20, y - 10, 590, 1, 0);
            make_ctrl("BUTTON", "保存并热重载", 0, BS_DEFPUSHBUTTON | WS_TABSTOP, 370, y + 4, 130, 32, ID_BTN_SAVE);
            make_ctrl("BUTTON", "取消", 0, BS_PUSHBUTTON | WS_TABSTOP, 515, y + 4, 95, 32, ID_BTN_CANCEL);

            let mut state = DialogState {
                store,
                nics,
                editing_id: None,
                chk_enabled,
                cmb_profiles,
                edt_name,
                edt_anchors,
                edt_netname,
                edt_secret,
                cmb_proto,
                cmb_egress,
                cmb_nic,
                cmb_routing,
                cmb_tcpbuf,
                lbl_hint,
                rt,
            };
            reload_profile_combo(&mut state);
            DLG_STATE.with(|cell| {
                *cell.borrow_mut() = Some(state);
            });

            ShowWindow(hwnd, SW_SHOW);
            let mut msg_loop: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg_loop, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg_loop);
                DispatchMessageW(&msg_loop);
            }

            DLG_STATE.with(|cell| {
                *cell.borrow_mut() = None;
            });
            if !font.is_null() {
                DeleteObject(font as *mut std::ffi::c_void);
            }
        }
    }
}
