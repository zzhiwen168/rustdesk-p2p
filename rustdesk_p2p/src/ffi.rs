//! 文件功能：RustDesk 嵌入式 P2P 引擎的稳定 C-ABI 导出层（供 librustdesk.dll 通过 libloading 动态调用）。
//!
//! 严格安全与内存所有权契约（配套头文件见 `include/rustdesk_p2p.h`）：
//! 1. 导出 `rd_p2p_abi_version()`（当前版本 = 1），调用方加载 DLL 后必须先校验 ABI 版本号匹配。
//! 2. 所有解引用调用者提供裸指针的导出函数均严格标记为 `pub unsafe extern "C" fn` 并明确 `# Safety` 前置契约：
//!    - NUL 结尾字符串入口（`rd_p2p_start`、`rd_p2p_peer_state` 等）：扫描上限**包含 NUL 终止符**；
//!    - 显式长度缓冲区入口（`rd_p2p_start_with_len`）：`config_len` 按**纯 UTF-8 载荷字节数**计数（不含 NUL）。
//! 3. 所有由本 DLL 返回的 `*const c_char` 字符串均为**只读**堆分配内存：
//!    - 调用方严禁修改缓冲区内任何字节（尤其是严禁改写长度或插入/删除 NUL 字节），严禁并发释放或重复释放；
//!    - 必须且仅能通过同实例的 `rd_p2p_free_string(ptr)` 释放一次。
//! 4. 停机（`rd_p2p_stop`）反映真实清理结果：若旧实例在 5 秒内未确认卸载，返回 `-1` 并保存错误至线程本地存储，
//!    且保留旧实例引用允许调用方重试，直至确认清理完毕后才清空全局槽位或允许重启。

use std::{
    cell::RefCell,
    ffi::{CString, c_char, c_int},
    panic::catch_unwind,
    sync::Arc,
    time::{Duration, Instant},
};

/// `rd_p2p_stop` 从入口到返回的总绝对截止时间上限
const FFI_STOP_BUDGET: Duration = Duration::from_secs(5);

use once_cell::sync::Lazy;
use parking_lot::Mutex;

use crate::{
    engine::{P2pConfig, P2pEngine, rustdesk_id_to_virtual_ip},
    physical_nic::list_physical_nics,
};

/// 当前 C-ABI 协议版本号（v2 新增零回环直连数据流 API 与物理网卡枚举，不兼容变更时递增）
pub const P2P_ABI_VERSION: u32 = 2;

/// NUL 结尾配置 JSON 最大扫描字节数（含末尾 NUL 终止符）
const MAX_CONFIG_JSON_CSTR_BYTES: usize = 64 * 1024;

/// 显式长度配置 JSON 最大允许载荷字节数（不含 NUL）
const MAX_CONFIG_JSON_PAYLOAD_BYTES: usize = 64 * 1024;

/// NUL 结尾设备 ID 最大扫描字节数（含末尾 NUL 终止符）
const MAX_PEER_ID_CSTR_BYTES: usize = 128;

static GLOBAL_ENGINE: Lazy<Mutex<Option<Arc<P2pEngine>>>> = Lazy::new(|| Mutex::new(None));
static LIFECYCLE_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

fn set_last_error(msg: impl Into<String>) {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = msg.into();
    });
}

fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        slot.borrow_mut().clear();
    });
}

/// 在严格不超过 `max_bytes_with_nul`（含终止符）的前提下读取以 NUL 结尾的 C 字符串。
///
/// # Safety
/// - 若 `ptr` 非空，调用者必须保证 `ptr` 指向有效可读内存，且在到达 NUL 终止符前（最多 `max_bytes_with_nul` 字节）不会越界。
unsafe fn read_c_str_bounded(ptr: *const c_char, max_bytes_with_nul: usize) -> Result<String, String> {
    if ptr.is_null() {
        return Err("传入空指针".to_owned());
    }
    let raw = ptr as *const u8;
    let mut len = 0usize;
    while len < max_bytes_with_nul {
        if unsafe { *raw.add(len) } == 0 {
            let bytes = unsafe { std::slice::from_raw_parts(raw, len) };
            return std::str::from_utf8(bytes)
                .map(|s| s.to_owned())
                .map_err(|e| format!("无效 UTF-8 字符串: {e}"));
        }
        len += 1;
    }
    Err(format!(
        "输入字符串超出最大扫描上限 ({max_bytes_with_nul} 字节，含 NUL) 或缺少终止符"
    ))
}

/// 读取调用者显式指定载荷长度的 UTF-8 缓冲区（构造切片前先检查长度上限）。
///
/// # Safety
/// - 调用者必须保证 `ptr` 非空且至少有 `len` 字节连续可读有效内存。
unsafe fn read_utf8_buf(ptr: *const u8, len: usize, max_payload_len: usize) -> Result<String, String> {
    if ptr.is_null() {
        return Err("传入空指针".to_owned());
    }
    if len == 0 || len > max_payload_len {
        return Err(format!("输入缓冲区载荷长度非法 (len={len}, max={max_payload_len})"));
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes)
        .map(|s| s.to_owned())
        .map_err(|e| format!("无效 UTF-8 数据: {e}"))
}

fn into_readonly_c_string_ptr(s: String) -> *const c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new("string contained interior nul").unwrap())
        .into_raw() as *const c_char
}

fn current_engine() -> Result<Arc<P2pEngine>, String> {
    GLOBAL_ENGINE
        .lock()
        .as_ref()
        .cloned()
        .ok_or_else(|| "P2P 引擎尚未启动".to_owned())
}

/// 在持有 `LIFECYCLE_LOCK` 状态下先在 `deadline` 预算内确认旧实例真实清理完毕，再清空全局槽位
fn stop_current_locked(deadline: Instant) -> Result<(), String> {
    let existing = GLOBAL_ENGINE.lock().clone();
    if let Some(old) = existing {
        old.stop_until(deadline).map_err(|e| format!("{e:#}"))?;
        let mut slot = GLOBAL_ENGINE.lock();
        if slot.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &old)) {
            *slot = None;
        }
    }
    Ok(())
}

fn start_with_json_str(json_str: &str) -> Result<(), String> {
    let cfg: P2pConfig =
        serde_json::from_str(json_str).map_err(|e| format!("解析 P2pConfig JSON 失败: {e}"))?;

    let _lc = LIFECYCLE_LOCK.lock();
    stop_current_locked(Instant::now() + FFI_STOP_BUDGET)?;
    let engine = Arc::new(P2pEngine::start(cfg).map_err(|e| format!("{e:#}"))?);
    *GLOBAL_ENGINE.lock() = Some(engine);
    Ok(())
}

/// 返回本动态库导出的 C-ABI 版本号，用于主程序加载时进行兼容性校验。
#[unsafe(no_mangle)]
pub extern "C" fn rd_p2p_abi_version() -> u32 {
    P2P_ABI_VERSION
}

/// 启动嵌入式 P2P 引擎（NUL 结尾 UTF-8 JSON 字符串入口，扫描上限 64 KiB 含终止符）。
///
/// # Safety
/// - `config_json` 必须指向有效的以 NUL 结尾的只读 UTF-8 C 字符串，且在本次调用返回前保持有效。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rd_p2p_start(config_json: *const c_char) -> c_int {
    let result = catch_unwind(|| {
        let json_str = unsafe { read_c_str_bounded(config_json, MAX_CONFIG_JSON_CSTR_BYTES) }?;
        start_with_json_str(&json_str)
    });

    match result {
        Ok(Ok(())) => {
            clear_last_error();
            0
        }
        Ok(Err(e)) => {
            set_last_error(e);
            -1
        }
        Err(_) => {
            set_last_error("rd_p2p_start 内部发生 panic");
            -1
        }
    }
}

/// 启动嵌入式 P2P 引擎（显式载荷字节长度入口，`config_len` 不含 NUL，上限 64 KiB）。
///
/// # Safety
/// - `config_json` 必须非空且至少指向 `config_len` 字节连续可读有效内存，调用期间不被并发修改。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rd_p2p_start_with_len(
    config_json: *const u8,
    config_len: usize,
) -> c_int {
    let result = catch_unwind(|| {
        let json_str =
            unsafe { read_utf8_buf(config_json, config_len, MAX_CONFIG_JSON_PAYLOAD_BYTES) }?;
        start_with_json_str(&json_str)
    });

    match result {
        Ok(Ok(())) => {
            clear_last_error();
            0
        }
        Ok(Err(e)) => {
            set_last_error(e);
            -1
        }
        Err(_) => {
            set_last_error("rd_p2p_start_with_len 内部发生 panic");
            -1
        }
    }
}

/// 严格有界停止嵌入式 P2P 引擎并验证实例已真实卸载。
/// 从 FFI 入口起算统一 5 秒总截止时间（覆盖生命周期锁获取、任务回收、实例卸载与运行时释放）；
/// 返回 `0` 表示确认停止并清理完成；返回 `-1` 表示清理失败或超时（保留旧实例槽位，可在同线程读取错误并重试）。
#[unsafe(no_mangle)]
pub extern "C" fn rd_p2p_stop() -> c_int {
    let deadline = Instant::now() + FFI_STOP_BUDGET;
    let result = catch_unwind(|| {
        let Some(_lc) = LIFECYCLE_LOCK.try_lock_until(deadline) else {
            return Err("rd_p2p_stop 获取生命周期锁超时（5 秒总截止时间已耗尽，可重试）".to_owned());
        };
        stop_current_locked(deadline)
    });
    match result {
        Ok(Ok(())) => {
            clear_last_error();
            0
        }
        Ok(Err(e)) => {
            set_last_error(e);
            -1
        }
        Err(_) => {
            set_last_error("rd_p2p_stop 内部发生 panic");
            -1
        }
    }
}

/// 受控端启动虚拟端口 21118 -> 本机 RustDesk 端口 `local_rustdesk_port` 的透明桥接。
#[unsafe(no_mangle)]
pub extern "C" fn rd_p2p_start_host_bridge(local_rustdesk_port: u16) -> c_int {
    let result = catch_unwind(|| {
        let engine = current_engine()?;
        engine
            .start_host_bridge(local_rustdesk_port)
            .map_err(|e| format!("{e:#}"))
    });

    match result {
        Ok(Ok(())) => {
            clear_last_error();
            0
        }
        Ok(Err(e)) => {
            set_last_error(e);
            -1
        }
        Err(_) => {
            set_last_error("rd_p2p_start_host_bridge 内部发生 panic");
            -1
        }
    }
}

/// 控制端为指定目标 RustDesk ID 打开一个本地 127.0.0.1 桥接端口（写入 `out_local_port`）。
///
/// # Safety
/// - `peer_id` 必须指向有效的 NUL 结尾 UTF-8 字符串（扫描上限 128 字节含 NUL）；
/// - `out_local_port` 必须非空、按 `u16` 对齐且可写，并在本次调用期间无并发数据竞争。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rd_p2p_open_client_tunnel(
    peer_id: *const c_char,
    one_shot: c_int,
    out_local_port: *mut u16,
) -> c_int {
    let result = catch_unwind(|| {
        if out_local_port.is_null() {
            return Err("out_local_port 为空指针".to_owned());
        }
        let pid = unsafe { read_c_str_bounded(peer_id, MAX_PEER_ID_CSTR_BYTES) }?;
        let engine = current_engine()?;
        let port = engine
            .open_client_tunnel(&pid, 0, one_shot != 0)
            .map_err(|e| format!("{e:#}"))?;
        unsafe {
            out_local_port.write(port);
        }
        Ok::<(), String>(())
    });

    match result {
        Ok(Ok(())) => {
            clear_last_error();
            0
        }
        Ok(Err(e)) => {
            set_last_error(e);
            -1
        }
        Err(_) => {
            set_last_error("rd_p2p_open_client_tunnel 内部发生 panic");
            -1
        }
    }
}

/// 查询指定目标 RustDesk ID 在 P2P 引擎中的连接状态。
///
/// # Safety
/// - `peer_id` 必须指向有效的 NUL 结尾 UTF-8 字符串（扫描上限 128 字节含 NUL）。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rd_p2p_peer_state(peer_id: *const c_char) -> c_int {
    let result = catch_unwind(|| {
        let pid = unsafe { read_c_str_bounded(peer_id, MAX_PEER_ID_CSTR_BYTES) }?;
        let engine = current_engine()?;
        engine
            .peer_connection_state(&pid)
            .map_err(|e| format!("{e:#}"))
    });

    match result {
        Ok(Ok(code)) => {
            clear_last_error();
            code
        }
        Ok(Err(e)) => {
            set_last_error(e);
            -1
        }
        Err(_) => {
            set_last_error("rd_p2p_peer_state 内部发生 panic");
            -1
        }
    }
}

/// 计算任意 RustDesk ID 映射的只读虚拟 IP 字符串（禁止修改，用毕调用 `rd_p2p_free_string` 释放一次）。
/// 成功时清空当前线程 `LAST_ERROR`；失败返回 `NULL` 并设置当前线程 `LAST_ERROR`。
///
/// # Safety
/// - `peer_id` 必须指向有效的 NUL 结尾 UTF-8 字符串（扫描上限 128 字节含 NUL）。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rd_p2p_virtual_ip_for_id(peer_id: *const c_char) -> *const c_char {
    match catch_unwind(|| {
        unsafe { read_c_str_bounded(peer_id, MAX_PEER_ID_CSTR_BYTES) }
            .map(|id| rustdesk_id_to_virtual_ip(&id).to_string())
    }) {
        Ok(Ok(ip)) => {
            clear_last_error();
            into_readonly_c_string_ptr(ip)
        }
        Ok(Err(e)) => {
            set_last_error(e);
            std::ptr::null()
        }
        Err(_) => {
            set_last_error("rd_p2p_virtual_ip_for_id 内部发生 panic");
            std::ptr::null()
        }
    }
}

/// V2 零回环数据流打开接口：直接建立数据平面 TCP 流并返回句柄 ID（不暴露任何 `127.0.0.1` 裸端口）。
///
/// # Safety
/// - `peer_id` 必须指向有效的 NUL 结尾 UTF-8 字符串（扫描上限 128 字节含 NUL）；
/// - `out_stream_id` 必须非空、按 `u64` 对齐且可写，调用期间无并发读写竞争。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rd_p2p_stream_open(
    peer_id: *const c_char,
    timeout_ms: u32,
    out_stream_id: *mut u64,
) -> c_int {
    let result = catch_unwind(|| {
        if out_stream_id.is_null() {
            return Err("out_stream_id 为空指针".to_owned());
        }
        let pid = unsafe { read_c_str_bounded(peer_id, MAX_PEER_ID_CSTR_BYTES) }?;
        let engine = current_engine()?;
        let timeout = Duration::from_millis((timeout_ms.max(500)) as u64);
        let id = engine
            .open_client_stream(&pid, timeout)
            .map_err(|e| format!("{e:#}"))?;
        unsafe {
            out_stream_id.write(id);
        }
        Ok::<(), String>(())
    });

    match result {
        Ok(Ok(())) => {
            clear_last_error();
            0
        }
        Ok(Err(e)) => {
            set_last_error(e);
            -1
        }
        Err(_) => {
            set_last_error("rd_p2p_stream_open 内部发生 panic");
            -1
        }
    }
}

/// 从 V2 零回环数据流读取字节：返回 `0` 表示成功（`*out_read == 0` 表示 EOF），`-2` 表示等待超时，`-1` 表示出错。
///
/// # Safety
/// - `buf` 必须非空且至少可写 `buf_len` 字节（当 `buf_len > 0` 时）；
/// - `out_read` 必须非空、按 `usize` 对齐且可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rd_p2p_stream_read(
    stream_id: u64,
    buf: *mut u8,
    buf_len: usize,
    timeout_ms: u32,
    out_read: *mut usize,
) -> c_int {
    let result = catch_unwind(|| {
        if out_read.is_null() {
            return Err("out_read 为空指针".to_owned());
        }
        if buf_len > 0 && buf.is_null() {
            return Err("buf 为空指针".to_owned());
        }
        let engine = current_engine()?;
        let timeout = Duration::from_millis((timeout_ms.max(10)) as u64);
        match engine
            .stream_read(stream_id, buf_len, timeout)
            .map_err(|e| format!("{e:#}"))?
        {
            Some(bytes) => {
                let n = bytes.len().min(buf_len);
                if n > 0 {
                    unsafe {
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n);
                    }
                }
                unsafe {
                    out_read.write(n);
                }
                Ok::<c_int, String>(0)
            }
            None => {
                unsafe {
                    out_read.write(0);
                }
                Ok::<c_int, String>(-2)
            }
        }
    });

    match result {
        Ok(Ok(rc)) => {
            if rc == 0 {
                clear_last_error();
            }
            rc
        }
        Ok(Err(e)) => {
            set_last_error(e);
            -1
        }
        Err(_) => {
            set_last_error("rd_p2p_stream_read 内部发生 panic");
            -1
        }
    }
}

/// 向 V2 零回环数据流写入字节：返回 `0` 表示成功并写入 `*out_written`，`-2` 表示写入超时，`-1` 表示出错。
///
/// # Safety
/// - `buf` 必须非空且至少可读 `buf_len` 字节（当 `buf_len > 0` 时）；
/// - `out_written` 必须非空、按 `usize` 对齐且可写。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rd_p2p_stream_write(
    stream_id: u64,
    buf: *const u8,
    buf_len: usize,
    timeout_ms: u32,
    out_written: *mut usize,
) -> c_int {
    let result = catch_unwind(|| {
        if out_written.is_null() {
            return Err("out_written 为空指针".to_owned());
        }
        if buf_len > 0 && buf.is_null() {
            return Err("buf 为空指针".to_owned());
        }
        let slice = if buf_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(buf, buf_len) }
        };
        let engine = current_engine()?;
        let timeout = Duration::from_millis((timeout_ms.max(10)) as u64);
        match engine
            .stream_write(stream_id, slice, timeout)
            .map_err(|e| format!("{e:#}"))?
        {
            Some(n) => {
                unsafe {
                    out_written.write(n);
                }
                Ok::<c_int, String>(0)
            }
            None => {
                unsafe {
                    out_written.write(0);
                }
                Ok::<c_int, String>(-2)
            }
        }
    });

    match result {
        Ok(Ok(rc)) => {
            if rc == 0 {
                clear_last_error();
            }
            rc
        }
        Ok(Err(e)) => {
            set_last_error(e);
            -1
        }
        Err(_) => {
            set_last_error("rd_p2p_stream_write 内部发生 panic");
            -1
        }
    }
}

/// 优雅关闭 V2 零回环数据流写方向（发送 TCP FIN）。
#[unsafe(no_mangle)]
pub extern "C" fn rd_p2p_stream_shutdown(stream_id: u64) -> c_int {
    let result = catch_unwind(|| {
        let engine = current_engine()?;
        engine
            .stream_shutdown(stream_id)
            .map_err(|e| format!("{e:#}"))
    });
    match result {
        Ok(Ok(())) => {
            clear_last_error();
            0
        }
        Ok(Err(e)) => {
            set_last_error(e);
            -1
        }
        Err(_) => {
            set_last_error("rd_p2p_stream_shutdown 内部发生 panic");
            -1
        }
    }
}

/// 销毁并释放 V2 零回环数据流句柄及其并发配额（幂等操作）。
#[unsafe(no_mangle)]
pub extern "C" fn rd_p2p_stream_close(stream_id: u64) -> c_int {
    let result = catch_unwind(|| {
        if let Ok(engine) = current_engine() {
            engine.stream_close(stream_id);
        }
        Ok::<(), String>(())
    });
    match result {
        Ok(Ok(())) => {
            clear_last_error();
            0
        }
        Ok(Err(e)) => {
            set_last_error(e);
            -1
        }
        Err(_) => {
            set_last_error("rd_p2p_stream_close 内部发生 panic");
            -1
        }
    }
}

/// 枚举当前主机可用的物理出口网卡列表（JSON 数组，只读堆字符串，用毕调用 `rd_p2p_free_string` 释放一次）。
#[unsafe(no_mangle)]
pub extern "C" fn rd_p2p_list_physical_nics_json() -> *const c_char {
    let result = catch_unwind(|| {
        let nics = list_physical_nics();
        serde_json::to_string(&nics).map_err(|e| format!("序列化物理网卡列表失败: {e}"))
    });
    match result {
        Ok(Ok(json)) => {
            clear_last_error();
            into_readonly_c_string_ptr(json)
        }
        Ok(Err(e)) => {
            set_last_error(e);
            std::ptr::null()
        }
        Err(_) => {
            set_last_error("rd_p2p_list_physical_nics_json 内部发生 panic");
            std::ptr::null()
        }
    }
}

/// 获取当前引擎完整只读状态遥测 JSON（禁止修改，用毕调用 `rd_p2p_free_string` 释放一次）。
/// 成功时清空当前线程 `LAST_ERROR`；序列化失败或内部异常返回 `NULL` 并设置当前线程 `LAST_ERROR`。
#[unsafe(no_mangle)]
pub extern "C" fn rd_p2p_get_status_json() -> *const c_char {
    let result = catch_unwind(|| {
        let Ok(engine) = current_engine() else {
            return Ok::<String, String>(r#"{"running":false}"#.to_owned());
        };
        let st = engine.collect_status();
        serde_json::to_string(&st).map_err(|e| format!("序列化 P2P 状态 JSON 失败: {e}"))
    });

    match result {
        Ok(Ok(json)) => {
            clear_last_error();
            into_readonly_c_string_ptr(json)
        }
        Ok(Err(e)) => {
            set_last_error(e);
            std::ptr::null()
        }
        Err(_) => {
            set_last_error("rd_p2p_get_status_json 内部发生 panic");
            std::ptr::null()
        }
    }
}

/// 获取当前线程最近一次 FFI 调用失败的只读错误消息（禁止修改，用毕调用 `rd_p2p_free_string` 释放一次）。
#[unsafe(no_mangle)]
pub extern "C" fn rd_p2p_get_last_error() -> *const c_char {
    let msg = LAST_ERROR.with(|slot| slot.borrow().clone());
    into_readonly_c_string_ptr(msg)
}

/// 释放由本动态库分配的只读 C 字符串指针。
///
/// # Safety
/// - `ptr` 必须为空指针，或由本 DLL 同次加载实例的 `rd_p2p_virtual_ip_for_id` /
///   `rd_p2p_get_status_json` / `rd_p2p_get_last_error` 返回的原始指针；
/// - 调用方必须保证自返回以来**未修改过缓冲区内任何字节（含保持原始字符串字节长度与 NUL 位置不变）**，
///   无其他线程并发访问该指针，且从未释放过（严禁二次释放）。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rd_p2p_free_string(ptr: *const c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr as *mut c_char);
        }
    }
}
