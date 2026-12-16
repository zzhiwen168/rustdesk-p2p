//! 文件功能：RustDesk 客户端/受控端与嵌入式 EasyTier P2P 内核（rustdesk_p2p.dll，ABI v2）的
//! 安全动态桥接层、单引擎生命周期治理、5 秒有界显式断链重连热重载以及零回环流封装。
//!
//! 安全与并发契约：
//! 1. 受保护目录与 ACL 信任边界（Windows）：
//!    - 通过 `SHGetKnownFolderPath(FOLDERID_ProgramFiles / FOLDERID_ProgramFilesX86)` 获取系统可信安装根，
//!      逐级拦截 `FILE_ATTRIBUTE_REPARSE_POINT` 与高风险临时/下载目录，校验从可信根到目标目录、
//!      `rustdesk_p2p.dll` 及同目录全部 `.dll` 依赖文件的 Owner 与 DACL（严禁非管理员可写）。
//! 2. 单一服务引擎原则：
//!    - Windows 安装版下，仅 `RustDesk --service`（LocalSystem）持有唯一的 `P2pEngine` 实例；
//!      普通桌面 GUI 进程严格通过双向认证 Named Pipe（`crate::p2p_ipc`）查询脱敏状态与零回环拨号，
//!      当系统服务停止或不可达时明确告警并拒绝在 GUI 中静默自启接管。
//!    - 便携版（未安装）下，当前进程直接持有进程内唯一引擎，并通过进程内 `P2pDirectStream` 实现零回环拨号。
//! 3. ABI v2 只读字符串与零回环流契约：
//!    - 强制校验 `rd_p2p_abi_version() == 2`，使用 `rd_p2p_start_with_len` 与 `rd_p2p_stream_*` 零回环 API。
//! 4. 显式断链再重连 5 秒有界热重载：
//!    - 配置变更时持有 `LIFECYCLE_LOCK`，先以 5 秒上限执行 `rd_p2p_stop()` 原子关闭全部旧流并等待运行时退出；
//!      若超时或失败则明确拒绝拉起新代引擎，保留错误诊断供 UI 告警。

use std::{
    ffi::{CStr, CString},
    fs,
    os::raw::{c_char, c_int},
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicU16, AtomicU8, Ordering},
        Condvar, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use hbb_common::{
    config::Config,
    libloading::{Library, Symbol},
    log, serde_json,
    tokio::sync::Notify,
};

use crate::p2p_config::{
    self, P2pProfilesStore, ResolvedRuntimeP2pConfig, RoutingSecurityMode,
};

const EXPECTED_ABI_VERSION: u32 = 2;

const ROLE_NONE: u8 = 0;
const ROLE_PORTABLE_UNIFIED: u8 = 1;
const ROLE_HOST_SERVICE: u8 = 2;

type FnAbiVersion = unsafe extern "C" fn() -> u32;
type FnStartWithLen = unsafe extern "C" fn(*const u8, usize) -> c_int;
type FnStop = unsafe extern "C" fn() -> c_int;
type FnStartHostBridge = unsafe extern "C" fn(u16) -> c_int;
type FnOpenClientTunnel = unsafe extern "C" fn(*const c_char, c_int, *mut u16) -> c_int;
type FnPeerState = unsafe extern "C" fn(*const c_char) -> c_int;
type FnGetStatusJson = unsafe extern "C" fn() -> *const c_char;
type FnGetLastError = unsafe extern "C" fn() -> *const c_char;
type FnFreeString = unsafe extern "C" fn(*const c_char);
type FnStreamOpen = unsafe extern "C" fn(*const c_char, u32, *mut u64) -> c_int;
type FnStreamRead = unsafe extern "C" fn(u64, *mut u8, usize, u32, *mut usize) -> c_int;
type FnStreamWrite = unsafe extern "C" fn(u64, *const u8, usize, u32, *mut usize) -> c_int;
type FnStreamShutdown = unsafe extern "C" fn(u64) -> c_int;
type FnStreamClose = unsafe extern "C" fn(u64) -> c_int;
type FnListPhysicalNicsJson = unsafe extern "C" fn() -> *const c_char;

struct P2pDll {
    _lib: Library,
    /// 记录本次已加载 DLL 是否满足受管理员保护目录/所有者/DACL 策略（供 Host 角色核验）
    trusted_for_host: bool,
    start_with_len: FnStartWithLen,
    stop: FnStop,
    start_host_bridge: FnStartHostBridge,
    #[allow(dead_code)]
    open_client_tunnel: FnOpenClientTunnel,
    peer_state: FnPeerState,
    get_status_json: FnGetStatusJson,
    get_last_error: FnGetLastError,
    free_string: FnFreeString,
    stream_open: FnStreamOpen,
    stream_read: FnStreamRead,
    stream_write: FnStreamWrite,
    stream_shutdown: FnStreamShutdown,
    stream_close: FnStreamClose,
    list_physical_nics_json: FnListPhysicalNicsJson,
}

static DLL_INSTANCE: OnceLock<Option<P2pDll>> = OnceLock::new();
static ENGINE_ROLE: AtomicU8 = AtomicU8::new(ROLE_NONE);
static HOST_BRIDGE_PORT: AtomicU16 = AtomicU16::new(0);
static REGISTERED_HOST_BRIDGE_PORT: AtomicU16 = AtomicU16::new(0);
static LIFECYCLE_LOCK: OnceLock<TimedLifecycleLock> = OnceLock::new();
static START_INSTANT: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
static ACTIVE_FINGERPRINT: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static ACTIVE_ROUTING_MODE: OnceLock<Mutex<RoutingSecurityMode>> = OnceLock::new();
static LAST_RELOAD_ERROR: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static CONFIG_RELOAD_NOTIFY: OnceLock<Notify> = OnceLock::new();

/// 支持有界超时获取的生命周期互斥锁，确保 `stop()` 与热重载的外层锁等待同样受 5 秒预算约束
struct TimedLifecycleLock {
    held: Mutex<bool>,
    cv: Condvar,
}

struct TimedLifecycleGuard<'a>(&'a TimedLifecycleLock);

impl Drop for TimedLifecycleGuard<'_> {
    fn drop(&mut self) {
        let mut g = self.0.held.lock().unwrap_or_else(|e| e.into_inner());
        *g = false;
        self.0.cv.notify_one();
    }
}

impl TimedLifecycleLock {
    fn new() -> Self {
        Self {
            held: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    fn try_lock_until(&self, deadline: Instant) -> Option<TimedLifecycleGuard<'_>> {
        let mut g = self.held.lock().unwrap_or_else(|e| e.into_inner());
        while *g {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let (next_g, _) = self
                .cv
                .wait_timeout(g, remaining)
                .unwrap_or_else(|e| e.into_inner());
            g = next_g;
        }
        *g = true;
        Some(TimedLifecycleGuard(self))
    }
}

#[cfg(target_os = "windows")]
mod win_security {
    use std::{
        ffi::{c_void, OsStr},
        fs,
        os::windows::ffi::OsStrExt,
        path::{Component, Path, PathBuf},
    };

    const ERROR_SUCCESS: u32 = 0;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERIT_ONLY_ACE: u8 = 0x08;
    const WIN_LOCAL_SYSTEM_SID: u32 = 22;
    const WIN_LOCAL_SERVICE_SID: u32 = 23;
    const WIN_NETWORK_SERVICE_SID: u32 = 24;
    const WIN_BUILTIN_ADMINISTRATORS_SID: u32 = 26;
    const TRUSTED_INSTALLER_SID: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    const WRITE_OR_MODIFY_MASK: u32 = 0x0002
        | 0x0004
        | 0x0010
        | 0x0040
        | 0x0100
        | 0x0001_0000
        | 0x0004_0000
        | 0x0008_0000
        | 0x4000_0000
        | 0x1000_0000;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const FOLDERID_PROGRAM_FILES: Guid = Guid {
        data1: 0x905e_63b6,
        data2: 0xc1bf,
        data3: 0x494e,
        data4: [0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a],
    };

    const FOLDERID_PROGRAM_FILES_X86: Guid = Guid {
        data1: 0x7c5a_40ef,
        data2: 0xa0fb,
        data3: 0x4bfc,
        data4: [0x87, 0x4a, 0xc0, 0xf2, 0xe0, 0xb9, 0xfa, 0x8e],
    };

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const Guid,
            dw_flags: u32,
            h_token: *mut c_void,
            ppsz_path: *mut *mut u16,
        ) -> i32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *mut c_void);
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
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
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetAclInformation(
            p_acl: *mut c_void,
            p_acl_information: *mut c_void,
            n_acl_information_length: u32,
            dw_acl_information_class: u32,
        ) -> i32;
        fn GetAce(p_acl: *mut c_void, dw_ace_index: u32, p_ace: *mut *mut c_void) -> i32;
        fn IsWellKnownSid(p_sid: *mut c_void, well_known_sid_type: u32) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    }

    fn wide_to_string(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
                if len > 32768 {
                    return None;
                }
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            Some(String::from_utf16_lossy(slice))
        }
    }

    fn to_wide_nul(path: &Path) -> Vec<u16> {
        let s = path.as_os_str();
        let stripped = s
            .to_str()
            .and_then(|v| v.strip_prefix(r"\\?\"))
            .map(OsStr::new)
            .unwrap_or(s);
        stripped.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// 检测当前进程是否以管理员提权或系统服务账户（SYSTEM/LocalService/NetworkService）运行
    pub fn is_current_process_elevated() -> bool {
        let mut token: *mut c_void = std::ptr::null_mut();
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return true;
        }

        let mut elevated = false;
        let mut elev = TokenElevation {
            token_is_elevated: 0,
        };
        let mut ret_len: u32 = 0;
        let got_elev = unsafe {
            GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                &mut elev as *mut _ as *mut c_void,
                std::mem::size_of::<TokenElevation>() as u32,
                &mut ret_len,
            )
        };
        if got_elev == 0 {
            unsafe {
                CloseHandle(token);
            }
            return true;
        }
        if elev.token_is_elevated != 0 {
            elevated = true;
        }

        if !elevated {
            let mut aligned_buf = [0usize; 64];
            let mut need: u32 = 0;
            let got_user = unsafe {
                GetTokenInformation(
                    token,
                    TOKEN_USER_CLASS,
                    aligned_buf.as_mut_ptr() as *mut c_void,
                    (aligned_buf.len() * std::mem::size_of::<usize>()) as u32,
                    &mut need,
                )
            };
            if got_user == 0 || (need as usize) < std::mem::size_of::<SidAndAttributes>() {
                unsafe {
                    CloseHandle(token);
                }
                return true;
            }
            let user = unsafe { &*(aligned_buf.as_ptr() as *const SidAndAttributes) };
            if user.sid.is_null()
                || unsafe {
                    IsWellKnownSid(user.sid, WIN_LOCAL_SYSTEM_SID) != 0
                        || IsWellKnownSid(user.sid, WIN_LOCAL_SERVICE_SID) != 0
                        || IsWellKnownSid(user.sid, WIN_NETWORK_SERVICE_SID) != 0
                }
            {
                elevated = true;
            }
        }

        unsafe {
            CloseHandle(token);
        }
        elevated
    }

    fn known_folder_path(folder_id: &Guid) -> Option<PathBuf> {
        let mut raw: *mut u16 = std::ptr::null_mut();
        let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, std::ptr::null_mut(), &mut raw) };
        if hr < 0 || raw.is_null() {
            return None;
        }
        let s = wide_to_string(raw);
        unsafe {
            CoTaskMemFree(raw as *mut c_void);
        }
        s.map(PathBuf::from)
    }

    fn is_strict_subpath_by_components(child: &Path, root: &Path) -> bool {
        let norm_component = |c: Component<'_>| -> String {
            c.as_os_str().to_string_lossy().to_ascii_lowercase()
        };
        let child_comps: Vec<String> = child.components().map(norm_component).collect();
        let root_comps: Vec<String> = root.components().map(norm_component).collect();
        if root_comps.is_empty() || child_comps.len() <= root_comps.len() {
            return false;
        }
        child_comps[..root_comps.len()] == root_comps[..]
    }

    pub fn find_trusted_program_files_root(canonical_dir: &Path) -> Option<PathBuf> {
        for fid in [&FOLDERID_PROGRAM_FILES, &FOLDERID_PROGRAM_FILES_X86] {
            if let Some(root) = known_folder_path(fid) {
                if let Ok(canonical_root) = fs::canonicalize(&root) {
                    if is_strict_subpath_by_components(canonical_dir, &canonical_root) {
                        return Some(canonical_root);
                    }
                }
            }
        }
        None
    }

    fn is_trusted_admin_sid(sid: *mut c_void) -> bool {
        if sid.is_null() {
            return false;
        }
        unsafe {
            if IsWellKnownSid(sid, WIN_LOCAL_SYSTEM_SID) != 0
                || IsWellKnownSid(sid, WIN_BUILTIN_ADMINISTRATORS_SID) != 0
            {
                return true;
            }
            let mut str_ptr: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut str_ptr) != 0 && !str_ptr.is_null() {
                let s = wide_to_string(str_ptr);
                LocalFree(str_ptr as *mut c_void);
                if let Some(sid_str) = s {
                    return sid_str.eq_ignore_ascii_case(TRUSTED_INSTALLER_SID);
                }
            }
        }
        false
    }

    pub fn verify_admin_only_writable(path: &Path) -> Result<(), String> {
        let wide = to_wide_nul(path);
        let mut owner_sid: *mut c_void = std::ptr::null_mut();
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let mut sd: *mut c_void = std::ptr::null_mut();

        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_sid,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS || sd.is_null() {
            return Err(format!(
                "读取 {:?} 安全描述符失败 (Win32 error={status})",
                path
            ));
        }

        let check_res = (|| -> Result<(), String> {
            if !is_trusted_admin_sid(owner_sid) {
                return Err(format!(
                    "{:?} 所有者非受信任系统/管理员主体，拒绝特权加载",
                    path
                ));
            }
            if dacl.is_null() {
                return Err(format!("{:?} 缺少 DACL（所有人可写），拒绝特权加载", path));
            }
            let mut acl_info = AclSizeInformation {
                ace_count: 0,
                acl_bytes_in_use: 0,
                acl_bytes_free: 0,
            };
            let ok = unsafe {
                GetAclInformation(
                    dacl,
                    &mut acl_info as *mut _ as *mut c_void,
                    std::mem::size_of::<AclSizeInformation>() as u32,
                    ACL_SIZE_INFORMATION_CLASS,
                )
            };
            if ok == 0 {
                return Err(format!("读取 {:?} DACL 条目数失败", path));
            }

            for i in 0..acl_info.ace_count {
                let mut ace_ptr: *mut c_void = std::ptr::null_mut();
                if unsafe { GetAce(dacl, i, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                    return Err(format!("读取 {:?} 第 {} 条 ACE 失败", path, i));
                }
                let header = unsafe { &*(ace_ptr as *const AceHeader) };
                match header.ace_type {
                    ACCESS_ALLOWED_ACE_TYPE => {
                        if (header.ace_flags & INHERIT_ONLY_ACE) == 0 {
                            let ace = unsafe { &*(ace_ptr as *const AccessAllowedAce) };
                            if (ace.mask & WRITE_OR_MODIFY_MASK) != 0 {
                                let sid_ptr = (&ace.sid_start as *const u32 as *const c_void)
                                    as *mut c_void;
                                if !is_trusted_admin_sid(sid_ptr) {
                                    return Err(format!(
                                        "{:?} DACL 存在非管理员主体写权限 (mask=0x{:08x})，拒绝特权加载",
                                        path, ace.mask
                                    ));
                                }
                            }
                        }
                    }
                    ACCESS_DENIED_ACE_TYPE => {}
                    other => {
                        return Err(format!(
                            "{:?} DACL 存在无法安全解释的 ACE 类型 (ace_type={other})，拒绝特权加载",
                            path
                        ));
                    }
                }
            }
            Ok(())
        })();

        unsafe {
            LocalFree(sd);
        }
        check_res
    }
}

#[cfg(target_os = "windows")]
fn has_reparse_point_in_chain(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let mut cur = Some(path);
    while let Some(p) = cur {
        if let Ok(meta) = fs::symlink_metadata(p) {
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return true;
            }
        }
        cur = p.parent();
    }
    false
}

#[cfg(not(target_os = "windows"))]
fn has_reparse_point_in_chain(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn is_high_risk_temp_or_download_dir(dir: &Path) -> bool {
    let comps: Vec<String> = dir
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    comps
        .iter()
        .any(|c| matches!(c.as_str(), "temp" | "tmp" | "downloads"))
}

#[cfg(not(target_os = "windows"))]
fn is_high_risk_temp_or_download_dir(_dir: &Path) -> bool {
    false
}

#[cfg(target_os = "windows")]
fn check_admin_protected_install(
    canonical_dir: &Path,
    target_dll: Option<&Path>,
) -> Result<(), String> {
    let Some(trusted_root) = win_security::find_trusted_program_files_root(canonical_dir) else {
        return Err(format!(
            "程序目录 {:?} 不在 Windows Known Folder Program Files 受信任子目录内",
            canonical_dir
        ));
    };

    let mut cur = canonical_dir.to_path_buf();
    loop {
        if has_reparse_point_in_chain(&cur) {
            return Err(format!("祖先或目标目录 {:?} 存在重解析点", cur));
        }
        win_security::verify_admin_only_writable(&cur)?;
        if cur == trusted_root {
            break;
        }
        let Some(parent) = cur.parent() else {
            return Err(format!("祖先链未能收敛到受信任根目录 {:?}", trusted_root));
        };
        cur = parent.to_path_buf();
    }

    if let Some(dll_path) = target_dll {
        if has_reparse_point_in_chain(dll_path) {
            return Err(format!("目标 DLL {:?} 存在重解析点", dll_path));
        }
        win_security::verify_admin_only_writable(dll_path)?;
    }

    let entries = fs::read_dir(canonical_dir)
        .map_err(|e| format!("枚举程序目录 {:?} 失败: {e}", canonical_dir))?;
    for entry_res in entries {
        let entry = entry_res
            .map_err(|e| format!("读取程序目录 {:?} 条目失败，拒绝加载: {e}", canonical_dir))?;
        let p = entry.path();
        if p.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("dll"))
            .unwrap_or(false)
        {
            if has_reparse_point_in_chain(&p) {
                return Err(format!("同目录依赖 {:?} 存在重解析点", p));
            }
            win_security::verify_admin_only_writable(&p)?;
        }
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn check_admin_protected_install(
    _canonical_dir: &Path,
    _target_dll: Option<&Path>,
) -> Result<(), String> {
    Ok(())
}

fn effective_require_admin_protected(require_admin_for_role: bool) -> bool {
    #[cfg(target_os = "windows")]
    {
        require_admin_for_role || win_security::is_current_process_elevated()
    }
    #[cfg(not(target_os = "windows"))]
    {
        require_admin_for_role
    }
}

fn trusted_exe_subpath(rel_parts: &[&str], require_admin_protected: bool) -> Option<(PathBuf, bool)> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    if !dir.is_absolute() {
        return None;
    }
    if has_reparse_point_in_chain(dir) {
        log::error!("程序目录路径链检测到重解析点/符号链接，拒绝访问: {:?}", dir);
        return None;
    }
    if is_high_risk_temp_or_download_dir(dir) {
        log::error!("程序位于临时或下载目录，拒绝加载嵌入式 P2P 组件: {:?}", dir);
        return None;
    }

    let canonical_dir = fs::canonicalize(dir).ok()?;
    let mut path = canonical_dir.clone();
    for part in rel_parts {
        if *part == ".." || *part == "." || part.contains(['/', '\\']) {
            return None;
        }
        path.push(part);
    }

    let final_path = if path.exists() {
        if has_reparse_point_in_chain(&path) {
            log::error!("目标文件包含重解析点/符号链接，拒绝访问: {:?}", path);
            return None;
        }
        let canonical_target = fs::canonicalize(&path).ok()?;
        let dir_comps: Vec<Component<'_>> = canonical_dir.components().collect();
        let target_comps: Vec<Component<'_>> = canonical_target.components().collect();
        if target_comps.len() <= dir_comps.len() || target_comps[..dir_comps.len()] != dir_comps[..]
        {
            log::error!("目标规范化路径越界，拒绝访问: {:?}", canonical_target);
            return None;
        }
        canonical_target
    } else {
        path
    };

    let dll_for_check = if final_path.is_file() {
        Some(final_path.as_path())
    } else {
        None
    };
    let admin_check = check_admin_protected_install(&canonical_dir, dll_for_check);
    let is_admin_trusted = admin_check.is_ok();
    if require_admin_protected {
        if let Err(reason) = admin_check {
            log::error!("受保护加载边界校验未通过，拒绝加载 P2P 组件: {}", reason);
            return None;
        }
    }

    Some((final_path, is_admin_trusted))
}

unsafe fn load_trusted_library(path: &PathBuf) -> Result<Library, hbb_common::libloading::Error> {
    #[cfg(target_os = "windows")]
    {
        const SAFE_LOAD_FLAGS: u32 = 0x0000_0100 | 0x0000_0800;
        let win_lib =
            hbb_common::libloading::os::windows::Library::load_with_flags(path, SAFE_LOAD_FLAGS)?;
        Ok(Library::from(win_lib))
    }
    #[cfg(not(target_os = "windows"))]
    {
        Library::new(path)
    }
}

/// 加载嵌入式 P2P 内核动态库（严格要求 ABI v2）
fn load_dll(require_admin_for_role: bool) -> Option<&'static P2pDll> {
    let need_admin = effective_require_admin_protected(require_admin_for_role);
    let loaded_opt = DLL_INSTANCE
        .get_or_init(|| {
            #[cfg(target_os = "windows")]
            let file_name = "rustdesk_p2p.dll";
            #[cfg(target_os = "linux")]
            let file_name = "librustdesk_p2p.so";
            #[cfg(target_os = "macos")]
            let file_name = "librustdesk_p2p.dylib";

            let Some((path, trusted_for_host)) = trusted_exe_subpath(&[file_name], need_admin)
            else {
                return None;
            };
            if !path.is_file() {
                log::info!("程序目录未检测到 {:?}，继续使用原生 RustDesk 传输栈", path);
                return None;
            }

            match unsafe { load_trusted_library(&path) } {
                Ok(lib) => {
                    let loaded = unsafe {
                        let abi_ver: Symbol<FnAbiVersion> = match lib.get(b"rd_p2p_abi_version\0") {
                            Ok(s) => s,
                            Err(e) => {
                                log::warn!("rustdesk_p2p 缺少 rd_p2p_abi_version，拒绝加载: {e}");
                                return None;
                            }
                        };
                        let actual_abi = (*abi_ver)();
                        if actual_abi != EXPECTED_ABI_VERSION {
                            log::warn!(
                                "rustdesk_p2p ABI 版本不匹配 (期望 {}, 实际 {})，拒绝加载",
                                EXPECTED_ABI_VERSION,
                                actual_abi
                            );
                            return None;
                        }

                        let start_with_len: Symbol<FnStartWithLen> =
                            lib.get(b"rd_p2p_start_with_len\0").ok()?;
                        let stop: Symbol<FnStop> = lib.get(b"rd_p2p_stop\0").ok()?;
                        let start_host_bridge: Symbol<FnStartHostBridge> =
                            lib.get(b"rd_p2p_start_host_bridge\0").ok()?;
                        let open_client_tunnel: Symbol<FnOpenClientTunnel> =
                            lib.get(b"rd_p2p_open_client_tunnel\0").ok()?;
                        let peer_state: Symbol<FnPeerState> =
                            lib.get(b"rd_p2p_peer_state\0").ok()?;
                        let get_status_json: Symbol<FnGetStatusJson> =
                            lib.get(b"rd_p2p_get_status_json\0").ok()?;
                        let get_last_error: Symbol<FnGetLastError> =
                            lib.get(b"rd_p2p_get_last_error\0").ok()?;
                        let free_string: Symbol<FnFreeString> =
                            lib.get(b"rd_p2p_free_string\0").ok()?;
                        let stream_open: Symbol<FnStreamOpen> =
                            lib.get(b"rd_p2p_stream_open\0").ok()?;
                        let stream_read: Symbol<FnStreamRead> =
                            lib.get(b"rd_p2p_stream_read\0").ok()?;
                        let stream_write: Symbol<FnStreamWrite> =
                            lib.get(b"rd_p2p_stream_write\0").ok()?;
                        let stream_shutdown: Symbol<FnStreamShutdown> =
                            lib.get(b"rd_p2p_stream_shutdown\0").ok()?;
                        let stream_close: Symbol<FnStreamClose> =
                            lib.get(b"rd_p2p_stream_close\0").ok()?;
                        let list_physical_nics_json: Symbol<FnListPhysicalNicsJson> =
                            lib.get(b"rd_p2p_list_physical_nics_json\0").ok()?;

                        P2pDll {
                            trusted_for_host,
                            start_with_len: *start_with_len,
                            stop: *stop,
                            start_host_bridge: *start_host_bridge,
                            open_client_tunnel: *open_client_tunnel,
                            peer_state: *peer_state,
                            get_status_json: *get_status_json,
                            get_last_error: *get_last_error,
                            free_string: *free_string,
                            stream_open: *stream_open,
                            stream_read: *stream_read,
                            stream_write: *stream_write,
                            stream_shutdown: *stream_shutdown,
                            stream_close: *stream_close,
                            list_physical_nics_json: *list_physical_nics_json,
                            _lib: lib,
                        }
                    };
                    log::info!(
                        "已安全加载嵌入式 P2P 内核动态库 (ABI v{}, trusted_for_host={}): {:?}",
                        EXPECTED_ABI_VERSION,
                        loaded.trusted_for_host,
                        path
                    );
                    Some(loaded)
                }
                Err(e) => {
                    log::warn!("受限加载 {:?} 失败，回落原生传输栈: {}", path, e);
                    None
                }
            }
        })
        .as_ref();

    if let Some(dll) = loaded_opt {
        if need_admin && !dll.trusted_for_host {
            log::error!(
                "已加载的 rustdesk_p2p.dll 来自非管理员受保护目录，拒绝在特权进程或受控端 Host 角色中复用"
            );
            return None;
        }
    }
    loaded_opt
}

fn take_last_error(dll: &P2pDll) -> String {
    unsafe {
        let ptr = (dll.get_last_error)();
        if ptr.is_null() {
            return String::new();
        }
        let msg = CStr::from_ptr(ptr).to_string_lossy().into_owned();
        (dll.free_string)(ptr);
        msg
    }
}

fn set_last_reload_error(err: Option<String>) {
    let slot = LAST_RELOAD_ERROR.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = slot.lock() {
        *g = err;
    }
}

pub fn last_reload_error() -> Option<String> {
    LAST_RELOAD_ERROR
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| g.clone())
}

fn set_active_routing_mode(mode: RoutingSecurityMode) {
    let slot = ACTIVE_ROUTING_MODE.get_or_init(|| Mutex::new(RoutingSecurityMode::SmartHybrid));
    if let Ok(mut g) = slot.lock() {
        *g = mode;
    }
}

pub fn active_routing_mode_local() -> RoutingSecurityMode {
    ACTIVE_ROUTING_MODE
        .get()
        .and_then(|m| m.lock().ok())
        .map(|g| *g)
        .unwrap_or(RoutingSecurityMode::SmartHybrid)
}

/// 通知服务端热重载循环立刻醒来检查配置变更
pub fn notify_config_changed() {
    CONFIG_RELOAD_NOTIFY.get_or_init(Notify::new).notify_waiters();
}

/// 供 `rendezvous_mediator::p2p_local_server` 等待热重载唤醒事件
pub fn config_reload_notify() -> &'static Notify {
    CONFIG_RELOAD_NOTIFY.get_or_init(Notify::new)
}

fn is_disable_option_active(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.eq_ignore_ascii_case("Y") || trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
}

pub fn is_enabled() -> bool {
    !is_disable_option_active(&Config::get_option("disable-embedded-p2p"))
}

/// 检测当前程序目录是否携带嵌入式 P2P 动态库（防止原版自动更新覆盖增强版）
pub fn has_embedded_p2p_dll() -> bool {
    #[cfg(target_os = "windows")]
    let file_name = "rustdesk_p2p.dll";
    #[cfg(target_os = "linux")]
    let file_name = "librustdesk_p2p.so";
    #[cfg(target_os = "macos")]
    let file_name = "librustdesk_p2p.dylib";

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(dir) = exe.parent() else {
        return false;
    };
    let candidate = dir.join(file_name);
    candidate.is_file() && !has_reparse_point_in_chain(&candidate)
}

/// 当前进程是否处于“Windows 已安装版的普通桌面 GUI 客户端模式”：
/// 该模式下必须严格委托 SYSTEM 服务中的单一 P2pEngine，严禁在 GUI 内私自拉起第二套引擎！
pub fn is_service_managed_gui_mode() -> bool {
    #[cfg(target_os = "windows")]
    {
        crate::platform::is_installed() && !crate::is_server()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// 当前进程是否以安装版 SYSTEM 服务身份托管唯一引擎
pub fn is_service_owner_mode() -> bool {
    #[cfg(target_os = "windows")]
    {
        crate::platform::is_installed() && crate::is_server()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

fn clear_runtime_state() {
    if let Some(m) = START_INSTANT.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
    if let Some(m) = ACTIVE_FINGERPRINT.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
    ENGINE_ROLE.store(ROLE_NONE, Ordering::Release);
    HOST_BRIDGE_PORT.store(0, Ordering::Release);
}

fn resolve_runtime_config_for_local_engine(
    local_id: &str,
    service_system_only: bool,
) -> Result<Option<ResolvedRuntimeP2pConfig>, String> {
    let cfg_dir = p2p_config::p2p_config_dir()?;
    p2p_config::resolve_active_runtime_config(&cfg_dir, local_id, service_system_only)
}

/// 在持有 5 秒有界 `LIFECYCLE_LOCK` 临界区内同步/热重载本进程唯一的 P2P 引擎：
/// - 若 `host_bridge_port` 为 `Some(port)`（受控端/服务端），则使用精确设备 ID 启动并绑定 21118 桥接；
/// - 若配置发生变更：严格按「停旧 -> 确认 5 秒内真实退出 -> 启新」顺序执行；停旧超时绝不拉起新代引擎；
/// - 若为安装版普通桌面 GUI，直接拒绝本进程拉起，强制走服务管道。
pub fn sync_or_reload_local_engine(host_bridge_port: Option<u16>) -> Result<bool, String> {
    if is_service_managed_gui_mode() {
        return Err("Windows 安装版 GUI 严禁本地启动第二套 P2P 引擎，请通过系统服务管道调用".to_owned());
    }

    let is_host = host_bridge_port.is_some();
    let service_system_only = is_service_owner_mode();

    let deadline = Instant::now() + Duration::from_secs(5);
    let lock = LIFECYCLE_LOCK.get_or_init(TimedLifecycleLock::new);
    let Some(_guard) = lock.try_lock_until(deadline) else {
        let msg = "P2P 引擎热重载等待生命周期锁超时（5s），已拒绝启动新代实例".to_owned();
        set_last_reload_error(Some(msg.clone()));
        return Err(msg);
    };

    // 严格在 LIFECYCLE_LOCK 临界区内读取最新启用状态、设备 ID 与配置档案，
    // 彻底消除并发切换开关或变更设备 ID 时旧调用将引擎回滚到旧状态的竞态。
    let stop_running_locked = || -> Result<(), String> {
        if ENGINE_ROLE.load(Ordering::Acquire) != ROLE_NONE {
            if let Some(dll) = DLL_INSTANCE.get().and_then(|o| o.as_ref()) {
                let rc = unsafe { (dll.stop)() };
                if rc != 0 {
                    let err = format!(
                        "停止旧代 P2P 引擎失败 (rc={}, err={})",
                        rc,
                        take_last_error(dll)
                    );
                    set_last_reload_error(Some(err.clone()));
                    return Err(err);
                }
            }
            clear_runtime_state();
        }
        Ok(())
    };

    if !is_enabled() {
        stop_running_locked()?;
        set_active_routing_mode(RoutingSecurityMode::SmartHybrid);
        set_last_reload_error(None);
        return Ok(false);
    }

    let raw_id = Config::get_id();
    let trimmed_id = raw_id.trim();
    if trimmed_id.is_empty() {
        return Ok(false);
    }

    let desired = match resolve_runtime_config_for_local_engine(trimmed_id, service_system_only) {
        Ok(opt) => opt,
        Err(err) => {
            set_last_reload_error(Some(err.clone()));
            return Err(err);
        }
    };

    let Some(resolved) = desired else {
        // 用户禁用或未配置有效档案 -> 停掉已有实例
        stop_running_locked()?;
        set_active_routing_mode(RoutingSecurityMode::SmartHybrid);
        set_last_reload_error(None);
        return Ok(false);
    };

    let current_fp = ACTIVE_FINGERPRINT
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| g.clone());
    let current_role = ENGINE_ROLE.load(Ordering::Acquire);
    let current_port = HOST_BRIDGE_PORT.load(Ordering::Acquire);
    let expected_role = if is_host {
        ROLE_HOST_SERVICE
    } else {
        ROLE_PORTABLE_UNIFIED
    };

    // 配置指纹、角色和桥接端口均未变化 -> 幂等返回
    if current_role == expected_role
        && current_fp.as_deref() == Some(resolved.fingerprint.as_str())
        && host_bridge_port.map(|p| p == current_port).unwrap_or(true)
    {
        set_active_routing_mode(resolved.profile.routing_mode);
        set_last_reload_error(None);
        return Ok(true);
    }

    let Some(dll) = load_dll(is_host || service_system_only) else {
        let msg = "未能安全加载 rustdesk_p2p.dll (ABI v2)".to_owned();
        set_last_reload_error(Some(msg.clone()));
        return Err(msg);
    };

    // 若旧引擎正在运行，先执行有界显式停机；停机未确认成功绝不拉起新代引擎
    if current_role != ROLE_NONE {
        log::info!(
            "检测到 P2P 配置档案变更（profile={}），开始显式断链并执行 5 秒有界热重载",
            resolved.profile.name
        );
        let stop_rc = unsafe { (dll.stop)() };
        if stop_rc != 0 {
            let err = format!(
                "热重载停止旧代 P2P 引擎超时或失败 (rc={}, err={})，已拒绝拉起新代实例",
                stop_rc,
                take_last_error(dll)
            );
            log::error!("{}", err);
            set_last_reload_error(Some(err.clone()));
            return Err(err);
        }
        clear_runtime_state();
    }

    // 单引擎架构下，服务或便携进程均使用精确设备 ID（消除 -cli-PID 双节点重复与回环冲突）
    let local_id = trimmed_id.to_owned();
    let cfg_json = serde_json::json!({
        "local_id": local_id,
        "anchor_peers": resolved.profile.anchors,
        "network_name": resolved.profile.network_name,
        "network_secret": resolved.network_secret,
        "egress_policy": resolved.profile.egress_policy.as_engine_str(),
        "preferred_physical_nic": resolved.profile.physical_nic_name,
        "default_protocol": resolved.profile.default_protocol,
        "enable_udp_fec": resolved.profile.enable_udp_fec,
        "dataplane_tcp_buffer_bytes": (resolved.profile.dataplane_tcp_buffer_kib as usize) * 1024,
        "copy_buffer_bytes": 128 * 1024,
        "multi_thread_count": 4,
        "enable_kcp_proxy": false,
        "enable_quic_proxy": false,
    });
    let cfg_bytes = cfg_json.to_string().into_bytes();

    let rc = unsafe { (dll.start_with_len)(cfg_bytes.as_ptr(), cfg_bytes.len()) };
    if rc != 0 {
        let err = format!("启动嵌入式 P2P 引擎失败: {}", take_last_error(dll));
        log::warn!("{}", err);
        set_last_reload_error(Some(err.clone()));
        return Err(err);
    }

    if let Some(port) = host_bridge_port {
        if port > 0 {
            let bridge_rc = unsafe { (dll.start_host_bridge)(port) };
            if bridge_rc != 0 {
                let err = format!("绑定受控端 P2P 桥接端口 {} 失败: {}", port, take_last_error(dll));
                log::warn!("{}", err);
                let _ = unsafe { (dll.stop)() };
                clear_runtime_state();
                set_last_reload_error(Some(err.clone()));
                return Err(err);
            }
            HOST_BRIDGE_PORT.store(port, Ordering::Release);
        }
    }

    let start_slot = START_INSTANT.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = start_slot.lock() {
        *g = Some(Instant::now());
    }
    let fp_slot = ACTIVE_FINGERPRINT.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = fp_slot.lock() {
        *g = Some(resolved.fingerprint);
    }
    set_active_routing_mode(resolved.profile.routing_mode);
    ENGINE_ROLE.store(expected_role, Ordering::Release);
    set_last_reload_error(None);

    log::info!(
        "嵌入式 P2P 引擎 V2 已就绪: id={}, profile={}, egress={}, protocol={}, tcp_buf={}KiB, routing={}",
        local_id,
        resolved.profile.name,
        resolved.profile.egress_policy.as_engine_str(),
        resolved.profile.default_protocol,
        resolved.profile.dataplane_tcp_buffer_kib,
        resolved.profile.routing_mode.as_str(),
    );
    Ok(true)
}

/// 登记受控端本地回环桥接端口（首次启动时即使尚未配置档案也先记住端口，供菜单首次保存配置后同步热重载）
pub fn register_host_bridge_port(local_rustdesk_port: u16) {
    if local_rustdesk_port > 0 {
        REGISTERED_HOST_BRIDGE_PORT.store(local_rustdesk_port, Ordering::Release);
    }
}

/// 便携模式或服务端确保本地引擎已启动/按最新配置同步（安装版 GUI 禁止调用本函数启动本地引擎）
pub fn ensure_started_local(is_host: bool) -> bool {
    if is_service_managed_gui_mode() {
        return false;
    }
    if is_host {
        let port = REGISTERED_HOST_BRIDGE_PORT
            .load(Ordering::Acquire)
            .max(HOST_BRIDGE_PORT.load(Ordering::Acquire));
        if port == 0 {
            return false;
        }
        return sync_or_reload_local_engine(Some(port)).unwrap_or(false);
    }
    sync_or_reload_local_engine(None).unwrap_or(false)
}

/// 供系统服务管理管道在配置变更后同步执行 5 秒有界热重载并返回真实结果
pub fn reload_host_bridge_now() -> Result<bool, String> {
    if is_service_managed_gui_mode() {
        return Err("安装版 GUI 禁止直接操作本地引擎".to_owned());
    }
    let port = REGISTERED_HOST_BRIDGE_PORT
        .load(Ordering::Acquire)
        .max(HOST_BRIDGE_PORT.load(Ordering::Acquire));
    if port == 0 {
        return Err("受控端本地 P2P 桥接端口尚未就绪，请稍后重试".to_owned());
    }
    sync_or_reload_local_engine(Some(port))
}

pub fn is_warm_local() -> bool {
    START_INSTANT
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| *g)
        .map(|t| t.elapsed().as_secs() >= 5)
        .unwrap_or(false)
}

/// 受控端注册本机回环桥接端口（并支持配置变更后的无缝 5 秒有界热重载）
pub fn start_host_bridge(local_rustdesk_port: u16) -> bool {
    if local_rustdesk_port == 0 {
        return false;
    }
    register_host_bridge_port(local_rustdesk_port);
    if !is_enabled() {
        return false;
    }
    sync_or_reload_local_engine(Some(local_rustdesk_port)).unwrap_or(false)
}

pub fn peer_state_local(peer_id: &str) -> i32 {
    if ENGINE_ROLE.load(Ordering::Acquire) == ROLE_NONE {
        return 0;
    }
    let Some(dll) = load_dll(false) else {
        return 0;
    };
    let Ok(c_id) = CString::new(peer_id.trim()) else {
        return 0;
    };
    unsafe { (dll.peer_state)(c_id.as_ptr()) }
}

pub fn get_status_json_local() -> Option<String> {
    if ENGINE_ROLE.load(Ordering::Acquire) == ROLE_NONE {
        return None;
    }
    let dll = load_dll(false)?;
    unsafe {
        let ptr = (dll.get_status_json)();
        if ptr.is_null() {
            return None;
        }
        let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
        (dll.free_string)(ptr);
        Some(s)
    }
}

/// 查询当前宿主物理网卡列表 JSON（安全脱敏，仅返回非虚拟物理网卡信息）
pub fn list_physical_nics_json_local() -> String {
    let Some(dll) = load_dll(false) else {
        return "[]".to_owned();
    };
    unsafe {
        let ptr = (dll.list_physical_nics_json)();
        if ptr.is_null() {
            return "[]".to_owned();
        }
        let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
        (dll.free_string)(ptr);
        s
    }
}

/// 零回环进程内数据流句柄（Drop 自动调用 `rd_p2p_stream_close` 防止泄漏）
pub struct LocalP2pStreamHandle {
    handle: u64,
}

impl LocalP2pStreamHandle {
    pub fn open(peer_id: &str) -> Result<Self, String> {
        if ENGINE_ROLE.load(Ordering::Acquire) == ROLE_NONE {
            return Err("嵌入式 P2P 引擎未运行".to_owned());
        }
        let dll = load_dll(false).ok_or_else(|| "未能加载 rustdesk_p2p.dll".to_owned())?;
        let c_id = CString::new(peer_id.trim()).map_err(|_| "无效的 peer_id".to_owned())?;
        let mut handle: u64 = 0;
        // 与 rustdesk_p2p/src/ffi.rs::rd_p2p_stream_open(peer_id, timeout_ms, out_stream_id) 严格一致
        const STREAM_OPEN_TIMEOUT_MS: u32 = 8_000;
        let rc = unsafe { (dll.stream_open)(c_id.as_ptr(), STREAM_OPEN_TIMEOUT_MS, &mut handle) };
        if rc == 0 && handle != 0 {
            Ok(Self { handle })
        } else {
            Err(format!(
                "打开零回环 P2P 流失败 (peer={}): {}",
                peer_id,
                take_last_error(dll)
            ))
        }
    }

    pub fn raw_handle(&self) -> u64 {
        self.handle
    }

    /// 阻塞读取数据（供 spawn_blocking 泵调用）：>0 读到字节数，0 EOF，-1 超时无数据，<-1 出错
    pub fn read_blocking(handle: u64, buf: &mut [u8], timeout_ms: u32) -> isize {
        let Some(dll) = load_dll(false) else {
            return -2;
        };
        let mut out_read: usize = 0;
        let rc = unsafe {
            (dll.stream_read)(
                handle,
                buf.as_mut_ptr(),
                buf.len(),
                timeout_ms,
                &mut out_read,
            )
        };
        match rc {
            0 => out_read as isize,
            -2 => -1,
            _ => -2,
        }
    }

    /// 阻塞写入数据（供 spawn_blocking 泵调用）：>0 写入字节数，-1 超时，<-1 出错
    pub fn write_blocking(handle: u64, buf: &[u8], timeout_ms: u32) -> isize {
        let Some(dll) = load_dll(false) else {
            return -2;
        };
        let mut out_written: usize = 0;
        let rc = unsafe {
            (dll.stream_write)(
                handle,
                buf.as_ptr(),
                buf.len(),
                timeout_ms,
                &mut out_written,
            )
        };
        match rc {
            0 => out_written as isize,
            -2 => -1,
            _ => -2,
        }
    }

    pub fn shutdown_handle(handle: u64) {
        if let Some(dll) = load_dll(false) {
            unsafe {
                let _ = (dll.stream_shutdown)(handle);
            }
        }
    }
}

impl Drop for LocalP2pStreamHandle {
    fn drop(&mut self) {
        if self.handle != 0 {
            if let Some(dll) = load_dll(false) {
                unsafe {
                    let _ = (dll.stream_close)(self.handle);
                }
            }
            self.handle = 0;
        }
    }
}

/// 组装脱敏后的仪表盘 JSON（可供服务管道与便携版 UI 共用，严禁包含任何密钥）
pub fn build_local_dashboard_json() -> String {
    let service_owner = is_service_owner_mode();
    let store: P2pProfilesStore = p2p_config::p2p_config_dir()
        .and_then(|d| {
            let _ = p2p_config::migrate_legacy_plain_config_if_needed(&d, service_owner);
            p2p_config::load_profiles_store_from(&d)
        })
        .unwrap_or_default();

    let engine_status: serde_json::Value = get_status_json_local()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| {
            serde_json::json!({
                "running": false,
                "peers": []
            })
        });

    let physical_nics: serde_json::Value =
        serde_json::from_str(&list_physical_nics_json_local()).unwrap_or_else(|_| serde_json::json!([]));

    let payload = serde_json::json!({
        "mode": if service_owner { "service_installed" } else { "portable" },
        "service_connected": true,
        "has_dll": has_embedded_p2p_dll(),
        "abi_version": EXPECTED_ABI_VERSION,
        "enabled": store.enabled && is_enabled(),
        "active_profile_id": store.active_profile_id,
        "profiles": store.profiles,
        "engine_status": engine_status,
        "physical_nics": physical_nics,
        "routing_mode": active_routing_mode_local().as_str(),
        "video_quality_preset": p2p_config::VideoQualityPreset::current().as_str(),
        "last_reload_error": last_reload_error(),
    });
    payload.to_string()
}

/// 停止嵌入式 P2P 引擎：在 5 秒总截止时间预算内获取 `LIFECYCLE_LOCK`，确认底层真实退出后清除状态
pub fn stop() -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    let lock = LIFECYCLE_LOCK.get_or_init(TimedLifecycleLock::new);
    let Some(_guard) = lock.try_lock_until(deadline) else {
        log::warn!("停止嵌入式 P2P 引擎等待外层生命周期锁超时（5s），保留状态等待重试");
        return false;
    };
    let Some(dll) = DLL_INSTANCE.get().and_then(|opt| opt.as_ref()) else {
        clear_runtime_state();
        return true;
    };
    let rc = unsafe { (dll.stop)() };
    if rc == 0 {
        clear_runtime_state();
        true
    } else {
        log::warn!(
            "停止嵌入式 P2P 引擎失败 (rc={}, err={})，保留状态等待重试",
            rc,
            take_last_error(dll)
        );
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_p2p_enabled_by_default_and_disabled_only_explicitly() {
        assert!(!is_disable_option_active(""));
        assert!(!is_disable_option_active("   "));
        assert!(!is_disable_option_active("N"));
        assert!(!is_disable_option_active("n"));
        assert!(!is_disable_option_active("0"));
        assert!(!is_disable_option_active("false"));

        assert!(is_disable_option_active("Y"));
        assert!(is_disable_option_active("y"));
        assert!(is_disable_option_active(" 1 "));
        assert!(is_disable_option_active("true"));
        assert!(is_disable_option_active("TRUE"));
    }

    #[test]
    fn expected_abi_version_is_v2() {
        assert_eq!(EXPECTED_ABI_VERSION, 2);
    }
}
