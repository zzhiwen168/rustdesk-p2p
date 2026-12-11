//! 文件功能：RustDesk 客户端/受控端与嵌入式 EasyTier P2P 内核（rustdesk_p2p.dll）的安全动态桥接层。
//!
//! 安全与并发契约：
//! 1. 受保护目录与 ACL 信任边界（Windows）：
//!    - 通过 `SHGetKnownFolderPath(FOLDERID_ProgramFiles / FOLDERID_ProgramFilesX86)` 获取系统可信安装根，
//!      规范化后按 `Path::components()` 逐组件严格比对，绝不信任环境变量或裸字符串前缀。
//!    - 逐级拦截 `FILE_ATTRIBUTE_REPARSE_POINT`（符号链接/目录联接）与高风险临时/下载目录。
//!    - 通过 `GetNamedSecurityInfoW` 校验程序目录、`rustdesk_p2p.dll` 及同目录全部 `.dll` 依赖文件的
//!      所有者（必须为 SYSTEM / Administrators / TrustedInstaller）与 DACL（严禁任何非管理员/非 SYSTEM
//!      主体具备写或改权权限）。
//!    - 首次加载按**当前进程权限（提权/SYSTEM 检测）或 Host 角色**自动选择受保护策略；`P2pDll` 记录
//!      `trusted_for_host`，若首次按非特权 GUI 策略从非受保护目录加载，后续严禁升级复用为 Host 角色。
//! 2. ABI v1 只读字符串契约：强制校验 `rd_p2p_abi_version() == 1`，使用显式载荷长度入口 `rd_p2p_start_with_len`，
//!    所有返回的 `*const c_char` 严格按只读语义读取并释放一次。
//! 3. 明确的配置读取诊断：严格区分配置文件未设置（`NotFound`）、权限被拒绝（`PermissionDenied` 明确 error 告警）
//!    与格式无效（`warn`），不静默吞掉 ACL 配置错误。
//! 4. 单一生命周期临界区：`ensure_started_locked`、`start_host_bridge` 与 `stop`（含读取 `DLL_INSTANCE`）
//!    全部在 `LIFECYCLE_LOCK` 临界区内完成，确保角色确认、绑定与停机清理原子一致。

use std::{
    ffi::{CStr, CString},
    os::raw::{c_char, c_int},
    sync::{
        atomic::{AtomicU16, AtomicU64, AtomicU8, Ordering},
        Condvar, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};
#[cfg(not(target_os = "android"))]
use std::{
    fs, io,
    path::{Component, Path, PathBuf},
};

use hbb_common::{
    config::Config,
    libloading::{Library, Symbol},
    log, serde_json,
};
use sha2::{Digest, Sha256};

const EXPECTED_ABI_VERSION: u32 = 1;

const ROLE_NONE: u8 = 0;
const ROLE_CLIENT_GUI: u8 = 1;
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

struct P2pDll {
    _lib: Library,
    /// 记录本次已加载 DLL 是否满足受管理员保护目录/所有者/DACL 策略（供 Host 角色升级核验）
    trusted_for_host: bool,
    start_with_len: FnStartWithLen,
    stop: FnStop,
    start_host_bridge: FnStartHostBridge,
    open_client_tunnel: FnOpenClientTunnel,
    peer_state: FnPeerState,
    get_status_json: FnGetStatusJson,
    get_last_error: FnGetLastError,
    free_string: FnFreeString,
}

static DLL_INSTANCE: OnceLock<Option<P2pDll>> = OnceLock::new();
static ENGINE_ROLE: AtomicU8 = AtomicU8::new(ROLE_NONE);
static ENGINE_GEN: AtomicU64 = AtomicU64::new(0);
static HOST_BRIDGE_PORT: AtomicU16 = AtomicU16::new(0);
static LIFECYCLE_LOCK: OnceLock<TimedLifecycleLock> = OnceLock::new();
static START_INSTANT: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
static ACTIVE_CONFIG_DIGEST: OnceLock<Mutex<Option<[u8; 32]>>> = OnceLock::new();
static LAST_ACTIVITY_INSTANT: OnceLock<Mutex<Instant>> = OnceLock::new();
#[cfg(target_os = "android")]
static ANDROID_IDLE_WATCHDOG: OnceLock<()> = OnceLock::new();
#[cfg(target_os = "android")]
const ANDROID_IDLE_STOP_AFTER: Duration = Duration::from_secs(180);
#[cfg(target_os = "android")]
const ANDROID_IDLE_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// 支持有界超时获取的生命周期互斥锁，确保 `p2p_bridge::stop()` 的外层锁等待同样受 5 秒预算约束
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

    fn lock(&self) -> TimedLifecycleGuard<'_> {
        let mut g = self.held.lock().unwrap_or_else(|e| e.into_inner());
        while *g {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        *g = true;
        TimedLifecycleGuard(self)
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

    /// 任何文件写入、追加、删除或改权访问掩码位
    const WRITE_OR_MODIFY_MASK: u32 = 0x0002 // FILE_WRITE_DATA / FILE_ADD_FILE
        | 0x0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
        | 0x0010 // FILE_WRITE_EA
        | 0x0040 // FILE_DELETE_CHILD
        | 0x0100 // FILE_WRITE_ATTRIBUTES
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x4000_0000 // GENERIC_WRITE
        | 0x1000_0000; // GENERIC_ALL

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
        // 去掉 canonicalize 产生的 \\?\ 扩展前缀以兼容 GetNamedSecurityInfoW 的常规路径处理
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
            // 无法核验令牌时按保守策略视为提权进程，强制执行受保护检查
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
            // 令牌提权状态查询失败时保守按提权进程处理，强制进入受保护目录/ACL 校验
            unsafe {
                CloseHandle(token);
            }
            return true;
        }
        if elev.token_is_elevated != 0 {
            elevated = true;
        }

        if !elevated {
            // 使用按 usize 对齐的缓冲区，严格满足 SidAndAttributes 结构体指针自然对齐要求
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

    /// 规范化比较路径组件：要求 `child` 严格位于 `root` 下级子目录内（不允许等于 `root` 本身，且杜绝字符串前缀伪造）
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

    /// 查找并返回包含 `canonical_dir` 的受信任 Program Files 根目录（用于校验从可信根到目标的全部中间祖先目录）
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

    pub fn is_under_trusted_program_files(canonical_dir: &Path) -> bool {
        find_trusted_program_files_root(canonical_dir).is_some()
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

    /// 校验指定文件或目录的 Windows 所有者与 DACL：
    /// 1. Owner 必须为 SYSTEM / Administrators / TrustedInstaller；
    /// 2. 必须存在非空 DACL，且任何生效中的 ACCESS_ALLOWED ACE 若含写/删/改权位，主体必须为受信任管理员主体。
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
                // 严格按 ACE 类型白名单解释：仅允许标准允许/拒绝 ACE；
                // 对条件允许（callback）、对象允许或未知 ACE 类型保守拒绝加载，杜绝绕过检查。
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

/// Windows 下检查路径及祖先组件是否包含重解析点/符号链接/目录联接（防路径重定向劫持）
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

#[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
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

#[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
fn is_high_risk_temp_or_download_dir(_dir: &Path) -> bool {
    false
}

/// 校验从受信任 Known Folder 根到当前程序目录的全部祖先目录，以及目标 DLL 与同目录所有 DLL 依赖
#[cfg(target_os = "windows")]
fn check_admin_protected_install(canonical_dir: &Path, target_dll: Option<&Path>) -> Result<(), String> {
    let Some(trusted_root) = win_security::find_trusted_program_files_root(canonical_dir) else {
        return Err(format!(
            "程序目录 {:?} 不在 Windows Known Folder Program Files 受信任子目录内",
            canonical_dir
        ));
    };

    // 逐级核验从受信任根目录到目标程序目录的每一级祖先目录权限，杜绝中间目录被低权限替换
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

    // 同步核查同目录下所有直接 DLL 依赖文件，任何目录枚举错误均直接拒绝加载（绝不 flatten 吞错）
    let entries = fs::read_dir(canonical_dir)
        .map_err(|e| format!("枚举程序目录 {:?} 失败: {e}", canonical_dir))?;
    for entry_res in entries {
        let entry =
            entry_res.map_err(|e| format!("读取程序目录 {:?} 条目失败，拒绝加载: {e}", canonical_dir))?;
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

#[cfg(all(not(target_os = "windows"), not(target_os = "android")))]
fn check_admin_protected_install(
    _canonical_dir: &Path,
    _target_dll: Option<&Path>,
) -> Result<(), String> {
    Ok(())
}

/// 按当前进程权限计算是否必须执行管理员受保护加载策略
#[cfg(not(target_os = "android"))]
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

/// 获取当前可执行文件同目录下子路径的受信任绝对路径，并返回该目录是否满足特权保护边界
#[cfg(not(target_os = "android"))]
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

#[cfg(not(target_os = "android"))]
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

/// 解析并校验已加载动态库的全部 C-ABI v1 导出符号（桌面端与 Android 共用）
unsafe fn bind_p2p_symbols(lib: Library, trusted_for_host: bool) -> Option<P2pDll> {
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

    let start_with_len: Symbol<FnStartWithLen> = lib.get(b"rd_p2p_start_with_len\0").ok()?;
    let stop: Symbol<FnStop> = lib.get(b"rd_p2p_stop\0").ok()?;
    let start_host_bridge: Symbol<FnStartHostBridge> =
        lib.get(b"rd_p2p_start_host_bridge\0").ok()?;
    let open_client_tunnel: Symbol<FnOpenClientTunnel> =
        lib.get(b"rd_p2p_open_client_tunnel\0").ok()?;
    let peer_state: Symbol<FnPeerState> = lib.get(b"rd_p2p_peer_state\0").ok()?;
    let get_status_json: Symbol<FnGetStatusJson> = lib.get(b"rd_p2p_get_status_json\0").ok()?;
    let get_last_error: Symbol<FnGetLastError> = lib.get(b"rd_p2p_get_last_error\0").ok()?;
    let free_string: Symbol<FnFreeString> = lib.get(b"rd_p2p_free_string\0").ok()?;

    Some(P2pDll {
        trusted_for_host,
        start_with_len: *start_with_len,
        stop: *stop,
        start_host_bridge: *start_host_bridge,
        open_client_tunnel: *open_client_tunnel,
        peer_state: *peer_state,
        get_status_json: *get_status_json,
        get_last_error: *get_last_error,
        free_string: *free_string,
        _lib: lib,
    })
}

/// 加载嵌入式 P2P 内核动态库：
/// - 桌面端：首次加载根据进程实际权限与请求角色执行目录/重解析点/KnownFolder/所有者/DACL 安全校验；
/// - Android 端：定位纯主控端，拒绝 Host 角色，直接通过系统 linker namespace 按 basename 加载受签名 APK 内的 `librustdesk_p2p.so`。
#[cfg(target_os = "android")]
fn load_dll(require_admin_for_role: bool) -> Option<&'static P2pDll> {
    if require_admin_for_role {
        log::debug!("Android 增强版仅作为主控端运行，跳过受控端 P2P 桥接");
        return None;
    }
    DLL_INSTANCE
        .get_or_init(|| match unsafe { Library::new("librustdesk_p2p.so") } {
            Ok(lib) => {
                let loaded = unsafe { bind_p2p_symbols(lib, false) }?;
                log::info!(
                    "Android 已安全加载嵌入式 P2P 内核 librustdesk_p2p.so (ABI v{})",
                    EXPECTED_ABI_VERSION
                );
                Some(loaded)
            }
            Err(e) => {
                log::warn!("Android 加载 librustdesk_p2p.so 失败，回落原生传输栈: {}", e);
                None
            }
        })
        .as_ref()
}

#[cfg(not(target_os = "android"))]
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
                    let loaded = unsafe { bind_p2p_symbols(lib, trusted_for_host) }?;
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

/// 配置文件读取诊断结果：严格区分未配置、ACL 权限拒绝与格式损坏
#[cfg(not(target_os = "android"))]
enum LocalConfigLoad {
    Loaded(serde_json::Value),
    NotConfigured,
    AccessDenied(PathBuf),
    InvalidFormat(PathBuf, String),
}

#[cfg(target_os = "android")]
enum LocalConfigLoad {
    NotConfigured,
}

#[cfg(target_os = "android")]
fn read_local_p2p_file_config(_require_admin_for_role: bool) -> LocalConfigLoad {
    LocalConfigLoad::NotConfigured
}

#[cfg(not(target_os = "android"))]
fn read_local_p2p_file_config(require_admin_for_role: bool) -> LocalConfigLoad {
    let need_admin = effective_require_admin_protected(require_admin_for_role);
    let candidates = [
        trusted_exe_subpath(&["config", "p2p_config.json"], need_admin).map(|(p, _)| p),
        trusted_exe_subpath(&["p2p_config.json"], need_admin).map(|(p, _)| p),
    ];
    for candidate in candidates.into_iter().flatten() {
        match fs::read_to_string(&candidate) {
            Ok(raw) => {
                let trimmed = raw.trim_start_matches('\u{feff}');
                match serde_json::from_str::<serde_json::Value>(trimmed) {
                    Ok(val) => return LocalConfigLoad::Loaded(val),
                    Err(e) => return LocalConfigLoad::InvalidFormat(candidate, e.to_string()),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return LocalConfigLoad::AccessDenied(candidate);
            }
            Err(e) => {
                return LocalConfigLoad::InvalidFormat(candidate, e.to_string());
            }
        }
    }
    LocalConfigLoad::NotConfigured
}

/// 解析 `disable-embedded-p2p` 配置值：仅当显式设为 `Y` / `true` / `1` 时禁用，
/// 留空或设为 `N` / `false` / `0` 均默认启用（避免上游 `option2bool` 对未知键默认返回 true 的反转陷阱）。
fn is_disable_option_active(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.eq_ignore_ascii_case("Y") || trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
}

pub fn is_enabled() -> bool {
    !is_disable_option_active(&Config::get_option("disable-embedded-p2p"))
}

/// 检测当前构建/程序目录是否属于嵌入式 P2P 增强版（用于防止官方原版自动更新覆盖增强版）
pub fn has_embedded_p2p_dll() -> bool {
    #[cfg(target_os = "android")]
    {
        // Android 增强版的产品身份由编译目标决定，与运行时 dlopen 结果解耦，防止意外触发官方更新覆盖
        true
    }
    #[cfg(not(target_os = "android"))]
    {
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
}

fn resolve_anchor_peers(file_cfg: Option<&serde_json::Value>) -> Vec<String> {
    let opt_anchor = Config::get_option("p2p-anchor-server");
    if !opt_anchor.trim().is_empty() {
        return opt_anchor
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
    }

    if let Some(val) = file_cfg {
        if let Some(s) = val.get("anchor").and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return vec![trimmed.to_owned()];
            }
        }
    }

    let mut anchors = Vec::new();
    let custom_rs = Config::get_option("custom-rendezvous-server");
    let candidates = if !custom_rs.trim().is_empty() {
        vec![custom_rs]
    } else {
        Config::get_rendezvous_servers()
    };

    for raw in candidates {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let host = if trimmed.starts_with('[') {
            trimmed
                .split(']')
                .next()
                .map(|h| format!("{h}]"))
                .unwrap_or_else(|| trimmed.to_owned())
        } else {
            trimmed.split(':').next().unwrap_or(trimmed).to_owned()
        };
        if !host.is_empty() {
            anchors.push(format!("tcp://{}:21119", host));
        }
    }
    anchors
}

fn resolve_network_credentials(file_cfg: Option<&serde_json::Value>) -> Option<(String, String)> {
    let opt_name = Config::get_option("p2p-network-name");
    let opt_secret = Config::get_option("p2p-network-secret");

    let name = if !opt_name.trim().is_empty() {
        opt_name.trim().to_owned()
    } else {
        file_cfg
            .and_then(|v| v.get("network_name"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    };

    let secret = if !opt_secret.trim().is_empty() {
        opt_secret.trim().to_owned()
    } else {
        file_cfg
            .and_then(|v| v.get("network_secret"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    };

    if name.is_empty() || secret.len() < 12 {
        return None;
    }
    Some((name, secret))
}

fn clear_start_instant() {
    if let Some(m) = START_INSTANT.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
}

fn clear_active_config_digest() {
    if let Some(m) = ACTIVE_CONFIG_DIGEST.get() {
        if let Ok(mut g) = m.lock() {
            *g = None;
        }
    }
}

fn set_active_config_digest(digest: [u8; 32]) {
    let slot = ACTIVE_CONFIG_DIGEST.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = slot.lock() {
        *g = Some(digest);
    }
}

fn current_active_config_digest() -> Option<[u8; 32]> {
    ACTIVE_CONFIG_DIGEST
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| *g)
}

fn touch_last_activity() {
    let slot = LAST_ACTIVITY_INSTANT.get_or_init(|| Mutex::new(Instant::now()));
    if let Ok(mut g) = slot.lock() {
        *g = Instant::now();
    }
}

#[cfg(target_os = "android")]
fn last_activity_elapsed() -> Duration {
    LAST_ACTIVITY_INSTANT
        .get()
        .and_then(|m| m.lock().ok())
        .map(|g| g.elapsed())
        .unwrap_or(Duration::ZERO)
}

fn feed_length_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// 使用带显式长度前缀的 SHA-256 编码计算当前生效 P2P 配置摘要（仅用于检测配置热更新，绝不输出到日志）
fn compute_config_digest(
    raw_id: &str,
    anchors: &[String],
    net_name: &str,
    net_secret: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    feed_length_prefixed(&mut hasher, raw_id.trim().as_bytes());
    hasher.update((anchors.len() as u64).to_be_bytes());
    for a in anchors {
        feed_length_prefixed(&mut hasher, a.trim().as_bytes());
    }
    feed_length_prefixed(&mut hasher, net_name.trim().as_bytes());
    feed_length_prefixed(&mut hasher, net_secret.trim().as_bytes());
    hasher.finalize().into()
}

/// 在调用方已持有 `LIFECYCLE_LOCK` 锁时停止运行中的 P2P 实例并清理本地状态
fn stop_existing_locked(dll: &P2pDll, reason: &str) -> bool {
    let stop_rc = unsafe { (dll.stop)() };
    if stop_rc == 0 {
        ENGINE_GEN.fetch_add(1, Ordering::AcqRel);
        clear_start_instant();
        clear_active_config_digest();
        HOST_BRIDGE_PORT.store(0, Ordering::Release);
        ENGINE_ROLE.store(ROLE_NONE, Ordering::Release);
        log::info!("已停止嵌入式 P2P 实例（原因：{}）", reason);
        true
    } else {
        log::warn!(
            "停止嵌入式 P2P 实例失败 (reason={}, rc={}, err={})，保留原状态",
            reason,
            stop_rc,
            take_last_error(dll)
        );
        false
    }
}

#[cfg(target_os = "android")]
fn query_active_client_tunnels(dll: &P2pDll) -> Option<u64> {
    let raw = unsafe {
        let ptr = (dll.get_status_json)();
        if ptr.is_null() {
            return None;
        }
        let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
        (dll.free_string)(ptr);
        s
    };
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.get("active_client_tunnels").and_then(|v| v.as_u64())
}

/// Android 主控端专属省电看门狗：
/// 仅当底层 Semaphore RAII 报告 `active_client_tunnels == 0` 且距最近活动满 180 秒时，
/// 在 `LIFECYCLE_LOCK` 内二次复核 `ENGINE_GEN` 与隧道数为 0 后才停机，绝不切断正在进行的长远控会话。
#[cfg(target_os = "android")]
fn ensure_android_idle_watchdog() {
    ANDROID_IDLE_WATCHDOG.get_or_init(|| {
        let _ = std::thread::Builder::new()
            .name("rustdesk-p2p-idle-watchdog".to_owned())
            .spawn(|| {
                let mut idle_since: Option<Instant> = None;
                loop {
                    std::thread::sleep(ANDROID_IDLE_POLL_INTERVAL);
                    if ENGINE_ROLE.load(Ordering::Acquire) != ROLE_CLIENT_GUI {
                        idle_since = None;
                        continue;
                    }
                    let Some(dll) = DLL_INSTANCE.get().and_then(|o| o.as_ref()) else {
                        idle_since = None;
                        continue;
                    };
                    let observed_gen = ENGINE_GEN.load(Ordering::Acquire);
                    match query_active_client_tunnels(dll) {
                        Some(0) => {
                            let since = *idle_since.get_or_insert_with(Instant::now);
                            if since.elapsed() < ANDROID_IDLE_STOP_AFTER
                                || last_activity_elapsed() < ANDROID_IDLE_STOP_AFTER
                            {
                                continue;
                            }
                            let lock = LIFECYCLE_LOCK.get_or_init(TimedLifecycleLock::new);
                            let Some(_guard) =
                                lock.try_lock_until(Instant::now() + Duration::from_secs(1))
                            else {
                                idle_since = None;
                                continue;
                            };
                            if ENGINE_ROLE.load(Ordering::Acquire) == ROLE_CLIENT_GUI
                                && ENGINE_GEN.load(Ordering::Acquire) == observed_gen
                                && last_activity_elapsed() >= ANDROID_IDLE_STOP_AFTER
                                && query_active_client_tunnels(dll) == Some(0)
                            {
                                let _ = stop_existing_locked(
                                    dll,
                                    "Android主控端空闲满180秒且无活跃远控隧道，自动休眠省电",
                                );
                                idle_since = None;
                            } else {
                                idle_since = None;
                            }
                        }
                        // 有活跃远控隧道（>0）或状态查询异常时均保守重置计时，绝不误杀长会话
                        _ => {
                            idle_since = None;
                        }
                    }
                }
            });
    });
}

/// 在调用方已持有 `LIFECYCLE_LOCK` 锁时执行引擎启动、配置热更新重启或角色升级（全过程原子串行）
fn ensure_started_locked(is_host: bool) -> Option<&'static P2pDll> {
    touch_last_activity();

    if !is_enabled() {
        if ENGINE_ROLE.load(Ordering::Acquire) != ROLE_NONE {
            if let Some(dll) = DLL_INSTANCE.get().and_then(|opt| opt.as_ref()) {
                let _ = stop_existing_locked(dll, "用户已禁用嵌入式P2P");
            }
        }
        return None;
    }

    let dll = load_dll(is_host)?;
    let raw_id = Config::get_id();
    if raw_id.trim().is_empty() {
        return None;
    }

    let file_cfg = match read_local_p2p_file_config(is_host) {
        #[cfg(not(target_os = "android"))]
        LocalConfigLoad::Loaded(v) => Some(v),
        LocalConfigLoad::NotConfigured => None,
        #[cfg(not(target_os = "android"))]
        LocalConfigLoad::AccessDenied(p) => {
            log::error!(
                "无法读取嵌入式 P2P 配置文件 {:?}（权限被拒绝 PermissionDenied），请核查 ACL 授权给当前桌面/服务账户",
                p
            );
            None
        }
        #[cfg(not(target_os = "android"))]
        LocalConfigLoad::InvalidFormat(p, err) => {
            log::warn!("嵌入式 P2P 配置文件 {:?} 格式无效: {}", p, err);
            None
        }
    };

    let anchors = resolve_anchor_peers(file_cfg.as_ref());
    if anchors.is_empty() {
        log::debug!("未配置自建服务器锚点，跳过嵌入式 P2P 引擎启动");
        if ENGINE_ROLE.load(Ordering::Acquire) != ROLE_NONE {
            let _ = stop_existing_locked(dll, "自建锚点配置已清空");
        }
        return None;
    }

    let Some((net_name, net_secret)) = resolve_network_credentials(file_cfg.as_ref()) else {
        log::info!("未提供有效的 P2P 私有网络密钥，安全沿用原生 RustDesk 传输");
        if ENGINE_ROLE.load(Ordering::Acquire) != ROLE_NONE {
            let _ = stop_existing_locked(dll, "P2P私有网络凭据已清空或无效");
        }
        return None;
    };

    let desired_digest = compute_config_digest(&raw_id, &anchors, &net_name, &net_secret);
    let current_role = ENGINE_ROLE.load(Ordering::Acquire);
    let config_matches = current_active_config_digest() == Some(desired_digest);

    if (current_role == ROLE_HOST_SERVICE || (!is_host && current_role == ROLE_CLIENT_GUI))
        && config_matches
    {
        return Some(dll);
    }

    // 检测到配置热更新或同进程角色升级时，先在同一临界区内干净停止旧实例
    if current_role != ROLE_NONE {
        if is_host && current_role == ROLE_CLIENT_GUI && !dll.trusted_for_host {
            log::error!("当前已加载的 DLL 未满足受保护目录策略，拒绝从 GUI 升级为 Host 角色");
            return None;
        }
        let reason = if !config_matches {
            "检测到P2P锚点或私有网络凭据更新，原子重启引擎"
        } else {
            "同进程由GUI客户端升级为Host受控端角色"
        };
        if !stop_existing_locked(dll, reason) {
            return None;
        }
    }

    let local_id = if is_host {
        raw_id.trim().to_owned()
    } else {
        format!("{}-cli-{}", raw_id.trim(), std::process::id())
    };

    let cfg = serde_json::json!({
        "local_id": local_id,
        "anchor_peers": anchors,
        "network_name": net_name,
        "network_secret": net_secret,
        "bypass_tun_proxy": !cfg!(target_os = "android"),
        "enable_kcp_proxy": false,
        "enable_quic_proxy": false,
    });
    let cfg_bytes = cfg.to_string().into_bytes();

    let rc = unsafe { (dll.start_with_len)(cfg_bytes.as_ptr(), cfg_bytes.len()) };
    if rc == 0 {
        let start_slot = START_INSTANT.get_or_init(|| Mutex::new(None));
        if let Ok(mut guard_ts) = start_slot.lock() {
            *guard_ts = Some(std::time::Instant::now());
        }
        set_active_config_digest(desired_digest);
        let next_role = if is_host {
            ROLE_HOST_SERVICE
        } else {
            ROLE_CLIENT_GUI
        };
        ENGINE_ROLE.store(next_role, Ordering::Release);
        ENGINE_GEN.fetch_add(1, Ordering::AcqRel);
        touch_last_activity();
        #[cfg(target_os = "android")]
        ensure_android_idle_watchdog();
        log::info!(
            "嵌入式 P2P 引擎启动成功: id={}, role={}, anchors={:?}",
            local_id,
            if is_host { "host" } else { "client" },
            anchors
        );
        Some(dll)
    } else {
        log::warn!("嵌入式 P2P 引擎启动失败: {}", take_last_error(dll));
        None
    }
}

pub fn ensure_started(is_host: bool) -> bool {
    let lock = LIFECYCLE_LOCK.get_or_init(TimedLifecycleLock::new);
    let _guard = lock.lock();
    ensure_started_locked(is_host).is_some()
}

pub fn is_warm() -> bool {
    START_INSTANT
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| *g)
        .map(|t| t.elapsed().as_secs() >= 5)
        .unwrap_or(false)
}

/// 受控端注册本机回环桥接端口：在同一 `LIFECYCLE_LOCK` 临界区内原子确认 Host 角色并提交绑定；
/// 仅对相同目标端口返回幂等成功，若更换端口则明确报错拒绝静默沿用旧端口。
pub fn start_host_bridge(local_rustdesk_port: u16) -> bool {
    if !is_enabled() || local_rustdesk_port == 0 {
        return false;
    }
    let lock = LIFECYCLE_LOCK.get_or_init(TimedLifecycleLock::new);
    let _guard = lock.lock();

    let Some(dll) = ensure_started_locked(true) else {
        return false;
    };
    if ENGINE_ROLE.load(Ordering::Acquire) != ROLE_HOST_SERVICE {
        return false;
    }
    let existing_port = HOST_BRIDGE_PORT.load(Ordering::Acquire);
    if existing_port == local_rustdesk_port {
        return true;
    }
    if existing_port != 0 {
        log::error!(
            "受控端 P2P 桥接已绑定至本机端口 {}，拒绝静默切换至 {}，请先停止再重绑",
            existing_port,
            local_rustdesk_port
        );
        return false;
    }
    let rc = unsafe { (dll.start_host_bridge)(local_rustdesk_port) };
    if rc == 0 {
        HOST_BRIDGE_PORT.store(local_rustdesk_port, Ordering::Release);
        log::info!(
            "受控端嵌入式 P2P 桥接已就绪: virtual:21118 -> 127.0.0.1:{}",
            local_rustdesk_port
        );
        true
    } else {
        log::warn!("启动受控端 P2P 桥接失败: {}", take_last_error(dll));
        false
    }
}

pub fn peer_state(peer_id: &str) -> i32 {
    touch_last_activity();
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

pub fn open_client_tunnel(peer_id: &str, one_shot: bool) -> Option<u16> {
    touch_last_activity();
    if !ensure_started(false) {
        return None;
    }
    let dll = load_dll(false)?;
    let c_id = CString::new(peer_id.trim()).ok()?;
    let mut local_port: u16 = 0;
    let rc = unsafe {
        (dll.open_client_tunnel)(c_id.as_ptr(), if one_shot { 1 } else { 0 }, &mut local_port)
    };
    touch_last_activity();
    if rc == 0 && local_port > 0 {
        Some(local_port)
    } else {
        log::warn!(
            "打开控制端 P2P 隧道失败 (peer={}): {}",
            peer_id,
            take_last_error(dll)
        );
        None
    }
}

#[allow(dead_code)]
pub fn get_status_json() -> Option<String> {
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

/// 停止嵌入式 P2P 引擎：在 5 秒总截止时间预算内获取 `LIFECYCLE_LOCK` 并在锁内读取 `DLL_INSTANCE`，
/// 仅在确认底层真实清理完成后才清除角色、已绑定端口与预热时间戳；锁等待超时或清理失败均返回 false 供重试。
pub fn stop() -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    let lock = LIFECYCLE_LOCK.get_or_init(TimedLifecycleLock::new);
    let Some(_guard) = lock.try_lock_until(deadline) else {
        log::warn!("停止嵌入式 P2P 引擎等待外层生命周期锁超时（5s），保留状态等待重试");
        return false;
    };
    let Some(dll) = DLL_INSTANCE.get().and_then(|opt| opt.as_ref()) else {
        ENGINE_GEN.fetch_add(1, Ordering::AcqRel);
        clear_start_instant();
        clear_active_config_digest();
        HOST_BRIDGE_PORT.store(0, Ordering::Release);
        ENGINE_ROLE.store(ROLE_NONE, Ordering::Release);
        return true;
    };
    stop_existing_locked(dll, "显式请求停止")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_digest_is_structured_and_collision_resistant() {
        let d1 = compute_config_digest(
            "100001",
            &["tcp://203.0.113.10:21119".to_owned()],
            "mesh-a",
            "0123456789abcdef",
        );
        let d2 = compute_config_digest(
            "100001",
            &["tcp://203.0.113.10:21119".to_owned()],
            "mesh-a",
            "0123456789abcdef",
        );
        // 相同字段产生完全一致摘要
        assert_eq!(d1, d2);

        // 拼接边界不同（防字段拼接碰撞）必须产生不同摘要
        let d3 = compute_config_digest(
            "100001",
            &["tcp://203.0.113.10:21119".to_owned()],
            "mesh-",
            "a0123456789abcdef",
        );
        assert_ne!(d1, d3);
    }

    #[test]
    fn embedded_p2p_enabled_by_default_and_disabled_only_explicitly() {
        // 未配置或显式设为 N/false/0 时必须默认启用，防止 option2bool 默认 true 反转陷阱复发
        assert!(!is_disable_option_active(""));
        assert!(!is_disable_option_active("   "));
        assert!(!is_disable_option_active("N"));
        assert!(!is_disable_option_active("n"));
        assert!(!is_disable_option_active("0"));
        assert!(!is_disable_option_active("false"));

        // 仅显式禁用值才关闭嵌入式 P2P
        assert!(is_disable_option_active("Y"));
        assert!(is_disable_option_active("y"));
        assert!(is_disable_option_active(" 1 "));
        assert!(is_disable_option_active("true"));
        assert!(is_disable_option_active("TRUE"));
    }

    #[test]
    fn resolve_network_credentials_enforces_min_secret_length() {
        let short = serde_json::json!({
            "network_name": "demo-mesh",
            "network_secret": "too-short"
        });
        assert!(resolve_network_credentials(Some(&short)).is_none());

        let valid = serde_json::json!({
            "network_name": "demo-mesh",
            "network_secret": "0123456789abcdef"
        });
        let (name, secret) = resolve_network_credentials(Some(&valid)).expect("valid creds");
        assert_eq!(name, "demo-mesh");
        assert_eq!(secret, "0123456789abcdef");
    }
}
