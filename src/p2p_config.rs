//! 文件功能：RustDesk V2 嵌入式 P2P 多配置档案（Profiles）管理、DPAPI 用户作用域密钥加密存储、
//! 受保护目录原子写入、旧版明文 `p2p_config.json` 一次性迁移以及运行时配置指纹计算模块。
//!
//! 安全契约：
//! 1. 密钥严禁进入 `RustDesk2.toml`、`Data::Options`、日志、状态诊断或默认导出文件。
//! 2. Windows 安装版由 `RustDesk --service`（LocalSystem）独占读写加密密钥仓，强制采用
//!    **用户作用域 DPAPI**（严禁 `CRYPTPROTECT_LOCAL_MACHINE`）叠加 SYSTEM 独占 Protected DACL。
//! 3. Windows 便携版采用当前用户作用域 DPAPI，隔离于同机其他低权限账户。
//! 4. 所有敏感配置文件写入均采用独占临时文件创建 -> 句柄级施加 Protected DACL -> 写入刷盘 ->
//!    同卷原子替换，消除明文暴露窗口与 TOCTOU 竞态。

use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

static CONFIG_STORE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn lock_config_store() -> std::sync::MutexGuard<'static, ()> {
    CONFIG_STORE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

use hbb_common::{config::Config, log, serde_json};
use serde_derive::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 默认数据面每连接 TCP 窗口大小（256 KiB：60ms RTT 下 BDP 仍达 ~34 Mbps，避免无 BBR 用户态 TCP 缓冲膨胀）
pub const DEFAULT_DATAPLANE_TCP_BUFFER_KIB: u32 = 256;
pub const MIN_DATAPLANE_TCP_BUFFER_KIB: u32 = 128;
pub const MAX_DATAPLANE_TCP_BUFFER_KIB: u32 = 4096;

/// 密钥最短长度要求
pub const MIN_SECRET_LEN: usize = 12;

/// 出口策略（普适三态，默认尊重系统路由）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressPolicy {
    /// 遵循操作系统默认路由（兼容企业 VPN / Tailscale / ZeroTier / 多网卡）
    SystemDefault,
    /// 仅识别并绕过已知本机代理 TUN（Clash / Mihomo / sing-box），且同出口解析 DNS 并拒绝 198.18.0.0/15 Fake-IP
    BypassLocalProxyTun,
    /// 强制绑定至用户指定的物理网卡名称（网卡断开时 Fail-Closed）
    ForcePhysicalInterface,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self::SystemDefault
    }
}

impl EgressPolicy {
    pub fn as_engine_str(self) -> &'static str {
        match self {
            Self::SystemDefault => "system_default",
            Self::BypassLocalProxyTun => "bypass_local_proxy_tun",
            Self::ForcePhysicalInterface => "force_physical_interface",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "bypass_local_proxy_tun" | "bypass" => Self::BypassLocalProxyTun,
            "force_physical_interface" | "force" => Self::ForcePhysicalInterface,
            _ => Self::SystemDefault,
        }
    }
}

/// 路由与加密安全策略
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingSecurityMode {
    /// 智能融合（默认）：并发竞速 LAN / IPv6 / 原生打洞 / EasyTier，自动择优并区分单层/双层加密标识
    SmartHybrid,
    /// 强制隧道：严禁回落原生直连或中继，所有连接必须经由 EasyTier-P2P 双层端到端加密通道
    StrictOverlay,
}

impl Default for RoutingSecurityMode {
    fn default() -> Self {
        Self::SmartHybrid
    }
}

impl RoutingSecurityMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SmartHybrid => "smart_hybrid",
            Self::StrictOverlay => "strict_overlay",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "strict_overlay" | "strict" => Self::StrictOverlay,
            _ => Self::SmartHybrid,
        }
    }
}

/// 画质增强档位（保存在本地显示选项，兼容官方默认档位）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoQualityPreset {
    /// 标准兼容档（沿用 RustDesk 保守码率上限）
    Standard,
    /// P2P 高清增强档（1080p 8Mbps / 2K 12Mbps / 4K 20Mbps 硬顶，拥塞控制优先）
    HighQualityP2p,
    /// 清晰文字档（加强静止文字刷新并按端到端能力与编码耗时门控软编 I444）
    CrispText,
}

impl Default for VideoQualityPreset {
    fn default() -> Self {
        Self::Standard
    }
}

impl VideoQualityPreset {
    pub const OPTION_KEY: &'static str = "p2p-video-quality-preset";

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::HighQualityP2p => "high_quality_p2p",
            Self::CrispText => "crisp_text",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "high_quality_p2p" | "high" | "p2p_hd" => Self::HighQualityP2p,
            "crisp_text" | "text" => Self::CrispText,
            _ => Self::Standard,
        }
    }

    pub fn current() -> Self {
        Self::from_str_lossy(&Config::get_option(Self::OPTION_KEY))
    }

    pub fn set_current(preset: Self) {
        Config::set_option(Self::OPTION_KEY.to_owned(), preset.as_str().to_owned());
    }
}

/// 单个 P2P 加速网络配置档案（不含明文密钥）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub anchors: Vec<String>,
    #[serde(default)]
    pub network_name: String,
    #[serde(default = "default_protocol_udp")]
    pub default_protocol: String,
    #[serde(default)]
    pub egress_policy: EgressPolicy,
    #[serde(default)]
    pub physical_nic_name: Option<String>,
    #[serde(default)]
    pub routing_mode: RoutingSecurityMode,
    #[serde(default = "default_tcp_buf_kib")]
    pub dataplane_tcp_buffer_kib: u32,
    #[serde(default)]
    pub enable_udp_fec: bool,
    #[serde(default)]
    pub secret_configured: bool,
    /// 仅存密钥 SHA-256 截断指纹（前 8 位 hex），用于核对两端一致，绝非密钥本身
    #[serde(default)]
    pub secret_fingerprint: String,
    /// 密文仓内该档案当前绑定的版本化密钥槽位键（缺省回落为 `id` 兼容旧数据）；
    /// 密钥轮换时写入新版本槽位而不覆盖旧槽位，最后原子切换元数据引用，确保元数据失败时不污染旧档案。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,
    /// 若该档案系由旧版明文 `config/p2p_config.json` 自动迁移，则为 true 以提示轮换密钥
    #[serde(default)]
    pub legacy_migrated_warning: bool,
}

impl P2pProfile {
    /// 获取该档案在加密密钥仓中对应的版本化槽位键（兼容历史无 `secret_key` 的档案）
    pub fn effective_secret_key(&self) -> &str {
        self.secret_key
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.id)
    }
}

fn default_protocol_udp() -> String {
    "udp".to_owned()
}

fn default_tcp_buf_kib() -> u32 {
    DEFAULT_DATAPLANE_TCP_BUFFER_KIB
}

/// 持久化于 `p2p_profiles.json` 的脱敏档案集合
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pProfilesStore {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub profiles: Vec<P2pProfile>,
}

fn default_schema_version() -> u32 {
    2
}

fn default_true() -> bool {
    true
}

impl Default for P2pProfilesStore {
    fn default() -> Self {
        Self {
            schema_version: 2,
            enabled: true,
            active_profile_id: None,
            profiles: Vec::new(),
        }
    }
}

/// 档案新增/编辑请求载荷（仅在提权管理管道或便携本地保存时携带可选新密钥）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pProfileUpsert {
    pub id: Option<String>,
    pub name: String,
    pub anchors: Vec<String>,
    pub network_name: String,
    #[serde(default = "default_protocol_udp")]
    pub default_protocol: String,
    #[serde(default)]
    pub egress_policy: EgressPolicy,
    #[serde(default)]
    pub physical_nic_name: Option<String>,
    #[serde(default)]
    pub routing_mode: RoutingSecurityMode,
    #[serde(default = "default_tcp_buf_kib")]
    pub dataplane_tcp_buffer_kib: u32,
    #[serde(default)]
    pub enable_udp_fec: bool,
    /// `Some(secret)` 表示写入/轮换新密钥；`None` 或空串表示保持原密钥不变（编辑已有档案时）
    #[serde(default)]
    pub new_secret: Option<String>,
    #[serde(default)]
    pub set_active: bool,
}

/// 解析完成、仅供运行引擎内部消费的当前生效配置（包含解密后的密钥）
#[derive(Clone)]
pub struct ResolvedRuntimeP2pConfig {
    pub profile: P2pProfile,
    pub network_secret: String,
    pub fingerprint: String,
}

impl std::fmt::Debug for ResolvedRuntimeP2pConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedRuntimeP2pConfig")
            .field("profile", &self.profile)
            .field("network_secret", &"<REDACTED>")
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// 禁止通过普通 `Data::Options` / `RustDesk2.toml` 同步或落盘的敏感 P2P 键清单
pub const FORBIDDEN_OPTION_KEYS: &[&str] = &["p2p-network-secret"];

/// 从普通配置哈希表中剔除禁止落盘/明文同步的 P2P 敏感键
pub fn strip_forbidden_p2p_option_keys(options: &mut HashMap<String, String>) {
    for &key in FORBIDDEN_OPTION_KEYS {
        options.remove(key);
    }
}

/// 计算密钥脱敏指纹（SHA-256 前 8 位小写十六进制，加领域前缀防彩虹表碰撞）
pub fn secret_fingerprint(secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"rustdesk-p2p-v2-secret-fp:");
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..4])
}

/// 计算运行时生效配置快照指纹（用于检测热重载变更，不泄露明文密钥）
pub fn compute_runtime_fingerprint(
    local_id: &str,
    profile: &P2pProfile,
    secret: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"rustdesk-p2p-v2-runtime:");
    hasher.update(local_id.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(profile.id.as_bytes());
    hasher.update(b"|");
    hasher.update(profile.network_name.as_bytes());
    hasher.update(b"|");
    for a in &profile.anchors {
        hasher.update(a.as_bytes());
        hasher.update(b",");
    }
    hasher.update(b"|");
    hasher.update(profile.default_protocol.as_bytes());
    hasher.update(b"|");
    hasher.update(profile.egress_policy.as_engine_str().as_bytes());
    hasher.update(b"|");
    if let Some(nic) = &profile.physical_nic_name {
        hasher.update(nic.as_bytes());
    }
    hasher.update(b"|");
    hasher.update(profile.routing_mode.as_str().as_bytes());
    hasher.update(b"|");
    hasher.update(&profile.dataplane_tcp_buffer_kib.to_le_bytes());
    hasher.update(&[if profile.enable_udp_fec { 1 } else { 0 }]);
    hasher.update(b"|");
    hasher.update(secret.as_bytes());
    hex::encode(hasher.finalize())
}

fn contains_control_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

/// 校验单个锚点 URI 合法性（允许 tcp/udp/ws/wss 且无控制字符、含有效主机端口）
pub fn validate_anchor_uri(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || contains_control_chars(trimmed) {
        return Err("锚点地址为空或包含非法控制字符".to_owned());
    }
    let allowed = ["tcp://", "udp://", "ws://", "wss://"];
    let Some(prefix) = allowed.iter().find(|p| trimmed.starts_with(*p)) else {
        return Err(format!(
            "锚点地址协议不受支持（仅允许 tcp://、udp://、ws://、wss://）: {}",
            trimmed
        ));
    };
    let rest = &trimmed[prefix.len()..];
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains(' ') {
        return Err(format!("锚点地址主机部分无效: {}", trimmed));
    }
    if authority.starts_with('[') {
        if !authority.contains("]:") {
            return Err(format!("IPv6 锚点地址缺少端口号: {}", trimmed));
        }
    } else if !authority.contains(':') {
        return Err(format!("锚点地址缺少端口号（例如 tcp://host:21119）: {}", trimmed));
    }
    Ok(trimmed.to_owned())
}

/// 校验协议类型
pub fn normalize_protocol(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return Ok("udp".to_owned());
    }
    match norm.as_str() {
        "udp" | "tcp" | "ws" | "wss" => Ok(norm),
        _ => Err(format!(
            "默认传输协议不受支持（仅支持 udp / tcp / ws / wss）: {}",
            raw
        )),
    }
}

/// 校验用户输入的配置档案与可选密钥
pub fn validate_upsert(req: &P2pProfileUpsert, existing_has_secret: bool) -> Result<(), String> {
    if req.name.trim().is_empty() || contains_control_chars(&req.name) || req.name.len() > 64 {
        return Err("配置名称不能为空、不可含控制字符且不超过 64 字符".to_owned());
    }
    if req.network_name.trim().is_empty()
        || contains_control_chars(&req.network_name)
        || req.network_name.len() > 64
    {
        return Err("私有网络名称不能为空、不可含控制字符且不超过 64 字符".to_owned());
    }
    if req.anchors.is_empty() {
        return Err("至少需要填写一个自建锚点服务器地址".to_owned());
    }
    for a in &req.anchors {
        validate_anchor_uri(a)?;
    }
    normalize_protocol(&req.default_protocol)?;
    if req.egress_policy == EgressPolicy::ForcePhysicalInterface {
        let nic = req.physical_nic_name.as_deref().unwrap_or("").trim();
        if nic.is_empty() || contains_control_chars(nic) {
            return Err("选择“强制指定物理网卡”模式时必须指定有效的物理网卡名称".to_owned());
        }
    }
    let incoming_secret = req.new_secret.as_deref().map(str::trim).unwrap_or("");
    if !incoming_secret.is_empty() {
        if incoming_secret.len() < MIN_SECRET_LEN || contains_control_chars(incoming_secret) {
            return Err(format!(
                "私有网络密钥长度不能少于 {} 个字符且不能包含控制字符",
                MIN_SECRET_LEN
            ));
        }
    } else if !existing_has_secret {
        return Err(format!(
            "新建配置档案必须填写私有网络密钥（至少 {} 个字符）",
            MIN_SECRET_LEN
        ));
    }
    Ok(())
}

/// 返回受保护的 P2P 配置目录路径（程序可执行文件同目录下的 `config` 子目录）
pub fn p2p_config_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| "无法获取当前程序目录".to_owned())?;
    let canonical_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    Ok(canonical_dir.join("config"))
}

pub fn profiles_meta_path(config_dir: &Path) -> PathBuf {
    config_dir.join("p2p_profiles.json")
}

pub fn secrets_dpapi_path(config_dir: &Path) -> PathBuf {
    config_dir.join("p2p_secrets.dpapi")
}

pub fn legacy_plain_config_path(config_dir: &Path) -> PathBuf {
    config_dir.join("p2p_config.json")
}

#[cfg(target_os = "windows")]
mod win_dpapi_fs {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    const DPAPI_ENTROPY: &[u8] = b"RustDesk-P2P-V2-SecretStore-v1";
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    const ERROR_SUCCESS: u32 = 0;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const SDDL_REVISION_1: u32 = 1;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn WriteFile(
            h_file: *mut c_void,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn FlushFileBuffers(h_file: *mut c_void) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorOwner(
            p_security_descriptor: *mut c_void,
            p_owner: *mut *mut c_void,
            lpb_owner_defaulted: *mut i32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn path_to_wide(p: &Path) -> Vec<u16> {
        let s = p.as_os_str();
        let stripped = s
            .to_str()
            .and_then(|v| v.strip_prefix(r"\\?\"))
            .map(std::ffi::OsStr::new)
            .unwrap_or(s);
        stripped.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// 使用当前账户用户作用域 DPAPI 加密（严格不设置 `CRYPTPROTECT_LOCAL_MACHINE`）
    pub fn dpapi_protect_current_user(plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let in_blob = DataBlob {
            cb_data: plaintext.len() as u32,
            pb_data: plaintext.as_ptr() as *mut u8,
        };
        let entropy_blob = DataBlob {
            cb_data: DPAPI_ENTROPY.len() as u32,
            pb_data: DPAPI_ENTROPY.as_ptr() as *mut u8,
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                std::ptr::null(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err(format!(
                "DPAPI 用户作用域加密失败: {}",
                io::Error::last_os_error()
            ));
        }
        let bytes = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize);
            let vec = slice.to_vec();
            LocalFree(out_blob.pb_data as *mut c_void);
            vec
        };
        Ok(bytes)
    }

    /// 使用当前账户用户作用域 DPAPI 解密
    pub fn dpapi_unprotect_current_user(ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let in_blob = DataBlob {
            cb_data: ciphertext.len() as u32,
            pb_data: ciphertext.as_ptr() as *mut u8,
        };
        let entropy_blob = DataBlob {
            cb_data: DPAPI_ENTROPY.len() as u32,
            pb_data: DPAPI_ENTROPY.as_ptr() as *mut u8,
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                std::ptr::null_mut(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err(format!(
                "DPAPI 用户作用域解密失败: {}",
                io::Error::last_os_error()
            ));
        }
        let bytes = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize);
            let vec = slice.to_vec();
            std::ptr::write_bytes(out_blob.pb_data, 0, out_blob.cb_data as usize);
            LocalFree(out_blob.pb_data as *mut c_void);
            vec
        };
        Ok(bytes)
    }

    /// 零暴露窗口原子写文件：
    /// 1. `CREATE_NEW` + `dwShareMode=0` + `FILE_FLAG_OPEN_REPARSE_POINT` 独占创建空临时文件；
    /// 2. 若提供 `protected_sddl`，先在空文件句柄上施加 Protected DACL；
    /// 3. 写入内容并 `FlushFileBuffers`；
    /// 4. 关闭句柄后单次 `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` 原子替换目标文件。
    pub fn atomic_write_protected(
        target: &Path,
        data: &[u8],
        protected_sddl: Option<&str>,
    ) -> Result<(), String> {
        let parent = target
            .parent()
            .ok_or_else(|| format!("目标路径缺少父目录: {:?}", target))?;
        fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败 {:?}: {e}", parent))?;

        let tmp_name = format!(
            "{}.tmp.{}.{}",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("p2p"),
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let tmp_path = parent.join(tmp_name);
        let wide_tmp = path_to_wide(&tmp_path);

        let desired_access = if protected_sddl.is_some() {
            GENERIC_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER
        } else {
            GENERIC_WRITE
        };

        let handle = unsafe {
            CreateFileW(
                wide_tmp.as_ptr(),
                desired_access,
                0,
                std::ptr::null_mut(),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || (handle as isize) == INVALID_HANDLE_VALUE {
            return Err(format!(
                "独占创建临时文件失败 {:?}: {}",
                tmp_path,
                io::Error::last_os_error()
            ));
        }

        let write_res = (|| -> Result<(), String> {
            if let Some(sddl) = protected_sddl {
                let wide_sddl = to_wide(sddl);
                let mut sd: *mut c_void = std::ptr::null_mut();
                let mut sd_size: u32 = 0;
                let conv = unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        wide_sddl.as_ptr(),
                        SDDL_REVISION_1,
                        &mut sd,
                        &mut sd_size,
                    )
                };
                if conv == 0 || sd.is_null() {
                    return Err(format!(
                        "解析受保护 SDDL 失败 ({sddl}): {}",
                        io::Error::last_os_error()
                    ));
                }

                let mut owner: *mut c_void = std::ptr::null_mut();
                let mut owner_def: i32 = 0;
                let mut dacl_present: i32 = 0;
                let mut dacl: *mut c_void = std::ptr::null_mut();
                let mut dacl_def: i32 = 0;

                let sec_res = unsafe {
                    let has_owner =
                        GetSecurityDescriptorOwner(sd, &mut owner, &mut owner_def) != 0
                            && !owner.is_null();
                    let has_dacl = GetSecurityDescriptorDacl(
                        sd,
                        &mut dacl_present,
                        &mut dacl,
                        &mut dacl_def,
                    ) != 0
                        && dacl_present != 0
                        && !dacl.is_null();
                    if !has_dacl {
                        LocalFree(sd);
                        return Err("SDDL 未包含有效 DACL".to_owned());
                    }
                    let mut flags =
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
                    let owner_ptr = if has_owner {
                        flags |= OWNER_SECURITY_INFORMATION;
                        owner
                    } else {
                        std::ptr::null_mut()
                    };
                    let status = SetSecurityInfo(
                        handle,
                        SE_FILE_OBJECT,
                        flags,
                        owner_ptr,
                        std::ptr::null_mut(),
                        dacl,
                        std::ptr::null_mut(),
                    );
                    LocalFree(sd);
                    status
                };
                if sec_res != ERROR_SUCCESS {
                    return Err(format!(
                        "对临时文件施加 Protected DACL 失败 (Win32 error={sec_res})"
                    ));
                }
            }

            let mut offset = 0usize;
            while offset < data.len() {
                let chunk = &data[offset..];
                let to_write = chunk.len().min(u32::MAX as usize) as u32;
                let mut written: u32 = 0;
                let ok = unsafe {
                    WriteFile(
                        handle,
                        chunk.as_ptr(),
                        to_write,
                        &mut written,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || written == 0 {
                    return Err(format!(
                        "写入临时文件失败 {:?}: {}",
                        tmp_path,
                        io::Error::last_os_error()
                    ));
                }
                offset += written as usize;
            }
            if unsafe { FlushFileBuffers(handle) } == 0 {
                return Err(format!(
                    "刷盘临时文件失败 {:?}: {}",
                    tmp_path,
                    io::Error::last_os_error()
                ));
            }
            Ok(())
        })();

        unsafe {
            CloseHandle(handle);
        }

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        let wide_target = path_to_wide(target);
        let moved = unsafe {
            MoveFileExW(
                wide_tmp.as_ptr(),
                wide_target.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            let err = io::Error::last_os_error();
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("原子替换 {:?} 失败: {}", target, err));
        }
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
mod win_dpapi_fs {
    use super::*;

    pub fn dpapi_protect_current_user(plaintext: &[u8]) -> Result<Vec<u8>, String> {
        Ok(plaintext.to_vec())
    }

    pub fn dpapi_unprotect_current_user(ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        Ok(ciphertext.to_vec())
    }

    pub fn atomic_write_protected(
        target: &Path,
        data: &[u8],
        _protected_sddl: Option<&str>,
    ) -> Result<(), String> {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建目录失败 {:?}: {e}", parent))?;
        }
        let tmp = target.with_extension("tmp");
        fs::write(&tmp, data).map_err(|e| format!("写入临时文件失败: {e}"))?;
        fs::rename(&tmp, target).map_err(|e| format!("原子替换失败: {e}"))?;
        Ok(())
    }
}

/// 读取脱敏档案列表；不存在时返回空默认值
pub fn load_profiles_store_from(config_dir: &Path) -> Result<P2pProfilesStore, String> {
    let path = profiles_meta_path(config_dir);
    match fs::read_to_string(&path) {
        Ok(raw) => {
            let trimmed = raw.trim_start_matches('\u{feff}');
            serde_json::from_str::<P2pProfilesStore>(trimmed)
                .map_err(|e| format!("解析 {:?} 失败: {e}", path))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(P2pProfilesStore::default()),
        Err(e) => Err(format!("读取 {:?} 失败: {e}", path)),
    }
}

/// 读取当前用户/服务作用域下的 DPAPI 加密密钥字典
pub fn load_secrets_map_from(config_dir: &Path) -> Result<HashMap<String, String>, String> {
    let path = secrets_dpapi_path(config_dir);
    let cipher = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(format!("读取加密密钥仓 {:?} 失败: {e}", path)),
    };
    if cipher.is_empty() {
        return Ok(HashMap::new());
    }
    let mut plain = win_dpapi_fs::dpapi_unprotect_current_user(&cipher)?;
    let parsed = serde_json::from_slice::<HashMap<String, String>>(&plain)
        .map_err(|e| format!("解析解密后的密钥仓内容失败: {e}"));
    // 立即清零本地堆栈中的明文副本
    for b in &mut plain {
        *b = 0;
    }
    parsed
}

/// 保存档案元数据与 DPAPI 加密密钥仓：
/// - `meta_first = false`（新增/更新/迁移）：先写密钥仓再写元数据（失败时旧元数据指向的旧密钥完整无损）；
/// - `meta_first = true`（删除档案）：先写元数据移除引用再裁剪密钥仓（失败时仅留无害孤立密文，绝不破坏现存档案）。
fn save_store_and_secrets_ordered(
    config_dir: &Path,
    store: &P2pProfilesStore,
    secrets: &HashMap<String, String>,
    service_system_only: bool,
    meta_first: bool,
) -> Result<(), String> {
    let meta_bytes =
        serde_json::to_vec_pretty(store).map_err(|e| format!("序列化档案元数据失败: {e}"))?;
    let mut secret_plain =
        serde_json::to_vec(secrets).map_err(|e| format!("序列化密钥字典失败: {e}"))?;
    let secret_cipher = win_dpapi_fs::dpapi_protect_current_user(&secret_plain);
    for b in &mut secret_plain {
        *b = 0;
    }
    let secret_cipher = secret_cipher?;

    let (meta_sddl, secret_sddl) = if service_system_only {
        (
            Some("D:P(A;;FA;;;SY)(A;;FA;;;BA)"),
            Some("D:P(A;;FA;;;SY)"),
        )
    } else {
        (None, None)
    };

    if meta_first {
        win_dpapi_fs::atomic_write_protected(
            &profiles_meta_path(config_dir),
            &meta_bytes,
            meta_sddl,
        )?;
        win_dpapi_fs::atomic_write_protected(
            &secrets_dpapi_path(config_dir),
            &secret_cipher,
            secret_sddl,
        )?;
    } else {
        win_dpapi_fs::atomic_write_protected(
            &secrets_dpapi_path(config_dir),
            &secret_cipher,
            secret_sddl,
        )?;
        win_dpapi_fs::atomic_write_protected(
            &profiles_meta_path(config_dir),
            &meta_bytes,
            meta_sddl,
        )?;
    }
    Ok(())
}

/// 保存档案元数据与 DPAPI 加密密钥仓（默认密钥先行，持事务锁）
pub fn save_store_and_secrets_to(
    config_dir: &Path,
    store: &P2pProfilesStore,
    secrets: &HashMap<String, String>,
    service_system_only: bool,
) -> Result<(), String> {
    let _tx = lock_config_store();
    save_store_and_secrets_ordered(config_dir, store, secrets, service_system_only, false)
}

/// 若检测到旧版明文 `config/p2p_config.json` 且尚未初始化新多档案仓库，则执行一次性加密迁移并安全销毁旧明文文件
pub fn migrate_legacy_plain_config_if_needed(
    config_dir: &Path,
    service_system_only: bool,
) -> Result<bool, String> {
    let _tx = lock_config_store();
    migrate_legacy_plain_config_locked(config_dir, service_system_only)
}

fn migrate_legacy_plain_config_locked(
    config_dir: &Path,
    service_system_only: bool,
) -> Result<bool, String> {
    let legacy_path = legacy_plain_config_path(config_dir);
    if !legacy_path.is_file() {
        return Ok(false);
    }
    // 防重解析点/符号链接跟随读取任意敏感文件
    if let Ok(meta) = fs::symlink_metadata(&legacy_path) {
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(format!("旧版配置文件 {:?} 包含重解析点，拒绝迁移", legacy_path));
            }
        }
        #[cfg(not(target_os = "windows"))]
        if meta.file_type().is_symlink() {
            return Err(format!("旧版配置文件 {:?} 为符号链接，拒绝迁移", legacy_path));
        }
    }
    let existing = load_profiles_store_from(config_dir)?;
    if !existing.profiles.is_empty() {
        return Ok(false);
    }

    let raw = fs::read_to_string(&legacy_path)
        .map_err(|e| format!("读取旧版配置文件 {:?} 失败: {e}", legacy_path))?;
    let trimmed = raw.trim_start_matches('\u{feff}');
    let val: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("解析旧版配置文件 {:?} 失败: {e}", legacy_path))?;

    let anchor_raw = val
        .get("anchor")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let net_name = val
        .get("network_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let net_secret = val
        .get("network_secret")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");

    if anchor_raw.is_empty() || net_name.is_empty() || net_secret.len() < MIN_SECRET_LEN {
        log::warn!(
            "检测到旧版 {:?} 但字段不完整，跳过自动迁移",
            legacy_path
        );
        return Ok(false);
    }

    let anchors: Vec<String> = anchor_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_owned())
        .collect();
    for a in &anchors {
        validate_anchor_uri(a)?;
    }

    let profile_id = "migrated-legacy".to_owned();
    let secret_slot = format!(
        "{}@{}",
        profile_id,
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    let migrated_egress = if val
        .get("bypass_tun_proxy")
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
    {
        EgressPolicy::BypassLocalProxyTun
    } else {
        EgressPolicy::SystemDefault
    };
    let profile = P2pProfile {
        id: profile_id.clone(),
        name: "已迁移的旧版配置（建议轮换密钥）".to_owned(),
        anchors,
        network_name: net_name.to_owned(),
        default_protocol: "udp".to_owned(),
        egress_policy: migrated_egress,
        physical_nic_name: None,
        routing_mode: RoutingSecurityMode::SmartHybrid,
        dataplane_tcp_buffer_kib: DEFAULT_DATAPLANE_TCP_BUFFER_KIB,
        enable_udp_fec: false,
        secret_configured: true,
        secret_fingerprint: secret_fingerprint(net_secret),
        secret_key: Some(secret_slot.clone()),
        legacy_migrated_warning: true,
    };

    let mut store = existing;
    store.enabled = true;
    store.active_profile_id = Some(profile_id.clone());
    store.profiles.push(profile);

    let mut secrets = load_secrets_map_from(config_dir)?;
    secrets.insert(secret_slot, net_secret.to_owned());

    save_store_and_secrets_ordered(config_dir, &store, &secrets, service_system_only, false)?;

    // 迁移成功后覆盖零字节再删除明文旧文件，消除历史明文残留
    if let Ok(meta) = fs::metadata(&legacy_path) {
        let zeros = vec![0u8; (meta.len() as usize).min(64 * 1024)];
        let _ = fs::write(&legacy_path, &zeros);
    }
    if let Err(err) = fs::remove_file(&legacy_path) {
        log::warn!(
            "旧版明文配置 {:?} 已加密迁移，但删除旧文件失败（请手工删除）: {}",
            legacy_path,
            err
        );
    } else {
        log::info!(
            "已将旧版明文 {:?} 加密迁移至 DPAPI 密钥仓并销毁明文文件，请在菜单中尽快轮换密钥",
            legacy_path
        );
    }
    Ok(true)
}

/// 新增或更新一个配置档案（若 `new_secret` 为空且档案已有密钥则保留原密钥）
pub fn upsert_profile_in(
    config_dir: &Path,
    req: P2pProfileUpsert,
    service_system_only: bool,
) -> Result<P2pProfilesStore, String> {
    upsert_profile_with_enabled_in(config_dir, req, None, service_system_only)
}

/// 原子更新配置档案及可选总使能开关（单次锁内读-改-写，彻底消除并发管理员覆写竞态）
pub fn upsert_profile_with_enabled_in(
    config_dir: &Path,
    req: P2pProfileUpsert,
    enabled: Option<bool>,
    service_system_only: bool,
) -> Result<P2pProfilesStore, String> {
    let _tx = lock_config_store();
    let mut store = load_profiles_store_from(config_dir)?;
    let mut secrets = load_secrets_map_from(config_dir)?;

    let target_id = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_owned())
        .unwrap_or_else(|| format!("p-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));

    let prev_profile = store.profiles.iter().find(|p| p.id == target_id).cloned();
    let prev_secret_key = prev_profile
        .as_ref()
        .map(|p| p.effective_secret_key().to_owned())
        .unwrap_or_else(|| target_id.clone());

    let existing_has_secret = secrets
        .get(&prev_secret_key)
        .or_else(|| secrets.get(&target_id))
        .map(|s| s.len() >= MIN_SECRET_LEN)
        .unwrap_or(false);

    validate_upsert(&req, existing_has_secret)?;

    let anchors: Result<Vec<String>, String> = req
        .anchors
        .iter()
        .map(|a| validate_anchor_uri(a))
        .collect();
    let anchors = anchors?;
    let default_protocol = normalize_protocol(&req.default_protocol)?;
    let tcp_kib = req
        .dataplane_tcp_buffer_kib
        .clamp(MIN_DATAPLANE_TCP_BUFFER_KIB, MAX_DATAPLANE_TCP_BUFFER_KIB);

    let incoming_secret = req.new_secret.as_deref().map(str::trim).unwrap_or("");
    let (active_secret_key, fp, clear_legacy_warn, rotated_secret) = if !incoming_secret.is_empty()
    {
        // 轮换或新增密钥时写入全新版本化槽位而不覆盖旧槽位，确保后续元数据落盘失败时旧档案仍指向完整旧密钥
        let versioned_key = format!(
            "{}@{}",
            target_id,
            &uuid::Uuid::new_v4().simple().to_string()[..12]
        );
        secrets.insert(versioned_key.clone(), incoming_secret.to_owned());
        (versioned_key, secret_fingerprint(incoming_secret), true, true)
    } else {
        let (retained_key, existing_secret) = if let Some(s) = secrets.get(&prev_secret_key) {
            (prev_secret_key.clone(), s)
        } else if let Some(s) = secrets.get(&target_id) {
            (target_id.clone(), s)
        } else {
            return Err("缺少既有密钥".to_owned());
        };
        (retained_key, secret_fingerprint(existing_secret), false, false)
    };

    let prev_legacy_warn = prev_profile
        .as_ref()
        .map(|p| p.legacy_migrated_warning)
        .unwrap_or(false);

    let new_profile = P2pProfile {
        id: target_id.clone(),
        name: req.name.trim().to_owned(),
        anchors,
        network_name: req.network_name.trim().to_owned(),
        default_protocol,
        egress_policy: req.egress_policy,
        physical_nic_name: req
            .physical_nic_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_owned()),
        routing_mode: req.routing_mode,
        dataplane_tcp_buffer_kib: tcp_kib,
        enable_udp_fec: req.enable_udp_fec,
        secret_configured: true,
        secret_fingerprint: fp,
        secret_key: Some(active_secret_key.clone()),
        legacy_migrated_warning: if clear_legacy_warn {
            false
        } else {
            prev_legacy_warn
        },
    };

    if let Some(slot) = store.profiles.iter_mut().find(|p| p.id == target_id) {
        *slot = new_profile;
    } else {
        store.profiles.push(new_profile);
    }

    if let Some(en) = enabled {
        store.enabled = en;
    }
    if req.set_active || store.active_profile_id.is_none() {
        store.active_profile_id = Some(target_id);
    }

    // 事务提交：先写包含新版本槽位（且保留旧槽位）的密文仓，再原子提交指向新槽位的元数据
    save_store_and_secrets_ordered(config_dir, &store, &secrets, service_system_only, false)?;

    // 元数据已原子切换成功后，再尽力清理不再被任何档案引用的历史密钥版本（GC 失败不影响已提交事务一致性）
    if rotated_secret {
        let referenced: std::collections::HashSet<&str> = store
            .profiles
            .iter()
            .map(|p| p.effective_secret_key())
            .collect();
        let before_gc = secrets.len();
        secrets.retain(|k, _| referenced.contains(k.as_str()));
        if secrets.len() != before_gc {
            if let Err(err) =
                save_store_and_secrets_ordered(config_dir, &store, &secrets, service_system_only, true)
            {
                log::warn!("已提交新版本密钥，但清理历史密钥槽位失败（下次更新将自动回收）: {}", err);
            }
        }
    }
    Ok(store)
}

/// 删除指定配置档案并同步清除其对应加密密钥（元数据先行原子提交，防止删密失败破坏现存档案）
pub fn delete_profile_in(
    config_dir: &Path,
    profile_id: &str,
    service_system_only: bool,
) -> Result<P2pProfilesStore, String> {
    let _tx = lock_config_store();
    let mut store = load_profiles_store_from(config_dir)?;
    let mut secrets = load_secrets_map_from(config_dir)?;
    let removed_secret_key = store
        .profiles
        .iter()
        .find(|p| p.id == profile_id)
        .map(|p| p.effective_secret_key().to_owned());
    let before = store.profiles.len();
    store.profiles.retain(|p| p.id != profile_id);
    if store.profiles.len() == before {
        return Err(format!("未找到要删除的配置档案: {}", profile_id));
    }
    if let Some(ref sk) = removed_secret_key {
        secrets.remove(sk);
    }
    secrets.remove(profile_id);
    if store.active_profile_id.as_deref() == Some(profile_id) {
        store.active_profile_id = store.profiles.first().map(|p| p.id.clone());
    }
    save_store_and_secrets_ordered(config_dir, &store, &secrets, service_system_only, true)?;
    Ok(store)
}

/// 切换当前激活档案或开关总使能状态
pub fn set_active_and_enabled_in(
    config_dir: &Path,
    enabled: Option<bool>,
    active_profile_id: Option<Option<String>>,
    service_system_only: bool,
) -> Result<P2pProfilesStore, String> {
    let _tx = lock_config_store();
    let mut store = load_profiles_store_from(config_dir)?;
    let secrets = load_secrets_map_from(config_dir)?;
    if let Some(en) = enabled {
        store.enabled = en;
    }
    if let Some(next_id) = active_profile_id {
        if let Some(ref id) = next_id {
            if !store.profiles.iter().any(|p| p.id == *id) {
                return Err(format!("指定的激活配置档案不存在: {}", id));
            }
        }
        store.active_profile_id = next_id;
    }
    save_store_and_secrets_ordered(config_dir, &store, &secrets, service_system_only, true)?;
    Ok(store)
}

/// 解析当前用于启动引擎的生效配置（持事务锁原子读取并自动尝试一次旧版明文迁移）
pub fn resolve_active_runtime_config(
    config_dir: &Path,
    local_id: &str,
    service_system_only: bool,
) -> Result<Option<ResolvedRuntimeP2pConfig>, String> {
    let _tx = lock_config_store();
    if let Err(err) = migrate_legacy_plain_config_locked(config_dir, service_system_only) {
        log::warn!("自动迁移旧版 P2P 配置失败: {}", err);
    }
    let store = load_profiles_store_from(config_dir)?;
    if !store.enabled {
        return Ok(None);
    }
    let Some(active_id) = store.active_profile_id.as_deref() else {
        return Ok(None);
    };
    let Some(profile) = store.profiles.iter().find(|p| p.id == active_id).cloned() else {
        return Ok(None);
    };
    let secrets = load_secrets_map_from(config_dir)?;
    let secret_slot = profile.effective_secret_key();
    let Some(secret) = secrets.get(secret_slot).or_else(|| secrets.get(&profile.id)) else {
        return Err(format!(
            "当前激活档案 '{}' ({}) 缺少对应的加密密钥，请重新配置密钥",
            profile.name, profile.id
        ));
    };
    if secret.len() < MIN_SECRET_LEN {
        return Err(format!(
            "当前激活档案 '{}' 密钥长度不足 {} 位",
            profile.name, MIN_SECRET_LEN
        ));
    }
    let fp = compute_runtime_fingerprint(local_id, &profile, secret);
    Ok(Some(ResolvedRuntimeP2pConfig {
        profile,
        network_secret: secret.clone(),
        fingerprint: fp,
    }))
}

/// 导出脱敏配置 JSON（严格不含任何明文或密文密钥）
pub fn export_redacted_store_json(store: &P2pProfilesStore) -> Result<String, String> {
    serde_json::to_string_pretty(store).map_err(|e| format!("导出脱敏配置失败: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rd_p2p_cfg_test_{}_{}_{}",
            tag,
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn strip_forbidden_option_keys_removes_p2p_secret() {
        let mut map = HashMap::new();
        map.insert("p2p-network-secret".to_owned(), "super-secret-value-123".to_owned());
        map.insert("custom-rendezvous-server".to_owned(), "1.2.3.4".to_owned());
        strip_forbidden_p2p_option_keys(&mut map);
        assert!(!map.contains_key("p2p-network-secret"));
        assert_eq!(
            map.get("custom-rendezvous-server").map(String::as_str),
            Some("1.2.3.4")
        );
    }

    #[test]
    fn validate_anchor_uri_accepts_multi_protocol_and_rejects_bad_input() {
        assert!(validate_anchor_uri("tcp://1.2.3.4:21119").is_ok());
        assert!(validate_anchor_uri("udp://anchor.example.com:21119").is_ok());
        assert!(validate_anchor_uri("wss://p2p.example.com:443/et").is_ok());
        assert!(validate_anchor_uri("tcp://[2001:db8::1]:21119").is_ok());
        assert!(validate_anchor_uri("http://1.2.3.4:21119").is_err());
        assert!(validate_anchor_uri("tcp://1.2.3.4").is_err());
        assert!(validate_anchor_uri("tcp://1.2.3.4:21119\nmalicious").is_err());
    }

    #[test]
    fn dpapi_profile_roundtrip_redacts_exports_and_preserves_secret_on_edit() {
        let dir = temp_test_dir("roundtrip");
        let secret_a = "0123456789abcdef0123456789abcdef";

        let store = upsert_profile_in(
            &dir,
            P2pProfileUpsert {
                id: Some("home".to_owned()),
                name: "家用节点".to_owned(),
                anchors: vec!["tcp://198.51.100.10:21119".to_owned()],
                network_name: "my-home-net".to_owned(),
                default_protocol: "udp".to_owned(),
                egress_policy: EgressPolicy::SystemDefault,
                physical_nic_name: None,
                routing_mode: RoutingSecurityMode::SmartHybrid,
                dataplane_tcp_buffer_kib: 1024,
                enable_udp_fec: false,
                new_secret: Some(secret_a.to_owned()),
                set_active: true,
            },
            false,
        )
        .expect("创建档案应成功");

        assert_eq!(store.profiles.len(), 1);
        assert_eq!(store.active_profile_id.as_deref(), Some("home"));
        assert!(store.profiles[0].secret_configured);
        assert_eq!(
            store.profiles[0].secret_fingerprint,
            secret_fingerprint(secret_a)
        );

        // 脱敏导出和元数据文件绝不可包含明文密钥
        let exported = export_redacted_store_json(&store).unwrap();
        assert!(!exported.contains(secret_a));
        let meta_raw = fs::read_to_string(profiles_meta_path(&dir)).unwrap();
        assert!(!meta_raw.contains(secret_a));

        // 编辑非密钥字段且不填 new_secret 时，应保留原密钥
        upsert_profile_in(
            &dir,
            P2pProfileUpsert {
                id: Some("home".to_owned()),
                name: "家用节点-切换出口".to_owned(),
                anchors: vec!["wss://anchor.example.com:443".to_owned()],
                network_name: "my-home-net".to_owned(),
                default_protocol: "wss".to_owned(),
                egress_policy: EgressPolicy::BypassLocalProxyTun,
                physical_nic_name: None,
                routing_mode: RoutingSecurityMode::StrictOverlay,
                dataplane_tcp_buffer_kib: 2048,
                enable_udp_fec: false,
                new_secret: None,
                set_active: true,
            },
            false,
        )
        .expect("更新档案应保留原密钥");

        let resolved = resolve_active_runtime_config(&dir, "100000001", false)
            .unwrap()
            .expect("应成功解析生效配置");
        assert_eq!(resolved.network_secret, secret_a);
        assert_eq!(resolved.profile.dataplane_tcp_buffer_kib, 2048);
        assert_eq!(resolved.profile.routing_mode, RoutingSecurityMode::StrictOverlay);
        assert!(format!("{:?}", resolved).contains("<REDACTED>"));
        assert!(!format!("{:?}", resolved).contains(secret_a));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_plain_config_migrates_once_and_deletes_plaintext_file() {
        let dir = temp_test_dir("legacy");
        let legacy_secret = "legacy-secret-must-be-migrated-1234";
        let legacy_json = serde_json::json!({
            "anchor": "tcp://198.51.100.20:21119",
            "network_name": "legacy-net",
            "network_secret": legacy_secret
        });
        fs::write(legacy_plain_config_path(&dir), legacy_json.to_string()).unwrap();

        let resolved = resolve_active_runtime_config(&dir, "100000002", false)
            .unwrap()
            .expect("应自动完成旧版配置迁移");
        assert_eq!(resolved.network_secret, legacy_secret);
        assert!(resolved.profile.legacy_migrated_warning);
        assert!(
            !legacy_plain_config_path(&dir).exists(),
            "迁移成功后旧明文文件必须被销毁"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
