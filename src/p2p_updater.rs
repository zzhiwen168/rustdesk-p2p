// 文件功能：RustDesk P2P 增强版应用内无痛自更新引擎（支持 GitHub Releases 与自定义国内镜像源、
// 语义化 P2P 版本比较、Ed25519 离线签名 + SHA-256 双重校验、独立独名 RustDeskP2PUpdater.exe、
// Win32 Job Object 有界超时、SCM + 管道真健康探测、防远程失联自动回滚看门狗，以及便携版纯 Rust
// zstd+ustar 单解析器安全更新）。

#![allow(dead_code)]

use crate::p2p_bridge;
use crate::p2p_config;
use hbb_common::{
    base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _},
    log,
    sodiumoxide::{
        self,
        crypto::sign::{verify_detached, PublicKey, Signature},
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering as CmpOrdering,
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

/// 当前编译期增强版语义版本号（CI 可通过 RUSTDESK_P2P_RELEASE_VERSION 注入）
pub const CURRENT_P2P_VERSION: &str = match option_env!("RUSTDESK_P2P_RELEASE_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => "1.5.3-p2p.6",
};

/// 当前编译期内置的 32 字节 Ed25519 离线更新验签公钥（64 位 hex，由 CI 仓库变量注入）
pub const EMBEDDED_UPDATE_PUBKEY_HEX: &str = match option_env!("RUSTDESK_P2P_UPDATE_PUBKEY_HEX") {
    Some(v) => v,
    None => "",
};

/// 默认官方 GitHub 仓库
pub const DEFAULT_GITHUB_REPO: &str = "zzhiwen168/rustdesk-p2p";
/// 默认官方 GitHub Releases 最新版本 API
pub const DEFAULT_GITHUB_LATEST_API: &str =
    "https://api.github.com/repos/zzhiwen168/rustdesk-p2p/releases/latest";
/// 默认官方 Releases 网页地址
pub const DEFAULT_GITHUB_RELEASES_PAGE: &str =
    "https://github.com/zzhiwen168/rustdesk-p2p/releases/latest";

/// Ed25519 清单签名域隔离前缀（防止跨协议签名重放）
pub const P2P_UPDATE_SIGNATURE_CONTEXT: &[u8] = b"RustDesk-P2P-Update-Manifest-v1\n";

/// 下载单包硬上限（150 MiB）
const MAX_DOWNLOAD_BYTES: u64 = 150 * 1024 * 1024;
/// 清单/签名文本硬上限（512 KiB）
const MAX_METADATA_BYTES: u64 = 512 * 1024;
/// 便携版解包最大文件数与解压总字节上限（防 Zip/Tar Bomb）
const MAX_EXTRACT_FILES: usize = 500;
const MAX_EXTRACT_SINGLE_FILE_BYTES: u64 = 120 * 1024 * 1024;
const MAX_EXTRACT_TOTAL_BYTES: u64 = 300 * 1024 * 1024;
/// 静默安装超时时间（180 秒）
const INSTALLER_TIMEOUT_SECS: u64 = 180;
/// 安装后健康验证总超时（30 秒）与持续稳定运行观察窗口（5 秒）
const POST_INSTALL_HEALTH_TIMEOUT_SECS: u64 = 30;
const POST_INSTALL_STABLE_SECS: u64 = 5;
/// 空闲自动升级所需的连续无远控会话时长（60 秒）
const IDLE_AUTO_UPDATE_REQUIRED_SECS: u64 = 60;
/// 独立更新助手可执行文件名（刻意区别于 RustDesk.exe，避免被 Inno CloseApplications 误杀）
const UPDATER_EXE_NAME: &str = "RustDeskP2PUpdater.exe";
const UPDATE_CONFIG_FILE: &str = "p2p_update_config.json";
const UPDATE_RESULT_FILE: &str = "update_result.json";

/// 增强版语义化版本号解析结构（纯数字比较，支持 `v1.5.3-p2p.10 > v1.5.3-p2p.9`）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub p2p_rev: u32,
}

impl P2pVersion {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        let s = s.strip_prefix('v').or_else(|| s.strip_prefix('V')).unwrap_or(s);
        if s.is_empty() {
            return None;
        }
        let (base, rev_part) = match s.split_once("-p2p.") {
            Some((b, r)) => (b, Some(r)),
            None => (s, None),
        };
        let parts: Vec<&str> = base.split('.').collect();
        if parts.len() != 3 {
            return None;
        }
        let major = parts[0].parse::<u32>().ok()?;
        let minor = parts[1].parse::<u32>().ok()?;
        let patch = parts[2].parse::<u32>().ok()?;
        let p2p_rev = match rev_part {
            Some(r) => {
                if r.is_empty() || !r.chars().all(|c| c.is_ascii_digit()) {
                    return None;
                }
                r.parse::<u32>().ok()?
            }
            None => 0,
        };
        Some(Self {
            major,
            minor,
            patch,
            p2p_rev,
        })
    }

    pub fn current() -> Self {
        Self::parse(CURRENT_P2P_VERSION).unwrap_or(Self {
            major: 1,
            minor: 5,
            patch: 3,
            p2p_rev: 6,
        })
    }
}

impl Ord for P2pVersion {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        (self.major, self.minor, self.patch, self.p2p_rev).cmp(&(
            other.major,
            other.minor,
            other.patch,
            other.p2p_rev,
        ))
    }
}

impl PartialOrd for P2pVersion {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

/// 持久化于受保护 `config/p2p_update_config.json` 的更新策略配置
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct P2pUpdateConfig {
    #[serde(default = "default_true")]
    pub auto_check_enabled: bool,
    #[serde(default)]
    pub auto_install_on_idle: bool,
    /// 可选自定义国内镜像/加速基础 URL（仅允许 https://，且必须启用内置 Ed25519 公钥验签方可用于下载安装）
    #[serde(default)]
    pub custom_mirror_base_url: Option<String>,
    /// 曾触发回滚或安装失败的版本号，防止空闲守护死循环重复升级
    #[serde(default)]
    pub failed_versions: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl Default for P2pUpdateConfig {
    fn default() -> Self {
        Self {
            auto_check_enabled: true,
            auto_install_on_idle: false,
            custom_mirror_base_url: None,
            failed_versions: Vec::new(),
        }
    }
}

/// 前端提交的更新配置修改载荷
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pUpdateSettingsInput {
    pub auto_check_enabled: bool,
    pub auto_install_on_idle: bool,
    #[serde(default)]
    pub custom_mirror_base_url: Option<String>,
}

/// 发布清单中的单个安装包条目
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePackageEntry {
    pub filename: String,
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
}

/// 随 GitHub Release / 自定义镜像发布的标准 `update-manifest.json`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pUpdateManifest {
    pub schema_version: u32,
    pub app: String,
    pub version: String,
    pub arch: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub setup: Option<UpdatePackageEntry>,
    #[serde(default)]
    pub portable_tar_zst: Option<UpdatePackageEntry>,
    #[serde(default)]
    pub portable_zip: Option<UpdatePackageEntry>,
}

/// 独立更新助手落盘的事务结果记录（供新版或回滚后的服务向 UI 展示）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateTxResult {
    pub status: String, // "succeeded" | "rolled_back" | "pending_reboot" | "failed"
    pub target_version: String,
    pub message: String,
    pub timestamp: String,
}

/// 内存态实时更新面板快照（序列化返回给 Flutter 首页横幅与设置关于页）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pUpdateStateSnapshot {
    pub current_version: String,
    pub mode: String, // "service_installed" | "portable"
    pub ed25519_pubkey_configured: bool,
    pub auto_check_enabled: bool,
    pub auto_install_on_idle: bool,
    pub custom_mirror_base_url: Option<String>,
    /// 状态机：`idle` | `checking` | `up_to_date` | `update_available` | `downloading` | `ready_to_install` | `applying` | `error`
    pub stage: String,
    pub latest_version: Option<String>,
    pub release_notes: String,
    pub release_page_url: String,
    pub package_filename: Option<String>,
    pub package_url: Option<String>,
    pub package_sha256: Option<String>,
    pub package_size: u64,
    pub downloaded_bytes: u64,
    pub download_percent: u8,
    pub signature_verified: bool,
    /// 是否允许由 `LocalSystem` 服务直接无弹窗静默升级（严格要求 `signature_verified == true`）
    pub can_silent_install: bool,
    /// 已通过校验并落盘等待安装的文件路径
    pub staged_file_path: Option<String>,
    pub staged_dir: Option<String>,
    pub last_check_time: Option<String>,
    pub last_error: Option<String>,
    pub last_tx_result: Option<UpdateTxResult>,
    pub active_remote_sessions: usize,
    pub failed_versions: Vec<String>,
}

impl P2pUpdateStateSnapshot {
    fn new_initial() -> Self {
        let cfg = load_update_config().unwrap_or_default();
        let last_tx = read_last_tx_result();
        Self {
            current_version: CURRENT_P2P_VERSION.to_owned(),
            mode: if p2p_bridge::is_service_owner_mode() || p2p_bridge::is_service_managed_gui_mode()
            {
                "service_installed".to_owned()
            } else {
                "portable".to_owned()
            },
            ed25519_pubkey_configured: embedded_ed25519_pubkey().is_some(),
            auto_check_enabled: cfg.auto_check_enabled,
            auto_install_on_idle: cfg.auto_install_on_idle,
            custom_mirror_base_url: cfg.custom_mirror_base_url,
            stage: "idle".to_owned(),
            latest_version: None,
            release_notes: String::new(),
            release_page_url: DEFAULT_GITHUB_RELEASES_PAGE.to_owned(),
            package_filename: None,
            package_url: None,
            package_sha256: None,
            package_size: 0,
            downloaded_bytes: 0,
            download_percent: 0,
            signature_verified: false,
            can_silent_install: false,
            staged_file_path: None,
            staged_dir: None,
            last_check_time: None,
            last_error: None,
            last_tx_result: last_tx,
            active_remote_sessions: 0,
            failed_versions: cfg.failed_versions,
        }
    }
}

static UPDATE_CONFIG_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static UPDATE_STATE: OnceLock<Mutex<P2pUpdateStateSnapshot>> = OnceLock::new();
static UPDATE_OP_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static WATCHER_STARTED: AtomicBool = AtomicBool::new(false);

fn state_lock() -> &'static Mutex<P2pUpdateStateSnapshot> {
    UPDATE_STATE.get_or_init(|| Mutex::new(P2pUpdateStateSnapshot::new_initial()))
}

fn init_sodium() -> Result<(), String> {
    static INIT: OnceLock<Result<(), String>> = OnceLock::new();
    INIT.get_or_init(|| {
        sodiumoxide::init().map_err(|_| "初始化 sodiumoxide 加密库失败".to_owned())
    })
    .clone()
}

/// 解析编译期内置的 32 字节 Ed25519 公钥（未配置或非法长度返回 None）
pub fn embedded_ed25519_pubkey() -> Option<[u8; 32]> {
    parse_ed25519_pubkey_hex(EMBEDDED_UPDATE_PUBKEY_HEX).ok()
}

pub fn parse_ed25519_pubkey_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let trimmed = hex_str.trim();
    if trimmed.is_empty() {
        return Err("未内置 Ed25519 更新验签公钥".to_owned());
    }
    let bytes = hex::decode(trimmed).map_err(|e| format!("Ed25519 公钥 hex 无效: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("Ed25519 公钥长度必须为 32 字节，实际 {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// 使用独立域隔离上下文验证 `update-manifest.json` 原始字节的 Ed25519 签名（支持 64 字节 hex 或 base64）
pub fn verify_manifest_ed25519(
    manifest_bytes: &[u8],
    sig_text: &str,
    pubkey_bytes: &[u8; 32],
) -> Result<(), String> {
    init_sodium()?;
    let trimmed = sig_text.trim();
    if trimmed.is_empty() {
        return Err("缺少 Ed25519 签名内容".to_owned());
    }
    let raw_sig = if trimmed.len() == 128 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(trimmed).map_err(|e| format!("签名 hex 解码失败: {e}"))?
    } else {
        BASE64_STD
            .decode(trimmed)
            .map_err(|e| format!("签名 base64 解码失败: {e}"))?
    };
    if raw_sig.len() != 64 {
        return Err(format!("Ed25519 签名长度必须为 64 字节，实际 {}", raw_sig.len()));
    }
    let sig = Signature::from_bytes(&raw_sig).map_err(|_| "无效的 Ed25519 签名字节".to_owned())?;
    let mut msg = Vec::with_capacity(P2P_UPDATE_SIGNATURE_CONTEXT.len() + manifest_bytes.len());
    msg.extend_from_slice(P2P_UPDATE_SIGNATURE_CONTEXT);
    msg.extend_from_slice(manifest_bytes);
    if !verify_detached(&sig, &msg, &PublicKey(*pubkey_bytes)) {
        return Err("Ed25519 更新清单签名校验失败（清单可能被篡改或密钥不匹配）".to_owned());
    }
    Ok(())
}

/// 校验自定义镜像基础 URL（强制 https://、禁凭证、禁查询串、禁私网/回环地址防 SSRF）
pub fn validate_custom_mirror_url(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 256 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("自定义镜像 URL 包含非法控制字符或超长".to_owned());
    }
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("自定义镜像 URL 格式无效: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("自定义镜像源必须使用 HTTPS 协议".to_owned());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("自定义镜像 URL 不允许内嵌用户名或密码".to_owned());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("自定义镜像基础 URL 不允许包含查询参数或锚点".to_owned());
    }
    let Some(host) = parsed.host_str() else {
        return Err("自定义镜像 URL 缺少主机名".to_owned());
    };
    let lower_host = host.to_ascii_lowercase();
    if lower_host == "localhost" || lower_host.ends_with(".local") || lower_host.ends_with(".internal") {
        return Err("自定义镜像源禁止指向本机或内网域名".to_owned());
    }
    if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
        let forbidden = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || ((v6.segments()[0] & 0xfe00) == 0xfc00)
                    || ((v6.segments()[0] & 0xffc0) == 0xfe80)
            }
        };
        if forbidden {
            return Err("自定义镜像源禁止指向本机、回环或局域网私有 IP".to_owned());
        }
    }
    let normalized = trimmed.trim_end_matches('/').to_owned();
    Ok(Some(normalized))
}

fn is_official_github_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "github.com"
        || h == "api.github.com"
        || h == "objects.githubusercontent.com"
        || h == "release-assets.githubusercontent.com"
        || h == "raw.githubusercontent.com"
        || h == "codeload.github.com"
}

fn build_safe_http_client(allowed_extra_host: Option<String>, timeout_secs: u64) -> Result<reqwest::blocking::Client, String> {
    let extra = allowed_extra_host.map(|s| s.to_ascii_lowercase());
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("HTTPS 重定向次数超过上限 (5)");
        }
        let (is_https, lower_host) = {
            let u = attempt.url();
            (
                u.scheme() == "https",
                u.host_str().map(|h| h.to_ascii_lowercase()),
            )
        };
        if !is_https {
            return attempt.error("禁止更新下载重定向至非 HTTPS 地址");
        }
        let Some(lower) = lower_host else {
            return attempt.error("重定向目标缺少主机名");
        };
        let ok = is_official_github_host(&lower)
            || extra.as_deref().map(|e| e == lower).unwrap_or(false);
        if !ok {
            return attempt.error(format!("重定向目标主机不在允许白名单内: {}", lower));
        }
        attempt.follow()
    });
    reqwest::blocking::Client::builder()
        .user_agent(format!("RustDesk-P2P-Updater/{}", CURRENT_P2P_VERSION))
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(policy)
        .build()
        .map_err(|e| format!("初始化安全 HTTP 客户端失败: {e}"))
}

fn read_limited_bytes<R: Read>(mut reader: R, max_bytes: u64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("读取响应流失败: {e}"))?;
        if n == 0 {
            break;
        }
        if (out.len() as u64).saturating_add(n as u64) > max_bytes {
            return Err(format!("响应内容超过大小上限 ({} 字节)", max_bytes));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// 从 `SHA256SUMS.txt` 文本中解析目标文件的 64 位 SHA-256 哈希
pub fn parse_sha256sums_for_file(text: &str, filename: &str) -> Option<String> {
    let target = filename.trim();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(name_raw) = parts.next() else {
            continue;
        };
        let name = name_raw.trim_start_matches('*').trim_start_matches("./");
        if name.eq_ignore_ascii_case(target)
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn validate_safe_filename(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains(':')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(format!("非法更新包文件名: {}", name));
    }
    Ok(trimmed.to_owned())
}

fn installed_updater_root_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        return base.join("RustDesk-P2P-Updater");
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::temp_dir().join("RustDesk-P2P-Updater")
    }
}

fn updater_work_root_dir() -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    {
        if p2p_bridge::is_service_owner_mode() || p2p_bridge::is_service_managed_gui_mode() {
            // 置于 {app} 安装目录树之外的受保护目录，避免与 Inno LockTreeByHandle 及文件锁冲突
            return Ok(installed_updater_root_dir());
        }
    }
    let exe = std::env::current_exe().map_err(|e| format!("获取当前程序路径失败: {e}"))?;
    let parent = exe
        .parent()
        .ok_or_else(|| "无法确定程序所在目录".to_owned())?;
    Ok(parent.join("updates"))
}

fn update_config_path_in(config_dir: &Path) -> PathBuf {
    config_dir.join(UPDATE_CONFIG_FILE)
}

fn update_config_path() -> Result<PathBuf, String> {
    Ok(update_config_path_in(&p2p_config::p2p_config_dir()?))
}

fn update_result_path_in(work_root: &Path) -> PathBuf {
    work_root.join(UPDATE_RESULT_FILE)
}

fn update_result_path() -> Option<PathBuf> {
    updater_work_root_dir()
        .ok()
        .map(|d| update_result_path_in(&d))
}

fn read_last_tx_result() -> Option<UpdateTxResult> {
    let path = update_result_path()?;
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<UpdateTxResult>(&raw).ok()
}

fn write_tx_result_in(work_root: &Path, result: &UpdateTxResult, protected_system: bool) {
    let path = update_result_path_in(work_root);
    if let Ok(bytes) = serde_json::to_vec_pretty(result) {
        if protected_system {
            let _ = ensure_dir_admin_write_user_read(work_root);
        }
        let _ = write_protected_bytes_with_mode(&path, &bytes, protected_system, true);
    }
}

/// 读取指定配置目录中的更新策略配置
pub fn load_update_config_in(config_dir: &Path) -> Result<P2pUpdateConfig, String> {
    let _g = UPDATE_CONFIG_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let path = update_config_path_in(config_dir);
    match fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str::<P2pUpdateConfig>(raw.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("解析更新配置 {:?} 失败: {e}", path)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(P2pUpdateConfig::default()),
        Err(e) => Err(format!("读取更新配置 {:?} 失败: {e}", path)),
    }
}

/// 读取更新策略配置
pub fn load_update_config() -> Result<P2pUpdateConfig, String> {
    load_update_config_in(&p2p_config::p2p_config_dir()?)
}

/// 原子保存更新策略配置至指定配置目录（安装版施加仅 SYSTEM+Administrators Protected DACL）
pub fn save_update_config_in(
    config_dir: &Path,
    cfg: &P2pUpdateConfig,
    service_system_only: bool,
) -> Result<(), String> {
    let _g = UPDATE_CONFIG_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let path = update_config_path_in(config_dir);
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| format!("序列化更新配置失败: {e}"))?;
    write_protected_bytes(&path, &bytes, service_system_only)?;
    if let Ok(mut st) = state_lock().lock() {
        st.auto_check_enabled = cfg.auto_check_enabled;
        st.auto_install_on_idle = cfg.auto_install_on_idle;
        st.custom_mirror_base_url = cfg.custom_mirror_base_url.clone();
        st.failed_versions = cfg.failed_versions.clone();
    }
    Ok(())
}

/// 原子保存更新策略配置（安装版施加仅 SYSTEM+Administrators Protected DACL）
pub fn save_update_config(cfg: &P2pUpdateConfig, service_system_only: bool) -> Result<(), String> {
    save_update_config_in(&p2p_config::p2p_config_dir()?, cfg, service_system_only)
}

/// 校验并更新设置项（供受控 Admin Pipe 或便携版直接调用）
pub fn apply_update_settings(
    input: P2pUpdateSettingsInput,
    service_system_only: bool,
) -> Result<P2pUpdateStateSnapshot, String> {
    let normalized_mirror = match input.custom_mirror_base_url.as_deref() {
        Some(raw) => validate_custom_mirror_url(raw)?,
        None => None,
    };
    if normalized_mirror.is_some() && embedded_ed25519_pubkey().is_none() {
        return Err(
            "安全门禁：当前构建尚未内置 Ed25519 验签公钥，禁止启用自定义镜像源；请先在仓库配置 UPDATE_ED25519_PUBLIC_KEY 重新构建。"
                .to_owned(),
        );
    }
    if input.auto_install_on_idle && embedded_ed25519_pubkey().is_none() {
        return Err(
            "安全门禁：空闲自动静默升级必须依赖内置 Ed25519 签名验证，当前构建尚未配置公钥。"
                .to_owned(),
        );
    }
    let mut cfg = load_update_config().unwrap_or_default();
    cfg.auto_check_enabled = input.auto_check_enabled;
    cfg.auto_install_on_idle = input.auto_install_on_idle;
    cfg.custom_mirror_base_url = normalized_mirror;
    save_update_config(&cfg, service_system_only)?;
    Ok(get_local_update_state_snapshot())
}

fn record_failed_version_in(config_dir: &Path, version: &str, service_system_only: bool) {
    if let Ok(mut cfg) = load_update_config_in(config_dir) {
        if !cfg.failed_versions.iter().any(|v| v == version) {
            cfg.failed_versions.push(version.to_owned());
            if cfg.failed_versions.len() > 20 {
                let drop_n = cfg.failed_versions.len() - 20;
                cfg.failed_versions.drain(0..drop_n);
            }
            let _ = save_update_config_in(config_dir, &cfg, service_system_only);
        }
    }
}

/// 读取当前本进程更新状态快照（同时刷新最新事务结果与活跃会话数）
pub fn get_local_update_state_snapshot() -> P2pUpdateStateSnapshot {
    let active_in = crate::server::Connection::alive_conns().len();
    let active_out = crate::p2p_ipc::active_p2p_tunnels();
    let tx_res = read_last_tx_result();
    let cfg = load_update_config().ok();
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.active_remote_sessions = active_in.saturating_add(active_out);
    guard.last_tx_result = tx_res;
    if let Some(c) = cfg {
        guard.auto_check_enabled = c.auto_check_enabled;
        guard.auto_install_on_idle = c.auto_install_on_idle;
        guard.custom_mirror_base_url = c.custom_mirror_base_url;
        guard.failed_versions = c.failed_versions;
    }
    guard.clone()
}

pub fn get_local_update_state_json() -> String {
    serde_json::to_string(&get_local_update_state_snapshot()).unwrap_or_else(|_| "{}".to_owned())
}

struct CheckMetadataOutcome {
    manifest_raw: Option<Vec<u8>>,
    sig_raw: Option<String>,
    version: String,
    notes: String,
    release_page_url: String,
    package: UpdatePackageEntry,
    signature_verified: bool,
    allowed_extra_host: Option<String>,
}

fn fetch_release_metadata(cfg: &P2pUpdateConfig, is_installed_mode: bool) -> Result<CheckMetadataOutcome, String> {
    let embedded_pk = embedded_ed25519_pubkey();
    let mirror = cfg
        .custom_mirror_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(base_url) = mirror {
        let Some(pk) = embedded_pk else {
            return Err("当前构建未内置 Ed25519 公钥，已拒绝使用自定义镜像源".to_owned());
        };
        let normalized = validate_custom_mirror_url(base_url)?
            .ok_or_else(|| "自定义镜像 URL 为空".to_owned())?;
        let parsed_base = url::Url::parse(&normalized).map_err(|e| format!("解析镜像 URL 失败: {e}"))?;
        let mirror_host = parsed_base
            .host_str()
            .ok_or_else(|| "自定义镜像缺少主机名".to_owned())?
            .to_owned();
        let client = build_safe_http_client(Some(mirror_host.clone()), 30)?;

        let manifest_url = format!("{}/update-manifest.json", normalized);
        let sig_url = format!("{}/update-manifest.json.sig", normalized);
        let resp_m = client
            .get(&manifest_url)
            .send()
            .map_err(|e| format!("从镜像拉取 update-manifest.json 失败: {e}"))?;
        if !resp_m.status().is_success() {
            return Err(format!("镜像返回异常状态码 ({})：{}", resp_m.status(), manifest_url));
        }
        let manifest_bytes = read_limited_bytes(resp_m, MAX_METADATA_BYTES)?;

        let resp_s = client
            .get(&sig_url)
            .send()
            .map_err(|e| format!("从镜像拉取 update-manifest.json.sig 失败: {e}"))?;
        if !resp_s.status().is_success() {
            return Err(format!("镜像缺少强制 Ed25519 签名文件 ({})：{}", resp_s.status(), sig_url));
        }
        let sig_bytes = read_limited_bytes(resp_s, 4096)?;
        let sig_text = String::from_utf8(sig_bytes).map_err(|_| "签名文件不是有效 UTF-8".to_owned())?;

        verify_manifest_ed25519(&manifest_bytes, &sig_text, &pk)?;
        let manifest = parse_and_validate_manifest(&manifest_bytes)?;
        let mut pkg = select_package_from_manifest(&manifest, is_installed_mode)?;
        // 允许镜像清单使用相对文件名或绝对 HTTPS URL；若为相对路径则拼接至受控镜像根路径
        if !pkg.url.starts_with("https://") {
            let safe_name = validate_safe_filename(&pkg.filename)?;
            pkg.url = format!("{}/{}", normalized, safe_name);
        }
        return Ok(CheckMetadataOutcome {
            manifest_raw: Some(manifest_bytes),
            sig_raw: Some(sig_text),
            version: manifest.version,
            notes: manifest.notes,
            release_page_url: DEFAULT_GITHUB_RELEASES_PAGE.to_owned(),
            package: pkg,
            signature_verified: true,
            allowed_extra_host: Some(mirror_host),
        });
    }

    // 官方 GitHub Releases 源
    let client = build_safe_http_client(None, 30)?;
    let resp = client
        .get(DEFAULT_GITHUB_LATEST_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .map_err(|e| format!("请求 GitHub 最新版本 API 失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub Releases API 返回异常状态: {}", resp.status()));
    }
    let body = read_limited_bytes(resp, MAX_METADATA_BYTES)?;
    let rel: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| format!("解析 GitHub Release JSON 失败: {e}"))?;
    let tag_name = rel
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "GitHub Release 缺少 tag_name".to_owned())?
        .trim()
        .to_owned();
    let html_url = rel
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or(DEFAULT_GITHUB_RELEASES_PAGE)
        .to_owned();
    let release_body = rel
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let assets = rel
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "GitHub Release 缺少 assets 列表".to_owned())?;

    let find_asset = |exact_name: &str| -> Option<(String, String, u64)> {
        for a in assets {
            let name = a.get("name").and_then(|v| v.as_str())?;
            if name.eq_ignore_ascii_case(exact_name) {
                let url = a.get("browser_download_url").and_then(|v| v.as_str())?.to_owned();
                let size = a.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                return Some((name.to_owned(), url, size));
            }
        }
        None
    };

    // 优先使用标准 update-manifest.json (+ update-manifest.json.sig)
    if let Some((_, manifest_url, _)) = find_asset("update-manifest.json") {
        let m_resp = client
            .get(&manifest_url)
            .send()
            .map_err(|e| format!("下载 update-manifest.json 失败: {e}"))?;
        if !m_resp.status().is_success() {
            return Err(format!("下载 update-manifest.json 返回 {}", m_resp.status()));
        }
        let manifest_bytes = read_limited_bytes(m_resp, MAX_METADATA_BYTES)?;
        let manifest = parse_and_validate_manifest(&manifest_bytes)?;
        let pkg = select_package_from_manifest(&manifest, is_installed_mode)?;

        if let Some(pk) = embedded_pk {
            let Some((_, sig_url, _)) = find_asset("update-manifest.json.sig") else {
                return Err("安全门禁：当前客户端已启用 Ed25519 强制验签，但目标 Release 缺少 update-manifest.json.sig".to_owned());
            };
            let s_resp = client
                .get(&sig_url)
                .send()
                .map_err(|e| format!("下载 update-manifest.json.sig 失败: {e}"))?;
            if !s_resp.status().is_success() {
                return Err(format!("下载 update-manifest.json.sig 返回 {}", s_resp.status()));
            }
            let sig_bytes = read_limited_bytes(s_resp, 4096)?;
            let sig_text = String::from_utf8(sig_bytes).map_err(|_| "签名文件非有效 UTF-8".to_owned())?;
            verify_manifest_ed25519(&manifest_bytes, &sig_text, &pk)?;
            return Ok(CheckMetadataOutcome {
                manifest_raw: Some(manifest_bytes),
                sig_raw: Some(sig_text),
                version: manifest.version,
                notes: if manifest.notes.is_empty() { release_body } else { manifest.notes },
                release_page_url: html_url,
                package: pkg,
                signature_verified: true,
                allowed_extra_host: None,
            });
        } else {
            return Ok(CheckMetadataOutcome {
                manifest_raw: Some(manifest_bytes),
                sig_raw: None,
                version: manifest.version,
                notes: if manifest.notes.is_empty() { release_body } else { manifest.notes },
                release_page_url: html_url,
                package: pkg,
                signature_verified: false,
                allowed_extra_host: None,
            });
        }
    }

    // 兼容历史 Release（尚未附带 update-manifest.json 时回落解析 SHA256SUMS.txt；仅限未启用强制公钥模式）
    if embedded_pk.is_some() {
        return Err("安全门禁：当前客户端已启用 Ed25519 强制验签，但目标 Release 缺少 update-manifest.json 与签名文件".to_owned());
    }
    let Some((_, sums_url, _)) = find_asset("SHA256SUMS.txt") else {
        return Err("目标 Release 既缺少 update-manifest.json 也缺少 SHA256SUMS.txt".to_owned());
    };
    let sums_resp = client
        .get(&sums_url)
        .send()
        .map_err(|e| format!("下载 SHA256SUMS.txt 失败: {e}"))?;
    if !sums_resp.status().is_success() {
        return Err(format!("下载 SHA256SUMS.txt 返回 {}", sums_resp.status()));
    }
    let sums_text = String::from_utf8(read_limited_bytes(sums_resp, MAX_METADATA_BYTES)?)
        .map_err(|_| "SHA256SUMS.txt 不是有效 UTF-8".to_owned())?;

    let mut chosen: Option<(String, String, u64)> = None;
    for a in assets {
        let Some(name) = a.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let matched = if is_installed_mode {
            lower.starts_with("rustdesk-p2p-") && lower.ends_with("-setup.exe")
        } else {
            lower.starts_with("rustdesk-p2p-") && (lower.ends_with("-portable.tar.zst") || lower.ends_with("-portable.zip"))
        };
        if matched {
            if let Some(url) = a.get("browser_download_url").and_then(|v| v.as_str()) {
                let size = a.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                chosen = Some((name.to_owned(), url.to_owned(), size));
                if lower.ends_with(".tar.zst") || is_installed_mode {
                    break;
                }
            }
        }
    }
    let (fname, durl, fsize) = chosen.ok_or_else(|| "在最新 Release 中未找到适配当前平台的安装包资产".to_owned())?;
    let sha = parse_sha256sums_for_file(&sums_text, &fname)
        .ok_or_else(|| format!("SHA256SUMS.txt 中未找到 {} 的校验哈希", fname))?;
    let normalized_ver = tag_name.trim_start_matches('v').trim_start_matches('V').to_owned();
    Ok(CheckMetadataOutcome {
        manifest_raw: None,
        sig_raw: None,
        version: normalized_ver,
        notes: release_body,
        release_page_url: html_url,
        package: UpdatePackageEntry {
            filename: validate_safe_filename(&fname)?,
            url: durl,
            sha256: sha,
            size: fsize,
        },
        signature_verified: false,
        allowed_extra_host: None,
    })
}

fn parse_and_validate_manifest(bytes: &[u8]) -> Result<P2pUpdateManifest, String> {
    let manifest: P2pUpdateManifest =
        serde_json::from_slice(bytes).map_err(|e| format!("解析 update-manifest.json 失败: {e}"))?;
    if manifest.schema_version != 1 {
        return Err(format!("不支持的更新清单版本: {}", manifest.schema_version));
    }
    if manifest.app != "rustdesk-p2p" {
        return Err(format!("更新清单应用标识不匹配: {}", manifest.app));
    }
    if manifest.arch != "x86_64" {
        return Err(format!("更新清单架构不匹配: {}", manifest.arch));
    }
    if P2pVersion::parse(&manifest.version).is_none() {
        return Err(format!("更新清单版本号格式非法: {}", manifest.version));
    }
    Ok(manifest)
}

fn select_package_from_manifest(
    manifest: &P2pUpdateManifest,
    is_installed_mode: bool,
) -> Result<UpdatePackageEntry, String> {
    let entry = if is_installed_mode {
        manifest
            .setup
            .clone()
            .ok_or_else(|| "更新清单缺少 Windows 安装程序 (setup) 条目".to_owned())?
    } else {
        manifest
            .portable_tar_zst
            .clone()
            .or_else(|| manifest.portable_zip.clone())
            .ok_or_else(|| "更新清单缺少便携版 (portable_tar_zst) 条目".to_owned())?
    };
    let filename = validate_safe_filename(&entry.filename)?;
    let sha = entry.sha256.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("更新清单中 {} 的 SHA-256 摘要格式无效", filename));
    }
    if entry.size > MAX_DOWNLOAD_BYTES {
        return Err(format!("更新包声明大小超限: {} 字节", entry.size));
    }
    Ok(UpdatePackageEntry {
        filename,
        url: entry.url.trim().to_owned(),
        sha256: sha,
        size: entry.size,
    })
}

fn now_iso_utc() -> String {
    chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

/// 立即执行一次版本检查并刷新状态快照
pub fn check_for_updates_now() -> Result<P2pUpdateStateSnapshot, String> {
    if UPDATE_OP_IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Ok(get_local_update_state_snapshot());
    }
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            UPDATE_OP_IN_FLIGHT.store(false, Ordering::Release);
        }
    }
    let _guard = Guard;

    {
        let mut st = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        st.stage = "checking".to_owned();
        st.last_error = None;
    }

    let cfg = load_update_config().unwrap_or_default();
    let is_installed = p2p_bridge::is_service_owner_mode() || p2p_bridge::is_service_managed_gui_mode();
    let res = fetch_release_metadata(&cfg, is_installed);
    let now_str = now_iso_utc();

    let mut st = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    st.last_check_time = Some(now_str);
    match res {
        Ok(meta) => {
            let cur_ver = P2pVersion::current();
            let Some(new_ver) = P2pVersion::parse(&meta.version) else {
                st.stage = "error".to_owned();
                st.last_error = Some(format!("远端版本号格式无效: {}", meta.version));
                return Err(st.last_error.clone().unwrap_or_default());
            };
            st.latest_version = Some(meta.version.clone());
            st.release_notes = meta.notes;
            st.release_page_url = meta.release_page_url;
            st.signature_verified = meta.signature_verified;
            st.can_silent_install = meta.signature_verified;
            st.package_filename = Some(meta.package.filename.clone());
            st.package_url = Some(meta.package.url.clone());
            st.package_sha256 = Some(meta.package.sha256.clone());
            st.package_size = meta.package.size;

            if new_ver > cur_ver {
                // 若该版本此前已下载且落盘文件哈希完整，直接保留 ReadyToInstall 状态
                let already_ready = st
                    .staged_file_path
                    .as_deref()
                    .map(Path::new)
                    .map(|p| {
                        p.is_file()
                            && compute_file_sha256(p)
                                .map(|h| h.eq_ignore_ascii_case(&meta.package.sha256))
                                .unwrap_or(false)
                    })
                    .unwrap_or(false);
                if already_ready {
                    st.stage = "ready_to_install".to_owned();
                    st.download_percent = 100;
                } else {
                    st.stage = "update_available".to_owned();
                    st.downloaded_bytes = 0;
                    st.download_percent = 0;
                    st.staged_file_path = None;
                }
            } else {
                st.stage = "up_to_date".to_owned();
                st.staged_file_path = None;
                st.downloaded_bytes = 0;
                st.download_percent = 0;
            }
            st.last_error = None;
            Ok(st.clone())
        }
        Err(err) => {
            st.stage = "error".to_owned();
            st.last_error = Some(err.clone());
            Err(err)
        }
    }
}

/// 立即标记为下载中并在后台线程执行下载校验（确保 UI 第一时间切换至进度条状态）
pub fn spawn_download_latest_update_async() -> P2pUpdateStateSnapshot {
    if !UPDATE_OP_IN_FLIGHT.load(Ordering::Acquire) {
        if let Ok(mut st) = state_lock().lock() {
            if st.stage != "downloading" {
                st.stage = "downloading".to_owned();
                st.downloaded_bytes = 0;
                st.download_percent = 0;
                st.last_error = None;
            }
        }
        std::thread::Builder::new()
            .name("p2p-update-download".to_owned())
            .spawn(|| {
                let _ = download_latest_update_now();
            })
            .ok();
    }
    get_local_update_state_snapshot()
}

/// 后台静默下载已发现的新版本安装包，并落盘校验 SHA-256（+ 同步持久化签名清单供独立助手复验）
pub fn download_latest_update_now() -> Result<P2pUpdateStateSnapshot, String> {
    if UPDATE_OP_IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Ok(get_local_update_state_snapshot());
    }
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            UPDATE_OP_IN_FLIGHT.store(false, Ordering::Release);
        }
    }
    let _guard = Guard;

    let cfg = load_update_config().unwrap_or_default();
    let is_installed = p2p_bridge::is_service_owner_mode() || p2p_bridge::is_service_managed_gui_mode();
    let is_service_owner = p2p_bridge::is_service_owner_mode();

    {
        let mut st = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        st.stage = "downloading".to_owned();
        st.downloaded_bytes = 0;
        st.download_percent = 0;
        st.last_error = None;
    }

    let meta = match fetch_release_metadata(&cfg, is_installed) {
        Ok(m) => m,
        Err(err) => {
            let mut st = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            st.stage = "error".to_owned();
            st.last_error = Some(err.clone());
            return Err(err);
        }
    };
    let cur_ver = P2pVersion::current();
    let new_ver = P2pVersion::parse(&meta.version)
        .ok_or_else(|| format!("非法远端版本号: {}", meta.version))?;
    if new_ver <= cur_ver {
        let mut st = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        st.stage = "up_to_date".to_owned();
        st.latest_version = Some(meta.version);
        return Ok(st.clone());
    }

    let root = updater_work_root_dir()?;
    if is_service_owner {
        ensure_dir_admin_write_user_read(&root)?;
    } else {
        ensure_dir_secured(&root, false)?;
    }
    let staging_dir = root.join("staging");
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(&staging_dir);
    }
    if is_service_owner {
        ensure_dir_admin_write_user_read(&staging_dir)?;
    } else {
        ensure_dir_secured(&staging_dir, false)?;
    }

    // 将原始 manifest 与 sig 落盘供独立 RustDeskP2PUpdater.exe 独立二次复验（杜绝命令行参数信任）
    if let Some(ref m_bytes) = meta.manifest_raw {
        write_protected_bytes_with_mode(
            &staging_dir.join("update-manifest.json"),
            m_bytes,
            is_service_owner,
            true,
        )?;
    }
    if let Some(ref sig_str) = meta.sig_raw {
        write_protected_bytes_with_mode(
            &staging_dir.join("update-manifest.json.sig"),
            sig_str.as_bytes(),
            is_service_owner,
            true,
        )?;
    }

    let safe_fname = validate_safe_filename(&meta.package.filename)?;
    let target_file = staging_dir.join(&safe_fname);
    let tmp_file = staging_dir.join(format!("{}.downloading", safe_fname));

    let client = build_safe_http_client(meta.allowed_extra_host.clone(), 600)?;
    let mut resp = client
        .get(&meta.package.url)
        .send()
        .map_err(|e| format!("下载更新包失败: {e}"))?;
    if !resp.status().is_success() {
        let err = format!("下载更新包返回异常状态: {}", resp.status());
        let mut st = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        st.stage = "error".to_owned();
        st.last_error = Some(err.clone());
        return Err(err);
    }
    let total_size = resp
        .content_length()
        .filter(|&n| n > 0)
        .unwrap_or(meta.package.size);
    if total_size > MAX_DOWNLOAD_BYTES {
        return Err(format!("更新包大小超限 ({} 字节)", total_size));
    }

    {
        let mut st = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        st.latest_version = Some(meta.version.clone());
        st.release_notes = meta.notes.clone();
        st.release_page_url = meta.release_page_url.clone();
        st.package_filename = Some(safe_fname.clone());
        st.package_url = Some(meta.package.url.clone());
        st.package_sha256 = Some(meta.package.sha256.clone());
        st.package_size = total_size;
        st.signature_verified = meta.signature_verified;
        st.can_silent_install = meta.signature_verified;
    }

    let mut out = create_secured_new_file_with_mode(&tmp_file, is_service_owner, true)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut downloaded: u64 = 0;
    let mut last_progress_ts = Instant::now();
    loop {
        let n = match resp.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                drop(out);
                let _ = fs::remove_file(&tmp_file);
                let err = format!("下载流中断: {e}");
                let mut st = state_lock().lock().unwrap_or_else(|e| e.into_inner());
                st.stage = "error".to_owned();
                st.last_error = Some(err.clone());
                return Err(err);
            }
        };
        if n == 0 {
            break;
        }
        downloaded = downloaded.saturating_add(n as u64);
        if downloaded > MAX_DOWNLOAD_BYTES {
            drop(out);
            let _ = fs::remove_file(&tmp_file);
            let err = "下载内容超过 150 MiB 硬上限，已中止".to_owned();
            let mut st = state_lock().lock().unwrap_or_else(|e| e.into_inner());
            st.stage = "error".to_owned();
            st.last_error = Some(err.clone());
            return Err(err);
        }
        out.write_all(&buf[..n])
            .map_err(|e| format!("写入暂存更新包失败: {e}"))?;
        hasher.update(&buf[..n]);

        if last_progress_ts.elapsed() >= Duration::from_millis(250) {
            last_progress_ts = Instant::now();
            let pct = if total_size > 0 {
                ((downloaded.saturating_mul(100)) / total_size).min(99) as u8
            } else {
                0
            };
            if let Ok(mut st) = state_lock().lock() {
                st.downloaded_bytes = downloaded;
                st.download_percent = pct;
            }
        }
    }
    out.sync_all().map_err(|e| format!("刷盘更新包失败: {e}"))?;
    drop(out);

    let actual_sha = hex::encode(hasher.finalize());
    if !actual_sha.eq_ignore_ascii_case(&meta.package.sha256) {
        let _ = fs::remove_file(&tmp_file);
        let err = format!(
            "安装包 SHA-256 校验失败（期望 {}，实际 {}），已自动销毁残包",
            meta.package.sha256, actual_sha
        );
        let mut st = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        st.stage = "error".to_owned();
        st.last_error = Some(err.clone());
        return Err(err);
    }

    fs::rename(&tmp_file, &target_file).map_err(|e| format!("提交已校验暂存包失败: {e}"))?;
    let mut st = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    st.stage = "ready_to_install".to_owned();
    st.downloaded_bytes = downloaded;
    st.package_size = downloaded;
    st.download_percent = 100;
    st.staged_file_path = Some(target_file.to_string_lossy().into_owned());
    st.staged_dir = Some(staging_dir.to_string_lossy().into_owned());
    st.last_error = None;
    Ok(st.clone())
}

/// 在 `LocalSystem` 服务（仅允许已通过 Ed25519 签名的包）或便携版中拉起独立独名 `RustDeskP2PUpdater.exe` 执行无痛升级
pub fn trigger_apply_staged_update(force_retry: bool) -> Result<P2pUpdateStateSnapshot, String> {
    let st = get_local_update_state_snapshot();
    let Some(target_version) = st.latest_version.clone() else {
        return Err("尚未检测到可安装的新版本，请先检查更新".to_owned());
    };
    let Some(staged_dir_str) = st.staged_dir.clone() else {
        return Err("尚未完成更新包下载，请先后台下载更新包".to_owned());
    };
    let Some(staged_file_str) = st.staged_file_path.clone() else {
        return Err("暂存安装包路径缺失，请重新下载".to_owned());
    };
    if !force_retry && st.failed_versions.iter().any(|v| v == &target_version) {
        return Err(format!(
            "版本 {} 此前安装失败并已自动回滚；若确认重试，请勾选强制重试",
            target_version
        ));
    }

    let is_service = p2p_bridge::is_service_owner_mode();
    if is_service {
        // 铁律（防 LPE）：LocalSystem 服务严禁在无 Ed25519 有效签名时静默执行任何外部安装包！
        if !st.signature_verified || embedded_ed25519_pubkey().is_none() {
            return Err(
                "安全门禁：当前构建尚未启用 Ed25519 离线签名验证，已禁止 LocalSystem 自动静默执行；请在设置页通过管理员 UAC 确认安装或配置签名公钥。"
                    .to_owned(),
            );
        }
    }

    let app_dir = std::env::current_exe()
        .map_err(|e| format!("获取当前程序路径失败: {e}"))?
        .parent()
        .ok_or_else(|| "无法获取当前安装目录".to_owned())?
        .to_path_buf();

    let runner_exe = prepare_detached_updater_runner(&app_dir, is_service)?;

    if is_service {
        launch_detached_process(
            &runner_exe,
            &[
                "--p2p-apply-update".to_owned(),
                "--staging".to_owned(),
                staged_dir_str,
                "--app-dir".to_owned(),
                app_dir.to_string_lossy().into_owned(),
                "--target-version".to_owned(),
                target_version,
            ],
        )?;
    } else {
        // 便携版：仅支持纯 Rust `tar.zst` 单解析器安全原地升级；若为 .zip 则直接提示用户或打开目录
        if !staged_file_str.to_ascii_lowercase().ends_with(".tar.zst") {
            return Err("当前 Release 仅提供 .zip 压缩包，请手动解压覆盖（新版 Release 将自动附带 .tar.zst 支持便携版一键热更新）".to_owned());
        }
        let pid = std::process::id().to_string();
        launch_detached_process(
            &runner_exe,
            &[
                "--p2p-apply-portable-update".to_owned(),
                "--staging".to_owned(),
                staged_dir_str,
                "--app-dir".to_owned(),
                app_dir.to_string_lossy().into_owned(),
                "--parent-pid".to_owned(),
                pid,
                "--target-version".to_owned(),
                target_version,
            ],
        )?;
        // 给独立更新助手 300ms 启动时间，随后便携主进程优雅退出释放文件锁
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            std::process::exit(0);
        });
    }

    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.stage = "applying".to_owned();
    guard.last_error = None;
    Ok(guard.clone())
}

/// 当尚未内置 Ed25519 公钥的冷启动过渡期，安装版 GUI 依据服务端快照复验官方 SHA-256 后经显式 UAC 启动静默安装
#[cfg(target_os = "windows")]
pub fn launch_uac_manual_verified_installer_from_snapshot(
    st: &P2pUpdateStateSnapshot,
) -> Result<String, String> {
    let Some(staged_file) = st.staged_file_path.as_deref() else {
        return Err("尚未完成更新包下载，请先点击「后台下载」并等待校验完成".to_owned());
    };
    let Some(expected_sha) = st.package_sha256.as_deref() else {
        return Err("缺少官方 SHA-256 校验值，请重新检查更新".to_owned());
    };
    let expected_staging_dir = installed_updater_root_dir().join("staging");
    let canon_staging = fs::canonicalize(&expected_staging_dir)
        .map_err(|e| format!("暂存更新目录无效: {e}"))?;
    let path = PathBuf::from(staged_file);
    reject_reparse_point(&path)?;
    let canon_file = fs::canonicalize(&path).map_err(|e| format!("安装包路径无效: {e}"))?;
    if !canon_file.starts_with(&canon_staging) {
        return Err("安全拒绝：暂存安装包不在受保护的系统暂存目录内".to_owned());
    }
    let actual_sha = compute_file_sha256(&canon_file)?;
    if !actual_sha.eq_ignore_ascii_case(expected_sha) {
        return Err("安装包本地 SHA-256 二次复验不一致，已拒绝执行".to_owned());
    }
    let params = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /FORCECLOSEAPPLICATIONS /RESTARTEXITCODE=3010 /TASKS=\"desktopicon,installservice\"";
    win_sys::shell_execute_runas(&canon_file, params)?;
    Ok("已通过管理员 UAC 授权启动无向导静默覆盖更新，预计 10–20 秒后自动重启恢复。".to_owned())
}

#[cfg(not(target_os = "windows"))]
pub fn launch_uac_manual_verified_installer_from_snapshot(
    _st: &P2pUpdateStateSnapshot,
) -> Result<String, String> {
    Err("仅 Windows 支持 UAC 安装器静默更新".to_owned())
}

/// 将当前 `RustDesk.exe`（重命名为独名 `RustDeskP2PUpdater.exe`）及其根目录依赖的 `*.dll`（含 Flutter 插件 DLL）
/// 复制到 `{app}` 外部的受保护 runner 目录，防止 PE IAT 缺失插件 DLL 触发 0xC0000135
fn prepare_detached_updater_runner(app_dir: &Path, is_service: bool) -> Result<PathBuf, String> {
    let root = updater_work_root_dir()?;
    if is_service {
        ensure_dir_admin_write_user_read(&root)?;
    } else {
        ensure_dir_secured(&root, false)?;
    }
    let runner_dir = root.join("runner");
    if runner_dir.exists() {
        let _ = fs::remove_dir_all(&runner_dir);
    }
    ensure_dir_secured(&runner_dir, is_service)?;

    let cur_exe = std::env::current_exe().map_err(|e| format!("获取当前 EXE 路径失败: {e}"))?;
    let runner_exe = runner_dir.join(UPDATER_EXE_NAME);
    fs::copy(&cur_exe, &runner_exe).map_err(|e| format!("复制独立更新助手失败: {e}"))?;
    if let Ok(entries) = fs::read_dir(app_dir) {
        for entry in entries.flatten() {
            let src = entry.path();
            if !src.is_file() {
                continue;
            }
            let Some(name_os) = src.file_name() else {
                continue;
            };
            let name_lower = name_os.to_string_lossy().to_ascii_lowercase();
            // 复制全部根目录运行时 DLL（含 librustdesk.dll、flutter_windows.dll 与全部 Flutter 插件 DLL），排除无需加载的 P2P 引擎库
            if name_lower.ends_with(".dll") && name_lower != "rustdesk_p2p.dll" {
                reject_reparse_point(&src)?;
                let dst = runner_dir.join(name_os);
                fs::copy(&src, &dst)
                    .map_err(|e| format!("复制更新助手依赖库 {:?} 失败: {e}", name_os))?;
                #[cfg(target_os = "windows")]
                if is_service {
                    let _ = win_sys::apply_admin_only_sddl_path(&dst);
                }
            }
        }
    }
    #[cfg(target_os = "windows")]
    if is_service {
        let _ = win_sys::apply_admin_only_sddl_path(&runner_exe);
    }
    Ok(runner_exe)
}

/// 独立更新助手入口（安装版：`RustDeskP2PUpdater.exe --p2p-apply-update ...`）
/// 严格执行：独立复验签名清单 -> 持独占禁写/禁删句柄核验 SHA-256 -> 停服 -> 备份旧版 -> Job Object 静默安装 -> SCM+管道真健康探测 -> 失败自动回滚
pub fn run_apply_update_cli(args: &[String]) {
    let mut staging_dir: Option<PathBuf> = None;
    let mut app_dir: Option<PathBuf> = None;
    let mut target_version: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--staging" if i + 1 < args.len() => {
                staging_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--app-dir" if i + 1 < args.len() => {
                app_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--target-version" if i + 1 < args.len() => {
                target_version = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }

    let (Some(staging), Some(app), Some(target_ver)) = (staging_dir, app_dir, target_version) else {
        log::error!("--p2p-apply-update 参数缺失");
        return;
    };

    let work_root = installed_updater_root_dir();
    let app_config_dir = app.join("config");
    if let Err(err) = execute_installed_update_transaction(&work_root, &staging, &app, &target_ver) {
        log::error!("独立更新助手执行失败: {}", err);
        record_failed_version_in(&app_config_dir, &target_ver, true);
        write_tx_result_in(
            &work_root,
            &UpdateTxResult {
                status: "failed".to_owned(),
                target_version: target_ver,
                message: err,
                timestamp: now_iso_utc(),
            },
            true,
        );
    }
}

fn execute_installed_update_transaction(
    work_root: &Path,
    staging_dir: &Path,
    app_dir: &Path,
    target_version: &str,
) -> Result<(), String> {
    let app_config_dir = app_dir.join("config");
    reject_reparse_point(staging_dir)?;
    reject_reparse_point(app_dir)?;
    // 严格约束命令行传入的 --staging 与 --app-dir 合法边界（防止任意目录覆盖滥用）
    let canon_root = fs::canonicalize(work_root)
        .map_err(|e| format!("更新工作根目录无效 {:?}: {e}", work_root))?;
    let canon_staging = fs::canonicalize(staging_dir)
        .map_err(|e| format!("暂存目录无效 {:?}: {e}", staging_dir))?;
    if !canon_staging.starts_with(&canon_root) {
        return Err("安全拒绝：--staging 路径不在受保护的系统更新工作目录内".to_owned());
    }
    if !app_dir.join("RustDesk.exe").is_file()
        || !app_dir.join(".rustdesk-p2p-app.marker").is_file()
    {
        return Err("安全拒绝：--app-dir 缺少合法的 RustDesk P2P 产品标识文件".to_owned());
    }

    // 1. 独立复验 Ed25519 签名清单（绝不信任命令行哈希！）
    let Some(pk) = embedded_ed25519_pubkey() else {
        return Err("更新助手安全拒绝：当前二进制未内置 Ed25519 验签公钥".to_owned());
    };
    let manifest_path = staging_dir.join("update-manifest.json");
    let sig_path = staging_dir.join("update-manifest.json.sig");
    reject_reparse_point(&manifest_path)?;
    reject_reparse_point(&sig_path)?;
    let manifest_bytes =
        fs::read(&manifest_path).map_err(|e| format!("读取暂存清单失败: {e}"))?;
    let sig_text =
        fs::read_to_string(&sig_path).map_err(|e| format!("读取暂存签名失败: {e}"))?;
    verify_manifest_ed25519(&manifest_bytes, &sig_text, &pk)?;
    let manifest = parse_and_validate_manifest(&manifest_bytes)?;
    if manifest.version != target_version {
        return Err(format!(
            "清单版本 ({}) 与目标版本 ({}) 不一致",
            manifest.version, target_version
        ));
    }
    let target_v = P2pVersion::parse(&manifest.version).ok_or_else(|| "非法目标版本".to_owned())?;
    if target_v <= P2pVersion::current() {
        return Err("防降级门禁：目标版本不高于当前版本".to_owned());
    }
    let pkg = select_package_from_manifest(&manifest, true)?;
    let installer_path = staging_dir.join(&pkg.filename);
    reject_reparse_point(&installer_path)?;

    // 2. 以禁止共享写入/删除（FILE_SHARE_READ）锁定安装包句柄并在持锁期间核验 SHA-256（杜绝 TOCTOU）
    let locked_installer_file = open_readonly_no_write_share(&installer_path)?;
    let actual_sha = compute_reader_sha256(&locked_installer_file)?;
    if !actual_sha.eq_ignore_ascii_case(&pkg.sha256) {
        return Err(format!(
            "安装包 SHA-256 二次复验失败（期望 {}，实际 {}）",
            pkg.sha256, actual_sha
        ));
    }

    // 3. 显式停止 RustDesk 系统服务并清理同安装目录内残留托盘/GUI 进程（彻底杜绝托盘屏蔽关闭信号导致安装器卡住）
    #[cfg(target_os = "windows")]
    {
        if !win_sys::stop_rustdesk_service_and_wait(15_000) {
            return Err("停止旧版 RustDesk 系统服务超时，已中止更新避免文件损坏".to_owned());
        }
        win_sys::terminate_app_dir_rustdesk_processes(app_dir);
    }

    // 4. 在 {app} 目录树之外创建旧版回滚快照（绝不触碰 config\ 与 updates\）
    let rollback_dir = work_root.join("rollback");
    if rollback_dir.exists() {
        let _ = fs::remove_dir_all(&rollback_dir);
    }
    ensure_dir_secured(&rollback_dir, true)?;
    copy_app_binaries_snapshot(app_dir, &rollback_dir)?;

    // 5. 持锁状态说明：Windows CreateProcess 允许 FILE_SHARE_READ 只读映射，直接保持 locked_installer_file 存活至安装结束！
    #[cfg(target_os = "windows")]
    let exec_res = {
        let log_path = work_root.join("inno_install.log");
        let install_args = format!(
            "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /FORCECLOSEAPPLICATIONS /RESTARTEXITCODE=3010 /TASKS=\"desktopicon,installservice\" /LOG=\"{}\"",
            log_path.to_string_lossy()
        );
        win_sys::run_in_job_with_timeout(
            &installer_path,
            &install_args,
            Duration::from_secs(INSTALLER_TIMEOUT_SECS),
        )
    };
    #[cfg(not(target_os = "windows"))]
    let exec_res: Result<u32, String> = Err("仅支持 Windows".to_owned());

    drop(locked_installer_file);

    let need_rollback_reason: Option<String> = match exec_res {
        Ok(3010) => {
            // 延迟替换待重启：严禁暴力覆写回滚！先尝试确保服务运行并记录待重启状态
            #[cfg(target_os = "windows")]
            let _ = win_sys::start_rustdesk_service();
            write_tx_result_in(
                work_root,
                &UpdateTxResult {
                    status: "pending_reboot".to_owned(),
                    target_version: target_version.to_owned(),
                    message: "安装已完成但存在系统文件待重启替换（退出码 3010），请择机重启电脑完成切换。".to_owned(),
                    timestamp: now_iso_utc(),
                },
                true,
            );
            return Ok(());
        }
        Ok(0) => {
            // 6. 真健康探测：确认二进制存在 + SCM RUNNING 持续稳定 >= 5s + Data Pipe 握手返回目标版本
            match verify_post_install_health(app_dir, target_version) {
                Ok(()) => None,
                Err(health_err) => Some(format!("新版健康探测未通过: {}", health_err)),
            }
        }
        Ok(code) => Some(format!("静默安装程序返回非零退出码: {}", code)),
        Err(err) => Some(format!("执行静默安装程序失败或超时（已清理进程树）: {}", err)),
    };

    if let Some(reason) = need_rollback_reason {
        log::error!("更新 {} 失败（{}），开始自动回滚旧版并恢复系统服务", target_version, reason);
        let rollback_res = perform_service_rollback(app_dir, &rollback_dir);
        record_failed_version_in(&app_config_dir, target_version, true);
        let msg = match rollback_res {
            Ok(()) => format!("更新失败（{}），看门狗已自动回滚至旧版并恢复 RustDesk 系统服务。", reason),
            Err(rb_err) => format!("更新失败（{}），且自动回滚异常：{}", reason, rb_err),
        };
        write_tx_result_in(
            work_root,
            &UpdateTxResult {
                status: "rolled_back".to_owned(),
                target_version: target_version.to_owned(),
                message: msg,
                timestamp: now_iso_utc(),
            },
            true,
        );
        return Ok(());
    }

    // 7. 升级全部成功：清理回滚快照与安装包
    let _ = fs::remove_dir_all(&rollback_dir);
    let _ = fs::remove_dir_all(staging_dir);
    write_tx_result_in(
        work_root,
        &UpdateTxResult {
            status: "succeeded".to_owned(),
            target_version: target_version.to_owned(),
            message: format!("已无痛升级至 {} 并通过服务健康与版本验证。", target_version),
            timestamp: now_iso_utc(),
        },
        true,
    );
    Ok(())
}

fn verify_post_install_health(app_dir: &Path, expected_version: &str) -> Result<(), String> {
    if !app_dir.join("RustDesk.exe").is_file() || !app_dir.join("rustdesk_p2p.dll").is_file() {
        return Err("安装目录缺少 RustDesk.exe 或 rustdesk_p2p.dll".to_owned());
    }
    let deadline = Instant::now() + Duration::from_secs(POST_INSTALL_HEALTH_TIMEOUT_SECS);
    let mut running_since: Option<Instant> = None;
    let mut pipe_version_verified = false;

    while Instant::now() < deadline {
        #[cfg(target_os = "windows")]
        let is_running = win_sys::is_rustdesk_service_running();
        #[cfg(not(target_os = "windows"))]
        let is_running = false;

        if is_running {
            let since = *running_since.get_or_insert_with(Instant::now);
            if !pipe_version_verified {
                if let Ok(raw_json) = crate::p2p_ipc::query_service_update_state_json_sync() {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw_json) {
                        let cur = val
                            .get("current_version")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if cur == expected_version {
                            pipe_version_verified = true;
                        }
                    }
                }
            }
            if pipe_version_verified && since.elapsed() >= Duration::from_secs(POST_INSTALL_STABLE_SECS) {
                return Ok(());
            }
        } else {
            running_since = None;
            pipe_version_verified = false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }

    if running_since.is_none() {
        Err("新版 RustDesk 系统服务未能在 30 秒内进入 RUNNING 状态".to_owned())
    } else if !pipe_version_verified {
        Err(format!(
            "新版服务未能在 Data Pipe 返回预期版本 {}（可能仍为旧壳或管道阻塞）",
            expected_version
        ))
    } else {
        Err("新版服务未能连续稳定存活 5 秒".to_owned())
    }
}

fn perform_service_rollback(app_dir: &Path, rollback_dir: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let _ = win_sys::stop_rustdesk_service_and_wait(10_000);
    }
    copy_dir_recursive_no_links(rollback_dir, app_dir)?;
    #[cfg(target_os = "windows")]
    {
        win_sys::restore_and_start_rustdesk_service(app_dir)?;
    }
    Ok(())
}

/// 便携版独立更新助手入口（`--p2p-apply-portable-update`）：
/// 独立复验 Ed25519/SHA256 -> 纯 Rust zstd+ustar 单解析器解包 -> 等待父进程退出 -> 备份并原子替换 -> 拉起新版（3 秒失败自动回滚）
pub fn run_apply_portable_update_cli(args: &[String]) {
    let mut staging_dir: Option<PathBuf> = None;
    let mut app_dir: Option<PathBuf> = None;
    let mut parent_pid: Option<u32> = None;
    let mut target_version: Option<String> = None;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--staging" if i + 1 < args.len() => {
                staging_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--app-dir" if i + 1 < args.len() => {
                app_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--parent-pid" if i + 1 < args.len() => {
                parent_pid = args[i + 1].parse::<u32>().ok();
                i += 2;
            }
            "--target-version" if i + 1 < args.len() => {
                target_version = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }
    let (Some(staging), Some(app), Some(target_ver)) = (staging_dir, app_dir, target_version) else {
        log::error!("--p2p-apply-portable-update 参数缺失");
        return;
    };

    let work_root = app.join("updates");
    let app_config_dir = app.join("config");
    if let Err(err) = execute_portable_update_transaction(&work_root, &staging, &app, parent_pid, &target_ver) {
        log::error!("便携版更新失败: {}", err);
        record_failed_version_in(&app_config_dir, &target_ver, false);
        write_tx_result_in(
            &work_root,
            &UpdateTxResult {
                status: "failed".to_owned(),
                target_version: target_ver,
                message: err,
                timestamp: now_iso_utc(),
            },
            false,
        );
    }
}

fn execute_portable_update_transaction(
    work_root: &Path,
    staging_dir: &Path,
    app_dir: &Path,
    parent_pid: Option<u32>,
    target_version: &str,
) -> Result<(), String> {
    reject_reparse_point(staging_dir)?;
    reject_reparse_point(app_dir)?;
    let canon_root = fs::canonicalize(work_root)
        .map_err(|e| format!("便携更新目录无效 {:?}: {e}", work_root))?;
    let canon_staging = fs::canonicalize(staging_dir)
        .map_err(|e| format!("便携暂存目录无效 {:?}: {e}", staging_dir))?;
    if !canon_staging.starts_with(&canon_root) {
        return Err("安全拒绝：便携 --staging 路径不在受控更新目录内".to_owned());
    }
    if !app_dir.join("RustDesk.exe").is_file() {
        return Err("安全拒绝：便携 --app-dir 缺少 RustDesk.exe".to_owned());
    }

    let manifest_path = staging_dir.join("update-manifest.json");
    let manifest_bytes = fs::read(&manifest_path).map_err(|e| format!("读取便携清单失败: {e}"))?;
    if let Some(pk) = embedded_ed25519_pubkey() {
        let sig_text = fs::read_to_string(staging_dir.join("update-manifest.json.sig"))
            .map_err(|e| format!("读取便携签名失败: {e}"))?;
        verify_manifest_ed25519(&manifest_bytes, &sig_text, &pk)?;
    }
    let manifest = parse_and_validate_manifest(&manifest_bytes)?;
    if manifest.version != target_version {
        return Err(format!(
            "便携清单版本 ({}) 与目标版本 ({}) 不一致",
            manifest.version, target_version
        ));
    }
    let target_v = P2pVersion::parse(&manifest.version).ok_or_else(|| "非法便携目标版本".to_owned())?;
    if target_v <= P2pVersion::current() {
        return Err("防降级门禁：便携目标版本不高于当前版本".to_owned());
    }
    let pkg = manifest
        .portable_tar_zst
        .clone()
        .ok_or_else(|| "清单缺少 portable_tar_zst 便携包条目".to_owned())?;
    let archive_path = staging_dir.join(validate_safe_filename(&pkg.filename)?);
    reject_reparse_point(&archive_path)?;
    let locked_archive = open_readonly_no_write_share(&archive_path)?;
    let actual_sha = compute_reader_sha256(&locked_archive)?;
    if !actual_sha.eq_ignore_ascii_case(&pkg.sha256) {
        return Err("便携包 SHA-256 复验失败".to_owned());
    }

    // 使用唯一纯 Rust zstd+ustar 解包器解至全新私有目录（杜绝双解析器差异与 Zip Slip）
    let extracted_dir = staging_dir.join("extracted");
    if extracted_dir.exists() {
        let _ = fs::remove_dir_all(&extracted_dir);
    }
    fs::create_dir_all(&extracted_dir).map_err(|e| format!("创建解压目录失败: {e}"))?;
    extract_tar_zst_strict(&archive_path, &extracted_dir)?;
    drop(locked_archive);
    if !extracted_dir.join("RustDesk.exe").is_file() {
        return Err("解压后的便携更新包缺少 RustDesk.exe".to_owned());
    }

    // 等待父进程优雅退出
    #[cfg(target_os = "windows")]
    if let Some(pid) = parent_pid {
        win_sys::wait_pid_exit(pid, 15_000);
    }
    #[cfg(not(target_os = "windows"))]
    let _ = parent_pid;

    let rollback_dir = work_root.join("rollback_old");
    if rollback_dir.exists() {
        let _ = fs::remove_dir_all(&rollback_dir);
    }
    fs::create_dir_all(&rollback_dir).map_err(|e| format!("创建便携回滚目录失败: {e}"))?;
    copy_app_binaries_snapshot(app_dir, &rollback_dir)?;

    if let Err(err) = copy_dir_recursive_no_links(&extracted_dir, app_dir) {
        let _ = copy_dir_recursive_no_links(&rollback_dir, app_dir);
        let _ = launch_detached_process(&app_dir.join("RustDesk.exe"), &[]);
        return Err(format!("便携版覆盖新文件失败并已自动回滚: {err}"));
    }

    // 启动新版便携客户端并观察 3 秒
    let mut child = std::process::Command::new(app_dir.join("RustDesk.exe"))
        .spawn()
        .map_err(|e| format!("拉起新版便携程序失败: {e}"))?;
    std::thread::sleep(Duration::from_secs(3));
    if let Ok(Some(exit_status)) = child.try_wait() {
        if !exit_status.success() {
            let _ = copy_dir_recursive_no_links(&rollback_dir, app_dir);
            let _ = launch_detached_process(&app_dir.join("RustDesk.exe"), &[]);
            return Err(format!(
                "新版便携程序启动 3 秒内异常退出 ({:?})，已自动回滚旧版",
                exit_status
            ));
        }
    }

    write_tx_result_in(
        work_root,
        &UpdateTxResult {
            status: "succeeded".to_owned(),
            target_version: target_version.to_owned(),
            message: format!("便携版已成功无痛升级至 {}", target_version),
            timestamp: now_iso_utc(),
        },
        false,
    );
    let _ = fs::remove_dir_all(&rollback_dir);
    let _ = fs::remove_dir_all(staging_dir);
    Ok(())
}

/// 纯 Rust `zstd + ustar` 单解析器安全流式解包器：
/// - 校验每个 512 字节 tar 头校验和；
/// - 仅放行普通文件 (`0`/`\0`) 与目录 (`5`)，严禁符号链接、硬链接、设备节点、FIFO、PAX 路径注入；
/// - 严禁绝对路径、`..` 穿越、盘符/冒号 ADS、Windows 保留设备名、大小写冲突重名覆盖；
/// - 按实际写入字节强制执行单文件 120 MiB / 总量 300 MiB / 文件数 500 上限防解压炸弹。
pub fn extract_tar_zst_strict(archive_path: &Path, dst_dir: &Path) -> Result<(), String> {
    let f = File::open(archive_path).map_err(|e| format!("打开 tar.zst 失败: {e}"))?;
    let mut decoder = zstd::stream::read::Decoder::new(f)
        .map_err(|e| format!("初始化 zstd 解码器失败: {e}"))?;
    extract_ustar_stream_strict(&mut decoder, dst_dir)
}

pub fn extract_ustar_stream_strict<R: Read>(reader: &mut R, dst_dir: &Path) -> Result<(), String> {
    let mut header = [0u8; 512];
    let mut total_files: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut seen_lower_paths: HashSet<String> = HashSet::new();

    loop {
        if !read_exact_or_eof(reader, &mut header)? {
            break;
        }
        if header.iter().all(|&b| b == 0) {
            break;
        }
        verify_ustar_checksum(&header)?;

        let typeflag = header[156];
        let name_str = parse_c_str(&header[0..100])?;
        let prefix_str = parse_c_str(&header[345..500])?;
        let raw_rel = if prefix_str.is_empty() {
            name_str
        } else {
            format!("{}/{}", prefix_str, name_str)
        };
        let size = parse_octal_u64(&header[124..136])?;
        let padded_rem = (512 - (size % 512)) % 512;

        // 仅允许普通文件 ('0' 或 '\0') 和目录 ('5')，拒绝一切链接/扩展头/设备节点
        if typeflag != b'0' && typeflag != 0 && typeflag != b'5' {
            return Err(format!("更新包包含禁止的 tar 条目类型: 0x{:02x} ({})", typeflag, raw_rel));
        }

        let clean_rel = sanitize_archive_relative_path(&raw_rel)?;
        if clean_rel.is_empty() {
            if size > 0 {
                return Err("根目录条目不允许包含数据载荷".to_owned());
            }
            continue;
        }

        let lower_key = clean_rel.to_ascii_lowercase();
        if !seen_lower_paths.insert(lower_key) {
            return Err(format!("更新包存在重复或大小写冲突路径: {}", clean_rel));
        }

        let out_path = dst_dir.join(&clean_rel);
        if typeflag == b'5' {
            if size != 0 {
                return Err(format!("目录条目 {:?} 不允许包含数据", clean_rel));
            }
            fs::create_dir_all(&out_path).map_err(|e| format!("创建目录 {:?} 失败: {e}", out_path))?;
            continue;
        }

        total_files += 1;
        if total_files > MAX_EXTRACT_FILES {
            return Err(format!("更新包文件数量超过上限 ({})", MAX_EXTRACT_FILES));
        }
        if size > MAX_EXTRACT_SINGLE_FILE_BYTES {
            return Err(format!("单文件 {} 超过大小上限", clean_rel));
        }
        if total_bytes.saturating_add(size) > MAX_EXTRACT_TOTAL_BYTES {
            return Err("更新包解压总字节数超过安全上限 (300 MiB)".to_owned());
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建父目录失败: {e}"))?;
        }
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_path)
            .map_err(|e| format!("创建解压文件 {:?} 失败: {e}", out_path))?;

        let mut remaining = size;
        let mut copy_buf = [0u8; 32 * 1024];
        while remaining > 0 {
            let chunk = (remaining as usize).min(copy_buf.len());
            reader
                .read_exact(&mut copy_buf[..chunk])
                .map_err(|e| format!("读取 tar 文件内容提前结束: {e}"))?;
            out.write_all(&copy_buf[..chunk])
                .map_err(|e| format!("写入解压文件失败: {e}"))?;
            remaining -= chunk as u64;
            total_bytes = total_bytes.saturating_add(chunk as u64);
            if total_bytes > MAX_EXTRACT_TOTAL_BYTES {
                return Err("更新包实际解压写入量超出上限".to_owned());
            }
        }
        if padded_rem > 0 {
            let mut pad = [0u8; 512];
            reader
                .read_exact(&mut pad[..padded_rem as usize])
                .map_err(|e| format!("读取 tar 块填充字节失败: {e}"))?;
        }
    }
    Ok(())
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool, String> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        let n = reader
            .read(&mut buf[read_total..])
            .map_err(|e| format!("读取 tar 流失败: {e}"))?;
        if n == 0 {
            if read_total == 0 {
                return Ok(false);
            }
            return Err("tar 流被截断".to_owned());
        }
        read_total += n;
    }
    Ok(true)
}

fn verify_ustar_checksum(header: &[u8; 512]) -> Result<(), String> {
    let stored = parse_octal_u64(&header[148..156])?;
    let mut sum: u64 = 0;
    for (idx, &b) in header.iter().enumerate() {
        if (148..156).contains(&idx) {
            sum += b' ' as u64;
        } else {
            sum += b as u64;
        }
    }
    if sum != stored {
        return Err(format!("tar 头校验和不一致 (expected={}, actual={})", stored, sum));
    }
    Ok(())
}

fn parse_c_str(slice: &[u8]) -> Result<String, String> {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..end])
        .map(|s| s.to_owned())
        .map_err(|_| "tar 路径不是合法 UTF-8".to_owned())
}

fn parse_octal_u64(slice: &[u8]) -> Result<u64, String> {
    let s = parse_c_str(slice)?;
    let trimmed = s.trim_matches(|c: char| c == ' ' || c == '\0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8).map_err(|e| format!("解析 tar 八进制字段失败 ({}): {e}", trimmed))
}

fn is_windows_reserved_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment).to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn sanitize_archive_relative_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.contains(':') {
        return Err(format!("拒绝绝对路径或 ADS 冒号路径: {}", raw));
    }
    let normalized = trimmed.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("拒绝路径穿越条目: {}", raw));
        }
        if seg.ends_with('.') || seg.ends_with(' ') || seg.chars().any(|c| c.is_control()) {
            return Err(format!("拒绝非法 Windows 文件名片段: {}", raw));
        }
        if is_windows_reserved_name(seg) {
            return Err(format!("拒绝 Windows 保留设备名条目: {}", raw));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

/// 在系统服务进程内启动后台自动检查 + 空闲静默更新守护线程
pub fn spawn_background_update_watcher() {
    if WATCHER_STARTED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    std::thread::Builder::new()
        .name("p2p-update-watcher".to_owned())
        .spawn(|| {
            // 启动后先等待 35 秒让网络与系统服务完全就绪
            std::thread::sleep(Duration::from_secs(35));
            let mut last_check: Option<Instant> = None;
            let mut idle_since: Option<Instant> = None;
            let mut last_idle_apply_err: Option<Instant> = None;

            loop {
                let cfg = load_update_config().unwrap_or_default();
                let need_periodic_check = cfg.auto_check_enabled
                    && last_check
                        .map(|t| t.elapsed() >= Duration::from_secs(6 * 3600))
                        .unwrap_or(true);
                if need_periodic_check {
                    last_check = Some(Instant::now());
                    if let Err(err) = check_for_updates_now() {
                        log::debug!("后台定期检查 P2P 更新失败（稍后重试）: {}", err);
                    }
                }

                // 仅在 LocalSystem 服务模式下、开启空闲自动升级且已启用 Ed25519 验签时执行自动静默升级
                if p2p_bridge::is_service_owner_mode()
                    && cfg.auto_install_on_idle
                    && embedded_ed25519_pubkey().is_some()
                {
                    let snap = get_local_update_state_snapshot();
                    let target_ok = snap.latest_version.as_deref().map(|v| {
                        !cfg.failed_versions.iter().any(|fv| fv == v)
                    }).unwrap_or(false);

                    if snap.stage == "update_available" && snap.signature_verified && target_ok {
                        if let Err(err) = download_latest_update_now() {
                            log::warn!("空闲自动更新后台预下载失败: {}", err);
                        }
                    }

                    let snap = get_local_update_state_snapshot();
                    let cooldown_ok = last_idle_apply_err
                        .map(|t| t.elapsed() >= Duration::from_secs(1800))
                        .unwrap_or(true);
                    if snap.stage == "ready_to_install"
                        && snap.signature_verified
                        && target_ok
                        && cooldown_ok
                    {
                        let is_idle = crate::server::Connection::alive_conns().is_empty()
                            && crate::p2p_ipc::active_p2p_tunnels() == 0;
                        if is_idle {
                            let since = *idle_since.get_or_insert_with(Instant::now);
                            if since.elapsed() >= Duration::from_secs(IDLE_AUTO_UPDATE_REQUIRED_SECS)
                            {
                                // 触发前再次复查确保全机零活跃入站与出站隧道
                                let still_idle =
                                    crate::server::Connection::alive_conns().is_empty()
                                        && crate::p2p_ipc::active_p2p_tunnels() == 0;
                                if still_idle {
                                    log::info!(
                                        "系统已连续空闲 {} 秒且新版 {} 已通过 Ed25519 验签，开始自动无痛更新",
                                        IDLE_AUTO_UPDATE_REQUIRED_SECS,
                                        snap.latest_version.as_deref().unwrap_or("")
                                    );
                                    if let Err(err) = trigger_apply_staged_update(false) {
                                        log::warn!("触发空闲自动更新失败（30 分钟后重试）: {}", err);
                                        last_idle_apply_err = Some(Instant::now());
                                    }
                                    idle_since = None;
                                }
                            }
                        } else {
                            idle_since = None;
                        }
                    } else {
                        idle_since = None;
                    }
                } else {
                    idle_since = None;
                }

                std::thread::sleep(Duration::from_secs(15));
            }
        })
        .ok();
}

fn copy_app_binaries_snapshot(app_dir: &Path, rollback_dir: &Path) -> Result<(), String> {
    for entry in fs::read_dir(app_dir).map_err(|e| format!("枚举安装目录失败: {e}"))? {
        let entry = entry.map_err(|e| format!("读取目录项失败: {e}"))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // 严禁触碰 config/（包含用户 DPAPI 密文仓与档案）和 updates/
        if name_str.eq_ignore_ascii_case("config") || name_str.eq_ignore_ascii_case("updates") {
            continue;
        }
        let src = entry.path();
        reject_reparse_point(&src)?;
        let dst = rollback_dir.join(&name);
        if src.is_dir() {
            copy_dir_recursive_no_links(&src, &dst)?;
        } else if src.is_file() {
            fs::copy(&src, &dst).map_err(|e| format!("备份文件 {:?} 失败: {e}", src))?;
        }
    }
    Ok(())
}

fn copy_dir_recursive_no_links(src_dir: &Path, dst_dir: &Path) -> Result<(), String> {
    reject_reparse_point(src_dir)?;
    fs::create_dir_all(dst_dir).map_err(|e| format!("创建目录 {:?} 失败: {e}", dst_dir))?;
    for entry in fs::read_dir(src_dir).map_err(|e| format!("读取目录 {:?} 失败: {e}", src_dir))? {
        let entry = entry.map_err(|e| format!("读取条目失败: {e}"))?;
        let src = entry.path();
        reject_reparse_point(&src)?;
        let dst = dst_dir.join(entry.file_name());
        if src.is_dir() {
            copy_dir_recursive_no_links(&src, &dst)?;
        } else if src.is_file() {
            fs::copy(&src, &dst).map_err(|e| format!("复制文件 {:?} -> {:?} 失败: {e}", src, dst))?;
        }
    }
    Ok(())
}

fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let f = File::open(path).map_err(|e| format!("打开 {:?} 计算 SHA-256 失败: {e}", path))?;
    compute_reader_sha256(&f)
}

fn compute_reader_sha256(mut file: &File) -> Result<String, String> {
    use std::io::Seek;
    let _ = file.seek(io::SeekFrom::Start(0));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("读取计算哈希失败: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let _ = file.seek(io::SeekFrom::Start(0));
    Ok(hex::encode(hasher.finalize()))
}

fn open_readonly_no_write_share(path: &Path) -> Result<File, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        return OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(path)
            .map_err(|e| format!("以独占只读模式锁定 {:?} 失败: {e}", path));
    }
    #[cfg(not(target_os = "windows"))]
    {
        File::open(path).map_err(|e| format!("打开 {:?} 失败: {e}", path))
    }
}

fn reject_reparse_point(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("读取路径元数据 {:?} 失败: {e}", path))?;
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!("安全拒绝：路径 {:?} 包含重解析点/符号链接", path));
        }
    }
    #[cfg(not(target_os = "windows"))]
    if meta.file_type().is_symlink() {
        return Err(format!("安全拒绝：路径 {:?} 为符号链接", path));
    }
    Ok(())
}

fn ensure_dir_secured(dir: &Path, admin_only: bool) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("创建目录 {:?} 失败: {e}", dir))?;
    reject_reparse_point(dir)?;
    #[cfg(target_os = "windows")]
    if admin_only {
        win_sys::apply_admin_only_sddl_path(dir)?;
    }
    let _ = admin_only;
    Ok(())
}

/// 保护目录或文件：仅 SYSTEM 与 Administrators 可写删，普通登录用户只读（用于 staging 暂存与结果展示，严防普通用户篡改）
fn ensure_dir_admin_write_user_read(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("创建受保护只读目录 {:?} 失败: {e}", dir))?;
    reject_reparse_point(dir)?;
    #[cfg(target_os = "windows")]
    {
        win_sys::apply_admin_write_user_read_sddl_path(dir)?;
    }
    Ok(())
}

fn create_secured_new_file_with_mode(
    path: &Path,
    admin_only: bool,
    allow_users_read: bool,
) -> Result<File, String> {
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("创建临时文件 {:?} 失败: {e}", path))?;
    #[cfg(target_os = "windows")]
    if admin_only {
        if allow_users_read {
            win_sys::apply_admin_write_user_read_sddl_path(path)?;
        } else {
            win_sys::apply_admin_only_sddl_path(path)?;
        }
    }
    let _ = (admin_only, allow_users_read);
    Ok(f)
}

fn write_protected_bytes_with_mode(
    path: &Path,
    bytes: &[u8],
    admin_only: bool,
    allow_users_read: bool,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if admin_only && allow_users_read {
            ensure_dir_admin_write_user_read(parent)?;
        } else {
            ensure_dir_secured(parent, admin_only)?;
        }
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut f = create_secured_new_file_with_mode(&tmp, admin_only, allow_users_read)?;
    f.write_all(bytes)
        .map_err(|e| format!("写入受保护文件 {:?} 失败: {e}", tmp))?;
    f.sync_all()
        .map_err(|e| format!("刷盘受保护文件 {:?} 失败: {e}", tmp))?;
    drop(f);
    #[cfg(target_os = "windows")]
    {
        win_sys::atomic_replace_file(&tmp, path)?;
    }
    #[cfg(not(target_os = "windows"))]
    {
        fs::rename(&tmp, path).map_err(|e| format!("原子替换 {:?} 失败: {e}", path))?;
    }
    Ok(())
}

fn write_protected_bytes(path: &Path, bytes: &[u8], admin_only: bool) -> Result<(), String> {
    write_protected_bytes_with_mode(path, bytes, admin_only, false)
}

fn launch_detached_process(exe: &Path, args: &[String]) -> Result<(), String> {
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        // 尝试脱离服务 Job；若宿主未允许 Breakaway 则自动回退 DETACHED_PROCESS | CREATE_NO_WINDOW
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB);
        if cmd.spawn().is_ok() {
            return Ok(());
        }
        let mut fallback = std::process::Command::new(exe);
        fallback
            .args(args)
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
        fallback
            .spawn()
            .map_err(|e| format!("启动独立更新助手失败: {e}"))?;
        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    {
        cmd.spawn().map_err(|e| format!("启动更新助手失败: {e}"))?;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod win_sys {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_STOPPED: u32 = 0x0000_0001;
    const SERVICE_RUNNING: u32 = 0x0000_0004;
    const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_OBJECT_0: u32 = 0;
    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    struct ServiceStatus {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: *mut c_void,
        h_std_output: *mut c_void,
        h_std_error: *mut c_void,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: *mut c_void,
        h_thread: *mut c_void,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
    const _: () = {
        use std::mem::{align_of, size_of};
        assert!(size_of::<ServiceStatus>() == 28);
        assert!(align_of::<ServiceStatus>() == 4);
        assert!(size_of::<StartupInfoW>() == 104);
        assert!(size_of::<ProcessInformation>() == 24);
        assert!(size_of::<JobObjectBasicLimitInformation>() == 64);
        assert!(size_of::<IoCounters>() == 48);
        assert!(size_of::<JobObjectExtendedLimitInformation>() == 144);
        assert!(align_of::<JobObjectExtendedLimitInformation>() == 8);
    };

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
        fn MoveFileExW(src: *const u16, dst: *const u16, flags: u32) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn WaitForSingleObject(handle: *mut c_void, ms: u32) -> u32;
        fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            h_job: *mut c_void,
            info_class: u32,
            info: *const c_void,
            info_len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
        fn CreateProcessW(
            app_name: *const u16,
            cmd_line: *mut u16,
            proc_attrs: *mut c_void,
            thread_attrs: *mut c_void,
            inherit: i32,
            creation_flags: u32,
            env: *mut c_void,
            cur_dir: *const u16,
            startup_info: *const StartupInfoW,
            proc_info: *mut ProcessInformation,
        ) -> i32;
        fn ResumeThread(h_thread: *mut c_void) -> u32;
        fn GetExitCodeProcess(h_process: *mut c_void, exit_code: *mut u32) -> i32;
        fn TerminateProcess(h_process: *mut c_void, exit_code: u32) -> i32;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            rev: u32,
            sd: *mut *mut c_void,
            sd_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            sd: *mut c_void,
            present: *mut i32,
            dacl: *mut *mut c_void,
            defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            obj_name: *mut u16,
            obj_type: u32,
            sec_info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
        fn OpenSCManagerW(machine: *const u16, db: *const u16, access: u32) -> *mut c_void;
        fn OpenServiceW(scm: *mut c_void, name: *const u16, access: u32) -> *mut c_void;
        fn QueryServiceStatus(svc: *mut c_void, status: *mut ServiceStatus) -> i32;
        fn CloseServiceHandle(obj: *mut c_void) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            op: *const u16,
            file: *const u16,
            params: *const u16,
            dir: *const u16,
            show_cmd: i32,
        ) -> isize;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn apply_sddl_path(path: &Path, sddl_str: &str) -> Result<(), String> {
        let sddl = to_wide_null(sddl_str);
        let mut sd: *mut c_void = std::ptr::null_mut();
        let mut sd_size: u32 = 0;
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut sd_size,
            )
        };
        if ok == 0 || sd.is_null() {
            return Err("解析安全描述符 SDDL 失败".to_owned());
        }
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let got = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
        let mut wide_path = to_wide_null(&path.to_string_lossy());
        let rc = if got != 0 && present != 0 {
            unsafe {
                SetNamedSecurityInfoW(
                    wide_path.as_mut_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    dacl,
                    std::ptr::null_mut(),
                )
            }
        } else {
            1
        };
        unsafe {
            LocalFree(sd);
        }
        if rc != 0 {
            return Err(format!("应用受保护 ACL 到 {:?} 失败 (rc={})", path, rc));
        }
        Ok(())
    }

    pub fn apply_admin_only_sddl_path(path: &Path) -> Result<(), String> {
        apply_sddl_path(path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
    }

    pub fn apply_admin_write_user_read_sddl_path(path: &Path) -> Result<(), String> {
        apply_sddl_path(
            path,
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)",
        )
    }

    pub fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), String> {
        let wsrc = to_wide_null(&src.to_string_lossy());
        let wdst = to_wide_null(&dst.to_string_lossy());
        let ok = unsafe {
            MoveFileExW(
                wsrc.as_ptr(),
                wdst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(format!("原子替换文件 {:?} -> {:?} 失败", src, dst));
        }
        Ok(())
    }

    fn query_rustdesk_service_state() -> Option<Option<u32>> {
        let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return None;
        }
        let svc_name = to_wide_null("RustDesk");
        let svc = unsafe { OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS) };
        if svc.is_null() {
            let err = unsafe { GetLastError() };
            unsafe {
                CloseServiceHandle(scm);
            }
            if err == ERROR_SERVICE_DOES_NOT_EXIST {
                return Some(None);
            }
            return None;
        }
        let mut status = ServiceStatus {
            dw_service_type: 0,
            dw_current_state: 0,
            dw_controls_accepted: 0,
            dw_win32_exit_code: 0,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: 0,
        };
        let ok = unsafe { QueryServiceStatus(svc, &mut status) };
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        if ok != 0 {
            Some(Some(status.dw_current_state))
        } else {
            None
        }
    }

    pub fn is_rustdesk_service_running() -> bool {
        matches!(query_rustdesk_service_state(), Some(Some(SERVICE_RUNNING)))
    }

    pub fn stop_rustdesk_service_and_wait(max_wait_ms: u64) -> bool {
        match query_rustdesk_service_state() {
            Some(None) | Some(Some(SERVICE_STOPPED)) => return true,
            _ => {}
        }
        let _ = std::process::Command::new("sc.exe")
            .args(["stop", "RustDesk"])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        let deadline = Instant::now() + Duration::from_millis(max_wait_ms);
        while Instant::now() < deadline {
            if matches!(
                query_rustdesk_service_state(),
                Some(None) | Some(Some(SERVICE_STOPPED))
            ) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        matches!(
            query_rustdesk_service_state(),
            Some(None) | Some(Some(SERVICE_STOPPED))
        )
    }

    pub fn start_rustdesk_service() -> bool {
        let _ = std::process::Command::new("sc.exe")
            .args(["start", "RustDesk"])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            if is_rustdesk_service_running() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        is_rustdesk_service_running()
    }

    pub fn restore_and_start_rustdesk_service(app_dir: &Path) -> Result<(), String> {
        let exe_path = app_dir.join("RustDesk.exe");
        let bin_arg = format!("binPath= \"\\\"{}\\\" --service\"", exe_path.to_string_lossy());
        let svc_missing = matches!(query_rustdesk_service_state(), Some(None));
        if svc_missing {
            let _ = std::process::Command::new("sc.exe")
                .args([
                    "create",
                    "RustDesk",
                    &bin_arg,
                    "start=",
                    "auto",
                    "DisplayName=",
                    "RustDesk Service",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = std::process::Command::new("sc.exe")
                .args([
                    "failure",
                    "RustDesk",
                    "reset=",
                    "86400",
                    "actions=",
                    "restart/5000/restart/5000/restart/5000",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        } else {
            let _ = std::process::Command::new("sc.exe")
                .args(["config", "RustDesk", &bin_arg, "start=", "auto"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
        if !start_rustdesk_service() {
            return Err("回滚后重启旧版 RustDesk 系统服务失败".to_owned());
        }
        Ok(())
    }

    /// 精确关闭位于指定安装目录内的残留 `RustDesk.exe`（如常驻系统托盘 `--tray` / `--cm` / GUI），
    /// 绝不误杀其他目录程序或位于 `{app}` 外部的独立更新助手 `RustDeskP2PUpdater.exe`
    pub fn terminate_app_dir_rustdesk_processes(app_dir: &Path) {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use windows::Win32::Foundation::{CloseHandle as WinCloseHandle, HANDLE as WinHANDLE};
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };

        const PROCESS_TERMINATE: u32 = 0x0001;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

        let target_exe_lower = fs::canonicalize(app_dir.join("RustDesk.exe"))
            .unwrap_or_else(|_| app_dir.join("RustDesk.exe"))
            .to_string_lossy()
            .to_ascii_lowercase();
        let target_exe_plain = target_exe_lower
            .strip_prefix(r"\\?\")
            .unwrap_or(&target_exe_lower)
            .to_owned();
        let self_pid = std::process::id();

        let mut handles_to_wait: Vec<*mut c_void> = Vec::new();
        unsafe {
            let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return;
            };
            if snapshot == WinHANDLE::default() {
                return;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snapshot, &mut entry).is_ok() {
                loop {
                    let pid = entry.th32ProcessID;
                    if pid != 0 && pid != self_pid {
                        let nul_pos = entry
                            .szExeFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.szExeFile.len());
                        let proc_name = OsString::from_wide(&entry.szExeFile[..nul_pos])
                            .to_string_lossy()
                            .to_ascii_lowercase();
                        if proc_name == "rustdesk.exe" {
                            let h = OpenProcess(
                                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                                0,
                                pid,
                            );
                            if !h.is_null() {
                                let mut buf = vec![0u16; 1024];
                                let mut len = buf.len() as u32;
                                let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
                                let matched = if ok != 0 && len > 0 {
                                    let img = OsString::from_wide(&buf[..len as usize])
                                        .to_string_lossy()
                                        .to_ascii_lowercase();
                                    let img_plain = img.strip_prefix(r"\\?\").unwrap_or(&img);
                                    img_plain == target_exe_plain
                                } else {
                                    false
                                };
                                if matched {
                                    let _ = TerminateProcess(h, 0);
                                    handles_to_wait.push(h);
                                } else {
                                    CloseHandle(h);
                                }
                            }
                        }
                    }
                    if Process32NextW(snapshot, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = WinCloseHandle(snapshot);
            for h in handles_to_wait {
                let _ = WaitForSingleObject(h, 2500);
                CloseHandle(h);
            }
        }
    }

    pub fn wait_pid_exit(pid: u32, max_wait_ms: u64) {
        let h = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
        if h.is_null() {
            return;
        }
        let _ = unsafe { WaitForSingleObject(h, max_wait_ms.min(u32::MAX as u64) as u32) };
        unsafe {
            CloseHandle(h);
        }
    }

    /// 在带有 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 Win32 Job Object 中运行安装程序，
    /// 超时时关闭 Job Object 强制清理整个子进程树（杜绝子进程残留导致回滚竞态）
    pub fn run_in_job_with_timeout(
        exe: &Path,
        args: &str,
        timeout: Duration,
    ) -> Result<u32, String> {
        let job = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
        if job.is_null() {
            return Err("创建 Win32 Job Object 失败".to_owned());
        }
        let mut limit_info: JobObjectExtendedLimitInformation = unsafe { std::mem::zeroed() };
        limit_info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let set_ok = unsafe {
            SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                &limit_info as *const _ as *const c_void,
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            )
        };
        if set_ok == 0 {
            unsafe { CloseHandle(job) };
            return Err("配置 Job Object KILL_ON_JOB_CLOSE 失败".to_owned());
        }

        let cmd_str = format!("\"{}\" {}", exe.to_string_lossy(), args);
        let mut cmd_wide = to_wide_null(&cmd_str);
        let exe_wide = to_wide_null(&exe.to_string_lossy());
        let mut si: StartupInfoW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<StartupInfoW>() as u32;
        let mut pi: ProcessInformation = unsafe { std::mem::zeroed() };

        let created = unsafe {
            CreateProcessW(
                exe_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                CREATE_SUSPENDED | CREATE_NO_WINDOW,
                std::ptr::null_mut(),
                std::ptr::null(),
                &si,
                &mut pi,
            )
        };
        if created == 0 {
            let err_code = unsafe { GetLastError() };
            unsafe { CloseHandle(job) };
            return Err(format!(
                "CreateProcessW 启动静默安装程序失败 (Win32 error={})",
                err_code
            ));
        }

        let assigned = unsafe { AssignProcessToJobObject(job, pi.h_process) };
        if assigned == 0 {
            unsafe {
                TerminateProcess(pi.h_process, 1);
                CloseHandle(pi.h_thread);
                CloseHandle(pi.h_process);
                CloseHandle(job);
            }
            return Err("无法将安装程序绑定至 Job Object（已终止防止孤儿进程）".to_owned());
        }

        unsafe {
            ResumeThread(pi.h_thread);
            CloseHandle(pi.h_thread);
        }

        let wait_ms = timeout.as_millis().min(u32::MAX as u128) as u32;
        let wait_rc = unsafe { WaitForSingleObject(pi.h_process, wait_ms) };
        if wait_rc != WAIT_OBJECT_0 {
            unsafe {
                // 关闭 Job Object 将同步强杀安装程序及其全部派生子进程
                CloseHandle(job);
                let _ = WaitForSingleObject(pi.h_process, 5000);
                CloseHandle(pi.h_process);
            }
            return Err(format!("安装程序执行超过 {} 秒超时（已清理进程树）", timeout.as_secs()));
        }

        let mut exit_code: u32 = 1;
        unsafe {
            GetExitCodeProcess(pi.h_process, &mut exit_code);
            CloseHandle(pi.h_process);
            CloseHandle(job);
        }
        Ok(exit_code)
    }

    pub fn shell_execute_runas(exe: &Path, params: &str) -> Result<(), String> {
        let op = to_wide_null("runas");
        let file = to_wide_null(&exe.to_string_lossy());
        let p = to_wide_null(params);
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                p.as_ptr(),
                std::ptr::null(),
                0,
            )
        };
        if rc <= 32 {
            return Err(format!("用户取消 UAC 授权或启动安装器失败 (code={})", rc));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::sodiumoxide::crypto::sign;

    #[test]
    fn p2p_version_ordering_handles_numeric_revisions() {
        let v5 = P2pVersion::parse("v1.5.3-p2p.5").unwrap();
        let v6 = P2pVersion::parse("1.5.3-p2p.6").unwrap();
        let v10 = P2pVersion::parse("v1.5.3-p2p.10").unwrap();
        let v200 = P2pVersion::parse("v2.0.0").unwrap();
        assert!(v6 > v5);
        assert!(v10 > v6);
        assert!(v200 > v10);
        assert!(P2pVersion::parse("invalid").is_none());
        assert!(P2pVersion::parse("1.5.3-p2p.abc").is_none());
    }

    #[test]
    fn ed25519_manifest_signature_verifies_and_rejects_tampering() {
        init_sodium().unwrap();
        let (pk, sk) = sign::gen_keypair();
        let manifest = br#"{"schema_version":1,"app":"rustdesk-p2p","version":"1.5.3-p2p.9","arch":"x86_64"}"#;
        let mut payload = Vec::new();
        payload.extend_from_slice(P2P_UPDATE_SIGNATURE_CONTEXT);
        payload.extend_from_slice(manifest);
        let sig = sign::sign_detached(&payload, &sk);
        let sig_hex = hex::encode(sig.as_ref());

        assert!(verify_manifest_ed25519(manifest, &sig_hex, &pk.0).is_ok());

        let mut tampered = manifest.to_vec();
        tampered[10] ^= 0x01;
        assert!(verify_manifest_ed25519(&tampered, &sig_hex, &pk.0).is_err());
    }

    #[test]
    fn custom_mirror_url_validation_blocks_http_and_private_hosts() {
        assert_eq!(validate_custom_mirror_url("").unwrap(), None);
        assert_eq!(
            validate_custom_mirror_url("https://mirror.example.com/rd/").unwrap(),
            Some("https://mirror.example.com/rd".to_owned())
        );
        assert!(validate_custom_mirror_url("http://mirror.example.com/rd").is_err());
        assert!(validate_custom_mirror_url("https://127.0.0.1/rd").is_err());
        assert!(validate_custom_mirror_url("https://192.168.1.10/rd").is_err());
        assert!(validate_custom_mirror_url("https://10.0.0.1/rd").is_err());
        assert!(validate_custom_mirror_url("https://localhost/rd").is_err());
        assert!(validate_custom_mirror_url("https://user:pass@mirror.example.com/rd").is_err());
    }

    #[test]
    fn sha256sums_parser_matches_setup_and_portable_entries() {
        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let txt = format!("{}  RustDesk-P2P-1.5.3-x64-Setup.exe\n", hash);
        assert_eq!(
            parse_sha256sums_for_file(&txt, "RustDesk-P2P-1.5.3-x64-Setup.exe").as_deref(),
            Some(hash)
        );
        assert!(parse_sha256sums_for_file(&txt, "other.exe").is_none());
    }

    fn make_ustar_entry(name: &str, typeflag: u8, data: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        let nb = name.as_bytes();
        h[..nb.len()].copy_from_slice(nb);
        let size_oct = format!("{:011o}\0", data.len());
        h[124..136].copy_from_slice(size_oct.as_bytes());
        h[156] = typeflag;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        for b in &mut h[148..156] {
            *b = b' ';
        }
        let sum: u64 = h.iter().map(|&b| b as u64).sum();
        let chk = format!("{:06o}\0 ", sum);
        h[148..156].copy_from_slice(chk.as_bytes());

        let mut out = Vec::new();
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
        out
    }

    #[test]
    fn ustar_extractor_accepts_valid_files_and_blocks_traversal_symlink_ads_and_reserved_names() {
        let dir = std::env::temp_dir().join(format!(
            "rd_ustar_test_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();

        let mut good_tar = Vec::new();
        good_tar.extend_from_slice(&make_ustar_entry("RustDesk.exe", b'0', b"MZ-TEST"));
        good_tar.extend_from_slice(&make_ustar_entry("data/", b'5', b""));
        good_tar.extend_from_slice(&make_ustar_entry("data/app.txt", b'0', b"hello"));
        good_tar.extend_from_slice(&[0u8; 1024]);
        let mut cursor = io::Cursor::new(good_tar);
        extract_ustar_stream_strict(&mut cursor, &dir).expect("合法 ustar 包应成功解压");
        assert_eq!(fs::read(dir.join("RustDesk.exe")).unwrap(), b"MZ-TEST");
        assert_eq!(fs::read(dir.join("data").join("app.txt")).unwrap(), b"hello");

        // 拒绝路径穿越、符号链接、ADS 冒号、Windows 保留设备名、大小写碰撞
        for (bad_name, tflag) in [
            ("../evil.exe", b'0'),
            ("/abs/evil.exe", b'0'),
            ("link.exe", b'2'),
            ("a.txt:stream", b'0'),
            ("sub/CON.txt", b'0'),
        ] {
            let mut bad_tar = make_ustar_entry(bad_name, tflag, b"x");
            bad_tar.extend_from_slice(&[0u8; 1024]);
            let dst = dir.join("bad_case");
            let _ = fs::remove_dir_all(&dst);
            fs::create_dir_all(&dst).unwrap();
            let mut c = io::Cursor::new(bad_tar);
            assert!(
                extract_ustar_stream_strict(&mut c, &dst).is_err(),
                "必须拒绝恶意条目: {}",
                bad_name
            );
        }

        let mut dup_tar = Vec::new();
        dup_tar.extend_from_slice(&make_ustar_entry("App.dll", b'0', b"1"));
        dup_tar.extend_from_slice(&make_ustar_entry("app.dll", b'0', b"2"));
        dup_tar.extend_from_slice(&[0u8; 1024]);
        let dst_dup = dir.join("dup_case");
        fs::create_dir_all(&dst_dup).unwrap();
        let mut c_dup = io::Cursor::new(dup_tar);
        assert!(extract_ustar_stream_strict(&mut c_dup, &dst_dup).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
