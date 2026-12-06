# RustDesk P2P 增强版（嵌入式 EasyTier 双层加密直连）

[![Release](https://img.shields.io/github/v/release/zzhiwen168/rustdesk-p2p?label=Latest%20Release&color=brightgreen)](https://github.com/zzhiwen168/rustdesk-p2p/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-blue)](https://github.com/zzhiwen168/rustdesk-p2p/releases/latest)
[![Based on](https://img.shields.io/badge/Based%20on-RustDesk%201.5.3%20%2B%20EasyTier%202.7.1-orange)](#致谢与开源协议)

基于开源 **RustDesk 1.5.3** 深度集成 **EasyTier 2.7.1 纯用户态（No-TUN / smoltcp）P2P 穿透内核** 的 Windows x64 增强版本。

无需安装额外虚拟网卡驱动、无需改动自建 `hbbs` 服务端、无需常驻第三方伴侣软件——在 **手机 4G/5G 热点（对称型 NAT）↔ 家庭/公司宽带（CGNAT）且开启 Clash Verge / Mihomo TUN 代理** 的复杂网络环境下，打开客户端输入对方原 RustDesk 设备 ID 即可直接享受 **绕过代理、低延迟、双层端到端加密（🟢 绿盾牌）** 的远程桌面体验。

👉 **[前往 Releases 下载最新安装包（免登录直链）](https://github.com/zzhiwen168/rustdesk-p2p/releases/latest)**

---

## 一、解决的核心痛点

1. **复杂 NAT 下频繁被迫走中继**：手机热点（对称型 NAT）与宽带（CGNAT）互联时，原生打洞成功率低，被迫走服务器中继导致高延迟、画质压缩严重；
2. **开启代理 TUN 后流量被劫持**：本机开启 Clash Verge / Mihomo 等 TUN 虚拟网卡代理时，原版打洞和连接容易落入 `198.18.0.x` 虚拟网卡绕路，导致延迟飙升；
3. **第三方组网工具折腾成本高**：单独部署 WireGuard / Tailscale / EasyTier 往往需要额外安装虚拟网卡驱动、修改系统路由表、手动输入虚拟 IP 连接，还容易与系统代理冲突且触发 RustDesk “非安全直连”红盾牌提示。

---

## 二、核心改动一览

### 1. 嵌入式纯用户态 P2P 内核（`rustdesk_p2p.dll`）
- 将 **EasyTier 2.7.1** 裁剪封装为独立的 C-ABI 动态库（`rustdesk_p2p/`），全程运行在 **No-TUN + smoltcp 纯用户态网络栈**；
- 不安装任何虚拟网卡驱动、不修改 Windows 系统路由表，彻底杜绝与 Clash / VPN 冲突；
- 内置受控端与控制端无缝桥接（`src/p2p_bridge.rs`、`src/rendezvous_mediator.rs`），客户端启动后后台静默预热，输入原有 RustDesk 设备 ID 即可自动优先走 P2P 通道。

### 2. 真实物理网卡智能绑定（自动绕过 Clash TUN）
- `rustdesk_p2p/src/physical_nic.rs` 自动过滤 `Meta`、`Clash`、`Mihomo`、`Wintun`、`TAP`、`198.18.0.0/15` 等代理与虚拟网卡，锁定真实物理出口网卡直连外网；
- 按物理网卡是否具备已验证的公网 IPv6 能力自适应开关 `enable_ipv6`，纯 IPv4 宽带环境零报错运行。

### 3. 双层端到端加密 + `hbbs` 公钥验签（🟢 绿盾牌、零弹窗）
- **外层隧道加密**：EasyTier 私有网络强制开启 `enable_encryption = true`，基于用户自设高熵密钥（推荐 48 位随机十六进制）执行 AES-GCM 认证加密；
- **内层原生端到端加密**：控制端在打开嵌入式 P2P 隧道的同时，**并发**向原有 `hbbs` 拉取官方签发的设备公钥证书 `SignedIdPk`，受控端启用原生 `identity_handshake(secure=true)`，直接在 P2P 隧道上跑完 RustDesk 原版 `secure_connection` 双向公钥验签与独立会话密钥协商；
- **Fail-Closed 安全不降级**：若对端未升级旧版、公钥不匹配或验签异常，绝不静默降级为非加密直连，而是自动安全回落原生加密连接；**完全无需修改 VPS 上已有的 `hbbs` 服务端**。

### 4. 完整版 Windows 安装器与系统集成
- 提供全简体中文 **Inno Setup 6** 标准安装程序（`installer/rustdesk-p2p.iss`），固定安装至受保护目录 `C:\Program Files\RustDesk-P2P`，不覆盖已有官方版目录；
- 默认注册并启动 `LocalSystem` 权限的 `RustDesk` Windows 系统服务，写入 RustDesk 1.5.3 `InstallState` 与真实 `BuildDate`，**彻底消除左下角“未安装版本”提示，完整支持 UAC 弹窗、管理员窗口与锁屏界面控键鼠**；
- 首次注册服务自动继承当前用户既有的设备 ID 与自建服务器设置，覆盖升级前自动平滑停服并保留密钥与全部配置，卸载时严格校验归属绝不误删其他版本；
- 完整保留官方全部界面 SVG/PNG 图标、虚拟显示器 `usbmmidd_v2`、远程打印驱动 `printer_driver_adapter.dll` 与隐私模式置顶组件 `WindowInjection.dll`；
- 内置防覆盖保护：检测到同目录存在 `rustdesk_p2p.dll` 时自动屏蔽上游官方自动更新，避免被静默覆写回原版。

### 5. 纵深安全边界加固
- **受保护目录与 ACL 校验**：提权/系统服务进程加载 `rustdesk_p2p.dll` 前，通过 `SHGetKnownFolderPath` + `GetNamedSecurityInfoW` 逐级核验祖先目录及同目录全部 `.dll` 的重解析点、所有者与 DACL，防止 DLL 劫持；
- **零明文窗口独占写配置**：安装向导写入 `config/p2p_config.json` 时先独占创建空文件并施加 Protected DACL（仅 `SYSTEM`、`Administrators` 与当前授权桌面用户可读），验证无误后再刷盘并原子替换；
- **收窄攻击面**：编译期关闭 `kcp`/`quic` 隐式 `packet_proxy`，全仓库 100% 脱敏，不含任何私人服务器地址、设备 ID、账号或密钥。

---

## 三、最终实际效果对比

| 对比维度 | 原版 RustDesk 1.5.3（热点 + 宽带 + Clash TUN） | RustDesk P2P 增强版（`v1.5.3-p2p.4`） |
| :--- | :--- | :--- |
| **实际传输路径** | 被代理 TUN 劫持绕路，被迫走 `hbbr` 中继 | 自动锁定物理网卡绕过 Clash TUN，走嵌入式 EasyTier P2P 通道（0 流量经 `hbbr`） |
| **握手与首包延迟** | 典型约 `260 ~ 340 ms` | 跨网实测降至约 **`105 ~ 145 ms`**（降幅约 55% ~ 65%） |
| **加密与身份认证** | 单层 RustDesk 端到端加密 | **双层真端到端加密**（EasyTier AES-GCM + 原生 `hbbs` `SignedIdPk` 🟢 绿盾牌、零弹窗） |
| **视频与操控体验** | 高延迟下易掉帧模糊 | 支持 **H264 D3D11VA 硬解**（首帧 < 1s）、完整 UAC / 锁屏键鼠控制 |
| **部署与日常使用** | 额外开组网工具需手输虚拟 IP | 装完即用，直接输入对方原 RustDesk 设备 ID 即可连接 |
| **弱网兜底能力** | 依赖单一路径 | 对端未启用或极端网络异常时自动无感回落原生 `hbbs/hbbr` |

---

## 四、快速上手

### 第 1 步：在自建 VPS 部署轻量 P2P 锚点（与原版 `hbbs/hbbr` 共存）
参考 [`server-deploy/`](server-deploy/) 中的部署模板：
1. 生成你的专属 48 位高熵随机密钥（请勿使用示例密钥）：
   ```bash
   openssl rand -hex 24
   ```
2. 按 `server-deploy/anchor.toml.example` 配置锚点（默认监听 `TCP/UDP 21119`），并使用 `server-deploy/rustdesk-p2p-anchor.service` 以低权限用户运行（或用 `server-deploy/docker-compose.yml` 与 `hbbs/hbbr` 一起编排）；
3. 在 VPS 防火墙放行 `21119/tcp` 与 `21119/udp`。

### 第 2 步：在两端电脑安装增强版
1. 从 [**Releases 页面**](https://github.com/zzhiwen168/rustdesk-p2p/releases/latest) 下载 `RustDesk-P2P-1.5.3-x64-Setup.exe`；
2. 双击安装，保持默认勾选 **「注册为 Windows 系统服务」**；
3. 在向导 **「嵌入式 P2P 私有网络配置」** 页填入你的 3 项私有参数（两端保持一致）：
   - **自建锚点地址**：`tcp://your-vps-ip:21119`
   - **私有网络名称**：`your-private-mesh-name`
   - **私有网络密钥**：第 1 步生成的 48 位随机密钥
   > 后续版本**直接双击覆盖安装**即可原地无损升级，该页留空会自动保留原有密钥与全部配置。

### 第 3 步：直接连接
- 在主界面输入对方原有的 RustDesk 设备 ID 点击连接即可；
- 如之前曾对该设备勾选过「强制使用中继」，请先在设备卡片右上角 `⋮` 取消勾选；
- 连接成功后，标题栏显示 **🟢 绿盾牌 + `加密直连 (EasyTier-P2P...)`** 及完整加密指纹，建议将视频编码设为 **自动** 或 **H264** 以开启硬件解码。

---

## 五、仓库核心改动目录说明

| 路径 | 作用说明 |
| :--- | :--- |
| [`rustdesk_p2p/`](rustdesk_p2p/) | 嵌入式 EasyTier 2.7.1 纯用户态内核、物理网卡保护器、C-ABI 动态库及离线安全回归测试脚本 |
| [`src/p2p_bridge.rs`](src/p2p_bridge.rs) | RustDesk 侧安全动态库加载层（目录/所有者/DACL 校验、角色生命周期锁、默认开关控制） |
| [`src/client.rs`](src/client.rs) | 控制端并发建 P2P 隧道 + `hbbs` 拉取 `SignedIdPk` + 原生 `secure_connection` 绿盾牌双层加密握手 |
| [`src/rendezvous_mediator.rs`](src/rendezvous_mediator.rs) | 受控端本地回环桥接服务（启用 `secure=true` 原生公钥握手）与停服联动管理 |
| [`src/common.rs`](src/common.rs) | 存在嵌入式 P2P 动态库时屏蔽上游官方自动更新，防止覆写回原版 |
| [`installer/rustdesk-p2p.iss`](installer/rustdesk-p2p.iss) | 全简体中文 Inno Setup 6 安装程序（句柄级 ACL 防护、零明文窗口写配置、系统服务注册与安全卸载） |
| [`server-deploy/`](server-deploy/) | 自建 VPS 低权限锚点配置模板、`systemd` 沙箱单元与 Docker Compose 编排 |
| [`.github/workflows/build-windows-p2p.yml`](.github/workflows/build-windows-p2p.yml) | 全自动 Windows x64 编译、284 项核心单测、图标/组件完整性门禁与安装包打包流水线 |
| [`.github/workflows/publish-release.yml`](.github/workflows/publish-release.yml) | 复用已验收构建产物秒级发布 GitHub Release 与 `SHA256SUMS.txt` |

---

## 六、云端自动化构建与发版

本仓库已配置完整 GitHub Actions 流水线（兼容原生 SHA-256 与 SHA-1 仓库）：
- 推送至 `p2p-*` 分支或手动触发 **`Build RustDesk Windows P2P (Embedded EasyTier)`**，自动完成 `rustdesk_p2p.dll` 编译校验、RustDesk 核心与 Flutter 打包、官方组件与 SVG 图标门禁、串行单测回归及 Inno Setup 打包；
- 构建通过后推送 `v*` 标签即可通过 **`Publish GitHub Release (From Verified Build)`** 在 30 秒内自动发布正式 Release。

---

## 致谢与开源协议

- 本项目基于开源远程桌面软件 [**RustDesk**](https://github.com/rustdesk/rustdesk)（v1.5.3）与开源去中心化组网内核 [**EasyTier**](https://github.com/EasyTier/EasyTier)（v2.7.1）二次开发，特此向两个优秀的上游开源社区致敬。
- 遵循上游 [**GNU AGPL-3.0**](LICENCE) 开源许可证发布；请仅在合法合规、获得授权的自有设备上使用本软件。
