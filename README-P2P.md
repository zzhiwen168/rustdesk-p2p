# RustDesk 1.5.3 嵌入式 P2P 增强版（EasyTier No-TUN 内核集成）

本分支在开源 **RustDesk 1.5.3** 基础上，将 **EasyTier 2.7.1 纯用户态（No-TUN / smoltcp）P2P 穿透内核** 封装为独立 C-ABI 动态库 `rustdesk_p2p.dll` 并深度集成至客户端与受控端，重点优化 **手机 4G/5G 热点（对称型 NAT）↔ 家庭宽带（CGNAT）且本机开启代理 TUN（如 Clash Verge / Mihomo）** 下的 P2P 直连能力与远控流畅度。

## 核心特性

1. **纯用户态免虚拟网卡（No-TUN）+ 自动绕过 Clash TUN**：
   - 自动识别并绑定真实物理出口网卡，过滤 `Meta` / `Clash` / `Mihomo` / `Wintun` / `198.18.0.0/15` 等代理虚拟网卡，避免打洞流量被代理劫持；
   - 根据本机物理网卡 IPv6 能力自适应开关 `enable_ipv6`，纯 IPv4 宽带环境零报错运行。
2. **无缝一体化体验 + 安全回落**：
   - 控制端连接时优先通过嵌入式 P2P 通道建链（非消耗性 `peek` 验证受控端就绪），对端离线或极端双对称 NAT 不可达时自动无感回落原生 `hbbs/hbbr`，完整保留 RustDesk 原生端到端加密与鉴权。
3. **高安全边界**：
   - 编译期禁用 `kcp`/`quic` 隐式 `packet_proxy`；
   - Windows 受保护目录（`Program Files`）所有权与 DACL 校验、句柄级防重解析点/硬链接安装器与零明文窗口原子写配置；
   - 本仓库不含任何私人服务器地址、设备 ID、账号或密钥。

## 一键云端编译（GitHub Actions）

推送至 `p2p-*` 分支，或在 GitHub 仓库 `Actions` 页面手动触发 **`Build RustDesk Windows P2P (Embedded EasyTier)`**，构建完成后在产物（Artifacts）中下载：

- `rustdesk-p2p-windows-x64-setup`：全简体中文标准 Windows 安装程序 `RustDesk-P2P-1.5.3-x64-Setup.exe`
- `rustdesk-p2p-windows-x64-portable`：完整免安装目录包

## 自建 VPS 锚点部署模板

请参考 `server-deploy/` 目录：
- `server-deploy/anchor.toml.example`：锚点配置模板（使用 `openssl rand -hex 24` 生成专属高熵密钥）
- `server-deploy/rustdesk-p2p-anchor.service`：最小权限 `systemd` 服务沙箱配置
- `server-deploy/docker-compose.yml`：与原版 `hbbs/hbbr` 共存编排模板
