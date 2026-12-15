//! 文件功能：RustDesk 嵌入式 P2P 独立实测与伴侣桥接工具（rustdesk_p2p_poc）。
//!
//! 安全说明：
//! 为防止密钥被 Shell 命令历史、进程列表（ps/TaskManager）或崩溃诊断采集，本程序已移除命令行 `--secret` 参数，
//! 私有网络密钥仅允许通过以下两种受保护方式提供：
//! 1. 受 NTFS ACL 保护的配置文件 `--config <path>` 或程序同目录下的 `p2p_config.json`（推荐）；
//! 2. 进程环境变量 `RUSTDESK_P2P_SECRET`（用于自动化测试或受控启动器注入）。

use std::{fs, path::PathBuf, thread, time::Duration};

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand, ValueEnum};
use rustdesk_p2p::engine::{P2pConfig, P2pEngine, rustdesk_id_to_virtual_ip};
use serde::Deserialize;

#[derive(Parser, Debug)]
#[command(name = "rustdesk_p2p_poc", about = "RustDesk 嵌入式 P2P 内核实测与伴侣桥接工具")]
struct Cli {
    /// 可选 JSON 配置文件路径（默认尝试读取程序同目录下的 p2p_config.json）
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// 覆盖私有网络名（也可通过环境变量 RUSTDESK_P2P_NETWORK 或 p2p_config.json 提供）
    #[arg(long, global = true)]
    network: Option<String>,
    /// 覆盖自建锚点地址，例如 tcp://203.0.113.10:21119（也可通过 RUSTDESK_P2P_ANCHOR 或配置文件提供）
    #[arg(long, global = true)]
    anchor: Option<String>,

    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Deserialize, Default)]
struct LocalFileConfig {
    anchor: Option<String>,
    network_name: Option<String>,
    network_secret: Option<String>,
    local_id: Option<String>,
    target_id: Option<String>,
    rustdesk_port: Option<u16>,
    listen_port: Option<u16>,
}

#[derive(ValueEnum, Clone, Debug)]
enum RunMode {
    /// 内置高吞吐/延迟基准测试模式
    Bench,
    /// 桥接本机 RustDesk 端口模式（零改动配合官方 RustDesk 体验 P2P）
    Bridge,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 单端网络与锚点连通性体检（运行指定秒数后自动退出并输出 NAT 类型与节点列表）
    Probe {
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value_t = 12)]
        seconds: u64,
        #[arg(long, default_value_t = true)]
        bypass_tun: bool,
    },
    /// 受控端模式
    Host {
        #[arg(long)]
        id: Option<String>,
        #[arg(long, value_enum, default_value_t = RunMode::Bridge)]
        mode: RunMode,
        #[arg(long)]
        rustdesk_port: Option<u16>,
    },
    /// 控制端模式
    Client {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long, value_enum, default_value_t = RunMode::Bench)]
        mode: RunMode,
        #[arg(long)]
        listen_port: Option<u16>,
        #[arg(long, default_value_t = 8)]
        bench_secs: u64,
    },
    /// 双向互控模式（推荐：同一台电脑同时开启受控端与控制端桥接，两端配置完全对称，随时互相控制）
    Dual {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        rustdesk_port: Option<u16>,
        #[arg(long)]
        listen_port: Option<u16>,
    },
}

fn load_file_config(explicit: Option<&PathBuf>) -> Result<LocalFileConfig> {
    let candidate = if let Some(p) = explicit {
        if !p.exists() {
            return Err(anyhow!("指定的配置文件不存在: {}", p.display()));
        }
        Some(p.clone())
    } else {
        // 优先查找受 ACL 保护的 config/p2p_config.json，其次兼容程序同级 p2p_config.json
        std::env::current_exe().ok().and_then(|e| {
            let dir = e.parent()?;
            let sub = dir.join("config").join("p2p_config.json");
            if sub.is_file() {
                return Some(sub);
            }
            let root = dir.join("p2p_config.json");
            if root.is_file() {
                return Some(root);
            }
            None
        })
    };

    let Some(path) = candidate else {
        return Ok(LocalFileConfig::default());
    };
    let text = fs::read_to_string(&path)
        .with_context(|| format!("读取配置文件失败: {}", path.display()))?;
    let trimmed = text.trim_start_matches('\u{feff}');
    serde_json::from_str(trimmed)
        .with_context(|| format!("解析 JSON 配置文件失败: {}", path.display()))
}

fn resolve_p2p_config(
    cli: &Cli,
    file_cfg: &LocalFileConfig,
    id: String,
    bypass_tun: bool,
) -> Result<P2pConfig> {
    let anchor = cli
        .anchor
        .clone()
        .or_else(|| {
            std::env::var("RUSTDESK_P2P_ANCHOR")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| file_cfg.anchor.clone())
        .ok_or_else(|| {
            anyhow!("未提供锚点地址，请通过 --anchor、环境变量 RUSTDESK_P2P_ANCHOR 或 p2p_config.json 配置")
        })?;

    let network_name = cli
        .network
        .clone()
        .or_else(|| {
            std::env::var("RUSTDESK_P2P_NETWORK")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| file_cfg.network_name.clone())
        .ok_or_else(|| {
            anyhow!("未提供私有网络名，请通过 --network、环境变量 RUSTDESK_P2P_NETWORK 或 p2p_config.json 配置")
        })?;

    // 密钥仅允许通过受保护配置文件或环境变量提供，禁止命令行明文传入
    let network_secret = std::env::var("RUSTDESK_P2P_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| file_cfg.network_secret.clone())
        .ok_or_else(|| {
            anyhow!("未提供私有网络密钥，请在受 ACL 保护的 p2p_config.json 或环境变量 RUSTDESK_P2P_SECRET 中配置")
        })?;

    Ok(P2pConfig {
        local_id: id,
        anchor_peers: vec![anchor],
        network_name,
        network_secret,
        preferred_physical_nic: None,
        egress_policy: Some(if bypass_tun {
            rustdesk_p2p::physical_nic::EgressPolicy::BypassLocalProxyTun
        } else {
            rustdesk_p2p::physical_nic::EgressPolicy::SystemDefault
        }),
        bypass_tun_proxy: bypass_tun,
        enable_kcp_proxy: false,
        enable_quic_proxy: false,
        default_protocol: "udp".to_owned(),
        enable_udp_fec: false,
        dataplane_tcp_buffer_bytes: 1024 * 1024,
        copy_buffer_bytes: 128 * 1024,
        multi_thread_count: 4,
        stun_servers: Vec::new(),
    })
}

fn print_status(engine: &P2pEngine) {
    let st = engine.collect_status();
    println!(
        "\n[状态快照] 本机ID={} | 虚拟IP={} | NAT类型={} | 公网IPv4={:?} | 网卡降级={} | 物理网卡={:?}",
        st.local_id,
        st.local_virtual_ip,
        st.udp_nat_type,
        st.public_ipv4,
        st.nic_degraded,
        st.physical_nic.as_ref().map(|n| format!(
            "{} (idx={}, ip={:?}, route_ok={})",
            n.name, n.index, n.ipv4, n.route_verified
        ))
    );
    if st.peers.is_empty() {
        println!("  (暂无已发现对端节点)");
    } else {
        for p in &st.peers {
            let tag = if p.is_p2p_direct { "P2P直连" } else { "中继Relay" };
            println!(
                "  - 节点 {:20} | 虚拟IP {:15} | 状态: {:9} (cost={}) | 协议: {:?} | 延迟: {:.1}ms | 丢包: {:.2}%",
                p.hostname,
                p.virtual_ip,
                tag,
                p.cost,
                p.tunnel_protos,
                p.latency_ms,
                p.loss_rate * 100.0
            );
        }
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,easytier=warn")),
        )
        .init();

    let cli = Cli::parse();
    let file_cfg = load_file_config(cli.config.as_ref())?;

    match &cli.cmd {
        Commands::Probe {
            id,
            seconds,
            bypass_tun,
        } => {
            let local_id = id
                .clone()
                .or_else(|| file_cfg.local_id.clone())
                .unwrap_or_else(|| "probe-node".to_owned());
            let cfg = resolve_p2p_config(&cli, &file_cfg, local_id.clone(), *bypass_tun)?;
            println!(
                "启动单端 P2P 引擎体检: id={}, anchor={:?}, bypass_tun={}",
                local_id, cfg.anchor_peers, bypass_tun
            );
            let engine = P2pEngine::start(cfg)?;
            for i in 1..=*seconds {
                thread::sleep(Duration::from_secs(1));
                if i % 3 == 0 || i == *seconds {
                    print_status(&engine);
                }
            }
            if let Err(e) = engine.stop() {
                eprintln!("[WARN] 停止 P2P 引擎时出现告警: {e:#}");
            }
        }
        Commands::Host {
            id,
            mode,
            rustdesk_port,
        } => {
            let local_id = id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| file_cfg.local_id.clone().filter(|s| !s.trim().is_empty()))
                .ok_or_else(|| anyhow!("请通过 --id 或 p2p_config.json 提供本机 RustDesk ID"))?;
            let rd_port = rustdesk_port.or(file_cfg.rustdesk_port).unwrap_or(21118);
            let cfg = resolve_p2p_config(&cli, &file_cfg, local_id.clone(), true)?;
            let engine = P2pEngine::start(cfg)?;
            match mode {
                RunMode::Bench => {
                    engine.start_echo_benchmark_server()?;
                    println!(
                        "\n>>> 受控端压测服务已就绪！本机 ID={}, 虚拟 IP={} <<<",
                        local_id,
                        engine.local_virtual_ip()
                    );
                }
                RunMode::Bridge => {
                    engine.start_host_bridge(rd_port)?;
                    println!(
                        "\n>>> 受控端 RustDesk 桥接已就绪！本机 ID={}, 虚拟 IP={} -> 127.0.0.1:{} <<<",
                        local_id,
                        engine.local_virtual_ip(),
                        rd_port
                    );
                }
            }
            loop {
                thread::sleep(Duration::from_secs(5));
                print_status(&engine);
            }
        }
        Commands::Client {
            id,
            target,
            mode,
            listen_port,
            bench_secs,
        } => {
            let local_id = id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| file_cfg.local_id.clone().filter(|s| !s.trim().is_empty()))
                .ok_or_else(|| anyhow!("请通过 --id 或 p2p_config.json 提供控制端 ID"))?;
            let target_id = target
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| file_cfg.target_id.clone().filter(|s| !s.trim().is_empty()))
                .ok_or_else(|| anyhow!("请通过 --target 或 p2p_config.json 提供目标受控端 ID"))?;
            let l_port = listen_port.or(file_cfg.listen_port).unwrap_or(21128);
            let cfg = resolve_p2p_config(&cli, &file_cfg, local_id, true)?;
            let engine = P2pEngine::start(cfg)?;
            let target_vip = rustdesk_id_to_virtual_ip(&target_id);
            println!("目标受控端 ID={} 映射虚拟 IP={}", target_id, target_vip);

            println!("正在等待目标节点上线并建立 P2P 直连...");
            for sec in 1..=20 {
                let state = engine.peer_connection_state(&target_id).unwrap_or(0);
                if sec % 2 == 0 || state == 2 {
                    print_status(&engine);
                }
                if state == 2 {
                    println!(">>> 已在 {} 秒内成功建立 P2P 直连！<<<", sec);
                    break;
                }
                thread::sleep(Duration::from_secs(1));
            }

            match mode {
                RunMode::Bench => {
                    println!("开始执行 {} 秒端到端接收确认吞吐与 RTT 压测...", bench_secs);
                    let (avg_rtt, mbps) = engine.run_benchmark(&target_id, *bench_secs)?;
                    print_status(&engine);
                    println!(
                        "\n================ 压测结论 ================\n平均应用层 RTT: {:.2} ms\n接收端确认吞吐: {:.2} Mbps\n==========================================",
                        avg_rtt, mbps
                    );
                    if let Err(e) = engine.stop() {
                        eprintln!("[WARN] 停止 P2P 引擎时出现告警: {e:#}");
                    }
                }
                RunMode::Bridge => {
                    let port = engine.open_client_tunnel(&target_id, l_port, false)?;
                    println!(
                        "\n>>> 本地 P2P 桥接已开启！请直接在 RustDesk 控制端输入 127.0.0.1:{} 进行连接 <<<",
                        port
                    );
                    loop {
                        thread::sleep(Duration::from_secs(5));
                        print_status(&engine);
                    }
                }
            }
        }
        Commands::Dual {
            id,
            target,
            rustdesk_port,
            listen_port,
        } => {
            let local_id = id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| file_cfg.local_id.clone().filter(|s| !s.trim().is_empty()))
                .ok_or_else(|| anyhow!("请通过 --id 或 p2p_config.json 提供本机 RustDesk ID"))?;
            let target_id = target
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| file_cfg.target_id.clone().filter(|s| !s.trim().is_empty()));
            let rd_port = rustdesk_port.or(file_cfg.rustdesk_port).unwrap_or(21118);
            let l_port = listen_port.or(file_cfg.listen_port).unwrap_or(21128);

            if let Some(ref tid) = target_id {
                if tid.trim() == local_id.trim() {
                    return Err(anyhow!("对方电脑 ID 不能与本机 RustDesk ID 相同（当前均为 {}）", local_id));
                }
            }

            let cfg = resolve_p2p_config(&cli, &file_cfg, local_id.clone(), true)?;
            let engine = P2pEngine::start(cfg)?;

            // 1. 始终开启受控端桥接：允许对方随时通过 P2P 连入控制本机
            engine.start_host_bridge(rd_port)?;

            // 2. 若填写了对方电脑 ID，同时开启控制端本地桥接端口：允许本机随时控制对方
            if let Some(ref tid) = target_id {
                let target_vip = rustdesk_id_to_virtual_ip(tid);
                let bound_port = engine.open_client_tunnel(tid, l_port, false)?;
                println!(
                    "\n>>> 双向 P2P 互控已就绪！本机 ID={} (虚拟IP={}, 可被控->127.0.0.1:{}) | 对方 ID={} (虚拟IP={}) | 本地控制入口=127.0.0.1:{} <<<",
                    local_id,
                    engine.local_virtual_ip(),
                    rd_port,
                    tid,
                    target_vip,
                    bound_port
                );
            } else {
                println!(
                    "\n>>> 受控端 RustDesk 桥接已就绪！本机 ID={}, 虚拟 IP={} -> 127.0.0.1:{}（未填对方 ID，当前仅等待对方连入）<<<",
                    local_id,
                    engine.local_virtual_ip(),
                    rd_port
                );
            }

            let mut announced_direct = false;
            loop {
                thread::sleep(Duration::from_secs(4));
                print_status(&engine);
                if let Some(ref tid) = target_id {
                    let st = engine.peer_connection_state(tid).unwrap_or(0);
                    if st == 2 && !announced_direct {
                        announced_direct = true;
                        println!(
                            ">>> 已与对方电脑(ID={})成功建立双向 P2P 直连！两边均可直接在原版 RustDesk 输入 127.0.0.1:{} 互相控制 <<<",
                            tid, l_port
                        );
                    } else if st != 2 {
                        announced_direct = false;
                    }
                }
            }
        }
    }

    Ok(())
}
