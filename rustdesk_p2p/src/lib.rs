//! 文件功能：rustdesk_p2p 嵌入式 P2P 传输内核库主入口，统一导出物理网卡防 TUN 保护器、引擎核心与 C-ABI 接口。

pub mod engine;
pub mod ffi;
pub mod physical_nic;
