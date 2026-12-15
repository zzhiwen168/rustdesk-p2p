/**
 * 文件功能：RustDesk 嵌入式 P2P 传输内核动态库（rustdesk_p2p.dll）稳定 C-ABI 头文件契约。
 *
 * 严格内存所有权、边界、线程安全与错误语义规范：
 * 1. 加载动态库后必须先校验 `rd_p2p_abi_version() == RD_P2P_ABI_VERSION`（当前为 2）。
 * 2. NUL 结尾字符串入参的扫描上限**包含末尾 NUL 终止符**：
 *    - `rd_p2p_start`: 最大 65536 字节（含 NUL）；
 *    - `peer_id` 参数: 最大 128 字节（含 NUL）。
 *    显式长度缓冲区入参 `rd_p2p_start_with_len`: `config_len` 按**纯 UTF-8 载荷字节数**计数（不含 NUL，最大 65536 字节）。
 * 3. 所有返回 `const char*` 的接口返回**只读**堆分配字符串：
 *    - 调用方严禁修改缓冲区内任何字节（严禁修改字符串长度或 NUL 终止符位置），严禁并发释放或二次释放；
 *    - 必须且仅能通过同加载实例导出的 `rd_p2p_free_string(ptr)` 释放一次。
 * 4. 线程本地错误契约（`rd_p2p_get_last_error`）：
 *    - 错误消息存储在调用线程本地存储（TLS），**必须在同一线程立即读取**，线程间完全隔离；
 *    - 全部业务入口（`rd_p2p_start`、`rd_p2p_start_with_len`、`rd_p2p_stop`、`rd_p2p_start_host_bridge`、
 *      `rd_p2p_open_client_tunnel`、`rd_p2p_peer_state`、`rd_p2p_virtual_ip_for_id`、`rd_p2p_get_status_json`）
 *      统一遵循：**成功时清空当前线程错误，失败（返回 `-1` 或 `NULL`）时写入明确错误说明**。
 * 5. 停机时限保证（`rd_p2p_stop`）：
 *    - 从 FFI 调用入口到返回统一执行 **5 秒总截止时间**（含生命周期锁等待、全部后台任务回收、实例卸载与运行时关闭）；
 *    - 若超预算未能确认完全清理，返回 `-1` 并保留可重试清理状态，不误报成功。
 */

#ifndef RUSTDESK_P2P_H
#define RUSTDESK_P2P_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RD_P2P_ABI_VERSION 2u
#define RD_P2P_MAX_CONFIG_JSON_CSTR_BYTES 65536u
#define RD_P2P_MAX_CONFIG_JSON_PAYLOAD_BYTES 65536u
#define RD_P2P_MAX_PEER_ID_CSTR_BYTES 128u

/** 返回当前动态库 C-ABI 版本号（调用方必须验证等于 RD_P2P_ABI_VERSION）。 */
uint32_t rd_p2p_abi_version(void);

/** 使用 NUL 结尾 UTF-8 JSON 配置启动嵌入式 P2P 引擎（扫描上限 64 KiB 含 NUL）。成功返回 0，失败返回 -1。 */
int rd_p2p_start(const char* config_json);

/** 使用显式载荷字节长度的 UTF-8 JSON 配置启动嵌入式 P2P 引擎（config_len 不含 NUL，上限 64 KiB）。成功返回 0，失败返回 -1。 */
int rd_p2p_start_with_len(const uint8_t* config_json, size_t config_len);

/**
 * 在入口起算 5 秒总截止时间内优雅停止并校验实例已完全卸载（涵盖锁等待、任务回收与运行时关闭）。
 * 返回 0 表示确认卸载完成；返回 -1 表示清理失败或超时（保留状态，可在同线程读取错误并重试）。
 */
int rd_p2p_stop(void);

/** 受控端绑定虚拟端口 21118 -> 本机 127.0.0.1:local_rustdesk_port。成功返回 0，失败返回 -1。 */
int rd_p2p_start_host_bridge(uint16_t local_rustdesk_port);

/**
 * 控制端为目标 peer_id 打开本地 127.0.0.1 回环桥接端口并写入 *out_local_port。
 * 前置条件：
 * - peer_id 必须为有效 NUL 结尾 UTF-8 字符串（最大 128 字节含 NUL）；
 * - out_local_port 必须非空、按 alignof(uint16_t) 对齐且可写，调用期间无并发读写竞争。
 * one_shot != 0 时先核验目标路由唯一性并预拨号远端虚拟 21118，失败立即返回 -1 触发原生回落。
 */
int rd_p2p_open_client_tunnel(const char* peer_id, int one_shot, uint16_t* out_local_port);

/** 查询指定目标 peer_id 状态：-1=调用失败或引擎未启动，0=离线/路由冲突，1=中继在线，2=P2P 直连。 */
int rd_p2p_peer_state(const char* peer_id);

/** 计算 peer_id 映射的只读确定性虚拟 IP 字符串（失败返回 NULL 并设线程错误，用毕调用 rd_p2p_free_string 释放一次）。 */
const char* rd_p2p_virtual_ip_for_id(const char* peer_id);

/** V2 零回环直连数据流打开接口（不暴露任何 127.0.0.1 端口）。成功返回 0 并写入 *out_stream_id，失败返回 -1。 */
int rd_p2p_stream_open(const char* peer_id, uint32_t timeout_ms, uint64_t* out_stream_id);

/** V2 零回环数据流读取：返回 0=成功（*out_read==0 表示 EOF），-2=超时，-1=错误。 */
int rd_p2p_stream_read(uint64_t stream_id, uint8_t* buf, size_t buf_len, uint32_t timeout_ms, size_t* out_read);

/** V2 零回环数据流写入：返回 0=成功并写入 *out_written，-2=超时，-1=错误。 */
int rd_p2p_stream_write(uint64_t stream_id, const uint8_t* buf, size_t buf_len, uint32_t timeout_ms, size_t* out_written);

/** V2 零回环数据流优雅半关闭写方向（发送 FIN）。 */
int rd_p2p_stream_shutdown(uint64_t stream_id);

/** V2 零回环数据流关闭并释放配额（幂等）。 */
int rd_p2p_stream_close(uint64_t stream_id);

/** 枚举当前主机可用物理网卡列表 JSON（用毕调用 rd_p2p_free_string 释放一次）。 */
const char* rd_p2p_list_physical_nics_json(void);

/** 获取当前引擎完整只读状态遥测 JSON（失败返回 NULL 并设线程错误，用毕调用 rd_p2p_free_string 释放一次）。 */
const char* rd_p2p_get_status_json(void);

/** 获取当前调用线程最近一次 FFI 失败的只读错误消息（线程本地存储，用毕调用 rd_p2p_free_string 释放一次）。 */
const char* rd_p2p_get_last_error(void);

/** 释放由本动态库同次加载实例分配的只读 const char* 指针（允许传 NULL，严禁修改内容或重复释放）。 */
void rd_p2p_free_string(const char* ptr);

#ifdef __cplusplus
}
#endif

#endif /* RUSTDESK_P2P_H */
