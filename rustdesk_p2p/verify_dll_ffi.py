#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
文件功能：RustDesk 嵌入式 P2P 动态库（rustdesk_p2p.dll）C-ABI 安全、并发与全路径自动化验证脚本。
设计要求：
- 全程使用显式 `require()` 检查（严禁使用 `assert`，确保 `python -O` 同样 100% 执行门禁）。
- 自动计算并打印被检 DLL 的 SHA-256 哈希，确保每次验收日志精确绑定到二进制产物。
- 离线模式 (`--offline-only`) 覆盖：
  1. ABI v1、未启动态安全返回；
  2. 空指针、过短密钥、已撤销弱密钥拒绝校验；
  3. 确定性虚拟 IP 映射；
  4. `LAST_ERROR` 契约校验：失败后调用成功必清空 `LAST_ERROR`，且多线程间 `LAST_ERROR` 严格隔离。
- 完整联机模式（缺少 `--poc-exe` 时直接失败，绝不跳过）额外覆盖：
  5. 多线程并发 `start_host_bridge` + 并发 `get_status_json` 无死锁校验；
  6. 真实双节点路径（使用单调时钟与子进程存活门禁）：
     - 离线节点 `one_shot=1` 在路由核验阶段失败返回 -1；
     - 已知在线对端（前后均验证 `peer_state > 0`）未监听 21118 时 `one_shot=1` 确实到达数据平面拨号阶段并返回 -1；
     - 已知在线对端开启 21118 后 `one_shot=1` 成功返回临时端口，并通过循环 `recv_exact` 完成完整 Ping 回显；
  7. 并发 `start`/`stop` 测量 `rd_p2p_stop()` 真实入口到返回耗时满足 5 秒截止时间边界，停机后验证端口真实释放且拒绝建链。
"""

import argparse
import concurrent.futures
import ctypes
import hashlib
import json
import os
import socket
import subprocess
import sys
import threading
import time

# 英文 Windows Runner（如 GitHub Actions windows-2022）默认终端编码为 cp1252，
# 强制切换标准输出/错误流为 UTF-8，避免打印中文校验日志时触发 charmap UnicodeEncodeError。
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(f"[FAIL] {message}")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def recv_exact(sock: socket.socket, expected_len: int) -> bytes:
    buf = bytearray()
    while len(buf) < expected_len:
        chunk = sock.recv(expected_len - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def bind_api(lib: ctypes.CDLL) -> None:
    lib.rd_p2p_abi_version.argtypes = []
    lib.rd_p2p_abi_version.restype = ctypes.c_uint32

    lib.rd_p2p_start.argtypes = [ctypes.c_char_p]
    lib.rd_p2p_start.restype = ctypes.c_int

    lib.rd_p2p_start_with_len.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.rd_p2p_start_with_len.restype = ctypes.c_int

    lib.rd_p2p_stop.argtypes = []
    lib.rd_p2p_stop.restype = ctypes.c_int

    lib.rd_p2p_start_host_bridge.argtypes = [ctypes.c_uint16]
    lib.rd_p2p_start_host_bridge.restype = ctypes.c_int

    lib.rd_p2p_open_client_tunnel.argtypes = [
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_uint16),
    ]
    lib.rd_p2p_open_client_tunnel.restype = ctypes.c_int

    lib.rd_p2p_peer_state.argtypes = [ctypes.c_char_p]
    lib.rd_p2p_peer_state.restype = ctypes.c_int

    lib.rd_p2p_virtual_ip_for_id.argtypes = [ctypes.c_char_p]
    lib.rd_p2p_virtual_ip_for_id.restype = ctypes.c_void_p

    lib.rd_p2p_stream_open.argtypes = [
        ctypes.c_char_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.rd_p2p_stream_open.restype = ctypes.c_int

    lib.rd_p2p_stream_read.argtypes = [
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.rd_p2p_stream_read.restype = ctypes.c_int

    lib.rd_p2p_stream_write.argtypes = [
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.rd_p2p_stream_write.restype = ctypes.c_int

    lib.rd_p2p_stream_shutdown.argtypes = [ctypes.c_uint64]
    lib.rd_p2p_stream_shutdown.restype = ctypes.c_int

    lib.rd_p2p_stream_close.argtypes = [ctypes.c_uint64]
    lib.rd_p2p_stream_close.restype = ctypes.c_int

    lib.rd_p2p_list_physical_nics_json.argtypes = []
    lib.rd_p2p_list_physical_nics_json.restype = ctypes.c_void_p

    lib.rd_p2p_get_status_json.argtypes = []
    lib.rd_p2p_get_status_json.restype = ctypes.c_void_p

    lib.rd_p2p_get_last_error.argtypes = []
    lib.rd_p2p_get_last_error.restype = ctypes.c_void_p

    lib.rd_p2p_free_string.argtypes = [ctypes.c_void_p]
    lib.rd_p2p_free_string.restype = None


def is_local_port_listening(port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    finally:
        s.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="rustdesk_p2p.dll C-ABI 安全、并发与全路径验证")
    parser.add_argument(
        "--dll",
        default=os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "dist", "rustdesk_p2p.dll")
        ),
        help="待验证的 rustdesk_p2p.dll 路径",
    )
    parser.add_argument(
        "--offline-only",
        action="store_true",
        help="仅执行离线安全契约校验（适用于 CI 环境）",
    )
    parser.add_argument(
        "--poc-exe",
        default=os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "dist", "rustdesk_p2p_poc.exe")
        ),
        help="联机双端测试所用的 rustdesk_p2p_poc.exe 路径（联机模式必选且必须存在）",
    )
    args = parser.parse_args()

    dll_path = os.path.abspath(args.dll)
    require(os.path.exists(dll_path), f"未找到动态库: {dll_path}")
    dll_sha256 = sha256_file(dll_path)

    print(f"[1/9] 加载动态库: {dll_path} (SHA256={dll_sha256})")
    lib = ctypes.CDLL(dll_path)
    bind_api(lib)

    def take_str(ptr: int) -> str:
        if not ptr:
            return ""
        val = ctypes.cast(ptr, ctypes.c_char_p).value.decode("utf-8", errors="replace")
        lib.rd_p2p_free_string(ptr)
        return val

    bg_procs = []
    try:
        # 1. ABI v2 版本契约校验与未启动态安全返回校验
        abi_ver = lib.rd_p2p_abi_version()
        print(f"[2/9] ABI 版本校验: rd_p2p_abi_version() = {abi_ver}")
        require(abi_ver == 2, f"期望 ABI 版本 2，实际 {abi_ver}")

        nics_list = json.loads(take_str(lib.rd_p2p_list_physical_nics_json()))
        require(isinstance(nics_list, list), f"物理网卡列表返回值应为 JSON 数组，实际 {type(nics_list)}")
        print(f"      物理网卡枚举成功: count={len(nics_list)}")

        idle_sid = ctypes.c_uint64(0)
        require(
            lib.rd_p2p_stream_open(b"100000002", 1000, ctypes.byref(idle_sid)) == -1,
            "未启动时 stream_open 应返回 -1",
        )
        require(
            lib.rd_p2p_stream_close(999999) == 0,
            "未启动时 stream_close 应幂等返回 0",
        )

        st_idle = json.loads(take_str(lib.rd_p2p_get_status_json()))
        require(st_idle.get("running") is False, f"未启动时状态应为 running=false，实际 {st_idle}")
        require(lib.rd_p2p_peer_state(b"100000002") == -1, "未启动时 peer_state 应返回 -1")
        require(len(take_str(lib.rd_p2p_get_last_error())) > 0, "未启动时 peer_state 失败未设置 LAST_ERROR")
        idle_port = ctypes.c_uint16(0)
        require(
            lib.rd_p2p_open_client_tunnel(b"100000002", 1, ctypes.byref(idle_port)) == -1,
            "未启动时 open_client_tunnel 应返回 -1",
        )

        # 2. 安全负向测试：空指针、过短密钥、已撤销弱密钥均必须拒绝
        require(lib.rd_p2p_start(None) == -1, "空指针未拦截")
        require(lib.rd_p2p_start_with_len(None, 0) == -1, "空缓冲区未拦截")
        require(lib.rd_p2p_virtual_ip_for_id(None) is None, "virtual_ip_for_id 空指针未返回 NULL")
        require(len(take_str(lib.rd_p2p_get_last_error())) > 0, "virtual_ip_for_id 失败未设置 LAST_ERROR")

        short_cfg = json.dumps({
            "local_id": "100000001-short",
            "anchor_peers": ["tcp://203.0.113.10:21119"],
            "network_name": "rustdesk-p2p-test",
            "network_secret": "short123",
        }).encode("utf-8")
        rc_short = lib.rd_p2p_start_with_len(short_cfg, len(short_cfg))
        err_short = take_str(lib.rd_p2p_get_last_error())
        print(f"[3/9] 过短密钥拦截: rc={rc_short}, msg={err_short}")
        require(rc_short == -1 and len(err_short) > 0, "过短密钥未被拒绝")

        revoked_cfg = json.dumps({
            "local_id": "100000001-revoked",
            "anchor_peers": ["tcp://203.0.113.10:21119"],
            "network_name": "rustdesk-p2p-test",
            "network_secret": "rd_anchor_2026_sec",
        }).encode("utf-8")
        rc_revoked = lib.rd_p2p_start_with_len(revoked_cfg, len(revoked_cfg))
        err_revoked = take_str(lib.rd_p2p_get_last_error())
        print(f"      撤销密钥拦截: rc={rc_revoked}, msg={err_revoked}")
        require(rc_revoked == -1 and len(err_revoked) > 0, "已撤销公开示例密钥未被拒绝")

        # 显式指定不存在物理网卡必须 Fail-Closed 拒绝启动，严禁静默回退
        fail_closed_cfg = json.dumps({
            "local_id": "100000001-failclosed",
            "anchor_peers": ["udp://203.0.113.10:21119"],
            "network_name": "rustdesk-p2p-test",
            "network_secret": "0123456789abcdef01234567",
            "egress_policy": "force_physical_interface",
            "preferred_physical_nic": "__nonexistent_nic_guard__",
        }).encode("utf-8")
        rc_fc = lib.rd_p2p_start_with_len(fail_closed_cfg, len(fail_closed_cfg))
        err_fc = take_str(lib.rd_p2p_get_last_error())
        print(f"      指定不存在物理口 Fail-Closed 拦截: rc={rc_fc}, msg={err_fc}")
        require(rc_fc == -1 and len(err_fc) > 0, "指定不存在物理网卡未 Fail-Closed 拦截")

        # 物理出口模式禁止连接 198.18.0.0/15 Fake-IP 锚点
        fake_ip_cfg = json.dumps({
            "local_id": "100000001-fakeip",
            "anchor_peers": ["udp://198.18.0.66:21119"],
            "network_name": "rustdesk-p2p-test",
            "network_secret": "0123456789abcdef01234567",
            "egress_policy": "bypass_local_proxy_tun",
        }).encode("utf-8")
        rc_fake = lib.rd_p2p_start_with_len(fake_ip_cfg, len(fake_ip_cfg))
        err_fake = take_str(lib.rd_p2p_get_last_error())
        print(f"      物理出口 Fake-IP 锚点拦截: rc={rc_fake}, msg={err_fake}")
        require(rc_fake == -1 and len(err_fake) > 0, "物理出口 Fake-IP 锚点未被拒绝")

        # 3. 确定性虚拟 IP 映射 + LAST_ERROR 失败后成功清空与多线程隔离验证
        vip_a = take_str(lib.rd_p2p_virtual_ip_for_id(b"100000001"))
        require(take_str(lib.rd_p2p_get_last_error()) == "", "成功调用 virtual_ip_for_id 后未清空 LAST_ERROR")
        vip_b = take_str(lib.rd_p2p_virtual_ip_for_id(b"100000002"))
        print(f"[4/9] 确定性虚拟 IP 映射: 100000001 -> {vip_a}, 100000002 -> {vip_b}")
        require(
            vip_a.startswith("10.144.") and vip_b.startswith("10.144.") and vip_a != vip_b,
            "确定性虚拟 IP 映射异常",
        )

        # 验证线程本地错误严格隔离：子线程触发错误不得污染主线程已清空的 LAST_ERROR
        child_err_box = []

        def trigger_child_error():
            lib.rd_p2p_start(None)
            child_err_box.append(take_str(lib.rd_p2p_get_last_error()))

        t_err = threading.Thread(target=trigger_child_error)
        t_err.start()
        t_err.join(timeout=5)
        require(len(child_err_box) == 1 and len(child_err_box[0]) > 0, "子线程未记录自身 LAST_ERROR")
        require(take_str(lib.rd_p2p_get_last_error()) == "", "子线程错误污染了主线程 LAST_ERROR")
        print("      LAST_ERROR 失败后成功清空与多线程 TLS 隔离校验通过")

        if args.offline_only:
            print(f"[PASS] rustdesk_p2p.dll (SHA256={dll_sha256}) 离线安全与 ABI 契约校验全部通过！")
            return 0

        # 4. 联机验证：严格要求存在 poc_exe 与有效私钥环境变量，绝不静默跳过
        poc_exe = os.path.abspath(args.poc_exe)
        require(os.path.exists(poc_exe), f"联机模式必须存在测试辅助程序: {poc_exe}")

        secret = os.environ.get("RUSTDESK_P2P_SECRET", "").strip()
        net_name = os.environ.get("RUSTDESK_P2P_NETWORK", "rustdesk-p2p-test").strip()
        anchor = os.environ.get("RUSTDESK_P2P_ANCHOR", "").strip()
        require(len(secret) >= 12, "联机模式必须提供有效 RUSTDESK_P2P_SECRET")
        require(len(anchor) > 0, "联机模式必须提供有效 RUSTDESK_P2P_ANCHOR（例如 tcp://your-vps-ip:21119）")

        cfg_bytes = json.dumps({
            "local_id": "100000001-ffi-test",
            "anchor_peers": [anchor],
            "network_name": net_name,
            "network_secret": secret,
            "bypass_tun_proxy": True,
            "enable_kcp_proxy": False,
            "enable_quic_proxy": False,
        }).encode("utf-8")
        print("[5/9] 使用 rd_p2p_start_with_len 启动嵌入式引擎...")
        rc = lib.rd_p2p_start_with_len(cfg_bytes, len(cfg_bytes))
        require(rc == 0, f"rd_p2p_start_with_len 失败: {take_str(lib.rd_p2p_get_last_error())}")
        require(take_str(lib.rd_p2p_get_last_error()) == "", "rd_p2p_start_with_len 成功后未清空 LAST_ERROR")

        # 5. 并发测试：多线程同时触发受控端同端口幂等绑定与遥测状态查询，并验证切换不同端口时明确拒绝（防静默沿用旧端口）
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            f_host1 = pool.submit(lib.rd_p2p_start_host_bridge, 21118)
            f_host2 = pool.submit(lib.rd_p2p_start_host_bridge, 21118)
            f_st1 = pool.submit(lambda: take_str(lib.rd_p2p_get_status_json()))
            f_st2 = pool.submit(lambda: take_str(lib.rd_p2p_get_status_json()))
            rc_h1, rc_h2 = f_host1.result(), f_host2.result()
            st1_raw, st2_raw = f_st1.result(), f_st2.result()
        print(f"[6/9] 并发受控端绑定与状态查询: rc=({rc_h1},{rc_h2}), json_lens=({len(st1_raw)},{len(st2_raw)})")
        require(rc_h1 == 0 and rc_h2 == 0 and len(st1_raw) > 10 and len(st2_raw) > 10, "并发绑定/查询失败")

        rc_diff_port = lib.rd_p2p_start_host_bridge(21119)
        err_diff_port = take_str(lib.rd_p2p_get_last_error())
        print(f"      受控端更换不同端口(21119)拒绝校验: rc={rc_diff_port}, msg={err_diff_port}")
        require(rc_diff_port == -1 and "21118" in err_diff_port, "受控端更换不同端口未拒绝并报告旧端口冲突！")

        # 校验常驻回环监听开启且实际处于监听状态
        persist_port = ctypes.c_uint16(0)
        rc_persist = lib.rd_p2p_open_client_tunnel(b"100000002", 0, ctypes.byref(persist_port))
        require(rc_persist == 0 and persist_port.value > 0, "常驻模式开端口失败")
        require(is_local_port_listening(persist_port.value), "常驻模式回环端口未实际监听")
        print(f"      常驻监听端口 127.0.0.1:{persist_port.value} 已确认处于监听态")

        # 离线节点 one_shot=1 路由核验即拒绝
        off_port = ctypes.c_uint16(0)
        rc_off = lib.rd_p2p_open_client_tunnel(b"offline-nonexistent-peer", 1, ctypes.byref(off_port))
        require(rc_off == -1, "离线节点 one_shot=1 未返回 -1")

        # 6. 真实双节点路径验证（单调时钟截止时间 + 子进程存活断言）
        child_env = os.environ.copy()
        child_env["RUSTDESK_P2P_ANCHOR"] = anchor
        child_env["RUSTDESK_P2P_NETWORK"] = net_name
        child_env["RUSTDESK_P2P_SECRET"] = secret

        probe_id = "ffi-nolisten-peer"
        p_nolisten = subprocess.Popen(
            [poc_exe, "probe", "--id", probe_id, "--seconds", "45"],
            env=child_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        bg_procs.append(p_nolisten)

        bench_id = "ffi-online-host"
        p_bench = subprocess.Popen(
            [poc_exe, "host", "--id", bench_id, "--mode", "bench"],
            env=child_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        bg_procs.append(p_bench)

        online_deadline = time.monotonic() + 20.0
        online_nolisten = False
        online_bench = False
        while time.monotonic() < online_deadline:
            require(p_nolisten.poll() is None, f"无监听测试对端进程意外提前退出 (rc={p_nolisten.returncode})")
            require(p_bench.poll() is None, f"压测受控端测试进程意外提前退出 (rc={p_bench.returncode})")
            if lib.rd_p2p_peer_state(probe_id.encode("utf-8")) > 0:
                online_nolisten = True
            if lib.rd_p2p_peer_state(bench_id.encode("utf-8")) > 0:
                online_bench = True
            if online_nolisten and online_bench:
                break
            time.sleep(0.5)

        require(online_nolisten, "测试用无监听对端未在 20s 内进入路由表")
        require(online_bench, "测试用压测受控端未在 20s 内进入路由表")

        # (a) 路由在线但远端 21118 未监听 -> 必进入数据平面拨号并因远端不可达返回 -1（排除路由消失误通过）
        require(p_nolisten.poll() is None, "拨号前无监听对端进程已退出")
        st_before = lib.rd_p2p_peer_state(probe_id.encode("utf-8"))
        require(st_before > 0, f"拨号前无监听对端路由已离线: state={st_before}")
        nl_port = ctypes.c_uint16(0)
        rc_nl = lib.rd_p2p_open_client_tunnel(probe_id.encode("utf-8"), 1, ctypes.byref(nl_port))
        err_nl = take_str(lib.rd_p2p_get_last_error())
        st_after = lib.rd_p2p_peer_state(probe_id.encode("utf-8"))
        print(f"[7/9] 路由在线但 21118 未监听测试: state=({st_before}->{st_after}), rc={rc_nl}, msg={err_nl}")
        require(p_nolisten.poll() is None and st_after > 0, "拨号后无监听对端已离线，无法排除路由消失")
        require(rc_nl == -1, "路由在线但远端未监听 21118 时未返回 -1 触发回落！")
        require(
            ("不可达" in err_nl) or ("deadline" in err_nl.lower()),
            f"错误未指向数据平面拨号阶段（疑似被前置路由错误误通过）: {err_nl}",
        )

        # (b) 路由在线且监听 21118 -> one_shot=1 必成功并通过循环 recv_exact 完整收到回显字节
        require(p_bench.poll() is None, "压测受控端进程意外退出")
        ok_port = ctypes.c_uint16(0)
        rc_ok = lib.rd_p2p_open_client_tunnel(bench_id.encode("utf-8"), 1, ctypes.byref(ok_port))
        require(rc_ok == 0 and ok_port.value > 0, f"在线受控端 one_shot=1 建链失败: {take_str(lib.rd_p2p_get_last_error())}")
        require(take_str(lib.rd_p2p_get_last_error()) == "", "open_client_tunnel 成功后未清空 LAST_ERROR")
        expected_payload = b"hello-p2p-verified-stream"
        with socket.create_connection(("127.0.0.1", ok_port.value), timeout=5) as s:
            s.sendall(b"P" + expected_payload)
            reply = recv_exact(s, len(expected_payload))
        print(f"      在线受控端 one_shot=1 端到端完整流回显验证: port={ok_port.value}, len={len(reply)}")
        require(reply == expected_payload, f"端到端回显数据不匹配: got={reply!r}, expected={expected_payload!r}")

        # 校验物理网卡路由探测与实际业务绑定结果
        st_final = json.loads(take_str(lib.rd_p2p_get_status_json()))
        nic = st_final.get("physical_nic") or {}
        require(nic.get("route_verified") is True, f"物理网卡未通过路由表验证: {nic}")
        require(nic.get("last_bind_ok") is True, f"物理网卡业务 socket 绑定未成功: {nic}")
        require(
            any(p.get("hostname") == "rustdesk-vps-anchor" and p.get("is_p2p_direct") for p in st_final.get("peers", [])),
            "未能确认连通自建 VPS 锚点",
        )

        # 7. 并发 start/stop 测量 rd_p2p_stop 严格 5.0 秒总截止时间边界，检查全部启动/停机/重试返回值
        print("[8/9] 并发 start/stop 压力与 rd_p2p_stop 5.0 秒边界计时验收...")
        t_stop_start = time.monotonic()
        rc_stop = lib.rd_p2p_stop()
        stop_elapsed = time.monotonic() - t_stop_start
        print(f"      首次 rd_p2p_stop: rc={rc_stop}, elapsed={stop_elapsed:.3f}s")
        require(rc_stop == 0, f"rd_p2p_stop 返回失败: {take_str(lib.rd_p2p_get_last_error())}")
        require(stop_elapsed <= 5.0, f"rd_p2p_stop 耗时超出 5.0 秒总截止时间边界: {stop_elapsed:.3f}s")

        # 使用 Barrier 同步触发并发 start 与 stop，检查每个返回值并强制 <= 5.0s 边界
        barrier = threading.Barrier(2)
        start_box = []
        stop_box = []

        def worker_start():
            barrier.wait(timeout=5)
            r = lib.rd_p2p_start_with_len(cfg_bytes, len(cfg_bytes))
            start_box.append((r, take_str(lib.rd_p2p_get_last_error())))

        def worker_stop():
            barrier.wait(timeout=5)
            t0 = time.monotonic()
            r = lib.rd_p2p_stop()
            stop_box.append((r, time.monotonic() - t0, take_str(lib.rd_p2p_get_last_error())))

        t_s1 = threading.Thread(target=worker_start)
        t_s2 = threading.Thread(target=worker_stop)
        t_s1.start()
        t_s2.start()
        t_s1.join(timeout=15)
        t_s2.join(timeout=15)
        require((not t_s1.is_alive()) and (not t_s2.is_alive()), "并发 start/stop 线程发生死锁或超时")
        require(len(start_box) == 1 and len(stop_box) == 1, "并发 start/stop 结果缺失")
        s_rc, s_err = start_box[0]
        conc_rc, conc_elapsed, conc_err = stop_box[0]
        print(f"      同步并发实测: start_rc={s_rc}, stop_rc={conc_rc}, stop_elapsed={conc_elapsed:.3f}s")
        require(s_rc == 0, f"并发 start 失败: {s_err}")
        require(conc_rc in (0, -1), f"并发 stop 返回值非法: {conc_rc}")
        require(conc_elapsed <= 5.0, f"并发 start/stop 下 rd_p2p_stop 突破 5.0 秒边界: {conc_elapsed:.3f}s (err={conc_err})")

        # 最终确保停机并验证监听端口释放、停机后拒绝建链，再显式终止并确认所有子进程完全退出后才报告 PASS
        print("[9/9] 最终优雅停机、端口释放验证与子进程退出确认...")
        t_final = time.monotonic()
        rc_final_stop = lib.rd_p2p_stop()
        final_elapsed = time.monotonic() - t_final
        require(rc_final_stop == 0, f"最终 rd_p2p_stop 失败: {take_str(lib.rd_p2p_get_last_error())}")
        require(final_elapsed <= 5.0, f"最终 rd_p2p_stop 耗时超出 5.0 秒: {final_elapsed:.3f}s")
        time.sleep(0.2)
        require(not is_local_port_listening(persist_port.value), f"停机后常驻端口 {persist_port.value} 仍未释放！")
        post_port = ctypes.c_uint16(0)
        require(
            lib.rd_p2p_open_client_tunnel(b"100000002", 0, ctypes.byref(post_port)) == -1,
            "停机后仍允许建立隧道",
        )

        # 在输出 PASS 前逐个终止并确认全部辅助子进程均已真实退出
        for p in bg_procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=5)
            require(p.poll() is not None, f"测试辅助子进程 pid={p.pid} 未确认退出")
        bg_procs.clear()

        print(f"[PASS] rustdesk_p2p.dll (SHA256={dll_sha256}) C-ABI 安全、并发、路由与全路径端到端校验全部通过！")
        return 0
    finally:
        for p in bg_procs:
            try:
                p.terminate()
                p.wait(timeout=3)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)
