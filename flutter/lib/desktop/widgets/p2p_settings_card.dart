// 文件功能：RustDesk V2 桌面端「设置 -> 网络 -> P2P 加速网络」运行时配置、多档案管理与实时诊断卡片组件。
// 安全契约：
// 1. 界面仅读取和展示脱敏配置（密钥仅显示已配置状态与 8 位 SHA-256 指纹，绝不回显明文）；
// 2. Windows 安装版严禁由非提权 GUI 直接写配置或自启引擎，所有写操作统一通过按钮触发按需 UAC 提权窗口；
// 3. 便携版支持在对话框内完成多档案切换、新建/编辑/删除与 DPAPI 加密落盘，并触发 5 秒有界断链重连热重载。

import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/models/platform_model.dart';

class P2pSettingsCard extends StatefulWidget {
  final Color accentColor;
  final double cardWidth;
  final double leftMargin;

  const P2pSettingsCard({
    Key? key,
    required this.accentColor,
    this.cardWidth = 540,
    this.leftMargin = 15,
  }) : super(key: key);

  @override
  State<P2pSettingsCard> createState() => _P2pSettingsCardState();
}

class _P2pSettingsCardState extends State<P2pSettingsCard> {
  bool _loading = true;
  bool _busy = false;
  Map<String, dynamic> _data = {};
  String? _statusNotice;

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  Future<void> _refresh() async {
    if (!mounted) return;
    setState(() => _loading = true);
    try {
      final raw = await bind.mainP2PGetDashboardJson();
      final decoded = jsonDecode(raw);
      if (mounted && decoded is Map<String, dynamic>) {
        setState(() {
          _data = decoded;
          _loading = false;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _loading = false;
          _statusNotice = '读取 P2P 运行状态失败：$e';
        });
      }
    }
  }

  String _egressLabel(String? raw) {
    switch (raw) {
      case 'bypass_local_proxy_tun':
        return '仅绕过本机代理 TUN（同出口 DNS 防 Fake-IP）';
      case 'force_physical_interface':
        return '强制指定物理网卡（断网 Fail-Closed）';
      default:
        return '遵循系统路由（通用兼容 VPN / Tailscale）';
    }
  }

  String _routingLabel(String? raw) {
    if (raw == 'strict_overlay') {
      return '强制隧道（仅允许 EasyTier-P2P 双层加密）';
    }
    return '智能融合（LAN/IPv6/原生直连优先 + EasyTier 兜底）';
  }

  Future<void> _openAdminManager() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _statusNotice = null;
    });
    try {
      final err = await bind.mainP2POpenAdminManager();
      if (mounted) {
        setState(() {
          _busy = false;
          _statusNotice = err.isEmpty
              ? '已打开管理员配置窗口；保存并关闭后点击“刷新状态”查看热重载结果。'
              : err;
        });
      }
      await Future.delayed(const Duration(milliseconds: 600));
      await _refresh();
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _statusNotice = '拉起管理员配置窗口失败：$e';
        });
      }
    }
  }

  Future<void> _copyRedactedExport() async {
    final redacted = {
      'schema_version': 2,
      'mode': _data['mode'],
      'enabled': _data['enabled'],
      'active_profile_id': _data['active_profile_id'],
      'profiles': _data['profiles'] ?? [],
      'engine_status': _data['engine_status'] ?? {},
    };
    final text = const JsonEncoder.withIndent('  ').convert(redacted);
    await Clipboard.setData(ClipboardData(text: text));
    if (mounted) {
      setState(() => _statusNotice = '已复制脱敏配置与诊断 JSON 到剪贴板（不含任何密钥）。');
    }
  }

  Future<void> _applyPortableAction(Map<String, dynamic> action) async {
    setState(() {
      _busy = true;
      _statusNotice = null;
    });
    try {
      final raw =
          await bind.mainP2PPortableApplyAction(actionJson: jsonEncode(action));
      final res = jsonDecode(raw);
      if (mounted && res is Map<String, dynamic>) {
        if (res['ok'] == true) {
          final dash = res['dashboard'];
          setState(() {
            if (dash is Map<String, dynamic>) {
              _data = dash;
            }
            _busy = false;
            _statusNotice = '配置已 DPAPI 加密保存并完成热重载。';
          });
        } else {
          setState(() {
            _busy = false;
            _statusNotice = '操作失败：${res['error'] ?? '未知错误'}';
          });
        }
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _statusNotice = '保存便携配置异常：$e';
        });
      }
    }
  }

  Future<void> _showPortableEditorDialog(Map<String, dynamic>? existing) async {
    final nameCtrl =
        TextEditingController(text: existing?['name']?.toString() ?? '自建节点');
    final anchorsCtrl = TextEditingController(
      text: ((existing?['anchors'] as List?) ?? ['tcp://your-vps:21119'])
          .join(', '),
    );
    final netCtrl = TextEditingController(
        text: existing?['network_name']?.toString() ?? '');
    final secretCtrl = TextEditingController();
    String proto = existing?['default_protocol']?.toString() ?? 'udp';
    String egress = existing?['egress_policy']?.toString() ?? 'system_default';
    String routing = existing?['routing_mode']?.toString() ?? 'smart_hybrid';
    int tcpKib = (existing?['dataplane_tcp_buffer_kib'] as num?)?.toInt() ?? 256;
    String? selectedNic = existing?['physical_nic_name']?.toString();
    final List<String> nics = ((_data['physical_nics'] as List?) ?? [])
        .map((e) => (e is Map ? e['name']?.toString() : null) ?? '')
        .where((s) => s.isNotEmpty)
        .toList();

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlgState) => AlertDialog(
          title: Text(existing == null ? '新建 P2P 服务器档案（便携版）' : '编辑 P2P 服务器档案（便携版）'),
          content: SizedBox(
            width: 480,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  TextField(
                    controller: nameCtrl,
                    decoration: const InputDecoration(labelText: '档案名称'),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: anchorsCtrl,
                    decoration: const InputDecoration(
                      labelText: '自建锚点地址（逗号分隔，支持 tcp:// udp:// ws:// wss://）',
                    ),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: netCtrl,
                    decoration: const InputDecoration(labelText: '私有网络名称'),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    controller: secretCtrl,
                    obscureText: true,
                    decoration: InputDecoration(
                      labelText: existing == null
                          ? '私有网络密钥（必填，至少 12 位，推荐 48 位随机十六进制）'
                          : '新私有网络密钥（留空则保留当前已加密密钥）',
                    ),
                  ),
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    value: ['udp', 'tcp', 'ws', 'wss'].contains(proto)
                        ? proto
                        : 'udp',
                    decoration: const InputDecoration(labelText: '默认传输协议'),
                    items: const [
                      DropdownMenuItem(value: 'udp', child: Text('UDP（推荐：打洞快、无 TCP-over-TCP）')),
                      DropdownMenuItem(value: 'tcp', child: Text('TCP')),
                      DropdownMenuItem(value: 'ws', child: Text('WS（80/443 穿透）')),
                      DropdownMenuItem(value: 'wss', child: Text('WSS（TLS 443 穿透）')),
                    ],
                    onChanged: (v) => setDlgState(() => proto = v ?? 'udp'),
                  ),
                  const SizedBox(height: 8),
                  DropdownButtonFormField<String>(
                    value: egress,
                    decoration: const InputDecoration(labelText: '网络出口策略'),
                    items: const [
                      DropdownMenuItem(
                        value: 'system_default',
                        child: Text('遵循系统路由（推荐，兼容企业 VPN / Tailscale）'),
                      ),
                      DropdownMenuItem(
                        value: 'bypass_local_proxy_tun',
                        child: Text('仅绕过本机代理 TUN（Clash / Mihomo / sing-box）'),
                      ),
                      DropdownMenuItem(
                        value: 'force_physical_interface',
                        child: Text('强制指定物理网卡（断网 Fail-Closed）'),
                      ),
                    ],
                    onChanged: (v) =>
                        setDlgState(() => egress = v ?? 'system_default'),
                  ),
                  if (egress == 'force_physical_interface') ...[
                    const SizedBox(height: 8),
                    DropdownButtonFormField<String>(
                      value: nics.contains(selectedNic) ? selectedNic : null,
                      decoration: const InputDecoration(labelText: '物理出口网卡'),
                      items: nics
                          .map((n) => DropdownMenuItem(value: n, child: Text(n)))
                          .toList(),
                      onChanged: (v) => setDlgState(() => selectedNic = v),
                    ),
                  ],
                  const SizedBox(height: 8),
                  DropdownButtonFormField<String>(
                    value: routing,
                    decoration: const InputDecoration(labelText: '路由与加密模式'),
                    items: const [
                      DropdownMenuItem(
                        value: 'smart_hybrid',
                        child: Text('智能融合（直连优先 + EasyTier 并发兜底）'),
                      ),
                      DropdownMenuItem(
                        value: 'strict_overlay',
                        child: Text('强制隧道（仅允许 EasyTier-P2P 双层加密）'),
                      ),
                    ],
                    onChanged: (v) =>
                        setDlgState(() => routing = v ?? 'smart_hybrid'),
                  ),
                  const SizedBox(height: 8),
                  DropdownButtonFormField<int>(
                    value: [128, 256, 512, 1024, 2048].contains(tcpKib) ? tcpKib : 256,
                    decoration: const InputDecoration(labelText: '数据面 TCP 窗口大小'),
                    items: const [
                      DropdownMenuItem(value: 256, child: Text('256 KiB（推荐默认：低延迟防缓冲膨胀）')),
                      DropdownMenuItem(value: 128, child: Text('128 KiB（极致低延迟 / 热点弱网）')),
                      DropdownMenuItem(value: 512, child: Text('512 KiB（大带宽平衡）')),
                      DropdownMenuItem(value: 1024, child: Text('1024 KiB（1 MiB 高延迟光纤专用）')),
                      DropdownMenuItem(value: 2048, child: Text('2048 KiB（2 MiB 跨国高延迟大带宽）')),
                    ],
                    onChanged: (v) => setDlgState(() => tcpKib = v ?? 256),
                  ),
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: const Text('取消'),
            ),
            ElevatedButton(
              onPressed: () => Navigator.of(ctx).pop(true),
              child: const Text('保存并热重载'),
            ),
          ],
        ),
      ),
    );

    if (confirmed == true) {
      final anchors = anchorsCtrl.text
          .split(',')
          .map((s) => s.trim())
          .where((s) => s.isNotEmpty)
          .toList();
      await _applyPortableAction({
        'op': 'upsert_profile',
        'profile': {
          'id': existing?['id'],
          'name': nameCtrl.text.trim(),
          'anchors': anchors,
          'network_name': netCtrl.text.trim(),
          'default_protocol': proto,
          'egress_policy': egress,
          'physical_nic_name':
              egress == 'force_physical_interface' ? selectedNic : null,
          'routing_mode': routing,
          'dataplane_tcp_buffer_kib': tcpKib,
          'enable_udp_fec': false,
          'new_secret':
              secretCtrl.text.trim().isEmpty ? null : secretCtrl.text.trim(),
          'set_active': true,
        },
      });
    }

    nameCtrl.dispose();
    anchorsCtrl.dispose();
    netCtrl.dispose();
    secretCtrl.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final mode = _data['mode']?.toString() ?? 'portable';
    final isInstalledMode = mode == 'service_installed';
    final serviceConnected = _data['service_connected'] == true;
    final hasDll = _data['has_dll'] == true;
    final enabled = _data['enabled'] == true;
    final activeId = _data['active_profile_id']?.toString();
    final profiles = ((_data['profiles'] as List?) ?? [])
        .whereType<Map<String, dynamic>>()
        .toList();
    Map<String, dynamic>? activeProfile;
    for (final p in profiles) {
      if (p['id']?.toString() == activeId) {
        activeProfile = p;
        break;
      }
    }
    final engineStatus =
        (_data['engine_status'] as Map<String, dynamic>?) ?? {};
    final running = engineStatus['running'] == true;
    final peers = (engineStatus['peers'] as List?) ?? [];
    final p2pCount = peers
        .where((p) =>
            p is Map && (p['is_p2p_direct'] == true || p['is_p2p'] == true))
        .length;
    final virtualIp = (engineStatus['local_virtual_ip'] ??
            engineStatus['virtual_ip'] ??
            '')
        .toString();
    final nicObj = engineStatus['physical_nic'];
    final physicalNicText = nicObj is Map
        ? '${nicObj['name'] ?? '未知网卡'}${nicObj['ipv4'] != null && nicObj['ipv4'].toString().isNotEmpty ? ' (${nicObj['ipv4']})' : ''}'
        : (nicObj?.toString().isNotEmpty == true
            ? nicObj.toString()
            : '系统默认');
    final lastErr = _data['last_reload_error']?.toString();
    final serviceErr = _data['service_error']?.toString();

    return Align(
      alignment: Alignment.topLeft,
      child: Container(
        width: widget.cardWidth,
        margin: EdgeInsets.only(left: widget.leftMargin, top: 12),
        child: Card(
          elevation: 0,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(12),
            side: BorderSide(
              color: Theme.of(context).dividerColor.withOpacity(0.5),
            ),
          ),
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(Icons.bolt_outlined, color: widget.accentColor),
                    const SizedBox(width: 8),
                    const Expanded(
                      child: Text(
                        'P2P 加速网络（嵌入式 EasyTier V2）',
                        style: TextStyle(
                            fontSize: 16, fontWeight: FontWeight.w600),
                      ),
                    ),
                    IconButton(
                      tooltip: '刷新运行诊断',
                      onPressed: _loading || _busy ? null : _refresh,
                      icon: const Icon(Icons.refresh, size: 18),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  isInstalledMode
                      ? '运行模式：Windows 系统服务单引擎（配置密钥由 LocalSystem DPAPI 独占加密，随时热切换服务器，无需重装）'
                      : '运行模式：便携版进程内单引擎（当前用户 DPAPI 加密，支持热切换服务器）',
                  style: TextStyle(
                    fontSize: 12,
                    color: Theme.of(context)
                        .textTheme
                        .bodySmall
                        ?.color
                        ?.withOpacity(0.8),
                  ),
                ),
                const SizedBox(height: 12),
                if (_loading)
                  const Padding(
                    padding: EdgeInsets.symmetric(vertical: 12),
                    child: Center(
                      child: SizedBox(
                        width: 20,
                        height: 20,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      ),
                    ),
                  )
                else ...[
                  if (isInstalledMode && !serviceConnected)
                    _buildBanner(
                      Colors.red,
                      'RustDesk 系统服务未运行或管道认证失败，嵌入式 P2P 引擎暂不可用（桌面端不会静默自启接管）：${serviceErr ?? '请先启动 RustDesk Service'}',
                    ),
                  if (!hasDll)
                    _buildBanner(
                      Colors.orange,
                      '未在程序目录检测到 rustdesk_p2p.dll (ABI v2)，当前仅使用原生 RustDesk 传输栈。',
                    ),
                  if (lastErr != null && lastErr.isNotEmpty)
                    _buildBanner(Colors.red, '最近一次热重载告警：$lastErr'),
                  if (activeProfile?['legacy_migrated_warning'] == true)
                    _buildBanner(
                      Colors.amber.shade800,
                      '检测到当前档案由旧版明文 p2p_config.json 自动加密迁移而来，建议尽快在管理窗口中轮换新密钥。',
                    ),
                  if (_statusNotice != null && _statusNotice!.isNotEmpty)
                    _buildBanner(widget.accentColor, _statusNotice!),
                  _buildKvRow(
                    '引擎状态',
                    running
                        ? '运行中（虚拟 IP：${virtualIp.isNotEmpty ? virtualIp : '-'}，节点：${peers.length} / 直连 P2P：$p2pCount）'
                        : (enabled ? '待机 / 未启动（尚未配置或正在连接）' : '已关闭'),
                  ),
                  _buildKvRow(
                    '生效档案',
                    activeProfile != null
                        ? '${activeProfile['name']}（网络：${activeProfile['network_name']}，密钥指纹：${activeProfile['secret_fingerprint']}）'
                        : '尚未配置加速服务器（当前完全按原版直连/中继工作）',
                  ),
                  if (activeProfile != null) ...[
                    _buildKvRow(
                      '锚点与协议',
                      '${((activeProfile['anchors'] as List?) ?? []).join(', ')}  [${activeProfile['default_protocol'] ?? 'udp'} / ${activeProfile['dataplane_tcp_buffer_kib'] ?? 256} KiB]',
                    ),
                    _buildKvRow(
                      '出口策略',
                      _egressLabel(activeProfile['egress_policy']?.toString()),
                    ),
                    _buildKvRow(
                      '路由模式',
                      _routingLabel(activeProfile['routing_mode']?.toString()),
                    ),
                  ],
                  if (running) ...[
                    _buildKvRow(
                      '网络探测',
                      '物理出口：$physicalNicText'
                          '${engineStatus['proxy_tun_detected'] != null ? ' | 检测到本机代理 TUN：${engineStatus['proxy_tun_detected']}' : ''}',
                    ),
                  ],
                  const SizedBox(height: 12),
                  Wrap(
                    spacing: 10,
                    runSpacing: 8,
                    children: [
                      if (isInstalledMode)
                        ElevatedButton.icon(
                          onPressed: _busy ? null : _openAdminManager,
                          icon: const Icon(Icons.admin_panel_settings_outlined,
                              size: 16),
                          label: const Text('管理服务器与密钥（需管理员授权）'),
                        )
                      else ...[
                        ElevatedButton.icon(
                          onPressed: _busy
                              ? null
                              : () => _showPortableEditorDialog(activeProfile),
                          icon: const Icon(Icons.tune_outlined, size: 16),
                          label: Text(
                              activeProfile == null ? '新增 P2P 服务器档案' : '编辑当前档案'),
                        ),
                        OutlinedButton.icon(
                          onPressed: _busy
                              ? null
                              : () => _showPortableEditorDialog(null),
                          icon: const Icon(Icons.add, size: 16),
                          label: const Text('新建档案'),
                        ),
                        if (profiles.length > 1)
                          PopupMenuButton<String>(
                            tooltip: '热切换其他服务器档案',
                            onSelected: (pid) => _applyPortableAction({
                              'op': 'set_enabled_and_active',
                              'enabled': true,
                              'active_profile_id': pid,
                            }),
                            itemBuilder: (_) => profiles
                                .map((p) => PopupMenuItem<String>(
                                      value: p['id'].toString(),
                                      child: Text(
                                        '${p['name']}${p['id']?.toString() == activeId ? '（当前）' : ''}',
                                      ),
                                    ))
                                .toList(),
                            child: IgnorePointer(
                              child: OutlinedButton.icon(
                                onPressed: () {},
                                icon: const Icon(Icons.swap_horiz, size: 16),
                                label: const Text('切换档案'),
                              ),
                            ),
                          ),
                        if (activeProfile != null)
                          TextButton.icon(
                            onPressed: _busy
                                ? null
                                : () => _applyPortableAction({
                                      'op': 'delete_profile',
                                      'id': activeProfile?['id'],
                                    }),
                            icon: const Icon(Icons.delete_outline,
                                size: 16, color: Colors.red),
                            label: const Text('删除当前档案',
                                style: TextStyle(color: Colors.red)),
                          ),
                      ],
                      OutlinedButton.icon(
                        onPressed: _busy ? null : _copyRedactedExport,
                        icon: const Icon(Icons.copy_outlined, size: 16),
                        label: const Text('复制脱敏诊断'),
                      ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildBanner(Color color, String message) {
    return Container(
      width: double.infinity,
      margin: const EdgeInsets.only(bottom: 10),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: color.withOpacity(0.1),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: color.withOpacity(0.35)),
      ),
      child: Text(
        message,
        style: TextStyle(fontSize: 12, color: color),
      ),
    );
  }

  Widget _buildKvRow(String label, String value) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 80,
            child: Text(
              '$label：',
              style: const TextStyle(fontSize: 12, fontWeight: FontWeight.w500),
            ),
          ),
          Expanded(
            child: SelectableText(
              value,
              style: const TextStyle(fontSize: 12),
            ),
          ),
        ],
      ),
    );
  }
}
