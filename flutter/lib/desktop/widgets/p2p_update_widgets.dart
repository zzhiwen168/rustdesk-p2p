// 文件功能：RustDesk P2P 增强版桌面端应用内自动更新与无痛静默升级 UI 组件
// 包含两个组件：
// 1. P2pUpdateBanner：桌面首页左侧轻量更新提示横幅（发现新版本、实时下载进度、一键无痛更新、自动回滚通知）；
// 2. P2pUpdateSettingsCard：设置页「关于」标签下的完整无痛更新与更新源管理卡片（自动检查开关、空闲静默升级开关、
//    自定义国内镜像/VPS HTTPS URL、Ed25519 验签状态徽章、手动检查/后台下载/立即无痛更新及更新日志弹窗）。

import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:url_launcher/url_launcher_string.dart';

class _P2pTxResult {
  final String status;
  final String targetVersion;
  final String message;
  final String timestamp;

  const _P2pTxResult({
    required this.status,
    required this.targetVersion,
    required this.message,
    required this.timestamp,
  });

  static _P2pTxResult? fromDynamic(dynamic raw) {
    if (raw is! Map) return null;
    final map = Map<String, dynamic>.from(raw);
    final status = (map['status'] ?? '').toString();
    if (status.isEmpty) return null;
    return _P2pTxResult(
      status: status,
      targetVersion: (map['target_version'] ?? '').toString(),
      message: (map['message'] ?? '').toString(),
      timestamp: (map['timestamp'] ?? '').toString(),
    );
  }
}

class _P2pUpdateState {
  final String currentVersion;
  final String mode;
  final bool ed25519PubkeyConfigured;
  final bool autoCheckEnabled;
  final bool autoInstallOnIdle;
  final String customMirrorBaseUrl;
  final String stage;
  final String latestVersion;
  final String releaseNotes;
  final String releasePageUrl;
  final String packageFilename;
  final int packageSize;
  final int downloadedBytes;
  final int downloadPercent;
  final bool signatureVerified;
  final bool canSilentInstall;
  final String lastCheckTime;
  final String lastError;
  final _P2pTxResult? lastTxResult;
  final int activeRemoteSessions;
  final List<String> failedVersions;

  const _P2pUpdateState({
    this.currentVersion = '',
    this.mode = 'service_installed',
    this.ed25519PubkeyConfigured = false,
    this.autoCheckEnabled = true,
    this.autoInstallOnIdle = false,
    this.customMirrorBaseUrl = '',
    this.stage = 'idle',
    this.latestVersion = '',
    this.releaseNotes = '',
    this.releasePageUrl =
        'https://github.com/zzhiwen168/rustdesk-p2p/releases/latest',
    this.packageFilename = '',
    this.packageSize = 0,
    this.downloadedBytes = 0,
    this.downloadPercent = 0,
    this.signatureVerified = false,
    this.canSilentInstall = false,
    this.lastCheckTime = '',
    this.lastError = '',
    this.lastTxResult,
    this.activeRemoteSessions = 0,
    this.failedVersions = const [],
  });

  static int _asInt(dynamic v) {
    if (v is int) return v;
    if (v is num) return v.toInt();
    return int.tryParse((v ?? '').toString()) ?? 0;
  }

  static _P2pUpdateState fromJsonString(String raw) {
    try {
      final decoded = jsonDecode(raw);
      if (decoded is Map) {
        return fromMap(Map<String, dynamic>.from(decoded));
      }
    } catch (_) {}
    return const _P2pUpdateState();
  }

  static _P2pUpdateState fromMap(Map<String, dynamic> m) {
    final failedRaw = m['failed_versions'];
    final failedList = <String>[];
    if (failedRaw is List) {
      for (final item in failedRaw) {
        final s = item?.toString() ?? '';
        if (s.isNotEmpty) failedList.add(s);
      }
    }
    return _P2pUpdateState(
      currentVersion: (m['current_version'] ?? '').toString(),
      mode: (m['mode'] ?? 'service_installed').toString(),
      ed25519PubkeyConfigured: m['ed25519_pubkey_configured'] == true,
      autoCheckEnabled: m['auto_check_enabled'] != false,
      autoInstallOnIdle: m['auto_install_on_idle'] == true,
      customMirrorBaseUrl: (m['custom_mirror_base_url'] ?? '').toString(),
      stage: (m['stage'] ?? 'idle').toString(),
      latestVersion: (m['latest_version'] ?? '').toString(),
      releaseNotes: (m['release_notes'] ?? '').toString(),
      releasePageUrl: (m['release_page_url'] ??
              'https://github.com/zzhiwen168/rustdesk-p2p/releases/latest')
          .toString(),
      packageFilename: (m['package_filename'] ?? '').toString(),
      packageSize: _asInt(m['package_size']),
      downloadedBytes: _asInt(m['downloaded_bytes']),
      downloadPercent: _asInt(m['download_percent']).clamp(0, 100),
      signatureVerified: m['signature_verified'] == true,
      canSilentInstall: m['can_silent_install'] == true,
      lastCheckTime: (m['last_check_time'] ?? '').toString(),
      lastError: (m['last_error'] ?? '').toString(),
      lastTxResult: _P2pTxResult.fromDynamic(m['last_tx_result']),
      activeRemoteSessions: _asInt(m['active_remote_sessions']),
      failedVersions: failedList,
    );
  }

  bool get isFailedTarget =>
      latestVersion.isNotEmpty && failedVersions.contains(latestVersion);
}

String _formatBytes(int bytes) {
  if (bytes <= 0) return '0 B';
  if (bytes < 1024) return '$bytes B';
  if (bytes < 1024 * 1024) {
    return '${(bytes / 1024).toStringAsFixed(1)} KiB';
  }
  return '${(bytes / (1024 * 1024)).toStringAsFixed(2)} MiB';
}

Future<void> _showReleaseNotesDialog(
  BuildContext context,
  _P2pUpdateState state,
) async {
  final notesText = state.releaseNotes.trim().isEmpty
      ? '暂无详细更新说明，可点击下方按钮前往 GitHub Release 查看完整发布信息。'
      : state.releaseNotes.trim();
  await showDialog<void>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text(
        state.latestVersion.isNotEmpty
            ? '版本 ${state.latestVersion} 更新日志'
            : '更新日志',
      ),
      content: SizedBox(
        width: 480,
        height: 320,
        child: SingleChildScrollView(
          child: SelectableText(
            notesText,
            style: const TextStyle(fontSize: 13, height: 1.45),
          ),
        ),
      ),
      actions: [
        if (state.releasePageUrl.startsWith('https://'))
          TextButton(
            onPressed: () {
              launchUrlString(state.releasePageUrl);
            },
            child: const Text('打开 Release 页面'),
          ),
        ElevatedButton(
          onPressed: () => Navigator.of(ctx).pop(),
          child: const Text('关闭'),
        ),
      ],
    ),
  );
}

Future<bool?> _confirmApplyUpdateDialog(
  BuildContext context,
  _P2pUpdateState state,
) async {
  final isInstalled = state.mode == 'service_installed';
  final lines = <String>[
    '目标版本：${state.latestVersion.isEmpty ? "最新版本" : state.latestVersion}',
    if (state.signatureVerified)
      '校验状态：已通过 Ed25519 离线签名 + SHA-256 双重校验（将由系统服务零弹窗静默切换）'
    else if (isInstalled)
      '校验状态：已通过官方 GitHub SHA-256 校验（将弹出一次管理员 UAC 确认以静默覆盖升级）'
    else
      '校验状态：已通过 SHA-256 校验（将由便携版独立助手原地替换并自动重启）',
    '配置保护：所有 P2P 加密档案、DPAPI 密钥与远程 ID/密码将完整保留。',
  ];
  if (state.activeRemoteSessions > 0) {
    lines.add(
      '注意：当前检测到 ${state.activeRemoteSessions} 个活跃远控会话，更新替换期间连接会中断约 10–20 秒并自动恢复。',
    );
  }
  if (state.isFailedTarget) {
    lines.add(
      '警告：版本 ${state.latestVersion} 此前升级失败并触发了自动回滚；点击继续将强制重试安装。',
    );
  }
  return showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: const Text('确认立即无痛更新'),
      content: SizedBox(
        width: 440,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: lines
              .map((line) => Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: Text(line, style: const TextStyle(fontSize: 13)),
                  ))
              .toList(),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(false),
          child: const Text('稍后再说'),
        ),
        ElevatedButton(
          onPressed: () => Navigator.of(ctx).pop(true),
          child: Text(state.isFailedTarget ? '强制重试更新' : '立即更新'),
        ),
      ],
    ),
  );
}

/// 桌面首页左栏紧凑型自动更新提示横幅
class P2pUpdateBanner extends StatefulWidget {
  const P2pUpdateBanner({Key? key}) : super(key: key);

  @override
  State<P2pUpdateBanner> createState() => _P2pUpdateBannerState();
}

class _P2pUpdateBannerState extends State<P2pUpdateBanner> {
  _P2pUpdateState _state = const _P2pUpdateState();
  Timer? _pollTimer;
  bool _dismissedForVersion = false;
  String _dismissedVersion = '';
  bool _dismissedRollbackNotice = false;
  bool _busy = false;
  String? _inlineNotice;

  @override
  void initState() {
    super.initState();
    _pollState();
    _scheduleNextPoll(const Duration(seconds: 6));
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    super.dispose();
  }

  void _scheduleNextPoll(Duration delay) {
    _pollTimer?.cancel();
    _pollTimer = Timer(delay, () async {
      await _pollState();
      if (!mounted) return;
      final fast = _state.stage == 'downloading' || _state.stage == 'applying';
      _scheduleNextPoll(
        fast ? const Duration(milliseconds: 600) : const Duration(seconds: 20),
      );
    });
  }

  Future<void> _pollState() async {
    try {
      final raw = await bind.mainP2PGetUpdateStateJson();
      if (!mounted) return;
      final next = _P2pUpdateState.fromJsonString(raw);
      setState(() {
        if (next.latestVersion != _dismissedVersion) {
          _dismissedForVersion = false;
        }
        _state = next;
      });
    } catch (_) {}
  }

  Future<void> _startDownload() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _inlineNotice = null;
    });
    try {
      final raw = await bind.mainP2PDownloadUpdateNow();
      if (!mounted) return;
      setState(() {
        _state = _P2pUpdateState.fromJsonString(raw);
        _busy = false;
      });
      _scheduleNextPoll(const Duration(milliseconds: 500));
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _inlineNotice = '启动下载失败：$e';
      });
    }
  }

  Future<void> _applyUpdate() async {
    if (_busy) return;
    final confirmed = await _confirmApplyUpdateDialog(context, _state);
    if (confirmed != true || !mounted) return;
    setState(() {
      _busy = true;
      _inlineNotice = null;
    });
    try {
      final raw =
          await bind.mainP2PApplyUpdateNow(forceRetry: _state.isFailedTarget);
      if (!mounted) return;
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) {
        final ok = decoded['ok'] == true;
        final msg = (decoded['message'] ?? '').toString();
        final err = (decoded['error'] ?? '').toString();
        setState(() {
          _busy = false;
          _inlineNotice = ok
              ? (msg.isNotEmpty ? msg : '已启动无痛更新，请稍候…')
              : (err.isNotEmpty ? err : '启动更新失败');
        });
        await _pollState();
      } else {
        setState(() => _busy = false);
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _inlineNotice = '执行更新失败：$e';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final tx = _state.lastTxResult;
    final showRollbackCard = !_dismissedRollbackNotice &&
        tx != null &&
        (tx.status == 'rolled_back' || tx.status == 'pending_reboot');

    final stage = _state.stage;
    final hasUpdateCard = !_dismissedForVersion &&
        (stage == 'update_available' ||
            stage == 'downloading' ||
            stage == 'ready_to_install' ||
            stage == 'applying');

    if (!showRollbackCard && !hasUpdateCard) {
      return const SizedBox.shrink();
    }

    final isDark = Theme.of(context).brightness == Brightness.dark;
    final cardBg = isDark ? const Color(0xFF1E293B) : const Color(0xFFEFF6FF);
    final borderCol =
        isDark ? const Color(0xFF3B82F6) : const Color(0xFF93C5FD);

    return Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (showRollbackCard && tx != null)
          Container(
            width: double.infinity,
            margin: const EdgeInsets.fromLTRB(10, 8, 10, 4),
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              color: Colors.orange.withOpacity(isDark ? 0.18 : 0.12),
              border: Border.all(color: Colors.orange.shade400),
              borderRadius: BorderRadius.circular(8),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(Icons.warning_amber_rounded,
                        size: 16, color: Colors.orange.shade700),
                    const SizedBox(width: 4),
                    Expanded(
                      child: Text(
                        tx.status == 'pending_reboot' ? '更新待重启完成' : '已自动回滚保护',
                        style: const TextStyle(
                            fontSize: 12, fontWeight: FontWeight.bold),
                      ),
                    ),
                    InkWell(
                      onTap: () =>
                          setState(() => _dismissedRollbackNotice = true),
                      child: const Icon(Icons.close, size: 14),
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  tx.message,
                  style: const TextStyle(fontSize: 11, height: 1.3),
                ),
              ],
            ),
          ),
        if (hasUpdateCard)
          Container(
            width: double.infinity,
            margin: const EdgeInsets.fromLTRB(10, 8, 10, 4),
            padding: const EdgeInsets.all(9),
            decoration: BoxDecoration(
              color: cardBg,
              border: Border.all(color: borderCol),
              borderRadius: BorderRadius.circular(8),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Icon(
                      stage == 'ready_to_install'
                          ? Icons.verified_rounded
                          : Icons.system_update_alt_rounded,
                      size: 16,
                      color: stage == 'ready_to_install'
                          ? Colors.green
                          : Colors.blue,
                    ),
                    const SizedBox(width: 5),
                    Expanded(
                      child: Text(
                        stage == 'ready_to_install'
                            ? '新版已就绪'
                            : stage == 'downloading'
                                ? '正在下载新版'
                                : stage == 'applying'
                                    ? '正在无痛升级'
                                    : '发现新版本',
                        style: const TextStyle(
                            fontSize: 12, fontWeight: FontWeight.bold),
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                    if (stage == 'update_available' ||
                        stage == 'ready_to_install')
                      InkWell(
                        onTap: () {
                          setState(() {
                            _dismissedForVersion = true;
                            _dismissedVersion = _state.latestVersion;
                          });
                        },
                        child: const Icon(Icons.close, size: 14),
                      ),
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  _state.latestVersion.isNotEmpty
                      ? 'v${_state.latestVersion}（当前 ${_state.currentVersion}）'
                      : '有可用更新',
                  style: const TextStyle(fontSize: 11),
                ),
                if (stage == 'downloading') ...[
                  const SizedBox(height: 6),
                  LinearProgressIndicator(
                    value: _state.downloadPercent > 0
                        ? _state.downloadPercent / 100.0
                        : null,
                    minHeight: 5,
                  ),
                  const SizedBox(height: 3),
                  Text(
                    '${_state.downloadPercent}% (${_formatBytes(_state.downloadedBytes)})',
                    style: const TextStyle(fontSize: 10.5),
                  ),
                ],
                if (stage == 'applying') ...[
                  const SizedBox(height: 6),
                  const LinearProgressIndicator(minHeight: 5),
                  const SizedBox(height: 4),
                  const Text(
                    '正在静默切换服务并健康探测，约 10–20 秒…',
                    style: TextStyle(fontSize: 10.5),
                  ),
                ],
                if (_inlineNotice != null && _inlineNotice!.isNotEmpty) ...[
                  const SizedBox(height: 4),
                  Text(
                    _inlineNotice!,
                    style: TextStyle(
                        fontSize: 10.5, color: Colors.orange.shade800),
                  ),
                ],
                if (stage == 'update_available') ...[
                  const SizedBox(height: 6),
                  SizedBox(
                    width: double.infinity,
                    height: 28,
                    child: ElevatedButton(
                      onPressed: _busy ? null : _startDownload,
                      style: ElevatedButton.styleFrom(
                        padding: const EdgeInsets.symmetric(horizontal: 8),
                      ),
                      child: const Text('后台下载更新',
                          style: TextStyle(fontSize: 11.5)),
                    ),
                  ),
                  const SizedBox(height: 4),
                  Align(
                    alignment: Alignment.centerRight,
                    child: InkWell(
                      onTap: () => _showReleaseNotesDialog(context, _state),
                      child: const Text(
                        '查看更新日志',
                        style: TextStyle(
                            fontSize: 11,
                            decoration: TextDecoration.underline),
                      ),
                    ),
                  ),
                ],
                if (stage == 'ready_to_install') ...[
                  const SizedBox(height: 6),
                  SizedBox(
                    width: double.infinity,
                    height: 28,
                    child: ElevatedButton(
                      onPressed: _busy ? null : _applyUpdate,
                      style: ElevatedButton.styleFrom(
                        backgroundColor: Colors.green.shade600,
                        foregroundColor: Colors.white,
                        padding: const EdgeInsets.symmetric(horizontal: 8),
                      ),
                      child: Text(
                        _state.canSilentInstall ? '立即无痛更新' : 'UAC 确认更新',
                        style: const TextStyle(fontSize: 11.5),
                      ),
                    ),
                  ),
                ],
              ],
            ),
          ),
      ],
    );
  }
}

/// 设置页「关于」标签下的完整无痛更新与更新源管理卡片
class P2pUpdateSettingsCard extends StatefulWidget {
  final Color accentColor;
  final double cardWidth;
  final double leftMargin;

  const P2pUpdateSettingsCard({
    Key? key,
    required this.accentColor,
    this.cardWidth = 540,
    this.leftMargin = 15,
  }) : super(key: key);

  @override
  State<P2pUpdateSettingsCard> createState() => _P2pUpdateSettingsCardState();
}

class _P2pUpdateSettingsCardState extends State<P2pUpdateSettingsCard> {
  _P2pUpdateState _state = const _P2pUpdateState();
  bool _loading = true;
  bool _busy = false;
  bool _autoCheck = true;
  bool _autoIdle = false;
  bool _dirtyForm = false;
  String? _notice;
  bool _noticeIsError = false;
  final TextEditingController _mirrorCtrl = TextEditingController();
  Timer? _pollTimer;

  @override
  void initState() {
    super.initState();
    _refreshState(syncForm: true);
    _pollTimer = Timer.periodic(const Duration(seconds: 2), (_) {
      if (!mounted) return;
      if (_state.stage == 'downloading' ||
          _state.stage == 'applying' ||
          _state.stage == 'checking') {
        _refreshState(syncForm: false);
      }
    });
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    _mirrorCtrl.dispose();
    super.dispose();
  }

  Future<void> _refreshState({required bool syncForm}) async {
    try {
      final raw = await bind.mainP2PGetUpdateStateJson();
      if (!mounted) return;
      final next = _P2pUpdateState.fromJsonString(raw);
      setState(() {
        _state = next;
        _loading = false;
        if (syncForm && !_dirtyForm) {
          _autoCheck = next.autoCheckEnabled;
          _autoIdle = next.autoInstallOnIdle;
          _mirrorCtrl.text = next.customMirrorBaseUrl;
        }
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _notice = '读取更新状态失败：$e';
        _noticeIsError = true;
      });
    }
  }

  Future<void> _checkNow() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _notice = null;
      _noticeIsError = false;
    });
    try {
      final raw = await bind.mainP2PCheckUpdateNow();
      if (!mounted) return;
      final next = _P2pUpdateState.fromJsonString(raw);
      setState(() {
        _state = next;
        _busy = false;
        if (next.stage == 'error') {
          _notice = next.lastError.isNotEmpty ? next.lastError : '检查更新失败';
          _noticeIsError = true;
        } else if (next.stage == 'up_to_date') {
          _notice = '当前已是最新版本（${next.currentVersion}）。';
          _noticeIsError = false;
        } else if (next.stage == 'update_available') {
          _notice = '发现新版本 ${next.latestVersion}，可点击「后台下载更新」。';
          _noticeIsError = false;
        } else if (next.stage == 'ready_to_install') {
          _notice = '新版本 ${next.latestVersion} 已下载校验完毕，可立即无痛更新。';
          _noticeIsError = false;
        }
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _notice = '检查更新异常：$e';
        _noticeIsError = true;
      });
    }
  }

  Future<void> _downloadNow() async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _notice = '正在后台下载并校验 SHA-256…';
      _noticeIsError = false;
    });
    try {
      final raw = await bind.mainP2PDownloadUpdateNow();
      if (!mounted) return;
      setState(() {
        _state = _P2pUpdateState.fromJsonString(raw);
        _busy = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _notice = '发起后台下载失败：$e';
        _noticeIsError = true;
      });
    }
  }

  Future<void> _applyNow() async {
    if (_busy) return;
    final okConfirm = await _confirmApplyUpdateDialog(context, _state);
    if (okConfirm != true || !mounted) return;
    setState(() {
      _busy = true;
      _notice = null;
      _noticeIsError = false;
    });
    try {
      final raw =
          await bind.mainP2PApplyUpdateNow(forceRetry: _state.isFailedTarget);
      if (!mounted) return;
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) {
        final ok = decoded['ok'] == true;
        final msg = (decoded['message'] ?? '').toString();
        final err = (decoded['error'] ?? '').toString();
        setState(() {
          _busy = false;
          _notice = ok
              ? (msg.isNotEmpty ? msg : '已启动无痛静默更新，请稍候…')
              : (err.isNotEmpty ? err : '启动更新失败');
          _noticeIsError = !ok;
        });
        await _refreshState(syncForm: false);
      } else {
        setState(() => _busy = false);
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _notice = '执行更新异常：$e';
        _noticeIsError = true;
      });
    }
  }

  Future<void> _saveSettings() async {
    if (_busy) return;
    final mirrorText = _mirrorCtrl.text.trim();
    setState(() {
      _busy = true;
      _notice = null;
      _noticeIsError = false;
    });
    try {
      final payload = jsonEncode({
        'auto_check_enabled': _autoCheck,
        'auto_install_on_idle': _autoIdle,
        'custom_mirror_base_url': mirrorText.isEmpty ? null : mirrorText,
      });
      final raw = await bind.mainP2PSaveUpdateSettings(settingsJson: payload);
      if (!mounted) return;
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) {
        final ok = decoded['ok'] == true;
        final err = (decoded['error'] ?? '').toString();
        setState(() {
          _busy = false;
          if (ok) {
            _dirtyForm = false;
            _notice = '更新策略与更新源已安全保存并立即生效。';
            _noticeIsError = false;
          } else {
            _notice = err.isNotEmpty ? err : '保存更新设置失败';
            _noticeIsError = true;
          }
        });
        await _refreshState(syncForm: ok);
      } else {
        setState(() => _busy = false);
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _notice = '保存更新设置异常：$e';
        _noticeIsError = true;
      });
    }
  }

  Widget _badge(String text, Color color) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: color.withOpacity(0.14),
        border: Border.all(color: color.withOpacity(0.55)),
        borderRadius: BorderRadius.circular(12),
      ),
      child: Text(
        text,
        style:
            TextStyle(fontSize: 11.5, color: color, fontWeight: FontWeight.w600),
      ),
    );
  }

  String _stageText(String stage) {
    switch (stage) {
      case 'checking':
        return '正在检查最新版本…';
      case 'up_to_date':
        return '已是最新版本';
      case 'update_available':
        return '发现新版本 ${_state.latestVersion}';
      case 'downloading':
        return '正在下载更新包 (${_state.downloadPercent}%)';
      case 'ready_to_install':
        return '新版本 ${_state.latestVersion} 已校验就绪，可立即无痛安装';
      case 'applying':
        return '正在由独立助手执行无痛升级与健康探测…';
      case 'error':
        return '最近检查或下载失败';
      default:
        return '等待检查';
    }
  }

  @override
  Widget build(BuildContext context) {
    final pkReady = _state.ed25519PubkeyConfigured;
    final isInstalled = _state.mode == 'service_installed';
    final tx = _state.lastTxResult;

    return Row(
      children: [
        Flexible(
          child: SizedBox(
            width: widget.cardWidth,
            child: Padding(
              padding: EdgeInsets.only(left: widget.leftMargin, top: 15),
              child: Card(
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(15, 12, 15, 14),
                  child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        const Expanded(
                          child: Text(
                            'P2P 增强版应用内无痛更新',
                            style: TextStyle(
                                fontSize: 18, fontWeight: FontWeight.w600),
                          ),
                        ),
                        IconButton(
                          tooltip: '刷新状态',
                          icon: const Icon(Icons.refresh, size: 18),
                          onPressed: _busy
                              ? null
                              : () => _refreshState(syncForm: false),
                        ),
                      ],
                    ),
                    const SizedBox(height: 6),
                    Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      children: [
                        _badge(
                          '当前版本：${_state.currentVersion.isEmpty ? "1.5.3-p2p.7" : _state.currentVersion}',
                          widget.accentColor,
                        ),
                        _badge(
                          isInstalled ? '系统服务安装版' : '便携免安装版',
                          Colors.blueGrey,
                        ),
                        _badge(
                          pkReady ? 'Ed25519 离线强制验签已启用' : '过渡模式（官方 GitHub + UAC）',
                          pkReady ? Colors.green.shade700 : Colors.orange.shade800,
                        ),
                      ],
                    ),
                    const SizedBox(height: 10),
                    if (_loading)
                      const Padding(
                        padding: EdgeInsets.symmetric(vertical: 12),
                        child: LinearProgressIndicator(minHeight: 4),
                      )
                    else ...[
                      Text(
                        '当前状态：${_stageText(_state.stage)}',
                        style: const TextStyle(
                            fontSize: 13.5, fontWeight: FontWeight.w500),
                      ),
                      if (_state.lastCheckTime.isNotEmpty)
                        Padding(
                          padding: const EdgeInsets.only(top: 2),
                          child: Text(
                            '上次检查：${_state.lastCheckTime}',
                            style: TextStyle(
                                fontSize: 12, color: Colors.grey.shade600),
                          ),
                        ),
                      if (_state.packageFilename.isNotEmpty &&
                          _state.packageSize > 0)
                        Padding(
                          padding: const EdgeInsets.only(top: 2),
                          child: Text(
                            '目标包：${_state.packageFilename}（${_formatBytes(_state.packageSize)}）',
                            style: TextStyle(
                                fontSize: 12, color: Colors.grey.shade600),
                          ),
                        ),
                      if (_state.stage == 'downloading') ...[
                        const SizedBox(height: 8),
                        LinearProgressIndicator(
                          value: _state.downloadPercent > 0
                              ? _state.downloadPercent / 100.0
                              : null,
                          minHeight: 6,
                        ),
                        const SizedBox(height: 4),
                        Text(
                          '已下载 ${_formatBytes(_state.downloadedBytes)} / ${_formatBytes(_state.packageSize)}（${_state.downloadPercent}%）',
                          style: const TextStyle(fontSize: 12),
                        ),
                      ],
                      if (_state.stage == 'applying') ...[
                        const SizedBox(height: 8),
                        const LinearProgressIndicator(minHeight: 6),
                      ],
                      if (_state.lastError.isNotEmpty &&
                          _state.stage == 'error')
                        Container(
                          width: double.infinity,
                          margin: const EdgeInsets.only(top: 8),
                          padding: const EdgeInsets.all(8),
                          decoration: BoxDecoration(
                            color: Colors.red.withOpacity(0.08),
                            borderRadius: BorderRadius.circular(6),
                            border:
                                Border.all(color: Colors.red.withOpacity(0.35)),
                          ),
                          child: Text(
                            _state.lastError,
                            style: TextStyle(
                                fontSize: 12, color: Colors.red.shade700),
                          ),
                        ),
                      if (tx != null)
                        Container(
                          width: double.infinity,
                          margin: const EdgeInsets.only(top: 8),
                          padding: const EdgeInsets.all(8),
                          decoration: BoxDecoration(
                            color: (tx.status == 'succeeded'
                                    ? Colors.green
                                    : Colors.orange)
                                .withOpacity(0.10),
                            borderRadius: BorderRadius.circular(6),
                            border: Border.all(
                              color: (tx.status == 'succeeded'
                                      ? Colors.green
                                      : Colors.orange)
                                  .withOpacity(0.45),
                            ),
                          ),
                          child: Text(
                            '最近更新记录 [${tx.timestamp}]：${tx.message}',
                            style: const TextStyle(fontSize: 12, height: 1.35),
                          ),
                        ),
                      const SizedBox(height: 10),
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          ElevatedButton.icon(
                            onPressed: _busy ? null : _checkNow,
                            icon: const Icon(Icons.search, size: 16),
                            label: const Text('检查更新'),
                          ),
                          if (_state.stage == 'update_available')
                            ElevatedButton.icon(
                              onPressed: _busy ? null : _downloadNow,
                              icon: const Icon(Icons.download, size: 16),
                              label: const Text('后台下载更新'),
                            ),
                          if (_state.stage == 'ready_to_install')
                            ElevatedButton.icon(
                              onPressed: _busy ? null : _applyNow,
                              style: ElevatedButton.styleFrom(
                                backgroundColor: Colors.green.shade600,
                                foregroundColor: Colors.white,
                              ),
                              icon:
                                  const Icon(Icons.system_update_alt, size: 16),
                              label: Text(_state.canSilentInstall
                                  ? '立即无痛更新'
                                  : '通过 UAC 确认更新'),
                            ),
                          if (_state.latestVersion.isNotEmpty)
                            OutlinedButton.icon(
                              onPressed: () =>
                                  _showReleaseNotesDialog(context, _state),
                              icon: const Icon(Icons.notes, size: 16),
                              label: const Text('更新日志'),
                            ),
                        ],
                      ),
                      const Divider(height: 22),
                      const Text(
                        '更新策略与镜像源设置',
                        style: TextStyle(
                            fontSize: 14, fontWeight: FontWeight.w600),
                      ),
                      CheckboxListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        controlAffinity: ListTileControlAffinity.leading,
                        title: const Text('启动后自动在后台检查新版本（每 6 小时）',
                            style: TextStyle(fontSize: 13)),
                        value: _autoCheck,
                        onChanged: _busy
                            ? null
                            : (v) {
                                if (v == null) return;
                                setState(() {
                                  _autoCheck = v;
                                  _dirtyForm = true;
                                });
                              },
                      ),
                      CheckboxListTile(
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        controlAffinity: ListTileControlAffinity.leading,
                        title: const Text(
                          '无活跃远控会话空闲 60 秒后自动静默升级（自动回滚看门狗保护）',
                          style: TextStyle(fontSize: 13),
                        ),
                        subtitle: Text(
                          pkReady
                              ? '检测到新版并完成 Ed25519 验签后，将在全机零活跃连接时无弹窗静默升级。'
                              : '安全门禁：当前构建尚未内置 Ed25519 公钥，需在 GitHub 仓库配置 UPDATE_ED25519_PUBLIC_KEY 重新构建后方可开启。',
                          style: const TextStyle(fontSize: 11.5),
                        ),
                        value: pkReady ? _autoIdle : false,
                        onChanged: (_busy || !pkReady)
                            ? null
                            : (v) {
                                if (v == null) return;
                                setState(() {
                                  _autoIdle = v;
                                  _dirtyForm = true;
                                });
                              },
                      ),
                      const SizedBox(height: 8),
                      TextField(
                        controller: _mirrorCtrl,
                        enabled: !_busy && pkReady,
                        onChanged: (_) => _dirtyForm = true,
                        decoration: InputDecoration(
                          isDense: true,
                          border: const OutlineInputBorder(),
                          labelText: '可选国内镜像 / VPS 加速基础 URL（留空默认官方 GitHub）',
                          hintText: 'https://mirror.example.com/rustdesk-p2p',
                          helperText: pkReady
                              ? '仅允许 HTTPS 公网地址；无论使用官方源或镜像源，均强制校验离线 Ed25519 签名 + SHA-256。'
                              : '未内置 Ed25519 公钥时为防供应链篡改，已锁定仅允许官方 GitHub Releases 源。',
                          helperMaxLines: 2,
                        ),
                      ),
                      const SizedBox(height: 10),
                      Row(
                        children: [
                          ElevatedButton(
                            onPressed: _busy ? null : _saveSettings,
                            child: Text(isInstalled
                                ? '保存更新策略（管理员权限保护）'
                                : '保存更新策略'),
                          ),
                        ],
                      ),
                      if (_notice != null && _notice!.isNotEmpty)
                        Padding(
                          padding: const EdgeInsets.only(top: 8),
                          child: Text(
                            _notice!,
                            style: TextStyle(
                              fontSize: 12.5,
                              color: _noticeIsError
                                  ? Colors.red.shade700
                                  : Colors.green.shade700,
                            ),
                          ),
                        ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
      ],
    );
  }
}
