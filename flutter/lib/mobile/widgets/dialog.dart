import 'dart:async';
import 'dart:convert';
import 'package:flutter/services.dart';
import 'package:flutter/material.dart';
import 'package:flutter_hbb/common/widgets/api_server_warning.dart';
import 'package:flutter_hbb/common/widgets/setting_widgets.dart';
import 'package:flutter_hbb/common/widgets/toolbar.dart';
import 'package:get/get.dart';

import '../../common.dart';
import '../../models/platform_model.dart';

void _showSuccess() {
  showToast(translate("Successful"));
}

void setTemporaryPasswordLengthDialog(
    OverlayDialogManager dialogManager) async {
  List<String> lengths = ['6', '8', '10'];
  String length = await bind.mainGetOption(key: "temporary-password-length");
  var index = lengths.indexOf(length);
  if (index < 0) index = 0;
  length = lengths[index];
  dialogManager.show((setState, close, context) {
    setLength(newValue) {
      final oldValue = length;
      if (oldValue == newValue) return;
      setState(() {
        length = newValue;
      });
      bind.mainSetOption(key: "temporary-password-length", value: newValue);
      bind.mainUpdateTemporaryPassword();
      Future.delayed(Duration(milliseconds: 200), () {
        close();
        _showSuccess();
      });
    }

    return CustomAlertDialog(
      title: Text(translate("Set one-time password length")),
      content: Row(
          mainAxisAlignment: MainAxisAlignment.spaceEvenly,
          children: lengths
              .map(
                (value) => Row(
                  children: [
                    Text(value),
                    Radio(
                        value: value, groupValue: length, onChanged: setLength),
                  ],
                ),
              )
              .toList()),
    );
  }, backDismiss: true, clickMaskDismiss: true);
}

void showServerSettings(OverlayDialogManager dialogManager,
    void Function(VoidCallback) setState) async {
  Map<String, dynamic> options = {};
  try {
    options = jsonDecode(await bind.mainGetOptions());
  } catch (e) {
    print("Invalid server config: $e");
  }
  showServerSettingsWithValue(
      ServerConfig.fromOptions(options), dialogManager, setState);
}

void showServerSettingsWithValue(
    ServerConfig serverConfig,
    OverlayDialogManager dialogManager,
    void Function(VoidCallback)? upSetState) async {
  const labelWidth = 120.0;
  const labelSpacing = 8.0;
  var isInProgress = false;
  var hideP2pSecret = true;
  final showP2pFields = !isIOS && !isWeb;
  final idCtrl = TextEditingController(text: serverConfig.idServer);
  final relayCtrl = TextEditingController(text: serverConfig.relayServer);
  final apiCtrl = TextEditingController(text: serverConfig.apiServer);
  final keyCtrl = TextEditingController(text: serverConfig.key);
  // 若来自官方旧配置串/二维码（字段为 null），自动回填本机已存 P2P 配置，绝不误清空
  final p2pAnchorCtrl = TextEditingController(
      text: serverConfig.p2pAnchor ??
          bind.mainGetOptionSync(key: 'p2p-anchor-server'));
  final p2pNetCtrl = TextEditingController(
      text: serverConfig.p2pNetworkName ??
          bind.mainGetOptionSync(key: 'p2p-network-name'));
  final p2pSecCtrl = TextEditingController(
      text: serverConfig.p2pNetworkSecret ??
          bind.mainGetOptionSync(key: 'p2p-network-secret'));
  var p2pExpanded = isAndroid ||
      p2pNetCtrl.text.trim().isNotEmpty ||
      p2pSecCtrl.text.trim().isNotEmpty ||
      p2pAnchorCtrl.text.trim().isNotEmpty;

  RxString idServerMsg = ''.obs;
  RxString relayServerMsg = ''.obs;
  RxString apiServerMsg = ''.obs;

  final controllers = [idCtrl, relayCtrl, apiCtrl, keyCtrl];
  final p2pControllers = [p2pAnchorCtrl, p2pNetCtrl, p2pSecCtrl];
  final errMsgs = [
    idServerMsg,
    relayServerMsg,
    apiServerMsg,
  ];

  dialogManager.show((setState, close, context) {
    Future<bool> submit() async {
      setState(() {
        isInProgress = true;
      });
      bool ret = await setServerConfig(
        null,
        errMsgs,
        ServerConfig(
          idServer: idCtrl.text.trim(),
          relayServer: relayCtrl.text.trim(),
          apiServer: apiCtrl.text.trim(),
          key: keyCtrl.text.trim(),
          p2pAnchor: showP2pFields ? p2pAnchorCtrl.text.trim() : null,
          p2pNetworkName: showP2pFields ? p2pNetCtrl.text.trim() : null,
          p2pNetworkSecret: showP2pFields ? p2pSecCtrl.text.trim() : null,
        ),
      );
      setState(() {
        isInProgress = false;
      });
      return ret;
    }

    Widget buildField(
        String label, TextEditingController controller, String errorMsg,
        {String? Function(String?)? validator,
        bool autofocus = false,
        bool obscureText = false,
        String? hintText,
        Widget? suffixIcon}) {
      if (isDesktop || isWeb) {
        return Row(
          children: [
            SizedBox(
              width: labelWidth,
              child: Text(label),
            ),
            SizedBox(width: labelSpacing),
            Expanded(
              child: serverSettingsTextFormField(
                label: label,
                controller: controller,
                errorMsg: errorMsg,
                contentPadding:
                    EdgeInsets.symmetric(horizontal: 8, vertical: 12),
                showLabelText: false,
                validator: validator,
                autofocus: autofocus,
                obscureText: obscureText,
                hintText: hintText,
                suffixIcon: suffixIcon,
              ).workaroundFreezeLinuxMint(),
            ),
          ],
        );
      }

      return serverSettingsTextFormField(
        label: label,
        controller: controller,
        errorMsg: errorMsg,
        validator: validator,
        obscureText: obscureText,
        hintText: hintText,
        suffixIcon: suffixIcon,
      ).workaroundFreezeLinuxMint();
    }

    return CustomAlertDialog(
      title: Row(
        children: [
          Expanded(child: Text(translate('ID/Relay Server'))),
          ...ServerConfigImportExportWidgets(controllers, errMsgs,
              p2pControllers: showP2pFields ? p2pControllers : null),
        ],
      ),
      content: ConstrainedBox(
        constraints: BoxConstraints(
          minWidth: (isDesktop || isWeb) ? 500 : 280,
          maxHeight: MediaQuery.of(context).size.height * 0.65,
        ),
        child: SingleChildScrollView(
          child: Form(
            child: Obx(() => Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    buildField(translate('ID Server'), idCtrl, idServerMsg.value,
                        autofocus: isDesktop || isWeb),
                    SizedBox(height: 8),
                    if (!isIOS && !isWeb) ...[
                      buildField(translate('Relay Server'), relayCtrl,
                          relayServerMsg.value),
                      SizedBox(height: 8),
                    ],
                    buildField(
                      translate('API Server'),
                      apiCtrl,
                      apiServerMsg.value,
                      validator: (v) {
                        if (v != null && v.isNotEmpty) {
                          if (!(v.startsWith('http://') ||
                              v.startsWith("https://"))) {
                            return translate("invalid_http");
                          }
                        }
                        return null;
                      },
                    ),
                    Padding(
                      padding: EdgeInsetsDirectional.only(
                        start:
                            isDesktop || isWeb ? labelWidth + labelSpacing : 0,
                      ),
                      child: ApiServerWarning(
                        controller: apiCtrl,
                        idController: idCtrl,
                        message: translate('api_server_connection_tip'),
                        emptyMessage: translate('api_server_empty_tip'),
                      ),
                    ),
                    SizedBox(height: 8),
                    buildField('Key', keyCtrl, ''),
                    if (showP2pFields) ...[
                      SizedBox(height: 12),
                      Divider(height: 1),
                      InkWell(
                        onTap: () {
                          setState(() {
                            p2pExpanded = !p2pExpanded;
                          });
                        },
                        child: Padding(
                          padding: const EdgeInsets.symmetric(vertical: 8),
                          child: Row(
                            children: [
                              Expanded(
                                child: Text(
                                  '嵌入式 P2P 穿透设置（可选）',
                                  style: TextStyle(
                                      fontWeight: FontWeight.w600,
                                      fontSize: 14),
                                ),
                              ),
                              Icon(p2pExpanded
                                  ? Icons.expand_less
                                  : Icons.expand_more),
                            ],
                          ),
                        ),
                      ),
                      if (p2pExpanded) ...[
                        buildField(
                          'P2P 锚点地址',
                          p2pAnchorCtrl,
                          '',
                          hintText: '留空自动使用 tcp://<ID服务器>:21119',
                        ),
                        SizedBox(height: 8),
                        buildField(
                          'P2P 私有网络名',
                          p2pNetCtrl,
                          '',
                          hintText: '需与电脑端一致（如 my-p2p-mesh）',
                        ),
                        SizedBox(height: 8),
                        buildField(
                          'P2P 私有密钥',
                          p2pSecCtrl,
                          '',
                          obscureText: hideP2pSecret,
                          hintText: '48 位高熵密钥（至少 12 位）',
                          suffixIcon: IconButton(
                            icon: Icon(hideP2pSecret
                                ? Icons.visibility_off
                                : Icons.visibility),
                            onPressed: () {
                              setState(() {
                                hideP2pSecret = !hideP2pSecret;
                              });
                            },
                          ),
                        ),
                        SizedBox(height: 6),
                        Align(
                          alignment: Alignment.centerRight,
                          child: TextButton.icon(
                            icon: const Icon(Icons.copy_all, size: 16),
                            label: const Text('复制含 P2P 完整配置串'),
                            onPressed: () {
                              final fullText = ServerConfig(
                                idServer: idCtrl.text.trim(),
                                relayServer: relayCtrl.text.trim(),
                                apiServer: apiCtrl.text.trim(),
                                key: keyCtrl.text.trim(),
                                p2pAnchor: p2pAnchorCtrl.text.trim(),
                                p2pNetworkName: p2pNetCtrl.text.trim(),
                                p2pNetworkSecret: p2pSecCtrl.text.trim(),
                              ).encode(includeP2p: true);
                              Clipboard.setData(ClipboardData(text: fullText));
                              showToast('已复制含 P2P 密钥的完整配置串，请妥善保管');
                            },
                          ),
                        ),
                      ],
                    ],
                    if (isInProgress)
                      Padding(
                        padding: EdgeInsets.only(top: 8),
                        child: LinearProgressIndicator(),
                      ),
                  ],
                )),
          ),
        ),
      ),
      actions: [
        dialogButton('Cancel', onPressed: () {
          close();
        }, isOutline: true),
        dialogButton(
          'OK',
          onPressed: () async {
            if (await submit()) {
              close();
              showToast(translate('Successful'));
              upSetState?.call(() {});
            } else {
              showToast(translate('Failed'));
            }
          },
        ),
      ],
    );
  });
}

TextFormField serverSettingsTextFormField({
  required String label,
  required TextEditingController controller,
  required String errorMsg,
  String? Function(String?)? validator,
  bool autofocus = false,
  bool showLabelText = true,
  bool obscureText = false,
  String? hintText,
  Widget? suffixIcon,
  EdgeInsetsGeometry? contentPadding,
}) {
  return TextFormField(
    controller: controller,
    obscureText: obscureText,
    decoration: InputDecoration(
      labelText: showLabelText ? label : null,
      hintText: hintText,
      errorText: errorMsg.isEmpty ? null : errorMsg,
      contentPadding: contentPadding,
      suffixIcon: suffixIcon,
    ),
    validator: validator,
    autofocus: autofocus,
    keyboardType: TextInputType.visiblePassword,
    textCapitalization: TextCapitalization.none,
    autocorrect: false,
    enableSuggestions: false,
    smartDashesType: SmartDashesType.disabled,
    smartQuotesType: SmartQuotesType.disabled,
    enableIMEPersonalizedLearning: false,
    spellCheckConfiguration: const SpellCheckConfiguration.disabled(),
  );
}

void setPrivacyModeDialog(
  OverlayDialogManager dialogManager,
  List<TToggleMenu> privacyModeList,
  RxString privacyModeState,
) async {
  dialogManager.dismissAll();
  dialogManager.show((setState, close, context) {
    return CustomAlertDialog(
      title: Text(translate('Privacy mode')),
      content: Column(
          mainAxisAlignment: MainAxisAlignment.spaceEvenly,
          children: privacyModeList
              .map((value) => CheckboxListTile(
                    contentPadding: EdgeInsets.zero,
                    visualDensity: VisualDensity.compact,
                    title: value.child,
                    value: value.value,
                    onChanged: value.onChanged,
                  ))
              .toList()),
    );
  }, backDismiss: true, clickMaskDismiss: true);
}
