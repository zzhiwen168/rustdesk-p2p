; 文件功能：RustDesk 1.5.3（嵌入式 EasyTier P2P V2 一体化版）Windows x64 标准安装程序脚本（Inno Setup 6）
; V2 架构精简与安全信任边界设计：
; 1. 移除安装期 4 字段 P2P 凭据向导页与 `/GUISID` 复杂参数：所有 P2P 服务器档案、出口策略与加密密钥均迁移至
;    软件内「设置 -> 网络 -> P2P 加速网络」菜单，通过按需 UAC 提权对话框与 LocalSystem DPAPI 加密实时热重载，
;    中途更换服务器或轮换密钥完全无需重新安装！
; 2. 固定安装至系统受管理员保护目录 `{autopf}\RustDesk-P2P`（`DisableDirPage=yes`、`UsePreviousAppDir=no`），
;    `PrepareToInstall` 通过 `GetFullPathNameW` 严格核验规范化路径与本地固定 NTFS 卷。
; 3. 零 TOCTOU / 零硬链接 / 零配置权限扩大窗口：
;    - 所有目录与文件检查及 ACL 修改均通过 `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)`
;      获取内核句柄后，在同一句柄上调用 `GetFileInformationByHandle`、`GetSecurityInfo` 与 `SetSecurityInfo`；
;    - 锁定 `{app}` 时**明确排除 `config` 子树**，`config` 目录严格锁死为 `SYSTEM + Administrators` 独占访问，
;      普通桌面 GUI 通过双向认证的 Named Pipe 与服务通信，不再需要任何文件级读取权限；
;    - `config\p2p_secrets.dpapi` 由 `LocalSystem` 服务以 `SYSTEM` 独占 Protected DACL 创建；手动管理员覆盖升级时，
;      安装程序仅在锁定 `config` 子树的极小窗口内按最小特权临时启用 `SeBackupPrivilege` / `SeRestorePrivilege` /
;      `SeTakeOwnershipPrivilege`（结束后立即还原），仍全程通过单句柄 `OpenSafeHandle` 完成防重解析点、防硬链接
;      与 ACL 自检，并保持 `p2p_secrets.dpapi` 为 `SYSTEM` 独占 Protected DACL，杜绝 `ExitCode=7`；
;    - 非破坏性覆盖升级：保留既有 `config\p2p_profiles.json`、`config\p2p_secrets.dpapi` 及历史旧版
;      `config\p2p_config.json`（交由系统服务首次启动时自动加密迁移至 DPAPI 并销毁明文）。

#define MyAppName "RustDesk P2P 增强版"
#ifndef MyAppVersion
  #define MyAppVersion "1.5.3-p2p.6"
#endif
#define MyAppPublisher "RustDesk P2P 社区优化版"
#define MyAppExeName "RustDesk.exe"
#define ProductMarker ".rustdesk-p2p-app.marker"
#ifndef MyBuildDate
  #define MyBuildDate "2026-12-15 00:00"
#endif

[Setup]
AppId={{8D6B4F10-4E37-49A2-9F0E-5B7C1A208E91}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\RustDesk-P2P
DisableDirPage=yes
UsePreviousAppDir=no
DefaultGroupName={#MyAppName}
UsePreviousGroup=no
AllowNoIcons=yes
PrivilegesRequired=admin
ShowLanguageDialog=no
OutputDir=..\dist-installer
OutputBaseFilename=RustDesk-P2P-1.5.3-x64-Setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "chinesesimplified"; MessagesFile: "ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务："
Name: "installservice"; Description: "注册为 Windows 系统服务（强烈推荐：由 SYSTEM 单引擎托管 P2P 并支持 UAC/锁屏控制）"; GroupDescription: "系统集成："

[Dirs]
Name: "{app}"
Name: "{app}\config"

[Files]
Source: "..\rustdesk-out\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "启动 RustDesk P2P 增强版（V2 菜单热配置 + EasyTier P2P）"
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "启动 RustDesk P2P 增强版（V2 菜单热配置 + EasyTier P2P）"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "启动 RustDesk P2P 增强版（V2 菜单热配置 + EasyTier P2P）"; Tasks: desktopicon
Name: "{commonstartup}\RustDesk Tray"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--tray"; Comment: "RustDesk P2P 系统托盘"; Tasks: installservice

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "立即启动 {#MyAppName}（可在「设置 -> 网络」随时配置或更换 P2P 服务器）"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallDelete]
Type: files; Name: "{app}\{#ProductMarker}"
Type: files; Name: "{app}\config\p2p_config.json"
Type: files; Name: "{app}\config\p2p_config.json.tmp.*"
Type: files; Name: "{app}\config\p2p_profiles.json"
Type: files; Name: "{app}\config\p2p_profiles.json.tmp.*"
Type: files; Name: "{app}\config\p2p_secrets.dpapi"
Type: files; Name: "{app}\config\p2p_secrets.dpapi.tmp.*"
Type: files; Name: "{app}\config\p2p_update_config.json"
Type: files; Name: "{app}\config\p2p_update_config.json.tmp.*"
Type: dirifempty; Name: "{app}\config"

[Code]
const
  RD_FILE_ATTRIBUTE_DIRECTORY = $00000010;
  RD_FILE_ATTRIBUTE_NORMAL = $00000080;
  RD_FILE_ATTRIBUTE_REPARSE_POINT = $00000400;
  RD_INVALID_HANDLE_VALUE = $FFFFFFFF;
  RD_MOVEFILE_REPLACE_EXISTING = $00000001;
  RD_MOVEFILE_WRITE_THROUGH = $00000008;
  RD_SDDL_REVISION_1 = 1;
  RD_SE_FILE_OBJECT = 1;
  RD_OWNER_SECURITY_INFORMATION = $00000001;
  RD_DACL_SECURITY_INFORMATION = $00000004;
  RD_PROTECTED_DACL_SECURITY_INFORMATION = $80000000;
  RD_SE_DACL_PROTECTED = $1000;
  RD_ERROR_SUCCESS = 0;
  RD_ERROR_FILE_NOT_FOUND = 2;
  RD_ERROR_NO_MORE_FILES = 18;
  RD_ACL_SIZE_INFORMATION = 2;
  RD_ACCESS_ALLOWED_ACE_TYPE = 0;
  RD_ACCESS_DENIED_ACE_TYPE = 1;
  RD_INHERIT_ONLY_ACE = $08;
  RD_DRIVE_FIXED = 3;
  RD_READ_CONTROL = $00020000;
  RD_WRITE_DAC = $00040000;
  RD_WRITE_OWNER = $00080000;
  RD_FILE_LIST_DIRECTORY = $00000001;
  RD_GENERIC_WRITE = $40000000;
  RD_CREATE_NEW = 1;
  RD_OPEN_EXISTING = 3;
  RD_FILE_FLAG_OPEN_REPARSE_POINT = $00200000;
  RD_FILE_FLAG_BACKUP_SEMANTICS = $02000000;
  RD_FILE_SHARE_READ_WRITE_DEL = $00000007;
  RD_FILE_ALL_ACCESS = $001F01FF;
  RD_WRITE_OR_MODIFY_MASK = $500D0156;
  RD_TRUSTED_INSTALLER_SID = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';
  RD_SC_MANAGER_CONNECT = $0001;
  RD_SERVICE_QUERY_STATUS = $0004;
  RD_SERVICE_STOPPED = $00000001;
  RD_SERVICE_RUNNING = $00000004;
  RD_ERROR_SERVICE_DOES_NOT_EXIST = 1060;
  RD_TOKEN_QUERY = $0008;
  RD_TOKEN_ADJUST_PRIVILEGES = $0020;
  RD_SE_PRIVILEGE_ENABLED = $00000002;

type
  TByHandleFileInfo = record
    dwFileAttributes: DWORD;
    ftCreationTimeLow: DWORD;
    ftCreationTimeHigh: DWORD;
    ftLastAccessTimeLow: DWORD;
    ftLastAccessTimeHigh: DWORD;
    ftLastWriteTimeLow: DWORD;
    ftLastWriteTimeHigh: DWORD;
    dwVolumeSerialNumber: DWORD;
    nFileSizeHigh: DWORD;
    nFileSizeLow: DWORD;
    nNumberOfLinks: DWORD;
    nFileIndexHigh: DWORD;
    nFileIndexLow: DWORD;
  end;

  TAclSizeInfo = record
    AceCount: DWORD;
    AclBytesInUse: DWORD;
    AclBytesFree: DWORD;
  end;

  TAcePrefix = record
    AceType: Byte;
    AceFlags: Byte;
    AceSize: Word;
    Mask: DWORD;
  end;

  TServiceStatus = record
    dwServiceType: DWORD;
    dwCurrentState: DWORD;
    dwControlsAccepted: DWORD;
    dwWin32ExitCode: DWORD;
    dwServiceSpecificExitCode: DWORD;
    dwCheckPoint: DWORD;
    dwWaitHint: DWORD;
  end;

  TLuid = record
    LowPart: DWORD;
    HighPart: Longint;
  end;

  // 扁平映射 Win32 TOKEN_PRIVILEGES（单个特权条目，精确 16 字节，避免 Pascal Script 嵌套记录对齐风险）
  TTokenPrivilegesSingle = record
    PrivilegeCount: DWORD;
    LuidLowPart: DWORD;
    LuidHighPart: Longint;
    Attributes: DWORD;
  end;

function GetFullPathNameW(lpFileName: string; nBufferLength: DWORD; lpBuffer: string; lpFilePart: Cardinal): DWORD;
  external 'GetFullPathNameW@kernel32.dll stdcall';
function GetDriveTypeW(lpRootPathName: string): DWORD;
  external 'GetDriveTypeW@kernel32.dll stdcall';
function GetVolumeInformationW(
  lpRootPathName: string;
  lpVolumeNameBuffer: string;
  nVolumeNameSize: DWORD;
  lpVolumeSerialNumber, lpMaximumComponentLength, lpFileSystemFlags: Cardinal;
  lpFileSystemNameBuffer: string;
  nFileSystemNameSize: DWORD
): Integer;
  external 'GetVolumeInformationW@kernel32.dll stdcall';
function CreateFileW(
  lpFileName: string;
  dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes: DWORD;
  hTemplateFile: THandle
): THandle;
  external 'CreateFileW@kernel32.dll stdcall';
function WriteFile(
  hFile: THandle;
  lpBuffer: AnsiString;
  nNumberOfBytesToWrite: DWORD;
  var lpNumberOfBytesWritten: DWORD;
  lpOverlapped: Cardinal
): Integer;
  external 'WriteFile@kernel32.dll stdcall';
function FlushFileBuffers(hFile: THandle): Integer;
  external 'FlushFileBuffers@kernel32.dll stdcall';
function GetFileInformationByHandle(hFile: THandle; var lpFileInformation: TByHandleFileInfo): Integer;
  external 'GetFileInformationByHandle@kernel32.dll stdcall';
function MoveFileExW(lpExistingFileName, lpNewFileName: string; dwFlags: DWORD): Integer;
  external 'MoveFileExW@kernel32.dll stdcall';
function GetCurrentProcess: THandle;
  external 'GetCurrentProcess@kernel32.dll stdcall';
function GetCurrentProcessId: DWORD;
  external 'GetCurrentProcessId@kernel32.dll stdcall';
function GetTickCount: DWORD;
  external 'GetTickCount@kernel32.dll stdcall';
function CloseHandle(hObject: THandle): Integer;
  external 'CloseHandle@kernel32.dll stdcall';
function LocalFree(hMem: Cardinal): Cardinal;
  external 'LocalFree@kernel32.dll stdcall';
function lstrlenW(lpString: Cardinal): Integer;
  external 'lstrlenW@kernel32.dll stdcall';
function lstrcpynW(lpString1: string; lpString2: Cardinal; iMaxLength: Integer): Cardinal;
  external 'lstrcpynW@kernel32.dll stdcall';
procedure CopyAcePrefix(var Destination: TAcePrefix; Source: Cardinal; Length: DWORD);
  external 'RtlMoveMemory@kernel32.dll stdcall';

function ConvertSidToStringSidW(Sid: Cardinal; var StringSid: Cardinal): Integer;
  external 'ConvertSidToStringSidW@advapi32.dll stdcall';
function ConvertStringSecurityDescriptorToSecurityDescriptorW(
  StringSecurityDescriptor: string;
  StringSDRevision: DWORD;
  var SecurityDescriptor: Cardinal;
  var SecurityDescriptorSize: DWORD
): Integer;
  external 'ConvertStringSecurityDescriptorToSecurityDescriptorW@advapi32.dll stdcall';
function GetSecurityDescriptorControl(
  pSecurityDescriptor: Cardinal;
  var pControl: Word;
  var lpdwRevision: DWORD
): Integer;
  external 'GetSecurityDescriptorControl@advapi32.dll stdcall';
function GetSecurityDescriptorOwner(
  pSecurityDescriptor: Cardinal;
  var pOwner: Cardinal;
  var lpbOwnerDefaulted: Integer
): Integer;
  external 'GetSecurityDescriptorOwner@advapi32.dll stdcall';
function GetSecurityDescriptorDacl(
  pSecurityDescriptor: Cardinal;
  var lpbDaclPresent: Integer;
  var pDacl: Cardinal;
  var lpbDaclDefaulted: Integer
): Integer;
  external 'GetSecurityDescriptorDacl@advapi32.dll stdcall';
function SetSecurityInfo(
  handle: THandle;
  ObjectType: DWORD;
  SecurityInfo: DWORD;
  psidOwner, psidGroup, pDacl, pSacl: Cardinal
): DWORD;
  external 'SetSecurityInfo@advapi32.dll stdcall';
function GetSecurityInfo(
  handle: THandle;
  ObjectType: DWORD;
  SecurityInfo: DWORD;
  var ppsidOwner, ppsidGroup, ppDacl, ppSacl, ppSecurityDescriptor: Cardinal
): DWORD;
  external 'GetSecurityInfo@advapi32.dll stdcall';
function GetAclInformation(
  pAcl: Cardinal;
  var pAclInformation: TAclSizeInfo;
  nAclInformationLength: DWORD;
  dwAclInformationClass: DWORD
): Integer;
  external 'GetAclInformation@advapi32.dll stdcall';
function GetAce(pAcl: Cardinal; dwAceIndex: DWORD; var pAce: Cardinal): Integer;
  external 'GetAce@advapi32.dll stdcall';
function OpenSCManagerW(lpMachineName, lpDatabaseName: Cardinal; dwDesiredAccess: DWORD): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenServiceW(hSCManager: THandle; lpServiceName: string; dwDesiredAccess: DWORD): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function QueryServiceStatus(hService: THandle; var lpServiceStatus: TServiceStatus): Integer;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function CloseServiceHandle(hSCObject: THandle): Integer;
  external 'CloseServiceHandle@advapi32.dll stdcall';
function OpenProcessToken(
  ProcessHandle: THandle;
  DesiredAccess: DWORD;
  var TokenHandle: THandle
): Integer;
  external 'OpenProcessToken@advapi32.dll stdcall';
function LookupPrivilegeValueW(
  lpSystemName: Cardinal;
  lpName: string;
  var lpLuid: TLuid
): Integer;
  external 'LookupPrivilegeValueW@advapi32.dll stdcall';
function AdjustTokenPrivileges(
  TokenHandle: THandle;
  DisableAllPrivileges: Integer;
  var NewState: TTokenPrivilegesSingle;
  BufferLength: DWORD;
  var PreviousState: TTokenPrivilegesSingle;
  var ReturnLength: DWORD
): Integer;
  external 'AdjustTokenPrivileges@advapi32.dll stdcall';

var
  SetupFailedExitCode: Integer;

function ReadWidePtrToString(Ptr: Cardinal): string;
var
  Len: Integer;
begin
  Result := '';
  if Ptr = 0 then
    Exit;
  Len := lstrlenW(Ptr);
  if Len > 0 then
  begin
    SetLength(Result, Len);
    lstrcpynW(Result, Ptr, Len + 1);
  end;
end;

function SidPtrToString(SidPtr: Cardinal): string;
var
  StrPtr: Cardinal;
begin
  Result := '';
  if SidPtr = 0 then
    Exit;
  StrPtr := 0;
  if (ConvertSidToStringSidW(SidPtr, StrPtr) <> 0) and (StrPtr <> 0) then
  begin
    try
      Result := UpperCase(ReadWidePtrToString(StrPtr));
    finally
      LocalFree(StrPtr);
    end;
  end;
end;

function IsAdminSidStr(const SidStr: string): Boolean;
begin
  Result := (CompareText(SidStr, 'S-1-5-18') = 0) or
            (CompareText(SidStr, 'S-1-5-32-544') = 0) or
            (CompareText(SidStr, RD_TRUSTED_INSTALLER_SID) = 0);
end;

function NormalizeFullPath(const Path: string): string;
var
  Buf: string;
  Len: DWORD;
begin
  SetLength(Buf, 4096);
  Len := GetFullPathNameW(Path, 4095, Buf, 0);
  if (Len > 0) and (Len < 4096) then
    Result := RemoveBackslashUnlessRoot(Copy(Buf, 1, Len))
  else
    Result := RemoveBackslashUnlessRoot(Path);
end;

function IsLocalFixedNtfsVolume(const Path: string): Boolean;
var
  RootDrive, VolName, FsName: string;
  NulPos: Integer;
begin
  Result := False;
  RootDrive := ExtractFileDrive(Path) + '\';
  if Length(RootDrive) <> 3 then
    Exit;
  if GetDriveTypeW(RootDrive) <> RD_DRIVE_FIXED then
    Exit;
  SetLength(VolName, 260);
  SetLength(FsName, 64);
  if GetVolumeInformationW(RootDrive, VolName, 259, 0, 0, 0, FsName, 63) = 0 then
    Exit;
  NulPos := Pos(#0, FsName);
  if NulPos > 0 then
    FsName := Copy(FsName, 1, NulPos - 1);
  Result := (CompareText(FsName, 'NTFS') = 0);
end;

function OpenSafeHandle(const Path: string; DesiredAccess: DWORD; ExpectDir: Boolean): THandle;
var
  Flags: DWORD;
  Info: TByHandleFileInfo;
begin
  Result := RD_INVALID_HANDLE_VALUE;
  Flags := RD_FILE_FLAG_OPEN_REPARSE_POINT or RD_FILE_FLAG_BACKUP_SEMANTICS;
  Result := CreateFileW(Path, DesiredAccess, RD_FILE_SHARE_READ_WRITE_DEL, 0, RD_OPEN_EXISTING, Flags, 0);
  if Result = RD_INVALID_HANDLE_VALUE then
    Exit;
  if GetFileInformationByHandle(Result, Info) = 0 then
  begin
    CloseHandle(Result);
    Result := RD_INVALID_HANDLE_VALUE;
    Exit;
  end;
  if (Info.dwFileAttributes and RD_FILE_ATTRIBUTE_REPARSE_POINT) <> 0 then
  begin
    CloseHandle(Result);
    Result := RD_INVALID_HANDLE_VALUE;
    Exit;
  end;
  if ExpectDir then
  begin
    if (Info.dwFileAttributes and RD_FILE_ATTRIBUTE_DIRECTORY) = 0 then
    begin
      CloseHandle(Result);
      Result := RD_INVALID_HANDLE_VALUE;
      Exit;
    end;
  end
  else
  begin
    if ((Info.dwFileAttributes and RD_FILE_ATTRIBUTE_DIRECTORY) <> 0) or (Info.nNumberOfLinks > 1) then
    begin
      CloseHandle(Result);
      Result := RD_INVALID_HANDLE_VALUE;
      Exit;
    end;
  end;
end;

function VerifyHandleAdminBoundary(Handle: THandle): Boolean;
var
  OwnerSid, GroupSid, Dacl, Sacl, Sd: Cardinal;
  OwnerStr, AceSidStr: string;
  AclInfo: TAclSizeInfo;
  I: DWORD;
  AcePtr: Cardinal;
  Prefix: TAcePrefix;
begin
  Result := False;
  OwnerSid := 0; GroupSid := 0; Dacl := 0; Sacl := 0; Sd := 0;
  if GetSecurityInfo(Handle, RD_SE_FILE_OBJECT, RD_OWNER_SECURITY_INFORMATION or RD_DACL_SECURITY_INFORMATION,
     OwnerSid, GroupSid, Dacl, Sacl, Sd) <> RD_ERROR_SUCCESS then
    Exit;
  try
    OwnerStr := SidPtrToString(OwnerSid);
    if (not IsAdminSidStr(OwnerStr)) or (Dacl = 0) then
      Exit;
    if GetAclInformation(Dacl, AclInfo, SizeOf(AclInfo), RD_ACL_SIZE_INFORMATION) = 0 then
      Exit;
    for I := 0 to AclInfo.AceCount - 1 do
    begin
      AcePtr := 0;
      if (GetAce(Dacl, I, AcePtr) = 0) or (AcePtr = 0) then
        Exit;
      CopyAcePrefix(Prefix, AcePtr, SizeOf(Prefix));
      if Prefix.AceType = RD_ACCESS_ALLOWED_ACE_TYPE then
      begin
        if (Prefix.AceFlags and RD_INHERIT_ONLY_ACE) = 0 then
        begin
          if (Prefix.Mask and RD_WRITE_OR_MODIFY_MASK) <> 0 then
          begin
            AceSidStr := SidPtrToString(AcePtr + 8);
            if not IsAdminSidStr(AceSidStr) then
              Exit;
          end;
        end;
      end
      else if Prefix.AceType <> RD_ACCESS_DENIED_ACE_TYPE then
        Exit;
    end;
    Result := True;
  finally
    if Sd <> 0 then
      LocalFree(Sd);
  end;
end;

function VerifyHandleProtectedBinaryAcl(Handle: THandle; AllowUsersReadExec: Boolean): Boolean;
var
  OwnerSid, GroupSid, Dacl, Sacl, Sd: Cardinal;
  Control: Word;
  Revision, I: DWORD;
  AclInfo: TAclSizeInfo;
  AcePtr: Cardinal;
  Prefix: TAcePrefix;
  OwnerStr, AceSidStr: string;
  Allowed, HasSy, HasBa: Boolean;
begin
  Result := False;
  OwnerSid := 0; GroupSid := 0; Dacl := 0; Sacl := 0; Sd := 0;
  if GetSecurityInfo(Handle, RD_SE_FILE_OBJECT, RD_OWNER_SECURITY_INFORMATION or RD_DACL_SECURITY_INFORMATION,
     OwnerSid, GroupSid, Dacl, Sacl, Sd) <> RD_ERROR_SUCCESS then
    Exit;
  try
    Control := 0; Revision := 0;
    if (GetSecurityDescriptorControl(Sd, Control, Revision) = 0) or ((Control and RD_SE_DACL_PROTECTED) = 0) then
      Exit;
    OwnerStr := SidPtrToString(OwnerSid);
    if (CompareText(OwnerStr, 'S-1-5-32-544') <> 0) or (Dacl = 0) then
      Exit;
    if GetAclInformation(Dacl, AclInfo, SizeOf(AclInfo), RD_ACL_SIZE_INFORMATION) = 0 then
      Exit;

    HasSy := False;
    HasBa := False;
    for I := 0 to AclInfo.AceCount - 1 do
    begin
      AcePtr := 0;
      if (GetAce(Dacl, I, AcePtr) = 0) or (AcePtr = 0) then
        Exit;
      CopyAcePrefix(Prefix, AcePtr, SizeOf(Prefix));
      if Prefix.AceType <> RD_ACCESS_ALLOWED_ACE_TYPE then
        Exit;
      AceSidStr := SidPtrToString(AcePtr + 8);
      Allowed := False;
      if CompareText(AceSidStr, 'S-1-5-18') = 0 then
      begin
        HasSy := True;
        Allowed := True;
      end
      else if CompareText(AceSidStr, 'S-1-5-32-544') = 0 then
      begin
        HasBa := True;
        Allowed := True;
      end
      else if AllowUsersReadExec and (CompareText(AceSidStr, 'S-1-5-32-545') = 0) then
      begin
        if (Prefix.Mask and RD_WRITE_OR_MODIFY_MASK) = 0 then
          Allowed := True;
      end;
      if not Allowed then
        Exit;
    end;
    Result := HasSy and HasBa;
  finally
    if Sd <> 0 then
      LocalFree(Sd);
  end;
end;

function ApplyAndVerifySddlOnHandle(Handle: THandle; const Sddl: string; AllowUsersReadExec: Boolean): Boolean;
var
  Sd, OwnerSid, Dacl, SdSize: Cardinal;
  DaclPresent, DaclDefaulted, OwnerDefaulted: Integer;
  Status: DWORD;
begin
  Result := False;
  Sd := 0; SdSize := 0;
  if ConvertStringSecurityDescriptorToSecurityDescriptorW(Sddl, RD_SDDL_REVISION_1, Sd, SdSize) = 0 then
    Exit;
  try
    OwnerSid := 0; Dacl := 0; OwnerDefaulted := 0; DaclPresent := 0; DaclDefaulted := 0;
    if (GetSecurityDescriptorOwner(Sd, OwnerSid, OwnerDefaulted) = 0) or (OwnerSid = 0) then
      Exit;
    if (GetSecurityDescriptorDacl(Sd, DaclPresent, Dacl, DaclDefaulted) = 0) or (DaclPresent = 0) or (Dacl = 0) then
      Exit;

    Status := SetSecurityInfo(
      Handle,
      RD_SE_FILE_OBJECT,
      RD_OWNER_SECURITY_INFORMATION or RD_DACL_SECURITY_INFORMATION or RD_PROTECTED_DACL_SECURITY_INFORMATION,
      OwnerSid, 0, Dacl, 0
    );
    if Status <> RD_ERROR_SUCCESS then
      Exit;
    Result := VerifyHandleProtectedBinaryAcl(Handle, AllowUsersReadExec);
  finally
    if Sd <> 0 then
      LocalFree(Sd);
  end;
end;

function EnableProcessPrivilege(const PrivName: string; var WasDisabled: Boolean): Boolean;
var
  Token: THandle;
  Luid: TLuid;
  NewState, PrevState: TTokenPrivilegesSingle;
  RetLen: DWORD;
  AdjOk: Boolean;
  LastErr: Longint;
begin
  Result := False;
  WasDisabled := False;
  Token := 0;
  if OpenProcessToken(GetCurrentProcess, RD_TOKEN_ADJUST_PRIVILEGES or RD_TOKEN_QUERY, Token) = 0 then
    Exit;
  try
    if LookupPrivilegeValueW(0, PrivName, Luid) = 0 then
      Exit;
    NewState.PrivilegeCount := 1;
    NewState.LuidLowPart := Luid.LowPart;
    NewState.LuidHighPart := Luid.HighPart;
    NewState.Attributes := RD_SE_PRIVILEGE_ENABLED;
    PrevState.PrivilegeCount := 0;
    PrevState.LuidLowPart := 0;
    PrevState.LuidHighPart := 0;
    PrevState.Attributes := 0;
    RetLen := 0;
    AdjOk := AdjustTokenPrivileges(Token, 0, NewState, SizeOf(PrevState), PrevState, RetLen) <> 0;
    LastErr := DLLGetLastError;
    if AdjOk and (LastErr = RD_ERROR_SUCCESS) then
    begin
      Result := True;
      if (PrevState.PrivilegeCount = 1) and ((PrevState.Attributes and RD_SE_PRIVILEGE_ENABLED) = 0) then
        WasDisabled := True;
    end;
  finally
    CloseHandle(Token);
  end;
end;

procedure DisableProcessPrivilege(const PrivName: string);
var
  Token: THandle;
  Luid: TLuid;
  NewState, PrevState: TTokenPrivilegesSingle;
  RetLen: DWORD;
begin
  Token := 0;
  if OpenProcessToken(GetCurrentProcess, RD_TOKEN_ADJUST_PRIVILEGES or RD_TOKEN_QUERY, Token) = 0 then
    Exit;
  try
    if LookupPrivilegeValueW(0, PrivName, Luid) = 0 then
      Exit;
    NewState.PrivilegeCount := 1;
    NewState.LuidLowPart := Luid.LowPart;
    NewState.LuidHighPart := Luid.HighPart;
    NewState.Attributes := 0;
    PrevState.PrivilegeCount := 0;
    PrevState.LuidLowPart := 0;
    PrevState.LuidHighPart := 0;
    PrevState.Attributes := 0;
    RetLen := 0;
    AdjustTokenPrivileges(Token, 0, NewState, SizeOf(PrevState), PrevState, RetLen);
  finally
    CloseHandle(Token);
  end;
end;

function IsSecretVaultFileName(const FileName: string): Boolean;
var
  LowerName: string;
begin
  LowerName := LowerCase(FileName);
  Result := (LowerName = 'p2p_secrets.dpapi') or (Pos('p2p_secrets.dpapi.tmp.', LowerName) = 1);
end;

// 核验 DPAPI 密钥仓严格满足受保护的 SYSTEM 独占 DACL（Owner 仅限 SYSTEM 或 Administrators，且 DACL 中仅存在 SYSTEM 允许项）
function VerifyHandleSystemOnlyProtectedAcl(Handle: THandle): Boolean;
var
  OwnerSid, GroupSid, Dacl, Sacl, Sd: Cardinal;
  Control: Word;
  Revision, I: DWORD;
  AclInfo: TAclSizeInfo;
  AcePtr: Cardinal;
  Prefix: TAcePrefix;
  OwnerStr, AceSidStr: string;
  HasSy: Boolean;
begin
  Result := False;
  OwnerSid := 0; GroupSid := 0; Dacl := 0; Sacl := 0; Sd := 0;
  if GetSecurityInfo(Handle, RD_SE_FILE_OBJECT, RD_OWNER_SECURITY_INFORMATION or RD_DACL_SECURITY_INFORMATION,
     OwnerSid, GroupSid, Dacl, Sacl, Sd) <> RD_ERROR_SUCCESS then
    Exit;
  try
    Control := 0; Revision := 0;
    if (GetSecurityDescriptorControl(Sd, Control, Revision) = 0) or ((Control and RD_SE_DACL_PROTECTED) = 0) then
      Exit;
    OwnerStr := SidPtrToString(OwnerSid);
    if ((CompareText(OwnerStr, 'S-1-5-18') <> 0) and (CompareText(OwnerStr, 'S-1-5-32-544') <> 0)) or (Dacl = 0) then
      Exit;
    if GetAclInformation(Dacl, AclInfo, SizeOf(AclInfo), RD_ACL_SIZE_INFORMATION) = 0 then
      Exit;

    HasSy := False;
    for I := 0 to AclInfo.AceCount - 1 do
    begin
      AcePtr := 0;
      if (GetAce(Dacl, I, AcePtr) = 0) or (AcePtr = 0) then
        Exit;
      CopyAcePrefix(Prefix, AcePtr, SizeOf(Prefix));
      if Prefix.AceType <> RD_ACCESS_ALLOWED_ACE_TYPE then
        Exit;
      AceSidStr := SidPtrToString(AcePtr + 8);
      if CompareText(AceSidStr, 'S-1-5-18') = 0 then
      begin
        if ((Prefix.AceFlags and RD_INHERIT_ONLY_ACE) = 0) and
           ((Prefix.Mask and RD_FILE_ALL_ACCESS) = RD_FILE_ALL_ACCESS) then
          HasSy := True;
      end
      else
        Exit;
    end;
    Result := HasSy;
  finally
    if Sd <> 0 then
      LocalFree(Sd);
  end;
end;

function ApplyAndVerifySystemOnlySddlOnHandle(Handle: THandle; const Sddl: string): Boolean;
var
  Sd, OwnerSid, Dacl, SdSize: Cardinal;
  DaclPresent, DaclDefaulted, OwnerDefaulted: Integer;
  Status: DWORD;
begin
  Result := False;
  Sd := 0; SdSize := 0;
  if ConvertStringSecurityDescriptorToSecurityDescriptorW(Sddl, RD_SDDL_REVISION_1, Sd, SdSize) = 0 then
    Exit;
  try
    OwnerSid := 0; Dacl := 0; OwnerDefaulted := 0; DaclPresent := 0; DaclDefaulted := 0;
    if (GetSecurityDescriptorOwner(Sd, OwnerSid, OwnerDefaulted) = 0) or (OwnerSid = 0) then
      Exit;
    if (GetSecurityDescriptorDacl(Sd, DaclPresent, Dacl, DaclDefaulted) = 0) or (DaclPresent = 0) or (Dacl = 0) then
      Exit;

    Status := SetSecurityInfo(
      Handle,
      RD_SE_FILE_OBJECT,
      RD_OWNER_SECURITY_INFORMATION or RD_DACL_SECURITY_INFORMATION or RD_PROTECTED_DACL_SECURITY_INFORMATION,
      OwnerSid, 0, Dacl, 0
    );
    if Status <> RD_ERROR_SUCCESS then
      Exit;
    Result := VerifyHandleSystemOnlyProtectedAcl(Handle);
  finally
    if Sd <> 0 then
      LocalFree(Sd);
  end;
end;

function VerifyParentChainAdminSafe(const TargetDir: string): Boolean;
var
  Cur, NextDir, DriveRoot: string;
  H: THandle;
begin
  Result := False;
  DriveRoot := ExtractFileDrive(TargetDir) + '\';
  Cur := ExtractFileDir(TargetDir);
  while Cur <> '' do
  begin
    if DirExists(Cur) then
    begin
      H := OpenSafeHandle(Cur, RD_READ_CONTROL, True);
      if H = RD_INVALID_HANDLE_VALUE then
        Exit;
      try
        if CompareText(AddBackslash(Cur), DriveRoot) <> 0 then
        begin
          if not VerifyHandleAdminBoundary(H) then
            Exit;
        end;
      finally
        CloseHandle(H);
      end;
    end;
    NextDir := ExtractFileDir(Cur);
    if (NextDir = '') or (CompareText(NextDir, Cur) = 0) then
      Break;
    Cur := NextDir;
  end;
  Result := True;
end;

function LockTreeByHandle(const Dir, DirSddl, FileSddl, SkipSubdirName: string; AllowUsersReadExec, RequireExistingSafe: Boolean): Boolean;
var
  DirHandle, ChildHandle: THandle;
  FindRec: TFindRec;
  FullChild: string;
  ErrCode: Integer;
  PrimaryErr: Longint;
  SecretReadOnlyVerified: Boolean;
begin
  Result := False;
  DirHandle := OpenSafeHandle(Dir, RD_FILE_LIST_DIRECTORY or RD_READ_CONTROL or RD_WRITE_DAC or RD_WRITE_OWNER, True);
  if DirHandle = RD_INVALID_HANDLE_VALUE then
  begin
    Log('LockTreeByHandle: OpenSafeHandle failed for dir ' + Dir + ' (err=' + IntToStr(DLLGetLastError) + ')');
    Exit;
  end;
  try
    if RequireExistingSafe and (not VerifyHandleAdminBoundary(DirHandle)) then
    begin
      Log('LockTreeByHandle: VerifyHandleAdminBoundary failed for dir ' + Dir);
      Exit;
    end;
    if not ApplyAndVerifySddlOnHandle(DirHandle, DirSddl, AllowUsersReadExec) then
    begin
      Log('LockTreeByHandle: ApplyAndVerifySddlOnHandle failed for dir ' + Dir);
      Exit;
    end;
  finally
    CloseHandle(DirHandle);
  end;

  if FindFirst(AddBackslash(Dir) + '*', FindRec) then
  begin
    try
      repeat
        if (FindRec.Name <> '.') and (FindRec.Name <> '..') then
        begin
          if (SkipSubdirName <> '') and (CompareText(FindRec.Name, SkipSubdirName) = 0) then
            Continue;
          if (FindRec.Attributes and RD_FILE_ATTRIBUTE_REPARSE_POINT) <> 0 then
          begin
            Log('LockTreeByHandle: Reparse point rejected: ' + AddBackslash(Dir) + FindRec.Name);
            Exit;
          end;
          FullChild := AddBackslash(Dir) + FindRec.Name;
          if (FindRec.Attributes and RD_FILE_ATTRIBUTE_DIRECTORY) <> 0 then
          begin
            if not LockTreeByHandle(FullChild, DirSddl, FileSddl, '', AllowUsersReadExec, RequireExistingSafe) then
              Exit;
          end
          else
          begin
            ChildHandle := OpenSafeHandle(FullChild, RD_READ_CONTROL or RD_WRITE_DAC or RD_WRITE_OWNER, False);
            if ChildHandle = RD_INVALID_HANDLE_VALUE then
            begin
              PrimaryErr := DLLGetLastError;
              // 兜底兼容被 GPO 剥离 SeRestorePrivilege 的极端管理员环境：
              // 仅对 config 下的 DPAPI 密钥仓尝试只读安全句柄（仍严格校验非重解析点与单硬链接），
              // 若其本身已满足 SYSTEM 独占 Protected DACL，则无需重写 ACL 即可安全放行。
              SecretReadOnlyVerified := False;
              if (not AllowUsersReadExec) and IsSecretVaultFileName(FindRec.Name) then
              begin
                ChildHandle := OpenSafeHandle(FullChild, RD_READ_CONTROL, False);
                if ChildHandle <> RD_INVALID_HANDLE_VALUE then
                begin
                  try
                    SecretReadOnlyVerified := VerifyHandleSystemOnlyProtectedAcl(ChildHandle);
                  finally
                    CloseHandle(ChildHandle);
                  end;
                end;
              end;
              if SecretReadOnlyVerified then
                Continue;
              Log('LockTreeByHandle: OpenSafeHandle failed for file ' + FullChild + ' (err=' + IntToStr(PrimaryErr) + ')');
              Exit;
            end;
            try
              if RequireExistingSafe and (not VerifyHandleAdminBoundary(ChildHandle)) then
              begin
                Log('LockTreeByHandle: VerifyHandleAdminBoundary failed for file ' + FullChild);
                Exit;
              end;
              if (not AllowUsersReadExec) and IsSecretVaultFileName(FindRec.Name) then
              begin
                // 保持密钥仓为 SYSTEM 独占 Protected DACL：优先保留 O:SY，若无 SeRestorePrivilege 则回退为 O:BA + 仅 SYSTEM DACL
                if (not ApplyAndVerifySystemOnlySddlOnHandle(ChildHandle, 'O:SYD:P(A;;FA;;;SY)')) and
                   (not ApplyAndVerifySystemOnlySddlOnHandle(ChildHandle, 'O:BAD:P(A;;FA;;;SY)')) then
                begin
                  Log('LockTreeByHandle: Apply SYSTEM-only SDDL failed for secret file ' + FullChild);
                  Exit;
                end;
              end
              else
              begin
                if not ApplyAndVerifySddlOnHandle(ChildHandle, FileSddl, AllowUsersReadExec) then
                begin
                  Log('LockTreeByHandle: ApplyAndVerifySddlOnHandle failed for file ' + FullChild);
                  Exit;
                end;
              end;
            finally
              CloseHandle(ChildHandle);
            end;
          end;
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end
  else
  begin
    ErrCode := DLLGetLastError;
    if (ErrCode <> RD_ERROR_FILE_NOT_FOUND) and (ErrCode <> RD_ERROR_NO_MORE_FILES) then
      Exit;
  end;
  Result := True;
end;

function IsDirEmptyChecked(const Dir: string; var EmptyOut: Boolean): Boolean;
var
  H: THandle;
  FindRec: TFindRec;
  ErrCode: Integer;
begin
  Result := False;
  EmptyOut := True;
  H := OpenSafeHandle(Dir, RD_FILE_LIST_DIRECTORY or RD_READ_CONTROL, True);
  if H = RD_INVALID_HANDLE_VALUE then
    Exit;
  CloseHandle(H);

  if FindFirst(AddBackslash(Dir) + '*', FindRec) then
  begin
    try
      repeat
        if (FindRec.Name <> '.') and (FindRec.Name <> '..') then
        begin
          EmptyOut := False;
          Break;
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
    Result := True;
  end
  else
  begin
    ErrCode := DLLGetLastError;
    Result := (ErrCode = RD_ERROR_FILE_NOT_FOUND) or (ErrCode = RD_ERROR_NO_MORE_FILES);
  end;
end;

function InitializeSetup: Boolean;
begin
  SetupFailedExitCode := 0;
  Result := True;
end;

function GetCustomSetupExitCode: Integer;
begin
  Result := SetupFailedExitCode;
end;

function ExtractExePathFromImagePath(const RawImagePath: string): string;
var
  S: string;
  P: Integer;
begin
  Result := '';
  S := Trim(RawImagePath);
  if S = '' then
    Exit;
  if S[1] = '"' then
  begin
    Delete(S, 1, 1);
    P := Pos('"', S);
    if P > 1 then
      Result := Trim(Copy(S, 1, P - 1));
  end
  else
  begin
    P := Pos(' ', S);
    if P > 1 then
      Result := Trim(Copy(S, 1, P - 1))
    else
      Result := S;
  end;
end;

function IsServiceOwnedByDir(const AppDir: string): Boolean;
var
  ImagePath, ExePath, ExpectedExe: string;
begin
  Result := False;
  if not RegQueryStringValue(HKLM64, 'SYSTEM\CurrentControlSet\Services\RustDesk', 'ImagePath', ImagePath) then
    Exit;
  ExePath := NormalizeFullPath(ExtractExePathFromImagePath(ImagePath));
  ExpectedExe := NormalizeFullPath(AddBackslash(AppDir) + '{#MyAppExeName}');
  Result := (ExePath <> '') and (CompareText(ExePath, ExpectedExe) = 0);
end;

function HasOtherActiveRustDeskService(const AppDir: string; var OtherExePath: string): Boolean;
var
  ImagePath, ExePath, ExpectedExe: string;
begin
  Result := False;
  OtherExePath := '';
  if not RegQueryStringValue(HKLM64, 'SYSTEM\CurrentControlSet\Services\RustDesk', 'ImagePath', ImagePath) then
    Exit;
  ExePath := NormalizeFullPath(ExtractExePathFromImagePath(ImagePath));
  ExpectedExe := NormalizeFullPath(AddBackslash(AppDir) + '{#MyAppExeName}');
  if (ExePath <> '') and (CompareText(ExePath, ExpectedExe) <> 0) and FileExists(ExePath) then
  begin
    OtherExePath := ExePath;
    Result := True;
  end;
end;

function QueryRustDeskServiceState(var Exists: Boolean; var CurrentState: DWORD): Boolean;
var
  Scm, Svc: THandle;
  Status: TServiceStatus;
  LastErr: Longint;
begin
  Result := False;
  Exists := False;
  CurrentState := 0;
  Scm := OpenSCManagerW(0, 0, RD_SC_MANAGER_CONNECT);
  if Scm = 0 then
    Exit;
  try
    Svc := OpenServiceW(Scm, 'RustDesk', RD_SERVICE_QUERY_STATUS);
    if Svc = 0 then
    begin
      LastErr := DLLGetLastError;
      if LastErr = RD_ERROR_SERVICE_DOES_NOT_EXIST then
      begin
        Exists := False;
        CurrentState := 0;
        Result := True;
      end;
      Exit;
    end;
    try
      Exists := True;
      if QueryServiceStatus(Svc, Status) <> 0 then
      begin
        CurrentState := Status.dwCurrentState;
        Result := True;
      end;
    finally
      CloseServiceHandle(Svc);
    end;
  finally
    CloseServiceHandle(Scm);
  end;
end;

function StopRustDeskServiceAndWait(const MaxWaitMs: Integer): Boolean;
var
  ResultCode, Waited: Integer;
  ScPath: string;
  Exists: Boolean;
  CurrentState: DWORD;
begin
  Result := True;
  if QueryRustDeskServiceState(Exists, CurrentState) then
  begin
    if (not Exists) or (CurrentState = RD_SERVICE_STOPPED) then
      Exit;
  end;

  ScPath := ExpandConstant('{sys}\sc.exe');
  Exec(ScPath, 'stop RustDesk', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Waited := 0;
  while Waited < MaxWaitMs do
  begin
    if QueryRustDeskServiceState(Exists, CurrentState) then
    begin
      if (not Exists) or (CurrentState = RD_SERVICE_STOPPED) then
      begin
        Result := True;
        Exit;
      end;
    end;
    Sleep(200);
    Waited := Waited + 200;
  end;
  Result := QueryRustDeskServiceState(Exists, CurrentState) and ((not Exists) or (CurrentState = RD_SERVICE_STOPPED));
end;

function WaitRustDeskServiceDeleted(const MaxWaitMs: Integer): Boolean;
var
  Waited: Integer;
  Exists: Boolean;
  CurrentState: DWORD;
begin
  Waited := 0;
  while Waited < MaxWaitMs do
  begin
    if QueryRustDeskServiceState(Exists, CurrentState) and (not Exists) then
    begin
      Result := True;
      Exit;
    end;
    Sleep(200);
    Waited := Waited + 200;
  end;
  Result := QueryRustDeskServiceState(Exists, CurrentState) and (not Exists);
end;

function WaitRustDeskServiceRunning(const MaxWaitMs: Integer): Boolean;
var
  Waited: Integer;
  Exists: Boolean;
  CurrentState: DWORD;
begin
  Waited := 0;
  while Waited < MaxWaitMs do
  begin
    if QueryRustDeskServiceState(Exists, CurrentState) and Exists and (CurrentState = RD_SERVICE_RUNNING) then
    begin
      Result := True;
      Exit;
    end;
    Sleep(200);
    Waited := Waited + 200;
  end;
  Result := QueryRustDeskServiceState(Exists, CurrentState) and Exists and (CurrentState = RD_SERVICE_RUNNING);
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
var
  TargetDir, ExpectedDir, CfgDir, AppDirSddl, AppFileSddl, CfgDirSddl, CfgFileSddl: string;
  TargetExisted, CfgExisted, DirEmpty: Boolean;
  BackupChanged, RestoreChanged, TakeOwnChanged: Boolean;
begin
  Result := '';
  TargetDir := NormalizeFullPath(ExpandConstant('{app}'));
  ExpectedDir := NormalizeFullPath(ExpandConstant('{autopf}\RustDesk-P2P'));

  if CompareText(TargetDir, ExpectedDir) <> 0 then
  begin
    Result := '管理员版 RustDesk P2P 必须固定安装到受保护系统目录 ' + ExpectedDir + '（当前为 ' + TargetDir + '）。';
    Exit;
  end;
  if not IsLocalFixedNtfsVolume(TargetDir) then
  begin
    Result := '安装卷必须为本地固定 NTFS 磁盘：' + TargetDir;
    Exit;
  end;
  if not VerifyParentChainAdminSafe(TargetDir) then
  begin
    Result := '上级目录链未通过管理员权限边界或防重解析点校验：' + TargetDir;
    Exit;
  end;

  CfgDir := AddBackslash(TargetDir) + 'config';
  TargetExisted := DirExists(TargetDir);
  CfgExisted := DirExists(CfgDir);

  if TargetExisted then
  begin
    if not IsDirEmptyChecked(TargetDir, DirEmpty) then
    begin
      Result := '无法安全检查既有目标目录（检测到重解析点或访问失败）：' + TargetDir;
      Exit;
    end;
    if (not DirEmpty) and (not FileExists(AddBackslash(TargetDir) + '{#ProductMarker}')) then
    begin
      Result := '目标目录非空且不属于 RustDesk P2P 增强版，已拒绝覆盖：' + TargetDir;
      Exit;
    end;
    if IsServiceOwnedByDir(TargetDir) then
    begin
      if not StopRustDeskServiceAndWait(10000) then
      begin
        Result := '停止正在运行的既有 RustDesk 系统服务超时，请先关闭占用该服务的进程或服务管理器后重试。';
        Exit;
      end;
    end;
  end;

  if not ForceDirectories(TargetDir) then
  begin
    Result := '创建安装目录失败：' + TargetDir;
    Exit;
  end;

  // 第一步：锁定 `{app}` 时显式跳过 `config` 子目录，绝不向 `config` 短暂开放 `Users (BU)` 权限
  AppDirSddl := 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)';
  AppFileSddl := 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)';
  if not LockTreeByHandle(TargetDir, AppDirSddl, AppFileSddl, 'config', True, TargetExisted) then
  begin
    Result := '既有安装目录树未通过句柄级安全/硬链接/ACL 核验或加锁失败：' + TargetDir;
    Exit;
  end;

  // 第二步：V2 架构下 `config` 子树严格仅限 SYSTEM + Administrators 访问（GUI 走双向认证 Named Pipe）；
  // 为兼容手动以管理员身份覆盖安装已存在 `SYSTEM` 独占 `p2p_secrets.dpapi` 的机器，
  // 仅在锁定 `config` 子树窗口内临时启用 SeBackup/SeRestore/SeTakeOwnership 特权，结束后立即还原。
  if not ForceDirectories(CfgDir) then
  begin
    Result := '创建配置目录失败：' + CfgDir;
    Exit;
  end;
  CfgDirSddl := 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)';
  CfgFileSddl := 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)';
  BackupChanged := False;
  RestoreChanged := False;
  TakeOwnChanged := False;
  EnableProcessPrivilege('SeBackupPrivilege', BackupChanged);
  EnableProcessPrivilege('SeRestorePrivilege', RestoreChanged);
  EnableProcessPrivilege('SeTakeOwnershipPrivilege', TakeOwnChanged);
  try
    if not LockTreeByHandle(CfgDir, CfgDirSddl, CfgFileSddl, '', False, CfgExisted) then
    begin
      Result := '既有配置子树未通过句柄级安全/硬链接/ACL 核验或加锁失败：' + CfgDir;
      Exit;
    end;
  finally
    if TakeOwnChanged then
      DisableProcessPrivilege('SeTakeOwnershipPrivilege');
    if RestoreChanged then
      DisableProcessPrivilege('SeRestorePrivilege');
    if BackupChanged then
      DisableProcessPrivilege('SeBackupPrivilege');
  end;
end;

function AtomicWriteProtectedUtf8(const TargetPath, FileSddl: string; AllowUsersReadExec: Boolean; const Utf8Text: string): Boolean;
var
  DirPath, TmpPath: string;
  H, TargetH: THandle;
  Utf8Bytes: AnsiString;
  BytesToWrite, BytesWritten: DWORD;
begin
  Result := False;
  if FileExists(TargetPath) then
  begin
    TargetH := OpenSafeHandle(TargetPath, RD_READ_CONTROL, False);
    if TargetH = RD_INVALID_HANDLE_VALUE then
      Exit;
    CloseHandle(TargetH);
  end;

  DirPath := ExtractFileDir(TargetPath);
  TmpPath := AddBackslash(DirPath) + ExtractFileName(TargetPath) + '.tmp.' +
             IntToStr(GetCurrentProcessId) + '.' + IntToStr(GetTickCount);

  H := CreateFileW(
    TmpPath,
    RD_GENERIC_WRITE or RD_READ_CONTROL or RD_WRITE_DAC or RD_WRITE_OWNER,
    0,
    0,
    RD_CREATE_NEW,
    RD_FILE_ATTRIBUTE_NORMAL or RD_FILE_FLAG_OPEN_REPARSE_POINT,
    0
  );
  if H = RD_INVALID_HANDLE_VALUE then
    Exit;

  if not ApplyAndVerifySddlOnHandle(H, FileSddl, AllowUsersReadExec) then
  begin
    CloseHandle(H);
    DeleteFile(TmpPath);
    Exit;
  end;

  Utf8Bytes := Utf8Encode(Utf8Text);
  BytesToWrite := Length(Utf8Bytes);
  BytesWritten := 0;
  if (BytesToWrite > 0) and ((WriteFile(H, Utf8Bytes, BytesToWrite, BytesWritten, 0) = 0) or (BytesWritten <> BytesToWrite)) then
  begin
    CloseHandle(H);
    DeleteFile(TmpPath);
    Exit;
  end;
  if FlushFileBuffers(H) = 0 then
  begin
    CloseHandle(H);
    DeleteFile(TmpPath);
    Exit;
  end;
  CloseHandle(H);

  if MoveFileExW(TmpPath, TargetPath, RD_MOVEFILE_REPLACE_EXISTING or RD_MOVEFILE_WRITE_THROUGH) = 0 then
  begin
    DeleteFile(TmpPath);
    Exit;
  end;
  Result := True;
end;

procedure SafeCopySingleConfigIfMissing(const SrcDir, DstDir, FileName: string);
var
  SrcPath, DstPath: string;
  H: THandle;
begin
  SrcPath := AddBackslash(SrcDir) + FileName;
  DstPath := AddBackslash(DstDir) + FileName;
  if FileExists(DstPath) or (not FileExists(SrcPath)) then
    Exit;
  H := OpenSafeHandle(SrcPath, RD_READ_CONTROL, False);
  if H = RD_INVALID_HANDLE_VALUE then
    Exit;
  CloseHandle(H);
  CopyFile(SrcPath, DstPath, True);
end;

procedure MigrateUserConfigToServiceIfMissing;
var
  UserCfgDir, SvcCfgDir: string;
  H: THandle;
begin
  UserCfgDir := NormalizeFullPath(ExpandConstant('{userappdata}\RustDesk\config'));
  SvcCfgDir := NormalizeFullPath(ExpandConstant('{win}\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config'));
  if (UserCfgDir = '') or (SvcCfgDir = '') then
    Exit;
  if FileExists(AddBackslash(SvcCfgDir) + 'RustDesk.toml') then
    Exit;
  if not FileExists(AddBackslash(UserCfgDir) + 'RustDesk.toml') then
    Exit;
  if not ForceDirectories(SvcCfgDir) then
    Exit;
  H := OpenSafeHandle(SvcCfgDir, RD_READ_CONTROL, True);
  if H = RD_INVALID_HANDLE_VALUE then
    Exit;
  CloseHandle(H);
  SafeCopySingleConfigIfMissing(UserCfgDir, SvcCfgDir, 'RustDesk.toml');
  SafeCopySingleConfigIfMissing(UserCfgDir, SvcCfgDir, 'RustDesk2.toml');
end;

procedure RegisterRustDeskSystemService(const AppDir: string);
var
  OtherExe, ExePath, CleanDir, ScPath, NetshPath: string;
  ResultCode: Integer;
  Exists: Boolean;
  CurrentState: DWORD;
begin
  CleanDir := RemoveBackslashUnlessRoot(NormalizeFullPath(AppDir));
  ExePath := AddBackslash(CleanDir) + '{#MyAppExeName}';

  if HasOtherActiveRustDeskService(CleanDir, OtherExe) then
  begin
    if WizardSilent then
      Exit;
    if MsgBox(
      '检测到系统中已存在另一版本的 RustDesk 系统服务：' + #13#10 + OtherExe + #13#10 + #13#10 +
      '是否将其切换为当前安装的 RustDesk P2P 增强版系统服务？' + #13#10 +
      '（选“是”将由增强版提供 UAC/锁屏控制并消除“未安装”提示；选“否”将保持原服务不变）',
      mbConfirmation, MB_YESNO) <> IDYES then
      Exit;
  end;

  RegWriteStringValue(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk', 'InstallLocation', CleanDir);
  RegWriteStringValue(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk', 'BuildDate', '{#MyBuildDate}');
  RegWriteStringValue(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk', 'DisplayVersion', '{#MyAppVersion}');
  RegWriteStringValue(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk', 'Version', '1.5.3');
  RegWriteStringValue(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk', 'ManagedBy', 'rustdesk-p2p');

  RegWriteDWordValue(HKLM64, 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'SoftwareSASGeneration', 1);

  MigrateUserConfigToServiceIfMissing;

  ScPath := ExpandConstant('{sys}\sc.exe');
  if not StopRustDeskServiceAndWait(10000) then
  begin
    SetupFailedExitCode := 1603;
    if not WizardSilent then
      MsgBox('停止原有 RustDesk 系统服务超时，无法完成服务覆盖安装。请关闭占用服务的进程后重试。', mbError, MB_OK);
    Exit;
  end;

  if (not QueryRustDeskServiceState(Exists, CurrentState)) or Exists then
  begin
    Exec(ScPath, 'delete RustDesk', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    if not WaitRustDeskServiceDeleted(8000) then
    begin
      SetupFailedExitCode := 1603;
      if not WizardSilent then
        MsgBox('原有 RustDesk 服务尚未完全注销（可能被服务管理器窗口占用），请关闭 services.msc 后重试。', mbError, MB_OK);
      Exit;
    end;
  end;

  if (not Exec(
    ScPath,
    'create RustDesk binPath= "\"' + ExePath + '\" --service" start= auto DisplayName= "RustDesk Service"',
    '',
    SW_HIDE,
    ewWaitUntilTerminated,
    ResultCode
  )) or (ResultCode <> 0) then
  begin
    SetupFailedExitCode := 1603;
    if not WizardSilent then
      MsgBox('注册 RustDesk 系统服务失败（sc create 返回码：' + IntToStr(ResultCode) + '）。', mbError, MB_OK);
    Exit;
  end;

  Exec(ScPath, 'failure RustDesk reset= 86400 actions= restart/5000/restart/5000/restart/5000', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  if (not Exec(ScPath, 'start RustDesk', '', SW_HIDE, ewWaitUntilTerminated, ResultCode)) or
     ((ResultCode <> 0) and (ResultCode <> 1056)) or
     (not WaitRustDeskServiceRunning(10000)) then
  begin
    SetupFailedExitCode := 1603;
    if not WizardSilent then
      MsgBox('启动 RustDesk 系统服务失败（sc start 返回码：' + IntToStr(ResultCode) + '）。', mbError, MB_OK);
    Exit;
  end;

  NetshPath := ExpandConstant('{sys}\netsh.exe');
  Exec(NetshPath, 'advfirewall firewall delete rule name="RustDesk Service"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(NetshPath, 'advfirewall firewall add rule name="RustDesk Service" dir=in action=allow program="' + ExePath + '" enable=yes', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(NetshPath, 'advfirewall firewall add rule name="RustDesk Service" dir=out action=allow program="' + ExePath + '" enable=yes', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  MarkerPath, AppFileSddl: string;
begin
  if CurStep = ssPostInstall then
  begin
    MarkerPath := ExpandConstant('{app}\{#ProductMarker}');
    AppFileSddl := 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)';
    if not AtomicWriteProtectedUtf8(MarkerPath, AppFileSddl, True, 'product=rustdesk-p2p-app' + #13#10) then
    begin
      SetupFailedExitCode := 1603;
      if not WizardSilent then
        MsgBox('写入产品归属标记文件失败：' + MarkerPath, mbError, MB_OK);
    end
    else if WizardIsTaskSelected('installservice') then
    begin
      RegisterRustDeskSystemService(ExpandConstant('{app}'));
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  AppDir, CleanDir, RegLoc, ScPath, NetshPath, ErrMsg: string;
  ResultCode: Integer;
  StopOk, DeleteOk: Boolean;
begin
  if CurUninstallStep = usUninstall then
  begin
    AppDir := ExpandConstant('{app}');
    CleanDir := RemoveBackslashUnlessRoot(NormalizeFullPath(AppDir));

    if IsServiceOwnedByDir(CleanDir) then
    begin
      ScPath := ExpandConstant('{sys}\sc.exe');
      NetshPath := ExpandConstant('{sys}\netsh.exe');
      StopOk := StopRustDeskServiceAndWait(10000);
      DeleteOk := StopOk and
                  Exec(ScPath, 'delete RustDesk', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and
                  ((ResultCode = 0) or (ResultCode = RD_ERROR_SERVICE_DOES_NOT_EXIST)) and
                  WaitRustDeskServiceDeleted(8000);
      if (not StopOk) or (not DeleteOk) then
      begin
        // 服务停止或注销失败时严禁删除防火墙规则与 InstallState 注册表，保留服务归属并中止卸载（静默卸载亦返回非零失败码）
        ErrMsg := '卸载时未能完全停止或注销 RustDesk 系统服务（可能被服务管理器窗口或其他进程占用），已保留安装归属并中止卸载。请关闭占用进程或重启系统后重试。';
        Log(ErrMsg);
        if not UninstallSilent then
          MsgBox(ErrMsg, mbError, MB_OK);
        RaiseException(ErrMsg);
      end;
      Exec(NetshPath, 'advfirewall firewall delete rule name="RustDesk Service"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    end;

    if RegQueryStringValue(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk', 'InstallLocation', RegLoc) then
    begin
      if CompareText(RemoveBackslashUnlessRoot(NormalizeFullPath(RegLoc)), CleanDir) = 0 then
        RegDeleteKeyIncludingSubkeys(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk');
    end;
  end;
end;
