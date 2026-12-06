; 文件功能：RustDesk 1.5.3（嵌入式 EasyTier P2P 一体化版）Windows x64 标准安装程序脚本（Inno Setup 6）
; 安全信任边界与 ACL 设计：
; 1. 管理员版严格固定安装至系统受管理员保护目录 `{autopf}\RustDesk-P2P`（`DisableDirPage=yes`、`UsePreviousAppDir=no`，
;    `PrepareToInstall` 通过 `GetFullPathNameW` 精确比对规范化路径并验证本地固定 NTFS 卷）。
; 2. 零 TOCTOU / 零硬链接 / 零配置权限扩大窗口：
;    - 所有目录与文件检查及 ACL 修改均通过 `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)`
;      获取内核句柄后，在同一句柄上调用 `GetFileInformationByHandle`（拦截重解析点与 `nNumberOfLinks > 1` 硬链接）、
;      `GetSecurityInfo`（二进制解析每条 ACE 的 AceType/AceFlags/AccessMask/SID）与 `SetSecurityInfo`；
;    - 拒绝原地接管既有 Owner 异常或允许非管理员写入的不安全旧目录树；枚举子项遇错误直接中止；
;    - 锁定 `{app}` 时**明确排除 `config` 子树**，`config` 永远只套用私有策略，绝不向 `Users (BU)` 短暂开放凭据。
; 3. 明确区分 `/GUISID=<SID>`（调用 `LookupAccountSidW` 验证确为 `SidTypeUser`）、`/CLEARGUISID=1`（显式清除）
;    与省略两者（静默升级时保留既有已通过校验的 GUI SID 授权）。
; 4. 零明文窗口独占创建与单次原子替换：
;    - 用 `CreateFileW(CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT, dwShareMode=0)` 创建 0 字节临时文件 ->
;      先在空文件句柄上施加并二进制核验 Protected DACL -> 再 `WriteFile` + `FlushFileBuffers` -> 关闭句柄 ->
;      单次 `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)` 原子替换（失败保留旧配置并经 `GetCustomSetupExitCode` 返回 1603）。

#define MyAppName "RustDesk P2P 增强版"
#define MyAppVersion "1.5.3-p2p.2"
#define MyAppPublisher "RustDesk P2P 社区优化版"
#define MyAppExeName "RustDesk.exe"
#define ProductMarker ".rustdesk-p2p-app.marker"
#ifndef MyBuildDate
  #define MyBuildDate "2026-12-06 00:00"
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
Name: "installservice"; Description: "注册为 Windows 系统服务（推荐：消除“未安装”提示并支持 UAC/管理员窗口控制）"; GroupDescription: "系统集成："

[Dirs]
Name: "{app}"
Name: "{app}\config"

[Files]
Source: "..\rustdesk-out\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "启动 RustDesk P2P 增强版（内置 EasyTier P2P 穿透）"
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "启动 RustDesk P2P 增强版（内置 EasyTier P2P 穿透）"
Name: "{group}\卸载 {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "启动 RustDesk P2P 增强版（内置 EasyTier P2P 穿透）"; Tasks: desktopicon
Name: "{commonstartup}\RustDesk Tray"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--tray"; Comment: "RustDesk P2P 系统托盘"; Tasks: installservice

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "立即启动 {#MyAppName}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallDelete]
Type: files; Name: "{app}\{#ProductMarker}"
Type: files; Name: "{app}\config\p2p_config.json"
Type: files; Name: "{app}\config\p2p_config.json.tmp.*"
Type: dirifempty; Name: "{app}\config"

[Code]
const
  RD_FILE_ATTRIBUTE_DIRECTORY = $00000010;
  RD_FILE_ATTRIBUTE_NORMAL = $00000080;
  RD_FILE_ATTRIBUTE_REPARSE_POINT = $00000400;
  RD_INVALID_FILE_ATTRIBUTES = $FFFFFFFF;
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
  RD_TOKEN_QUERY = $0008;
  RD_TOKEN_USER = 1;
  RD_ACL_SIZE_INFORMATION = 2;
  RD_ACCESS_ALLOWED_ACE_TYPE = 0;
  RD_ACCESS_DENIED_ACE_TYPE = 1;
  RD_INHERIT_ONLY_ACE = $08;
  RD_SID_TYPE_USER = 1;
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
  // FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_DELETE_CHILD|FILE_WRITE_ATTRIBUTES|DELETE|WRITE_DAC|WRITE_OWNER|GENERIC_WRITE|GENERIC_ALL
  RD_WRITE_OR_MODIFY_MASK = $500D0156;
  RD_TRUSTED_INSTALLER_SID = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';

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

function GetFileAttributesW(lpFileName: string): DWORD;
  external 'GetFileAttributesW@kernel32.dll stdcall';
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

function OpenProcessToken(ProcessHandle: THandle; DesiredAccess: DWORD; var TokenHandle: THandle): Integer;
  external 'OpenProcessToken@advapi32.dll stdcall';
function GetTokenInformation(TokenHandle: THandle; TokenInformationClass: DWORD; var TokenInformation: Byte; TokenInformationLength: DWORD; var ReturnLength: DWORD): Integer;
  external 'GetTokenInformation@advapi32.dll stdcall';
function ConvertSidToStringSidW(Sid: Cardinal; var StringSid: Cardinal): Integer;
  external 'ConvertSidToStringSidW@advapi32.dll stdcall';
function ConvertStringSidToSidW(StringSid: string; var Sid: Cardinal): Integer;
  external 'ConvertStringSidToSidW@advapi32.dll stdcall';
function LookupAccountSidW(
  lpSystemName: string;
  lpSid: Cardinal;
  lpName: string;
  var cchName: DWORD;
  lpReferencedDomainName: string;
  var cchReferencedDomainName: DWORD;
  var peUse: DWORD
): Integer;
  external 'LookupAccountSidW@advapi32.dll stdcall';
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

var
  P2pPage: TInputQueryWizardPage;
  SetupFailedExitCode: Integer;
  ParamGuiSid: string;
  ParamClearGuiSid: Boolean;
  EffectiveGuiSid: string;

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

// 严格校验字符串为合法本地/域用户 SID 且经 LookupAccountSidW 确认为 SidTypeUser 账户
function IsVerifiedUserAccountSid(const S: string): Boolean;
var
  I: Integer;
  Ch: Char;
  SidPtr: Cardinal;
  NameBuf, DomBuf: string;
  NameLen, DomLen, SidUse: DWORD;
begin
  Result := False;
  if (Length(S) < 12) or (Length(S) > 128) then
    Exit;
  if Copy(UpperCase(S), 1, 7) <> 'S-1-5-2' then
    Exit;
  for I := 1 to Length(S) do
  begin
    Ch := S[I];
    if not (((Ch >= '0') and (Ch <= '9')) or (Ch = '-') or (Ch = 'S') or (Ch = 's')) then
      Exit;
  end;

  SidPtr := 0;
  if (ConvertStringSidToSidW(S, SidPtr) = 0) or (SidPtr = 0) then
    Exit;
  try
    SetLength(NameBuf, 256);
    SetLength(DomBuf, 256);
    NameLen := 255;
    DomLen := 255;
    SidUse := 0;
    if (LookupAccountSidW('', SidPtr, NameBuf, NameLen, DomBuf, DomLen, SidUse) <> 0) and
       (SidUse = RD_SID_TYPE_USER) then
      Result := True;
  finally
    LocalFree(SidPtr);
  end;
end;

function GetProcessTokenUserSid: string;
var
  Token: THandle;
  Buf: array[0..511] of Byte;
  RetLen: DWORD;
  SidPtr: Cardinal;
begin
  Result := '';
  if OpenProcessToken(GetCurrentProcess, RD_TOKEN_QUERY, Token) = 0 then
    Exit;
  try
    RetLen := 0;
    if (GetTokenInformation(Token, RD_TOKEN_USER, Buf[0], 512, RetLen) <> 0) and (RetLen >= 4) then
    begin
      SidPtr := Cardinal(Buf[0]) or (Cardinal(Buf[1]) shl 8) or (Cardinal(Buf[2]) shl 16) or (Cardinal(Buf[3]) shl 24);
      Result := SidPtrToString(SidPtr);
    end;
  finally
    CloseHandle(Token);
  end;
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
  // 句柄级拦截重解析点与硬链接（nNumberOfLinks > 1），彻底阻断名称 TOCTOU 与硬链接劫持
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

// 句柄级检查既有目录/文件是否已在受管理员保护信任边界内（Owner 为管理员主体且无非管理员写权限）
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

// 静默升级且省略 /GUISID 时，从既有受保护 config 目录的安全 DACL 中提取唯一已授权的合法用户只读 SID
function ExtractExistingValidGuiSid(const CfgDir: string): string;
var
  H: THandle;
  OwnerSid, GroupSid, Dacl, Sacl, Sd: Cardinal;
  AclInfo: TAclSizeInfo;
  I: DWORD;
  AcePtr: Cardinal;
  Prefix: TAcePrefix;
  AceSidStr, FoundSid: string;
begin
  Result := '';
  if not DirExists(CfgDir) then
    Exit;
  H := OpenSafeHandle(CfgDir, RD_READ_CONTROL, True);
  if H = RD_INVALID_HANDLE_VALUE then
    Exit;
  try
    if not VerifyHandleAdminBoundary(H) then
      Exit;
    OwnerSid := 0; GroupSid := 0; Dacl := 0; Sacl := 0; Sd := 0;
    if GetSecurityInfo(H, RD_SE_FILE_OBJECT, RD_OWNER_SECURITY_INFORMATION or RD_DACL_SECURITY_INFORMATION,
       OwnerSid, GroupSid, Dacl, Sacl, Sd) <> RD_ERROR_SUCCESS then
      Exit;
    try
      if (Dacl = 0) or (GetAclInformation(Dacl, AclInfo, SizeOf(AclInfo), RD_ACL_SIZE_INFORMATION) = 0) then
        Exit;
      FoundSid := '';
      for I := 0 to AclInfo.AceCount - 1 do
      begin
        AcePtr := 0;
        if (GetAce(Dacl, I, AcePtr) = 0) or (AcePtr = 0) then
          Exit;
        CopyAcePrefix(Prefix, AcePtr, SizeOf(Prefix));
        if Prefix.AceType <> RD_ACCESS_ALLOWED_ACE_TYPE then
          Exit;
        AceSidStr := SidPtrToString(AcePtr + 8);
        if IsAdminSidStr(AceSidStr) then
          Continue;
        if ((Prefix.Mask and RD_WRITE_OR_MODIFY_MASK) = 0) and IsVerifiedUserAccountSid(AceSidStr) then
        begin
          if (FoundSid <> '') and (CompareText(FoundSid, AceSidStr) <> 0) then
            Exit;
          FoundSid := AceSidStr;
        end
        else
          Exit;
      end;
      Result := FoundSid;
    finally
      if Sd <> 0 then
        LocalFree(Sd);
    end;
  finally
    CloseHandle(H);
  end;
end;

// 句柄级严格二进制核验：Owner 必为 BA、控制位必含 SE_DACL_PROTECTED、每条 ACE 按二进制 AceType/Mask/SID 精确白名单校验
function VerifyHandleProtectedBinaryAcl(Handle: THandle; const ExtraReadSid: string; AllowUsersReadExec: Boolean): Boolean;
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
      end
      else if (ExtraReadSid <> '') and (CompareText(AceSidStr, ExtraReadSid) = 0) then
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

// 句柄级原子替换 Owner=BA + Protected DACL 并执行二进制 ACE 回读核验
function ApplyAndVerifySddlOnHandle(Handle: THandle; const Sddl, ExtraReadSid: string; AllowUsersReadExec: Boolean): Boolean;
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
    Result := VerifyHandleProtectedBinaryAcl(Handle, ExtraReadSid, AllowUsersReadExec);
  finally
    if Sd <> 0 then
      LocalFree(Sd);
  end;
end;

// 逐级检查从卷根到父目录的整条祖先链：零重解析点，且 Program Files 及以下已存在祖先均处于管理员独占边界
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

// 句柄级递归锁定目录树：
// - `RequireExistingSafe=True` 时，先验证每个既有对象原本已在管理员保护边界内（拒绝原地接管不安全旧树）；
// - `SkipSubdirName` 不为空时明确跳过该直接子目录（确保锁定 `{app}` 绝不触碰 `config` 子树！）；
// - 先以 `FILE_LIST_DIRECTORY` 句柄确认可枚举，并检查 FindFirst 错误码绝不把权限错误误判为空目录。
function LockTreeByHandle(const Dir, DirSddl, FileSddl, ExtraReadSid, SkipSubdirName: string; AllowUsersReadExec, RequireExistingSafe: Boolean): Boolean;
var
  DirHandle, ChildHandle: THandle;
  FindRec: TFindRec;
  FullChild: string;
  ErrCode: Integer;
begin
  Result := False;
  DirHandle := OpenSafeHandle(Dir, RD_FILE_LIST_DIRECTORY or RD_READ_CONTROL or RD_WRITE_DAC or RD_WRITE_OWNER, True);
  if DirHandle = RD_INVALID_HANDLE_VALUE then
    Exit;
  try
    if RequireExistingSafe and (not VerifyHandleAdminBoundary(DirHandle)) then
      Exit;
    if not ApplyAndVerifySddlOnHandle(DirHandle, DirSddl, ExtraReadSid, AllowUsersReadExec) then
      Exit;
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
            Exit;
          FullChild := AddBackslash(Dir) + FindRec.Name;
          if (FindRec.Attributes and RD_FILE_ATTRIBUTE_DIRECTORY) <> 0 then
          begin
            if not LockTreeByHandle(FullChild, DirSddl, FileSddl, ExtraReadSid, '', AllowUsersReadExec, RequireExistingSafe) then
              Exit;
          end
          else
          begin
            ChildHandle := OpenSafeHandle(FullChild, RD_READ_CONTROL or RD_WRITE_DAC or RD_WRITE_OWNER, False);
            if ChildHandle = RD_INVALID_HANDLE_VALUE then
              Exit;
            try
              if RequireExistingSafe and (not VerifyHandleAdminBoundary(ChildHandle)) then
                Exit;
              if not ApplyAndVerifySddlOnHandle(ChildHandle, FileSddl, ExtraReadSid, AllowUsersReadExec) then
                Exit;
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

function BuildConfigDirSddl(const GuiSid: string): string;
begin
  if GuiSid <> '' then
    Result := 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GR;;;' + GuiSid + ')'
  else
    Result := 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)';
end;

function BuildConfigFileSddl(const GuiSid: string): string;
begin
  if GuiSid <> '' then
    Result := 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GR;;;' + GuiSid + ')'
  else
    Result := 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)';
end;

function InitializeSetup: Boolean;
begin
  SetupFailedExitCode := 0;
  ParamGuiSid := Trim(ExpandConstant('{param:GUISID|}'));
  ParamClearGuiSid := (Trim(ExpandConstant('{param:CLEARGUISID|0}')) = '1');
  EffectiveGuiSid := '';
  Result := True;
end;

function GetCustomSetupExitCode: Integer;
begin
  Result := SetupFailedExitCode;
end;

procedure InitializeWizard;
var
  DefaultSid, ExistingCfgDir: string;
begin
  ExistingCfgDir := NormalizeFullPath(ExpandConstant('{autopf}\RustDesk-P2P\config'));
  if ParamClearGuiSid then
    DefaultSid := ''
  else if ParamGuiSid <> '' then
    DefaultSid := ParamGuiSid
  else
  begin
    DefaultSid := ExtractExistingValidGuiSid(ExistingCfgDir);
    if (DefaultSid = '') and (not WizardSilent) then
      DefaultSid := GetProcessTokenUserSid;
  end;

  P2pPage := CreateInputQueryPage(
    wpSelectTasks,
    '嵌入式 P2P 私有网络配置',
    '填写您的自建服务器（VPS）锚点地址、私有密钥及授权读取配置的用户 SID',
    '首次安装请填写【私有网络密钥】（至少 12 位，推荐 48 位）；覆盖升级若留空将保留原有配置。所有凭据将在独占锁死目录权限后安全写入。'
  );
  P2pPage.Add('自建锚点地址（格式如 tcp://your-vps-ip:21119）：', False);
  P2pPage.Add('私有网络名称（须与 VPS 端 anchor.toml 一致）：', False);
  P2pPage.Add('私有网络密钥（至少 12 位；留空则暂不启用或保留旧配置）：', True);
  P2pPage.Add('授权读取配置的 GUI 用户 SID（默认已自动填当前用户；留空则仅限 SYSTEM+管理员）：', False);

  P2pPage.Values[0] := '';
  P2pPage.Values[1] := '';
  P2pPage.Values[2] := '';
  P2pPage.Values[3] := DefaultSid;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  SecretVal, SidVal: string;
begin
  Result := True;
  if CurPageID = P2pPage.ID then
  begin
    SecretVal := Trim(P2pPage.Values[2]);
    SidVal := Trim(P2pPage.Values[3]);
    if (SecretVal <> '') and (Length(SecretVal) < 12) then
    begin
      MsgBox('私有网络密钥长度不能少于 12 个字符（如暂不配置请直接留空）。', mbError, MB_OK);
      Result := False;
    end
    else if (SidVal <> '') and (not IsVerifiedUserAccountSid(SidVal)) then
    begin
      MsgBox('填写的用户 SID 无法验证为有效的 Windows 普通/域用户账户（SidTypeUser）。', mbError, MB_OK);
      Result := False;
    end;
  end;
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

procedure StopRustDeskServiceAndWait(const MaxWaitMs: Integer);
var
  ResultCode, Waited: Integer;
  ScPath: string;
begin
  ScPath := ExpandConstant('{sys}\sc.exe');
  Exec(ScPath, 'stop RustDesk', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Waited := 0;
  while Waited < MaxWaitMs do
  begin
    Sleep(300);
    Waited := Waited + 300;
    if Waited >= 1800 then
      Break;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
var
  TargetDir, ExpectedDir, CfgDir, AppDirSddl, AppFileSddl, CfgDirSddl, CfgFileSddl: string;
  TargetExisted, CfgExisted, DirEmpty: Boolean;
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
    // 覆盖升级时若旧服务指向本安装目录，先平滑停止服务避免 DLL/EXE 文件占用
    if IsServiceOwnedByDir(TargetDir) then
      StopRustDeskServiceAndWait(6000);
  end;

  // 明确解析 GUI 授权策略：/CLEARGUISID=1 清除，/GUISID= 设置并验账户类型，静默省略则保留既有已验证授权
  if ParamClearGuiSid then
    EffectiveGuiSid := ''
  else if ParamGuiSid <> '' then
  begin
    if not IsVerifiedUserAccountSid(ParamGuiSid) then
    begin
      Result := '命令行参数 /GUISID 无效或不是合法用户账户 SID：' + ParamGuiSid;
      Exit;
    end;
    EffectiveGuiSid := UpperCase(ParamGuiSid);
  end
  else if WizardSilent then
    EffectiveGuiSid := ExtractExistingValidGuiSid(CfgDir)
  else if P2pPage <> nil then
  begin
    EffectiveGuiSid := Trim(P2pPage.Values[3]);
    if (EffectiveGuiSid <> '') and (not IsVerifiedUserAccountSid(EffectiveGuiSid)) then
    begin
      Result := '向导中填写的 GUI SID 无效或不是合法用户账户 SID：' + EffectiveGuiSid;
      Exit;
    end;
    EffectiveGuiSid := UpperCase(EffectiveGuiSid);
  end;

  if not ForceDirectories(TargetDir) then
  begin
    Result := '创建安装目录失败：' + TargetDir;
    Exit;
  end;

  // 第一步：锁定 `{app}` 时显式跳过 `config` 子目录，彻底杜绝将 `BU:GRGX` 短暂施加到已有密钥文件！
  AppDirSddl := 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)';
  AppFileSddl := 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)';
  if not LockTreeByHandle(TargetDir, AppDirSddl, AppFileSddl, '', 'config', True, TargetExisted) then
  begin
    Result := '既有安装目录树未通过句柄级安全/硬链接/ACL 核验或加锁失败：' + TargetDir;
    Exit;
  end;

  // 第二步：独立创建并锁定 `config` 子树（永远只套用私有策略，绝不经过 `BU` 宽松窗口）
  if not ForceDirectories(CfgDir) then
  begin
    Result := '创建配置目录失败：' + CfgDir;
    Exit;
  end;
  CfgDirSddl := BuildConfigDirSddl(EffectiveGuiSid);
  CfgFileSddl := BuildConfigFileSddl(EffectiveGuiSid);
  if not LockTreeByHandle(CfgDir, CfgDirSddl, CfgFileSddl, EffectiveGuiSid, '', False, CfgExisted) then
  begin
    Result := '既有配置子树未通过句柄级安全/硬链接/ACL 核验或加锁失败：' + CfgDir;
    Exit;
  end;
end;

function JsonEscape(const S: string): string;
var
  R: string;
begin
  R := S;
  StringChangeEx(R, '\', '\\', True);
  StringChangeEx(R, '"', '\"', True);
  Result := R;
end;

// 真正零明文暴露窗口的独占创建 + 句柄级加锁验证 + 写入刷盘 + 单次原子替换
function AtomicWriteProtectedUtf8(const TargetPath, FileSddl, ExtraReadSid: string; AllowUsersReadExec: Boolean; const Utf8Text: string): Boolean;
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

  // CREATE_NEW + dwShareMode=0 + FILE_FLAG_OPEN_REPARSE_POINT 独占创建 0 字节文件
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

  try
    // 先在 0 字节句柄上锁死并二进制验证 Protected DACL，确认安全后才写入凭据明文
    if not ApplyAndVerifySddlOnHandle(H, FileSddl, ExtraReadSid, AllowUsersReadExec) then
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
  finally
    // 注意上方早退分支已关闭句柄，仅在未关闭时关闭
  end;
  CloseHandle(H);

  // 单次同卷原子替换：绝不预先删除旧文件，失败时原配置完好无损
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
  // 校验源文件非重解析点且无多硬链接，防止符号链接跟随读取任意敏感文件
  H := OpenSafeHandle(SrcPath, RD_READ_CONTROL, False);
  if H = RD_INVALID_HANDLE_VALUE then
    Exit;
  CloseHandle(H);
  FileCopy(SrcPath, DstPath, True);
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

  // 1. 写入 RustDesk 1.5.3 优先识别的安装状态键（不覆盖官方 Uninstall 键），消除“未安装/低版本”提示
  RegWriteStringValue(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk', 'InstallLocation', CleanDir);
  RegWriteStringValue(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk', 'BuildDate', '{#MyBuildDate}');
  RegWriteStringValue(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk', 'DisplayVersion', '{#MyAppVersion}');
  RegWriteStringValue(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk', 'Version', '1.5.3');
  RegWriteStringValue(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk', 'ManagedBy', 'rustdesk-p2p');

  // 2. 允许远控发送 Ctrl+Alt+Del (SAS)
  RegWriteDWordValue(HKLM64, 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'SoftwareSASGeneration', 1);

  // 3. 若服务配置尚不存在，安全继承当前用户既有 RustDesk ID 与自建服务器设置
  MigrateUserConfigToServiceIfMissing;

  // 4. 停止旧/残留同名服务并注册、启动指向当前增强版的 SYSTEM 系统服务
  ScPath := ExpandConstant('{sys}\sc.exe');
  StopRustDeskServiceAndWait(4000);
  Exec(ScPath, 'delete RustDesk', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(500);
  Exec(
    ScPath,
    'create RustDesk binPath= "\"' + ExePath + '\" --service" start= auto DisplayName= "RustDesk Service"',
    '',
    SW_HIDE,
    ewWaitUntilTerminated,
    ResultCode
  );
  Exec(ScPath, 'failure RustDesk reset= 86400 actions= restart/5000/restart/5000/restart/5000', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ScPath, 'start RustDesk', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  // 5. 配置 Windows 防火墙放行规则
  NetshPath := ExpandConstant('{sys}\netsh.exe');
  Exec(NetshPath, 'advfirewall firewall delete rule name="RustDesk Service"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(NetshPath, 'advfirewall firewall add rule name="RustDesk Service" dir=in action=allow program="' + ExePath + '" enable=yes', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(NetshPath, 'advfirewall firewall add rule name="RustDesk Service" dir=out action=allow program="' + ExePath + '" enable=yes', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Anchor, NetName, NetSecret, CfgDir, CfgPath, MarkerPath, AppFileSddl, CfgFileSddl, JsonText: string;
  ConfigOk: Boolean;
begin
  if CurStep = ssPostInstall then
  begin
    ConfigOk := True;
    CfgDir := ExpandConstant('{app}\config');
    Anchor := Trim(P2pPage.Values[0]);
    NetName := Trim(P2pPage.Values[1]);
    NetSecret := Trim(P2pPage.Values[2]);

    if (Anchor <> '') and (NetName <> '') and (Length(NetSecret) >= 12) then
    begin
      CfgPath := AddBackslash(CfgDir) + 'p2p_config.json';
      CfgFileSddl := BuildConfigFileSddl(EffectiveGuiSid);
      JsonText := '{' + #13#10 +
                  '  "anchor": "' + JsonEscape(Anchor) + '",' + #13#10 +
                  '  "network_name": "' + JsonEscape(NetName) + '",' + #13#10 +
                  '  "network_secret": "' + JsonEscape(NetSecret) + '"' + #13#10 +
                  '}' + #13#10;

      if not AtomicWriteProtectedUtf8(CfgPath, CfgFileSddl, EffectiveGuiSid, False, JsonText) then
      begin
        ConfigOk := False;
        SetupFailedExitCode := 1603;
        if not WizardSilent then
          MsgBox('独占写入并原子替换配置文件失败（已保留原有配置）：' + CfgPath, mbError, MB_OK);
      end;
    end;

    if ConfigOk then
    begin
      MarkerPath := ExpandConstant('{app}\{#ProductMarker}');
      AppFileSddl := 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)';
      if not AtomicWriteProtectedUtf8(MarkerPath, AppFileSddl, '', True, 'product=rustdesk-p2p-app' + #13#10) then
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
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  AppDir, CleanDir, RegLoc, ScPath, NetshPath: string;
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    AppDir := ExpandConstant('{app}');
    CleanDir := RemoveBackslashUnlessRoot(NormalizeFullPath(AppDir));

    // 仅当系统服务确实指向本安装目录时才停止并删除，绝不误删用户独立安装的其他官方版本
    if IsServiceOwnedByDir(CleanDir) then
    begin
      ScPath := ExpandConstant('{sys}\sc.exe');
      NetshPath := ExpandConstant('{sys}\netsh.exe');
      StopRustDeskServiceAndWait(5000);
      Exec(ScPath, 'delete RustDesk', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Exec(NetshPath, 'advfirewall firewall delete rule name="RustDesk Service"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    end;

    // 仅当 InstallState 指向本安装目录时才清理
    if RegQueryStringValue(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk', 'InstallLocation', RegLoc) then
    begin
      if CompareText(RemoveBackslashUnlessRoot(NormalizeFullPath(RegLoc)), CleanDir) = 0 then
        RegDeleteKeyIncludingSubkeys(HKLM64, 'SOFTWARE\RustDesk\InstallState\RustDesk');
    end;
  end;
end;
