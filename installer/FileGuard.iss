; FileGuard installer (Inno Setup 6).
;
; Build first with installer\build-installer.ps1, which places the release
; binaries and the test-signed driver into installer\payload\ and then runs
; ISCC.exe on this script.
;
; The installer must run elevated (PrivilegesRequired=admin). It:
;   1. stops a console-mode instance and a previous service,
;   2. installs the MiniFilter driver + test signing certificate,
;   3. registers the FileGuardService Windows service (LocalSystem, auto,
;      with service self-protection applied by install-service.ps1),
;   4. copies the GUI and creates shortcuts,
;   5. registers GUI autostart in the 64-bit HKLM Run key
;      (`fileguard-gui.exe --autostart`: starts hidden in the notification
;      area at logon).
; Each install step is checked and aborts setup on a non-zero exit code.
; The service is the authority for client permissions (`can_manage`); the GUI
; is a pure client and never relaunches itself elevated.

#define AppName "FileGuard"
; build-installer.ps1 передаёт актуальную версию из Cargo.toml через /DAppVersion=...
; Значение ниже — запасное для ручного запуска ISCC.exe (tools\bump-version.ps1 обновляет и его).
#ifndef AppVersion
#define AppVersion "0.10.0"
#endif
#define AppPublisher "FileGuard"
#define ServiceName "FileGuardService"

[Setup]
AppId={{7B2C8B4E-6B9A-4E6E-9C2D-3F5A1D8E4C21}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
VersionInfoVersion={#AppVersion}.0
VersionInfoProductVersion={#AppVersion}
VersionInfoTextVersion={#AppVersion}
DefaultDirName={autopf}\FileGuard
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=output
OutputBaseFilename=FileGuard-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; FileGuard emblem (generated from the source PNG by tools\make_icon.py).
SetupIconFile=payload\fileguard.ico
UninstallDisplayName={#AppName} {#AppVersion}
UninstallDisplayIcon={app}\bin\fileguard-gui.exe
; The service and the driver are stopped in [UninstallRun] before files are removed.
CloseApplications=no

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "payload\fileguard-service.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "payload\fileguard-gui.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "payload\FileGuardFilter.sys"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "payload\FileGuardFilter.cer"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "payload\install-driver.ps1"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "payload\install-service.ps1"; DestDir: "{app}\driver"; Flags: ignoreversion
; Second copy is extracted to {tmp} by PrepareToInstall before any file is
; replaced, so an existing running FileGuardService can be stopped first.
Source: "payload\install-service.ps1"; DestDir: "{tmp}"; Flags: dontcopy

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\bin\fileguard-gui.exe"; Comment: "FileGuard: защита файлов и контроль доступа"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\bin\fileguard-gui.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Registry]
; GUI autostart for every user of this machine (64-bit view). The switch
; makes the GUI start hidden in the notification area; a second launch while
; it already runs only brings the existing main window to the foreground.
Root: HKLM64; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "FileGuard"; ValueData: """{app}\bin\fileguard-gui.exe"" --autostart"; Flags: uninsdeletevalue

[Run]
Filename: "{app}\bin\fileguard-gui.exe"; Description: "Запустить FileGuard"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM fileguard-gui.exe"; Flags: runhidden waituntilterminated; RunOnceId: "CloseGui"
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\driver\install-service.ps1"" -Action uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "UnregService"
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\driver\install-driver.ps1"" -Uninstall -CertPath ""{app}\driver\FileGuardFilter.cer"" -RemoveCert"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveDriver"

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\FileGuard"

[Code]
const
  PS = '{sys}\WindowsPowerShell\v1.0\powershell.exe';

function RunPs(Params: String; Status: String): Boolean;
var
  ResultCode: Integer;
begin
  if WizardForm <> nil then
    WizardForm.StatusLabel.Caption := Status;
  Result := Exec(ExpandConstant(PS), '-NoProfile -ExecutionPolicy Bypass -File ' + Params, '', SW_HIDE,
                 ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
  if not Result then
    Log('PowerShell step failed: ' + Params + ' code=' + IntToStr(ResultCode));
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Params: String;
  ResultCode: Integer;
begin
  Result := '';
  Log('PrepareToInstall: stopping running GUI and previous service before file copy');
  // A running GUI locks fileguard-gui.exe; ignore failure when it is absent.
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM fileguard-gui.exe', '', SW_HIDE,
       ewWaitUntilTerminated, ResultCode);
  // Use a temporary copy of install-service.ps1 (dontcopy entry) so the
  // previous service is stopped before Inno tries to replace its binary.
  ExtractTemporaryFile('install-service.ps1');
  Params := AddQuotes(ExpandConstant('{tmp}\install-service.ps1')) + ' -Action prepare';
  if not Exec(ExpandConstant(PS), '-NoProfile -ExecutionPolicy Bypass -File ' + Params, '', SW_HIDE,
              ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
  begin
    Log('Prepare step failed: code=' + IntToStr(ResultCode));
    Result := 'Не удалось остановить работающую службу FileGuard перед обновлением. ' +
              'Завершите fileguard-service.exe и повторите установку.';
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    if not RunPs(AddQuotes(ExpandConstant('{app}\driver\install-driver.ps1')) +
                 ' -SysPath ' + AddQuotes(ExpandConstant('{app}\driver\FileGuardFilter.sys')) +
                 ' -CertPath ' + AddQuotes(ExpandConstant('{app}\driver\FileGuardFilter.cer')) +
                 ' -Startup system',
                 'Установка драйвера FileGuardFilter...') then
      RaiseException('Не удалось установить драйвер FileGuardFilter. Проверьте, что включён тестовый режим подписи (testsigning) и установка запущена от имени администратора.');

    if not RunPs(AddQuotes(ExpandConstant('{app}\driver\install-service.ps1')) +
                 ' -Action install -ServiceExe ' + AddQuotes(ExpandConstant('{app}\bin\fileguard-service.exe')),
                 'Регистрация службы FileGuardService...') then
      RaiseException('Не удалось зарегистрировать или запустить службу FileGuardService.');
  end;
end;
