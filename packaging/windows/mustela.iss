; Inno Setup script for Mustela VPN on Windows x64.
; Build: iscc /DStage=<install dir> /DVersion=<x.y.z> packaging\windows\mustela.iss
; The stage holds mustela.exe, mustela-service.exe,
; wintun.dll and the Visual C++ runtime. Sign the executables before packaging.
#ifndef Version
  #define Version "0.9.3"
#endif
#ifndef Stage
  #error Pass /DStage=<directory produced by cmake --install>
#endif

[Setup]
AppId={{6F1E1A4E-5B0C-4C2E-9A51-52757374564E}
AppName=Mustela VPN
AppVersion={#Version}
AppPublisher=Mustela VPN
DefaultDirName={autopf}\Mustela VPN
DefaultGroupName=Mustela VPN
DisableProgramGroupPage=yes
; The same AppId as RustVPN builds, so this upgrades them; move to the new folder.
UsePreviousAppDir=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
PrivilegesRequired=admin
OutputBaseFilename=MustelaVPN-{#Version}-windows-x64
Compression=lzma2/ultra64
SolidCompression=yes
CloseApplications=yes
UninstallDisplayIcon={app}\mustela.exe
SetupIconFile=mustela.ico
LicenseFile=..\..\LICENSE

[Files]
Source: "{#Stage}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\Mustela VPN"; Filename: "{app}\mustela.exe"

[Run]
; Register the service and authorize the user running Setup, as dns-routing-install.sh
; does on Linux. To authorize another account later, run as administrator:
;   "C:\Program Files\Mustela VPN\mustela-service.exe" --install-service <DOMAIN\user>
; The service is registered from [Code] (CurStepChanged) so a failure is shown.
Filename: "{app}\mustela.exe"; Description: "Start Mustela VPN"; Flags: nowait postinstall skipifsilent runasoriginaluser
; A silent run is an update started by the app: start it again afterwards.
; The app restarts itself after an update by the service (/OWNER), where this would run as SYSTEM.
Filename: "{app}\mustela.exe"; Description: "Start Mustela VPN"; Flags: nowait postinstall runasoriginaluser; Check: WizardSilent and not RunByService

[InstallDelete]
; The Go MASQUE transport of releases before the Rust one.
Type: files; Name: "{app}\mustela-transport.dll"
; Left by builds released under the RustVPN name.
Type: filesandordirs; Name: "{autopf}\RustVPN"
Type: files; Name: "{autoprograms}\RustVPN.lnk"
Type: filesandordirs; Name: "{commonappdata}\RustVPN"

[UninstallRun]
; Stops and removes the service with its kill switch filters, routes and DNS policy.
Filename: "{app}\mustela-service.exe"; Parameters: "--uninstall-service"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"

[UninstallDelete]
; Service state, saved WARP credentials and the kill switch setting.
Type: filesandordirs; Name: "{commonappdata}\MustelaVPN"

[Code]
var
  Stopped, Installed: Boolean;

// The service updates itself with /OWNER=<SID>, as Setup's own user is SYSTEM then.
function RunByService: Boolean;
begin
  Result := ExpandConstant('{param:OWNER|}') <> '';
end;

function Owner: String;
begin
  Result := ExpandConstant('{param:OWNER|}');
  if Result = '' then Result := GetUserNameString;
end;

// Register and start the service for the user running Setup, and show the
// reason when that fails instead of leaving the app without its service.
procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
  Details: AnsiString;
  Service: String;
begin
  if CurStep <> ssPostInstall then Exit;
  Installed := True;
  Service := ExpandConstant('{app}\mustela-service.exe');
  WizardForm.StatusLabel.Caption := 'Installing the Mustela VPN service...';
  if not Exec(Service, '--install-service "' + Owner + '"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    ResultCode := -1;
  if ResultCode <> 0 then begin
    Details := '';
    LoadStringFromFile(ExpandConstant('{commonappdata}\MustelaVPN\service.log'), Details);
    SuppressibleMsgBox('The Mustela VPN service could not be installed (code ' + IntToStr(ResultCode) + ').' + #13#10#13#10 +
      String(Details) + #13#10 + 'To retry, run this as administrator:' + #13#10 +
      '"' + Service + '" --install-service "' + Owner + '"', mbError, MB_OK, IDOK);
  end;
end;

// Setup that stops early leaves the previous version, whose service was stopped.
procedure DeinitializeSetup;
var
  ResultCode: Integer;
begin
  if Stopped and not Installed then
    Exec(ExpandConstant('{sys}\sc.exe'), 'start MustelaVPN', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

// Stop the running service so its executable can be replaced on upgrade.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop MustelaVPN', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  // The service of builds released under the RustVPN name: stopping it
  // removes its filters and routes, and deleting it frees the tunnel.
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop RustVPN', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete RustVPN', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Stopped := True;
  Sleep(3000);
  Result := '';
end;
