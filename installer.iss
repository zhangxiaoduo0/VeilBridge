#define AppVersion "0.1.3"

[Setup]
AppId={{8F3D2A1B-5C7E-4F9D-8A6B-2E1C9D4A8F7B}
AppName=VeilBridge
AppVersion={#AppVersion}
AppPublisher=VeilBridge Project
AppPublisherURL=https://github.com/zhangxiaoduo0/VeilBridge
DefaultDirName={localappdata}\Programs\VeilBridge
DefaultGroupName=VeilBridge
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=dist
OutputBaseFilename=VeilBridge-Setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes
UninstallDisplayIcon={app}\veilbridge.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addtopath"; Description: "Add veilbridgectl to your user PATH"; Flags: checkedonce
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "dist\veilbridge.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\veilbridge.exe"; DestDir: "{app}"; DestName: "veilbridgectl.exe"; Flags: ignoreversion
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\VeilBridge"; Filename: "{app}\veilbridge.exe"; Parameters: "open"; WorkingDir: "{app}"; Flags: runminimized
Name: "{group}\{cm:UninstallProgram,VeilBridge}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\VeilBridge"; Filename: "{app}\veilbridge.exe"; Parameters: "open"; WorkingDir: "{app}"; Tasks: desktopicon; Flags: runminimized

[Run]
Filename: "{app}\veilbridge.exe"; Parameters: "open"; WorkingDir: "{app}"; Flags: postinstall nowait skipifsilent runhidden; Description: "Open VeilBridge"

[Code]
const
  EnvironmentKey = 'Environment';
  InstallerKey = 'Software\VeilBridge\Installer';

procedure RemovePathEntry;
var
  AppPath, CurrentPath: string;
  Entry: Integer;
begin
  if not RegQueryStringValue(HKCU, InstallerKey, 'PathEntry', AppPath) then
    Exit;
  if RegQueryStringValue(HKCU, EnvironmentKey, 'Path', CurrentPath) then
  begin
    CurrentPath := ';' + CurrentPath + ';';
    Entry := Pos(';' + UpperCase(AppPath) + ';', UpperCase(CurrentPath));
    if Entry > 0 then
    begin
      Delete(CurrentPath, Entry + 1, Length(AppPath) + 1);
      if not RegWriteExpandStringValue(HKCU, EnvironmentKey, 'Path', Copy(CurrentPath, 2, Length(CurrentPath) - 2)) then
      begin
        Log('Could not remove VeilBridge from the user PATH.');
        Exit;
      end;
    end;
  end;
  RegDeleteValue(HKCU, InstallerKey, 'PathEntry');
  RegDeleteKeyIfEmpty(HKCU, InstallerKey);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppPath, CurrentPath, InstalledPath: string;
begin
  if CurStep <> ssPostInstall then
    Exit;
  AppPath := ExpandConstant('{app}');
  if not WizardIsTaskSelected('addtopath') then
  begin
    RemovePathEntry;
    Exit;
  end;
  if RegQueryStringValue(HKCU, InstallerKey, 'PathEntry', InstalledPath) and
    (CompareText(InstalledPath, AppPath) <> 0) then
    RemovePathEntry;
  RegQueryStringValue(HKCU, EnvironmentKey, 'Path', CurrentPath);
  if Pos(';' + UpperCase(AppPath) + ';', ';' + UpperCase(CurrentPath) + ';') > 0 then
    Exit;
  if CurrentPath <> '' then
    CurrentPath := CurrentPath + ';';
  if RegWriteStringValue(HKCU, InstallerKey, 'PathEntry', AppPath) then
  begin
    if RegWriteExpandStringValue(HKCU, EnvironmentKey, 'Path', CurrentPath + AppPath) then
      Exit;
    RegDeleteValue(HKCU, InstallerKey, 'PathEntry');
  end;
  SuppressibleMsgBox('Could not add VeilBridge to your user PATH. Command line tools can still be run from ' + AppPath,
    mbInformation, MB_OK, IDOK);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemovePathEntry;
end;
