; Inno Setup script - builds websec-scanner-setup-<version>.exe from the PyInstaller build (dist\websec.exe)
; Build: set WEBSEC_VERSION=1.0.0 && iscc packaging\windows\websec.iss   (run from websec-scanner\)

#define AppVersion GetEnv("WEBSEC_VERSION")
#if AppVersion == ""
  #define AppVersion "1.0.0"
#endif

[Setup]
AppId={{8F3C2A51-6B7E-4E0B-9C1D-5A7E2F4B9D10}
AppName=WebSec Scanner
AppVersion={#AppVersion}
AppVerName=WebSec Scanner {#AppVersion}
AppPublisher=WebSec Scanner
DefaultDirName={autopf}\WebSec Scanner
DefaultGroupName=WebSec Scanner
PrivilegesRequired=lowest
ChangesEnvironment=yes
OutputDir=..\..\dist
OutputBaseFilename=websec-scanner-setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\websec.exe
DisableProgramGroupPage=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addtopath"; Description: "Add the websec command to PATH (recommended)"; GroupDescription: "Command line:"

[Files]
Source: "..\..\dist\websec.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
Name: "{userdocs}\WebSec"

[Icons]
Name: "{group}\WebSec Scanner Console"; Filename: "{cmd}"; Parameters: "/k ""{app}\websec.exe"""; WorkingDir: "{userdocs}\WebSec"; IconFilename: "{sys}\shell32.dll"; IconIndex: 47
Name: "{group}\WebSec Scanner README"; Filename: "{app}\README.md"
Name: "{group}\Uninstall WebSec Scanner"; Filename: "{uninstallexe}"

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))

[Run]
Filename: "{cmd}"; Parameters: "/k ""{app}\websec.exe"" -h"; WorkingDir: "{userdocs}\WebSec"; Description: "Open WebSec Scanner now"; Flags: postinstall nowait skipifsilent

[Code]
function NeedsAddPath(Param: string): Boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Param) + ';', ';' + Uppercase(OrigPath) + ';') = 0;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Path, App: string;
  P: Integer;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    App := ExpandConstant('{app}');
    if RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Path) then
    begin
      P := Pos(';' + Uppercase(App), Uppercase(Path));
      if P > 0 then
      begin
        Delete(Path, P, Length(App) + 1);
        RegWriteExpandStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Path);
      end;
    end;
  end;
end;
