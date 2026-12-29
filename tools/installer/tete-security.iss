; Inno Setup 6 script for Tete Security (Personal 24/7 Service install)
; Build prerequisites:
;   python -I tools/package_release.py   (produces ..\..\dist\Tete\)
; Compile with:
;   iscc tools\installer\tete-security.iss

#define AppName "Tete Security"
#define AppVersion "0.1.3"
#define AppPublisher "dxsl-org"
#define AppURL "https://github.com/dxsl-org/tete"

[Setup]
AppId={{8F4E2A10-5B7C-4D9E-9A11-2C3D4E5F6070}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}/issues
AppUpdatesURL={#AppURL}/releases
DefaultDirName={autopf}\Tete
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist\installer
OutputBaseFilename=TeteSecurity-{#AppVersion}-Setup-x64
Compression=lzma2/ultra64
SolidCompression=yes
; `tete-service.exe --install-personal` registers the single authoritative HKLM\...\Uninstall\Tete entry.
CreateUninstallRegKey=no
LicenseFile=..\..\LICENSE-MIT

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "..\..\dist\Tete\tete.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\Tete\tete-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\Tete\THIRD_PARTY_NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\tete.exe"

[Run]
Filename: "{app}\tete-service.exe"; Parameters: "--install-personal --no-uac"; Flags: runhidden waituntilterminated; StatusMsg: "Installing TeteService (personal 24/7 firewall protection)..."
Filename: "{app}\tete.exe"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\tete-service.exe"; Parameters: "--uninstall-managed --no-uac"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallTeteService"
