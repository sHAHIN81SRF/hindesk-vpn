[Setup]
AppName=SHINDESK VPN
AppVersion=2.0.0
DefaultDirName={autopf}\SHINDESK VPN
DefaultGroupName=SHINDESK VPN
OutputDir=dist
OutputBaseFilename=SHINDESK_VPN_Setup
SetupIconFile=assets\icon.ico
UninstallDisplayIcon={app}\ProxyDesk.exe
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=lowest
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes

[Files]
Source: "target\release\ProxyDesk.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "target\release\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "assets\icon.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "target\release\core\*"; DestDir: "{app}\core"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "target\release\xray.exe"; DestDir: "{app}\core"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\SHINDESK VPN"; Filename: "{app}\ProxyDesk.exe"; IconFilename: "{app}\ProxyDesk.exe"
Name: "{autodesktop}\SHINDESK VPN"; Filename: "{app}\ProxyDesk.exe"; IconFilename: "{app}\ProxyDesk.exe"

[Run]
Filename: "{app}\ProxyDesk.exe"; Description: "Launch SHINDESK VPN"; Flags: nowait postinstall skipifsilent shellexec
