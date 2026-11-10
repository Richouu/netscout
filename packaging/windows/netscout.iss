; Installateur Windows de NetScout (Inno Setup 6). En UTF-8 avec BOM : ISCC lit alors les accents.
; Compilé par build-windows.sh --installer, qui passe AppVersion et StageDir (dossier des fichiers).

#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif
#ifndef StageDir
  #error StageDir doit désigner le dossier préparé par build-windows.sh
#endif

[Setup]
; Identifiant fixe : il relie les mises à jour et la désinstallation. Ne jamais le changer.
AppId={{FBCE289F-9256-4570-9FE8-E88CEDABBEB7}
AppName=NetScout
AppVersion={#AppVersion}
AppVerName=NetScout {#AppVersion}
AppPublisher=NetScout
AppComments=Scanner réseau : trouve les appareils du réseau local
DefaultDirName={autopf}\NetScout
DefaultGroupName=NetScout
DisableProgramGroupPage=yes
; Sans droits administrateur par défaut (installation pour l'utilisateur), comme l'application.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputBaseFilename=netscout-{#AppVersion}-windows-x64-setup
SetupIconFile=netscout.ico
UninstallDisplayIcon={app}\netscout.exe
UninstallDisplayName=NetScout
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#StageDir}\netscout.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\netscout-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\LISEZMOI.txt"; DestDir: "{app}"; Flags: ignoreversion isreadme
Source: "{#StageDir}\LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\OFL.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\LICENSE.dependencies.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\NetScout"; Filename: "{app}\netscout.exe"; Comment: "Scanner réseau"
Name: "{autodesktop}\NetScout"; Filename: "{app}\netscout.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\netscout.exe"; Description: "{cm:LaunchProgram,NetScout}"; Flags: nowait postinstall skipifsilent

; Les réglages, favoris et historique (%APPDATA%\netscout) sont gardés à la désinstallation,
; comme le veut l'usage : une réinstallation les retrouve.
