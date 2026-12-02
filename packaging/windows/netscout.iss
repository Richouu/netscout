; Installateur Windows de NetScout (Inno Setup 6). En UTF-8 avec BOM : ISCC lit alors les accents.
; Compilé par build-windows.sh --installer, qui passe AppVersion et StageDir (dossier des fichiers).

#ifndef AppVersion
  #define AppVersion "0.6.0"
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
; Version portable (choisie dans l'assistant, ou /PORTABLE en ligne de commande) : rien n'est
; inscrit dans Windows, ni désinstallation, ni raccourci ; les données restent dans le dossier.
Uninstallable=not IsPortable
CreateUninstallRegKey=not IsPortable

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
french.ModeTitle=Type d'installation
french.ModeSubtitle=Comment voulez-vous utiliser NetScout ?
french.ModeIntro=Choisissez le type d'installation, puis cliquez sur Suivant.
french.ModeInstalled=Installer NetScout sur cet ordinateur%nRaccourci dans le menu Démarrer, désinstallation dans les Paramètres de Windows. Réglages et historique dans %APPDATA%\netscout.
french.ModePortable=Version portable%nUn dossier autonome, à copier où vous voulez (clé USB…). Rien n'est inscrit dans Windows ; réglages et historique restent dans le dossier. Pour la supprimer, effacez simplement le dossier.
english.ModeTitle=Installation type
english.ModeSubtitle=How do you want to use NetScout?
english.ModeIntro=Choose the installation type, then click Next.
english.ModeInstalled=Install NetScout on this computer%nStart menu shortcut, uninstall from Windows Settings. Settings and history in %APPDATA%\netscout.
english.ModePortable=Portable version%nA self-contained folder you can copy anywhere (USB stick…). Nothing is registered in Windows; settings and history stay in the folder. To remove it, just delete the folder.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked; Check: not IsPortable

[Files]
Source: "{#StageDir}\netscout.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\netscout-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\LISEZMOI.txt"; DestDir: "{app}"; Flags: ignoreversion isreadme
Source: "{#StageDir}\LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\OFL.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\LICENSE.dependencies.txt"; DestDir: "{app}"; Flags: ignoreversion
; Le marqueur qui rend NetScout portable, seulement pour la version portable.
Source: "{#StageDir}\portable.txt"; DestDir: "{app}"; Flags: ignoreversion; Check: IsPortable

[Icons]
Name: "{autoprograms}\NetScout"; Filename: "{app}\netscout.exe"; Comment: "Scanner réseau"; Check: not IsPortable
Name: "{autodesktop}\NetScout"; Filename: "{app}\netscout.exe"; Tasks: desktopicon; Check: not IsPortable

[Run]
; Test de débit (R10) : le port TCP 47123 est ouvert pour netscout.exe seulement, sur le profil
; Privé seulement (jamais Public), et uniquement pour une installation avec droits
; administrateur. Sinon, Windows pose la question à la première attente d'un test. La règle
; est d'abord retirée pour ne pas la doubler à une mise à jour.
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""NetScout - test de debit"""; Flags: runhidden; Check: IsAdminInstallMode and not IsPortable
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""NetScout - test de debit"" dir=in action=allow protocol=TCP localport=47123 profile=private program=""{app}\netscout.exe"""; Flags: runhidden; Check: IsAdminInstallMode and not IsPortable
Filename: "{app}\netscout.exe"; Description: "{cm:LaunchProgram,NetScout}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""NetScout - test de debit"""; Flags: runhidden; RunOnceId: "NetScoutFirewall"; Check: IsAdminInstallMode

; Les réglages, favoris et historique (%APPDATA%\netscout) sont gardés à la désinstallation,
; comme le veut l'usage : une réinstallation les retrouve.

[Code]
var
  ModePage: TInputOptionWizardPage;
  InstalledDir: String;

{ /PORTABLE en ligne de commande : version portable, même sans assistant (/SILENT). }
function PortableParam: Boolean;
begin
  Result := Pos('/PORTABLE', UpperCase(GetCmdTail)) > 0;
end;

function IsPortable: Boolean;
begin
  if ModePage <> nil then
    Result := ModePage.Values[1]
  else
    Result := PortableParam;
end;

{ Dossier imposé par /DIR : il l'emporte sur celui que propose le type d'installation. }
function DirParam: String;
begin
  Result := ExpandConstant('{param:DIR|}');
end;

function PortableDir: String;
begin
  Result := ExpandConstant('{userdesktop}\NetScout');
end;

procedure InitializeWizard;
begin
  ModePage := CreateInputOptionPage(wpWelcome, CustomMessage('ModeTitle'),
    CustomMessage('ModeSubtitle'), CustomMessage('ModeIntro'), True, False);
  ModePage.Add(CustomMessage('ModeInstalled'));
  ModePage.Add(CustomMessage('ModePortable'));
  { Dossier proposé pour l'installation classique (le précédent s'il y en a un). }
  InstalledDir := WizardForm.DirEdit.Text;
  if PortableParam then
  begin
    ModePage.Values[1] := True;
    { Sans /DIR, la version portable va sur le Bureau. }
    if DirParam = '' then
      WizardForm.DirEdit.Text := PortableDir;
  end
  else
    ModePage.Values[0] := True;
end;

{ Le dossier proposé suit le type choisi : Programmes, ou le Bureau pour la version portable.
  Appelée aussi en installation silencieuse, d'où le respect de /DIR. }
function NextButtonClick(CurPageID: Integer): Boolean;
begin
  if (CurPageID = ModePage.ID) and (DirParam = '') then
  begin
    if IsPortable then
      WizardForm.DirEdit.Text := PortableDir
    else
      WizardForm.DirEdit.Text := InstalledDir;
  end;
  Result := True;
end;
