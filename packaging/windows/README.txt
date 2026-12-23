NetScout for Windows
====================

Network scanner: finds the devices on your local network, with their name,
MAC address, vendor and open services. No administrator rights needed.

Requirements: 64-bit Windows 10 or 11, or Windows Server 2016, 2019, 2022 or
2025 with Desktop Experience.
On Windows Server, NetScout does not require the "Wireless LAN Service" feature
to start. Without this feature, NetScout does not show the Wi-Fi network name
or signal strength.


Starting NetScout
-----------------

Installer: it first asks for the language (English or French), then offers two
installation types.
- Install NetScout on this computer: Start menu shortcut, uninstall from
  Windows Settings.
- Portable version: a self-contained folder (on the Desktop by default) that
  you can copy anywhere, including a USB stick. Nothing is registered in
  Windows.

.zip archive: this is the portable version. Extract it and double-click
netscout.exe.

The first time you run it, Windows may show "Windows protected your PC":
NetScout is not digitally signed. Continue only if the file comes from the
official NetScout release page and its SHA-256 matches the line for that file
in SHA256SUMS (for the .zip, check the archive before extracting it). Then
click "More info", then "Run anyway".

Shortcuts: Ctrl+R scan, Esc stop, Ctrl+F search, Ctrl+E export, Ctrl+O import a
list of addresses, Ctrl+H history, Ctrl+D favorite.


Language
--------

NetScout is available in English and French. If you haven't already chosen a
language in NetScout, the app uses the language selected in the installer. The
portable ZIP uses the Windows language by default: French on a French system,
English otherwise. To change it, open Tools > Settings > Language and choose
System language, Français, or English.


New versions
------------

NetScout automatically checks GitHub at most once a day to tell you about new
versions. You can turn this off in Tools > Settings > New versions.


Command line
------------

netscout-cli.exe runs in a terminal (PowerShell or Command Prompt). Open the
terminal in the folder that contains netscout-cli.exe: the extracted folder,
or the installation folder (by default %LOCALAPPDATA%\Programs\NetScout when
installed for you only). Replace 192.168.1.0/24 with your own range:

    .\netscout-cli.exe --interfaces
    .\netscout-cli.exe 192.168.1.0/24
    .\netscout-cli.exe 192.168.1.0/24 --json > result.json

.\netscout-cli.exe --help lists all the options; --lang en or --lang fr
chooses the language for one command.


Actions on a host
-----------------

Some actions use programs that come with Windows or must be installed:

- SSH: OpenSSH client (Settings > System > Optional features), opened in
  Windows Terminal if it is present.
- Remote desktop: Remote Desktop Connection (mstsc), included with Windows.
- VNC: TigerVNC or TightVNC.

An action whose program is missing stays visible, grayed out, with
instructions.


Host operating system
---------------------

The "System" column is an estimate. To make it, NetScout opens real
connections (SSH, file sharing, Remote Desktop, web) to each host: they may
appear in the logs of those machines. On a network that is not yours, turn the
option off in Tools > Settings.


Your data
---------

Installed version: settings (settings.toml) are saved in
%APPDATA%\netscout\config, and favorites, history and other data in
%APPDATA%\netscout\data. Delete the %APPDATA%\netscout folder to erase
everything.

Portable version: they are in the "donnees" subfolder, next to netscout.exe,
as long as the portable.txt file is there. Delete portable.txt to go back to
%APPDATA%\netscout.

Help > About NetScout shows the location in use.


Licenses
--------

NetScout is free software under the GNU GPL, version 3 or later
(LICENSE.txt). The Inter and Noto Sans Mono fonts are under the SIL Open Font
License 1.1 (OFL.txt), the Phosphor icons under the MIT License
(Phosphor-LICENSE.txt). The licenses of the bundled libraries are listed in
LICENSE.dependencies.txt.
