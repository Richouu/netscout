# NetScout

English · [Français](README.fr.md)

A graphical network scanner for Linux and Windows, a free alternative to Advanced IP Scanner. It finds the devices on a local network with their name, MAC address, manufacturer, operating system and open services, without administrator rights.

Current version: **0.9.1**. License: GPL-3.0-or-later (OFL-1.1 for the fonts, MIT for the icons). History: [`CHANGELOG.md`](CHANGELOG.md), also shown in NetScout under “What's new”.

**Who is on my network?**

![NetScout window: the list of online devices with their IP address, name and manufacturer. On the right, the details of a NAS are open, with a link to its interface.](docs/images/devices-en.png)

[Download](https://github.com/Richouu/netscout/releases) · [Installation](#installation)

## Features

- Ranges such as `192.168.1.0/24`, `192.168.1.1-254` or single IP addresses, separated by commas; recent scans, and scans run again from the history.
- Names from reverse DNS, mDNS and NetBIOS; detection of open services and of the operating system (“System” column).
- Device details and a right-click menu offer actions depending on the device: SSH, RDP, VNC, SMB shares, Wake-on-LAN, continuous ping and traceroute. In device details, actions not shown at the top are under “More”.
- Synology, Ugreen and QNAP NAS recognized, with a link to their web interface (DSM, UGOS, QTS).
- Favorites, history with a comparison between two scans, exports (CSV, JSON, HTML, import of an address list), settings, zoom (Ctrl +, Ctrl -, Ctrl 0).
- Optional ARP mode on Linux, through a small separate privileged program.
- Network watch: log of arrivals, departures and IP changes, desktop notifications, and optionally a background task that keeps watching when NetScout is closed. A device that has not answered for 10 s (adjustable) turns “Offline”, in red; a badge shows whether the watch is running.
- Unstable devices: the watch reports a device that keeps dropping off for short moments (3 times in 10 minutes by default).
- Device diagnostics (right-click, device details or the sidebar): one probe every 0.5 to 10 s, latency and loss graph, list of outages, availability, CSV export.
- Network sheet (gateway, DNS, DHCP server, link speed, Wi-Fi; public IP optional), search for DHCP servers without taking a lease, address conflict alert, free addresses in the range.
- Title of the devices' web pages, port scan of one device, printer ink and page counter over SNMP (read-only).
- Customer network book, with networks recognized by the MAC address of their gateway, and a network report (PDF, HTML or CSV) under the customer's name: summary, network sheet and second DHCP server, what is new since the last visit, watch results (timeline, unstable devices, offline devices), conflicts and free addresses (the PDF uses a standard font: CJK characters and emoji show as “?”).
- Network shares: inventory of the disk shares of servers and NAS, “Analyze with ScanDisk” (`\\server\share` on Windows; on Linux, the existing mount, otherwise `gio mount`).
- Speed test between two PCs on the local network, in both directions, on request and protected by a 6-digit code.

The left sidebar replaces the top menus and gives access to tools and settings. When the window is too short to show separate entries, “Import / Export” groups list import, table export and the network report.

NetScout is in English and French: the window, the command line and the network reports. The installer asks for the language, and Settings › Language changes it at any time, right away (System language, Français or English). With “System language”, NetScout is in French on a French system and in English otherwise.

## Screenshots

**Know when a device joins or leaves**

![Network monitoring in progress. The log shows a camera offline in red and a tablet joining in green.](docs/images/monitoring-en.png)

**Spot connection drops**

![Device diagnostics in dark mode: a latency chart with two clusters of lost probes in red. The list shows when each outage started and how long it lasted.](docs/images/diagnostics-en.png)

**Open a shared folder**

![Network shares: folders shared by a NAS, a PC and a server, with 'Open' and 'Analyze with ScanDisk' buttons next to each share.](docs/images/shares-en.png)

## Installation

The packages are on the [Releases](https://github.com/Richouu/netscout/releases) page. Download the one for your system, then install it.

On Linux, open a terminal in the download folder (often `cd ~/Downloads`), or give the full path of the file in the command.

### Arch Linux / CachyOS

```bash
sudo pacman -U netscout-0.9.1-1-x86_64.pkg.tar.zst
```

pacman also installs any missing dependencies. To uninstall: `sudo pacman -R netscout`.

The package grants `cap_net_raw` to `netscout-arp-helper`, installed in `/usr/lib/netscout/`: this is what enables ARP mode. It also contains `/usr/bin/netscout`, `/usr/bin/netscout-cli`, the launcher, the icon, the metainfo and the licenses.

### Fedora

```bash
sudo dnf install ./netscout-0.9.1-1.fc44.x86_64.rpm
```

Tested on Fedora 44. The ARP helper goes into `/usr/libexec/netscout/`, with its capability. To uninstall: `sudo dnf remove netscout`.

### Windows (64-bit)

Supported versions: Windows 10 and 11, and Windows Server 2016, 2019, 2022 and 2025 with Desktop Experience.

- **Installer** `netscout-0.9.1-windows-x64-setup.exe`: it first asks for the language (English or French), then offers “Install NetScout on this computer” (Start menu, no administrator rights) or “Portable version”. NetScout opens in the language chosen here. On the command line, `/PORTABLE` chooses the portable version, `/DIR="folder"` the folder and `/LANG=english` or `/LANG=french` the language; add `/SILENT` to install without the wizard, for example `/SILENT /PORTABLE /LANG=english /DIR="C:\NetScout"`. When run with administrator rights, the installer adds two firewall rules for `netscout.exe` only. Both are removed on uninstall. On Private networks, the “NetScout - test de debit” rule allows incoming speed test connections (TCP 47123). On Private and Domain networks, the “NetScout - recherche DHCP” rule allows DHCP replies (from UDP port 67 to UDP port 68). If the action isn't covered by either rule, Windows Firewall may prompt. This can happen with the portable version, after installation without administrator rights, on a Public network, or with `netscout-cli`. Creating a network report also runs a DHCP server search.
- **.zip archive**: portable version, extract it and run `netscout.exe`.
- On Windows Server, NetScout does not require the “Wireless LAN Service” feature to start. Without this feature, NetScout does not show the Wi-Fi network name or signal strength.
- NetScout is not digitally signed: on first launch, Windows may show “Windows protected your PC”. Continue only if the file comes from the release page of this repository and its SHA-256 matches `SHA256SUMS` (see below; for the .zip, check the archive before extracting it): click “More info”, then “Run anyway”.

### Check the download (optional)

Also download `SHA256SUMS` into the same folder as the package.

- **Linux**: `sha256sum -c --ignore-missing SHA256SUMS`. The downloaded file must be marked `OK`.
- **Windows**, in PowerShell, from the download folder: `Get-FileHash -Algorithm SHA256 .\file-name`. The result must match the line for that file in `SHA256SUMS` (upper or lower case does not matter).

## Configuration

| Item | Linux | Windows |
|---|---|---|
| Settings `settings.toml` | `$XDG_CONFIG_HOME/netscout`, otherwise `~/.config/netscout` | `%APPDATA%\netscout\config` |
| Favorites, history, data | `$XDG_DATA_HOME/netscout`, otherwise `~/.local/share/netscout` | `%APPDATA%\netscout\data` |
| Crash report `crash.log` | data folder | data folder |
| Network book `networks.json` | data folder | data folder |
| Additional manufacturer table | `oui.csv` in the data folder | — |

**Portable mode**: a `portable.txt` file next to the executable is enough; settings, favorites and history then go into the `donnees/` subfolder next to it. The `.zip` archive and the “Portable version” option of the installer create this file. “About” shows the location in use.

**Language**: `language` in `settings.toml` (`"system"`, `"fr"` or `"en"`), set by Settings › Language. As long as it is not set, NetScout uses the language chosen in the installer (`language.txt` next to `netscout.exe`), otherwise the system language. `netscout-cli` follows the same choice, and `--lang fr` or `--lang en` overrides it for one command. The device-list and diagnostics CSV headers stay the same in both languages, as do JSON keys and exit codes. Some device-list values are translated, such as the status ("Online" or "En ligne") and the detection ("ARP only" or "ARP seul"), and the network report CSV also has translated headers. For a stable device list in scripts, use `netscout-cli --json`. For a report CSV in a predictable language, set `--lang en` or `--lang fr` when generating it.

**New versions**: NetScout automatically checks GitHub at most once a day to tell you about new versions. You can turn this off in Settings › New versions.

**ARP mode (Linux)**: the ARP sweep is more reliable than ping but needs `CAP_NET_RAW`. The Arch and Fedora packages grant the capability themselves. For a local build, run by hand:

```bash
sudo setcap cap_net_raw+ep ./target/release/netscout-arp-helper
```

With ARP mode, scans of the local network are faster: the sweep makes at least three passes and measures how many requests get lost. Once the risk of having missed a device drops below one in a thousand, an address that stayed silent is considered empty, without waiting for ping and TCP. On a link that loses packets, it adds passes, up to eight; if it is still unsure, ping and TCP decide, as without ARP. So the gain only applies on a network without losses. Behind a router, nothing changes. Without this capability, NetScout quietly falls back on ICMP, TCP and the neighbor table; the window shows the command to copy, once. The settings can turn off ARP, name resolution and operating system detection.

**Network monitoring**: settings in the `[watch]` section of `settings.toml`; log `journal.jsonl` (5000 events at most), devices already seen `known.json` and lock `watch.lock` in the `watch/` subfolder of the data folder. The lock makes sure only one watch runs at a time: window, command or background task. The background task is a user service on Linux (`~/.config/systemd/user/netscout-watch.service`) and the “NetScout surveillance” value of `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` on Windows; unticking it in the window, or `netscout-cli watch --background off`, stops and removes it.

**Delay before “offline”**: `grace_secs` in `[watch]`, 10 s by default, from 10 s to 24 h. A departure is only declared after two follow-up probes without an answer: the delay is never shorter than two probes (or than two scan passes without the follow-up probe). A departure followed by a return within 2 minutes counts as a short outage. For 60 s after a departure, only an answer to ping or ARP says the device is back: the system's neighbor table keeps the device “confirmed” for about thirty seconds. With settings from before 0.7.0 (no `version`), a 5 min delay becomes 10 s and a 10 s follow-up probe becomes 5 s, even if they had been chosen by hand. Any other value is kept.

**Unstable devices**: between two scan passes, a follow-up probe sends a ping to each present device every 5 s, then an ARP request if it does not answer. That is about 2 packets per second for 20 devices that answer ping, plus one ARP request per probe for each device that ignores it. This computer is not probed. The window (“?” button of unstable devices) and `netscout-cli watch` show the actual figure. Settings in `[watch]`: `instability` (`true` by default; `false` also turns off the follow-up probe), `followup_secs` (5 to 60), `unstable_outages` (2 to 20) and `unstable_window_mins` (5 to 60). Without ARP mode, the neighbor table replaces the ARP request: an outage shorter than about 30 s can then go unnoticed. The criteria (the “?” button of unstable devices explains them in the window):

> A short outage is a present device that stops answering, to both ping and ARP, then comes back within 2 minutes, whether or not it was declared offline in between.
>
> A silence of more than 2 minutes is not a short outage, it is an ordinary absence (offline, then back).
>
> A single lost ping does not count if the device still answers ARP: in Wi-Fi power saving, many phones ignore some pings but answer ARP.
>
> Threshold: 3 short outages in 10 min, adjustable. When this threshold is reached, an “unstable” event is written to the log, with a notification that follows the existing options. The alert is only raised again after 10 min without an outage.

**Device diagnostics**: ping first; if the device ignores ping, a TCP connection to its known ports, then to the scan ports (a refused connection counts as an answer). Diagnostics only switch to TCP after 3 pings lost in a row, or right away if the device has never answered ping. They go back to ping as soon as the device answers it again. An outage is at least 2 probes lost in a row. The CSV export has one line per probe: time, timestamp, number, method, latency in milliseconds, lost (0 or 1).

## Command line

```bash
netscout-cli                              # network of the active interface
netscout-cli 192.168.1.0/24 --json
netscout-cli --interfaces
netscout-cli watch                        # watch: arrivals, departures, IP changes
netscout-cli watch --mode low-traffic --grace 5m
netscout-cli watch --journal
netscout-cli watch --background on        # keep watching with the window closed (off to remove)
netscout-cli watch --unstable 4 --unstable-window 15m --followup 20s
netscout-cli monitor 192.0.2.20         # diagnostics of one device, until Ctrl+C
netscout-cli monitor 192.0.2.20 --interval 500ms --duration 10m --csv probes.csv
netscout-cli --network --public-ip           # network sheet, with the public IP
netscout-cli --dhcp                          # DHCP servers on the network, without taking a lease
netscout-cli 192.168.1.0/24 --free --report report.pdf   # or .html, .csv
netscout-cli watch --report report.html     # results of the current or last watch
netscout-cli ports 192.0.2.20 --ports 3389,8080-8090   # local network; otherwise --outside-lan
netscout-cli printer 192.168.1.30 --community public
netscout-cli shares 192.0.2.10 192.0.2.11 --json
netscout-cli scandisk 192.0.2.10 Documents  # opens the share in ScanDisk
netscout-cli debit receive                   # on the other PC: debit send <ip> --code <code>
netscout-cli --interfaces --lang fr          # one command in French
```

Options: `--json`, `--timeout-ms` (1000 by default), `--concurrency` (512), `--ports`, `--services`, `--no-services`, `--no-names`, `--no-arp`, `--no-icmp`, `--no-os`, `--all` (offline hosts included), `--yes` (beyond 65,536 addresses), `--interfaces`, `--network` (with `--public-ip`), `--dhcp`, `--free`, `--no-titles`, `--pdf FILE`, and for every command `--lang fr|en`. Details: `netscout-cli --help`. `watch` options: `--mode fast|normal|low-traffic|custom` (the French names `rapide`, `discret` and `personnalise` are still accepted), `--interval`, `--grace`, `--unknown-only`, `--sound`, `--no-notify`, `--no-arp`, `--json`, `--journal`, `--test-notification`, `--background on|off|status`, `--no-instability`, `--followup`, `--unstable`, `--unstable-window`; details: `netscout-cli watch --help`. `monitor` options: `--interval` (1s by default, from 0.5 to 10 s), `--duration`, `--csv`, `--json`, `--ports`; at the end, a summary with availability, latency and the list of outages.

## Keyboard shortcuts

Ctrl+R scan · Esc close the open dialog or device details; if neither is open, stop the scan · Tab move to the table · Arrow keys select a device · Enter open its details · Ctrl+F search · Ctrl+E export · Ctrl+O import an address list · Ctrl+H history · Ctrl+D favorite · F10 sidebar.

## Building from source

To run NetScout without a package:

```bash
cargo build --release -p netscout-gui -p netscout-cli -p netscout-arp-helper
./target/release/netscout          # interface
./target/release/netscout-cli      # command line
```

### Arch Linux / CachyOS package

The package is built from the source archive, which you first have to create and copy into `packaging/arch/`:

```bash
sh packaging/source-tarball.sh
cp dist/netscout-0.9.1.tar.gz packaging/arch/
cd packaging/arch && makepkg -si
```

The package's `netscout.install` script grants `cap_net_raw` to `netscout-arp-helper`. For a package to share with others, `sh packaging/arch/build-in-container.sh` builds it in an Arch container, with the generic x86-64 settings: a `makepkg.conf` set to `-C target-cpu=native` (CachyOS) gives a binary that crashes on another processor.

### Fedora package

The spec is `packaging/fedora/netscout.spec` (tested on Fedora 44); `sh packaging/source-tarball.sh --vendor` creates the source archive and the crates archive. The RPM is built in a Fedora container with `rpmbuild -ba`.

### Windows

`sh packaging/windows/build-windows.sh` creates the .zip archive, and `--installer` adds the installer (details in “Building the release files”, below).

## Development

A workspace of five crates in `crates/`: `netscout-core` (network logic, no interface), `netscout-cli`, `netscout-gui` (Slint), `netscout-arp-helper` (the only privileged binary, which depends only on `libc`) and `update-notice` (signed announcement of new versions).

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

To explore without touching your own data, run the application with `XDG_CONFIG_HOME` and `XDG_DATA_HOME` pointing to throwaway folders.

Texts are written in French in the code, then translated in `crates/netscout-core/i18n/en.po` (core and command line) and `crates/netscout-gui/i18n/en/LC_MESSAGES/netscout-gui.po` (window). Tests fail if a text has no English translation or if a French text escapes translation.

### Building the release files

- **Sources**: `sh packaging/source-tarball.sh` writes `dist/netscout-<version>.tar.gz`; with `--vendor`, it adds `dist/netscout-<version>-vendor.tar.gz` to build offline on Fedora.
- **Arch**: copy the archive into `packaging/arch/`, then `makepkg -si` (or `makepkg -f` for the package only).
- **Fedora**: `rpmbuild -ba packaging/fedora/netscout.spec` in a `registry.fedoraproject.org/fedora:44` container with `rpm-build`, `cargo`, `rust`, `gcc`, `pkgconfig(fontconfig)`, `desktop-file-utils` and `libappstream-glib`.
- **Windows**: `sh packaging/windows/build-windows.sh` creates `dist/netscout-<version>-windows-x64.zip`; `--installer` adds the `-setup.exe` with Inno Setup under Wine (`ISCC` and `WINEPREFIX` point to the installation to use). Requirements: the `x86_64-pc-windows-gnu` target, `mingw-w64-gcc`, `python3`.

A new version is declared in `Cargo.toml`, `CHANGELOG.md` and `CHANGELOG.fr.md`, `packaging/arch/PKGBUILD`, `packaging/fedora/netscout.spec` (and its `%changelog`), the `metainfo.xml` and `packaging/windows/`.
